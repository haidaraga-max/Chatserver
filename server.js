"use strict";

const crypto = require("crypto");
const fs = require("fs");
const fsp = require("fs/promises");
const http = require("http");
const path = require("path");
const express = require("express");
const cors = require("cors");
const multer = require("multer");
const { Server } = require("socket.io");

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, "data"));
const UPLOAD_DIR = path.join(DATA_DIR, "uploads");
const DB_FILE = path.join(DATA_DIR, "db.json");
const SECRET =
  process.env.NEXUS_SECRET ||
  crypto.createHash("sha256").update(__filename + "|nexus-dev-secret").digest("hex");
const BACKUP_KEY = process.env.BACKUP_KEY || SECRET;

const CORS_ORIGIN = (process.env.CORS_ORIGIN || "*")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const TURN_URLS = (process.env.TURN_URLS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
const TURN_USERNAME = process.env.TURN_USERNAME || "";
const TURN_CREDENTIAL = process.env.TURN_CREDENTIAL || "";
const TURN_SECRET = process.env.TURN_SECRET || "";
const TURN_TTL_SECONDS = Number(process.env.TURN_TTL_SECONDS || 3600);

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const MAX_TEXT_LEN = 4000;
const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

/* ============================================================
   PERSISTENCE (ATOMIC WRITE QUEUE)
============================================================ */
function defaultDb() {
  return { users: [], messages: [] };
}

let db = defaultDb();
let writeQueue = Promise.resolve();

async function loadDb() {
  try {
    const raw = await fsp.readFile(DB_FILE, "utf8");
    const parsed = JSON.parse(raw);
    db = {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      messages: Array.isArray(parsed.messages) ? parsed.messages : []
    };
  } catch (err) {
    if (err.code !== "ENOENT") console.error("DB load error:", err.message);
    db = defaultDb();
    await saveDb();
  }
}

function saveDb() {
  const snapshot = JSON.stringify(db, null, 2);
  writeQueue = writeQueue.then(async () => {
    const tmp = `${DB_FILE}.${process.pid}.${Date.now()}.tmp`;
    await fsp.writeFile(tmp, snapshot, "utf8");
    await fsp.rename(tmp, DB_FILE);
  });
  return writeQueue;
}

/* ============================================================
   AUTH & CRYPTO HELPERS
============================================================ */
function normalizeUsername(u) {
  return String(u || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, "")
    .slice(0, 24);
}

function normalizeEmail(e) {
  return String(e || "").trim().toLowerCase().slice(0, 120);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, expectedHex] = stored.split(":");
  const actual = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, "hex");
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function base64urlEncode(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

function signToken(username) {
  const payload = base64urlEncode({
    u: username,
    exp: Date.now() + TOKEN_TTL_MS
  });
  const sig = crypto
    .createHmac("sha256", SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto
    .createHmac("sha256", SECRET)
    .update(payload)
    .digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data || !data.u || Date.now() > Number(data.exp || 0)) return null;
    return normalizeUsername(data.u);
  } catch {
    return null;
  }
}

function initialsFor(display, username) {
  const src = (display || username || "?").trim();
  const parts = src.split(/\s+/);
  return (parts.length > 1 ? parts[0][0] + parts[1][0] : src.slice(0, 2)).toUpperCase();
}

function ensureUserDefaults(u) {
  u.contacts = Array.isArray(u.contacts) ? u.contacts : [];
  u.blocked = Array.isArray(u.blocked) ? u.blocked : [];
  u.clearedPeers = u.clearedPeers && typeof u.clearedPeers === "object" ? u.clearedPeers : {};
  u.faceDescriptors = Array.isArray(u.faceDescriptors) ? u.faceDescriptors : [];
  u.privacy = {
    hideOnline: Boolean(u.privacy && u.privacy.hideOnline),
    blockStrangerCalls: Boolean(u.privacy && u.privacy.blockStrangerCalls)
  };
  return u;
}

function findUserByUsername(username) {
  const norm = normalizeUsername(username);
  const u = db.users.find((x) => x.username === norm);
  return u ? ensureUserDefaults(u) : null;
}

function findUserByIdentifier(identifier) {
  const raw = String(identifier || "").trim().toLowerCase();
  const normUser = normalizeUsername(raw);
  const u = db.users.find(
    (x) => x.username === normUser || (x.email && x.email.toLowerCase() === raw)
  );
  return u ? ensureUserDefaults(u) : null;
}

function euclideanDistance(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return Infinity;
  let sum = 0;
  for (let i = 0; i < a.length; i++) {
    const d = Number(a[i]) - Number(b[i]);
    sum += d * d;
  }
  return Math.sqrt(sum);
}

/* ============================================================
   PRESENCE & SOCKET ROUTING
============================================================ */
const userSockets = new Map(); // username -> Set<socketId>

function isUserOnline(username) {
  const u = findUserByUsername(username);
  if (!u || u.privacy.hideOnline) return false;
  const set = userSockets.get(username);
  return Boolean(set && set.size > 0);
}

function emitToUser(username, event, payload) {
  const set = userSockets.get(username);
  if (!set || set.size === 0) return false;
  for (const sid of set) io.to(sid).emit(event, payload);
  return true;
}

function broadcastPresence() {
  io.emit("presence", { ts: Date.now() });
}

/* ============================================================
   EXPRESS + SOCKET.IO SETUP
============================================================ */
const app = express();
app.disable("x-powered-by");

const corsOptions = {
  origin(origin, cb) {
    if (!origin || CORS_ORIGIN.includes("*")) return cb(null, true);
    if (CORS_ORIGIN.includes(origin)) return cb(null, true);
    return cb(new Error("Not allowed by CORS"));
  },
  credentials: true
};

app.use(cors(corsOptions));
app.use(express.json({ limit: "20mb" }));
app.use("/uploads", express.static(UPLOAD_DIR, { maxAge: "7d", index: false }));

const indexCandidates = [
  path.join(__dirname, "index.html"),
  path.join(__dirname, "public", "index.html")
];
const indexFile = indexCandidates.find((p) => fs.existsSync(p));
if (indexFile) {
  app.get("/", (_req, res) => res.sendFile(indexFile));
  app.use(express.static(path.dirname(indexFile), { index: false }));
}

function authMiddleware(req, res, next) {
  const hdr = req.headers.authorization || "";
  const match = hdr.match(/^Bearer\s+(.+)$/i);
  const username = verifyToken(match ? match[1] : "");
  if (!username) return res.status(401).json({ error: "Unauthorized" });
  const user = findUserByUsername(username);
  if (!user) return res.status(401).json({ error: "User not found" });
  req.user = user;
  next();
}

function requireBackupKey(req, res, next) {
  const provided = String(req.headers["x-backup-key"] || "");
  if (!provided || provided !== BACKUP_KEY) {
    return res.status(403).json({ error: "Invalid backup key." });
  }
  next();
}

/* ============================================================
   UPLOAD CONFIG
============================================================ */
const MIME_EXT = {
  "image/jpeg": ".jpg",
  "image/jpg": ".jpg",
  "image/png": ".png",
  "image/webp": ".webp",
  "image/gif": ".gif"
};

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
    filename: (_req, file, cb) => {
      const ext = MIME_EXT[file.mimetype] || ".jpg";
      cb(null, `${Date.now()}-${crypto.randomBytes(8).toString("hex")}${ext}`);
    }
  }),
  limits: { fileSize: MAX_UPLOAD_BYTES },
  fileFilter: (_req, file, cb) => {
    if (MIME_EXT[file.mimetype]) return cb(null, true);
    cb(new Error("Only JPEG, PNG, WebP, and GIF images are allowed"));
  }
});

/* ============================================================
   REST ROUTES
============================================================ */
app.get("/api/health", (_req, res) => {
  res.json({ ok: true, users: db.users.length, messages: db.messages.length });
});

app.get("/api/rtc-config", authMiddleware, (req, res) => {
  const iceServers = [
    { urls: ["stun:stun.l.google.com:19302", "stun:stun1.l.google.com:19302"] }
  ];

  // Optional static JSON array of RTCIceServer objects
  if (process.env.ICE_SERVERS_JSON) {
    try {
      const parsed = JSON.parse(process.env.ICE_SERVERS_JSON);
      if (Array.isArray(parsed) && parsed.length) {
        return res.json({ iceServers: parsed, ttl: TURN_TTL_SECONDS });
      }
    } catch (err) {
      console.error("Invalid ICE_SERVERS_JSON:", err.message);
    }
  }

  // Dynamic HMAC shared-secret TURN credentials (coturn / compatible TURN)
  if (TURN_URLS.length && TURN_SECRET) {
    const exp = Math.floor(Date.now() / 1000) + TURN_TTL_SECONDS;
    const username = `${exp}:${req.user.username}`;
    const credential = crypto
      .createHmac("sha1", TURN_SECRET)
      .update(username)
      .digest("base64");
    iceServers.push({ urls: TURN_URLS, username, credential });
    return res.json({ iceServers, ttl: TURN_TTL_SECONDS });
  }

  // Static TURN username/password fallback (existing behavior)
  if (TURN_URLS.length) {
    const turn = { urls: TURN_URLS };
    if (TURN_USERNAME) turn.username = TURN_USERNAME;
    if (TURN_CREDENTIAL) turn.credential = TURN_CREDENTIAL;
    iceServers.push(turn);
  }

  res.json({ iceServers, ttl: TURN_TTL_SECONDS });
});

app.post("/api/auth/signup", async (req, res) => {
  const username = normalizeUsername(req.body && req.body.username);
  const email = normalizeEmail(req.body && req.body.email);
  const password = String((req.body && req.body.password) || "");
  const display = String((req.body && req.body.display) || "").trim().slice(0, 40) || username;

  if (username.length < 2) return res.status(400).json({ error: "Username must be at least 2 characters." });
  if (password.length < 4) return res.status(400).json({ error: "Password must be at least 4 characters." });

  if (db.users.some((u) => u.username === username)) {
    return res.status(409).json({ error: "Username is already taken." });
  }
  if (email && db.users.some((u) => u.email && u.email.toLowerCase() === email)) {
    return res.status(409).json({ error: "Email is already registered." });
  }

  const user = ensureUserDefaults({
    id: crypto.randomUUID(),
    username,
    email,
    display,
    avatar: initialsFor(display, username),
    passwordHash: hashPassword(password),
    createdAt: Date.now(),
    contacts: [],
    blocked: [],
    clearedPeers: {},
    faceDescriptors: [],
    privacy: { hideOnline: false, blockStrangerCalls: false }
  });

  db.users.push(user);
  await saveDb();

  res.status(201).json({
    token: signToken(user.username),
    user: { username: user.username, display: user.display, avatar: user.avatar, hasFace: false }
  });
});

app.post("/api/auth/signin", (req, res) => {
  const identifier = (req.body && req.body.identifier) || "";
  const password = String((req.body && req.body.password) || "");
  const user = findUserByIdentifier(identifier);
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: "Invalid credentials." });
  }
  res.json({
    token: signToken(user.username),
    user: {
      username: user.username,
      display: user.display,
      avatar: user.avatar,
      hasFace: user.faceDescriptors.length > 0
    }
  });
});

app.post("/api/auth/enroll-face", authMiddleware, async (req, res) => {
  const desc = req.body && req.body.descriptor;
  if (!Array.isArray(desc) || desc.length !== 128 || !desc.every((n) => Number.isFinite(Number(n)))) {
    return res.status(400).json({ error: "Invalid 128-value face descriptor." });
  }
  const vec = desc.map(Number);
  req.user.faceDescriptors.push(vec);
  if (req.user.faceDescriptors.length > 5) req.user.faceDescriptors.shift();
  await saveDb();
  res.json({ ok: true, count: req.user.faceDescriptors.length });
});

app.post("/api/auth/face-signin", (req, res) => {
  const desc = req.body && req.body.descriptor;
  if (!Array.isArray(desc) || desc.length !== 128 || !desc.every((n) => Number.isFinite(Number(n)))) {
    return res.status(400).json({ error: "Invalid face descriptor." });
  }
  const probe = desc.map(Number);
  let bestUser = null;
  let bestDist = Infinity;

  for (const rawUser of db.users) {
    const u = ensureUserDefaults(rawUser);
    for (const saved of u.faceDescriptors) {
      const d = euclideanDistance(probe, saved);
      if (d < bestDist) {
        bestDist = d;
        bestUser = u;
      }
    }
  }

  if (!bestUser || bestDist > 0.55) {
    return res.status(401).json({ error: "Face not recognized." });
  }

  res.json({
    token: signToken(bestUser.username),
    username: bestUser.username,
    display: bestUser.display,
    distance: Number(bestDist.toFixed(3))
  });
});

app.get("/api/me", authMiddleware, (req, res) => {
  const u = req.user;
  res.json({
    username: u.username,
    display: u.display,
    email: u.email || "",
    avatar: u.avatar,
    hasFace: u.faceDescriptors.length > 0,
    privacy: u.privacy
  });
});

app.post("/api/privacy", authMiddleware, async (req, res) => {
  const body = req.body || {};
  req.user.privacy = {
    hideOnline: Boolean(body.hideOnline),
    blockStrangerCalls: Boolean(body.blockStrangerCalls)
  };
  await saveDb();
  broadcastPresence();
  res.json({ ok: true, privacy: req.user.privacy });
});

app.get("/api/users", authMiddleware, (req, res) => {
  const me = req.user;
  const blockedSet = new Set(me.blocked);
  const contactSet = new Set(me.contacts);

  const peers = new Set(me.contacts);
  for (const m of db.messages) {
    if (m.from === me.username && !blockedSet.has(m.to)) peers.add(m.to);
    if (m.to === me.username && !blockedSet.has(m.from)) peers.add(m.from);
  }
  for (const raw of db.users) {
    const u = ensureUserDefaults(raw);
    if (u.username === me.username || blockedSet.has(u.username)) continue;
    if (isUserOnline(u.username)) peers.add(u.username);
  }

  const list = [...peers]
    .map((uname) => {
      const u = findUserByUsername(uname);
      if (!u || u.blocked.includes(me.username)) return null;
      return {
        username: u.username,
        display: u.display,
        avatar: u.avatar,
        online: isUserOnline(u.username),
        isContact: contactSet.has(u.username)
      };
    })
    .filter(Boolean);

  res.json(list);
});

app.get("/api/users/all", authMiddleware, (req, res) => {
  const me = req.user;
  const blockedByMe = new Set(me.blocked);
  const contactSet = new Set(me.contacts);

  const list = db.users
    .map((raw) => ensureUserDefaults(raw))
    .filter((u) => u.username !== me.username && !u.blocked.includes(me.username))
    .map((u) => ({
      username: u.username,
      display: u.display,
      avatar: u.avatar,
      online: isUserOnline(u.username),
      isContact: contactSet.has(u.username),
      blockedByMe: blockedByMe.has(u.username)
    }));

  res.json(list);
});

app.post("/api/contacts/add", authMiddleware, async (req, res) => {
  const target = normalizeUsername(req.body && req.body.username);
  if (!target || target === req.user.username || !findUserByUsername(target)) {
    return res.status(404).json({ error: "User not found." });
  }
  if (!req.user.contacts.includes(target)) req.user.contacts.push(target);
  req.user.blocked = req.user.blocked.filter((x) => x !== target);
  await saveDb();
  res.json({ ok: true });
});

app.post("/api/contacts/remove", authMiddleware, async (req, res) => {
  const target = normalizeUsername(req.body && req.body.username);
  req.user.contacts = req.user.contacts.filter((x) => x !== target);
  await saveDb();
  res.json({ ok: true });
});

app.post("/api/contacts/block", authMiddleware, async (req, res) => {
  const target = normalizeUsername(req.body && req.body.username);
  if (!target || target === req.user.username) return res.status(400).json({ error: "Invalid user." });
  if (!req.user.blocked.includes(target)) req.user.blocked.push(target);
  req.user.contacts = req.user.contacts.filter((x) => x !== target);
  await saveDb();
  res.json({ ok: true });
});

app.post("/api/contacts/unblock", authMiddleware, async (req, res) => {
  const target = normalizeUsername(req.body && req.body.username);
  req.user.blocked = req.user.blocked.filter((x) => x !== target);
  await saveDb();
  res.json({ ok: true });
});

app.get("/api/messages/:peer", authMiddleware, (req, res) => {
  const me = req.user.username;
  const peer = normalizeUsername(req.params.peer);
  const clearedAt = Number(req.user.clearedPeers[peer] || 0);

  const msgs = db.messages.filter(
    (m) =>
      Number(m.ts || 0) > clearedAt &&
      ((m.from === me && m.to === peer) || (m.from === peer && m.to === me))
  );
  res.json(msgs);
});

app.post("/api/messages/:peer/clear", authMiddleware, async (req, res) => {
  const peer = normalizeUsername(req.params.peer);
  req.user.clearedPeers[peer] = Date.now();
  await saveDb();
  res.json({ ok: true });
});

app.post("/api/upload", authMiddleware, (req, res) => {
  upload.single("image")(req, res, (err) => {
    if (err) {
      return res.status(400).json({ error: err.message || "Upload failed." });
    }
    if (!req.file) return res.status(400).json({ error: "No image provided." });
    res.json({ url: `/uploads/${req.file.filename}` });
  });
});

app.get("/api/export", authMiddleware, (req, res) => {
  const u = req.user;
  const msgs = db.messages.filter((m) => m.from === u.username || m.to === u.username);
  res.json({
    exportedAt: new Date().toISOString(),
    profile: {
      username: u.username,
      display: u.display,
      email: u.email || "",
      contacts: u.contacts,
      blocked: u.blocked,
      privacy: u.privacy
    },
    messages: msgs
  });
});

// Export full DB snapshot (users + messages) for Render restart recovery
app.get("/api/backup/export", authMiddleware, requireBackupKey, (_req, res) => {
  res.json({
    exportedAt: new Date().toISOString(),
    version: 1,
    users: db.users,
    messages: db.messages
  });
});

// Push/restore DB snapshot onto the server
app.post("/api/backup/import", authMiddleware, requireBackupKey, async (req, res) => {
  const body = req.body || {};
  const mode = body.mode === "replace" ? "replace" : "merge";
  const incomingUsers = Array.isArray(body.users) ? body.users : null;
  const incomingMessages = Array.isArray(body.messages) ? body.messages : null;

  if (!incomingUsers || !incomingMessages) {
    return res.status(400).json({ error: "Backup JSON must include users[] and messages[]." });
  }

  const cleanUsers = incomingUsers
    .filter((u) => u && typeof u.username === "string" && u.passwordHash)
    .map((u) => ensureUserDefaults({
      id: u.id || crypto.randomUUID(),
      username: normalizeUsername(u.username),
      email: normalizeEmail(u.email || ""),
      display: String(u.display || u.username).slice(0, 40),
      avatar: u.avatar || initialsFor(u.display, u.username),
      passwordHash: String(u.passwordHash),
      createdAt: Number(u.createdAt || Date.now()),
      contacts: Array.isArray(u.contacts) ? u.contacts : [],
      blocked: Array.isArray(u.blocked) ? u.blocked : [],
      clearedPeers: u.clearedPeers && typeof u.clearedPeers === "object" ? u.clearedPeers : {},
      faceDescriptors: Array.isArray(u.faceDescriptors) ? u.faceDescriptors : [],
      privacy: u.privacy || { hideOnline: false, blockStrangerCalls: false }
    }))
    .filter((u) => u.username.length >= 2);

  const cleanMessages = incomingMessages
    .filter((m) => m && m.id && m.from && m.to)
    .map((m) => ({
      id: String(m.id),
      from: normalizeUsername(m.from),
      to: normalizeUsername(m.to),
      type: m.type === "image" ? "image" : "text",
      text: String(m.text || "").slice(0, MAX_TEXT_LEN),
      imageUrl: String(m.imageUrl || ""),
      ts: Number(m.ts || Date.now()),
      readAt: m.readAt ? Number(m.readAt) : null
    }));

  if (mode === "replace") {
    db.users = cleanUsers;
    db.messages = cleanMessages;
  } else {
    const userMap = new Map(db.users.map((u) => [u.username, ensureUserDefaults(u)]));
    for (const u of cleanUsers) {
      if (!userMap.has(u.username)) userMap.set(u.username, u);
    }
    db.users = [...userMap.values()];

    const msgMap = new Map(db.messages.map((m) => [m.id, m]));
    for (const m of cleanMessages) {
      if (!msgMap.has(m.id)) msgMap.set(m.id, m);
    }
    db.messages = [...msgMap.values()].sort((a, b) => a.ts - b.ts).slice(-50000);
  }

  await saveDb();
  broadcastPresence();
  res.json({ ok: true, mode, users: db.users.length, messages: db.messages.length });
});

app.delete("/api/account", authMiddleware, async (req, res) => {
  const password = String((req.body && req.body.password) || "");
  if (!verifyPassword(password, req.user.passwordHash)) {
    return res.status(401).json({ error: "Incorrect password." });
  }
  const uname = req.user.username;
  db.users = db.users.filter((u) => u.username !== uname);
  for (const raw of db.users) {
    const u = ensureUserDefaults(raw);
    u.contacts = u.contacts.filter((x) => x !== uname);
    u.blocked = u.blocked.filter((x) => x !== uname);
    delete u.clearedPeers[uname];
  }
  db.messages = db.messages.filter((m) => m.from !== uname && m.to !== uname);
  await saveDb();

  const set = userSockets.get(uname);
  if (set) {
    for (const sid of set) {
      const sock = io.sockets.sockets.get(sid);
      if (sock) sock.disconnect(true);
    }
    userSockets.delete(uname);
  }
  broadcastPresence();
  res.json({ ok: true });
});

/* ============================================================
   HTTP + SOCKET.IO SERVER
============================================================ */
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: CORS_ORIGIN.includes("*") ? true : CORS_ORIGIN,
    credentials: true
  },
  maxHttpBufferSize: 2 * 1024 * 1024
});

io.use((socket, next) => {
  const token = socket.handshake.auth && socket.handshake.auth.token;
  const username = verifyToken(token);
  if (!username || !findUserByUsername(username)) {
    return next(new Error("Unauthorized"));
  }
  socket.data.username = username;
  next();
});

const activeCalls = new Map(); // username -> peerUsername

io.on("connection", (socket) => {
  const meUser = socket.data.username;

  if (!userSockets.has(meUser)) userSockets.set(meUser, new Set());
  userSockets.get(meUser).add(socket.id);
  broadcastPresence();

  socket.on("typing", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to) return;
    const peerUser = findUserByUsername(to);
    if (!peerUser || peerUser.blocked.includes(meUser)) return;
    emitToUser(to, "typing", { from: meUser, typing: Boolean(data && data.typing) });
  });

  socket.on("message:send", async (data) => {
    try {
      const to = normalizeUsername(data && data.to);
      if (!to || to === meUser) return;

      const meObj = findUserByUsername(meUser);
      const peerObj = findUserByUsername(to);
      if (!meObj || !peerObj) return;
      if (meObj.blocked.includes(to) || peerObj.blocked.includes(meUser)) {
        return socket.emit("error", "Cannot message this user.");
      }

      const type = data && data.type === "image" ? "image" : "text";
      const text = String((data && data.text) || "").slice(0, MAX_TEXT_LEN);
      let imageUrl = "";

      if (type === "image") {
        imageUrl = String((data && data.imageUrl) || "").trim();
        if (!/^\/uploads\/[a-zA-Z0-9._-]+$/.test(imageUrl)) {
          return socket.emit("error", "Invalid image attachment.");
        }
      } else if (!text) {
        return;
      }

      const msg = {
        id: crypto.randomUUID(),
        from: meUser,
        to,
        type,
        text,
        imageUrl,
        ts: Date.now(),
        readAt: null
      };

      db.messages.push(msg);
      if (db.messages.length > 50000) db.messages.splice(0, db.messages.length - 50000);
      await saveDb();

      const delivered = emitToUser(to, "message:new", msg);
      socket.emit("message:sent", msg);
      if (delivered) socket.emit("message:delivered", { id: msg.id });
    } catch (err) {
      socket.emit("error", "Failed to send message.");
    }
  });

  socket.on("messages:read", async (data) => {
    const peer = normalizeUsername(data && data.peer);
    if (!peer) return;
    const readAt = Date.now();
    let changed = false;
    for (const m of db.messages) {
      if (m.from === peer && m.to === meUser && !m.readAt) {
        m.readAt = readAt;
        changed = true;
      }
    }
    if (changed) {
      await saveDb();
      emitToUser(peer, "messages:read", { by: meUser, peer: meUser, readAt });
    }
  });

  /* ---- WebRTC Signaling ---- */
  socket.on("call:offer", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to || !data || !data.offer) return;

    const meObj = findUserByUsername(meUser);
    const peerObj = findUserByUsername(to);
    if (!peerObj || meObj.blocked.includes(to) || peerObj.blocked.includes(meUser)) {
      return socket.emit("call:end", { from: to, reason: "disconnected" });
    }
    if (peerObj.privacy.blockStrangerCalls && !peerObj.contacts.includes(meUser)) {
      return socket.emit("call:end", { from: to, reason: "busy" });
    }
    if (!userSockets.has(to) || userSockets.get(to).size === 0) {
      return socket.emit("call:end", { from: to, reason: "offline" });
    }
    if (activeCalls.has(to)) {
      return socket.emit("call:end", { from: to, reason: "busy" });
    }

    activeCalls.set(meUser, to);
    emitToUser(to, "call:offer", {
      from: meUser,
      offer: data.offer,
      withVideo: Boolean(data.withVideo)
    });
  });

  socket.on("call:answer", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to || !data || !data.answer) return;
    activeCalls.set(meUser, to);
    activeCalls.set(to, meUser);
    emitToUser(to, "call:answer", { from: meUser, answer: data.answer });
  });

  socket.on("call:ice", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to || !data || !data.candidate) return;
    emitToUser(to, "call:ice", { from: meUser, candidate: data.candidate });
  });

  socket.on("call:decline", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to) return;
    if (activeCalls.get(to) === meUser) activeCalls.delete(to);
    if (activeCalls.get(meUser) === to) activeCalls.delete(meUser);
    emitToUser(to, "call:end", { from: meUser, reason: "busy" });
  });

  socket.on("call:end", (data) => {
    const to = normalizeUsername(data && data.to);
    if (to) {
      if (activeCalls.get(meUser) === to) activeCalls.delete(meUser);
      if (activeCalls.get(to) === meUser) activeCalls.delete(to);
      emitToUser(to, "call:end", { from: meUser, reason: "disconnected" });
    }
  });

  socket.on("disconnect", () => {
    const set = userSockets.get(meUser);
    if (set) {
      set.delete(socket.id);
      if (set.size === 0) userSockets.delete(meUser);
    }
    const peer = activeCalls.get(meUser);
    if (peer) {
      activeCalls.delete(meUser);
      if (activeCalls.get(peer) === meUser) activeCalls.delete(peer);
      emitToUser(peer, "call:end", { from: meUser, reason: "disconnected" });
    }
    broadcastPresence();
  });
});

loadDb().then(() => {
  server.listen(PORT, "0.0.0.0", () => {
    console.log(`Nexus server listening on http://0.0.0.0:${PORT}`);
  });
});
