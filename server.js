"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const http = require("http");
const express = require("express");
const cors = require("cors");
const multer = require("multer");
const { Server } = require("socket.io");

const PORT = Number(process.env.PORT || 3000);
const SECRET = process.env.NEXUS_SECRET || crypto.randomBytes(32).toString("hex");
const MAX_UPLOAD_BYTES = Number(process.env.MAX_UPLOAD_BYTES || 5 * 1024 * 1024);
const CORS_ORIGIN = process.env.CORS_ORIGIN || "*";

const DATA_DIR = path.join(__dirname, "data");
const UPLOADS_DIR = path.join(DATA_DIR, "uploads");
const DB_FILE = path.join(DATA_DIR, "db.json");

fs.mkdirSync(UPLOADS_DIR, { recursive: true });

function loadDb() {
  if (!fs.existsSync(DB_FILE)) {
    return { users: {}, messages: [] };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    return {
      users: raw && typeof raw.users === "object" ? raw.users : {},
      messages: Array.isArray(raw && raw.messages) ? raw.messages : []
    };
  } catch {
    return { users: {}, messages: [] };
  }
}

let db = loadDb();
let writeQueue = Promise.resolve();
function saveDb() {
  const snapshot = JSON.stringify(db, null, 2);
  writeQueue = writeQueue
    .then(async () => {
      const tmp = `${DB_FILE}.tmp`;
      await fs.promises.writeFile(tmp, snapshot, "utf8");
      await fs.promises.rename(tmp, DB_FILE);
    })
    .catch(() => {});
  return writeQueue;
}

/* ---------------- Crypto & Auth ---------------- */
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, keyHex] = stored.split(":");
  const keyBuf = Buffer.from(keyHex, "hex");
  const derived = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derived.length) return false;
  return crypto.timingSafeEqual(keyBuf, derived);
}

function signToken(username) {
  const payload = Buffer.from(
    JSON.stringify({
      u: username,
      iat: Date.now(),
      exp: Date.now() + 1000 * 60 * 60 * 24 * 7
    })
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string" || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SECRET).update(payload).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.u || !data.exp || Date.now() > data.exp) return null;
    return data.u;
  } catch {
    return null;
  }
}

/* ---------------- Rate Limiter ---------------- */
const rateBuckets = new Map();
function rateLimit(keyPrefix, maxRequests, windowMs) {
  return (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || "unknown";
    const key = `${keyPrefix}:${ip}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key) || { count: 0, resetAt: now + windowMs };
    if (now > bucket.resetAt) {
      bucket.count = 0;
      bucket.resetAt = now + windowMs;
    }
    bucket.count += 1;
    rateBuckets.set(key, bucket);
    if (bucket.count > maxRequests) {
      return res.status(429).json({ error: "Too many requests. Please wait and retry." });
    }
    next();
  };
}

/* ---------------- Helpers ---------------- */
function normalizeUsername(u) {
  return String(u || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_.-]/g, "")
    .slice(0, 24);
}

function isBlocked(a, b) {
  const ua = db.users[a];
  const ub = db.users[b];
  if (!ua || !ub) return false;
  return (ua.blocked || []).includes(b) || (ub.blocked || []).includes(a);
}

function euclideanDistance(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== 128 || b.length !== 128) return Infinity;
  let sum = 0;
  for (let i = 0; i < 128; i++) {
    const d = Number(a[i]) - Number(b[i]);
    if (!Number.isFinite(d)) return Infinity;
    sum += d * d;
  }
  return Math.sqrt(sum);
}

function hasImageMagicBytes(filePath) {
  const fd = fs.openSync(filePath, "r");
  const buf = Buffer.alloc(12);
  fs.readSync(fd, buf, 0, 12, 0);
  fs.closeSync(fd);
  const isPng = buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
  const isJpeg = buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isGif = buf.slice(0, 6).toString("ascii") === "GIF87a" || buf.slice(0, 6).toString("ascii") === "GIF89a";
  const isWebp = buf.slice(0, 4).toString("ascii") === "RIFF" && buf.slice(8, 12).toString("ascii") === "WEBP";
  return isPng || isJpeg || isGif || isWebp;
}

/* ---------------- Express Setup ---------------- */
const app = express();
app.disable("x-powered-by");

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "geolocation=()");
  next();
});

const allowedOrigins =
  CORS_ORIGIN === "*"
    ? true
    : CORS_ORIGIN.split(",")
        .map((s) => s.trim())
        .filter(Boolean);

app.use(cors({ origin: allowedOrigins, credentials: false }));
app.use(express.json({ limit: "256kb" }));

app.use(
  "/uploads",
  express.static(UPLOADS_DIR, {
    maxAge: "7d",
    setHeaders: (res) => {
      res.setHeader("X-Content-Type-Options", "nosniff");
    }
  })
);

const publicHtmlPath = fs.existsSync(path.join(__dirname, "public", "index.html"))
  ? path.join(__dirname, "public")
  : __dirname;
app.use(express.static(publicHtmlPath, { index: "index.html" }));

function requireAuth(req, res, next) {
  const auth = req.headers.authorization || "";
  const match = auth.match(/^Bearer\s+(.+)$/i);
  if (!match) return res.status(401).json({ error: "Unauthorized" });
  const username = verifyToken(match[1].trim());
  if (!username || !db.users[username]) return res.status(401).json({ error: "Invalid or expired session" });
  req.username = username;
  next();
}

/* ---------------- Routes ---------------- */
app.get("/api/health", (req, res) => {
  res.json({ ok: true, service: "nexus-chat", time: Date.now() });
});

app.get("/api/rtc-config", requireAuth, (req, res) => {
  const iceServers = [{ urls: "stun:stun.l.google.com:19302" }];
  if (process.env.TURN_URL && process.env.TURN_USERNAME && process.env.TURN_CREDENTIAL) {
    iceServers.push({
      urls: process.env.TURN_URL,
      username: process.env.TURN_USERNAME,
      credential: process.env.TURN_CREDENTIAL
    });
  }
  res.json({ iceServers });
});

app.post("/api/auth/signup", rateLimit("signup", 12, 60_000), async (req, res) => {
  const username = normalizeUsername(req.body && req.body.username);
  const email = String((req.body && req.body.email) || "")
    .trim()
    .toLowerCase()
    .slice(0, 120);
  const password = String((req.body && req.body.password) || "");
  const display =
    String((req.body && req.body.display) || "")
      .trim()
      .slice(0, 40) || username;

  if (username.length < 2) return res.status(400).json({ error: "Username must be at least 2 characters." });
  if (!email || !email.includes("@")) return res.status(400).json({ error: "Valid email is required." });
  if (password.length < 4) return res.status(400).json({ error: "Password must be at least 4 characters." });
  if (db.users[username]) return res.status(409).json({ error: "Username is already taken." });
  if (Object.values(db.users).some((u) => u.email === email)) {
    return res.status(409).json({ error: "Email is already registered." });
  }

  db.users[username] = {
    username,
    email,
    display,
    avatar: display.slice(0, 2).toUpperCase(),
    passwordHash: hashPassword(password),
    faceDescriptor: null,
    contacts: [],
    blocked: [],
    clearedPeers: {},
    privacy: { hideOnline: false, blockStrangerCalls: false },
    createdAt: Date.now()
  };
  await saveDb();

  const token = signToken(username);
  res.status(201).json({ token, username, display });
});

app.post("/api/auth/signin", rateLimit("signin", 25, 60_000), (req, res) => {
  const identifier = String((req.body && req.body.identifier) || "")
    .trim()
    .toLowerCase();
  const password = String((req.body && req.body.password) || "");
  if (!identifier || !password) return res.status(400).json({ error: "Credentials required." });

  const user = Object.values(db.users).find(
    (u) => u.username === normalizeUsername(identifier) || u.email === identifier
  );
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: "Invalid username/email or password." });
  }

  const token = signToken(user.username);
  res.json({ token, username: user.username, display: user.display });
});

app.post("/api/auth/enroll-face", requireAuth, async (req, res) => {
  const desc = req.body && req.body.descriptor;
  if (!Array.isArray(desc) || desc.length !== 128 || !desc.every((n) => typeof n === "number" && Number.isFinite(n))) {
    return res.status(400).json({ error: "Invalid 128-dimension face descriptor." });
  }
  db.users[req.username].faceDescriptor = desc;
  await saveDb();
  res.json({ ok: true });
});

app.post("/api/auth/face-signin", rateLimit("face", 20, 60_000), (req, res) => {
  const desc = req.body && req.body.descriptor;
  if (!Array.isArray(desc) || desc.length !== 128) {
    return res.status(400).json({ error: "Invalid face descriptor." });
  }
  let bestUser = null;
  let bestDist = 0.55;
  for (const u of Object.values(db.users)) {
    if (!u.faceDescriptor) continue;
    const dist = euclideanDistance(desc, u.faceDescriptor);
    if (dist < bestDist) {
      bestDist = dist;
      bestUser = u;
    }
  }
  if (!bestUser) return res.status(401).json({ error: "No matching Face ID found." });
  const token = signToken(bestUser.username);
  res.json({ token, username: bestUser.username, display: bestUser.display });
});

const onlineSockets = new Map(); // username -> Set(socketId)

function isUserOnline(username) {
  const u = db.users[username];
  if (u && u.privacy && u.privacy.hideOnline) return false;
  const set = onlineSockets.get(username);
  return !!(set && set.size > 0);
}

app.get("/api/me", requireAuth, (req, res) => {
  const u = db.users[req.username];
  res.json({
    username: u.username,
    display: u.display,
    avatar: u.avatar,
    hasFace: Array.isArray(u.faceDescriptor) && u.faceDescriptor.length === 128,
    privacy: u.privacy || { hideOnline: false, blockStrangerCalls: false }
  });
});

app.post("/api/privacy", requireAuth, async (req, res) => {
  const u = db.users[req.username];
  u.privacy = {
    hideOnline: Boolean(req.body && req.body.hideOnline),
    blockStrangerCalls: Boolean(req.body && req.body.blockStrangerCalls)
  };
  await saveDb();
  io.emit("presence");
  res.json({ ok: true, privacy: u.privacy });
});

app.get("/api/export", requireAuth, (req, res) => {
  const u = db.users[req.username];
  const userMsgs = db.messages.filter((m) => m.from === req.username || m.to === req.username);
  res.json({
    exportedAt: new Date().toISOString(),
    profile: { username: u.username, display: u.display, email: u.email, createdAt: u.createdAt },
    contacts: u.contacts || [],
    blocked: u.blocked || [],
    messages: userMsgs
  });
});

function buildUserList(viewer, includeAll) {
  const meUser = db.users[viewer];
  const myContacts = new Set(meUser.contacts || []);
  const myBlocked = new Set(meUser.blocked || []);

  return Object.values(db.users)
    .filter((u) => u.username !== viewer)
    .filter((u) => {
      if ((u.blocked || []).includes(viewer)) return false;
      if (includeAll) return true;
      return myContacts.has(u.username) || isUserOnline(u.username);
    })
    .filter((u) => includeAll || !myBlocked.has(u.username))
    .map((u) => ({
      username: u.username,
      display: u.display,
      avatar: u.avatar,
      online: isUserOnline(u.username),
      isContact: myContacts.has(u.username),
      blockedByMe: myBlocked.has(u.username)
    }));
}

app.get("/api/users", requireAuth, (req, res) => res.json(buildUserList(req.username, false)));
app.get("/api/users/all", requireAuth, (req, res) => res.json(buildUserList(req.username, true)));

app.post("/api/contacts/add", requireAuth, async (req, res) => {
  const target = normalizeUsername(req.body && req.body.username);
  if (!db.users[target] || target === req.username) return res.status(404).json({ error: "User not found." });
  const u = db.users[req.username];
  u.contacts = Array.from(new Set([...(u.contacts || []), target]));
  u.blocked = (u.blocked || []).filter((x) => x !== target);
  await saveDb();
  res.json({ ok: true });
});

app.post("/api/contacts/remove", requireAuth, async (req, res) => {
  const target = normalizeUsername(req.body && req.body.username);
  const u = db.users[req.username];
  u.contacts = (u.contacts || []).filter((x) => x !== target);
  await saveDb();
  res.json({ ok: true });
});

app.post("/api/contacts/block", requireAuth, async (req, res) => {
  const target = normalizeUsername(req.body && req.body.username);
  if (!db.users[target] || target === req.username) return res.status(404).json({ error: "User not found." });
  const u = db.users[req.username];
  u.blocked = Array.from(new Set([...(u.blocked || []), target]));
  u.contacts = (u.contacts || []).filter((x) => x !== target);
  await saveDb();
  res.json({ ok: true });
});

app.post("/api/contacts/unblock", requireAuth, async (req, res) => {
  const target = normalizeUsername(req.body && req.body.username);
  const u = db.users[req.username];
  u.blocked = (u.blocked || []).filter((x) => x !== target);
  await saveDb();
  res.json({ ok: true });
});

app.get("/api/messages/:peer", requireAuth, (req, res) => {
  const peer = normalizeUsername(req.params.peer);
  if (isBlocked(req.username, peer)) return res.status(403).json({ error: "Conversation blocked." });
  const clearedAt = (db.users[req.username].clearedPeers || {})[peer] || 0;
  const list = db.messages.filter(
    (m) =>
      m.ts > clearedAt &&
      ((m.from === req.username && m.to === peer) || (m.from === peer && m.to === req.username))
  );
  res.json(list.slice(-300));
});

app.post("/api/messages/:peer/clear", requireAuth, async (req, res) => {
  const peer = normalizeUsername(req.params.peer);
  const u = db.users[req.username];
  u.clearedPeers = u.clearedPeers || {};
  u.clearedPeers[peer] = Date.now();
  await saveDb();
  res.json({ ok: true });
});

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, UPLOADS_DIR),
    filename: (req, file, cb) => {
      const ext = path.extname(file.originalname || "").toLowerCase();
      const safeExt = [".png", ".jpg", ".jpeg", ".gif", ".webp"].includes(ext) ? ext : ".jpg";
      cb(null, `${Date.now()}_${crypto.randomBytes(6).toString("hex")}${safeExt}`);
    }
  }),
  limits: { fileSize: MAX_UPLOAD_BYTES },
  fileFilter: (req, file, cb) => {
    if (/^image\/(png|jpeg|jpg|gif|webp)$/i.test(file.mimetype)) return cb(null, true);
    cb(new Error("Only PNG, JPEG, GIF, and WEBP images are allowed."));
  }
});

app.post("/api/upload", requireAuth, rateLimit("upload", 30, 60_000), (req, res) => {
  upload.single("image")(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message || "Upload failed." });
    if (!req.file) return res.status(400).json({ error: "No image uploaded." });
    if (!hasImageMagicBytes(req.file.path)) {
      fs.unlinkSync(req.file.path);
      return res.status(400).json({ error: "Invalid image file signature." });
    }
    res.json({ url: `/uploads/${req.file.filename}` });
  });
});

app.delete("/api/account", requireAuth, async (req, res) => {
  const password = String((req.body && req.body.password) || "");
  const u = db.users[req.username];
  if (!verifyPassword(password, u.passwordHash)) {
    return res.status(401).json({ error: "Password confirmation failed." });
  }
  const target = req.username;
  delete db.users[target];
  for (const other of Object.values(db.users)) {
    other.contacts = (other.contacts || []).filter((x) => x !== target);
    other.blocked = (other.blocked || []).filter((x) => x !== target);
    if (other.clearedPeers) delete other.clearedPeers[target];
  }
  db.messages = db.messages.filter((m) => m.from !== target && m.to !== target);
  await saveDb();

  const set = onlineSockets.get(target);
  if (set) {
    for (const sid of set) {
      const sock = io.sockets.sockets.get(sid);
      if (sock) sock.disconnect(true);
    }
  }
  io.emit("presence");
  res.json({ ok: true });
});

/* ---------------- HTTP + Socket.IO ---------------- */
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: allowedOrigins, methods: ["GET", "POST"] },
  maxHttpBufferSize: 1e6
});

io.use((socket, next) => {
  const tok = socket.handshake.auth && socket.handshake.auth.token;
  const username = verifyToken(tok);
  if (!username || !db.users[username]) return next(new Error("Unauthorized"));
  socket.username = username;
  next();
});

function emitToUser(username, event, payload) {
  const set = onlineSockets.get(username);
  if (!set) return false;
  for (const sid of set) io.to(sid).emit(event, payload);
  return set.size > 0;
}

io.on("connection", (socket) => {
  const meUser = socket.username;
  if (!onlineSockets.has(meUser)) onlineSockets.set(meUser, new Set());
  onlineSockets.get(meUser).add(socket.id);
  io.emit("presence");

  socket.on("message:send", async (data) => {
    if (!data || typeof data !== "object") return;
    const to = normalizeUsername(data.to);
    if (!to || !db.users[to] || isBlocked(meUser, to)) {
      return socket.emit("error", "Cannot send message to this user.");
    }
    const type = data.type === "image" ? "image" : "text";
    const text = String(data.text || "").trim().slice(0, 4000);
    const imageUrl = type === "image" ? String(data.imageUrl || "").trim().slice(0, 300) : "";
    if (type === "text" && !text) return;
    if (type === "image" && !/^\/uploads\/[a-zA-Z0-9_.-]+$/.test(imageUrl)) {
      return socket.emit("error", "Invalid image reference.");
    }

    const msg = {
      id: crypto.randomUUID(),
      from: meUser,
      to,
      type,
      text,
      imageUrl,
      ts: Date.now()
    };
    db.messages.push(msg);
    if (db.messages.length > 50000) db.messages = db.messages.slice(-50000);
    await saveDb();

    socket.emit("message:sent", msg);
    emitToUser(to, "message:new", msg);
  });

  socket.on("typing", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to || isBlocked(meUser, to)) return;
    emitToUser(to, "typing", { from: meUser, typing: Boolean(data && data.typing) });
  });

  socket.on("call:offer", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to || !db.users[to] || isBlocked(meUser, to)) {
      return socket.emit("call:end", { from: to, reason: "offline" });
    }
    const targetUser = db.users[to];
    const isContact = (targetUser.contacts || []).includes(meUser);
    if (targetUser.privacy && targetUser.privacy.blockStrangerCalls && !isContact) {
      return socket.emit("call:end", { from: to, reason: "busy" });
    }
    const delivered = emitToUser(to, "call:offer", {
      from: meUser,
      offer: data.offer,
      withVideo: Boolean(data.withVideo)
    });
    if (!delivered) socket.emit("call:end", { from: to, reason: "offline" });
  });

  socket.on("call:answer", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to || isBlocked(meUser, to)) return;
    emitToUser(to, "call:answer", { from: meUser, answer: data.answer });
  });

  socket.on("call:ice", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to || isBlocked(meUser, to)) return;
    emitToUser(to, "call:ice", { from: meUser, candidate: data.candidate });
  });

  socket.on("call:decline", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to) return;
    emitToUser(to, "call:end", { from: meUser, reason: "busy" });
  });

  socket.on("call:end", (data) => {
    const to = normalizeUsername(data && data.to);
    if (!to) return;
    emitToUser(to, "call:end", { from: meUser, reason: "ended" });
  });

  socket.on("disconnect", () => {
    const set = onlineSockets.get(meUser);
    if (set) {
      set.delete(socket.id);
      if (set.size === 0) onlineSockets.delete(meUser);
    }
    emitToUser(meUser, "call:end", { from: meUser, reason: "disconnected" });
    io.emit("presence");
  });
});

server.listen(PORT, () => {
  console.log(`Nexus server listening on http://localhost:${PORT}`);
});

