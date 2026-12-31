/* ============================================================
   Nexus Chat — Backend
============================================================ */
require('dotenv').config();

const express = require('express');
const http = require('http');
const os = require('os');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const { Server } = require('socket.io');

const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const MESSAGES_FILE = path.join(DATA_DIR, 'messages.json');

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

function loadJSON(f, fb){ try { return JSON.parse(fs.readFileSync(f,'utf8')); } catch { return fb; } }
function saveJSON(f, o){ fs.writeFileSync(f, JSON.stringify(o, null, 2)); }

let users    = loadJSON(USERS_FILE, {});
let messages = loadJSON(MESSAGES_FILE, {});

Object.values(users).forEach(u => {
  if (!Array.isArray(u.contacts)) u.contacts = [];
  if (!Array.isArray(u.blocked))  u.blocked  = [];
  if (!u.cleared || typeof u.cleared !== 'object') u.cleared = {};
  if (u.email == null) u.email = null;
});
let cleaned = false;
['nova','aria','marcus'].forEach(n => {
  if (users[n] && users[n].isBot){ delete users[n]; cleaned = true; }
});
if (cleaned) saveJSON(USERS_FILE, users);

const sessions      = new Map();
const onlineSockets = new Map();

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: '*', methods: ['GET', 'POST'], credentials: true }
});

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

app.use(express.json({ limit:'10mb' }));
app.use(express.urlencoded({ extended:true, limit:'10mb' }));
app.use(express.static(path.join(__dirname,'public')));
app.use('/uploads', express.static(UPLOAD_DIR));

const upload = multer({
  storage: multer.diskStorage({
    destination: UPLOAD_DIR,
    filename: (_q, f, cb) => {
      const ext = (path.extname(f.originalname) || '.jpg').toLowerCase();
      cb(null, crypto.randomUUID() + ext);
    }
  }),
  limits: { fileSize: 25 * 1024 * 1024 },
  fileFilter: (_q, f, cb) => f.mimetype.startsWith('image/') ? cb(null,true) : cb(new Error('Only images allowed'))
});

function auth(req, res, next){
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i,'');
  if (!token || !sessions.has(token)) return res.status(401).json({ error:'Unauthorized' });
  req.username = sessions.get(token);
  req.user = users[req.username];
  next();
}
function convKey(a,b){ return [a,b].sort().join('__'); }
function cosine(a,b){ let d=0; for (let i=0;i<a.length;i++) d+=a[i]*b[i]; return d; }
function isEmail(s){ return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s); }
function isBlockedBetween(a, b){
  return (users[a].blocked || []).includes(b) ||
         (users[b].blocked || []).includes(a);
}

/* ============================================================
   HEALTH CHECK
============================================================ */
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    name: 'Nexus',
    time: Date.now(),
    users: Object.keys(users).length
  });
});

/* ============================================================
   AUTH
============================================================ */
app.post('/api/auth/signup', async (req, res) => {
  try {
    const body = req.body || {};
    const displayInput = String(body.display || '').trim();
    const uname        = String(body.username || '').trim().toLowerCase();
    const email        = String(body.email || '').trim().toLowerCase();
    const password     = String(body.password || '');

    if (!uname || !email || !password)
      return res.status(400).json({ error:'Username, email and password are required' });

    if (!/^[a-z0-9_]{3,16}$/.test(uname))
      return res.status(400).json({ error:'Username must be 3–16 chars (a–z, 0–9, _)' });
    if (!isEmail(email))
      return res.status(400).json({ error:'Please enter a valid email address' });
    if (password.length < 4)
      return res.status(400).json({ error:'Password must be at least 4 characters' });

    if (users[uname])
      return res.status(409).json({ error:'Username already taken' });

    const emailLower = email.toLowerCase();
    const emailInUse = Object.values(users).some(u => u.email && u.email.toLowerCase() === emailLower);
    if (emailInUse)
      return res.status(409).json({ error:'Email already registered' });

    const hash = await bcrypt.hash(password, 10);
    users[uname] = {
      username: uname,
      display: displayInput.slice(0,40) || uname,
      email: emailLower,
      hash,
      face: null,
      contacts: [],
      blocked: [],
      cleared: {},
      created: Date.now()
    };
    saveJSON(USERS_FILE, users);

    const token = crypto.randomUUID();
    sessions.set(token, uname);
    res.json({ token, username: uname, display: users[uname].display });
  } catch (e){ console.error('signup', e); res.status(500).json({ error:'Server error' }); }
});

app.post('/api/auth/signin', async (req, res) => {
  try {
    const body = req.body || {};
    const rawId = String(body.identifier || body.username || '').trim();
    const password = String(body.password || '');
    if (!rawId || !password) return res.status(400).json({ error:'Missing credentials' });

    let user = null;
    if (rawId.includes('@')){
      const email = rawId.toLowerCase();
      user = Object.values(users).find(u => u.email && u.email.toLowerCase() === email) || null;
    } else {
      user = users[rawId.toLowerCase()] || null;
    }

    if (!user) return res.status(401).json({ error:'Invalid credentials' });
    const ok = await bcrypt.compare(password, user.hash || '');
    if (!ok) return res.status(401).json({ error:'Invalid credentials' });

    const token = crypto.randomUUID();
    sessions.set(token, user.username);
    res.json({ token, username: user.username, display: user.display });
  } catch (e){ console.error('signin', e); res.status(500).json({ error:'Server error' }); }
});

app.post('/api/auth/face-signin', (req, res) => {
  try {
    const { descriptor } = req.body || {};
    if (!Array.isArray(descriptor) || descriptor.length !== 2304)
      return res.status(400).json({ error:'Invalid face descriptor' });

    const candidates = [];
    for (const [uname, u] of Object.entries(users)){
      if (!u.face) continue;
      candidates.push({ username: uname, score: cosine(descriptor, u.face) });
    }
    if (!candidates.length)
      return res.status(401).json({ error:'No accounts have Face ID yet. Sign in with your password and add Face ID from the 🧿 button.' });

    candidates.sort((a,b) => b.score - a.score);
    const best = candidates[0], second = candidates[1];
    const THRESHOLD = 0.68, MARGIN = 0.05;

    if (best.score >= THRESHOLD && (!second || (best.score - second.score) >= MARGIN)){
      const token = crypto.randomUUID();
      sessions.set(token, best.username);
      return res.json({ token, username: best.username, display: users[best.username].display, confidence: best.score });
    }
    let msg;
    if (best.score < THRESHOLD)
      msg = `Face not recognised (${Math.round(Math.max(0,best.score)*100)}% — need ${Math.round(THRESHOLD*100)}%+). Try better lighting, or use your password.`;
    else
      msg = `Face is ambiguous. Sign in with your password and re-enroll Face ID in better lighting.`;
    res.status(401).json({ error: msg, bestScore: best.score });
  } catch (e){ console.error('face-signin', e); res.status(500).json({ error:'Server error' }); }
});

app.post('/api/auth/enroll-face', auth, (req, res) => {
  try {
    const { descriptor } = req.body || {};
    if (!Array.isArray(descriptor) || descriptor.length !== 2304)
      return res.status(400).json({ error:'Invalid face descriptor' });
    users[req.username].face = descriptor;
    saveJSON(USERS_FILE, users);
    res.json({ ok:true });
  } catch (e){ console.error('enroll-face', e); res.status(500).json({ error:'Server error' }); }
});

/* ============================================================
   USER / CONTACT ROUTES
============================================================ */
app.get('/api/users', auth, (req, res) => {
  const me = req.username;
  const myContacts = new Set(users[me].contacts || []);
  const myBlocked  = new Set(users[me].blocked  || []);

  const list = Object.values(users)
    .filter(u => u.username !== me && !u.isBot)
    .filter(u => !myBlocked.has(u.username) && !(u.blocked || []).includes(me))
    .filter(u => onlineSockets.has(u.username) || myContacts.has(u.username))
    .map(u => ({
      username: u.username,
      display: u.display,
      avatar: u.avatar || null,
      online: onlineSockets.has(u.username),
      hasFace: !!u.face,
      isContact: myContacts.has(u.username)
    }));

  list.sort((a, b) => {
    if (a.isContact !== b.isContact) return a.isContact ? -1 : 1;
    return a.display.localeCompare(b.display);
  });

  res.json(list);
});

app.get('/api/users/all', auth, (req, res) => {
  const me = req.username;
  const myContacts = new Set(users[me].contacts || []);
  const myBlocked  = new Set(users[me].blocked  || []);

  const list = Object.values(users)
    .filter(u => u.username !== me && !u.isBot)
    .filter(u => !(u.blocked || []).includes(me))
    .map(u => ({
      username: u.username,
      display: u.display,
      avatar: u.avatar || null,
      online: onlineSockets.has(u.username),
      hasFace: !!u.face,
      isContact: myContacts.has(u.username),
      blockedByMe: myBlocked.has(u.username)
    }));

  list.sort((a, b) => a.display.localeCompare(b.display));
  res.json(list);
});

app.post('/api/contacts/add', auth, (req, res) => {
  const { username } = req.body || {};
  const target = String(username || '').toLowerCase();
  if (!target || !users[target] || target === req.username)
    return res.status(400).json({ error:'Invalid user' });
  if (isBlockedBetween(req.username, target))
    return res.status(403).json({ error:'Cannot add — one of you has blocked the other' });

  if (!Array.isArray(users[req.username].contacts)) users[req.username].contacts = [];
  if (!users[req.username].contacts.includes(target)){
    users[req.username].contacts.push(target);
    saveJSON(USERS_FILE, users);
  }
  res.json({ ok:true });
});

app.post('/api/contacts/remove', auth, (req, res) => {
  const { username } = req.body || {};
  const target = String(username || '').toLowerCase();
  if (!Array.isArray(users[req.username].contacts)) users[req.username].contacts = [];
  users[req.username].contacts = users[req.username].contacts.filter(u => u !== target);
  saveJSON(USERS_FILE, users);
  res.json({ ok:true });
});

app.post('/api/contacts/block', auth, (req, res) => {
  const { username } = req.body || {};
  const target = String(username || '').toLowerCase();
  if (!target || !users[target] || target === req.username)
    return res.status(400).json({ error:'Invalid user' });

  if (!Array.isArray(users[req.username].blocked)) users[req.username].blocked = [];
  if (!users[req.username].blocked.includes(target)){
    users[req.username].blocked.push(target);
  }
  if (!Array.isArray(users[req.username].contacts)) users[req.username].contacts = [];
  users[req.username].contacts = users[req.username].contacts.filter(u => u !== target);

  saveJSON(USERS_FILE, users);
  res.json({ ok:true });
});

app.post('/api/contacts/unblock', auth, (req, res) => {
  const { username } = req.body || {};
  const target = String(username || '').toLowerCase();
  if (!Array.isArray(users[req.username].blocked)) users[req.username].blocked = [];
  users[req.username].blocked = users[req.username].blocked.filter(u => u !== target);
  saveJSON(USERS_FILE, users);
  res.json({ ok:true });
});

/* ============================================================
   MESSAGES / UPLOADS
============================================================ */
app.get('/api/me', auth, (req, res) => {
  res.json({
    username: req.user.username,
    display:  req.user.display,
    email:    req.user.email || null,
    avatar:   req.user.avatar || null,
    hasFace:  !!req.user.face
  });
});

app.get('/api/messages/:contact', auth, (req, res) => {
  const contact = String(req.params.contact).toLowerCase();
  const key = convKey(req.username, contact);
  const clearedAt = (users[req.username].cleared || {})[key] || 0;
  const all = messages[key] || [];
  res.json(all.filter(m => m.ts > clearedAt));
});

app.post('/api/messages/:contact/clear', auth, (req, res) => {
  const contact = String(req.params.contact).toLowerCase();
  const key = convKey(req.username, contact);
  if (!users[req.username].cleared) users[req.username].cleared = {};
  users[req.username].cleared[key] = Date.now();
  saveJSON(USERS_FILE, users);
  res.json({ ok:true });
});

app.post('/api/upload', auth, upload.single('image'), (req, res) => {
  if (!req.file) return res.status(400).json({ error:'No file uploaded' });
  res.json({ url: `/uploads/${req.file.filename}` });
});

/* ============================================================
   SOCKET.IO
============================================================ */
io.use((socket, next) => {
  const token = socket.handshake.auth && socket.handshake.auth.token;
  if (!token || !sessions.has(token)) return next(new Error('Unauthorized'));
  socket.username = sessions.get(token);
  next();
});

io.on('connection', socket => {
  const username = socket.username;
  onlineSockets.set(username, socket.id);
  io.emit('presence', { username, online:true });

  socket.on('message:send', payload => {
    try {
      const { to, text, type, imageUrl } = payload || {};
      const target = String(to || '').toLowerCase();
      if (!target || !users[target]) return socket.emit('error','Unknown recipient');

      if (isBlockedBetween(username, target)){
        return socket.emit('error', 'Message not sent — one of you has blocked the other');
      }

      const msg = {
        id: crypto.randomUUID(), from: username, to: target,
        type: type === 'image' ? 'image' : 'text',
        text: String(text || '').slice(0,4000),
        imageUrl: imageUrl || null, ts: Date.now()
      };
      const key = convKey(username, target);
      messages[key] = messages[key] || [];
      messages[key].push(msg);
      if (messages[key].length > 500) messages[key] = messages[key].slice(-500);
      saveJSON(MESSAGES_FILE, messages);

      socket.emit('message:sent', msg);
      const rid = onlineSockets.get(target);
      if (rid) io.to(rid).emit('message:new', msg);
    } catch (e){ console.error('message:send', e); }
  });

  socket.on('typing', ({ to, typing }) => {
    const target = String(to || '').toLowerCase();
    if (isBlockedBetween(username, target)) return;
    const id = onlineSockets.get(target);
    if (id) io.to(id).emit('typing', { from: username, typing: !!typing });
  });

  socket.on('call:offer', ({ to, offer, withVideo }) => {
    const target = String(to || '').toLowerCase();
    if (isBlockedBetween(username, target)) return;
    const id = onlineSockets.get(target);
    if (id) io.to(id).emit('call:offer', { from: username, offer, withVideo: !!withVideo });
  });
  socket.on('call:answer', ({ to, answer }) => {
    const id = onlineSockets.get(String(to || '').toLowerCase());
    if (id) io.to(id).emit('call:answer', { from: username, answer });
  });
  socket.on('call:ice', ({ to, candidate }) => {
    const id = onlineSockets.get(String(to || '').toLowerCase());
    if (id) io.to(id).emit('call:ice', { from: username, candidate });
  });
  socket.on('call:end', ({ to }) => {
    const id = onlineSockets.get(String(to || '').toLowerCase());
    if (id) io.to(id).emit('call:end', { from: username });
  });

  socket.on('disconnect', () => {
    if (onlineSockets.get(username) === socket.id){
      onlineSockets.delete(username);
      io.emit('presence', { username, online:false });
    }
  });
});

/* ============================================================
   START
============================================================ */
server.listen(PORT, '0.0.0.0', () => {
  console.log(`\n✅ Nexus server listening on:`);
  console.log(`   Local:   http://localhost:${PORT}`);
  const nets = os.networkInterfaces();
  for (const name of Object.keys(nets)){
    for (const net of nets[name] || []){
      if (net.family === 'IPv4' && !net.internal){
        console.log(`   Network: http://${net.address}:${PORT}`);
      }
    }
  }
  console.log(`\n🖥️  Admin password in Server Manager: admin123`);
});
