const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

const JWT_SECRET = 'new-year-secret-999';
const UPLOADS = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(UPLOADS)) fs.mkdirSync(UPLOADS, { recursive: true });

const uid = () => crypto.randomBytes(8).toString('hex');
app.use(express.json({ limit: '25mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ========== БАЗА ==========
const DB_FILE = path.join(__dirname, 'database.json');
let db = { users: [], chats: [], messages: [], chat_members: [], reactions: [], pins: [], mentions: [] };
if (fs.existsSync(DB_FILE)) { try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch (e) {} }
function saveDB() { fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2)); }

// ========== ХЕЛПЕРЫ ==========
const publicUser = u => u ? { id: u.id, username: u.username, name: u.name, avatar: u.avatar, bio: u.bio, createdAt: u.created_at } : null;
const getUser = id => db.users.find(u => u.id === id);
const getUserByUsername = username => db.users.find(u => u.username.toLowerCase() === username.toLowerCase());
const getChat = id => db.chats.find(c => c.id === id);
const isMember = (chatId, userId) => !!db.chat_members.find(m => m.chat_id === chatId && m.user_id === userId);
const isAdmin = (chatId, userId) => !!db.chat_members.find(m => m.chat_id === chatId && m.user_id === userId && m.is_admin === 1);

function chatInfo(chat, userId) {
  if (!chat) return null;
  const members = db.chat_members.filter(m => m.chat_id === chat.id).map(m => ({ ...publicUser(getUser(m.user_id)), is_admin: m.is_admin }));
  const admins = members.filter(m => m.is_admin).map(m => m.id);
  const myRow = db.chat_members.find(m => m.chat_id === chat.id && m.user_id === userId);
  const unread = db.messages.filter(m => m.chat_id === chat.id && !m.deleted && m.sender_id !== userId && m.created_at > (myRow ? myRow.last_read_at : 0)).length;
  return { id: chat.id, type: chat.type, name: chat.name, avatar: chat.avatar, description: chat.description || '', ownerId: chat.owner_id, createdAt: chat.created_at, members, admins, isAdmin: admins.includes(userId), isOwner: chat.owner_id === userId, unread };
}

function fullMsg(m) {
  if (!m) return null;
  const reactions = db.reactions.filter(r => r.message_id === m.id);
  const reactionMap = {};
  reactions.forEach(r => { reactionMap[r.emoji] = reactionMap[r.emoji] || []; reactionMap[r.emoji].push(r.user_id); });
  let replyTo = null;
  if (m.reply_to) { const rm = db.messages.find(x => x.id === m.reply_to); if (rm && !rm.deleted) replyTo = { id: rm.id, senderId: rm.sender_id, text: rm.text ? rm.text.slice(0, 120) : '[...]', type: rm.type }; }
  return { id: m.id, chatId: m.chat_id, senderId: m.sender_id, text: m.text || '', type: m.type || 'text', file: m.file_url ? { url: m.file_url, name: m.file_name } : null, replyTo, reactions: reactionMap, edited: !!m.edited, createdAt: m.created_at };
}

function parseMentions(text, chatId) {
  const found = new Set(); const re = /@([a-zA-Z0-9_]{3,20})/g; let m;
  while ((m = re.exec(text || ''))) { const u = getUserByUsername(m[1]); if (u && isMember(chatId, u.id)) found.add(u.id); }
  return [...found];
}
function chatDisplayTitle(chatId, forUserId) {
  const c = getChat(chatId); if (!c) return '—';
  if (c.type === 'dm') { const other = db.chat_members.find(m => m.chat_id === chatId && m.user_id !== forUserId); if (other) { const u = getUser(other.user_id); return u ? u.name : 'Личный чат'; } return 'Личный чат'; }
  return c.name || 'Без названия';
}

// ========== AUTH ==========
const auth = (req, res, next) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Нет токена' });
  try { const payload = jwt.verify(token, JWT_SECRET); const user = getUser(payload.id); if (!user) return res.status(401).json({ error: 'Нет юзера' }); req.user = user; next(); } catch (e) { res.status(401).json({ error: 'Ошибка токена' }); }
};

app.post('/api/register', async (req, res) => {
  const { username, password, name } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Заполни поля' });
  if (getUserByUsername(username)) return res.status(400).json({ error: 'Юзернейм занят' });
  const hash = await bcrypt.hash(password, 10);
  const id = uid();
  const user = { id, username, name: name || username, password: hash, bio: '', avatar: null, created_at: Date.now() };
  db.users.push(user); saveDB();
  res.json({ token: jwt.sign({ id }, JWT_SECRET), user: publicUser(user) });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = getUserByUsername(username || '');
  if (!user || !(await bcrypt.compare(password, user.password))) return res.status(400).json({ error: 'Неверный логин или пароль' });
  res.json({ token: jwt.sign({ id: user.id }, JWT_SECRET), user: publicUser(user) });
});

app.get('/api/me', auth, (req, res) => res.json({ user: publicUser(req.user) }));
app.put('/api/me', auth, (req, res) => {
  const { name, bio, avatar } = req.body;
  if (name) req.user.name = name.slice(0, 60);
  if (bio !== undefined) req.user.bio = bio.slice(0, 200);
  if (avatar !== undefined) req.user.avatar = avatar;
  saveDB(); res.json({ user: publicUser(req.user) });
});

app.get('/api/search', auth, (req, res) => {
  const q = (req.query.q || '').toLowerCase().trim();
  res.json({ users: db.users.filter(u => u.id !== req.user.id && (u.username.toLowerCase().includes(q) || u.name.toLowerCase().includes(q))).slice(0, 30).map(publicUser) });
});

app.get('/api/chats', auth, (req, res) => {
  const chats = db.chat_members.filter(m => m.user_id === req.user.id).map(m => getChat(m.chat_id)).filter(Boolean).map(c => {
    const info = chatInfo(c, req.user.id);
    const last = db.messages.filter(m => m.chat_id === c.id && !m.deleted).sort((a,b) => b.created_at - a.created_at)[0];
    info.lastMessage = last ? { id: last.id, text: last.text, senderId: last.sender_id, createdAt: last.created_at, type: last.type } : null;
    return info;
  }).sort((a, b) => (b.lastMessage?.createdAt || 0) - (a.lastMessage?.createdAt || 0));
  res.json({ chats });
});

app.post('/api/dm/:userId', auth, (req, res) => {
  const other = getUser(req.params.userId); if (!other) return res.status(404).json({ error: 'Нет юзера' });
  let chat = db.chats.find(c => c.type === 'dm' && db.chat_members.filter(m => m.chat_id === c.id).map(m => m.user_id).sort().join(',') === [req.user.id, other.id].sort().join(','));
  if (!chat) {
    const id = uid(); chat = { id, type: 'dm', owner_id: req.user.id, created_at: Date.now() };
    db.chats.push(chat);
    db.chat_members.push({ chat_id: id, user_id: req.user.id, is_admin: 1, joined_at: Date.now(), last_read_at: 0 });
    db.chat_members.push({ chat_id: id, user_id: other.id, is_admin: 1, joined_at: Date.now(), last_read_at: 0 });
    saveDB();
  }
  res.json({ chat: chatInfo(chat, req.user.id) });
});

app.post('/api/chats', auth, (req, res) => {
  const { type, name, description } = req.body;
  if (!name) return res.status(400).json({ error: 'Введи название' });
  const id = uid(); const chat = { id, type, name: name.slice(0, 60), description: (description || '').slice(0, 200), owner_id: req.user.id, avatar: null, created_at: Date.now() };
  db.chats.push(chat);
  db.chat_members.push({ chat_id: id, user_id: req.user.id, is_admin: 1, joined_at: Date.now(), last_read_at: 0 });
  saveDB(); res.json({ chat: chatInfo(chat, req.user.id) });
});

app.get('/api/chats/:id', auth, (req, res) => {
  const chat = getChat(req.params.id); if (!chat) return res.status(404).json({ error: 'Не найден' });
  if (!isMember(chat.id, req.user.id)) return res.status(403).json({ error: 'Нет доступа' });
  res.json({ chat: chatInfo(chat, req.user.id) });
});

app.get('/api/chats/:id/messages', auth, (req, res) => {
  if (!isMember(req.params.id, req.user.id)) return res.status(403).json({ error: 'Нет доступа' });
  res.json({ messages: db.messages.filter(m => m.chat_id === req.params.id && !m.deleted).sort((a,b) => a.created_at - b.created_at).slice(-200).map(fullMsg) });
});

app.post('/api/chats/:id/read', auth, (req, res) => {
  const m = db.chat_members.find(m => m.chat_id === req.params.id && m.user_id === req.user.id);
  if (m) { m.last_read_at = Date.now(); saveDB(); sendToUser(req.user.id, { type: 'unread_update', chatId: m.chat_id, unread: 0 }); }
  res.json({ ok: true });
});

app.put('/api/chats/:id', auth, (req, res) => {
  const chat = getChat(req.params.id); if (!chat || !isAdmin(chat.id, req.user.id)) return res.status(403).json({ error: 'Нет прав' });
  if (req.body.name !== undefined) chat.name = req.body.name.slice(0, 60);
  if (req.body.avatar !== undefined) chat.avatar = req.body.avatar;
  saveDB(); broadcastToChat(chat.id, { type: 'chat_update', chatId: chat.id }); res.json({ chat: chatInfo(chat, req.user.id) });
});

app.post('/api/chats/:id/members', auth, (req, res) => {
  const chat = getChat(req.params.id); if (!chat || !isAdmin(chat.id, req.user.id)) return res.status(403).json({ error: 'Нет прав' });
  if (!isMember(chat.id, req.body.userId)) { db.chat_members.push({ chat_id: chat.id, user_id: req.body.userId, is_admin: 0, joined_at: Date.now(), last_read_at: 0 }); saveDB(); broadcastToChat(chat.id, { type: 'chat_update', chatId: chat.id }); }
  res.json({ chat: chatInfo(chat, req.user.id) });
});

app.post('/api/chats/:id/admins', auth, (req, res) => {
  const chat = getChat(req.params.id); if (!chat || chat.owner_id !== req.user.id) return res.status(403).json({ error: 'Нет прав' });
  const m = db.chat_members.find(m => m.chat_id === chat.id && m.user_id === req.body.userId);
  if (m && m.user_id !== chat.owner_id) { m.is_admin = req.body.admin ? 1 : 0; saveDB(); broadcastToChat(chat.id, { type: 'chat_update', chatId: chat.id }); }
  res.json({ chat: chatInfo(chat, req.user.id) });
});

app.delete('/api/chats/:id/members/:userId', auth, (req, res) => {
  const chat = getChat(req.params.id); if (!chat || !isAdmin(chat.id, req.user.id) || req.params.userId === chat.owner_id) return res.status(403).json({ error: 'Нельзя' });
  db.chat_members = db.chat_members.filter(m => !(m.chat_id === chat.id && m.user_id === req.params.userId));
  saveDB(); broadcastToChat(chat.id, { type: 'chat_update', chatId: chat.id }); res.json({ ok: true });
});

app.post('/api/chats/:id/leave', auth, (req, res) => {
  const chat = getChat(req.params.id); if (!chat) return res.status(404).json({ error: 'Не найден' });
  db.chat_members = db.chat_members.filter(m => !(m.chat_id === chat.id && m.user_id === req.user.id));
  const rem = db.chat_members.filter(m => m.chat_id === chat.id);
  if (!rem.length) db.chats = db.chats.filter(c => c.id !== chat.id);
  else if (chat.owner_id === req.user.id) { chat.owner_id = rem[0].user_id; rem[0].is_admin = 1; }
  saveDB(); broadcastToChat(chat.id, { type: 'chat_update', chatId: chat.id }); res.json({ ok: true });
});

app.delete('/api/chats/:id', auth, (req, res) => {
  const chat = getChat(req.params.id); if (!chat || chat.owner_id !== req.user.id) return res.status(403).json({ error: 'Нет прав' });
  broadcastToChat(chat.id, { type: 'chat_deleted', chatId: chat.id });
  db.chats = db.chats.filter(c => c.id !== chat.id); saveDB(); res.json({ ok: true });
});

app.put('/api/messages/:id', auth, (req, res) => {
  const m = db.messages.find(x => x.id === req.params.id);
  if (!m || m.sender_id !== req.user.id || m.type !== 'text') return res.status(403).json({ error: 'Нет прав' });
  m.text = req.body.text.slice(0, 4000); m.edited = 1;
  db.mentions = db.mentions.filter(x => x.message_id !== m.id);
  parseMentions(m.text, m.chat_id).forEach(uid => { if (uid !== req.user.id) db.mentions.push({ message_id: m.id, user_id: uid, chat_id: m.chat_id, created_at: Date.now() }); });
  saveDB(); broadcastToChat(m.chat_id, { type: 'message_edited', message: fullMsg(m) }); res.json({ message: fullMsg(m) });
});

app.delete('/api/messages/:id', auth, (req, res) => {
  const m = db.messages.find(x => x.id === req.params.id);
  if (!m || (m.sender_id !== req.user.id && !isAdmin(m.chat_id, req.user.id))) return res.status(403).json({ error: 'Нет прав' });
  m.deleted = 1; m.text = ''; db.pins = db.pins.filter(p => p.message_id !== m.id); db.mentions = db.mentions.filter(x => x.message_id !== m.id);
  saveDB(); broadcastToChat(m.chat_id, { type: 'message_deleted', messageId: m.id, chatId: m.chat_id }); res.json({ ok: true });
});

app.post('/api/messages/:id/reactions', auth, (req, res) => {
  const m = db.messages.find(x => x.id === req.params.id); if (!m || m.deleted) return res.status(404).json({ error: 'Нет' });
  const emoji = String(req.body.emoji || '').slice(0, 8);
  const idx = db.reactions.findIndex(r => r.message_id === m.id && r.user_id === req.user.id && r.emoji === emoji);
  if (idx >= 0) db.reactions.splice(idx, 1);
  else { db.reactions = db.reactions.filter(r => !(r.message_id === m.id && r.user_id === req.user.id)); db.reactions.push({ message_id: m.id, user_id: req.user.id, emoji, created_at: Date.now() }); }
  saveDB(); broadcastToChat(m.chat_id, { type: 'message_reaction', message: fullMsg(m) }); res.json({ message: fullMsg(m) });
});

app.get('/api/chats/:id/pins', auth, (req, res) => {
  const ids = db.pins.filter(p => p.chat_id === req.params.id).map(p => p.message_id);
  res.json({ pins: db.messages.filter(m => ids.includes(m.id) && !m.deleted).sort((a,b) => b.created_at - a.created_at).map(fullMsg) });
});

app.post('/api/chats/:id/pins', auth, (req, res) => {
  if (!isAdmin(req.params.id, req.user.id)) return res.status(403).json({ error: 'Нет прав' });
  if (!db.pins.find(p => p.chat_id === req.params.id && p.message_id === req.body.messageId)) { db.pins.push({ chat_id: req.params.id, message_id: req.body.messageId, pinned_by: req.user.id, pinned_at: Date.now() }); saveDB(); }
  broadcastToChat(req.params.id, { type: 'pin_update', chatId: req.params.id }); res.json({ ok: true });
});

app.delete('/api/chats/:id/pins/:messageId', auth, (req, res) => {
  if (!isAdmin(req.params.id, req.user.id)) return res.status(403).json({ error: 'Нет прав' });
  db.pins = db.pins.filter(p => !(p.chat_id === req.params.id && p.message_id === req.params.messageId));
  saveDB(); broadcastToChat(req.params.id, { type: 'pin_update', chatId: req.params.id }); res.json({ ok: true });
});

const storage = multer.diskStorage({ destination: UPLOADS, filename: (req, file, cb) => cb(null, uid() + path.extname(file.originalname)) });
app.post('/api/upload', auth, multer({ storage, limits: { fileSize: 25 * 1024 * 1024 } }).single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Нет файла' });
  res.json({ url: '/uploads/' + req.file.filename, name: req.file.originalname });
});

// ========== WEBSOCKET ==========
const sockets = new Map();
function sendToUser(userId, obj) { const set = sockets.get(userId); if (set) set.forEach(ws => ws.readyState === 1 && ws.send(JSON.stringify(obj))); }
function broadcastToChat(chatId, obj) { db.chat_members.filter(m => m.chat_id === chatId).forEach(m => sendToUser(m.user_id, obj)); }

wss.on('connection', (ws, req) => {
  const token = new URL(req.url, 'http://x').searchParams.get('token');
  let userId; try { userId = jwt.verify(token, JWT_SECRET).id; } catch { return ws.close(); }
  if (!sockets.has(userId)) sockets.set(userId, new Set());
  sockets.get(userId).add(ws);
  ws.send(JSON.stringify({ type: 'connected' }));
  
  ws.on('message', raw => {
    let d; try { d = JSON.parse(raw); } catch { return; }
    if (d.type === 'send_message') {
      if (!isMember(d.chatId, userId)) return;
      const chat = getChat(d.chatId); if (chat.type === 'channel' && !isAdmin(chat.id, userId)) return;
      const id = uid(); const msg = { id, chat_id: d.chatId, sender_id: userId, text: d.text || '', type: d.msgType || 'text', file_url: d.file?.url, file_name: d.file?.name, reply_to: d.replyTo, created_at: Date.now() };
      db.messages.push(msg); saveDB();
      const f = fullMsg(msg);
      broadcastToChat(d.chatId, { type: 'new_message', message: f });
      parseMentions(msg.text, d.chatId).forEach(uid => { if (uid !== userId) sendToUser(uid, { type: 'mention_notify', chatId: d.chatId, message: f }); });
      if (msg.reply_to) { const orig = db.messages.find(x => x.id === msg.reply_to); if (orig && orig.sender_id !== userId) sendToUser(orig.sender_id, { type: 'reply_notify', chatId: d.chatId, message: f }); }
    }
    if (d.type === 'typing') {
      db.chat_members.filter(m => m.chat_id === d.chatId && m.user_id !== userId).forEach(m => sendToUser(m.user_id, { type: 'typing', chatId: d.chatId, userId, username: getUser(userId).username }));
    }
  });
  ws.on('close', () => { const s = sockets.get(userId); if (s) { s.delete(ws); if (!s.size) sockets.delete(userId); } });
});

server.listen(process.env.PORT || 3000, () => console.log('Server running'));