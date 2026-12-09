const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

const JWT_SECRET = 'new-year-secret-999';
const uid = () => crypto.randomBytes(8).toString('hex');
app.use(express.json({ limit: '25mb' }));

// ========== БАЗА В ПАМЯТИ ==========
let db = { users: [], chats: [], messages: [], chat_members: [], reactions: [], pins: [], mentions: [] };
function saveDB() { /* данные в памяти, файлы не нужны */ }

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
  return { id: chat.id, type: chat.type, name: chat.name, avatar: chat.avatar, description: chat.description || '', ownerId: chat.owner_id, createdAt: chat.created_at, members, admins, isAdmin: admins.includes(userId), isOwner: chat.owner_id === userId, unread: 0 };
}

function fullMsg(m) {
  if (!m) return null;
  let replyTo = null;
  if (m.reply_to) { const rm = db.messages.find(x => x.id === m.reply_to); if (rm && !rm.deleted) replyTo = { id: rm.id, senderId: rm.sender_id, text: rm.text ? rm.text.slice(0, 120) : '[...]', type: rm.type }; }
  return { id: m.id, chatId: m.chat_id, senderId: m.sender_id, text: m.text || '', type: m.type || 'text', replyTo, reactions: {}, edited: !!m.edited, createdAt: m.created_at };
}

// ========== API ==========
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

// ========== WEBSOCKET ==========
const sockets = new Map();
function sendToUser(userId, obj) { const set = sockets.get(userId); if (set) set.forEach(ws => ws.readyState === 1 && ws.send(JSON.stringify(obj))); }
function broadcastToChat(chatId, obj) { db.chat_members.filter(m => m.chat_id === chatId).forEach(m => sendToUser(m.user_id, obj)); }

wss.on('connection', (ws, req) => {
  const token = new URL(req.url, 'http://x').searchParams.get('token');
  let userId; try { userId = jwt.verify(token, JWT_SECRET).id; } catch { return ws.close(); }
  if (!sockets.has(userId)) sockets.set(userId, new Set());
  sockets.get(userId).add(ws);
  
  ws.on('message', raw => {
    let d; try { d = JSON.parse(raw); } catch { return; }
    if (d.type === 'send_message') {
      if (!isMember(d.chatId, userId)) return;
      const id = uid(); const msg = { id, chat_id: d.chatId, sender_id: userId, text: d.text || '', type: 'text', created_at: Date.now() };
      db.messages.push(msg); saveDB();
      broadcastToChat(d.chatId, { type: 'new_message', message: fullMsg(msg) });
    }
  });
  ws.on('close', () => { const s = sockets.get(userId); if (s) { s.delete(ws); if (!s.size) sockets.delete(userId); } });
});

// ========== HTML ВНУТРИ СЕРВЕРА ==========
app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Messenger ❄️</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Montserrat:wght@400;600;700&display=swap');
* { margin: 0; padding: 0; box-sizing: border-box; font-family: 'Montserrat', sans-serif; }
:root { --bg: #0b132b; --panel: rgba(30, 41, 59, 0.7); --border: rgba(255, 255, 255, 0.1); --primary: #38bdf8; --text: #f8fafc; --sub: #94a3b8; }
body { background: linear-gradient(135deg, #020617 0%, #0b132b 50%, #1e293b 100%); color: var(--text); height: 100vh; overflow: hidden; position: relative; }
.hidden { display: none !important; }
.snowflake { position: fixed; top: -10px; color: #fff; font-size: 1em; opacity: 0.7; animation: fall linear infinite; pointer-events: none; z-index: 0; text-shadow: 0 0 5px #fff; }
@keyframes fall { 0% { transform: translateY(-10vh) translateX(0) rotate(0deg); } 100% { transform: translateY(110vh) translateX(100px) rotate(360deg); } }
.auth-screen { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; z-index: 10; padding: 20px; }
.auth-box { width: 400px; max-width: 100%; padding: 40px; border-radius: 24px; background: var(--panel); backdrop-filter: blur(16px); border: 1px solid var(--border); box-shadow: 0 20px 50px rgba(0,0,0,0.5); text-align: center; }
.auth-logo { font-size: 32px; font-weight: 700; margin-bottom: 30px; background: linear-gradient(135deg, #fff, var(--primary)); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
.auth-tabs { display: flex; gap: 8px; margin-bottom: 24px; background: rgba(0,0,0,0.3); border-radius: 12px; padding: 4px; }
.auth-tab { flex: 1; padding: 12px; background: transparent; border: none; color: var(--sub); font-weight: 600; cursor: pointer; border-radius: 8px; transition: 0.3s; }
.auth-tab.active { background: var(--panel); color: var(--primary); box-shadow: 0 2px 10px rgba(0,0,0,0.2); }
.auth-form { display: flex; flex-direction: column; gap: 14px; }
input { width: 100%; padding: 14px 16px; background: rgba(0,0,0,0.2); border: 1px solid var(--border); border-radius: 12px; color: var(--text); font-size: 15px; outline: none; transition: 0.3s; }
input:focus { border-color: var(--primary); box-shadow: 0 0 10px rgba(56, 189, 248, 0.2); }
.btn-primary { padding: 14px; background: linear-gradient(135deg, var(--primary) 0%, #2563eb 100%); color: #fff; border: none; border-radius: 12px; font-size: 15px; font-weight: 600; cursor: pointer; transition: 0.3s; box-shadow: 0 4px 15px rgba(56, 189, 248, 0.4); }
.btn-primary:hover { transform: translateY(-2px); }
.error-msg { color: #ef4444; font-size: 13px; min-height: 18px; text-align: center; }
.app { display: flex; height: 100vh; position: relative; z-index: 10; }
.sidebar { width: 360px; border-right: 1px solid var(--border); display: flex; flex-direction: column; background: var(--panel); backdrop-filter: blur(16px); }
.sidebar-header { padding: 16px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; }
.my-profile { display: flex; align-items: center; gap: 12px; cursor: pointer; }
.avatar { width: 44px; height: 44px; border-radius: 50%; background: linear-gradient(135deg, var(--primary), #2563eb); display: flex; align-items: center; justify-content: center; color: #fff; font-weight: 700; font-size: 16px; flex-shrink: 0; }
.avatar.small { width: 40px; height: 40px; font-size: 14px; }
.icon-btn { width: 40px; height: 40px; border-radius: 12px; border: none; background: rgba(255,255,255,0.05); color: var(--text); font-size: 18px; cursor: pointer; display: flex; align-items: center; justify-content: center; }
.search-box { padding: 16px; }
.search-results { max-height: 300px; overflow-y: auto; background: var(--panel); border-bottom: 1px solid var(--border); position: absolute; width: 360px; z-index: 20; backdrop-filter: blur(20px); }
.search-result-item { display: flex; align-items: center; gap: 10px; padding: 12px 16px; cursor: pointer; border-bottom: 1px solid var(--border); }
.chat-list { flex: 1; overflow-y: auto; padding: 8px; }
.chat-item { display: flex; align-items: center; gap: 12px; padding: 12px; border-radius: 16px; cursor: pointer; margin-bottom: 4px; }
.chat-item:hover, .chat-item.active { background: rgba(255,255,255,0.08); }
.chat-meta { flex: 1; overflow: hidden; }
.chat-title-row { display: flex; justify-content: space-between; font-size: 15px; font-weight: 600; margin-bottom: 4px; }
.last-msg { font-size: 13px; color: var(--sub); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.chat-area { flex: 1; display: flex; flex-direction: column; background: rgba(0,0,0,0.1); }
.empty-chat { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; color: var(--sub); }
.chat-view { flex: 1; display: flex; flex-direction: column; }
.chat-header { padding: 16px; border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: 12px; background: var(--panel); backdrop-filter: blur(10px); }
.messages { flex: 1; overflow-y: auto; padding: 20px; display: flex; flex-direction: column; gap: 8px; }
.msg-row { display: flex; gap: 10px; align-items: flex-end; }
.msg-row.own { flex-direction: row-reverse; }
.msg-bubble { max-width: 65%; padding: 12px 16px; border-radius: 18px; background: rgba(255,255,255,0.1); font-size: 14px; line-height: 1.5; word-wrap: break-word; backdrop-filter: blur(5px); border: 1px solid rgba(255,255,255,0.05); }
.msg-row.own .msg-bubble { background: linear-gradient(135deg, #2563eb, #1d4ed8); color: #fff; border-bottom-right-radius: 4px; box-shadow: 0 4px 15px rgba(37, 99, 235, 0.3); }
.msg-row:not(.own) .msg-bubble { border-bottom-left-radius: 4px; }
.msg-sender { font-size: 12px; font-weight: 600; color: var(--primary); margin-bottom: 4px; }
.msg-meta { font-size: 10px; margin-top: 4px; opacity: 0.5; display: flex; justify-content: flex-end; }
.composer { padding: 16px; border-top: 1px solid var(--border); display: flex; gap: 12px; background: var(--panel); backdrop-filter: blur(10px); align-items: center; }
.composer input { flex: 1; padding: 14px 20px; border-radius: 24px; }
.send-btn { width: 48px; height: 48px; border-radius: 50%; border: none; background: var(--primary); color: #fff; font-size: 20px; cursor: pointer; display: flex; align-items: center; justify-content: center; box-shadow: 0 4px 15px rgba(56, 189, 248, 0.4); }
@media (max-width: 768px) {
  .sidebar { width: 100%; }
  .chat-area { display: none; }
  .app.chat-open .sidebar { display: none; }
  .app.chat-open .chat-area { display: flex; }
}
</style>
</head>
<body>
<div id="authScreen" class="auth-screen">
  <div class="auth-box">
    <h1 class="auth-logo">Messenger ❄️</h1>
    <div class="auth-tabs">
      <button id="tabLogin" class="auth-tab active">Вход</button>
      <button id="tabRegister" class="auth-tab">Регистрация</button>
    </div>
    <div id="loginForm" class="auth-form">
      <input id="loginUsername" type="text" placeholder="Юзернейм">
      <input id="loginPassword" type="password" placeholder="Пароль">
      <button id="loginBtn" class="btn-primary">Войти</button>
      <div id="loginError" class="error-msg"></div>
    </div>
    <div id="registerForm" class="auth-form hidden">
      <input id="regUsername" type="text" placeholder="Юзернейм (a-z, 0-9, _)">
      <input id="regName" type="text" placeholder="Имя">
      <input id="regPassword" type="password" placeholder="Пароль">
      <button id="registerBtn" class="btn-primary">Создать</button>
      <div id="regError" class="error-msg"></div>
    </div>
  </div>
</div>
<div id="app" class="app hidden">
  <aside class="sidebar">
    <div class="sidebar-header">
      <div class="my-profile" id="myProfileBtn">
        <div class="avatar small" id="myAvatar"></div>
        <div>
          <div id="myName" class="my-name"></div>
          <div id="myUsername" class="username-sub"></div>
        </div>
      </div>
      <div class="header-actions"><button class="icon-btn" id="settingsBtn">⚙</button></div>
    </div>
    <div class="search-box"><input id="searchInput" type="text" placeholder="Поиск..."></div>
    <div id="searchResults" class="search-results hidden"></div>
    <div id="chatList" class="chat-list"></div>
  </aside>
  <main class="chat-area">
    <div id="emptyChat" class="empty-chat"><div class="empty-icon">❄️</div><h2>Выберите чат</h2></div>
    <div id="chatView" class="chat-view hidden">
      <div class="chat-header">
        <button class="icon-btn" id="backBtn" style="display:none">←</button>
        <div class="avatar small" id="chatAvatar"></div>
        <div><div id="chatName" class="chat-title"></div><div id="chatSubtitle" class="chat-subtitle"></div></div>
      </div>
      <div id="messages" class="messages"></div>
      <div class="composer"><input id="messageInput" type="text" placeholder="Сообщение..."><button id="sendBtn" class="send-btn">➤</button></div>
    </div>
  </main>
</div>
<script>
setInterval(() => { const s = document.createElement('div'); s.classList.add('snowflake'); s.innerHTML = '❄'; s.style.left = Math.random() * 100 + 'vw'; s.style.animationDuration = (Math.random() * 3 + 2) + 's'; s.style.fontSize = (Math.random() * 10 + 10) + 'px'; document.body.appendChild(s); setTimeout(() => s.remove(), 5000); }, 200);
const $ = id => document.getElementById(id);
const state = { token: localStorage.getItem('token'), user: null, chats: [], currentChatId: null, currentChat: null, messages: [], ws: null };
async function api(path, opts = {}) { const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) }; if (state.token) headers['Authorization'] = 'Bearer ' + state.token; const res = await fetch('/api' + path, { ...opts, headers }); const data = await res.json().catch(() => ({})); if (!res.ok) throw new Error(data.error || 'Ошибка'); return data; }
const esc = s => String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const initials = n => (n || '?').trim().slice(0, 2).toUpperCase();
const fmtTime = ts => new Date(ts).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
$('tabLogin').onclick = () => { $('tabLogin').classList.add('active'); $('tabRegister').classList.remove('active'); $('loginForm').classList.remove('hidden'); $('registerForm').classList.add('hidden'); };
$('tabRegister').onclick = () => { $('tabRegister').classList.add('active'); $('tabLogin').classList.remove('active'); $('registerForm').classList.remove('hidden'); $('loginForm').classList.add('hidden'); };
$('loginBtn').onclick = async () => { try { const d = await api('/login', { method: 'POST', body: JSON.stringify({ username: $('loginUsername').value, password: $('loginPassword').value }) }); state.token = d.token; localStorage.setItem('token', d.token); state.user = d.user; enterApp(); } catch (e) { $('loginError').textContent = e.message; } };
$('registerBtn').onclick = async () => { try { const d = await api('/register', { method: 'POST', body: JSON.stringify({ username: $('regUsername').value, name: $('regName').value, password: $('regPassword').value }) }); state.token = d.token; localStorage.setItem('token', d.token); state.user = d.user; enterApp(); } catch (e) { $('regError').textContent = e.message; } };
async function enterApp() { $('authScreen').classList.add('hidden'); $('app').classList.remove('hidden'); $('myAvatar').textContent = initials(state.user.name); $('myName').textContent = state.user.name; $('myUsername').textContent = '@' + state.user.username; connectWS(); loadChats(); }
function connectWS() { state.ws = new WebSocket(\`\${location.protocol === 'https:' ? 'wss' : 'ws'}://\${location.host}?token=\${state.token}\`); state.ws.onmessage = e => { const d = JSON.parse(e.data); if (d.type === 'new_message') { if (d.message.chatId === state.currentChatId) { state.messages.push(d.message); appendMsg(d.message); scrollBottom(); } loadChats(); } }; state.ws.onclose = () => setTimeout(connectWS, 2000); }
async function loadChats() { try { const d = await api('/chats'); state.chats = d.chats; renderChats(); } catch {} }
function renderChats() { $('chatList').innerHTML = ''; state.chats.forEach(c => { const el = document.createElement('div'); el.className = 'chat-item' + (c.id === state.currentChatId ? ' active' : ''); el.onclick = () => openChat(c.id); el.innerHTML = \`<div class="avatar small">\${initials(c.name || 'Чат')}</div><div class="chat-meta"><div class="chat-title-row"><span>\${esc(c.name || 'Чат')}</span></div><div class="last-msg">\${esc(c.lastMessage?.text || 'Нет сообщений')}</div></div>\`; $('chatList').appendChild(el); }); }
async function openChat(id, silent = false) { try { const d = await api('/chats/' + id); state.currentChatId = id; state.currentChat = d.chat; if (!silent) { $('emptyChat').classList.add('hidden'); $('chatView').classList.remove('hidden'); const m = await api('/chats/' + id + '/messages'); state.messages = m.messages; } $('chatName').textContent = d.chat.name || 'Чат'; renderMsgs(); $('app').classList.add('chat-open'); } catch (e) { console.error(e); } }
function renderMsgs() { $('messages').innerHTML = ''; state.messages.forEach(appendMsg); scrollBottom(); }
function appendMsg(m) { const own = m.senderId === state.user.id; const row = document.createElement('div'); row.className = 'msg-row' + (own ? ' own' : ''); const bubble = document.createElement('div'); bubble.className = 'msg-bubble'; if (!own) bubble.innerHTML += \`<div class="msg-sender">\${esc(state.currentChat.members.find(x => x.id === m.senderId)?.name || 'User')}</div>\`; bubble.innerHTML += \`<div>\${esc(m.text)}</div><div class="msg-meta">\${fmtTime(m.createdAt)}</div>\`; row.appendChild(bubble); $('messages').appendChild(row); }
function scrollBottom() { $('messages').scrollTop = $('messages').scrollHeight; }
$('sendBtn').onclick = () => { const v = $('messageInput').value.trim(); if (!v) return; state.ws.send(JSON.stringify({ type: 'send_message', chatId: state.currentChatId, text: v })); $('messageInput').value = ''; };
$('backBtn').onclick = () => $('app').classList.remove('chat-open');
$('searchInput').oninput = async (e) => { const q = e.target.value.trim(); if (!q) return $('searchResults').classList.add('hidden'); const d = await api('/search?q=' + encodeURIComponent(q)); $('searchResults').innerHTML = d.users.map(u => \`<div class="search-result-item" onclick="startDm('\${u.id}')"><div class="avatar small">\${initials(u.name)}</div><div><b>\${esc(u.name)}</b><br><span style="color:var(--sub);font-size:12px">@\${u.username}</span></div></div>\`).join(''); $('searchResults').classList.remove('hidden'); };
async function startDm(id) { const d = await api('/dm/' + id, { method: 'POST' }); $('searchResults').classList.add('hidden'); $('searchInput').value = ''; loadChats(); openChat(d.chat.id); }
if (state.token) { api('/me').then(d => { state.user = d.user; enterApp(); }).catch(() => localStorage.clear()); }
</script>
</body>
</html>\`);
});

server.listen(process.env.PORT || 3000, () => console.log('Server running'));
