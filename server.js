const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const http = require('http');
const { WebSocketServer } = require('ws');

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 60 * 1024 * 1024 });
const PORT = Number(process.env.PORT || 10000);
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'admin@trongrid.local';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'change-me-now';
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(32).toString('hex');
const MAX_MEDIA_BYTES = 45 * 1024 * 1024;
const requestStore = new Map();
const conversationStore = new Map();
const sockets = new Set();
const requestRate = new Map();

app.use(cors({ origin: process.env.CORS_ORIGIN || '*', methods: ['GET', 'POST', 'OPTIONS'], allowedHeaders: ['Content-Type', 'Authorization'] }));
app.use(express.json({ limit: '60mb' }));
app.use('/api', (_req, res, next) => { res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate'); res.set('Pragma', 'no-cache'); next(); });
app.get('/health', (_req, res) => res.json({ ok: true, service: 'trongrid-realtime-chat', time: new Date().toISOString() }));

function id(prefix) { return `${prefix}_${crypto.randomBytes(9).toString('hex')}`; }
function shortAlias() { const letters='ABCDEFGHIJKLMNOPQRSTUVWXYZ'; let out=''; for(let i=0;i<4;i++) out+=letters[crypto.randomInt(letters.length)]; return out; }
function now() { return new Date().toISOString(); }
function sign(value) { return crypto.createHmac('sha256', TOKEN_SECRET).update(value).digest('hex'); }
function makeAdminToken() { const body = `admin.${Date.now()}`; return `${body}.${sign(body)}`; }
function isAdmin(req) {
  const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) return false;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'admin') return false;
  const body = `${parts[0]}.${parts[1]}`;
  const actual = Buffer.from(parts[2]);
  const expected = Buffer.from(sign(body));
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}
function safeText(value, max = 12000) { return String(value || '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim().slice(0, max); }
function broadcast(predicate, payload) {
  const encoded = JSON.stringify(payload);
  for (const client of sockets) if (predicate(client) && client.ws.readyState === 1) client.ws.send(encoded);
}
function adminOnly(req, res, next) { if (!isAdmin(req)) return res.status(401).json({ error: 'Admin authentication required' }); next(); }
function visitorOwns(req, record) {
  return record && safeText(req.body?.visitorId || req.query?.visitorId, 120) === record.visitorId;
}

app.post('/api/auth/admin/login', (req, res) => {
  const email = safeText(req.body?.email, 200).toLowerCase();
  const password = String(req.body?.password || '');
  if (email !== ADMIN_EMAIL.toLowerCase() || password !== ADMIN_PASSWORD) return res.status(401).json({ error: 'Invalid admin credentials' });
  res.json({ token: makeAdminToken(), email: ADMIN_EMAIL, role: 'admin' });
});

app.post('/api/requests', (req, res) => {
  const visitorId = safeText(req.body?.visitorId, 120);
  const name = safeText(req.body?.name, 80);
  const message = safeText(req.body?.message, 800);
  if (!visitorId || !name) return res.status(400).json({ error: 'Name and visitor session are required' });
  const last = requestRate.get(visitorId) || 0;
  if (Date.now() - last < 30000) return res.status(429).json({ error: 'Please wait before sending another request' });
  requestRate.set(visitorId, Date.now());
  const request = { id: id('req'), visitorId, name, message, alias: shortAlias(), status: 'pending', createdAt: now(), reviewedAt: null, conversationId: null };
  requestStore.set(request.id, request);
  broadcast(c => c.role === 'admin', { type: 'request:new', request });
  res.status(201).json({ request });
});

app.get('/api/requests/:requestId', (req, res) => {
  const request = requestStore.get(req.params.requestId);
  if (!request || request.visitorId !== safeText(req.query.visitorId, 120)) return res.status(404).json({ error: 'Request not found' });
  res.json({ request });
});

app.get('/api/admin/requests', adminOnly, (_req, res) => {
  res.json({ requests: [...requestStore.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt)) });
});

app.post('/api/admin/requests/:requestId/approve', adminOnly, (req, res) => {
  const request = requestStore.get(req.params.requestId);
  if (!request) return res.status(404).json({ error: 'Request not found' });
  if (request.status !== 'pending') return res.status(409).json({ error: 'Request already reviewed' });
  const conversation = { id: id('conv'), requestId: request.id, visitorId: request.visitorId, visitorName: request.name, status: 'open', createdAt: now(), lastMessageAt: null, messages: [] };
  request.status = 'approved'; request.reviewedAt = now(); request.conversationId = conversation.id;
  conversationStore.set(conversation.id, conversation);
  broadcast(c => c.visitorId === request.visitorId, { type: 'request:approved', request, conversation: { ...conversation, messages: undefined } });
  res.json({ request, conversation: { ...conversation, messages: undefined } });
});

app.post('/api/admin/requests/:requestId/reject', adminOnly, (req, res) => {
  const request = requestStore.get(req.params.requestId);
  if (!request) return res.status(404).json({ error: 'Request not found' });
  if (request.status !== 'pending') return res.status(409).json({ error: 'Request already reviewed' });
  request.status = 'rejected'; request.reviewedAt = now();
  broadcast(c => c.visitorId === request.visitorId, { type: 'request:rejected', request });
  res.json({ request });
});

app.get('/api/conversations/:conversationId/messages', (req, res) => {
  const conversation = conversationStore.get(req.params.conversationId);
  const admin = isAdmin(req);
  if (!conversation || (!admin && conversation.visitorId !== safeText(req.query.visitorId, 120))) return res.status(404).json({ error: 'Conversation not found' });
  res.json({ conversation: { ...conversation, messages: undefined }, messages: conversation.messages });
});

function addMessage(conversation, sender, text, imageData) {
  const message = { id: id('msg'), conversationId: conversation.id, sender, text: safeText(text, 12000), imageData: imageData || null, createdAt: now(), deliveredAt: now(), readAt: null };
  if (!message.text && !message.imageData) throw new Error('Message is empty');
  if (message.imageData) {
    if (!/^data:(image\/(png|jpe?g|webp|gif)|video\/(mp4|webm|ogg));base64,/i.test(message.imageData)) throw new Error('Only common image and video files are allowed');
    if (Buffer.byteLength(message.imageData, 'utf8') > MAX_MEDIA_BYTES * 1.4) throw new Error('Media is too large for this free runtime');
  }
  conversation.messages.push(message); conversation.lastMessageAt = message.createdAt;
  return message;
}

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const role = url.searchParams.get('role') === 'admin' ? 'admin' : 'visitor';
  const visitorId = safeText(url.searchParams.get('visitorId'), 120);
  const conversationId = safeText(url.searchParams.get('conversationId'), 120);
  const adminToken = url.searchParams.get('token') || '';
  const authenticatedAdmin = role === 'admin' && adminToken.split('.').length === 3 && (() => { const p = adminToken.split('.'); const body = `${p[0]}.${p[1]}`; return p[0] === 'admin' && p[2] === sign(body); })();
  if (role === 'admin' && !authenticatedAdmin) return ws.close(1008, 'Unauthorized');
  const client = { ws, role, visitorId, conversationId };
  sockets.add(client);
  ws.send(JSON.stringify({ type: 'connected', now: now() }));
  ws.on('message', raw => {
    let data; try { data = JSON.parse(raw.toString()); } catch { return; }
    if (data.type === 'typing') { broadcast(c => c !== client && ((client.role === 'admin' && c.conversationId === data.conversationId) || (client.role === 'visitor' && c.visitorId === client.visitorId)), { type: 'typing', conversationId: data.conversationId, active: Boolean(data.active), sender: client.role }); return; }
    if (data.type === 'read') {
      const conversation = conversationStore.get(safeText(data.conversationId, 120));
      if (!conversation || (client.role !== 'admin' && conversation.visitorId !== client.visitorId)) return;
      for (const m of conversation.messages) if (m.sender !== client.role && !m.readAt) m.readAt = now();
      broadcast(c => c.conversationId === conversation.id || c.visitorId === conversation.visitorId, { type: 'read', conversationId: conversation.id, at: now() }); return;
    }
    if (data.type === 'chat') {
      const conversation = conversationStore.get(safeText(data.conversationId, 120));
      if (!conversation || conversation.status !== 'open' || (client.role !== 'admin' && conversation.visitorId !== client.visitorId)) return;
      try {
        const message = addMessage(conversation, client.role, data.text, data.imageData);
        broadcast(c => c.role === 'admin' || c.visitorId === conversation.visitorId, { type: 'message', message });
      } catch (e) { ws.send(JSON.stringify({ type: 'error', error: e.message })); }
    }
  });
  ws.on('close', () => sockets.delete(client));
});

app.get('/api/status', (_req, res) => res.json({ ok: true, realtime: true, persistence: 'runtime-memory', warning: 'Configure a database for durable history' }));

server.listen(PORT, '0.0.0.0', () => console.log(`TronGrid realtime chat listening on ${PORT}`));
