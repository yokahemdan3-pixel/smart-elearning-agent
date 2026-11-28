// المساعد التعليمي الذكي — خادم بدون أي مكتبات خارجية (يحتاج Node 22.5 أو أحدث)
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = +process.env.PORT || 3000;
const KEY = process.env.ANTHROPIC_API_KEY || '';
const MODEL = process.env.MODEL || 'claude-sonnet-5-5';
const MODEL_FAST = process.env.MODEL_FAST || 'claude-haiku-5-5';
const SECRET = process.env.SESSION_SECRET || '';
if (SECRET.length < 16) { console.error('ضع SESSION_SECRET (16 حرفًا على الأقل) في المتغيرات البيئية.'); process.exit(1); }
if (!KEY) console.warn('تنبيه: ANTHROPIC_API_KEY غير مضبوط، ستعمل الحسابات والحفظ لكن ميزات الذكاء الاصطناعي ستفشل.');

fs.mkdirSync(path.join(__dirname, 'data'), { recursive: true });
const db = new DatabaseSync(process.env.DB_FILE || path.join(__dirname, 'data', 'app.db'));
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT, salt TEXT NOT NULL, hash TEXT NOT NULL, created INTEGER);
CREATE TABLE IF NOT EXISTS state(user_id INTEGER PRIMARY KEY REFERENCES users(id), json TEXT NOT NULL, updated INTEGER);`);

const b64 = b => Buffer.from(b).toString('base64url');
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const makeToken = id => { const p = b64(JSON.stringify({ id, exp: Date.now() + 7 * 864e5 })); return p + '.' + sign(p); };
function readToken(t) {
  const [p, s] = String(t || '').split('.');
  if (!p || !s) return null;
  const a = Buffer.from(sign(p)), b = Buffer.from(s);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const o = JSON.parse(Buffer.from(p, 'base64url')); return o.exp > Date.now() ? o.id : null; } catch { return null; }
}
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');

const hits = new Map(); // تحديد معدل بسيط لكل IP ومسار
function limited(ip, key, max, ms) {
  const k = ip + key, now = Date.now(), a = (hits.get(k) || []).filter(t => now - t < ms);
  a.push(now); hits.set(k, a); return a.length > max;
}
const json = (res, code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(obj)); };
function body(req, max = 300000) {
  return new Promise((ok, no) => {
    let d = '', n = 0;
    req.on('data', c => { n += c.length; if (n > max) { no(new Error('الطلب كبير جدًا')); req.destroy(); } else d += c; });
    req.on('end', () => { try { ok(JSON.parse(d || '{}')); } catch { no(new Error('بيانات غير صالحة')); } });
  });
}
const userOf = req => readToken((req.headers.authorization || '').replace(/^Bearer /, ''));

async function callClaude(prompt, tier) {
  const r = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': KEY, 'anthropic-version': '2023-06-01' },
    body: JSON.stringify({ model: tier === 'quick' ? MODEL_FAST : MODEL, max_tokens: 3000, messages: [{ role: 'user', content: prompt }] })
  });
  const d = await r.json();
  if (!r.ok) throw new Error(d.error?.message || 'فشل الاتصال بنموذج الذكاء الاصطناعي');
  return (d.content || []).filter(c => c.type === 'text').map(c => c.text).join('\n');
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' };
http.createServer(async (req, res) => {
  const ip = req.socket.remoteAddress || '', url = new URL(req.url, 'http://x');
  try {
    if (url.pathname.startsWith('/api/')) {
      if (req.method === 'POST' && (url.pathname === '/api/register' || url.pathname === '/api/login')) {
        if (limited(ip, 'auth', 20, 600000)) return json(res, 429, { error: 'محاولات كثيرة، انتظر قليلًا' });
        const b = await body(req, 5000), email = String(b.email || '').trim().toLowerCase(), pw = String(b.password || '');
        if (!/^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/.test(email) || pw.length < 8 || pw.length > 100) return json(res, 400, { error: 'بريد غير صالح أو كلمة مرور أقل من 8 أحرف' });
        if (url.pathname === '/api/register') {
          if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) return json(res, 409, { error: 'هذا البريد مسجّل من قبل' });
          const salt = crypto.randomBytes(16).toString('hex'), name = String(b.name || '').slice(0, 60);
          const id = Number(db.prepare('INSERT INTO users(email,name,salt,hash,created) VALUES(?,?,?,?,?)').run(email, name, salt, hash(pw, salt), Date.now()).lastInsertRowid);
          return json(res, 200, { token: makeToken(id), name });
        }
        const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
        if (!u || !crypto.timingSafeEqual(Buffer.from(hash(pw, u.salt)), Buffer.from(u.hash))) return json(res, 401, { error: 'بيانات الدخول غير صحيحة' });
        return json(res, 200, { token: makeToken(u.id), name: u.name });
      }
      const uid = userOf(req);
      if (!uid) return json(res, 401, { error: 'يلزم تسجيل الدخول' });
      if (url.pathname === '/api/state' && req.method === 'GET') {
        const r = db.prepare('SELECT json FROM state WHERE user_id=?').get(uid);
        return json(res, 200, { state: r ? JSON.parse(r.json) : null });
      }
      if (url.pathname === '/api/state' && req.method === 'PUT') {
        const b = await body(req, 250000);
        if (!b.state || typeof b.state !== 'object' || Array.isArray(b.state)) return json(res, 400, { error: 'بيانات غير صالحة' });
        db.prepare('INSERT INTO state(user_id,json,updated) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET json=excluded.json, updated=excluded.updated').run(uid, JSON.stringify(b.state), Date.now());
        return json(res, 200, { ok: true });
      }
      if (url.pathname === '/api/ai' && req.method === 'POST') {
        if (limited(ip + uid, 'ai', 40, 60000)) return json(res, 429, { error: 'طلبات كثيرة، انتظر دقيقة' });
        if (!KEY) return json(res, 503, { error: 'مفتاح ANTHROPIC_API_KEY غير مضبوط على الخادم' });
        const b = await body(req, 60000);
        if (typeof b.prompt !== 'string' || !b.prompt.trim() || b.prompt.length > 40000) return json(res, 400, { error: 'نص الطلب غير صالح' });
        return json(res, 200, { text: await callClaude(b.prompt, b.tier) });
      }
      return json(res, 404, { error: 'غير موجود' });
    }
    // ملفات الواجهة
    const f = path.join(__dirname, 'public', url.pathname === '/' ? 'index.html' : path.basename(url.pathname));
    if (!fs.existsSync(f)) { res.writeHead(404); return res.end('404'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff' });
    res.end(fs.readFileSync(f));
  } catch (e) { json(res, 500, { error: e.message || 'خطأ في الخادم' }); }
}).listen(PORT, () => console.log('يعمل على http://localhost:' + PORT));
