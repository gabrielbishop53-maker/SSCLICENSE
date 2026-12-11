const express = require('express'), crypto = require('crypto'), path = require('path');
const Database = require('better-sqlite3');
const db = new Database(process.env.DB_PATH || 'data.db');
db.exec(`CREATE TABLE IF NOT EXISTS licenses(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL, hwid TEXT DEFAULT '', status TEXT DEFAULT 'active', expires_at INTEGER DEFAULT 0, created_at INTEGER, last_login INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS banned_hwid(hwid TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);`);

const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'admin123';
if (ADMIN_PASS === 'admin123') console.warn('[!] GANTI ADMIN_PASS lewat environment variable sebelum production!');

const getApiKey = () => {
  const r = db.prepare("SELECT v FROM settings WHERE k='apikey'").get();
  if (r) return r.v;
  return setApiKey();
};
const setApiKey = () => {
  const k = 'SHADOW-' + crypto.randomBytes(16).toString('hex').toUpperCase();
  db.prepare("INSERT OR REPLACE INTO settings VALUES('apikey',?)").run(k);
  return k;
};
const hashPw = p => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(p, s, 64).toString('hex'); };
const checkPw = (p, h) => { const [s, x] = h.split(':'); const y = crypto.scryptSync(p, s, 64).toString('hex'); return crypto.timingSafeEqual(Buffer.from(x), Buffer.from(y)); };
const safeEq = (a, b) => { a = Buffer.from(String(a)); b = Buffer.from(String(b)); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const now = () => Math.floor(Date.now() / 1000);

// rate limiter sederhana
const hits = new Map();
const limit = (max, win = 60000) => (req, res, next) => {
  const k = req.ip + req.path, t = Date.now(), h = hits.get(k) || { n: 0, t };
  if (t - h.t > win) { h.n = 0; h.t = t; }
  if (++h.n > max) return res.status(429).json({ success: false, message: 'Terlalu banyak request' });
  hits.set(k, h); next();
};
setInterval(() => hits.clear(), 600000).unref();

const sessions = new Map();
const adminOnly = (req, res, next) => {
  const t = (req.headers.authorization || '').replace('Bearer ', '');
  const exp = sessions.get(t);
  if (!exp || exp < Date.now()) return res.status(401).json({ error: 'Unauthorized' });
  next();
};

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ===== API untuk software C# =====
app.post('/api/v1/auth', limit(30), (req, res) => {
  const { apikey, username, password, hwid } = req.body || {};
  const fail = m => res.json({ success: false, message: m });
  if (!apikey || !safeEq(apikey, getApiKey())) return fail('API key tidak valid');
  if (!username || !password || !hwid) return fail('Data tidak lengkap');
  if (db.prepare('SELECT 1 FROM banned_hwid WHERE hwid=?').get(hwid)) return fail('HWID kamu diban');
  const u = db.prepare('SELECT * FROM licenses WHERE username=?').get(username);
  if (!u || !checkPw(password, u.pass_hash)) return fail('Username atau password salah');
  if (u.status === 'banned') return fail('Akun diban');
  if (u.status === 'paused') return fail('License sedang di-pause');
  if (u.expires_at && u.expires_at < now()) return fail('License sudah expired');
  if (u.hwid && u.hwid !== hwid) return fail('HWID tidak cocok');
  db.prepare('UPDATE licenses SET hwid=?, last_login=? WHERE id=?').run(hwid, now(), u.id);
  res.json({ success: true, message: 'Login berhasil', username: u.username, expires: u.expires_at });
});

// ===== API admin =====
app.post('/admin/api/login', limit(10), (req, res) => {
  const { username, password } = req.body || {};
  if (safeEq(username || '', ADMIN_USER) && safeEq(password || '', ADMIN_PASS)) {
    const t = crypto.randomBytes(32).toString('hex');
    sessions.set(t, Date.now() + 12 * 3600 * 1000);
    return res.json({ token: t });
  }
  res.status(401).json({ error: 'Login salah' });
});

app.get('/admin/api/licenses', adminOnly, (req, res) => {
  const t = now();
  const rows = db.prepare('SELECT id,username,hwid,status,expires_at,created_at,last_login FROM licenses ORDER BY id DESC').all()
    .map(r => ({ ...r, display: r.status === 'active' && r.expires_at && r.expires_at < t ? 'expired' : r.status }));
  const c = s => rows.filter(r => r.display === s).length;
  res.json({ rows, apikey: getApiKey(), stats: { total: rows.length, active: c('active'), paused: c('paused'), banned: c('banned'), expired: c('expired') } });
});

app.post('/admin/api/licenses', adminOnly, (req, res) => {
  let { username, password, days } = req.body || {};
  username = String(username || '').trim();
  if (!/^[\w.-]{3,32}$/.test(username)) return res.status(400).json({ error: 'Username 3-32 karakter (huruf/angka/._-)' });
  password = password || crypto.randomBytes(6).toString('base64url');
  const d = parseInt(days) || 0;
  try {
    db.prepare('INSERT INTO licenses(username,pass_hash,status,expires_at,created_at) VALUES(?,?,?,?,?)')
      .run(username, hashPw(password), 'active', d > 0 ? now() + d * 86400 : 0, now());
    res.json({ username, password });
  } catch { res.status(409).json({ error: 'Username sudah ada' }); }
});

app.post('/admin/api/licenses/:id/:action', adminOnly, (req, res) => {
  const id = +req.params.id, u = db.prepare('SELECT * FROM licenses WHERE id=?').get(id);
  if (!u) return res.status(404).json({ error: 'Tidak ditemukan' });
  switch (req.params.action) {
    case 'pause': db.prepare("UPDATE licenses SET status='paused' WHERE id=?").run(id); break;
    case 'resume': db.prepare("UPDATE licenses SET status='active' WHERE id=?").run(id); break;
    case 'ban':
      db.prepare("UPDATE licenses SET status='banned' WHERE id=?").run(id);
      if (u.hwid) db.prepare('INSERT OR IGNORE INTO banned_hwid VALUES(?)').run(u.hwid); break;
    case 'unban':
      db.prepare("UPDATE licenses SET status='active' WHERE id=?").run(id);
      if (u.hwid) db.prepare('DELETE FROM banned_hwid WHERE hwid=?').run(u.hwid); break;
    case 'resethwid': db.prepare("UPDATE licenses SET hwid='' WHERE id=?").run(id); break;
    case 'delete': db.prepare('DELETE FROM licenses WHERE id=?').run(id); break;
    default: return res.status(400).json({ error: 'Action tidak valid' });
  }
  res.json({ ok: true });
});

app.post('/admin/api/apikey/regen', adminOnly, (req, res) => res.json({ apikey: setApiKey() }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`SHADOWSEC LICENSE jalan di port ${PORT}`));
