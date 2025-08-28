require('dotenv').config();
const path = require('path');
const fs = require('fs');
const express = require('express');
const fileUpload = require('express-fileupload');
const helmet = require('helmet');
const morgan = require('morgan');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const { customAlphabet } = require('nanoid');
const Database = require('better-sqlite3');

const app = express();
const nanoid = customAlphabet('0123456789abcdefghijklmnopqrstuvwxyz', 24);

const PORT = process.env.PORT || 8080;
const VAT_PERCENT = parseFloat(process.env.VAT_PERCENT || '5');
const UPLOAD_DIR = process.env.UPLOAD_DIR || 'uploads';

if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// In-memory session tokens (for demo)
const sessions = new Map();

// DB
const db = new Database(path.join(__dirname, 'data.db'));
db.pragma('foreign_keys = ON');

// Middlewares
app.use(helmet());
app.use(morgan('dev'));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(fileUpload({ createParentPath: true }));

// Serve static
app.use('/', express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(path.join(__dirname, UPLOAD_DIR)));

// Auth helpers
function authRequired(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '') || req.cookies.token;
  if (!token || !sessions.has(token)) return res.status(401).json({ error: 'Unauthorized' });
  req.user = sessions.get(token);
  next();
}
function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  next();
}

// Auth routes
app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body;
  const row = db.prepare('SELECT * FROM employees WHERE username = ? AND active = 1').get(username);
  if (!row) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = bcrypt.compareSync(password, row.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
  const token = nanoid();
  sessions.set(token, { id: row.id, role: row.role, name: row.name, username: row.username });
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax' });
  res.json({ token, user: { id: row.id, role: row.role, name: row.name, username: row.username } });
});

app.post('/api/auth/logout', authRequired, (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '') || req.cookies.token;
  sessions.delete(token);
  res.clearCookie('token');
  res.json({ ok: true });
});

// Employees (users) CRUD
app.get('/api/employees', authRequired, (req, res) => {
  const rows = db.prepare('SELECT id, name, phone, username, role, active, created_at FROM employees').all();
  res.json(rows);
});
app.post('/api/employees', authRequired, adminOnly, (req, res) => {
  const { name, phone, username, password, role='staff', active=1 } = req.body;
  if (!name || !username || !password) return res.status(400).json({ error: 'Missing fields' });
  const hash = bcrypt.hashSync(password, 10);
  try {
    const info = db.prepare('INSERT INTO employees (name, phone, username, password_hash, role, active) VALUES (?,?,?,?,?,?)')
      .run(name, phone||'', username, hash, role, active?1:0);
    res.json({ id: info.lastInsertRowid });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});
app.put('/api/employees/:id', authRequired, adminOnly, (req, res) => {
  const id = req.params.id;
  const { name, phone, username, password, role, active } = req.body;
  const row = db.prepare('SELECT * FROM employees WHERE id = ?').get(id);
  if (!row) return res.status(404).json({ error: 'Not found' });
  const hash = password ? bcrypt.hashSync(password, 10) : row.password_hash;
  try {
    db.prepare('UPDATE employees SET name=?, phone=?, username=?, password_hash=?, role=?, active=? WHERE id=?')
      .run(name||row.name, phone||row.phone, username||row.username, hash, role||row.role, (active!==undefined?(active?1:0):row.active), id);
    res.json({ ok: true });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});
app.delete('/api/employees/:id', authRequired, adminOnly, (req, res) => {
  const id = req.params.id;
  db.prepare('DELETE FROM employees WHERE id = ?').run(id);
  res.json({ ok: true });
});

// Services CRUD
app.get('/api/services', authRequired, (req, res) => {
  const rows = db.prepare('SELECT * FROM services').all();
  res.json(rows);
});
app.post('/api/services', authRequired, adminOnly, (req, res) => {
  const { name, price, active=1 } = req.body;
  const info = db.prepare('INSERT INTO services (name, price, active) VALUES (?,?,?)').run(name, price, active?1:0);
  res.json({ id: info.lastInsertRowid });
});
app.put('/api/services/:id', authRequired, adminOnly, (req, res) => {
  const id = req.params.id;
  const cur = db.prepare('SELECT * FROM services WHERE id=?').get(id);
  if (!cur) return res.status(404).json({ error: 'Not found' });
  const { name, price, active } = req.body;
  db.prepare('UPDATE services SET name=?, price=?, active=? WHERE id=?')
    .run(name||cur.name, (price!==undefined?price:cur.price), (active!==undefined?(active?1:0):cur.active), id);
  res.json({ ok: true });
});
app.delete('/api/services/:id', authRequired, adminOnly, (req, res) => {
  db.prepare('DELETE FROM services WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

// Helper to save upload
function saveUpload(file, prefix) {
  if (!file) return null;
  const safe = prefix + '-' + Date.now() + '-' + file.name.replace(/[^a-zA-Z0-9_.-]/g,'_');
  const p = path.join(UPLOAD_DIR, safe);
  file.mv(p);
  return '/'+path.posix.join('uploads', safe);
}

// Contracts CRUD + file uploads
app.get('/api/contracts', authRequired, (req, res) => {
  const { from, to, employee_id } = req.query;
  let sql = 'SELECT c.*, s.name AS service_name, e.name AS employee_name FROM contracts c LEFT JOIN services s ON c.service_id=s.id LEFT JOIN employees e ON c.employee_id=e.id WHERE 1=1';
  const params = [];
  if (from) { sql += ' AND date(c.created_at) >= date(?)'; params.push(from); }
  if (to) { sql += ' AND date(c.created_at) <= date(?)'; params.push(to); }
  if (employee_id) { sql += ' AND c.employee_id = ?'; params.push(employee_id); }
  sql += ' ORDER BY c.id DESC';
  const rows = db.prepare(sql).all(...params);
  res.json(rows);
});

app.post('/api/contracts', authRequired, (req, res) => {
  const b = req.body;
  const files = req.files || {};
  const sponsor_id_path = saveUpload(files.sponsor_id, 'sponsor-id');
  const sponsor_passport_path = saveUpload(files.sponsor_passport, 'sponsor-passport');
  const worker_passport_path = saveUpload(files.worker_passport, 'worker-passport');
  const worker_residency_path = saveUpload(files.worker_residency, 'worker-residency');

  const vat_percent = (b.vat_percent !== undefined) ? parseFloat(b.vat_percent) : VAT_PERCENT;
  const info = db.prepare(`INSERT INTO contracts
    (service_id, employee_id, sponsor_name, sponsor_phone, sponsor_nationality, sponsor_address,
     sponsor_id_path, sponsor_passport_path, worker_phone, worker_passport_path, worker_residency_path,
     contract_start, contract_end, terms_text, price_before_vat, vat_percent, tax_number, payment_method)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(
      b.service_id||null, b.employee_id||null, b.sponsor_name||'', b.sponsor_phone||'', b.sponsor_nationality||'',
      b.sponsor_address||'', sponsor_id_path, sponsor_passport_path, b.worker_phone||'',
      worker_passport_path, worker_residency_path, b.contract_start||null, b.contract_end||null,
      b.terms_text||'', parseFloat(b.price_before_vat||0), vat_percent, b.tax_number||'', b.payment_method||''
    );
  res.json({ id: info.lastInsertRowid });
});

app.put('/api/contracts/:id', authRequired, (req, res) => {
  const id = req.params.id;
  const cur = db.prepare('SELECT * FROM contracts WHERE id=?').get(id);
  if (!cur) return res.status(404).json({ error: 'Not found' });
  const b = req.body;
  const files = req.files || {};
  const sponsor_id_path = files.sponsor_id ? saveUpload(files.sponsor_id, 'sponsor-id') : cur.sponsor_id_path;
  const sponsor_passport_path = files.sponsor_passport ? saveUpload(files.sponsor_passport, 'sponsor-passport') : cur.sponsor_passport_path;
  const worker_passport_path = files.worker_passport ? saveUpload(files.worker_passport, 'worker-passport') : cur.worker_passport_path;
  const worker_residency_path = files.worker_residency ? saveUpload(files.worker_residency, 'worker-residency') : cur.worker_residency_path;

  db.prepare(`UPDATE contracts SET
    service_id=?, employee_id=?, sponsor_name=?, sponsor_phone=?, sponsor_nationality=?, sponsor_address=?,
    sponsor_id_path=?, sponsor_passport_path=?, worker_phone=?, worker_passport_path=?, worker_residency_path=?,
    contract_start=?, contract_end=?, terms_text=?, price_before_vat=?, vat_percent=?, tax_number=?, payment_method=?
    WHERE id=?`)
    .run(
      b.service_id||cur.service_id, b.employee_id||cur.employee_id, b.sponsor_name||cur.sponsor_name,
      b.sponsor_phone||cur.sponsor_phone, b.sponsor_nationality||cur.sponsor_nationality, b.sponsor_address||cur.sponsor_address,
      sponsor_id_path, sponsor_passport_path, b.worker_phone||cur.worker_phone, worker_passport_path, worker_residency_path,
      b.contract_start||cur.contract_start, b.contract_end||cur.contract_end, b.terms_text||cur.terms_text,
      (b.price_before_vat!==undefined?parseFloat(b.price_before_vat):cur.price_before_vat),
      (b.vat_percent!==undefined?parseFloat(b.vat_percent):cur.vat_percent),
      (b.tax_number!==undefined?b.tax_number:cur.tax_number),
      (b.payment_method!==undefined?b.payment_method:cur.payment_method),
      id
    );
  res.json({ ok: true });
});

app.delete('/api/contracts/:id', authRequired, (req, res) => {
  db.prepare('DELETE FROM contracts WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

// Reports
app.get('/api/reports/sales', authRequired, (req, res) => {
  const { from, to, employee_id, payment_method } = req.query;
  let sql = `SELECT
      COUNT(*) AS count_contracts,
      IFNULL(SUM(price_before_vat),0) AS subtotal,
      AVG(vat_percent) AS avg_vat,
      IFNULL(SUM(price_before_vat * (1 + vat_percent/100.0)),0) AS total_with_vat
    FROM contracts WHERE 1=1`;
  const params = [];
  if (from) { sql += ' AND date(created_at) >= date(?)'; params.push(from); }
  if (to) { sql += ' AND date(created_at) <= date(?)'; params.push(to); }
  if (employee_id) { sql += ' AND employee_id = ?'; params.push(employee_id); }
  if (payment_method) { sql += ' AND payment_method = ?'; params.push(payment_method); }
  const row = db.prepare(sql).get(...params);
  // breakdown by employee
  const empRows = db.prepare(`SELECT e.name AS employee, COUNT(*) as cnt,
      IFNULL(SUM(c.price_before_vat),0) as subtotal, IFNULL(SUM(c.price_before_vat*(1+c.vat_percent/100.0)),0) as total
    FROM contracts c LEFT JOIN employees e ON c.employee_id=e.id WHERE 1=1
    ${from ? ' AND date(c.created_at) >= date(?)' : ''}
    ${to ? ' AND date(c.created_at) <= date(?)' : ''}
    ${payment_method ? ' AND c.payment_method = ?' : ''}
    GROUP BY e.name ORDER BY total DESC`)
    .all(*([from] if from else []), *([to] if to else []), *([payment_method] if payment_method else []));
  res.json({ summary: row, by_employee: empRows });
});

// Settings
app.get('/api/settings', authRequired, (req, res) => {
  res.json({ vat_percent: VAT_PERCENT });
});

// Fallback to index.html for SPA
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log('Sona Recruitment app running on http://localhost:'+PORT);
});
