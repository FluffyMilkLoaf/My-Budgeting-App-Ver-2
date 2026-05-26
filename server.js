// server.js — Budget App backend
// Stack: Node.js + Express + SQLite (better-sqlite3) + JWT + bcrypt

const express    = require('express');
const bcrypt     = require('bcryptjs');  // pure-JS bcrypt, no native bindings
const jwt        = require('jsonwebtoken');
const Database   = require('better-sqlite3');
const cookieParser = require('cookie-parser');
const path       = require('path');
const fs         = require('fs');

// ── Config ─────────────────────────────────────────
const PORT       = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-in-production-' + Math.random().toString(36);
const JWT_EXPIRY = '7d';
const SALT_ROUNDS = 12;
const DB_PATH    = process.env.DB_PATH || path.join(__dirname, 'data', 'budget.db');

// ── Database setup ─────────────────────────────────
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);

// Enable WAL mode for better concurrent read performance
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// Create tables
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    email      TEXT    UNIQUE NOT NULL COLLATE NOCASE,
    password   TEXT    NOT NULL,
    name       TEXT    NOT NULL DEFAULT '',
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS user_data (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    data_key   TEXT    NOT NULL,
    data_value TEXT    NOT NULL DEFAULT '{}',
    updated_at TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE(user_id, data_key)
  );
`);

// Prepared statements (faster than re-parsing SQL each call)
const stmts = {
  findUserByEmail:   db.prepare('SELECT * FROM users WHERE email = ?'),
  findUserById:      db.prepare('SELECT id, email, name, created_at FROM users WHERE id = ?'),
  createUser:        db.prepare('INSERT INTO users (email, password, name) VALUES (?, ?, ?)'),
  getUserData:       db.prepare('SELECT data_value FROM user_data WHERE user_id = ? AND data_key = ?'),
  upsertUserData:    db.prepare(`
    INSERT INTO user_data (user_id, data_key, data_value, updated_at)
    VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(user_id, data_key) DO UPDATE SET
      data_value = excluded.data_value,
      updated_at = datetime('now')
  `),
  deleteUserData:    db.prepare('DELETE FROM user_data WHERE user_id = ? AND data_key = ?'),
  listUserDataKeys:  db.prepare('SELECT data_key, updated_at FROM user_data WHERE user_id = ?'),
};

// ── Express setup ──────────────────────────────────
const app = express();
app.use(express.json({ limit: '10mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// ── Auth middleware ────────────────────────────────
function requireAuth(req, res, next) {
  // Accept token from cookie OR Authorization header (Bearer token)
  const token = req.cookies?.token || req.headers?.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Not authenticated' });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.userId = payload.userId;
    req.userEmail = payload.email;
    next();
  } catch (err) {
    res.clearCookie('token');
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}

// ── Auth routes ────────────────────────────────────

// POST /api/signup — create a new account
app.post('/api/signup', async (req, res) => {
  const { email, password, name = '' } = req.body || {};

  if (!email || !password) return res.status(400).json({ error: 'Email and password are required.' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Invalid email address.' });
  if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters.' });

  const existing = stmts.findUserByEmail.get(email);
  if (existing) return res.status(409).json({ error: 'An account with that email already exists.' });

  try {
    const hashed = await bcrypt.hash(password, SALT_ROUNDS);
    const result = stmts.createUser.run(email.toLowerCase(), hashed, name.trim());
    const userId = result.lastInsertRowid;

    const token = jwt.sign({ userId, email: email.toLowerCase() }, JWT_SECRET, { expiresIn: JWT_EXPIRY });
    res.cookie('token', token, { httpOnly: true, sameSite: 'Lax', maxAge: 7 * 24 * 60 * 60 * 1000 });
    res.json({ ok: true, user: { id: userId, email: email.toLowerCase(), name } });
  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Failed to create account.' });
  }
});

// POST /api/login — authenticate an existing user
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email and password are required.' });

  const user = stmts.findUserByEmail.get(email.toLowerCase());
  if (!user) return res.status(401).json({ error: 'Invalid email or password.' });

  try {
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: 'Invalid email or password.' });

    const token = jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: JWT_EXPIRY });
    res.cookie('token', token, { httpOnly: true, sameSite: 'Lax', maxAge: 7 * 24 * 60 * 60 * 1000 });
    res.json({ ok: true, user: { id: user.id, email: user.email, name: user.name } });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Login failed.' });
  }
});

// POST /api/logout — clear the session
app.post('/api/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ ok: true });
});

// GET /api/me — return current user info (used by frontend to check auth state)
app.get('/api/me', requireAuth, (req, res) => {
  const user = stmts.findUserById.get(req.userId);
  if (!user) {
    res.clearCookie('token');
    return res.status(401).json({ error: 'User not found.' });
  }
  res.json({ user });
});

// ── User data routes ───────────────────────────────
// All budget state is stored as a single JSON blob per user under the key "budget_state"
// This mirrors the existing localStorage approach with zero schema changes.

// GET /api/data/:key — retrieve a stored value
app.get('/api/data/:key', requireAuth, (req, res) => {
  const row = stmts.getUserData.get(req.userId, req.params.key);
  if (!row) return res.json({ value: null });
  try {
    res.json({ value: JSON.parse(row.data_value) });
  } catch {
    res.json({ value: row.data_value });
  }
});

// PUT /api/data/:key — store / update a value
app.put('/api/data/:key', requireAuth, (req, res) => {
  const { value } = req.body;
  if (value === undefined) return res.status(400).json({ error: 'Missing value.' });
  const serialized = typeof value === 'string' ? value : JSON.stringify(value);
  stmts.upsertUserData.run(req.userId, req.params.key, serialized);
  res.json({ ok: true });
});

// DELETE /api/data/:key — remove a stored value
app.delete('/api/data/:key', requireAuth, (req, res) => {
  stmts.deleteUserData.run(req.userId, req.params.key);
  res.json({ ok: true });
});

// GET /api/data — list all stored keys for this user
app.get('/api/data', requireAuth, (req, res) => {
  const rows = stmts.listUserDataKeys.all(req.userId);
  res.json({ keys: rows });
});

// ── App route — serves the budgeting app ──────────
// The app itself checks /api/me on load and redirects if not authed
app.get('/app', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'app.html'));
});

// ── Catch-all: serve login page for everything else ─
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Not found' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ── Start ──────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n  Budget App running at http://localhost:${PORT}\n`);
  if (JWT_SECRET.startsWith('change-this')) {
    console.log('  ⚠  Set JWT_SECRET env variable before deploying to production.\n');
  }
});
