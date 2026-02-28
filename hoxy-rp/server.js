// ══════════════════════════════════════════════════════════════════════════════
//  HOXY RP — Back-end (server.js)
//  Lance avec : node server.js
//  API dispo  : http://localhost:3000/api/v1/...
//  Front-end  : ouvre index.html dans le navigateur (ou via Live Server VSCode)
// ══════════════════════════════════════════════════════════════════════════════
//
//  npm install express express-rate-limit express-slow-down helmet cors
//              bcryptjs jsonwebtoken express-validator hpp
//              express-mongo-sanitize better-sqlite3 winston uuid
//
// ══════════════════════════════════════════════════════════════════════════════

'use strict';

const JWT_SECRET = process.env.JWT_SECRET
  || (() => { console.warn('\n⚠️  Définis JWT_SECRET dans les variables d\'environnement !\n'); return require('crypto').randomBytes(64).toString('hex'); })();

// ─── Dépendances ──────────────────────────────────────────────────────────────
const express        = require('express');
const rateLimit      = require('express-rate-limit');
const slowDown       = require('express-slow-down');
const helmet         = require('helmet');
const cors           = require('cors');
const bcrypt         = require('bcryptjs');
const jwt            = require('jsonwebtoken');
const { body, param, query, validationResult } = require('express-validator');
const hpp            = require('hpp');
const mongoSanitize  = require('express-mongo-sanitize');
const Database       = require('better-sqlite3');
const { createLogger, format, transports } = require('winston');
const crypto         = require('crypto');
const { v4: uuidv4 } = require('uuid');
const fs             = require('fs');
const path           = require('path');

// ══════════════════════════════════════════════════════════════════════════════
//  1. LOGGER — console uniquement (aucun fichier créé)
// ══════════════════════════════════════════════════════════════════════════════

const logger = createLogger({
  level: 'info',
  transports: [
    new transports.Console({
      format: format.combine(
        format.colorize(),
        format.timestamp({ format: 'HH:mm:ss' }),
        format.printf(({ timestamp, level, message, ...m }) =>
          `[${timestamp}] ${level}: ${message}${Object.keys(m).length ? ' | ' + JSON.stringify(m) : ''}`)
      ),
    }),
  ],
});
logger.security = (event, req, extra = {}) =>
  logger.warn(`[SECURITY] ${event}`, { ip: req.ip, method: req.method, path: req.path, ...extra });

// ══════════════════════════════════════════════════════════════════════════════
//  2. BASE DE DONNÉES SQLite — en mémoire (aucun fichier .db créé)
//     Pour persister : remplace ':memory:' par './hoxy.db'
// ══════════════════════════════════════════════════════════════════════════════

const db = new Database(':memory:');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
    email TEXT UNIQUE NOT NULL COLLATE NOCASE, password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('member','staff','admin')),
    banned INTEGER NOT NULL DEFAULT 0, ban_reason TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_login TEXT, login_count INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')), ip TEXT
  );
  CREATE TABLE IF NOT EXISTS job_applications (
    id TEXT PRIMARY KEY, user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    job_slug TEXT NOT NULL, content TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','refused')),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    reviewed_at TEXT, reviewed_by TEXT REFERENCES users(id)
  );
  CREATE TABLE IF NOT EXISTS updates (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, content TEXT NOT NULL, tag TEXT,
    author_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    published INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_users_email    ON users(email);
  CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
  CREATE INDEX IF NOT EXISTS idx_refresh_user   ON refresh_tokens(user_id);
`);

logger.info('✅ Base de données initialisée (mémoire)');

// ══════════════════════════════════════════════════════════════════════════════
//  3. MIDDLEWARE DE SÉCURITÉ
// ══════════════════════════════════════════════════════════════════════════════

// ── Headers HTTP sécurisés ────────────────────────────────────────────────────
const helmetMW = helmet({
  contentSecurityPolicy: false, // désactivé car le front est sur un autre port (Live Server)
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
});

// ── Anti-DDoS global ─────────────────────────────────────────────────────────
const globalRL = rateLimit({
  windowMs: 15 * 60 * 1000,  // 15 min
  max: 150,
  standardHeaders: true, legacyHeaders: false,
  skip: (req) => req.path === '/health',
  handler: (req, res) => {
    logger.security('RATE_LIMIT_EXCEEDED', req);
    res.status(429).json({ error: 'Trop de requêtes. Réessaie dans quelques minutes.' });
  },
});

// ── Ralentissement progressif ─────────────────────────────────────────────────
const speedLimiter = slowDown({
  windowMs: 15 * 60 * 1000,
  delayAfter: 60,
  delayMs: (used, req) => (used - req.slowDown.limit) * 100,
  maxDelayMs: 5000,
});

// ── Anti-brute force login ────────────────────────────────────────────────────
const authRL = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true, legacyHeaders: false,
  skipSuccessfulRequests: true,
  handler: (req, res) => {
    logger.security('AUTH_BRUTE_FORCE', req, { email: req.body?.email?.slice(0, 5) + '***' });
    res.status(429).json({ error: 'Trop de tentatives. Bloqué 15 minutes.' });
  },
});

// ── Rate limiter strict (inscription, candidatures) ───────────────────────────
const strictRL = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 10,
  standardHeaders: true, legacyHeaders: false,
  handler: (req, res) => {
    logger.security('STRICT_RATE_LIMIT', req);
    res.status(429).json({ error: 'Limite atteinte. Réessaie dans 1h.' });
  },
});

// ── Anti-XSS : sanitisation des inputs ───────────────────────────────────────
const DANGER = /<script[\s\S]*?>[\s\S]*?<\/script>|javascript:|on\w+\s*=|<iframe|eval\(|document\.cookie/gi;
const sanitize = (v) => typeof v === 'string' ? (DANGER.test(v) ? v.replace(/<[^>]*>/g, '').trim() : v.trim()) : v;
const sanitizeObj = (o) => {
  if (!o || typeof o !== 'object') return o;
  for (const k of Object.keys(o)) o[k] = typeof o[k] === 'string' ? sanitize(o[k]) : sanitizeObj(o[k]);
  return o;
};
const sanitizeInputs = (req, res, next) => { sanitizeObj(req.body); sanitizeObj(req.query); sanitizeObj(req.params); next(); };

// ── Détection de menaces dans l'URL ──────────────────────────────────────────
const SQL_RE    = /(union\s+select|drop\s+table|insert\s+into|delete\s+from|exec\s*\(|information_schema|1=1|or\s+1=1)/i;
const BAD_PATHS = ['.env', '.git', 'wp-admin', 'phpMyAdmin', 'config.php', '.htaccess', 'etc/passwd'];
const BAD_UA    = ['sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab', 'dirbuster', 'hydra', 'burpsuite'];

const threatDetect = (req, res, next) => {
  const ua = (req.headers['user-agent'] || '').toLowerCase();
  if (/\.\.[/\\]/.test(req.url))                                { logger.security('PATH_TRAVERSAL', req);   return res.status(400).json({ error: 'Requête invalide.' }); }
  if (SQL_RE.test(req.url))                                     { logger.security('SQL_INJECTION_URL', req); return res.status(400).json({ error: 'Requête invalide.' }); }
  if (BAD_PATHS.some(p => req.path.toLowerCase().includes(p))) { logger.security('SUSPICIOUS_SCAN', req);   return res.status(404).json({ error: 'Not found.' }); }
  if (BAD_UA.some(a => ua.includes(a)))                        { logger.security('MALICIOUS_AGENT', req);   return res.status(403).json({ error: 'Accès refusé.' }); }
  next();
};

// ── Request ID ────────────────────────────────────────────────────────────────
const requestId = (req, res, next) => { req.id = uuidv4(); res.setHeader('X-Request-ID', req.id); next(); };

// ── Logger requêtes ───────────────────────────────────────────────────────────
const reqLogger = (req, res, next) => {
  const t = Date.now();
  res.on('finish', () => {
    const fn = res.statusCode >= 400 ? logger.warn.bind(logger) : logger.info.bind(logger);
    fn(`${req.method} ${req.path} → ${res.statusCode} (${Date.now() - t}ms)`, { ip: req.ip });
  });
  next();
};

// ══════════════════════════════════════════════════════════════════════════════
//  4. JWT & AUTH
// ══════════════════════════════════════════════════════════════════════════════

const genTokens = (user) => {
  const at  = jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '15m', issuer: 'hoxy-rp', audience: 'hoxy-rp-api' });
  const rt  = crypto.randomBytes(64).toString('hex');
  const rth = crypto.createHash('sha256').update(rt).digest('hex');
  return { accessToken: at, refreshToken: rt, refreshTokenHash: rth, expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString() };
};

const authenticate = (req, res, next) => {
  const h = req.headers.authorization;
  if (!h?.startsWith('Bearer ')) return res.status(401).json({ error: 'Token manquant.' });
  try {
    const d = jwt.verify(h.slice(7), JWT_SECRET, { algorithms: ['HS256'], issuer: 'hoxy-rp', audience: 'hoxy-rp-api' });
    const u = db.prepare('SELECT id, username, role, banned FROM users WHERE id = ?').get(d.sub);
    if (!u)       { logger.security('AUTH_INVALID_USER', req);   return res.status(401).json({ error: 'Utilisateur introuvable.' }); }
    if (u.banned) { logger.security('AUTH_BANNED_USER', req);    return res.status(403).json({ error: 'Compte suspendu.' }); }
    req.user = u; next();
  } catch (e) {
    if (e.name === 'TokenExpiredError') return res.status(401).json({ error: 'Session expirée.', code: 'TOKEN_EXPIRED' });
    logger.security('AUTH_INVALID_TOKEN', req);
    res.status(401).json({ error: 'Token invalide.' });
  }
};

const requireRole = (...roles) => (req, res, next) => {
  if (!req.user) return res.status(401).json({ error: 'Non authentifié.' });
  if (!roles.includes(req.user.role)) {
    logger.security('AUTH_FORBIDDEN', req, { need: roles, has: req.user.role });
    return res.status(403).json({ error: 'Permissions insuffisantes.' });
  }
  next();
};

const optAuth = (req, res, next) => {
  try {
    const d = jwt.verify((req.headers.authorization || '').slice(7), JWT_SECRET, { algorithms: ['HS256'] });
    const u = db.prepare('SELECT id, username, role FROM users WHERE id = ? AND banned = 0').get(d.sub);
    if (u) req.user = u;
  } catch {}
  next();
};

// ══════════════════════════════════════════════════════════════════════════════
//  5. VALIDATORS
// ══════════════════════════════════════════════════════════════════════════════

const vld        = (req, res, next) => { const e = validationResult(req); if (!e.isEmpty()) return res.status(422).json({ error: 'Données invalides.', fields: e.array().map(x => ({ field: x.path, msg: x.msg })) }); next(); };
const regSchema  = [ body('username').trim().isLength({ min: 3, max: 20 }).withMessage('3-20 chars.').matches(/^[a-zA-Z0-9_-]+$/).withMessage('Invalide.').escape(), body('email').trim().isEmail().normalizeEmail().isLength({ max: 100 }), body('password').isLength({ min: 8, max: 72 }).withMessage('8-72 chars.').matches(/[A-Z]/).withMessage('+1 maj.').matches(/[0-9]/).withMessage('+1 chiffre.') ];
const loginSchema= [ body('email').trim().isEmail().normalizeEmail(), body('password').notEmpty().isLength({ max: 128 }) ];
const appSchema  = [ body('job_slug').trim().isSlug().isLength({ max: 50 }), body('content').trim().isLength({ min: 100, max: 5000 }).withMessage('100-5000 chars.').escape() ];
const updSchema  = [ body('title').trim().isLength({ min: 3, max: 100 }).escape(), body('content').trim().isLength({ min: 10, max: 10000 }).escape(), body('tag').optional().trim().isIn(['patch', 'hotfix', 'event', 'news', 'alpha']), body('published').optional().isBoolean() ];
const uuidP      = (n) => [param(n).isUUID(4).withMessage('ID invalide.')];
const pagination = [ query('page').optional().isInt({ min: 1, max: 1000 }).toInt(), query('limit').optional().isInt({ min: 1, max: 50 }).toInt() ];

// ══════════════════════════════════════════════════════════════════════════════
//  6. APPLICATION EXPRESS
// ══════════════════════════════════════════════════════════════════════════════

const app = express();
app.set('trust proxy', 1);

// Sécurité réseau
app.use(requestId);
app.use(threatDetect);
app.use(globalRL);
app.use(speedLimiter);
app.use(helmetMW);

// CORS — autorise le front sur Live Server VSCode (port 5500) et localhost
app.use(cors({
  origin: ['http://localhost:5500', 'http://127.0.0.1:5500', 'http://localhost:3000', 'http://127.0.0.1:3000'],
  methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Request-ID'],
  credentials: true,
  maxAge: 86400,
}));

// Parsing + sanitisation
app.use(express.json({ limit: '16kb' }));
app.use(express.urlencoded({ extended: true, limit: '16kb' }));
app.use(mongoSanitize({ replaceWith: '_', allowDots: false }));
app.use(hpp({ whitelist: ['tags', 'status', 'cat'] }));
app.use(sanitizeInputs);
app.use(reqLogger);

// Servir index.html via Express (en plus de Live Server)
app.use(express.static(path.join(__dirname)));

// ══════════════════════════════════════════════════════════════════════════════
//  7. ROUTES API
// ══════════════════════════════════════════════════════════════════════════════

const api = express.Router();

// ── Auth ──────────────────────────────────────────────────────────────────────
api.post('/auth/register', strictRL, regSchema, vld, async (req, res) => {
  try {
    const { username, email, password } = req.body;
    if (db.prepare('SELECT id FROM users WHERE email = ? OR username = ?').get(email, username))
      return res.status(409).json({ error: 'Email ou pseudo déjà utilisé.' });
    const id = uuidv4();
    db.prepare('INSERT INTO users (id, username, email, password) VALUES (?, ?, ?, ?)').run(id, username, email, await bcrypt.hash(password, 12));
    logger.info('Inscription', { id, username });
    res.status(201).json({ message: 'Compte créé.' });
  } catch (e) { logger.error('register', { e: e.message }); res.status(500).json({ error: 'Erreur serveur.' }); }
});

api.post('/auth/login', authRL, loginSchema, vld, async (req, res) => {
  try {
    const { email, password } = req.body;
    const user  = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    const dummy = '$2a$12$invalidhashfortimingprotectionXXXXXXXXXXXXXXXXXXXXXXX';
    const match = await bcrypt.compare(password, user ? user.password : dummy);
    if (!user || !match) { logger.security('AUTH_FAILED', req, { email: email.slice(0, 5) + '***' }); return res.status(401).json({ error: 'Email ou mot de passe incorrect.' }); }
    if (user.banned) return res.status(403).json({ error: `Compte suspendu : ${user.ban_reason || 'N/A'}` });
    const { accessToken, refreshToken, refreshTokenHash, expiresAt } = genTokens(user);
    db.prepare('INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, ip) VALUES (?, ?, ?, ?, ?)').run(uuidv4(), user.id, refreshTokenHash, expiresAt, req.ip);
    db.prepare("UPDATE users SET last_login = datetime('now'), login_count = login_count + 1 WHERE id = ?").run(user.id);
    logger.info('Login', { userId: user.id });
    res.json({ accessToken, refreshToken, user: { id: user.id, username: user.username, role: user.role } });
  } catch (e) { logger.error('login', { e: e.message }); res.status(500).json({ error: 'Erreur serveur.' }); }
});

api.post('/auth/refresh', async (req, res) => {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) return res.status(401).json({ error: 'Refresh token manquant.' });
    const hash = crypto.createHash('sha256').update(refreshToken).digest('hex');
    const s = db.prepare("SELECT rt.*, u.id as userId, u.role, u.banned FROM refresh_tokens rt JOIN users u ON rt.user_id = u.id WHERE rt.token_hash = ? AND rt.expires_at > datetime('now')").get(hash);
    if (!s) { logger.security('REFRESH_INVALID', req); return res.status(401).json({ error: 'Session invalide.' }); }
    if (s.banned) return res.status(403).json({ error: 'Compte suspendu.' });
    const t = genTokens({ id: s.userId, role: s.role });
    db.prepare('DELETE FROM refresh_tokens WHERE token_hash = ?').run(hash);
    db.prepare('INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, ip) VALUES (?, ?, ?, ?, ?)').run(uuidv4(), s.userId, t.refreshTokenHash, t.expiresAt, req.ip);
    res.json({ accessToken: t.accessToken, refreshToken: t.refreshToken });
  } catch (e) { logger.error('refresh', { e: e.message }); res.status(500).json({ error: 'Erreur serveur.' }); }
});

api.post('/auth/logout', authenticate, (req, res) => {
  db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?').run(req.user.id);
  res.json({ message: 'Déconnecté.' });
});

api.get('/auth/me', authenticate, (req, res) => {
  res.json(db.prepare('SELECT id, username, email, role, created_at, last_login FROM users WHERE id = ?').get(req.user.id));
});

// ── Candidatures ──────────────────────────────────────────────────────────────
const VALID_JOBS = ['police', 'gendarmerie', 'pompiers', 'samu', 'rth', 'dir', 'livreur', 'civil', 'los-malos', 'el-bravo', 'justice', 'mairie'];

api.post('/applications', authenticate, strictRL, appSchema, vld, (req, res) => {
  const { job_slug, content } = req.body;
  if (!VALID_JOBS.includes(job_slug)) return res.status(400).json({ error: 'Métier invalide.', valid: VALID_JOBS });
  if (db.prepare("SELECT id FROM job_applications WHERE user_id = ? AND job_slug = ? AND status = 'pending'").get(req.user.id, job_slug))
    return res.status(409).json({ error: 'Candidature déjà en cours pour ce métier.' });
  const id = uuidv4();
  db.prepare('INSERT INTO job_applications (id, user_id, job_slug, content) VALUES (?, ?, ?, ?)').run(id, req.user.id, job_slug, content);
  logger.info('Candidature', { userId: req.user.id, job_slug });
  res.status(201).json({ message: 'Candidature envoyée.', id });
});

api.get('/applications/mine', authenticate, (req, res) => {
  res.json(db.prepare('SELECT id, job_slug, status, created_at, reviewed_at FROM job_applications WHERE user_id = ? ORDER BY created_at DESC LIMIT 20').all(req.user.id));
});

api.get('/applications', authenticate, requireRole('staff', 'admin'), pagination, vld, (req, res) => {
  const page = req.query.page || 1, limit = req.query.limit || 20, offset = (page - 1) * limit;
  const status = ['pending', 'accepted', 'refused'].includes(req.query.status) ? req.query.status : 'pending';
  const rows  = db.prepare("SELECT ja.id, ja.job_slug, ja.status, ja.created_at, u.username FROM job_applications ja LEFT JOIN users u ON ja.user_id = u.id WHERE ja.status = ? ORDER BY ja.created_at DESC LIMIT ? OFFSET ?").all(status, limit, offset);
  const total = db.prepare("SELECT COUNT(*) as c FROM job_applications WHERE status = ?").get(status).c;
  res.json({ rows, total, page, limit });
});

api.patch('/applications/:id', authenticate, requireRole('staff', 'admin'), uuidP('id'), vld, (req, res) => {
  const { status } = req.body;
  if (!['accepted', 'refused'].includes(status)) return res.status(400).json({ error: 'Statut invalide.' });
  if (!db.prepare('SELECT id FROM job_applications WHERE id = ?').get(req.params.id)) return res.status(404).json({ error: 'Introuvable.' });
  db.prepare("UPDATE job_applications SET status = ?, reviewed_at = datetime('now'), reviewed_by = ? WHERE id = ?").run(status, req.user.id, req.params.id);
  res.json({ message: `Candidature ${status === 'accepted' ? 'acceptée' : 'refusée'}.` });
});

// ── Updates / News ────────────────────────────────────────────────────────────
api.get('/updates', optAuth, pagination, vld, (req, res) => {
  const page = req.query.page || 1, limit = req.query.limit || 10, offset = (page - 1) * limit;
  const priv  = req.user && ['admin', 'staff'].includes(req.user.role);
  const rows  = db.prepare(`SELECT u.id, u.title, u.tag, u.content, u.created_at, u.published, usr.username as author FROM updates u LEFT JOIN users usr ON u.author_id = usr.id ${priv ? '' : 'WHERE u.published = 1'} ORDER BY u.created_at DESC LIMIT ? OFFSET ?`).all(limit, offset);
  const total = db.prepare(`SELECT COUNT(*) as c FROM updates ${priv ? '' : 'WHERE published = 1'}`).get().c;
  res.json({ updates: rows, total, page, limit });
});

api.get('/updates/:id', optAuth, uuidP('id'), vld, (req, res) => {
  const priv = req.user && ['admin', 'staff'].includes(req.user.role);
  const u = db.prepare(`SELECT u.*, usr.username as author FROM updates u LEFT JOIN users usr ON u.author_id = usr.id WHERE u.id = ? ${priv ? '' : 'AND u.published = 1'}`).get(req.params.id);
  if (!u) return res.status(404).json({ error: 'Introuvable.' });
  res.json(u);
});

api.post('/updates', authenticate, requireRole('admin'), updSchema, vld, (req, res) => {
  const { title, content, tag, published } = req.body;
  const id = uuidv4();
  db.prepare('INSERT INTO updates (id, title, content, tag, author_id, published) VALUES (?, ?, ?, ?, ?, ?)').run(id, title, content, tag || null, req.user.id, published ? 1 : 0);
  res.status(201).json({ message: 'Update créée.', id });
});

api.patch('/updates/:id', authenticate, requireRole('admin'), uuidP('id'), updSchema, vld, (req, res) => {
  if (!db.prepare('SELECT id FROM updates WHERE id = ?').get(req.params.id)) return res.status(404).json({ error: 'Introuvable.' });
  const { title, content, tag, published } = req.body;
  db.prepare("UPDATE updates SET title = ?, content = ?, tag = ?, published = ?, updated_at = datetime('now') WHERE id = ?").run(title, content, tag || null, published ? 1 : 0, req.params.id);
  res.json({ message: 'Update modifiée.' });
});

api.delete('/updates/:id', authenticate, requireRole('admin'), uuidP('id'), vld, (req, res) => {
  if (db.prepare('DELETE FROM updates WHERE id = ?').run(req.params.id).changes === 0) return res.status(404).json({ error: 'Introuvable.' });
  res.json({ message: 'Supprimée.' });
});

// ── Admin ─────────────────────────────────────────────────────────────────────
const adm = express.Router();
adm.use(authenticate, requireRole('admin'));

adm.get('/users', pagination, vld, (req, res) => {
  const page = req.query.page || 1, limit = req.query.limit || 20, offset = (page - 1) * limit;
  res.json({
    users: db.prepare('SELECT id, username, email, role, banned, created_at, last_login, login_count FROM users ORDER BY created_at DESC LIMIT ? OFFSET ?').all(limit, offset),
    total: db.prepare('SELECT COUNT(*) as c FROM users').get().c,
  });
});

adm.patch('/users/:id/role', uuidP('id'), body('role').isIn(['member', 'staff', 'admin']), vld, (req, res) => {
  if (req.params.id === req.user.id) return res.status(400).json({ error: 'Impossible de modifier son propre rôle.' });
  if (!db.prepare('SELECT id FROM users WHERE id = ?').get(req.params.id)) return res.status(404).json({ error: 'Introuvable.' });
  db.prepare('UPDATE users SET role = ? WHERE id = ?').run(req.body.role, req.params.id);
  res.json({ message: 'Rôle mis à jour.' });
});

adm.post('/users/:id/ban', uuidP('id'), body('reason').trim().isLength({ min: 5, max: 300 }).escape(), vld, (req, res) => {
  if (req.params.id === req.user.id) return res.status(400).json({ error: 'Auto-ban impossible.' });
  const u = db.prepare('SELECT id, banned FROM users WHERE id = ?').get(req.params.id);
  if (!u) return res.status(404).json({ error: 'Introuvable.' });
  if (u.banned) return res.status(409).json({ error: 'Déjà banni.' });
  db.transaction(() => {
    db.prepare('UPDATE users SET banned = 1, ban_reason = ? WHERE id = ?').run(req.body.reason, req.params.id);
    db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?').run(req.params.id);
  })();
  logger.warn('Ban', { target: req.params.id, by: req.user.id });
  res.json({ message: 'Banni et déconnecté.' });
});

adm.post('/users/:id/unban', uuidP('id'), vld, (req, res) => {
  if (db.prepare('UPDATE users SET banned = 0, ban_reason = NULL WHERE id = ?').run(req.params.id).changes === 0)
    return res.status(404).json({ error: 'Introuvable.' });
  res.json({ message: 'Débanni.' });
});

adm.get('/stats', (req, res) => res.json({
  users:            db.prepare('SELECT COUNT(*) as c FROM users').get().c,
  banned:           db.prepare('SELECT COUNT(*) as c FROM users WHERE banned = 1').get().c,
  pendingApps:      db.prepare("SELECT COUNT(*) as c FROM job_applications WHERE status = 'pending'").get().c,
  publishedUpdates: db.prepare('SELECT COUNT(*) as c FROM updates WHERE published = 1').get().c,
}));

api.use('/admin', adm);

// ── Montage + health check ────────────────────────────────────────────────────
app.get('/health', (req, res) => res.json({ status: 'ok', ts: new Date().toISOString() }));
app.use('/api/v1', api);

// ══════════════════════════════════════════════════════════════════════════════
//  8. GESTION DES ERREURS
// ══════════════════════════════════════════════════════════════════════════════

app.use((req, res) => res.status(404).json({ error: 'Route introuvable.' }));

app.use((err, req, res, next) => {
  logger.error('Unhandled error', { msg: err.message, path: req.path });
  res.status(err.status || 500).json({ error: err.message || 'Erreur interne.' });
});

// ══════════════════════════════════════════════════════════════════════════════
//  9. DÉMARRAGE
// ══════════════════════════════════════════════════════════════════════════════

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log('\n  ┌──────────────────────────────────────────────┐');
  console.log(`  │  🚀  HOXY RP Backend                          │`);
  console.log(`  │  🔒  API    →  http://localhost:${PORT}/api/v1/  │`);
  console.log(`  │  💚  Health →  http://localhost:${PORT}/health   │`);
  console.log(`  │  🌐  Front  →  ouvre index.html               │`);
  console.log('  └──────────────────────────────────────────────┘\n');
});

process.on('SIGTERM', () => { logger.info('Arrêt propre'); process.exit(0); });
process.on('unhandledRejection', (r) => logger.error('unhandledRejection', { r: String(r) }));
process.on('uncaughtException',  (e) => { logger.error('uncaughtException', { e: e.message }); process.exit(1); });

module.exports = app;
