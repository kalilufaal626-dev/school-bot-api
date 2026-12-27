// Security helpers: settings check, passwords, login tokens, rate limits, input checks.
const crypto = require('crypto');
const { promisify } = require('util');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const { rateLimit, ipKeyGenerator } = require('express-rate-limit');

const scrypt = promisify(crypto.scrypt);

// ─── SETTINGS ────────────────────────────────────────────────────────────────
// Refuse to start with missing secrets: a blank API_KEY would let anyone in.
function requireSettings() {
  const problems = [];
  if (!process.env.API_KEY) problems.push('API_KEY is not set');
  if ((process.env.JWT_SECRET || '').length < 32)
    problems.push('JWT_SECRET must be set to a random value of at least 32 characters');
  if (process.env.JWT_SECRET && process.env.JWT_SECRET === process.env.API_KEY)
    problems.push('JWT_SECRET must be different from API_KEY');
  if (problems.length) throw new Error(`Cannot start: ${problems.join('; ')}`);
}

// Compare secrets without leaking information through timing.
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const digest = (v) => crypto.createHash('sha256').update(v).digest();
  return crypto.timingSafeEqual(digest(a), digest(b));
}

// ─── PASSWORDS ───────────────────────────────────────────────────────────────
// Format: s1$<salt>$<hash>. It is 63 characters, so it fits wherever the old
// 64-character hashes were stored.
async function hashPassword(password) {
  const salt = crypto.randomBytes(12);
  const hash = await scrypt(password, salt, 32);
  return `s1$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}

// Old accounts were hashed with API_KEY mixed in. If API_KEY is ever changed,
// put the previous value in LEGACY_API_KEY or those accounts cannot log in.
function legacyHash(password) {
  const key = process.env.LEGACY_API_KEY || process.env.API_KEY;
  return crypto.createHash('sha256').update(password + key).digest('hex');
}

const DUMMY = `s1$${'A'.repeat(16)}$${'A'.repeat(43)}`;

// Returns { ok, legacy }. With no stored password it still does the slow work,
// so response time does not reveal which emails have accounts.
async function checkPassword(password, stored) {
  if (stored && !stored.startsWith('s1$'))
    return { ok: safeEqual(legacyHash(password), stored.trim()), legacy: true };
  const [, salt, hash] = (stored || DUMMY).split('$');
  const actual = await scrypt(password, Buffer.from(salt, 'base64url'), 32);
  const expected = Buffer.from(hash || '', 'base64url');
  const ok = expected.length === 32 && crypto.timingSafeEqual(actual, expected);
  return { ok: ok && !!stored, legacy: false };
}

const passwordProblem = (pw) =>
  typeof pw !== 'string' || pw.length < 8 ? 'Password must be at least 8 characters'
    : pw.length > 200 ? 'Password is too long' : null;

// ─── LOGIN TOKENS (signed) ───────────────────────────────────────────────────
const signToken = (id, account_type) =>
  jwt.sign({ account_type }, process.env.JWT_SECRET, {
    subject: String(id), expiresIn: '12h', issuer: 'school-api', algorithm: 'HS256'
  });

const readToken = (token) =>
  jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'], issuer: 'school-api' });

// ─── CORS + HEADERS ──────────────────────────────────────────────────────────
const allowedOrigins = () =>
  (process.env.ALLOWED_ORIGINS || 'https://school-demo-com.vercel.app')
    .split(',').map(s => s.trim().replace(/\/$/, '')).filter(Boolean);

function cors(req, res, next) {
  const origin = req.headers.origin;
  res.vary('Origin');
  if (origin && allowedOrigins().includes(origin)) {
    res.header('Access-Control-Allow-Origin', origin);
    res.header('Access-Control-Allow-Headers', 'Content-Type, x-api-key, Authorization');
    res.header('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
}

// The portal pages use inline scripts, styles and onclick handlers.
const headers = helmet({
  contentSecurityPolicy: {
    directives: {
      scriptSrc: ["'self'", "'unsafe-inline'"],
      scriptSrcAttr: ["'unsafe-inline'"],
      connectSrc: ["'self'", 'https:']
    }
  }
});

// ─── RATE LIMITS ─────────────────────────────────────────────────────────────
const limiter = (options, error) =>
  rateLimit({ standardHeaders: true, legacyHeaders: false, message: { error }, ...options });

const MINUTE = 60 * 1000;
const tooMany = 'Too many attempts. Please wait 15 minutes and try again.';

// A school often shares one internet address, so the tight limit is per person.
const loginLimits = () => [
  limiter({ windowMs: 15 * MINUTE, limit: 100, skipSuccessfulRequests: true }, tooMany),
  limiter({
    windowMs: 15 * MINUTE, limit: 10, skipSuccessfulRequests: true,
    keyGenerator: (req) =>
      `${ipKeyGenerator(req.ip)}|${String(req.body?.email || '').trim().toLowerCase().slice(0, 200)}`
  }, tooMany)
];
const signupLimit = () =>
  limiter({ windowMs: 60 * MINUTE, limit: 40 }, 'Too many sign-ups. Please try again later.');
const setupLimit = () => limiter({ windowMs: 60 * MINUTE, limit: 5 }, 'Too many attempts.');
const generalLimit = () =>
  limiter({ windowMs: MINUTE, limit: 600 }, 'Too many requests. Please slow down.');

// ─── INPUT CHECKS ────────────────────────────────────────────────────────────
// The portal places these values into its pages, so reject anything that could
// run as code there. Names and labels also end up inside onclick attributes.
const FREE_TEXT = new Set(['message', 'title', 'note', 'notes', 'reason', 'description']);
const SECRETS = new Set(['password', 'secret']);
const EMAIL = /^[^\s@<>"'`\\&()]+@[^\s@<>"'`\\&()]+\.[^\s@<>"'`\\&()]+$/;

const LISTS = new Set(['attendance', 'courses']);

function inputProblem(value, key = '', top = true) {
  if (value && typeof value === 'object') {
    // Lists and objects are only valid where the API expects them; anywhere
    // else they would be stored as JSON text and skip the checks below.
    if (Array.isArray(value) ? !LISTS.has(key) : !top && key !== 'attendance')
      return `${key} must be a single value`;
    const entries = Array.isArray(value) ? value.map(v => [key, v]) : Object.entries(value);
    for (const [k, v] of entries) {
      if (Array.isArray(v) && !top) return `${k} must be a single value`;
      if (v && typeof v === 'object' && !Array.isArray(v) && !Array.isArray(value))
        return `${k} must be a single value`;
      const p = inputProblem(v, k, false);
      if (p) return p;
    }
  } else if (SECRETS.has(key)) {
    if (value !== undefined && typeof value !== 'string') return `${key} must be text`;
  } else if (typeof value === 'string') {
    if (value.length > (FREE_TEXT.has(key) ? 5000 : 300)) return `${key} is too long`;
    if (/[<>\0]/.test(value)) return `${key} cannot contain < or >`;
    if (!FREE_TEXT.has(key) && /["\\`]|&[#a-z]/i.test(value))
      return `${key} contains characters that are not allowed`;
    if (/(^|_)email$/.test(key) && value.trim() && !EMAIL.test(value.trim()))
      return 'Please enter a valid email address';
  }
  return null;
}

function checkBody(req, res, next) {
  req.body ??= {};
  if (typeof req.body !== 'object' || Array.isArray(req.body))
    return res.status(400).json({ error: 'Request body must be a JSON object' });
  const problem = inputProblem(req.body);
  if (problem) return res.status(400).json({ error: problem });
  next();
}

// Never let password hashes reach the audit log or its readers.
function redact(record) {
  if (!record || typeof record !== 'object') return record;
  const { password, ...rest } = record;
  return rest;
}

module.exports = {
  requireSettings, safeEqual, hashPassword, checkPassword, passwordProblem,
  signToken, readToken, cors, headers, loginLimits, signupLimit, setupLimit,
  generalLimit, checkBody, redact
};
