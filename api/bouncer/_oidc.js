// api/bouncer/_oidc.js — unified-auth client (spec
// unified-auth slice 2, cluster E). hardchats is an oidc-lite
// client of https://auth.casuconsulto.click: authorization
// code + PKCE (S256), state + nonce in a signed pending
// cookie, code exchange with the client secret, id_token
// ES256 verified against the IdP jwks (node crypto), scopes
// from the token response (userinfo confirms principal +
// username; its scope list is estate-wide, intersected with
// this client's allowed scopes only as a fallback).
//
// the property session is opaque, server-side, 24h,
// __Host- cookie carrying principal + username + account +
// scopes + csrf. principal -> irc account mapping is
// server-side config (HARDCHATS_ACCOUNT_MAP json:
// principal_id or username -> account); an accounts:admin
// principal with no mapping acts as the default account; a
// member with no mapping is refused (fail closed) — nobody
// picks their account client-side, and a member can only
// ever act as their mapped account.
//
// env:
//   AUTH_ISSUER                     default https://auth.casuconsulto.click
//   AUTH_CLIENT_ID                  hardchats | hardchats-preview
//   AUTH_CLIENT_HARDCHATS_SECRET    client secret (preview:
//   AUTH_CLIENT_HARDCHATS_PREVIEW_SECRET; AUTH_CLIENT_SECRET overrides)
//   AUTH_REDIRECT_URI               default per client id
//   HARDCHATS_ACCOUNT_MAP           json principal/username -> account
//   HARDCHATS_DEFAULT_ACCOUNT       default 'oz'
//   BOUNCER_UI_SECRET               pending-cookie signing
//                                   (falls back to client secret)
'use strict';
const crypto = require('crypto');

const SESSION_COOKIE = '__Host-hardchats_session';
const PENDING_COOKIE = '__Host-hardchats_pending';
const SESSION_MS = 24 * 60 * 60 * 1000;
const SCOPE_READ = 'hardchats:irc:read';
const SCOPE_WRITE = 'hardchats:irc:write';
const SCOPE_ADMIN = 'hardchats:accounts:admin';
const ALLOWED_SCOPES = [SCOPE_READ, SCOPE_WRITE, SCOPE_ADMIN];

const sessions = new Map(); // sha256(token) -> session
let jwksCache = { keys: new Map(), at: 0 };

function config() {
  const clientId = process.env.AUTH_CLIENT_ID || 'hardchats';
  const preview = clientId.endsWith('-preview');
  const secret = process.env.AUTH_CLIENT_SECRET
    || (preview
      ? process.env.AUTH_CLIENT_HARDCHATS_PREVIEW_SECRET
      : process.env.AUTH_CLIENT_HARDCHATS_SECRET)
    || '';
  return {
    issuer: (process.env.AUTH_ISSUER || 'https://auth.casuconsulto.click')
      .replace(/\/$/, ''),
    clientId,
    secret,
    redirectUri: process.env.AUTH_REDIRECT_URI
      || (preview
        ? 'https://hardchats.preview.casuconsulto.click/auth/callback'
        : 'https://hardchats.casuconsulto.click/auth/callback'),
    signing: process.env.BOUNCER_UI_SECRET || secret,
  };
}

function configured() {
  const c = config();
  return Boolean(c.issuer && c.clientId && c.secret && c.redirectUri);
}

function defaultAccount() {
  return process.env.HARDCHATS_DEFAULT_ACCOUNT || 'oz';
}

function accountMap() {
  try {
    const m = JSON.parse(process.env.HARDCHATS_ACCOUNT_MAP || '{}');
    return m && typeof m === 'object' && !Array.isArray(m) ? m : {};
  } catch {
    return {};
  }
}

// accountFor: mapped account, else admin -> default, else null.
function accountFor(principal, username, scopes) {
  const map = accountMap();
  const mapped = map[principal] || (username && map[username]);
  if (typeof mapped === 'string' && mapped) return mapped;
  if (scopes.includes(SCOPE_ADMIN)) return defaultAccount();
  return null;
}

function scopeMatch(granted, want) {
  if (granted === '*:*') return true;
  const gp = granted.split(':');
  const wp = want.split(':');
  return gp.length === wp.length
    && gp.every((seg, i) => seg === '*' || seg === wp[i]);
}

// accounts:admin implies irc read/write; write never implies
// admin, read never implies write.
function hasScope(scopes, want) {
  return scopes.some((g) => scopeMatch(g, want)
    || (g === SCOPE_ADMIN && (want === SCOPE_READ || want === SCOPE_WRITE)));
}

function intersectScopes(granted) {
  return ALLOWED_SCOPES.filter((want) =>
    granted.some((g) => scopeMatch(g, want)));
}

function audit(principal, action, outcome) {
  console.log(`audit principal=${principal} action=${action} outcome=${outcome}`);
}

function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function timingSafeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function signPending(p) {
  const payload = Buffer.from(JSON.stringify(p)).toString('base64url');
  const sig = crypto.createHmac('sha256', config().signing)
    .update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function readPending(req) {
  const raw = parseCookies(req)[PENDING_COOKIE] || '';
  const [payload, sig] = raw.split('.');
  if (!payload || !sig) return null;
  const want = crypto.createHmac('sha256', config().signing)
    .update(payload).digest('base64url');
  if (!timingSafeEqual(sig, want)) return null;
  try {
    const p = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!p.state || !p.verifier || Date.now() > p.exp) return null;
    return p;
  } catch {
    return null;
  }
}

function cookieHeader(name, value, maxAgeS) {
  return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeS}`;
}

function redirect(res, location, cookies) {
  res.statusCode = 303;
  res.setHeader('Location', location);
  if (cookies && cookies.length) res.setHeader('Set-Cookie', cookies);
  res.setHeader('Cache-Control', 'no-store');
  if (typeof res.end === 'function') res.end('');
  else if (typeof res.send === 'function') res.send('');
}

function sendError(res, status, message) {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.status(status).json({ ok: false, error: message });
}

// GET /auth/login -> 303 to the IdP authorize endpoint.
function handleLogin(req, res) {
  if (!configured()) return sendError(res, 503, 'auth not configured');
  if (sessionFrom(req)) return redirect(res, '/');
  const c = config();
  const p = {
    state: crypto.randomBytes(24).toString('base64url'),
    nonce: crypto.randomBytes(24).toString('base64url'),
    verifier: crypto.randomBytes(48).toString('base64url'),
    exp: Date.now() + 10 * 60 * 1000,
  };
  const challenge = crypto.createHash('sha256').update(p.verifier)
    .digest('base64url');
  const q = new URLSearchParams({
    client_id: c.clientId,
    redirect_uri: c.redirectUri,
    response_type: 'code',
    scope: ['openid', 'profile', ...ALLOWED_SCOPES].join(' '),
    state: p.state,
    nonce: p.nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  });
  return redirect(res, `${c.issuer}/authorize?${q}`,
    [cookieHeader(PENDING_COOKIE, signPending(p), 600)]);
}

async function jwksKey(kid) {
  if (jwksCache.keys.has(kid) && Date.now() - jwksCache.at < 3600e3) {
    return jwksCache.keys.get(kid);
  }
  const res = await fetch(`${config().issuer}/jwks.json`);
  if (!res.ok) throw new Error('jwks unavailable');
  const doc = await res.json();
  const keys = new Map();
  for (const k of doc.keys || []) {
    if (k.kty !== 'EC' || k.crv !== 'P-256') continue;
    try {
      keys.set(k.kid, crypto.createPublicKey({ key: k, format: 'jwk' }));
    } catch { /* skip malformed key */ }
  }
  jwksCache = { keys, at: Date.now() };
  const key = keys.get(kid);
  if (!key) throw new Error('unknown signing key');
  return key;
}

async function verifyIdToken(token, wantNonce) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new Error('malformed id_token');
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  if (header.alg !== 'ES256') throw new Error('id_token alg refused');
  const key = await jwksKey(header.kid);
  const ok = crypto.verify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`),
    { key, dsaEncoding: 'ieee-p1363' },
    Buffer.from(parts[2], 'base64url'));
  if (!ok) throw new Error('id_token signature invalid');
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  const c = config();
  if (claims.iss !== c.issuer || claims.aud !== c.clientId
    || !claims.sub || claims.exp <= Date.now() / 1000
    || (wantNonce && claims.nonce !== wantNonce)) {
    throw new Error('id_token claims refused');
  }
  return claims;
}

// GET /auth/callback?code&state -> session cookie + 303 /.
async function handleCallback(req, res) {
  if (!configured()) return sendError(res, 503, 'auth not configured');
  const clearPending = cookieHeader(PENDING_COOKIE, '', 0);
  const url = new URL(req.url || '/', 'http://localhost');
  const p = readPending(req);
  if (!p || !timingSafeEqual(url.searchParams.get('state') || '', p.state)) {
    audit('-', 'login', 'bad-state');
    res.setHeader('Set-Cookie', clearPending);
    return sendError(res, 401, 'login state mismatch');
  }
  const idpError = url.searchParams.get('error');
  const code = url.searchParams.get('code');
  if (idpError || !code) {
    audit('-', 'login', idpError ? `idp-error:${idpError}` : 'missing-code');
    res.setHeader('Set-Cookie', clearPending);
    return sendError(res, 401, 'login refused by identity provider');
  }
  const c = config();
  let sess;
  try {
    const tokenRes = await fetch(`${c.issuer}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: c.redirectUri,
        client_id: c.clientId,
        client_secret: c.secret,
        code_verifier: p.verifier,
      }),
    });
    const tok = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tok.access_token || !tok.id_token) {
      throw new Error('token exchange refused');
    }
    const claims = await verifyIdToken(tok.id_token, p.nonce);
    const uiRes = await fetch(`${c.issuer}/userinfo`, {
      headers: { Authorization: `Bearer ${tok.access_token}` },
    });
    const ui = await uiRes.json().catch(() => ({}));
    if (!uiRes.ok || !ui.sub || ui.sub !== claims.sub) {
      throw new Error('userinfo mismatch');
    }
    const username = ui.preferred_username || claims.preferred_username || '';
    let scopes = intersectScopes(String(tok.scope || '').split(/\s+/).filter(Boolean));
    if (!scopes.length) scopes = intersectScopes(ui.scopes || []);
    const account = accountFor(ui.sub, username, scopes);
    if (!scopes.length || !account) {
      audit(ui.sub, 'login', !scopes.length ? 'no-hardchats-scope' : 'no-account-mapping');
      res.setHeader('Set-Cookie', clearPending);
      return sendError(res, 403, 'no hardchats account for this principal');
    }
    sess = {
      principal: ui.sub,
      username,
      account,
      scopes,
      csrf: crypto.randomBytes(24).toString('base64url'),
      exp: Date.now() + SESSION_MS,
    };
  } catch (e) {
    audit('-', 'login', 'exchange-failed');
    res.setHeader('Set-Cookie', clearPending);
    return sendError(res, 401, 'login failed');
  }
  const token = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  for (const [k, v] of sessions) if (now > v.exp) sessions.delete(k);
  sessions.set(crypto.createHash('sha256').update(token).digest('base64url'), sess);
  audit(sess.principal, 'login',
    `ok account=${sess.account} scopes=${sess.scopes.join(',')}`);
  return redirect(res, '/', [
    clearPending,
    cookieHeader(SESSION_COOKIE, token, SESSION_MS / 1000),
    // old passcode ui cookie: clear it, never accept it
    'bouncer_session=; Path=/api/bouncer; HttpOnly; Secure; SameSite=Strict; Max-Age=0',
  ]);
}

function sessionFrom(req) {
  if (!configured()) return null;
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token) return null;
  const sess = sessions.get(
    crypto.createHash('sha256').update(token).digest('base64url'));
  if (!sess || Date.now() > sess.exp) return null;
  return sess;
}

function destroySession(req) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (token) {
    sessions.delete(crypto.createHash('sha256').update(token).digest('base64url'));
  }
}

function clearSessionCookie() {
  return cookieHeader(SESSION_COOKIE, '', 0);
}

module.exports = {
  SESSION_COOKIE, PENDING_COOKIE, SESSION_MS,
  SCOPE_READ, SCOPE_WRITE, SCOPE_ADMIN, ALLOWED_SCOPES,
  config, configured, defaultAccount, accountFor, hasScope,
  intersectScopes, audit, timingSafeEqual,
  handleLogin, handleCallback, sessionFrom, destroySession,
  clearSessionCookie,
};
