// relay/harness.js — 343-harness api route (api.casuconsulto.click).
// dec 16 2026 as casu-deck prompt route; jan 2 2027 auth replaced:
// unified-auth api tokens only (oz call, drop-same-pass).
//
// public surface (api.casuconsulto.click, caddy handle /harness* ->
// this relay on 127.0.0.1:8027):
//   POST /harness/v1/chat/completions
//   GET  /harness/health
//   GET  /harness/v1/models
// nothing else: /usage and /quota stay box-local, unknown paths 404.
//
// auth: bearer is a unified-auth api token minted in
// auth.casuconsulto.click/account (named service principal,
// enumerated scopes). every request introspects at the issuer as
// this relay's own client (AUTH_CLIENT_ID hardchats +
// AUTH_CLIENT_HARDCHATS_SECRET, already in relay.env for the
// bouncer oidc client; introspect accepts api tokens presented to
// any authenticated resource client). scope harness:inference:use
// required; same-length segment wildcards (harness:inference:*,
// harness:*:use) accepted, *:* never honored here. inactive /
// expired / revoked / wrong scope -> 401 unauthorized, no detail.
// issuer unreachable or relay unconfigured -> 503 auth_unavailable
// (fail closed, never a local fallback). dropped jan 2 2027: deck
// session bearer (verifySession) and shared HARNESS_DECK_TOKEN —
// casu-deck prompt dispatch and the cors toy callers break until
// they present a minted harness:inference:use token.
//
// upstream: HARNESS_UPSTREAM_URL, default http://127.0.0.1:18085
// (ec2 harness.service loopback; the cloudzy leg died with the
// migration). relay sends the harness operator bearer server-side
// (HARNESS_API_TOKEN env), never the caller's token.
//
// caps (env config; this route spends provider quota). defaults
// raised jan 2 2027 for operator-class callers — tacitus
// inference, not oz law, tune by env:
//   HARNESS_MAX_BODY_BYTES   262144  request body cap -> 413
//   HARNESS_MAX_TOKENS_CAP   4096    max_tokens clamped to this
//                                    (absent -> set to the cap;
//                                    clamped -> X-Harness-Max-Tokens-Capped)
//   HARNESS_RATE_PER_MIN     30      completions/min per principal -> 429
//   HARNESS_DAILY_CAP        2000    completions/day per principal -> 429
//   HARNESS_TIMEOUT_MS       180000  upstream timeout -> 504
// counters key on the introspected principal (sub), in-memory: a
// relay restart resets them. spend guard, not accounting — the
// harness ledger is accounting.
//
// caller headers are set here, never trusted from the client:
// X-Harness-Client: api:<introspected client_id>,
// X-Harness-User: <principal sub>. routing hints forwarded as
// headers: X-Prompt-Routing-Class (decision|chat|tool, validated,
// anything else dropped) -> X-Harness-Routing-Class, and
// X-Prompt-Local-First (true|1) -> X-Harness-Local-First: true.
//
// cors (oz approved dec 18 2026): browser toys call this route
// cross-origin, so preflight answers without auth and actual
// responses carry access-control-allow-origin — exact allowlist
// only, no wildcard. cors is not a credential; completions still
// require a scoped api token.
//
// errors are openai-shaped {error:{message,type,code,...}}, never
// fake success: 401 unauthorized, 503 auth_unavailable, 413
// body_too_large, 429 rate_cap|daily_cap naming the cap, 400
// bad_request / streaming_not_supported (no streaming in v1), 502
// harness_unavailable, 504 harness_timeout with elapsed_ms.
// provider/harness errors pass through with their status and body;
// a non-json upstream error is wrapped with a truncated summary.
'use strict';

function envInt(name, fallback) {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function config() {
  return {
    upstream: (process.env.HARNESS_UPSTREAM_URL || 'http://127.0.0.1:18085').replace(/\/$/, ''),
    upstreamToken: (process.env.HARNESS_API_TOKEN || '').trim(),
    issuer: (process.env.AUTH_ISSUER || 'https://auth.casuconsulto.click').replace(/\/$/, ''),
    clientId: process.env.AUTH_CLIENT_ID || 'hardchats',
    clientSecret: process.env.AUTH_CLIENT_SECRET
      || (process.env.AUTH_CLIENT_ID === 'hardchats-preview'
        ? process.env.AUTH_CLIENT_HARDCHATS_PREVIEW_SECRET
        : process.env.AUTH_CLIENT_HARDCHATS_SECRET)
      || '',
    maxBody: envInt('HARNESS_MAX_BODY_BYTES', 262144),
    maxTokensCap: envInt('HARNESS_MAX_TOKENS_CAP', 4096),
    ratePerMin: envInt('HARNESS_RATE_PER_MIN', 30),
    dailyCap: envInt('HARNESS_DAILY_CAP', 2000),
    timeoutMs: envInt('HARNESS_TIMEOUT_MS', 180000),
  };
}

// ------------------------------------------------------------- auth ---
const REQUIRED_SCOPE = 'harness:inference:use';

// same-length segment wildcard match (estate scopeAllowed shape),
// minus *:* — inference spend never rides a wildcard-everything.
function scopeGranted(granted, wanted) {
  const w = wanted.split(':');
  for (const g of granted || []) {
    const gp = String(g).split(':');
    if (gp.length !== w.length) continue;
    if (gp.every((seg, i) => seg === '*' || seg === w[i])) return true;
  }
  return false;
}

// bearer -> introspection at the issuer. returns
// {principal, clientId} or {error: 401|503}. introspect shape
// (deploy-budget auth index.js): {active, sub, client_id, scope
// (space-joined), exp, iat, token_type} or {active:false}.
async function authenticate(req, cfg) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return { error: 401 };
  const presented = auth.slice(7).trim();
  if (!presented) return { error: 401 };
  if (!cfg.clientSecret) return { error: 503 };
  let data;
  try {
    const r = await fetch(`${cfg.issuer}/introspect`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        token: presented,
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
      }),
      signal: AbortSignal.timeout(5000),
    });
    if (!r.ok) return { error: 503 };
    data = await r.json();
  } catch {
    return { error: 503 };
  }
  if (!data || data.active !== true || !data.sub) return { error: 401 };
  const scopes = String(data.scope || '').split(/\s+/).filter(Boolean);
  if (!scopeGranted(scopes, REQUIRED_SCOPE)) return { error: 401 };
  return { principal: String(data.sub), clientId: String(data.client_id || 'api') };
}

// ------------------------------------------------------------- caps ---
const minuteHits = new Map(); // key -> [timestamps]
const dayHits = new Map();    // key -> {day, count}

function checkCaps(key, cfg, now) {
  const day = new Date(now).toISOString().slice(0, 10);
  const d = dayHits.get(key);
  if (d && d.day === day && d.count >= cfg.dailyCap) {
    return { code: 'daily_cap', limit: cfg.dailyCap, window: 'day' };
  }
  const hits = (minuteHits.get(key) || []).filter((t) => now - t < 60000);
  minuteHits.set(key, hits);
  if (hits.length >= cfg.ratePerMin) {
    return { code: 'rate_cap', limit: cfg.ratePerMin, window: 'minute' };
  }
  return null;
}

function recordDispatch(key, now) {
  const day = new Date(now).toISOString().slice(0, 10);
  const d = dayHits.get(key);
  if (!d || d.day !== day) dayHits.set(key, { day, count: 1 });
  else d.count++;
  const hits = minuteHits.get(key) || [];
  hits.push(now);
  minuteHits.set(key, hits);
}

// ------------------------------------------------------------- cors ---
const CORS_ORIGINS = new Set([
  'https://suno-art-dice.toys.casuconsulto.click',
  'https://ozmos343.github.io',
]);

// returns the allowlisted origin or null. exact match only: no
// wildcard, no suffix matching, no other origins.
function corsOrigin(req) {
  const origin = req.headers.origin;
  return origin && CORS_ORIGINS.has(origin) ? origin : null;
}

// ------------------------------------------------------------- http ---
function sendError(res, status, code, message, extra) {
  const body = JSON.stringify({
    error: Object.assign({ message, type: code, code }, extra || {}),
  });
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readBody(req, maxBody) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let over = false;
    req.on('data', (c) => {
      size += c.length;
      // over cap: stop buffering but keep draining so the 413 can
      // still be written on this socket; hard-stop a runaway body.
      if (size > maxBody) over = true;
      if (size > Math.max(maxBody * 4, 16 * 1024 * 1024)) req.destroy();
      if (!over) chunks.push(c);
    });
    req.on('end', () => {
      if (over) {
        return reject(Object.assign(new Error('body too large'), { code: 'body_too_large' }));
      }
      resolve(Buffer.concat(chunks));
    });
    req.on('error', reject);
  });
}

function upstreamHeaders(req, cfg, caller) {
  const headers = {
    'X-Harness-Client': 'api:' + caller.clientId,
    'X-Harness-User': caller.principal,
  };
  if (cfg.upstreamToken) headers['Authorization'] = 'Bearer ' + cfg.upstreamToken;
  const cls = String(req.headers['x-prompt-routing-class'] || '').toLowerCase();
  if (cls === 'decision' || cls === 'chat' || cls === 'tool') {
    headers['X-Harness-Routing-Class'] = cls;
    headers['X-Prompt-Routing-Class'] = cls;
  }
  const localFirst = String(req.headers['x-prompt-local-first'] || '').toLowerCase();
  if (localFirst === 'true' || localFirst === '1') {
    headers['X-Harness-Local-First'] = 'true';
    headers['X-Prompt-Local-First'] = 'true';
  }
  return headers;
}

async function proxy(req, res, cfg, caller, upstreamPath, body, extraHeaders) {
  const started = Date.now();
  const timeoutMs = req.method === 'GET' ? Math.min(cfg.timeoutMs, 30000) : cfg.timeoutMs;
  let upstream;
  try {
    upstream = await fetch(cfg.upstream + upstreamPath, {
      method: req.method,
      headers: Object.assign(upstreamHeaders(req, cfg, caller), extraHeaders || {}),
      body: body === undefined ? undefined : body,
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const elapsed = Date.now() - started;
    if (err && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
      return sendError(res, 504, 'harness_timeout',
        `harness did not answer within ${timeoutMs}ms`, { elapsed_ms: elapsed });
    }
    return sendError(res, 502, 'harness_unavailable',
      'harness unreachable', { elapsed_ms: elapsed });
  }
  const text = await upstream.text();
  const elapsed = Date.now() - started;
  if (upstream.ok) {
    const headers = {
      'Content-Type': upstream.headers.get('content-type') || 'application/json',
      'Cache-Control': 'no-store',
      'X-Harness-Elapsed-Ms': String(elapsed),
    };
    if (extraHeaders && extraHeaders['X-Harness-Max-Tokens-Capped']) {
      headers['X-Harness-Max-Tokens-Capped'] = extraHeaders['X-Harness-Max-Tokens-Capped'];
    }
    res.writeHead(upstream.status, headers);
    return res.end(text);
  }
  // provider/harness error: pass through status + body when it is
  // json (openai-shaped or provider state summary); wrap otherwise.
  let parsed = null;
  try { parsed = JSON.parse(text); } catch { parsed = null; }
  if (parsed && typeof parsed === 'object') {
    res.writeHead(upstream.status, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'X-Harness-Elapsed-Ms': String(elapsed),
    });
    return res.end(text);
  }
  return sendError(res, 502, 'harness_unavailable',
    `harness error ${upstream.status}: ${text.slice(0, 200)}`,
    { elapsed_ms: elapsed, upstream_status: upstream.status });
}

// ------------------------------------------------------------- route ---
const ROUTES = {
  'GET /harness/health': '/health',
  'GET /harness/v1/models': '/v1/models',
  'POST /harness/v1/chat/completions': '/v1/chat/completions',
};
const KNOWN_PATHS = new Set([
  ...Object.keys(ROUTES).map((k) => k.split(' ')[1]),
]);

async function handleHarness(req, res, url) {
  const cfg = config();
  // cors headers ride every response to an allowlisted origin
  // (setHeader survives the later writeHead calls); disallowed or
  // absent origins get nothing, exactly as before.
  const origin = corsOrigin(req);
  if (origin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  // preflight: no auth (browsers send it credential-free), known
  // paths only. disallowed origin still gets a bare 204 — without
  // access-control-allow-origin the browser blocks it, which is
  // the enforcement.
  if (req.method === 'OPTIONS' && KNOWN_PATHS.has(url.pathname)) {
    if (origin) {
      res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'authorization, content-type');
      res.setHeader('Access-Control-Max-Age', '86400');
    }
    res.writeHead(204);
    return res.end();
  }
  const caller = await authenticate(req, cfg);
  if (caller.error === 503) {
    return sendError(res, 503, 'auth_unavailable', 'auth unavailable');
  }
  if (caller.error) return sendError(res, 401, 'unauthorized', 'unauthorized');
  const key = 'principal:' + caller.principal;
  if (!KNOWN_PATHS.has(url.pathname)) {
    return sendError(res, 404, 'not_found', 'unknown harness route');
  }
  const upstreamPath = ROUTES[`${req.method} ${url.pathname}`];
  if (!upstreamPath) {
    res.setHeader('Allow', url.pathname.endsWith('completions') ? 'POST' : 'GET');
    return sendError(res, 405, 'method_not_allowed', 'method not allowed');
  }
  if (req.method === 'GET') return proxy(req, res, cfg, caller, upstreamPath);

  // POST completions: body cap, shape, token cap, dispatch caps.
  let raw;
  try {
    raw = await readBody(req, cfg.maxBody);
  } catch (err) {
    if (err && err.code === 'body_too_large') {
      return sendError(res, 413, 'body_too_large',
        `request body exceeds ${cfg.maxBody} bytes`, { limit: cfg.maxBody });
    }
    return sendError(res, 400, 'bad_request', 'could not read request body');
  }
  let payload;
  try {
    payload = JSON.parse(raw.toString('utf8'));
  } catch {
    return sendError(res, 400, 'bad_request', 'request body is not json');
  }
  if (!payload || typeof payload !== 'object' || !Array.isArray(payload.messages)) {
    return sendError(res, 400, 'bad_request', 'messages array required');
  }
  if (payload.stream) {
    return sendError(res, 400, 'streaming_not_supported',
      'streaming is not supported on this route');
  }
  const extraHeaders = { 'Content-Type': 'application/json' };
  const requested = Number(payload.max_tokens);
  if (!Number.isFinite(requested) || requested <= 0 || requested > cfg.maxTokensCap) {
    if (Number.isFinite(requested) && requested > cfg.maxTokensCap) {
      extraHeaders['X-Harness-Max-Tokens-Capped'] = String(cfg.maxTokensCap);
    }
    payload.max_tokens = cfg.maxTokensCap;
  }
  const cap = checkCaps(key, cfg, Date.now());
  if (cap) {
    return sendError(res, 429, cap.code,
      `${cap.code}: ${cap.limit} dispatches per ${cap.window}`,
      { limit: cap.limit, window: cap.window });
  }
  recordDispatch(key, Date.now());
  return proxy(req, res, cfg, caller, upstreamPath, JSON.stringify(payload), extraHeaders);
}

module.exports = { handleHarness, config, _caps: { minuteHits, dayHits } };
