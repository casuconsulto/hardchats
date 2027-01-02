// harness route checks: auth = unified-auth api token introspection
// (jan 2 2027; deck session bearer + HARNESS_DECK_TOKEN dropped,
// pinned below), per-principal caps, caller/routing headers, error
// shapes, no /usage exposure. stub upstream + stub issuer speaking
// the real introspect shape ({active, sub, client_id, scope, exp,
// iat, token_type} / {active:false}), no network beyond loopback.
// run: node tests/test-harness-route.js
'use strict';
const assert = require('node:assert');
const http = require('node:http');

process.env.BOUNCER_UI_SECRET = 'test-secret';
process.env.HARNESS_DECK_TOKEN = 'deck-test-token'; // must be refused now
process.env.BOUNCER_MCP_TOKEN = 'mcp-test-token';
process.env.AUTH_CLIENT_HARDCHATS_SECRET = 'relay-client-secret';
process.env.HARNESS_RATE_PER_MIN = '3';
process.env.HARNESS_DAILY_CAP = '100';
process.env.HARNESS_MAX_TOKENS_CAP = '64';
process.env.HARNESS_MAX_BODY_BYTES = '1024';

const lib = require('../api/bouncer/_lib');
const { handleHarness } = require('../relay/harness');

let lastUpstream = null;
let upstreamMode = 'ok';
const upstream = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    lastUpstream = { method: req.method, url: req.url, headers: req.headers,
      body: Buffer.concat(chunks).toString('utf8') };
    if (upstreamMode === 'provider-error') {
      res.writeHead(503, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: { message: 'all providers cooling', type: 'provider_error', code: 'providers_exhausted' } }));
    }
    if (upstreamMode === 'hang') return; // never answers
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (req.url === '/health') return res.end(JSON.stringify({ status: 'ok' }));
    if (req.url === '/v1/models') return res.end(JSON.stringify({ data: [{ id: 'm1' }] }));
    return res.end(JSON.stringify({ id: 'chatcmpl-1', model: 'm1',
      choices: [{ message: { role: 'assistant', content: 'hi' } }],
      usage: { total_tokens: 3 } }));
  });
});

// stub issuer: token -> introspect body. client auth checked so the
// relay presenting wrong resource credentials fails the test.
const TOKENS = {
  'tok-operator': { active: true, sub: 'svc-corebump-operator',
    client_id: 'api', scope: 'harness:inference:use',
    exp: 4102444800, iat: 1798876800, token_type: 'Bearer' },
  'tok-second': { active: true, sub: 'svc-second',
    client_id: 'api', scope: 'harness:inference:*',
    exp: 4102444800, iat: 1798876800, token_type: 'Bearer' },
  'tok-wrong-scope': { active: true, sub: 'svc-shell-only',
    client_id: 'api', scope: 'harness:shell:use',
    exp: 4102444800, iat: 1798876800, token_type: 'Bearer' },
  'tok-third': { active: true, sub: 'svc-third',
    client_id: 'api', scope: 'harness:inference:use',
    exp: 4102444800, iat: 1798876800, token_type: 'Bearer' },
  'tok-revoked': { active: false },
};
let issuerMode = 'ok';
const issuer = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    if (issuerMode === 'down') { req.socket.destroy(); return; }
    const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
    assert.strictEqual(req.url, '/introspect');
    assert.strictEqual(form.get('client_id'), 'hardchats');
    assert.strictEqual(form.get('client_secret'), 'relay-client-secret');
    const body = TOKENS[form.get('token')] || { active: false };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  });
});

function call(server, method, path, headers, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: server.address().port,
      method, path, headers: headers || {} }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

(async () => {
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  await new Promise((r) => issuer.listen(0, '127.0.0.1', r));
  process.env.HARNESS_UPSTREAM_URL = `http://127.0.0.1:${upstream.address().port}`;
  process.env.AUTH_ISSUER = `http://127.0.0.1:${issuer.address().port}`;
  const server = http.createServer((req, res) =>
    handleHarness(req, res, new URL(req.url, 'http://localhost')));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));

  const session = lib.signSession(Date.now() + 60000);
  const asSession = { Authorization: 'Bearer tok-operator' };
  const asDeck = { Authorization: 'Bearer tok-second' };
  const asLegacySession = { Authorization: `Bearer ${session}` };
  const asLegacyDeck = { Authorization: 'Bearer deck-test-token' };
  const completion = JSON.stringify({ model: 'm1', max_tokens: 8,
    messages: [{ role: 'user', content: 'hi' }] });

  // unauthed + garbage + mcp token + legacy deck session bearer +
  // legacy HARNESS_DECK_TOKEN + revoked + wrong scope: 401, no detail
  for (const h of [{}, { Authorization: 'Bearer nope' },
                   { Authorization: 'Bearer mcp-test-token' },
                   asLegacySession, asLegacyDeck,
                   { Authorization: 'Bearer tok-revoked' },
                   { Authorization: 'Bearer tok-wrong-scope' }]) {
    const r = await call(server, 'GET', '/harness/health', h);
    assert.strictEqual(r.status, 401);
    assert.strictEqual(JSON.parse(r.body).error.code, 'unauthorized');
  }
  // authed health + models; attribution from introspected principal
  let r = await call(server, 'GET', '/harness/health', asSession);
  assert.strictEqual(r.status, 200);
  assert.strictEqual(lastUpstream.url, '/health');
  assert.strictEqual(lastUpstream.headers['x-harness-client'], 'api:api');
  assert.strictEqual(lastUpstream.headers['x-harness-user'], 'svc-corebump-operator');
  r = await call(server, 'GET', '/harness/v1/models', asDeck);
  assert.strictEqual(r.status, 200);
  assert.strictEqual(lastUpstream.url, '/v1/models');
  // /usage not exposed
  r = await call(server, 'GET', '/harness/usage', asDeck);
  assert.strictEqual(r.status, 404);
  r = await call(server, 'GET', '/harness/v1/chat/completions', asDeck);
  assert.strictEqual(r.status, 405);
  // completion: routing headers forwarded, client caller headers overridden
  r = await call(server, 'POST', '/harness/v1/chat/completions',
    Object.assign({ 'Content-Type': 'application/json',
      'X-Prompt-Routing-Class': 'decision', 'X-Prompt-Local-First': 'true',
      'X-Harness-Client': 'spoofed', 'X-Harness-User': 'spoofed' }, asSession),
    completion);
  assert.strictEqual(r.status, 200);
  assert.strictEqual(lastUpstream.headers['x-harness-client'], 'api:api');
  assert.strictEqual(lastUpstream.headers['x-harness-user'], 'svc-corebump-operator');
  assert.strictEqual(lastUpstream.headers['x-harness-routing-class'], 'decision');
  assert.strictEqual(lastUpstream.headers['x-harness-local-first'], 'true');
  assert.strictEqual(JSON.parse(lastUpstream.body).max_tokens, 8);
  // invalid routing class dropped; max_tokens clamped + named
  r = await call(server, 'POST', '/harness/v1/chat/completions',
    Object.assign({ 'X-Prompt-Routing-Class': 'bogus' }, asSession),
    JSON.stringify({ max_tokens: 99999, messages: [{ role: 'user', content: 'x' }] }));
  assert.strictEqual(r.status, 200);
  assert.strictEqual(lastUpstream.headers['x-harness-routing-class'], undefined);
  assert.strictEqual(JSON.parse(lastUpstream.body).max_tokens, 64);
  assert.strictEqual(r.headers['x-harness-max-tokens-capped'], '64');
  // streaming refused honestly; body cap; bad json
  r = await call(server, 'POST', '/harness/v1/chat/completions', asDeck,
    JSON.stringify({ stream: true, messages: [] }));
  assert.strictEqual(r.status, 400);
  assert.strictEqual(JSON.parse(r.body).error.code, 'streaming_not_supported');
  r = await call(server, 'POST', '/harness/v1/chat/completions', asDeck,
    JSON.stringify({ messages: [{ role: 'user', content: 'x'.repeat(2000) }] }));
  assert.strictEqual(r.status, 413);
  r = await call(server, 'POST', '/harness/v1/chat/completions', asDeck, 'not json');
  assert.strictEqual(r.status, 400);
  // rate cap: session already used 2, one more ok, next 429 naming cap
  r = await call(server, 'POST', '/harness/v1/chat/completions', asSession, completion);
  assert.strictEqual(r.status, 200);
  r = await call(server, 'POST', '/harness/v1/chat/completions', asSession, completion);
  assert.strictEqual(r.status, 429);
  assert.strictEqual(JSON.parse(r.body).error.code, 'rate_cap');
  // per-principal caps: operator is capped, second principal is not
  r = await call(server, 'POST', '/harness/v1/chat/completions', asDeck, completion);
  assert.strictEqual(r.status, 200);
  assert.strictEqual(lastUpstream.headers['x-harness-user'], 'svc-second');
  // issuer down: fail closed 503, never a local fallback
  issuerMode = 'down';
  r = await call(server, 'GET', '/harness/health', asSession);
  assert.strictEqual(r.status, 503);
  assert.strictEqual(JSON.parse(r.body).error.code, 'auth_unavailable');
  issuerMode = 'ok';
  // provider error passes through
  upstreamMode = 'provider-error';
  r = await call(server, 'POST', '/harness/v1/chat/completions', asDeck, completion);
  assert.strictEqual(r.status, 503);
  assert.strictEqual(JSON.parse(r.body).error.code, 'providers_exhausted');
  upstreamMode = 'ok';
  // cors (dec 18 2026): exact allowlist, preflight without auth,
  // headers on success + error, auth unchanged.
  for (const origin of ['https://suno-art-dice.toys.casuconsulto.click',
                        'https://ozmos343.github.io']) {
    r = await call(server, 'OPTIONS', '/harness/v1/chat/completions',
      { Origin: origin, 'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'authorization, content-type' });
    assert.strictEqual(r.status, 204);
    assert.strictEqual(r.headers['access-control-allow-origin'], origin);
    assert.strictEqual(r.headers['access-control-allow-methods'], 'POST, OPTIONS');
    assert.strictEqual(r.headers['access-control-allow-headers'],
      'authorization, content-type');
  }
  // disallowed origin: preflight gets no acao, actual gets none either
  r = await call(server, 'OPTIONS', '/harness/v1/chat/completions',
    { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'POST' });
  assert.strictEqual(r.headers['access-control-allow-origin'], undefined);
  r = await call(server, 'POST', '/harness/v1/chat/completions',
    { Origin: 'https://evil.example' }, completion);
  assert.strictEqual(r.status, 401);
  assert.strictEqual(r.headers['access-control-allow-origin'], undefined);
  // allowlisted origin, no/invalid token: still 401, but readable
  for (const h of [{}, { Authorization: 'Bearer nope' }]) {
    r = await call(server, 'POST', '/harness/v1/chat/completions',
      Object.assign({ Origin: 'https://ozmos343.github.io' }, h), completion);
    assert.strictEqual(r.status, 401);
    assert.strictEqual(r.headers['access-control-allow-origin'],
      'https://ozmos343.github.io');
  }
  // allowlisted origin, valid token: success carries acao
  r = await call(server, 'POST', '/harness/v1/chat/completions',
    Object.assign({ Origin: 'https://suno-art-dice.toys.casuconsulto.click',
      'Content-Type': 'application/json' }, asDeck), completion);
  assert.strictEqual(r.status, 200);
  assert.strictEqual(r.headers['access-control-allow-origin'],
    'https://suno-art-dice.toys.casuconsulto.click');
  // no origin header: unchanged, no cors headers
  r = await call(server, 'GET', '/harness/health', asDeck);
  assert.strictEqual(r.status, 200);
  assert.strictEqual(r.headers['access-control-allow-origin'], undefined);
  // toy passcode login removed in the unified-auth cutover:
  // /harness/auth is not a route anymore (401 unauthed, 404 authed)
  r = await call(server, 'POST', '/harness/auth',
    { Origin: 'https://suno-art-dice.toys.casuconsulto.click',
      'Content-Type': 'application/json' },
    JSON.stringify({ passcode: 'whatever' }));
  assert.strictEqual(r.status, 401);
  r = await call(server, 'POST', '/harness/auth', asDeck,
    JSON.stringify({ passcode: 'whatever' }));
  assert.strictEqual(r.status, 404);
  // old bouncer_session cookie never authenticates the harness
  r = await call(server, 'GET', '/harness/health',
    { Cookie: `bouncer_session=${lib.signSession(Date.now() + 60000)}` });
  assert.strictEqual(r.status, 401);
  // timeout -> 504 with elapsed
  process.env.HARNESS_TIMEOUT_MS = '300';
  upstreamMode = 'hang';
  r = await call(server, 'POST', '/harness/v1/chat/completions',
    { Authorization: 'Bearer tok-third' }, completion);
  assert.strictEqual(r.status, 504);
  assert.strictEqual(JSON.parse(r.body).error.code, 'harness_timeout');
  assert.ok(JSON.parse(r.body).error.elapsed_ms >= 250);
  upstreamMode = 'ok';
  delete process.env.HARNESS_TIMEOUT_MS;
  // unreachable -> 502
  process.env.HARNESS_UPSTREAM_URL = 'http://127.0.0.1:1';
  r = await call(server, 'GET', '/harness/health',
    { Authorization: 'Bearer tok-third' });
  assert.strictEqual(r.status, 502);
  assert.strictEqual(JSON.parse(r.body).error.code, 'harness_unavailable');

  server.close();
  upstream.close();
  issuer.close();
  console.log('harness route: all checks passed');
})().catch((e) => { console.error(e); process.exit(1); });
