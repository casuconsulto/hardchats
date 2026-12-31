// unified-auth cutover tests (slice 2 cluster E): synthetic
// IdP stub (ES256, /token /userinfo /jwks.json), login
// redirect + PKCE, callback session, scope matrix, member A
// cannot act as account B, old bouncer_session cookie
// refused, deck bearer session still accepted, csrf.
//
// usage: node tests/test-oidc-auth.js (exit 0 = all pass)
'use strict';
const crypto = require('crypto');
const http = require('http');
const path = require('path');

const HC = path.join(__dirname, '..');
process.env.BOUNCER_UI_SECRET = 'test-deck-secret';
process.env.AUTH_CLIENT_ID = 'hardchats';
process.env.AUTH_CLIENT_HARDCHATS_SECRET = 'test-client-secret';
process.env.HARDCHATS_ACCOUNT_MAP = JSON.stringify({
  'principal-a': 'alice', 'principal-b': 'bob',
});
process.env.HARDCHATS_DEFAULT_ACCOUNT = 'oz';

const lib = require(path.join(HC, 'api', 'bouncer', '_lib'));
const oidc = require(path.join(HC, 'api', 'bouncer', '_oidc'));
const authHandler = require(path.join(HC, 'api', 'bouncer', '_auth'));
const bownserToken = require(path.join(HC, 'api', 'bouncer', '_bownser-token'));

const results = [];
function check(name, ok, extra) {
  results.push([name, Boolean(ok)]);
  if (!ok) console.error('FAIL', name, extra || '');
}
function mockRes() {
  return {
    headers: {}, body: '', statusCode: 0,
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    status(c) { this.statusCode = c; return this; },
    json(o) { this.body = JSON.stringify(o); return this; },
    send(b) { this.body = b; return this; },
    end(b) { this.body = b || ''; return this; },
  };
}

// --- synthetic IdP ---
const { publicKey, privateKey } = crypto.generateKeyPairSync('ec',
  { namedCurve: 'P-256' });
let stub = { sub: 'principal-oz', username: 'oz', scopes: [], challenge: '', nonce: '' };
const idp = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const json = (code, obj) => {
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(obj));
  };
  if (url.pathname === '/jwks.json') {
    const jwk = publicKey.export({ format: 'jwk' });
    return json(200, { keys: [{ ...jwk, kid: 'test-kid', alg: 'ES256', use: 'sig' }] });
  }
  if (url.pathname === '/token' && req.method === 'POST') {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const form = new URLSearchParams(raw);
      const challenge = crypto.createHash('sha256')
        .update(form.get('code_verifier') || '').digest('base64url');
      if (form.get('client_id') !== 'hardchats'
        || form.get('client_secret') !== 'test-client-secret'
        || form.get('redirect_uri') !== 'https://hardchats.casuconsulto.click/auth/callback'
        || challenge !== stub.challenge) {
        return json(401, { error: 'invalid_client' });
      }
      const now = Math.floor(Date.now() / 1000);
      const header = Buffer.from(JSON.stringify(
        { alg: 'ES256', typ: 'JWT', kid: 'test-kid' })).toString('base64url');
      const claims = Buffer.from(JSON.stringify({
        iss: process.env.AUTH_ISSUER, sub: stub.sub, aud: 'hardchats',
        exp: now + 600, iat: now, nonce: stub.nonce,
        preferred_username: stub.username,
      })).toString('base64url');
      const sig = crypto.sign('sha256', Buffer.from(`${header}.${claims}`),
        { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
      json(200, {
        access_token: 'stub-access', token_type: 'Bearer', expires_in: 3600,
        scope: stub.scopes.join(' '), id_token: `${header}.${claims}.${sig}`,
      });
    });
    return undefined;
  }
  if (url.pathname === '/userinfo') {
    if (req.headers.authorization !== 'Bearer stub-access') {
      return json(401, { error: 'invalid_token' });
    }
    return json(200, {
      sub: stub.sub, preferred_username: stub.username,
      scopes: ['*:*'], roles: ['admin'],
    });
  }
  return json(404, {});
});

async function loginAs(sub, username, scopes) {
  stub = { sub, username, scopes: ['openid', 'profile', ...scopes], challenge: '', nonce: '' };
  let res = mockRes();
  oidc.handleLogin({ method: 'GET', url: '/auth/login', headers: {} }, res);
  check(`login redirect 303 (${username})`, res.statusCode === 303, res.statusCode);
  const loc = new URL(res.headers.location);
  check('authorize params', loc.searchParams.get('response_type') === 'code'
    && loc.searchParams.get('code_challenge_method') === 'S256'
    && loc.searchParams.get('client_id') === 'hardchats'
    && Boolean(loc.searchParams.get('state'))
    && Boolean(loc.searchParams.get('nonce')));
  stub.challenge = loc.searchParams.get('code_challenge');
  stub.nonce = loc.searchParams.get('nonce');
  const pending = (Array.isArray(res.headers['set-cookie'])
    ? res.headers['set-cookie'] : [res.headers['set-cookie']])
    .find((c) => c && c.startsWith(oidc.PENDING_COOKIE + '='));
  check('pending cookie httponly+secure',
    pending && pending.includes('HttpOnly') && pending.includes('Secure'));
  res = mockRes();
  await oidc.handleCallback({
    method: 'GET',
    url: `/auth/callback?code=stub&state=${loc.searchParams.get('state')}`,
    headers: { cookie: pending.split(';')[0] },
  }, res);
  const cookies = Array.isArray(res.headers['set-cookie'])
    ? res.headers['set-cookie'] : [res.headers['set-cookie']];
  const sess = cookies.find((c) => c && c.startsWith(oidc.SESSION_COOKIE + '='));
  return { res, cookie: sess ? sess.split(';')[0] : '', sessHeader: sess || '' };
}

(async () => {
  await new Promise((r) => idp.listen(0, '127.0.0.1', r));
  process.env.AUTH_ISSUER = `http://127.0.0.1:${idp.address().port}`;

  // unauthed: status says login_url; passcode POST refused
  let res = mockRes();
  await authHandler({ method: 'GET', headers: {} }, res);
  let data = JSON.parse(res.body);
  check('unauthed status', data.logged_in === false && data.login_url === '/auth/login');
  res = mockRes();
  await authHandler({ method: 'POST', headers: {}, body: { passcode: 'x' } }, res);
  check('passcode POST 405', res.statusCode === 405, res.statusCode);

  // old bouncer_session cookie never accepted (even validly signed)
  const deckTok = lib.signSession(Date.now() + 60000, { user: 'oz' });
  res = mockRes();
  check('old cookie refused', !lib.requireUi(
    { method: 'GET', headers: { cookie: `bouncer_session=${deckTok}` } }, res)
    && res.statusCode === 401);
  // ...but the same token as deck bearer still works (la.irc)
  res = mockRes();
  const deckReq = { method: 'POST', headers: { authorization: `Bearer ${deckTok}` } };
  check('deck bearer accepted', lib.requireUi(deckReq, res, oidc.SCOPE_WRITE)
    && deckReq.identity.kind === 'deck' && deckReq.identity.account === 'oz');

  // admin login: full scopes, default account, csrf enforced
  const admin = await loginAs('principal-oz', 'oz',
    [oidc.SCOPE_READ, oidc.SCOPE_WRITE, oidc.SCOPE_ADMIN]);
  check('admin callback 303', admin.res.statusCode === 303, admin.res.body);
  check('session cookie __Host- 24h', admin.sessHeader.includes('HttpOnly')
    && admin.sessHeader.includes('Secure')
    && admin.sessHeader.includes('Max-Age=86400'), admin.sessHeader);
  res = mockRes();
  await authHandler({ method: 'GET', headers: { cookie: admin.cookie } }, res);
  data = JSON.parse(res.body);
  check('admin status', data.logged_in && data.account === 'oz'
    && data.scopes.includes(oidc.SCOPE_ADMIN) && Boolean(data.csrf), res.body);
  const adminCsrf = data.csrf;
  res = mockRes();
  check('csrf-less mutation refused', !lib.requireUi(
    { method: 'POST', headers: { cookie: admin.cookie } }, res, oidc.SCOPE_WRITE)
    && res.statusCode === 403);
  res = mockRes();
  check('csrf mutation ok', lib.requireUi(
    { method: 'POST', headers: { cookie: admin.cookie, 'x-csrf-token': adminCsrf } },
    res, oidc.SCOPE_WRITE));

  // member A (alice, read+write): bownser token is for alice
  // only; kv (default account) data refused; cannot act as bob
  const a = await loginAs('principal-a', 'alice-user',
    [oidc.SCOPE_READ, oidc.SCOPE_WRITE]);
  check('member A callback 303', a.res.statusCode === 303, a.res.body);
  res = mockRes();
  await bownserToken({ method: 'GET', headers: { cookie: a.cookie } }, res);
  data = JSON.parse(res.body);
  const claims = lib.sessionClaims(data.token);
  check('member A token account=alice', data.account === 'alice'
    && claims && claims.user === 'alice' && claims.principal === 'principal-a',
    res.body);
  res = mockRes();
  check('member A kv data refused (not oz, not bob)', !lib.requireUi(
    { method: 'GET', headers: { cookie: a.cookie } }, res, oidc.SCOPE_READ)
    && res.statusCode === 403);

  // member B read-only: write scope denied even for own account
  const b = await loginAs('principal-b', 'bob-user', [oidc.SCOPE_READ]);
  res = mockRes();
  check('member B write denied', !lib.requireUi(
    { method: 'GET', headers: { cookie: b.cookie } }, res, oidc.SCOPE_WRITE,
    { anyAccount: true }) && res.statusCode === 403);
  res = mockRes();
  await bownserToken({ method: 'GET', headers: { cookie: b.cookie } }, res);
  data = JSON.parse(res.body);
  check('member B token account=bob read-only scopes',
    data.account === 'bob'
    && lib.sessionClaims(data.token).scopes.join() === oidc.SCOPE_READ);

  // unmapped member: refused at callback, no session
  const unmapped = await loginAs('principal-x', 'x-user',
    [oidc.SCOPE_READ, oidc.SCOPE_WRITE]);
  check('unmapped member 403 no session', unmapped.res.statusCode === 403
    && !unmapped.cookie, unmapped.res.statusCode);

  // callback without pending/state refused
  res = mockRes();
  await oidc.handleCallback(
    { method: 'GET', url: '/auth/callback?code=x&state=y', headers: {} }, res);
  check('stateless callback 401', res.statusCode === 401);

  idp.close();
  const failed = results.filter((r) => !r[1]);
  console.log(`${results.length - failed.length}/${results.length} oidc-auth checks passed`);
  process.exit(failed.length ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
