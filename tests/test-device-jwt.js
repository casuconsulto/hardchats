// slice 3: device access token verify + scope enforcement,
// deck bearer still accepted. run: node tests/test-device-jwt.js
'use strict';
const crypto = require('node:crypto');
process.env.BOUNCER_UI_SECRET = 'test-secret';
const dj = require('../api/bouncer/_devicejwt');
const lib = require('../api/bouncer/_lib');
const oidc = require('../api/bouncer/_oidc');
let fails = 0;
const check = (name, ok) => { console.log(ok ? 'ok' : 'FAIL', name); if (!ok) fails++; };
const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
dj._setKeysForTest(new Map([['k1', publicKey]]));
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
function mint(claims) {
  const input = `${b64({ alg: 'ES256', typ: 'JWT', kid: 'k1' })}.${b64(claims)}`;
  const sig = crypto.sign('sha256', Buffer.from(input),
    { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return `${input}.${sig.toString('base64url')}`;
}
const now = Math.floor(Date.now() / 1000);
const readTok = mint({ iss: 'https://auth.casuconsulto.click',
  sub: 'pr_dev', act: 'pr_oz', device_id: 'dev_1',
  scope: 'hardchats:irc:read', iat: now, exp: now + 900 });
const res = () => ({ code: 0, setHeader() {}, status(c) { this.code = c; return this; },
  json() { return this; }, send() { return this; } });
const req = (tok) => ({ headers: { authorization: `Bearer ${tok}` } });
let r = req(readTok);
check('device read accepted', lib.requireUi(r, res(), oidc.SCOPE_READ)
  && r.identity.kind === 'device');
check('device read cannot write', !lib.requireUi(req(readTok), res(), oidc.SCOPE_WRITE));
const expired = mint({ iss: 'https://auth.casuconsulto.click',
  sub: 'pr_dev', device_id: 'dev_1', scope: 'hardchats:irc:read',
  iat: now - 1000, exp: now - 10 });
check('expired refused', !lib.requireUi(req(expired), res(), oidc.SCOPE_READ));
check('tampered refused', !lib.requireUi(req(readTok + 'x'), res(), oidc.SCOPE_READ));
const deck = lib.signSession(Date.now() + 3600e3, {});
r = req(deck);
check('deck bearer still works (removal after proof)',
  lib.requireUi(r, res(), oidc.SCOPE_WRITE) && r.identity.kind === 'deck');
process.exit(fails ? 1 : 0);
