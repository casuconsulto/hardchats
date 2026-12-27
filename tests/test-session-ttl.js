// session lifetime tests (oz dec 27, 2026): 30d, sliding.
// daily use must never re-ask the passcode; only 30d idle
// expires. a legacy 24h token renews on its first authed
// request, so the upgrade itself forces no re-login.
//
// usage: node tests/test-session-ttl.js   (exit 0 = all pass)
'use strict';
const path = require('path');

const HC = path.join(__dirname, '..');
process.env.BOUNCER_UI_SECRET = 'test-secret';

const lib = require(path.join(HC, 'api', 'bouncer', '_lib'));

const results = [];
function check(name, ok, extra) {
  results.push([name, Boolean(ok), extra]);
  if (!ok) console.error('FAIL', name, extra || '');
}

function mockRes() {
  return {
    headers: {}, statusCode: 0,
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    status(c) { this.statusCode = c; return this; },
    json(o) { this.body = JSON.stringify(o); return this; },
  };
}

const DAY = 24 * 60 * 60 * 1000;
check('ttl is 30d', lib.SESSION_TTL_MS === 30 * DAY, lib.SESSION_TTL_MS);

const reqWith = (headers) => ({ headers: { host: 'hardchats.casuconsulto.click', ...headers } });

// fresh cookie session: authed, no renewal churn
let res = mockRes();
const fresh = lib.signSession(Date.now() + lib.SESSION_TTL_MS);
check('fresh cookie authed', lib.requireUi(
  reqWith({ cookie: `bouncer_session=${fresh}` }), res));
check('fresh cookie not renewed', !res.headers['set-cookie'] &&
  !res.headers['x-session-token'], JSON.stringify(res.headers));

// legacy 24h token with 1h left: renews to a full 30d cookie
res = mockRes();
const legacy = lib.signSession(Date.now() + 60 * 60 * 1000);
check('legacy cookie authed', lib.requireUi(
  reqWith({ cookie: `bouncer_session=${legacy}` }), res));
const cookie = String(res.headers['set-cookie'] || '');
check('legacy renewed cookie 30d', cookie.includes(`Max-Age=${30 * 86400}`), cookie);
const renewed = cookie.split(';')[0].split('=').slice(1).join('=');
check('renewed token valid ~30d',
  lib.sessionExp(renewed) > Date.now() + 29 * DAY, lib.sessionExp(renewed));
check('renewal headers present',
  res.headers['x-session-token'] === renewed &&
  Number(res.headers['x-session-exp']) > Date.now() + 29 * DAY);

// bearer legacy token: renewal rides headers for the client to persist
res = mockRes();
check('legacy bearer authed', lib.requireUi(
  reqWith({ authorization: `Bearer ${legacy}` }), res));
check('bearer renewal header valid',
  lib.sessionExp(res.headers['x-session-token']) > Date.now() + 29 * DAY);
check('bearer renewal sets no cookie', !res.headers['set-cookie']);

// expired stays expired — renewal never resurrects
res = mockRes();
const dead = lib.signSession(Date.now() - 1000);
check('expired refused', !lib.requireUi(
  reqWith({ cookie: `bouncer_session=${dead}` }), res));
check('expired not renewed', !res.headers['x-session-token']);

const failed = results.filter((r) => !r[1]);
console.log(`${results.length - failed.length}/${results.length} session-ttl checks passed`);
process.exit(failed.length ? 1 : 0);
