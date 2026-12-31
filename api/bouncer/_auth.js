// GET /api/bouncer/auth — unified-auth session status for the
// ui boot: { ok, logged_in, principal, username, account,
// scopes, csrf, login_url }. DELETE — log out (csrf required
// for the idp cookie session). POST is gone: no passcode
// login, no passkey ceremony on this surface — login is
// GET /auth/login -> auth.casuconsulto.click (see _oidc.js).
'use strict';
const lib = require('./_lib');
const oidc = require('./_oidc');

module.exports = async (req, res) => {
  if (req.method === 'GET') {
    const id = lib.identity(req);
    if (!id) {
      return lib.sendJson(res, 200, {
        ok: true, logged_in: false, configured: oidc.configured(),
        login_url: '/auth/login',
      });
    }
    return lib.sendJson(res, 200, {
      ok: true, logged_in: true, kind: id.kind,
      principal: id.principal, username: id.username,
      account: id.account, scopes: id.scopes,
      csrf: id.kind === 'idp' ? id.csrf : '',
      login_url: '/auth/login',
    });
  }
  if (req.method === 'DELETE') {
    const id = lib.identity(req);
    if (id && id.kind === 'idp') {
      if (!lib.timingSafeEqual(req.headers['x-csrf-token'] || '', id.csrf || '')) {
        return lib.sendError(res, 403, 'csrf token required');
      }
      oidc.audit(id.principal, 'logout', 'ok');
      oidc.destroySession(req);
    }
    res.setHeader('Set-Cookie', [
      oidc.clearSessionCookie(), lib.clearSessionCookie(req),
    ]);
    return lib.sendJson(res, 200, { ok: true });
  }
  res.setHeader('Allow', 'GET, DELETE');
  return lib.sendError(res, 405,
    'passcode login removed; use /auth/login');
};
