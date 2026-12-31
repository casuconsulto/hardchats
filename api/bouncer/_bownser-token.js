// GET /api/bouncer/bownser-token — f24 transport handoff,
// unified-auth shape: the caller's identity (idp session,
// deck bearer, or mcp token) exchanges for a bownser api
// session token for THEIR mapped irc account, carrying
// their scopes + principal so bownser enforces both. a
// member can only ever mint for their own account; there
// is no account parameter to abuse. token lives in page
// memory only (bearer reads, ws subprotocol), never a url.
'use strict';
const lib = require('./_lib');
const oidc = require('./_oidc');

module.exports = async (req, res) => {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return lib.sendError(res, 405, 'method not allowed');
  }
  // read scope suffices to mint; the token carries the
  // caller's scopes and bownser refuses writes without
  // hardchats:irc:write.
  if (!lib.requireUi(req, res, oidc.SCOPE_READ, { anyAccount: true })) return;
  const id = req.identity;
  const exp = Date.now() + oidc.SESSION_MS;
  oidc.audit(id.principal, 'bownser-token', `ok account=${id.account}`);
  return lib.sendJson(res, 200, {
    ok: true,
    token: lib.signSession(exp, {
      user: id.account, scopes: id.scopes, principal: id.principal,
    }),
    exp,
    account: id.account,
    apiBase: 'https://api.casuconsulto.click/bownser',
    wsUrl: 'wss://api.casuconsulto.click/bownser/ws',
  });
};
