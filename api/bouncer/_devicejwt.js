// unified-auth device access tokens (slice 3): signed ES256,
// 15m, scope-narrowed per module. verified against IdP JWKS
// (cached, refreshed in background); deck hmac bearer stays
// until deck client proven, then removed (named step).
'use strict';
const crypto = require('node:crypto');
const ISSUER = process.env.AUTH_ISSUER || 'https://auth.casuconsulto.click';
let keys = new Map(); let fetchedAt = 0; let inflight = null;
async function refreshKeys() {
  if (inflight) return inflight;
  inflight = (async () => {
    try {
      const r = await fetch(`${ISSUER}/jwks.json`);
      if (!r.ok) return;
      const jwks = await r.json();
      const next = new Map();
      for (const k of jwks.keys || [])
        next.set(k.kid, crypto.createPublicKey({ key: k, format: 'jwk' }));
      if (next.size) { keys = next; fetchedAt = Date.now(); }
    } catch { /* keep stale keys; tokens are 15m */ }
    finally { inflight = null; }
  })();
  return inflight;
}
refreshKeys();
function verifyDeviceToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  let header; let claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url'));
  } catch { return null; }
  if (header.alg !== 'ES256' || claims.iss !== ISSUER
      || !claims.device_id || !claims.exp
      || claims.exp * 1000 < Date.now()) return null;
  const key = keys.get(header.kid);
  if (!key) { refreshKeys(); return null; }
  if (Date.now() - fetchedAt > 3600e3) refreshKeys();
  const ok = crypto.verify('sha256',
    Buffer.from(`${parts[0]}.${parts[1]}`),
    { key, dsaEncoding: 'ieee-p1363' },
    Buffer.from(parts[2], 'base64url'));
  if (!ok) return null;
  return { principal: claims.sub, act: claims.act,
    device_id: claims.device_id,
    scopes: String(claims.scope || '').split(' ').filter(Boolean) };
}
module.exports = { verifyDeviceToken, refreshKeys,
  _setKeysForTest: (m) => { keys = m; fetchedAt = Date.now(); } };
