"use strict";

const crypto = require("node:crypto");
const { settings } = require("./config");
const { queryOne, runQuery, utcNowIso } = require("./database");

function b64urlEncode(bufOrStr) {
  return Buffer.from(bufOrStr).toString("base64url");
}

function b64urlDecode(str) {
  return Buffer.from(str, "base64url").toString("utf8");
}

function createAccessToken(userId, username, role) {
  const nowTs = Math.floor(Date.now() / 1000);
  const expTs = nowTs + settings.tokenTtlSeconds;
  const tokenId = crypto.randomBytes(16).toString("hex");

  const header = b64urlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64urlEncode(
    JSON.stringify({
      sub: userId,
      username,
      role,
      jti: tokenId,
      iat: nowTs,
      exp: expTs,
    })
  );

  const signingInput = `${header}.${payload}`;
  const sig = crypto.createHmac("sha256", settings.secretKey).update(signingInput).digest("base64url");
  const token = `${signingInput}.${sig}`;
  const expiresIso = new Date(expTs * 1000).toISOString();
  return { token, tokenId, expiresIso };
}

function decodeAccessToken(token) {
  try {
    const parts = String(token).split(".");
    if (parts.length !== 3) return null;
    const [headerB64, payloadB64, sigB64] = parts;
    const signingInput = `${headerB64}.${payloadB64}`;
    const expectedSig = crypto.createHmac("sha256", settings.secretKey).update(signingInput).digest();
    const providedSig = Buffer.from(sigB64, "base64url");
    if (expectedSig.length !== providedSig.length || !crypto.timingSafeEqual(expectedSig, providedSig)) {
      return null;
    }
    const payload = JSON.parse(b64urlDecode(payloadB64));
    if (Number(payload.exp || 0) < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function extractBearer(req) {
  const header = req.headers.authorization || "";
  if (header.toLowerCase().startsWith("bearer ")) {
    return header.slice(7).trim();
  }
  return null;
}

function resolveUserFromRequest(req) {
  const token = extractBearer(req);
  if (!token) return null;
  const payload = decodeAccessToken(token);
  if (!payload || !payload.jti || !payload.sub) return null;

  const session = queryOne(
    "SELECT token_id, revoked, expires_at FROM sessions WHERE token_id = ? AND user_id = ?",
    [payload.jti, payload.sub]
  );
  if (!session || session.revoked) return null;

  const user = queryOne(
    "SELECT id, username, email, role, clearance_level, created_at, last_login_at FROM users WHERE id = ?",
    [payload.sub]
  );
  if (!user) return null;
  return { ...user, token_id: payload.jti };
}

function optionalAuth(req, _res, next) {
  req.user = resolveUserFromRequest(req);
  next();
}

function requireAuth(req, res, next) {
  const user = resolveUserFromRequest(req);
  if (!user) {
    return res.status(401).json({
      detail: "Authentication required. Sign in or load the demo analyst session.",
    });
  }
  req.user = user;
  return next();
}

function persistSession(userId, tokenId, expiresIso) {
  const now = utcNowIso();
  runQuery(
    "INSERT INTO sessions (token_id, user_id, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, 0)",
    [tokenId, userId, now, expiresIso]
  );
  runQuery("UPDATE users SET last_login_at = ? WHERE id = ?", [now, userId]);
}

function revokeSession(tokenId) {
  runQuery("UPDATE sessions SET revoked = 1 WHERE token_id = ?", [tokenId]);
}

module.exports = {
  createAccessToken,
  decodeAccessToken,
  optionalAuth,
  requireAuth,
  persistSession,
  revokeSession,
};

