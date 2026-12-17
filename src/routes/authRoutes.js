"use strict";

const express = require("express");
const {
  createAccessToken,
  persistSession,
  requireAuth,
  revokeSession,
} = require("../auth");
const { hashPassword, queryOne, runQuery, utcNowIso, verifyPassword } = require("../database");
const { getEffectiveApiKeys } = require("../intelIntegrations");

const router = express.Router();
const SUPPORTED_PROVIDERS = ["virustotal", "urlscan", "abuseipdb", "gemini", "openai"];

function issueSessionResponse(userRow) {
  const { token, tokenId, expiresIso } = createAccessToken(userRow.id, userRow.username, userRow.role);
  persistSession(userRow.id, tokenId, expiresIso);
  return {
    access_token: token,
    token_type: "bearer",
    expires_at: expiresIso,
    user: {
      id: userRow.id,
      username: userRow.username,
      email: userRow.email,
      role: userRow.role,
      clearance_level: userRow.clearance_level,
    },
  };
}

router.post("/register", (req, res) => {
  const username = String(req.body?.username || "").trim();
  const emailAddr = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (username.length < 3 || username.length > 32 || !/^[A-Za-z0-9_.-]{3,32}$/.test(username)) {
    return res.status(400).json({
      detail: "Username must be 3-32 characters using only letters, numbers, underscores, dots, and hyphens.",
    });
  }
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(emailAddr)) {
    return res.status(400).json({ detail: "Please enter a valid email address." });
  }
  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({ detail: "Password must be between 8 and 128 characters." });
  }

  const existing = queryOne(
    "SELECT id FROM users WHERE lower(username) = lower(?) OR lower(email) = lower(?)",
    [username, emailAddr]
  );
  if (existing) {
    return res.status(409).json({ detail: "An account with that username or email already exists." });
  }

  const { hash, salt } = hashPassword(password);
  const now = utcNowIso();
  const insertRes = runQuery(
    `INSERT INTO users (username, email, password_hash, salt, role, clearance_level, created_at)
     VALUES (?, ?, ?, ?, 'operator', 'TIER-1', ?)`,
    [username, emailAddr, hash, salt, now]
  );
  const userRow = queryOne("SELECT * FROM users WHERE id = ?", [insertRes.lastInsertRowid]);
  return res.status(201).json(issueSessionResponse(userRow));
});

router.post("/login", (req, res) => {
  const ident = String(req.body?.identifier || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!ident || !password) {
    return res.status(400).json({ detail: "Identifier and password are required." });
  }

  const userRow = queryOne(
    "SELECT * FROM users WHERE lower(email) = ? OR lower(username) = ?",
    [ident, ident]
  );
  if (!userRow || !verifyPassword(password, userRow.password_hash, userRow.salt)) {
    return res.status(401).json({ detail: "Invalid credentials." });
  }
  return res.json(issueSessionResponse(userRow));
});

router.post("/demo", (_req, res) => {
  let userRow = queryOne("SELECT * FROM users WHERE username = 'fsociety_analyst' ORDER BY id ASC LIMIT 1");
  if (!userRow) {
    userRow = queryOne("SELECT * FROM users ORDER BY id ASC LIMIT 1");
  }
  if (!userRow) {
    return res.status(404).json({ detail: "Demo account unavailable." });
  }
  return res.json(issueSessionResponse(userRow));
});

router.post("/logout", requireAuth, (req, res) => {
  revokeSession(req.user.token_id);
  return res.json({ status: "session_terminated" });
});

router.get("/me", requireAuth, (req, res) => {
  const effective = getEffectiveApiKeys(req.user.id);
  const integrations = {};
  for (const p of SUPPORTED_PROVIDERS) {
    integrations[p] = Boolean(effective[p]);
  }
  return res.json({
    user: {
      id: req.user.id,
      username: req.user.username,
      email: req.user.email,
      role: req.user.role,
      clearance_level: req.user.clearance_level,
      created_at: req.user.created_at,
      last_login_at: req.user.last_login_at,
    },
    integrations,
  });
});

router.put("/apikeys", requireAuth, (req, res) => {
  const now = utcNowIso();
  const body = req.body || {};
  for (const provider of SUPPORTED_PROVIDERS) {
    if (!(provider in body) || body[provider] === undefined || body[provider] === null) continue;
    const cleaned = String(body[provider]).trim();
    if (cleaned === "") {
      runQuery("DELETE FROM user_api_keys WHERE user_id = ? AND provider = ?", [req.user.id, provider]);
    } else {
      runQuery(
        `INSERT INTO user_api_keys (user_id, provider, api_key, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(user_id, provider) DO UPDATE SET api_key = excluded.api_key, updated_at = excluded.updated_at`,
        [req.user.id, provider, cleaned, now]
      );
    }
  }
  const effective = getEffectiveApiKeys(req.user.id);
  const integrations = {};
  for (const p of SUPPORTED_PROVIDERS) {
    integrations[p] = Boolean(effective[p]);
  }
  return res.json({ status: "updated", integrations });
});

module.exports = router;

