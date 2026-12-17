"use strict";

const { after, before, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { createAccessToken, decodeAccessToken } = require("../src/auth");
const { closeDb, hashPassword, initDb, queryOne, verifyPassword } = require("../src/database");

describe("Auth Crypto & SQLite Seeding", () => {
  let tmpDir;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cybershield-db-"));
    await initDb(path.join(tmpDir, "test.db"));
  });

  after(() => {
    closeDb();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("hashes and verifies passwords with PBKDF2-SHA256", () => {
    const { hash, salt } = hashPassword("StrongPass#2026");
    assert.equal(verifyPassword("StrongPass#2026", hash, salt), true);
    assert.equal(verifyPassword("WrongPassword", hash, salt), false);
  });

  it("signs JWTs and rejects tampered tokens", () => {
    const { token, tokenId } = createAccessToken(42, "elliot", "analyst");
    const payload = decodeAccessToken(token);
    assert.ok(payload);
    assert.equal(payload.sub, 42);
    assert.equal(payload.username, "elliot");
    assert.equal(payload.jti, tokenId);

    const tampered = `${token.slice(0, -4)}AAAA`;
    assert.equal(decodeAccessToken(tampered), null);
  });

  it("seeds initial users, IOCs, and community reports", () => {
    const users = queryOne("SELECT COUNT(*) AS c FROM users").c;
    const iocs = queryOne("SELECT COUNT(*) AS c FROM threat_indicators").c;
    const reports = queryOne("SELECT COUNT(*) AS c FROM community_reports").c;
    assert.ok(users >= 1);
    assert.ok(iocs >= 5);
    assert.ok(reports >= 3);
  });
});

