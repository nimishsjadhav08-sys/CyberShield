"use strict";

const { after, before, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { createApp } = require("../server");
const { closeDb, initDb } = require("../src/database");

describe("CyberShield Express API Integration", () => {
  let tmpDir;
  let server;
  let baseUrl;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cybershield-api-"));
    await initDb(path.join(tmpDir, "test.db"));
    const app = createApp();
    await new Promise((resolve) => {
      server = app.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    closeDb();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("serves /api/health and /api/stats", async () => {
    const h = await fetch(`${baseUrl}/api/health`);
    assert.equal(h.status, 200);
    const hData = await h.json();
    assert.equal(hData.status, "operational");

    const s = await fetch(`${baseUrl}/api/stats`);
    assert.equal(s.status, 200);
    const sData = await s.json();
    assert.ok(sData.total_iocs >= 5);
    assert.ok(sData.total_reports >= 3);
  });

  it("supports full auth lifecycle, API key vault, and token revocation", async () => {
    const reg = await fetch(`${baseUrl}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: "mr_robot",
        email: "mr@robot.local",
        password: "Password#123",
      }),
    });
    assert.equal(reg.status, 201);
    const regData = await reg.json();
    const headers = { Authorization: `Bearer ${regData.access_token}` };

    const me = await fetch(`${baseUrl}/api/auth/me`, { headers });
    assert.equal(me.status, 200);
    assert.equal((await me.json()).user.username, "mr_robot");

    const vault = await fetch(`${baseUrl}/api/auth/apikeys`, {
      method: "PUT",
      headers: { ...headers, "Content-Type": "application/json" },
      body: JSON.stringify({ virustotal: "vt_dummy_key" }),
    });
    assert.equal(vault.status, 200);
    assert.equal((await vault.json()).integrations.virustotal, true);

    const out = await fetch(`${baseUrl}/api/auth/logout`, { method: "POST", headers });
    assert.equal(out.status, 200);

    const meAfter = await fetch(`${baseUrl}/api/auth/me`, { headers });
    assert.equal(meAfter.status, 401);
  });

  it("runs URL scan, exports CSV, and executes terminal commands", async () => {
    const scan = await fetch(`${baseUrl}/api/scan/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://paypa1-security-verify.xyz/login", live_lookup: false }),
    });
    assert.equal(scan.status, 200);
    const scanData = await scan.json();
    assert.ok(scanData.risk_score >= 70);

    const csvResp = await fetch(`${baseUrl}/api/scans/${scanData.id}/export?format=csv`);
    assert.equal(csvResp.status, 200);
    const csvText = await csvResp.text();
    assert.ok(csvText.includes("BRAND_IMPERSONATION"));

    const term = await fetch(`${baseUrl}/api/terminal/exec`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ command: "defang https://bad.xyz/pay" }),
    });
    assert.equal(term.status, 200);
    assert.equal((await term.json()).output, "hxxps://bad[.]xyz/pay");
  });

  it("creates community reports, toggles votes, and correlates IOCs", async () => {
    const demo = await fetch(`${baseUrl}/api/auth/demo`, { method: "POST" });
    assert.equal(demo.status, 200);
    const { access_token } = await demo.json();
    const headers = { Authorization: `Bearer ${access_token}`, "Content-Type": "application/json" };

    const rep = await fetch(`${baseUrl}/api/reports`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        category: "phishing",
        title: "Fake Bank Login Portal",
        target_indicator: "https://chase-secure-login.top",
        description: "Harvests online banking credentials and 2FA codes.",
        severity: "critical",
      }),
    });
    assert.equal(rep.status, 201);
    const repId = (await rep.json()).report.id;

    const vote = await fetch(`${baseUrl}/api/reports/${repId}/vote`, {
      method: "POST",
      headers: { Authorization: `Bearer ${access_token}` },
    });
    assert.equal(vote.status, 200);
    const voteData = await vote.json();
    assert.equal(voteData.upvotes, 2);
    assert.equal(voteData.user_voted, true);

    const iocRes = await fetch(`${baseUrl}/api/intel/lookup?ioc=${encodeURIComponent("https://chase-secure-login.top")}`);
    assert.equal(iocRes.status, 200);
    assert.equal((await iocRes.json()).matched, true);
  });
});

