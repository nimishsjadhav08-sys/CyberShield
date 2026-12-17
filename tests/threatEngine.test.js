"use strict";

const { after, before, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { closeDb, initDb } = require("../src/database");
const {
  analyzeEmailHeaders,
  analyzeFinancial,
  analyzeJobOffer,
  analyzeMessage,
  analyzeUrl,
  defangText,
  refangUrl,
} = require("../src/threatEngine");

describe("CyberShield Threat Analysis Engine", () => {
  let tmpDir;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cybershield-engine-"));
    await initDb(path.join(tmpDir, "test.db"));
  });

  after(() => {
    closeDb();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("refangs and defangs URLs cleanly", () => {
    assert.equal(refangUrl("hxxps://paypa1[.]xyz/login"), "https://paypa1.xyz/login");
    assert.equal(defangText("https://example.com/a"), "hxxps://example[.]com/a");
  });

  it("detects URL phishing, typosquatting, high-risk TLD, and open redirect", async () => {
    const res = await analyzeUrl("hxxps://paypa1-security-verify[.]xyz/login?redirect=http://evil.tk", {
      liveLookup: false,
    });
    assert.ok(res.risk_score >= 70);
    assert.ok(["high", "critical"].includes(res.severity));
    const codes = new Set(res.indicators.map((i) => i.code));
    assert.ok(codes.has("BRAND_IMPERSONATION"));
    assert.ok(codes.has("HIGH_RISK_TLD"));
    assert.ok(codes.has("OPEN_REDIRECT_PARAM"));
  });

  it("detects userinfo @ trick and IP-literal hosts", async () => {
    const res = await analyzeUrl("https://paypal.com@198.51.100.42/auth", { liveLookup: false });
    const codes = new Set(res.indicators.map((i) => i.code));
    assert.ok(codes.has("USERINFO_TRICK"));
    assert.ok(codes.has("IP_LITERAL_HOST"));
    assert.ok(res.risk_score >= 50);
  });

  it("rates benign URLs as safe or low risk", async () => {
    const res = await analyzeUrl("https://github.com/explore", { liveLookup: false });
    assert.ok(res.risk_score < 20);
    assert.ok(["safe", "low"].includes(res.severity));
  });

  it("analyzes smishing messages and extracts URLs", async () => {
    const msg =
      "USPS Alert: Your parcel is suspended due to incomplete address. Pay $1.35 redelivery fee within 12 hours at https://usps-redelivery-fee-track.click/confirm";
    const res = await analyzeMessage(msg, { channel: "sms", liveLookup: false });
    assert.ok(res.risk_score >= 65);
    assert.ok(res.technical.extracted_iocs.urls.length >= 1);
    const codes = new Set(res.indicators.map((i) => i.code));
    assert.ok(codes.has("DELIVERY_FEE_LURE"));
    assert.ok(codes.has("URGENCY_COERCION"));
  });

  it("detects fake job equipment-check scams", async () => {
    const res = await analyzeJobOffer(
      "Selected for Remote Data Entry at $55/hr. Complete text-only interview on Telegram @HR_Bot. We will send you a check to buy your MacBook from our certified vendor.",
      {
        recruiterEmail: "hiring.team@gmail.com",
        companyWebsite: "https://talent-onboarding-remotecorp.icu",
        statedPay: "$55/hr",
        liveLookup: false,
      }
    );
    assert.ok(res.risk_score >= 80);
    assert.equal(res.severity, "critical");
    const codes = new Set(res.indicators.map((i) => i.code));
    assert.ok(codes.has("EQUIPMENT_CHECK_SCAM"));
    assert.ok(codes.has("OFF_PLATFORM_INTERVIEW"));
    assert.ok(codes.has("FREEMAIL_RECRUITER"));
  });

  it("detects financial ROI & withdrawal tax traps", async () => {
    const res = await analyzeFinancial(
      "Guaranteed 18% weekly risk-free returns. Pay AML tax fee to withdraw profits to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e.",
      { paymentMethod: "Crypto / USDT", promisedReturn: "18% weekly", liveLookup: false }
    );
    assert.ok(res.risk_score >= 75);
    assert.equal(res.severity, "critical");
    const codes = new Set(res.indicators.map((i) => i.code));
    assert.ok(codes.has("GUARANTEED_ROI"));
    assert.ok(codes.has("WITHDRAWAL_TAX_TRAP"));
  });

  it("detects spoofed SPF/DKIM/DMARC and Reply-To mismatch in email headers", async () => {
    const raw =
      "From: PayPal <alerts@paypal.com>\n" +
      "Reply-To: verify@evil-phish.xyz\n" +
      "Return-Path: <bounce@unknown-relay.top>\n" +
      "Authentication-Results: mx.local; spf=fail dkim=fail dmarc=fail\n";
    const res = await analyzeEmailHeaders(raw);
    assert.ok(res.risk_score >= 75);
    const codes = new Set(res.indicators.map((i) => i.code));
    assert.ok(codes.has("SPF_FAIL"));
    assert.ok(codes.has("DKIM_FAIL"));
    assert.ok(codes.has("DMARC_FAIL"));
    assert.ok(codes.has("REPLY_TO_MISMATCH"));
  });
});

