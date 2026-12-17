"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const initSqlJs = require("sql.js");
const { settings } = require("./config");

let SQL = null;
let db = null;
let activeDbPath = settings.dbPath;

function utcNowIso() {
  return new Date().toISOString();
}

function hashPassword(password, salt = null) {
  const actualSalt = salt || crypto.randomBytes(16).toString("hex");
  const derived = crypto.pbkdf2Sync(password, actualSalt, 120000, 32, "sha256");
  return { hash: derived.toString("hex"), salt: actualSalt };
}

function verifyPassword(password, storedHash, salt) {
  const { hash } = hashPassword(password, salt);
  const a = Buffer.from(hash, "hex");
  const b = Buffer.from(storedHash, "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    clearance_level TEXT NOT NULL DEFAULT 'TIER-1',
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    token_id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    provider TEXT NOT NULL,
    api_key TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(user_id, provider),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    scan_type TEXT NOT NULL,
    target_summary TEXT NOT NULL,
    raw_input TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    verdict TEXT NOT NULL,
    summary TEXT NOT NULL,
    indicators_json TEXT NOT NULL,
    technical_json TEXT NOT NULL,
    external_intel_json TEXT NOT NULL,
    recommendations_json TEXT NOT NULL,
    ai_brief TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);

CREATE TABLE IF NOT EXISTS threat_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL UNIQUE,
    indicator_type TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence INTEGER NOT NULL,
    source TEXT NOT NULL,
    description TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_ti_indicator ON threat_indicators(indicator);
CREATE INDEX IF NOT EXISTS idx_ti_category ON threat_indicators(category);

CREATE TABLE IF NOT EXISTS community_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    reporter_name TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    target_indicator TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_snippet TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending_review',
    upvotes INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS report_votes (
    report_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (report_id, user_id),
    FOREIGN KEY (report_id) REFERENCES community_reports(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    target TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT 'url',
    label TEXT NOT NULL DEFAULT '',
    last_score INTEGER NOT NULL DEFAULT 0,
    last_severity TEXT NOT NULL DEFAULT 'low',
    last_checked_at TEXT,
    check_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(user_id, target),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
`;

function persistDb() {
  if (!db) return;
  fs.mkdirSync(path.dirname(activeDbPath), { recursive: true });
  const data = db.export();
  fs.writeFileSync(activeDbPath, Buffer.from(data));
}

function queryAll(sql, params = []) {
  if (!db) throw new Error("Database not initialized");
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while (stmt.step()) {
    rows.push(stmt.getAsObject());
  }
  stmt.free();
  return rows;
}

function queryOne(sql, params = []) {
  const rows = queryAll(sql, params);
  return rows.length > 0 ? rows[0] : null;
}

function runQuery(sql, params = [], autoPersist = true) {
  if (!db) throw new Error("Database not initialized");
  db.run(sql, params);
  const changes = db.getRowsModified();
  const lastRow = queryOne("SELECT last_insert_rowid() AS id");
  if (autoPersist) persistDb();
  return { changes, lastInsertRowid: lastRow ? lastRow.id : 0 };
}

function seedDefaults() {
  const now = utcNowIso();
  const existingUsers = queryOne("SELECT COUNT(*) AS cnt FROM users").cnt;
  let demoUserId = null;

  if (existingUsers === 0) {
    const { hash, salt } = hashPassword("CyberShield#2026");
    const res = runQuery(
      `INSERT INTO users (username, email, password_hash, salt, role, clearance_level, created_at)
       VALUES (?, ?, ?, ?, 'analyst', 'TIER-3', ?)`,
      ["fsociety_analyst", "operator@cybershield.local", hash, salt, now],
      false
    );
    demoUserId = res.lastInsertRowid;
  } else {
    const first = queryOne("SELECT id FROM users ORDER BY id ASC LIMIT 1");
    demoUserId = first ? first.id : null;
  }

  const tiCount = queryOne("SELECT COUNT(*) AS cnt FROM threat_indicators").cnt;
  if (tiCount === 0) {
    const seedIocs = [
      ["paypa1-security-verify.xyz", "domain", "phishing", "critical", 97, "cybershield_seed", "Typosquatted PayPal credential harvesting domain using confusable digit substitution."],
      ["micros0ft-login-auth.top", "domain", "phishing", "critical", 95, "cybershield_seed", "Microsoft 365 AitM (Adversary-in-the-Middle) OAuth token theft kit."],
      ["usps-redelivery-fee-track.click", "domain", "smishing", "high", 92, "cybershield_seed", "SMS parcel redelivery scam harvesting credit cards via $0.99 customs fee lure."],
      ["talent-onboarding-remotecorp.icu", "domain", "fake_job", "high", 90, "cybershield_seed", "Fraudulent remote-work onboarding portal running fake check / equipment deposit scams."],
      ["quant-arb-vip-payout.cfd", "domain", "financial_fraud", "critical", 96, "cybershield_seed", "Pig-butchering crypto liquidity pool drainer promising guaranteed 18% weekly ROI."],
      ["185.220.101.47", "ip", "c2", "high", 86, "cybershield_seed", "Repeatedly observed credential exfiltration relay / Tor exit node in phishing kits."],
      ["0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "wallet", "financial_fraud", "high", 88, "cybershield_seed", "Example flagged scam collection address associated with fake airdrop approvals."],
      ["dhl-express-clearance-notice.sbs", "domain", "phishing", "high", 91, "cybershield_seed", "Logistics impersonation domain targeting small-business invoice & card details."],
    ];
    for (const [ind, indType, cat, sev, conf, src, desc] of seedIocs) {
      runQuery(
        `INSERT OR IGNORE INTO threat_indicators
         (indicator, indicator_type, category, severity, confidence, source, description, first_seen, last_seen, hits)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 12)`,
        [ind, indType, cat, sev, conf, src, desc, now, now],
        false
      );
    }
  }

  const repCount = queryOne("SELECT COUNT(*) AS cnt FROM community_reports").cnt;
  if (repCount === 0) {
    const seedReports = [
      [
        "fsociety_analyst",
        "fake_job",
        "Fake Remote Data Analyst Offer via Telegram + Equipment Check Scam",
        "hxxps://talent-onboarding-remotecorp[.]icu/check-deposit",
        "Recruiter reached out from a free @gmail.com address, conducted a text-only Telegram interview, and sent a mobile check image asking the candidate to wire $1,450 to a 'certified vendor'.",
        "Urgent: Deposit check today and send receipt on Telegram @HR_Desk99",
        "critical",
        "verified",
        34,
      ],
      [
        "fsociety_analyst",
        "smishing",
        "USPS Suspended Parcel SMS Lure Stealing Debit Cards",
        "hxxps://usps-redelivery-fee-track[.]click/confirm",
        "Mass SMS campaign claiming package is held at warehouse due to incomplete street number, demanding $1.35 redelivery fee and CVV.",
        "USPS: Your parcel #US99412 is suspended. Update address within 12 hrs.",
        "high",
        "verified",
        27,
      ],
      [
        "fsociety_analyst",
        "financial_fraud",
        "Guaranteed Weekly Crypto Arbitrage Task Platform",
        "hxxps://quant-arb-vip-payout[.]cfd/connect-wallet",
        "Victims are asked to deposit USDT to 'unlock VIP commission tiers' before withdrawal, followed by fake AML freeze fees.",
        "Deposit 500 USDT to unlock Tier-2 18% guaranteed daily settlement.",
        "critical",
        "verified",
        41,
      ],
      [
        "fsociety_analyst",
        "phishing",
        "Microsoft 365 MFA Fatigue + Evilginx Proxy Link",
        "hxxps://micros0ft-login-auth[.]top/oauth2/authorize",
        "Credential harvester spoofing corporate SSO login page to capture session cookies and bypass TOTP MFA.",
        "IT Security: Mandatory password & MFA re-sync required immediately.",
        "critical",
        "verified",
        19,
      ],
    ];
    seedReports.forEach(([reporter, cat, title, target, desc, snippet, sev, status, votes], idx) => {
      const ts = new Date(Date.now() - (idx + 1) * 6 * 3600 * 1000).toISOString();
      runQuery(
        `INSERT INTO community_reports
         (user_id, reporter_name, category, title, target_indicator, description, evidence_snippet, severity, status, upvotes, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [demoUserId, reporter, cat, title, target, desc, snippet, sev, status, votes, ts],
        false
      );
    });
  }

  const scanCount = queryOne("SELECT COUNT(*) AS cnt FROM scans").cnt;
  if (scanCount === 0 && demoUserId !== null) {
    const sampleScans = [
      [
        demoUserId,
        "url",
        "hxxps://paypa1-security-verify[.]xyz/login",
        "https://paypa1-security-verify.xyz/login",
        94,
        "critical",
        "CRITICAL THREAT — LIKELY CREDENTIAL PHISHING",
        "Domain impersonates PayPal using '1' character substitution on a high-risk .xyz TLD.",
        JSON.stringify([
          { code: "BRAND_TYPOSQUAT", label: "Brand Impersonation (PayPal)", severity: "critical", weight: 35, detail: "Host closely mimics 'paypal.com' via lookalike substitution." },
          { code: "HIGH_RISK_TLD", label: "High-Risk TLD (.xyz)", severity: "medium", weight: 15, detail: "Top-level domain .xyz has elevated abuse prevalence." },
          { code: "THREAT_FEED_MATCH", label: "Matched CyberShield Threat Intel", severity: "critical", weight: 35, detail: "Indicator present in local threat intelligence store." },
        ]),
        JSON.stringify({ domain: "paypa1-security-verify.xyz", tld: "xyz", entropy: 3.81, defanged: "hxxps://paypa1-security-verify[.]xyz/login" }),
        JSON.stringify({ dns: { checked: false }, tls: { checked: false }, rdap: { checked: false } }),
        JSON.stringify([
          "Do NOT enter credentials or financial information on this site.",
          "Navigate directly to paypal.com by typing it manually in your browser.",
          "If you already submitted details, rotate your password and revoke active sessions immediately.",
        ]),
        "",
        new Date(Date.now() - 3 * 3600 * 1000).toISOString(),
      ],
      [
        demoUserId,
        "job",
        "Remote Data Entry ($55/hr) via Telegram HR",
        "Congratulations! You are selected for Remote Data Entry at $55/hr. Interview on Telegram @HR_FastTrack. We will email a check for your MacBook vendor.",
        91,
        "critical",
        "FAKE JOB / ADVANCE-FEE CHECK SCAM",
        "Combines unrealistic hourly pay, off-platform Telegram interview, and classic fake equipment check fraud.",
        JSON.stringify([
          { code: "OFF_PLATFORM_CHAT", label: "Off-Platform Encrypted Messaging", severity: "high", weight: 28, detail: "Requests interview via Telegram instead of corporate email/ATS." },
          { code: "EQUIPMENT_CHECK_SCAM", label: "Fake Equipment Check Pattern", severity: "critical", weight: 40, detail: "Promises to send a check to purchase equipment from an alleged vendor." },
          { code: "UNREALISTIC_PAY", label: "Unrealistic Wage Bait", severity: "high", weight: 20, detail: "Offers $55/hr for generic remote data entry without screening." },
        ]),
        JSON.stringify({ extracted_handles: ["@HR_FastTrack"], payment_trap: "fake_check" }),
        JSON.stringify({}),
        JSON.stringify([
          "Never deposit a check sent by an unverified recruiter or wire funds to a 'vendor'.",
          "Verify job postings directly on the official company careers page.",
          "Legitimate employers never conduct hiring solely over Telegram or WhatsApp.",
        ]),
        "",
        new Date(Date.now() - 1 * 3600 * 1000).toISOString(),
      ],
    ];
    for (const row of sampleScans) {
      runQuery(
        `INSERT INTO scans
         (user_id, scan_type, target_summary, raw_input, risk_score, severity, verdict, summary,
          indicators_json, technical_json, external_intel_json, recommendations_json, ai_brief, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        row,
        false
      );
    }
    runQuery(
      `INSERT OR IGNORE INTO watchlist
       (user_id, target, target_type, label, last_score, last_severity, last_checked_at, check_count, created_at)
       VALUES (?, ?, 'url', ?, 4, 'safe', ?, 1, ?)`,
      [demoUserId, "https://example.org", "Baseline Safe Monitor", now, now],
      false
    );
  }
}

async function initDb(customDbPath = null) {
  activeDbPath = customDbPath || settings.dbPath;
  if (!SQL) {
    SQL = await initSqlJs();
  }
  if (db) {
    db.close();
    db = null;
  }
  fs.mkdirSync(path.dirname(activeDbPath), { recursive: true });
  if (fs.existsSync(activeDbPath)) {
    const fileBuf = fs.readFileSync(activeDbPath);
    db = new SQL.Database(fileBuf);
  } else {
    db = new SQL.Database();
  }
  db.run("PRAGMA foreign_keys = ON;");
  db.exec(SCHEMA_SQL);
  seedDefaults();
  persistDb();
}

function closeDb() {
  if (db) {
    persistDb();
    db.close();
    db = null;
  }
}

module.exports = {
  utcNowIso,
  hashPassword,
  verifyPassword,
  initDb,
  closeDb,
  persistDb,
  queryAll,
  queryOne,
  runQuery,
};

