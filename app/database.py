"""SQLite database initialization, connection pooling, and seed intelligence."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from app.config import settings


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    if salt is None:
        salt = secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    )
    return derived.hex(), salt


def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    candidate, _ = hash_password(password, salt)
    return secrets.compare_digest(candidate, stored_hash)


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    path = db_path or settings.db_path
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


@contextmanager
def db_session(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA_SQL = """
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
"""


def init_db(db_path: Path | None = None) -> None:
    """Create tables and seed initial intelligence if database is empty."""
    with db_session(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        _seed_defaults(conn)


def _seed_defaults(conn: sqlite3.Connection) -> None:
    now = utc_now_iso()

    # Seed demo investigator account if no users exist
    existing_users = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
    demo_user_id: int | None = None
    if existing_users == 0:
        pw_hash, salt = hash_password("CyberShield#2026")
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, salt, role, clearance_level, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("fsociety_analyst", "operator@cybershield.local", pw_hash, salt, "analyst", "TIER-3", now),
        )
        demo_user_id = cur.lastrowid
    else:
        row = conn.execute("SELECT id FROM users ORDER BY id ASC LIMIT 1").fetchone()
        demo_user_id = row["id"] if row else None

    # Seed baseline threat indicators if empty
    ti_count = conn.execute("SELECT COUNT(*) AS cnt FROM threat_indicators").fetchone()["cnt"]
    if ti_count == 0:
        seed_iocs = [
            (
                "paypa1-security-verify.xyz",
                "domain",
                "phishing",
                "critical",
                97,
                "cybershield_seed",
                "Typosquatted PayPal credential harvesting domain using confusable digit substitution.",
            ),
            (
                "micros0ft-login-auth.top",
                "domain",
                "phishing",
                "critical",
                95,
                "cybershield_seed",
                "Microsoft 365 AitM (Adversary-in-the-Middle) OAuth token theft kit.",
            ),
            (
                "usps-redelivery-fee-track.click",
                "domain",
                "smishing",
                "high",
                92,
                "cybershield_seed",
                "SMS parcel redelivery scam harvesting credit cards via $0.99 customs fee lure.",
            ),
            (
                "talent-onboarding-remotecorp.icu",
                "domain",
                "fake_job",
                "high",
                90,
                "cybershield_seed",
                "Fraudulent remote-work onboarding portal running fake check / equipment deposit scams.",
            ),
            (
                "quant-arb-vip-payout.cfd",
                "domain",
                "financial_fraud",
                "critical",
                96,
                "cybershield_seed",
                "Pig-butchering crypto liquidity pool drainer promising guaranteed 18% weekly ROI.",
            ),
            (
                "185.220.101.47",
                "ip",
                "c2",
                "high",
                86,
                "cybershield_seed",
                "Repeatedly observed credential exfiltration relay / Tor exit node in phishing kits.",
            ),
            (
                "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
                "wallet",
                "financial_fraud",
                "high",
                88,
                "cybershield_seed",
                "Example flagged scam collection address associated with fake airdrop approvals.",
            ),
            (
                "dhl-express-clearance-notice.sbs",
                "domain",
                "phishing",
                "high",
                91,
                "cybershield_seed",
                "Logistics impersonation domain targeting small-business invoice & card details.",
            ),
        ]
        for ind, ind_type, cat, sev, conf, src, desc in seed_iocs:
            conn.execute(
                """
                INSERT OR IGNORE INTO threat_indicators
                (indicator, indicator_type, category, severity, confidence, source, description, first_seen, last_seen, hits)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ind, ind_type, cat, sev, conf, src, desc, now, now, 12),
            )

    # Seed community reports if empty
    rep_count = conn.execute("SELECT COUNT(*) AS cnt FROM community_reports").fetchone()["cnt"]
    if rep_count == 0:
        seed_reports = [
            (
                "fsociety_analyst",
                "fake_job",
                "Fake Remote Data Analyst Offer via Telegram + Equipment Check Scam",
                "hxxps://talent-onboarding-remotecorp[.]icu/check-deposit",
                "Recruiter reached out from a free @gmail.com address, conducted a text-only Telegram interview, and sent a mobile check image asking the candidate to wire $1,450 to a 'certified vendor'.",
                "Urgent: Deposit check today and send receipt on Telegram @HR_Desk99",
                "critical",
                "verified",
                34,
            ),
            (
                "fsociety_analyst",
                "smishing",
                "USPS Suspended Parcel SMS Lure Stealing Debit Cards",
                "hxxps://usps-redelivery-fee-track[.]click/confirm",
                "Mass SMS campaign claiming package is held at warehouse due to incomplete street number, demanding $1.35 redelivery fee and CVV.",
                "USPS: Your parcel #US99412 is suspended. Update address within 12 hrs.",
                "high",
                "verified",
                27,
            ),
            (
                "fsociety_analyst",
                "financial_fraud",
                "Guaranteed Weekly Crypto Arbitrage Task Platform",
                "hxxps://quant-arb-vip-payout[.]cfd/connect-wallet",
                "Victims are asked to deposit USDT to 'unlock VIP commission tiers' before withdrawal, followed by fake AML freeze fees.",
                "Deposit 500 USDT to unlock Tier-2 18% guaranteed daily settlement.",
                "critical",
                "verified",
                41,
            ),
            (
                "fsociety_analyst",
                "phishing",
                "Microsoft 365 MFA Fatigue + Evilginx Proxy Link",
                "hxxps://micros0ft-login-auth[.]top/oauth2/authorize",
                "Credential harvester spoofing corporate SSO login page to capture session cookies and bypass TOTP MFA.",
                "IT Security: Mandatory password & MFA re-sync required immediately.",
                "critical",
                "verified",
                19,
            ),
        ]
        for idx, (reporter, cat, title, target, desc, snippet, sev, status, votes) in enumerate(seed_reports):
            ts = (datetime.now(timezone.utc) - timedelta(hours=(idx + 1) * 6)).isoformat()
            conn.execute(
                """
                INSERT INTO community_reports
                (user_id, reporter_name, category, title, target_indicator, description, evidence_snippet, severity, status, upvotes, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (demo_user_id, reporter, cat, title, target, desc, snippet, sev, status, votes, ts),
            )

    # Seed initial watchlist & sample forensic scans for rich initial dashboard
    scan_count = conn.execute("SELECT COUNT(*) AS cnt FROM scans").fetchone()["cnt"]
    if scan_count == 0 and demo_user_id is not None:
        sample_scans = [
            (
                demo_user_id,
                "url",
                "hxxps://paypa1-security-verify[.]xyz/login",
                "https://paypa1-security-verify.xyz/login",
                94,
                "critical",
                "CRITICAL THREAT — LIKELY CREDENTIAL PHISHING",
                "Domain impersonates PayPal using '1' character substitution on a high-risk .xyz TLD.",
                json.dumps([
                    {"code": "BRAND_TYPOSQUAT", "label": "Brand Impersonation (PayPal)", "severity": "critical", "weight": 35, "detail": "Host closely mimics 'paypal.com' via lookalike substitution."},
                    {"code": "HIGH_RISK_TLD", "label": "High-Risk TLD (.xyz)", "severity": "medium", "weight": 15, "detail": "Top-level domain .xyz has elevated abuse prevalence."},
                    {"code": "THREAT_FEED_MATCH", "label": "Matched CyberShield Threat Intel", "severity": "critical", "weight": 35, "detail": "Indicator present in local threat intelligence store."},
                ]),
                json.dumps({"domain": "paypa1-security-verify.xyz", "tld": "xyz", "entropy": 3.81, "defanged": "hxxps://paypa1-security-verify[.]xyz/login"}),
                json.dumps({"dns": {"resolved": False}, "tls": {"checked": False}, "rdap": {"checked": False}}),
                json.dumps([
                    "Do NOT enter credentials or financial information on this site.",
                    "Navigate directly to paypal.com by typing it manually in your browser.",
                    "If you already submitted details, rotate your password and revoke active sessions immediately.",
                ]),
                "",
                (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat(),
            ),
            (
                demo_user_id,
                "job",
                "Remote Data Entry ($55/hr) via Telegram HR",
                "Congratulations! You are selected for Remote Data Entry at $55/hr. Interview on Telegram @HR_FastTrack. We will email a check for your MacBook vendor.",
                91,
                "critical",
                "FAKE JOB / ADVANCE-FEE CHECK SCAM",
                "Combines unrealistic hourly pay, off-platform Telegram interview, and classic fake equipment check fraud.",
                json.dumps([
                    {"code": "OFF_PLATFORM_CHAT", "label": "Off-Platform Encrypted Messaging", "severity": "high", "weight": 28, "detail": "Requests interview via Telegram instead of corporate email/ATS."},
                    {"code": "EQUIPMENT_CHECK_SCAM", "label": "Fake Equipment Check Pattern", "severity": "critical", "weight": 40, "detail": "Promises to send a check to purchase equipment from an alleged vendor."},
                    {"code": "UNREALISTIC_PAY", "label": "Unrealistic Wage Bait", "severity": "high", "weight": 20, "detail": "Offers $55/hr for generic remote data entry without screening."},
                ]),
                json.dumps({"extracted_handles": ["@HR_FastTrack"], "payment_trap": "fake_check"}),
                json.dumps({}),
                json.dumps([
                    "Never deposit a check sent by an unverified recruiter or wire funds to a 'vendor'.",
                    "Verify job postings directly on the official company careers page.",
                    "Legitimate employers never conduct hiring solely over Telegram or WhatsApp.",
                ]),
                "",
                (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
            ),
        ]
        for row in sample_scans:
            conn.execute(
                """
                INSERT INTO scans
                (user_id, scan_type, target_summary, raw_input, risk_score, severity, verdict, summary,
                 indicators_json, technical_json, external_intel_json, recommendations_json, ai_brief, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                row,
            )

        conn.execute(
            """
            INSERT OR IGNORE INTO watchlist
            (user_id, target, target_type, label, last_score, last_severity, last_checked_at, check_count, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (demo_user_id, "https://example.org", "url", "Baseline Safe Monitor", 4, "safe", now, 1, now),
        )

