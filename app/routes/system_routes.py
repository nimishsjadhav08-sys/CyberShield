"""System health, telemetry dashboard stats, and interactive CyberShield terminal console."""

from __future__ import annotations

import base64
import hashlib
import json
import shlex
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.auth import get_optional_user
from app.config import settings
from app.database import db_session, utc_now_iso
from app.intel_integrations import get_effective_api_keys, inspect_tls, lookup_rdap, resolve_dns
from app.routes.intel_routes import classify_ioc
from app.threat_engine import analyze_url, defang_text, refang_url, shannon_entropy

router = APIRouter(prefix="/api", tags=["system"])


class TerminalCommandRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=600)


@router.get("/health")
def health_check() -> dict[str, Any]:
    with db_session() as conn:
        conn.execute("SELECT 1").fetchone()
    return {
        "status": "operational",
        "service": settings.app_name,
        "version": settings.version,
        "timestamp": utc_now_iso(),
    }


@router.get("/stats")
def dashboard_stats(user: dict[str, Any] | None = Depends(get_optional_user)) -> dict[str, Any]:
    with db_session() as conn:
        total_scans = conn.execute("SELECT COUNT(*) AS cnt FROM scans").fetchone()["cnt"]
        high_risk_scans = conn.execute(
            "SELECT COUNT(*) AS cnt FROM scans WHERE severity IN ('high', 'critical')"
        ).fetchone()["cnt"]
        total_iocs = conn.execute("SELECT COUNT(*) AS cnt FROM threat_indicators").fetchone()["cnt"]
        total_reports = conn.execute("SELECT COUNT(*) AS cnt FROM community_reports").fetchone()["cnt"]
        verified_reports = conn.execute(
            "SELECT COUNT(*) AS cnt FROM community_reports WHERE status = 'verified'"
        ).fetchone()["cnt"]
        avg_score_row = conn.execute("SELECT AVG(risk_score) AS avg_s FROM scans").fetchone()
        avg_risk_score = round(avg_score_row["avg_s"] or 0, 1)

        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM scans GROUP BY severity"
        ).fetchall()
        severity_breakdown = {s: 0 for s in ("safe", "low", "medium", "high", "critical")}
        for r in sev_rows:
            severity_breakdown[r["severity"]] = r["cnt"]

        type_rows = conn.execute(
            "SELECT scan_type, COUNT(*) AS cnt FROM scans GROUP BY scan_type"
        ).fetchall()
        scan_type_breakdown = {r["scan_type"]: r["cnt"] for r in type_rows}

        cat_rows = conn.execute(
            "SELECT category, COUNT(*) AS cnt FROM threat_indicators GROUP BY category ORDER BY cnt DESC"
        ).fetchall()
        intel_categories = {r["category"]: r["cnt"] for r in cat_rows}

        watchlist_count = 0
        if user:
            watchlist_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM watchlist WHERE user_id = ?", (user["id"],)
            ).fetchone()["cnt"]

    api_keys = get_effective_api_keys(user["id"] if user else None)
    return {
        "total_scans": total_scans,
        "high_risk_scans": high_risk_scans,
        "avg_risk_score": avg_risk_score,
        "total_iocs": total_iocs,
        "total_reports": total_reports,
        "verified_reports": verified_reports,
        "watchlist_count": watchlist_count,
        "severity_breakdown": severity_breakdown,
        "scan_type_breakdown": scan_type_breakdown,
        "intel_categories": intel_categories,
        "active_integrations": {
            "dns_tls_rdap": True,
            "urlhaus_openphish": True,
            "virustotal": bool(api_keys.get("virustotal")),
            "urlscan": bool(api_keys.get("urlscan")),
            "abuseipdb": bool(api_keys.get("abuseipdb")),
            "ai_analyst": bool(api_keys.get("gemini") or api_keys.get("openai")),
        },
        "timestamp": utc_now_iso(),
    }


@router.post("/terminal/exec")
def execute_terminal_command(
    payload: TerminalCommandRequest,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    """Execute safe, sandboxed investigative CLI commands in CyberShield Console."""
    raw_cmd = payload.command.strip()
    try:
        parts = shlex.split(raw_cmd)
    except ValueError as exc:
        return {"ok": False, "command": raw_cmd, "output": f"[SYNTAX ERROR] {exc}"}

    if not parts:
        return {"ok": True, "command": raw_cmd, "output": ""}

    cmd = parts[0].lower()
    args = parts[1:]

    if cmd == "help":
        help_text = (
            "CYBERSHIELD FORENSIC TERMINAL v1.0 — AVAILABLE COMMANDS:\n"
            "  help                  Show this command reference\n"
            "  status                Show engine, database, and integration status\n"
            "  scan <url>            Run live URL threat analysis\n"
            "  dns <domain>          Resolve live A / AAAA / PTR records\n"
            "  tls <domain>          Inspect live TLS/SSL certificate metadata\n"
            "  rdap <domain>         Query ICANN RDAP registrar & domain age\n"
            "  ioc <indicator>       Classify & search indicator in threat feed\n"
            "  entropy <text>        Compute Shannon entropy (obfuscation score)\n"
            "  defang <url>          Convert live URL to safe defanged format\n"
            "  refang <url>          Restore defanged URL to canonical format\n"
            "  b64decode <token>     Safely decode Base64 strings in phishing links\n"
            "  hash <text>           Compute MD5 / SHA-1 / SHA-256 digests\n"
            "  clear                 Clear terminal buffer (handled client-side)"
        )
        return {"ok": True, "command": raw_cmd, "output": help_text}

    if cmd == "status":
        stats = dashboard_stats(user)
        return {"ok": True, "command": raw_cmd, "output": json.dumps(stats, indent=2)}

    if not args:
        return {"ok": False, "command": raw_cmd, "output": f"[USAGE ERROR] '{cmd}' requires an argument. Type 'help'."}

    target = " ".join(args)

    if cmd == "dns":
        res = resolve_dns(target)
        return {"ok": True, "command": raw_cmd, "output": json.dumps(res, indent=2)}

    if cmd == "tls":
        res = inspect_tls(target)
        return {"ok": True, "command": raw_cmd, "output": json.dumps(res, indent=2)}

    if cmd == "rdap":
        res = lookup_rdap(target)
        return {"ok": True, "command": raw_cmd, "output": json.dumps(res, indent=2)}

    if cmd == "scan":
        try:
            api_keys = get_effective_api_keys(user["id"] if user else None)
            res = analyze_url(target, live_lookup=True, api_keys=api_keys)
            compact = {
                "target": res["target_summary"],
                "risk_score": res["risk_score"],
                "severity": res["severity"],
                "verdict": res["verdict"],
                "indicators": [f"[{i['severity'].upper()}] {i['label']}" for i in res["indicators"]],
                "dns_ips": res["external_intel"].get("dns", {}).get("ipv4", []),
                "domain_age_days": res["external_intel"].get("rdap", {}).get("domain_age_days"),
                "tls_valid": res["external_intel"].get("tls", {}).get("valid"),
            }
            return {"ok": True, "command": raw_cmd, "output": json.dumps(compact, indent=2)}
        except Exception as exc:
            return {"ok": False, "command": raw_cmd, "output": f"[SCAN ERROR] {exc}"}

    if cmd == "ioc":
        ioc_type = classify_ioc(target)
        with db_session() as conn:
            rows = conn.execute(
                "SELECT indicator, category, severity, source, description FROM threat_indicators WHERE lower(indicator) LIKE ? LIMIT 10",
                (f"%{target.lower()}%",),
            ).fetchall()
        return {
            "ok": True,
            "command": raw_cmd,
            "output": json.dumps(
                {"ioc": target, "classified_as": ioc_type, "feed_matches": [dict(r) for r in rows]},
                indent=2,
            ),
        }

    if cmd == "entropy":
        return {
            "ok": True,
            "command": raw_cmd,
            "output": f"length={len(target)} shannon_entropy={shannon_entropy(target)} bits/char",
        }

    if cmd == "defang":
        return {"ok": True, "command": raw_cmd, "output": defang_text(target)}

    if cmd == "refang":
        return {"ok": True, "command": raw_cmd, "output": refang_url(target)}

    if cmd == "b64decode":
        try:
            padded = target + "=" * (-len(target) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
            return {"ok": True, "command": raw_cmd, "output": decoded}
        except Exception as exc:
            return {"ok": False, "command": raw_cmd, "output": f"[DECODE ERROR] {exc}"}

    if cmd == "hash":
        raw_bytes = target.encode("utf-8")
        return {
            "ok": True,
            "command": raw_cmd,
            "output": (
                f"MD5   : {hashlib.md5(raw_bytes).hexdigest()}\n"
                f"SHA1  : {hashlib.sha1(raw_bytes).hexdigest()}\n"
                f"SHA256: {hashlib.sha256(raw_bytes).hexdigest()}"
            ),
        }

    return {"ok": False, "command": raw_cmd, "output": f"[UNKNOWN COMMAND] '{cmd}'. Type 'help' for supported commands."}

