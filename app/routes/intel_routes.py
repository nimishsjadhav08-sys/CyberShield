"""Threat intelligence feed, live feed synchronization, and IOC lookup endpoints."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from fastapi import APIRouter, HTTPException, Query

from app.database import db_session
from app.intel_integrations import (
    extract_registrable_domain,
    lookup_rdap,
    resolve_dns,
    sync_public_threat_feeds,
)
from app.threat_engine import refang_url

router = APIRouter(prefix="/api/intel", tags=["intelligence"])


def classify_ioc(value: str) -> str:
    val = value.strip()
    try:
        ipaddress.ip_address(val)
        return "ip"
    except ValueError:
        pass
    if re.match(r"^(?:https?|hxxps?)://", val, flags=re.I):
        return "url"
    if re.match(r"^[a-fA-F0-9]{32}$", val):
        return "md5"
    if re.match(r"^[a-fA-F0-9]{40}$", val):
        return "sha1"
    if re.match(r"^[a-fA-F0-9]{64}$", val):
        return "sha256"
    if re.match(r"^(?:0x[a-fA-F0-9]{40}|bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$", val):
        return "wallet"
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", val):
        return "email"
    if "." in val and " " not in val:
        return "domain"
    return "unknown"


@router.get("/feed")
def get_threat_feed(
    category: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    if category:
        clauses.append("category = ?")
        params.append(category)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if q:
        clauses.append("(lower(indicator) LIKE ? OR lower(description) LIKE ?)")
        like_q = f"%{q.strip().lower()}%"
        params.extend([like_q, like_q])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db_session() as conn:
        rows = conn.execute(
            f"SELECT * FROM threat_indicators {where_sql} ORDER BY last_seen DESC, id DESC LIMIT ?",
            [*params, limit],
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) AS cnt FROM threat_indicators").fetchone()["cnt"]
    return {"total_indicators": total, "indicators": [dict(r) for r in rows]}


@router.post("/sync")
def trigger_feed_sync() -> dict[str, Any]:
    """Synchronize live indicators from Abuse.ch URLhaus and OpenPhish public feeds."""
    return sync_public_threat_feeds(limit_per_feed=35)


@router.get("/lookup")
def lookup_ioc(ioc: str = Query(..., min_length=2, max_length=500)) -> dict[str, Any]:
    cleaned = ioc.strip()
    ioc_type = classify_ioc(cleaned)
    if ioc_type == "unknown":
        raise HTTPException(status_code=400, detail="Unrecognized IOC format. Enter a URL, domain, IP, hash, email, or crypto wallet.")

    search_candidates = [cleaned.lower()]
    if ioc_type == "url":
        refanged = refang_url(cleaned)
        search_candidates.append(refanged.lower())
        host = refanged.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower()
        search_candidates.extend([host, extract_registrable_domain(host)])
    elif ioc_type == "domain":
        search_candidates.append(extract_registrable_domain(cleaned))

    placeholders = ",".join("?" for _ in search_candidates)
    with db_session() as conn:
        matches = conn.execute(
            f"SELECT * FROM threat_indicators WHERE lower(indicator) IN ({placeholders})",
            search_candidates,
        ).fetchall()

    dns_info = None
    rdap_info = None
    if ioc_type in ("domain", "url"):
        host = cleaned if ioc_type == "domain" else refang_url(cleaned).split("://", 1)[-1].split("/", 1)[0].split(":")[0]
        dns_info = resolve_dns(host)
        rdap_info = lookup_rdap(host)

    return {
        "ioc": cleaned,
        "ioc_type": ioc_type,
        "matched": len(matches) > 0,
        "matches": [dict(m) for m in matches],
        "dns": dns_info,
        "rdap": rdap_info,
    }

