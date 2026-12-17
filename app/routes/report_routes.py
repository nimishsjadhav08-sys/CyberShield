"""Community threat reporting and personal domain/URL watchlist endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.auth import get_current_user, get_optional_user
from app.database import db_session, utc_now_iso
from app.intel_integrations import get_effective_api_keys
from app.threat_engine import analyze_url, defang_text

router = APIRouter(prefix="/api", tags=["community-and-watchlist"])

VALID_CATEGORIES = {"phishing", "smishing", "fake_job", "financial_fraud", "malware", "impersonation"}
VALID_SEVERITIES = {"low", "medium", "high", "critical"}


class ReportCreateRequest(BaseModel):
    category: str = Field(..., min_length=2, max_length=40)
    title: str = Field(..., min_length=5, max_length=160)
    target_indicator: str = Field(..., min_length=3, max_length=300)
    description: str = Field(..., min_length=10, max_length=3000)
    evidence_snippet: str = Field(default="", max_length=1000)
    severity: str = Field(default="high", max_length=20)


class ReportStatusRequest(BaseModel):
    status: str = Field(..., pattern="^(pending_review|verified|mitigated)$")


class WatchlistCreateRequest(BaseModel):
    target: str = Field(..., min_length=3, max_length=500)
    label: str = Field(default="", max_length=100)


@router.get("/reports")
def list_reports(
    category: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    if category:
        clauses.append("category = ?")
        params.append(category)
    if status_filter:
        clauses.append("status = ?")
        params.append(status_filter)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db_session() as conn:
        rows = conn.execute(
            f"SELECT * FROM community_reports {where_sql} ORDER BY upvotes DESC, id DESC LIMIT 60",
            params,
        ).fetchall()
        voted_ids: set[int] = set()
        if user:
            vrows = conn.execute(
                "SELECT report_id FROM report_votes WHERE user_id = ?",
                (user["id"],),
            ).fetchall()
            voted_ids = {r["report_id"] for r in vrows}

    reports = []
    for r in rows:
        item = dict(r)
        item["user_voted"] = item["id"] in voted_ids
        reports.append(item)
    return {"reports": reports}


@router.post("/reports", status_code=status.HTTP_201_CREATED)
def create_report(
    payload: ReportCreateRequest,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    category = payload.category.strip().lower()
    if category not in VALID_CATEGORIES:
        raise HTTPException(status_code=400, detail=f"Category must be one of: {', '.join(sorted(VALID_CATEGORIES))}")
    severity = payload.severity.strip().lower()
    if severity not in VALID_SEVERITIES:
        severity = "high"

    now = utc_now_iso()
    reporter_name = user["username"] if user else "anonymous_citizen"
    user_id = user["id"] if user else None
    defanged_target = defang_text(payload.target_indicator.strip()) if "http" in payload.target_indicator.lower() or "." in payload.target_indicator else payload.target_indicator.strip()

    with db_session() as conn:
        cur = conn.execute(
            """
            INSERT INTO community_reports
            (user_id, reporter_name, category, title, target_indicator, description, evidence_snippet, severity, status, upvotes, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending_review', 1, ?)
            """,
            (
                user_id,
                reporter_name,
                category,
                payload.title.strip(),
                defanged_target,
                payload.description.strip(),
                payload.evidence_snippet.strip(),
                severity,
                now,
            ),
        )
        report_id = cur.lastrowid

        # Feed sanitized indicator into threat_indicators store for cross-correlation
        ind_raw = payload.target_indicator.strip()[:240]
        ind_type = "url" if "http" in ind_raw.lower() else ("wallet" if ind_raw.startswith(("0x", "bc1")) else "domain")
        conn.execute(
            """
            INSERT INTO threat_indicators
            (indicator, indicator_type, category, severity, confidence, source, description, first_seen, last_seen, hits)
            VALUES (?, ?, ?, ?, 75, 'community', ?, ?, ?, 1)
            ON CONFLICT(indicator) DO UPDATE SET last_seen = excluded.last_seen, hits = hits + 1
            """,
            (ind_raw, ind_type, category, severity, payload.title.strip(), now, now),
        )
        created = conn.execute("SELECT * FROM community_reports WHERE id = ?", (report_id,)).fetchone()

    item = dict(created)
    item["user_voted"] = False
    return {"report": item}


@router.post("/reports/{report_id}/vote")
def toggle_report_vote(
    report_id: int,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    with db_session() as conn:
        report = conn.execute("SELECT id, upvotes FROM community_reports WHERE id = ?", (report_id,)).fetchone()
        if not report:
            raise HTTPException(status_code=404, detail="Report not found.")

        existing = conn.execute(
            "SELECT 1 FROM report_votes WHERE report_id = ? AND user_id = ?",
            (report_id, user["id"]),
        ).fetchone()
        if existing:
            conn.execute("DELETE FROM report_votes WHERE report_id = ? AND user_id = ?", (report_id, user["id"]))
            conn.execute("UPDATE community_reports SET upvotes = MAX(0, upvotes - 1) WHERE id = ?", (report_id,))
            voted = False
        else:
            conn.execute(
                "INSERT INTO report_votes (report_id, user_id, created_at) VALUES (?, ?, ?)",
                (report_id, user["id"], utc_now_iso()),
            )
            conn.execute("UPDATE community_reports SET upvotes = upvotes + 1 WHERE id = ?", (report_id,))
            voted = True
        updated = conn.execute("SELECT upvotes FROM community_reports WHERE id = ?", (report_id,)).fetchone()
    return {"report_id": report_id, "upvotes": updated["upvotes"], "user_voted": voted}


@router.patch("/reports/{report_id}/status")
def update_report_status(
    report_id: int,
    payload: ReportStatusRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    if user["role"] not in ("analyst", "admin"):
        raise HTTPException(status_code=403, detail="Analyst clearance required to verify report status.")
    with db_session() as conn:
        cur = conn.execute("UPDATE community_reports SET status = ? WHERE id = ?", (payload.status, report_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Report not found.")
        row = conn.execute("SELECT * FROM community_reports WHERE id = ?", (report_id,)).fetchone()
    return {"report": dict(row)}


@router.get("/watchlist")
def list_watchlist(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_session() as conn:
        rows = conn.execute(
            "SELECT * FROM watchlist WHERE user_id = ? ORDER BY last_score DESC, id DESC",
            (user["id"],),
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/watchlist", status_code=status.HTTP_201_CREATED)
def add_watchlist_item(
    payload: WatchlistCreateRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    target = payload.target.strip()
    api_keys = get_effective_api_keys(user["id"])
    try:
        scan_res = analyze_url(target, live_lookup=True, api_keys=api_keys)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = utc_now_iso()
    normalized_target = scan_res["technical"]["normalized_url"]
    label = payload.label.strip() or scan_res["technical"]["host"]

    with db_session() as conn:
        existing = conn.execute(
            "SELECT id FROM watchlist WHERE user_id = ? AND target = ?",
            (user["id"], normalized_target),
        ).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Target is already in your watchlist.")
        cur = conn.execute(
            """
            INSERT INTO watchlist
            (user_id, target, target_type, label, last_score, last_severity, last_checked_at, check_count, created_at)
            VALUES (?, ?, 'url', ?, ?, ?, ?, 1, ?)
            """,
            (user["id"], normalized_target, label, scan_res["risk_score"], scan_res["severity"], now, now),
        )
        row = conn.execute("SELECT * FROM watchlist WHERE id = ?", (cur.lastrowid,)).fetchone()
    return {"item": dict(row), "scan": scan_res}


@router.post("/watchlist/{item_id}/rescan")
def rescan_watchlist_item(
    item_id: int,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    with db_session() as conn:
        row = conn.execute(
            "SELECT * FROM watchlist WHERE id = ? AND user_id = ?",
            (item_id, user["id"]),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Watchlist item not found.")

    api_keys = get_effective_api_keys(user["id"])
    scan_res = analyze_url(row["target"], live_lookup=True, api_keys=api_keys)
    now = utc_now_iso()
    prev_score = row["last_score"]

    with db_session() as conn:
        conn.execute(
            """
            UPDATE watchlist
            SET last_score = ?, last_severity = ?, last_checked_at = ?, check_count = check_count + 1
            WHERE id = ?
            """,
            (scan_res["risk_score"], scan_res["severity"], now, item_id),
        )
        updated = conn.execute("SELECT * FROM watchlist WHERE id = ?", (item_id,)).fetchone()

    return {
        "item": dict(updated),
        "previous_score": prev_score,
        "delta": scan_res["risk_score"] - prev_score,
        "scan": scan_res,
    }


@router.delete("/watchlist/{item_id}")
def delete_watchlist_item(
    item_id: int,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, str]:
    with db_session() as conn:
        cur = conn.execute("DELETE FROM watchlist WHERE id = ? AND user_id = ?", (item_id, user["id"]))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Watchlist item not found.")
    return {"status": "removed"}

