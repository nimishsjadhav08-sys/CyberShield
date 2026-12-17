"""Threat scanning and forensic scan history endpoints."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field

from app.auth import get_current_user, get_optional_user
from app.database import db_session, utc_now_iso
from app.intel_integrations import get_effective_api_keys
from app.threat_engine import (
    analyze_email_headers,
    analyze_financial,
    analyze_job_offer,
    analyze_message,
    analyze_url,
)

router = APIRouter(prefix="/api", tags=["scans"])


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)
    live_lookup: bool = True


class MessageScanRequest(BaseModel):
    text: str = Field(..., min_length=5, max_length=10000)
    channel: str = Field(default="sms_or_email", max_length=40)
    live_lookup: bool = True


class JobScanRequest(BaseModel):
    offer_text: str = Field(..., min_length=5, max_length=10000)
    recruiter_email: str = Field(default="", max_length=200)
    company_website: str = Field(default="", max_length=500)
    stated_pay: str = Field(default="", max_length=120)
    live_lookup: bool = True


class FinancialScanRequest(BaseModel):
    description: str = Field(..., min_length=5, max_length=10000)
    payment_method: str = Field(default="", max_length=120)
    promised_return: str = Field(default="", max_length=120)
    counterparty_url_or_wallet: str = Field(default="", max_length=500)
    live_lookup: bool = True


class EmailScanRequest(BaseModel):
    raw_headers: str = Field(..., min_length=15, max_length=40000)


def _persist_scan(
    user: dict[str, Any] | None,
    raw_input: str,
    result: dict[str, Any],
) -> dict[str, Any]:
    now = utc_now_iso()
    user_id = user["id"] if user else None
    with db_session() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                user_id, scan_type, target_summary, raw_input, risk_score, severity, verdict, summary,
                indicators_json, technical_json, external_intel_json, recommendations_json, ai_brief, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                result["scan_type"],
                result["target_summary"],
                raw_input[:12000],
                result["risk_score"],
                result["severity"],
                result["verdict"],
                result["summary"],
                json.dumps(result["indicators"]),
                json.dumps(result["technical"]),
                json.dumps(result["external_intel"]),
                json.dumps(result["recommendations"]),
                result.get("ai_brief", ""),
                now,
            ),
        )
        scan_id = cur.lastrowid

    return {"id": scan_id, "created_at": now, **result}


def _row_to_scan_dict(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "scan_type": row["scan_type"],
        "target_summary": row["target_summary"],
        "risk_score": row["risk_score"],
        "severity": row["severity"],
        "verdict": row["verdict"],
        "summary": row["summary"],
        "indicators": json.loads(row["indicators_json"]),
        "technical": json.loads(row["technical_json"]),
        "external_intel": json.loads(row["external_intel_json"]),
        "recommendations": json.loads(row["recommendations_json"]),
        "ai_brief": row["ai_brief"],
        "created_at": row["created_at"],
    }


@router.post("/scan/url")
def scan_url_endpoint(
    payload: UrlScanRequest,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    api_keys = get_effective_api_keys(user["id"] if user else None)
    try:
        result = analyze_url(payload.url, live_lookup=payload.live_lookup, api_keys=api_keys)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_scan(user, payload.url, result)


@router.post("/scan/message")
def scan_message_endpoint(
    payload: MessageScanRequest,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    api_keys = get_effective_api_keys(user["id"] if user else None)
    try:
        result = analyze_message(
            payload.text,
            channel=payload.channel,
            live_lookup=payload.live_lookup,
            api_keys=api_keys,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_scan(user, payload.text, result)


@router.post("/scan/job")
def scan_job_endpoint(
    payload: JobScanRequest,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    api_keys = get_effective_api_keys(user["id"] if user else None)
    try:
        result = analyze_job_offer(
            payload.offer_text,
            recruiter_email=payload.recruiter_email,
            company_website=payload.company_website,
            stated_pay=payload.stated_pay,
            live_lookup=payload.live_lookup,
            api_keys=api_keys,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_scan(user, payload.offer_text, result)


@router.post("/scan/financial")
def scan_financial_endpoint(
    payload: FinancialScanRequest,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    api_keys = get_effective_api_keys(user["id"] if user else None)
    try:
        result = analyze_financial(
            payload.description,
            payment_method=payload.payment_method,
            promised_return=payload.promised_return,
            counterparty_url_or_wallet=payload.counterparty_url_or_wallet,
            live_lookup=payload.live_lookup,
            api_keys=api_keys,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_scan(user, payload.description, result)


@router.post("/scan/email")
def scan_email_endpoint(
    payload: EmailScanRequest,
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    api_keys = get_effective_api_keys(user["id"] if user else None)
    try:
        result = analyze_email_headers(payload.raw_headers, api_keys=api_keys)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _persist_scan(user, payload.raw_headers, result)


@router.get("/scans")
def list_scans(
    scan_type: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(default=30, ge=1, le=100),
    user: dict[str, Any] | None = Depends(get_optional_user),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    if user:
        clauses.append("(user_id = ? OR user_id IS NULL)")
        params.append(user["id"])
    if scan_type:
        clauses.append("scan_type = ?")
        params.append(scan_type)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db_session() as conn:
        rows = conn.execute(
            f"SELECT * FROM scans {where_sql} ORDER BY id DESC LIMIT ?",
            [*params, limit],
        ).fetchall()
    return {"scans": [_row_to_scan_dict(r) for r in rows]}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: int) -> dict[str, Any]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    return _row_to_scan_dict(row)


@router.get("/scans/{scan_id}/export")
def export_scan(scan_id: int, format: str = Query(default="json")) -> Response:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    data = _row_to_scan_dict(row)

    if format.lower() == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["scan_id", "type", "target", "risk_score", "severity", "verdict", "indicator_code", "indicator_label", "weight", "detail"])
        if data["indicators"]:
            for ind in data["indicators"]:
                writer.writerow([
                    data["id"], data["scan_type"], data["target_summary"], data["risk_score"],
                    data["severity"], data["verdict"], ind["code"], ind["label"], ind["weight"], ind["detail"],
                ])
        else:
            writer.writerow([
                data["id"], data["scan_type"], data["target_summary"], data["risk_score"],
                data["severity"], data["verdict"], "NONE", "No anomalies", 0, data["summary"],
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="cybershield-scan-{scan_id}.csv"'},
        )

    return Response(
        content=json.dumps(data, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="cybershield-scan-{scan_id}.json"'},
    )


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: int, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, str]:
    with db_session() as conn:
        row = conn.execute("SELECT id, user_id FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Scan record not found.")
        if row["user_id"] not in (None, user["id"]) and user["role"] != "admin":
            raise HTTPException(status_code=403, detail="Not authorized to delete this scan.")
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    return {"status": "deleted"}

