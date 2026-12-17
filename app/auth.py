"""Authentication, HMAC-SHA256 bearer tokens, session revocation, and FastAPI dependencies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from fastapi import Depends, HTTPException, Request, status

from app.config import settings
from app.database import db_session, utc_now_iso


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_access_token(user_id: int, username: str, role: str) -> tuple[str, str, str]:
    """Create an HMAC-SHA256 signed token and return (token, token_id, expires_iso)."""
    now_ts = int(time.time())
    exp_ts = now_ts + settings.token_ttl_seconds
    token_id = secrets.token_hex(16)
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url_encode(
        json.dumps(
            {
                "sub": user_id,
                "username": username,
                "role": role,
                "jti": token_id,
                "iat": now_ts,
                "exp": exp_ts,
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(settings.secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    token = f"{header}.{payload}.{_b64url_encode(sig)}"
    from datetime import datetime, timezone

    expires_iso = datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat()
    return token, token_id, expires_iso


def decode_access_token(token: str) -> dict[str, Any] | None:
    """Verify signature and expiration of a bearer token."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(settings.secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def _extract_bearer(request: Request) -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return None


def get_optional_user(request: Request) -> dict[str, Any] | None:
    """Return authenticated user dict if a valid, non-revoked bearer token is present."""
    token = _extract_bearer(request)
    if not token:
        return None
    payload = decode_access_token(token)
    if not payload:
        return None
    jti = payload.get("jti")
    user_id = payload.get("sub")
    if not jti or not user_id:
        return None

    with db_session() as conn:
        session_row = conn.execute(
            "SELECT token_id, revoked, expires_at FROM sessions WHERE token_id = ? AND user_id = ?",
            (jti, user_id),
        ).fetchone()
        if not session_row or session_row["revoked"]:
            return None
        user_row = conn.execute(
            "SELECT id, username, email, role, clearance_level, created_at, last_login_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not user_row:
            return None
        user = dict(user_row)
        user["token_id"] = jti
        return user


def get_current_user(user: dict[str, Any] | None = Depends(get_optional_user)) -> dict[str, Any]:
    """Require an authenticated user."""
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Sign in or load the demo analyst session.",
        )
    return user


def persist_session(user_id: int, token_id: str, expires_iso: str) -> None:
    with db_session() as conn:
        conn.execute(
            "INSERT INTO sessions (token_id, user_id, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, 0)",
            (token_id, user_id, utc_now_iso(), expires_iso),
        )
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (utc_now_iso(), user_id))


def revoke_session(token_id: str) -> None:
    with db_session() as conn:
        conn.execute("UPDATE sessions SET revoked = 1 WHERE token_id = ?", (token_id,))

