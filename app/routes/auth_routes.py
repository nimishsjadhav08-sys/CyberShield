"""Authentication, registration, demo analyst session, and API key vault endpoints."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.auth import (
    create_access_token,
    get_current_user,
    persist_session,
    revoke_session,
)
from app.database import db_session, hash_password, utc_now_iso, verify_password
from app.intel_integrations import get_effective_api_keys

router = APIRouter(prefix="/api/auth", tags=["auth"])

SUPPORTED_PROVIDERS = ("virustotal", "urlscan", "abuseipdb", "gemini", "openai")


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    identifier: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)


class ApiKeysRequest(BaseModel):
    virustotal: str | None = None
    urlscan: str | None = None
    abuseipdb: str | None = None
    gemini: str | None = None
    openai: str | None = None


def _issue_session_response(user_row: Any) -> dict[str, Any]:
    token, token_id, expires_iso = create_access_token(
        user_row["id"], user_row["username"], user_row["role"]
    )
    persist_session(user_row["id"], token_id, expires_iso)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_iso,
        "user": {
            "id": user_row["id"],
            "username": user_row["username"],
            "email": user_row["email"],
            "role": user_row["role"],
            "clearance_level": user_row["clearance_level"],
        },
    }


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest) -> dict[str, Any]:
    username = payload.username.strip()
    email_addr = payload.email.strip().lower()

    if not re.match(r"^[A-Za-z0-9_.-]{3,32}$", username):
        raise HTTPException(
            status_code=400,
            detail="Username may only contain letters, numbers, underscores, dots, and hyphens.",
        )
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email_addr):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")

    pw_hash, salt = hash_password(payload.password)
    now = utc_now_iso()

    with db_session() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE lower(username) = lower(?) OR lower(email) = lower(?)",
            (username, email_addr),
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=409,
                detail="An account with that username or email already exists.",
            )
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, salt, role, clearance_level, created_at)
            VALUES (?, ?, ?, ?, 'operator', 'TIER-1', ?)
            """,
            (username, email_addr, pw_hash, salt, now),
        )
        user_row = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()

    return _issue_session_response(user_row)


@router.post("/login")
def login(payload: LoginRequest) -> dict[str, Any]:
    ident = payload.identifier.strip().lower()
    with db_session() as conn:
        user_row = conn.execute(
            "SELECT * FROM users WHERE lower(email) = ? OR lower(username) = ?",
            (ident, ident),
        ).fetchone()

    if not user_row or not verify_password(payload.password, user_row["password_hash"], user_row["salt"]):
        raise HTTPException(status_code=401, detail="Invalid credentials.")

    return _issue_session_response(user_row)


@router.post("/demo")
def demo_login() -> dict[str, Any]:
    """Sign into the pre-seeded fsociety_analyst demo operator session."""
    with db_session() as conn:
        user_row = conn.execute(
            "SELECT * FROM users WHERE username = 'fsociety_analyst' ORDER BY id ASC LIMIT 1"
        ).fetchone()
        if not user_row:
            user_row = conn.execute("SELECT * FROM users ORDER BY id ASC LIMIT 1").fetchone()
    if not user_row:
        raise HTTPException(status_code=404, detail="Demo account unavailable.")
    return _issue_session_response(user_row)


@router.post("/logout")
def logout(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, str]:
    revoke_session(user["token_id"])
    return {"status": "session_terminated"}


@router.get("/me")
def me(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    effective = get_effective_api_keys(user["id"])
    return {
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"],
            "clearance_level": user["clearance_level"],
            "created_at": user["created_at"],
            "last_login_at": user["last_login_at"],
        },
        "integrations": {provider: bool(effective.get(provider)) for provider in SUPPORTED_PROVIDERS},
    }


@router.put("/apikeys")
def update_api_keys(
    payload: ApiKeysRequest,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    now = utc_now_iso()
    data = payload.model_dump()
    with db_session() as conn:
        for provider in SUPPORTED_PROVIDERS:
            val = data.get(provider)
            if val is None:
                continue
            cleaned = val.strip()
            if cleaned == "":
                conn.execute(
                    "DELETE FROM user_api_keys WHERE user_id = ? AND provider = ?",
                    (user["id"], provider),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO user_api_keys (user_id, provider, api_key, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(user_id, provider) DO UPDATE SET api_key = excluded.api_key, updated_at = excluded.updated_at
                    """,
                    (user["id"], provider, cleaned, now),
                )
    effective = get_effective_api_keys(user["id"])
    return {
        "status": "updated",
        "integrations": {provider: bool(effective.get(provider)) for provider in SUPPORTED_PROVIDERS},
    }

