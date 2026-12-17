"""Unit tests for password hashing, HMAC-SHA256 tokens, and SQLite seeding."""

from __future__ import annotations

from app.auth import create_access_token, decode_access_token
from app.database import db_session, hash_password, verify_password


def test_password_hashing_and_verification() -> None:
    pw_hash, salt = hash_password("StrongPass#2026")
    assert verify_password("StrongPass#2026", pw_hash, salt) is True
    assert verify_password("WrongPassword", pw_hash, salt) is False


def test_jwt_sign_and_tamper_rejection() -> None:
    token, jti, _ = create_access_token(42, "elliot", "analyst")
    payload = decode_access_token(token)
    assert payload is not None
    assert payload["sub"] == 42
    assert payload["username"] == "elliot"
    assert payload["jti"] == jti

    tampered = token[:-4] + "AAAA"
    assert decode_access_token(tampered) is None


def test_database_seeded_defaults(isolated_db) -> None:
    with db_session(isolated_db) as conn:
        users = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        iocs = conn.execute("SELECT COUNT(*) AS c FROM threat_indicators").fetchone()["c"]
        reports = conn.execute("SELECT COUNT(*) AS c FROM community_reports").fetchone()["c"]
    assert users >= 1
    assert iocs >= 5
    assert reports >= 3

