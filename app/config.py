"""Application configuration loaded from environment variables and .env file."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE lines from .env if present without external dependency."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv(BASE_DIR / ".env")


def _resolve_secret_key() -> str:
    env_secret = os.environ.get("CYBERSHIELD_SECRET_KEY", "").strip()
    if env_secret and env_secret != "change-this-to-a-long-random-secret-in-production":
        return env_secret
    secret_file = BASE_DIR / "data" / ".secret_key"
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if secret_file.is_file():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_urlsafe(48)
    secret_file.write_text(generated, encoding="utf-8")
    return generated


@dataclass(frozen=True)
class Settings:
    app_name: str = "CyberShield"
    version: str = "1.0.0"
    env: str = os.environ.get("CYBERSHIELD_ENV", "development")
    host: str = os.environ.get("CYBERSHIELD_HOST", "127.0.0.1")
    port: int = int(os.environ.get("CYBERSHIELD_PORT", "8000"))
    secret_key: str = _resolve_secret_key()
    db_path: Path = BASE_DIR / os.environ.get("CYBERSHIELD_DB_PATH", "data/cybershield.db")
    token_ttl_seconds: int = 60 * 60 * 24 * 7  # 7 days
    virustotal_api_key: str = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    urlscan_api_key: str = os.environ.get("URLSCAN_API_KEY", "").strip()
    abuseipdb_api_key: str = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    gemini_api_key: str = os.environ.get("GEMINI_API_KEY", "").strip()
    openai_api_key: str = os.environ.get("OPENAI_API_KEY", "").strip()


settings = Settings()

