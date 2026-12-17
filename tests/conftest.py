"""Shared pytest fixtures isolating SQLite database per test session/function."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

import app.config as config_mod
import app.database as db_mod
from app.database import init_db


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    test_db = tmp_path / "test_cybershield.db"
    patched_settings = replace(config_mod.settings, db_path=test_db)
    monkeypatch.setattr(config_mod, "settings", patched_settings)
    monkeypatch.setattr(db_mod, "settings", patched_settings)
    init_db(test_db)
    return test_db

