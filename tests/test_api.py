"""Integration tests for FastAPI routes using TestClient."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app


def test_health_and_stats(isolated_db) -> None:
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["status"] == "operational"

        s = client.get("/api/stats")
        assert s.status_code == 200
        data = s.json()
        assert data["total_iocs"] >= 5
        assert data["total_reports"] >= 3


def test_auth_lifecycle_and_api_vault(isolated_db) -> None:
    with TestClient(app) as client:
        reg = client.post(
            "/api/auth/register",
            json={"username": "mr_robot", "email": "mr@robot.local", "password": "Password#123"},
        )
        assert reg.status_code == 201
        token = reg.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        me = client.get("/api/auth/me", headers=headers)
        assert me.status_code == 200
        assert me.json()["user"]["username"] == "mr_robot"

        vault = client.put("/api/auth/apikeys", json={"virustotal": "vt_dummy_key"}, headers=headers)
        assert vault.status_code == 200
        assert vault.json()["integrations"]["virustotal"] is True

        out = client.post("/api/auth/logout", headers=headers)
        assert out.status_code == 200

        # Revoked token must fail
        me_after = client.get("/api/auth/me", headers=headers)
        assert me_after.status_code == 401


def test_scanners_history_export_and_terminal(isolated_db) -> None:
    with TestClient(app) as client:
        scan = client.post(
            "/api/scan/url",
            json={"url": "https://paypa1-security-verify.xyz/login", "live_lookup": False},
        )
        assert scan.status_code == 200
        scan_id = scan.json()["id"]
        assert scan.json()["risk_score"] >= 70

        csv_resp = client.get(f"/api/scans/{scan_id}/export?format=csv")
        assert csv_resp.status_code == 200
        assert "BRAND_IMPERSONATION" in csv_resp.text

        term = client.post("/api/terminal/exec", json={"command": "defang https://bad.xyz/pay"})
        assert term.status_code == 200
        assert term.json()["output"] == "hxxps://bad[.]xyz/pay"


def test_reports_voting_and_watchlist(isolated_db) -> None:
    with TestClient(app) as client:
        demo = client.post("/api/auth/demo")
        assert demo.status_code == 200
        headers = {"Authorization": f"Bearer {demo.json()['access_token']}"}

        rep = client.post(
            "/api/reports",
            json={
                "category": "phishing",
                "title": "Fake Bank Login Portal",
                "target_indicator": "https://chase-secure-login.top",
                "description": "Harvests online banking credentials and 2FA codes.",
                "severity": "critical",
            },
            headers=headers,
        )
        assert rep.status_code == 201
        rep_id = rep.json()["report"]["id"]

        vote = client.post(f"/api/reports/{rep_id}/vote", headers=headers)
        assert vote.status_code == 200
        assert vote.json()["upvotes"] == 2
        assert vote.json()["user_voted"] is True

        ioc_res = client.get("/api/intel/lookup?ioc=https://chase-secure-login.top")
        assert ioc_res.status_code == 200
        assert ioc_res.json()["matched"] is True

