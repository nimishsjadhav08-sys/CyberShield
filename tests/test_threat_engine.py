"""Unit tests for CyberShield Threat Analysis Engine."""

from __future__ import annotations

from app.threat_engine import (
    analyze_email_headers,
    analyze_financial,
    analyze_job_offer,
    analyze_message,
    analyze_url,
    defang_text,
    refang_url,
)


def test_refang_and_defang_roundtrip() -> None:
    raw = "hxxps://paypa1[.]xyz/login"
    assert refang_url(raw) == "https://paypa1.xyz/login"
    assert defang_text("https://example.com/a") == "hxxps://example[.]com/a"


def test_url_phishing_detection(isolated_db) -> None:
    res = analyze_url("hxxps://paypa1-security-verify[.]xyz/login?redirect=http://evil.tk", live_lookup=False)
    assert res["risk_score"] >= 70
    assert res["severity"] in ("high", "critical")
    codes = {i["code"] for i in res["indicators"]}
    assert "BRAND_IMPERSONATION" in codes
    assert "HIGH_RISK_TLD" in codes
    assert "OPEN_REDIRECT_PARAM" in codes


def test_url_userinfo_trick_detection(isolated_db) -> None:
    res = analyze_url("https://paypal.com@198.51.100.42/auth", live_lookup=False)
    codes = {i["code"] for i in res["indicators"]}
    assert "USERINFO_TRICK" in codes
    assert "IP_LITERAL_HOST" in codes
    assert res["risk_score"] >= 50


def test_safe_url_baseline(isolated_db) -> None:
    res = analyze_url("https://github.com/explore", live_lookup=False)
    assert res["risk_score"] < 20
    assert res["severity"] in ("safe", "low")


def test_smishing_message_extraction(isolated_db) -> None:
    msg = (
        "USPS Alert: Your parcel is suspended due to incomplete address. "
        "Pay $1.35 redelivery fee within 12 hours at https://usps-redelivery-fee-track.click/confirm"
    )
    res = analyze_message(msg, channel="sms", live_lookup=False)
    assert res["risk_score"] >= 65
    assert len(res["technical"]["extracted_iocs"]["urls"]) >= 1
    codes = {i["code"] for i in res["indicators"]}
    assert "DELIVERY_FEE_LURE" in codes
    assert "URGENCY_COERCION" in codes


def test_fake_job_offer_detector(isolated_db) -> None:
    res = analyze_job_offer(
        offer_text="Selected for Remote Data Entry at $55/hr. Complete text-only interview on Telegram @HR_Bot. We will send you a check to buy your MacBook from our certified vendor.",
        recruiter_email="hiring.team@gmail.com",
        company_website="https://talent-onboarding-remotecorp.icu",
        stated_pay="$55/hr",
        live_lookup=False,
    )
    assert res["risk_score"] >= 80
    assert res["severity"] == "critical"
    codes = {i["code"] for i in res["indicators"]}
    assert "EQUIPMENT_CHECK_SCAM" in codes
    assert "OFF_PLATFORM_INTERVIEW" in codes
    assert "FREEMAIL_RECRUITER" in codes


def test_financial_fraud_detector(isolated_db) -> None:
    res = analyze_financial(
        description="Guaranteed 18% weekly risk-free returns. Pay AML tax fee to withdraw profits to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e.",
        payment_method="Crypto / USDT",
        promised_return="18% weekly",
        live_lookup=False,
    )
    assert res["risk_score"] >= 75
    assert res["severity"] == "critical"
    codes = {i["code"] for i in res["indicators"]}
    assert "GUARANTEED_ROI" in codes
    assert "WITHDRAWAL_TAX_TRAP" in codes


def test_email_header_spoofing_detection(isolated_db) -> None:
    raw = (
        "From: PayPal <alerts@paypal.com>\n"
        "Reply-To: verify@evil-phish.xyz\n"
        "Return-Path: <bounce@unknown-relay.top>\n"
        "Authentication-Results: mx.local; spf=fail dkim=fail dmarc=fail\n"
    )
    res = analyze_email_headers(raw)
    assert res["risk_score"] >= 75
    codes = {i["code"] for i in res["indicators"]}
    assert "SPF_FAIL" in codes
    assert "DKIM_FAIL" in codes
    assert "DMARC_FAIL" in codes
    assert "REPLY_TO_MISMATCH" in codes

