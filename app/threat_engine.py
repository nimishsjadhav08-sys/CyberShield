"""Multi-layer CyberShield Threat Analysis Engine."""

from __future__ import annotations

import concurrent.futures
import email
import email.policy
import ipaddress
import math
import re
import urllib.parse
from collections import Counter
from typing import Any

from app.database import db_session
from app.intel_integrations import (
    extract_registrable_domain,
    generate_ai_analyst_brief,
    inspect_tls,
    lookup_rdap,
    query_abuseipdb,
    query_urlscan,
    query_virustotal_url,
    resolve_dns,
    trace_redirects_safe,
)

HIGH_RISK_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "cfd", "sbs",
    "icu", "loan", "work", "rest", "zip", "mov", "buzz", "surf", "monster", "cam",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly",
}

PROTECTED_BRANDS = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "binance": "binance.com",
    "coinbase": "coinbase.com",
    "metamask": "metamask.io",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "usps": "usps.com",
    "fedex": "fedex.com",
    "dhl": "dhl.com",
    "linkedin": "linkedin.com",
    "indeed": "indeed.com",
    "stripe": "stripe.com",
    "github": "github.com",
    "telegram": "telegram.org",
    "whatsapp": "whatsapp.com",
    "dropbox": "dropbox.com",
    "docusign": "docusign.com",
}

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me",
    "protonmail.com", "aol.com", "icloud.com", "mail.com", "yandex.com", "gmx.com",
}

HOMOGLYPH_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "а": "a",  # Cyrillic
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "у": "y",
    "х": "x",
    "і": "i",
})


def defang_text(value: str) -> str:
    """Safely defang URLs/domains for display in forensic reports."""
    return (
        value.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def refang_url(raw: str) -> str:
    """Normalize defanged or schemeless URLs back into parseable form."""
    cleaned = raw.strip()
    cleaned = re.sub(r"^hxxps?", lambda m: "https" if m.group(0).lower() == "hxxps" else "http", cleaned, flags=re.I)
    cleaned = cleaned.replace("[:]", ":").replace("[.]", ".").replace("(.)", ".")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = f"https://{cleaned}"
    return cleaned


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (ca != cb)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def score_to_severity(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 28:
        return "medium"
    if score >= 12:
        return "low"
    return "safe"


def _add_indicator(
    indicators: list[dict[str, Any]],
    code: str,
    label: str,
    severity: str,
    weight: int,
    detail: str,
) -> None:
    if any(i["code"] == code for i in indicators):
        return
    indicators.append(
        {
            "code": code,
            "label": label,
            "severity": severity,
            "weight": weight,
            "detail": detail,
        }
    )


def _lookup_local_threat_intel(candidates: list[str]) -> list[dict[str, Any]]:
    normalized = [c.strip().lower() for c in candidates if c and c.strip()]
    if not normalized:
        return []
    placeholders = ",".join("?" for _ in normalized)
    with db_session() as conn:
        rows = conn.execute(
            f"""
            SELECT indicator, indicator_type, category, severity, confidence, source, description
            FROM threat_indicators
            WHERE lower(indicator) IN ({placeholders})
            """,
            normalized,
        ).fetchall()
        return [dict(r) for r in rows]


def _extract_iocs(text: str) -> dict[str, list[str]]:
    raw_urls = re.findall(r"(?:https?|hxxps?)://[^\s<>\"'\)\]]+", text, flags=re.I)
    bare_domains = re.findall(
        r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|xyz|top|click|cfd|icu|sbs|tk|ml|ga|cf|gq|info|co|uk|de|app)\b",
        text,
        flags=re.I,
    )
    emails = re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text)
    btc_wallets = re.findall(r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", text)
    eth_wallets = re.findall(r"\b0x[a-fA-F0-9]{40}\b", text)
    phones = re.findall(r"(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}", text)
    handles = re.findall(r"(?:@|t\.me/|telegram\.me/)([A-Za-z0-9_]{4,32})", text, flags=re.I)

    urls = list(dict.fromkeys(raw_urls))
    for dom in bare_domains:
        if not any(dom.lower() in u.lower() for u in urls) and not any(dom.lower() in e.lower() for e in emails):
            urls.append(f"https://{dom}")

    return {
        "urls": urls[:8],
        "emails": list(dict.fromkeys(emails))[:6],
        "wallets": list(dict.fromkeys(btc_wallets + eth_wallets))[:6],
        "phones": list(dict.fromkeys(p.strip() for p in phones))[:6],
        "handles": list(dict.fromkeys(handles))[:6],
    }


def _evaluate_brand_impersonation(host: str, registrable: str) -> tuple[str, str] | None:
    """Detect typosquatting, homoglyph substitution, or brand-in-subdomain spoofing."""
    host_l = host.lower()
    reg_l = registrable.lower()
    if reg_l in PROTECTED_BRANDS.values():
        return None

    reg_label = reg_l.split(".")[0]
    normalized_label = reg_label.translate(HOMOGLYPH_MAP)
    tokens = [t for t in re.split(r"[-.]", host_l) if t]
    normalized_tokens = [t.translate(HOMOGLYPH_MAP) for t in tokens]

    for brand, official_domain in PROTECTED_BRANDS.items():
        if brand in normalized_label or brand in normalized_tokens:
            return brand, f"Host '{host_l}' embeds brand '{brand}' while resolving outside '{official_domain}'."
        dist = _levenshtein(normalized_label, brand)
        if len(brand) >= 5 and dist == 1:
            return brand, f"Registrable label '{reg_label}' is 1 edit away from '{official_domain}'."
        if brand in host_l and reg_l != official_domain:
            return brand, f"Subdomain/host references '{brand}' on unrelated domain '{reg_l}'."
    return None


def _run_rule_catalog(
    text_lower: str,
    rules: list[tuple[str, str, str, int, list[str], str]],
    indicators: list[dict[str, Any]],
) -> None:
    """Evaluate weighted regex/phrase rules cleanly without duplicated if/elif chains."""
    for code, label, sev, weight, patterns, detail in rules:
        matched = [p for p in patterns if re.search(p, text_lower, flags=re.I)]
        if matched:
            _add_indicator(
                indicators,
                code,
                label,
                sev,
                weight,
                f"{detail} (matched {len(matched)} pattern(s)).",
            )


def analyze_url(
    raw_url: str,
    live_lookup: bool = True,
    api_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Perform multi-layer URL, domain, TLS, DNS, RDAP, and threat-feed analysis."""
    normalized = refang_url(raw_url)
    parsed = urllib.parse.urlparse(normalized)
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Could not extract a valid hostname from the provided URL.")

    registrable = extract_registrable_domain(host)
    tld = registrable.split(".")[-1] if "." in registrable else ""
    indicators: list[dict[str, Any]] = []
    api_keys = api_keys or {}

    # 1. Structural & Lexical Checks
    if parsed.scheme == "http":
        _add_indicator(indicators, "INSECURE_HTTP", "Unencrypted HTTP Transport", "low", 12, "URL uses plaintext HTTP instead of HTTPS.")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        _add_indicator(indicators, "USERINFO_TRICK", "URL Userinfo (@) Obfuscation", "critical", 35, "Contains '@' credential syntax commonly used to disguise the real destination host.")

    is_ip_literal = False
    try:
        ipaddress.ip_address(host)
        is_ip_literal = True
        _add_indicator(indicators, "IP_LITERAL_HOST", "Direct IP Address Host", "high", 26, "Links directly to a raw IP address instead of a verifiable domain name.")
    except ValueError:
        pass

    if not is_ip_literal:
        if "xn--" in host or any(ord(ch) > 127 for ch in host):
            _add_indicator(indicators, "IDN_HOMOGRAPH", "IDN / Punycode Homograph Risk", "high", 30, "Hostname contains punycode or non-ASCII characters that may spoof trusted scripts.")
        if tld in HIGH_RISK_TLDS:
            _add_indicator(indicators, "HIGH_RISK_TLD", f"High-Abuse TLD (.{tld})", "medium", 16, f"Top-level domain '.{tld}' exhibits elevated phishing/scam registration rates.")
        if host.count(".") >= 3:
            _add_indicator(indicators, "EXCESSIVE_SUBDOMAINS", "Deep Subdomain Nesting", "medium", 14, f"Hostname contains {host.count('.')} dots, often used to push real domain out of mobile view.")
        brand_hit = _evaluate_brand_impersonation(host, registrable)
        if brand_hit:
            brand_name, brand_detail = brand_hit
            _add_indicator(indicators, "BRAND_IMPERSONATION", f"Brand Impersonation ({brand_name.title()})", "critical", 38, brand_detail)
        if registrable in URL_SHORTENERS:
            _add_indicator(indicators, "URL_SHORTENER", "Masked Link Shortener", "medium", 15, "Shortened URL hides ultimate destination until resolved.")

    path_query = f"{parsed.path}?{parsed.query}".lower()
    entropy = shannon_entropy(host + parsed.path)
    if entropy >= 4.2 and len(host + parsed.path) > 35:
        _add_indicator(indicators, "HIGH_ENTROPY_URL", "High-Entropy / Obfuscated Path", "medium", 12, f"Shannon entropy {entropy} suggests randomized campaign tokens or obfuscation.")

    if len(normalized) > 120:
        _add_indicator(indicators, "LONG_URL", "Abnormally Long URL", "low", 8, f"URL length ({len(normalized)} chars) can conceal malicious parameters.")

    suspicious_tokens = [
        r"\b(login|signin|verify|update-account|kyc|seed-phrase|wallet-connect|recovery|unlock|suspend|billing|invoice)\b"
    ]
    if any(re.search(pat, path_query) for pat in suspicious_tokens):
        _add_indicator(indicators, "CREDENTIAL_PATH_TOKENS", "Sensitive Action Keywords in URL", "medium", 14, "Path/query references account verification, login, KYC, wallet, or billing.")

    if re.search(r"(redirect|next|url|dest|return_to)=https?://", path_query):
        _add_indicator(indicators, "OPEN_REDIRECT_PARAM", "Embedded Redirect Parameter", "medium", 16, "Query string carries an external redirect URL parameter.")

    # 2. Local Threat Intel DB Match
    ti_matches = _lookup_local_threat_intel([normalized, raw_url.strip(), host, registrable])
    if ti_matches:
        top = ti_matches[0]
        _add_indicator(
            indicators,
            "LOCAL_THREAT_FEED",
            f"Threat Feed Hit ({top['source']})",
            "critical",
            45,
            f"Matched {top['category']} indicator in CyberShield intelligence database: {top['description']}",
        )

    # 3. Live Network Telemetry & External APIs (concurrent with strict timeouts)
    external_intel: dict[str, Any] = {
        "dns": {"checked": False},
        "tls": {"checked": False},
        "rdap": {"checked": False},
        "redirects": {"checked": False},
        "virustotal": {"enabled": bool(api_keys.get("virustotal"))},
        "urlscan": {"enabled": bool(api_keys.get("urlscan"))},
        "abuseipdb": {"enabled": False},
    }

    if live_lookup:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            f_dns = pool.submit(resolve_dns, host)
            f_tls = pool.submit(inspect_tls, host)
            f_rdap = pool.submit(lookup_rdap, host)
            f_redir = pool.submit(trace_redirects_safe, normalized)
            f_vt = pool.submit(query_virustotal_url, normalized, api_keys.get("virustotal", ""))
            f_us = pool.submit(query_urlscan, registrable, api_keys.get("urlscan", ""))

            dns_res = f_dns.result()
            tls_res = f_tls.result()
            rdap_res = f_rdap.result()
            redir_res = f_redir.result()
            vt_res = f_vt.result()
            us_res = f_us.result()

        external_intel["dns"] = dns_res
        external_intel["tls"] = tls_res
        external_intel["rdap"] = rdap_res
        external_intel["redirects"] = redir_res
        external_intel["virustotal"] = vt_res
        external_intel["urlscan"] = us_res

        primary_ip = (dns_res.get("ipv4") or [None])[0]
        if primary_ip:
            ip_ti = _lookup_local_threat_intel([primary_ip])
            if ip_ti:
                _add_indicator(indicators, "INFRA_IP_INTEL", "Flagged Hosting/Relay IP", "high", 30, f"Resolved IP {primary_ip} appears in threat intel: {ip_ti[0]['description']}")
            if api_keys.get("abuseipdb"):
                abuse_res = query_abuseipdb(primary_ip, api_keys["abuseipdb"])
                external_intel["abuseipdb"] = abuse_res
                if abuse_res.get("abuse_confidence_score", 0) >= 50:
                    _add_indicator(indicators, "ABUSEIPDB_HIT", "High AbuseIPDB Host Score", "high", 28, f"Hosting IP {primary_ip} scored {abuse_res['abuse_confidence_score']}% abuse confidence.")

        if dns_res.get("contains_private_ip"):
            _add_indicator(indicators, "PRIVATE_IP_DNS", "Resolves to Private/Reserved IP", "high", 25, "Domain resolves to an internal or reserved network range (possible DNS rebinding/SSRF).")
        elif not dns_res.get("resolved"):
            _add_indicator(indicators, "UNRESOLVED_DNS", "Unresolved / Takedown Domain", "low", 10, "Hostname did not return active DNS records (may be parked, sinkholed, or newly taken down).")

        if tls_res.get("checked") and not tls_res.get("valid") and parsed.scheme == "https" and dns_res.get("resolved"):
            _add_indicator(indicators, "TLS_VALIDATION_FAIL", "Invalid / Untrusted TLS Certificate", "high", 22, tls_res.get("error") or "TLS certificate could not be verified.")

        age_days = rdap_res.get("domain_age_days")
        if age_days is not None and age_days <= 30:
            _add_indicator(indicators, "NEWLY_REGISTERED_DOMAIN", f"Newly Registered Domain ({age_days}d)", "high", 28, f"Domain was registered {age_days} days ago—fresh domains are strongly correlated with phishing kits.")

        if redir_res.get("redirect_count", 0) >= 2:
            final_host = (urllib.parse.urlparse(redir_res.get("final_url", "")).hostname or "").lower()
            if final_host and final_host != host:
                _add_indicator(indicators, "CROSS_DOMAIN_REDIRECT", "Cross-Domain Redirect Chain", "medium", 16, f"Redirected {redir_res['redirect_count']} time(s) to '{final_host}'.")

        if vt_res.get("malicious", 0) > 0:
            _add_indicator(indicators, "VIRUSTOTAL_DETECTION", f"VirusTotal ({vt_res['malicious']} Engines)", "critical", 45, f"VirusTotal reports {vt_res['malicious']} malicious and {vt_res.get('suspicious', 0)} suspicious verdicts.")

        if us_res.get("malicious_hits", 0) > 0:
            _add_indicator(indicators, "URLSCAN_MALICIOUS", "URLScan Malicious Verdict", "high", 30, f"URLScan.io recorded {us_res['malicious_hits']} malicious verdict(s) on {registrable}.")

    risk_score = min(100, sum(i["weight"] for i in indicators))
    severity = score_to_severity(risk_score)
    verdict = {
        "critical": "CRITICAL THREAT — DO NOT VISIT OR SUBMIT DATA",
        "high": "HIGH RISK — LIKELY PHISHING OR DECEPTIVE SITE",
        "medium": "SUSPICIOUS — PROCEED WITH CAUTION & VERIFY",
        "low": "LOW RISK — MINOR ANOMALIES DETECTED",
        "safe": "LOW / BENIGN SIGNAL — NO KNOWN THREAT INDICATORS",
    }[severity]

    if indicators:
        summary = f"Detected {len(indicators)} risk signal(s) on {host}: " + ", ".join(i["label"] for i in indicators[:3]) + "."
    else:
        summary = f"No malicious lexical, brand-spoofing, or threat-feed indicators were observed for {host}."

    recommendations = _build_recommendations("url", severity, indicators)
    target_summary = defang_text(normalized[:140])
    ai_brief = generate_ai_analyst_brief("url", target_summary, risk_score, severity, indicators, api_keys)

    return {
        "scan_type": "url",
        "target_summary": target_summary,
        "risk_score": risk_score,
        "severity": severity,
        "verdict": verdict,
        "summary": summary,
        "indicators": indicators,
        "technical": {
            "normalized_url": normalized,
            "defanged_url": defang_text(normalized),
            "host": host,
            "registrable_domain": registrable,
            "tld": tld or "ip-literal",
            "path": parsed.path or "/",
            "entropy": entropy,
            "threat_intel_matches": ti_matches,
        },
        "external_intel": external_intel,
        "recommendations": recommendations,
        "ai_brief": ai_brief,
    }


def analyze_message(
    text: str,
    channel: str = "sms_or_email",
    live_lookup: bool = True,
    api_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Analyze suspicious SMS, email, DM, or social message for phishing & scam manipulation."""
    cleaned = text.strip()
    if len(cleaned) < 5:
        raise ValueError("Please provide at least 5 characters of message text to analyze.")

    text_l = cleaned.lower()
    indicators: list[dict[str, Any]] = []
    api_keys = api_keys or {}

    rules = [
        (
            "URGENCY_COERCION",
            "Artificial Urgency / Threat of Penalty",
            "high",
            22,
            [
                r"\b(within\s+\d+\s*(hours?|hrs?|minutes?)|immediately|urgent|final\s+notice|act\s+now|expire[sd]?\s+today|suspended|frozen|locked|warrant|legal\s+action|arrest)\b"
            ],
            "Creates panic or artificial deadlines to stop you from verifying independently",
        ),
        (
            "CREDENTIAL_OTP_HARVEST",
            "Credential / OTP / Recovery Phrase Request",
            "critical",
            34,
            [
                r"\b(verify\s+your\s+(account|identity)|confirm\s+(pin|password|ssn|card)|6-digit\s+code|one-time\s+passcode|otp|seed\s+phrase|recovery\s+phrase|12-word|24-word|click\s+below\s+to\s+restore)\b"
            ],
            "Attempts to harvest login credentials, MFA codes, or crypto wallet recovery phrases",
        ),
        (
            "DELIVERY_FEE_LURE",
            "Parcel / Customs Fee Smishing Lure",
            "high",
            26,
            [
                r"\b(usps|fedex|dhl|ups|royal\s+mail|parcel|package|delivery).{0,60}(suspended|incomplete\s+address|redelivery|customs\s+fee|warehouse|failed\s+delivery)\b"
            ],
            "Classic parcel-delivery smishing pattern used to harvest debit/credit card numbers",
        ),
        (
            "IMPERSONATED_INSTITUTION",
            "Authority / Institution Impersonation",
            "medium",
            18,
            [
                r"\b(irs|tax\s+authority|fraud\s+department|security\s+team|helpdesk|support\s+desk|microsoft\s+security|apple\s+support|bank\s+alert)\b"
            ],
            "Claims to represent a government agency, bank, or security team",
        ),
        (
            "IRREVERSIBLE_PAYMENT",
            "Irreversible Payment Demand",
            "critical",
            32,
            [
                r"\b(gift\s*card|apple\s+card|steam\s+card|zelle|venmo|cash\s*app|wire\s+transfer|western\s+union|bitcoin\s+atm|usdt|trc20)\b"
            ],
            "Requests payment via irreversible rails commonly demanded by scammers",
        ),
        (
            "PRIZE_LOTTERY_BAIT",
            "Unsolicited Prize / Refund Bait",
            "medium",
            20,
            [
                r"\b(you\s+won|congratulations!?\s+you|unclaimed\s+(refund|reward|grant)|claim\s+your\s+\$|claim\s+reward)\b"
            ],
            "Lures victims with unexpected winnings, refunds, or free rewards",
        ),
    ]
    _run_rule_catalog(text_l, rules, indicators)

    iocs = _extract_iocs(cleaned)
    linked_url_scans: list[dict[str, Any]] = []
    for url in iocs["urls"][:3]:
        try:
            res = analyze_url(url, live_lookup=live_lookup, api_keys=api_keys)
            linked_url_scans.append(
                {
                    "url": res["technical"]["defanged_url"],
                    "risk_score": res["risk_score"],
                    "severity": res["severity"],
                    "verdict": res["verdict"],
                }
            )
            if res["risk_score"] >= 50:
                _add_indicator(
                    indicators,
                    "MALICIOUS_EMBEDDED_URL",
                    "High-Risk Embedded Link",
                    "critical",
                    32,
                    f"Embedded link {res['technical']['defanged_url']} scored {res['risk_score']}/100 ({res['severity']}).",
                )
        except Exception:
            pass

    if iocs["wallets"]:
        wallet_hits = _lookup_local_threat_intel(iocs["wallets"])
        if wallet_hits:
            _add_indicator(indicators, "FLAGGED_WALLET", "Flagged Scam Crypto Wallet", "critical", 40, wallet_hits[0]["description"])
        else:
            _add_indicator(indicators, "EMBEDDED_CRYPTO_WALLET", "Embedded Crypto Wallet Address", "medium", 16, f"Message includes {len(iocs['wallets'])} crypto wallet address(es).")

    risk_score = min(100, sum(i["weight"] for i in indicators))
    severity = score_to_severity(risk_score)
    verdict = {
        "critical": "CRITICAL PHISHING / SCAM ATTEMPT",
        "high": "HIGH-PROBABILITY SOCIAL ENGINEERING SCAM",
        "medium": "SUSPICIOUS MESSAGE — VERIFY SENDER INDEPENDENTLY",
        "low": "LOW RISK — MINOR CAUTIONARY SIGNALS",
        "safe": "NO OBVIOUS SCAM INDICATORS DETECTED",
    }[severity]

    summary = (
        f"Analyzed {channel} message ({len(cleaned)} chars, {len(iocs['urls'])} URL(s)): "
        + (", ".join(i["label"] for i in indicators[:3]) if indicators else "no strong social-engineering markers found.")
    )
    target_summary = (cleaned[:90] + "...") if len(cleaned) > 90 else cleaned
    ai_brief = generate_ai_analyst_brief("message", target_summary, risk_score, severity, indicators, api_keys)

    return {
        "scan_type": "message",
        "target_summary": target_summary,
        "risk_score": risk_score,
        "severity": severity,
        "verdict": verdict,
        "summary": summary,
        "indicators": indicators,
        "technical": {
            "channel": channel,
            "character_count": len(cleaned),
            "extracted_iocs": iocs,
            "linked_url_scans": linked_url_scans,
        },
        "external_intel": {"linked_urls_checked": len(linked_url_scans)},
        "recommendations": _build_recommendations("message", severity, indicators),
        "ai_brief": ai_brief,
    }


def analyze_job_offer(
    offer_text: str,
    recruiter_email: str = "",
    company_website: str = "",
    stated_pay: str = "",
    live_lookup: bool = True,
    api_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Detect fake job offers, Telegram recruitment scams, equipment check fraud, and task scams."""
    combined = "\n".join(p for p in [offer_text.strip(), recruiter_email.strip(), company_website.strip(), stated_pay.strip()] if p)
    if len(combined) < 8:
        raise ValueError("Please provide job offer details to analyze.")

    text_l = combined.lower()
    indicators: list[dict[str, Any]] = []
    api_keys = api_keys or {}

    rules = [
        (
            "EQUIPMENT_CHECK_SCAM",
            "Fake Equipment / Advance-Check Fraud",
            "critical",
            42,
            [
                r"\b(send\s+(you\s+)?a\s+check|mobile\s+deposit|purchase\s+(your\s+)?(laptop|macbook|equipment|software)\s+from\s+(our\s+)?vendor|certified\s+vendor|reimburse\s+you)\b"
            ],
            "Classic fake-check scam where a fraudulent check bounces after you wire money to the scammer's 'vendor'",
        ),
        (
            "OFF_PLATFORM_INTERVIEW",
            "Off-Platform Encrypted Chat Recruitment",
            "high",
            28,
            [
                r"\b(telegram|whatsapp|signal|text-only\s+interview|google\s+chat|microsoft\s+teams\s+chat\s+interview|message\s+hiring\s+manager\s+on)\b"
            ],
            "Legitimate companies do not hire solely via Telegram/WhatsApp text interviews without live video or ATS portals",
        ),
        (
            "TASK_SCAM_DEPOSIT",
            "Pay-to-Work / Crypto Task Scam",
            "critical",
            40,
            [
                r"\b(deposit\s+(usdt|crypto|funds)|recharge\s+account|unlock\s+(vip\s+)?tasks|app\s+optimization|hotel\s+booking\s+tasks|daily\s+commission\s+payout)\b"
            ],
            "Fraudulent 'task optimization' scheme requiring victims to deposit crypto before withdrawing fake earnings",
        ),
        (
            "ADVANCE_FEE_TRAINING",
            "Upfront Training / Background Check Fee",
            "high",
            30,
            [
                r"\b(pay\s+for\s+(training|background\s+check|onboarding|badge|uniform|starter\s+kit)|refundable\s+deposit)\b"
            ],
            "Legitimate employers never charge candidates upfront fees to get hired",
        ),
        (
            "UNREALISTIC_COMPENSATION",
            "Unrealistic Wage for Low-Barrier Role",
            "high",
            22,
            [
                r"\b(\$?(4[5-9]|[5-9]\d|\d{3})\s*/\s*(hr|hour)|\$[3-9]\d{2,}\s*(per\s+day|daily)|no\s+experience\s+needed|instant\s+hire|hired\s+immediately)\b"
            ],
            "Unusually high pay with zero screening or immediate hiring promises",
        ),
        (
            "EARLY_SENSITIVE_PII",
            "Premature SSN / Bank / ID Harvesting",
            "high",
            26,
            [
                r"\b(send\s+(your\s+)?(ssn|social\s+security|driver.?s\s+license|passport|bank\s+login|routing\s+number)\s+(before|for\s+interview|to\s+proceed))\b"
            ],
            "Requests sensitive identity or banking documents before a formal verified offer",
        ),
    ]
    _run_rule_catalog(text_l, rules, indicators)

    if recruiter_email and "@" in recruiter_email:
        rec_domain = recruiter_email.split("@")[-1].strip().lower()
        if rec_domain in FREE_EMAIL_PROVIDERS:
            _add_indicator(
                indicators,
                "FREEMAIL_RECRUITER",
                f"Free Webmail Recruiter ({rec_domain})",
                "high",
                25,
                f"Recruiter uses '{rec_domain}' instead of an official corporate domain.",
            )

    website_scan = None
    if company_website.strip():
        try:
            website_scan = analyze_url(company_website.strip(), live_lookup=live_lookup, api_keys=api_keys)
            if website_scan["risk_score"] >= 45:
                _add_indicator(
                    indicators,
                    "SUSPICIOUS_COMPANY_SITE",
                    "Suspicious Company Domain",
                    "high",
                    28,
                    f"Provided company website scored {website_scan['risk_score']}/100 ({website_scan['severity']}).",
                )
        except Exception:
            pass

    iocs = _extract_iocs(combined)
    risk_score = min(100, sum(i["weight"] for i in indicators))
    severity = score_to_severity(risk_score)
    verdict = {
        "critical": "CRITICAL RECRUITMENT SCAM — DO NOT ENGAGE OR DEPOSIT FUNDS",
        "high": "HIGH-RISK JOB OFFER — LIKELY EMPLOYMENT FRAUD",
        "medium": "SUSPICIOUS JOB POSTING — VERIFY VIA OFFICIAL CAREERS PORTAL",
        "low": "LOW RISK — PERFORM STANDARD EMPLOYER VERIFICATION",
        "safe": "NO STRONG FAKE-JOB MARKERS OBSERVED",
    }[severity]

    target_summary = (offer_text.strip()[:85] + "...") if len(offer_text.strip()) > 85 else offer_text.strip()
    ai_brief = generate_ai_analyst_brief("job offer", target_summary, risk_score, severity, indicators, api_keys)

    return {
        "scan_type": "job",
        "target_summary": target_summary or recruiter_email or company_website,
        "risk_score": risk_score,
        "severity": severity,
        "verdict": verdict,
        "summary": f"Evaluated job offer against recruitment-fraud heuristics: {len(indicators)} risk signal(s) detected.",
        "indicators": indicators,
        "technical": {
            "recruiter_email": recruiter_email or None,
            "company_website": company_website or None,
            "stated_pay": stated_pay or None,
            "extracted_iocs": iocs,
            "website_scan": website_scan,
        },
        "external_intel": website_scan.get("external_intel", {}) if website_scan else {},
        "recommendations": _build_recommendations("job", severity, indicators),
        "ai_brief": ai_brief,
    }


def analyze_financial(
    description: str,
    payment_method: str = "",
    promised_return: str = "",
    counterparty_url_or_wallet: str = "",
    live_lookup: bool = True,
    api_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Detect investment fraud, pig-butchering, BEC wire-change scams, and crypto drainers."""
    combined = "\n".join(
        p for p in [description.strip(), payment_method.strip(), promised_return.strip(), counterparty_url_or_wallet.strip()] if p
    )
    if len(combined) < 8:
        raise ValueError("Please provide transaction or investment details to analyze.")

    text_l = combined.lower()
    indicators: list[dict[str, Any]] = []
    api_keys = api_keys or {}

    rules = [
        (
            "GUARANTEED_ROI",
            "Guaranteed / Risk-Free High Returns",
            "critical",
            36,
            [
                r"\b(guaranteed\s+(return|profit|roi|daily|weekly)|risk[-\s]*free\s+(trading|arbitrage|profit)|100%\s+win|double\s+your\s+(money|crypto)|(\d{2,3})%\s+(daily|weekly|monthly)\s+(return|profit|yield))\b"
            ],
            "Legitimate investments never guarantee high daily or weekly returns without risk",
        ),
        (
            "WITHDRAWAL_TAX_TRAP",
            "Withdrawal Unlock / AML Tax Fee Trap",
            "critical",
            40,
            [
                r"\b(pay\s+(tax|gas|aml|clearance|verification|margin)\s+fee\s+to\s+withdraw|account\s+frozen\s+until\s+deposit|unlock\s+withdrawal)\b"
            ],
            "Classic pig-butchering exit trap demanding extra deposits to 'unlock' fictional profits",
        ),
        (
            "WALLET_DRAINER_SIGNAL",
            "Wallet Drainer / Seed Phrase / Unlimited Approval",
            "critical",
            42,
            [
                r"\b(connect\s+wallet\s+to\s+claim|claim\s+airdrop|validate\s+wallet|synchronize\s+wallet|seed\s+phrase|private\s+key|approve\s+unlimited)\b"
            ],
            "Attempts to drain crypto wallets via malicious token approvals or seed phrase theft",
        ),
        (
            "BEC_WIRE_CHANGE",
            "Invoice / Bank Account Change Urgency (BEC)",
            "high",
            32,
            [
                r"\b(updated\s+(bank|wire|ach)\s+details|new\s+routing\s+number|do\s+not\s+call|confidential\s+acquisition|ceo\s+request|urgent\s+vendor\s+wire)\b"
            ],
            "Matches Business Email Compromise (BEC) wire diversion tactics",
        ),
        (
            "RECOVERY_SCAM",
            "Fake 'Funds Recovery' Agent",
            "high",
            30,
            [
                r"\b(recover\s+(lost|stolen)\s+(crypto|funds)|blockchain\s+recovery\s+specialist|hack\s+back\s+scammer)\b"
            ],
            "Secondary scam targeting prior fraud victims with fake recovery promises",
        ),
    ]
    _run_rule_catalog(text_l, rules, indicators)

    pm_l = payment_method.lower()
    if any(k in pm_l for k in ("crypto", "usdt", "btc", "eth", "gift", "wire", "zelle", "cashapp", "western union")):
        _add_indicator(
            indicators,
            "IRREVERSIBLE_RAIL",
            f"Irreversible Payment Rail ({payment_method})",
            "medium",
            18,
            "Selected payment rail offers little or no chargeback/fraud recovery protection.",
        )

    iocs = _extract_iocs(combined)
    wallet_matches = _lookup_local_threat_intel(iocs["wallets"])
    if wallet_matches:
        _add_indicator(indicators, "FLAGGED_WALLET_DB", "Blacklisted Scam Wallet", "critical", 45, wallet_matches[0]["description"])

    counterparty_scan = None
    if counterparty_url_or_wallet.strip() and not re.match(r"^(0x[a-fA-F0-9]{40}|bc1|[13])", counterparty_url_or_wallet.strip()):
        try:
            counterparty_scan = analyze_url(counterparty_url_or_wallet.strip(), live_lookup=live_lookup, api_keys=api_keys)
            if counterparty_scan["risk_score"] >= 45:
                _add_indicator(
                    indicators,
                    "HOSTILE_PLATFORM_URL",
                    "High-Risk Counterparty Platform",
                    "critical",
                    32,
                    f"Counterparty URL scored {counterparty_scan['risk_score']}/100 ({counterparty_scan['severity']}).",
                )
        except Exception:
            pass

    risk_score = min(100, sum(i["weight"] for i in indicators))
    severity = score_to_severity(risk_score)
    verdict = {
        "critical": "CRITICAL FINANCIAL FRAUD ALERT — DO NOT TRANSFER FUNDS",
        "high": "HIGH RISK OF INVESTMENT OR PAYMENT FRAUD",
        "medium": "ELEVATED FINANCIAL RISK — INDEPENDENT VERIFICATION REQUIRED",
        "low": "LOW RISK — VERIFY COUNTERPARTY LICENSING",
        "safe": "NO OBVIOUS FRAUD PATTERNS DETECTED",
    }[severity]

    target_summary = (description.strip()[:85] + "...") if len(description.strip()) > 85 else description.strip()
    ai_brief = generate_ai_analyst_brief("financial transaction", target_summary, risk_score, severity, indicators, api_keys)

    return {
        "scan_type": "financial",
        "target_summary": target_summary or counterparty_url_or_wallet,
        "risk_score": risk_score,
        "severity": severity,
        "verdict": verdict,
        "summary": f"Completed financial fraud inspection: {len(indicators)} risk indicator(s) identified.",
        "indicators": indicators,
        "technical": {
            "payment_method": payment_method or "unspecified",
            "promised_return": promised_return or "none",
            "extracted_iocs": iocs,
            "counterparty_scan": counterparty_scan,
        },
        "external_intel": counterparty_scan.get("external_intel", {}) if counterparty_scan else {},
        "recommendations": _build_recommendations("financial", severity, indicators),
        "ai_brief": ai_brief,
    }


def analyze_email_headers(
    raw_headers: str,
    api_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Parse raw email headers for SPF/DKIM/DMARC failures and Reply-To/Return-Path spoofing."""
    cleaned = raw_headers.strip()
    if len(cleaned) < 15:
        raise ValueError("Please paste raw email headers (e.g., From, Return-Path, Authentication-Results, Received).")

    msg = email.message_from_string(cleaned, policy=email.policy.default)
    from_hdr = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    return_path = str(msg.get("Return-Path", ""))
    subject = str(msg.get("Subject", ""))
    auth_results = " | ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    received_hops = [str(v) for v in msg.get_all("Received", [])]

    indicators: list[dict[str, Any]] = []
    api_keys = api_keys or {}

    def _extract_email_domain(hdr: str) -> str:
        m = re.search(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", hdr)
        return m.group(1).lower() if m else ""

    from_dom = _extract_email_domain(from_hdr)
    reply_dom = _extract_email_domain(reply_to)
    return_dom = _extract_email_domain(return_path)

    auth_l = auth_results.lower()
    if "spf=fail" in auth_l or "spf=softfail" in auth_l:
        _add_indicator(indicators, "SPF_FAIL", "SPF Authentication Failed", "high", 28, "Sending server IP is not authorized by the sender domain's SPF record.")
    if "dkim=fail" in auth_l:
        _add_indicator(indicators, "DKIM_FAIL", "DKIM Signature Failed", "high", 28, "Cryptographic DKIM signature failed validation (header/body altered or spoofed).")
    if "dmarc=fail" in auth_l:
        _add_indicator(indicators, "DMARC_FAIL", "DMARC Alignment Failed", "critical", 35, "Message failed DMARC domain alignment—strong indicator of sender spoofing.")

    if from_dom and reply_dom and extract_registrable_domain(from_dom) != extract_registrable_domain(reply_dom):
        _add_indicator(indicators, "REPLY_TO_MISMATCH", "From vs Reply-To Domain Mismatch", "high", 26, f"Visible From '{from_dom}' differs from Reply-To '{reply_dom}'.")
    if from_dom and return_dom and extract_registrable_domain(from_dom) != extract_registrable_domain(return_dom):
        _add_indicator(indicators, "RETURN_PATH_MISMATCH", "From vs Return-Path Mismatch", "medium", 18, f"Visible From '{from_dom}' differs from bounce Return-Path '{return_dom}'.")

    if from_dom:
        ti_hits = _lookup_local_threat_intel([from_dom])
        if ti_hits:
            _add_indicator(indicators, "SENDER_DOMAIN_INTEL", "Sender Domain on Threat Feed", "critical", 40, ti_hits[0]["description"])

    risk_score = min(100, sum(i["weight"] for i in indicators))
    severity = score_to_severity(risk_score)
    verdict = {
        "critical": "SPOOFED / FAILED AUTHENTICATION HEADERS",
        "high": "HIGH SPOOFING RISK IN EMAIL HEADERS",
        "medium": "HEADER ALIGNMENT ANOMALIES DETECTED",
        "low": "MINOR HEADER WARNINGS",
        "safe": "HEADERS APPEAR AUTHENTIC / ALIGNED",
    }[severity]

    target_summary = f"From: {from_hdr or 'unknown'} | Subj: {subject or 'n/a'}"[:130]
    ai_brief = generate_ai_analyst_brief("email headers", target_summary, risk_score, severity, indicators, api_keys)

    return {
        "scan_type": "email",
        "target_summary": target_summary,
        "risk_score": risk_score,
        "severity": severity,
        "verdict": verdict,
        "summary": f"Parsed {len(received_hops)} Received hop(s); found {len(indicators)} header anomaly/authentication issue(s).",
        "indicators": indicators,
        "technical": {
            "from": from_hdr,
            "reply_to": reply_to,
            "return_path": return_path,
            "subject": subject,
            "from_domain": from_dom,
            "authentication_results": auth_results or "None present in snippet",
            "received_hop_count": len(received_hops),
            "received_hops": received_hops[:8],
        },
        "external_intel": {},
        "recommendations": _build_recommendations("email", severity, indicators),
        "ai_brief": ai_brief,
    }


def _build_recommendations(scan_type: str, severity: str, indicators: list[dict[str, Any]]) -> list[str]:
    if severity in ("critical", "high"):
        base = {
            "url": [
                "Close the page immediately—do not enter passwords, OTPs, or payment details.",
                "Access the legitimate service only via your own bookmark or by typing the verified domain.",
                "If you already interacted with the link, change your password, revoke sessions, and alert your bank.",
            ],
            "message": [
                "Do not click any links, reply, or call phone numbers listed inside the message.",
                "Verify any claimed account alert by opening the official app or calling the number on the back of your card.",
                "Report and block the sender, then delete the message.",
            ],
            "job": [
                "Stop communicating with the recruiter and never deposit checks or send funds to 'vendors'.",
                "Verify the role directly on the official company's careers website.",
                "If you shared ID documents or SSN, place a fraud alert / credit freeze immediately.",
            ],
            "financial": [
                "Halt any pending wire, crypto transfer, or gift card purchase immediately.",
                "Never pay an upfront 'tax' or 'verification fee' to unlock investment withdrawals.",
                "Contact your bank/exchange fraud team using an official support channel if funds were sent.",
            ],
            "email": [
                "Treat this email as spoofed—do not trust the display name or reply to it.",
                "Report the raw message as phishing to your email provider or security operations team.",
                "Verify any financial or credential request via a separate trusted channel.",
            ],
        }
        return base.get(scan_type, base["url"])
    if severity == "medium":
        return [
            "Verify the domain, sender identity, or company details through an independent trusted source.",
            "Avoid sharing sensitive personal, banking, or MFA data until authenticity is confirmed.",
        ]
    return [
        "No high-risk threats detected, but remain cautious with unexpected requests for credentials or money.",
        "Enable hardware/app-based MFA on critical financial and email accounts.",
    ]

