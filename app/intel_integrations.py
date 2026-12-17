"""Real network telemetry, public threat-feed sync, and optional external API integrations."""

from __future__ import annotations

import base64
import ipaddress
import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from app.config import settings
from app.database import db_session, utc_now_iso

USER_AGENT = "CyberShield-ThreatIntel/1.0 (+https://cybershield.local)"


def _is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )
    except ValueError:
        return True


def extract_registrable_domain(host: str) -> str:
    """Best-effort registrable domain extraction without external PSL dependency."""
    host = host.strip(".").lower()
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    multi_part_tlds = {
        "co.uk", "org.uk", "gov.uk", "ac.uk",
        "com.au", "net.au", "org.au",
        "co.in", "org.in", "gov.in", "ac.in",
        "co.jp", "ne.jp", "or.jp",
        "com.br", "com.mx", "co.za",
    }
    last_two = ".".join(parts[-2:])
    if last_two in multi_part_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def resolve_dns(host: str) -> dict[str, Any]:
    """Perform live DNS resolution (A/AAAA and reverse PTR) with SSRF guard."""
    result: dict[str, Any] = {
        "checked": True,
        "resolved": False,
        "ipv4": [],
        "ipv6": [],
        "ptr": None,
        "contains_private_ip": False,
        "error": None,
    }
    if not host:
        result["error"] = "Empty host"
        return result

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        v4: list[str] = []
        v6: list[str] = []
        for family, _, _, _, sockaddr in infos:
            ip = sockaddr[0]
            if _is_private_or_reserved_ip(ip):
                result["contains_private_ip"] = True
            if family == socket.AF_INET and ip not in v4:
                v4.append(ip)
            elif family == socket.AF_INET6 and ip not in v6:
                v6.append(ip)
        result["ipv4"] = v4[:8]
        result["ipv6"] = v6[:4]
        result["resolved"] = bool(v4 or v6)
        primary_ip = (v4 or v6 or [None])[0]
        if primary_ip and not result["contains_private_ip"]:
            try:
                ptr_name, _, _ = socket.gethostbyaddr(primary_ip)
                result["ptr"] = ptr_name
            except Exception:
                pass
    except socket.gaierror as exc:
        result["error"] = f"DNS lookup failed: {exc}"
    except Exception as exc:
        result["error"] = str(exc)
    return result


def inspect_tls(host: str, port: int = 443, timeout: float = 3.5) -> dict[str, Any]:
    """Perform live TLS handshake and extract certificate metadata."""
    result: dict[str, Any] = {
        "checked": True,
        "valid": False,
        "tls_version": None,
        "cipher": None,
        "subject_cn": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "san_count": 0,
        "error": None,
    }
    if not host:
        result["error"] = "Empty host"
        return result

    # Guard against connecting to local/private endpoints
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        if not infos:
            result["error"] = "Host could not be resolved"
            return result
        target_ip = infos[0][4][0]
        if _is_private_or_reserved_ip(target_ip):
            result["error"] = "Blocked TLS inspection on private/loopback IP"
            return result
    except Exception as exc:
        result["error"] = f"Resolution error: {exc}"
        return result

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                result["valid"] = True
                result["tls_version"] = ssock.version()
                cipher = ssock.cipher()
                result["cipher"] = cipher[0] if cipher else None

                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                result["subject_cn"] = subject.get("commonName")
                result["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
                result["san_count"] = len(cert.get("subjectAltName", ()))

                not_before = cert.get("notBefore")
                not_after = cert.get("notAfter")
                result["not_before"] = not_before
                result["not_after"] = not_after
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    result["days_remaining"] = (exp_dt - datetime.now(timezone.utc)).days
    except ssl.SSLCertVerificationError as exc:
        result["error"] = f"Certificate verification failed: {exc.verify_message}"
    except Exception as exc:
        result["error"] = f"TLS connection failed: {exc}"
    return result


def _http_json_get(url: str, headers: dict[str, str] | None = None, timeout: float = 5.0) -> tuple[int, Any]:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(512_000).decode("utf-8", errors="replace")
        return resp.status, json.loads(body)


def lookup_rdap(host: str) -> dict[str, Any]:
    """Query ICANN/IANA RDAP for domain age and registrar metadata."""
    domain = extract_registrable_domain(host)
    result: dict[str, Any] = {
        "checked": True,
        "domain": domain,
        "registrar": None,
        "created_at": None,
        "updated_at": None,
        "domain_age_days": None,
        "statuses": [],
        "error": None,
    }
    if not domain:
        result["error"] = "Invalid domain"
        return result
    try:
        ipaddress.ip_address(domain)
        result["error"] = "IP literal has no domain RDAP record"
        return result
    except ValueError:
        pass

    try:
        _, data = _http_json_get(f"https://rdap.org/domain/{urllib.parse.quote(domain)}", timeout=4.5)
        result["statuses"] = data.get("status", [])[:6]
        for ev in data.get("events", []):
            action = ev.get("eventAction")
            ev_date = ev.get("eventDate")
            if action == "registration" and ev_date:
                result["created_at"] = ev_date
                try:
                    dt = datetime.fromisoformat(ev_date.replace("Z", "+00:00"))
                    result["domain_age_days"] = max(0, (datetime.now(timezone.utc) - dt).days)
                except Exception:
                    pass
            elif action == "last changed" and ev_date:
                result["updated_at"] = ev_date

        for ent in data.get("entities", []):
            if "registrar" in ent.get("roles", []):
                vcard = ent.get("vcardArray", [])
                if len(vcard) == 2:
                    for item in vcard[1]:
                        if len(item) >= 4 and item[0] == "fn":
                            result["registrar"] = str(item[3])
                            break
                if not result["registrar"]:
                    result["registrar"] = ent.get("handle")
                break
    except urllib.error.HTTPError as exc:
        result["error"] = f"RDAP HTTP {exc.code}"
    except Exception as exc:
        result["error"] = f"RDAP unavailable: {exc}"
    return result


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def trace_redirects_safe(url: str, max_hops: int = 5, timeout: float = 3.5) -> dict[str, Any]:
    """Trace HTTP redirects safely with SSRF IP validation on every hop."""
    result: dict[str, Any] = {
        "checked": True,
        "hops": [],
        "final_url": url,
        "redirect_count": 0,
        "error": None,
    }
    opener = urllib.request.build_opener(_NoRedirectHandler())
    current = url
    for _ in range(max_hops):
        parsed = urllib.parse.urlparse(current)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            result["error"] = "Unsupported URL scheme"
            break
        try:
            infos = socket.getaddrinfo(parsed.hostname, None)
            if any(_is_private_or_reserved_ip(info[4][0]) for info in infos):
                result["error"] = "Redirect trace blocked on private/reserved IP"
                break
        except Exception as exc:
            result["error"] = f"Host unresolvable during trace: {exc}"
            break

        try:
            req = urllib.request.Request(current, headers={"User-Agent": USER_AGENT}, method="HEAD")
            resp = opener.open(req, timeout=timeout)
            result["hops"].append({"url": current, "status": resp.status})
            result["final_url"] = current
            break
        except urllib.error.HTTPError as exc:
            result["hops"].append({"url": current, "status": exc.code})
            if exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location")
                if not location:
                    break
                next_url = urllib.parse.urljoin(current, location)
                result["redirect_count"] += 1
                current = next_url
                result["final_url"] = next_url
                continue
            result["final_url"] = current
            break
        except Exception as exc:
            result["error"] = f"HTTP trace error: {exc}"
            break
    return result


def query_virustotal_url(url: str, api_key: str) -> dict[str, Any]:
    """Query VirusTotal API v3 URL report if API key is provided."""
    if not api_key:
        return {"enabled": False}
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    try:
        _, data = _http_json_get(endpoint, headers={"x-apikey": api_key}, timeout=6.0)
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "enabled": True,
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
        }
    except urllib.error.HTTPError as exc:
        return {"enabled": True, "error": f"VirusTotal HTTP {exc.code}"}
    except Exception as exc:
        return {"enabled": True, "error": str(exc)}


def query_abuseipdb(ip: str, api_key: str) -> dict[str, Any]:
    """Query AbuseIPDB v2 check endpoint if API key is provided."""
    if not api_key or not ip or _is_private_or_reserved_ip(ip):
        return {"enabled": False}
    endpoint = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
    try:
        _, data = _http_json_get(endpoint, headers={"Key": api_key}, timeout=5.0)
        attrs = data.get("data", {})
        return {
            "enabled": True,
            "ip": ip,
            "abuse_confidence_score": int(attrs.get("abuseConfidenceScore", 0)),
            "total_reports": int(attrs.get("totalReports", 0)),
            "country_code": attrs.get("countryCode"),
            "isp": attrs.get("isp"),
        }
    except urllib.error.HTTPError as exc:
        return {"enabled": True, "error": f"AbuseIPDB HTTP {exc.code}"}
    except Exception as exc:
        return {"enabled": True, "error": str(exc)}


def query_urlscan(domain: str, api_key: str) -> dict[str, Any]:
    """Query URLScan.io search API for historical scans of a domain."""
    if not api_key or not domain:
        return {"enabled": False}
    endpoint = f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(domain)}&size=5"
    try:
        _, data = _http_json_get(endpoint, headers={"API-Key": api_key}, timeout=5.0)
        results = data.get("results", [])
        malicious_hits = sum(1 for r in results if r.get("verdicts", {}).get("overall", {}).get("malicious"))
        return {
            "enabled": True,
            "total": int(data.get("total", len(results))),
            "malicious_hits": malicious_hits,
        }
    except urllib.error.HTTPError as exc:
        return {"enabled": True, "error": f"URLScan HTTP {exc.code}"}
    except Exception as exc:
        return {"enabled": True, "error": str(exc)}


def sync_public_threat_feeds(limit_per_feed: int = 40) -> dict[str, Any]:
    """Fetch live indicators from Abuse.ch URLhaus & OpenPhish public feeds into SQLite."""
    now = utc_now_iso()
    imported = 0
    errors: list[str] = []
    sources_checked: list[str] = []

    feeds = [
        ("urlhaus", "https://urlhaus.abuse.ch/downloads/text_recent/", "malware", "high", 90),
        ("openphish", "https://openphish.com/feed.txt", "phishing", "critical", 94),
    ]

    rows_to_insert: list[tuple[str, str, str, str, int, str, str]] = []
    for source_name, feed_url, category, severity, confidence in feeds:
        try:
            req = urllib.request.Request(feed_url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=6.5) as resp:
                text = resp.read(300_000).decode("utf-8", errors="replace")
            sources_checked.append(source_name)
            count = 0
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if not (line.startswith("http://") or line.startswith("https://")):
                    continue
                parsed = urllib.parse.urlparse(line)
                host = (parsed.hostname or "").lower()
                if not host:
                    continue
                rows_to_insert.append(
                    (
                        line[:240],
                        "url",
                        category,
                        severity,
                        confidence,
                        source_name,
                        f"Live indicator synced from {source_name} feed (host: {host}).",
                    )
                )
                count += 1
                if count >= limit_per_feed:
                    break
        except Exception as exc:
            errors.append(f"{source_name}: {exc}")

    if rows_to_insert:
        with db_session() as conn:
            for ind, ind_type, cat, sev, conf, src, desc in rows_to_insert:
                cur = conn.execute(
                    """
                    INSERT INTO threat_indicators
                    (indicator, indicator_type, category, severity, confidence, source, description, first_seen, last_seen, hits)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    ON CONFLICT(indicator) DO UPDATE SET last_seen = excluded.last_seen, hits = hits + 1
                    """,
                    (ind, ind_type, cat, sev, conf, src, desc, now, now),
                )
                if cur.rowcount:
                    imported += 1

    return {
        "synced_at": now,
        "sources_checked": sources_checked,
        "indicators_processed": imported,
        "errors": errors,
    }


def get_effective_api_keys(user_id: int | None) -> dict[str, str]:
    """Combine environment API keys with user-vault API keys (user vault overrides env)."""
    keys = {
        "virustotal": settings.virustotal_api_key,
        "urlscan": settings.urlscan_api_key,
        "abuseipdb": settings.abuseipdb_api_key,
        "gemini": settings.gemini_api_key,
        "openai": settings.openai_api_key,
    }
    if user_id:
        with db_session() as conn:
            rows = conn.execute(
                "SELECT provider, api_key FROM user_api_keys WHERE user_id = ?",
                (user_id,),
            ).fetchall()
            for r in rows:
                if r["api_key"]:
                    keys[r["provider"]] = r["api_key"]
    return keys


def generate_ai_analyst_brief(
    scan_type: str,
    target_summary: str,
    risk_score: int,
    severity: str,
    indicators: list[dict[str, Any]],
    api_keys: dict[str, str],
) -> str:
    """Call Gemini or OpenAI if configured; otherwise produce a deterministic forensic brief."""
    prompt_context = (
        f"You are CyberShield's senior digital threat analyst. Write a concise 3-sentence plain-English "
        f"briefing for an everyday internet user explaining why this {scan_type} submission "
        f"({target_summary}) scored {risk_score}/100 ({severity.upper()}). "
        f"Observed signals: {', '.join(i['label'] for i in indicators[:6]) or 'No high-risk signals'}. "
        f"Do not invent facts."
    )

    gemini_key = api_keys.get("gemini", "")
    if gemini_key:
        try:
            endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={urllib.parse.quote(gemini_key)}"
            payload = json.dumps({"contents": [{"parts": [{"text": prompt_context}]}]}).encode("utf-8")
            req = urllib.request.Request(
                endpoint,
                data=payload,
                headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=7.0) as resp:
                data = json.loads(resp.read(128_000).decode("utf-8"))
                text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
                if text:
                    return f"[GEMINI-INTEL] {text}"
        except Exception:
            pass

    openai_key = api_keys.get("openai", "")
    if openai_key:
        try:
            payload = json.dumps(
                {
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": prompt_context}],
                    "max_tokens": 180,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                "https://api.openai.com/v1/chat/completions",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {openai_key}",
                    "User-Agent": USER_AGENT,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=7.0) as resp:
                data = json.loads(resp.read(128_000).decode("utf-8"))
                text = data["choices"][0]["message"]["content"].strip()
                if text:
                    return f"[OPENAI-INTEL] {text}"
        except Exception:
            pass

    # Deterministic local AI-assisted narrative fallback
    top_labels = [i["label"] for i in indicators[:3]]
    if risk_score >= 70:
        signal_str = "; ".join(top_labels) if top_labels else "multiple high-confidence deception markers"
        return (
            f"[CYBERSHIELD-AI] High-probability threat detected ({risk_score}/100). "
            f"Primary red flags include {signal_str}. Treat this {scan_type} target as hostile and avoid sharing credentials, payments, or personal documents."
        )
    if risk_score >= 35:
        signal_str = "; ".join(top_labels) if top_labels else "anomalous behavioral traits"
        return (
            f"[CYBERSHIELD-AI] Suspicious characteristics observed ({risk_score}/100): {signal_str}. "
            f"Verify the sender or domain independently through an official bookmark or phone number before taking action."
        )
    return (
        f"[CYBERSHIELD-AI] Low heuristic risk ({risk_score}/100) with no known malicious feed matches. "
        f"Continue practicing standard vigilance—confirm unexpected requests out-of-band before submitting sensitive data."
    )

