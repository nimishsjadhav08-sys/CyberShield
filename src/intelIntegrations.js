"use strict";

const dns = require("node:dns").promises;
const net = require("node:net");
const tls = require("node:tls");
const { settings } = require("./config");
const { queryAll, runQuery, utcNowIso } = require("./database");

const USER_AGENT = "CyberShield-ThreatIntel/1.0 (+https://cybershield.local)";

function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const clean = ip.replace(/^::ffff:/i, "");
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return (
      lower === "::1" ||
      lower === "::" ||
      lower.startsWith("fc") ||
      lower.startsWith("fd") ||
      lower.startsWith("fe80") ||
      lower.startsWith("ff")
    );
  }
  return true;
}

function extractRegistrableDomain(host) {
  const clean = String(host || "").replace(/\.+$/, "").toLowerCase();
  if (!clean) return "";
  if (net.isIP(clean)) return clean;

  const parts = clean.split(".");
  if (parts.length <= 2) return clean;

  const multiPartTlds = new Set([
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au",
    "co.in", "org.in", "gov.in", "ac.in",
    "co.jp", "ne.jp", "or.jp",
    "com.br", "com.mx", "co.za",
  ]);
  const lastTwo = parts.slice(-2).join(".");
  if (multiPartTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

async function resolveDns(host) {
  const result = {
    checked: true,
    resolved: false,
    ipv4: [],
    ipv6: [],
    ptr: null,
    contains_private_ip: false,
    error: null,
  };
  if (!host) {
    result.error = "Empty host";
    return result;
  }

  try {
    if (net.isIPv4(host)) {
      result.ipv4 = [host];
    } else if (net.isIPv6(host)) {
      result.ipv6 = [host];
    } else {
      const [v4Res, v6Res] = await Promise.allSettled([
        dns.resolve4(host),
        dns.resolve6(host),
      ]);
      if (v4Res.status === "fulfilled") result.ipv4 = v4Res.value.slice(0, 8);
      if (v6Res.status === "fulfilled") result.ipv6 = v6Res.value.slice(0, 4);
      if (!result.ipv4.length && !result.ipv6.length) {
        const looked = await dns.lookup(host, { all: true });
        for (const item of looked) {
          if (item.family === 4 && !result.ipv4.includes(item.address)) result.ipv4.push(item.address);
          if (item.family === 6 && !result.ipv6.includes(item.address)) result.ipv6.push(item.address);
        }
      }
    }

    const allIps = [...result.ipv4, ...result.ipv6];
    result.contains_private_ip = allIps.some(isPrivateOrReservedIp);
    result.resolved = allIps.length > 0;

    const primaryIp = allIps[0];
    if (primaryIp && !result.contains_private_ip) {
      try {
        const ptrs = await dns.reverse(primaryIp);
        if (ptrs && ptrs.length) result.ptr = ptrs[0];
      } catch {
        // Reverse PTR optional
      }
    }
  } catch (err) {
    result.error = `DNS lookup failed: ${err.message}`;
  }
  return result;
}

async function inspectTls(host, port = 443, timeoutMs = 3500) {
  const result = {
    checked: true,
    valid: false,
    tls_version: null,
    cipher: null,
    subject_cn: null,
    issuer: null,
    not_before: null,
    not_after: null,
    days_remaining: null,
    san_count: 0,
    error: null,
  };
  if (!host) {
    result.error = "Empty host";
    return result;
  }

  try {
    const resolved = await dns.lookup(host, { all: true });
    if (!resolved.length) {
      result.error = "Host could not be resolved";
      return result;
    }
    if (resolved.some((r) => isPrivateOrReservedIp(r.address))) {
      result.error = "Blocked TLS inspection on private/loopback IP";
      return result;
    }
  } catch (err) {
    result.error = `Resolution error: ${err.message}`;
    return result;
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };

    const socket = tls.connect(
      {
        host,
        port,
        servername: net.isIP(host) ? undefined : host,
        rejectUnauthorized: true,
        timeout: timeoutMs,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          result.valid = true;
          result.tls_version = socket.getProtocol() || null;
          const cipher = socket.getCipher();
          result.cipher = cipher ? cipher.name : null;
          if (cert && Object.keys(cert).length) {
            result.subject_cn = cert.subject ? cert.subject.CN || null : null;
            result.issuer = cert.issuer ? cert.issuer.O || cert.issuer.CN || null : null;
            result.not_before = cert.valid_from || null;
            result.not_after = cert.valid_to || null;
            result.san_count = cert.subjectaltname ? cert.subjectaltname.split(",").length : 0;
            if (cert.valid_to) {
              const expMs = Date.parse(cert.valid_to);
              if (!Number.isNaN(expMs)) {
                result.days_remaining = Math.floor((expMs - Date.now()) / 86400000);
              }
            }
          }
        } catch (err) {
          result.error = err.message;
        } finally {
          socket.end();
          finish();
        }
      }
    );

    socket.on("timeout", () => {
      result.error = "TLS handshake timed out";
      socket.destroy();
      finish();
    });

    socket.on("error", (err) => {
      result.error = `TLS error: ${err.message}`;
      finish();
    });
  });
}

async function fetchJson(url, headers = {}, timeoutMs = 5000) {
  const resp = await fetch(url, {
    method: "GET",
    headers: { "User-Agent": USER_AGENT, Accept: "application/json", ...headers },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!resp.ok) {
    const err = new Error(`HTTP ${resp.status}`);
    err.status = resp.status;
    throw err;
  }
  return resp.json();
}

async function lookupRdap(host) {
  const domain = extractRegistrableDomain(host);
  const result = {
    checked: true,
    domain,
    registrar: null,
    created_at: null,
    updated_at: null,
    domain_age_days: null,
    statuses: [],
    error: null,
  };
  if (!domain) {
    result.error = "Invalid domain";
    return result;
  }
  if (net.isIP(domain)) {
    result.error = "IP literal has no domain RDAP record";
    return result;
  }

  try {
    const data = await fetchJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {}, 4500);
    result.statuses = Array.isArray(data.status) ? data.status.slice(0, 6) : [];
    for (const ev of data.events || []) {
      if (ev.eventAction === "registration" && ev.eventDate) {
        result.created_at = ev.eventDate;
        const ts = Date.parse(ev.eventDate);
        if (!Number.isNaN(ts)) {
          result.domain_age_days = Math.max(0, Math.floor((Date.now() - ts) / 86400000));
        }
      } else if (ev.eventAction === "last changed" && ev.eventDate) {
        result.updated_at = ev.eventDate;
      }
    }
    for (const ent of data.entities || []) {
      if (Array.isArray(ent.roles) && ent.roles.includes("registrar")) {
        const vcard = ent.vcardArray;
        if (Array.isArray(vcard) && Array.isArray(vcard[1])) {
          const fnItem = vcard[1].find((item) => Array.isArray(item) && item[0] === "fn");
          if (fnItem && fnItem[3]) result.registrar = String(fnItem[3]);
        }
        if (!result.registrar && ent.handle) result.registrar = ent.handle;
        break;
      }
    }
  } catch (err) {
    result.error = err.status ? `RDAP HTTP ${err.status}` : `RDAP unavailable: ${err.message}`;
  }
  return result;
}

async function traceRedirectsSafe(targetUrl, maxHops = 5, timeoutMs = 3500) {
  const result = {
    checked: true,
    hops: [],
    final_url: targetUrl,
    redirect_count: 0,
    error: null,
  };

  let current = targetUrl;
  for (let i = 0; i < maxHops; i++) {
    let parsed;
    try {
      parsed = new URL(current);
    } catch {
      result.error = "Invalid URL";
      break;
    }
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
      result.error = "Unsupported URL scheme";
      break;
    }
    try {
      const addrs = await dns.lookup(parsed.hostname, { all: true });
      if (!addrs.length || addrs.some((a) => isPrivateOrReservedIp(a.address))) {
        result.error = "Redirect trace blocked on private/reserved IP";
        break;
      }
    } catch (err) {
      result.error = `Host unresolvable during trace: ${err.message}`;
      break;
    }

    try {
      const resp = await fetch(current, {
        method: "HEAD",
        redirect: "manual",
        headers: { "User-Agent": USER_AGENT },
        signal: AbortSignal.timeout(timeoutMs),
      });
      result.hops.push({ url: current, status: resp.status });
      if ([301, 302, 303, 307, 308].includes(resp.status)) {
        const location = resp.headers.get("location");
        if (!location) break;
        current = new URL(location, current).toString();
        result.redirect_count += 1;
        result.final_url = current;
        continue;
      }
      result.final_url = current;
      break;
    } catch (err) {
      result.error = `HTTP trace error: ${err.message}`;
      break;
    }
  }
  return result;
}

async function queryVirustotalUrl(targetUrl, apiKey) {
  if (!apiKey) return { enabled: false };
  const urlId = Buffer.from(targetUrl, "utf8").toString("base64url");
  try {
    const data = await fetchJson(
      `https://www.virustotal.com/api/v3/urls/${urlId}`,
      { "x-apikey": apiKey },
      6000
    );
    const stats = data?.data?.attributes?.last_analysis_stats || {};
    return {
      enabled: true,
      malicious: Number(stats.malicious || 0),
      suspicious: Number(stats.suspicious || 0),
      harmless: Number(stats.harmless || 0),
      undetected: Number(stats.undetected || 0),
    };
  } catch (err) {
    return { enabled: true, error: err.status ? `VirusTotal HTTP ${err.status}` : err.message };
  }
}

async function queryAbuseIpdb(ip, apiKey) {
  if (!apiKey || !ip || isPrivateOrReservedIp(ip)) return { enabled: false };
  try {
    const data = await fetchJson(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
      { Key: apiKey },
      5000
    );
    const attrs = data?.data || {};
    return {
      enabled: true,
      ip,
      abuse_confidence_score: Number(attrs.abuseConfidenceScore || 0),
      total_reports: Number(attrs.totalReports || 0),
      country_code: attrs.countryCode || null,
      isp: attrs.isp || null,
    };
  } catch (err) {
    return { enabled: true, error: err.status ? `AbuseIPDB HTTP ${err.status}` : err.message };
  }
}

async function queryUrlscan(domain, apiKey) {
  if (!apiKey || !domain) return { enabled: false };
  try {
    const data = await fetchJson(
      `https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(domain)}&size=5`,
      { "API-Key": apiKey },
      5000
    );
    const results = data.results || [];
    const maliciousHits = results.filter((r) => r?.verdicts?.overall?.malicious).length;
    return {
      enabled: true,
      total: Number(data.total || results.length),
      malicious_hits: maliciousHits,
    };
  } catch (err) {
    return { enabled: true, error: err.status ? `URLScan HTTP ${err.status}` : err.message };
  }
}

async function syncPublicThreatFeeds(limitPerFeed = 35) {
  const now = utcNowIso();
  let imported = 0;
  const errors = [];
  const sourcesChecked = [];

  const feeds = [
    ["urlhaus", "https://urlhaus.abuse.ch/downloads/text_recent/", "malware", "high", 90],
    ["openphish", "https://openphish.com/feed.txt", "phishing", "critical", 94],
  ];

  for (const [sourceName, feedUrl, category, severity, confidence] of feeds) {
    try {
      const resp = await fetch(feedUrl, {
        headers: { "User-Agent": USER_AGENT },
        signal: AbortSignal.timeout(6500),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const text = await resp.text();
      sourcesChecked.push(sourceName);
      let count = 0;
      for (const rawLine of text.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) continue;
        if (!line.startsWith("http://") && !line.startsWith("https://")) continue;
        let host = "";
        try {
          host = new URL(line).hostname.toLowerCase();
        } catch {
          continue;
        }
        if (!host) continue;
        const res = runQuery(
          `INSERT INTO threat_indicators
           (indicator, indicator_type, category, severity, confidence, source, description, first_seen, last_seen, hits)
           VALUES (?, 'url', ?, ?, ?, ?, ?, ?, ?, 1)
           ON CONFLICT(indicator) DO UPDATE SET last_seen = excluded.last_seen, hits = hits + 1`,
          [
            line.slice(0, 240),
            category,
            severity,
            confidence,
            sourceName,
            `Live indicator synced from ${sourceName} feed (host: ${host}).`,
            now,
            now,
          ]
        );
        if (res.changes > 0) imported += 1;
        count += 1;
        if (count >= limitPerFeed) break;
      }
    } catch (err) {
      errors.push(`${sourceName}: ${err.message}`);
    }
  }

  return {
    synced_at: now,
    sources_checked: sourcesChecked,
    indicators_processed: imported,
    errors,
  };
}

function getEffectiveApiKeys(userId) {
  const keys = {
    virustotal: settings.virustotalApiKey,
    urlscan: settings.urlscanApiKey,
    abuseipdb: settings.abuseipdbApiKey,
    gemini: settings.geminiApiKey,
    openai: settings.openaiApiKey,
  };
  if (userId) {
    const rows = queryAll("SELECT provider, api_key FROM user_api_keys WHERE user_id = ?", [userId]);
    for (const r of rows) {
      if (r.api_key) keys[r.provider] = r.api_key;
    }
  }
  return keys;
}

async function generateAiAnalystBrief(scanType, targetSummary, riskScore, severity, indicators, apiKeys = {}) {
  const signals = indicators.slice(0, 6).map((i) => i.label).join(", ") || "No high-risk signals";
  const promptContext =
    `You are CyberShield's senior digital threat analyst. Write a concise 3-sentence plain-English ` +
    `briefing for an everyday internet user explaining why this ${scanType} submission ` +
    `(${targetSummary}) scored ${riskScore}/100 (${severity.toUpperCase()}). ` +
    `Observed signals: ${signals}. Do not invent facts.`;

  if (apiKeys.gemini) {
    try {
      const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=${encodeURIComponent(apiKeys.gemini)}`;
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": USER_AGENT },
        body: JSON.stringify({ contents: [{ parts: [{ text: promptContext }] }] }),
        signal: AbortSignal.timeout(7000),
      });
      if (resp.ok) {
        const data = await resp.json();
        const text = data?.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
        if (text) return `[GEMINI-INTEL] ${text}`;
      }
    } catch {
      // Fallback gracefully
    }
  }

  if (apiKeys.openai) {
    try {
      const resp = await fetch("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKeys.openai}`,
          "User-Agent": USER_AGENT,
        },
        body: JSON.stringify({
          model: "gpt-4o-mini",
          messages: [{ role: "user", content: promptContext }],
          max_tokens: 180,
        }),
        signal: AbortSignal.timeout(7000),
      });
      if (resp.ok) {
        const data = await resp.json();
        const text = data?.choices?.[0]?.message?.content?.trim();
        if (text) return `[OPENAI-INTEL] ${text}`;
      }
    } catch {
      // Fallback gracefully
    }
  }

  const topLabels = indicators.slice(0, 3).map((i) => i.label);
  if (riskScore >= 70) {
    const signalStr = topLabels.length ? topLabels.join("; ") : "multiple high-confidence deception markers";
    return `[CYBERSHIELD-AI] High-probability threat detected (${riskScore}/100). Primary red flags include ${signalStr}. Treat this ${scanType} target as hostile and avoid sharing credentials, payments, or personal documents.`;
  }
  if (riskScore >= 35) {
    const signalStr = topLabels.length ? topLabels.join("; ") : "anomalous behavioral traits";
    return `[CYBERSHIELD-AI] Suspicious characteristics observed (${riskScore}/100): ${signalStr}. Verify the sender or domain independently through an official bookmark or phone number before taking action.`;
  }
  return `[CYBERSHIELD-AI] Low heuristic risk (${riskScore}/100) with no known malicious feed matches. Continue practicing standard vigilance—confirm unexpected requests out-of-band before submitting sensitive data.`;
}

module.exports = {
  isPrivateOrReservedIp,
  extractRegistrableDomain,
  resolveDns,
  inspectTls,
  lookupRdap,
  traceRedirectsSafe,
  queryVirustotalUrl,
  queryAbuseIpdb,
  queryUrlscan,
  syncPublicThreatFeeds,
  getEffectiveApiKeys,
  generateAiAnalystBrief,
};

