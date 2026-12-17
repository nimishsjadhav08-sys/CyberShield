"use strict";

const net = require("node:net");
const { queryAll } = require("./database");
const {
  extractRegistrableDomain,
  generateAiAnalystBrief,
  inspectTls,
  lookupRdap,
  queryAbuseIpdb,
  queryUrlscan,
  queryVirustotalUrl,
  resolveDns,
  traceRedirectsSafe,
} = require("./intelIntegrations");

const HIGH_RISK_TLDS = new Set([
  "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "cfd", "sbs",
  "icu", "loan", "work", "rest", "zip", "mov", "buzz", "surf", "monster", "cam",
]);

const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
  "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly",
]);

const PROTECTED_BRANDS = {
  paypal: "paypal.com",
  microsoft: "microsoft.com",
  google: "google.com",
  apple: "apple.com",
  amazon: "amazon.com",
  netflix: "netflix.com",
  binance: "binance.com",
  coinbase: "coinbase.com",
  metamask: "metamask.io",
  chase: "chase.com",
  wellsfargo: "wellsfargo.com",
  bankofamerica: "bankofamerica.com",
  usps: "usps.com",
  fedex: "fedex.com",
  dhl: "dhl.com",
  linkedin: "linkedin.com",
  indeed: "indeed.com",
  stripe: "stripe.com",
  github: "github.com",
  telegram: "telegram.org",
  whatsapp: "whatsapp.com",
  dropbox: "dropbox.com",
  docusign: "docusign.com",
};

const FREE_EMAIL_PROVIDERS = new Set([
  "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me",
  "protonmail.com", "aol.com", "icloud.com", "mail.com", "yandex.com", "gmx.com",
]);

const HOMOGLYPH_MAP = {
  "0": "o",
  "1": "l",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  "а": "a",
  "е": "e",
  "о": "o",
  "р": "p",
  "с": "c",
  "у": "y",
  "х": "x",
  "і": "i",
};

function applyHomoglyphMap(str) {
  return Array.from(str).map((ch) => HOMOGLYPH_MAP[ch] || ch).join("");
}

function defangText(value) {
  return String(value || "")
    .replace(/https:\/\//g, "hxxps://")
    .replace(/http:\/\//g, "hxxp://")
    .replace(/\./g, "[.]");
}

function refangUrl(raw) {
  let cleaned = String(raw || "").trim();
  cleaned = cleaned.replace(/^hxxps?/i, (m) => (m.toLowerCase() === "hxxps" ? "https" : "http"));
  cleaned = cleaned.replace(/\[:\]/g, ":").replace(/\[\.\]/g, ".").replace(/\(\.\)/g, ".");
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(cleaned)) {
    cleaned = `https://${cleaned}`;
  }
  return cleaned;
}

function shannonEntropy(text) {
  if (!text) return 0;
  const counts = new Map();
  for (const ch of text) counts.set(ch, (counts.get(ch) || 0) + 1);
  let sum = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    sum -= p * Math.log2(p);
  }
  return Number(sum.toFixed(3));
}

function levenshtein(a, b) {
  if (a.length < b.length) return levenshtein(b, a);
  if (!b.length) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 0; i < a.length; i++) {
    const curr = [i + 1];
    for (let j = 0; j < b.length; j++) {
      const ins = prev[j + 1] + 1;
      const del = curr[j] + 1;
      const sub = prev[j] + (a[i] !== b[j] ? 1 : 0);
      curr.push(Math.min(ins, del, sub));
    }
    prev = curr;
  }
  return prev[b.length];
}

function scoreToSeverity(score) {
  if (score >= 75) return "critical";
  if (score >= 50) return "high";
  if (score >= 28) return "medium";
  if (score >= 12) return "low";
  return "safe";
}

function addIndicator(indicators, code, label, severity, weight, detail) {
  if (indicators.some((i) => i.code === code)) return;
  indicators.push({ code, label, severity, weight, detail });
}

function lookupLocalThreatIntel(candidates) {
  const normalized = [...new Set(candidates.map((c) => String(c || "").trim().toLowerCase()).filter(Boolean))];
  if (!normalized.length) return [];
  const placeholders = normalized.map(() => "?").join(",");
  return queryAll(
    `SELECT indicator, indicator_type, category, severity, confidence, source, description
     FROM threat_indicators WHERE lower(indicator) IN (${placeholders})`,
    normalized
  );
}

function extractIocs(text) {
  const rawUrls = text.match(/(?:https?|hxxps?):\/\/[^\s<>"')\]\[]+/gi) || [];
  const bareDomains =
    text.match(
      /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|xyz|top|click|cfd|icu|sbs|tk|ml|ga|cf|gq|info|co|uk|de|app)\b/gi
    ) || [];
  const emails = text.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g) || [];
  const btcWallets = text.match(/\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g) || [];
  const ethWallets = text.match(/\b0x[a-fA-F0-9]{40}\b/g) || [];
  const phones = text.match(/(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}/g) || [];
  const handleMatches = [...text.matchAll(/(?:@|t\.me\/|telegram\.me\/)([A-Za-z0-9_]{4,32})/gi)].map((m) => m[1]);

  const urls = [...new Set(rawUrls)];
  for (const dom of bareDomains) {
    const dl = dom.toLowerCase();
    if (!urls.some((u) => u.toLowerCase().includes(dl)) && !emails.some((e) => e.toLowerCase().includes(dl))) {
      urls.push(`https://${dom}`);
    }
  }

  return {
    urls: urls.slice(0, 8),
    emails: [...new Set(emails)].slice(0, 6),
    wallets: [...new Set([...btcWallets, ...ethWallets])].slice(0, 6),
    phones: [...new Set(phones.map((p) => p.trim()))].slice(0, 6),
    handles: [...new Set(handleMatches)].slice(0, 6),
  };
}

function evaluateBrandImpersonation(host, registrable) {
  const hostL = host.toLowerCase();
  const regL = registrable.toLowerCase();
  if (Object.values(PROTECTED_BRANDS).includes(regL)) return null;

  const regLabel = regL.split(".")[0];
  const normLabel = applyHomoglyphMap(regLabel);
  const tokens = hostL.split(/[-.]/).filter(Boolean);
  const normTokens = tokens.map(applyHomoglyphMap);

  for (const [brand, officialDomain] of Object.entries(PROTECTED_BRANDS)) {
    if (normLabel.includes(brand) || normTokens.includes(brand)) {
      return { brand, detail: `Host '${hostL}' embeds brand '${brand}' while resolving outside '${officialDomain}'.` };
    }
    if (brand.length >= 5 && levenshtein(normLabel, brand) === 1) {
      return { brand, detail: `Registrable label '${regLabel}' is 1 edit away from '${officialDomain}'.` };
    }
    if (hostL.includes(brand) && regL !== officialDomain) {
      return { brand, detail: `Subdomain/host references '${brand}' on unrelated domain '${regL}'.` };
    }
  }
  return null;
}

function runRuleCatalog(text, rules, indicators) {
  for (const [code, label, sev, weight, patterns, detail] of rules) {
    const matched = patterns.filter((re) => re.test(text));
    if (matched.length) {
      addIndicator(indicators, code, label, sev, weight, `${detail} (matched ${matched.length} pattern(s)).`);
    }
  }
}

function buildRecommendations(scanType, severity) {
  if (severity === "critical" || severity === "high") {
    const map = {
      url: [
        "Close the page immediately—do not enter passwords, OTPs, or payment details.",
        "Access the legitimate service only via your own bookmark or by typing the verified domain.",
        "If you already interacted with the link, change your password, revoke sessions, and alert your bank.",
      ],
      message: [
        "Do not click any links, reply, or call phone numbers listed inside the message.",
        "Verify any claimed account alert by opening the official app or calling the number on the back of your card.",
        "Report and block the sender, then delete the message.",
      ],
      job: [
        "Stop communicating with the recruiter and never deposit checks or send funds to 'vendors'.",
        "Verify the role directly on the official company's careers website.",
        "If you shared ID documents or SSN, place a fraud alert / credit freeze immediately.",
      ],
      financial: [
        "Halt any pending wire, crypto transfer, or gift card purchase immediately.",
        "Never pay an upfront 'tax' or 'verification fee' to unlock investment withdrawals.",
        "Contact your bank/exchange fraud team using an official support channel if funds were sent.",
      ],
      email: [
        "Treat this email as spoofed—do not trust the display name or reply to it.",
        "Report the raw message as phishing to your email provider or security operations team.",
        "Verify any financial or credential request via a separate trusted channel.",
      ],
    };
    return map[scanType] || map.url;
  }
  if (severity === "medium") {
    return [
      "Verify the domain, sender identity, or company details through an independent trusted source.",
      "Avoid sharing sensitive personal, banking, or MFA data until authenticity is confirmed.",
    ];
  }
  return [
    "No high-risk threats detected, but remain cautious with unexpected requests for credentials or money.",
    "Enable hardware/app-based MFA on critical financial and email accounts.",
  ];
}

async function analyzeUrl(rawUrl, { liveLookup = true, apiKeys = {} } = {}) {
  const normalized = refangUrl(rawUrl);
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    throw new Error("Could not parse a valid URL from the input.");
  }

  const host = (parsed.hostname || "").replace(/^\[|\]$/g, "").toLowerCase();
  if (!host) throw new Error("Could not extract a valid hostname from the provided URL.");

  const registrable = extractRegistrableDomain(host);
  const tld = registrable.includes(".") ? registrable.split(".").pop() : "";
  const indicators = [];

  if (parsed.protocol === "http:") {
    addIndicator(indicators, "INSECURE_HTTP", "Unencrypted HTTP Transport", "low", 12, "URL uses plaintext HTTP instead of HTTPS.");
  }
  if (parsed.username || parsed.password) {
    addIndicator(
      indicators,
      "USERINFO_TRICK",
      "URL Userinfo (@) Obfuscation",
      "critical",
      35,
      "Contains '@' credential syntax commonly used to disguise the real destination host."
    );
  }

  const isIpLiteral = net.isIP(host) !== 0;
  if (isIpLiteral) {
    addIndicator(
      indicators,
      "IP_LITERAL_HOST",
      "Direct IP Address Host",
      "high",
      26,
      "Links directly to a raw IP address instead of a verifiable domain name."
    );
  } else {
    if (host.includes("xn--") || [...host].some((c) => c.charCodeAt(0) > 127)) {
      addIndicator(
        indicators,
        "IDN_HOMOGRAPH",
        "IDN / Punycode Homograph Risk",
        "high",
        30,
        "Hostname contains punycode or non-ASCII characters that may spoof trusted scripts."
      );
    }
    if (HIGH_RISK_TLDS.has(tld)) {
      addIndicator(
        indicators,
        "HIGH_RISK_TLD",
        `High-Abuse TLD (.${tld})`,
        "medium",
        16,
        `Top-level domain '.${tld}' exhibits elevated phishing/scam registration rates.`
      );
    }
    if ((host.match(/\./g) || []).length >= 3) {
      addIndicator(
        indicators,
        "EXCESSIVE_SUBDOMAINS",
        "Deep Subdomain Nesting",
        "medium",
        14,
        "Hostname contains excessive subdomain nesting, often used to push the real domain out of mobile view."
      );
    }
    const brandHit = evaluateBrandImpersonation(host, registrable);
    if (brandHit) {
      const titleBrand = brandHit.brand.charAt(0).toUpperCase() + brandHit.brand.slice(1);
      addIndicator(indicators, "BRAND_IMPERSONATION", `Brand Impersonation (${titleBrand})`, "critical", 38, brandHit.detail);
    }
    if (URL_SHORTENERS.has(registrable)) {
      addIndicator(indicators, "URL_SHORTENER", "Masked Link Shortener", "medium", 15, "Shortened URL hides ultimate destination until resolved.");
    }
  }

  const pathQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const entropy = shannonEntropy(host + parsed.pathname);
  if (entropy >= 4.2 && (host + parsed.pathname).length > 35) {
    addIndicator(
      indicators,
      "HIGH_ENTROPY_URL",
      "High-Entropy / Obfuscated Path",
      "medium",
      12,
      `Shannon entropy ${entropy} suggests randomized campaign tokens or obfuscation.`
    );
  }
  if (normalized.length > 120) {
    addIndicator(indicators, "LONG_URL", "Abnormally Long URL", "low", 8, `URL length (${normalized.length} chars) can conceal malicious parameters.`);
  }
  if (/\b(login|signin|verify|update-account|kyc|seed-phrase|wallet-connect|recovery|unlock|suspend|billing|invoice)\b/.test(pathQuery)) {
    addIndicator(
      indicators,
      "CREDENTIAL_PATH_TOKENS",
      "Sensitive Action Keywords in URL",
      "medium",
      14,
      "Path/query references account verification, login, KYC, wallet, or billing."
    );
  }
  if (/(redirect|next|url|dest|return_to)=https?:\/\//.test(pathQuery)) {
    addIndicator(indicators, "OPEN_REDIRECT_PARAM", "Embedded Redirect Parameter", "medium", 16, "Query string carries an external redirect URL parameter.");
  }

  const tiMatches = lookupLocalThreatIntel([normalized, String(rawUrl).trim(), host, registrable]);
  if (tiMatches.length) {
    const top = tiMatches[0];
    addIndicator(
      indicators,
      "LOCAL_THREAT_FEED",
      `Threat Feed Hit (${top.source})`,
      "critical",
      45,
      `Matched ${top.category} indicator in CyberShield intelligence database: ${top.description}`
    );
  }

  const externalIntel = {
    dns: { checked: false },
    tls: { checked: false },
    rdap: { checked: false },
    redirects: { checked: false },
    virustotal: { enabled: Boolean(apiKeys.virustotal) },
    urlscan: { enabled: Boolean(apiKeys.urlscan) },
    abuseipdb: { enabled: false },
  };

  if (liveLookup) {
    const [dnsRes, tlsRes, rdapRes, redirRes, vtRes, usRes] = await Promise.all([
      resolveDns(host),
      inspectTls(host),
      lookupRdap(host),
      traceRedirectsSafe(normalized),
      queryVirustotalUrl(normalized, apiKeys.virustotal || ""),
      queryUrlscan(registrable, apiKeys.urlscan || ""),
    ]);

    externalIntel.dns = dnsRes;
    externalIntel.tls = tlsRes;
    externalIntel.rdap = rdapRes;
    externalIntel.redirects = redirRes;
    externalIntel.virustotal = vtRes;
    externalIntel.urlscan = usRes;

    const primaryIp = (dnsRes.ipv4 || [])[0];
    if (primaryIp) {
      const ipTi = lookupLocalThreatIntel([primaryIp]);
      if (ipTi.length) {
        addIndicator(indicators, "INFRA_IP_INTEL", "Flagged Hosting/Relay IP", "high", 30, `Resolved IP ${primaryIp} appears in threat intel: ${ipTi[0].description}`);
      }
      if (apiKeys.abuseipdb) {
        const abuseRes = await queryAbuseIpdb(primaryIp, apiKeys.abuseipdb);
        externalIntel.abuseipdb = abuseRes;
        if ((abuseRes.abuse_confidence_score || 0) >= 50) {
          addIndicator(
            indicators,
            "ABUSEIPDB_HIT",
            "High AbuseIPDB Host Score",
            "high",
            28,
            `Hosting IP ${primaryIp} scored ${abuseRes.abuse_confidence_score}% abuse confidence.`
          );
        }
      }
    }

    if (dnsRes.contains_private_ip) {
      addIndicator(indicators, "PRIVATE_IP_DNS", "Resolves to Private/Reserved IP", "high", 25, "Domain resolves to an internal or reserved network range.");
    } else if (!dnsRes.resolved) {
      addIndicator(indicators, "UNRESOLVED_DNS", "Unresolved / Takedown Domain", "low", 10, "Hostname did not return active DNS records.");
    }

    if (tlsRes.checked && !tlsRes.valid && parsed.protocol === "https:" && dnsRes.resolved) {
      addIndicator(indicators, "TLS_VALIDATION_FAIL", "Invalid / Untrusted TLS Certificate", "high", 22, tlsRes.error || "TLS certificate could not be verified.");
    }

    if (rdapRes.domain_age_days !== null && rdapRes.domain_age_days !== undefined && rdapRes.domain_age_days <= 30) {
      addIndicator(
        indicators,
        "NEWLY_REGISTERED_DOMAIN",
        `Newly Registered Domain (${rdapRes.domain_age_days}d)`,
        "high",
        28,
        `Domain was registered ${rdapRes.domain_age_days} days ago—fresh domains are strongly correlated with phishing kits.`
      );
    }

    if ((redirRes.redirect_count || 0) >= 2) {
      try {
        const finalHost = new URL(redirRes.final_url).hostname.toLowerCase();
        if (finalHost && finalHost !== host) {
          addIndicator(
            indicators,
            "CROSS_DOMAIN_REDIRECT",
            "Cross-Domain Redirect Chain",
            "medium",
            16,
            `Redirected ${redirRes.redirect_count} time(s) to '${finalHost}'.`
          );
        }
      } catch {
        // Ignore parse error
      }
    }

    if ((vtRes.malicious || 0) > 0) {
      addIndicator(
        indicators,
        "VIRUSTOTAL_DETECTION",
        `VirusTotal (${vtRes.malicious} Engines)`,
        "critical",
        45,
        `VirusTotal reports ${vtRes.malicious} malicious and ${vtRes.suspicious || 0} suspicious verdicts.`
      );
    }

    if ((usRes.malicious_hits || 0) > 0) {
      addIndicator(
        indicators,
        "URLSCAN_MALICIOUS",
        "URLScan Malicious Verdict",
        "high",
        30,
        `URLScan.io recorded ${usRes.malicious_hits} malicious verdict(s) on ${registrable}.`
      );
    }
  }

  const riskScore = Math.min(100, indicators.reduce((acc, i) => acc + i.weight, 0));
  const severity = scoreToSeverity(riskScore);
  const verdict = {
    critical: "CRITICAL THREAT — DO NOT VISIT OR SUBMIT DATA",
    high: "HIGH RISK — LIKELY PHISHING OR DECEPTIVE SITE",
    medium: "SUSPICIOUS — PROCEED WITH CAUTION & VERIFY",
    low: "LOW RISK — MINOR ANOMALIES DETECTED",
    safe: "LOW / BENIGN SIGNAL — NO KNOWN THREAT INDICATORS",
  }[severity];

  const summary = indicators.length
    ? `Detected ${indicators.length} risk signal(s) on ${host}: ${indicators.slice(0, 3).map((i) => i.label).join(", ")}.`
    : `No malicious lexical, brand-spoofing, or threat-feed indicators were observed for ${host}.`;

  const targetSummary = defangText(normalized.slice(0, 140));
  const aiBrief = await generateAiAnalystBrief("url", targetSummary, riskScore, severity, indicators, apiKeys);

  return {
    scan_type: "url",
    target_summary: targetSummary,
    risk_score: riskScore,
    severity,
    verdict,
    summary,
    indicators,
    technical: {
      normalized_url: normalized,
      defanged_url: defangText(normalized),
      host,
      registrable_domain: registrable,
      tld: tld || "ip-literal",
      path: parsed.pathname || "/",
      entropy,
      threat_intel_matches: tiMatches,
    },
    external_intel: externalIntel,
    recommendations: buildRecommendations("url", severity),
    ai_brief: aiBrief,
  };
}

async function analyzeMessage(text, { channel = "sms_or_email", liveLookup = true, apiKeys = {} } = {}) {
  const cleaned = String(text || "").trim();
  if (cleaned.length < 5) throw new Error("Please provide at least 5 characters of message text to analyze.");

  const indicators = [];
  const rules = [
    [
      "URGENCY_COERCION",
      "Artificial Urgency / Threat of Penalty",
      "high",
      22,
      [/\b(within\s+\d+\s*(hours?|hrs?|minutes?)|immediately|urgent|final\s+notice|act\s+now|expire[sd]?\s+today|suspended|frozen|locked|warrant|legal\s+action|arrest)\b/i],
      "Creates panic or artificial deadlines to stop you from verifying independently",
    ],
    [
      "CREDENTIAL_OTP_HARVEST",
      "Credential / OTP / Recovery Phrase Request",
      "critical",
      34,
      [/\b(verify\s+your\s+(account|identity)|confirm\s+(pin|password|ssn|card)|6-digit\s+code|one-time\s+passcode|otp|seed\s+phrase|recovery\s+phrase|12-word|24-word|click\s+below\s+to\s+restore)\b/i],
      "Attempts to harvest login credentials, MFA codes, or crypto wallet recovery phrases",
    ],
    [
      "DELIVERY_FEE_LURE",
      "Parcel / Customs Fee Smishing Lure",
      "high",
      26,
      [/\b(usps|fedex|dhl|ups|royal\s+mail|parcel|package|delivery).{0,60}(suspended|incomplete\s+address|redelivery|customs\s+fee|warehouse|failed\s+delivery)\b/i],
      "Classic parcel-delivery smishing pattern used to harvest debit/credit card numbers",
    ],
    [
      "IMPERSONATED_INSTITUTION",
      "Authority / Institution Impersonation",
      "medium",
      18,
      [/\b(irs|tax\s+authority|fraud\s+department|security\s+team|helpdesk|support\s+desk|microsoft\s+security|apple\s+support|bank\s+alert)\b/i],
      "Claims to represent a government agency, bank, or security team",
    ],
    [
      "IRREVERSIBLE_PAYMENT",
      "Irreversible Payment Demand",
      "critical",
      32,
      [/\b(gift\s*card|apple\s+card|steam\s+card|zelle|venmo|cash\s*app|wire\s+transfer|western\s+union|bitcoin\s+atm|usdt|trc20)\b/i],
      "Requests payment via irreversible rails commonly demanded by scammers",
    ],
    [
      "PRIZE_LOTTERY_BAIT",
      "Unsolicited Prize / Refund Bait",
      "medium",
      20,
      [/\b(you\s+won|congratulations!?\s+you|unclaimed\s+(refund|reward|grant)|claim\s+your\s+\$|claim\s+reward)\b/i],
      "Lures victims with unexpected winnings, refunds, or free rewards",
    ],
  ];
  runRuleCatalog(cleaned, rules, indicators);

  const iocs = extractIocs(cleaned);
  const linkedUrlScans = [];
  for (const url of iocs.urls.slice(0, 3)) {
    try {
      const res = await analyzeUrl(url, { liveLookup, apiKeys });
      linkedUrlScans.push({
        url: res.technical.defanged_url,
        risk_score: res.risk_score,
        severity: res.severity,
        verdict: res.verdict,
      });
      if (res.risk_score >= 50) {
        addIndicator(
          indicators,
          "MALICIOUS_EMBEDDED_URL",
          "High-Risk Embedded Link",
          "critical",
          32,
          `Embedded link ${res.technical.defanged_url} scored ${res.risk_score}/100 (${res.severity}).`
        );
      }
    } catch {
      // Ignore malformed extracted token
    }
  }

  if (iocs.wallets.length) {
    const walletHits = lookupLocalThreatIntel(iocs.wallets);
    if (walletHits.length) {
      addIndicator(indicators, "FLAGGED_WALLET", "Flagged Scam Crypto Wallet", "critical", 40, walletHits[0].description);
    } else {
      addIndicator(indicators, "EMBEDDED_CRYPTO_WALLET", "Embedded Crypto Wallet Address", "medium", 16, `Message includes ${iocs.wallets.length} crypto wallet address(es).`);
    }
  }

  const riskScore = Math.min(100, indicators.reduce((acc, i) => acc + i.weight, 0));
  const severity = scoreToSeverity(riskScore);
  const verdict = {
    critical: "CRITICAL PHISHING / SCAM ATTEMPT",
    high: "HIGH-PROBABILITY SOCIAL ENGINEERING SCAM",
    medium: "SUSPICIOUS MESSAGE — VERIFY SENDER INDEPENDENTLY",
    low: "LOW RISK — MINOR CAUTIONARY SIGNALS",
    safe: "NO OBVIOUS SCAM INDICATORS DETECTED",
  }[severity];

  const summary = `Analyzed ${channel} message (${cleaned.length} chars, ${iocs.urls.length} URL(s)): ${
    indicators.length ? indicators.slice(0, 3).map((i) => i.label).join(", ") : "no strong social-engineering markers found."
  }`;
  const targetSummary = cleaned.length > 90 ? `${cleaned.slice(0, 90)}...` : cleaned;
  const aiBrief = await generateAiAnalystBrief("message", targetSummary, riskScore, severity, indicators, apiKeys);

  return {
    scan_type: "message",
    target_summary: targetSummary,
    risk_score: riskScore,
    severity,
    verdict,
    summary,
    indicators,
    technical: {
      channel,
      character_count: cleaned.length,
      extracted_iocs: iocs,
      linked_url_scans: linkedUrlScans,
    },
    external_intel: { linked_urls_checked: linkedUrlScans.length },
    recommendations: buildRecommendations("message", severity),
    ai_brief: aiBrief,
  };
}

async function analyzeJobOffer(offerText, { recruiterEmail = "", companyWebsite = "", statedPay = "", liveLookup = true, apiKeys = {} } = {}) {
  const combined = [offerText, recruiterEmail, companyWebsite, statedPay].map((s) => String(s || "").trim()).filter(Boolean).join("\n");
  if (combined.length < 8) throw new Error("Please provide job offer details to analyze.");

  const indicators = [];
  const rules = [
    [
      "EQUIPMENT_CHECK_SCAM",
      "Fake Equipment / Advance-Check Fraud",
      "critical",
      42,
      [/\b(send\s+(you\s+)?a\s+check|mobile\s+deposit|purchase\s+(your\s+)?(laptop|macbook|equipment|software)\s+from\s+(our\s+)?vendor|certified\s+vendor|reimburse\s+you)\b/i],
      "Classic fake-check scam where a fraudulent check bounces after you wire money to the scammer's 'vendor'",
    ],
    [
      "OFF_PLATFORM_INTERVIEW",
      "Off-Platform Encrypted Chat Recruitment",
      "high",
      28,
      [/\b(telegram|whatsapp|signal|text-only\s+interview|google\s+chat|microsoft\s+teams\s+chat\s+interview|message\s+hiring\s+manager\s+on)\b/i],
      "Legitimate companies do not hire solely via Telegram/WhatsApp text interviews without live video or ATS portals",
    ],
    [
      "TASK_SCAM_DEPOSIT",
      "Pay-to-Work / Crypto Task Scam",
      "critical",
      40,
      [/\b(deposit\s+(usdt|crypto|funds)|recharge\s+account|unlock\s+(vip\s+)?tasks|app\s+optimization|hotel\s+booking\s+tasks|daily\s+commission\s+payout)\b/i],
      "Fraudulent 'task optimization' scheme requiring victims to deposit crypto before withdrawing fake earnings",
    ],
    [
      "ADVANCE_FEE_TRAINING",
      "Upfront Training / Background Check Fee",
      "high",
      30,
      [/\b(pay\s+for\s+(training|background\s+check|onboarding|badge|uniform|starter\s+kit)|refundable\s+deposit)\b/i],
      "Legitimate employers never charge candidates upfront fees to get hired",
    ],
    [
      "UNREALISTIC_COMPENSATION",
      "Unrealistic Wage for Low-Barrier Role",
      "high",
      22,
      [/\b(\$?(4[5-9]|[5-9]\d|\d{3})\s*\/\s*(hr|hour)|\$[3-9]\d{2,}\s*(per\s+day|daily)|no\s+experience\s+needed|instant\s+hire|hired\s+immediately)\b/i],
      "Unusually high pay with zero screening or immediate hiring promises",
    ],
    [
      "EARLY_SENSITIVE_PII",
      "Premature SSN / Bank / ID Harvesting",
      "high",
      26,
      [/\b(send\s+(your\s+)?(ssn|social\s+security|driver.?s\s+license|passport|bank\s+login|routing\s+number)\s+(before|for\s+interview|to\s+proceed))\b/i],
      "Requests sensitive identity or banking documents before a formal verified offer",
    ],
  ];
  runRuleCatalog(combined, rules, indicators);

  if (recruiterEmail && recruiterEmail.includes("@")) {
    const recDomain = recruiterEmail.split("@").pop().trim().toLowerCase();
    if (FREE_EMAIL_PROVIDERS.has(recDomain)) {
      addIndicator(indicators, "FREEMAIL_RECRUITER", `Free Webmail Recruiter (${recDomain})`, "high", 25, `Recruiter uses '${recDomain}' instead of an official corporate domain.`);
    }
  }

  let websiteScan = null;
  if (companyWebsite && companyWebsite.trim()) {
    try {
      websiteScan = await analyzeUrl(companyWebsite.trim(), { liveLookup, apiKeys });
      if (websiteScan.risk_score >= 45) {
        addIndicator(
          indicators,
          "SUSPICIOUS_COMPANY_SITE",
          "Suspicious Company Domain",
          "high",
          28,
          `Provided company website scored ${websiteScan.risk_score}/100 (${websiteScan.severity}).`
        );
      }
    } catch {
      // Ignore malformed website
    }
  }

  const iocs = extractIocs(combined);
  const riskScore = Math.min(100, indicators.reduce((acc, i) => acc + i.weight, 0));
  const severity = scoreToSeverity(riskScore);
  const verdict = {
    critical: "CRITICAL RECRUITMENT SCAM — DO NOT ENGAGE OR DEPOSIT FUNDS",
    high: "HIGH-RISK JOB OFFER — LIKELY EMPLOYMENT FRAUD",
    medium: "SUSPICIOUS JOB POSTING — VERIFY VIA OFFICIAL CAREERS PORTAL",
    low: "LOW RISK — PERFORM STANDARD EMPLOYER VERIFICATION",
    safe: "NO STRONG FAKE-JOB MARKERS OBSERVED",
  }[severity];

  const cleanOffer = String(offerText || "").trim();
  const targetSummary = cleanOffer.length > 85 ? `${cleanOffer.slice(0, 85)}...` : cleanOffer || recruiterEmail || companyWebsite;
  const aiBrief = await generateAiAnalystBrief("job offer", targetSummary, riskScore, severity, indicators, apiKeys);

  return {
    scan_type: "job",
    target_summary: targetSummary,
    risk_score: riskScore,
    severity,
    verdict,
    summary: `Evaluated job offer against recruitment-fraud heuristics: ${indicators.length} risk signal(s) detected.`,
    indicators,
    technical: {
      recruiter_email: recruiterEmail || null,
      company_website: companyWebsite || null,
      stated_pay: statedPay || null,
      extracted_iocs: iocs,
      website_scan: websiteScan,
    },
    external_intel: websiteScan ? websiteScan.external_intel : {},
    recommendations: buildRecommendations("job", severity),
    ai_brief: aiBrief,
  };
}

async function analyzeFinancial(description, { paymentMethod = "", promisedReturn = "", counterpartyUrlOrWallet = "", liveLookup = true, apiKeys = {} } = {}) {
  const combined = [description, paymentMethod, promisedReturn, counterpartyUrlOrWallet].map((s) => String(s || "").trim()).filter(Boolean).join("\n");
  if (combined.length < 8) throw new Error("Please provide transaction or investment details to analyze.");

  const indicators = [];
  const rules = [
    [
      "GUARANTEED_ROI",
      "Guaranteed / Risk-Free High Returns",
      "critical",
      36,
      [/\b(guaranteed\s+(return|profit|roi|daily|weekly)|risk[-\s]*free\s+(trading|arbitrage|profit)|100%\s+win|double\s+your\s+(money|crypto)|(\d{2,3})%\s+(daily|weekly|monthly)\s+(return|profit|yield))\b/i],
      "Legitimate investments never guarantee high daily or weekly returns without risk",
    ],
    [
      "WITHDRAWAL_TAX_TRAP",
      "Withdrawal Unlock / AML Tax Fee Trap",
      "critical",
      40,
      [/\b(pay\s+(tax|gas|aml|clearance|verification|margin)\s+fee\s+to\s+withdraw|account\s+frozen\s+until\s+deposit|unlock\s+withdrawal)\b/i],
      "Classic pig-butchering exit trap demanding extra deposits to 'unlock' fictional profits",
    ],
    [
      "WALLET_DRAINER_SIGNAL",
      "Wallet Drainer / Seed Phrase / Unlimited Approval",
      "critical",
      42,
      [/\b(connect\s+wallet\s+to\s+claim|claim\s+airdrop|validate\s+wallet|synchronize\s+wallet|seed\s+phrase|private\s+key|approve\s+unlimited)\b/i],
      "Attempts to drain crypto wallets via malicious token approvals or seed phrase theft",
    ],
    [
      "BEC_WIRE_CHANGE",
      "Invoice / Bank Account Change Urgency (BEC)",
      "high",
      32,
      [/\b(updated\s+(bank|wire|ach)\s+details|new\s+routing\s+number|do\s+not\s+call|confidential\s+acquisition|ceo\s+request|urgent\s+vendor\s+wire)\b/i],
      "Matches Business Email Compromise (BEC) wire diversion tactics",
    ],
    [
      "RECOVERY_SCAM",
      "Fake 'Funds Recovery' Agent",
      "high",
      30,
      [/\b(recover\s+(lost|stolen)\s+(crypto|funds)|blockchain\s+recovery\s+specialist|hack\s+back\s+scammer)\b/i],
      "Secondary scam targeting prior fraud victims with fake recovery promises",
    ],
  ];
  runRuleCatalog(combined, rules, indicators);

  const pmL = String(paymentMethod || "").toLowerCase();
  if (["crypto", "usdt", "btc", "eth", "gift", "wire", "zelle", "cashapp", "western union"].some((k) => pmL.includes(k))) {
    addIndicator(
      indicators,
      "IRREVERSIBLE_RAIL",
      `Irreversible Payment Rail (${paymentMethod})`,
      "medium",
      18,
      "Selected payment rail offers little or no chargeback/fraud recovery protection."
    );
  }

  const iocs = extractIocs(combined);
  const walletMatches = lookupLocalThreatIntel(iocs.wallets);
  if (walletMatches.length) {
    addIndicator(indicators, "FLAGGED_WALLET_DB", "Blacklisted Scam Wallet", "critical", 45, walletMatches[0].description);
  }

  let counterpartyScan = null;
  const cpTrim = String(counterpartyUrlOrWallet || "").trim();
  if (cpTrim && !/^(0x[a-fA-F0-9]{40}|bc1|[13])/.test(cpTrim)) {
    try {
      counterpartyScan = await analyzeUrl(cpTrim, { liveLookup, apiKeys });
      if (counterpartyScan.risk_score >= 45) {
        addIndicator(
          indicators,
          "HOSTILE_PLATFORM_URL",
          "High-Risk Counterparty Platform",
          "critical",
          32,
          `Counterparty URL scored ${counterpartyScan.risk_score}/100 (${counterpartyScan.severity}).`
        );
      }
    } catch {
      // Ignore invalid URL
    }
  }

  const riskScore = Math.min(100, indicators.reduce((acc, i) => acc + i.weight, 0));
  const severity = scoreToSeverity(riskScore);
  const verdict = {
    critical: "CRITICAL FINANCIAL FRAUD ALERT — DO NOT TRANSFER FUNDS",
    high: "HIGH RISK OF INVESTMENT OR PAYMENT FRAUD",
    medium: "ELEVATED FINANCIAL RISK — INDEPENDENT VERIFICATION REQUIRED",
    low: "LOW RISK — VERIFY COUNTERPARTY LICENSING",
    safe: "NO OBVIOUS FRAUD PATTERNS DETECTED",
  }[severity];

  const cleanDesc = String(description || "").trim();
  const targetSummary = cleanDesc.length > 85 ? `${cleanDesc.slice(0, 85)}...` : cleanDesc || cpTrim;
  const aiBrief = await generateAiAnalystBrief("financial transaction", targetSummary, riskScore, severity, indicators, apiKeys);

  return {
    scan_type: "financial",
    target_summary: targetSummary,
    risk_score: riskScore,
    severity,
    verdict,
    summary: `Completed financial fraud inspection: ${indicators.length} risk indicator(s) identified.`,
    indicators,
    technical: {
      payment_method: paymentMethod || "unspecified",
      promised_return: promisedReturn || "none",
      extracted_iocs: iocs,
      counterparty_scan: counterpartyScan,
    },
    external_intel: counterpartyScan ? counterpartyScan.external_intel : {},
    recommendations: buildRecommendations("financial", severity),
    ai_brief: aiBrief,
  };
}

function parseRawHeaders(raw) {
  const unfolded = raw.replace(/\r?\n[ \t]+/g, " ");
  const headers = {};
  for (const line of unfolded.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (!headers[key]) headers[key] = [];
    headers[key].push(val);
  }
  return headers;
}

async function analyzeEmailHeaders(rawHeaders, { apiKeys = {} } = {}) {
  const cleaned = String(rawHeaders || "").trim();
  if (cleaned.length < 15) {
    throw new Error("Please paste raw email headers (e.g., From, Return-Path, Authentication-Results, Received).");
  }

  const hdrs = parseRawHeaders(cleaned);
  const fromHdr = (hdrs.from || [""])[0];
  const replyTo = (hdrs["reply-to"] || [""])[0];
  const returnPath = (hdrs["return-path"] || [""])[0];
  const subject = (hdrs.subject || [""])[0];
  const authResults = (hdrs["authentication-results"] || []).join(" | ");
  const receivedHops = hdrs.received || [];

  const extractEmailDomain = (hdr) => {
    const m = String(hdr || "").match(/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
    return m ? m[1].toLowerCase() : "";
  };

  const fromDom = extractEmailDomain(fromHdr);
  const replyDom = extractEmailDomain(replyTo);
  const returnDom = extractEmailDomain(returnPath);
  const indicators = [];

  const authL = authResults.toLowerCase();
  if (authL.includes("spf=fail") || authL.includes("spf=softfail")) {
    addIndicator(indicators, "SPF_FAIL", "SPF Authentication Failed", "high", 28, "Sending server IP is not authorized by the sender domain's SPF record.");
  }
  if (authL.includes("dkim=fail")) {
    addIndicator(indicators, "DKIM_FAIL", "DKIM Signature Failed", "high", 28, "Cryptographic DKIM signature failed validation (header/body altered or spoofed).");
  }
  if (authL.includes("dmarc=fail")) {
    addIndicator(indicators, "DMARC_FAIL", "DMARC Alignment Failed", "critical", 35, "Message failed DMARC domain alignment—strong indicator of sender spoofing.");
  }
  if (fromDom && replyDom && extractRegistrableDomain(fromDom) !== extractRegistrableDomain(replyDom)) {
    addIndicator(indicators, "REPLY_TO_MISMATCH", "From vs Reply-To Domain Mismatch", "high", 26, `Visible From '${fromDom}' differs from Reply-To '${replyDom}'.`);
  }
  if (fromDom && returnDom && extractRegistrableDomain(fromDom) !== extractRegistrableDomain(returnDom)) {
    addIndicator(indicators, "RETURN_PATH_MISMATCH", "From vs Return-Path Mismatch", "medium", 18, `Visible From '${fromDom}' differs from bounce Return-Path '${returnDom}'.`);
  }
  if (fromDom) {
    const tiHits = lookupLocalThreatIntel([fromDom]);
    if (tiHits.length) {
      addIndicator(indicators, "SENDER_DOMAIN_INTEL", "Sender Domain on Threat Feed", "critical", 40, tiHits[0].description);
    }
  }

  const riskScore = Math.min(100, indicators.reduce((acc, i) => acc + i.weight, 0));
  const severity = scoreToSeverity(riskScore);
  const verdict = {
    critical: "SPOOFED / FAILED AUTHENTICATION HEADERS",
    high: "HIGH SPOOFING RISK IN EMAIL HEADERS",
    medium: "HEADER ALIGNMENT ANOMALIES DETECTED",
    low: "MINOR HEADER WARNINGS",
    safe: "HEADERS APPEAR AUTHENTIC / ALIGNED",
  }[severity];

  const targetSummary = `From: ${fromHdr || "unknown"} | Subj: ${subject || "n/a"}`.slice(0, 130);
  const aiBrief = await generateAiAnalystBrief("email headers", targetSummary, riskScore, severity, indicators, apiKeys);

  return {
    scan_type: "email",
    target_summary: targetSummary,
    risk_score: riskScore,
    severity,
    verdict,
    summary: `Parsed ${receivedHops.length} Received hop(s); found ${indicators.length} header anomaly/authentication issue(s).`,
    indicators,
    technical: {
      from: fromHdr,
      reply_to: replyTo,
      return_path: returnPath,
      subject,
      from_domain: fromDom,
      authentication_results: authResults || "None present in snippet",
      received_hop_count: receivedHops.length,
      received_hops: receivedHops.slice(0, 8),
    },
    external_intel: {},
    recommendations: buildRecommendations("email", severity),
    ai_brief: aiBrief,
  };
}

module.exports = {
  defangText,
  refangUrl,
  shannonEntropy,
  analyzeUrl,
  analyzeMessage,
  analyzeJobOffer,
  analyzeFinancial,
  analyzeEmailHeaders,
};

