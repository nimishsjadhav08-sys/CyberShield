"use strict";

const crypto = require("node:crypto");
const express = require("express");
const { optionalAuth } = require("../auth");
const { settings } = require("../config");
const { queryAll, queryOne, utcNowIso } = require("../database");
const { getEffectiveApiKeys, inspectTls, lookupRdap, resolveDns } = require("../intelIntegrations");
const { analyzeUrl, defangText, refangUrl, shannonEntropy } = require("../threatEngine");
const { classifyIoc } = require("./intelRoutes");

const router = express.Router();

function tokenizeCommand(str) {
  const tokens = [];
  const regex = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let match;
  while ((match = regex.exec(str)) !== null) {
    tokens.push(match[1] ?? match[2] ?? match[3]);
  }
  return tokens;
}

function buildStats(user) {
  const totalScans = queryOne("SELECT COUNT(*) AS cnt FROM scans").cnt;
  const highRiskScans = queryOne("SELECT COUNT(*) AS cnt FROM scans WHERE severity IN ('high', 'critical')").cnt;
  const totalIocs = queryOne("SELECT COUNT(*) AS cnt FROM threat_indicators").cnt;
  const totalReports = queryOne("SELECT COUNT(*) AS cnt FROM community_reports").cnt;
  const verifiedReports = queryOne("SELECT COUNT(*) AS cnt FROM community_reports WHERE status = 'verified'").cnt;
  const avgRow = queryOne("SELECT AVG(risk_score) AS avg_s FROM scans");
  const avgRiskScore = Number(((avgRow?.avg_s || 0)).toFixed(1));

  const severityBreakdown = { safe: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const r of queryAll("SELECT severity, COUNT(*) AS cnt FROM scans GROUP BY severity")) {
    severityBreakdown[r.severity] = r.cnt;
  }

  const scanTypeBreakdown = {};
  for (const r of queryAll("SELECT scan_type, COUNT(*) AS cnt FROM scans GROUP BY scan_type")) {
    scanTypeBreakdown[r.scan_type] = r.cnt;
  }

  const intelCategories = {};
  for (const r of queryAll("SELECT category, COUNT(*) AS cnt FROM threat_indicators GROUP BY category ORDER BY cnt DESC")) {
    intelCategories[r.category] = r.cnt;
  }

  const watchlistCount = user
    ? queryOne("SELECT COUNT(*) AS cnt FROM watchlist WHERE user_id = ?", [user.id]).cnt
    : 0;

  const apiKeys = getEffectiveApiKeys(user?.id || null);
  return {
    total_scans: totalScans,
    high_risk_scans: highRiskScans,
    avg_risk_score: avgRiskScore,
    total_iocs: totalIocs,
    total_reports: totalReports,
    verified_reports: verifiedReports,
    watchlist_count: watchlistCount,
    severity_breakdown: severityBreakdown,
    scan_type_breakdown: scanTypeBreakdown,
    intel_categories: intelCategories,
    active_integrations: {
      dns_tls_rdap: true,
      urlhaus_openphish: true,
      virustotal: Boolean(apiKeys.virustotal),
      urlscan: Boolean(apiKeys.urlscan),
      abuseipdb: Boolean(apiKeys.abuseipdb),
      ai_analyst: Boolean(apiKeys.gemini || apiKeys.openai),
    },
    timestamp: utcNowIso(),
  };
}

router.get("/health", (_req, res) => {
  queryOne("SELECT 1 AS ok");
  return res.json({
    status: "operational",
    service: settings.appName,
    version: settings.version,
    timestamp: utcNowIso(),
  });
});

router.get("/stats", optionalAuth, (req, res) => {
  return res.json(buildStats(req.user));
});

router.post("/terminal/exec", optionalAuth, async (req, res) => {
  const rawCmd = String(req.body?.command || "").trim();
  if (!rawCmd) return res.json({ ok: true, command: rawCmd, output: "" });

  const parts = tokenizeCommand(rawCmd);
  const cmd = (parts[0] || "").toLowerCase();
  const args = parts.slice(1);

  if (cmd === "help") {
    return res.json({
      ok: true,
      command: rawCmd,
      output:
        "CYBERSHIELD FORENSIC TERMINAL v1.0 — AVAILABLE COMMANDS:\n" +
        "  help                  Show this command reference\n" +
        "  status                Show engine, database, and integration status\n" +
        "  scan <url>            Run live URL threat analysis\n" +
        "  dns <domain>          Resolve live A / AAAA / PTR records\n" +
        "  tls <domain>          Inspect live TLS/SSL certificate metadata\n" +
        "  rdap <domain>         Query ICANN RDAP registrar & domain age\n" +
        "  ioc <indicator>       Classify & search indicator in threat feed\n" +
        "  entropy <text>        Compute Shannon entropy (obfuscation score)\n" +
        "  defang <url>          Convert live URL to safe defanged format\n" +
        "  refang <url>          Restore defanged URL to canonical format\n" +
        "  b64decode <token>     Safely decode Base64 strings in phishing links\n" +
        "  hash <text>           Compute MD5 / SHA-1 / SHA-256 digests\n" +
        "  clear                 Clear terminal buffer (handled client-side)",
    });
  }

  if (cmd === "status") {
    return res.json({ ok: true, command: rawCmd, output: JSON.stringify(buildStats(req.user), null, 2) });
  }

  if (!args.length) {
    return res.json({
      ok: false,
      command: rawCmd,
      output: `[USAGE ERROR] '${cmd}' requires an argument. Type 'help'.`,
    });
  }

  const target = args.join(" ");

  if (cmd === "dns") {
    return res.json({ ok: true, command: rawCmd, output: JSON.stringify(await resolveDns(target), null, 2) });
  }
  if (cmd === "tls") {
    return res.json({ ok: true, command: rawCmd, output: JSON.stringify(await inspectTls(target), null, 2) });
  }
  if (cmd === "rdap") {
    return res.json({ ok: true, command: rawCmd, output: JSON.stringify(await lookupRdap(target), null, 2) });
  }
  if (cmd === "scan") {
    try {
      const apiKeys = getEffectiveApiKeys(req.user?.id || null);
      const result = await analyzeUrl(target, { liveLookup: true, apiKeys });
      const compact = {
        target: result.target_summary,
        risk_score: result.risk_score,
        severity: result.severity,
        verdict: result.verdict,
        indicators: result.indicators.map((i) => `[${i.severity.toUpperCase()}] ${i.label}`),
        dns_ips: result.external_intel?.dns?.ipv4 || [],
        domain_age_days: result.external_intel?.rdap?.domain_age_days ?? null,
        tls_valid: result.external_intel?.tls?.valid ?? false,
      };
      return res.json({ ok: true, command: rawCmd, output: JSON.stringify(compact, null, 2) });
    } catch (err) {
      return res.json({ ok: false, command: rawCmd, output: `[SCAN ERROR] ${err.message}` });
    }
  }
  if (cmd === "ioc") {
    const iocType = classifyIoc(target);
    const rows = queryAll(
      "SELECT indicator, category, severity, source, description FROM threat_indicators WHERE lower(indicator) LIKE ? LIMIT 10",
      [`%${target.toLowerCase()}%`]
    );
    return res.json({
      ok: true,
      command: rawCmd,
      output: JSON.stringify({ ioc: target, classified_as: iocType, feed_matches: rows }, null, 2),
    });
  }
  if (cmd === "entropy") {
    return res.json({
      ok: true,
      command: rawCmd,
      output: `length=${target.length} shannon_entropy=${shannonEntropy(target)} bits/char`,
    });
  }
  if (cmd === "defang") {
    return res.json({ ok: true, command: rawCmd, output: defangText(target) });
  }
  if (cmd === "refang") {
    return res.json({ ok: true, command: rawCmd, output: refangUrl(target) });
  }
  if (cmd === "b64decode") {
    try {
      const normalized = target.replace(/-/g, "+").replace(/_/g, "/");
      const decoded = Buffer.from(normalized, "base64").toString("utf8");
      return res.json({ ok: true, command: rawCmd, output: decoded });
    } catch (err) {
      return res.json({ ok: false, command: rawCmd, output: `[DECODE ERROR] ${err.message}` });
    }
  }
  if (cmd === "hash") {
    const md5 = crypto.createHash("md5").update(target).digest("hex");
    const sha1 = crypto.createHash("sha1").update(target).digest("hex");
    const sha256 = crypto.createHash("sha256").update(target).digest("hex");
    return res.json({
      ok: true,
      command: rawCmd,
      output: `MD5   : ${md5}\nSHA1  : ${sha1}\nSHA256: ${sha256}`,
    });
  }

  return res.json({
    ok: false,
    command: rawCmd,
    output: `[UNKNOWN COMMAND] '${cmd}'. Type 'help' for supported commands.`,
  });
});

module.exports = router;

