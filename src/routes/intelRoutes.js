"use strict";

const express = require("express");
const net = require("node:net");
const { queryAll, queryOne } = require("../database");
const {
  extractRegistrableDomain,
  lookupRdap,
  resolveDns,
  syncPublicThreatFeeds,
} = require("../intelIntegrations");
const { refangUrl } = require("../threatEngine");

const router = express.Router();

function classifyIoc(value) {
  const val = String(value || "").trim();
  if (net.isIP(val)) return "ip";
  if (/^(?:https?|hxxps?):\/\//i.test(val)) return "url";
  if (/^[a-fA-F0-9]{32}$/.test(val)) return "md5";
  if (/^[a-fA-F0-9]{40}$/.test(val)) return "sha1";
  if (/^[a-fA-F0-9]{64}$/.test(val)) return "sha256";
  if (/^(?:0x[a-fA-F0-9]{40}|bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(val)) return "wallet";
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(val)) return "email";
  if (val.includes(".") && !val.includes(" ")) return "domain";
  return "unknown";
}

router.get("/feed", (req, res) => {
  const category = req.query.category ? String(req.query.category) : null;
  const severity = req.query.severity ? String(req.query.severity) : null;
  const q = req.query.q ? String(req.query.q).trim().toLowerCase() : null;
  const limit = Math.min(200, Math.max(1, Number.parseInt(String(req.query.limit || "50"), 10) || 50));

  const clauses = [];
  const params = [];
  if (category) {
    clauses.push("category = ?");
    params.push(category);
  }
  if (severity) {
    clauses.push("severity = ?");
    params.push(severity);
  }
  if (q) {
    clauses.push("(lower(indicator) LIKE ? OR lower(description) LIKE ?)");
    const likeQ = `%${q}%`;
    params.push(likeQ, likeQ);
  }

  const whereSql = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  const rows = queryAll(
    `SELECT * FROM threat_indicators ${whereSql} ORDER BY last_seen DESC, id DESC LIMIT ?`,
    [...params, limit]
  );
  const total = queryOne("SELECT COUNT(*) AS cnt FROM threat_indicators").cnt;
  return res.json({ total_indicators: total, indicators: rows });
});

router.post("/sync", async (_req, res) => {
  const summary = await syncPublicThreatFeeds(35);
  return res.json(summary);
});

router.get("/lookup", async (req, res) => {
  const cleaned = String(req.query.ioc || "").trim();
  if (cleaned.length < 2) {
    return res.status(400).json({ detail: "Provide an IOC value to look up." });
  }
  const iocType = classifyIoc(cleaned);
  if (iocType === "unknown") {
    return res.status(400).json({
      detail: "Unrecognized IOC format. Enter a URL, domain, IP, hash, email, or crypto wallet.",
    });
  }

  const searchCandidates = [cleaned.toLowerCase()];
  let hostForNet = null;
  if (iocType === "url") {
    const refanged = refangUrl(cleaned);
    searchCandidates.push(refanged.toLowerCase());
    try {
      hostForNet = new URL(refanged).hostname.toLowerCase();
      searchCandidates.push(hostForNet, extractRegistrableDomain(hostForNet));
    } catch {
      // Ignore parse failure
    }
  } else if (iocType === "domain") {
    hostForNet = cleaned.toLowerCase();
    searchCandidates.push(extractRegistrableDomain(hostForNet));
  }

  const uniqueCandidates = [...new Set(searchCandidates.filter(Boolean))];
  const placeholders = uniqueCandidates.map(() => "?").join(",");
  const matches = queryAll(
    `SELECT * FROM threat_indicators WHERE lower(indicator) IN (${placeholders})`,
    uniqueCandidates
  );

  let dnsInfo = null;
  let rdapInfo = null;
  if (hostForNet) {
    [dnsInfo, rdapInfo] = await Promise.all([resolveDns(hostForNet), lookupRdap(hostForNet)]);
  }

  return res.json({
    ioc: cleaned,
    ioc_type: iocType,
    matched: matches.length > 0,
    matches,
    dns: dnsInfo,
    rdap: rdapInfo,
  });
});

module.exports = router;
module.exports.classifyIoc = classifyIoc;

