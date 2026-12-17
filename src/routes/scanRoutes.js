"use strict";

const express = require("express");
const { optionalAuth, requireAuth } = require("../auth");
const { queryAll, queryOne, runQuery, utcNowIso } = require("../database");
const { getEffectiveApiKeys } = require("../intelIntegrations");
const {
  analyzeEmailHeaders,
  analyzeFinancial,
  analyzeJobOffer,
  analyzeMessage,
  analyzeUrl,
} = require("../threatEngine");

const router = express.Router();

function persistScan(user, rawInput, result) {
  const now = utcNowIso();
  const userId = user ? user.id : null;
  const insertRes = runQuery(
    `INSERT INTO scans (
       user_id, scan_type, target_summary, raw_input, risk_score, severity, verdict, summary,
       indicators_json, technical_json, external_intel_json, recommendations_json, ai_brief, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      userId,
      result.scan_type,
      result.target_summary,
      String(rawInput || "").slice(0, 12000),
      result.risk_score,
      result.severity,
      result.verdict,
      result.summary,
      JSON.stringify(result.indicators),
      JSON.stringify(result.technical),
      JSON.stringify(result.external_intel),
      JSON.stringify(result.recommendations),
      result.ai_brief || "",
      now,
    ]
  );
  return { id: insertRes.lastInsertRowid, created_at: now, ...result };
}

function rowToScanDict(row) {
  return {
    id: row.id,
    user_id: row.user_id,
    scan_type: row.scan_type,
    target_summary: row.target_summary,
    risk_score: row.risk_score,
    severity: row.severity,
    verdict: row.verdict,
    summary: row.summary,
    indicators: JSON.parse(row.indicators_json),
    technical: JSON.parse(row.technical_json),
    external_intel: JSON.parse(row.external_intel_json),
    recommendations: JSON.parse(row.recommendations_json),
    ai_brief: row.ai_brief,
    created_at: row.created_at,
  };
}

function csvEscape(val) {
  const str = String(val ?? "");
  if (/[",\r\n]/.test(str)) return `"${str.replace(/"/g, '""')}"`;
  return str;
}

router.post("/scan/url", optionalAuth, async (req, res) => {
  const rawUrl = String(req.body?.url || "");
  if (rawUrl.trim().length < 3) {
    return res.status(400).json({ detail: "Please provide a valid URL or domain." });
  }
  const liveLookup = req.body?.live_lookup !== false;
  const apiKeys = getEffectiveApiKeys(req.user?.id || null);
  try {
    const result = await analyzeUrl(rawUrl, { liveLookup, apiKeys });
    return res.json(persistScan(req.user, rawUrl, result));
  } catch (err) {
    return res.status(400).json({ detail: err.message });
  }
});

router.post("/scan/message", optionalAuth, async (req, res) => {
  const text = String(req.body?.text || "");
  const channel = String(req.body?.channel || "sms_or_email").slice(0, 40);
  const liveLookup = req.body?.live_lookup !== false;
  const apiKeys = getEffectiveApiKeys(req.user?.id || null);
  try {
    const result = await analyzeMessage(text, { channel, liveLookup, apiKeys });
    return res.json(persistScan(req.user, text, result));
  } catch (err) {
    return res.status(400).json({ detail: err.message });
  }
});

router.post("/scan/job", optionalAuth, async (req, res) => {
  const offerText = String(req.body?.offer_text || "");
  const recruiterEmail = String(req.body?.recruiter_email || "");
  const companyWebsite = String(req.body?.company_website || "");
  const statedPay = String(req.body?.stated_pay || "");
  const liveLookup = req.body?.live_lookup !== false;
  const apiKeys = getEffectiveApiKeys(req.user?.id || null);
  try {
    const result = await analyzeJobOffer(offerText, {
      recruiterEmail,
      companyWebsite,
      statedPay,
      liveLookup,
      apiKeys,
    });
    return res.json(persistScan(req.user, offerText, result));
  } catch (err) {
    return res.status(400).json({ detail: err.message });
  }
});

router.post("/scan/financial", optionalAuth, async (req, res) => {
  const description = String(req.body?.description || "");
  const paymentMethod = String(req.body?.payment_method || "");
  const promisedReturn = String(req.body?.promised_return || "");
  const counterpartyUrlOrWallet = String(req.body?.counterparty_url_or_wallet || "");
  const liveLookup = req.body?.live_lookup !== false;
  const apiKeys = getEffectiveApiKeys(req.user?.id || null);
  try {
    const result = await analyzeFinancial(description, {
      paymentMethod,
      promisedReturn,
      counterpartyUrlOrWallet,
      liveLookup,
      apiKeys,
    });
    return res.json(persistScan(req.user, description, result));
  } catch (err) {
    return res.status(400).json({ detail: err.message });
  }
});

router.post("/scan/email", optionalAuth, async (req, res) => {
  const rawHeaders = String(req.body?.raw_headers || "");
  const apiKeys = getEffectiveApiKeys(req.user?.id || null);
  try {
    const result = await analyzeEmailHeaders(rawHeaders, { apiKeys });
    return res.json(persistScan(req.user, rawHeaders, result));
  } catch (err) {
    return res.status(400).json({ detail: err.message });
  }
});

router.get("/scans", optionalAuth, (req, res) => {
  const scanType = req.query.scan_type ? String(req.query.scan_type) : null;
  const severity = req.query.severity ? String(req.query.severity) : null;
  const limit = Math.min(100, Math.max(1, Number.parseInt(String(req.query.limit || "30"), 10) || 30));

  const clauses = [];
  const params = [];
  if (req.user) {
    clauses.push("(user_id = ? OR user_id IS NULL)");
    params.push(req.user.id);
  }
  if (scanType) {
    clauses.push("scan_type = ?");
    params.push(scanType);
  }
  if (severity) {
    clauses.push("severity = ?");
    params.push(severity);
  }

  const whereSql = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  const rows = queryAll(`SELECT * FROM scans ${whereSql} ORDER BY id DESC LIMIT ?`, [...params, limit]);
  return res.json({ scans: rows.map(rowToScanDict) });
});

router.get("/scans/:scanId", (req, res) => {
  const scanId = Number.parseInt(req.params.scanId, 10);
  const row = Number.isNaN(scanId) ? null : queryOne("SELECT * FROM scans WHERE id = ?", [scanId]);
  if (!row) return res.status(404).json({ detail: "Scan record not found." });
  return res.json(rowToScanDict(row));
});

router.get("/scans/:scanId/export", (req, res) => {
  const scanId = Number.parseInt(req.params.scanId, 10);
  const row = Number.isNaN(scanId) ? null : queryOne("SELECT * FROM scans WHERE id = ?", [scanId]);
  if (!row) return res.status(404).json({ detail: "Scan record not found." });
  const data = rowToScanDict(row);
  const format = String(req.query.format || "json").toLowerCase();

  if (format === "csv") {
    const lines = [
      ["scan_id", "type", "target", "risk_score", "severity", "verdict", "indicator_code", "indicator_label", "weight", "detail"].join(","),
    ];
    if (data.indicators.length) {
      for (const ind of data.indicators) {
        lines.push(
          [data.id, data.scan_type, data.target_summary, data.risk_score, data.severity, data.verdict, ind.code, ind.label, ind.weight, ind.detail]
            .map(csvEscape)
            .join(",")
        );
      }
    } else {
      lines.push(
        [data.id, data.scan_type, data.target_summary, data.risk_score, data.severity, data.verdict, "NONE", "No anomalies", 0, data.summary]
          .map(csvEscape)
          .join(",")
      );
    }
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="cybershield-scan-${scanId}.csv"`);
    return res.send(lines.join("\n"));
  }

  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="cybershield-scan-${scanId}.json"`);
  return res.send(JSON.stringify(data, null, 2));
});

router.delete("/scans/:scanId", requireAuth, (req, res) => {
  const scanId = Number.parseInt(req.params.scanId, 10);
  const row = Number.isNaN(scanId) ? null : queryOne("SELECT id, user_id FROM scans WHERE id = ?", [scanId]);
  if (!row) return res.status(404).json({ detail: "Scan record not found." });
  if (row.user_id !== null && row.user_id !== req.user.id && req.user.role !== "admin") {
    return res.status(403).json({ detail: "Not authorized to delete this scan." });
  }
  runQuery("DELETE FROM scans WHERE id = ?", [scanId]);
  return res.json({ status: "deleted" });
});

module.exports = router;

