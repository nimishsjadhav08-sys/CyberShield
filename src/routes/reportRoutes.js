"use strict";

const express = require("express");
const { optionalAuth, requireAuth } = require("../auth");
const { queryAll, queryOne, runQuery, utcNowIso } = require("../database");
const { getEffectiveApiKeys } = require("../intelIntegrations");
const { analyzeUrl, defangText } = require("../threatEngine");

const router = express.Router();

const VALID_CATEGORIES = new Set(["phishing", "smishing", "fake_job", "financial_fraud", "malware", "impersonation"]);
const VALID_SEVERITIES = new Set(["low", "medium", "high", "critical"]);
const VALID_STATUSES = new Set(["pending_review", "verified", "mitigated"]);

router.get("/reports", optionalAuth, (req, res) => {
  const category = req.query.category ? String(req.query.category) : null;
  const statusFilter = req.query.status ? String(req.query.status) : null;
  const clauses = [];
  const params = [];
  if (category) {
    clauses.push("category = ?");
    params.push(category);
  }
  if (statusFilter) {
    clauses.push("status = ?");
    params.push(statusFilter);
  }

  const whereSql = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
  const rows = queryAll(
    `SELECT * FROM community_reports ${whereSql} ORDER BY upvotes DESC, id DESC LIMIT 60`,
    params
  );

  const votedIds = new Set();
  if (req.user) {
    const vrows = queryAll("SELECT report_id FROM report_votes WHERE user_id = ?", [req.user.id]);
    for (const vr of vrows) votedIds.add(vr.report_id);
  }

  return res.json({
    reports: rows.map((r) => ({ ...r, user_voted: votedIds.has(r.id) })),
  });
});

router.post("/reports", optionalAuth, (req, res) => {
  const category = String(req.body?.category || "").trim().toLowerCase();
  const title = String(req.body?.title || "").trim();
  const targetRaw = String(req.body?.target_indicator || "").trim();
  const description = String(req.body?.description || "").trim();
  const evidenceSnippet = String(req.body?.evidence_snippet || "").trim().slice(0, 1000);
  let severity = String(req.body?.severity || "high").trim().toLowerCase();

  if (!VALID_CATEGORIES.has(category)) {
    return res.status(400).json({ detail: `Category must be one of: ${[...VALID_CATEGORIES].sort().join(", ")}` });
  }
  if (title.length < 5 || targetRaw.length < 3 || description.length < 10) {
    return res.status(400).json({ detail: "Please provide a descriptive title, target indicator, and incident description." });
  }
  if (!VALID_SEVERITIES.has(severity)) severity = "high";

  const now = utcNowIso();
  const reporterName = req.user ? req.user.username : "anonymous_citizen";
  const userId = req.user ? req.user.id : null;
  const defangedTarget =
    targetRaw.toLowerCase().includes("http") || targetRaw.includes(".") ? defangText(targetRaw) : targetRaw;

  const insertRes = runQuery(
    `INSERT INTO community_reports
     (user_id, reporter_name, category, title, target_indicator, description, evidence_snippet, severity, status, upvotes, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending_review', 1, ?)`,
    [userId, reporterName, category, title, defangedTarget, description, evidenceSnippet, severity, now]
  );

  const indRaw = targetRaw.slice(0, 240);
  const indType = indRaw.toLowerCase().includes("http")
    ? "url"
    : indRaw.startsWith("0x") || indRaw.startsWith("bc1")
      ? "wallet"
      : "domain";
  runQuery(
    `INSERT INTO threat_indicators
     (indicator, indicator_type, category, severity, confidence, source, description, first_seen, last_seen, hits)
     VALUES (?, ?, ?, ?, 75, 'community', ?, ?, ?, 1)
     ON CONFLICT(indicator) DO UPDATE SET last_seen = excluded.last_seen, hits = hits + 1`,
    [indRaw, indType, category, severity, title, now, now]
  );

  const created = queryOne("SELECT * FROM community_reports WHERE id = ?", [insertRes.lastInsertRowid]);
  return res.status(201).json({ report: { ...created, user_voted: false } });
});

router.post("/reports/:reportId/vote", requireAuth, (req, res) => {
  const reportId = Number.parseInt(req.params.reportId, 10);
  const report = Number.isNaN(reportId) ? null : queryOne("SELECT id, upvotes FROM community_reports WHERE id = ?", [reportId]);
  if (!report) return res.status(404).json({ detail: "Report not found." });

  const existing = queryOne("SELECT 1 AS ok FROM report_votes WHERE report_id = ? AND user_id = ?", [reportId, req.user.id]);
  let voted;
  if (existing) {
    runQuery("DELETE FROM report_votes WHERE report_id = ? AND user_id = ?", [reportId, req.user.id]);
    runQuery("UPDATE community_reports SET upvotes = MAX(0, upvotes - 1) WHERE id = ?", [reportId]);
    voted = false;
  } else {
    runQuery("INSERT INTO report_votes (report_id, user_id, created_at) VALUES (?, ?, ?)", [reportId, req.user.id, utcNowIso()]);
    runQuery("UPDATE community_reports SET upvotes = upvotes + 1 WHERE id = ?", [reportId]);
    voted = true;
  }
  const updated = queryOne("SELECT upvotes FROM community_reports WHERE id = ?", [reportId]);
  return res.json({ report_id: reportId, upvotes: updated.upvotes, user_voted: voted });
});

router.patch("/reports/:reportId/status", requireAuth, (req, res) => {
  if (!["analyst", "admin"].includes(req.user.role)) {
    return res.status(403).json({ detail: "Analyst clearance required to verify report status." });
  }
  const nextStatus = String(req.body?.status || "");
  if (!VALID_STATUSES.has(nextStatus)) {
    return res.status(400).json({ detail: "Status must be pending_review, verified, or mitigated." });
  }
  const reportId = Number.parseInt(req.params.reportId, 10);
  const upd = runQuery("UPDATE community_reports SET status = ? WHERE id = ?", [nextStatus, reportId]);
  if (upd.changes === 0) return res.status(404).json({ detail: "Report not found." });
  const row = queryOne("SELECT * FROM community_reports WHERE id = ?", [reportId]);
  return res.json({ report: row });
});

router.get("/watchlist", requireAuth, (req, res) => {
  const items = queryAll(
    "SELECT * FROM watchlist WHERE user_id = ? ORDER BY last_score DESC, id DESC",
    [req.user.id]
  );
  return res.json({ items });
});

router.post("/watchlist", requireAuth, async (req, res) => {
  const target = String(req.body?.target || "").trim();
  const labelInput = String(req.body?.label || "").trim();
  if (target.length < 3) return res.status(400).json({ detail: "Provide a valid domain or URL to monitor." });

  const apiKeys = getEffectiveApiKeys(req.user.id);
  let scanRes;
  try {
    scanRes = await analyzeUrl(target, { liveLookup: true, apiKeys });
  } catch (err) {
    return res.status(400).json({ detail: err.message });
  }

  const normalizedTarget = scanRes.technical.normalized_url;
  const existing = queryOne("SELECT id FROM watchlist WHERE user_id = ? AND target = ?", [req.user.id, normalizedTarget]);
  if (existing) return res.status(409).json({ detail: "Target is already in your watchlist." });

  const now = utcNowIso();
  const label = labelInput || scanRes.technical.host;
  const ins = runQuery(
    `INSERT INTO watchlist
     (user_id, target, target_type, label, last_score, last_severity, last_checked_at, check_count, created_at)
     VALUES (?, ?, 'url', ?, ?, ?, ?, 1, ?)`,
    [req.user.id, normalizedTarget, label, scanRes.risk_score, scanRes.severity, now, now]
  );
  const item = queryOne("SELECT * FROM watchlist WHERE id = ?", [ins.lastInsertRowid]);
  return res.status(201).json({ item, scan: scanRes });
});

router.post("/watchlist/:itemId/rescan", requireAuth, async (req, res) => {
  const itemId = Number.parseInt(req.params.itemId, 10);
  const row = Number.isNaN(itemId)
    ? null
    : queryOne("SELECT * FROM watchlist WHERE id = ? AND user_id = ?", [itemId, req.user.id]);
  if (!row) return res.status(404).json({ detail: "Watchlist item not found." });

  const apiKeys = getEffectiveApiKeys(req.user.id);
  const scanRes = await analyzeUrl(row.target, { liveLookup: true, apiKeys });
  const now = utcNowIso();
  const prevScore = row.last_score;

  runQuery(
    `UPDATE watchlist SET last_score = ?, last_severity = ?, last_checked_at = ?, check_count = check_count + 1 WHERE id = ?`,
    [scanRes.risk_score, scanRes.severity, now, itemId]
  );
  const updated = queryOne("SELECT * FROM watchlist WHERE id = ?", [itemId]);
  return res.json({
    item: updated,
    previous_score: prevScore,
    delta: scanRes.risk_score - prevScore,
    scan: scanRes,
  });
});

router.delete("/watchlist/:itemId", requireAuth, (req, res) => {
  const itemId = Number.parseInt(req.params.itemId, 10);
  const del = runQuery("DELETE FROM watchlist WHERE id = ? AND user_id = ?", [itemId, req.user.id]);
  if (del.changes === 0) return res.status(404).json({ detail: "Watchlist item not found." });
  return res.json({ status: "removed" });
});

module.exports = router;

