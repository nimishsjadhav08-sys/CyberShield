/* CyberShield Dashboard, Threat Intel, Watchlist & Community Reports */

window.CyberShield = window.CyberShield || {};

(() => {
  const { api, scanners } = window.CyberShield;
  const { escapeHtml, formatDate } = api;

  async function refreshStats() {
    try {
      const stats = await api.request("/api/stats");
      document.getElementById("stat-total-scans").textContent = stats.total_scans;
      document.getElementById("stat-avg-score").textContent = `Avg Risk Score: ${stats.avg_risk_score}/100`;
      document.getElementById("stat-high-threats").textContent = stats.high_risk_scans;
      document.getElementById("stat-total-iocs").textContent = stats.total_iocs;
      document.getElementById("stat-total-reports").textContent = stats.total_reports;
      document.getElementById("stat-verified-reports").textContent = `Verified: ${stats.verified_reports}`;
      document.getElementById("telemetry-status").textContent = `SCANS: ${stats.total_scans} | IOCS: ${stats.total_iocs} | FLAGGED: ${stats.high_risk_scans}`;

      // Integration status pills
      const badgeHost = document.getElementById("integration-badges");
      const intMap = stats.active_integrations || {};
      const labels = [
        ["dns_tls_rdap", "DNS/TLS/RDAP"],
        ["urlhaus_openphish", "URLhaus+OpenPhish"],
        ["virustotal", "VirusTotal"],
        ["urlscan", "URLScan"],
        ["abuseipdb", "AbuseIPDB"],
        ["ai_analyst", "AI Brief"],
      ];
      badgeHost.innerHTML = labels
        .map(([k, text]) => `<span class="int-pill ${intMap[k] ? "active" : ""}">${escapeHtml(text)}: ${intMap[k] ? "ON" : "OPT"}</span>`)
        .join("");

      const modList = document.getElementById("module-status-list");
      modList.innerHTML = labels
        .map(
          ([k, text]) => `
        <div class="module-row">
          <span>${escapeHtml(text)}</span>
          <span class="badge ${intMap[k] ? "sev-safe" : "sev-low"}">${intMap[k] ? "ACTIVE" : "KEY OPTIONAL"}</span>
        </div>`
        )
        .join("");

      // Severity bars
      const sevOrder = ["critical", "high", "medium", "low", "safe"];
      const sevCounts = stats.severity_breakdown || {};
      const maxVal = Math.max(1, ...sevOrder.map((s) => sevCounts[s] || 0));
      document.getElementById("severity-bars").innerHTML = sevOrder
        .map((s) => {
          const cnt = sevCounts[s] || 0;
          const pct = Math.round((cnt / maxVal) * 100);
          return `
          <div class="sev-bar-row">
            <span>${s.toUpperCase()}</span>
            <div class="sev-track"><div class="sev-fill ${s}" style="width:${pct}%"></div></div>
            <span style="text-align:right">${cnt}</span>
          </div>`;
        })
        .join("");
    } catch (err) {
      api.showToast(`Telemetry sync error: ${err.message}`, "error");
    }
  }

  async function refreshRecentScans() {
    const scanType = document.getElementById("history-type-filter").value;
    const severity = document.getElementById("history-sev-filter").value;
    const params = new URLSearchParams({ limit: "25" });
    if (scanType) params.set("scan_type", scanType);
    if (severity) params.set("severity", severity);

    try {
      const data = await api.request(`/api/scans?${params.toString()}`);
      const tbody = document.getElementById("recent-scans-body");
      if (!data.scans || !data.scans.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No matching scan records found.</td></tr>`;
        return;
      }
      tbody.innerHTML = data.scans
        .map(
          (s) => `
        <tr data-scan-id="${escapeHtml(s.id)}">
          <td class="mono-cell">#${escapeHtml(s.id)}</td>
          <td><span class="badge sev-low">${escapeHtml(s.scan_type)}</span></td>
          <td class="mono-cell">${escapeHtml((s.target_summary || "").slice(0, 56))}</td>
          <td class="mono-cell"><strong>${escapeHtml(s.risk_score)}</strong>/100</td>
          <td><span class="badge sev-${escapeHtml(s.severity)}">${escapeHtml(s.severity)}</span></td>
          <td class="mono-cell muted">${escapeHtml(formatDate(s.created_at))}</td>
        </tr>`
        )
        .join("");

      tbody.querySelectorAll("tr[data-scan-id]").forEach((row) => {
        row.addEventListener("click", () => openScanModal(row.dataset.scanId));
      });
    } catch (err) {
      api.showToast(`Could not load scan logs: ${err.message}`, "error");
    }
  }

  async function openScanModal(scanId) {
    const dialog = document.getElementById("scan-detail-dialog");
    const bodyEl = document.getElementById("modal-scan-body");
    const titleEl = document.getElementById("modal-scan-title");
    try {
      const scan = await api.request(`/api/scans/${encodeURIComponent(scanId)}`);
      titleEl.textContent = `Investigation #${scan.id} — ${scan.scan_type.toUpperCase()}`;
      bodyEl.innerHTML = scanners.buildScanMarkup(scan, true);

      // Attach delete button if signed in
      if (api.getToken()) {
        const actionsRow = bodyEl.querySelector(".result-actions");
        if (actionsRow) {
          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "btn btn-ghost btn-sm";
          delBtn.textContent = "Delete Record";
          delBtn.addEventListener("click", async () => {
            try {
              await api.request(`/api/scans/${encodeURIComponent(scan.id)}`, { method: "DELETE" });
              dialog.close();
              api.showToast(`Deleted scan #${scan.id}`, "success");
              refreshOverview();
            } catch (err) {
              api.showToast(err.message, "error");
            }
          });
          actionsRow.appendChild(delBtn);
        }
      }

      const repBtn = bodyEl.querySelector("[data-prefill-report]");
      if (repBtn) {
        repBtn.addEventListener("click", () => {
          document.getElementById("rep-indicator").value = scan.target_summary || "";
          document.getElementById("rep-title").value = `Reported ${scan.scan_type} threat: ${scan.verdict}`;
          document.getElementById("rep-desc").value = scan.summary || "";
          dialog.close();
          window.CyberShield.switchView("community");
        });
      }

      dialog.showModal();
    } catch (err) {
      api.showToast(err.message, "error");
    }
  }

  async function refreshIntelFeed() {
    const q = document.getElementById("intel-search-input").value.trim();
    const cat = document.getElementById("intel-cat-filter").value;
    const params = new URLSearchParams({ limit: "60" });
    if (q) params.set("q", q);
    if (cat) params.set("category", cat);

    try {
      const data = await api.request(`/api/intel/feed?${params.toString()}`);
      document.getElementById("intel-count-label").textContent = `Showing ${data.indicators.length} of ${data.total_indicators} active threat indicators`;
      const tbody = document.getElementById("intel-feed-body");
      if (!data.indicators.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No indicators match filter.</td></tr>`;
        return;
      }
      tbody.innerHTML = data.indicators
        .map(
          (i) => `
        <tr>
          <td class="mono-cell">${escapeHtml(i.indicator)}</td>
          <td><span class="badge sev-low">${escapeHtml(i.indicator_type)}</span></td>
          <td class="mono-cell">${escapeHtml(i.category)}</td>
          <td><span class="badge sev-${escapeHtml(i.severity)}">${escapeHtml(i.severity)}</span></td>
          <td class="mono-cell">${escapeHtml(i.confidence)}%</td>
          <td class="mono-cell muted">${escapeHtml(i.source)}</td>
          <td>${escapeHtml(i.description)}</td>
        </tr>`
        )
        .join("");
    } catch (err) {
      api.showToast(`Failed to load threat feed: ${err.message}`, "error");
    }
  }

  async function refreshReports() {
    const cat = document.getElementById("report-cat-filter").value;
    const params = new URLSearchParams();
    if (cat) params.set("category", cat);

    try {
      const data = await api.request(`/api/reports?${params.toString()}`);
      const grid = document.getElementById("community-reports-grid");
      if (!data.reports.length) {
        grid.innerHTML = `<p class="muted">No reports found in this category.</p>`;
        return;
      }
      grid.innerHTML = data.reports
        .map(
          (r) => `
        <article class="report-card">
          <div class="report-top">
            <span class="badge sev-${escapeHtml(r.severity)}">${escapeHtml(r.category)} // ${escapeHtml(r.severity)}</span>
            <span class="mono-tag muted">${escapeHtml(r.status.replace("_", " "))}</span>
          </div>
          <h3 class="report-title">${escapeHtml(r.title)}</h3>
          <div class="mono-cell accent">${escapeHtml(r.target_indicator)}</div>
          <p class="muted" style="font-size:0.84rem; margin:0;">${escapeHtml(r.description)}</p>
          ${r.evidence_snippet ? `<div class="kv-tile"><span class="kv-k">EVIDENCE</span><span class="kv-v">${escapeHtml(r.evidence_snippet)}</span></div>` : ""}
          <div class="report-footer">
            <span class="mono-tag muted">by ${escapeHtml(r.reporter_name)} • ${escapeHtml(formatDate(r.created_at))}</span>
            <button type="button" class="btn ${r.user_voted ? "btn-primary" : "btn-ghost"} btn-xs" data-vote-id="${escapeHtml(r.id)}">
              ▲ Confirm (${escapeHtml(r.upvotes)})
            </button>
          </div>
        </article>`
        )
        .join("");

      grid.querySelectorAll("[data-vote-id]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!api.getToken()) {
            api.showToast("Sign in or click Demo Analyst to confirm threat reports.", "error");
            return;
          }
          try {
            await api.request(`/api/reports/${encodeURIComponent(btn.dataset.voteId)}/vote`, { method: "POST" });
            refreshReports();
          } catch (err) {
            api.showToast(err.message, "error");
          }
        });
      });
    } catch (err) {
      api.showToast(`Failed to load community reports: ${err.message}`, "error");
    }
  }

  async function refreshWatchlist() {
    const gate = document.getElementById("watchlist-auth-gate");
    const content = document.getElementById("watchlist-content");
    const listEl = document.getElementById("watchlist-list");
    if (!api.getToken()) {
      gate.classList.remove("hidden");
      content.classList.add("hidden");
      return;
    }
    gate.classList.add("hidden");
    content.classList.remove("hidden");

    try {
      const data = await api.request("/api/watchlist");
      if (!data.items.length) {
        listEl.innerHTML = `<p class="muted" style="font-size:0.86rem;">No monitored targets yet. Add a domain or URL above.</p>`;
        return;
      }
      listEl.innerHTML = data.items
        .map(
          (item) => `
        <div class="watch-item">
          <div>
            <strong>${escapeHtml(item.label)}</strong>
            <div class="mono-cell muted">${escapeHtml(item.target)}</div>
            <div class="mono-tag muted">Checks: ${escapeHtml(item.check_count)} | Last: ${escapeHtml(formatDate(item.last_checked_at))}</div>
          </div>
          <div class="watch-actions">
            <span class="badge sev-${escapeHtml(item.last_severity)}">${escapeHtml(item.last_score)}/100</span>
            <button type="button" class="btn btn-outline btn-xs" data-rescan-id="${escapeHtml(item.id)}">Re-scan</button>
            <button type="button" class="btn btn-ghost btn-xs" data-del-watch="${escapeHtml(item.id)}">Remove</button>
          </div>
        </div>`
        )
        .join("");

      listEl.querySelectorAll("[data-rescan-id]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await api.withButtonBusy(btn, "Scanning...", async () => {
            try {
              const res = await api.request(`/api/watchlist/${encodeURIComponent(btn.dataset.rescanId)}/rescan`, { method: "POST" });
              api.showToast(`Re-scanned ${res.item.label}: ${res.item.last_score}/100 (delta ${res.delta >= 0 ? "+" : ""}${res.delta})`, "success");
              refreshWatchlist();
              refreshOverview();
            } catch (err) {
              api.showToast(err.message, "error");
            }
          });
        });
      });

      listEl.querySelectorAll("[data-del-watch]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            await api.request(`/api/watchlist/${encodeURIComponent(btn.dataset.delWatch)}`, { method: "DELETE" });
            api.showToast("Removed from watchlist", "success");
            refreshWatchlist();
            refreshStats();
          } catch (err) {
            api.showToast(err.message, "error");
          }
        });
      });
    } catch (err) {
      listEl.innerHTML = `<p class="muted">${escapeHtml(err.message)}</p>`;
    }
  }

  function refreshOverview() {
    refreshStats();
    refreshRecentScans();
  }

  function init() {
    document.getElementById("refresh-stats-btn").addEventListener("click", refreshOverview);
    document.getElementById("history-type-filter").addEventListener("change", refreshRecentScans);
    document.getElementById("history-sev-filter").addEventListener("change", refreshRecentScans);
    document.getElementById("intel-search-input").addEventListener("input", refreshIntelFeed);
    document.getElementById("intel-cat-filter").addEventListener("change", refreshIntelFeed);
    document.getElementById("report-cat-filter").addEventListener("change", refreshReports);

    // Sync public feeds button
    document.getElementById("sync-feeds-btn").addEventListener("click", async (e) => {
      await api.withButtonBusy(e.target, "Syncing Feeds...", async () => {
        try {
          const res = await api.request("/api/intel/sync", { method: "POST" });
          const src = res.sources_checked.length ? res.sources_checked.join(", ") : "none reachable";
          api.showToast(`Feed sync (${src}): processed ${res.indicators_processed} indicator(s)`, res.errors.length ? "info" : "success");
          refreshIntelFeed();
          refreshStats();
        } catch (err) {
          api.showToast(err.message, "error");
        }
      });
    });

    // IOC Lookup Form
    document.getElementById("ioc-lookup-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const ioc = document.getElementById("ioc-lookup-input").value.trim();
      const resBox = document.getElementById("ioc-lookup-result");
      const btn = e.target.querySelector('button[type="submit"]');
      await api.withButtonBusy(btn, "Querying...", async () => {
        try {
          const data = await api.request(`/api/intel/lookup?ioc=${encodeURIComponent(ioc)}`);
          resBox.classList.remove("hidden");
          const matchHtml = data.matched
            ? data.matches.map((m) => `<div><span class="badge sev-${escapeHtml(m.severity)}">${escapeHtml(m.category)}</span> ${escapeHtml(m.description)} (source: ${escapeHtml(m.source)})</div>`).join("")
            : `<div class="muted">No exact hit in local threat feed.</div>`;
          const dnsStr = data.dns ? `DNS IPv4: ${(data.dns.ipv4 || []).join(", ") || "unresolved"}` : "";
          const rdapStr = data.rdap && data.rdap.domain_age_days !== null && data.rdap.domain_age_days !== undefined
            ? ` | Domain Age: ${data.rdap.domain_age_days} day(s) (${data.rdap.registrar || "unknown"})`
            : "";
          resBox.innerHTML = `
            <div><strong>IOC:</strong> ${escapeHtml(data.ioc)} <span class="badge sev-low">${escapeHtml(data.ioc_type)}</span></div>
            <div style="margin:0.45rem 0;">${matchHtml}</div>
            <div class="muted">${escapeHtml(dnsStr)}${escapeHtml(rdapStr)}</div>
          `;
        } catch (err) {
          resBox.classList.remove("hidden");
          resBox.innerHTML = `<span style="color:#ff6b6b;">${escapeHtml(err.message)}</span>`;
        }
      });
    });

    // Add to Watchlist
    document.getElementById("watchlist-add-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const target = document.getElementById("watchlist-target-input").value.trim();
      const label = document.getElementById("watchlist-label-input").value.trim();
      const btn = e.target.querySelector('button[type="submit"]');
      await api.withButtonBusy(btn, "Adding...", async () => {
        try {
          const res = await api.request("/api/watchlist", {
            method: "POST",
            body: JSON.stringify({ target, label }),
          });
          document.getElementById("watchlist-target-input").value = "";
          document.getElementById("watchlist-label-input").value = "";
          api.showToast(`Monitoring ${res.item.label} (${res.item.last_score}/100)`, "success");
          refreshWatchlist();
          refreshStats();
        } catch (err) {
          api.showToast(err.message, "error");
        }
      });
    });

    // Community Report Submit
    document.getElementById("community-report-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = e.target.querySelector('button[type="submit"]');
      const payload = {
        category: document.getElementById("rep-cat").value,
        severity: document.getElementById("rep-sev").value,
        title: document.getElementById("rep-title").value.trim(),
        target_indicator: document.getElementById("rep-indicator").value.trim(),
        description: document.getElementById("rep-desc").value.trim(),
        evidence_snippet: document.getElementById("rep-snippet").value.trim(),
      };
      await api.withButtonBusy(btn, "Submitting...", async () => {
        try {
          await api.request("/api/reports", { method: "POST", body: JSON.stringify(payload) });
          e.target.reset();
          api.showToast("Threat report submitted and correlated into IOC feed.", "success");
          refreshReports();
          refreshIntelFeed();
          refreshStats();
        } catch (err) {
          api.showToast(err.message, "error");
        }
      });
    });

    // Scan detail modal close & backdrop dismiss
    const scanDialog = document.getElementById("scan-detail-dialog");
    document.getElementById("close-scan-dialog").addEventListener("click", () => scanDialog.close());
    scanDialog.addEventListener("click", (e) => {
      if (e.target === scanDialog) scanDialog.close();
    });

    refreshOverview();
    refreshIntelFeed();
    refreshReports();
    refreshWatchlist();
  }

  window.CyberShield.dashboard = {
    init,
    refreshOverview,
    refreshIntelFeed,
    refreshReports,
    refreshWatchlist,
    refreshStats,
  };
})();

