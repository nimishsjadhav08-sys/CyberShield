/* CyberShield Multi-Vector Threat Scanners & Result Renderer */

window.CyberShield = window.CyberShield || {};

(() => {
  const { api } = window.CyberShield;
  const { escapeHtml } = api;

  const SAMPLES = {
    "url-phish": () => {
      document.getElementById("url-input").value = "https://paypa1-security-verify.xyz/login?redirect=http://evil.tk";
    },
    "url-safe": () => {
      document.getElementById("url-input").value = "https://github.com";
    },
    "msg-smish": () => {
      document.getElementById("msg-channel").value = "sms";
      document.getElementById("msg-text").value =
        "USPS Alert: Your parcel #US99412 is suspended at our warehouse due to an incomplete address. Verify your identity and pay $1.35 redelivery fee within 12 hours at hxxps://usps-redelivery-fee-track[.]click/confirm or it will be returned.";
    },
    "job-scam": () => {
      document.getElementById("job-email").value = "talent.onboarding99@gmail.com";
      document.getElementById("job-pay").value = "$55/hr remote";
      document.getElementById("job-site").value = "https://talent-onboarding-remotecorp.icu";
      document.getElementById("job-text").value =
        "Congratulations! You have been selected for Remote Data Entry at $55/hr, no experience needed. Complete a text-only interview on Telegram @HR_FastTrack. We will send you a check for mobile deposit to purchase your MacBook from our certified vendor.";
    },
    "fin-scam": () => {
      document.getElementById("fin-method").value = "Crypto / USDT";
      document.getElementById("fin-roi").value = "18% weekly guaranteed";
      document.getElementById("fin-target").value = "https://quant-arb-vip-payout.cfd";
      document.getElementById("fin-desc").value =
        "VIP arbitrage group promises guaranteed 18% weekly risk-free returns. After depositing 500 USDT, support froze my account and demanded an upfront 15% AML tax fee to unlock withdrawals. Wallet: 0x742d35Cc6634C0532925a3b844Bc454e4438f44e";
    },
    "email-spoof": () => {
      document.getElementById("email-headers").value =
        "From: PayPal Security <service@paypal.com>\n" +
        "Reply-To: support-verify@paypa1-security-verify.xyz\n" +
        "Return-Path: <bounce@mailer-relay.xyz>\n" +
        "Subject: Urgent: Account Limited - Verify Within 24 Hours\n" +
        "Authentication-Results: mx.google.com; spf=fail (sender IP unauthorized) dkim=fail dmarc=fail\n" +
        "Received: from unknown (185.220.101.47) by mx.example.net; Tue, 15 Dec 2026 10:12:00 +0000";
    },
  };

  function buildScanMarkup(scan, includeActions = true) {
    const sev = escapeHtml(scan.severity || "low");
    const indicatorsHtml = (scan.indicators && scan.indicators.length)
      ? scan.indicators
          .map(
            (ind) => `
          <div class="indicator-item">
            <div class="indicator-head">
              <span>${escapeHtml(ind.label)}</span>
              <span class="badge sev-${escapeHtml(ind.severity)}">${escapeHtml(ind.severity)} (+${escapeHtml(ind.weight)})</span>
            </div>
            <p class="indicator-detail">${escapeHtml(ind.detail)}</p>
          </div>`
          )
          .join("")
      : `<div class="indicator-item"><p class="indicator-detail">No anomalous threat signals triggered.</p></div>`;

    const ext = scan.external_intel || {};
    const dns = ext.dns || {};
    const tls = ext.tls || {};
    const rdap = ext.rdap || {};
    const vt = ext.virustotal || {};

    const telemetryTiles = [];
    if (scan.technical && scan.technical.registrable_domain) {
      telemetryTiles.push(["REGISTRABLE DOMAIN", scan.technical.registrable_domain]);
    }
    if (scan.technical && scan.technical.entropy !== undefined) {
      telemetryTiles.push(["URL ENTROPY", `${scan.technical.entropy} bits/char`]);
    }
    if (dns.checked) {
      telemetryTiles.push([
        "LIVE DNS IPv4",
        dns.ipv4 && dns.ipv4.length ? dns.ipv4.join(", ") : dns.error || "Unresolved",
      ]);
    }
    if (tls.checked) {
      telemetryTiles.push([
        "TLS CERTIFICATE",
        tls.valid
          ? `${tls.issuer || "Trusted"} (${tls.days_remaining ?? "?"}d left)`
          : tls.error || "Unverified",
      ]);
    }
    if (rdap.checked) {
      telemetryTiles.push([
        "DOMAIN AGE (RDAP)",
        rdap.domain_age_days !== null && rdap.domain_age_days !== undefined
          ? `${rdap.domain_age_days} day(s) — ${rdap.registrar || "Unknown Registrar"}`
          : rdap.error || "Unavailable",
      ]);
    }
    if (vt.enabled) {
      telemetryTiles.push([
        "VIRUSTOTAL v3",
        vt.error ? vt.error : `${vt.malicious || 0} malicious / ${vt.suspicious || 0} suspicious`,
      ]);
    }

    const kvHtml = telemetryTiles.length
      ? `
        <h4 class="field-label">INFRASTRUCTURE &amp; EXTERNAL INTEL</h4>
        <div class="intel-kv-grid">
          ${telemetryTiles
            .map(
              ([k, v]) => `
            <div class="kv-tile">
              <span class="kv-k">${escapeHtml(k)}</span>
              <span class="kv-v">${escapeHtml(v)}</span>
            </div>`
            )
            .join("")}
        </div>`
      : "";

    const recsHtml = (scan.recommendations || [])
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join("");

    const actionsHtml = includeActions && scan.id
      ? `
        <div class="result-actions">
          <a class="btn btn-outline btn-sm" href="/api/scans/${encodeURIComponent(scan.id)}/export?format=json" target="_blank" rel="noopener">Export JSON</a>
          <a class="btn btn-outline btn-sm" href="/api/scans/${encodeURIComponent(scan.id)}/export?format=csv" target="_blank" rel="noopener">Export CSV</a>
          <button type="button" class="btn btn-ghost btn-sm" data-prefill-report="${escapeHtml(scan.target_summary)}">Report Threat to Community</button>
        </div>`
      : "";

    return `
      <div class="result-top-bar">
        <div class="score-dial">
          <div class="score-box ${sev}">
            <span class="score-num">${escapeHtml(scan.risk_score)}</span>
            <span class="score-den">/ 100</span>
          </div>
          <div>
            <span class="badge sev-${sev}">${sev} risk</span>
            <h3 class="verdict-title">${escapeHtml(scan.verdict)}</h3>
            <div class="mono-tag muted">${escapeHtml(scan.target_summary)}</div>
          </div>
        </div>
      </div>

      ${scan.ai_brief ? `<div class="ai-brief-box">${escapeHtml(scan.ai_brief)}</div>` : ""}

      <p class="muted" style="font-size:0.88rem; margin:0.5rem 0 0;">${escapeHtml(scan.summary)}</p>

      <h4 class="field-label">DETECTED RISK SIGNALS (${(scan.indicators || []).length})</h4>
      <div class="indicator-list">${indicatorsHtml}</div>

      ${kvHtml}

      <h4 class="field-label">RECOMMENDED PROTECTION ACTIONS</h4>
      <ul class="rec-list">${recsHtml}</ul>

      ${actionsHtml}
    `;
  }

  function renderResult(scan) {
    const emptyEl = document.getElementById("scanner-empty-state");
    const contentEl = document.getElementById("scanner-result-content");
    if (!emptyEl || !contentEl) return;

    emptyEl.classList.add("hidden");
    contentEl.classList.remove("hidden");
    contentEl.innerHTML = buildScanMarkup(scan, true);

    const reportBtn = contentEl.querySelector("[data-prefill-report]");
    if (reportBtn) {
      reportBtn.addEventListener("click", () => {
        document.getElementById("rep-indicator").value = scan.target_summary || "";
        document.getElementById("rep-title").value = `Reported ${scan.scan_type} threat: ${scan.verdict}`;
        document.getElementById("rep-desc").value = scan.summary || "";
        window.CyberShield.switchView("community");
      });
    }
  }

  function switchScannerTab(scannerName) {
    document.querySelectorAll(".scanner-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.scanner === scannerName);
    });
    document.querySelectorAll(".scanner-form").forEach((form) => {
      form.classList.toggle("active", form.dataset.scannerPanel === scannerName);
    });
  }

  async function runScan(endpoint, payload, buttonEl) {
    try {
      const scan = await api.withButtonBusy(buttonEl, "Scanning...", () =>
        api.request(endpoint, { method: "POST", body: JSON.stringify(payload) })
      );
      renderResult(scan);
      api.showToast(`Scan #${scan.id} complete: ${scan.severity.toUpperCase()} (${scan.risk_score}/100)`, scan.risk_score >= 50 ? "error" : "success");
      if (window.CyberShield.dashboard) {
        window.CyberShield.dashboard.refreshOverview();
      }
      return scan;
    } catch (err) {
      api.showToast(err.message || "Scan failed", "error");
      return null;
    }
  }

  function init() {
    document.querySelectorAll(".scanner-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchScannerTab(btn.dataset.scanner));
    });

    document.querySelectorAll("[data-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const fn = SAMPLES[btn.dataset.sample];
        if (fn) fn();
      });
    });

    // Hero Quick Scan
    const heroForm = document.getElementById("hero-quick-scan-form");
    const heroInput = document.getElementById("hero-url-input");
    const heroSampleBtn = document.getElementById("hero-sample-btn");
    if (heroSampleBtn && heroInput) {
      heroSampleBtn.addEventListener("click", () => {
        heroInput.value = "hxxps://paypa1-security-verify[.]xyz/login";
      });
    }
    if (heroForm && heroInput) {
      heroForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const url = heroInput.value.trim();
        if (!url) return;
        document.getElementById("url-input").value = url;
        window.CyberShield.switchView("scanners");
        switchScannerTab("url");
        const submitBtn = heroForm.querySelector('button[type="submit"]');
        await runScan("/api/scan/url", { url, live_lookup: true }, submitBtn);
      });
    }

    // URL Form
    document.getElementById("form-scan-url").addEventListener("submit", async (e) => {
      e.preventDefault();
      await runScan(
        "/api/scan/url",
        {
          url: document.getElementById("url-input").value.trim(),
          live_lookup: document.getElementById("url-live-check").checked,
        },
        e.target.querySelector('button[type="submit"]')
      );
    });

    // Message Form
    document.getElementById("form-scan-message").addEventListener("submit", async (e) => {
      e.preventDefault();
      await runScan(
        "/api/scan/message",
        {
          channel: document.getElementById("msg-channel").value,
          text: document.getElementById("msg-text").value.trim(),
          live_lookup: document.getElementById("msg-live-check").checked,
        },
        e.target.querySelector('button[type="submit"]')
      );
    });

    // Job Form
    document.getElementById("form-scan-job").addEventListener("submit", async (e) => {
      e.preventDefault();
      await runScan(
        "/api/scan/job",
        {
          offer_text: document.getElementById("job-text").value.trim(),
          recruiter_email: document.getElementById("job-email").value.trim(),
          company_website: document.getElementById("job-site").value.trim(),
          stated_pay: document.getElementById("job-pay").value.trim(),
          live_lookup: true,
        },
        e.target.querySelector('button[type="submit"]')
      );
    });

    // Financial Form
    document.getElementById("form-scan-financial").addEventListener("submit", async (e) => {
      e.preventDefault();
      await runScan(
        "/api/scan/financial",
        {
          description: document.getElementById("fin-desc").value.trim(),
          payment_method: document.getElementById("fin-method").value,
          promised_return: document.getElementById("fin-roi").value.trim(),
          counterparty_url_or_wallet: document.getElementById("fin-target").value.trim(),
          live_lookup: true,
        },
        e.target.querySelector('button[type="submit"]')
      );
    });

    // Email Headers Form
    document.getElementById("form-scan-email").addEventListener("submit", async (e) => {
      e.preventDefault();
      await runScan(
        "/api/scan/email",
        { raw_headers: document.getElementById("email-headers").value.trim() },
        e.target.querySelector('button[type="submit"]')
      );
    });
  }

  window.CyberShield.scanners = { init, buildScanMarkup, renderResult };
})();

