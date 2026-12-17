/* CyberShield App Bootstrap, Navigation & Operator Authentication */

window.CyberShield = window.CyberShield || {};

(() => {
  const { api } = window.CyberShield;

  function switchView(viewName) {
    document.querySelectorAll(".view-section").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${viewName}`);
    });
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    if (viewName === "community" && window.CyberShield.dashboard) {
      window.CyberShield.dashboard.refreshWatchlist();
      window.CyberShield.dashboard.refreshReports();
    } else if (viewName === "intel" && window.CyberShield.dashboard) {
      window.CyberShield.dashboard.refreshIntelFeed();
    }
  }

  function switchAuthTab(tabName) {
    document.querySelectorAll(".auth-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.authTab === tabName);
    });
    document.getElementById("login-form").classList.toggle("hidden", tabName !== "login");
    document.getElementById("register-form").classList.toggle("hidden", tabName !== "register");
    document.getElementById("vault-form").classList.toggle("hidden", tabName !== "vault");
    const titles = {
      login: "Authenticate Operator",
      register: "Provision Operator Account",
      vault: "External API Key Vault",
    };
    document.getElementById("auth-dialog-title").textContent = titles[tabName] || "Operator Clearance";
  }

  function renderAuthState(user) {
    const userBadge = document.getElementById("user-badge");
    const guestActions = document.getElementById("guest-actions");
    if (user) {
      userBadge.classList.remove("hidden");
      guestActions.classList.add("hidden");
      document.getElementById("user-name").textContent = user.username;
      document.getElementById("user-clearance").textContent = user.clearance_level || "TIER-1";
    } else {
      userBadge.classList.add("hidden");
      guestActions.classList.remove("hidden");
    }
  }

  async function syncSession() {
    if (!api.getToken()) {
      renderAuthState(null);
      return;
    }
    try {
      const data = await api.request("/api/auth/me");
      renderAuthState(data.user);
    } catch {
      api.setToken("");
      renderAuthState(null);
    }
  }

  async function activateDemoSession(triggerBtn) {
    await api.withButtonBusy(triggerBtn, "Authenticating...", async () => {
      try {
        const res = await api.request("/api/auth/demo", { method: "POST" });
        api.setToken(res.access_token);
        renderAuthState(res.user);
        document.getElementById("auth-dialog").close();
        api.showToast(`Authenticated as ${res.user.username} (${res.user.clearance_level})`, "success");
        window.CyberShield.dashboard.refreshWatchlist();
        window.CyberShield.dashboard.refreshOverview();
      } catch (err) {
        api.showToast(err.message, "error");
      }
    });
  }

  function initAuthModal() {
    const dialog = document.getElementById("auth-dialog");
    document.getElementById("open-auth-btn").addEventListener("click", () => {
      switchAuthTab("login");
      dialog.showModal();
    });
    document.getElementById("open-vault-btn").addEventListener("click", () => {
      switchAuthTab("vault");
      dialog.showModal();
    });
    document.getElementById("close-auth-dialog").addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (e) => {
      if (e.target === dialog) dialog.close();
    });

    document.querySelectorAll(".auth-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchAuthTab(btn.dataset.authTab));
    });

    document.getElementById("demo-login-btn").addEventListener("click", (e) => activateDemoSession(e.target));
    document.getElementById("modal-demo-btn").addEventListener("click", (e) => activateDemoSession(e.target));
    document.getElementById("watchlist-demo-btn").addEventListener("click", (e) => activateDemoSession(e.target));

    document.getElementById("logout-btn").addEventListener("click", async () => {
      try {
        await api.request("/api/auth/logout", { method: "POST" });
      } catch {
        // Ignore network errors on logout
      }
      api.setToken("");
      renderAuthState(null);
      api.showToast("Operator session terminated", "info");
      window.CyberShield.dashboard.refreshWatchlist();
      window.CyberShield.dashboard.refreshOverview();
    });

    document.getElementById("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = e.target.querySelector('button[type="submit"]');
      await api.withButtonBusy(btn, "Verifying...", async () => {
        try {
          const res = await api.request("/api/auth/login", {
            method: "POST",
            body: JSON.stringify({
              identifier: document.getElementById("login-ident").value.trim(),
              password: document.getElementById("login-pw").value,
            }),
          });
          api.setToken(res.access_token);
          renderAuthState(res.user);
          dialog.close();
          e.target.reset();
          api.showToast(`Session established for ${res.user.username}`, "success");
          window.CyberShield.dashboard.refreshWatchlist();
          window.CyberShield.dashboard.refreshOverview();
        } catch (err) {
          api.showToast(err.message, "error");
        }
      });
    });

    document.getElementById("register-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = e.target.querySelector('button[type="submit"]');
      await api.withButtonBusy(btn, "Provisioning...", async () => {
        try {
          const res = await api.request("/api/auth/register", {
            method: "POST",
            body: JSON.stringify({
              username: document.getElementById("reg-user").value.trim(),
              email: document.getElementById("reg-email").value.trim(),
              password: document.getElementById("reg-pw").value,
            }),
          });
          api.setToken(res.access_token);
          renderAuthState(res.user);
          dialog.close();
          e.target.reset();
          api.showToast(`Account provisioned: ${res.user.username}`, "success");
          window.CyberShield.dashboard.refreshWatchlist();
        } catch (err) {
          api.showToast(err.message, "error");
        }
      });
    });

    document.getElementById("vault-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!api.getToken()) {
        api.showToast("Sign in first before saving keys to your vault.", "error");
        switchAuthTab("login");
        return;
      }
      const btn = e.target.querySelector('button[type="submit"]');
      const body = {};
      const vt = document.getElementById("vault-vt").value.trim();
      const us = document.getElementById("vault-us").value.trim();
      const ab = document.getElementById("vault-abuse").value.trim();
      const gm = document.getElementById("vault-gemini").value.trim();
      const oa = document.getElementById("vault-openai").value.trim();
      if (vt) body.virustotal = vt;
      if (us) body.urlscan = us;
      if (ab) body.abuseipdb = ab;
      if (gm) body.gemini = gm;
      if (oa) body.openai = oa;

      await api.withButtonBusy(btn, "Encrypting...", async () => {
        try {
          await api.request("/api/auth/apikeys", { method: "PUT", body: JSON.stringify(body) });
          dialog.close();
          e.target.reset();
          api.showToast("API integrations updated for your session.", "success");
          window.CyberShield.dashboard.refreshStats();
        } catch (err) {
          api.showToast(err.message, "error");
        }
      });
    });
  }

  window.CyberShield.switchView = switchView;

  document.addEventListener("DOMContentLoaded", async () => {
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.querySelectorAll("[data-view-link]").forEach((el) => {
      el.addEventListener("click", (e) => {
        e.preventDefault();
        switchView(el.dataset.viewLink);
      });
    });

    initAuthModal();
    await syncSession();
    window.CyberShield.scanners.init();
    window.CyberShield.terminal.init();
    window.CyberShield.dashboard.init();
  });
})();

