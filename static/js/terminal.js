/* CyberShield Interactive Forensic Terminal */

window.CyberShield = window.CyberShield || {};

(() => {
  const { api } = window.CyberShield;
  const { escapeHtml } = api;
  const cmdHistory = [];
  let histIndex = -1;

  function appendEntry(cmd, output, ok = true) {
    const outEl = document.getElementById("terminal-output");
    if (!outEl) return;
    const entry = document.createElement("div");
    entry.className = "term-entry";
    entry.innerHTML = `
      <div class="term-cmd">cybershield&gt; ${escapeHtml(cmd)}</div>
      <div class="term-res" style="${ok ? "" : "color: #ff6b6b;"}">${escapeHtml(output)}</div>
    `;
    outEl.appendChild(entry);
    outEl.scrollTop = outEl.scrollHeight;
  }

  async function execCommand(rawCmd) {
    const cmd = rawCmd.trim();
    if (!cmd) return;
    if (cmd.toLowerCase() === "clear") {
      document.getElementById("terminal-output").innerHTML = "";
      return;
    }

    cmdHistory.unshift(cmd);
    histIndex = -1;

    try {
      const res = await api.request("/api/terminal/exec", {
        method: "POST",
        body: JSON.stringify({ command: cmd }),
      });
      appendEntry(cmd, res.output || "", res.ok !== false);
    } catch (err) {
      appendEntry(cmd, `[ERROR] ${err.message}`, false);
    }
  }

  function init() {
    const form = document.getElementById("terminal-form");
    const input = document.getElementById("terminal-input");
    if (!form || !input) return;

    appendEntry(
      "banner",
      "CYBERSHIELD INVESTIGATIVE CONSOLE INITIALIZED.\nType 'help' for live DNS, TLS, RDAP, IOC, entropy, and URL scanner commands.",
      true
    );

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const val = input.value;
      input.value = "";
      await execCommand(val);
    });

    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowUp") {
        e.preventDefault();
        if (histIndex + 1 < cmdHistory.length) {
          histIndex += 1;
          input.value = cmdHistory[histIndex];
        }
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        if (histIndex > 0) {
          histIndex -= 1;
          input.value = cmdHistory[histIndex];
        } else {
          histIndex = -1;
          input.value = "";
        }
      }
    });

    document.querySelectorAll(".cmd-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        execCommand(chip.dataset.cmd);
      });
    });
  }

  window.CyberShield.terminal = { init, execCommand };
})();

