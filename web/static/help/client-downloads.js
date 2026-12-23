/**
 * Shared client download UI for /help/* and optional embeds.
 * Expects tvHelpOrigin() from tv-base.js.
 */
(() => {
  function fmtBytes(n) {
    if (!n) return "";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(1) + " MB";
  }

  function detectPlatform() {
    const ua = navigator.userAgent || "";
    const plat = (navigator.userAgentData && navigator.userAgentData.platform) || "";
    const s = (plat + " " + ua).toLowerCase();
    if (s.includes("win")) return "windows";
    if (s.includes("linux")) return "linux";
    return "linux";
  }

  function detectArch() {
    const ua = navigator.userAgent || "";
    if (/arm64|aarch64/i.test(ua)) return "arm64";
    return "amd64";
  }

  function pickCLI(cli, platform, arch) {
    return (
      cli.find((c) => c.platform === platform && c.arch === arch) ||
      cli.find((c) => c.platform === platform) ||
      cli[0]
    );
  }

  function absUrl(path) {
    if (!path) return path;
    if (path.startsWith("http://") || path.startsWith("https://")) return path;
    const base = tvHelpOrigin();
    return base + (path.startsWith("/") ? path : "/" + path);
  }

  function copyIcon() {
    return `<svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" focusable="false"><path d="M9 9V5a2 2 0 0 1 2-2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-4" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/><rect x="4" y="9" width="11" height="12" rx="2" ry="2" fill="none" stroke="currentColor" stroke-width="1.8"/></svg>`;
  }

  function escAttr(value) {
    return String(value)
      .replaceAll("&", "&amp;")
      .replaceAll('"', "&quot;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;");
  }

  function copyBtn(targetId, label, className = "btn-icon") {
    return `<button type="button" class="${escAttr(className)}" data-copy-target="${escAttr(targetId)}" data-copy-feedback="${escAttr(targetId)}CopyFeedback" aria-describedby="${escAttr(targetId)}CopyFeedback" aria-label="${escAttr(label)}" title="${escAttr(label)}">${copyIcon()}</button><span class="hint help-copy-feedback" id="${escAttr(targetId)}CopyFeedback" aria-live="polite"></span>`;
  }

  function copyFeedback(btn, root = document) {
    const feedbackId = btn.getAttribute("data-copy-feedback");
    return (feedbackId && Array.from(root.querySelectorAll(".help-copy-feedback")).find((el) => el.id === feedbackId))
      || (btn.nextElementSibling?.classList?.contains("help-copy-feedback") ? btn.nextElementSibling : null);
  }

  function flashCopyState(btn, idleLabel, copiedLabel, feedbackText = copiedLabel, root = document) {
    const feedback = copyFeedback(btn, root);
    if (btn._copyResetTimer) clearTimeout(btn._copyResetTimer);
    btn.classList.add("copied");
    btn.setAttribute("aria-label", copiedLabel);
    btn.setAttribute("title", copiedLabel);
    if (feedback) feedback.textContent = feedbackText;
    btn._copyResetTimer = setTimeout(() => {
      btn.classList.remove("copied");
      btn.setAttribute("aria-label", idleLabel);
      btn.setAttribute("title", idleLabel);
      if (feedback) feedback.textContent = "";
      btn._copyResetTimer = null;
    }, 1200);
  }

  function dlBtn(artifact, label) {
    if (!artifact) return "";
    return `<a class="btn-accent" href="${absUrl(artifact.url)}" download>${label || artifact.name}</a>`;
  }

  function renderCLI(root, data) {
    if (!root) return;
    const cli = data.cli || [];
    if (!cli.length) {
      root.innerHTML = `<p class="help-note warn">CLI-Binaries sind auf diesem Server noch nicht verfügbar. Bitte Admin kontaktieren.</p>`;
      return;
    }
    const plat = detectPlatform();
    const arch = detectArch();
    const rec = pickCLI(cli, plat, arch);
    const all = cli
      .map((c) => `<li><a href="${absUrl(c.url)}" download>${c.name}</a> <span class="hint">(${fmtBytes(c.size)})</span></li>`)
      .join("");
    root.innerHTML = `
      <p class="hint">Empfohlen für Ihr Gerät (${plat}/${arch}):</p>
      <div class="help-actions">${dlBtn(rec, "tvcli herunterladen")}</div>
      <details class="help-dl-more">
        <summary>Alle Plattformen</summary>
        <ul class="help-dl-list">${all}</ul>
      </details>
      <p class="hint">Oder Installations-Einzeiler (lädt &amp; installiert automatisch):</p>
      <code class="onedliner" id="cliInstallSnippet"></code>
      <div class="help-actions">
        ${copyBtn("cliInstallSnippet", "CLI-Einzeiler kopieren")}
      </div>`;
    const snip = root.querySelector("#cliInstallSnippet");
    if (snip) {
      snip.textContent =
        plat === "windows" ? data.install.cli_windows : data.install.cli_unix;
    }
  }

  function pickDesktop(list, platform, kind) {
    return list.find((d) => d.platform === platform && d.kind === kind);
  }

  function renderDesktop(root, data) {
    if (!root) return;
    const desktop = data.desktop || [];
    if (!desktop.length) {
      root.innerHTML = `<p class="help-note warn">Desktop-Binaries sind auf diesem Server noch nicht verfügbar. Bitte Admin kontaktieren.</p>`;
      return;
    }
    const plat = detectPlatform();
    const portable = pickDesktop(desktop, plat, "portable");
    const appimage = pickDesktop(desktop, "linux", "appimage");
    const installer = pickDesktop(desktop, "windows", "installer");
    const rec = portable || desktop[0];
    const all = desktop
      .map((d) => `<li><a href="${absUrl(d.url)}" download>${d.name}</a> <span class="hint">(${fmtBytes(d.size)})</span></li>`)
      .join("");
    const altParts = [];
    if (plat === "linux" && appimage) {
      altParts.push(`<span class="hint">oder </span>${dlBtn(appimage, "AppImage herunterladen")}`);
    }
    if (plat === "windows" && installer) {
      altParts.push(`<span class="hint">oder </span>${dlBtn(installer, "Pro-Benutzer-Installer herunterladen")}`);
    }
    root.innerHTML = `
      <p class="hint">Empfohlen für Ihr Gerät (${plat}, portabel — kein Installer, keine Adminrechte nötig):</p>
      <div class="help-actions">${dlBtn(rec, "Desktop-App herunterladen")} ${altParts.join(" ")}</div>
      <details class="help-dl-more">
        <summary>Alle Plattformen</summary>
        <ul class="help-dl-list">${all}</ul>
      </details>
      <p class="hint">Linux: portables Binary <em>und</em> AppImage — beide ohne root ausführbar. Windows: portable <code>.exe</code> (kein UAC) und optional ein Pro-Benutzer-Installer.</p>`;
  }

  function bindCopy(root) {
    if (!root) return;
    root.querySelectorAll("[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-copy-target");
        const el = root.querySelector("#" + id) || document.getElementById(id);
        if (!el) return;
        try {
          await navigator.clipboard.writeText(el.textContent);
          const idleLabel = btn.getAttribute("aria-label") || "Kopieren";
          flashCopyState(btn, idleLabel, "Kopiert", "Kopiert", root);
        } catch (_) {
          const feedback = copyFeedback(btn, root);
          const idleLabel = btn.getAttribute("aria-label") || "Kopieren";
          if (feedback) feedback.textContent = "Bitte manuell kopieren";
          btn.setAttribute("aria-label", "Bitte manuell kopieren");
          btn.setAttribute("title", "Bitte manuell kopieren");
          if (btn._copyResetTimer) clearTimeout(btn._copyResetTimer);
          btn._copyResetTimer = setTimeout(() => {
            if (feedback) feedback.textContent = "";
            btn.setAttribute("aria-label", idleLabel);
            btn.setAttribute("title", idleLabel);
            btn._copyResetTimer = null;
          }, 1600);
        }
      });
    });
  }

  async function fetchClientManifest() {
    const base = tvHelpOrigin();
    const res = await fetch(base + "/api/client-downloads");
    if (!res.ok) throw new Error("manifest");
    return res.json();
  }

  function integrationFeatures(data) {
    const f = data?.features || {};
    return {
      cli: f.cli === true,
      desktop: f.desktop === true,
    };
  }

  function disabledIntegrationMsg(kind) {
    const label = kind === "cli" ? "CLI" : "Desktop-App";
    return `<p class="help-note warn">${label}-Integration ist auf dieser Instanz deaktiviert (Plattform-Administrator). IT kann Artefakte weiterhin unter <code>/downloads/</code> bereitstellen.</p>`;
  }

  async function tvInitClientDownloads(mode) {
    const cliRoot = document.getElementById("clientDlCli");
    const desktopRoot = document.getElementById("clientDlDesktop");
    let data;
    try {
      data = await fetchClientManifest();
    } catch {
      const msg = `<p class="help-note warn">Download-Liste konnte nicht geladen werden.</p>`;
      if (mode === "cli" && cliRoot) cliRoot.innerHTML = msg;
      if (mode === "desktop" && desktopRoot) desktopRoot.innerHTML = msg;
      if (mode === "both") {
        if (cliRoot) cliRoot.innerHTML = msg;
        if (desktopRoot) desktopRoot.innerHTML = msg;
      }
      return integrationFeatures(null);
    }
    const features = integrationFeatures(data);
    if (mode === "cli" || mode === "both") {
      if (!features.cli) {
        if (cliRoot) cliRoot.innerHTML = disabledIntegrationMsg("cli");
      } else {
        renderCLI(cliRoot, data);
        bindCopy(cliRoot);
      }
    }
    if (mode === "desktop" || mode === "both") {
      if (!features.desktop) {
        if (desktopRoot) desktopRoot.innerHTML = disabledIntegrationMsg("desktop");
      } else {
        renderDesktop(desktopRoot, data);
        bindCopy(desktopRoot);
      }
    }
    return features;
  }

  globalThis.tvFetchClientFeatures = async function tvFetchClientFeatures() {
    try {
      return integrationFeatures(await fetchClientManifest());
    } catch {
      return { cli: false, desktop: false };
    }
  };

  globalThis.tvInitClientDownloads = tvInitClientDownloads;
})();
