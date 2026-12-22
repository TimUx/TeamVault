// Own account: 2FA, passkeys, SSO, passwords, client downloads.
// Classic script: all files in js/ and app.js share one global scope.

function setupAccount(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, {
    reloadSSOState,
    syncAccountAuthUI,
    syncAccountClientsUI,
    refreshClientDownloadsUI,
    refreshPasskeys,
  });

  paintInstall();
  n.querySelector("#installApp").onclick = async () => {
    const prompt = installPrompt;
    if (!prompt) return;
    installPrompt = null; // can be shown only once
    await prompt.prompt();
    const { outcome } = await prompt.userChoice;
    paintInstall(outcome === "accepted" ? "TeamVault wird installiert." : "Installation abgebrochen. Sie ist jederzeit über das Browsermenü möglich.");
  };

  function syncAccountAuthUI() {
    const tab = n.querySelector('[data-panel-tab="login"]');
    const pane = n.querySelector('[data-panel-pane="login"]');
    const isLocal = (vault.me?.auth_backend || "local") === "local";
    if (tab) tab.hidden = !isLocal;
    paintSSOAccount();
    if (pane && !isLocal) {
      pane.hidden = true;
      n.querySelector('[data-panel-group="account"] .panel-tab:not([hidden])')?.click();
    }
  }

  function paintSSOAccount() {
    const me = vault.me || {};
    n.querySelector('[data-panel-tab="sso"]').hidden = !me.sso_label && !me.sso_linked;
    n.querySelector("#ssoState").textContent = me.auth_backend === "oidc"
      ? "Dieses Konto meldet sich über SSO an."
      : me.sso_linked ? "Mit SSO verknüpft." : "Noch nicht mit SSO verknüpft.";
    n.querySelector("#ssoLink").hidden = !!me.sso_linked || !me.sso_label;
    n.querySelector("#ssoUnlink").hidden = !me.sso_linked || me.auth_backend === "oidc";
  }
  async function ssoAction(action) {
    const err = n.querySelector("#ssoErr");
    err.hidden = true;
    try {
      await action();
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    }
  }
  async function reloadSSOState() {
    const me = await api("/api/me");
    vault.me = { ...vault.me, sso_linked: me.sso_linked, sso_label: me.sso_label, auth_backend: me.auth_backend };
    paintSSOAccount();
  }
  n.querySelector("#ssoLink").onclick = () => ssoAction(async () => {
    await openSSOWindow("/api/oidc/link", true);
    n.querySelector("#ssoState").textContent = "Bitte im neuen Fenster anmelden. Der Stand wird hier danach aktualisiert.";
    window.addEventListener("focus", () => ssoAction(reloadSSOState), { once: true });
  });
  n.querySelector("#ssoUnlink").onclick = () => ssoAction(async () => {
    await api("/api/oidc/link", { method: "DELETE" });
    await reloadSSOState();
  });

  function syncAccountClientsUI() {
    const pane = n.querySelector('[data-panel-pane="clients"]');
    const nav = n.querySelector('.sidebar-link[data-nav="account:clients"]');
    const show = anyClientIntegrationEnabled();
    if (nav) nav.hidden = !show;
    if (pane && !show) pane.hidden = true;
    const helpHint = n.querySelector("#accClientsHelp");
    if (helpHint) {
      const links = [];
      if (cliIntegrationEnabled()) links.push(`<a href="${tvPath("/help/cli")}" target="_blank" rel="noopener">CLI</a>`);
      if (browserIntegrationEnabled()) links.push(`<a href="${tvPath("/help/extension")}" target="_blank" rel="noopener">Extension</a>`);
      if (desktopIntegrationEnabled()) links.push(`<a href="${tvPath("/help/desktop")}" target="_blank" rel="noopener">Desktop-App</a>`);
      helpHint.hidden = !links.length;
      if (links.length) helpHint.innerHTML = `Ausführliche Anleitung: ${links.join(" · ")}`;
    }
  }

  bindPanelTabs(n, "backup");
  bindPanelTabs(n, "account");
  bindPanelTabs(n, "crypto");
  bindPanelTabs(n, "recovery");
  bindPanelTabs(n, "platform");
  function fmtClientBytes(n) {
    if (!n) return "";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(1) + " MB";
  }
  function refreshCLIConnectionInfo() {
    const root = n.querySelector("#cliConnectionInfo");
    if (!root || !vault.me) return;
    const base = window.location.origin + (tvBase() || "");
    const tenant = vault.me.tenant_slug || "";
    const username = vault.me.username || "";
    const loginCmd = `tvcli -base ${base} login -tenant ${tenant} -user ${username}`;
    const apiCmd = `tvcli -base ${base} whoami`;
    root.innerHTML = `
      <h4>CLI-Verbindung für diesen Benutzer</h4>
      <p class="hint">Diese Werte gehören zu Ihrem aktuellen Konto und können direkt für <code>tvcli</code> verwendet werden.</p>
      <dl class="client-cli-values">
        <dt>Server-URL</dt><dd><code>${ui.escHtml(base)}</code></dd>
        <dt>Organisation (Kürzel)</dt><dd><code>${ui.escHtml(tenant || "—")}</code></dd>
        <dt>Username</dt><dd><code>${ui.escHtml(username || "—")}</code></dd>
      </dl>
      <p class="hint">Login mit Ihrem normalen Login-Passwort:</p>
      <code class="client-cli-command" id="cliLoginCommand">${ui.escHtml(loginCmd)}</code>
      <div class="client-cli-copy-row"><button type="button" class="btn-icon btn-icon-sm" id="cliLoginCopy" title="Login-Befehl kopieren" aria-label="Login-Befehl kopieren">${icon("copy")}</button></div>
      <p class="hint">Alternativ benötigt <code>TEAMVAULT_API_KEY</code> einen separat erzeugten API-Key. Der Schlüssel wird nur bei der Erstellung einmal angezeigt und kann nicht aus dieser Ansicht ausgelesen werden.</p>
      <code class="client-cli-command" id="cliApiCommand">${ui.escHtml(`$env:TEAMVAULT_API_KEY='tvk_…'`)}
${ui.escHtml(apiCmd)}</code>
      <div class="client-cli-copy-row"><button type="button" class="btn-icon btn-icon-sm" id="cliApiCopy" title="API-Key-Beispiel kopieren" aria-label="API-Key-Beispiel kopieren">${icon("copy")}</button></div>
      <p class="hint">API-Keys erstellt ein Plattform-Administrator unter <strong>Administration → API-Keys</strong>; für CLI-Vault-Zugriff ist der Scope <code>vault</code> erforderlich.</p>`;
    const bindCopy = (button, command) => {
      const el = root.querySelector(button);
      if (el) el.onclick = () => copyClientText(command, el);
    };
    bindCopy("#cliLoginCopy", loginCmd);
    bindCopy("#cliApiCopy", `$env:TEAMVAULT_API_KEY='tvk_…'\n${apiCmd}`);
  }
  function detectClientPlatform() {
    const ua = navigator.userAgent || "";
    const plat = (navigator.userAgentData && navigator.userAgentData.platform) || "";
    const s = (plat + " " + ua).toLowerCase();
    if (s.includes("win")) return "windows";
    return "linux";
  }
  function detectClientArch() {
    const ua = navigator.userAgent || "";
    return /arm64|aarch64/i.test(ua) ? "arm64" : "amd64";
  }
  function pickClientCLI(cli, platform, arch) {
    return (
      cli.find((c) => c.platform === platform && c.arch === arch) ||
      cli.find((c) => c.platform === platform) ||
      cli[0]
    );
  }
  function pickDesktopArtifact(desktop, platform, kind) {
    return desktop.find((d) => d.platform === platform && d.kind === kind);
  }
  async function copyClientText(text, btn) {
    await copyText(text);
    if (btn) {
      if (btn.classList.contains("btn-icon")) flashCopyIcon(btn);
      else flashCopy(btn);
    }
  }
  async function refreshClientDownloadsUI() {
    const root = n.querySelector("#clientDownloadsApp");
    if (!root) return;
    refreshCLIConnectionInfo();
    if (!anyClientIntegrationEnabled()) {
      root.innerHTML = hintBox("CLI, Browser-Extension und Desktop-App sind auf dieser Instanz deaktiviert (Plattform-Policy).");
      return;
    }
    root.innerHTML = "<p class='hint'>Lade Downloads…</p>";
    const res = await fetch(tvPath("/api/client-downloads"), { credentials: "include" });
    if (!res.ok) throw new Error("Downloads nicht verfügbar");
    const data = await res.json();
    const showCli = cliIntegrationEnabled();
    const showExt = browserIntegrationEnabled();
    const showDesktop = desktopIntegrationEnabled();
    const plat = detectClientPlatform();
    const arch = detectClientArch();
    const cli = data.cli || [];
    const rec = pickClientCLI(cli, plat, arch);
    const cliLinks = cli.map((c) =>
      `<li><a href="${tvPath(c.url)}" download>${c.name}</a> <span class="hint">(${fmtClientBytes(c.size)})</span></li>`
    ).join("");
    const ext = data.extension || {};
    const crx = ext.crx;
    const desktop = data.desktop || [];
    const desktopPortable = pickDesktopArtifact(desktop, plat, "portable");
    const desktopAppImage = pickDesktopArtifact(desktop, "linux", "appimage");
    const desktopInstaller = pickDesktopArtifact(desktop, "windows", "installer");
    const desktopLinks = desktop.map((d) =>
      `<li><a href="${tvPath(d.url)}" download>${d.name}</a> <span class="hint">(${fmtClientBytes(d.size)})</span></li>`
    ).join("");
    const cliInstall = plat === "windows" ? data.install.cli_windows : data.install.cli_unix;
    const extInstall = plat === "windows" ? (data.install.extension_user_ps || data.install.extension_windows) : data.install.extension_unix;
    const cards = [];
    if (showCli) {
      cards.push(`<div class="client-dl-card">
        <h4>CLI (tvcli)</h4>
        ${rec
          ? `${hintBox(`Empfohlen: ${rec.platform}/${rec.arch}`)}
             <div class="row">
               <a class="btn-accent" href="${tvPath(rec.url)}" download>tvcli herunterladen</a>
               <button type="button" class="btn-icon btn-icon-sm" id="cliInstallCopy" title="CLI-Einzeiler kopieren" aria-label="CLI-Einzeiler kopieren">${icon("copy")}</button>
             </div>
             <ul class="client-dl-links">${cliLinks}</ul>`
          : hintBox("CLI-Binaries noch nicht bereitgestellt.")}
      </div>`);
    }
    if (showExt) {
      cards.push(`<div class="client-dl-card">
        <h4>Browser-Extension</h4>
        ${crx
          ? `${hintBox("Schritt 1: Browser-Richtlinie per PowerShell (siehe Hilfe). Ohne Richtlinie wird nur die .crx heruntergeladen.")}
             <div class="row">
               <button type="button" class="btn-icon btn-icon-sm" id="extInstallCopy" title="Extension-Einzeiler kopieren" aria-label="Extension-Einzeiler kopieren">${icon("copy")}</button>
               <a class="btn-accent" href="${tvPath(crx.url)}" id="extCrxBtn">Extension installieren</a>
             </div>
             ${hintBox(`Extension-ID: <code>${ext.id || "—"}</code> · <a href="${tvPath("/help/extension")}" target="_blank" rel="noopener">Anleitung</a> · <a href="${tvPath("/help/extension")}#fallback">Entwicklermodus</a>`)}`
          : hintBox("Extension noch nicht bereitgestellt.")}
      </div>`);
    }
    if (showDesktop) {
      const primary = desktopPortable || desktop[0];
      const altBtn = plat === "linux" && desktopAppImage
        ? `<a class="btn-ghost btn-sm" href="${tvPath(desktopAppImage.url)}" download>AppImage</a>`
        : plat === "windows" && desktopInstaller
          ? `<a class="btn-ghost btn-sm" href="${tvPath(desktopInstaller.url)}" download>Pro-Benutzer-Installer</a>`
          : "";
      cards.push(`<div class="client-dl-card">
        <h4>Desktop-App</h4>
        ${primary
          ? `${hintBox(`Empfohlen: ${primary.platform} (portabel, keine Adminrechte nötig)`)}
             <div class="row">
               <a class="btn-accent" href="${tvPath(primary.url)}" download>Desktop-App herunterladen</a>
               ${altBtn}
             </div>
             <ul class="client-dl-links">${desktopLinks}</ul>
             ${hintBox(`Reine Vault-Funktionen, Offline-Cache, Tray &amp; Autostart. <a href="${tvPath("/help/desktop")}" target="_blank" rel="noopener">Anleitung</a>`)}`
          : hintBox("Desktop-Binaries noch nicht bereitgestellt.")}
      </div>`);
    }
    root.innerHTML = cards.join("");
    const cliBtn = root.querySelector("#cliInstallCopy");
    if (cliBtn && cliInstall) {
      cliBtn.onclick = () => copyClientText(cliInstall, cliBtn);
    }
    const extBtn = root.querySelector("#extInstallCopy");
    if (extBtn && extInstall) {
      extBtn.onclick = () => copyClientText(extInstall, extBtn);
    }
  }

  n.querySelector("#totpSetup").onclick = async () => {
    const setupBtn = n.querySelector("#totpSetup");
    const box = n.querySelector("#totpbox"); box.hidden = false;
    const terr = n.querySelector("#terr"); terr.hidden = true;
    const reauth = n.querySelector("#totpReauth");
    const reauthInput = n.querySelector("#totpReauthValue");
    try {
      // One field for both: six digits may be a code or a (directory) password.
      const proof = reauthInput.value;
      const digits = proof.replace(/\s+/g, "");
      const res = await api("/api/totp/setup", {
        method: "POST",
        body: JSON.stringify(proof ? { password: proof, code: /^\d{6}$/.test(digits) ? digits : "" } : {}),
      });
      reauthInput.value = "";
      reauth.hidden = true;
      if (setupBtn) setupBtn.hidden = false;
      ui.totpSecretPlain = res.secret || "";
      const otpUrl = res.otpauth_url || "";
      n.querySelector("#otpurl").textContent = otpUrl;
      const qr = n.querySelector("#otpQr");
      if (res.qr_data_url && qr) {
        const img = document.createElement("img");
        img.src = res.qr_data_url;
        img.width = 200;
        img.height = 200;
        img.alt = "TOTP QR-Code";
        qr.replaceChildren(img);
        qr.hidden = false;
      } else if (otpUrl && globalThis.TVQR) TVQR.mount(qr, otpUrl, { size: 200 });
      else if (qr) {
        qr.innerHTML = hintBox("QR nicht verfügbar — bitte otpauth-URL kopieren.");
        qr.hidden = false;
      }
      const sec = n.querySelector("#otpSecret");
      const revealBtn = n.querySelector("#otpReveal");
      sec.hidden = true;
      sec.textContent = "";
      if (revealBtn) {
        revealBtn.innerHTML = icon("eye");
        revealBtn.title = "Secret kurz anzeigen";
        revealBtn.setAttribute("aria-label", "Secret kurz anzeigen");
      }
      const hint = n.querySelector("#totpSetupHint");
      if (hint) hint.hidden = false;
      if (setupBtn) {
        setupBtn.disabled = true;
        setupBtn.title = "Bereits eingerichtet — zuerst Code bestätigen oder Seite neu laden";
      }
      n.querySelector("#code")?.focus();
    } catch (e) {
      if (e.code === "reauth_required") {
        box.hidden = true;
        if (setupBtn) setupBtn.hidden = true;
        reauth.hidden = false;
        n.querySelector("#totpReauthMsg").textContent = e.message;
        reauthInput.value = "";
        reauthInput.focus();
        return;
      }
      const terr = n.querySelector("#terr");
      terr.hidden = false;
      terr.textContent = e.message;
    }
  };
  n.querySelector("#totpReauthGo").onclick = () => n.querySelector("#totpSetup").onclick();
  n.querySelector("#totpReauthValue").onkeydown = (ev) => {
    if (ev.key === "Enter") n.querySelector("#totpSetup").onclick();
  };
  n.querySelector("#otpCopy").onclick = async (ev) => {
    await copyText(n.querySelector("#otpurl").textContent);
    flashCopyIcon(ev.currentTarget);
  };
  let otpRevealTimer = null;
  n.querySelector("#otpReveal").onclick = (ev) => {
    const sec = n.querySelector("#otpSecret");
    if (otpRevealTimer) {
      clearTimeout(otpRevealTimer);
      otpRevealTimer = null;
    }
    if (sec.hidden) {
      sec.hidden = false;
      sec.textContent = "Secret: " + ui.totpSecretPlain;
      ev.currentTarget.innerHTML = icon("eyeOff");
      ev.currentTarget.title = "Secret verbergen";
      ev.currentTarget.setAttribute("aria-label", "Secret verbergen");
      otpRevealTimer = setTimeout(() => {
        sec.hidden = true;
        sec.textContent = "";
        ev.currentTarget.innerHTML = icon("eye");
        ev.currentTarget.title = "Secret kurz anzeigen";
        ev.currentTarget.setAttribute("aria-label", "Secret kurz anzeigen");
        otpRevealTimer = null;
      }, 15000);
    } else {
      sec.hidden = true;
      sec.textContent = "";
      ev.currentTarget.innerHTML = icon("eye");
      ev.currentTarget.title = "Secret kurz anzeigen";
      ev.currentTarget.setAttribute("aria-label", "Secret kurz anzeigen");
    }
  };
  async function refreshPasskeys() {
    const list = n.querySelector("#pklist");
    const creds = await api("/api/webauthn/credentials");
    list.innerHTML = creds.map((c) =>
      `<div class="list-row"><span>${escapeHtml(c.name)}</span><button class="btn-ghost btn-icon btn-icon-sm" data-pkdel="${escapeHtml(c.id)}" type="button" title="Passkey löschen" aria-label="Passkey löschen">${icon("trash")}</button></div>`
    ).join("") || "<p class='hint'>Keine Passkeys</p>";
    list.querySelectorAll("[data-pkdel]").forEach((btn) => {
      btn.onclick = async () => {
        const err = n.querySelector("#pkerr"); err.hidden = true;
        try {
          await api("/api/webauthn/credentials/" + btn.dataset.pkdel, { method: "DELETE" });
          await refreshPasskeys();
        } catch (e) { err.hidden = false; err.textContent = e.message; }
      };
    });
  }
  n.querySelector("#pkreg").onclick = async () => {
    const err = n.querySelector("#pkerr"); err.hidden = true;
    try {
      await registerPasskey(n.querySelector("#pkname").value.trim());
      await refreshPasskeys();
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  };
  n.querySelector("#en").onclick = async () => {
    const terr = n.querySelector("#terr"); terr.hidden = true;
    try {
      const code = String(n.querySelector("#code").value || "").replace(/\s+/g, "").replace(/\D/g, "");
      if (code.length !== 6) throw new Error("Bitte den 6-stelligen Code eingeben");
      await api("/api/totp/enable", { method: "POST", body: JSON.stringify({ code }) });
      ui.totpSecretPlain = "";
      location.reload();
    } catch (e) {
      terr.hidden = false;
      terr.textContent = e.message;
    }
  };

  n.querySelector("#lpw_save").onclick = async () => {
    const err = n.querySelector("#acc_err"); const ok = n.querySelector("#acc_ok");
    err.hidden = true; ok.hidden = true;
    try {
      const neu = n.querySelector("#lpw_new").value;
      const pwErr = localLoginPasswordError(neu);
      if (pwErr) throw new Error(pwErr);
      await api("/api/me/password", {
        method: "POST",
        body: JSON.stringify({
          current_password: n.querySelector("#lpw_cur").value,
          new_password: neu,
        }),
      });
      n.querySelector("#lpw_cur").value = "";
      n.querySelector("#lpw_new").value = "";
      paintStrength(n.querySelector("#lpw_new"));
      ok.hidden = false; ok.textContent = "Login-Passwort geändert.";
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  n.querySelector("#profile_save").onclick = async () => {
    const err = n.querySelector("#profile_err");
    const ok = n.querySelector("#profile_ok");
    err.hidden = true; ok.hidden = true;
    try {
      await api("/api/me/profile", {
        method: "PUT",
        body: JSON.stringify({
          display_name: n.querySelector("#profile_display").value.trim(),
          email: n.querySelector("#profile_email").value.trim(),
        }),
      });
      vault.me = await api("/api/me");
      n.querySelector("#profile_display").value = vault.me.display_name || "";
      n.querySelector("#profile_email").value = vault.me.email || "";
      ok.hidden = false;
      ok.textContent = "Einstellungen gespeichert.";
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    }
  };

  /** Seals a private key for the tenant's way of recovery. */
  async function recoveryMaterial(sk, params) {
    if ((vault.me?.recovery_mode || "user_kit") === "admin_escrow") {
      const vs = await api("/api/vault/status");
      if (!vs.escrow_public_key_b64) throw new Error("Escrow-Pubkey nicht verfügbar — Admin muss Escrow konfigurieren");
      return { kit: "", body: { escrow_envelope_b64: TVCrypto.b64enc(TVCrypto.sealForEscrow(sk, TVCrypto.b64dec(vs.escrow_public_key_b64))) } };
    }
    const kit = TVCrypto.randomKitSecret();
    const rec = await TVCrypto.sealWithRecoveryKit(sk, kit, params);
    const text = TVCrypto.b64enc(kit);
    kit.fill(0);
    return { kit: text, body: {
      encrypted_private_key_recovery_b64: TVCrypto.b64enc(rec.sealed),
      recovery_nonce_b64: TVCrypto.b64enc(rec.nonce),
      recovery_salt_b64: TVCrypto.b64enc(rec.salt),
    } };
  }

  n.querySelector("#mpw_save").onclick = async () => {
    const err = n.querySelector("#acc_err"); const ok = n.querySelector("#acc_ok");
    err.hidden = true; ok.hidden = true;
    try {
      const cur = n.querySelector("#mpw_cur").value;
      const neu = n.querySelector("#mpw_new").value;
      const pwErr = masterPasswordError(neu);
      if (pwErr) throw new Error(pwErr);
      const params = vault.params || await api("/api/vault/crypto-params");
      const keys = await api("/api/vault/keys");
      const sk = await TVCrypto.unlockPrivateKey(
        cur,
        TVCrypto.b64dec(keys.salt_b64),
        TVCrypto.b64dec(keys.encrypted_private_key_nonce_b64),
        TVCrypto.b64dec(keys.encrypted_private_key_b64),
        params
      );
      const sealed = await TVCrypto.sealPrivateKey(sk, neu, params);
      const body = {
        encrypted_private_key_b64: TVCrypto.b64enc(sealed.sealedPrivateKey),
        encrypted_private_key_nonce_b64: TVCrypto.b64enc(sealed.nonce),
        salt_b64: TVCrypto.b64enc(sealed.salt),
        argon2: params,
      };
      const recovery = await recoveryMaterial(sk, params);
      Object.assign(body, recovery.body);
      await postConfirmed("/api/vault/change-master", body);
      n.querySelector("#mpw_kit").value = recovery.kit; // only a stored kit is worth keeping
      sk.fill(0);
      if (vault.sk) vault.sk.fill(0);
      vault.sk = await TVCrypto.unlockPrivateKey(neu, sealed.salt, sealed.nonce, sealed.sealedPrivateKey, params);
      n.querySelector("#mpw_cur").value = "";
      n.querySelector("#mpw_new").value = "";
      paintStrength(n.querySelector("#mpw_new"));
      ok.hidden = false;
      ok.textContent = recovery.kit
        ? "Master-Passwort geändert. Recovery-Kit oben speichern (einmalig)."
        : "Master-Passwort geändert.";
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };

  async function showFingerprint() {
    const out = n.querySelector("#keyFingerprint");
    out.textContent = vault.sk
      ? await ui.fingerprintOfB64(TVCrypto.b64enc(TVCrypto.publicKeyFromSecret(vault.sk)))
      : "wird nach dem Entsperren angezeigt";
  }
  n.querySelector('[data-panel-tab="keys"]').addEventListener("click", () => showFingerprint().catch(() => {}));

  /** Seals all data keys of the user for newPub. */
  async function resealEnvelopes(oldSk, newPub, progress) {
    const { items } = await api("/api/vault/key-envelopes");
    const envelopes = [];
    const unreadable = [];
    for (const [i, it] of items.entries()) {
      if (i % 100 === 0) {
        progress(i, items.length);
        await new Promise((r) => setTimeout(r)); // keeps the page responsive
      }
      const id = { secret_id: it.secret_id, key_version: it.key_version };
      let dk;
      try {
        const e = it.envelope;
        dk = TVCrypto.openDataKeyEnvelope(TVCrypto.b64dec(e.ephemeral_pub_b64), TVCrypto.b64dec(e.nonce_b64), TVCrypto.b64dec(e.wrapped_dk_b64), oldSk);
      } catch (_) {
        unreadable.push(id);
        continue;
      }
      envelopes.push({ ...TVCrypto.envelopeToAPI(vault.me.user_id, TVCrypto.sealDataKeyForRecipient(dk, newPub, it.key_version)), ...id });
      dk.fill(0);
    }
    return { envelopes, unreadable };
  }

  /** Encrypts every secret the user manages with a new data key. */
  async function renewDataKeys(sk, progress) {
    const page = (offset) => api(`/api/secrets?limit=${vault.pageLimit}&offset=${offset}`).then(normalizeSecretsList);
    const ids = [];
    for (let seen = 0, total = 1; seen < total;) {
      const p = await page(seen);
      if (!p.items.length) break;
      seen += p.items.length;
      total = p.total;
      ids.push(...p.items.filter((it) => it.has_access).map((it) => it.id));
    }
    const result = { renewed: 0, foreign: 0, failed: 0 };
    for (const [i, id] of ids.entries()) {
      progress(i, ids.length);
      if (vault.sk !== sk) throw new Error("Der Vault wurde gesperrt.");
      try {
        const det = await ui.fetchSecretDetailWithRetry(id);
        if (det.my_capability !== "admin") { result.foreign++; continue; }
        await ui.renewDataKey(det);
        result.renewed++;
      } catch (e) {
        console.warn("Datenschlüssel nicht erneuert", id, e);
        result.failed++;
      }
    }
    return result;
  }

  n.querySelector("#rk_go").onclick = async () => {
    const err = n.querySelector("#acc_err");
    const status = n.querySelector("#rk_status");
    const btn = n.querySelector("#rk_go");
    err.hidden = n.querySelector("#acc_ok").hidden = true;
    btn.disabled = true;
    let done = "";
    try {
      if (vault.offlineMode || !vault.sk) throw new Error("Vault online entsperren");
      const input = n.querySelector("#rk_pw");
      const keys = await api("/api/vault/keys");
      const params = vault.params || await api("/api/vault/crypto-params");
      status.textContent = "Neues Schlüsselpaar wird erzeugt…";
      const oldSk = await TVCrypto.unlockPrivateKey(input.value, TVCrypto.b64dec(keys.salt_b64),
        TVCrypto.b64dec(keys.encrypted_private_key_nonce_b64), TVCrypto.b64dec(keys.encrypted_private_key_b64), keys.argon2 || params)
        .catch(() => { throw new Error("Master-Passwort falsch"); });
      const id = await TVCrypto.createIdentity(input.value, params);
      const recovery = await recoveryMaterial(id.secretKey, params);
      const sealed = await resealEnvelopes(oldSk, id.publicKey, (i, all) => {
        status.textContent = `Zugriffsschlüssel werden umgestellt: ${i}/${all}`;
      });
      oldSk.fill(0);
      await postConfirmed("/api/vault/renew-keys", {
        public_key_b64: TVCrypto.b64enc(id.publicKey),
        encrypted_private_key_b64: TVCrypto.b64enc(id.sealedPrivateKey),
        encrypted_private_key_nonce_b64: TVCrypto.b64enc(id.nonce),
        salt_b64: TVCrypto.b64enc(id.salt),
        argon2: params,
        ...recovery.body, ...sealed,
      });
      input.value = "";
      n.querySelector("#rk_kit").value = recovery.kit;
      n.querySelector("#rk_kitWrap").hidden = !recovery.kit;
      done = recovery.kit ? "Neues Schlüsselpaar aktiv, bitte das Recovery-Kit jetzt speichern." : "Neues Schlüsselpaar aktiv.";
      if (sealed.unreadable.length) done += ` ${sealed.unreadable.length} schon vorher unlesbare Zugriffsschlüssel blieben unverändert.`;
      if (!vault.sk) throw new Error("Der Vault wurde inzwischen gesperrt.");
      vault.sk.fill(0);
      vault.sk = id.secretKey;
      await showFingerprint();
      const res = await renewDataKeys(vault.sk, (i, all) => {
        status.textContent = `${done} Secrets werden neu verschlüsselt: ${i}/${all}`;
      });
      const count = (k) => (k === 1 ? "1 Secret" : `${k} Secrets`);
      done += ` ${count(res.renewed)} neu verschlüsselt.`;
      if (res.foreign) done += ` ${count(res.foreign)} von anderen Personen: Neu verschlüsseln kann dort nur, wer das Secret verwaltet.`;
      if (res.failed) done += ` Bei ${count(res.failed)} hat das nicht geklappt; bitte später noch einmal erneuern.`;
      await ui.refreshSecrets(true);
      if (vault.offlineCacheEnvelope) {
        await ui.syncOfflineSnapshot({ silent: true }).catch(() => {
          done += " Die Offline-Kopie dieses Geräts enthält noch den alten Schlüssel, bitte neu synchronisieren.";
        });
      }
      status.textContent = done;
    } catch (e) {
      status.textContent = done;
      err.hidden = false;
      err.textContent = done ? `${e.message} Nicht alle Secrets wurden neu verschlüsselt; bitte noch einmal erneuern.` : e.message;
    } finally {
      btn.disabled = false;
    }
  };
}
