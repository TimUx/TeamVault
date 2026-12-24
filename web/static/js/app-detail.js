// One secret: view, edit, earlier versions; trash and password check.
// Classic script: all files in js/ and app.js share one global scope.

function setupDetail(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, {
    closeSecretModal,
    loadTrash,
    runSecretCheck,
    remindExpiring,
    openSecret,
    renderDetailRecipients,
  });

  function closeSecretModal() {
    const panel = n.querySelector("#sdetail");
    if (panel) panel.hidden = true;
    if (!ui.shareEditorOpen) document.body.classList.remove("secret-modal-open");
    const editForm = n.querySelector("#deditForm");
    const dview = n.querySelector("#dview");
    if (editForm) editForm.hidden = true;
    if (dview) dview.hidden = false;
    const editSlots = n.querySelector("#eextraSlots");
    if (editSlots) editSlots.innerHTML = "";
    if (!ui.shareEditorOpen) {
      ui.currentSecret = null;
      ui.currentSecretPayload = null;
      ui.currentSecretTitle = "";
    }
  }

  n.querySelector("#sdetailClose").onclick = closeSecretModal;
  n.querySelector("#sdetailBackdrop").onclick = closeSecretModal;
  n.querySelector("#dcancel").onclick = () => {
    n.querySelector("#deditForm").hidden = true;
    n.querySelector("#dview").hidden = false;
  };
  n.querySelector("#edpwGen").onclick = () => {
    const len = Math.min(64, Math.max(12, parseInt(n.querySelector("#edpwLen").value, 10) || 20));
    const symbols = n.querySelector("#edpwSym").checked;
    n.querySelector("#edpw").type = "text";
    n.querySelector("#edpw").value = generatePassword(len, { symbols });
    paintStrength(n.querySelector("#edpw"));
  };
  n.querySelector("#edpwShow").onclick = () => {
    const inp = n.querySelector("#edpw");
    const show = inp.type === "password";
    inp.type = show ? "text" : "password";
    n.querySelector("#edpwShow").innerHTML = btnLabel("eye", show ? "Verbergen" : "Anzeigen");
  };
  n.querySelector("#eextraAddBtn").onclick = () => {
    const err = n.querySelector("#derr");
    err.hidden = true;
    try {
      const type = n.querySelector("#eextraAdd").value;
      if (!type) throw new Error("Feldtyp wählen");
      addExtraSlot(n.querySelector("#eextraSlots"), type);
      n.querySelector("#eextraAdd").value = "";
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    }
  };
  n.querySelector("#dedit").onclick = () => {
    if (!ui.currentSecret || !ui.currentSecretPayload) return;
    n.querySelector("#edtitle").value = ui.currentSecretTitle || "";
    n.querySelector("#eduser").value = ui.currentSecretPayload.username || "";
    n.querySelector("#edpw").value = ui.currentSecretPayload.password || "";
    paintStrength(n.querySelector("#edpw"));
    n.querySelector("#edpw").type = "password";
    n.querySelector("#edpwShow").innerHTML = btnLabel("eye", "Anzeigen");
    n.querySelector("#edtags").value = (ui.currentSecretPayload.tags || []).join(", ");
    n.querySelector("#eextraAdd").value = "";
    hydrateExtraSlots(n.querySelector("#eextraSlots"), ui.currentSecretPayload);
    n.querySelector("#dview").hidden = true;
    n.querySelector("#deditForm").hidden = false;
  };
  /** Encrypts a new state with the current key of the secret and stores it. */
  async function putSecret(base, title, payload) {
    const kv = base.key_version;
    const dk = openDKFromEnvelope(base.envelope);
    let titleEnc, bodyEnc;
    try {
      titleEnc = await TVCrypto.encryptTitle(title, dk, kv);
      bodyEnc = await TVCrypto.encryptPayload(new TextEncoder().encode(JSON.stringify(payload)), dk, kv);
    } finally {
      dk.fill(0);
    }
    await api("/api/secrets/" + base.id, {
      method: "PUT",
      body: JSON.stringify({
        title_ciphertext_b64: TVCrypto.b64enc(titleEnc.ciphertext),
        title_nonce_b64: TVCrypto.b64enc(titleEnc.nonce),
        ciphertext_b64: TVCrypto.b64enc(bodyEnc.ciphertext),
        nonce_b64: TVCrypto.b64enc(bodyEnc.nonce),
        key_version: kv,
        base_revision: base.revision,
      }),
    });
  }

  ui.formatTime = (iso) => new Date(iso).toLocaleString("de-DE", { dateStyle: "medium", timeStyle: "short" });
  const formatDay = (iso) => new Date(iso).toLocaleDateString("de-DE", { dateStyle: "medium" });

  // --- Earlier versions of the open secret ---

  function resetVersions() {
    const box = n.querySelector("#dversions");
    box.open = false;
    box.hidden = true;
    n.querySelector("#dversionList").replaceChildren();
  }

  async function decryptVersion(v) {
    if (!v.envelope) return null; // encrypted before the user got access
    const dk = openDKFromEnvelope(v.envelope);
    try {
      const title = await TVCrypto.decryptTitle(
        TVCrypto.b64dec(v.title_ciphertext_b64), TVCrypto.b64dec(v.title_nonce_b64), dk, v.key_version);
      const pt = await TVCrypto.decryptPayload(
        TVCrypto.b64dec(v.ciphertext_b64), TVCrypto.b64dec(v.nonce_b64), dk, v.key_version);
      return { title, payload: normalizeSecretPayload(JSON.parse(new TextDecoder().decode(pt))) };
    } finally {
      dk.fill(0);
    }
  }

  /** Names what differs between an earlier state and the one shown now. */
  function versionChanges(old) {
    const now = ui.currentSecretPayload;
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    const extras = (p) => p.extra.map((e) => [e.type, e.label, e.value]);
    return [
      old.title !== ui.currentSecretTitle && "Titel",
      old.payload.username !== now.username && "Benutzer",
      old.payload.password !== now.password && "Passwort",
      !same(old.payload.urls, now.urls) && "Website",
      old.payload.totp_seed !== now.totp_seed && "2FA-Schlüssel",
      old.payload.notes !== now.notes && "Notizen",
      !same(old.payload.tags, now.tags) && "Tags",
      !same(extras(old.payload), extras(now)) && "weitere Felder",
    ].filter(Boolean);
  }

  function versionFieldsHtml(old) {
    const p = old.payload;
    return fieldRow("Titel", old.title) + fieldRow("Benutzer", p.username) + fieldRow("Passwort", p.password) +
      p.urls.map((u) => fieldRow("Website", u)).join("") +
      (p.totp_seed ? fieldRow("2FA-Schlüssel", p.totp_seed) : "") +
      (p.notes ? fieldRow("Notizen", p.notes, { multiline: true }) : "") +
      (p.tags.length ? fieldRow("Tags", p.tags.join(", "), { copy: false }) : "") +
      p.extra.map((e) => fieldRow(e.label, e.value, { multiline: isMultilineExtraType(e.type) })).join("");
  }

  async function loadVersions() {
    const box = n.querySelector("#dversionList");
    const secret = ui.currentSecret;
    box.textContent = "Versionen werden geladen…";
    try {
      const { items } = await api("/api/secrets/" + secret.id + "/versions");
      const states = [];
      for (const v of items) states.push(await decryptVersion(v).catch(() => null));
      if (ui.currentSecret !== secret) return;
      box.replaceChildren();
      if (!items.length) box.textContent = "Noch keine früheren Versionen. Sie entstehen beim Bearbeiten.";
      items.forEach((v, i) => {
        const old = states[i];
        const by = v.replaced_by_username ? ` von ${v.replaced_by_username}` : "";
        const changes = old ? versionChanges(old) : [];
        const info = !old ? "Nicht lesbar: Sie hatten damals noch keinen Zugriff."
          : changes.length ? `Unterschied zu heute: ${changes.join(", ")}` : "Inhalt wie heute";
        const row = el(`<div class="version-row">
          <div class="list-row">
            <div class="list-row-main"><strong>Bis ${ui.escHtml(ui.formatTime(v.replaced_at))}</strong>
              <div class="hint">Ersetzt${ui.escHtml(by)} · ${ui.escHtml(info)}</div></div>
            <div class="row row-compact" ${old ? "" : "hidden"}>
              <button type="button" class="btn-ghost btn-sm" data-show aria-expanded="false">Anzeigen</button>
              <button type="button" class="btn-ghost btn-sm" data-restore>Wiederherstellen</button>
            </div>
          </div>
          <div class="secret-fields" hidden></div></div>`);
        const fields = row.querySelector(".secret-fields");
        const show = row.querySelector("[data-show]");
        show.onclick = () => {
          fields.hidden = !fields.hidden;
          show.textContent = fields.hidden ? "Anzeigen" : "Verbergen";
          show.setAttribute("aria-expanded", String(!fields.hidden));
          fields.innerHTML = fields.hidden ? "" : versionFieldsHtml(old);
          fields.querySelectorAll(".copy-btn[data-copy]").forEach((btn) => {
            btn.onclick = async () => { await copyText(decodeURIComponent(btn.dataset.copy)); flashCopy(btn); };
          });
        };
        row.querySelector("[data-restore]").onclick = async () => {
          if (!confirm(`Fassung bis ${ui.formatTime(v.replaced_at)} wiederherstellen?\n\nDie heutige Fassung bleibt unter „Frühere Versionen“ erhalten.`)) return;
          const err = n.querySelector("#derr"); err.hidden = true;
          try {
            await putSecret(secret, old.title, old.payload);
            await ui.refreshSecrets(true);
            await openSecret(secret.id);
          } catch (e) {
            err.hidden = false;
            err.textContent = e.code === "edit_conflict"
              ? "Nicht wiederhergestellt: Das Secret wurde inzwischen geändert. Bitte schließen und neu öffnen." : e.message;
          }
        };
        box.append(row);
      });
    } catch (e) {
      if (ui.currentSecret === secret) box.textContent = e.message;
    }
  }
  n.querySelector("#dversions").ontoggle = (ev) => { if (ev.target.open) loadVersions(); };

  // --- Trash ---

  async function loadTrash() {
    const locks = vault.lockCount;
    const box = n.querySelector("#trashList");
    const err = n.querySelector("#trashErr"); err.hidden = true;
    const act = (fn) => async () => {
      err.hidden = true;
      try { await fn(); } catch (e) { err.hidden = false; err.textContent = e.message; }
    };
    try {
      const { items, retention_days: days } = await api("/api/trash");
      setHintBox(n.querySelector("#trashHint"), `Gelöschte Secrets lassen sich ${days === 1 ? "einen Tag" : days + " Tage"} lang wiederherstellen. Freigaben bleiben dabei erhalten. Danach werden sie endgültig gelöscht.`);
      await ui.decryptListTitles(items.map((it) => Object.assign(it, { has_access: true })));
      assertStillOpen(locks);
      box.replaceChildren();
      if (!items.length) box.append(el(`<p class="hint">Der Papierkorb ist leer.</p>`));
      items.sort((a, b) => b.deleted_at.localeCompare(a.deleted_at));
      for (const it of items) {
        const title = it._title || it.id;
        const by = it.deleted_by_username ? ` von ${it.deleted_by_username}` : "";
        const row = el(`<div class="list-row">
          <div class="list-row-main"><strong>${ui.escHtml(title)}</strong>
            <div class="hint">Gelöscht am ${ui.escHtml(formatDay(it.deleted_at) + by)} · endgültig ab ${ui.escHtml(formatDay(it.purge_at))}</div></div>
          <div class="row row-compact">
            <button type="button" class="btn-ghost btn-sm" data-restore aria-label="${ui.escHtml(title)} wiederherstellen">Wiederherstellen</button>
            <button type="button" class="btn-danger btn-sm" data-purge aria-label="${ui.escHtml(title)} endgültig löschen">Endgültig löschen</button>
          </div></div>`);
        row.querySelector("[data-restore]").onclick = act(async () => {
          await api(`/api/trash/${it.id}/restore`, { method: "POST", body: "{}" });
          announceA11y(`${title} wiederhergestellt`);
          await loadTrash();
          await ui.refreshSecrets(true);
        });
        row.querySelector("[data-purge]").onclick = act(async () => {
          if (!confirm(`„${title}“ endgültig löschen? Das lässt sich nicht rückgängig machen.`)) return;
          await api("/api/trash/" + it.id, { method: "DELETE" });
          await loadTrash();
        });
        box.append(row);
      }
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  }

  // --- Password check and expiry reminder ---

  const CHECK_ON_UNLOCK_MAX = 500;

  /** Decrypts up to `max` own entries, independent of what the list has loaded. */
  async function decryptedEntries(max) {
    const key = vault.sk;
    const known = new Map(vault.secretsCache.map((it) => [it.id, it]));
    let items = [];
    let total = 0;
    if (vault.offlineMode) {
      items = vault.secretsCache.slice(0, max);
      total = vault.secretsCache.length;
    } else {
      do {
        const page = normalizeSecretsList(await api(`/api/secrets?limit=${vault.pageLimit}&offset=${items.length}`));
        total = page.total;
        if (!page.items.length) break;
        items = items.concat(page.items);
      } while (items.length < Math.min(total, max) && vault.sk === key);
    }
    // Entries of others that an administrator merely sees in the list do not count.
    const own = items.slice(0, max).filter((it) => it.has_access);
    const out = [];
    await mapPool(own, 4, async (it) => {
      if (vault.sk !== key) return;
      try {
        const cached = known.get(it.id);
        const use = cached?._payload && cached.updated_at === it.updated_at ? cached : it;
        if (!use._title) await ui.decryptListTitles([use]);
        out.push({ id: it.id, title: use._title || it.id, updated_at: it.updated_at, payload: await ui.loadSecretPayload(use) });
      } catch (_) {}
    });
    if (!key || vault.sk !== key) throw new Error("Der Vault wurde gesperrt.");
    return { entries: out, unreadable: own.length - out.length, unchecked: Math.max(0, total - items.slice(0, max).length) };
  }

  async function runSecretCheck({ leaks = false } = {}) {
    const locks = vault.lockCount;
    const status = n.querySelector("#checkStatus");
    const box = n.querySelector("#checkList");
    const btn = n.querySelector("#checkRun");
    const leakBtn = n.querySelector("#checkLeaks");
    const source = vault.offlineMode ? "off" : vault.policy?.breach_check || "off";
    leakBtn.hidden = source === "off";
    n.querySelector("#checkLeaksHint").hidden = source === "off";
    n.querySelector("#checkLeaksHint").textContent = source === "online"
      ? "Der Abgleich mit Datenlecks nutzt den Online-Dienst Have I Been Pwned. Dorthin geht über den TeamVault-Server nur ein kurzer Teil des Hash-Werts (5 von 40 Zeichen), nie das Passwort."
      : "Der Abgleich mit Datenlecks nutzt eine Liste auf Ihrem TeamVault-Server. Dorthin geht nur ein kurzer Teil des Hash-Werts (5 von 40 Zeichen), nie das Passwort.";
    if (btn.disabled) return;
    btn.disabled = leakBtn.disabled = true;
    status.textContent = "Einträge werden geprüft…";
    box.replaceChildren();
    try {
      const { entries, unreadable } = await decryptedEntries(Infinity);
      let leaked;
      if (leaks) {
        status.textContent = "Passwörter werden mit bekannten Datenlecks abgeglichen…";
        leaked = await TVSecretCheck.findLeaked(entries.map((e) => e.payload?.password),
          async (prefix) => (await api("/api/breach/range/" + prefix)).suffixes);
      }
      assertStillOpen(locks);
      const found = TVSecretCheck.check(entries, Date.now(), leaked);
      const checked = entries.length === 1 ? "1 Eintrag" : `${entries.length} Einträge`;
      status.textContent = (found.length
        ? `${checked} geprüft, ${found.length} davon mit Hinweisen.`
        : `${checked} geprüft, keine Auffälligkeiten gefunden.`) +
        (leaks ? " Der Abgleich mit Datenlecks ist enthalten." : "") +
        (unreadable ? ` ${unreadable} konnten nicht gelesen werden.` : "");
      for (const f of found) {
        const row = el(`<div class="list-row">
          <div class="list-row-main"><strong>${ui.escHtml(f.title)}</strong>
            <div class="tags">${f.findings.map((x) => `<span class="tag check-${x.kind}">${ui.escHtml(x.text)}</span>`).join("")}</div></div>
          <button type="button" class="btn-ghost btn-sm" aria-label="${ui.escHtml(f.title)} öffnen">Öffnen</button></div>`);
        row.querySelector("button").onclick = () => {
          ui.navigateTo("vault:mine");
          openSecret(f.id);
        };
        box.append(row);
      }
      showExpiryBanner(found, 0);
    } catch (e) {
      status.textContent = e.message;
    } finally {
      btn.disabled = leakBtn.disabled = false;
    }
  }
  n.querySelector("#checkRun").onclick = () => runSecretCheck();
  n.querySelector("#checkLeaks").onclick = () => runSecretCheck({ leaks: true });
  n.querySelector("#expiryBannerOpen").onclick = () => ui.navigateTo("vault:check");

  function showExpiryBanner(found, unchecked) {
    const due = found.map((f) => f.findings.find((x) => x.kind === "expiry")).filter(Boolean);
    const gone = due.filter((x) => x.days < 0).length;
    const soon = due.length - gone;
    const parts = [
      gone && `${gone} ${gone === 1 ? "Eintrag ist" : "Einträge sind"} abgelaufen`,
      soon && `${soon} ${soon === 1 ? "Eintrag läuft" : "Einträge laufen"} in den nächsten ${TVSecretCheck.EXPIRY_NOTICE_DAYS} Tagen ab`,
    ].filter(Boolean);
    n.querySelector("#expiryBanner").hidden = !parts.length;
    n.querySelector("#expiryBannerText").textContent = parts.join(", ") + "." +
      (unchecked ? ` ${unchecked} weitere Einträge wurden nicht geprüft.` : "");
  }

  async function remindExpiring() {
    const { entries, unchecked } = await decryptedEntries(CHECK_ON_UNLOCK_MAX);
    showExpiryBanner(TVSecretCheck.check(entries), unchecked);
  }

  n.querySelector("#dsave").onclick = async () => {
    const err = n.querySelector("#derr"); err.hidden = true;
    try {
      if (!ui.currentSecret || !vault.sk) throw new Error("Kein Secret geladen");
      const title = n.querySelector("#edtitle").value.trim();
      if (!title) throw new Error("Titel erforderlich");
      const payload = normalizeSecretPayload(collectPayloadFromSlots(n.querySelector("#eextraSlots"), {
        username: n.querySelector("#eduser").value,
        password: n.querySelector("#edpw").value,
        tagsInput: n.querySelector("#edtags").value,
      }));
      const save = (base) => putSecret(base, title, payload);
      try {
        await save(ui.currentSecret);
      } catch (e) {
        if (e.code !== "edit_conflict") throw e;
        const latest = await api("/api/secrets/" + ui.currentSecret.id);
        if (!confirm("Dieses Secret wurde geändert, während Sie es bearbeitet haben.\n\nOK: Ihre Fassung speichern und die andere Änderung überschreiben.\nAbbrechen: nichts speichern, Ihre Eingaben bleiben im Formular.")) {
          throw new Error("Nicht gespeichert: Das Secret wurde inzwischen geändert. Zum Ansehen der neuen Fassung das Secret schließen und neu öffnen.");
        }
        await save(latest);
      }
      n.querySelector("#deditForm").hidden = true;
      n.querySelector("#dview").hidden = false;
      await ui.refreshSecrets(true);
      await openSecret(ui.currentSecret.id);
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  };

  async function openSecret(id) {
    const locks = vault.lockCount;
    const err = n.querySelector("#derr"); err.hidden = true;
    const panel = n.querySelector("#sdetail");
    panel.hidden = false;
    n.querySelector("#deditForm").hidden = true;
    n.querySelector("#dview").hidden = false;
    document.body.classList.add("secret-modal-open");
    if (vault.totpTimer) {
      clearInterval(vault.totpTimer);
      vault.totpTimer = null;
    }
    resetVersions();
    ["#dedit", "#sdel", "#sExportOne"].forEach((sel) => {
      const el = n.querySelector(sel);
      if (el) el.hidden = false;
    });
    const accessPanel = n.querySelector("#accessPanel");
    if (accessPanel) accessPanel.hidden = false;
    try {
      let det;
      if (vault.offlineMode && vault.offlineSnapshot) {
        det = (vault.offlineSnapshot.secrets || []).find((s) => s.id === id);
        if (!det) throw new Error("Secret nicht in Offline-Kopie");
      } else {
        det = await api("/api/secrets/" + id);
      }
      ui.currentSecret = det;
      const dk = openDKFromEnvelope(det.envelope);
      const kv = det.key_version;
      const title = await TVCrypto.decryptTitle(
        TVCrypto.b64dec(det.title_ciphertext_b64),
        TVCrypto.b64dec(det.title_nonce_b64),
        dk, kv
      );
      const pt = await TVCrypto.decryptPayload(
        TVCrypto.b64dec(det.ciphertext_b64),
        TVCrypto.b64dec(det.nonce_b64),
        dk, kv
      );
      const payload = normalizeSecretPayload(JSON.parse(new TextDecoder().decode(pt)));
      dk.fill(0);
      assertStillOpen(locks);
      ui.applyReadOnlyFavorite(det, payload);
      ui.currentSecretPayload = payload;
      ui.currentSecretTitle = title;
      n.querySelector("#dtitle").textContent = (payload.favorite ? "★ " : "") + title;
      const tags = payload.tags;
      const fields = n.querySelector("#dfields");
      const totpSeed = payload.totp_seed || "";
      let html =
        fieldRow("Benutzer", payload.username || "") +
        fieldRow("Passwort", payload.password || "", { mask: true });
      payload.urls.forEach((u, i) => {
        html += fieldRow(payload.urls.length > 1 ? `Website ${i + 1}` : "Website", u);
      });
      if (totpSeed) {
        html += `<div class="secret-field totp-live" id="dtotpLive">
              <div class="sf-label">2FA-Code</div>
              <div class="sf-value mono"><span id="dtotpCode">······</span>
                <span class="hint" id="dtotpLeft"></span></div>
              <button type="button" class="copy-btn" id="dtotpCopy" aria-label="2FA-Code kopieren">${icon("copy")}<span>Kopieren</span></button>
            </div>`;
        html += fieldRow("2FA-Schlüssel", totpSeed, { mask: true });
      }
      if (payload.notes) html += fieldRow("Notizen", payload.notes, { multiline: true });
      if (tags.length) {
        html += `<div class="secret-field"><div class="sf-label">Tags</div><div class="sf-value"><div class="tags">${
          tags.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join("")
        }</div></div><span></span></div>`;
      }
      if (payload.favorite) html += fieldRow("Favorit", "ja", { copy: false });
      payload.extra.forEach((ex) => {
        const days = ex.type === "expiry" ? TVSecretCheck.daysUntil(ex.value, Date.now()) : null;
        if (days !== null) {
          html += fieldRow("Ablaufdatum", `${ex.value.split("-").reverse().join(".")} (${TVSecretCheck.expiryText(days)})`, { copy: false });
          return;
        }
        const multiline = isMultilineExtraType(ex.type);
        const mask = isSecretExtraType(ex.type);
        const dl = extraSupportsFile(ex.type);
        html += fieldRow(ex.label || ex.type, ex.value || "", {
          mask,
          multiline,
          download: dl,
          filename: (ex.label || ex.type || "download").replace(/\s+/g, "_") + ".txt",
        });
      });
      fields.innerHTML = html;
      fields.querySelectorAll(".copy-btn[data-copy]").forEach((btn) => {
        btn.onclick = async () => {
          await copyText(decodeURIComponent(btn.dataset.copy));
          flashCopy(btn);
        };
      });
      fields.querySelectorAll(".copy-btn[data-download]").forEach((btn) => {
        btn.onclick = () => {
          const text = decodeURIComponent(btn.dataset.download);
          const name = decodeURIComponent(btn.dataset.dlname || "download.txt");
          downloadText(name, text);
          flashCopy(btn);
        };
      });
      const pwField = fields.querySelectorAll(".secret-field")[1];
      if (pwField && payload.password) {
        const val = pwField.querySelector(".sf-value");
        const actions = pwField.querySelector(".sf-actions") || pwField;
        const reveal = document.createElement("button");
        reveal.type = "button";
        reveal.className = "copy-btn copy-btn-icon";
        reveal.innerHTML = icon("eye");
        reveal.title = "Anzeigen";
        reveal.setAttribute("aria-label", "Anzeigen");
        let shown = false;
        reveal.onclick = () => {
          shown = !shown;
          val.textContent = shown ? payload.password : "••••••••";
          reveal.innerHTML = icon(shown ? "eyeOff" : "eye");
          reveal.title = shown ? "Verbergen" : "Anzeigen";
          reveal.setAttribute("aria-label", shown ? "Verbergen" : "Anzeigen");
        };
        actions.appendChild(reveal);
      }
      fields.querySelectorAll(".secret-field").forEach((sf) => {
        if (!sf.querySelector(".sf-value.masked")) return;
        const label = sf.querySelector(".sf-label")?.textContent || "";
        if (label === "Passwort" || label === "Benutzer") return;
        const valEl = sf.querySelector(".sf-value");
        const btn = sf.querySelector(".copy-btn[data-copy]");
        if (!btn || !valEl) return;
        const raw = decodeURIComponent(btn.dataset.copy || "");
        if (!raw) return;
        const reveal = document.createElement("button");
        reveal.type = "button";
        reveal.className = "copy-btn copy-btn-icon";
        reveal.innerHTML = icon("eye");
        reveal.title = "Anzeigen";
        reveal.setAttribute("aria-label", "Anzeigen");
        let shown = false;
        reveal.onclick = () => {
          shown = !shown;
          valEl.textContent = shown ? raw : "••••••••";
          reveal.innerHTML = icon(shown ? "eyeOff" : "eye");
          reveal.title = shown ? "Verbergen" : "Anzeigen";
          reveal.setAttribute("aria-label", shown ? "Verbergen" : "Anzeigen");
        };
        (sf.querySelector(".sf-actions") || sf).appendChild(reveal);
      });
      if (totpSeed) {
        const codeEl = fields.querySelector("#dtotpCode");
        const leftEl = fields.querySelector("#dtotpLeft");
        const copyBtn = fields.querySelector("#dtotpCopy");
        let lastCode = "";
        const tick = async () => {
          try {
            lastCode = await totpNow(totpSeed);
            if (codeEl) codeEl.textContent = lastCode || "—";
            if (leftEl) leftEl.textContent = lastCode ? ` · ${totpSecondsLeft()}s` : "";
          } catch {
            if (codeEl) codeEl.textContent = "—";
          }
        };
        await tick();
        assertStillOpen(locks);
        vault.totpTimer = setInterval(tick, 1000);
        if (copyBtn) {
          copyBtn.onclick = async () => {
            if (!lastCode) return;
            await copyText(lastCode);
            flashCopy(copyBtn);
          };
        }
      }
      renderDetailRecipients(det);
      const editBtn = n.querySelector("#dedit");
      const delBtn = n.querySelector("#sdel");
      const exportOne = n.querySelector("#sExportOne");
      const accessPanel = n.querySelector("#accessPanel");
      const offlineDetail = !!vault.offlineMode;
      if (exportOne) exportOne.hidden = offlineDetail;
      if (accessPanel) accessPanel.hidden = offlineDetail;
      if (offlineDetail) {
        if (editBtn) editBtn.hidden = true;
        if (delBtn) delBtn.hidden = true;
      } else {
        await ui.renderAccessPanel("detail");
        renderDetailRecipients(det, vault.secretAccess);
      }
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  }

  /** Who can open the secret, by name. `access` is missing while offline. */
  function renderDetailRecipients(det, access) {
    const drec = n.querySelector("#drec");
    if (!drec) return;
    const label = (v) => (typeof v === "string" ? v : v?.username || v?.name || "");
    const users = (access?.shared_users || det.shared_users || []).map(label).filter(Boolean);
    const groups = (access?.shared_groups || det.shared_groups || []).map(label).filter(Boolean);
    const chips = [
      ...users.map((u) => `<span class="tag">Benutzer: ${ui.escHtml(u)}</span>`),
      ...groups.map((g) => `<span class="tag">Gruppe: ${ui.escHtml(g)}</span>`),
    ].join("");
    const total = new Set(det.recipients || []).size;
    const reach = total > 1 ? ` · ${total} Personen haben Zugriff` : "";
    drec.innerHTML = chips
      ? `<span class="detail-rec-head">Geteilt${reach}</span><div class="detail-rec-body"><div class="tags detail-rec-tags">${chips}</div></div>`
      : `<span class="detail-rec-head">${det.visibility === "shared" || total > 1 ? `Geteilt${reach}` : "Privat · nur Sie haben Zugriff"}</span>`;
  }

  n.querySelector("#sdel").onclick = async () => {
    if (!confirm("Secret in den Papierkorb verschieben? Freigegebene Personen verlieren den Zugriff, bis es wiederhergestellt wird.")) return;
    const id = ui.currentSecret.id;
    await api("/api/secrets/" + id, { method: "DELETE" });
    removeUserFavorite(id);
    closeSecretModal();
    document.body.classList.remove("secret-modal-open");
    await ui.refreshSecrets(true);
  };
}
