// Create, import, export and personal backup.
// Classic script: all files in js/ and app.js share one global scope.

function setupTransfer(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, {
    ensureAllSecretsLoaded,
    downloadBlob,
    resetCreateForm,
    resetImportUi,
  });

  async function ensureAllSecretsLoaded() {
    if (vault.offlineMode) return;
    await ui.refreshSecrets();
  }

  async function collectDecryptedExportItems(ids) {
    const locks = vault.lockCount;
    const want = ids && ids.length ? new Set(ids) : null;
    const items = [];
    let missing = 0;
    for (const it of vault.secretsCache) {
      if (want && !want.has(it.id)) continue;
      if (!it.has_access || !it.envelope) continue;
      try {
        const { title, payload: raw } = await decryptSecret(it.id, await api("/api/secrets/" + it.id));
        const payload = normalizeSecretPayload(raw);
        items.push({ title, payload: mergeFolderIntoTags(payload, it.collection_id) });
      } catch (_) {
        missing++;
      }
      assertStillOpen(locks); // never offer a partial export as a complete one
    }
    if (missing && !confirm(`${missing} von ${missing + items.length} Secrets konnten nicht gelesen werden und fehlen in der Datei. Trotzdem speichern?`)) {
      throw new Error("Abgebrochen. Es wurde keine Datei gespeichert.");
    }
    return items;
  }

  function downloadBlob(filename, data, mime) {
    const blob = new Blob([data], { type: mime || "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function selectedExportIds() {
    const visible = ui.filterVisibleSecrets();
    if (vault.selectedIds.size) {
      return visible.filter((it) => vault.selectedIds.has(it.id) && it.has_access).map((it) => it.id);
    }
    return visible.filter((it) => it.has_access).map((it) => it.id);
  }

  function exportOptions(count, format) {
    const { name, ext } = EXPORT_FORMATS[format];
    const armor = format === "pgp" && vault.policy?.export_public_key;
    const label = format === "backup" ? "Backup-Passwort" : "Dateipasswort";
    return new Promise((resolve) => {
      const dialog = el(`<dialog class="panel reauth-dialog" aria-labelledby="backupHeading">
        <form novalidate>
          <h2 id="backupHeading">${name} (.${ext}) exportieren</h2>
          <p>Sie exportieren ${count === 1 ? "einen Eintrag" : count + " Einträge"}.</p>
          ${format === "zip" ? `<label for="export_content">Inhalt des Archivs</label>
            <select id="export_content">
              <option value="zip-json">TeamVault JSON mit Zusatzfeldern</option>
              <option value="zip-csv">Tabelle (CSV)</option>
            </select>
            <p class="hint">Zum Öffnen benötigen Sie ein Programm mit AES-Unterstützung, z. B. 7-Zip. Entpackte Dateien sind unverschlüsselt.</p>` : ""}
          ${format === "pgp" ? '<p class="hint">Enthält TeamVault JSON mit allen Zusatzfeldern.</p>' : ""}
          ${armor ? `<label for="export_recipient">Verschlüsselung</label>
            <select id="export_recipient">
              <option value="pgp">Eigenes Passwort</option>
              <option value="pgp-key">Öffentlicher Schlüssel der Organisation</option>
            </select>
            <div id="export_recipient_info" hidden>
              <p>Nur mit dem zugehörigen privaten Schlüssel lässt sich die Datei öffnen. Prüfen Sie den Fingerabdruck vor dem Export.</p>
              <p class="export-fingerprint"></p>
            </div>` : ""}
          <div id="export_password">
            <p class="hint">Wählen Sie mindestens 12 Zeichen und bewahren Sie das Passwort getrennt von der Datei auf.</p>
            <label for="bak_pw">${label}</label>
            <input id="bak_pw" type="password" data-strength autocomplete="new-password" required minlength="12" autofocus aria-describedby="bak_problem" />
            <div class="export-password-tools">
              <button type="button" class="btn-ghost btn-sm" id="bak_gen">Generieren</button>
              <button type="button" class="btn-ghost btn-sm" id="bak_show">Anzeigen</button>
              <button type="button" class="btn-ghost btn-sm btn-with-ico" id="bak_copy">${btnLabel("copy", "Kopieren")}</button>
            </div>
            <label for="bak_pw2">${label} wiederholen</label>
            <input id="bak_pw2" type="password" autocomplete="new-password" required aria-describedby="bak_problem" />
          </div>
          <p id="bak_problem" class="error" role="alert"></p>
          <div class="row">
            <button class="btn-accent" type="submit">Herunterladen</button>
            <button class="btn-ghost" type="button" id="bak_cancel">Abbrechen</button>
          </div>
        </form></dialog>`);
      const form = dialog.querySelector("form");
      const password = form.querySelector("#bak_pw");
      const repeat = form.querySelector("#bak_pw2");
      const problem = form.querySelector("#bak_problem");
      const mode = form.querySelector("#export_recipient");
      const submit = form.querySelector('[type="submit"]');
      const show = form.querySelector("#bak_show");
      let accepted = null;
      let key = null;
      function reveal(visible) {
        password.type = visible ? "text" : "password";
        show.textContent = visible ? "Verbergen" : "Anzeigen";
      }
      show.onclick = () => reveal(password.type === "password");
      form.querySelector("#bak_gen").onclick = () => {
        password.value = generatePassword(28);
        repeat.value = "";
        reveal(true);
        paintStrength(password);
        problem.textContent = "";
        password.select();
      };
      form.querySelector("#bak_copy").onclick = async (e) => {
        if (!password.value) return;
        try {
          await copyText(password.value);
          flashCopy(e.target.closest("button"));
        } catch { problem.textContent = "Kopieren nicht möglich. Bitte das Passwort manuell kopieren."; }
      };
      if (mode) mode.onchange = async () => {
        const useKey = mode.value === "pgp-key";
        form.querySelector("#export_password").hidden = useKey;
        const info = form.querySelector("#export_recipient_info");
        info.hidden = !useKey;
        problem.textContent = "";
        submit.disabled = useKey;
        if (!useKey) return;
        try {
          key = await TVEncryptedExport.recipient(armor);
          info.querySelector(".export-fingerprint").textContent = key.getFingerprint().toUpperCase().match(/.{1,4}/g).join(" ");
          submit.disabled = false;
        } catch (e) { if (mode.value === "pgp-key") problem.textContent = e.message; }
      };
      form.onsubmit = (event) => {
        event.preventDefault();
        if (mode?.value === "pgp-key") {
          if (!key || submit.disabled) return;
          accepted = { format: "pgp-key", key, armor };
        } else {
          const short = password.value.length < 12;
          password.removeAttribute("aria-invalid");
          repeat.removeAttribute("aria-invalid");
          if (short || password.value !== repeat.value) {
            const field = short ? password : repeat;
            problem.textContent = short ? "Bitte mindestens 12 Zeichen eingeben." : "Die Passwörter stimmen nicht überein.";
            field.setAttribute("aria-invalid", "true");
            field.focus();
            return;
          }
          accepted = { format: form.querySelector("#export_content")?.value || format, password: password.value };
        }
        dialog.close();
      };
      form.querySelector("#bak_cancel").onclick = () => dialog.close();
      dialog.onclose = () => {
        form.reset();
        dialog.remove();
        resolve(accepted);
      };
      document.body.appendChild(dialog);
      dialog.showModal();
    });
  }

  async function exportData(items, options) {
    const { format, password, key } = options;
    const json = (obj) => JSON.stringify(obj, null, 2);
    switch (format) {
      case "backup": return json(await TVVaultIO.wrapBackup(TVVaultIO.toTeamVaultJSON(items), password, vault.params || {}));
      case "kdbx": return TVKeePass.toKDBX(items, password);
      case "bitwarden-encrypted": return json(await TVEncryptedExport.bitwarden(items, password));
      case "pgp":
      case "pgp-key": return TVEncryptedExport.pgp(items, password, key);
      case "zip-json":
      case "zip-csv": return TVEncryptedExport.archive(items, password, format === "zip-csv");
      case "xml": return TVKeePass.toXML(items);
      case "csv": return TVVaultIO.toCSV(items);
      case "bitwarden": return json(TVVaultIO.toBitwardenJSON(items));
      case "teamvault": return json(TVVaultIO.toTeamVaultJSON(items));
      default: throw new Error("Unbekanntes Format");
    }
  }

  async function runExport(ids, format, single = false) {
    if (!ids.length) throw new Error("Keine Einträge zum Export");
    const locks = vault.lockCount;
    const { name, ext, encrypted } = EXPORT_FORMATS[format];
    let options = { format };
    if (encrypted) {
      options = await exportOptions(ids.length, format);
      if (!options || locks !== vault.lockCount) return 0;
    } else {
      if (vault.policy?.block_plain_exports) throw new Error("Ihre Organisation erlaubt nur verschlüsselte Exporte.");
      const scope = ids.length === 1 ? "Diesen Eintrag" : vault.selectedIds.size
        ? `${ids.length} ausgewählte Einträge` : `Alle ${ids.length} passenden Einträge`;
      if (!confirm(`${scope} als ${name} (.${ext}) exportieren? Die Datei enthält Passwörter im Klartext. Bitte sicher ablegen und danach löschen.`)) return 0;
    }
    const items = await collectDecryptedExportItems(ids);
    if (!items.length) throw new Error("Keine Einträge zum Export");
    const data = await exportData(items, options);
    const request = { format: options.format, count: items.length };
    if (options.key) request.key_sha256 = await TVEncryptedExport.keyHash(options.armor);
    assertStillOpen(locks);
    const audit = await api("/api/vault/export", { method: "POST", body: JSON.stringify(request) });
    assertStillOpen(locks);
    if (audit.allowed !== true) throw new Error("Export wurde nicht freigegeben.");
    const base = format === "backup" ? "teamvault-backup" : single ? "teamvault-secret" : "teamvault-export";
    const mime = { json: "application/json", tvbak: "application/json", xml: "application/xml", csv: "text/csv", zip: "application/zip", gpg: "application/pgp-encrypted" };
    downloadBlob(base + "." + ext, data, mime[ext] || "application/octet-stream");
    return items.length;
  }

  n.querySelectorAll("#sActionsWrap [data-export]").forEach((button) => {
    button.onclick = async () => {
      try {
        await ui.ensureFilterReady();
        const ids = selectedExportIds();
        await runExport(ids, button.dataset.export);
      } catch (e) { alert(e.message); }
    };
  });

  n.querySelector("#sExportOne").onclick = () => {
    if (!ui.currentSecret) return;
    const id = ui.currentSecret.id;
    const locks = vault.lockCount;
    const dialog = el(`<dialog class="panel reauth-dialog" aria-labelledby="exportHeading">
      <h2 id="exportHeading">Eintrag exportieren</h2>
      ${exportFormatsHTML(true)}
      <div class="row"><button type="button" class="btn-ghost">Abbrechen</button></div>
    </dialog>`);
    dialog.querySelector(".row button").onclick = () => dialog.close();
    dialog.querySelectorAll("[data-export]").forEach((button) => {
      button.onclick = () => dialog.close(button.dataset.export);
    });
    dialog.onclose = async () => {
      dialog.remove();
      if (!dialog.returnValue || locks !== vault.lockCount) return;
      try {
        await runExport([id], dialog.returnValue, true);
      } catch (e) { alert(e.message); }
    };
    document.body.appendChild(dialog);
    dialog.showModal();
  };

  function setCreateVisibility(vis) {
    const v = vis === "shared" ? "shared" : "private";
    const hidden = n.querySelector("#svis");
    if (hidden) hidden.value = v;
    n.querySelectorAll("#svisTabs [data-svis]").forEach((btn) => {
      const on = btn.dataset.svis === v;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    });
    const wrap = n.querySelector("#sshareWrap");
    if (wrap) wrap.hidden = v !== "shared";
  }
  n.querySelectorAll("#svisTabs [data-svis]").forEach((btn) => {
    btn.onclick = () => setCreateVisibility(btn.dataset.svis);
  });
  setCreateVisibility("private");
  n.querySelector("#spwGen").onclick = () => {
    const len = Math.min(64, Math.max(12, parseInt(n.querySelector("#spwLen").value, 10) || 20));
    const symbols = n.querySelector("#spwSym").checked;
    n.querySelector("#spw").type = "text";
    n.querySelector("#spw").value = generatePassword(len, { symbols });
    paintStrength(n.querySelector("#spw"));
  };
  n.querySelector("#spwShow").onclick = () => {
    const inp = n.querySelector("#spw");
    const show = inp.type === "password";
    inp.type = show ? "text" : "password";
    n.querySelector("#spwShow").innerHTML = btnLabel("eye", show ? "Verbergen" : "Anzeigen");
  };

  function addCreateSlot(type, prefill) {
    addExtraSlot(n.querySelector("#sextraSlots"), type, prefill);
  }

  function collectCreatePayload() {
    return collectPayloadFromSlots(n.querySelector("#sextraSlots"), {
      username: n.querySelector("#suser").value,
      password: n.querySelector("#spw").value,
      tagsInput: n.querySelector("#stagsIn")?.value,
    });
  }

  function resetCreateForm() {
    n.querySelector("#stitle").value = "";
    n.querySelector("#suser").value = "";
    n.querySelector("#spw").value = "";
    paintStrength(n.querySelector("#spw"));
    n.querySelector("#spw").type = "password";
    n.querySelector("#stagsIn").value = "";
    n.querySelector("#sextraSlots").innerHTML = "";
    n.querySelector("#sextraAdd").value = "";
    n.querySelector("#spwShow").innerHTML = btnLabel("eye", "Anzeigen");
    const userSel = n.querySelector("#screateUsers");
    if (userSel) userSel.selectedIndex = -1;
    const gSel = n.querySelector("#screateGroups");
    if (gSel) gSel.selectedIndex = -1;
    setCreateVisibility("private");
  }

  n.querySelector("#sextraAddBtn").onclick = () => {
    const err = n.querySelector("#serr");
    err.hidden = true;
    try {
      const type = n.querySelector("#sextraAdd").value;
      if (!type) throw new Error("Feldtyp wählen");
      addCreateSlot(type);
      n.querySelector("#sextraAdd").value = "";
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    }
  };

  let importPending = [];
  let importEncryptedRaw = null;

  function resetImportUi() {
    importPending = [];
    importEncryptedRaw = null;
    n.querySelector("#simportPw").value = "";
    n.querySelector("#simportUnlock").disabled = false;
    n.querySelector("#simportRun").disabled = true;
    n.querySelector("#simportPreviewWrap").hidden = true;
    n.querySelector("#simportPwWrap").hidden = true;
    n.querySelector("#simportHint").textContent = "";
    n.querySelector("#simportPreview tbody").innerHTML = "";
  }

  function renderImportPreview(items) {
    const wrap = n.querySelector("#simportPreviewWrap");
    const tbody = n.querySelector("#simportPreview tbody");
    tbody.innerHTML = "";
    items.forEach((it, i) => {
      const tr = el(`<tr>
        <td><input type="checkbox" class="imp-check" aria-label="${ui.escHtml(it.title || "Import")} übernehmen" checked data-i="${i}" /></td>
        <td></td><td></td><td class="muted"></td><td class="muted"></td>
      </tr>`);
      tr.children[1].textContent = it.title || "Import";
      tr.children[2].textContent = it.username || "—";
      tr.children[3].textContent = it.url || (it.urls && it.urls[0]) || "—";
      tr.children[4].textContent = importItemTags(it).join(", ") || "—";
      tbody.appendChild(tr);
    });
    wrap.hidden = items.length === 0;
    n.querySelector("#simportAll").checked = true;
    n.querySelector("#simportCount").textContent = items.length + " Einträge";
    n.querySelector("#simportRun").disabled = items.length === 0;
  }

  n.querySelector("#simportAll").onchange = () => {
    const on = n.querySelector("#simportAll").checked;
    n.querySelectorAll(".imp-check").forEach((cb) => { cb.checked = on; });
  };

  n.querySelector("#simport").onchange = async () => {
    const err = n.querySelector("#ierr"); err.hidden = true;
    n.querySelector("#iok").hidden = true;
    resetImportUi();
    const file = n.querySelector("#simport").files?.[0];
    if (!file) return;
    try {
      if (!window.TVImport) throw new Error("Import-Modul nicht geladen");
      const locks = vault.lockCount;
      if (/\.kdbx$/i.test(file.name)) {
        if (file.size > 64 * 1024 * 1024) throw new Error("KeePass-Datei zu groß (maximal 64 MiB).");
        importEncryptedRaw = file;
        n.querySelector("#simportPwWrap").hidden = false;
        n.querySelector("#simportHint").textContent = "KeePass-Datenbank mit Passwort öffnen. Anhänge, Papierkorb und frühere Versionen werden ausgelassen.";
        return;
      }
      const text = await file.text();
      if (locks !== vault.lockCount || file !== n.querySelector("#simport").files?.[0]) return;
      const parsed = TVImport.detectAndParse(file.name, text);
      if (parsed.encrypted) {
        importEncryptedRaw = parsed.raw;
        n.querySelector("#simportPwWrap").hidden = false;
        n.querySelector("#simportHint").textContent = "Verschlüsselte Sicherung — Passwort eingeben";
        return;
      }
      importPending = parsed.items || [];
      n.querySelector("#simportHint").textContent =
        `${parsed.format}: ${importPending.length} Einträge erkannt`;
      renderImportPreview(importPending);
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  };

  n.querySelector("#simportUnlock").onclick = async () => {
    const err = n.querySelector("#ierr"); err.hidden = true;
    const source = importEncryptedRaw;
    if (!source) return;
    const locks = vault.lockCount;
    const password = n.querySelector("#simportPw");
    const button = n.querySelector("#simportUnlock");
    const keepass = source instanceof File;
    const pw = password.value;
    password.value = "";
    button.disabled = true;
    try {
      const data = keepass ? await TVKeePass.fromKDBX(await source.arrayBuffer(), pw)
        : await TVVaultIO.unwrapBackup(source, pw);
      if (source !== importEncryptedRaw || locks !== vault.lockCount) return;
      importPending = (data.items || []).map((it) => TVImport.normalizeItem(it));
      n.querySelector("#simportHint").textContent =
        `${keepass ? "KeePass" : "TeamVault"} · ${importPending.length} Einträge` +
        (data.attachments ? ` · ${data.attachments} Anhänge ausgelassen` : "");
      n.querySelector("#simportPwWrap").hidden = true;
      renderImportPreview(importPending);
      importEncryptedRaw = null;
    } catch (e) {
      if (source !== importEncryptedRaw || locks !== vault.lockCount) return;
      err.hidden = false; err.textContent = e.message;
      password.focus();
    } finally {
      if (source === importEncryptedRaw) button.disabled = false;
    }
  };

  async function postEncryptedSecret(title, payload, shareOpts) {
    const kv = 1;
    const dk = TVCrypto.generateDataKey();
    const id = TVCrypto.newSecretId();
    const sealed = await encryptSecret(id, title, payload, dk, kv);
    const meKeys = await api("/api/vault/keys");
    const envelopes = [];
    const seen = new Set();
    const shareUserIds = [];
    const shareGroupIds = [];
    const addEnv = async (uid, pkB64, username) => {
      if (!uid || seen.has(uid) || !pkB64) return;
      if (!(await ui.confirmRecipientKey(uid, username, pkB64, { ask: true }))) {
        throw new Error("Empfängerschlüssel nicht bestätigt: " + (username || uid));
      }
      envelopes.push(TVCrypto.envelopeToAPI(
        uid,
        TVCrypto.sealDataKeyForRecipient(dk, ui.recipientPubForUser(uid, pkB64), kv)
      ));
      seen.add(uid);
    };
    await addEnv(vault.me.user_id, meKeys.public_key_b64);
    const allowShare = shareOpts !== false;
    const visibility = (shareOpts && shareOpts.visibility) ||
      (n.querySelector("#svis")?.value) ||
      "private";
    const userSel = n.querySelector("#screateUsers");
    if (userSel?.selectedOptions.length && allowShare && visibility === "shared") {
      const pks = new Map((await api("/api/users/public-keys")).map((p) => [p.user_id, p]));
      for (const opt of userSel.selectedOptions) {
        const pk = pks.get(opt.value);
        if (!pk) throw new Error("Benutzer nicht mehr verfügbar: " + opt.textContent);
        await addEnv(opt.value, pk.public_key_b64, pk.username);
        if (opt.value && opt.value !== vault.me.user_id) shareUserIds.push(opt.value);
      }
    }
    const gSel = n.querySelector("#screateGroups");
    if (gSel && allowShare && visibility === "shared") {
      for (const opt of gSel.selectedOptions) {
        shareGroupIds.push(opt.value);
        const pks = await api("/api/groups/" + encodeURIComponent(opt.value) + "/member-keys");
        for (const p of pks) await addEnv(p.user_id, p.public_key_b64, p.username);
      }
    }
    if (visibility === "shared" && !shareUserIds.length && !shareGroupIds.length) {
      dk.fill(0);
      throw new Error("Geteiltes Secret: mindestens einen Benutzer oder eine Gruppe wählen");
    }
    dk.fill(0);
    const body = {
      id,
      ...sealed,
      envelopes,
      visibility: visibility === "shared" ? "shared" : "private",
    };
    if (shareUserIds.length) body.share_user_ids = shareUserIds;
    if (shareGroupIds.length) body.share_group_ids = shareGroupIds;
    if (shareUserIds.length || shareGroupIds.length) {
      const capEl = n.querySelector("#screateCap");
      const cap = (shareOpts && shareOpts.capability) || (capEl && capEl.value) || "write";
      body.share_capability = ui.normalizeShareCap(cap);
    }
    await api("/api/secrets", { method: "POST", body: JSON.stringify(body) });
    return body.visibility;
  }

  async function importNormalizedItems(items, hintEl, okEl, errEl) {
    errEl.hidden = true;
    okEl.hidden = true;
    if (!items.length) return;
    let done = 0;
    let failed = 0;
    if (!vault.sk) throw new Error("Vault gesperrt");
    for (const it of items) {
      if (hintEl) hintEl.textContent = `Importiere ${done + 1}/${items.length}…`;
      try {
        await postEncryptedSecret(
          it.title,
          normalizeSecretPayload({
            username: it.username || "",
            password: it.password || "",
            notes: it.notes || "",
            url: it.url || "",
            urls: it.urls || [],
            totp_seed: it.totp_seed || "",
            tags: importItemTags(it),
            favorite: !!it.favorite,
            extra: it.extra || [],
          }),
          { visibility: "private" }
        );
        done++;
      } catch {
        failed++;
      }
      it.password = "";
      it.totp_seed = "";
      it.notes = "";
    }
    if (hintEl) hintEl.textContent = "";
    okEl.hidden = false;
    okEl.textContent = failed
      ? `${done} importiert, ${failed} fehlgeschlagen`
      : done === 1 ? "1 Eintrag importiert" : `${done} Einträge importiert`;
    await ui.refreshSecrets();
  }

  n.querySelector("#simportRun").onclick = async () => {
    const err = n.querySelector("#ierr");
    const ok = n.querySelector("#iok");
    try {
      const checks = [...n.querySelectorAll(".imp-check")];
      const items = checks.length
        ? checks.filter((cb) => cb.checked).map((cb) => importPending[Number(cb.dataset.i)]).filter(Boolean)
        : importPending.slice();
      if (!items.length) throw new Error("Keine Einträge ausgewählt");
      n.querySelector("#simportRun").disabled = true;
      await importNormalizedItems(items, n.querySelector("#simportHint"), ok, err);
      n.querySelector("#simport").value = "";
      resetImportUi();
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
      n.querySelector("#simportRun").disabled = importPending.length === 0;
    }
  };

  n.querySelector("#bak_create").onclick = async () => {
    const err = n.querySelector("#bak_err");
    const ok = n.querySelector("#bak_ok");
    err.hidden = true; ok.hidden = true;
    try {
      await ensureAllSecretsLoaded();
      const ids = vault.secretsCache.filter((it) => it.has_access).map((it) => it.id);
      const count = await runExport(ids, "backup");
      if (!count) return;
      ok.hidden = false;
      ok.textContent = `${count === 1 ? "1 Eintrag" : count + " Einträge"} gesichert. Datei und Passwort getrennt aufbewahren.`;
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  };

  n.querySelector("#bak_restore").onclick = async () => {
    const err = n.querySelector("#bak_err");
    const ok = n.querySelector("#bak_ok");
    const hint = n.querySelector("#bak_hint");
    err.hidden = true; ok.hidden = true;
    try {
      const file = n.querySelector("#bak_file").files?.[0];
      if (!file) throw new Error("Datei wählen");
      const parsed = TVImport.detectAndParse(file.name, await file.text());
      let items = parsed.items || [];
      if (parsed.encrypted) {
        const data = await TVVaultIO.unwrapBackup(parsed.raw, n.querySelector("#bak_restore_pw").value);
        items = (data.items || []).map((it) => TVImport.normalizeItem(it));
      }
      if (!items.length) throw new Error("Keine Einträge in der Datei");
      if (!confirm(`${items.length} Secrets wiederherstellen? Bestehende Einträge bleiben erhalten.`)) return;
      await importNormalizedItems(items, hint, ok, err);
      n.querySelector("#bak_file").value = "";
      n.querySelector("#bak_restore_pw").value = "";
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  };

  n.querySelector("#screate").onclick = async () => {
    const err = n.querySelector("#serr"); err.hidden = true;
    try {
      const title = n.querySelector("#stitle").value.trim();
      if (!title) throw invalidField(n.querySelector("#stitle"), "Titel erforderlich");
      const payload = collectCreatePayload();
      const visibility = await postEncryptedSecret(title, payload);
      resetCreateForm();
      await ui.refreshSecrets();
      ui.navigateTo(visibility === "shared" ? "vault:shared" : "vault:mine");
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  };
}
