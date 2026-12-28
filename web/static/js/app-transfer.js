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

  function downloadBlob(filename, text, mime) {
    const blob = new Blob([text], { type: mime || "text/plain" });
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

  function confirmPlainExport(kind, count) {
    const scope = vault.selectedIds.size ? `${count} ausgewählten` : `allen ${count} passenden`;
    return confirm(
      `Klartext-Export (${kind}) von ${scope} Secrets speichern? Die Datei enthält Passwörter im Klartext — sicher ablegen und danach löschen.`
    );
  }

  async function runPlainExport(format) {
    try {
      if (!window.TVVaultIO) throw new Error("Export-Modul nicht geladen");
      await ui.ensureFilterReady();
      const ids = selectedExportIds();
      if (!ids.length) throw new Error("Keine Secrets zum Export");
      const label = format === "csv" ? "CSV" : format === "bitwarden" ? "Bitwarden-JSON" : "TeamVault-JSON";
      if (!confirmPlainExport(label, ids.length)) return;
      const items = await collectDecryptedExportItems(ids);
      if (format === "csv") {
        downloadBlob("teamvault-export.csv", TVVaultIO.toCSV(items), "text/csv");
      } else if (format === "bitwarden") {
        downloadBlob("teamvault-export.json", JSON.stringify(TVVaultIO.toBitwardenJSON(items), null, 2), "application/json");
      } else {
        downloadBlob("teamvault-export.json", JSON.stringify(TVVaultIO.toTeamVaultJSON(items), null, 2), "application/json");
      }
    } catch (e) { alert(e.message); }
  }

  function backupPassword(count) {
    return new Promise((resolve) => {
      const dialog = el(`<dialog class="panel reauth-dialog" aria-labelledby="backupHeading">
        <form novalidate>
          <h2 id="backupHeading">Verschlüsselte Sicherung erstellen</h2>
          <p>Einträge: ${count}. Wählen Sie ein eigenes Passwort mit mindestens 12 Zeichen und bewahren Sie es getrennt von der Datei auf.</p>
          <label for="bak_pw">Backup-Passwort</label>
          <input id="bak_pw" type="password" autocomplete="new-password" required minlength="12" autofocus aria-describedby="bak_problem" />
          <label for="bak_pw2">Backup-Passwort wiederholen</label>
          <input id="bak_pw2" type="password" autocomplete="new-password" required aria-describedby="bak_problem" />
          <p id="bak_problem" class="error" role="alert"></p>
          <div class="row">
            <button class="btn-accent" type="submit">Sicherung herunterladen</button>
            <button class="btn-ghost" type="button">Abbrechen</button>
          </div>
        </form></dialog>`);
      const form = dialog.querySelector("form");
      const password = form.querySelector("#bak_pw");
      const repeat = form.querySelector("#bak_pw2");
      let accepted = false;
      form.onsubmit = (event) => {
        event.preventDefault();
        const short = password.value.length < 12;
        password.removeAttribute("aria-invalid");
        repeat.removeAttribute("aria-invalid");
        if (short || password.value !== repeat.value) {
          const field = short ? password : repeat;
          form.querySelector("#bak_problem").textContent = short
            ? "Bitte mindestens 12 Zeichen eingeben." : "Die Passwörter stimmen nicht überein.";
          field.setAttribute("aria-invalid", "true");
          field.focus();
          return;
        }
        accepted = true;
        dialog.close();
      };
      form.querySelector('button[type="button"]').onclick = () => dialog.close();
      dialog.onclose = () => {
        const value = accepted ? password.value : null;
        form.reset();
        dialog.remove();
        resolve(value);
      };
      document.body.appendChild(dialog);
      dialog.showModal();
    });
  }

  async function runEncryptedExport(ids) {
    if (!ids.length) throw new Error("Keine Einträge zum Sichern");
    const locks = vault.lockCount;
    const pw = await backupPassword(ids.length);
    if (!pw || locks !== vault.lockCount) return 0;
    const items = await collectDecryptedExportItems(ids);
    if (!items.length) throw new Error("Keine Einträge zum Export");
    const wrapped = await TVVaultIO.wrapBackup(TVVaultIO.toTeamVaultJSON(items), pw, vault.params || {});
    assertStillOpen(locks);
    downloadBlob("teamvault-backup.tvbak", JSON.stringify(wrapped, null, 2), "application/json");
    return items.length;
  }

  n.querySelector("#sExportTv").onclick = () => runPlainExport("teamvault");
  n.querySelector("#sExportJson").onclick = () => runPlainExport("bitwarden");
  n.querySelector("#sExportCsv").onclick = () => runPlainExport("csv");
  n.querySelector("#sExportBak").onclick = async () => {
    try {
      await ui.ensureFilterReady();
      const ids = selectedExportIds();
      if (!ids.length) throw new Error("Keine Secrets zum Export");
      await runEncryptedExport(ids);
    } catch (e) { alert(e.message); }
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
      const text = await file.text();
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
    try {
      if (!importEncryptedRaw) throw new Error("Keine Sicherung geladen");
      const pw = n.querySelector("#simportPw").value;
      const data = await TVVaultIO.unwrapBackup(importEncryptedRaw, pw);
      importPending = (data.items || []).map((it) => TVImport.normalizeItem(it));
      n.querySelector("#simportPwWrap").hidden = true;
      n.querySelector("#simportHint").textContent = `teamvault-backup: ${importPending.length} Einträge`;
      renderImportPreview(importPending);
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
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
      const count = await runEncryptedExport(ids);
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

  n.querySelector("#sExportOne").onclick = async () => {
    if (!ui.currentSecret) return;
    try {
      const fmt = (prompt("Format: json, bitwarden, csv oder backup", "json") || "").trim().toLowerCase();
      if (!fmt) return;
      const ids = [ui.currentSecret.id];
      if (fmt === "backup") {
        await runEncryptedExport(ids);
        return;
      }
      if (!["json", "bitwarden", "csv"].includes(fmt)) throw new Error("Unbekanntes Format");
      if (!confirmPlainExport(fmt, 1)) return;
      const items = await collectDecryptedExportItems(ids);
      if (!items.length) throw new Error("Secret nicht entschlüsselbar");
      if (fmt === "csv") {
        downloadBlob("teamvault-secret.csv", TVVaultIO.toCSV(items), "text/csv");
      } else if (fmt === "bitwarden") {
        downloadBlob("teamvault-secret.json", JSON.stringify(TVVaultIO.toBitwardenJSON(items), null, 2), "application/json");
      } else {
        downloadBlob("teamvault-secret.json", JSON.stringify(TVVaultIO.toTeamVaultJSON(items), null, 2), "application/json");
      }
    } catch (e) { alert(e.message); }
  };
}
