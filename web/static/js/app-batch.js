// Actions on several selected secrets.
// Classic script: all files in js/ and app.js share one global scope.

function setupBatch(ui) {
  const n = ui.n;

  function selectedBatchTargets() {
    const visible = ui.filterVisibleSecrets();
    return visible.filter((it) => vault.selectedIds.has(it.id) && it.has_access);
  }

  function selectedSharedCount(targets) {
    return (targets || []).filter((it) => it.visibility === "shared" || (it.shared_groups || []).length || (it.shared_users || []).length).length;
  }

  function showBatchResult(action, changed, failed) {
    if (failed.length) {
      const details = failed.slice(0, 3).map((r) => `• ${r.id}: ${r.error}`).join("\n");
      const more = failed.length > 3 ? `\n… und ${failed.length - 3} weitere` : "";
      alert(`${changed} Secrets ${action}, ${failed.length} fehlgeschlagen.\n${details}${more}`);
    } else {
      alert(changed ? `${changed} Secrets ${action}.` : "Keine Änderungen notwendig.");
    }
  }

  function requireSafeBatchConfirm(kind, targets, label) {
    const count = targets.length;
    if (!confirm(`${count} ausgewählte Secrets ${label}?`)) return false;
    const shared = selectedSharedCount(targets);
    if (shared > 0 && !confirm(`Hinweis: ${shared} geteilte Secrets sind betroffen. Fortfahren?`)) return false;
    const token = kind === "delete" ? "LÖSCHEN" : "TEILEN";
    const typed = (prompt(`Sicherheitsbestätigung: Bitte ${token} eingeben.`) || "").trim().toUpperCase();
    if (typed !== token) return false;
    return true;
  }

  async function runPayloadBatch(targets, mutatePayload) {
    return mapPool(targets, BATCH_POOL_SIZE, async (it) => {
      try {
        const { changed } = await ui.updateSecretPayloadById(it.id, mutatePayload);
        return { changed, error: "", id: it.id };
      } catch (e) {
        return { changed: false, error: e?.message || String(e), id: it.id };
      }
    });
  }

  n.querySelector("#sBatchApplyTags").onclick = async () => {
    const btn = n.querySelector("#sBatchApplyTags");
    const input = n.querySelector("#sBatchTags");
    try {
      if (vault.offlineMode) throw new Error("Batch-Verarbeitung im Offline-Modus nicht verfügbar");
      const targets = selectedBatchTargets();
      if (!targets.length) throw new Error("Keine ausgewählten Secrets mit Zugriff");
      const addTags = parseTagsInput(input?.value);
      if (!addTags.length) throw new Error("Mindestens ein Tag erforderlich");
      if (!confirm(`Tags (${addTags.join(", ")}) bei ${targets.length} Secrets ergänzen?`)) return;
      btn.disabled = true;
      if (input) input.disabled = true;
      const results = await runPayloadBatch(targets, (payload) => {
        payload.tags = mergeTags(payload.tags || [], addTags);
        return payload;
      });
      const changed = results.filter((r) => r.changed).length;
      const failed = results.filter((r) => r.error);
      await ui.refreshSecrets(true);
      if (input) input.value = "";
      showBatchResult("aktualisiert", changed, failed);
    } catch (e) {
      alert(e.message || String(e));
    } finally {
      if (btn) btn.disabled = false;
      if (input) input.disabled = false;
    }
  };

  n.querySelector("#sBatchRemoveTags").onclick = async () => {
    const btn = n.querySelector("#sBatchRemoveTags");
    const input = n.querySelector("#sBatchTagsRemove");
    try {
      if (vault.offlineMode) throw new Error("Batch-Verarbeitung im Offline-Modus nicht verfügbar");
      const targets = selectedBatchTargets();
      if (!targets.length) throw new Error("Keine ausgewählten Secrets mit Zugriff");
      const dropTags = parseTagsInput(input?.value);
      if (!dropTags.length) throw new Error("Mindestens ein Tag erforderlich");
      if (!confirm(`Tags (${dropTags.join(", ")}) bei ${targets.length} Secrets entfernen?`)) return;
      btn.disabled = true;
      if (input) input.disabled = true;
      const drop = new Set(dropTags);
      const results = await runPayloadBatch(targets, (payload) => {
        payload.tags = (payload.tags || []).filter((t) => !drop.has(t));
        return payload;
      });
      const changed = results.filter((r) => r.changed).length;
      const failed = results.filter((r) => r.error);
      await ui.refreshSecrets(true);
      if (input) input.value = "";
      showBatchResult("aktualisiert", changed, failed);
    } catch (e) {
      alert(e.message || String(e));
    } finally {
      if (btn) btn.disabled = false;
      if (input) input.disabled = false;
    }
  };

  n.querySelector("#sBatchApplyFavorite").onclick = async () => {
    const btn = n.querySelector("#sBatchApplyFavorite");
    const modeSel = n.querySelector("#sBatchFavMode");
    try {
      if (vault.offlineMode) throw new Error("Batch-Verarbeitung im Offline-Modus nicht verfügbar");
      const targets = selectedBatchTargets();
      if (!targets.length) throw new Error("Keine ausgewählten Secrets mit Zugriff");
      const on = (modeSel?.value || "on") === "on";
      if (!confirm(`${targets.length} Secrets ${on ? "als Favorit markieren" : "Favorit entfernen"}?`)) return;
      btn.disabled = true;
      if (modeSel) modeSel.disabled = true;
      const results = await runPayloadBatch(targets, (payload) => {
        payload.favorite = !!on;
        return payload;
      });
      for (const [idx, it] of targets.entries()) {
        if (!results[idx]?.changed) continue;
        if (on) vault.userFavoriteIds.add(it.id);
        else vault.userFavoriteIds.delete(it.id);
      }
      persistUserFavorites();
      const changed = results.filter((r) => r.changed).length;
      const failed = results.filter((r) => r.error);
      await ui.refreshSecrets(true);
      showBatchResult("aktualisiert", changed, failed);
    } catch (e) {
      alert(e.message || String(e));
    } finally {
      if (btn) btn.disabled = false;
      if (modeSel) modeSel.disabled = false;
    }
  };

  const sBatchShareKind = n.querySelector("#sBatchShareKind");
  if (sBatchShareKind) sBatchShareKind.onchange = ui.renderBatchShareTargets;
  ui.renderBatchShareTargets();

  async function shareSecretByTarget(secretItem, targetKind, targetId, capability, userPkMap) {
    const secretId = secretItem?.id || secretItem;
    if (!secretId) throw new Error("Secret fehlt");
    const det = secretItem?.envelope ? secretItem : await ui.fetchSecretDetailWithRetry(secretId);
    const kv = det.key_version || det.envelope?.key_version || 1;
    if (targetKind === "group") {
      try {
        const access = await api("/api/secrets/" + secretId + "/access");
        const alreadyShared = (access.shared_groups || []).find((g) => g.id === targetId);
        if (alreadyShared && ui.normalizeShareCap(alreadyShared.capability || "write") === ui.normalizeShareCap(capability)) {
          return { changed: false };
        }
      } catch (_) {}
      const allowed = Array.isArray(userPkMap) ? userPkMap : [];
      if (!allowed.length) return { changed: false, cancelled: true };
      const dk = openDKFromEnvelope(det.envelope);
      try {
        const envelopes = allowed.map((p) =>
          TVCrypto.envelopeToAPI(
            p.user_id,
            TVCrypto.sealDataKeyForRecipient(dk, ui.recipientPubForUser(p.user_id, p.public_key_b64), kv)
          )
        );
        await api("/api/secrets/" + secretId + "/share-group", {
          method: "POST",
          body: JSON.stringify({
            group_id: targetId,
            capability: ui.normalizeShareCap(capability),
            envelopes,
          }),
        });
      } finally {
        dk.fill(0);
      }
      return { changed: true };
    }

    const pk = userPkMap.get(targetId);
    if (!pk?.public_key_b64) throw new Error("Pubkey fehlt");
    if (!(await ui.confirmRecipientKey(targetId, pk.username, pk.public_key_b64, { ask: true }))) {
      return { changed: false };
    }
    try {
      const access = await api("/api/secrets/" + secretId + "/access");
      const alreadyShared = (access.shared_users || []).find((u) => u.id === targetId);
      if (alreadyShared && ui.normalizeShareCap(alreadyShared.capability || "write") === ui.normalizeShareCap(capability)) {
        return { changed: false };
      }
    } catch (_) {}
    const dk = openDKFromEnvelope(det.envelope);
    try {
      const env = TVCrypto.sealDataKeyForRecipient(
        dk,
        ui.recipientPubForUser(targetId, pk.public_key_b64),
        kv
      );
      await api("/api/secrets/" + secretId + "/share", {
        method: "POST",
        body: JSON.stringify({
          capability: ui.normalizeShareCap(capability),
          envelopes: [TVCrypto.envelopeToAPI(targetId, env)],
        }),
      });
    } finally {
      dk.fill(0);
    }
    return { changed: true };
  }

  async function resolveBatchGroupRecipients(groupId, probeSecretId) {
    let pks = null;
    try {
      pks = await api("/api/secrets/" + probeSecretId + "/group-member-keys?group_id=" + encodeURIComponent(groupId));
    } catch (e) {
      if (e && e.status === 403) {
        pks = await api("/api/groups/" + encodeURIComponent(groupId) + "/member-keys");
      } else {
        throw e;
      }
    }
    if (!pks.length) throw new Error("Keine registrierten Gruppenmitglieder");
    const allowed = [];
    let declined = 0;
    for (const p of pks) {
      if (await ui.confirmRecipientKey(p.user_id, p.username, p.public_key_b64, { ask: true })) allowed.push(p);
      else declined++;
    }
    return { allowed, declined };
  }

  n.querySelector("#sBatchApplyShare").onclick = async () => {
    const btn = n.querySelector("#sBatchApplyShare");
    const targetSel = n.querySelector("#sBatchShareTarget");
    const kindSel = n.querySelector("#sBatchShareKind");
    const capSel = n.querySelector("#sBatchShareCap");
    try {
      if (vault.offlineMode) throw new Error("Batch-Verarbeitung im Offline-Modus nicht verfügbar");
      const targets = selectedBatchTargets();
      if (!targets.length) throw new Error("Keine ausgewählten Secrets mit Zugriff");
      const targetId = String(targetSel?.value || "").trim();
      if (!targetId) throw new Error("Ziel für Teilen wählen");
      const targetKind = kindSel?.value === "group" ? "group" : "user";
      const cap = ui.normalizeShareCap(capSel?.value || "write");
      const targetLabel = targetSel?.selectedOptions?.[0]?.textContent?.trim() || targetId;
      if (!requireSafeBatchConfirm("share", targets, `mit ${targetKind === "group" ? "Gruppe" : "Benutzer"} "${targetLabel}" teilen (${ui.capLabel(cap)})`)) return;
      btn.disabled = true;
      if (kindSel) kindSel.disabled = true;
      if (targetSel) targetSel.disabled = true;
      if (capSel) capSel.disabled = true;
      let userPkMap = new Map();
      if (targetKind === "user") {
        // Always fresh: the key may have been renewed since the page was opened.
        vault.shareUsers = ui.normalizeShareUsersFromPublicKeys(await api("/api/users/public-keys"));
        userPkMap = new Map(vault.shareUsers.map((u) => [u.id, u]));
      } else {
        const prep = await resolveBatchGroupRecipients(targetId, targets[0].id);
        if (!prep.allowed.length) {
          alert("Teilen abgebrochen: kein Empfängerschlüssel bestätigt.");
          return;
        }
        userPkMap = prep.allowed;
      }
      const results = await mapPool(targets, BATCH_POOL_SIZE, async (it) => {
        try {
          const { changed } = await shareSecretByTarget(it, targetKind, targetId, cap, userPkMap);
          return { changed, error: "" };
        } catch (e) {
          return { changed: false, error: e?.message || String(e), id: it.id };
        }
      });
      const changed = results.filter((r) => r.changed).length;
      const failed = results.filter((r) => r.error);
      await ui.refreshSecrets(true);
      if (failed.length) {
        const details = failed.slice(0, 3).map((r) => `• ${r.id}: ${r.error}`).join("\n");
        const more = failed.length > 3 ? `\n… und ${failed.length - 3} weitere` : "";
        alert(`${changed} Secrets geteilt, ${failed.length} fehlgeschlagen.\n${details}${more}`);
      } else {
        alert(changed ? `${changed} Secrets geteilt.` : "Keine Änderungen notwendig.");
      }
    } catch (e) {
      alert(e.message || String(e));
    } finally {
      if (btn) btn.disabled = false;
      if (kindSel) kindSel.disabled = false;
      ui.renderBatchShareTargets();
      if (targetSel && targetSel.options.length && targetSel.options[0].value !== "") targetSel.disabled = false;
      if (capSel) capSel.disabled = false;
    }
  };

  async function unshareSecretByTarget(secretId, targetKind, targetId) {
    const det = await ui.fetchSecretDetailWithRetry(secretId);
    const access = await api("/api/secrets/" + secretId + "/access");
    const pks = await api("/api/users/public-keys");
    const byId = Object.fromEntries(pks.map((p) => [p.user_id, p]));
    const byName = Object.fromEntries(pks.map((p) => [String(p.username || "").toLowerCase(), p.user_id]));
    const userIds = targetKind === "user" ? [targetId] : [];
    const groupIds = targetKind === "group" ? [targetId] : [];
    if (targetKind === "user" && !(access.shared_users || []).some((u) => u.id === targetId)) return { changed: false };
    if (targetKind === "group" && !(access.shared_groups || []).some((g) => g.id === targetId)) return { changed: false };
    const keepUsers = new Set();
    const ownerId = access.owner?.id || det.created_by || vault.me.user_id;
    keepUsers.add(ownerId);
    keepUsers.add(vault.me.user_id);
    [...(access.recipients || []), ...(det.recipients || [])].forEach((r) => {
      const raw = String(r || "").trim();
      if (!raw) return;
      if (byId[raw]) keepUsers.add(raw);
      else if (byName[raw.toLowerCase()]) keepUsers.add(byName[raw.toLowerCase()]);
    });
    (access.shared_users || []).forEach((u) => {
      if (userIds.includes(u.id)) return;
      keepUsers.add(u.id);
    });
    const remainingGroups = (access.shared_groups || []).filter((g) => !groupIds.includes(g.id));
    for (const g of remainingGroups) {
      const members = await api("/api/secrets/" + secretId + "/group-member-keys?group_id=" + encodeURIComponent(g.id));
      members.forEach((m) => keepUsers.add(m.user_id));
    }
    const oldDk = openDKFromEnvelope(det.envelope);
    const kv = det.key_version || det.envelope?.key_version || 1;
    let title;
    let pt;
    try {
      title = await TVCrypto.decryptTitle(
        TVCrypto.b64dec(det.title_ciphertext_b64),
        TVCrypto.b64dec(det.title_nonce_b64),
        oldDk, kv
      );
      pt = await TVCrypto.decryptPayload(
        TVCrypto.b64dec(det.ciphertext_b64),
        TVCrypto.b64dec(det.nonce_b64),
        oldDk, kv
      );
    } finally {
      oldDk.fill(0);
    }
    const newKv = kv + 1;
    const newDk = TVCrypto.generateDataKey();
    let titleEnc;
    let bodyEnc;
    const envelopes = [];
    try {
      titleEnc = await TVCrypto.encryptTitle(title, newDk, newKv);
      bodyEnc = await TVCrypto.encryptPayload(pt, newDk, newKv);
      for (const uid of keepUsers) {
        const pk = byId[uid];
        if (!pk?.public_key_b64) continue; // inactive: cannot receive a key, must not block the others
        if (!(await ui.confirmRecipientKey(uid, pk.username, pk.public_key_b64, { ask: true }))) {
          throw new Error("Empfängerschlüssel nicht bestätigt: " + (pk.username || uid));
        }
        envelopes.push(TVCrypto.envelopeToAPI(uid, TVCrypto.sealDataKeyForRecipient(newDk, ui.recipientPubForUser(uid, pk.public_key_b64), newKv)));
      }
    } finally {
      newDk.fill(0);
    }
    await api("/api/secrets/" + secretId + "/rotate", {
      method: "POST",
      body: JSON.stringify({
        title_ciphertext_b64: TVCrypto.b64enc(titleEnc.ciphertext),
        title_nonce_b64: TVCrypto.b64enc(titleEnc.nonce),
        ciphertext_b64: TVCrypto.b64enc(bodyEnc.ciphertext),
        nonce_b64: TVCrypto.b64enc(bodyEnc.nonce),
        key_version: newKv,
        base_revision: det.revision,
        envelopes,
        drop_user_ids: userIds,
        drop_group_ids: groupIds,
      }),
    });
    return { changed: true };
  }

  n.querySelector("#sBatchSetShareCap").onclick = async () => {
    const btn = n.querySelector("#sBatchSetShareCap");
    const targetSel = n.querySelector("#sBatchShareTarget");
    const kindSel = n.querySelector("#sBatchShareKind");
    const capSel = n.querySelector("#sBatchShareCap");
    try {
      if (vault.offlineMode) throw new Error("Batch-Verarbeitung im Offline-Modus nicht verfügbar");
      const targets = selectedBatchTargets();
      if (!targets.length) throw new Error("Keine ausgewählten Secrets mit Zugriff");
      const targetId = String(targetSel?.value || "").trim();
      if (!targetId) throw new Error("Ziel wählen");
      const targetKind = kindSel?.value === "group" ? "group" : "user";
      const cap = ui.normalizeShareCap(capSel?.value || "write");
      const targetLabel = targetSel?.selectedOptions?.[0]?.textContent?.trim() || targetId;
      if (!confirm(`Rechte für ${targets.length} Secrets auf ${ui.capLabel(cap)} setzen (${targetKind === "group" ? "Gruppe" : "Benutzer"} "${targetLabel}")?`)) return;
      btn.disabled = true;
      let userPkMap = new Map();
      if (targetKind === "user") {
        vault.shareUsers = ui.normalizeShareUsersFromPublicKeys(await api("/api/users/public-keys"));
        userPkMap = new Map(vault.shareUsers.map((u) => [u.id, u]));
      }
      const groupRecipients = targetKind === "group"
        ? (await resolveBatchGroupRecipients(targetId, targets[0].id)).allowed
        : null;
      const results = await mapPool(targets, BATCH_POOL_SIZE, async (it) => {
        try {
          const access = await api("/api/secrets/" + it.id + "/access");
          const existing = targetKind === "user"
            ? (access.shared_users || []).find((u) => u.id === targetId)
            : (access.shared_groups || []).find((g) => g.id === targetId);
          if (!existing) return { changed: false, error: "", id: it.id };
          if (ui.normalizeShareCap(existing.capability || "write") === cap) return { changed: false, error: "", id: it.id };
          const { changed } = await shareSecretByTarget(it, targetKind, targetId, cap, targetKind === "group" ? groupRecipients : userPkMap);
          return { changed, error: "", id: it.id };
        } catch (e) {
          return { changed: false, error: e?.message || String(e), id: it.id };
        }
      });
      const changed = results.filter((r) => r.changed).length;
      const failed = results.filter((r) => r.error);
      await ui.refreshSecrets(true);
      showBatchResult("aktualisiert", changed, failed);
    } catch (e) {
      alert(e.message || String(e));
    } finally {
      if (btn) btn.disabled = false;
    }
  };

  n.querySelector("#sBatchUnshare").onclick = async () => {
    const btn = n.querySelector("#sBatchUnshare");
    const targetSel = n.querySelector("#sBatchShareTarget");
    const kindSel = n.querySelector("#sBatchShareKind");
    try {
      if (vault.offlineMode) throw new Error("Batch-Verarbeitung im Offline-Modus nicht verfügbar");
      const targets = selectedBatchTargets();
      if (!targets.length) throw new Error("Keine ausgewählten Secrets mit Zugriff");
      const targetId = String(targetSel?.value || "").trim();
      if (!targetId) throw new Error("Ziel wählen");
      const targetKind = kindSel?.value === "group" ? "group" : "user";
      const targetLabel = targetSel?.selectedOptions?.[0]?.textContent?.trim() || targetId;
      if (!confirm(`Freigabe für ${targets.length} Secrets entfernen (${targetKind === "group" ? "Gruppe" : "Benutzer"} "${targetLabel}")?`)) return;
      btn.disabled = true;
      const results = await mapPool(targets, BATCH_POOL_SIZE, async (it) => {
        try {
          const { changed } = await unshareSecretByTarget(it.id, targetKind, targetId);
          return { changed, error: "", id: it.id };
        } catch (e) {
          return { changed: false, error: e?.message || String(e), id: it.id };
        }
      });
      const changed = results.filter((r) => r.changed).length;
      const failed = results.filter((r) => r.error);
      await ui.refreshSecrets(true);
      showBatchResult("aktualisiert", changed, failed);
    } catch (e) {
      alert(e.message || String(e));
    } finally {
      if (btn) btn.disabled = false;
    }
  };

  n.querySelector("#sBatchDelete").onclick = async () => {
    const btn = n.querySelector("#sBatchDelete");
    try {
      if (vault.offlineMode) throw new Error("Batch-Verarbeitung im Offline-Modus nicht verfügbar");
      const targets = selectedBatchTargets();
      if (!targets.length) throw new Error("Keine ausgewählten Secrets mit Zugriff");
      if (!requireSafeBatchConfirm("delete", targets, "in den Papierkorb verschieben")) return;
      btn.disabled = true;
      const results = await mapPool(targets, BATCH_POOL_SIZE, async (it) => {
        try {
          await api("/api/secrets/" + it.id, { method: "DELETE" });
          removeUserFavorite(it.id);
          vault.selectedIds.delete(it.id);
          return { changed: true, error: "" };
        } catch (e) {
          return { changed: false, error: e?.message || String(e), id: it.id };
        }
      });
      const changed = results.filter((r) => r.changed).length;
      const failed = results.filter((r) => r.error);
      const deletedIds = new Set(targets.map((it) => it.id).filter((id, idx) => results[idx]?.changed && id));
      if (ui.currentSecret?.id && deletedIds.has(ui.currentSecret.id)) {
        ui.closeSecretModal();
        document.body.classList.remove("secret-modal-open");
      }
      await ui.refreshSecrets(true);
      if (failed.length) {
        const details = failed.slice(0, 3).map((r) => `• ${r.id}: ${r.error}`).join("\n");
        const more = failed.length > 3 ? `\n… und ${failed.length - 3} weitere` : "";
        alert(`${changed} Secrets in den Papierkorb verschoben, ${failed.length} fehlgeschlagen.\n${details}${more}`);
      } else {
        alert(changed ? `${changed} Secrets in den Papierkorb verschoben.` : "Keine Änderungen notwendig.");
      }
    } catch (e) {
      alert(e.message || String(e));
    } finally {
      if (btn) btn.disabled = false;
    }
  };
}
