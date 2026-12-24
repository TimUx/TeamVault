// Who may read and edit a secret.
// Classic script: all files in js/ and app.js share one global scope.

function setupSharing(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, {
    closeShareEditor,
    confirmRecipientKey,
    recipientPubForUser,
    normalizeShareUsersFromPublicKeys,
    confirmGroupShareGaps,
    offerGroupShareGaps,
    reportGroupAccess,
    refreshGroupShareUI,
    refreshSharePickers,
    renderBatchShareTargets,
    normalizeShareCap,
    capLabel,
    syncReadOnlyOption,
    renderAccessPanel,
    openShareEditor,
    unshareSecret,
    renewDataKey,
    fingerprintOfB64,
  });

  function keyDirStorageKey() {
    return "tv_keydir_" + (vault.me?.tenant_id || "");
  }
  function loadKeyDir() {
    try {
      return JSON.parse(localStorage.getItem(keyDirStorageKey()) || "{}");
    } catch (_) {
      return {};
    }
  }
  function saveKeyDir(dir) {
    localStorage.setItem(keyDirStorageKey(), JSON.stringify(dir));
  }
  async function fingerprintOfB64(b64) {
    const raw = TVCrypto.b64dec(b64);
    const hash = await crypto.subtle.digest("SHA-256", raw);
    const hex = [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
    return hex.replace(/(.{4})/g, "$1 ").trim().toUpperCase();
  }
  const DECLINED_MS = 30000; // one "no" counts for all entries of a batch
  const declinedKeys = new Map();
  let keyDialog = Promise.resolve(); // batches ask one question at a time

  /**
   * True if data may be sealed for this key. The first key of a person is
   * remembered; a different one later needs an explicit comparison
   * (opts.ask), otherwise the person is skipped.
   */
  async function confirmRecipientKey(userId, username, publicKeyB64, opts = {}) {
    if (!userId || !publicKeyB64) return false;
    if (userId === vault.me?.user_id) return true;
    const fp = await fingerprintOfB64(publicKeyB64);
    const remember = () => {
      const dir = loadKeyDir();
      dir[userId] = { fp, username: username || userId, at: Date.now() };
      saveKeyDir(dir);
      return true;
    };
    const known = () => loadKeyDir()[userId]?.fp;
    if (!known()) return remember();
    if (known() === fp) return true;
    if (!opts.ask) return false;
    const answer = keyDialog.then(async () => {
      if (known() === fp) return true;
      if (Date.now() - (declinedKeys.get(userId + fp) || 0) < DECLINED_MS) return false;
      if (await askChangedKey(username || userId, known(), fp)) return remember();
      declinedKeys.set(userId + fp, Date.now());
      return false;
    });
    keyDialog = answer.catch(() => {});
    return answer;
  }

  function askChangedKey(name, before, now) {
    return new Promise((resolve) => {
      const dlg = el(`<dialog class="panel reauth-dialog key-dialog" aria-labelledby="keyDlgTitle">
        <form method="dialog">
          <h2 id="keyDlgTitle">Schlüssel hat sich geändert</h2>
          <p id="keyDlgMsg"></p>
          <p class="hint">Bisheriger Fingerabdruck</p><code data-before></code>
          <p class="hint">Neuer Fingerabdruck</p><code data-now></code>
          <label class="inline"><input type="checkbox" id="keyDlgOk" required /> Ich habe den neuen Fingerabdruck verglichen, er stimmt überein.</label>
          <div class="row">
            <button class="btn-accent" type="submit" value="ok" disabled>Schlüssel übernehmen</button>
            <button class="btn-ghost" type="button" autofocus>Nicht teilen</button>
          </div>
        </form></dialog>`);
      dlg.querySelector("#keyDlgMsg").textContent =
        `${name} verwendet einen anderen Vault-Schlüssel als bisher. Das ist normal, wenn ${name} die Schlüssel erneuert hat. Es kann aber auch ein untergeschobener Schlüssel sein. Fragen Sie ${name} persönlich oder am Telefon nach dem Fingerabdruck. Er steht unter „Passwörter & 2FA“ im Reiter „Schlüssel“.`;
      dlg.querySelector("[data-before]").textContent = before;
      dlg.querySelector("[data-now]").textContent = now;
      const ok = dlg.querySelector('button[type="submit"]');
      dlg.querySelector("#keyDlgOk").onchange = (ev) => { ok.disabled = !ev.target.checked; };
      dlg.querySelector('button[type="button"]').onclick = () => dlg.close();
      dlg.onclose = () => { dlg.remove(); resolve(dlg.returnValue === "ok"); };
      document.body.appendChild(dlg);
      dlg.showModal();
    });
  }

  function recipientPubForUser(userId, serverB64) {
    if (userId === vault.me?.user_id && vault.sk && TVCrypto.publicKeyFromSecret) {
      return TVCrypto.publicKeyFromSecret(vault.sk);
    }
    return TVCrypto.b64dec(serverB64);
  }

  function normalizeShareUsersFromPublicKeys(pks) {
    return (pks || [])
      .filter((p) => p.user_id !== vault.me?.user_id && p.onboarded !== false && p.public_key_b64)
      .map((p) => ({
        id: p.user_id,
        username: p.username || p.user_id,
        public_key_b64: p.public_key_b64,
      }));
  }

  async function fetchGroupShareGaps(opts = {}) {
    if (!vault.sk || vault.offlineMode) return [];
    const q = new URLSearchParams();
    if (opts.groupId) q.set("group_id", opts.groupId);
    if (opts.userId) q.set("user_id", opts.userId);
    const qs = q.toString();
    const data = await api("/api/secrets/group-share-gaps" + (qs ? "?" + qs : ""));
    return data.items || [];
  }

  const gapKey = (g) => g.user_id + "\0" + g.group_id;

  /**
   * Gives new group members access to the secrets shared with their group.
   * Nothing is sealed without a confirmation: membership is set by an
   * administrator, who must not gain access that way unnoticed.
   */
  async function confirmGroupShareGaps(opts = {}) {
    const result = { sealed: 0, failed: 0, skipped: 0 };
    const items = await fetchGroupShareGaps(opts);
    if (!items.length) return result;
    const chosen = await askGroupAccess(items);
    const allowed = new Map();
    for (const g of items) {
      if (!chosen.has(gapKey(g)) || allowed.has(g.user_id)) continue;
      allowed.set(g.user_id, await confirmRecipientKey(g.user_id, g.username, g.public_key_b64, { ask: true }));
    }
    const byShare = new Map();
    for (const g of items) {
      if (!chosen.has(gapKey(g)) || !allowed.get(g.user_id)) {
        result.skipped++;
        continue;
      }
      const key = g.secret_id + "\0" + g.group_id;
      if (!byShare.has(key)) byShare.set(key, []);
      byShare.get(key).push(g);
    }
    for (const group of byShare.values()) {
      try {
        if (!vault.sk) throw new Error("Vault gesperrt");
        const first = group[0];
        const dk = openDKFromEnvelope(first.envelope);
        const kv = first.key_version || first.envelope?.key_version || 1;
        const envelopes = group.map((g) =>
          TVCrypto.envelopeToAPI(
            g.user_id,
            TVCrypto.sealDataKeyForRecipient(dk, recipientPubForUser(g.user_id, g.public_key_b64), kv)
          )
        );
        dk.fill(0);
        await api("/api/secrets/" + first.secret_id + "/share-group", {
          method: "POST",
          body: JSON.stringify({ group_id: first.group_id, envelopes }),
        });
        result.sealed += envelopes.length;
      } catch (e) {
        console.warn("group access", e);
        result.failed += group.length;
      }
    }
    return result;
  }

  /** Asks which new members get access; resolves to the chosen gapKeys. */
  async function askGroupAccess(items) {
    const rows = new Map();
    for (const g of items) {
      const row = rows.get(gapKey(g)) || { ...g, count: 0 };
      row.count++;
      rows.set(gapKey(g), row);
    }
    for (const row of rows.values()) row.fp = await fingerprintOfB64(row.public_key_b64);
    return new Promise((resolve) => {
      const dlg = el(`<dialog class="panel reauth-dialog key-dialog" aria-labelledby="gapDlgTitle">
        <form method="dialog">
          <h2 id="gapDlgTitle">Neuen Gruppenmitgliedern Zugriff geben?</h2>
          <p>Ein Administrator hat diese Personen in eine Gruppe aufgenommen. Lesen können sie die gemeinsamen Secrets erst, wenn Sie zustimmen. Fragen Sie im Zweifel nach, und vergleichen Sie den Fingerabdruck.</p>
          <div data-rows></div>
          <div class="row">
            <button class="btn-accent" type="submit" value="ok" disabled>Zugriff geben</button>
            <button class="btn-ghost" type="button" autofocus>Nicht jetzt</button>
          </div>
        </form></dialog>`);
      const ok = dlg.querySelector('button[type="submit"]');
      const boxes = [...rows].map(([key, row]) => {
        const node = el(`<div class="gap-row"><label class="inline"><input type="checkbox" /> <span></span></label><code></code></div>`);
        node.querySelector("span").textContent =
          `${row.username} – Gruppe „${row.group_name || row.group_id}“, ${row.count === 1 ? "1 Secret" : row.count + " Secrets"}`;
        node.querySelector("code").textContent = row.fp;
        dlg.querySelector("[data-rows]").append(node);
        return { key, box: node.querySelector("input") };
      });
      const chosen = () => boxes.filter((b) => b.box.checked).map((b) => b.key);
      dlg.onchange = () => { ok.disabled = !chosen().length; };
      dlg.querySelector('button[type="button"]').onclick = () => dlg.close();
      dlg.onclose = () => { dlg.remove(); resolve(new Set(dlg.returnValue === "ok" ? chosen() : [])); };
      document.body.appendChild(dlg);
      dlg.showModal();
    });
  }

  /** After unlocking: only points out waiting members, the user decides. */
  async function offerGroupShareGaps() {
    n.querySelector("#groupGapNotice")?.remove();
    const names = [...new Set((await fetchGroupShareGaps()).map((g) => g.username))];
    if (!names.length) return;
    const who = names.length > 3 ? `${names.length} neue Gruppenmitglieder` : names.join(", ");
    ui.addNotice("groupGapNotice", `Warten auf Ihre Zustimmung zum Zugriff auf gemeinsame Secrets: ${who}.`, {
      action: "Prüfen",
      onAction: async () => {
        try {
          reportGroupAccess(await confirmGroupShareGaps());
          await offerGroupShareGaps();
        } catch (e) {
          alert(e.message);
        }
      },
    });
  }

  function reportGroupAccess(r) {
    if (r.failed) {
      alert(`Zugriff gegeben: ${r.sealed}, fehlgeschlagen: ${r.failed}. Hatte die Person früher schon Zugriff, muss zuerst der Schlüssel des Secrets erneuert werden.`);
    } else if (r.sealed) {
      announceA11y(`Zugriff auf ${r.sealed === 1 ? "1 Secret" : r.sealed + " Secrets"} gegeben`);
    }
  }

  async function refreshGroupShareUI() {
    try {
      vault.groups = await api("/api/groups");
    } catch (_) {
      vault.groups = [];
    }
    const groups = vault.groups || [];
    const gWrap = n.querySelector("#screateGroupsWrap");
    const gSel = n.querySelector("#screateGroups");
    if (gWrap && gSel) {
      gWrap.hidden = !groups.length;
      if (groups.length) {
        gSel.innerHTML = groups.map((g) => `<option value="${escapeHtml(g.id)}">${escapeHtml(g.name)}</option>`).join("");
      }
    }
    renderBatchShareTargets();
  }

  async function refreshSharePickers() {
    try {
      const pks = await api("/api/users/public-keys");
      vault.shareUsers = normalizeShareUsersFromPublicKeys(pks);
      const userSel = n.querySelector("#screateUsers");
      if (userSel) {
        userSel.innerHTML = vault.shareUsers
          .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.username)}</option>`)
          .join("");
      }
    } catch (_) {}
    renderBatchShareTargets();
  }

  function renderBatchShareTargets() {
    const kindSel = n.querySelector("#sBatchShareKind");
    const targetSel = n.querySelector("#sBatchShareTarget");
    if (!kindSel || !targetSel) return;
    const kind = kindSel.value === "group" ? "group" : "user";
    if (kind === "group") {
      const groups = vault.groups || [];
      targetSel.innerHTML = groups.length
        ? groups.map((g) => `<option value="${escapeHtml(g.id)}">${escapeHtml(g.name)}</option>`).join("")
        : `<option value="">Keine Gruppen</option>`;
      targetSel.disabled = !groups.length;
    } else {
      const users = vault.shareUsers || [];
      targetSel.innerHTML = users.length
        ? users.map((u) => `<option value="${escapeHtml(u.id)}">${escapeHtml(u.username)}</option>`).join("")
        : `<option value="">Keine Benutzer</option>`;
      targetSel.disabled = !users.length;
    }
  }

  ui.accessDnDBusy = false;
  let accessFilterDetail = "";
  let accessFilterModal = "";
  ui.shareEditorOpen = false;
  let shareEditorPreserveDetail = false;

  function normalizeShareCap(c) {
    const v = String(c || "").toLowerCase().trim();
    // The server only reports "read" for shares that really are read-only.
    if (v === "read" || v === "share" || v === "admin") return v;
    return "write";
  }

  function capLabel(c) {
    switch (normalizeShareCap(c)) {
      case "read": return "Nur lesen";
      case "share": return "Teilen";
      case "admin": return "Verwalten";
      default: return "Bearbeiten";
    }
  }

  function capRank(c) {
    switch (normalizeShareCap(c)) {
      case "read": return 1;
      case "write": return 2;
      case "share": return 3;
      case "admin": return 4;
      default: return 0;
    }
  }

  function capAtLeast(have, want) {
    return capRank(have) >= capRank(want);
  }

  function selectedShareCapability(kind) {
    const id = kind === "modal" ? "#smShareCap" : "#dShareCap";
    return normalizeShareCap(n.querySelector(id)?.value || "write");
  }

  // Recipients picked but not shared with yet, per panel: "user:<id>" → {kind, id, name}.
  const picked = { detail: new Map(), modal: new Map() };
  let pickedFor = ""; // the secret they were picked for

  function pickRecipient(panel, p, on = !picked[panel].has(`${p.kind}:${p.id}`)) {
    if (on) picked[panel].set(`${p.kind}:${p.id}`, p);
    else picked[panel].delete(`${p.kind}:${p.id}`);
    paintPicked(panel);
  }

  /** Marks the picked recipients and says on the button what a click will do. */
  function paintPicked(panel) {
    const { availEl, shareBtn, clearBtn } = accessPanelTargets(panel);
    availEl.querySelectorAll(".access-chip[data-kind]").forEach((chip) => {
      chip.setAttribute("aria-pressed", String(picked[panel].has(`${chip.dataset.kind}:${chip.dataset.id}`)));
    });
    const list = [...picked[panel].values()];
    shareBtn.disabled = !list.length;
    clearBtn.hidden = !list.length;
    shareBtn.textContent = list.length
      ? `Mit ${recipientsText(list)} teilen (${capLabel(selectedShareCapability(panel))})`
      : "Erst Empfänger auswählen";
  }

  async function shareWithPicked(panel) {
    const { errEl } = accessPanelTargets(panel);
    const secretId = ui.currentSecret?.id;
    if (ui.accessDnDBusy || !secretId || pickedFor !== secretId) return;
    const list = [...picked[panel].values()];
    const cap = selectedShareCapability(panel);
    const failed = [];
    let shared = 0;
    ui.accessDnDBusy = true;
    try {
      for (const p of list) {
        if (ui.currentSecret?.id !== secretId) return; // closed meanwhile
        try {
          const done = p.kind === "user" ? await sendUserShare(p.id, cap) : await sendGroupShare(p.id, cap);
          if (done) shared++;
          picked[panel].delete(`${p.kind}:${p.id}`);
        } catch (e) {
          failed.push(`${p.name}: ${e.message}`);
        }
      }
    } finally {
      ui.accessDnDBusy = false;
      if (shared && ui.currentSecret?.id === secretId) await afterShareMutation();
      else paintPicked(panel);
    }
    if (failed.length) {
      errEl.hidden = false;
      errEl.textContent = "Nicht geteilt mit " + failed.join("; ");
    }
  }

  function accessPanelTargets(kind) {
    if (kind === "modal") {
      return {
        kind,
        availEl: n.querySelector("#smAccessAvailable"),
        curEl: n.querySelector("#smAccessCurrent"),
        errEl: n.querySelector("#smAccessErr"),
        shareBtn: n.querySelector("#smShareGo"),
        clearBtn: n.querySelector("#smShareClear"),
        getFilter: () => accessFilterModal,
      };
    }
    return {
      kind,
      availEl: n.querySelector("#accessAvailable"),
      curEl: n.querySelector("#accessCurrent"),
      errEl: n.querySelector("#derr"),
      shareBtn: n.querySelector("#dShareGo"),
      clearBtn: n.querySelector("#dShareClear"),
      getFilter: () => accessFilterDetail,
    };
  }

  function wireAccessChip(el, kind, id, label) {
    el.draggable = true;
    el.dataset.kind = kind;
    el.dataset.id = id;
    el.addEventListener("dragstart", (ev) => {
      ev.dataTransfer.setData("text/plain", JSON.stringify({ kind, id, label }));
      ev.dataTransfer.effectAllowed = "move";
      el.classList.add("dragging");
    });
    el.addEventListener("dragend", () => el.classList.remove("dragging"));
  }

  function syncCacheShareMeta(secretId, access) {
    const it = vault.secretsCache.find((s) => s.id === secretId);
    if (!it || !access) return;
    it.shared_users = (access.shared_users || []).map((u) => u.username).filter(Boolean);
    it.shared_groups = (access.shared_groups || []).map((g) => g.name).filter(Boolean);
  }

  function capSelectHtml(current, attrs) {
    const cur = normalizeShareCap(current || "write");
    const opts = [
      ...(cur === "read" || vault.policy?.read_only_shares_allowed ? [["read", "Nur lesen"]] : []),
      ["write", "Bearbeiten"],
      ["share", "Teilen"],
      ["admin", "Verwalten"],
    ].map(([v, lab]) => `<option value="${v}"${v === cur ? " selected" : ""}>${lab}</option>`).join("");
    return `<select class="access-cap-inline" ${attrs || ""} aria-label="Rechte">${opts}</select>`;
  }

  /** Offers "Nur lesen" for new shares only if the company policy allows it, then as the default. */
  function syncReadOnlyOption() {
    const allowed = !!vault.policy?.read_only_shares_allowed;
    n.querySelectorAll("#dShareCap, #smShareCap, #screateCap, #sBatchShareCap").forEach((sel) => {
      const opt = sel.querySelector('option[value="read"]');
      if (allowed && !opt) sel.prepend(new Option("Nur lesen", "read", true, true));
      else if (!allowed && opt) opt.remove();
    });
  }

  async function renderAccessPanel(kind) {
    const targets = [];
    if (!kind || kind === "detail") {
      const detailOpen = n.querySelector("#sdetail") && !n.querySelector("#sdetail").hidden;
      if (detailOpen || kind === "detail") targets.push(accessPanelTargets("detail"));
    }
    if (!kind || kind === "modal") {
      if (ui.shareEditorOpen || kind === "modal") targets.push(accessPanelTargets("modal"));
    }
    if (!ui.currentSecret || !targets.length) return;

    const access = await api("/api/secrets/" + ui.currentSecret.id + "/access");
    vault.secretAccess = access;
    syncCacheShareMeta(ui.currentSecret.id, access);
    if (pickedFor !== ui.currentSecret.id) {
      pickedFor = ui.currentSecret.id;
      picked.detail.clear();
      picked.modal.clear();
    }
    const available = new Set([
      ...(access.available_users || []).map((u) => "user:" + u.id),
      ...(access.available_groups || []).map((g) => "group:" + g.id),
    ]);
    for (const map of Object.values(picked)) {
      for (const key of map.keys()) if (!available.has(key)) map.delete(key);
    }

    for (const t of targets) {
      const { availEl, curEl, errEl, getFilter } = t;
      if (!availEl || !curEl) continue;
      if (errEl) { errEl.hidden = true; errEl.textContent = ""; }
      const q = (getFilter() || "").trim().toLowerCase();
      const match = (s) => !q || String(s || "").toLowerCase().includes(q);

      const availParts = [];
      (access.available_users || []).filter((u) => match(u.username) || picked[t.kind].has("user:" + u.id)).forEach((u) => {
        availParts.push(`<div class="access-chip" role="button" tabindex="0" data-kind="user" data-id="${ui.escHtml(u.id)}" data-name="${ui.escHtml(u.username)}"><span>${ui.escHtml(u.username)} <span class="chip-meta">Benutzer</span></span></div>`);
      });
      (access.available_groups || []).filter((g) => match(g.name) || picked[t.kind].has("group:" + g.id)).forEach((g) => {
        availParts.push(`<div class="access-chip" role="button" tabindex="0" data-kind="group" data-id="${ui.escHtml(g.id)}" data-name="${ui.escHtml(g.name)}"><span>${ui.escHtml(g.name)} <span class="chip-meta">Gruppe</span></span></div>`);
      });
      availEl.innerHTML = availParts.join("") || `<p class="hint group-drop-hint">Keine weiteren Ziele</p>`;

      const curParts = [];
      const owner = access.owner || {};
      curParts.push(`<div class="access-chip owner"><span>${ui.escHtml(owner.username || owner.id || "Eigentümer")} <span class="chip-meta">Eigentümer${access.owner_active === false ? " (inaktiv, Freigabe bleibt bestehen)" : ""}</span></span></div>`);
      (access.shared_users || []).forEach((u) => {
        const cap = normalizeShareCap(u.capability || "write");
        curParts.push(`<div class="access-chip" data-kind="user" data-id="${ui.escHtml(u.id)}"><span>${ui.escHtml(u.username)} <span class="chip-meta">Benutzer</span></span>${capSelectHtml(cap, `data-set-user-cap="${ui.escHtml(u.id)}"`)}<button type="button" class="btn-ghost btn-icon btn-icon-sm" data-drop-user="${ui.escHtml(u.id)}" title="Freigabe entfernen" aria-label="Freigabe entfernen">${icon("close")}</button></div>`);
      });
      (access.shared_groups || []).forEach((g) => {
        const cap = normalizeShareCap(g.capability || "write");
        curParts.push(`<div class="access-chip" data-kind="group" data-id="${ui.escHtml(g.id)}"><span>${ui.escHtml(g.name)} <span class="chip-meta">Gruppe</span></span>${capSelectHtml(cap, `data-set-group-cap="${ui.escHtml(g.id)}"`)}<button type="button" class="btn-ghost btn-icon btn-icon-sm" data-drop-group="${ui.escHtml(g.id)}" title="Freigabe entfernen" aria-label="Freigabe entfernen">${icon("close")}</button></div>`);
      });
      curEl.innerHTML = curParts.join("");

      const myCap = access.my_capability || "";
      const canShare = capAtLeast(myCap, "share");
      const canAdmin = capAtLeast(myCap, "admin");
      availEl.querySelectorAll(".access-chip[data-kind]").forEach((el) => {
        wireAccessChip(el, el.dataset.kind, el.dataset.id, el.dataset.name);
        const toggle = () => {
          if (ui.accessDnDBusy || !canShare) return;
          pickRecipient(t.kind, { kind: el.dataset.kind, id: el.dataset.id, name: el.dataset.name });
        };
        el.addEventListener("click", toggle);
        el.addEventListener("keydown", (ev) => {
          if (ev.key !== "Enter" && ev.key !== " ") return;
          ev.preventDefault();
          toggle();
        });
        if (!canShare) {
          el.classList.add("access-chip-disabled");
          el.setAttribute("aria-disabled", "true");
        }
      });
      curEl.querySelectorAll(".access-chip[data-kind]").forEach((el) => {
        wireAccessChip(el, el.dataset.kind, el.dataset.id, el.textContent.trim());
      });
      curEl.querySelectorAll("[data-set-user-cap]").forEach((sel) => {
        sel.disabled = !canShare;
        Array.from(sel.options).forEach((opt) => { opt.disabled = !capAtLeast(myCap, opt.value); });
        sel.addEventListener("mousedown", (ev) => ev.stopPropagation());
        sel.addEventListener("click", (ev) => ev.stopPropagation());
        sel.onchange = async () => {
          if (!canShare || ui.accessDnDBusy) return;
          try { await shareSecretWithUser(sel.dataset.setUserCap, sel.value); }
          catch (e) {
            if (errEl) { errEl.hidden = false; errEl.textContent = e.message; }
            await renderAccessPanel(t.kind);
          }
        };
      });
      curEl.querySelectorAll("[data-set-group-cap]").forEach((sel) => {
        sel.disabled = !canShare;
        Array.from(sel.options).forEach((opt) => { opt.disabled = !capAtLeast(myCap, opt.value); });
        sel.addEventListener("mousedown", (ev) => ev.stopPropagation());
        sel.addEventListener("click", (ev) => ev.stopPropagation());
        sel.onchange = async () => {
          if (!canShare || ui.accessDnDBusy) return;
          try { await shareSecretWithGroup(sel.dataset.setGroupCap, sel.value); }
          catch (e) {
            if (errEl) { errEl.hidden = false; errEl.textContent = e.message; }
            await renderAccessPanel(t.kind);
          }
        };
      });
      curEl.querySelectorAll("[data-drop-user]").forEach((btn) => {
        btn.disabled = !canAdmin;
        btn.onclick = async (ev) => {
          ev.stopPropagation();
          if (!canAdmin) return;
          try { await unshareSecret({ userIds: [btn.dataset.dropUser] }); }
          catch (e) {
            if (errEl) { errEl.hidden = false; errEl.textContent = e.message; }
          }
        };
      });
      curEl.querySelectorAll("[data-drop-group]").forEach((btn) => {
        btn.disabled = !canAdmin;
        btn.onclick = async (ev) => {
          ev.stopPropagation();
          if (!canAdmin) return;
          try { await unshareSecret({ groupIds: [btn.dataset.dropGroup] }); }
          catch (e) {
            if (errEl) { errEl.hidden = false; errEl.textContent = e.message; }
          }
        };
      });

      const wireZone = (zone, onDrop) => {
        zone.ondragover = (ev) => {
          ev.preventDefault();
          zone.classList.add("drag-over");
        };
        zone.ondragleave = (ev) => {
          if (!zone.contains(ev.relatedTarget)) zone.classList.remove("drag-over");
        };
        zone.ondrop = async (ev) => {
          ev.preventDefault();
          zone.classList.remove("drag-over");
          let payload = {};
          try { payload = JSON.parse(ev.dataTransfer.getData("text/plain") || "{}"); } catch (_) {}
          if (!payload.kind || !payload.id) return;
          try { await onDrop(payload); }
          catch (e) {
            if (errEl) { errEl.hidden = false; errEl.textContent = e.message; }
          }
        };
      };
      wireZone(curEl, async (p) => {
        if (!canShare) throw new Error("Keine Teilen-Berechtigung");
        if (available.has(`${p.kind}:${p.id}`)) pickRecipient(t.kind, { kind: p.kind, id: p.id, name: p.label }, true);
      });
      wireZone(availEl, async (p) => {
        if (!canAdmin) throw new Error("Keine Verwalten-Berechtigung zum Entfernen");
        if (p.kind === "user") await unshareSecret({ userIds: [p.id] });
        else if (p.kind === "group") await unshareSecret({ groupIds: [p.id] });
      });

      const capPick = t.kind === "modal" ? n.querySelector("#smShareCap") : n.querySelector("#dShareCap");
      if (capPick) {
        capPick.disabled = !canShare;
        Array.from(capPick.options).forEach((opt) => {
          opt.disabled = !capAtLeast(myCap, opt.value);
        });
        if (capPick.selectedOptions[0]?.disabled) {
          const ok = Array.from(capPick.options).find((o) => !o.disabled);
          if (ok) capPick.value = ok.value;
        }
        capPick.onchange = () => paintPicked(t.kind);
      }
      t.shareBtn.onclick = () => shareWithPicked(t.kind).catch((e) => { errEl.hidden = false; errEl.textContent = e.message; });
      t.clearBtn.onclick = () => { picked[t.kind].clear(); paintPicked(t.kind); };
      paintPicked(t.kind);
      if (t.kind === "detail") {
        const editBtn = n.querySelector("#dedit");
        const delBtn = n.querySelector("#sdel");
        if (editBtn) editBtn.hidden = !capAtLeast(myCap, "write") || !!vault.offlineMode;
        if (delBtn) delBtn.hidden = !canAdmin || !!vault.offlineMode;
        n.querySelector("#dversions").hidden = !capAtLeast(myCap, "write") || !!vault.offlineMode ||
          vault.policy?.secret_versions_kept === 0;
      }
    }

    const sub = n.querySelector("#shareAccessSubtitle");
    if (sub && ui.shareEditorOpen) {
      const users = (access.shared_users || []).map((u) => u.username).filter(Boolean);
      const groups = (access.shared_groups || []).map((g) => g.name).filter(Boolean);
      const bits = [];
      if (users.length) bits.push("Benutzer: " + users.join(", "));
      if (groups.length) bits.push("Gruppen: " + groups.join(", "));
      const my = access.my_capability ? "Ihre Rechte: " + capLabel(access.my_capability) : "";
      sub.textContent = [bits.length ? bits.join(" · ") : "Noch nicht geteilt", my].filter(Boolean).join(" · ");
    }
  }

  async function afterShareMutation() {
    const sid = ui.currentSecret?.id;
    if (!sid) return;
    ui.currentSecret = await api("/api/secrets/" + sid);
    const detailOpen = n.querySelector("#sdetail") && !n.querySelector("#sdetail").hidden;
    if (detailOpen) {
      ui.renderDetailRecipients(ui.currentSecret, ui.currentSecret.key_version);
      await renderAccessPanel("detail");
    }
    if (ui.shareEditorOpen) await renderAccessPanel("modal");
    await ui.refreshSecrets(true);
    if (ui.currentSecret.visibility === "shared" && vault.listScope === "mine") {
      ui.navigateTo("vault:shared");
    } else if (ui.currentSecret.visibility !== "shared" && vault.listScope === "shared") {
      ui.navigateTo("vault:mine");
    }
  }

  async function openShareEditor(id) {
    const locks = vault.lockCount;
    if (vault.offlineMode) throw new Error("Offline — Teilen nicht möglich");
    const err = n.querySelector("#smAccessErr");
    if (err) { err.hidden = true; err.textContent = ""; }
    const detailOpen = n.querySelector("#sdetail") && !n.querySelector("#sdetail").hidden;
    shareEditorPreserveDetail = detailOpen && ui.currentSecret?.id === id;
    const det = await api("/api/secrets/" + id);
    ui.currentSecret = det;
    let title = id;
    try {
      const dk = openDKFromEnvelope(det.envelope);
      title = await TVCrypto.decryptTitle(
        TVCrypto.b64dec(det.title_ciphertext_b64),
        TVCrypto.b64dec(det.title_nonce_b64),
        dk, det.key_version
      );
      dk.fill(0);
    } catch (_) {}
    assertStillOpen(locks);
    n.querySelector("#shareAccessTitle").textContent = "Zugriff: " + title;
    ui.shareEditorOpen = true;
    const modal = n.querySelector("#shareAccessModal");
    modal.hidden = false;
    document.body.classList.add("secret-modal-open");
    await renderAccessPanel("modal");
  }

  function closeShareEditor() {
    const modal = n.querySelector("#shareAccessModal");
    if (modal) modal.hidden = true;
    ui.shareEditorOpen = false;
    picked.modal.clear();
    const detailOpen = n.querySelector("#sdetail") && !n.querySelector("#sdetail").hidden;
    if (!detailOpen) {
      document.body.classList.remove("secret-modal-open");
      if (!shareEditorPreserveDetail) {
        ui.currentSecret = null;
        ui.currentSecretPayload = null;
        ui.currentSecretTitle = "";
      }
    }
    shareEditorPreserveDetail = false;
    ui.paintSecretList();
  }

  async function shareSecretWithUser(userId, capability) {
    if (ui.accessDnDBusy || !ui.currentSecret || !userId) return;
    ui.accessDnDBusy = true;
    try {
      if (await sendUserShare(userId, capability)) await afterShareMutation();
    } finally {
      ui.accessDnDBusy = false;
    }
  }

  /** Resolves to false if the recipient's key was not confirmed. */
  async function sendUserShare(userId, capability) {
    const secret = ui.currentSecret;
    const pks = await api("/api/users/public-keys");
    const pk = pks.find((p) => p.user_id === userId);
    if (!pk) throw new Error("Pubkey fehlt");
    if (!(await confirmRecipientKey(userId, pk.username, pk.public_key_b64, { ask: true }))) return false;
    const dk = openDKFromEnvelope(secret.envelope);
    const env = TVCrypto.sealDataKeyForRecipient(dk, recipientPubForUser(userId, pk.public_key_b64), secret.key_version);
    dk.fill(0);
    await api("/api/secrets/" + secret.id + "/share", {
      method: "POST",
      body: JSON.stringify({
        capability: normalizeShareCap(capability),
        envelopes: [TVCrypto.envelopeToAPI(userId, env)],
      }),
    });
    return true;
  }

  async function shareSecretWithGroup(groupId, capability) {
    if (ui.accessDnDBusy || !ui.currentSecret || !groupId) return;
    ui.accessDnDBusy = true;
    try {
      if (await sendGroupShare(groupId, capability)) await afterShareMutation();
    } finally {
      ui.accessDnDBusy = false;
    }
  }

  /** Resolves to false if no member's key was confirmed. */
  async function sendGroupShare(groupId, capability) {
    const secret = ui.currentSecret;
    let pks = null;
    try {
      pks = await api("/api/secrets/" + secret.id + "/group-member-keys?group_id=" + encodeURIComponent(groupId));
    } catch (e) {
      if (e?.status !== 403) throw e;
      pks = await api("/api/groups/" + encodeURIComponent(groupId) + "/member-keys");
    }
    if (!pks.length) throw new Error("Keine registrierten Gruppenmitglieder");
    const allowed = [];
    for (const p of pks) {
      if (await confirmRecipientKey(p.user_id, p.username, p.public_key_b64, { ask: true })) allowed.push(p);
    }
    if (!allowed.length) return false;
    const dk = openDKFromEnvelope(secret.envelope);
    const envelopes = allowed.map((p) =>
      TVCrypto.envelopeToAPI(
        p.user_id,
        TVCrypto.sealDataKeyForRecipient(dk, recipientPubForUser(p.user_id, p.public_key_b64), secret.key_version)
      )
    );
    dk.fill(0);
    await api("/api/secrets/" + secret.id + "/share-group", {
      method: "POST",
      body: JSON.stringify({ group_id: groupId, capability: normalizeShareCap(capability), envelopes }),
    });
    return true;
  }

  /** Encrypts a secret with a new data key and seals it for keepUsers only. */
  async function rotateDataKey(det, keepUsers, extra) {
    const oldDk = openDKFromEnvelope(det.envelope);
    const kv = det.key_version;
    const title = await TVCrypto.decryptTitle(
      TVCrypto.b64dec(det.title_ciphertext_b64),
      TVCrypto.b64dec(det.title_nonce_b64),
      oldDk, kv
    );
    const pt = await TVCrypto.decryptPayload(
      TVCrypto.b64dec(det.ciphertext_b64),
      TVCrypto.b64dec(det.nonce_b64),
      oldDk, kv
    );
    oldDk.fill(0);
    const newKv = kv + 1;
    const newDk = TVCrypto.generateDataKey();
    const titleEnc = await TVCrypto.encryptTitle(title, newDk, newKv);
    const bodyEnc = await TVCrypto.encryptPayload(pt, newDk, newKv);
    const pks = await api("/api/users/public-keys");
    const byId = Object.fromEntries(pks.map((p) => [p.user_id, p]));
    const envelopes = [];
    for (const uid of keepUsers) {
      const pk = byId[uid];
      if (!pk?.public_key_b64) continue; // inactive: cannot receive a key, must not block the others
      if (!(await confirmRecipientKey(uid, pk.username, pk.public_key_b64, { ask: true }))) {
        throw new Error("Empfängerschlüssel nicht bestätigt: " + (pk.username || uid));
      }
      envelopes.push(TVCrypto.envelopeToAPI(uid, TVCrypto.sealDataKeyForRecipient(newDk, recipientPubForUser(uid, pk.public_key_b64), newKv)));
    }
    newDk.fill(0);
    await api("/api/secrets/" + det.id + "/rotate", {
      method: "POST",
      body: JSON.stringify({
        title_ciphertext_b64: TVCrypto.b64enc(titleEnc.ciphertext),
        title_nonce_b64: TVCrypto.b64enc(titleEnc.nonce),
        ciphertext_b64: TVCrypto.b64enc(bodyEnc.ciphertext),
        nonce_b64: TVCrypto.b64enc(bodyEnc.nonce),
        key_version: newKv,
        base_revision: det.revision,
        envelopes,
        ...extra,
      }),
    });
  }

  /** New data key, same content, same recipients. */
  async function renewDataKey(det) {
    const access = await api("/api/secrets/" + det.id + "/access");
    const keep = new Set([access.owner?.id || det.created_by, vault.me.user_id]);
    (access.shared_users || []).forEach((u) => keep.add(u.id));
    for (const g of access.shared_groups || []) {
      const members = await api("/api/secrets/" + det.id + "/group-member-keys?group_id=" + encodeURIComponent(g.id));
      members.forEach((m) => keep.add(m.user_id));
    }
    await rotateDataKey(det, keep, { skip_history: true });
  }

  async function unshareSecret({ userIds = [], groupIds = [], dropDirect = true }) {
    if (ui.accessDnDBusy || !ui.currentSecret) return;
    if (!userIds.length && !groupIds.length) return;
    ui.accessDnDBusy = true;
    try {
      const access = vault.secretAccess || await api("/api/secrets/" + ui.currentSecret.id + "/access");
      const keepUsers = new Set();
      const ownerId = access.owner?.id || ui.currentSecret.created_by || vault.me.user_id;
      keepUsers.add(ownerId);
      keepUsers.add(vault.me.user_id);
      (access.shared_users || []).forEach((u) => {
        if (dropDirect && userIds.includes(u.id)) return;
        keepUsers.add(u.id);
      });
      const remainingGroups = (access.shared_groups || []).filter((g) => !groupIds.includes(g.id));
      for (const g of remainingGroups) {
        const members = await api("/api/secrets/" + ui.currentSecret.id + "/group-member-keys?group_id=" + encodeURIComponent(g.id));
        members.forEach((m) => keepUsers.add(m.user_id));
      }
      await rotateDataKey(ui.currentSecret, keepUsers, {
        drop_user_ids: dropDirect ? userIds : [],
        drop_group_ids: groupIds,
      });
      await afterShareMutation();
    } finally {
      ui.accessDnDBusy = false;
    }
  }

  const accessSearch = n.querySelector("#accessAvailSearch");
  if (accessSearch) {
    accessSearch.oninput = () => {
      accessFilterDetail = accessSearch.value || "";
      if (ui.currentSecret && !vault.offlineMode) renderAccessPanel("detail").catch(() => {});
    };
  }
  const smAccessSearch = n.querySelector("#smAccessSearch");
  if (smAccessSearch) {
    smAccessSearch.oninput = () => {
      accessFilterModal = smAccessSearch.value || "";
      if (ui.currentSecret && ui.shareEditorOpen) renderAccessPanel("modal").catch(() => {});
    };
  }
  n.querySelector("#shareAccessClose").onclick = closeShareEditor;
  n.querySelector("#shareAccessBackdrop").onclick = closeShareEditor;
}

/** "berta", "Gruppe Betrieb" or "2 Personen und 1 Gruppe". */
function recipientsText(list) {
  if (list.length === 1) return (list[0].kind === "group" ? "Gruppe " : "") + list[0].name;
  const users = list.filter((p) => p.kind === "user").length;
  const groups = list.length - users;
  return [
    users && (users === 1 ? "1 Person" : `${users} Personen`),
    groups && (groups === 1 ? "1 Gruppe" : `${groups} Gruppen`),
  ].filter(Boolean).join(" und ");
}
