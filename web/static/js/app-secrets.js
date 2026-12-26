// List of secrets: loading, search, tags, selection.
// Classic script: all files in js/ and app.js share one global scope.

function setupSecrets(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, {
    fetchSecretDetailWithRetry,
    updateSecretPayloadById,
    convertOldEntries,
    filterVisibleSecrets,
    ensureFilterReady,
    escHtml,
    applyReadOnlyFavorite,
    loadSecretPayload,
    paintSecretList,
    decryptListTitles,
    refreshSecrets,
    autoRefreshSecrets,
    bindSecretAutoRefresh,
    secretRowButton,
  });

  /** A button in the list row of a secret, however often the list was painted. */
  function secretRowButton(id, sel) {
    return [...n.querySelectorAll("#slist " + sel)].find((b) => (b.dataset.openId || b.dataset.shareEdit) === id)
      || n.querySelector("#ssearch");
  }

  function updateSelectionBar() {
    const visible = filterVisibleSecrets();
    const nSel = visible.filter((it) => vault.selectedIds.has(it.id)).length;
    const batchWrap = n.querySelector("#sBatchWrap");
    if (batchWrap) batchWrap.hidden = !nSel;
    const countEl = n.querySelector("#selCount");
    if (countEl) countEl.textContent = nSel ? `${nSel} ausgewählt` : "Keine Auswahl";
    const batchStatus = n.querySelector("#sBatchStatus");
    if (batchStatus) {
      batchStatus.textContent = nSel
        ? `${nSel} ausgewählt · Batch aktiv`
        : "Auswahl erforderlich";
    }
    const sCount = n.querySelector("#sCount");
    if (sCount) {
      const scopeLabel = vault.listScope === "favorites"
        ? "Favoriten"
        : vault.listScope === "shared"
          ? "geteilt"
          : "privat";
      sCount.textContent = `${visible.length} ${scopeLabel}`;
    }
    syncSelectVisibleButton();
    const moreWrap = n.querySelector("#sLoadMoreWrap");
    const moreBtn = n.querySelector("#sMore");
    const moreHint = n.querySelector("#sLoadMoreHint");
    const shown = Math.min(rowLimit(), visible.length);
    const rest = visible.length - shown;
    if (moreWrap) moreWrap.hidden = !rest;
    if (moreHint && rest) {
      moreHint.textContent = `${shown} von ${visible.length} Einträgen angezeigt. Suche und Export umfassen alle.`;
    }
    if (moreBtn && rest) {
      moreBtn.textContent = `Weitere ${Math.min(vault.pageLimit, rest)} anzeigen`;
    }
  }

  // Every shown row fetches its secret, so long lists are painted in steps.
  // Another view, search or filter starts from the top again.
  let rows = { view: "", limit: 0 };
  function rowLimit() {
    const view = JSON.stringify([vault.listScope, vault.searchQuery, vault.tagFilters, vault.sortMode]);
    if (rows.view !== view) rows = { view, limit: vault.pageLimit };
    return rows.limit;
  }

  function bindSecretCheckbox(cb, id) {
    cb.checked = vault.selectedIds.has(id);
    cb.onchange = () => {
      if (cb.checked) vault.selectedIds.add(id);
      else vault.selectedIds.delete(id);
      updateSelectionBar();
    };
  }

  async function fetchSecretDetailWithRetry(id, retries = 2) {
    let lastErr;
    for (let attempt = 0; attempt <= retries; attempt++) {
      try {
        return await api("/api/secrets/" + id);
      } catch (e) {
        lastErr = e;
        if (attempt < retries) {
          await new Promise((r) => setTimeout(r, 250 * (attempt + 1)));
        }
      }
    }
    throw lastErr || new Error("Secret-Detail nicht ladbar");
  }

  async function updateSecretPayloadById(id, mutatePayload, opts = {}, retries = 2) {
    try {
      return await updateSecretPayloadOnce(id, mutatePayload, opts);
    } catch (e) {
      if (e.code !== "edit_conflict" || !retries) throw e;
      return updateSecretPayloadById(id, mutatePayload, opts, retries - 1);
    }
  }

  async function updateSecretPayloadOnce(id, mutatePayload, opts) {
    const det = await fetchSecretDetailWithRetry(id);
    const dk = openDKFromEnvelope(det.envelope);
    try {
      const opened = await decryptSecret(id, det);
      const payload = normalizeSecretPayload(opened.payload);
      const before = JSON.stringify(payload);
      const draft = normalizeSecretPayload(JSON.parse(JSON.stringify(payload)));
      const nextPayload = normalizeSecretPayload(mutatePayload(draft) || draft);
      if (before === JSON.stringify(nextPayload)) {
        return { changed: false, payload: nextPayload };
      }
      const sealed = await encryptSecret(id, opened.title, nextPayload, dk, det.key_version);
      await api("/api/secrets/" + id, {
        method: "PUT",
        body: JSON.stringify({ ...sealed, base_revision: det.revision, ...opts }),
      });
      return { changed: true, payload: nextPayload };
    } finally {
      dk.fill(0);
    }
  }

  /**
   * Converts entries of versions up to 1.6.11, which are not bound to their
   * secret. Runs after unlocking; what is left over follows the next time.
   */
  async function convertOldEntries() {
    n.querySelector("#oldFormatNotice")?.remove();
    if (!vault.sk || vault.offlineMode) return;
    const locks = vault.lockCount;
    const state = await api("/api/secrets/old-format");
    if (vault.lockCount !== locks) return;
    if (!state.ready) {
      const later = "tv_old_format_hint";
      if (state.total && canAccessAdminNav("admin:crypto") && !(Date.now() < Number(localStorage.getItem(later)))) {
        ui.addNotice("oldFormatNotice", `${countSecrets(state.total)} im alten, schwächer geschützten Format. TeamVault stellt sie nach dem Entsperren selbst um, sobald die Mindestversion der Clients auf 1.7.0 oder höher steht. Ältere Clients können umgestellte Einträge nicht öffnen.`, {
          action: "Einstellung öffnen",
          onAction: () => ui.navigateTo("admin:crypto"),
          onClose: () => localStorage.setItem(later, String(Date.now() + 30 * 86400000)),
        });
      }
      return;
    }
    const ids = state.secret_ids;
    if (!ids.length) return;
    let done = 0, failed = 0, stopped = "";
    ui.addNotice("oldFormatNotice", `${ids.length === 1 ? "1 Eintrag wird" : `${ids.length} Einträge werden`} auf das neue Format umgestellt. Sie können weiterarbeiten.`);
    for (const id of ids) {
      if (ui.currentSecret?.id === id) continue; // open right now, perhaps being edited
      try {
        const det = await api("/api/secrets/" + id);
        if (vault.lockCount !== locks) return;
        const sealed = await convertSecret(id, det);
        if (vault.lockCount !== locks) return;
        await api("/api/secrets/" + id, { method: "PUT", body: JSON.stringify({ ...sealed, base_revision: det.revision, convert: true }) });
        done++;
      } catch (e) {
        if (vault.lockCount !== locks) return;
        // Changed, converted, deleted or no longer shared since the list was loaded.
        if ([403, 404, 409].includes(e.status)) continue;
        console.warn("convert", id, e);
        if (e.status || e.code === "unreachable") {
          stopped = e.message;
          break;
        }
        failed++; // cannot be opened; nothing was changed
      }
    }
    n.querySelector("#oldFormatNotice")?.remove();
    if (done) await ui.refreshSecrets().catch(() => {});
    const text = [
      done && `${done === 1 ? "1 Eintrag wurde" : `${done} Einträge wurden`} auf das neue Format umgestellt. Am Inhalt hat sich nichts geändert.`,
      failed && `${failed === 1 ? "1 Eintrag ließ" : `${failed} Einträge ließen`} sich nicht öffnen und ${failed === 1 ? "blieb" : "blieben"} unverändert.`,
      stopped && `Das Umstellen wurde unterbrochen und geht nach dem nächsten Entsperren weiter: ${stopped}`,
    ].filter(Boolean).join(" ");
    if (text) ui.addNotice("oldFormatNotice", text);
  }
  const countSecrets = (k) => (k === 1 ? "1 Eintrag ist noch" : `${k} Einträge sind noch`);

  async function persistFavoriteToSecret(it, on) {
    if (!it || vault.offlineMode || !vault.sk) return;
    if (!it.has_access) throw new Error("Kein Zugriff");
    if (it.my_capability === "read") return; // the mark stays in this browser
    try {
      const { payload } = await updateSecretPayloadById(it.id, (payload) => {
        payload.favorite = !!on;
        return payload;
      }, { skip_history: true });
      if (payload) it._payload = payload;
    } catch (e) {
      if (e.status !== 403) throw e; // read-only since the list was loaded
    }
  }

  async function setUserFavorite(secretId, on) {
    if (!secretId) return;
    const it = vault.secretsCache.find((s) => s.id === secretId);
    const previous = favoriteStateForItem(it);
    if (on) vault.userFavoriteIds.add(secretId);
    else vault.userFavoriteIds.delete(secretId);
    if (it) {
      it.favorite = !!on;
      it._favorite = !!on;
      if (it._payload) it._payload.favorite = !!on;
    }
    persistUserFavorites();
    try {
      await persistFavoriteToSecret(it, on);
    } catch (e) {
      if (previous) vault.userFavoriteIds.add(secretId);
      else vault.userFavoriteIds.delete(secretId);
      if (it) {
        it.favorite = previous;
        it._favorite = previous;
        if (it._payload) it._payload.favorite = previous;
      }
      persistUserFavorites();
      throw e;
    }
  }

  async function toggleUserFavorite(secretId) {
    const current = favoriteStateForItem(vault.secretsCache.find((s) => s.id === secretId));
    await setUserFavorite(secretId, !current);
  }

  function syncViewToggle() {
    n.querySelectorAll("[data-view]").forEach((btn) => {
      const on = btn.dataset.view === vault.viewMode;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }

  function setViewMode(mode) {
    if (mode !== "list" && mode !== "table" && mode !== "tiles") return;
    vault.viewMode = mode;
    try { localStorage.setItem("tv-secrets-view", mode); } catch (_) {}
    syncViewToggle();
    paintSecretList();
  }

  n.querySelectorAll("[data-view]").forEach((btn) => {
    btn.onclick = () => setViewMode(btn.dataset.view);
  });
  syncViewToggle();

  const secretsWorkspace = n.querySelector(".secrets-workspace");
  const secretsSidebar = n.querySelector("#sSecretsSidebar");
  const secretsSidebarToggle = n.querySelector("#sSidebarToggle");
  function syncSecretsSidebarState() {
    if (!secretsWorkspace || !secretsSidebar || !secretsSidebarToggle) return;
    const open = !!vault.secretsSidebarOpen;
    secretsWorkspace.classList.toggle("sidebar-collapsed", !open);
    secretsSidebar.setAttribute("aria-hidden", open ? "false" : "true");
    secretsSidebarToggle.setAttribute("aria-expanded", open ? "true" : "false");
    secretsSidebarToggle.innerHTML = btnLabel("open", open ? "Optionen ausblenden" : "Optionen einblenden");
  }
  if (secretsSidebarToggle) {
    secretsSidebarToggle.onclick = () => {
      vault.secretsSidebarOpen = !vault.secretsSidebarOpen;
      try { localStorage.setItem("tv-secrets-sidebar-open", vault.secretsSidebarOpen ? "1" : "0"); } catch (_) {}
      syncSecretsSidebarState();
    };
  }
  syncSecretsSidebarState();

  const sortButtons = [...n.querySelectorAll("[data-sort]")];
  function syncSortButtons() {
    sortButtons.forEach((btn) => {
      const on = btn.dataset.sort === vault.sortMode;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }
  if (sortButtons.length) {
    syncSortButtons();
    sortButtons.forEach((btn) => {
      btn.onclick = () => {
        const v = btn.dataset.sort;
        if (v !== "title-asc" && v !== "title-desc" && v !== "recent") return;
        vault.sortMode = v;
        try { localStorage.setItem("tv-secrets-sort", v); } catch (_) {}
        syncSortButtons();
        paintSecretList();
      };
    });
  }

  n.querySelector("#ssearch").oninput = () => {
    vault.searchQuery = n.querySelector("#ssearch").value.trim().toLowerCase();
    paintSecretList();
  };

  function setTagFilters(tags) {
    vault.tagFilters = [...new Set((tags || []).map((t) => String(t).trim()).filter(Boolean))];
    paintTagFilterUI();
    paintSecretList();
  }

  function paintTagFilterUI() {
    const summary = n.querySelector("#stagSummary");
    const clear = n.querySelector("#stagClear");
    const cur = vault.tagFilters || [];
    if (summary) {
      const base = "Bei mehreren Tags müssen alle passen.";
      const active = cur.length ? ` · ${cur.length} aktiv` : "";
      setHintBox(summary, base + active);
    }
    if (clear) clear.disabled = !cur.length;
  }

  function updateTagOptions() {
    const box = n.querySelector("#stagOptions");
    if (!box) return;
    const tags = [...new Set(vault.secretsCache.flatMap((s) => s._tags || []).filter(Boolean))].sort();
    const cur = new Set(vault.tagFilters || []);
    const kept = (vault.tagFilters || []).filter((t) => t === NO_TAGS_FILTER || tags.includes(t));
    const pruned = kept.length !== (vault.tagFilters || []).length;
    vault.tagFilters = kept;
    const noTagsActive = cur.has(NO_TAGS_FILTER);
    box.innerHTML =
      `<button type="button" class="tag tag-filter-option${kept.length ? "" : " active"}" data-tag-clear="1" aria-pressed="${kept.length ? "false" : "true"}">Alle</button>` +
      `<button type="button" class="tag tag-filter-option${noTagsActive ? " active" : ""}" data-tag-filter="${NO_TAGS_FILTER}" aria-pressed="${noTagsActive ? "true" : "false"}">Keine</button>` +
      tags.map((t) => `<button type="button" class="tag tag-filter-option${cur.has(t) && tags.includes(t) ? " active" : ""}" data-tag-filter="${escHtml(t)}" aria-pressed="${cur.has(t) && tags.includes(t) ? "true" : "false"}">${escHtml(t)}</button>`).join("") +
      (vault.secretsCache.some(needsSecretMeta) ? `<button type="button" class="btn-ghost btn-sm" data-tag-load="1" title="Tags der noch nicht angezeigten Einträge laden">Alle Tags laden</button>` : "");
    box.querySelectorAll("[data-tag-filter]").forEach((btn) => {
      btn.onclick = () => {
        const tag = btn.dataset.tagFilter;
        const next = new Set(vault.tagFilters || []);
        if (tag === NO_TAGS_FILTER) {
          if (next.has(NO_TAGS_FILTER)) next.delete(NO_TAGS_FILTER);
          else {
            next.clear();
            next.add(NO_TAGS_FILTER);
          }
        } else {
          next.delete(NO_TAGS_FILTER);
          if (next.has(tag)) next.delete(tag);
          else next.add(tag);
        }
        setTagFilters([...next]);
      };
    });
    const clearBtn = box.querySelector("[data-tag-clear]");
    if (clearBtn) clearBtn.onclick = () => setTagFilters([]);
    const loadBtn = box.querySelector("[data-tag-load]");
    // Only on request: opening an entry is written to the audit log.
    if (loadBtn) loadBtn.onclick = async () => {
      loadBtn.disabled = true;
      loadBtn.textContent = "Lade Tags…";
      await mapPool(vault.secretsCache.filter(needsSecretMeta), 4, enrichSecretMeta);
      updateTagOptions();
      (box.querySelector("[data-tag-clear]") || box).focus();
    };
    paintTagFilterUI();
    if (pruned) paintSecretList();
  }

  const stagClear = n.querySelector("#stagClear");
  if (stagClear) {
    stagClear.onclick = () => {
      setTagFilters([]);
    };
  }
  const selAllVisibleBtn = n.querySelector("#selAllVisible");
  const selAllVisibleState = n.querySelector("#selAllVisibleState");
  function syncSelectVisibleButton() {
    if (!selAllVisibleBtn) return;
    const visible = filterVisibleSecrets();
    const selectedVisible = visible.filter((it) => vault.selectedIds.has(it.id)).length;
    const allVisibleSelected = visible.length > 0 && selectedVisible === visible.length;
    const mixed = selectedVisible > 0 && !allVisibleSelected;
    selAllVisibleBtn.classList.toggle("active", allVisibleSelected);
    selAllVisibleBtn.classList.toggle("mixed", mixed);
    selAllVisibleBtn.setAttribute("aria-checked", mixed ? "mixed" : allVisibleSelected ? "true" : "false");
    const label = allVisibleSelected
      ? "Alle Einträge dieser Ansicht sind ausgewählt"
      : mixed
        ? "Ein Teil der Einträge dieser Ansicht ist ausgewählt"
        : "Keine Einträge dieser Ansicht sind ausgewählt";
    selAllVisibleBtn.setAttribute("aria-label", "Alle Einträge dieser Ansicht auswählen oder abwählen");
    if (selAllVisibleState) selAllVisibleState.textContent = label;
    selAllVisibleBtn.title = label;
  }
  if (selAllVisibleBtn) {
    const toggleVisibleSelection = () => {
      const visible = filterVisibleSecrets();
      const selectedVisible = visible.filter((it) => vault.selectedIds.has(it.id)).length;
      const turnOn = !(visible.length > 0 && selectedVisible === visible.length);
      for (const it of visible) {
        if (turnOn) vault.selectedIds.add(it.id);
        else vault.selectedIds.delete(it.id);
      }
      paintSecretList();
    };
    selAllVisibleBtn.onclick = toggleVisibleSelection;
  }

  function needsSecretMeta(it) {
    return !it._metaLoaded && it.has_access;
  }

  function matchesOwnership(it) {
    if (!it.has_access) return false;
    if (vault.listScope === "favorites") return favoriteStateForItem(it);
    const vis = (it.visibility || "private") === "shared" ? "shared" : "private";
    return vault.listScope === "shared" ? vis === "shared" : vis === "private";
  }

  function sortSecretItems(items) {
    const mode = vault.sortMode;
    const out = [...items];
    const cmpTitle = (a, b) =>
      secretTitleLabel(a).localeCompare(secretTitleLabel(b), "de", { sensitivity: "base" });
    if (mode === "title-desc") out.sort((a, b) => cmpTitle(b, a));
    else if (mode === "title-asc") out.sort(cmpTitle);
    return out;
  }

  function buildOrderedSecretGroups(filtered) {
    if (vault.listScope === "favorites") {
      const items = sortSecretItems(filtered);
      return { groups: [{ label: null, items }], flat: items };
    }
    const fav = [];
    const rest = [];
    for (const it of filtered) {
      if (favoriteStateForItem(it)) fav.push(it);
      else rest.push(it);
    }
    const favSorted = sortSecretItems(fav);
    const restSorted = sortSecretItems(rest);
    const showLabels = favSorted.length > 0 && restSorted.length > 0;
    const groups = [];
    if (favSorted.length) {
      groups.push({ label: showLabels ? "Favoriten" : null, items: favSorted });
    }
    if (restSorted.length) {
      groups.push({ label: showLabels ? "Weitere Einträge" : null, items: restSorted });
    }
    return { groups, flat: [...favSorted, ...restSorted] };
  }

  function favoriteToggleButton(it) {
    if (!it.has_access || vault.offlineMode) return "";
    const on = favoriteStateForItem(it);
    return `<button type="button" class="btn-icon fav-toggle${on ? " is-fav" : ""}" data-fav-toggle="${escHtml(it.id)}" title="${on ? "Aus Favoriten entfernen" : "Als Favorit markieren"}" aria-pressed="${on ? "true" : "false"}">${icon("star", "fav-ico")}</button>`;
  }

  function bindFavoriteToggles(root) {
    if (!root) return;
    root.querySelectorAll("[data-fav-toggle]").forEach((btn) => {
      btn.onclick = async (ev) => {
        ev.stopPropagation();
        ev.preventDefault();
        try {
          btn.disabled = true;
          await toggleUserFavorite(btn.dataset.favToggle);
        } catch (e) {
          alert(e.message || String(e));
        } finally {
          btn.disabled = false;
          paintSecretList();
        }
      };
    });
  }

  function filterVisibleSecrets() {
    const q = vault.searchQuery;
    const wantTags = vault.tagFilters || [];
    return vault.secretsCache.filter((it) => {
      if (!matchesOwnership(it)) return false;
      if (wantTags.length) {
        const have = it._tags || [];
        const wantNoTags = wantTags.includes(NO_TAGS_FILTER);
        const explicit = wantTags.filter((t) => t !== NO_TAGS_FILTER);
        if (wantNoTags && have.length) return false;
        if (explicit.length && !explicit.every((t) => have.includes(t))) return false;
      }
      if (!q) return true;
      const title = (it._title || "").toLowerCase();
      const user = (it._username || "").toLowerCase();
      const tags = (it._tags || []).join(" ").toLowerCase();
      const creator = (it.created_by_username || "").toLowerCase();
      const groups = (it.shared_groups || []).join(" ").toLowerCase();
      const shareUsers = (it.shared_users || []).join(" ").toLowerCase();
      return title.includes(q) || user.includes(q) || tags.includes(q) ||
        creator.includes(q) || groups.includes(q) || shareUsers.includes(q) ||
        (it.id || "").toLowerCase().includes(q);
    });
  }

  function escHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function extraCopyIcon(type) {
    switch (type) {
      case "ssh_private_key":
      case "ssh_public_key":
        return "key";
      case "s3_access_key":
      case "s3_secret_key":
        return "shield";
      case "certificate":
        return "cert";
      case "totp":
        return "rotate";
      case "url":
        return "website";
      case "notes":
      case "text":
        return "clipboard";
      default:
        return "copy";
    }
  }

  function buildCopyShortcuts(payload) {
    const out = [];
    if ((payload.username || "").trim()) {
      out.push({ id: "username", label: "Benutzer", icon: "user" });
    }
    if ((payload.password || "").trim()) {
      out.push({ id: "password", label: "Passwort", icon: "lock" });
    }
    if (payload.totp_seed) {
      out.push({ id: "totp_seed", label: "TOTP-Seed", icon: "rotate" });
    }
    (payload.urls || []).forEach((url, i) => {
      if ((url || "").trim()) {
        out.push({
          id: `url:${i}`,
          label: payload.urls.length > 1 ? `Website ${i + 1}` : "Website",
          icon: "website",
        });
      }
    });
    if ((payload.notes || "").trim()) {
      out.push({ id: "notes", label: "Notizen", icon: "clipboard" });
    }
    (payload.extra || []).forEach((ex) => {
      if (!(ex.value || "").trim()) return;
      out.push({
        id: `extra:${ex.id}`,
        label: ex.label || ex.type || "Feld",
        icon: extraCopyIcon(ex.type),
      });
    });
    return out;
  }

  function payloadFieldValue(payload, fieldId) {
    if (fieldId === "username") return payload.username || "";
    if (fieldId === "password") return payload.password || "";
    if (fieldId === "totp_seed") return payload.totp_seed || "";
    if (fieldId === "notes") return payload.notes || "";
    if (fieldId.startsWith("url:")) {
      const i = parseInt(fieldId.slice(4), 10);
      return (payload.urls || [])[i] || "";
    }
    if (fieldId.startsWith("extra:")) {
      const id = fieldId.slice(6);
      const ex = (payload.extra || []).find((e) => e.id === id);
      return ex?.value || "";
    }
    return "";
  }

  /** Read-only users cannot store the mark in the secret, so their own one counts. */
  function applyReadOnlyFavorite(det, payload) {
    if (det.my_capability === "read") payload.favorite = isUserFavorite(det.id);
  }

  async function loadSecretPayload(it) {
    if (it._payload) return it._payload;
    if (!it.has_access || !vault.sk) throw new Error("Kein Zugriff");
    let det;
    if (vault.offlineMode && vault.offlineSnapshot) {
      det = (vault.offlineSnapshot.secrets || []).find((s) => s.id === it.id);
      if (!det) throw new Error("Secret nicht in Offline-Kopie");
    } else {
      det = await api("/api/secrets/" + it.id);
      it.my_capability = det.my_capability;
    }
    const payload = normalizeSecretPayload((await decryptSecret(it.id, det)).payload);
    applyReadOnlyFavorite(det, payload);
    it._payload = payload;
    it._copyShortcuts = buildCopyShortcuts(payload);
    return payload;
  }

  // The list may be painted again while details are loading.
  function enrichSecretMeta(it) {
    it._metaPromise = it._metaPromise || loadSecretMeta(it).finally(() => { it._metaPromise = null; });
    return it._metaPromise;
  }

  async function loadSecretMeta(it) {
    if (it._metaLoaded) return;
    if (!it.has_access || !it.envelope || !vault.sk) return;
    try {
      const payload = await loadSecretPayload(it);
      if (isUserFavorite(it.id) && !payload.favorite && !vault.offlineMode && it.my_capability !== "read") {
        try {
          await persistFavoriteToSecret(it, true);
          payload.favorite = true;
        } catch (_) {}
      }
      it._username = payload.username || "";
      it._tags = payload.tags || [];
      it._favorite = !!payload.favorite || isUserFavorite(it.id);
      it._url = (payload.urls && payload.urls[0]) || "";
      it._metaLoaded = true;
    } catch {
      it._username = "";
      it._tags = [];
      it._favorite = false;
      it._url = "";
      it._copyShortcuts = [];
      it._metaLoaded = true;
    }
  }

  function copyShortcutButtonsHtml(it) {
    if (!it.has_access) return "";
    const shortcuts = it._copyShortcuts || [];
    if (!shortcuts.length) return "";
    return `<span class="sec-copy-actions" role="group" aria-label="Schnell kopieren">${
      shortcuts.map((s) =>
        `<button type="button" class="btn-icon btn-icon-sm sec-copy-btn" data-copy-secret="${escHtml(it.id)}" data-copy-field="${escHtml(s.id)}" title="${escHtml(s.label)} kopieren" aria-label="${escHtml(s.label)} kopieren">${icon(s.icon)}<span class="sec-copy-label">${escHtml(s.label)}</span></button>`
      ).join("")
    }</span>`;
  }

  function bindSecretCopyButtons(root) {
    root.querySelectorAll("[data-copy-secret]").forEach((btn) => {
      btn.onclick = async (ev) => {
        ev.stopPropagation();
        ev.preventDefault();
        const secretId = btn.dataset.copySecret;
        const fieldId = btn.dataset.copyField;
        const it = vault.secretsCache.find((s) => s.id === secretId);
        if (!it) return;
        try {
          btn.disabled = true;
          const payload = await loadSecretPayload(it);
          const val = payloadFieldValue(payload, fieldId);
          if (!val) return;
          await copyText(val);
          flashCopyIcon(btn);
        } catch (e) {
          alert(e.message || String(e));
        } finally {
          btn.disabled = false;
        }
      };
    });
  }

  function secretTitleLabel(it) {
    if (it._title) return it._title;
    return it.id + (it.has_access ? " (Titel n.v.)" : " · kein Zugriff");
  }

  function secretIsShared(it) {
    return (it && it.visibility === "shared") ||
      !!(it && ((it.shared_groups && it.shared_groups.length) || (it.shared_users && it.shared_users.length)));
  }

  function shareSummaryTitle(it) {
    const bits = [];
    if (it.created_by_username) bits.push("Angelegt: " + it.created_by_username);
    if (it.shared_users && it.shared_users.length) bits.push("Benutzer: " + it.shared_users.join(", "));
    if (it.shared_groups && it.shared_groups.length) bits.push("Gruppen: " + it.shared_groups.join(", "));
    return bits.join(" · ") || "Zugriff bearbeiten";
  }

  function shareBadgeButton(it) {
    if (!it.has_access || vault.offlineMode) return "";
    const shared = secretIsShared(it);
    const cls = shared ? "share-badge" : "share-badge share-badge-empty";
    const title = shared ? shareSummaryTitle(it) : "Als geteiltes Secret freigeben";
    const label = shared ? "Zugriff anzeigen" : "Teilen";
    return `<button type="button" class="${cls}" data-share-edit="${escHtml(it.id)}" title="${escHtml(title)}" aria-label="${escHtml(label)}">${icon("share")}</button>`;
  }

  function bindOpenButton(row, id) {
    const btn = row.querySelector(".secret-open-btn");
    if (!btn) return;
    btn.dataset.openId = id;
    btn.onclick = () => ui.openSecret(id);
  }

  function bindShareBadge(root) {
    root.querySelectorAll("[data-share-edit]").forEach((btn) => {
      btn.onclick = (ev) => {
        ev.stopPropagation();
        ui.openShareEditor(btn.dataset.shareEdit).catch((e) => alert(e.message));
      };
    });
  }

  /** Tags, user names and favorites are only known once an entry is decrypted. */
  function pendingForFilter() {
    const needed = vault.tagFilters?.length || vault.searchQuery || vault.listScope === "favorites";
    return needed ? vault.secretsCache.filter(needsSecretMeta) : [];
  }
  function ensureFilterReady() {
    return mapPool(pendingForFilter(), 4, enrichSecretMeta);
  }

  function paintSecretList() {
    const list = n.querySelector("#slist");
    if (!list) return;
    list.innerHTML = "";
    list.className = "list secrets-list secrets-view-" + vault.viewMode;

    const enrichThenRepaint = (pending) => {
      list.innerHTML = `<p class="hint">Lade Details…</p>`;
      const hint = list.firstElementChild;
      let done = 0;
      mapPool(pending, 4, async (it) => {
        await enrichSecretMeta(it);
        done++;
        if (pending.length > vault.pageLimit) hint.textContent = `Lade Details… ${done} von ${pending.length}`;
      }).then(() => {
        updateTagOptions();
        paintSecretList();
      });
    };

    const pendingFilter = pendingForFilter();
    if (pendingFilter.length) {
      enrichThenRepaint(pendingFilter);
      return;
    }

    const filtered = filterVisibleSecrets();
    const ordered = buildOrderedSecretGroups(filtered);
    const visible = ordered.flat.slice(0, rowLimit());
    const isShown = new Set(visible);
    const groups = ordered.groups
      .map((g) => ({ ...g, items: g.items.filter((it) => isShown.has(it)) }))
      .filter((g) => g.items.length);

    const pendingVisible = visible.filter(needsSecretMeta);
    if (pendingVisible.length) {
      enrichThenRepaint(pendingVisible);
      return;
    }

    if (!visible.length) {
      let empty;
      if (vault.searchQuery || vault.tagFilters?.length) {
        empty = "Keine Treffer.";
      } else if (vault.listScope === "favorites") {
        empty = "Keine Favoriten. Markieren Sie Secrets mit dem Stern in der Liste.";
      } else if (vault.listScope === "shared") {
        empty = "Keine geteilten Secrets.";
      } else {
        empty = "Noch keine privaten Secrets.";
      }
      list.innerHTML = `<p class="hint">${empty}</p>`;
    } else if (vault.viewMode === "table") {
      const sharedView = vault.listScope === "shared";
      const colSpan = sharedView ? 11 : 8;
      const head = sharedView
        ? `<th class="st-check"></th><th>Titel</th><th>Benutzer</th><th>Tags</th><th>Angelegt von</th><th>Geteilt mit</th><th>Gruppen</th><th class="st-share" title="Zugriff"> </th><th class="st-copy">Kopieren</th><th></th><th></th>`
        : `<th class="st-check"></th><th>Titel</th><th>Benutzer</th><th>Tags</th><th class="st-share" title="Teilen"> </th><th class="st-copy">Kopieren</th><th></th><th></th>`;
      const table = el(`<table class="secrets-table"><thead><tr>${head}</tr></thead><tbody></tbody></table>`);
      const tbody = table.querySelector("tbody");
      for (const group of groups) {
        if (group.label) {
          tbody.appendChild(el(`<tr class="secrets-group-row"><td colspan="${colSpan}">${escHtml(group.label)}</td></tr>`));
        }
        for (const it of group.items) {
        let tr;
        if (sharedView) {
          tr = el(`<tr>
            <td class="st-check"><input type="checkbox" class="sec-check" aria-label="${escHtml(secretTitleLabel(it))} auswählen" ${it.has_access ? "" : "disabled"} /></td>
            <td class="st-title"></td>
            <td class="st-user">${escHtml(it._username || "—")}</td>
            <td class="st-tags"></td>
            <td class="st-creator muted">${escHtml(it.created_by_username || "—")}</td>
            <td class="st-users muted">${escHtml((it.shared_users || []).join(", ") || "—")}</td>
            <td class="st-groups muted">${escHtml((it.shared_groups || []).join(", ") || "—")}</td>
            <td class="st-share">${shareBadgeButton(it)}</td>
            <td class="st-copy">${copyShortcutButtonsHtml(it)}</td>
            <td class="st-fav">${favoriteToggleButton(it)}</td>
            <td class="st-act">${openSecretButtonHtml()}</td>
          </tr>`);
        } else {
          tr = el(`<tr>
            <td class="st-check"><input type="checkbox" class="sec-check" aria-label="${escHtml(secretTitleLabel(it))} auswählen" ${it.has_access ? "" : "disabled"} /></td>
            <td class="st-title"></td>
            <td class="st-user">${escHtml(it._username || "—")}</td>
            <td class="st-tags"></td>
            <td class="st-share">${shareBadgeButton(it)}</td>
            <td class="st-copy">${copyShortcutButtonsHtml(it)}</td>
            <td class="st-fav">${favoriteToggleButton(it)}</td>
            <td class="st-act">${openSecretButtonHtml()}</td>
          </tr>`);
        }
        bindSecretCheckbox(tr.querySelector(".sec-check"), it.id);
        const titleCell = tr.querySelector(".st-title");
        titleCell.appendChild(document.createTextNode(secretTitleLabel(it)));
        const tagsCell = tr.querySelector(".st-tags");
        if (it._tags && it._tags.length) {
          tagsCell.innerHTML = `<span class="tags">${it._tags.map((t) => `<span class="tag">${escHtml(t)}</span>`).join("")}</span>`;
        } else {
          tagsCell.textContent = "—";
        }
        bindOpenButton(tr, it.id);
        tbody.appendChild(tr);
        }
      }
      bindShareBadge(table);
      bindSecretCopyButtons(table);
      bindFavoriteToggles(table);
      list.appendChild(table);
    } else if (vault.viewMode === "tiles") {
      const wrap = el(`<div class="secrets-tiles-wrap"></div>`);
      for (const group of groups) {
        if (group.label) {
          wrap.appendChild(el(`<h2 class="secrets-group-head">${escHtml(group.label)}</h2>`));
        }
        const grid = el(`<div class="secrets-tiles"></div>`);
        for (const it of group.items) {
        const tile = el(`<article class="secret-tile">
          <div class="secret-tile-head">
            <input type="checkbox" class="sec-check" aria-label="${escHtml(secretTitleLabel(it))} auswählen" ${it.has_access ? "" : "disabled"} />
            <span class="list-row-ico" aria-hidden="true">${icon("key")}</span>
            <span class="secret-tile-fav">${favoriteToggleButton(it)}</span>
            <span class="secret-tile-share">${shareBadgeButton(it)}</span>
          </div>
          <${group.label ? "h3" : "h2"} class="secret-tile-title"></${group.label ? "h3" : "h2"}>
          <p class="secret-tile-meta hint"></p>
          <div class="secret-tile-tags"></div>
          ${copyShortcutButtonsHtml(it)}
          ${openSecretButtonHtml()}
        </article>`);
        bindSecretCheckbox(tile.querySelector(".sec-check"), it.id);
        tile.querySelector(".secret-tile-title").textContent = secretTitleLabel(it);
        const bits = [];
        if (it._username) bits.push(it._username);
        if (it.shared_groups && it.shared_groups.length) bits.push(it.shared_groups.join(", "));
        if (it._url) bits.push(it._url);
        tile.querySelector(".secret-tile-meta").textContent = bits.join(" · ") || "—";
        const tagsEl = tile.querySelector(".secret-tile-tags");
        if (it._tags && it._tags.length) {
          tagsEl.innerHTML = `<span class="tags">${it._tags.map((t) => `<span class="tag">${escHtml(t)}</span>`).join("")}</span>`;
        }
        bindOpenButton(tile, it.id);
        grid.appendChild(tile);
        }
        wrap.appendChild(grid);
      }
      bindShareBadge(wrap);
      bindSecretCopyButtons(wrap);
      bindFavoriteToggles(wrap);
      list.appendChild(wrap);
    } else {
      for (const group of groups) {
        if (group.label) {
          list.appendChild(el(`<h2 class="secrets-group-head">${escHtml(group.label)}</h2>`));
        }
        for (const it of group.items) {
        const row = el(`<div class="list-row">
          <input type="checkbox" class="sec-check" aria-label="${escHtml(secretTitleLabel(it))} auswählen" ${it.has_access ? "" : "disabled"} />
          <span class="list-row-fav">${favoriteToggleButton(it)}</span>
          <span class="list-row-main"></span>
          ${shareBadgeButton(it)}
          ${copyShortcutButtonsHtml(it)}
          ${openSecretButtonHtml()}
        </div>`);
        bindSecretCheckbox(row.querySelector(".sec-check"), it.id);
        const span = row.querySelector(".list-row-main");
        const lead = `<span class="list-row-ico" aria-hidden="true">${icon(it.has_access ? "key" : "lock")}</span>`;
        span.innerHTML = lead;
        span.appendChild(document.createTextNode(
          secretTitleLabel(it) +
          (it._username ? ` · ${it._username}` : "") +
          (it.shared_groups && it.shared_groups.length ? ` · ${it.shared_groups.join(", ")}` : "") +
          (it._tags && it._tags.length ? ` · #${it._tags.join(", #")}` : "")
        ));
        bindOpenButton(row, it.id);
        list.appendChild(row);
        }
      }
      bindShareBadge(list);
      bindSecretCopyButtons(list);
      bindFavoriteToggles(list);
    }

    updateTagOptions();
    updateSelectionBar();
  }

  async function decryptListTitles(items) {
    await mapPool(items, 4, async (it) => {
      if (!it.has_access || !vault.sk || !it.envelope) {
        it._title = "";
        return;
      }
      try {
        it._title = await decryptSecretTitle(it);
      } catch {
        it._title = "";
      }
    });
  }

  // A failed load must not look like an empty vault: entries that are already
  // loaded stay, and the reason is shown.
  async function refreshSecrets() {
    const locks = vault.lockCount;
    try {
      await loadSecrets();
      n.querySelector("#slistErr").hidden = true;
    } catch (e) {
      if (vault.lockCount !== locks) throw e; // the earlier state is gone for good
      let text = e.message;
      if (e.code === "unreachable") {
        text += " " + ((await offlineCopyProblem()) || "Eine Offline-Kopie ist vorhanden und kann über die Anmeldeseite entsperrt werden.");
      }
      if (vault.secretsCache.length) text += " Angezeigt wird der zuletzt geladene Stand.";
      n.querySelector("#slistErrText").textContent = text;
      n.querySelector("#slistErr").hidden = false;
      throw e;
    }
  }
  n.querySelector("#slistRetry").onclick = () => refreshSecrets().catch(() => {});
  n.querySelector("#slistLogin").onclick = () => {
    clearVaultKey();
    tvGo("/login");
  };

  const LIST_PAGE = 200;
  let loadsStarted = 0;
  let loadShown = 0;

  /** Loads the whole list, so that search, filters and export never work on a part of it. */
  async function loadSecrets() {
    const locks = vault.lockCount;
    const run = ++loadsStarted;
    const items = new Map(); // entries can move to the next page while loading
    if (vault.offlineMode) {
      for (const it of vault.offlineSnapshot?.secrets || []) items.set(it.id, { ...it });
    } else {
      for (let offset = 0, total = 1; offset < total;) {
        const data = normalizeSecretsList(await api(`/api/secrets?accessible=1&limit=${LIST_PAGE}&offset=${offset}`));
        assertStillOpen(locks);
        if (!data.items.length) break;
        offset += data.items.length;
        total = data.total;
        for (const it of data.items) items.set(it.id, it);
      }
      const known = new Map(vault.secretsCache.map((it) => [it.id, it]));
      for (const it of items.values()) keepDecrypted(it, known.get(it.id));
    }
    const list = [...items.values()];
    await decryptListTitles(list.filter((it) => !it._title));
    assertStillOpen(locks);
    if (run < loadShown) return; // a later load is already on screen
    loadShown = run;
    vault.secretsCache = list;
    updateTagOptions();
    paintSecretList();
  }

  /** Every save encrypts the title again: the same nonce means the same content. */
  function keepDecrypted(it, old) {
    if (!old?._title || !it.has_access || old.updated_at !== it.updated_at || old.title_nonce_b64 !== it.title_nonce_b64 || old.key_version !== it.key_version) return;
    it._title = old._title;
    if (!old._payload) return;
    for (const k of ["_payload", "_copyShortcuts", "_username", "_tags", "_favorite", "_url", "_metaLoaded", "my_capability"]) it[k] = old[k];
  }

  async function autoRefreshSecrets(reason, opts = {}) {
    const force = !!opts.force;
    const propagateAuth = !!opts.propagateAuth;
    if (!vault.sk || !vault.me || vault.offlineMode || vault.offlinePicker) return;
    if (reason === "visibility" && document.visibilityState !== "visible") return;
    if (vault.secretsRefreshPromise) return vault.secretsRefreshPromise;
    if (!force && Date.now() - (vault.secretsLastAutoRefreshAt || 0) < SECRET_AUTO_REFRESH_COOLDOWN_MS) return;
    vault.secretsLastAutoRefreshAt = Date.now();
    vault.secretsRefreshPromise = (async () => {
      try {
        await refreshSecrets();
      } catch (e) {
        if (propagateAuth && (e?.status === 401 || e?.status === 403)) throw e;
        console.warn("secret auto refresh", reason, e);
      } finally {
        vault.secretsRefreshPromise = null;
      }
    })();
    return vault.secretsRefreshPromise;
  }

  function bindSecretAutoRefresh() {
    if (vault.secretAutoRefreshBound) return;
    vault.secretAutoRefreshBound = true;
    window.addEventListener("focus", () => {
      autoRefreshSecrets("focus").catch(() => {});
    });
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") {
        autoRefreshSecrets("visibility").catch(() => {});
      }
    });
  }

  n.querySelector("#sMore").onclick = () => {
    rows.limit = rowLimit() + vault.pageLimit;
    paintSecretList();
  };
}
