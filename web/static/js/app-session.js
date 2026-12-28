// Navigation, unlock and lock of the app page.
// Classic script: all files in js/ and app.js share one global scope.

function setupSession(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, {
    syncAdminNavVisibility,
    navigateTo,
    addNotice,
    afterUnlock,
    initAppSession,
  });

  ui.currentSecret = null;
  ui.currentSecretPayload = null;
  ui.currentSecretTitle = "";
  ui.totpSecretPlain = "";

  const NAV_TITLES = {
    "vault:mine": "Meine Secrets",
    "vault:shared": "Geteilte Secrets",
    "vault:favorites": "Favoriten",
    "vault:check": "Passwort-Check",
    "vault:trash": "Papierkorb",
    "vault:create": "Neu anlegen",
    "vault:import": "Import",
    "vault:backup": "Sicherung",
    "account:security": "Passwörter & 2FA",
    "account:offline": "Offline-Vault",
    "account:clients": "Clients",
    "account:profile": "Einstellungen",
    "admin:clients": "Client-Integrationen",
    "admin:users": "Benutzer",
    "admin:groups": "Gruppen",
    "admin:trust": "Firmen-CA",
    "admin:access": "Zugriff & Proxy",
    "admin:ldap": "LDAP",
    "admin:sso": "Single Sign-on",
    "admin:smtp": "SMTP",
    "admin:crypto": "Krypto & Policy",
    "admin:recovery": "Recovery & Escrow",
    "admin:apikeys": "API-Keys",
    "admin:platform": "Tenants & Migration",
    "admin:system": "System",
    "admin:audit": "Audit",
  };

  function setNavSectionCollapsed(sectionEl, collapsed, persist) {
    if (!sectionEl) return;
    sectionEl.classList.toggle("collapsed", collapsed);
    const btn = sectionEl.querySelector(".sidebar-section-toggle");
    if (btn) btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
    if (persist) saveNavSectionState(sectionEl.dataset.navSection, collapsed);
  }

  function expandNavSectionForRoute(nav) {
    const id = navSectionIdForRoute(nav);
    const sec = n.querySelector(`[data-nav-section="${id}"]`);
    if (sec) setNavSectionCollapsed(sec, false, true);
    const subId = navSubsectionIdForRoute(nav);
    if (subId) {
      const sub = n.querySelector(`[data-nav-subsection="${subId}"]`);
      if (sub) setNavSubsectionCollapsed(sub, false, true);
    }
  }

  function setNavSubsectionCollapsed(subEl, collapsed, persist) {
    if (!subEl) return;
    subEl.classList.toggle("collapsed", collapsed);
    const btn = subEl.querySelector(".sidebar-subsection-toggle");
    if (btn) btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
    if (persist) saveNavSubsectionState(subEl.dataset.navSubsection, collapsed);
  }

  function initSidebarSections() {
    const saved = loadNavSectionsState();
    n.querySelectorAll(".sidebar-section[data-nav-section]").forEach((sec) => {
      const id = sec.dataset.navSection;
      const collapsed = Object.prototype.hasOwnProperty.call(saved, id)
        ? !!saved[id]
        : navSectionDefaultCollapsed(id);
      setNavSectionCollapsed(sec, collapsed, false);
      const btn = sec.querySelector(".sidebar-section-toggle");
      if (!btn) return;
      btn.onclick = () => {
        setNavSectionCollapsed(sec, !sec.classList.contains("collapsed"), true);
      };
    });
    const savedSub = loadNavSubsectionsState();
    n.querySelectorAll(".sidebar-subsection[data-nav-subsection]").forEach((sub) => {
      const id = sub.dataset.navSubsection;
      const collapsed = Object.prototype.hasOwnProperty.call(savedSub, id)
        ? !!savedSub[id]
        : navSubsectionDefaultCollapsed();
      setNavSubsectionCollapsed(sub, collapsed, false);
      const btn = sub.querySelector(".sidebar-subsection-toggle");
      if (!btn) return;
      btn.onclick = () => {
        setNavSubsectionCollapsed(sub, !sub.classList.contains("collapsed"), true);
      };
    });
  }

  function closeMobileNav() {
    n.querySelector("#appSidebar").classList.remove("open");
    ui.backdrop.classList.remove("open");
    const mt = n.querySelector("#menuToggle");
    if (mt) mt.setAttribute("aria-expanded", "false");
  }

  function offlineWriteNav(nav) {
    return nav === "vault:trash" || nav === "vault:create" || nav === "vault:import" || nav === "vault:backup" || (nav && nav.startsWith("admin:"));
  }

  function syncAdminNavVisibility() {
    const navAdmin = n.querySelector("#navAdminSection");
    if (navAdmin) navAdmin.hidden = !canSeeAdminNav();

    n.querySelectorAll(".sidebar-link[data-nav]").forEach((el) => {
      const nav = el.dataset.nav || "";
      if (!nav.startsWith("admin:")) return;
      el.hidden = !canAccessAdminNav(nav);
    });

    const platform = isPlatformAdmin();
    const plat = n.querySelector("#plat");
    if (plat) plat.hidden = !platform;
    n.querySelectorAll(".admin-section[data-admin-section]").forEach((sec) => {
      const id = sec.dataset.adminSection;
      if (!id) return;
      if (PLATFORM_ADMIN_SECTIONS.has(id)) {
        sec.hidden = !platform;
      } else if (id === "audit") {
        sec.hidden = !(isAuditor() || isAdmin());
      } else {
        sec.hidden = isAuditorOnly() || !isAdmin();
      }
    });

    n.querySelectorAll(".sidebar-subsection[data-nav-subsection]").forEach((sub) => {
      const visible = sub.querySelectorAll(".sidebar-link[data-nav]:not([hidden])");
      sub.hidden = visible.length === 0;
    });
  }

  function navigateTo(nav) {
    if (!vault.sk) return;
    if (vault.offlineMode && offlineWriteNav(nav)) {
      announceA11y("Nur online verfügbar");
      return;
    }
    if (nav.startsWith("admin:") && !canAccessAdminNav(nav)) {
      nav = defaultAdminNav();
    }
    expandNavSectionForRoute(nav);
    n.querySelectorAll(".sidebar-link").forEach((b) => {
      const on = b.dataset.nav === nav;
      b.classList.toggle("active", on);
      if (on) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    n.querySelector("#pageTitle").textContent = NAV_TITLES[nav] || "TeamVault";
    if (nav === "admin:audit") ui.loadAudit().catch((e) => { n.querySelector("#alist").textContent = e.message; });

    let pane = "vault";
    let vaultSec = null;
    let adminSec = null;
    if (nav.startsWith("account:") || nav === "account") {
      pane = "account";
    } else if (nav.startsWith("admin:")) {
      pane = "admin";
      adminSec = nav.slice("admin:".length);
    } else if (nav.startsWith("vault:")) {
      pane = "vault";
      vaultSec = nav.slice("vault:".length);
      if (vaultSec === "mine" || vaultSec === "shared" || vaultSec === "favorites") {
        vault.listScope = vaultSec;
        vault.ownershipFilter = vaultSec === "shared" ? "shared" : "mine";
        vaultSec = "secrets";
      }
    }

    n.querySelectorAll(".app-tab").forEach((p) => {
      p.classList.toggle("active", p.dataset.pane === pane);
    });
    if (pane === "vault") {
      n.querySelectorAll(".vault-section").forEach((s) => {
        s.classList.toggle("active", s.dataset.vault === vaultSec);
      });
      if (vaultSec === "secrets") ui.paintSecretList();
      if (vaultSec === "trash") ui.loadTrash();
      if (vaultSec === "check") ui.runSecretCheck();
    }
    if (pane === "admin") {
      n.querySelectorAll(".admin-section").forEach((s) => {
        s.classList.toggle("active", s.dataset.adminSection === adminSec);
      });
    }
    closeMobileNav();
    if (nav === "account" || nav.startsWith("account:")) {
      const accountPage = nav === "account:offline" ? "offline"
        : nav === "account:clients" ? "clients"
          : nav === "account:profile" ? "profile" : "security";
      n.querySelectorAll(".account-page").forEach((page) => {
        const isSecurity = accountPage === "security" &&
          ["totp", "passkeys", "sso", "login", "master", "keys"].includes(page.dataset.panelPane);
        page.hidden = page.dataset.panelPane !== accountPage && !isSecurity;
      });
      const accountTabsBar = n.querySelector('[data-panel-group="account"] > .panel-tabs');
      if (accountTabsBar) accountTabsBar.hidden = accountPage !== "security";
      if (accountPage === "security") {
        ui.refreshPasskeys().catch(() => {});
        ui.syncAccountAuthUI();
        n.querySelector('[data-panel-group="account"] .panel-tab.active')?.click();
      }
      if (accountPage === "offline") ui.updateOfflineAccountUI(vault.offlineCacheEnvelope);
      if (accountPage === "clients") ui.refreshClientDownloadsUI().catch(() => {});
      if (accountPage === "profile") {
        n.querySelector("#profile_username").value = vault.me?.username || "";
        n.querySelector("#profile_display").value = vault.me?.display_name || "";
        n.querySelector("#profile_email").value = vault.me?.email || "";
        syncThemeToggles(document.documentElement.getAttribute("data-theme") || "light");
      }
    }
  }

  const queryParams = new URLSearchParams(location.search);
  const offlineUrlParam = queryParams.get("offline") === "1";
  let recoverUrlParam = queryParams.get("recover") === "1";
  let wasOfflineOnlyRecovery = false;

  function openUnlockRecoveryUI() {
    const section = n.querySelector("#unlockRecoverySection");
    const details = n.querySelector("#unlockRecoveryDetails");
    const wrap = n.querySelector("#unlockRecoveryWrap");
    const btn = n.querySelector("#unlockRecoveryToggle");
    if (!wrap || !btn) return;
    if (section) section.hidden = false;
    if (details) details.open = true;
    wrap.hidden = false;
    btn.setAttribute("aria-expanded", "true");
    n.querySelector("#recoverKit")?.focus();
  }

  function showUnlockError(msg) {
    const err = n.querySelector("#uerr");
    if (!err) return;
    err.hidden = !msg;
    err.textContent = msg || "";
  }

  function syncUnlockRecoveryUI() {
    const onlineRow = n.querySelector("#unlockOnlineRecoveryRow");
    const row = n.querySelector("#unlockRecoveryRow");
    const section = n.querySelector("#unlockRecoverySection");
    const details = n.querySelector("#unlockRecoveryDetails");
    const hint = n.querySelector("#unlockRecoveryHint");
    const wrap = n.querySelector("#unlockRecoveryWrap");
    const btn = n.querySelector("#unlockRecoveryToggle");
    if (!onlineRow || !row || !wrap || !btn || !section || !details) return;
    const recoveryAvailable = (
      !!vault.me &&
      !vault.offlineMode &&
      (vault.me.kit_pending || (vault.me.recovery_mode || "user_kit") === "user_kit")
    );
    const offlineRecoveryAvailable = vault.offlinePicker && !vault.me;
    onlineRow.hidden = !offlineRecoveryAvailable;
    row.hidden = !recoveryAvailable;
    const escrowRecovery = !!vault.me && !vault.offlineMode && vault.me.recovery_mode === "admin_escrow" && !vault.me.kit_pending;
    n.querySelector("#escrowRecovery").hidden = !escrowRecovery;
    section.hidden = !(offlineRecoveryAvailable || recoveryAvailable || escrowRecovery);
    const offlineOnlyRecovery = offlineRecoveryAvailable && !recoveryAvailable;
    if (offlineOnlyRecovery) details.open = true;
    if (hint) {
      if (offlineRecoveryAvailable && recoveryAvailable) {
        hint.textContent = "Recovery per Recovery-Kit starten oder zuerst online anmelden und dann durch den Recovery-Schritt gehen.";
      } else if (offlineRecoveryAvailable) {
        hint.textContent = "Für Recovery zuerst online anmelden, danach werden Sie zum Recovery-Schritt geführt.";
      } else if (escrowRecovery) {
        hint.textContent = "Wiederherstellung über Ihre Administration.";
      } else {
        hint.textContent = "Recovery mit Recovery-Kit starten.";
      }
    }
    if (!recoveryAvailable) {
      wrap.hidden = true;
      btn.setAttribute("aria-expanded", "false");
    }
    if (wasOfflineOnlyRecovery && !offlineOnlyRecovery && wrap.hidden) details.open = false;
    wasOfflineOnlyRecovery = offlineOnlyRecovery;
    if (section.hidden && details) details.open = false;
  }

  async function populateOfflinePicker(snaps) {
    const sel = n.querySelector("#offlineSnap");
    const label = n.querySelector("#offlineSnapLabel");
    const hint = n.querySelector("#offlineUnlockHint");
    const lead = n.querySelector("#unlockLead");
    if (!sel || !snaps.length) return;
    vault.offlinePicker = true;
    if (hint) hint.hidden = false;
    if (lead) lead.hidden = true;
    sel.hidden = snaps.length <= 1;
    if (label) label.hidden = snaps.length <= 1;
    sel.innerHTML = snaps
      .map((s) => {
        const tenant = s.tenant_name || s.tenant_slug || s.tenant_id;
        const synced = s.created_at ? new Date(s.created_at).toLocaleString("de-DE") : "—";
        return `<option value="${escapeHtml(s.key)}">${escapeHtml(s.username)} · ${escapeHtml(tenant)} · ${escapeHtml(synced)}</option>`;
      })
      .join("");
    const pick = () => {
      const key = sel.value || snaps[0].key;
      vault.offlineCacheEnvelope = snaps.find((s) => s.key === key) || snaps[0];
      vault.offlineSnapshot = null;
      ui.configureOfflineUnlockInputs(vault.offlineCacheEnvelope);
    };
    pick();
    sel.onchange = pick;
    paintSessionBar(n, { snapshot: vault.offlineCacheEnvelope });
    syncUnlockRecoveryUI();
  }

  // Opens the offline copy or explains why neither it nor the server can be used.
  async function openOfflinePicker(serverError) {
    const problem = await offlineCopyProblem();
    if (problem) {
      showConnectionProblem(serverError ? "Keine Verbindung zum Server" : "Keine Offline-Daten verfügbar", serverError?.message, problem);
      return;
    }
    await populateOfflinePicker(await TVOfflineStore.listSnapshots({ validOnly: true }));
    if (serverError) showUnlockError(serverError.message + " Sie können die Offline-Kopie entsperren.");
  }

  /** One line above the content; closing it calls onClose. */
  function addNotice(id, text, { action, onAction, actions = action ? [{ action, onAction }] : [], onClose } = {}) {
    n.querySelector("#" + id)?.remove();
    const box = el(`<div class="expiry-banner notice" role="status"><span></span><div class="row row-compact">
      <button type="button" class="btn-ghost btn-sm" data-close>Verstanden</button></div></div>`);
    box.id = id;
    box.querySelector("span").textContent = text;
    const close = box.querySelector("[data-close]");
    for (const item of actions) {
      const act = el(`<button type="button" class="btn-ghost btn-sm" data-action></button>`);
      act.textContent = item.action;
      act.onclick = item.onAction;
      close.before(act);
    }
    close.onclick = () => { box.remove(); onClose?.(); };
    n.querySelector("#noticeBar").append(box);
  }

  function showAccountNotices(me) {
    const failed = me.failed_logins;
    if (failed) {
      const key = "tv_failed_seen_" + me.user_id;
      if (sessionStorage.getItem(key) !== failed.last_at) {
        const times = failed.count === 1 ? "gab es einen fehlgeschlagenen Anmeldeversuch" : `gab es ${failed.count} fehlgeschlagene Anmeldeversuche`;
        addNotice("failedLoginNotice", `Seit Ihrer letzten Anmeldung ${times}, zuletzt am ${ui.formatTime(failed.last_at)}. Waren Sie das nicht, ändern Sie bitte Ihr Login-Passwort und informieren Sie die IT.`, {
          onClose: () => sessionStorage.setItem(key, failed.last_at),
        });
      }
    }
    if (me.access_reset_at) {
      const key = "tv_reset_seen_" + me.user_id;
      if (localStorage.getItem(key) !== me.access_reset_at) {
        addNotice("accessResetNotice", `Die Administration hat am ${ui.formatTime(me.access_reset_at)} Ihr Login-Passwort, Ihre 2FA oder Ihre Passkeys zurückgesetzt. Haben Sie das nicht veranlasst, informieren Sie bitte sofort eine andere Person aus der Administration.`, {
          onClose: () => localStorage.setItem(key, me.access_reset_at),
        });
      }
    }
    if ((me.roles || []).includes("platform_admin")) showAdminHints().catch(() => {});
  }

  function openAdminSetting({ section, tab, field }) {
    const nav = "admin:" + section;
    if (!vault.sk || vault.offlineMode || !canAccessAdminNav(nav)) return;
    navigateTo(nav);
    const panel = n.querySelector(`[data-admin-section="${section}"]`);
    const button = tab && panel.querySelector(`[data-panel-tab="${tab}"]`);
    // Use the normal tab click so that Instanz-Backup also loads its status.
    if (button) button.click();
    const target = field ? panel.querySelector(field) : button;
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: "center" });
  }

  /** Settings an existing installation keeps, but should reconsider. */
  async function showAdminHints() {
    const pol = await api("/api/admin/policy");
    const open = [];
    if (!pol.totp_required) open.push({
      text: "2FA ist nicht für alle Benutzer vorgeschrieben",
      label: "2FA-Pflicht", section: "crypto", tab: "policy", field: "#totp_req",
    });
    if (!pol.auto_backup_hours) open.push({
      text: "es sind keine automatischen Backups eingerichtet",
      label: "Backups einrichten", section: "crypto", tab: "policy", field: "#pol_backup_hours",
    });
    else if ((await api("/api/admin/backups")).last_error) open.push({
      text: "das letzte automatische Backup ist fehlgeschlagen",
      label: "Backup prüfen", section: "platform", tab: "instance",
    });
    if ((await api("/api/admin/overview")).ldap_insecure) open.push({
      text: "eine LDAP-Verbindung überträgt Passwörter unverschlüsselt oder ohne Zertifikatsprüfung",
      label: "LDAP", section: "ldap", field: "#ldap_tls",
    });
    const text = open.map(hint => hint.text).join(", ");
    const key = "tv_admin_hints";
    let seen = {};
    try { seen = JSON.parse(localStorage.getItem(key)) || {}; } catch (_) {}
    if (!text || (seen.text === text && Date.now() < seen.until)) return;
    addNotice("adminHints", `Sicherheit dieser Installation: ${text}.`, {
      actions: open.map(hint => ({
        action: open.length === 1 ? "Zu den Einstellungen" : hint.label,
        onAction: () => openAdminSetting(hint),
      })),
      onClose: () => localStorage.setItem(key, JSON.stringify({ text, until: Date.now() + 30 * 86400000 })),
    });
  }

  async function initAppSession() {
    if (offlineUrlParam) {
      history.replaceState(null, "", tvPath("/app"));
      await openOfflinePicker(null);
      return;
    }
    try {
      const me = await api("/api/me");
      const setupPage = pendingSetupPage(me);
      if (setupPage) { tvGo(setupPage); return; }
      vault.me = me;
      loadUserFavoritesFromStorage();
      paintSessionBar(n, { me });
      showAccountNotices(me);
      syncUnlockRecoveryUI();
      ui.refreshOwnRecovery().catch((e) => showUnlockError(e.message));
      if (recoverUrlParam && !vault.offlineMode) {
        if (vault.me.kit_pending || (vault.me.recovery_mode || "user_kit") === "user_kit") {
          openUnlockRecoveryUI();
        } else {
          n.querySelector("#unlockRecoveryDetails").open = true;
        }
        history.replaceState(null, "", tvPath("/app"));
        recoverUrlParam = false;
      }
      syncAdminNavVisibility();
      vault.policy = null;
      try {
        applyClientPolicy(await api("/api/policy/client"));
        ui.syncAccountClientsUI();
        ui.syncAccountAuthUI();
      } catch (_) {}
    } catch (e) {
      if (e.status === 401) {
        tvGo("/login");
        return;
      }
      if (e.code === "unreachable") {
        await openOfflinePicker(e);
        return;
      }
      showConnectionProblem("TeamVault kann nicht geladen werden", e.message);
    }
  }

  n.querySelector("#out").onclick = async () => {
    clearVaultKey();
    if (!vault.offlineMode) {
      try { await api("/api/auth/logout", { method: "POST", body: "{}" }); } catch (_) {}
    }
    vault.offlineMode = false;
    vault.offlineSnapshot = null;
    vault.offlinePicker = false;
    tvGo("/login");
  };

  n.querySelectorAll(".sidebar-link[data-nav]").forEach((btn) => {
    btn.onclick = () => navigateTo(btn.dataset.nav);
  });
  initSidebarSections();
  n.querySelector("#menuToggle").onclick = () => {
    n.querySelector("#appSidebar").classList.add("open");
    ui.backdrop.classList.add("open");
    n.querySelector("#menuToggle").setAttribute("aria-expanded", "true");
  };
  ui.backdrop.onclick = () => closeMobileNav();
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") closeMobileNav();
  });
  n.querySelector("#menuToggle").setAttribute("aria-expanded", "false");
  n.querySelector("[data-theme-toggle]").onclick = () => {
    const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    applyTheme(cur === "dark" ? "light" : "dark");
  };
  syncThemeToggles(document.documentElement.getAttribute("data-theme") || "light");
  n.querySelectorAll("[data-theme-choice]").forEach((btn) => {
    btn.onclick = () => applyTheme(btn.dataset.themeChoice);
  });
  n.querySelectorAll("[data-accent-choice]").forEach((btn) => {
    btn.onclick = () => applyAccent(btn.dataset.accentChoice);
  });

  let afterLockNotice = "";
  function showAfterLockNotice() {
    if (afterLockNotice) addNotice("afterLockNotice", afterLockNotice);
    afterLockNotice = "";
  }

  /** Removes everything decrypted from memory and page. Runs on every lock. */
  function clearView() {
    const val = (sel) => n.querySelector(sel)?.value || "";
    const lost = [];
    if (val("#stitle") || val("#suser") || val("#spw") || n.querySelector("#sextraSlots").children.length ||
        !n.querySelector("#deditForm").hidden || val("#simport")) {
      lost.push("Nicht gespeicherte Eingaben wurden beim Sperren verworfen.");
    }
    if (val("#mpw_kit") || val("#rk_kit")) {
      lost.push("Das angezeigte Recovery-Kit wurde beim Sperren entfernt. Haben Sie es noch nicht gespeichert, erzeugen Sie bitte ein neues.");
    }
    if (n.querySelector("#ktoken").textContent) {
      lost.push("Der angezeigte API-Key wurde beim Sperren entfernt. Haben Sie ihn noch nicht gespeichert, erstellen Sie bitte einen neuen.");
    }
    if (n.querySelector("#tadmin_out").textContent) {
      lost.push("Das angezeigte Einmalpasswort wurde beim Sperren entfernt. Unter Tenants können Sie für denselben Benutzernamen ein neues erzeugen.");
    }
    afterLockNotice = lost.join(" ");

    n.querySelector("#vaultui").hidden = true;
    document.querySelectorAll("dialog[open]").forEach((dlg) => dlg.close()); // counts as cancelled
    vault.secretsCache = [];
    vault.selectedIds.clear();
    vault.searchQuery = "";
    vault.tagFilters = [];
    vault.secretAccess = null;
    ui.closeShareEditor();
    ui.closeSecretModal();
    closeAllModals();
    document.body.classList.remove("admin-modal-open", "secret-modal-open");
    ui.currentSecret = null;
    ui.currentSecretPayload = null;
    ui.currentSecretTitle = "";
    ui.resetCreateForm();
    ui.resetImportUi();
    n.querySelectorAll("#dtitle, #dfields, #drec, #dversionList, #slist, #alist, #stagOptions, #trashList, #checkList, #checkStatus, #shareAccessTitle, #expiryBannerText, #ktoken, #tadmin_out")
      .forEach((box) => box.replaceChildren());
    n.querySelectorAll("#edtitle, #edtags, #eduser, #edpw, #ssearch, #sBatchTags, #sBatchTagsRemove, #simport, #bak_file, #mpw_kit, #rk_kit, #vaultui input[type=password]")
      .forEach((input) => { input.value = ""; });
    n.querySelectorAll("#expiryBanner, #rk_kitWrap, #ktoken, #tadmin_out").forEach((box) => { box.hidden = true; });
  }
  vault.clearView = clearView;

  async function afterUnlock() {
    try {
      vault.me = await api("/api/me");
      applyUserPreferences(vault.me);
      loadUserFavoritesFromStorage();
      paintSessionBar(n, { me: vault.me });
    } catch (_) {}
    vault.policy = null;
    try {
      applyClientPolicy(await api("/api/policy/client"));
      ui.syncAccountClientsUI();
      ui.syncAccountAuthUI();
    } catch (_) {}
    bindIdleListeners();
    touchIdle();
    n.querySelector("#unlock").hidden = true;
    n.querySelector("#lockOverlay").hidden = true;
    const lockOv = n.querySelector("#lockOverlay");
    if (lockOv && lockOv._focusTrap) {
      document.removeEventListener("keydown", lockOv._focusTrap);
      lockOv._focusTrap = null;
    }
    if (lockOv && lockOv._escLock) {
      document.removeEventListener("keydown", lockOv._escLock);
      lockOv._escLock = null;
    }
    n.querySelector("#vaultui").hidden = false;
    n.querySelector("#mpw").value = "";
    showAfterLockNotice();
    // Start page first: loading takes a while, and a later jump would undo
    // whatever the user has opened in the meantime.
    vault.secretsCache = [];
    n.querySelectorAll("#trashList, #checkList, #checkStatus").forEach((box) => box.replaceChildren());
    n.querySelector("#expiryBanner").hidden = true;
    ui.syncReadOnlyOption();
    navigateTo("vault:mine");
    n.querySelector("#slist").innerHTML = `<p class="hint">Secrets werden geladen…</p>`;
    n.querySelector("#lockMpw").value = "";
    if (canSeeAdminNav()) {
      n.querySelector("#navAdminSection").hidden = false;
      n.querySelector("#adminPane").hidden = false;
      if (isAuditorOnly()) {
        n.querySelector("#adminFull").hidden = true;
        n.querySelectorAll("[data-admin-only]").forEach((el) => { el.hidden = true; });
      } else {
        n.querySelector("#adminFull").hidden = false;
        syncAdminNavVisibility();
      }
      try {
        await ui.refreshAdmin();
      } catch (e) {
        console.warn("refreshAdmin", e);
        const err = n.querySelector("#aerr");
        err.textContent = `Administration konnte nicht geladen werden: ${e.message}`;
        err.hidden = false;
      }
    }
    try {
      await ui.refreshGroupShareUI();
      await ui.refreshSharePickers();
    } catch (e) {
      console.warn("Freigabeziele konnten nicht geladen werden", e);
    }
    await ui.refreshSecrets().catch(() => {}); // shown above the list
    try {
      await ui.offerGroupShareGaps();
    } catch (e) {
      console.warn("group share gaps", e);
    }
    try {
      await ui.offerLeftoverCleanup();
    } catch (e) {
      console.warn("leftover access", e);
    }
    try {
      await ui.offerEscrowCopy();
    } catch (e) {
      console.warn("escrow deposit", e);
    }
    ui.loadShareCases().catch((e) => console.warn("escrow shares", e));
    ui.paintSecretList();
    if (offlineStoreReady()) {
      try {
        vault.offlineCacheEnvelope = await TVOfflineStore.getSnapshotRaw(vault.me?.tenant_id, vault.me?.user_id);
      } catch (e) {
        console.error("Offline-Kopie konnte nicht gelesen werden", e);
        vault.offlineCacheEnvelope = null;
      }
    } else {
      vault.offlineCacheEnvelope = null;
    }
    ui.updateOfflineAccountUI(vault.offlineCacheEnvelope);
    ui.maybePromptOfflineOptIn();
    ui.remindExpiring().catch(() => {}); // in the background; repeated by the password check
    ui.convertOldEntries().catch((e) => console.warn("old format", e));
  }

  n.querySelector("#ulock").onclick = async () => {
    const err = n.querySelector("#uerr"); err.hidden = true;
    let softwareKey = null;
    try {
      const mpw = n.querySelector("#mpw").value;
      if (vault.offlinePicker) {
        const cache = vault.offlineCacheEnvelope;
        if (cache.version !== OFFLINE_HARDWARE_VERSION || cache.profile === "COMBINED") {
          softwareKey = await readOfflineSoftwareKey(n.querySelector("#offlineKeyFile"), n.querySelector("#offlineKeyText"));
        }
        if (cache.version === OFFLINE_HARDWARE_VERSION) {
          const hardware = requireOfflineHardware();
          const root = await hardware.unlockRoot(
            cache, n.querySelector("#offlineHardwareUnlockKey").value, softwareKey, location.origin
          );
          try {
            vault.offlineSnapshot = await hardware.openSnapshot(cache, root, location.origin);
          } finally {
            root.fill(0);
          }
        } else {
          vault.offlineSnapshot = await TVOfflineStore.openSnapshot(cache, softwareKey, location.origin);
        }
        if (softwareKey) {
          setOfflineSoftwareKey(softwareKey);
          softwareKey = null;
        }
        await unlockVault(mpw, { snapshot: vault.offlineSnapshot });
        await ui.afterOfflineUnlock();
        return;
      }
      await unlockVault(mpw);
      await afterUnlock();
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
      if (vault.offlinePicker) {
        clearVaultKey();
        vault.offlineSnapshot = null;
      }
    } finally {
      if (softwareKey) softwareKey.fill(0);
      n.querySelector("#offlineKeyFile").value = "";
      n.querySelector("#offlineKeyText").value = "";
    }
  };
  n.querySelector("#unlockOnlineRecovery").onclick = () => {
    tvGo("/login?recover=1");
  };
  n.querySelector("#unlockRecoveryToggle").onclick = () => {
    if (vault.offlineMode || !vault.me) {
      showUnlockError("Recovery per Recovery-Kit ist nur nach Online-Anmeldung verfügbar");
      return;
    }
    const wrap = n.querySelector("#unlockRecoveryWrap");
    const btn = n.querySelector("#unlockRecoveryToggle");
    if (!wrap || !btn) return;
    const details = n.querySelector("#unlockRecoveryDetails");
    if (details) details.open = true;
    wrap.hidden = !wrap.hidden;
    showKit(false);
    btn.setAttribute("aria-expanded", wrap.hidden ? "false" : "true");
    if (!wrap.hidden) n.querySelector("#recoverKit")?.focus();
  };
  n.querySelector("#unlockRecover").onclick = async () => {
    const err = n.querySelector("#uerr"); err.hidden = true;
    try {
      const kit = n.querySelector("#recoverKit").value.trim();
      const mpw = n.querySelector("#recoverMpw").value;
      const mpw2 = n.querySelector("#recoverMpw2").value;
      if (!kit) throw new Error("Recovery-Kit erforderlich");
      if (mpw !== mpw2) throw new Error("Neues Master-Passwort stimmt nicht überein");
      const pwErr = masterPasswordError(mpw);
      if (pwErr) throw new Error(pwErr);
      await recoverVaultWithKit(kit, mpw);
      kitInput.value = "";
      showKit(false);
      n.querySelector("#recoverMpw").value = "";
      n.querySelector("#recoverMpw2").value = "";
      n.querySelector("#mpw").value = "";
      n.querySelector("#unlockRecoveryWrap").hidden = true;
      await afterUnlock();
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  };
  const kitInput = n.querySelector("#recoverKit");
  const kitToggle = n.querySelector("#toggleKit");
  function showKit(visible) {
    kitInput.type = visible ? "text" : "password";
    kitToggle.textContent = visible ? "Kit ausblenden" : "Kit anzeigen";
  }
  n.querySelector("#unlockRecoveryDetails").addEventListener("toggle", (ev) => {
    if (!ev.currentTarget.open) showKit(false);
  });
  kitToggle.onclick = () => showKit(kitInput.type === "password");
  n.querySelector("#lockRecover").onclick = () => {
    if (vault.offlineMode || !navigator.onLine) {
      const help = n.querySelector("#lockRecoverHelp");
      help.textContent = "Zur Wiederherstellung mit dem Firmennetz verbinden und online anmelden. Die Offline-Kopie bleibt gesperrt.";
      help.hidden = false;
      return;
    }
    tvGo("/app?recover=1");
  };
  n.querySelector("#lockNow").onclick = () => {
    lockVaultNow();
  };
  n.querySelector("#mpw").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") n.querySelector("#ulock").click();
  });
  n.querySelector("#recoverMpw2").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") n.querySelector("#unlockRecover").click();
  });

  n.querySelector("#lockUnlock").onclick = async () => {
    const err = n.querySelector("#lockErr"); err.hidden = true;
    let softwareKey = null;
    try {
      const mpw = n.querySelector("#lockMpw").value;
      if (vault.offlineMode && vault.offlineCacheEnvelope) {
        const cache = vault.offlineCacheEnvelope;
        if (cache.version !== OFFLINE_HARDWARE_VERSION || cache.profile === "COMBINED") {
          softwareKey = await readOfflineSoftwareKey(n.querySelector("#lockOfflineKeyFile"), n.querySelector("#lockOfflineKeyText"));
        }
        if (cache.version === OFFLINE_HARDWARE_VERSION) {
          const hardware = requireOfflineHardware();
          const root = await hardware.unlockRoot(
            cache, n.querySelector("#lockOfflineHardwareKey").value, softwareKey, location.origin
          );
          try {
            vault.offlineSnapshot = await hardware.openSnapshot(cache, root, location.origin);
          } finally {
            root.fill(0);
          }
        } else {
          vault.offlineSnapshot = await TVOfflineStore.openSnapshot(cache, softwareKey, location.origin);
        }
        if (softwareKey) {
          setOfflineSoftwareKey(softwareKey);
          softwareKey = null;
        }
        await unlockVault(mpw, { snapshot: vault.offlineSnapshot });
      } else {
        await unlockVault(mpw);
      }
      n.querySelector("#lockMpw").value = "";
      const status = n.querySelector("#securityStatus");
      if (status) status.textContent = "Vault entsperrt";
      // Locking has emptied the page, so it is built up as after signing in.
      if (vault.offlineMode) {
        await ui.afterOfflineUnlock();
        showAfterLockNotice();
      } else {
        await afterUnlock();
      }
    } catch (e) {
      if (e?.status === 401 && !vault.offlineMode) {
        clearVaultKey();
        announceA11y("Sitzung abgelaufen. Bitte erneut anmelden.");
        tvGo("/login");
        return;
      }
      err.hidden = false; err.textContent = e.message;
      if (vault.offlineMode) clearVaultKey();
    } finally {
      if (softwareKey) softwareKey.fill(0);
      n.querySelector("#lockOfflineKeyFile").value = "";
      n.querySelector("#lockOfflineKeyText").value = "";
    }
  };
  n.querySelector("#lockMpw").addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") n.querySelector("#lockUnlock").click();
  });
}
