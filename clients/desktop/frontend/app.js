/* TeamVault Desktop — standalone, lean, vault-only frontend.
 * Vault networking and encryption run in Go; software keys can be generated here.
 */
(function () {
  "use strict";

  const App = () => window.go.main.App;
  const $ = (id) => document.getElementById(id);
  const SECRET_AUTO_REFRESH_COOLDOWN_MS = 15000;

  const screens = ["screenConnect", "screenLogin", "screenTenant", "screenTotp", "screenUnlock", "screenVault", "screenForm", "screenSettings", "screenShare", "screenOutdated"];
  function showScreen(id) {
    // A step that was still running must not cover the update screen.
    if (state.outdated && id !== "screenOutdated") return;
    const opened = $(id).hidden;
    for (const s of screens) $(s).hidden = s !== id;
    if (opened) firstField(id)?.focus();
  }

  /** The field to type into on a new screen; none where people mostly read. */
  function firstField(id) {
    if (id === "screenLogin") return $($("lUser").value ? "lPass" : "lUser");
    const field = { screenConnect: "cServer", screenTenant: "lTenant", screenTotp: "lTotp", screenUnlock: "uPass", screenForm: "fTitle" }[id];
    return field ? $(field) : null;
  }

  function lockOffline(btn) {
    if (!state.offline) return;
    btn.disabled = true;
    btn.title = "Offline nicht möglich";
  }

  const state = {
    serverURL: "",
    outdated: false,
    tenant: "",
    username: "",
    offline: false,
    offlineSoftwareKeyB64: "", // entered in this session; "" = use the remembered one
    rememberOfflineKey: false,
    secrets: [],
    filter: "all",
    tagFilters: [],
    search: "",
    selectedId: null,
    editingId: null,
    editingRevision: "",
    totpTimer: null,
    shareSecretId: null,
    themePref: "system",
    accentPref: "blue",
    rememberLogin: false,
    sidebarW: 240,
    detailW: 360,
    secretsRefreshPromise: null,
    secretsLastAutoRefreshAt: 0,
    secretsLastAutoRefreshAttemptAt: 0,
    secretAutoRefreshBound: false,
    unlockOffline: false,
    listError: "",
    policy: { unlock_idle_seconds: 300, clipboard_clear_seconds: 12, offline_retention_days: 30, lock_on_minimize: true, lock_on_screen_lock: true, block_printing: true },
    // Counts locks, so that answers arriving after a lock are dropped.
    lockCount: 0,
  };

  function validateOfflineKey(value) {
    const text = String(value || "").trim();
    let binary;
    try {
      binary = atob(text);
    } catch (_) {
      throw new Error("Das ist kein gültiger Software-Key.");
    }
    if (binary.length !== 32 || btoa(binary) !== text) {
      throw new Error("Das ist kein gültiger Software-Key.");
    }
    return text;
  }

  async function readOfflineKey() {
    const file = $("kFile").files?.[0];
    if (file) {
      let data;
      try {
        data = JSON.parse(await file.text());
      } catch (_) {
        throw new Error("Software-Key-Datei ist kein gültiges JSON.");
      }
      if (data?.format !== "teamvault-offline-key" || data.version !== 1 || typeof data.key_b64 !== "string") {
        throw new Error("Unbekanntes Software-Key-Dateiformat.");
      }
      return validateOfflineKey(data.key_b64);
    }
    return $("kText").value.trim() ? validateOfflineKey($("kText").value) : "";
  }

  function downloadOfflineKey(keyB64) {
    const contents = JSON.stringify({
      format: "teamvault-offline-key",
      version: 1,
      key_b64: keyB64,
    }, null, 2) + "\n";
    const url = URL.createObjectURL(new Blob([contents], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "teamvault-offline-key.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  $("kGenerate").addEventListener("click", () => {
    setError("kError", "");
    try {
      if (!window.crypto?.getRandomValues) throw new Error("Sichere Zufallsquelle nicht verfügbar.");
      const bytes = window.crypto.getRandomValues(new Uint8Array(32));
      let binary = "";
      for (const byte of bytes) binary += String.fromCharCode(byte);
      bytes.fill(0);
      $("kFile").value = "";
      $("kText").value = btoa(binary);
      downloadOfflineKey($("kText").value);
      $("kReason").textContent = "Neuer Software-Key heruntergeladen und eingetragen. Bewahre die Datei getrennt von diesem Gerät auf.";
    } catch (err) {
      setError("kError", errMsg(err));
    }
  });

  let resolveKeyDialog = null;

  function closeKeyDialog(result) {
    const done = resolveKeyDialog;
    resolveKeyDialog = null;
    $("kFile").value = "";
    $("kText").value = "";
    if ($("keyDialog").open) $("keyDialog").close();
    if (done) done(result);
  }

  // Asks for the software key; null means cancelled.
  async function askOfflineKey(reason, canGenerate) {
    const canRemember = await App().CanRememberOfflineKey();
    $("toast").hidden = true;
    $("kReason").textContent = reason;
    $("kGenerate").hidden = !canGenerate;
    $("kRememberRow").hidden = $("kRememberHint").hidden = !canRemember;
    $("kRemember").checked = false;
    setError("kError", "");
    return new Promise((resolve) => {
      resolveKeyDialog = resolve;
      $("keyDialog").showModal();
    });
  }

  $("kForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    setError("kError", "");
    try {
      const key = await readOfflineKey();
      if (!key) throw new Error("Bitte eine Key-Datei wählen oder den Key eingeben.");
      closeKeyDialog({ key, remember: $("kRemember").checked });
    } catch (err) {
      setError("kError", errMsg(err));
    }
  });
  $("kCancel").addEventListener("click", () => closeKeyDialog(null));
  $("keyDialog").addEventListener("cancel", (ev) => {
    ev.preventDefault();
    closeKeyDialog(null);
  });

  // Runs an offline action and asks for the software key only if none is
  // remembered or the one used does not fit. Returns null if cancelled.
  async function withOfflineKey(canGenerate, run) {
    let asked = false;
    for (;;) {
      const key = state.offlineSoftwareKeyB64;
      try {
        const res = await run(key, asked);
        if (key && state.rememberOfflineKey) {
          state.rememberOfflineKey = false;
          await App().RememberOfflineKey(key).catch((err) => toast("Software-Key nicht gemerkt: " + errText(err)));
        }
        return res;
      } catch (err) {
        if (!["key_required", "key_invalid"].includes(errCode(err))) throw err;
        const lockCount = state.lockCount;
        const entered = await askOfflineKey(errText(err), canGenerate);
        if (!entered || lockCount !== state.lockCount) return null;
        asked = true;
        state.offlineSoftwareKeyB64 = entered.key;
        state.rememberOfflineKey = entered.remember;
      }
    }
  }

  // --- Resizable panels -----------------------------------------------------
  // The three vault areas (sidebar / list / detail) are freely resizable via
  // drag splitters; the grid template is rebuilt so the hidden detail panel
  // takes no space at all.

  const SIDEBAR_MIN = 190;
  const SIDEBAR_MAX = 480;
  const DETAIL_MIN = 280;
  const DETAIL_MAX = 640;

  function applyFrameColumns() {
    const frame = document.querySelector(".app-frame");
    if (!frame) return;
    const detailOpen = !$("vDetail").hidden;
    $("splitDetail").hidden = !detailOpen;
    frame.style.gridTemplateColumns = detailOpen
      ? `${state.sidebarW}px 6px minmax(0, 1fr) 6px ${state.detailW}px`
      : `${state.sidebarW}px 6px minmax(0, 1fr) 0 0px`;
  }

  function initSplitters() {
    const clamp = (v, min, max) => Math.min(max, Math.max(min, v));
    const wire = (el, apply) => {
      el.addEventListener("mousedown", (e) => {
        e.preventDefault();
        el.classList.add("active");
        const startX = e.clientX;
        const startSidebar = state.sidebarW;
        const startDetail = state.detailW;
        const onMove = (ev) => apply(startSidebar, startDetail, ev.clientX - startX);
        const onUp = () => {
          el.classList.remove("active");
          document.removeEventListener("mousemove", onMove);
          document.removeEventListener("mouseup", onUp);
        };
        document.addEventListener("mousemove", onMove);
        document.addEventListener("mouseup", onUp);
      });
    };
    wire($("splitMain"), (sidebarW, _detailW, dx) => {
      state.sidebarW = clamp(Math.round(sidebarW + dx), SIDEBAR_MIN, SIDEBAR_MAX);
      applyFrameColumns();
    });
    wire($("splitDetail"), (_sidebarW, detailW, dx) => {
      state.detailW = clamp(Math.round(detailW - dx), DETAIL_MIN, DETAIL_MAX);
      applyFrameColumns();
    });
    applyFrameColumns();
  }

  // --- Theme (light/dark/system) ----------------------------------------

  const themeMediaQuery = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  const accentOptions = new Set(["blue", "indigo", "teal", "graphite", "rose", "amber", "emerald"]);

  function resolveTheme(pref) {
    if (pref === "light" || pref === "dark") return pref;
    return themeMediaQuery && themeMediaQuery.matches ? "dark" : "light";
  }

  function applyTheme(pref) {
    const p = pref === "light" || pref === "dark" ? pref : "system";
    state.themePref = p;
    document.documentElement.setAttribute("data-theme", resolveTheme(p));
    const sel = $("sTheme");
    if (sel) sel.value = p;
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      const on = btn.dataset.themeChoice === p;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }

  function applyAccent(pref) {
    const p = accentOptions.has(pref) ? pref : "blue";
    state.accentPref = p;
    document.documentElement.setAttribute("data-accent", p);
    const sel = $("sAccent");
    if (sel) sel.value = p;
    document.querySelectorAll("[data-accent-choice]").forEach((btn) => {
      const on = btn.dataset.accentChoice === p;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }

  async function syncRemoteAppearance() {
    if (state.offline) return;
    try {
      const prefs = (await App().GetAppearancePreferences()) || {};
      if (prefs.accent) applyAccent(prefs.accent);
      if (prefs.theme) applyTheme(prefs.theme);
      await saveSettingsPartial({ theme: state.themePref, accent: state.accentPref });
    } catch (_) {}
  }

  if (themeMediaQuery) {
    const onSystemChange = () => {
      if (state.themePref === "system") applyTheme("system");
    };
    if (themeMediaQuery.addEventListener) themeMediaQuery.addEventListener("change", onSystemChange);
    else if (themeMediaQuery.addListener) themeMediaQuery.addListener(onSystemChange);
  }

  function setError(id, msg) {
    const el = $(id);
    if (!msg) {
      el.hidden = true;
      el.textContent = "";
      return;
    }
    el.hidden = false;
    el.textContent = msg;
  }

  // Every refusal of this app version ends on the update screen, whichever
  // action met it.
  function errMsg(err) {
    if (errCode(err) === "outdated") showOutdated(errText(err));
    return errText(err);
  }

  // Backend errors arrive as an Error whose message is the JSON text written
  // by backend.FormatError; errors of the frontend itself are plain text.
  function parseError(err) {
    const text = (err && err.message) || String(err || "Unbekannter Fehler");
    if (text.startsWith("{")) {
      try {
        const e = JSON.parse(text);
        if (e && typeof e.message === "string") return { message: e.message, code: e.code || "" };
      } catch { /* plain text */ }
    }
    return { message: text, code: "" };
  }

  function errText(err) {
    return parseError(err).message;
  }

  function errCode(err) {
    return parseError(err).code;
  }

  let toastTimer = null;
  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 4000);
  }

  async function offlineInfo() {
    try {
      return (await App().OfflineInfo(state.tenant, state.username)) || {};
    } catch (err) {
      return { available: false, message: errMsg(err) };
    }
  }

  // --- Company policy ----------------------------------------------------

  function applyPolicy(policy) {
    if (policy) state.policy = policy;
    document.documentElement.toggleAttribute("data-print-allowed", state.policy.block_printing === false);
  }

  async function loadPolicy() {
    try {
      applyPolicy(await App().ClientPolicy());
    } catch (_) {
      applyPolicy(null);
    }
  }

  function policyText() {
    const p = state.policy;
    const bits = [
      `Sperre nach ${p.unlock_idle_seconds} s Inaktivität`,
      p.lock_on_minimize ? "Sperre beim Minimieren" : "",
      p.lock_on_screen_lock ? "Sperre bei Standby und Bildschirmsperre" : "",
      `Zwischenablage wird nach ${p.clipboard_clear_seconds} s geleert`,
      `Offline-Daten werden nach ${p.offline_retention_days} Tagen ohne Sync gelöscht`,
      p.block_printing ? "Drucken gesperrt" : "",
      p.ssh_agent_minutes > 0 ? `SSH-Schlüssel bleiben nach dem Sperren ${p.ssh_agent_minutes} min nutzbar` : "",
    ].filter(Boolean);
    return "Vom Administrator vorgegeben: " + bits.join(" · ") + ".";
  }

  const lockMessages = {
    idle: "Der Vault wurde wegen Inaktivität gesperrt.",
    minimize: "Der Vault wurde beim Minimieren gesperrt.",
    system: "Der Vault wurde wegen Standby oder Bildschirmsperre gesperrt.",
  };

  // Removes every decrypted value from the page.
  function clearVaultView() {
    state.lockCount++;
    state.refreshSSH = null;
    stopTotpTimer();
    state.offlineSoftwareKeyB64 = "";
    state.rememberOfflineKey = false;
    closeKeyDialog(null);
    state.secrets = [];
    state.selectedId = null;
    state.editingId = null;
    state.search = "";
    state.tagFilters = [];
    state.listError = "";
    $("vSearch").value = "";
    $("vList").innerHTML = "";
    $("vTags").innerHTML = "";
    $("vDetail").innerHTML = "";
    $("vDetail").hidden = true;
    $("vListError").hidden = true;
    for (const id of ["fTitle", "fUsername", "fPassword", "fUrls", "fTotp", "fTags", "fNotes", "uPass", "lPass", "lTotp"]) $(id).value = "";
    $("shTitle").textContent = "";
    $("fStrength").textContent = "";
  }

  function showLocked(reason) {
    clearVaultView();
    if (reason === "outdated") {
      showOutdated();
      return;
    }
    setError("uError", "");
    setError("uInfo", lockMessages[reason] || "");
    showScreen("screenUnlock");
  }

  function bindPolicyGuards() {
    let last = 0;
    const active = () => {
      if (Date.now() - last < 2000) return;
      last = Date.now();
      App().Activity().catch(() => {});
    };
    for (const ev of ["mousemove", "mousedown", "keydown", "wheel", "touchstart"]) {
      window.addEventListener(ev, active, { passive: true, capture: true });
    }
    window.addEventListener("keydown", (e) => {
      if (state.policy.block_printing && (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "p") {
        e.preventDefault();
        e.stopImmediatePropagation();
        toast("Drucken ist durch die Firmenrichtlinie gesperrt.");
      }
    }, true);
    if (window.runtime?.EventsOn) {
      window.runtime.EventsOn("vault:locked", showLocked);
      window.runtime.EventsOn("policy:changed", applyPolicy);
      window.runtime.EventsOn("sshagent:changed", () => state.refreshSSH?.());
    }
  }

  function recoveryWebUrl() {
    const base = (state.serverURL || $("cServer").value || "").trim();
    if (!base) return "";
    try {
      const u = new URL(base);
      if (u.protocol !== "http:" && u.protocol !== "https:") return "";
      u.pathname = `${u.pathname.replace(/\/$/, "")}/app`;
      u.search = "recover=1";
      u.hash = "";
      return u.toString();
    } catch (_) {
      return "";
    }
  }

  function syncRecoveryLink() {
    const link = $("uRecoveryWeb");
    const hint = $("uRecoveryHint");
    if (!link || !hint) return;
    const url = recoveryWebUrl();
    const has = !!url;
    link.hidden = !has;
    hint.hidden = !has;
    link.href = has ? url : "#";
  }

  // The link leads to the server, so whoever took that over also controls the file.
  const UPDATE_SOURCE = "Der Download kommt von Ihrem TeamVault-Server. Gibt Ihre IT eine andere Quelle vor, nehmen Sie bitte diese.";

  function showUpdate(info) {
    const el = $("cUpdate");
    el.textContent = "";
    if (!info || !info.update) {
      el.hidden = true;
      return;
    }
    el.append("Update verfügbar: TeamVault Desktop ", info.latest || "", " ist bereit.");
    if (info.download_url) {
      el.append(" ");
      const a = document.createElement("a");
      a.href = info.download_url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = "Download";
      el.append(a, ". ", UPDATE_SOURCE);
    }
    el.hidden = false;
  }

  function outdatedText(info) {
    return `Diese TeamVault-Version (${info.current}) ist veraltet und nicht mehr zugelassen. Benötigt wird mindestens Version ${info.min}.`;
  }

  async function showOutdated(text) {
    if (text) $("oText").textContent = text;
    if (state.outdated) return;
    state.outdated = true;
    if (!text) $("oText").textContent = "Diese TeamVault-Version ist veraltet und wird vom Server nicht mehr zugelassen.";
    $("oDownload").hidden = true;
    clearVaultView();
    showScreen("screenOutdated");
    App().Lock().catch(() => {});
    try {
      const info = await App().CheckForUpdate(state.serverURL || $("cServer").value.trim());
      if (info.required) $("oText").textContent = outdatedText(info);
      showOutdatedDownload(info.download_url);
    } catch (_) {}
  }

  function showOutdatedDownload(url) {
    const el = $("oDownload");
    el.replaceChildren();
    el.hidden = !url;
    if (!url) return;
    const a = document.createElement("a");
    a.href = url;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = "Neue Version herunterladen";
    el.append(a, ". ", UPDATE_SOURCE);
  }

  $("oRetry").addEventListener("click", async () => {
    $("oRetry").disabled = true;
    try {
      const info = await App().CheckForUpdate(state.serverURL || $("cServer").value.trim());
      if (info.required) {
        $("oText").textContent = outdatedText(info);
        showOutdatedDownload(info.download_url);
      } else {
        leaveOutdated();
      }
    } catch (err) {
      $("oText").textContent = errText(err);
    } finally {
      $("oRetry").disabled = false;
    }
  });
  $("oServer").addEventListener("click", leaveOutdated);

  function leaveOutdated() {
    state.outdated = false;
    showScreen("screenConnect");
  }

  async function checkForUpdate(serverURL) {
    if (!serverURL) {
      showUpdate(null);
      return;
    }
    try {
      const info = await App().CheckForUpdate(serverURL);
      showUpdate(info);
      if (info?.required) showOutdated(outdatedText(info));
    } catch (_) {
      showUpdate(null);
    }
  }

  async function init() {
    let settings = {};
    try {
      settings = (await App().GetSettings()) || {};
    } catch (_) {}
    applyAccent(settings.accent || "blue");
    applyTheme(settings.theme || "system");
    $("cServer").value = settings.server_url || "";
    state.serverURL = settings.server_url || "";
    state.tenant = settings.tenant_slug || "";
    state.username = settings.username || "";
    await showOfflineOption(false);
    checkForUpdate(settings.server_url || "");
    syncRecoveryLink();
    showScreen("screenConnect");
    if (!$("screenConnect").hidden) firstField("screenConnect").focus(); // visible from the start
  }

  // --- Connect / Login / Unlock ---------------------------------------

  // Offers the offline copy; explain says why it is missing, too.
  async function showOfflineOption(explain) {
    const known = !!(state.tenant && state.username);
    const info = known ? await offlineInfo() : { available: false, message: "Auf diesem Gerät ist keine Offline-Kopie vorhanden." };
    $("cOfflineOpen").hidden = !info.available;
    setError("cOfflineInfo", info.available || explain ? info.message : "");
  }

  /** Runs fn on click, never twice at the same time: a 2FA code counts only once. */
  function onSubmit(id, fn) {
    const btn = $(id);
    btn.addEventListener("click", async () => {
      if (btn.disabled) return;
      btn.disabled = true;
      try {
        await fn();
      } finally {
        btn.disabled = false;
      }
    });
  }

  // The start screens are not forms, so Enter has to press the button.
  for (const [button, ...fields] of [
    ["cConnect", "cServer"],
    ["lLogin", "lUser", "lPass", "lOrg"],
    ["lTenantSelect", "lTenant"],
    ["lTotpSubmit", "lTotp"],
    ["uUnlock", "uPass"],
  ]) {
    for (const field of fields) {
      $(field).addEventListener("keydown", (e) => {
        if (e.key !== "Enter" || e.repeat || e.isComposing) return;
        e.preventDefault();
        $(button).click();
      });
    }
  }

  $("cConnect").addEventListener("click", async () => {
    const btn = $("cConnect");
    if (btn.disabled) return;
    setError("cError", "");
    const url = $("cServer").value.trim();
    if (!url) {
      setError("cError", "Server-URL ist erforderlich.");
      return;
    }
    btn.disabled = true;
    try {
      await App().Connect(url);
      await App().CheckServer();
      // Keep the known account until a server answered: it is needed to find
      // the offline copy.
      if (state.serverURL !== url) state.tenant = "";
      state.serverURL = url;
      state.unlockOffline = false;
      syncRecoveryLink();
      await saveSettingsPartial({ server_url: url, tenant_slug: state.tenant });
      checkForUpdate(url);
      try {
        const me = await App().CurrentUser();
        if (me && me.username && acceptUser(me, "cError")) {
          await saveSettingsPartial({ username: state.username, tenant_slug: state.tenant });
          await showUnlock();
        }
        return;
      } catch (err) {
        if (errCode(err) !== "unauthorized") throw err;
      }
      showLogin("");
    } catch (err) {
      setError("cError", errMsg(err));
      await showOfflineOption(true);
    } finally {
      btn.disabled = false;
    }
  });

  $("cOfflineOpen").addEventListener("click", async () => {
    setError("cError", "");
    try {
      await App().Connect($("cServer").value.trim());
      state.unlockOffline = true;
      await showUnlock();
    } catch (err) {
      setError("cError", errMsg(err));
    }
  });

  function plainHTTP(address) {
    try {
      const u = new URL(address);
      return u.protocol === "http:" && !/^(localhost|127(\.\d+){3}|\[::1\])$/.test(u.hostname);
    } catch (_) {
      return false;
    }
  }

  function showLogin(message) {
    $("lInsecure").hidden = !plainHTTP(state.serverURL);
    state.unlockOffline = false;
    $("lUser").value = state.username || "";
    setError("lError", message);
    showScreen("screenLogin");
  }

  async function showUnlock() {
    await loadPolicy();
    setError("uError", "");
    setError("uInfo", state.unlockOffline ? (await offlineInfo()).message : "");
    showScreen("screenUnlock");
  }

  // Takes over the account; explains accounts that need the web app first.
  function acceptUser(me, errorId) {
    state.username = me.username || state.username;
    state.tenant = me.tenant_slug || state.tenant;
    if (me.needs_password_change || me.needs_vault_onboard || me.needs_totp_setup || me.needs_passkey_setup) {
      setError(errorId, "Dieses Konto ist noch nicht fertig eingerichtet. Bitte einmal im Browser anmelden und die offenen Schritte abschließen (z. B. eigenes Passwort, 2FA, Passkey oder Master-Passwort): " + state.serverURL);
      return false;
    }
    return true;
  }

  async function finishLogin(errorId) {
    const me = await App().CurrentUser();
    $("lPass").value = "";
    $("lTotp").value = "";
    if (!acceptUser(me, errorId)) return;
    await saveSettingsPartial({ username: state.username, tenant_slug: state.tenant });
    await showUnlock();
  }

  function noteRememberFailed(res) {
    if (res && res.remember_failed) toast("Login nicht gemerkt: " + res.remember_failed);
  }

  $("lBack").addEventListener("click", () => showScreen("screenConnect"));

  onSubmit("lLogin", async () => {
    setError("lError", "");
    const user = $("lUser").value.trim();
    const pass = $("lPass").value;
    if (!user || !pass) {
      setError("lError", "Benutzername und Passwort erforderlich.");
      return;
    }
    try {
      state.username = user;
      state.rememberLogin = !!$("lRemember").checked;
      const res = await App().Login($("lOrg").value.trim().toLowerCase(), user, pass, "", state.rememberLogin);
      if (res && res.needs_tenant) {
        state.loginToken = res.login_token;
        $("lTenant").innerHTML = "";
        for (const tenant of res.tenants || []) {
          const option = document.createElement("option");
          option.value = tenant.slug;
          option.textContent = tenant.name === tenant.slug ? tenant.name : `${tenant.name} (${tenant.slug})`;
          $("lTenant").appendChild(option);
        }
        showScreen("screenTenant");
        return;
      }
      if (res && res.needs_totp) {
        state.loginToken = res.login_token;
        showScreen("screenTotp");
        return;
      }
      noteRememberFailed(res);
      await finishLogin("lError");
    } catch (err) {
      setError("lError", errMsg(err));
    }
  });

  onSubmit("lTenantSelect", async () => {
    setError("ltError", "");
    try {
      state.tenant = $("lTenant").value;
      const res = await App().LoginStep(state.loginToken, state.tenant, state.username, "", state.rememberLogin);
      if (res && res.needs_totp) {
        state.loginToken = res.login_token;
        showScreen("screenTotp");
        return;
      }
      noteRememberFailed(res);
      await finishLogin("ltError");
    } catch (err) {
      setError("ltError", errMsg(err));
    }
  });

  onSubmit("lTotpSubmit", async () => {
    setError("lpError", "");
    try {
      const res = await App().LoginStep(state.loginToken, "", state.username, $("lTotp").value.trim(), state.rememberLogin);
      noteRememberFailed(res);
      await finishLogin("lpError");
    } catch (err) {
      setError("lpError", errMsg(err));
    }
  });

  $("uBack").addEventListener("click", async () => {
    await App().Lock();
    clearVaultView();
    await showOfflineOption(false);
    showScreen("screenConnect");
  });

  $("uUnlock").addEventListener("click", async () => {
    const btn = $("uUnlock");
    if (btn.disabled) return;
    setError("uError", "");
    const pass = $("uPass").value;
    if (!pass) {
      setError("uError", "Master-Passwort erforderlich.");
      return;
    }
    btn.disabled = true;
    try {
      // Online the key is not needed; once it was asked for, the server had
      // already failed to answer.
      const res = await withOfflineKey(false, (key, asked) => {
        const unlock = state.unlockOffline || asked ? App().UnlockOffline : App().Unlock;
        return unlock(pass, state.tenant, state.username, key);
      });
      if (!res) return;
      $("uPass").value = "";
      state.offline = !!(res && res.offline);
      $("offlineBadge").hidden = !state.offline;
      $("offlineBadge").title = (res && res.warning) || "";
      $("vNew").disabled = false;
      $("vNew").title = "";
      lockOffline($("vNew"));
      await loadPolicy();
      await syncRemoteAppearance();
      await enterVault();
      if (res && res.warning) toast(res.warning);
    } catch (err) {
      if (errCode(err) === "unauthorized") {
        $("uPass").value = "";
        showLogin(errMsg(err));
        return;
      }
      setError("uError", errMsg(err));
    } finally {
      btn.disabled = false;
    }
  });
  $("uRecoveryWeb").addEventListener("click", (ev) => {
    setError("uError", "");
    const url = recoveryWebUrl();
    if (!url) {
      ev.preventDefault();
      setError("uError", "Server-URL ist erforderlich.");
      return;
    }
    ev.currentTarget.href = url;
  });

  async function saveSettingsPartial(patch) {
    try {
      const cur = (await App().GetSettings()) || {};
      await App().SaveSettings(Object.assign({}, cur, patch));
    } catch (_) {}
  }

  // --- Vault list --------------------------------------------------------

  async function enterVault() {
    showScreen("screenVault");
    $("vDetail").hidden = true;
    applyFrameColumns();
    state.selectedId = null;
    await reloadList().catch(() => {}); // shown above the list
  }

  // A failed load never looks like an empty vault: the reason and the possible
  // next steps are shown, and entries that are already loaded stay visible.
  async function reloadList() {
    const lock = state.lockCount;
    let failure = null;
    try {
      const secrets = (await App().ListSecrets()) || [];
      if (lock !== state.lockCount) return;
      state.secrets = secrets;
    } catch (err) {
      if (lock !== state.lockCount) return;
      failure = err;
    }
    await showListError(failure);
    if (lock !== state.lockCount) return;
    pruneTagFilters();
    renderTagFilters();
    renderList();
    if (failure) throw failure;
  }

  async function showListError(err) {
    state.listError = err ? errMsg(err) : "";
    $("vListError").hidden = !err;
    if (!err) return;
    const code = errCode(err);
    let text = errMsg(err);
    let offline = false;
    if (code === "unreachable") {
      const info = await offlineInfo();
      offline = !!info.available;
      text += " " + info.message;
    }
    if (state.secrets.length) text += " Angezeigt wird der zuletzt geladene Stand.";
    $("vListErrorText").textContent = text;
    $("vRetry").hidden = code === "unauthorized";
    $("vRelogin").hidden = code !== "unauthorized";
    $("vOpenOffline").hidden = !offline;
  }

  $("vRetry").addEventListener("click", () => reloadList().catch(() => {}));
  $("vRelogin").addEventListener("click", async () => {
    await App().Lock();
    clearVaultView();
    showLogin("Bitte erneut anmelden.");
  });
  $("vOpenOffline").addEventListener("click", async () => {
    await App().Lock();
    clearVaultView();
    state.unlockOffline = true;
    await showUnlock();
  });

  async function autoRefreshSecrets(reason, opts = {}) {
    const force = !!opts.force;
    if ($("screenVault").hidden) return;
    if (reason === "visibility" && document.visibilityState !== "visible") return;
    if (state.secretsRefreshPromise) return state.secretsRefreshPromise;
    if (!force && Date.now() - (state.secretsLastAutoRefreshAttemptAt || 0) < SECRET_AUTO_REFRESH_COOLDOWN_MS) return;
    state.secretsLastAutoRefreshAttemptAt = Date.now();
    state.secretsRefreshPromise = (async () => {
      try {
        await reloadList();
        state.secretsLastAutoRefreshAt = Date.now();
      } catch (err) {
        state.secretsLastAutoRefreshAttemptAt = 0;
        console.warn("secret auto refresh", reason, err);
      } finally {
        state.secretsRefreshPromise = null;
      }
    })();
    return state.secretsRefreshPromise;
  }

  function bindSecretAutoRefresh() {
    if (state.secretAutoRefreshBound) return;
    state.secretAutoRefreshBound = true;
    window.addEventListener("focus", () => {
      autoRefreshSecrets("focus").catch(() => {});
    });
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") {
        autoRefreshSecrets("visibility").catch(() => {});
      }
    });
  }

  function allTags() {
    return Array.from(new Set(state.secrets.flatMap((s) => s.tags || []).filter(Boolean))).sort((a, b) => a.localeCompare(b));
  }

  function pruneTagFilters() {
    const have = new Set(allTags());
    state.tagFilters = state.tagFilters.filter((t) => have.has(t));
  }

  function toggleTagFilter(tag) {
    const i = state.tagFilters.indexOf(tag);
    if (i === -1) state.tagFilters.push(tag);
    else state.tagFilters.splice(i, 1);
    renderTagFilters();
    renderList();
  }

  function renderTagFilters() {
    const box = $("vTags");
    box.innerHTML = "";
    const tags = allTags();
    for (const t of tags) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "tag-filter-btn" + (state.tagFilters.includes(t) ? " active" : "");
      b.textContent = t;
      b.addEventListener("click", () => toggleTagFilter(t));
      box.appendChild(b);
    }
    if (tags.length === 0) {
      box.innerHTML = '<p class="hint" style="margin:4px 0;">Keine Tags vorhanden.</p>';
    }
    $("vTagsClear").hidden = state.tagFilters.length === 0;
  }

  $("vTagsClear").addEventListener("click", () => {
    state.tagFilters = [];
    renderTagFilters();
    renderList();
  });

  function renderList() {
    const list = $("vList");
    list.innerHTML = "";
    const q = state.search.toLowerCase();
    const rows = state.secrets.filter((s) => {
      if (s.has_access !== true) return false;
      if (state.filter === "favorites" && !s.favorite) return false;
      // Visibility is authoritative here: a secret owned by the current user
      // can still be shared and belongs in the shared view in that case.
      if (state.filter === "mine" && s.visibility === "shared") return false;
      if (state.filter === "shared" && s.visibility !== "shared") return false;
      if (state.tagFilters.length) {
        const have = s.tags || [];
        if (!state.tagFilters.every((t) => have.includes(t))) return false;
      }
      if (q && !s.title.toLowerCase().includes(q)) return false;
      return true;
    });
    for (const s of rows) {
      const row = document.createElement("div");
      row.className = "list-item" + (s.id === state.selectedId ? " active" : "");
      const ownerBadge = s.is_owner
        ? ""
        : `<span class="owner-tag" title="Angelegt von ${escapeHtml(s.owner || "?")}">geteilt${s.owner ? " · " + escapeHtml(s.owner) : ""}</span>`;
      const tagsHtml = (s.tags || []).map((t) => `<span class="tag-chip">${escapeHtml(t)}</span>`).join("");
      row.innerHTML = `<span class="fav">${s.favorite ? "★" : ""}</span><span class="title">${escapeHtml(s.title)}</span>${ownerBadge}${tagsHtml}`;
      row.addEventListener("click", () => openDetail(s.id));
      list.appendChild(row);
    }
    if (rows.length === 0 && !state.listError) {
      list.innerHTML = '<p class="hint" style="padding:16px;">Keine Secrets gefunden.</p>';
    }
  }

  function escapeHtml(s) {
    return String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  $("vSearch").addEventListener("input", (e) => { state.search = e.target.value; renderList(); });
  $("fAll").addEventListener("click", () => setFilter("all"));
  $("fMine").addEventListener("click", () => setFilter("mine"));
  $("fShared").addEventListener("click", () => setFilter("shared"));
  $("fFav").addEventListener("click", () => setFilter("favorites"));
  function setFilter(f) {
    state.filter = f;
    for (const id of ["fAll", "fMine", "fShared", "fFav"]) {
      $(id).classList.toggle("active", $(id).dataset.filter === f);
    }
    renderList();
  }

  $("vLock").addEventListener("click", async () => {
    await App().Lock();
    showLocked("manual");
  });
  $("vLogout").addEventListener("click", async () => {
    await App().Logout();
    clearVaultView();
    await showOfflineOption(false);
    showScreen("screenConnect");
  });
  $("vNew").addEventListener("click", () => openForm(null));
  $("vSync").addEventListener("click", async () => {
    try {
      const info = await withOfflineKey(true, (key) => {
        toast("Offline-Kopie wird synchronisiert …");
        return App().SyncOfflineCache(key);
      });
      if (info) toast(info.message);
    } catch (err) {
      alert(errMsg(err));
    }
  });
  $("vSettings").addEventListener("click", openSettings);

  // --- Detail --------------------------------------------------------------

  function stopTotpTimer() {
    if (state.totpTimer) {
      clearInterval(state.totpTimer);
      state.totpTimer = null;
    }
  }

  async function openDetail(id) {
    state.selectedId = id;
    renderList();
    stopTotpTimer();
    const lock = state.lockCount;
    let det;
    try {
      det = await App().GetSecret(id);
      if (lock !== state.lockCount) return;
    } catch (err) {
      if (lock !== state.lockCount) return;
      $("vDetail").hidden = false;
      applyFrameColumns();
      $("vDetail").innerHTML = `<p class="error">${escapeHtml(errMsg(err))}</p>`;
      return;
    }
    renderDetail(det);
  }

  const icons = {
    copy:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>' +
      "</svg>",
    eye:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="3"/>' +
      "</svg>",
    eyeOff:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="m3 3 18 18"/><path d="M10.6 10.6A3 3 0 0 0 12 15a3 3 0 0 0 2.4-1.2"/><path d="M9.9 5.2A10.6 10.6 0 0 1 12 5c6.5 0 10 7 10 7a18 18 0 0 1-3.3 4.1"/><path d="M6.6 6.6A18 18 0 0 0 2 12s3.5 7 10 7c1.6 0 3-.4 4.2-1"/>' +
      "</svg>",
    edit:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/>' +
      "</svg>",
    share:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="m8.6 10.5 6.8-4"/><path d="m8.6 13.5 6.8 4"/>' +
      "</svg>",
    website:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6M15 3h6v6M10 14L21 3"/>' +
      "</svg>",
    open:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/><path d="m13 9 4 3-4 3"/><path d="M17 12h-6"/>' +
      "</svg>",
    close:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>' +
      "</svg>",
    rotate:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M1 4v6h6M23 20v-6h-6"/><path d="M20.49 9A9 9 0 0 0 5.64 5.64L1 10m22 4-4.64 4.36A9 9 0 0 1 3.51 15"/>' +
      "</svg>",
    settings:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.6 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 8a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 8.92 4.6H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 8c.36.49.84.82 1.43.92H21a2 2 0 1 1 0 4h-.17a1.65 1.65 0 0 0-1.43 1.08Z"/>' +
      "</svg>",
    lock:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>' +
      "</svg>",
    logout:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>' +
      "</svg>",
    trash:
      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="m19 6-1 14H6L5 6"/><path d="M10 11v5"/><path d="M14 11v5"/>' +
      "</svg>",
  };

  function iconOnly(btn, icon, label) {
    btn.innerHTML = icon;
    btn.title = label;
    btn.setAttribute("aria-label", label);
  }

  iconOnly($("vTagsClear"), icons.close, "Tag-Filter leeren");
  iconOnly($("vSync"), icons.rotate, "Offline-Sync");
  iconOnly($("vSettings"), icons.settings, "Einstellungen");
  iconOnly($("vLock"), icons.lock, "Sperren");
  iconOnly($("vLogout"), icons.logout, "Abmelden");

  // value may be a function for values that change, such as TOTP codes.
  function copyBtn(value) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn-icon copy-icon-btn";
    b.innerHTML = icons.copy;
    b.title = "Kopieren";
    b.setAttribute("aria-label", "Kopieren");
    b.addEventListener("click", async () => {
      try {
        const seconds = await App().CopySecret((typeof value === "function" ? value() : value) || "");
        toast(`Kopiert. Die Zwischenablage wird in ${seconds} s geleert.`);
        b.classList.add("copied");
        b.setAttribute("aria-label", "Kopiert");
        setTimeout(() => {
          b.classList.remove("copied");
          b.setAttribute("aria-label", "Kopieren");
        }, 1200);
      } catch (err) {
        toast(errMsg(err));
      }
    });
    return b;
  }

  function revealField(labelText, value, container) {
    const wrap = document.createElement("div");
    wrap.className = "field";
    const label = document.createElement("label");
    label.textContent = labelText;
    wrap.appendChild(label);
    const row = document.createElement("div");
    row.className = "field-value";
    const input = document.createElement("input");
    input.type = "password";
    input.readOnly = true;
    input.value = value || "";
    row.appendChild(input);
    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "btn-icon";
    toggle.innerHTML = icons.eye;
    toggle.title = "Anzeigen";
    toggle.setAttribute("aria-label", "Anzeigen");
    toggle.addEventListener("click", () => {
      input.type = input.type === "password" ? "text" : "password";
      const hidden = input.type === "password";
      toggle.innerHTML = hidden ? icons.eye : icons.eyeOff;
      toggle.title = hidden ? "Anzeigen" : "Verbergen";
      toggle.setAttribute("aria-label", toggle.title);
    });
    row.appendChild(toggle);
    row.appendChild(copyBtn(value));
    wrap.appendChild(row);
    container.appendChild(wrap);
  }

  function plainField(labelText, value, container) {
    const wrap = document.createElement("div");
    wrap.className = "field";
    const label = document.createElement("label");
    label.textContent = labelText;
    wrap.appendChild(label);
    const row = document.createElement("div");
    row.className = "field-value";
    const input = document.createElement("input");
    input.type = "text";
    input.readOnly = true;
    input.value = value || "";
    row.appendChild(input);
    row.appendChild(copyBtn(value));
    wrap.appendChild(row);
    container.appendChild(wrap);
  }

  function notesField(value, container) {
    const wrap = document.createElement("div");
    wrap.className = "field";
    const label = document.createElement("label");
    label.textContent = "Notizen";
    const row = document.createElement("div");
    row.className = "field-value";
    const text = document.createElement("div");
    text.className = "field-notes";
    text.textContent = value;
    row.append(text, copyBtn(value));
    wrap.append(label, row);
    container.appendChild(wrap);
  }

  /** "31.12.2026 (läuft in 6 Tagen ab)", "" without a valid date; as in the web app. */
  function expiryText(body, now) {
    const entry = Array.isArray(body.extra) ? body.extra.find((e) => e?.type === "expiry") : null;
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(entry?.value || "").trim());
    if (!m) return "";
    const end = Date.UTC(+m[1], +m[2] - 1, +m[3]);
    if (new Date(end).toISOString().slice(0, 10) !== m[0]) return "";
    const days = Math.round((end - Date.UTC(now.getFullYear(), now.getMonth(), now.getDate())) / 86400000);
    let when = `läuft in ${days} Tagen ab`;
    if (days < -1) when = `seit ${-days} Tagen abgelaufen`;
    else if (days === -1) when = "gestern abgelaufen";
    else if (days === 0) when = "läuft heute ab";
    else if (days === 1) when = "läuft morgen ab";
    return `${m[3]}.${m[2]}.${m[1]} (${when})`;
  }

  function hasSSHKey(body) {
    return Array.isArray(body.extra) && body.extra.some((e) => e?.type === "ssh_private_key" && String(e.value || "").trim());
  }

  // Offers the SSH keys of a secret to PuTTY, if the policy allows it.
  function renderSSHAgent(id, container) {
    const wrap = document.createElement("div");
    wrap.className = "field";
    wrap.hidden = true;
    const label = document.createElement("label");
    label.textContent = "SSH-Agent (PuTTY)";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn-secondary btn-sm";
    const hint = document.createElement("p");
    hint.className = "hint";
    wrap.append(label, btn, hint);
    container.appendChild(wrap);

    let released = false;
    const refresh = async () => {
      const s = await App().SSHAgentState();
      released = (s.released || []).includes(id);
      wrap.hidden = !s.available;
      btn.textContent = released ? "SSH-Freigabe beenden" : "Für SSH freigeben";
      hint.textContent = released
        ? `PuTTY kann den Schlüssel nutzen. TeamVault fragt bei jeder Anmeldung nach. Nach Sperre durch Inaktivität oder Minimieren bleibt er ${s.minutes} min nutzbar.`
        : "Der Schlüssel ist für andere Programme nicht verfügbar.";
    };
    state.refreshSSH = () => { refresh().catch(() => {}); };
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        await (released ? App().RevokeSSHKeys(id) : App().ReleaseSSHKeys(id));
        await refresh();
      } catch (err) {
        alert(errMsg(err));
      } finally {
        btn.disabled = false;
      }
    });
    state.refreshSSH();
  }

  function renderDetail(det) {
    const box = $("vDetail");
    box.hidden = false;
    applyFrameColumns();
    box.innerHTML = "";
    const h = document.createElement("h2");
    h.textContent = det.title;
    box.appendChild(h);

    const ownerLine = document.createElement("p");
    ownerLine.className = "hint";
    const bits = [det.is_owner ? "Eigenes Secret" : `Geteilt von ${escapeHtml(det.owner || "?")}`];
    if (det.shared_users && det.shared_users.length) bits.push("Nutzer: " + det.shared_users.map(escapeHtml).join(", "));
    if (det.shared_groups && det.shared_groups.length) bits.push("Gruppen: " + det.shared_groups.map(escapeHtml).join(", "));
    ownerLine.innerHTML = bits.join(" · ");
    box.appendChild(ownerLine);

    const body = det.body || {};
    if (body.username) plainField("Benutzername", body.username, box);
    if (body.password) revealField("Passwort", body.password, box);
    if (Array.isArray(body.urls)) {
      for (const u of body.urls) plainField("URL", u, box);
    }
    if (det.totp_code) {
      const wrap = document.createElement("div");
      wrap.className = "field";
      wrap.innerHTML = `<label>TOTP</label><div class="field-value"><span class="totp-code" id="totpCodeVal">${det.totp_code}</span></div>`;
      box.appendChild(wrap);
      wrap.querySelector(".field-value").appendChild(copyBtn(() => document.getElementById("totpCodeVal")?.dataset.code ?? det.totp_code));
      state.totpTimer = setInterval(async () => {
        try {
          const fresh = await App().GetSecret(det.id);
          const el = document.getElementById("totpCodeVal");
          if (el && fresh && fresh.totp_code) el.textContent = el.dataset.code = fresh.totp_code;
        } catch (_) {
          // An outdated code would only lead to failed logins.
          const el = document.getElementById("totpCodeVal");
          if (el) {
            el.textContent = "Code nicht verfügbar";
            el.dataset.code = "";
          }
        }
      }, 5000);
    }
    if (Array.isArray(body.tags) && body.tags.length) {
      const wrap = document.createElement("div");
      wrap.className = "field";
      wrap.innerHTML = "<label>Tags</label>";
      const tagsBox = document.createElement("div");
      for (const t of body.tags) {
        const chip = document.createElement("span");
        chip.className = "tag-chip";
        chip.textContent = t;
        tagsBox.appendChild(chip);
      }
      wrap.appendChild(tagsBox);
      box.appendChild(wrap);
    }
    if (body.notes) notesField(body.notes, box);
    const expiry = expiryText(body, new Date());
    if (expiry) plainField("Ablaufdatum", expiry, box);
    state.refreshSSH = null;
    if (hasSSHKey(body)) renderSSHAgent(det.id, box);

    const actions = document.createElement("div");
    actions.className = "detail-actions";
    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn-icon detail-action-btn";
    iconOnly(editBtn, icons.edit, "Bearbeiten");
    // Older servers do not name the capability; they refuse the change themselves.
    const readOnly = det.my_capability === "read";
    editBtn.disabled = readOnly;
    if (readOnly) editBtn.title = "Nur-Lesen-Freigabe";
    lockOffline(editBtn);
    editBtn.addEventListener("click", () => openForm(det));
    actions.appendChild(editBtn);
    const shareBtn = document.createElement("button");
    shareBtn.type = "button";
    shareBtn.className = "btn-icon detail-action-btn";
    iconOnly(shareBtn, icons.share, "Freigabe verwalten");
    lockOffline(shareBtn);
    shareBtn.addEventListener("click", () => openShareScreen(det.id, det.title));
    actions.appendChild(shareBtn);
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn-icon detail-action-btn detail-action-danger";
    iconOnly(delBtn, icons.trash, "Löschen");
    delBtn.disabled = !!det.my_capability && det.my_capability !== "admin";
    lockOffline(delBtn);
    delBtn.addEventListener("click", async () => {
      if (!confirm("Secret in den Papierkorb verschieben? Wiederherstellen ist in der Weboberfläche möglich.")) return;
      try {
        await App().DeleteSecret(det.id);
        stopTotpTimer();
        box.hidden = true;
        applyFrameColumns();
        await reloadList().catch(() => {});
      } catch (err) {
        alert(errMsg(err));
      }
    });
    actions.appendChild(delBtn);
    box.appendChild(actions);
  }

  // --- Create / Edit form --------------------------------------------------

  async function showStrength() {
    const pw = $("fPassword").value;
    const text = pw ? await App().PasswordStrength(pw) : "";
    if (pw === $("fPassword").value) $("fStrength").textContent = text ? "Stärke: " + text : "";
  }
  $("fPassword").addEventListener("input", () => { showStrength().catch(() => {}); });

  function openForm(det) {
    state.editingId = det ? det.id : null;
    state.editingRevision = (det && det.revision) || "";
    $("formTitle").textContent = det ? "Secret bearbeiten" : "Neues Secret";
    const body = (det && det.body) || {};
    $("fTitle").value = det ? det.title : "";
    $("fUsername").value = body.username || "";
    $("fPassword").value = body.password || "";
    showStrength().catch(() => {});
    $("fUrls").value = Array.isArray(body.urls) ? body.urls.join("\n") : "";
    $("fTotp").value = body.totp_seed || "";
    $("fTags").value = Array.isArray(body.tags) ? body.tags.join(",") : "";
    $("fNotes").value = body.notes || "";
    $("fFavorite").checked = !!(det && det.favorite);
    setError("fError", "");
    showScreen("screenForm");
  }

  $("fCancel").addEventListener("click", () => showScreen("screenVault"));

  $("fSave").addEventListener("click", async () => {
    setError("fError", "");
    const title = $("fTitle").value.trim();
    if (!title) {
      setError("fError", "Titel ist erforderlich.");
      return;
    }
    const input = {
      title,
      username: $("fUsername").value,
      password: $("fPassword").value,
      urls: $("fUrls").value.split("\n").map((s) => s.trim()).filter(Boolean),
      notes: $("fNotes").value,
      totp_seed: $("fTotp").value.trim(),
      tags: $("fTags").value.split(",").map((s) => s.trim()).filter(Boolean),
      favorite: $("fFavorite").checked,
      revision: state.editingId ? state.editingRevision : "",
    };
    try {
      if (state.editingId) {
        await App().UpdateSecret(state.editingId, input);
      } else {
        await App().CreateSecret(input);
      }
      showScreen("screenVault");
      if (state.editingId) openDetail(state.editingId);
      await reloadList().catch(() => {});
    } catch (err) {
      setError("fError", errMsg(err));
    }
  });

  // --- Settings --------------------------------------------------------------

  async function showOfflineState() {
    const info = await offlineInfo();
    $("sOffline").textContent = info.message;
    $("sForgetKey").hidden = !info.key_saved;
  }

  async function openSettings() {
    setError("sError", "");
    const s = (await App().GetSettings()) || {};
    const platform = await App().Platform();
    const canProtectFromCapture = platform === "windows";
    $("sServer").textContent = s.server_url || "";
    $("sTenant").textContent = s.tenant_slug || "";
    $("sPolicy").textContent = policyText();
    await showOfflineState();
    $("sCloseTray").checked = !!s.close_to_tray;
    $("sScreenPrivacy").checked = !!s.prevent_screen_capture;
    $("sScreenPrivacy").disabled = !canProtectFromCapture;
    $("sScreenPrivacyHint").textContent = canProtectFromCapture
      ? "Nur unter Windows wirksam; das Tray-Icon bleibt sichtbar."
      : "Auf dieser Plattform nicht verfügbar; nur das Windows-App-Fenster kann ausgeschlossen werden.";
    applyTheme(state.themePref || s.theme || "system");
    applyAccent(state.accentPref || s.accent || "blue");
    try {
      $("sAutostart").checked = !!(await App().IsAutostartEnabled());
    } catch (_) {
      $("sAutostart").checked = false;
    }
    showScreen("screenSettings");
  }

  document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
    btn.addEventListener("click", () => applyTheme(btn.dataset.themeChoice));
  });
  document.querySelectorAll("[data-accent-choice]").forEach((btn) => {
    btn.addEventListener("click", () => applyAccent(btn.dataset.accentChoice));
  });

  $("sBack").addEventListener("click", () => showScreen("screenVault"));
  $("sSave").addEventListener("click", async () => {
    setError("sError", "");
    try {
      await App().SetAutostart($("sAutostart").checked);
      await saveSettingsPartial({
        close_to_tray: $("sCloseTray").checked,
        prevent_screen_capture: $("sScreenPrivacy").checked,
        theme: state.themePref,
        accent: state.accentPref,
      });
      if (!state.offline) await App().SaveAppearancePreferences(state.themePref, state.accentPref);
      showScreen("screenVault");
    } catch (err) {
      setError("sError", errMsg(err));
    }
  });
  $("sForgetOffline").addEventListener("click", async () => {
    try {
      await App().ForgetOfflineCache(state.tenant, state.username);
      state.offlineSoftwareKeyB64 = "";
      await showOfflineState();
      toast("Offline-Kopie gelöscht.");
    } catch (err) {
      alert(errMsg(err));
    }
  });
  $("sForgetKey").addEventListener("click", async () => {
    try {
      await App().ForgetOfflineKey(state.tenant, state.username);
      await showOfflineState();
      toast("Gemerkter Software-Key gelöscht.");
    } catch (err) {
      alert(errMsg(err));
    }
  });

  // --- Sharing management ----------------------------------------------------

  const capabilityLabels = { read: "Nur lesen", write: "Bearbeiten", share: "Freigeben", admin: "Admin" };
  function capLabel(c) { return capabilityLabels[c] || c || ""; }

  let shareAccess = null;
  let shareGroups = [];

  async function openShareScreen(id, title) {
    state.shareSecretId = id;
    $("shTitle").textContent = title || "";
    $("shMeta").textContent = "Lade Freigaben…";
    $("shCurrent").innerHTML = "";
    $("shGaps").innerHTML = "";
    $("shGapsWrap").hidden = true;
    setError("shError", "");
    showScreen("screenShare");
    try {
      const [access, groups, gaps] = await Promise.all([
        App().GetSecretAccess(id),
        App().ListMyGroups(),
        App().ListGroupShareGaps().catch(() => []),
      ]);
      shareAccess = access;
      shareGroups = groups || [];
      renderShareMeta();
      renderShareCurrent();
      renderShareTargetOptions();
      renderShareGaps((gaps || []).filter((g) => g.secret_id === id));
    } catch (err) {
      $("shMeta").textContent = "";
      setError("shError", errMsg(err));
    }
  }

  function renderShareMeta() {
    if (!shareAccess) return;
    $("shMeta").textContent =
      `Sichtbarkeit: ${shareAccess.visibility === "shared" ? "Geteilt" : "Privat"} · Meine Rechte: ${capLabel(shareAccess.my_capability)}`;
  }

  function shareRow(labelText, capability, onRemove) {
    const row = document.createElement("div");
    row.className = "share-row";
    const label = document.createElement("span");
    label.className = "share-row-name";
    label.textContent = labelText;
    row.appendChild(label);
    const cap = document.createElement("span");
    cap.className = "share-row-cap";
    cap.textContent = capLabel(capability);
    row.appendChild(cap);
    if (onRemove) {
      const btn = document.createElement("button");
      btn.className = "btn-ghost btn-sm";
      btn.textContent = "Entfernen";
      btn.addEventListener("click", onRemove);
      row.appendChild(btn);
    }
    return row;
  }

  function renderShareCurrent() {
    const box = $("shCurrent");
    box.innerHTML = "";
    if (!shareAccess) return;
    box.appendChild(shareRow((shareAccess.owner && shareAccess.owner.username) || "Eigentümer", "admin", null));
    for (const u of shareAccess.shared_users || []) {
      box.appendChild(shareRow(u.username || u.id, u.capability, () => removeShare({ userIds: [u.id] })));
    }
    for (const g of shareAccess.shared_groups || []) {
      box.appendChild(shareRow("👥 " + (g.name || g.id), g.capability, () => removeShare({ groupIds: [g.id] })));
    }
    if (!(shareAccess.shared_users || []).length && !(shareAccess.shared_groups || []).length) {
      box.innerHTML += '<p class="hint">Noch nicht geteilt.</p>';
    }
  }

  function renderShareTargetOptions() {
    const type = $("shTargetType").value;
    const sel = $("shTarget");
    sel.innerHTML = "";
    const opts = type === "group" ? shareAvailableGroups() : (shareAccess && shareAccess.available_users) || [];
    for (const o of opts) {
      const opt = document.createElement("option");
      opt.value = o.id;
      opt.textContent = o.username || o.name || o.id;
      sel.appendChild(opt);
    }
    if (opts.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = type === "group" ? "Keine weiteren Gruppen" : "Keine weiteren Nutzer";
      sel.appendChild(opt);
    }
  }

  function shareAvailableGroups() {
    const shared = new Set((shareAccess && shareAccess.shared_groups || []).map((g) => g.id));
    return shareGroups.filter((g) => !shared.has(g.id));
  }

  $("shTargetType").addEventListener("change", renderShareTargetOptions);

  // Repeats a call after the user has compared the fingerprints of unconfirmed keys.
  async function withKeyCheck(call) {
    for (;;) {
      try {
        return await call();
      } catch (err) {
        const text = errMsg(err);
        if (!text.startsWith("Schlüssel bestätigen")) throw err;
        if (!confirm(`${text}\n\nOhne Vergleich könnte ein untergeschobener Schlüssel unbemerkt bleiben.\n\nOK: Ich habe verglichen, alles stimmt.\nAbbrechen: nichts ändern.`)) {
          throw new Error("Abgebrochen. Es wurde nichts geändert.");
        }
        await App().AcceptKeys();
      }
    }
  }

  $("shAdd").addEventListener("click", async () => {
    setError("shError", "");
    const type = $("shTargetType").value;
    const targetId = $("shTarget").value;
    const capability = $("shCapability").value;
    if (!targetId) {
      setError("shError", "Kein Ziel verfügbar.");
      return;
    }
    try {
      if (type === "group") {
        await withKeyCheck(() => App().ShareSecretWithGroup(state.shareSecretId, targetId, capability));
      } else {
        await withKeyCheck(() => App().ShareSecretWithUser(state.shareSecretId, targetId, capability));
      }
      await refreshShareScreen();
    } catch (err) {
      setError("shError", errMsg(err));
    }
  });

  async function removeShare({ userIds = [], groupIds = [] }) {
    setError("shError", "");
    if (!confirm("Freigabe wirklich entfernen?")) return;
    try {
      await withKeyCheck(() => App().UnshareSecret(state.shareSecretId, userIds, groupIds));
      await refreshShareScreen();
    } catch (err) {
      setError("shError", errMsg(err));
    }
  }

  function renderShareGaps(gaps) {
    const box = $("shGaps");
    box.innerHTML = "";
    $("shGapsWrap").hidden = gaps.length === 0;
    for (const gap of gaps) {
      const row = document.createElement("div");
      row.className = "share-row";
      const label = document.createElement("span");
      label.className = "share-row-name";
      label.textContent = `${gap.username || gap.user_id} (Gruppe ${gap.group_id})`;
      row.appendChild(label);
      const btn = document.createElement("button");
      btn.className = "btn-secondary btn-sm";
      btn.textContent = "Nachschlüsseln";
      btn.addEventListener("click", async () => {
        setError("shError", "");
        try {
          await withKeyCheck(() => App().FixGroupShareGap(gap));
          await refreshShareScreen();
        } catch (err) {
          setError("shError", errMsg(err));
        }
      });
      row.appendChild(btn);
      box.appendChild(row);
    }
  }

  async function refreshShareScreen() {
    await openShareScreen(state.shareSecretId, $("shTitle").textContent);
    await reloadList().catch(() => {});
  }

  $("shBack").addEventListener("click", async () => {
    showScreen("screenVault");
    if (state.shareSecretId) await openDetail(state.shareSecretId);
  });

  // Disable webview zoom (Ctrl+scroll / pinch / Ctrl+±) so the fixed app
  // layout can never be scaled out of the window — in both WebView2
  // (Windows) and WebKitGTK (Linux).
  document.addEventListener("wheel", (e) => {
    if (e.ctrlKey || e.metaKey) e.preventDefault();
  }, { passive: false });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && ["+", "-", "=", "0"].includes(e.key)) e.preventDefault();
  });
  document.addEventListener("gesturestart", (e) => e.preventDefault());

  window.addEventListener("DOMContentLoaded", () => {
    initSplitters();
    bindPolicyGuards();
    applyPolicy(null);
    bindSecretAutoRefresh();
    init();
  });
})();
