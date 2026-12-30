// State of the vault in this tab: unlock, lock, policies, offline key.
// Classic script: all files in js/ and app.js share one global scope.

const vault = {
  sk: null,
  offlineKey: null,
  offlineHardwareRoot: null,
  offlineHardwareKeyset: null,
  me: null,
  params: null,
  policy: null,
  offlineMode: false,
  offlineSnapshot: null,
  offlineCacheEnvelope: null,
  offlinePicker: false,
  // Counts locks, so that data decrypted for an earlier session is dropped.
  lockCount: 0,
  clearView: null, // set by the app page: removes decrypted data
  lastActivity: 0,
  idleTimer: null,
  idleBound: false,
  secretsCache: [],
  pageLimit: 50,
  searchQuery: "",
  tagFilters: [],
  ownershipFilter: "mine", // mine | shared (legacy; use listScope)
  listScope: "mine", // mine | shared | favorites
  sortMode: (function () {
    try {
      const v = localStorage.getItem("tv-secrets-sort");
      if (v === "title-asc" || v === "title-desc" || v === "recent") return v;
    } catch (_) {}
    return "title-asc";
  })(),
  userFavoriteIds: new Set(),
  viewMode: (function () {
    try {
      const v = localStorage.getItem("tv-secrets-view");
      if (v === "table" || v === "tiles" || v === "list") return v;
    } catch (_) {}
    return "table";
  })(),
  usersViewMode: (function () {
    try {
      const v = localStorage.getItem("tv-users-view");
      if (v === "table" || v === "tiles" || v === "list") return v;
    } catch (_) {}
    return "table";
  })(),
  secretsSidebarOpen: (function () {
    try {
      const v = localStorage.getItem("tv-secrets-sidebar-open");
      if (v === "0") return false;
      if (v === "1") return true;
    } catch (_) {}
    return true;
  })(),
  adminUsers: [],
  adminOverview: null,
  groups: [],
  shareUsers: [],
  totpTimer: null,
  selectedIds: new Set(),
  offlineSyncRunning: false,
  secretsRefreshPromise: null,
  secretsLastAutoRefreshAt: 0,
  secretAutoRefreshBound: false,
};

const OFFLINE_HARDWARE_VERSION = 3;

function offlineStoreReady() {
  return typeof window.TVOfflineStore?.sameSnapshot === "function";
}

function requireOfflineStore() {
  if (!offlineStoreReady()) {
    throw new Error("Offline-Komponenten sind veraltet. TeamVault einmal online neu laden.");
  }
}

function offlineHardwareReady() {
  const hardware = window.TVOfflineHardware;
  return hardware?.VERSION === OFFLINE_HARDWARE_VERSION &&
    typeof hardware.rotateKeyset === "function";
}

function requireOfflineHardware() {
  if (!offlineHardwareReady()) {
    throw new Error("FIDO2-Offline-Modul fehlt oder ist veraltet. TeamVault einmal online neu laden.");
  }
  return window.TVOfflineHardware;
}

function userFavoritesStorageKey() {
  const me = vault.me;
  if (!me?.user_id || !me?.tenant_id) return null;
  return `tv-fav:${me.tenant_id}:${me.user_id}`;
}

function loadUserFavoritesFromStorage() {
  const key = userFavoritesStorageKey();
  if (!key) {
    vault.userFavoriteIds = new Set();
    return;
  }
  try {
    const raw = localStorage.getItem(key);
    vault.userFavoriteIds = new Set(raw ? JSON.parse(raw) : []);
  } catch (_) {
    vault.userFavoriteIds = new Set();
  }
}

function persistUserFavorites() {
  const key = userFavoritesStorageKey();
  if (!key) return;
  try {
    localStorage.setItem(key, JSON.stringify([...vault.userFavoriteIds]));
  } catch (_) {}
}

function isUserFavorite(secretId) {
  return vault.userFavoriteIds.has(secretId);
}

function favoriteStateForItem(it) {
  if (!it) return false;
  if (typeof it.favorite === "boolean") return !!it.favorite;
  if (typeof it._favorite === "boolean") return !!it._favorite;
  return isUserFavorite(it.id);
}

function removeUserFavorite(secretId) {
  if (!secretId || !vault.userFavoriteIds.has(secretId)) return;
  vault.userFavoriteIds.delete(secretId);
  const it = vault.secretsCache.find((s) => s.id === secretId);
  if (it) {
    it.favorite = false;
    it._favorite = false;
  }
  persistUserFavorites();
}

function isAdmin() {
  const roles = vault.me?.roles || [];
  return roles.includes("tenant_admin") || roles.includes("platform_admin");
}

function isPlatformAdmin() {
  return (vault.me?.roles || []).includes("platform_admin");
}

function isTenantAdminOnly() {
  return isAdmin() && !isPlatformAdmin();
}

const PLATFORM_ADMIN_NAV = new Set([
  "admin:trust", "admin:access", "admin:smtp", "admin:crypto",
  "admin:apikeys", "admin:clients", "admin:platform", "admin:system",
]);

const PLATFORM_ADMIN_SECTIONS = new Set([
  "trust", "access", "smtp", "crypto", "apikeys", "clients", "platform", "system",
]);

function canAccessAdminNav(nav) {
  if (isAuditorOnly()) return nav === "admin:audit";
  if (!isAdmin()) return false;
  if (PLATFORM_ADMIN_NAV.has(nav)) return isPlatformAdmin();
  return true;
}

function defaultAdminNav() {
  if (isAuditorOnly()) return "admin:audit";
  return "admin:users";
}

function isAuditor() {
  return (vault.me?.roles || []).includes("auditor");
}

function canSeeAdminNav() {
  return isAdmin() || isAuditor();
}

function isAuditorOnly() {
  return isAuditor() && !isAdmin();
}

function clearVaultKey() {
  if (vault.sk) vault.sk.fill(0);
  vault.sk = null;
  vault.lastActivity = 0;
  if (vault.offlineKey) vault.offlineKey.fill(0);
  vault.offlineKey = null;
  clearOfflineHardwareRoot();
  if (vault.offlineMode) vault.offlineSnapshot = null;
  for (const id of ["offlineKeySetupFile", "offlineKeyFile", "offlineKeyText", "lockOfflineKeyFile", "lockOfflineKeyText"]) {
    const input = document.getElementById(id);
    if (input) input.value = "";
  }
  const keyStatus = document.getElementById("offlineKeyStatus");
  if (keyStatus) keyStatus.textContent = "Kein Software-Key im Arbeitsspeicher.";
  if (vault.totpTimer) {
    clearInterval(vault.totpTimer);
    vault.totpTimer = null;
  }
}

function clearOfflineHardwareRoot() {
  if (vault.offlineHardwareRoot) vault.offlineHardwareRoot.fill(0);
  vault.offlineHardwareRoot = null;
  vault.offlineHardwareKeyset = null;
}

function setOfflineSoftwareKey(key) {
  if (!(key instanceof Uint8Array) || key.length !== 32) {
    throw new Error("Software-Key muss genau 256 Bit enthalten");
  }
  if (vault.offlineKey === key) return;
  if (vault.offlineKey) vault.offlineKey.fill(0);
  clearOfflineHardwareRoot();
  vault.offlineKey = key;
  const status = document.getElementById("offlineKeyStatus");
  if (status) status.textContent = "Software-Key nur im Arbeitsspeicher geladen; er wird beim Sperren gelöscht.";
}

async function readOfflineSoftwareKey(fileInput, textInput) {
  if (fileInput?.files?.[0]) {
    const text = await fileInput.files[0].text();
    return TVOfflineStore.parseSoftwareKeyFile(text);
  }
  if (textInput?.value.trim()) return TVOfflineStore.parseSoftwareKey(textInput.value);
  if (vault.offlineKey) return vault.offlineKey;
  throw new Error("Software-Key-Datei laden oder 256-Bit-Key manuell eingeben");
}

function downloadOfflineSoftwareKey(key) {
  const blob = new Blob([TVOfflineStore.softwareKeyFile(key)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "teamvault-offline-key.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** For work that spans a lock: throws when the vault was locked since `locks`. */
function assertStillOpen(locks) {
  if (vault.lockCount !== locks) throw new Error("Der Vault wurde gesperrt.");
}

/** Locks an open vault, removes decrypted data and covers the page. */
function lockVaultNow() {
  if (!vault.sk) return;
  clearVaultKey();
  clearTimeout(vault.idleTimer);
  vault.lockCount++;
  const overlay = document.getElementById("lockOverlay");
  if (overlay) overlay.hidden = false; // first, so that nothing stays visible
  vault.clearView?.();
  if (!overlay) return;
  const help = document.getElementById("lockRecoverHelp");
  if (help) help.hidden = true;
  const status = document.getElementById("securityStatus");
  if (status) status.textContent = "Vault gesperrt";
  const mpw = overlay.querySelector("#lockMpw");
  if (mpw) mpw.value = "";
  const err = overlay.querySelector("#lockErr");
  if (err) { err.hidden = true; err.textContent = ""; }
  if (overlay._focusTrap) document.removeEventListener("keydown", overlay._focusTrap);
  if (overlay._escLock) document.removeEventListener("keydown", overlay._escLock);
  overlay._focusTrap = (ev) => {
    if (ev.key !== "Tab" || overlay.hidden) return;
    const focusable = [...overlay.querySelectorAll("input, button")].filter((el) => !el.disabled && el.getClientRects().length);
    if (!focusable.length) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (ev.shiftKey && document.activeElement === first) {
      ev.preventDefault();
      last.focus();
    } else if (!ev.shiftKey && document.activeElement === last) {
      ev.preventDefault();
      first.focus();
    }
  };
  overlay._escLock = (ev) => {
    if (ev.key === "Escape" && !overlay.hidden) {
      ev.preventDefault();
      mpw?.focus();
    }
  };
  document.addEventListener("keydown", overlay._focusTrap);
  document.addEventListener("keydown", overlay._escLock);
  mpw?.focus();
  announceA11y("Vault gesperrt. Master-Passwort eingeben.");
}

// Compares clock times: page timers stand still during standby and are
// delayed in background tabs.
function lockIfIdle() {
  if (!vault.sk || !vault.lastActivity) return false;
  if (Date.now() - vault.lastActivity < companyPolicy().idleSeconds * 1000) return false;
  lockVaultNow();
  return true;
}

function touchIdle() {
  if (!vault.sk || lockIfIdle()) return;
  vault.lastActivity = Date.now();
  clearTimeout(vault.idleTimer);
  vault.idleTimer = setTimeout(lockIfIdle, companyPolicy().idleSeconds * 1000 + 50);
}

function bindIdleListeners() {
  if (vault.idleBound) return;
  vault.idleBound = true;
  ["click", "keydown", "mousemove", "touchstart"].forEach((ev) => {
    document.addEventListener(ev, touchIdle, { passive: true });
  });
  let lastTick = Date.now();
  setInterval(() => {
    const gap = Date.now() - lastTick;
    lastTick = Date.now();
    // Background tabs may run only once a minute; a longer gap means standby.
    if (gap > 120000 && companyPolicy().lockOnScreenLock) lockVaultNow();
    else lockIfIdle();
  }, 10000);
}

async function unlockVault(masterPassword, opts = {}) {
  const snapshot = opts.snapshot || (vault.offlineMode || vault.offlinePicker ? vault.offlineSnapshot : null);
  if (snapshot) {
    const sk = await TVCrypto.unlockPrivateKey(
      masterPassword,
      TVCrypto.b64dec(snapshot.keys.salt_b64),
      TVCrypto.b64dec(snapshot.keys.encrypted_private_key_nonce_b64),
      TVCrypto.b64dec(snapshot.keys.encrypted_private_key_b64),
      snapshot.crypto_params
    );
    vault.sk = sk;
    vault.params = snapshot.crypto_params;
    return;
  }
  const keys = await api("/api/vault/keys");
  const fallback = await unlockParamCandidates(keys);
  const opened = await unlockPrivateKeyWithCandidates(
    masterPassword,
    TVCrypto.b64dec(keys.salt_b64),
    TVCrypto.b64dec(keys.encrypted_private_key_nonce_b64),
    TVCrypto.b64dec(keys.encrypted_private_key_b64),
    fallback
  );
  const sk = opened.sk;
  const params = opened.params;
  if (!sk || !params) {
    throw new Error("Falsches Master-Passwort.");
  }
  vault.sk = sk;
  vault.params = params;
  if (keys.kdf_params_stored === false) {
    api("/api/vault/kdf-params", { method: "POST", body: JSON.stringify({ argon2: params }) }).catch(() => {});
  }
}

async function unlockParamCandidates(keys) {
  const fallback = [];
  if (keys?.argon2) fallback.push(keys.argon2);
  if (vault.params) fallback.push(vault.params);
  if (window.TVOfflineStore?.getSnapshot && vault.me?.tenant_id && vault.me?.user_id) {
    try {
      const ownSnap = await TVOfflineStore.getSnapshot(vault.me.tenant_id, vault.me.user_id);
      if (ownSnap?.crypto_params) fallback.push(ownSnap.crypto_params);
    } catch (_) {}
  }
  if (!fallback.length) fallback.push(await api("/api/vault/crypto-params"));
  return fallback;
}

async function unlockPrivateKeyWithCandidates(secret, salt, nonce, ciphertext, candidates) {
  let lastErr = null;
  const seen = new Set();
  for (const p of (candidates || [])) {
    const key = JSON.stringify(p || {});
    if (seen.has(key)) continue;
    seen.add(key);
    try {
      return {
        sk: await TVCrypto.unlockPrivateKey(secret, salt, nonce, ciphertext, p),
        params: p,
      };
    } catch (e) {
      lastErr = e;
    }
  }
  throw (lastErr || new Error("Falsches Master-Passwort."));
}

async function recoverVaultWithKit(recoveryKitB64, newMasterPassword) {
  if (vault.offlineMode || vault.offlinePicker) throw new Error("Offline-Wiederherstellung nicht verfügbar");
  if (!vault.me?.kit_pending && (vault.me?.recovery_mode || "user_kit") !== "user_kit") {
    throw new Error("Das Recovery-Kit ist in Ihrer Organisation nicht aktiviert");
  }
  const keys = await api("/api/vault/keys");
  const paramsCandidates = await unlockParamCandidates(keys);
  if (!keys.encrypted_private_key_recovery_b64 || !keys.recovery_nonce_b64 || !keys.recovery_salt_b64) {
    throw new Error("Kein Recovery-Kit-Material vorhanden");
  }
  const wrongKit = "Das Recovery-Kit ist falsch oder unvollständig. Bitte den ganzen Text genau so eingeben, wie er gespeichert wurde.";
  let kit;
  try {
    kit = TVCrypto.b64dec((recoveryKitB64 || "").replace(/\s+/g, ""));
  } catch (_) {
    throw new Error(wrongKit); // not even base64
  }
  let sk = null;
  let params = null;
  let keepRecoveredUnlocked = false;
  try {
    const opened = await unlockPrivateKeyWithCandidates(
      kit,
      TVCrypto.b64dec(keys.recovery_salt_b64),
      TVCrypto.b64dec(keys.recovery_nonce_b64),
      TVCrypto.b64dec(keys.encrypted_private_key_recovery_b64),
      paramsCandidates
    ).catch((e) => {
      throw e.message === "Falsches Master-Passwort." ? new Error(wrongKit) : e;
    });
    sk = opened.sk;
    params = await api("/api/vault/crypto-params"); // the new seal does not keep weaker old values
    const sealed = await TVCrypto.sealPrivateKey(sk, newMasterPassword, params);
    const rec = await TVCrypto.sealWithRecoveryKit(sk, kit, params);
    await postConfirmed("/api/vault/change-master", {
      encrypted_private_key_b64: TVCrypto.b64enc(sealed.sealedPrivateKey),
      encrypted_private_key_nonce_b64: TVCrypto.b64enc(sealed.nonce),
      salt_b64: TVCrypto.b64enc(sealed.salt),
      encrypted_private_key_recovery_b64: TVCrypto.b64enc(rec.sealed),
      recovery_nonce_b64: TVCrypto.b64enc(rec.nonce),
      recovery_salt_b64: TVCrypto.b64enc(rec.salt),
      argon2: params,
    });
    vault.sk = sk;
    vault.params = params;
    try {
      await unlockVault(newMasterPassword);
      if (sk && vault.sk !== sk) {
        sk.fill(0);
      } else {
        keepRecoveredUnlocked = true;
      }
    } catch (_) {
      // Server-side change succeeded; keep recovered key in-memory to avoid lockout.
      keepRecoveredUnlocked = true;
    }
  } finally {
    kit.fill(0);
    if (sk && !keepRecoveredUnlocked) sk.fill(0);
  }
}

function isOfflineKeyRequirement(requirement) {
  return ["ANY", "SOFTWARE", "HARDWARE", "COMBINED"].includes(requirement);
}

function offlinePolicyError() {
  if (!vault.policy || typeof vault.policy.offline_cache_allowed !== "boolean") {
    return "Offline-Richtlinie vom Server nicht verfügbar.";
  }
  if (!vault.policy.offline_cache_allowed) return "Offline-Cache vom Administrator deaktiviert.";
  if (!isOfflineKeyRequirement(vault.policy.offline_key_requirement)) {
    return "Offline-Schlüsselrichtlinie fehlt oder wird nicht unterstützt. Server und Client aktualisieren.";
  }
  return "";
}

function offlinePolicyAllowed() {
  return !offlinePolicyError();
}

function offlineProfileAllowed(profile) {
  if (!offlinePolicyAllowed()) return false;
  const allowed = {
    ANY: ["STANDARD", "HARDWARE", "COMBINED"],
    SOFTWARE: ["STANDARD", "COMBINED"],
    HARDWARE: ["HARDWARE", "COMBINED"],
    COMBINED: ["COMBINED"],
  };
  return allowed[vault.policy.offline_key_requirement].includes(profile);
}

function offlineRequirementLabel(requirement) {
  return {
    ANY: "Benutzerwahl",
    SOFTWARE: "Software-Key verpflichtend",
    HARDWARE: "FIDO2-Key verpflichtend",
    COMBINED: "Software-Key und FIDO2-Key verpflichtend",
  }[requirement] || "unbekannt";
}

// Chromium offers the installation once per page load, often before login.
let installPrompt = null;
globalThis.window?.addEventListener?.("beforeinstallprompt", (ev) => {
  ev.preventDefault();
  installPrompt = ev;
  paintInstall();
});
globalThis.window?.addEventListener?.("appinstalled", () => {
  installPrompt = null;
  paintInstall("TeamVault wurde installiert.");
});

function installHint() {
  if (matchMedia("(display-mode: standalone)").matches || navigator.standalone) {
    return "TeamVault läuft bereits als installierte App.";
  }
  if (!window.isSecureContext) {
    return "Installation nur über HTTPS mit einem Zertifikat möglich, dem dieses Gerät vertraut.";
  }
  if (installPrompt) return "TeamVault erhält ein eigenes Symbol und Fenster und startet auch ohne Netz.";
  // iPads identify themselves as Macs, but have a touch screen.
  if (/iPhone|iPad|iPod/.test(navigator.userAgent) || (/Mac/.test(navigator.userAgent) && navigator.maxTouchPoints > 1)) {
    return "In Safari „Teilen“ → „Zum Home-Bildschirm“ wählen. Die installierte App hat einen eigenen Speicher: Dort neu anmelden und die Offline-Kopie dort synchronisieren.";
  }
  return "Im Browsermenü „App installieren“ bzw. „Zum Startbildschirm hinzufügen“ wählen. Fehlt der Eintrag, ist TeamVault schon installiert oder der Browser unterstützt es nicht (Chrome, Edge oder Safari verwenden).";
}

function paintInstall(message) {
  const status = document.getElementById("installStatus");
  if (!status) return;
  status.textContent = message || installHint();
  document.getElementById("installApp").hidden = !installPrompt;
}

/** Asks the browser not to evict the offline copy when storage runs low. */
async function persistentStorageStatus(request) {
  if (!navigator.storage?.persisted) return "";
  try {
    if ((await navigator.storage.persisted()) || (request && (await navigator.storage.persist()))) {
      return "Speicher: dauerhaft. Der Browser löscht die Offline-Kopie bei Platzmangel nicht von sich aus.";
    }
  } catch (_) {}
  return "Speicher: nicht dauerhaft zugesagt. Bei Platzmangel kann der Browser die Offline-Kopie vorzeitig löschen; als installierte App ist das weniger wahrscheinlich.";
}

const CLIENT_POLICY_KEY = "tv-client-policy";

/** Company policy in force: from the server, else the last known one, else the defaults. */
function companyPolicy() {
  let p = vault.policy;
  if (!p) {
    try {
      p = JSON.parse(localStorage.getItem(CLIENT_POLICY_KEY));
    } catch (_) {}
  }
  p = p || {};
  const num = (v, min, max, def) => (Number.isInteger(v) && v >= min && v <= max ? v : def);
  return {
    idleSeconds: num(p.unlock_idle_seconds, 60, 86400, 300),
    clipboardSeconds: num(p.clipboard_clear_seconds, 5, 300, 12),
    retentionDays: num(p.offline_retention_days, 1, 365, 30),
    lockOnScreenLock: p.lock_on_screen_lock !== false,
    blockPrinting: p.block_printing !== false,
  };
}

/** Takes over a policy from the server; null applies the last known one. */
function applyClientPolicy(policy) {
  if (policy) {
    vault.policy = policy;
    globalThis.document?.querySelectorAll?.("[data-plain-export]").forEach((group) => {
      group.hidden = !!policy.block_plain_exports;
      if (group.hidden) group.open = false;
    });
    globalThis.document?.querySelectorAll?.("[data-export-blocked]").forEach((note) => {
      note.hidden = !policy.block_plain_exports;
    });
    try {
      const { unlock_idle_seconds, clipboard_clear_seconds, offline_retention_days, lock_on_screen_lock, block_printing } = policy;
      localStorage.setItem(CLIENT_POLICY_KEY, JSON.stringify({
        unlock_idle_seconds, clipboard_clear_seconds, offline_retention_days, lock_on_screen_lock, block_printing,
      }));
    } catch (_) {}
  }
  const p = companyPolicy();
  globalThis.document?.documentElement?.toggleAttribute("data-print-allowed", !p.blockPrinting);
  window.TVOfflineStore?.setRetentionDays?.(p.retentionDays);
}

function cliIntegrationEnabled() {
  return vault.policy?.cli_integration_enabled === true;
}

function desktopIntegrationEnabled() {
  return vault.policy?.desktop_integration_enabled === true;
}

function anyClientIntegrationEnabled() {
  return cliIntegrationEnabled() || desktopIntegrationEnabled();
}

function formatOfflineSessionInfo(snapshot) {
  if (!snapshot) return "Offline";
  const tenant = snapshot.tenant_name || snapshot.tenant_slug || snapshot.tenant_id || "";
  const syncedAt = snapshot.created_at || snapshot.synced_at;
  const synced = syncedAt ? new Date(syncedAt).toLocaleString("de-DE") : "—";
  let line = `Offline · ${snapshot.username}`;
  if (tenant) line += ` · ${tenant}`;
  line += ` · Sync ${synced}`;
  return line;
}
