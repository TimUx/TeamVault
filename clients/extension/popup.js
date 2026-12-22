/* TeamVault extension popup — mature autofill + domain match (ZK: keys only here and, briefly, in lib/tv-key-session.js). */
const api = typeof browser !== "undefined" ? browser : chrome;
const SECRET_AUTO_REFRESH_COOLDOWN_MS = 15000;
const state = {
  base: "",
  sk: null,
  me: null,
  params: null,
  policy: { idleSeconds: 300, clipboardSeconds: 12, blockPrinting: true },
  lastActivity: 0,
  cache: [],
  tabHost: "",
  tabOrigin: "",
  secretsRefreshPromise: null,
  secretsLastAutoRefreshAt: 0,
  secretsLastAutoRefreshAttemptAt: 0,
};
const accentOptions = new Set(["blue", "indigo", "teal", "graphite", "rose", "amber", "emerald"]);
const icons = {
  fill:
    '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M21 2l-2 2m-7.6 7.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/>' +
    "</svg>",
  copy:
    '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>' +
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
  lock:
    '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>' +
    "</svg>",
  logout:
    '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>' +
    "</svg>",
};

function btnLabel(iconName, label) {
  return icons[iconName] + `<span>${label}</span>`;
}

function iconOnly(btn, iconName, label) {
  if (!btn) return;
  btn.innerHTML = icons[iconName];
  btn.title = label;
  btn.setAttribute("aria-label", label);
}

function applyAccent(pref) {
  const accent = accentOptions.has(pref) ? pref : "blue";
  document.documentElement.setAttribute("data-accent", accent);
  const sel = document.getElementById("accent");
  if (sel) sel.value = accent;
}

async function applyRemotePreferences(me) {
  const prefs = me && me.preferences;
  if (!prefs || typeof prefs !== "object") return;
  applyAccent(prefs.accent);
  await api.storage.local.set({ accent: accentOptions.has(prefs.accent) ? prefs.accent : "blue" });
}

function showErr(msg) {
  const el = document.getElementById("err");
  el.hidden = !msg;
  el.textContent = msg || "";
}

function unreachableError() {
  const err = new Error(
    "Der Server " + (hostFromUrl(state.base) || state.base) + " ist nicht erreichbar. Bitte Netzwerk bzw. VPN, Server-URL " +
    "und die Berechtigung der Extension für diese Adresse prüfen. Offline-Daten gibt es nur in der Web-App und im Desktop-Client."
  );
  err.code = "unreachable";
  return err;
}

/** Company policy from the server. Users cannot change these values. */
async function loadPolicy() {
  const p = await apiFetch("/api/policy/client");
  const num = (v, min, max, def) => (Number.isInteger(v) && v >= min && v <= max ? v : def);
  state.policy = {
    idleSeconds: num(p.unlock_idle_seconds, 60, 86400, 300),
    clipboardSeconds: num(p.clipboard_clear_seconds, 5, 300, 12),
    blockPrinting: p.block_printing !== false,
  };
  document.documentElement.toggleAttribute("data-print-allowed", !state.policy.blockPrinting);
}

async function copyPassword(text) {
  // Schedule first: if that fails, nothing may stay in the clipboard for good.
  const res = await api.runtime.sendMessage({ type: "tv-clear-clipboard", seconds: state.policy.clipboardSeconds });
  if (!res?.ok) throw new Error("Nicht kopiert: Die Zwischenablage könnte nicht automatisch geleert werden.");
  await navigator.clipboard.writeText(text);
}

async function apiFetch(path, opts = {}) {
  let res;
  try {
    res = await fetch(state.base + path, {
      credentials: "include",
      ...opts,
      headers: {
        "Content-Type": "application/json",
        "X-TeamVault-Client": "extension/" + api.runtime.getManifest().version,
        ...(opts.headers || {}),
      },
    });
  } catch (_) {
    throw unreachableError();
  }
  const data = await res.json().catch(() => ({}));
  if ([502, 503, 504].includes(res.status) && !data.error) throw unreachableError();
  if (data.code === "client_outdated") showOutdated(data.min_client_version);
  if (!res.ok) {
    const expired = res.status === 401 && data.error === "not authenticated";
    const err = new Error(expired ? "Anmeldung abgelaufen. Bitte neu anmelden." : data.error || res.statusText);
    err.status = res.status;
    err.code = data.code || "";
    throw err;
  }
  return data;
}

function normalizeSecretsList(data) {
  if (Array.isArray(data)) return { items: data, total: data.length };
  return { items: data.items || [], total: data.total ?? (data.items || []).length };
}

function openDK(env) {
  return TVCrypto.openDataKeyEnvelope(
    TVCrypto.b64dec(env.ephemeral_pub_b64),
    TVCrypto.b64dec(env.nonce_b64),
    TVCrypto.b64dec(env.wrapped_dk_b64),
    state.sk
  );
}

const { originFromUrl, hostFromUrl, originsMatch, hostsMatch, parseVersion, newerVersion } = TVMatch;

function absoluteUrl(base, path) {
  if (!path || /^https?:\/\//i.test(path)) return path || "";
  return base.replace(/\/$/, "") + "/" + String(path).replace(/^\//, "");
}

function recoveryWebUrl() {
  const base = (state.base || "").trim();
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

function syncRecoveryWebAction() {
  const btn = document.getElementById("openRecoveryWeb");
  if (!btn) return;
  btn.disabled = !recoveryWebUrl();
}

async function extensionDownloadUrl() {
  try {
    const meta = await apiFetch("/api/client-downloads");
    let preferred = meta.extension?.crx || meta.extension?.zip;
    if (api.runtime.getBrowserInfo) {
      const info = await api.runtime.getBrowserInfo().catch(() => null);
      if (String(info?.name || "").toLowerCase().includes("firefox")) preferred = meta.extension?.xpi || preferred;
    }
    return absoluteUrl(state.base, preferred?.url || "");
  } catch (_) {
    return "";
  }
}

// One queue: a save that is still running must not outlive a later clear.
let keyQueue = Promise.resolve();
let keySavedAt = 0;
function queueKey(step) {
  keyQueue = keyQueue.then(step).catch((e) => console.warn("key session", e));
  return keyQueue;
}

function keyOwner() {
  return state.me?.user_id ? JSON.stringify([state.base, state.me.tenant_id, state.me.user_id]) : "";
}

function rememberKey() {
  const owner = keyOwner();
  if (!state.sk || !owner) return;
  keySavedAt = Date.now();
  queueKey(() => state.sk && TVKeySession.save(api, { sk: state.sk, owner, idleSeconds: state.policy.idleSeconds }));
}

function forgetKey() {
  state.sk?.fill?.(0);
  state.sk = null;
  return queueKey(() => TVKeySession.clear(api));
}

/** Popup reopened shortly after closing: continue without the master password. */
async function resumeVault() {
  await loadPolicy();
  const sk = await TVKeySession.load(api, { owner: keyOwner(), idleSeconds: state.policy.idleSeconds });
  if (!sk) return;
  state.sk = sk;
  state.lastActivity = Date.now();
  rememberKey();
  document.getElementById("unlock").hidden = true;
  document.getElementById("vault").hidden = false;
  await autoRefreshSecrets("resume", { force: true });
}

/** The server no longer accepts this version: lock and offer only the update. */
function showOutdated(minVersion) {
  if (state.outdated) return;
  state.outdated = true;
  forgetKey();
  state.cache = [];
  document.getElementById("slist").replaceChildren();
  document.getElementById("outdatedText").textContent =
    `Diese Extension (${api.runtime.getManifest().version}) ist veraltet und wird vom Server nicht mehr zugelassen. ` +
    `Benötigt wird mindestens Version ${minVersion}. Bitte über den Browser-Store bzw. die IT aktualisieren.`;
  document.body.classList.add("outdated");
  extensionDownloadUrl().then((url) => {
    const link = document.getElementById("outdatedLink");
    link.hidden = !url;
    if (url) link.href = url;
  });
}

/** Server changed or accepted again: show the normal view. */
function clearOutdated() {
  state.outdated = false;
  document.body.classList.remove("outdated");
}

async function checkForUpdate() {
  const el = document.getElementById("update");
  el.textContent = "";
  el.hidden = true;
  try {
    const remote = await apiFetch("/api/version");
    const latest = remote.version || "";
    const current = api.runtime.getManifest().version;
    if (remote.min_client_version && newerVersion(current, remote.min_client_version)) {
      showOutdated(remote.min_client_version);
      return;
    }
    if (!newerVersion(current, latest)) return;
    el.append("Update verfügbar: TeamVault Extension ", latest, " ist bereit.");
    const url = await extensionDownloadUrl();
    if (url) {
      el.append(" ");
      const a = document.createElement("a");
      a.href = url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = "Download";
      el.append(a);
    }
    el.hidden = false;
  } catch (_) {}
}

async function unlockParamCandidates(keys) {
  const fallback = [];
  let paramsErr = null;
  if (keys?.argon2) fallback.push(keys.argon2);
  if (state.params) fallback.push(state.params);
  try {
    fallback.push(await apiFetch("/api/vault/crypto-params"));
  } catch (e) {
    paramsErr = e;
  }
  if (!fallback.length && paramsErr) throw paramsErr;
  return fallback;
}

async function unlockPrivateKeyWithCandidates(secret, salt, nonce, ciphertext, candidates) {
  let lastErr = null;
  const seen = new Set();
  for (const p of candidates || []) {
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
  throw (lastErr || new Error("wrong master password"));
}

/** TOTP (RFC 6238, SHA-1, 6 digits) — see lib/tv-totp.js */
const totpNow = TVTotp.totpNow;

async function boot() {
  const cfg = await api.storage.local.get(["base", "tenant", "user", "accent"]);
  applyAccent(cfg.accent || "blue");
  state.base = (cfg.base || "http://127.0.0.1:8080").replace(/\/$/, "");
  document.getElementById("base").value = state.base;
  syncRecoveryWebAction();
  checkForUpdate();
  if (cfg.user) document.getElementById("user").value = cfg.user;
  try {
    const [tab] = await api.tabs.query({ active: true, currentWindow: true });
    if (tab?.url) {
      state.tabHost = hostFromUrl(tab.url);
      state.tabOrigin = originFromUrl(tab.url);
      document.getElementById("tabHost").textContent = state.tabOrigin
        ? "Seite: " + state.tabOrigin
        : "";
    }
  } catch (_) {}
  try {
    const me = await apiFetch("/api/me");
    state.me = me;
    await applyRemotePreferences(me);
    document.getElementById("login").hidden = true;
    document.getElementById("unlock").hidden = false;
    document.getElementById("who").textContent = me.username;
    await resumeVault();
  } catch (e) {
    if (e.code === "unreachable") showErr(e.message);
    else forgetKey();
  }
}

/**
 * The extension ships fixed host_permissions only for the built-in local
 * dev defaults (http://127.0.0.1/*, http://localhost/*). Manifest host
 * match patterns without an explicit port match any port (Chrome treats
 * an unspecified port as a wildcard; Firefox doesn't support port
 * matching at all — see MDN "Match patterns"), so these two static
 * patterns already cover any port, e.g. http://127.0.0.1:8080. Any other
 * self-hosted TeamVault server — internal DNS name, private IP, custom
 * port, HTTP or HTTPS — is granted on demand via the optional
 * "https://" and "http://" wildcard host permissions declared in
 * manifest.json, requested only once the user actually configures that
 * server URL.
 */
function isBuiltinLocalOrigin(base) {
  try {
    const u = new URL(base);
    return u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost");
  } catch {
    return false;
  }
}

document.getElementById("saveBase").onclick = async () => {
  const previousBase = state.base;
  state.base = document.getElementById("base").value.trim().replace(/\/$/, "");
  syncRecoveryWebAction();
  if (state.base !== previousBase) {
    // Key and session belong to the previous server.
    lockVault();
    state.me = null;
    document.getElementById("unlock").hidden = true;
    document.getElementById("login").hidden = false;
  }
  const accent = document.getElementById("accent").value;
  applyAccent(accent);
  await api.storage.local.set({ base: state.base, accent });
  if (!isBuiltinLocalOrigin(state.base) && api.permissions?.request) {
    try {
      await api.permissions.request({ origins: [state.base + "/*"] });
    } catch (_) {}
  }
  showErr("");
  clearOutdated();
  checkForUpdate();
};

document.getElementById("accent").onchange = async (ev) => {
  const accent = ev.target.value;
  applyAccent(accent);
  await api.storage.local.set({ accent });
  if (state.me) {
    apiFetch("/api/me/preferences", {
      method: "PUT",
      body: JSON.stringify({ accent }),
    }).catch(() => {});
  }
};

iconOnly(document.getElementById("logout"), "logout", "Abmelden");
iconOnly(document.getElementById("lock"), "lock", "Sperren");

document.getElementById("doLogin").onclick = async () => {
  showErr("");
  try {
    const tenant = document.getElementById("tenant").value.trim();
    const user = document.getElementById("user").value.trim();
    const selectionToken = document.getElementById("doLogin").dataset.loginToken || "";
    await api.storage.local.set({ tenant, user, base: state.base });
    const res = await apiFetch("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        tenant_slug: tenant,
        username: user,
        password: document.getElementById("lpw").value,
        remember_login: document.getElementById("rememberLogin").checked,
        ...(selectionToken ? { login_token: selectionToken } : {}),
      }),
    });
    if (res.needs_tenant && res.login_token) {
      const select = document.getElementById("tenant");
      select.innerHTML = "";
      for (const t of res.tenants || []) {
        const option = document.createElement("option");
        option.value = t.slug;
        option.textContent = t.name === t.slug ? t.name : `${t.name} (${t.slug})`;
        select.appendChild(option);
      }
      select.hidden = false;
      document.getElementById("tenantLabel").hidden = false;
      document.getElementById("doLogin").dataset.loginToken = res.login_token;
      document.getElementById("doLogin").textContent = "Organisation auswählen";
      return;
    }
    if (res.needs_totp && res.login_token) {
      document.getElementById("doLogin").dataset.loginToken = res.login_token;
      document.getElementById("login").hidden = true;
      document.getElementById("totpStep").hidden = false;
      return;
    }
    if (setupPending(res)) throw new Error("Bitte zuerst in der Web-App anmelden und die offenen Schritte abschließen (z. B. eigenes Passwort, 2FA, Passkey oder Vault einrichten).");
    state.me = res;
    await applyRemotePreferences(res);
    if (res.tenant_slug) {
      document.getElementById("tenant").value = res.tenant_slug;
      await api.storage.local.set({ tenant: res.tenant_slug });
    }
    document.getElementById("login").hidden = true;
    document.getElementById("unlock").hidden = false;
    document.getElementById("who").textContent = res.username;
  } catch (e) {
    showErr(e.message);
  }
};

function setupPending(res) {
  return res.needs_password_change || res.needs_totp_setup || res.needs_passkey_setup || res.needs_vault_onboard;
}

document.getElementById("doTotp").onclick = async () => {
  showErr("");
  try {
    const res = await apiFetch("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        login_token: document.getElementById("doLogin").dataset.loginToken || "",
        totp_code: document.getElementById("totp").value.trim(),
        remember_login: document.getElementById("rememberLogin").checked,
      }),
    });
    if (setupPending(res)) throw new Error("Bitte zuerst in der Web-App anmelden und die offenen Schritte abschließen (z. B. eigenes Passwort, 2FA, Passkey oder Vault einrichten).");
    state.me = res;
    if (res.tenant_slug) await api.storage.local.set({ tenant: res.tenant_slug });
    document.getElementById("totpStep").hidden = true;
    document.getElementById("unlock").hidden = false;
    document.getElementById("who").textContent = res.username;
  } catch (e) {
    showErr(e.message);
  }
};

document.getElementById("doUnlock").onclick = async () => {
  showErr("");
  try {
    const keys = await apiFetch("/api/vault/keys");
    const fallback = await unlockParamCandidates(keys);
    const opened = await unlockPrivateKeyWithCandidates(
      document.getElementById("mpw").value,
      TVCrypto.b64dec(keys.salt_b64),
      TVCrypto.b64dec(keys.encrypted_private_key_nonce_b64),
      TVCrypto.b64dec(keys.encrypted_private_key_b64),
      fallback
    );
    await loadPolicy();
    // The login answer has no user ID, which rememberKey() needs.
    if (!state.me?.user_id) state.me = await apiFetch("/api/me");
    state.sk = opened.sk;
    state.params = opened.params;
    state.lastActivity = Date.now();
    rememberKey();
    document.getElementById("mpw").value = "";
    document.getElementById("unlock").hidden = true;
    document.getElementById("vault").hidden = false;
    await autoRefreshSecrets("unlock", { force: true });
  } catch (e) {
    showErr(e.message);
  }
};

document.getElementById("openRecoveryWeb").onclick = async () => {
  showErr("");
  try {
    const url = recoveryWebUrl();
    if (!url) throw new Error("Server-URL fehlt oder ist ungültig");
    await api.tabs.create({ url });
  } catch (e) {
    showErr(e.message || "Recovery-Link konnte nicht geöffnet werden");
  }
};

function lockVault() {
  forgetKey();
  state.params = null;
  state.cache = [];
  document.getElementById("slist").innerHTML = "";
  document.getElementById("vault").hidden = true;
  document.getElementById("unlock").hidden = false;
}
document.getElementById("lock").onclick = lockVault;

// This covers a popup left open; a closed one is handled by lib/tv-key-session.js.
// Clock times also catch standby, during which timers stand still.
function lockIfIdle() {
  if (!state.sk || Date.now() - state.lastActivity < state.policy.idleSeconds * 1000) return;
  lockVault();
  showErr("Wegen Inaktivität gesperrt.");
}
setInterval(lockIfIdle, 5000);
for (const ev of ["pointerdown", "keydown", "mousemove"]) {
  document.addEventListener(ev, () => {
    lockIfIdle();
    state.lastActivity = Date.now();
    if (state.lastActivity - keySavedAt > 5000) rememberKey();
  }, true);
}
api.idle?.onStateChanged.addListener((s) => {
  if (s === "locked" && state.sk) lockVault();
});
window.addEventListener("keydown", (ev) => {
  if ((ev.ctrlKey || ev.metaKey) && ev.key?.toLowerCase() === "p" && state.policy.blockPrinting) ev.preventDefault();
}, true);

document.getElementById("logout").onclick = async () => {
  forgetKey();
  state.params = null;
  state.cache = [];
  try {
    await apiFetch("/api/auth/logout", { method: "POST", body: "{}" });
  } catch (_) {}
  document.getElementById("unlock").hidden = true;
  document.getElementById("vault").hidden = true;
  document.getElementById("login").hidden = false;
};

async function decryptPayloadFor(id) {
  const det = await apiFetch("/api/secrets/" + id);
  const dk = openDK(det.envelope);
  try {
    const pt = await TVCrypto.decryptPayload(
      TVCrypto.b64dec(det.ciphertext_b64),
      TVCrypto.b64dec(det.nonce_b64),
      dk,
      det.key_version
    );
    return JSON.parse(new TextDecoder().decode(pt));
  } finally {
    dk.fill(0);
  }
}

async function fillTab(payload, expectedOrigin) {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) throw new Error("Kein aktives Tab");
  const liveOrigin = tab.url ? originFromUrl(tab.url) : "";
  if (expectedOrigin && liveOrigin !== expectedOrigin) {
    throw new Error("Tab-Origin hat sich geändert (" + (liveOrigin || "?") + "). Fill abgebrochen.");
  }
  let totp = "";
  if (payload.totp_seed) {
    try {
      totp = await totpNow(payload.totp_seed);
    } catch (_) {}
  }
  const msg = {
    type: "tv-fill",
    username: payload.username || "",
    password: payload.password || "",
    totp,
    expectedOrigin: expectedOrigin || liveOrigin,
  };
  try {
    return await api.tabs.sendMessage(tab.id, msg);
  } catch {
    await api.scripting.executeScript({ target: { tabId: tab.id }, files: ["content.js"] });
    return await api.tabs.sendMessage(tab.id, msg);
  }
}

function urlOriginsAllowed(it, tabOrigin) {
  const origins = it.urlOrigins || [];
  if (!origins.length) return true;
  return !!(tabOrigin && origins.some((o) => originsMatch(o, tabOrigin)));
}

function urlHostsAllowed(it) {
  return urlOriginsAllowed(it, state.tabOrigin);
}

function paintList() {
  const list = document.getElementById("slist");
  const q = (document.getElementById("filter").value || "").trim().toLowerCase();
  const onlyHost = document.getElementById("matchHost").checked;
  const visFilter = document.getElementById("visFilter").value || "all";
  list.innerHTML = "";
  let rows = state.cache.slice();
  if (visFilter !== "all") {
    rows = rows.filter((r) => (r.visibility || "private") === visFilter);
  }
  if (onlyHost && state.tabOrigin) {
    rows = rows.filter((r) => urlOriginsAllowed(r, state.tabOrigin));
  }
  if (q) {
    rows = rows.filter(
      (r) =>
        (r.title || "").toLowerCase().includes(q) ||
        (r.urlHost || "").includes(q) ||
        (r.urlHosts || []).some((h) => h.includes(q)) ||
        (r.collection_id || "").toLowerCase().includes(q)
    );
  }
  document.getElementById("matchHint").textContent = onlyHost && state.tabHost
    ? rows.length + " Treffer für " + state.tabHost
    : rows.length + " Einträge";
  for (const it of rows) {
    const row = document.createElement("div");
    row.className = "row-item";
    const span = document.createElement("span");
    span.className = "title";
    span.textContent = it.title || it.id;
    const vis = (it.visibility || "private") === "shared" ? "shared" : "private";
    const visBadge = document.createElement("span");
    visBadge.className = "badge " + vis;
    visBadge.textContent = vis === "shared" ? "geteilt" : "privat";
    span.appendChild(visBadge);
    if (it.urlHost) {
      const badge = document.createElement("small");
      badge.textContent = it.urlHost;
      span.appendChild(document.createElement("br"));
      span.appendChild(badge);
    }
    const actions = document.createElement("div");
    actions.className = "actions";
    const fill = document.createElement("button");
    fill.type = "button";
    fill.className = "btn-ico-only";
    fill.innerHTML = icons.fill;
    fill.title = "Ausfüllen";
    fill.setAttribute("aria-label", "Ausfüllen");
    fill.onclick = async () => {
      try {
        const [tab] = await api.tabs.query({ active: true, currentWindow: true });
        const liveOrigin = tab?.url ? originFromUrl(tab.url) : "";
        state.tabOrigin = liveOrigin;
        state.tabHost = tab?.url ? hostFromUrl(tab.url) : "";
        if (!urlOriginsAllowed(it, liveOrigin)) {
          showErr("Nicht ausgefüllt: Das Secret gehört zu einer anderen Website (" + (liveOrigin || "?") + ").");
          return;
        }
        const payload = await decryptPayloadFor(it.id);
        const result = await fillTab(payload, liveOrigin);
        if (result?.blocked) {
          showErr("Nicht ausgefüllt: Die Seite hat inzwischen gewechselt (" + (result.origin || "?") + ").");
        }
      } catch (e) {
        showErr(e.message);
      }
    };
    const copy = document.createElement("button");
    copy.type = "button";
    copy.className = "ghost btn-ico-only";
    copy.innerHTML = icons.copy;
    copy.title = "Kopieren";
    copy.setAttribute("aria-label", "Kopieren");
    copy.onclick = async () => {
      try {
        if (!urlOriginsAllowed(it, state.tabOrigin)) {
          showErr("Nicht kopiert: Das Secret gehört zu einer anderen Website (" + (state.tabOrigin || "?") + ").");
          return;
        }
        const payload = await decryptPayloadFor(it.id);
        await copyPassword(payload.password || "");
        copy.title = `Kopiert. Zwischenablage wird in ${state.policy.clipboardSeconds} s geleert.`;
      } catch (e) {
        showErr(e.message);
      }
    };
    actions.appendChild(fill);
    actions.appendChild(copy);
    row.appendChild(span);
    row.appendChild(actions);
    list.appendChild(row);
  }
}

async function fetchAllSecrets() {
  const pageSize = 200;
  const all = [];
  for (let offset = 0; ; offset += pageSize) {
    const page = normalizeSecretsList(await apiFetch(`/api/secrets?limit=${pageSize}&offset=${offset}`));
    all.push(...page.items);
    if (!page.items.length || all.length >= page.total) break;
  }
  return all;
}

async function refresh() {
  showErr("");
  const items = await fetchAllSecrets();
  const cache = [];
  for (const it of items) {
    if (!it.has_access || !it.envelope) continue;
    const entry = {
      id: it.id,
      title: it.id,
      urlHost: "",
      urlHosts: [],
      collection_id: it.collection_id || "",
      visibility: (it.visibility || "private") === "shared" ? "shared" : "private",
    };
    try {
      const dk = openDK(it.envelope);
      const kv = it.envelope.key_version || it.key_version || 1;
      entry.title = await TVCrypto.decryptTitle(
        TVCrypto.b64dec(it.title_ciphertext_b64),
        TVCrypto.b64dec(it.title_nonce_b64),
        dk,
        kv
      );
      dk.fill(0);
    } catch (_) {}
    // Lazy URL host: decrypt payload once for matching (kept only in popup memory)
    try {
      const payload = await decryptPayloadFor(it.id);
      const urls = Array.isArray(payload.urls) && payload.urls.length
        ? payload.urls
        : payload.url
          ? [payload.url]
          : [];
      entry.urlHosts = urls.map((u) => hostFromUrl(u)).filter(Boolean);
      entry.urlOrigins = urls.map((u) => originFromUrl(u)).filter(Boolean);
      entry.urlHost = entry.urlHosts[0] || "";
      if (!entry.urlHost && entry.title) {
        const m = entry.title.match(/([a-z0-9-]+\.[a-z]{2,})/i);
        if (m) {
          entry.urlHost = m[1].toLowerCase();
          entry.urlHosts = [entry.urlHost];
        }
      }
    } catch (_) {}
    cache.push(entry);
  }
  state.cache = cache;
  // Prefer domain matches at top
  if (state.tabHost) {
    state.cache.sort((a, b) => {
      const am = (a.urlHosts || []).some((h) => hostsMatch(h, state.tabHost)) || (a.urlHost && hostsMatch(a.urlHost, state.tabHost)) ? 0 : 1;
      const bm = (b.urlHosts || []).some((h) => hostsMatch(h, state.tabHost)) || (b.urlHost && hostsMatch(b.urlHost, state.tabHost)) ? 0 : 1;
      return am - bm || (a.title || "").localeCompare(b.title || "");
    });
    document.getElementById("matchHost").checked = state.cache.some(
      (r) => (r.urlHosts || []).some((h) => hostsMatch(h, state.tabHost)) || (r.urlHost && hostsMatch(r.urlHost, state.tabHost))
    );
  }
  paintList();
}

async function autoRefreshSecrets(reason, opts = {}) {
  const force = !!opts.force;
  if (!state.sk || document.getElementById("vault").hidden) return;
  if (reason === "visibility" && document.visibilityState !== "visible") return;
  if (state.secretsRefreshPromise) return state.secretsRefreshPromise;
  if (!force && Date.now() - (state.secretsLastAutoRefreshAttemptAt || 0) < SECRET_AUTO_REFRESH_COOLDOWN_MS) return;
  state.secretsLastAutoRefreshAttemptAt = Date.now();
  state.secretsRefreshPromise = (async () => {
    try {
      await refresh();
      state.secretsLastAutoRefreshAt = Date.now();
    } catch (e) {
      showErr(e.message);
      state.secretsLastAutoRefreshAttemptAt = 0;
      console.warn("secret auto refresh", reason, e);
    } finally {
      state.secretsRefreshPromise = null;
    }
  })();
  return state.secretsRefreshPromise;
}

document.getElementById("filter").oninput = () => paintList();
document.getElementById("matchHost").onchange = () => paintList();
document.getElementById("visFilter").onchange = () => paintList();
window.addEventListener("focus", () => {
  autoRefreshSecrets("focus").catch(() => {});
});
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") {
    autoRefreshSecrets("visibility").catch(() => {});
  }
});

boot().catch((e) => showErr(e.message));
