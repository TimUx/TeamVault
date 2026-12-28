// Shared helpers: API access, navigation, icons, theme, clipboard.
// Classic script: all files in js/ and app.js share one global scope.

const state = {
  step: 0,
  draft: {
    storage: { backend: "sqlite", dsn: "" },
    tenant: { name: "", slug: "", recovery_mode: "user_kit", escrow_allowed: false },
    admin: { username: "admin", display_name: "", email: "", password: "", password2: "" },
    setup_token: "",
    argon2: { Time: 3, Memory: 65536, Threads: 1, KeyLen: 32 },
  },
};

const ROLE_LABELS = {
  member: "Mitglied",
  tenant_admin: "Organisations-Administrator",
  platform_admin: "Plattform-Administrator",
  auditor: "Auditor (nur Lesen)",
};
function roleLabel(role) {
  return ROLE_LABELS[role] || role;
}

function formatUserStatus(status) {
  const labels = {
    active: "Aktiv",
    disabled: "Deaktiviert",
    pending_onboarding: "Onboarding ausstehend",
  };
  return labels[status] || status;
}

function formatAuthBackend(backend) {
  const labels = { local: "Lokal", ldap: "LDAP", oidc: "SSO" };
  return labels[backend] || backend;
}

const PASSWORD_POLICY = "mindestens 16 Zeichen, Groß- und Kleinbuchstaben, Ziffer, Sonderzeichen, keine Umlaute";
const MASTER_PASSWORD_POLICY = "mindestens 16 Zeichen, Groß- und Kleinbuchstaben, Ziffer, Sonderzeichen; Umlaute und Leerzeichen sind erlaubt";

const GUESSABLE = ": ist zu leicht zu erraten. Bitte keine gängigen Wörter, Namen, Jahreszahlen oder Wiederholungen verwenden, z. B. vier zufällige Wörter mit Zahl und Sonderzeichen oder ein erzeugtes Passwort.";

/** Names that should not make up a password of this account. */
function ownNames(me = vault.me) {
  return me ? [me.username, me.display_name, me.email, me.tenant_name, me.tenant_slug] : [];
}

/** Shows below a field how strong its password is. Called on input and after scripts fill it in. */
function paintStrength(input) {
  const names = [...ownNames(), ...(input.dataset.strengthNames || "").split(",").filter(Boolean).map((id) => document.getElementById(id)?.value)];
  const res = TVSecretCheck.strength(input.value, names);
  let out = input._strength;
  if (!out) {
    if (!res) return;
    out = el(`<p class="pw-strength hint" role="status"><span class="pw-strength-bar" aria-hidden="true"><i></i></span><span></span></p>`);
    input._strength = out;
    (input.parentElement.matches(".row, .pw-row") ? input.parentElement : input).after(out);
  }
  out.hidden = !res;
  if (!res) return;
  out.dataset.level = res.level;
  out.lastElementChild.textContent = "Stärke: " + res.text + (res.level === 1 ? " (leicht zu erraten)" : "");
}

function bindStrengthDisplay() {
  document.addEventListener("input", (ev) => {
    if (ev.target.matches?.("input[data-strength]")) paintStrength(ev.target);
  });
}

function passwordPolicyError(pw, kind, names) {
  const label = kind || "Passwort";
  if (typeof pw !== "string" || pw.length < 16) {
    return label + ": " + PASSWORD_POLICY + ".";
  }
  if (/[äöüÄÖÜß]/.test(pw) || /[^\x21-\x7E]/.test(pw)) {
    return label + ": keine Umlaute und nur ASCII-Zeichen ohne Leerzeichen.";
  }
  if (!/[A-Z]/.test(pw) || !/[a-z]/.test(pw) || !/[0-9]/.test(pw) || !/[^A-Za-z0-9]/.test(pw)) {
    return label + ": " + PASSWORD_POLICY + ".";
  }
  if (TVSecretCheck.isWeak(pw, names)) return label + GUESSABLE;
  return "";
}

function masterPasswordError(pw, names = ownNames()) {
  const label = "Master-Passwort";
  if (typeof pw !== "string" || [...pw].length < 16) {
    return label + ": " + MASTER_PASSWORD_POLICY + ".";
  }
  if (!/\p{Lu}/u.test(pw) || !/\p{Ll}/u.test(pw) || !/\p{N}/u.test(pw) ||
      !/[^\p{L}\p{N}]/u.test(pw)) {
    return label + ": " + MASTER_PASSWORD_POLICY + ".";
  }
  if (TVSecretCheck.isWeak(pw, names)) return label + GUESSABLE;
  return "";
}

function localLoginPasswordError(pw, names = ownNames()) {
  return passwordPolicyError(pw, "Login-Passwort", names);
}

function tvBaseFromPath() {
  const p = location.pathname;
  const routes = ["/app", "/login", "/setup", "/onboard", "/onboard-password", "/onboard-2fa", "/onboard-passkey"];
  for (const s of routes) {
    if (p === s) return "";
    if (p.endsWith(s) && p.length > s.length) return p.slice(0, p.length - s.length);
  }
  const hm = p.match(/^(.*)\/help(?:\/|$)/);
  return hm ? hm[1] : "";
}

function tvBase() {
  if (typeof window.__TV_BASE__ === "string") {
    const v = window.__TV_BASE__.replace(/\/$/, "");
    if (v) return v;
  }
  try {
    const meta = (document.querySelector('meta[name="tv-base"]')?.content || "").replace(/\/$/, "");
    if (meta) return meta;
  } catch (_) {}
  return tvBaseFromPath();
}

// Setup page a signed-in person still has to visit, or "". The order is that of
// the server, which refuses everything else until the first step is done.
function pendingSetupPage(me) {
  if (me.needs_password_change) return "/onboard-password";
  if (me.needs_totp_setup) return "/onboard-2fa";
  if (me.needs_passkey_setup) return "/onboard-passkey";
  return me.needs_vault_onboard ? "/onboard" : "";
}

function tvPath(path) {
  if (!path || path.startsWith("http://") || path.startsWith("https://")) return path;
  const p = path.startsWith("/") ? path : "/" + path;
  const b = tvBase();
  return b ? b + p : p;
}

function tvRelPath() {
  const p = location.pathname;
  const b = tvBase();
  if (!b) return p;
  if (p === b) return "/";
  if (p.startsWith(b + "/")) return p.slice(b.length) || "/";
  return p;
}

function tvGo(path) {
  location.href = tvPath(path);
}

const SECRET_AUTO_REFRESH_COOLDOWN_MS = 15000;

function unreachableError() {
  const err = new Error("Der TeamVault-Server ist nicht erreichbar. Bitte Netzwerk bzw. VPN prüfen.");
  err.code = "unreachable";
  return err;
}

/** Explains why no offline copy can be used; empty if there is one. */
async function offlineCopyProblem() {
  if (!window.TVOfflineStore?.isAvailable()) return "Dieser Browser unterstützt keine Offline-Kopien.";
  try {
    requireOfflineStore();
    if ((await TVOfflineStore.listSnapshots({ validOnly: true })).length) return "";
  } catch (e) {
    return "Die Offline-Kopie kann nicht gelesen werden: " + (e.message || e);
  }
  return TVOfflineStore.wasPurged()
    ? "Die Offline-Kopie auf diesem Gerät war abgelaufen und wurde gelöscht. Bitte online anmelden und unter Konto → Offline-Vault neu synchronisieren."
    : "Auf diesem Gerät ist keine Offline-Kopie vorhanden.";
}

/** Replaces the page by a clear message; never leaves it empty. */
function showConnectionProblem(title, ...lines) {
  const app = document.getElementById("app");
  document.body.classList.remove("app-wide");
  app.className = "";
  const panel = el(`<div class="panel connection-problem" role="alert"><h1></h1><div class="lines"></div>
    <div class="row"><button class="btn-accent" type="button" data-retry>Erneut versuchen</button>
    <button class="btn-ghost" type="button" data-login>Zur Anmeldung</button></div></div>`);
  panel.querySelector("h1").textContent = title;
  for (const line of lines.filter(Boolean)) {
    const p = document.createElement("p");
    p.textContent = line;
    panel.querySelector(".lines").appendChild(p);
  }
  panel.querySelector("[data-retry]").onclick = () => location.reload();
  panel.querySelector("[data-login]").onclick = () => tvGo("/login");
  app.replaceChildren(panel);
}

/** States type and version of this client to the server (minimum version). */
const CLIENT_HEADER = {
  "X-TeamVault-Client": "web/" + (globalThis.document?.querySelector?.('meta[name="tv-version"]')?.content || "unknown"),
};

/** Covers the page once the server no longer accepts this version of the app. */
function showOutdated(minVersion) {
  if (document.getElementById("tvOutdated")) return;
  const cover = el(`<div id="tvOutdated" class="outdated-cover" role="alertdialog" aria-modal="true" aria-labelledby="tvOutdatedTitle">
    <div class="panel"><h1 id="tvOutdatedTitle">Neue Version erforderlich</h1>
    <p>Diese Ansicht stammt von einer älteren TeamVault-Version und wird vom Server nicht mehr zugelassen. Bitte die Seite neu laden. Nicht gespeicherte Eingaben gehen dabei verloren.</p>
    <p class="hint"></p>
    <div class="row"><button class="btn-accent" type="button">Seite neu laden</button></div></div></div>`);
  cover.querySelector(".hint").textContent = minVersion
    ? `Benötigt wird mindestens Version ${minVersion}. Erscheint diese Meldung danach erneut, bitte die IT informieren.` : "";
  const reload = cover.querySelector("button");
  reload.onclick = () => location.reload();
  document.body.appendChild(cover);
  for (const other of document.body.children) if (other !== cover) other.inert = true;
  reload.focus();
}

/** Covers the page once 2FA became mandatory while the person was signed in. */
function showTotpRequired() {
  if (document.getElementById("tvTotpRequired")) return;
  const cover = el(`<div id="tvTotpRequired" class="outdated-cover" role="alertdialog" aria-modal="true" aria-labelledby="tvTotpTitle">
    <div class="panel"><h1 id="tvTotpTitle">2FA ist jetzt Pflicht</h1>
    <p>Ihre Organisation verlangt ab sofort eine Zwei-Faktor-Anmeldung. Bitte richten Sie sie jetzt mit einer Authenticator-App ein, danach geht es normal weiter.</p>
    <p class="hint">Nicht gespeicherte Eingaben gehen dabei verloren. Ihr Master-Passwort und Ihre Einträge bleiben unverändert.</p>
    <div class="row"><button class="btn-accent" type="button">2FA einrichten</button></div></div></div>`);
  const go = cover.querySelector("button");
  go.onclick = () => tvGo("/onboard-2fa");
  document.body.appendChild(cover);
  for (const other of document.body.children) if (other !== cover) other.inert = true;
  go.focus();
}

async function api(path, opts = {}) {
  const { headers: extraHeaders, ...rest } = opts;
  let res;
  try {
    res = await fetch(tvPath(path), {
      credentials: "same-origin",
      ...rest,
      headers: { "Content-Type": "application/json", ...CLIENT_HEADER, ...(extraHeaders || {}) },
    });
  } catch (_) {
    throw unreachableError();
  }
  const data = await res.json().catch(() => ({}));
  // Answers of a proxy in front of a stopped server carry no JSON error.
  if ([502, 503, 504].includes(res.status) && !data.error) throw unreachableError();
  if (data.code === "client_outdated") showOutdated(data.min_client_version);
  if (data.code === "totp_setup_required") showTotpRequired();
  if (!res.ok) {
    const expired = res.status === 401 && data.code === "not_authenticated";
    const err = new Error(expired ? "Ihre Anmeldung ist abgelaufen. Bitte neu anmelden." : data.error || res.statusText);
    err.status = res.status;
    err.code = data.code || "";
    err.host = data.host || "";
    err.ldapServer = data.ldap_server || "";
    throw err;
  }
  return data;
}

/** Splits one input into both proofs: six digits may be a code or a password. */
function reauthProof(value) {
  const digits = value.replace(/\s+/g, "");
  return { reauth_password: value, reauth_code: /^\d{6}$/.test(digits) ? digits : "" };
}

/** Starts a trip to the SSO provider in a new window. */
async function openSSOWindow(path, proof) {
  const res = proof ? await postConfirmed(path, {}) : await api(path, { method: "POST", body: "{}" });
  const win = window.open(res.url, "_blank");
  if (!win) throw new Error("Der Browser hat das neue Fenster blockiert. Bitte Pop-ups für TeamVault erlauben.");
  win.opener = null;
}

/** For accounts whose only proof of identity is the SSO provider. */
function askReauthSSO(message) {
  return new Promise((resolve) => {
    const dlg = el(`<dialog class="panel reauth-dialog" aria-labelledby="reauthTitle">
      <form method="dialog">
        <h2 id="reauthTitle">Bitte bestätigen</h2>
        <p id="reauthMsg"></p>
        <p class="hint">Melden Sie sich im neuen Fenster noch einmal beim SSO-Anbieter an. Klicken Sie danach hier auf „Weiter“.</p>
        <p class="error" role="alert" hidden></p>
        <div class="row">
          <button class="btn-accent" type="button" id="reauthOpen">Über SSO bestätigen</button>
          <button class="btn-accent" type="submit" value="ok" id="reauthNext" hidden>Weiter</button>
          <button class="btn-ghost" type="button" id="reauthCancel">Abbrechen</button>
        </div>
      </form></dialog>`);
    dlg.querySelector("#reauthMsg").textContent = message;
    dlg.querySelector("#reauthCancel").onclick = () => dlg.close();
    dlg.querySelector("#reauthOpen").onclick = async () => {
      const err = dlg.querySelector(".error");
      err.hidden = true;
      try {
        await openSSOWindow("/api/oidc/reauth");
        dlg.querySelector("#reauthNext").hidden = false;
      } catch (e) {
        err.hidden = false;
        err.textContent = e.message;
      }
    };
    dlg.onclose = () => {
      dlg.remove();
      resolve(dlg.returnValue === "ok" ? {} : null);
    };
    document.body.appendChild(dlg);
    dlg.showModal();
  });
}

/** Asks for 2FA code or login password. Resolves to null when cancelled. */
function askReauth(message) {
  if (vault.me?.auth_backend === "oidc" && !vault.me.totp_enabled) return askReauthSSO(message);
  return new Promise((resolve) => {
    const dlg = el(`<dialog class="panel reauth-dialog" aria-labelledby="reauthTitle">
      <form method="dialog">
        <h2 id="reauthTitle">Bitte bestätigen</h2>
        <p id="reauthMsg"></p>
        <label for="reauthValue">Aktueller 2FA-Code oder Login-Passwort</label>
        <input id="reauthValue" type="password" autocomplete="off" required aria-describedby="reauthMsg" autofocus />
        <div class="row">
          <button class="btn-accent" type="submit" value="ok">Bestätigen</button>
          <button class="btn-ghost" type="button">Abbrechen</button>
        </div>
      </form></dialog>`);
    dlg.querySelector("#reauthMsg").textContent = message;
    dlg.querySelector('button[type="button"]').onclick = () => dlg.close();
    dlg.onclose = () => {
      const value = dlg.querySelector("#reauthValue").value;
      dlg.remove();
      resolve(dlg.returnValue === "ok" && value ? reauthProof(value) : null);
    };
    document.body.appendChild(dlg);
    dlg.showModal();
  });
}

/** Request that repeats itself with a proof of identity when the server asks for one. */
function postConfirmed(path, body, method = "POST") {
  return withReauth((proof) => api(path, { method, body: JSON.stringify({ ...body, ...proof }) }));
}

/** Percent-encoded: header values must be ASCII, passwords need not be. */
function reauthHeaders(proof) {
  return proof.reauth_password === undefined ? {} : {
    "X-Reauth-Code": encodeURIComponent(proof.reauth_code),
    "X-Reauth-Password": encodeURIComponent(proof.reauth_password),
  };
}

/** Like api(), for admin changes that take the proof in headers. */
function apiConfirmed(path, opts = {}) {
  return withReauth((proof) => api(path, { ...opts, headers: reauthHeaders(proof) }));
}

/** Like apiConfirmed(), but sends and returns raw data. */
function fetchConfirmed(path, opts = {}) {
  return withReauth(async (proof) => {
    const res = await fetch(tvPath(path), {
      credentials: "same-origin", ...opts, headers: { ...CLIENT_HEADER, ...(opts.headers || {}), ...reauthHeaders(proof) },
    });
    if (res.ok) return res;
    const data = await res.json().catch(() => ({}));
    throw Object.assign(new Error(data.error || res.statusText), { status: res.status, code: data.code || "" });
  });
}

/** Calls send(proof) until the server accepts it or the user cancels. */
async function withReauth(send) {
  let proof = {};
  for (;;) {
    try {
      return await send(proof);
    } catch (e) {
      if (e.code !== "reauth_required") throw e;
      proof = await askReauth(e.message);
      if (!proof) throw new Error("Abgebrochen. Es wurde nichts geändert.");
    }
  }
}

function el(html) {
  const t = document.createElement("template");
  t.innerHTML = html.trim();
  return t.content.firstChild;
}

/** Panel-interne Tabs: Gruppe mit [data-panel-group], Buttons [data-panel-tab], Panels [data-panel-pane]. */
function bindPanelTabs(root, group, opts = {}) {
  const scope = root.querySelector(`[data-panel-group="${group}"]`);
  if (!scope) return;
  const tabs = [...scope.querySelectorAll(`[data-panel-tab]`)].filter(
    (btn) => btn.closest("[data-panel-group]") === scope
  );
  const panes = [...scope.querySelectorAll(`[data-panel-pane]`)].filter(
    (pane) => pane.closest("[data-panel-group]") === scope &&
      (group !== "account" || ["totp", "passkeys", "sso", "login", "master", "keys"].includes(pane.dataset.panelPane))
  );
  function show(id) {
    tabs.forEach((btn) => {
      const on = btn.dataset.panelTab === id;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    });
    panes.forEach((pane) => {
      const on = pane.dataset.panelPane === id;
      pane.classList.toggle("active", on);
      pane.hidden = !on;
    });
    if (typeof opts.onShow === "function") opts.onShow(id);
  }
  tabs.forEach((btn) => {
    btn.onclick = () => show(btn.dataset.panelTab);
  });
  const initial = tabs.find((b) => b.classList.contains("active"))?.dataset.panelTab || tabs[0]?.dataset.panelTab;
  if (initial) show(initial);
}

/** Flat stroke icons (inline SVG, no CDN — air-gap). */
const ICO = {
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/>',
  moon: '<path d="M21 14.5A8.5 8.5 0 0 1 9.5 3 7 7 0 1 0 21 14.5z"/>',
  key: '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.78 7.78 5.5 5.5 0 0 1 7.78-7.78zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/>',
  user: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
  users: '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>',
  group: '<circle cx="9" cy="8" r="3.5"/><circle cx="16.5" cy="9.5" r="2.75"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M14 20a5 5 0 0 1 8 0"/>',
  mail: '<path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><path d="M22 6l-10 7L2 6"/>',
  network: '<rect x="2" y="2" width="8" height="8" rx="1"/><rect x="14" y="2" width="8" height="8" rx="1"/><rect x="8" y="14" width="8" height="8" rx="1"/><path d="M6 10v2a2 2 0 0 0 2 2h2M18 10v2a2 2 0 0 1-2 2h-2M12 14v-2"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  lock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  unlock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>',
  building: '<path d="M3 21h18M5 21V7l7-4 7 4v14M9 21v-6h6v6M9 9h.01M15 9h.01M9 13h.01M15 13h.01"/>',
  clipboard: '<path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><rect x="8" y="2" width="8" height="4" rx="1"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
  share: '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="M8.59 13.51l6.83 3.98M15.41 6.51l-6.82 3.98"/>',
  trash: '<path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6h14"/>',
  copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  folder: '<path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
  rotate: '<path d="M1 4v6h6M23 20v-6h-6"/><path d="M20.49 9A9 9 0 0 0 5.64 5.64L1 10m22 4l-4.64 4.36A9 9 0 0 1 3.51 15"/>',
  eye: '<path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/>',
  spark: '<path d="M12 3v4M12 17v4M3 12h4M17 12h4M5.6 5.6l2.8 2.8M15.6 15.6l2.8 2.8M18.4 5.6l-2.8 2.8M8.4 15.6l-2.8 2.8"/>',
  save: '<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><path d="M17 21v-8H7v8M7 3v5h8"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  website: '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6M15 3h6v6M10 14L21 3"/>',
  open: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/><path d="m13 9 4 3-4 3"/><path d="M17 12h-6"/>',
  star: '<path d="M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/>',
  chevron: '<path d="M9 18l6-6-6-6"/>',
  layoutList: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
  layoutTable: '<path d="M3 3h18v18H3zM3 9h18M3 15h18M9 3v18"/>',
  layoutGrid: '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/>',
  appTeamvault: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><rect x="8" y="10.5" width="8" height="6.5" rx="1.5"/><path d="M10 10.5V9a2 2 0 0 1 4 0v1.5"/>',
  appBitwarden: '<path d="M12 22s7-3.4 7-9.2V5.5L12 2 5 5.5v7.3C5 18.6 12 22 12 22z"/><rect x="9" y="8.2" width="6" height="6.8" rx="1.2"/><path d="M10.3 10h3.4M10.3 12h3.4M10.3 14h3.4"/>',
  appCsv: '<path d="M6 2h9l5 5v15H6z"/><path d="M15 2v5h5"/><path d="M9 11h8M9 14h8M9 17h8"/><path d="M12 11v9M16 11v9"/>',
  appBackup: '<path d="M4 7h16v11a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z"/><path d="M4 7l2-3h12l2 3"/><rect x="9" y="12" width="6" height="5" rx="1"/><path d="M10.5 12v-1a1.5 1.5 0 0 1 3 0v1"/>',
  book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>',
  cert: '<rect x="6" y="3" width="12" height="18" rx="2"/><path d="M9 8h6M9 12h6M9 16h3"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 10v6M12 7h.01"/>',
  more: '<circle cx="12" cy="5" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="12" cy="19" r="1.5"/>',
  close: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
  sortAsc: '<path d="M6 17V7"/><path d="m3 10 3-3 3 3"/><path d="M11 7h10M11 12h7M11 17h4"/>',
  sortDesc: '<path d="M6 7v10"/><path d="m3 14 3 3 3-3"/><path d="M11 7h4M11 12h7M11 17h10"/>',
  recent: '<path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 3v5h5"/><path d="M12 7v5l3 3"/>',
  checkSquare: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="m8 12 3 3 5-5"/>',
  layersCheck: '<path d="m12 3-9 4.5 9 4.5 9-4.5L12 3Z"/><path d="m5 11 7 3.5 7-3.5"/><path d="m5 14.5 7 3.5 7-3.5"/>',
};

function icon(name, cls) {
  const body = ICO[name] || ICO.key;
  return `<svg class="ico${cls ? " " + cls : ""}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}

function brandMark(cls) {
  return `<svg class="brand-mark${cls ? " " + cls : ""}" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" stroke="currentColor" stroke-width="1.75" stroke-linejoin="round"/><rect x="8.25" y="10.5" width="7.5" height="6.25" rx="1.25" fill="currentColor"/><path d="M9.75 10.5V8.75a2.25 2.25 0 0 1 4.5 0v1.75" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><circle cx="12" cy="13.5" r="1" fill="var(--color-sidebar-bg)"/><path d="M12 13.5v1.5" stroke="var(--color-sidebar-bg)" stroke-width="1" stroke-linecap="round"/></svg>`;
}

/** Info callout with icon — for explanatory hints (not status lines or inline labels). */
// Shown where passwords are entered; localhost counts as secure.
function insecureConnectionHtml() {
  if (window.isSecureContext !== false) return "";
  return `<p class="error" role="alert">Diese Verbindung ist nicht verschlüsselt. Passwörter sind im Netzwerk mitlesbar, und der Vault funktioniert so nur eingeschränkt. Bitte TeamVault über https:// öffnen oder die IT informieren.</p>`;
}

function hintBox(bodyHtml, opts = {}) {
  const { id, hidden, className } = opts;
  let cls = "hint-box";
  if (className) cls += " " + className;
  let attrs = `class="${cls}" role="note"`;
  if (id) attrs += ` id="${id}"`;
  if (hidden) attrs += " hidden";
  return `<div ${attrs}>
    <span class="hint-box-icon" aria-hidden="true">${icon("info", "hint-box-ico")}</span>
    <div class="hint-box-body">${bodyHtml}</div>
  </div>`;
}

function setHintBox(el, html) {
  if (!el) return;
  const body = el.querySelector(".hint-box-body") || el;
  body.textContent = String(html == null ? "" : html).replace(/<[^>]*>/g, "");
}

function navLink(nav, icoName, label, extraClass, attrs) {
  const cls = ["sidebar-link", extraClass].filter(Boolean).join(" ");
  const extra = attrs ? " " + attrs : "";
  return `<button type="button" class="${cls}" data-nav="${nav}"${extra}><span class="nav-ico">${icon(icoName)}</span><span>${label}</span></button>`;
}

function navSectionDefaultCollapsed(sectionId) {
  return sectionId === "admin";
}

function navSubsectionDefaultCollapsed() {
  return true;
}

function navSection(sectionId, title, bodyHtml, sectionAttrs) {
  const extra = sectionAttrs ? ` ${sectionAttrs}` : "";
  const collapsed = navSectionDefaultCollapsed(sectionId);
  return `<div class="sidebar-section${collapsed ? " collapsed" : ""}" data-nav-section="${sectionId}"${extra}>
    <button type="button" class="sidebar-section-toggle" aria-expanded="${collapsed ? "false" : "true"}" aria-controls="navSec-${sectionId}">
      <span class="sidebar-section-chevron" aria-hidden="true">${icon("chevron")}</span>
      <span class="sidebar-section-title-text">${title}</span>
    </button>
    <div class="sidebar-section-body" id="navSec-${sectionId}">
      ${bodyHtml}
    </div>
  </div>`;
}

function navSubSection(subId, title, bodyHtml) {
  const collapsed = navSubsectionDefaultCollapsed();
  return `<div class="sidebar-subsection${collapsed ? " collapsed" : ""}" data-nav-subsection="${subId}">
    <button type="button" class="sidebar-subsection-toggle" aria-expanded="${collapsed ? "false" : "true"}" aria-controls="navSub-${subId}">
      <span class="sidebar-section-chevron" aria-hidden="true">${icon("chevron")}</span>
      <span>${title}</span>
    </button>
    <div class="sidebar-subsection-body" id="navSub-${subId}">
      ${bodyHtml}
    </div>
  </div>`;
}

const NAV_SECTIONS_KEY = "tv-nav-sections";
const NAV_SUBSECTIONS_KEY = "tv-nav-subsections";

function loadNavSectionsState() {
  try {
    const raw = localStorage.getItem(NAV_SECTIONS_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch (_) {
    return {};
  }
}

function saveNavSectionState(sectionId, collapsed) {
  try {
    const state = loadNavSectionsState();
    state[sectionId] = collapsed;
    localStorage.setItem(NAV_SECTIONS_KEY, JSON.stringify(state));
  } catch (_) {}
}

function loadNavSubsectionsState() {
  try {
    const raw = localStorage.getItem(NAV_SUBSECTIONS_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch (_) {
    return {};
  }
}

function saveNavSubsectionState(subId, collapsed) {
  try {
    const state = loadNavSubsectionsState();
    state[subId] = collapsed;
    localStorage.setItem(NAV_SUBSECTIONS_KEY, JSON.stringify(state));
  } catch (_) {}
}

function navSectionIdForRoute(nav) {
  if (nav === "account" || (nav && nav.startsWith("account:"))) return "account";
  if (nav && nav.startsWith("admin:")) return "admin";
  return "vault";
}

function navSubsectionIdForRoute(nav) {
  if (!nav || !nav.startsWith("admin:")) return null;
  const key = nav.slice("admin:".length);
  if (key === "users" || key === "groups") return "admin-org";
  if (key === "trust" || key === "access" || key === "ldap" || key === "sso" || key === "smtp") return "admin-connect";
  if (key === "crypto" || key === "recovery" || key === "apikeys") return "admin-security";
  if (key === "platform" || key === "system" || key === "audit") return "admin-platform";
  return null;
}

function btnLabel(icoName, label) {
  return `${icon(icoName, "btn-ico")}<span>${label}</span>`;
}

function openSecretButtonHtml(sizeClass = "btn-icon-sm") {
  return `<button type="button" class="btn-icon ${sizeClass} secret-open-btn" title="Details öffnen" aria-label="Details öffnen">${icon("open")}</button>`;
}

function closeButtonHtml(id, title = "Schließen") {
  return `<button class="btn-ghost btn-sm btn-icon" type="button" id="${id}" title="${title}" aria-label="${title}">${icon("close", "btn-ico")}</button>`;
}

const THEME_STORAGE_KEY = "tv-theme";
const ACCENT_STORAGE_KEY = "tv-accent";
const ACCENT_OPTIONS = new Set(["blue", "indigo", "teal", "graphite", "rose", "amber", "emerald"]);
const themeMediaQuery = typeof window !== "undefined" && window.matchMedia
  ? window.matchMedia("(prefers-color-scheme: dark)")
  : null;

function getThemePref() {
  let t = "system";
  try { t = localStorage.getItem(THEME_STORAGE_KEY) || "system"; } catch (_) {}
  return t === "light" || t === "dark" ? t : "system";
}

function getAccentPref() {
  let t = "blue";
  try { t = localStorage.getItem(ACCENT_STORAGE_KEY) || "blue"; } catch (_) {}
  return ACCENT_OPTIONS.has(t) ? t : "blue";
}

function resolveTheme(pref) {
  if (pref === "light" || pref === "dark") return pref;
  return themeMediaQuery && themeMediaQuery.matches ? "dark" : "light";
}

function syncThemeToggles(theme) {
  const dark = theme === "dark";
  document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
    btn.classList.add("btn-icon");
    btn.setAttribute("aria-label", dark ? "Hellmodus" : "Dunkelmodus");
    btn.title = dark ? "Hellmodus" : "Dunkelmodus";
    btn.innerHTML = icon(dark ? "sun" : "moon");
  });
  document.querySelectorAll("[data-theme-select]").forEach((sel) => {
    sel.value = getThemePref();
  });
  document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
    const on = btn.dataset.themeChoice === getThemePref();
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-pressed", on ? "true" : "false");
  });
  document.querySelectorAll("[data-accent-select]").forEach((sel) => {
    sel.value = getAccentPref();
  });
  document.querySelectorAll("[data-accent-choice]").forEach((btn) => {
    const on = btn.dataset.accentChoice === getAccentPref();
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-pressed", on ? "true" : "false");
  });
}

function currentAppearancePrefs() {
  return { theme: getThemePref(), accent: getAccentPref() };
}

function saveRemoteAppearance() {
  if (typeof vault === "undefined" || !vault.me || vault.offlineMode) return;
  api("/api/me/preferences", {
    method: "PUT",
    body: JSON.stringify(currentAppearancePrefs()),
  }).catch((e) => console.warn("appearance preferences", e));
}

function applyUserPreferences(me) {
  const prefs = me && me.preferences;
  if (!prefs || typeof prefs !== "object") return;
  applyAccent(prefs.accent, { remote: false });
  applyTheme(prefs.theme, { remote: false });
}

function applyTheme(pref, opts = {}) {
  const p = pref === "light" || pref === "dark" ? pref : "system";
  try { localStorage.setItem(THEME_STORAGE_KEY, p); } catch (_) {}
  const effective = resolveTheme(p);
  document.documentElement.setAttribute("data-theme", effective);
  syncThemeToggles(effective);
  if (opts.remote !== false) saveRemoteAppearance();
}

function applyAccent(pref, opts = {}) {
  const p = ACCENT_OPTIONS.has(pref) ? pref : "blue";
  try { localStorage.setItem(ACCENT_STORAGE_KEY, p); } catch (_) {}
  document.documentElement.setAttribute("data-accent", p);
  document.querySelectorAll("[data-accent-select]").forEach((sel) => {
    sel.value = p;
  });
  document.querySelectorAll("[data-accent-choice]").forEach((btn) => {
    const on = btn.dataset.accentChoice === p;
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-pressed", on ? "true" : "false");
  });
  if (opts.remote !== false) saveRemoteAppearance();
}

function initTheme() {
  applyAccent(getAccentPref(), { remote: false });
  applyTheme(getThemePref(), { remote: false });
  if (themeMediaQuery) {
    const onSystemChange = () => {
      if (getThemePref() === "system") applyTheme("system", { remote: false });
    };
    if (themeMediaQuery.addEventListener) themeMediaQuery.addEventListener("change", onSystemChange);
    else if (themeMediaQuery.addListener) themeMediaQuery.addListener(onSystemChange);
  }
}

function ensureHeaderControls() {
  const top = document.querySelector(".top");
  if (!top || top.querySelector("[data-theme-toggle]")) return;
  const actions = document.createElement("div");
  actions.className = "top-actions";
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn-icon";
  btn.id = "themeToggle";
  btn.setAttribute("data-theme-toggle", "1");
  btn.onclick = () => {
    const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    applyTheme(cur === "dark" ? "light" : "dark");
  };
  actions.appendChild(btn);
  const help = document.createElement("a");
  help.href = tvPath("/help");
  help.className = "btn-ghost";
  help.textContent = "Hilfe";
  help.style.textDecoration = "none";
  help.style.padding = "0.35rem 0.65rem";
  help.style.display = "inline-flex";
  help.style.alignItems = "center";
  actions.appendChild(help);
  top.appendChild(actions);
  syncThemeToggles(document.documentElement.getAttribute("data-theme") || "light");
}

function formatAboutLine(info) {
  const product = (info && info.product) || "TeamVault";
  const raw = String((info && info.version) || "dev").trim();
  const developer = (info && info.developer) || "Timo Braun";
  const semver = raw.match(/^v?(\d+\.\d+\.\d+)(?:[-+].*)?$/i);
  const version = semver ? `v${semver[1]}` : "dev";
  return `${product} ${version} · Entwickler: ${developer}`;
}

function formatSessionInfo(me) {
  if (!me) return "";
  const tenant = me.tenant_name || me.tenant_slug || me.tenant_id || "";
  let line = `Angemeldet als ${me.username}`;
  if (tenant) line += ` · ${tenant}`;
  if (me.totp_enabled) line += " · TOTP aktiv";
  return line;
}

function paintSessionBar(root, data) {
  const info = root.querySelector("#info");
  if (!info) return;
  if (data?.expired) info.textContent = "Offline-Kopie abgelaufen";
  else if (data?.snapshot) info.textContent = formatOfflineSessionInfo(data.snapshot);
  else if (data?.me) info.textContent = formatSessionInfo(data.me);
}

let aboutCache = null;

async function loadAboutInfo() {
  if (aboutCache) return aboutCache;
  try {
    aboutCache = await api("/api/version");
  } catch (_) {
    aboutCache = { product: "TeamVault", version: "dev", commit: "none", developer: "Timo Braun" };
  }
  return aboutCache;
}

async function paintAbout() {
  const info = await loadAboutInfo();
  const line = formatAboutLine(info);
  document.querySelectorAll("#about, .about-line").forEach((el) => {
    el.textContent = line;
  });
  let foot = document.getElementById("aboutFoot");
  if (!foot) {
    foot = document.createElement("footer");
    foot.id = "aboutFoot";
    foot.className = "about-foot";
    document.body.appendChild(foot);
  }
  // Hide page footer inside app shell (sidebar already shows about).
  if (document.body.classList.contains("app-wide")) {
    foot.hidden = true;
  } else {
    foot.hidden = false;
    foot.textContent = line;
  }
}

// Keep a short-lived fingerprint, never the clipboard text. Reading is allowed
// only with an existing grant. Do not trigger a permission prompt on timeout.
let clipboardCopy = null;

function cancelClipboardClear() {
  clearTimeout(clipboardCopy?.timer);
  clipboardCopy = null;
}

function clipboardReminder() {
  if (document.getElementById("clipboardReminder")) return;
  const notice = el(`<div id="clipboardReminder" class="panel" role="status">
    Automatisches Leeren nicht möglich. Bitte die Zwischenablage selbst leeren.
    <button class="btn-ghost" type="button">Verstanden</button></div>`);
  notice.querySelector("button").onclick = () => notice.remove();
  document.body.appendChild(notice);
}

async function clipboardFingerprint(value) {
  const bytes = new TextEncoder().encode(value.replace(/\r\n/g, "\n"));
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

async function copyText(text) {
  const value = text || "";
  await navigator.clipboard.writeText(value);
  cancelClipboardClear();
  if (!value) return;
  const copy = clipboardCopy = {};
  try {
    copy.hash = await clipboardFingerprint(value);
  } catch {
    if (clipboardCopy === copy) {
      cancelClipboardClear();
      clipboardReminder();
    }
    return;
  }
  if (clipboardCopy !== copy) return;
  copy.timer = setTimeout(() => {
    copy.due = true;
    clearClipboard();
  }, companyPolicy().clipboardSeconds * 1000);
}

async function clearClipboard() {
  const copy = clipboardCopy;
  if (!copy?.due || copy.busy || !document.hasFocus()) return;
  copy.busy = true;
  try {
    const permission = await navigator.permissions.query({ name: "clipboard-read" });
    if (clipboardCopy !== copy) return;
    if (permission.state !== "granted" || !navigator.clipboard.readText) {
      clipboardReminder();
      return;
    }
    const current = await clipboardFingerprint(await navigator.clipboard.readText());
    if (clipboardCopy !== copy || !current.every((byte, i) => byte === copy.hash[i])) return;
    await navigator.clipboard.writeText("");
  } catch {
    if (clipboardCopy === copy) clipboardReminder();
  } finally {
    if (clipboardCopy === copy) cancelClipboardClear();
  }
}

function bindCompanyPolicy() {
  for (const ev of ["focus", "pointerdown", "keydown"]) window.addEventListener(ev, clearClipboard, true);
  for (const ev of ["copy", "cut"]) {
    document.addEventListener(ev, cancelClipboardClear);
  }
  window.addEventListener("keydown", (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key?.toLowerCase() === "p" && companyPolicy().blockPrinting) {
      ev.preventDefault();
      ev.stopImmediatePropagation();
      announceA11y("Drucken ist durch die Firmenrichtlinie gesperrt.");
    }
  }, true);
  applyClientPolicy(null);
  const purge = () => {
    if (window.TVOfflineStore?.isAvailable()) {
      TVOfflineStore.purgeExpired?.().catch((e) => console.warn("Abgelaufene Offline-Kopien konnten nicht gelöscht werden", e));
    }
  };
  purge();
  setInterval(purge, 60 * 60 * 1000);
}

function downloadText(filename, text) {
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

/** Evenly distributed random number from 0 to n-1 (n up to 256). */
function randomBelow(n) {
  const limit = 256 - (256 % n);
  const b = new Uint8Array(1);
  do crypto.getRandomValues(b); while (b[0] >= limit);
  return b[0] % n;
}

function generatePassword(len = 20, opts = {}) {
  const sets = ["abcdefghijkmnopqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789"];
  if (opts.symbols !== false) sets.push("!@#$%^&*-_=+?");
  const alphabet = sets.join("");
  // Draw again until every kind occurs. Placing them would create a pattern.
  for (;;) {
    let out = "";
    for (let i = 0; i < len; i++) out += alphabet[randomBelow(alphabet.length)];
    if (len < sets.length || sets.every((set) => [...out].some((c) => set.includes(c)))) return out;
  }
}

/** RFC6238 TOTP (SHA-1, 6 digits). Accepts base32 or otpauth:// URL. */
async function totpNow(seed) {
  if (!seed) return "";
  let secret = String(seed).trim();
  if (secret.startsWith("otpauth://")) {
    try {
      secret = new URL(secret).searchParams.get("secret") || "";
    } catch {
      return "";
    }
  }
  const cleaned = secret.replace(/\s+/g, "").toUpperCase().replace(/=+$/, "");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of cleaned) {
    const v = alphabet.indexOf(c);
    if (v < 0) continue;
    bits += v.toString(2).padStart(5, "0");
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  if (!bytes.length) return "";
  const key = await crypto.subtle.importKey("raw", new Uint8Array(bytes), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const counter = Math.floor(Date.now() / 1000 / 30);
  const buf = new ArrayBuffer(8);
  new DataView(buf).setUint32(4, counter >>> 0);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, buf));
  const off = sig[sig.length - 1] & 0xf;
  const code = ((sig[off] & 0x7f) << 24) | (sig[off + 1] << 16) | (sig[off + 2] << 8) | sig[off + 3];
  return String(code % 1e6).padStart(6, "0");
}

function totpSecondsLeft() {
  return 30 - (Math.floor(Date.now() / 1000) % 30);
}

function flashCopy(btn) {
  if (!btn) return;
  btn.classList.add("copied");
  const text = btn.querySelector("span");
  const prev = text?.textContent;
  if (prev === "Kopieren") text.textContent = "Kopiert";
  setTimeout(() => {
    btn.classList.remove("copied");
    if (prev === "Kopieren") text.textContent = prev;
  }, 1200);
}

function flashCopyIcon(btn) {
  if (!btn) return;
  btn.classList.add("copied");
  const prev = btn.getAttribute("aria-label");
  btn.setAttribute("aria-label", "Kopiert");
  setTimeout(() => {
    btn.classList.remove("copied");
    if (prev) btn.setAttribute("aria-label", prev);
  }, 1200);
}

async function mapPool(items, concurrency, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const idx = next++;
      results[idx] = await fn(items[idx], idx);
    }
  }
  const n = Math.min(concurrency, Math.max(items.length, 1));
  await Promise.all(Array.from({ length: n }, () => worker()));
  return results;
}

const BATCH_POOL_SIZE = 4;

function normalizeSecretsList(data) {
  if (Array.isArray(data)) {
    return { items: data, total: data.length, limit: data.length, offset: 0 };
  }
  return {
    items: data.items || [],
    total: data.total ?? (data.items || []).length,
    limit: data.limit ?? 50,
    offset: data.offset ?? 0,
  };
}

/** Leads to a field that has to be corrected; typing there clears the mark. */
function invalidField(input, msg) {
  input.setAttribute("aria-invalid", "true");
  input.addEventListener("input", () => input.removeAttribute("aria-invalid"), { once: true });
  input.focus();
  return new Error(msg);
}

function announceA11y(msg) {
  const live = document.getElementById("a11yLive");
  if (!live || !msg) return;
  live.textContent = "";
  live.textContent = msg;
}

// Dialogs of the app page. Not <dialog>: the lock screen must be able to cover them.
const openModals = []; // the last one is on top

/**
 * Shows a dialog: the rest of the page is out of reach for keyboard and screen
 * reader, Escape calls close(), and closing leads back to where the user was.
 * back() finds that place again if the page was painted anew meanwhile.
 */
function openModal(modal, close, { focus = modal, back } = {}) {
  modal.hidden = false;
  modal.inert = false; // covered so far, if another one is open
  modal.tabIndex = -1;
  if (openModals.some((m) => m.modal === modal)) {
    if (!modal.contains(document.activeElement)) focus.focus();
    return;
  }
  const covered = [];
  for (let e = modal; e.parentElement && e !== document.body; e = e.parentElement) {
    if (e.parentElement === document.body) break;
    for (const other of e.parentElement.children) {
      if (other !== e && !other.inert) { other.inert = true; covered.push(other); }
    }
  }
  openModals.push({ modal, close, back, covered, opener: document.activeElement });
  focus.focus();
}

function closeModal(modal) {
  if (modal) modal.hidden = true;
  const i = openModals.findIndex((m) => m.modal === modal);
  if (i < 0) return;
  const [m] = openModals.splice(i, 1);
  m.covered.forEach((e) => { e.inert = false; });
  const usable = (e) => e?.isConnected && e !== document.body && !e.closest("[hidden], [inert]");
  const target = [m.opener, m.back?.()].find(usable);
  target?.focus();
}

/** Closes all dialogs, the top one first, without asking. */
function closeAllModals() {
  while (openModals.length) closeModal(openModals.at(-1).modal);
}

document.addEventListener("keydown", (ev) => {
  while (openModals.length && !openModals.at(-1).modal.isConnected) openModals.pop(); // the page was replaced
  const top = openModals.at(-1);
  if (ev.key !== "Escape" || !top || ev.defaultPrevented || document.querySelector("dialog[open]")) return;
  if (ev.target.type === "search" && ev.target.value) return; // clears the field first
  ev.preventDefault();
  top.close();
});
