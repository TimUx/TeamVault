// Setup wizard, login and onboarding.
// Classic script: all files in js/ and app.js share one global scope.

function renderWizard(app) {
  const steps = ["Willkommen", "Storage", "Tenant/Admin", "Krypto", "Recovery", "Commit"];
  const wrap = el(`<div><div class="steps" id="stepper"></div><div class="panel" id="panel"></div></div>`);
  app.appendChild(wrap);
  const paint = () => {
    wrap.querySelector("#stepper").innerHTML = steps.map((s, i) => `<span class="${i === state.step ? "on" : ""}">${i + 1}. ${s}</span>`).join("");
    const panel = wrap.querySelector("#panel");
    panel.innerHTML = "";
    panel.appendChild(stepView(paint));
  };
  paint();
}

function stepView(repaint) {
  const d = state.draft;
  if (state.step === 0) {
    const n = el(`<div>
      <h1>Willkommen bei TeamVault</h1>
      ${hintBox("Zero-Knowledge Passwortmanager. Secrets werden nur clientseitig entschlüsselt. Genau ein Bootstrap-Secret entsperrt die Config.")}
      ${hintBox("Der erste Admin ist immer lokal authentifiziert (Schutz vor LDAP-Aussperrung).")}
      <div class="row"><button class="btn-accent" type="button">Weiter</button></div>
    </div>`);
    n.querySelector("button").onclick = () => { state.step = 1; repaint(); };
    return n;
  }
  if (state.step === 1) {
    const n = el(`<div>
      <h1>Storage</h1>
      <label>Backend</label>
      <select id="backend"><option value="sqlite">SQLite</option><option value="json">JSON-File</option></select>
      <label>Pfad / DSN (optional)</label>
      <input id="dsn" placeholder="Standard unter data/" />
      <div class="row">
        <button class="btn-ghost" type="button" data-b>Zurück</button>
        <button class="btn-accent" type="button" data-n>Weiter</button>
      </div>
    </div>`);
    n.querySelector("#backend").value = d.storage.backend;
    n.querySelector("#dsn").value = d.storage.dsn;
    n.querySelector("[data-b]").onclick = () => { state.step = 0; repaint(); };
    n.querySelector("[data-n]").onclick = () => {
      d.storage.backend = n.querySelector("#backend").value;
      d.storage.dsn = n.querySelector("#dsn").value.trim();
      state.step = 2; repaint();
    };
    return n;
  }
  if (state.step === 2) {
    const n = el(`<div>
      <h1>Tenant & lokaler Admin</h1>
      <label>Tenant-Name</label><input id="tname" />
      <label>Slug</label><input id="tslug" placeholder="mein-team" />
      <label>Admin-Username</label><input id="user" />
      <label>Anzeigename</label><input id="disp" />
      <label>E-Mail</label><input id="email" type="email" />
      <label>Login-Passwort (${PASSWORD_POLICY})</label><input id="pw" type="password" autocomplete="new-password" minlength="16" data-strength data-strength-names="user,disp,email,tname,tslug" />
      <label>Passwort wiederholen</label><input id="pw2" type="password" />
      <div class="error" id="err" hidden></div>
      <div class="row">
        <button class="btn-ghost" type="button" data-b>Zurück</button>
        <button class="btn-accent" type="button" data-n>Weiter</button>
      </div>
    </div>`);
    n.querySelector("#tname").value = d.tenant.name;
    n.querySelector("#tslug").value = d.tenant.slug;
    n.querySelector("#user").value = d.admin.username;
    n.querySelector("#disp").value = d.admin.display_name;
    n.querySelector("#email").value = d.admin.email;
    n.querySelector("[data-b]").onclick = () => { state.step = 1; repaint(); };
    n.querySelector("[data-n]").onclick = () => {
      d.tenant.name = n.querySelector("#tname").value.trim();
      d.tenant.slug = n.querySelector("#tslug").value.trim();
      d.admin.username = n.querySelector("#user").value.trim();
      d.admin.display_name = n.querySelector("#disp").value.trim();
      d.admin.email = n.querySelector("#email").value.trim();
      d.admin.password = n.querySelector("#pw").value;
      d.admin.password2 = n.querySelector("#pw2").value;
      const err = n.querySelector("#err");
      if (d.admin.password !== d.admin.password2) { err.hidden = false; err.textContent = "Passwörter stimmen nicht überein"; return; }
      const pwErr = localLoginPasswordError(d.admin.password, [d.admin.username, d.admin.display_name, d.admin.email, d.tenant.name, d.tenant.slug]);
      if (pwErr) { err.hidden = false; err.textContent = pwErr; return; }
      state.step = 3; repaint();
    };
    return n;
  }
  if (state.step === 3) {
    const n = el(`<div>
      <h1>Argon2id-Parameter</h1>
      ${hintBox("Clientseitige Vault-KDF (Master-Passwort). Login-Hash ist getrennt.")}
      <label>Memory (KiB)</label><input id="mem" type="number" />
      <label>Time (Iterationen)</label><input id="time" type="number" />
      <label>Parallelism</label><input id="par" type="number" />
      <div class="row">
        <button class="btn-ghost" type="button" data-b>Zurück</button>
        <button class="btn-accent" type="button" data-n>Weiter</button>
      </div>
    </div>`);
    n.querySelector("#mem").value = d.argon2.Memory;
    n.querySelector("#time").value = d.argon2.Time;
    n.querySelector("#par").value = d.argon2.Threads;
    n.querySelector("[data-b]").onclick = () => { state.step = 2; repaint(); };
    n.querySelector("[data-n]").onclick = () => {
      d.argon2.Memory = Number(n.querySelector("#mem").value);
      d.argon2.Time = Number(n.querySelector("#time").value);
      d.argon2.Threads = Number(n.querySelector("#par").value);
      state.step = 4; repaint();
    };
    return n;
  }
  if (state.step === 4) {
    const n = el(`<div>
      <h1>Key-Recovery</h1>
      <label>Modus</label>
      <select id="mode">
        <option value="user_kit">Recovery-Kit pro Benutzer</option>
        <option value="admin_escrow">Admin-Escrow</option>
      </select>
      <label class="inline"><input id="escrow" type="checkbox" /> Escrow als Option erlauben</label>
      ${hintBox("Escrow-Shares werden nicht im Wizard erzeugt, sondern direkt nach der ersten Anmeldung.")}
      <div class="row">
        <button class="btn-ghost" type="button" data-b>Zurück</button>
        <button class="btn-accent" type="button" data-n>Weiter</button>
      </div>
    </div>`);
    n.querySelector("#mode").value = d.tenant.recovery_mode;
    n.querySelector("#escrow").checked = d.tenant.escrow_allowed;
    n.querySelector("[data-b]").onclick = () => { state.step = 3; repaint(); };
    n.querySelector("[data-n]").onclick = () => {
      d.tenant.recovery_mode = n.querySelector("#mode").value;
      d.tenant.escrow_allowed = n.querySelector("#escrow").checked;
      state.step = 5; repaint();
    };
    return n;
  }
  // commit
  const n = el(`<div>
    <h1>Review & Commit</h1>
    ${hintBox("Atomarer Commit — danach ist das System initialisiert. Das Setup-Token steht in der Server-Konsole und in der Datei setup.token im Datenverzeichnis.")}
    <pre class="hint" id="sum"></pre>
    <label class="inline"><input id="require2fa" type="checkbox" /> 2FA für alle Benutzer verlangen (empfohlen)</label>
    <label class="inline"><input id="autoBackup" type="checkbox" /> Täglich automatisch ein Backup auf dem Server anlegen (empfohlen)</label>
    <label>Setup-Token</label>
    <input id="setup_token" type="password" autocomplete="off" />
    <div class="error" id="err" hidden></div>
    <div class="ok" id="ok" hidden></div>
    <div class="row">
      <button class="btn-ghost" type="button" data-b>Zurück</button>
      <button class="btn-accent" type="button" data-n>Einrichten</button>
    </div>
  </div>`);
  n.querySelector("#sum").textContent = JSON.stringify({
    storage: d.storage, tenant: { ...d.tenant }, admin: { username: d.admin.username, email: d.admin.email }, argon2: d.argon2,
  }, null, 2);
  n.querySelector("#setup_token").value = d.setup_token || "";
  for (const [id, key] of [["#require2fa", "require_2fa"], ["#autoBackup", "auto_backup"]]) {
    n.querySelector(id).checked = d[key] !== false;
    n.querySelector(id).onchange = (ev) => { d[key] = ev.target.checked; };
  }
  n.querySelector("[data-b]").onclick = () => { state.step = 4; repaint(); };
  n.querySelector("[data-n]").onclick = async () => {
    const err = n.querySelector("#err");
    const ok = n.querySelector("#ok");
    err.hidden = true; ok.hidden = true;
    d.setup_token = (n.querySelector("#setup_token").value || "").trim();
    if (!d.setup_token) { err.hidden = false; err.textContent = "Setup-Token fehlt (Server-Konsole / setup.token)"; return; }
    try {
      const body = {
        storage: d.storage,
        tenant: d.tenant,
        admin: { username: d.admin.username, display_name: d.admin.display_name, email: d.admin.email, password: d.admin.password },
        argon2: d.argon2,
        require_2fa: d.require_2fa !== false,
        auto_backup: d.auto_backup !== false,
      };
      const res = await api("/api/setup/commit", {
        method: "POST",
        headers: { "X-TeamVault-Setup-Token": d.setup_token },
        body: JSON.stringify(body),
      });
      ok.hidden = false;
      ok.textContent = `OK — Tenant ${res.tenant_id}. Weiter zum Login…`;
      setTimeout(() => { tvGo("/login"); }, 800);
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    }
  };
  return n;
}

function totpDigitRowHTML(idPrefix = "totpD") {
  const inputs = Array.from({ length: 6 }, (_, i) =>
    `<input class="totp-digit" id="${idPrefix}${i}" type="text" inputmode="numeric" pattern="[0-9]*" maxlength="1"${i === 0 ? ' autocomplete="one-time-code"' : ' autocomplete="off"'} aria-label="TOTP Ziffer ${i + 1}" />`
  ).join("");
  return `<div class="totp-digit-row" data-totp-row="${idPrefix}">${inputs}</div>`;
}

function bindTotpDigitInputs(rowEl, opts = {}) {
  const inputs = [...rowEl.querySelectorAll(".totp-digit")];
  function readCode() {
    return inputs.map((inp) => inp.value.replace(/\D/g, "").slice(-1)).join("");
  }
  function clear() {
    inputs.forEach((inp) => { inp.value = ""; });
    inputs[0]?.focus();
  }
  inputs.forEach((inp, idx) => {
    inp.addEventListener("input", () => {
      const v = inp.value.replace(/\D/g, "");
      inp.value = v.slice(-1);
      if (inp.value && idx < inputs.length - 1) inputs[idx + 1].focus();
      if (readCode().length === 6 && typeof opts.onComplete === "function") opts.onComplete(readCode());
    });
    inp.addEventListener("keydown", (ev) => {
      if (ev.key === "Backspace" && !inp.value && idx > 0) {
        inputs[idx - 1].focus();
        inputs[idx - 1].value = "";
      }
      if (ev.key === "ArrowLeft" && idx > 0) inputs[idx - 1].focus();
      if (ev.key === "ArrowRight" && idx < inputs.length - 1) inputs[idx + 1].focus();
      if (ev.key === "Enter" && typeof opts.onEnter === "function") opts.onEnter(readCode());
    });
    inp.addEventListener("paste", (ev) => {
      ev.preventDefault();
      const text = (ev.clipboardData?.getData("text") || "").replace(/\D/g, "").slice(0, 6);
      text.split("").forEach((ch, i) => { if (inputs[i]) inputs[i].value = ch; });
      const next = Math.min(text.length, inputs.length - 1);
      inputs[next]?.focus();
      if (text.length >= 6 && typeof opts.onComplete === "function") opts.onComplete(readCode());
    });
  });
  return { readCode, clear, focusFirst: () => inputs[0]?.focus() };
}

function ssoErrorText(code) {
  const texts = {
    denied: "Die SSO-Anmeldung wurde abgebrochen.",
    disabled: "Ihr Konto ist gesperrt.",
    domain: "Ihre E-Mail-Adresse ist für die SSO-Anmeldung nicht zugelassen.",
    expired: "Die SSO-Anmeldung ist abgelaufen. Bitte erneut versuchen.",
    limit: "Zu viele Anmeldeversuche. Bitte kurz warten.",
    name_taken: "Ihr Benutzername ist in TeamVault schon vergeben. Ist das Ihr Konto, melden Sie sich wie bisher an und verknüpfen Sie SSO unter Konto → Passwörter & 2FA → SSO.",
    unavailable: "SSO ist gerade nicht verfügbar.",
    unknown: "Zu Ihrem SSO-Konto gibt es keinen TeamVault-Benutzer. Haben Sie schon einen, melden Sie sich wie bisher an und verknüpfen Sie SSO unter Konto → Passwörter & 2FA → SSO.",
  };
  return texts[code] || "Die SSO-Anmeldung ist fehlgeschlagen. Bitte Administrator informieren.";
}

function renderLogin(app) {
  const n = el(`<div class="panel">
    <h1>Login</h1>
    <div id="loginStep1">
      ${hintBox("Login-Passwort oder Passkey. Zum Entschlüsseln des Vaults brauchen Sie weiterhin Ihr Master-Passwort.")}
      ${hintBox("Für die Wiederherstellung per Recovery-Kit ist eine Online-Anmeldung erforderlich. Danach öffnet sich im Entsperrbildschirm direkt der Recovery-Bereich.", { id: "loginRecoverHint", hidden: true })}
      <div id="tenantChoice">
        <label>Organisation</label>
        <select id="slug" autocomplete="organization" disabled>
          <option value="">Lade Organisationen…</option>
        </select>
        ${hintBox("Bestehende Mandanten — Auswahl für diesen Login.")}
      </div>
      <label>Username</label><input id="user" autocomplete="username" />
      <label>Passwort</label><input id="pw" type="password" autocomplete="current-password" />
      <label class="inline"><input id="rememberLogin" type="checkbox" /> Login merken (max. 90 Tage, Master-Passwort bleibt erforderlich)</label>
      <div class="error login-err" hidden></div>
      <div class="row">
        <button class="btn-accent" type="button" id="doLogin">Anmelden</button>
        <button class="btn-ghost" type="button" id="doPasskey">Passkey</button>
        <button class="btn-ghost" type="button" id="doSSO" hidden></button>
      </div>
      <div id="offlineLogin" class="offline-login" hidden>
        <hr />
        ${hintBox("Ohne Netzwerk: gespeicherte Offline-Kopie mit Master-Passwort und dem eingerichteten Software- und/oder FIDO2-Key entsperren (kein Login, kein TOTP).")}
        <p class="error" id="offlineExpired" hidden role="alert"></p>
        <button class="btn-ghost btn-with-ico" type="button" id="doOffline">${btnLabel("unlock", "Offline entsperren")}</button>
      </div>
    </div>
    <div id="loginStep2" hidden>
      <p class="login-step-title">Zwei-Faktor-Authentifizierung</p>
      ${hintBox("Geben Sie den 6-stelligen Code aus Ihrer Authenticator-App ein.")}
      ${totpDigitRowHTML("loginTotp")}
      <div class="error login-err" hidden></div>
      <div class="row">
        <button class="btn-accent" type="button" id="doTotpLogin">Bestätigen</button>
        <button class="btn-ghost" type="button" id="totpBack">Zurück</button>
      </div>
    </div>
  </div>`);
  const slugSel = n.querySelector("#slug");
  const tenantChoice = n.querySelector("#tenantChoice");
  const step1 = n.querySelector("#loginStep1");
  const step2 = n.querySelector("#loginStep2");
  const recoveryIntent = new URLSearchParams(location.search).get("recover") === "1";
  if (recoveryIntent) n.querySelector("#loginRecoverHint").hidden = false;
  let pendingLoginToken = "";
  // Where a login via SSO continues: with the 2FA code, or with an error.
  const ssoReturn = new URLSearchParams(location.hash.slice(1));
  const ssoError = new URLSearchParams(location.search).get("sso_error");
  if (ssoReturn.has("sso") || ssoError) {
    history.replaceState(null, "", tvPath("/login") + (recoveryIntent ? "?recover=1" : ""));
  }
  (async () => {
    try {
      const me = await api("/api/me");
      if (me && me.username) {
        tvGo(pendingSetupPage(me) || (recoveryIntent ? "/app?recover=1" : "/app"));
      }
    } catch (_) {}
  })();
  const totpCtrl = bindTotpDigitInputs(n.querySelector("#loginTotp0").closest(".totp-digit-row"), {
    onComplete: () => n.querySelector("#doTotpLogin")?.click(),
    onEnter: () => n.querySelector("#doTotpLogin")?.click(),
  });

  function setLoginErr(msg) {
    n.querySelectorAll(".login-err").forEach((el) => {
      if (msg) {
        el.hidden = false;
        el.textContent = msg;
      } else {
        el.hidden = true;
        el.textContent = "";
      }
    });
  }

  function showTotpStep(token) {
    pendingLoginToken = token;
    step1.hidden = true;
    step2.hidden = false;
    setLoginErr("");
    totpCtrl.clear();
  }

  function showStep1() {
    pendingLoginToken = "";
    step2.hidden = true;
    step1.hidden = false;
    setLoginErr("");
    totpCtrl.clear();
  }

  if (ssoReturn.get("sso")) showTotpStep(ssoReturn.get("sso"));
  else if (ssoError) setLoginErr(ssoErrorText(ssoError));

  async function finishAuth(res, tenantSlug) {
    if (res.needs_totp && res.login_token) {
      showTotpStep(res.login_token);
      return;
    }
    if (tenantSlug) {
      try { localStorage.setItem("tv-tenant-slug", tenantSlug); } catch (_) {}
    }
    tvGo(pendingSetupPage(res) || (recoveryIntent ? "/app?recover=1" : "/app"));
  }
  (async () => {
    try {
      const tenants = await api("/api/auth/tenants");
      slugSel.innerHTML = "";
      if (!tenants.length) {
        slugSel.innerHTML = '<option value="">Keine Organisation vorhanden</option>';
        return;
      }
      let saved = "";
      try { saved = localStorage.getItem("tv-tenant-slug") || ""; } catch (_) {}
      tenants.sort((a, b) => a.name.localeCompare(b.name, "de"));
      for (const t of tenants) {
        const o = document.createElement("option");
        o.value = t.slug;
        o.textContent = t.name === t.slug ? t.name : `${t.name} (${t.slug})`;
        o.dataset.sso = t.sso || "";
        slugSel.appendChild(o);
      }
      slugSel.disabled = false;
      if (tenants.length === 1) tenantChoice.hidden = true;
      if (saved && tenants.some((t) => t.slug === saved)) slugSel.value = saved;
      else if (tenants.length === 1) slugSel.value = tenants[0].slug;
      if (ssoReturn.get("tenant")) slugSel.value = ssoReturn.get("tenant");
      paintSSO();
    } catch (e) {
      slugSel.innerHTML = '<option value="">Organisationen konnten nicht geladen werden</option>';
      const problem = await offlineCopyProblem();
      setLoginErr(e.message + " " + (problem || "Sie können die Offline-Kopie auf diesem Gerät entsperren."));
    }
  })();
  function paintSSO() {
    const label = slugSel.selectedOptions[0]?.dataset.sso || "";
    n.querySelector("#doSSO").hidden = !label;
    n.querySelector("#doSSO").textContent = label;
  }
  slugSel.addEventListener("change", paintSSO);
  n.querySelector("#doSSO").onclick = () => {
    const q = new URLSearchParams({ tenant: slugSel.value });
    if (n.querySelector("#rememberLogin").checked) q.set("remember", "1");
    if (recoveryIntent) q.set("recover", "1");
    try { localStorage.setItem("tv-tenant-slug", slugSel.value); } catch (_) {}
    location.href = tvPath("/api/auth/oidc/start") + "?" + q;
  };
  n.querySelector("#doLogin").onclick = async () => {
    setLoginErr("");
    try {
      const tenantSlug = tenantChoice.hidden ? "" : slugSel.value.trim();
      if (!tenantChoice.hidden && !tenantSlug) throw new Error("Bitte Organisation wählen");
      const res = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          tenant_slug: tenantSlug,
          username: n.querySelector("#user").value.trim(),
          password: n.querySelector("#pw").value,
          remember_login: n.querySelector("#rememberLogin").checked,
        }),
      });
      await finishAuth(res, tenantSlug);
    } catch (e) {
      setLoginErr(e.message);
    }
  };
  ["#pw", "#user", "#slug"].forEach((sel) => {
    n.querySelector(sel).addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") n.querySelector("#doLogin").click();
    });
  });
  n.querySelector("#doPasskey").onclick = async () => {
    setLoginErr("");
    try {
      if (!window.PublicKeyCredential) throw new Error("Passkeys werden von diesem Browser nicht unterstützt");
      const tenant = slugSel.value.trim();
      if (!tenant) throw new Error("Bitte Organisation wählen");
      const username = n.querySelector("#user").value.trim();
      const begin = await api("/api/webauthn/login/begin", {
        method: "POST",
        body: JSON.stringify({ tenant_slug: tenant, username }),
      });
      const cred = await navigator.credentials.get({
        publicKey: restorePublicKeyRequest(begin.publicKey),
      });
      const res = await api("/api/webauthn/login/finish", {
        method: "POST",
        body: JSON.stringify({
          tenant_slug: tenant,
          username,
          challenge_key: begin.challenge_key,
          credential: credentialToJSON(cred),
          remember_login: n.querySelector("#rememberLogin").checked,
        }),
      });
      await finishAuth(res, tenant);
    } catch (e) {
      setLoginErr(e.message);
    }
  };
  n.querySelector("#doTotpLogin").onclick = async () => {
    setLoginErr("");
    try {
      const code = totpCtrl.readCode();
      if (code.length !== 6) throw new Error("Bitte 6-stelligen TOTP-Code eingeben");
      if (!pendingLoginToken) throw new Error("Anmeldung abgelaufen — bitte erneut anmelden");
      const res = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ login_token: pendingLoginToken, totp_code: code, remember_login: n.querySelector("#rememberLogin").checked }),
      });
      await finishAuth(res, slugSel.value.trim());
    } catch (e) {
      setLoginErr(e.message);
      totpCtrl.clear();
    }
  };
  n.querySelector("#totpBack").onclick = showStep1;
  (async () => {
    if (!window.TVOfflineStore?.isAvailable()) return;
    try {
      if (!offlineStoreReady()) {
        const all = await TVOfflineStore.listSnapshots({ validOnly: false });
        if (all.length) {
          n.querySelector("#offlineLogin").hidden = false;
          const error = n.querySelector("#offlineExpired");
          error.hidden = false;
          error.textContent = "Offline-Komponenten sind veraltet. TeamVault einmal online neu laden.";
          n.querySelector("#doOffline").disabled = true;
        }
        return;
      }
      const valid = await TVOfflineStore.listSnapshots({ validOnly: true });
      const box = n.querySelector("#offlineLogin");
      const expiredEl = n.querySelector("#offlineExpired");
      expiredEl.hidden = true;
      if (valid.length) {
        box.hidden = false;
      } else if (TVOfflineStore.wasPurged()) {
        box.hidden = false;
        expiredEl.hidden = false;
        expiredEl.textContent = await offlineCopyProblem();
        n.querySelector("#doOffline").disabled = true;
      }
    } catch (_) {}
  })();
  n.querySelector("#doOffline").onclick = () => {
    tvGo("/app?offline=1");
  };
  app.appendChild(n);
}

function b64urlToBuf(s) {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const b64 = (s + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}
function bufToB64url(buf) {
  const u8 = new Uint8Array(buf);
  let s = "";
  u8.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function restorePublicKeyRequest(pk) {
  const o = { ...pk, challenge: b64urlToBuf(pk.challenge) };
  if (pk.allowCredentials) {
    o.allowCredentials = pk.allowCredentials.map((c) => ({ ...c, id: b64urlToBuf(c.id) }));
  }
  return o;
}
function restorePublicKeyCreation(pk) {
  const o = {
    ...pk,
    challenge: b64urlToBuf(pk.challenge),
    user: { ...pk.user, id: b64urlToBuf(pk.user.id) },
  };
  if (pk.excludeCredentials) {
    o.excludeCredentials = pk.excludeCredentials.map((c) => ({ ...c, id: b64urlToBuf(c.id) }));
  }
  return o;
}
function credentialToJSON(cred) {
  const r = cred.response;
  const out = {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    response: {},
    clientExtensionResults: cred.getClientExtensionResults?.() || {},
  };
  if (r.attestationObject) {
    out.response = {
      clientDataJSON: bufToB64url(r.clientDataJSON),
      attestationObject: bufToB64url(r.attestationObject),
      transports: r.getTransports?.() || [],
    };
  } else {
    out.response = {
      clientDataJSON: bufToB64url(r.clientDataJSON),
      authenticatorData: bufToB64url(r.authenticatorData),
      signature: bufToB64url(r.signature),
      userHandle: r.userHandle ? bufToB64url(r.userHandle) : null,
    };
  }
  return out;
}

function renderOnboard(app) {
  const wrap = el(`<div class="onboard-wrap">
    <div class="steps" id="obStepper">
      <span class="on" data-ob-step="1">1. Master-Passwort</span>
      <span data-ob-step="2">2. Recovery-Kit</span>
      <span data-ob-step="3">3. Fertig</span>
    </div>
    <div class="panel" id="obPanel"></div>
  </div>`);
  const panel = wrap.querySelector("#obPanel");
  const stepper = wrap.querySelector("#obStepper");
  let account = null;

  function setStepper(active, escrowMode) {
    const labels = escrowMode
      ? ["1. Master-Passwort", "2. Fertig"]
      : ["1. Master-Passwort", "2. Recovery-Kit", "3. Fertig"];
    stepper.innerHTML = labels.map((label, i) => {
      const n = i + 1;
      return `<span class="${n === active ? "on" : ""}" data-ob-step="${n}">${label}</span>`;
    }).join("");
  }

  function renderPasswordStep() {
    setStepper(1, account?.recovery_mode === "admin_escrow");
    panel.innerHTML = `
      <h1>Vault-Onboarding</h1>
      ${hintBox("Legen Sie Ihr persönliches Master-Passwort fest. Es wird nur im Browser verwendet, der Server sieht es nie. Anforderungen: " + MASTER_PASSWORD_POLICY + ".")}
      <label>Master-Passwort (${MASTER_PASSWORD_POLICY})</label>
      <input id="mpw" type="password" autocomplete="new-password" minlength="16" data-strength />
      <label>Wiederholen</label>
      <input id="mpw2" type="password" autocomplete="new-password" minlength="16" />
      <div class="error" id="err" hidden></div>
      <div class="row onboard-actions">
        <button class="btn-accent" type="button" id="doOnboard">Schlüssel erzeugen</button>
      </div>`;
    panel.querySelector("#doOnboard").onclick = runOnboard;
    panel.querySelector("#mpw2").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") panel.querySelector("#doOnboard").click();
    });
  }

  async function runOnboard() {
    const err = panel.querySelector("#err");
    err.hidden = true;
    const btn = panel.querySelector("#doOnboard");
    const mpw = panel.querySelector("#mpw").value;
    if (mpw !== panel.querySelector("#mpw2").value) {
      err.hidden = false;
      err.textContent = "Master-Passwort stimmt nicht überein.";
      return;
    }
    const pwErr = masterPasswordError(mpw, ownNames(account));
    if (pwErr) {
      err.hidden = false;
      err.textContent = pwErr;
      return;
    }
    btn.disabled = true;
    btn.textContent = "Wird erzeugt…";
    try {
      const me = await api("/api/me");
      const params = await api("/api/vault/crypto-params");
      const id = await TVCrypto.createIdentity(mpw, params);
      const body = {
        public_key_b64: TVCrypto.b64enc(id.publicKey),
        encrypted_private_key_b64: TVCrypto.b64enc(id.sealedPrivateKey),
        encrypted_private_key_nonce_b64: TVCrypto.b64enc(id.nonce),
        salt_b64: TVCrypto.b64enc(id.salt),
        argon2: params,
      };
      let kitB64 = "";
      let kitText = "";
      const escrowMode = me.recovery_mode === "admin_escrow";
      if (escrowMode) {
        const st = await api("/api/vault/status");
        if (!st.has_escrow_pubkey) throw new Error("Ihre Administration muss zuerst den Escrow-Schlüssel erzeugen. Bitte wenden Sie sich an sie.");
        const ep = await api("/api/vault/escrow-pubkey");
        const sealed = TVCrypto.sealForEscrow(id.secretKey, TVCrypto.b64dec(ep.public_key_b64));
        body.escrow_envelope_b64 = TVCrypto.b64enc(sealed);
      } else {
        const kit = TVCrypto.randomKitSecret();
        const sealed = await TVCrypto.sealWithRecoveryKit(id.secretKey, kit, params);
        body.encrypted_private_key_recovery_b64 = TVCrypto.b64enc(sealed.sealed);
        body.recovery_nonce_b64 = TVCrypto.b64enc(sealed.nonce);
        body.recovery_salt_b64 = TVCrypto.b64enc(sealed.salt);
        kitB64 = TVCrypto.b64enc(kit);
        kitText =
          "TeamVault Recovery-Kit\n" +
          "Bewahren Sie diese Datei sicher auf.\n" +
          "Ohne Kit und ohne Master-Passwort sind Secrets verloren.\n\n" +
          kitB64 + "\n";
        kit.fill(0);
      }
      id.secretKey.fill(0);
      await api("/api/vault/onboard", { method: "POST", body: JSON.stringify(body) });
      renderDoneStep({ escrowMode, kitB64, kitText });
    } catch (e) {
      btn.disabled = false;
      btn.textContent = "Schlüssel erzeugen";
      err.hidden = false;
      err.textContent = e.message;
    }
  }

  function renderDoneStep({ escrowMode, kitB64, kitText }) {
    setStepper(2, escrowMode);
    const kitSection = escrowMode ? "" : `
      <h2>Recovery-Kit sichern</h2>
      ${hintBox("Dieses Kit wird nur einmal angezeigt. Ohne Kit und ohne Master-Passwort sind Ihre Secrets nicht wiederherstellbar.")}
      <ol class="onboard-checklist">
        <li>Recovery-Kit <strong>kopieren</strong> oder als Datei <strong>herunterladen</strong></li>
        <li>An einem sicheren Ort aufbewahren (Passwort-Manager, Tresor, …)</li>
        <li>Unten bestätigen und zur App wechseln</li>
      </ol>
      <code class="mono onboard-kit" id="kitval"></code>
      <div class="row onboard-kit-actions">
        <button class="btn-ghost" type="button" id="kitCopy">In Zwischenablage kopieren</button>
        <button class="btn-ghost" type="button" id="kitDl">Als .txt herunterladen</button>
      </div>
      <label class="inline onboard-confirm"><input id="kitSaved" type="checkbox" /> Ich habe das Recovery-Kit gesichert</label>`;
    panel.innerHTML = `
      <h1>Vault eingerichtet</h1>
      <div class="onboard-success">
        <strong>Schlüssel wurden erfolgreich erzeugt.</strong>
        ${escrowMode
          ? hintBox("Ihr privater Schlüssel liegt verschlüsselt auf dem Server. Haben Sie Ihr Master-Passwort vergessen, beantragen Sie im Entsperrbildschirm die Wiederherstellung. Zwei Personen aus der Administration müssen zustimmen.")
          : hintBox("Bevor Sie fortfahren, sichern Sie bitte Ihr Recovery-Kit.")}
      </div>
      ${kitSection}
      <div class="error" id="err" hidden></div>
      <div class="row onboard-actions">
        <button class="btn-accent" type="button" id="goApp" ${escrowMode ? "" : "disabled"}>Weiter zur App</button>
      </div>`;
    if (!escrowMode) {
      panel.querySelector("#kitval").textContent = kitB64;
      panel.querySelector("#kitCopy").onclick = async (ev) => {
        await copyText(kitB64);
        flashCopy(ev.currentTarget);
      };
      panel.querySelector("#kitDl").onclick = () => downloadText("TeamVault-recovery-kit.txt", kitText);
      const goBtn = panel.querySelector("#goApp");
      const saved = panel.querySelector("#kitSaved");
      saved.onchange = () => {
        goBtn.disabled = !saved.checked;
        if (saved.checked) setStepper(3, false);
      };
    }
    panel.querySelector("#goApp").onclick = () => tvGo("/app");
  }

  /** Admin escrow chosen in the wizard: without its key nobody can set up a vault, not even the admin. */
  async function renderEscrowStep() {
    const pol = await api("/api/policy/client");
    const k = pol.escrow_shamir_k || 3;
    const nn = pol.escrow_shamir_n || 5;
    stepper.replaceChildren(); // its steps start afterwards
    panel.innerHTML = `
      <h1>Escrow-Schlüssel erzeugen</h1>
      ${hintBox(`Ihre Organisation nutzt Admin-Escrow. Vor dem ersten Vault wird dafür einmalig ein Schlüssel erzeugt und in ${Number(nn)} Shares aufgeteilt. ${Number(k)} davon sind nötig, um einem Benutzer nach einem vergessenen Master-Passwort zu helfen. Geben Sie die Shares verschiedenen Personen.`)}
      <div class="ok" id="escrowOut" hidden></div>
      <div id="escrowSavedWrap" hidden><label class="inline onboard-confirm"><input id="escrowSaved" type="checkbox" /> Ich habe alle Shares gesichert. Sie werden nicht noch einmal angezeigt.</label></div>
      <div class="error" id="err" hidden role="alert"></div>
      <div class="row onboard-actions">
        <button class="btn-accent" type="button" id="escrowMake">Schlüssel und Shares erzeugen</button>
        <button class="btn-accent" type="button" id="escrowNext" hidden disabled>Weiter zum Master-Passwort</button>
      </div>`;
    const make = panel.querySelector("#escrowMake");
    const next = panel.querySelector("#escrowNext");
    make.onclick = async () => {
      const err = panel.querySelector("#err"); err.hidden = true;
      make.disabled = true;
      try {
        await createEscrowKey(panel.querySelector("#escrowOut"), k, nn);
        make.hidden = true;
        next.hidden = false;
        panel.querySelector("#escrowSavedWrap").hidden = false;
      } catch (e) { make.disabled = false; err.hidden = false; err.textContent = e.message; }
    };
    panel.querySelector("#escrowSaved").onchange = (ev) => { next.disabled = !ev.target.checked; };
    next.onclick = renderPasswordStep;
  }

  // Bookmarks and older links open this page directly.
  api("/api/me").then(async (me) => {
    account = me;
    const page = pendingSetupPage(me);
    if (page && page !== "/onboard") { tvGo(page); return; }
    setStepper(1, me.recovery_mode === "admin_escrow");
    const admin = (me.roles || []).some((r) => r === "tenant_admin" || r === "platform_admin");
    if (page && admin && me.recovery_mode === "admin_escrow" && !(await api("/api/vault/status")).has_escrow_pubkey) await renderEscrowStep();
  }).catch(() => {});

  renderPasswordStep();
  app.appendChild(wrap);
}

/** Logout button, and on to the next page if this step is not (or no longer) open. */
function bindSetupPage(wrap, page) {
  wrap.querySelector("#out").onclick = async () => {
    try { await api("/api/auth/logout", { method: "POST", body: "{}" }); } catch (_) {}
    tvGo("/login");
  };
  api("/api/me").then((me) => {
    vault.me = me;
    const next = pendingSetupPage(me) || "/app";
    if (next !== page) tvGo(next);
  }).catch(() => tvGo("/login"));
}

function renderPasswordOnboard(app) {
  const wrap = el(`<div class="onboard-wrap"><form class="panel">
    <h1>Eigenes Login-Passwort festlegen</h1>
    ${hintBox("Ihr bisheriges Passwort hat ein Administrator vergeben. Es gilt nur für diese erste Anmeldung.")}
    <label for="opw_cur">Bisheriges Passwort</label>
    <input id="opw_cur" type="password" autocomplete="current-password" required />
    <label for="opw_new">Neues Login-Passwort (${PASSWORD_POLICY})</label>
    <input id="opw_new" type="password" autocomplete="new-password" minlength="16" required data-strength />
    <label for="opw_new2">Wiederholen</label>
    <input id="opw_new2" type="password" autocomplete="new-password" required />
    <div class="error" id="opw_err" role="alert" hidden></div>
    <div class="row">
      <button class="btn-accent" type="submit">Speichern und weiter</button>
      <button class="btn-ghost" type="button" id="out">Abmelden</button>
    </div>
  </form></div>`);
  wrap.querySelector("form").onsubmit = async (ev) => {
    ev.preventDefault();
    const err = wrap.querySelector("#opw_err");
    const value = (id) => wrap.querySelector(id).value;
    err.hidden = true;
    try {
      if (value("#opw_new") !== value("#opw_new2")) throw new Error("Die neuen Passwörter stimmen nicht überein.");
      const pwErr = localLoginPasswordError(value("#opw_new"));
      if (pwErr) throw new Error(pwErr);
      await api("/api/me/password", {
        method: "POST",
        body: JSON.stringify({ current_password: value("#opw_cur"), new_password: value("#opw_new") }),
      });
      tvGo(pendingSetupPage(await api("/api/me")) || "/app");
    } catch (e) {
      err.hidden = false;
      err.textContent = e.status === 401 ? "Das bisherige Passwort ist nicht richtig." : e.message;
    }
  };
  bindSetupPage(wrap, "/onboard-password");
  app.appendChild(wrap);
}

function renderPasskeyOnboard(app) {
  const wrap = el(`<div class="onboard-wrap"><div class="panel">
    <h1>Passkey erforderlich</h1>
    ${hintBox("Für Ihr Konto ist die Anmeldung mit Passkey vorgeschrieben. Er schützt auch vor gefälschten Anmeldeseiten. Richten Sie ihn jetzt mit Ihrem Gerät oder einem Sicherheitsschlüssel ein; danach melden Sie sich nur noch damit an.")}
    <label for="opk_name">Name des Passkeys</label><input id="opk_name" value="Passkey" />
    <div class="error" id="opk_err" role="alert" hidden></div>
    <div class="row">
      <button class="btn-accent" type="button" id="opk_go">Passkey einrichten</button>
      <button class="btn-ghost" type="button" id="out">Abmelden</button>
    </div>
  </div></div>`);
  wrap.querySelector("#opk_go").onclick = async () => {
    const err = wrap.querySelector("#opk_err");
    err.hidden = true;
    try {
      await registerPasskey(wrap.querySelector("#opk_name").value.trim());
      tvGo(pendingSetupPage(await api("/api/me")) || "/app");
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    }
  };
  bindSetupPage(wrap, "/onboard-passkey");
  app.appendChild(wrap);
}

async function registerPasskey(name) {
  if (!window.PublicKeyCredential) throw new Error("Passkeys werden von diesem Browser oder ohne HTTPS nicht unterstützt.");
  const begin = await postConfirmed("/api/webauthn/register/begin", {});
  const cred = await navigator.credentials.create({ publicKey: restorePublicKeyCreation(begin.publicKey) });
  await api("/api/webauthn/register/finish", {
    method: "POST",
    body: JSON.stringify({ challenge_key: begin.challenge_key, name: name || "Passkey", credential: credentialToJSON(cred) }),
  });
}

function renderTotpOnboard(app) {
  const wrap = el(`<div class="onboard-wrap">
    <div class="panel">
      <h1>2FA erforderlich</h1>
      ${hintBox("In Ihrer Organisation ist 2FA verpflichtend. Bitte Authenticator-App einrichten und den aktuellen 6-stelligen Code bestätigen.")}
      <div class="row">
        <button class="btn-accent" type="button" id="totpSetup">TOTP einrichten</button>
      </div>
      ${hintBox("Nach dem Scannen den <strong>aktuellen</strong> 6-stelligen Code eingeben.", { id: "totpSetupHint", hidden: true })}
      <div id="totpbox" hidden>
        <div class="totp-setup-grid">
          <div class="totp-qr-wrap" id="otpQr" aria-live="polite"></div>
          <div>
            <p class="hint">otpauth-URL:</p>
            <pre class="mono" id="otpurl"></pre>
          </div>
        </div>
        <label>Code bestätigen</label><input id="code" inputmode="numeric" autocomplete="one-time-code" />
        <div class="row">
          <button class="btn-accent" type="button" id="en">Aktivieren</button>
          <button class="btn-ghost" type="button" id="out">Abmelden</button>
        </div>
      </div>
      <div class="error" id="terr" hidden></div>
    </div>
  </div>`);

  const setupBtn = wrap.querySelector("#totpSetup");
  setupBtn.onclick = async () => {
    const box = wrap.querySelector("#totpbox");
    const terr = wrap.querySelector("#terr");
    box.hidden = false;
    terr.hidden = true;
    try {
      const res = await api("/api/totp/setup", { method: "POST", body: "{}" });
      const otpUrl = res.otpauth_url || "";
      wrap.querySelector("#otpurl").textContent = otpUrl;
      const qr = wrap.querySelector("#otpQr");
      if (res.qr_data_url && qr) {
        const img = document.createElement("img");
        img.src = res.qr_data_url;
        img.width = 200;
        img.height = 200;
        img.alt = "TOTP QR-Code";
        qr.replaceChildren(img);
      } else if (otpUrl && globalThis.TVQR) {
        TVQR.mount(qr, otpUrl, { size: 200 });
      }
      const hint = wrap.querySelector("#totpSetupHint");
      if (hint) hint.hidden = false;
      setupBtn.disabled = true;
      wrap.querySelector("#code")?.focus();
    } catch (e) {
      terr.hidden = false;
      terr.textContent = e.message;
    }
  };

  wrap.querySelector("#en").onclick = async () => {
    const terr = wrap.querySelector("#terr");
    terr.hidden = true;
    try {
      await api("/api/totp/enable", {
        method: "POST",
        body: JSON.stringify({ code: wrap.querySelector("#code").value.trim() }),
      });
      tvGo("/app");
    } catch (e) {
      terr.hidden = false;
      terr.textContent = e.message;
    }
  };

  bindSetupPage(wrap, "/onboard-2fa");
  app.appendChild(wrap);
}
