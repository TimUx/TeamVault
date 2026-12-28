// Setup wizard, login and onboarding.
// Classic script: all files in js/ and app.js share one global scope.

function renderWizard(app) {
  const steps = ["Willkommen", "Speicher", "Organisation", "Schlüsselschutz", "Wiederherstellung", "Abschluss"];
  const wrap = el(`<div><div class="steps" id="stepper"></div><div class="panel" id="panel"></div></div>`);
  app.appendChild(wrap);
  const paint = () => {
    wrap.querySelector("#stepper").innerHTML = steps.map((s, i) => `<span class="${i === state.step ? "on" : ""}" ${i === state.step ? 'aria-current="step"' : ""}>${i + 1}. ${s}</span>`).join("");
    const panel = wrap.querySelector("#panel");
    panel.innerHTML = "";
    panel.appendChild(stepView(paint));
    const title = panel.querySelector("h1");
    title.tabIndex = -1;
    title.focus();
  };
  paint();
}

function wizardError(panel, selector, message) {
  const err = panel.querySelector(".error");
  const field = panel.querySelector(selector);
  panel.querySelectorAll('[aria-invalid="true"]').forEach((previous) => {
    previous.removeAttribute("aria-invalid");
    previous.removeAttribute("aria-describedby");
    previous.removeEventListener("input", clearWizardError);
  });
  err.hidden = false;
  err.textContent = message;
  field.setAttribute("aria-invalid", "true");
  field.setAttribute("aria-describedby", err.id);
  field.focus();
  field.addEventListener("input", clearWizardError, { once: true });
}

function clearWizardError({ target }) {
  document.getElementById(target.getAttribute("aria-describedby")).hidden = true;
  target.removeAttribute("aria-invalid");
  target.removeAttribute("aria-describedby");
}

function stepView(repaint) {
  const d = state.draft;
  if (state.step === 0) {
    const n = el(`<div>
      <h1>Willkommen bei TeamVault</h1>
      ${insecureConnectionHtml()}
      ${hintBox("TeamVault entschlüsselt Ihre Einträge auf Ihrem Gerät. Schützen Sie trotzdem den Server, denn er liefert die Web-App aus. Sichern Sie den Entsperrschlüssel für die Serverkonfiguration getrennt von den Daten.")}
      ${hintBox("Das erste Administratorkonto funktioniert auch dann, wenn das Firmenverzeichnis ausfällt.")}
      <div class="row"><button class="btn-accent" type="button">Weiter</button></div>
    </div>`);
    n.querySelector("button").onclick = () => { state.step = 1; repaint(); };
    return n;
  }
  if (state.step === 1) {
    const n = el(`<div>
      <h1>Datenspeicher wählen</h1>
      <label for="backend">Speicherformat</label>
      <select id="backend"><option value="sqlite">SQLite</option><option value="json">JSON-Datei</option></select>
      <p class="hint">Für mehrere Benutzer empfehlen wir SQLite. JSON schreibt bei jeder Änderung die gesamte Datei neu. Konten, Gruppen und Protokolle enthalten lesbare Metadaten. Schützen Sie Datenträger und Sicherungen durch Verschlüsselung und eingeschränkte Zugriffsrechte.</p>
      <label for="dsn">Dateipfad auf dem Server (optional)</label>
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
      <h1>Organisation und lokales Administratorkonto</h1>
      <label for="tname">Name der Organisation</label><input id="tname" />
      <label for="tslug">Kürzel der Organisation</label><input id="tslug" placeholder="mein-team" />
      <label for="user">Benutzername des Administrators</label><input id="user" />
      <label for="disp">Anzeigename</label><input id="disp" />
      <label for="email">E-Mail</label><input id="email" type="email" />
      <label for="pw">Login-Passwort (${PASSWORD_POLICY})</label><input id="pw" type="password" autocomplete="new-password" minlength="16" data-strength data-strength-names="user,disp,email,tname,tslug" />
      <label for="pw2">Passwort wiederholen</label><input id="pw2" type="password" />
      <div class="error" id="err" role="alert" hidden></div>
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
      if (!d.tenant.name) return wizardError(n, "#tname", "Bitte geben Sie den Namen der Organisation ein.");
      if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(d.tenant.slug)) {
        return wizardError(n, "#tslug", "Verwenden Sie Kleinbuchstaben und Ziffern. Zwischen den Wörtern ist ein Bindestrich erlaubt.");
      }
      if (!d.admin.username) return wizardError(n, "#user", "Bitte geben Sie einen Benutzernamen ein.");
      if (!n.querySelector("#email").validity.valid) return wizardError(n, "#email", "Bitte prüfen Sie die E-Mail-Adresse.");
      const pwErr = localLoginPasswordError(d.admin.password, [d.admin.username, d.admin.display_name, d.admin.email, d.tenant.name, d.tenant.slug]);
      if (pwErr) return wizardError(n, "#pw", pwErr);
      if (d.admin.password !== d.admin.password2) return wizardError(n, "#pw2", "Die Passwörter stimmen nicht überein.");
      state.step = 3; repaint();
    };
    return n;
  }
  if (state.step === 3) {
    const n = el(`<div>
      <h1>Schutz des Master-Passworts</h1>
      ${hintBox("Argon2id schützt den Schlüssel Ihres Tresors auf dem Gerät. Wenn Ihre IT keine anderen Werte vorgibt, behalten Sie die empfohlenen Einstellungen bei.")}
      <label for="mem">Arbeitsspeicher (KiB)</label><input id="mem" type="number" min="19456" />
      <label for="time">Durchläufe</label><input id="time" type="number" min="2" />
      <label for="par">Parallele Rechenschritte</label><input id="par" type="number" min="1" />
      <p id="argErr" class="error" role="alert" hidden></p>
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
      for (const id of ["mem", "time", "par"]) {
        const input = n.querySelector("#" + id);
        if (!input.value || !input.validity.valid) {
          return wizardError(n, "#" + id, `Bitte geben Sie eine ganze Zahl ab ${input.min} ein.`);
        }
      }
      state.step = 4; repaint();
    };
    return n;
  }
  if (state.step === 4) {
    const n = el(`<div>
      <h1>Zugang wiederherstellen</h1>
      <label for="mode">Verfahren</label>
      <select id="mode">
        <option value="user_kit">Persönliches Wiederherstellungskit</option>
        <option value="admin_escrow">Wiederherstellung durch die Administration</option>
      </select>
      <label class="inline"><input id="escrow" type="checkbox" /> Schlüsselhinterlegung für die Administration erlauben</label>
      ${hintBox("Das persönliche Kit muss außerhalb des Tresors aufbewahrt werden. Für die Wiederherstellung durch die Administration richten Sie nach der Anmeldung einen gemeinsamen Schlüssel ein. Dafür müssen mindestens zwei Personen ihren Tresor eingerichtet haben.")}
      <div class="row">
        <button class="btn-ghost" type="button" data-b>Zurück</button>
        <button class="btn-accent" type="button" data-n>Weiter</button>
      </div>
    </div>`);
    n.querySelector("#mode").value = d.tenant.recovery_mode;
    const permission = n.querySelector("#escrow");
    const showPermission = () => {
      permission.disabled = n.querySelector("#mode").value === "admin_escrow";
      permission.checked = permission.disabled || d.tenant.escrow_allowed;
    };
    permission.onchange = () => { d.tenant.escrow_allowed = permission.checked; };
    n.querySelector("#mode").onchange = showPermission;
    showPermission();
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
    <h1>Einrichtung prüfen und abschließen</h1>
    ${hintBox("Den einmaligen Einrichtungscode finden Sie in der Server-Konsole oder in der Datei setup.token im Datenverzeichnis. Nach einer Unterbrechung kann der Server die vorgemerkte Einrichtung beim Neustart abschließen.")}
    <pre class="hint" id="sum"></pre>
    <label class="inline"><input id="require2fa" type="checkbox" /> 2FA für alle Benutzer verlangen (empfohlen)</label>
    <label class="inline"><input id="autoBackup" type="checkbox" /> Täglich automatisch ein Backup auf dem Server anlegen (empfohlen)</label>
    <label for="setup_token">Einrichtungscode</label>
    <input id="setup_token" type="password" autocomplete="off" />
    <div class="error" id="err" role="alert" hidden></div>
    <div class="ok" id="ok" role="status" hidden></div>
    <div class="row">
      <button class="btn-ghost" type="button" data-b>Zurück</button>
      <button class="btn-accent" type="button" data-n>Einrichten</button>
    </div>
  </div>`);
  n.querySelector("#sum").textContent = [
    "Organisation: " + d.tenant.name + " (" + d.tenant.slug + ")",
    "Administratorkonto: " + d.admin.username + (d.admin.email ? " · " + d.admin.email : ""),
    "Speicher: " + (d.storage.backend === "sqlite" ? "SQLite" : "JSON") + " · " + (d.storage.dsn || "Standardpfad"),
    "Argon2id: " + d.argon2.Memory + " KiB, " + d.argon2.Time + " Durchläufe, Parallelität " + d.argon2.Threads,
    "Wiederherstellung: " + (d.tenant.recovery_mode === "admin_escrow" ? "Administration" : "Persönliches Kit"),
    "Schlüsselhinterlegung: " + (d.tenant.escrow_allowed || d.tenant.recovery_mode === "admin_escrow" ? "erlaubt" : "aus"),
  ].join("\n");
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
    if (!d.setup_token) return wizardError(n, "#setup_token", "Bitte geben Sie den Einrichtungscode aus der Datei setup.token ein.");
    const buttons = n.querySelectorAll("button");
    buttons.forEach((button) => { button.disabled = true; });
    try {
      const body = {
        storage: d.storage,
        tenant: d.tenant,
        admin: { username: d.admin.username, display_name: d.admin.display_name, email: d.admin.email, password: d.admin.password },
        argon2: d.argon2,
        require_2fa: d.require_2fa !== false,
        auto_backup: d.auto_backup !== false,
      };
      await api("/api/setup/commit", {
        method: "POST",
        headers: { "X-TeamVault-Setup-Token": d.setup_token },
        body: JSON.stringify(body),
      });
      ok.hidden = false;
      d.admin.password = d.admin.password2 = d.setup_token = "";
      n.querySelector("#setup_token").value = "";
      ok.textContent = "Die Einrichtung ist abgeschlossen. Weiter zur Anmeldung …";
      setTimeout(() => { tvGo("/login"); }, 800);
    } catch (e) {
      buttons.forEach((button) => { button.disabled = false; });
      if (e.code === "invalid_setup_token") return wizardError(n, "#setup_token", e.message);
      err.hidden = false;
      err.tabIndex = -1;
      err.textContent = e.message;
      err.focus();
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
    <form id="loginStep1" method="post">
      ${insecureConnectionHtml()}
      ${hintBox("Login-Passwort oder Passkey. Zum Entschlüsseln des Vaults brauchen Sie weiterhin Ihr Master-Passwort.")}
      ${hintBox("Für die Wiederherstellung per Recovery-Kit ist eine Online-Anmeldung erforderlich. Danach öffnet sich im Entsperrbildschirm direkt der Recovery-Bereich.", { id: "loginRecoverHint", hidden: true })}
      <label for="user">Benutzername</label><input id="user" autocomplete="username" />
      <label for="pw">Passwort</label><input id="pw" type="password" autocomplete="current-password" />
      <label class="inline"><input id="rememberLogin" type="checkbox" /> Login merken (max. 90 Tage, Master-Passwort bleibt erforderlich)</label>
      <details id="orgBox" hidden>
        <summary>Organisation angeben</summary>
        <label for="org">Kürzel der Organisation</label>
        <input id="org" autocomplete="organization" autocapitalize="none" spellcheck="false" aria-describedby="orgHint" />
        <p class="hint" id="orgHint">Bei der ersten LDAP-Anmeldung oder bei gleichen Benutzernamen in mehreren Organisationen hilft das Kürzel Ihrer Organisation. Sie erhalten es von Ihrer IT.</p>
      </details>
      <div class="error login-err" role="alert" hidden></div>
      <div class="row">
        <button class="btn-accent" type="submit" id="doLogin">Anmelden</button>
        <button class="btn-ghost" type="button" id="doPasskey">Passkey</button>
      </div>
      <div class="row" id="ssoRow" hidden></div>
      <div id="offlineLogin" class="offline-login" hidden>
        <hr />
        ${hintBox("Ohne Netzwerk: gespeicherte Offline-Kopie mit Master-Passwort und dem eingerichteten Software- und/oder FIDO2-Key entsperren (kein Login, kein TOTP).")}
        <p class="error" id="offlineExpired" hidden role="alert"></p>
        <button class="btn-ghost btn-with-ico" type="button" id="doOffline">${btnLabel("unlock", "Offline entsperren")}</button>
      </div>
    </form>
    <form id="loginStepTenant" hidden>
      <p class="login-step-title">Organisation wählen</p>
      ${hintBox("Ihre Zugangsdaten passen zu mehreren Organisationen.")}
      <label for="slug">Organisation</label>
      <select id="slug"></select>
      <div class="error login-err" role="alert" hidden></div>
      <div class="row">
        <button class="btn-accent" type="submit">Weiter</button>
        <button class="btn-ghost" type="button" id="tenantBack">Zurück</button>
      </div>
    </form>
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
  const stepTenant = n.querySelector("#loginStepTenant");
  const orgBox = n.querySelector("#orgBox");
  const orgInput = n.querySelector("#org");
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
    stepTenant.hidden = true;
    step2.hidden = false;
    setLoginErr("");
    totpCtrl.clear();
  }

  function showStep1() {
    pendingLoginToken = "";
    step2.hidden = true;
    stepTenant.hidden = true;
    step1.hidden = false;
    setLoginErr("");
    totpCtrl.clear();
    n.querySelector("#pw").focus();
  }

  if (ssoReturn.get("sso")) showTotpStep(ssoReturn.get("sso"));
  else if (ssoError) setLoginErr(ssoErrorText(ssoError));

  function showTenantStep(res) {
    n.querySelector("#pw").value = "";
    pendingLoginToken = res.login_token;
    slugSel.replaceChildren(...res.tenants.map((t) => new Option(t.name === t.slug ? t.name : `${t.name} (${t.slug})`, t.slug)));
    let last = "";
    try { last = localStorage.getItem("tv-tenant-slug") || ""; } catch (_) {}
    if (res.tenants.some((t) => t.slug === last)) slugSel.value = last;
    step1.hidden = true;
    stepTenant.hidden = false;
    setLoginErr("");
    slugSel.focus();
  }

  async function finishAuth(res) {
    if (res.needs_tenant) {
      showTenantStep(res);
      return;
    }
    if (res.needs_totp && res.login_token) {
      showTotpStep(res.login_token);
      return;
    }
    n.querySelector("#pw").value = "";
    tvGo(pendingSetupPage(res) || (recoveryIntent ? "/app?recover=1" : "/app"));
  }
  const orgSlug = () => (orgBox.hidden || !orgBox.open ? "" : orgInput.value.trim().toLowerCase());
  (async () => {
    try {
      const options = await api("/api/auth/options");
      orgBox.hidden = !options.several_tenants || !options.directory_hint;
      paintSSO(options.sso);
    } catch (e) {
      const problem = await offlineCopyProblem();
      setLoginErr(e.message + " " + (problem || "Sie können die Offline-Kopie auf diesem Gerät entsperren."));
    }
  })();
  function paintSSO(list) {
    const row = n.querySelector("#ssoRow");
    row.hidden = !list.length;
    row.replaceChildren(...list.map((t) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-ghost";
      const unique = list.filter((x) => x.label === t.label).length === 1;
      btn.textContent = unique ? t.label : `${t.label} (${t.slug})`;
      btn.onclick = () => {
        const q = new URLSearchParams({ tenant: t.slug });
        if (n.querySelector("#rememberLogin").checked) q.set("remember", "1");
        if (recoveryIntent) q.set("recover", "1");
        location.href = tvPath("/api/auth/oidc/start") + "?" + q;
      };
      return btn;
    }));
  }
  const loginButton = n.querySelector("#doLogin");
  step1.onsubmit = async (ev) => {
    ev.preventDefault();
    if (loginButton.disabled) return;
    loginButton.disabled = true;
    setLoginErr("");
    const org = orgSlug();
    try {
      const res = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          tenant_slug: org,
          username: n.querySelector("#user").value.trim(),
          password: n.querySelector("#pw").value,
          remember_login: n.querySelector("#rememberLogin").checked,
        }),
      });
      await finishAuth(res);
    } catch (e) {
      const hint = e.code === "invalid_credentials" && !orgBox.hidden && !org
        ? " Bei LDAP können Sie unter „Organisation angeben“ das Kürzel Ihrer Organisation eintragen." : "";
      setLoginErr(e.message + hint);
    } finally {
      loginButton.disabled = false;
    }
  };
  stepTenant.onsubmit = async (ev) => {
    ev.preventDefault();
    setLoginErr("");
    const slug = slugSel.value;
    try {
      const res = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ login_token: pendingLoginToken, tenant_slug: slug }),
      });
      try { localStorage.setItem("tv-tenant-slug", slug); } catch (_) {}
      await finishAuth(res);
    } catch (e) {
      showStep1();
      setLoginErr(`${e.message}. Bitte noch einmal anmelden.`);
    }
  };
  n.querySelector("#tenantBack").onclick = showStep1;
  n.querySelector("#doPasskey").onclick = async () => {
    setLoginErr("");
    try {
      if (!window.PublicKeyCredential) throw new Error("Passkeys werden von diesem Browser nicht unterstützt");
      const tenant = orgSlug();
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
      await finishAuth(res);
    } catch (e) {
      // The server does not tell whether the account has a passkey.
      setLoginErr(e.name === "NotAllowedError" || e.code === "passkey_verification_failed"
        ? "Passkey-Anmeldung abgebrochen, oder für dieses Konto gibt es auf diesem Gerät keinen Passkey. Sie können sich mit dem Login-Passwort anmelden."
        : e.message);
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
      await finishAuth(res);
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

function forgottenMasterText(recoveryMode) {
  const nobody = "Niemand kann dieses Passwort zurücksetzen, auch die IT nicht. ";
  return nobody + (recoveryMode === "admin_escrow"
    ? "Haben Sie es vergessen, kommen Sie nur auf Antrag wieder an Ihre Einträge: Die Administration und mehrere Verwahrer müssen zustimmen. Das geht erst, wenn Ihre Organisation dafür einen Escrow-Schlüssel hat."
    : "Haben Sie es vergessen, hilft nur das Recovery-Kit aus dem nächsten Schritt. Fehlt auch das, sind Ihre Einträge verloren.");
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

  /** What happens if the password is forgotten, before it is chosen. */
  function paintForgottenHint() {
    const box = panel.querySelector("#obForgotten");
    if (!box) return;
    box.hidden = !account; // depends on the organisation
    if (account) setHintBox(box, forgottenMasterText(account.recovery_mode));
  }

  function renderPasswordStep() {
    setStepper(1, account?.recovery_mode === "admin_escrow");
    panel.innerHTML = `
      <h1>Vault-Onboarding</h1>
      ${hintBox("Legen Sie Ihr persönliches Master-Passwort fest. Es ist ein anderes als Ihr Login-Passwort, wird nur im Browser verwendet, und der Server sieht es nie.")}
      ${hintBox("", { id: "obForgotten" })}
      <label for="mpw">Master-Passwort (${MASTER_PASSWORD_POLICY})</label>
      <input id="mpw" type="password" autocomplete="new-password" minlength="16" data-strength />
      <label for="mpw2">Wiederholen</label>
      <input id="mpw2" type="password" autocomplete="new-password" minlength="16" />
      <div class="error" id="err" role="alert" hidden></div>
      <div class="row onboard-actions">
        <button class="btn-accent" type="button" id="doOnboard">Schlüssel erzeugen</button>
      </div>`;
    paintForgottenHint();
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
        recovery_mode: me.recovery_mode,
        public_key_b64: TVCrypto.b64enc(id.publicKey),
        encrypted_private_key_b64: TVCrypto.b64enc(id.sealedPrivateKey),
        encrypted_private_key_nonce_b64: TVCrypto.b64enc(id.nonce),
        salt_b64: TVCrypto.b64enc(id.salt),
        argon2: params,
      };
      let kitB64 = "";
      let kitText = "";
      const escrowMode = me.recovery_mode === "admin_escrow";
      let noEscrowKey = false;
      if (escrowMode) {
        // The copy follows with the first unlock, once the user has confirmed the key.
        noEscrowKey = !(await api("/api/vault/status")).has_escrow_pubkey;
      } else {
        const kit = TVCrypto.randomKitSecret();
        const sealed = await TVCrypto.sealWithRecoveryKit(id.secretKey, kit, params);
        body.encrypted_private_key_recovery_b64 = TVCrypto.b64enc(sealed.sealed);
        body.recovery_nonce_b64 = TVCrypto.b64enc(sealed.nonce);
        body.recovery_salt_b64 = TVCrypto.b64enc(sealed.salt);
        kitB64 = TVCrypto.b64enc(kit);
        kitText =
          "TeamVault Recovery-Kit\n" +
          "Bewahren Sie diese Datei sicher und außerhalb von TeamVault auf, am besten ausgedruckt.\n" +
          "Ohne Kit und ohne Master-Passwort sind Secrets verloren.\n\n" +
          kitB64 + "\n";
        kit.fill(0);
      }
      id.secretKey.fill(0);
      await api("/api/vault/onboard", { method: "POST", body: JSON.stringify(body) });
      renderDoneStep({ escrowMode, noEscrowKey, kitB64, kitText });
    } catch (e) {
      btn.disabled = false;
      btn.textContent = "Schlüssel erzeugen";
      err.hidden = false;
      err.textContent = e.message;
    }
  }

  function renderDoneStep({ escrowMode, noEscrowKey, kitB64, kitText }) {
    setStepper(2, escrowMode);
    const kitSection = escrowMode ? "" : `
      <h2>Recovery-Kit sichern</h2>
      ${hintBox("Dieses Kit wird nur einmal angezeigt. Ohne Kit und ohne Master-Passwort sind Ihre Secrets nicht wiederherstellbar.")}
      <ol class="onboard-checklist">
        <li>Recovery-Kit <strong>kopieren</strong> oder als Datei <strong>herunterladen</strong></li>
        <li><strong>Außerhalb von TeamVault</strong> aufbewahren, am besten ausgedruckt an einem verschlossenen Ort. In TeamVault selbst kommen Sie im Notfall nicht daran.</li>
        <li>Unten bestätigen und zur App wechseln</li>
      </ol>
      <code class="mono onboard-kit" id="kitval"></code>
      <div class="row onboard-kit-actions">
        <button class="btn-ghost" type="button" id="kitCopy">In Zwischenablage kopieren</button>
        <button class="btn-ghost" type="button" id="kitDl">Als .txt herunterladen</button>
      </div>
      <label class="inline onboard-confirm"><input id="kitSaved" type="checkbox" /> Ich habe das Recovery-Kit außerhalb von TeamVault gesichert</label>`;
    panel.innerHTML = `
      <h1>Vault eingerichtet</h1>
      <div class="onboard-success">
        <strong>Schlüssel wurden erfolgreich erzeugt.</strong>
        ${noEscrowKey
          ? hintBox("Merken Sie sich Ihr Master-Passwort gut: Eine Wiederherstellung ist noch nicht möglich, weil Ihre Organisation noch keinen Escrow-Schlüssel hat. Sobald es ihn gibt, bietet TeamVault nach dem Entsperren an, Ihren Vault dafür zu hinterlegen.")
          : escrowMode
          ? hintBox("Nach dem ersten Entsperren bietet TeamVault an, Ihren Vault-Schlüssel für den Notfall zu hinterlegen. Vergleichen Sie dazu den Fingerabdruck des Escrow-Schlüssels mit Ihrer Administration. Erst danach ist eine Wiederherstellung möglich: Haben Sie Ihr Master-Passwort vergessen, beantragen Sie im Entsperrbildschirm die Wiederherstellung. Die Administration und die Verwahrer der Escrow-Shares müssen zustimmen.")
          : hintBox("Bevor Sie fortfahren, sichern Sie bitte Ihr Recovery-Kit.")}
      </div>
      ${kitSection}
      <div class="error" id="err" role="alert" hidden></div>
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

  // Bookmarks and older links open this page directly.
  api("/api/me").then((me) => {
    account = me;
    const page = pendingSetupPage(me);
    if (page && page !== "/onboard") { tvGo(page); return; }
    setStepper(1, me.recovery_mode === "admin_escrow");
    paintForgottenHint();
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
        <label for="code">Code bestätigen</label><input id="code" inputmode="numeric" autocomplete="one-time-code" />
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
