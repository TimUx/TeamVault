// Administration: settings, connections, audit log, instance backups.
// Classic script: all files in js/ and app.js share one global scope.

function setupAdmin(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, {
    refreshAdmin,
    loadAudit,
  });

  async function paintAdminSystem(ov) {
    const box = n.querySelector("#sysOverview");
    const verEl = n.querySelector("#sysVersion");
    if (!box) return;
    try {
      const about = await loadAboutInfo();
      if (verEl) verEl.textContent = formatAboutLine(about);
    } catch (_) {
      if (verEl) verEl.textContent = "—";
    }
    if (isAuditorOnly()) {
      box.innerHTML = "<p class=\"hint\">Als Auditor haben Sie nur Lesezugriff auf das Audit-Log.</p>";
      return;
    }
    if (!ov) {
      box.innerHTML = "<p class=\"hint\">Keine Systemdaten geladen.</p>";
      return;
    }
    const storage = ov.storage || {};
    const rows = [
      ["Storage-Backend", storage.backend || "—", null],
      ["Vault", ov.vault_ok ? "OK" : "Fehler", ov.vault_ok],
      ["Vault-Detail", ov.vault_detail || "—", null],
      ["LDAP", ov.ldap_enabled ? `aktiv (${ov.ldap_host})` : "aus", ov.ldap_enabled ? true : null],
      ["SMTP", ov.mail_enabled ? "aktiv" : "aus", ov.mail_enabled ? true : null],
      ["Tenants", String(ov.tenant_count ?? "—"), null],
      ["Initialisiert", ov.initialized ? "ja" : "nein", ov.initialized ? true : null],
    ];
    box.innerHTML = rows.map(([label, value, ok]) => {
      const valCls = ok === true ? "dd-ok" : ok === false ? "dd-err" : "";
      return `<div class="system-row"><dt>${ui.escHtml(label)}</dt><dd class="${valCls}">${ui.escHtml(value)}</dd></div>`;
    }).join("");
  }

  async function refreshAdmin() {
    if (isAuditorOnly()) {
      try {
        await loadAudit();
      } catch (e) {
        n.querySelector("#alist").innerHTML = `<p class="hint">${ui.escHtml(e.message)}</p>`;
      }
      await paintAdminSystem(null);
      return;
    }
    const platformRequirement = n.querySelector("#platform_offline_requirement");
    const tenantRequirement = n.querySelector("#tenant_offline_requirement");
    const platformPolicySave = n.querySelector("#policy_save");
    const tenantPolicySave = n.querySelector("#tenant_policy_save");
    platformRequirement.disabled = true;
    tenantRequirement.disabled = true;
    platformPolicySave.disabled = true;
    tenantPolicySave.disabled = true;
    const users = await api("/api/admin/users");
    ui.paintUsersList(users);
    const groups = await api("/api/admin/groups");
    vault.groups = groups;
    ui.paintGroupsWorkspace(users, groups);
    await ui.refreshGroupShareUI();

    if (isPlatformAdmin()) {
      const ov = await api("/api/admin/overview");
      vault.adminOverview = ov;
      await paintAdminSystem(ov);
      const trust = await api("/api/admin/trust");
      n.querySelector("#trust_ca_pem").value = trust.ca_cert_pem || "";
      n.querySelector("#trust_ca_file").value = "";
      paintTrustCAStatus();
      try {
        const pa = await api("/api/admin/public-access");
        n.querySelector("#pa_base").value = pa.configured_base_path || "";
        n.querySelector("#pa_url").value = pa.configured_public_url || "";
        n.querySelector("#pa_trust").checked = !!(pa.configured_trust_fwd ?? pa.trust_forwarded);
        n.querySelector("#pa_prefix").checked = !!pa.use_forwarded_prefix;
        const envOv = pa.env_overrides || {};
        const hint = n.querySelector("#pa_env_hint");
        if (hint) hint.hidden = !(envOv.base_path || envOv.trust_forwarded);
        const eff = n.querySelector("#pa_effective");
        if (eff) {
          eff.textContent = `Aktiv: ${pa.public_url || "—"} · Pfad ${pa.base_path || "/"} · Proxy-Header ${pa.trust_forwarded ? "ja" : "nein"}`;
        }
      } catch (_) {}
      const mail = await api("/api/admin/mail");
      n.querySelector("#mail_en").checked = !!mail.enabled;
      n.querySelector("#mail_host").value = mail.host || "";
      n.querySelector("#mail_port").value = mail.port || "";
      n.querySelector("#mail_from").value = mail.from || "";
      n.querySelector("#mail_user").value = mail.username || "";
      const cryptoP = await api("/api/admin/crypto");
      n.querySelector("#arg_mem").value = cryptoP.Memory || cryptoP.memory || 65536;
      n.querySelector("#arg_time").value = cryptoP.Time || cryptoP.time || 3;
      n.querySelector("#arg_threads").value = cryptoP.Threads || cryptoP.threads || 1;
      try {
        const presets = await api("/api/crypto/presets");
        const row = n.querySelector("#presetRow");
        row.innerHTML = (presets.presets || []).map((p) =>
          `<button type="button" class="btn-ghost btn-sm" data-preset="${p.id}">${p.label}</button>`
        ).join("");
        row.querySelectorAll("[data-preset]").forEach((btn) => {
          btn.onclick = () => {
            const p = (presets.presets || []).find((x) => x.id === btn.dataset.preset);
            if (!p) return;
            n.querySelector("#arg_mem").value = p.memory_kib;
            n.querySelector("#arg_time").value = p.time;
            n.querySelector("#arg_threads").value = p.threads;
          };
        });
      } catch (_) {}
      const pol = await api("/api/admin/policy");
      n.querySelector("#totp_req").checked = !!pol.totp_required;
      n.querySelector("#admin_env_only").checked = !!pol.admin_secrets_envelope_only;
      const offlineCache = n.querySelector("#offline_cache");
      if (offlineCache) offlineCache.checked = pol.offline_cache_allowed !== false;
      fillClientPolicy(pol);
      await fillMinVersion(pol);
      const platformError = n.querySelector("#platform_offline_error");
      if (isOfflineKeyRequirement(pol.offline_key_requirement)) {
        platformRequirement.value = pol.offline_key_requirement;
        platformRequirement.disabled = false;
        platformPolicySave.disabled = false;
        platformError.hidden = true;
      } else {
        platformError.textContent = "Offline-Schlüsselrichtlinie fehlt oder wird nicht unterstützt. Server und Client aktualisieren.";
        platformError.hidden = false;
      }
      const cliInt = n.querySelector("#admin_cli_integration");
      if (cliInt) cliInt.checked = !!pol.cli_integration_enabled;
      const desktopInt = n.querySelector("#admin_desktop_integration");
      if (desktopInt) desktopInt.checked = !!pol.desktop_integration_enabled;
      const keys = await api("/api/admin/api-keys");
      n.querySelector("#klist").innerHTML = keys.map((k) => {
        const scopeLabel = k.legacy_no_scopes ? "alter Key, nur lesen" : (k.scopes || []).map((x) => ({ read: "Lesen", vault: "Secrets ändern", admin: "Administration" })[x] || x).join(", ") || "?";
        const expired = k.expires_at && new Date(k.expires_at) <= new Date();
        const validity = k.revoked ? "widerrufen"
          : !k.expires_at ? "läuft nie ab"
            : `${expired ? "abgelaufen am" : "gültig bis"} ${new Date(k.expires_at).toLocaleDateString("de-DE")}`;
        return `<div class="list-row"><span>${escapeHtml(k.name)} (${escapeHtml(scopeLabel)}) · ${escapeHtml(validity)}</span>` +
        (!k.revoked ? `<button class="btn-ghost btn-icon btn-icon-sm" data-kr="${escapeHtml(k.id)}" type="button" title="API-Key widerrufen" aria-label="API-Key widerrufen">${icon("lock")}</button>` : "") + `</div>`;
      }).join("") || "<p class='hint'>Keine Keys</p>";
      n.querySelector("#klist").querySelectorAll("[data-kr]").forEach((btn) => {
        btn.onclick = async () => {
          await api("/api/admin/api-keys/" + btn.dataset.kr + "/revoke", { method: "POST", body: "{}" });
          await refreshAdmin();
        };
      });
      n.querySelector("#plat").hidden = false;
      const platLink = n.querySelector(".platform-link");
      if (platLink) platLink.hidden = false;
      const tenants = await api("/api/admin/tenants");
      n.querySelector("#tlist").innerHTML = tenants.map((t) => {
        const off = t.status === "disabled";
        const label = `${t.name} (${t.slug}) · ${off ? "deaktiviert" : "aktiv"}${t.current ? " · eigener Tenant" : ""}`;
        const action = off ? "aktivieren" : "deaktivieren";
        return `<div class="list-row"><span>${escapeHtml(label)}</span>` +
          (t.current ? "" : `<button class="btn-ghost btn-sm" data-tenant="${escapeHtml(t.id)}" type="button" aria-label="Tenant ${escapeHtml(t.name)} ${action}">${off ? "Aktivieren" : "Deaktivieren"}</button>`) + `</div>`;
      }).join("");
      n.querySelector("#tlist").querySelectorAll("[data-tenant]").forEach((btn) => {
        const t = tenants.find((x) => x.id === btn.dataset.tenant);
        btn.onclick = async () => {
          const err = n.querySelector("#aerr"); err.hidden = true;
          try {
            if (t.status !== "disabled") {
              const typed = prompt(`Tenant „${t.name}“ deaktivieren? Alle Benutzer dieses Tenants werden sofort abgemeldet und können sich nicht mehr anmelden, bis er wieder aktiviert wird. Die Daten bleiben erhalten.\n\nZum Bestätigen den Slug ${t.slug} eingeben:`);
              if (typed === null) return;
              if (typed.trim().toLowerCase() !== t.slug.toLowerCase()) throw new Error("Slug stimmt nicht überein. Der Tenant wurde nicht deaktiviert.");
            }
            await api(`/api/admin/tenants/${encodeURIComponent(t.id)}/${t.status === "disabled" ? "enable" : "disable"}`, { method: "POST", body: "{}" });
            await refreshAdmin();
          } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
        };
      });
    } else {
      await paintAdminSystem(null);
    }

    try {
      const tenantSettings = await api("/api/admin/tenant/settings");
      const tenantTotp = n.querySelector("#tenant_totp_req");
      const tenantHint = n.querySelector("#tenant_totp_hint");
      if (tenantTotp) {
        tenantTotp.checked = !!tenantSettings.totp_required;
        tenantTotp.disabled = !!tenantSettings.totp_locked_by_platform;
      }
      if (tenantHint) {
        tenantHint.innerHTML = tenantSettings.totp_locked_by_platform
          ? "2FA ist auf Plattform-Ebene verpflichtend und für alle Tenants aktiv."
          : "2FA kann für diesen Tenant individuell aktiviert oder deaktiviert werden.";
      }
      if (![tenantSettings.tenant_offline_key_requirement, tenantSettings.platform_offline_key_requirement,
        tenantSettings.offline_key_requirement].every(isOfflineKeyRequirement)) {
        throw new Error("Offline-Schlüsselrichtlinie fehlt oder wird nicht unterstützt. Server und Client aktualisieren.");
      }
      tenantRequirement.value = tenantSettings.tenant_offline_key_requirement;
      tenantRequirement.disabled = false;
      tenantPolicySave.disabled = false;
      n.querySelector("#tenant_offline_hint").textContent =
        `Plattform: ${offlineRequirementLabel(tenantSettings.platform_offline_key_requirement)}. ` +
        `Aktuell wirksam: ${offlineRequirementLabel(tenantSettings.offline_key_requirement)}. ` +
        "Die Plattformvorgabe bleibt immer verpflichtend.";
    } catch (e) {
      n.querySelector("#tenant_offline_hint").textContent = `Tenant-Policy konnte nicht geladen werden: ${e.message}`;
    }

    const ldap = await api("/api/admin/ldap");
    n.querySelector("#ldap_en").checked = !!ldap.enabled;
    const ldapImport = n.querySelector("#ldapUserImport");
    if (ldapImport) ldapImport.hidden = !ldap.enabled;
    n.querySelector("#ldap_host").value = ldap.host || "";
    n.querySelector("#ldap_port").value = ldap.port || "";
    const ldapPort = Number(ldap.port) || 0;
    n.querySelector("#ldap_tls").checked = !(ldap.host && ldapPort === 389 && !ldap.use_tls);
    n.querySelector("#ldap_base").value = ldap.base_dn || "";
    n.querySelector("#ldap_bind").value = ldap.bind_dn || "";
    n.querySelector("#ldap_filter").value = ldap.user_filter || "";
    n.querySelector("#ldap_skip_tls").checked = !!ldap.insecure_skip_verify;
    const sso = await api("/api/admin/oidc");
    n.querySelector("#sso_en").checked = !!sso.enabled;
    n.querySelector("#sso_auto").checked = !!sso.auto_provision;
    for (const [id, value] of Object.entries({
      redirect: sso.redirect_uri, issuer: sso.issuer, client: sso.client_id, label: sso.label,
      claim: sso.username_claim, domains: (sso.allowed_domains || []).join(", "), secret: "",
    })) n.querySelector("#sso_" + id).value = value || "";
    const th = n.querySelector("#ldap_trust_hint");
    if (th) {
      if (isPlatformAdmin()) {
        const trust = vault.adminOverview ? { present: !!vault.adminOverview.ldap_enabled } : { present: false };
        th.textContent = trust.present
          ? "Zentrale Firmen-CA aktiv."
          : "Keine zentrale Firmen-CA — LDAPS prüft gegen System-CAs. Unter Firmen-CA hinterlegen.";
      } else {
        th.textContent = "Firmen-CA und SMTP werden vom Plattform-Administrator verwaltet.";
      }
    }
    try {
      const me = vault.me;
      if (me?.recovery_mode) n.querySelector("#rec_mode").value = me.recovery_mode;
    } catch (_) {}
    await loadAudit();
    ui.syncAdminNavVisibility();
  }

  async function loadAudit() {
    const raw = await api("/api/admin/audit");
    renderAuditList(Array.isArray(raw) ? raw : (raw.items || []));
  }

  function auditGroupRef(id, meta) {
    return `Gruppe ${meta.group_name || (vault.groups || []).find((g) => g.id === id)?.name || id || "—"}`;
  }

  function auditUserRef(id) {
    return (vault.adminUsers || []).find((u) => u.id === id)?.username || id || "—";
  }

  function auditActorLabel(entry) {
    const meta = entry?.metadata && typeof entry.metadata === "object" ? entry.metadata : {};
    return meta.actor_username || entry.actor_username || entry.actor_id || "—";
  }

  function auditUserList(meta) {
    const names = Array.isArray(meta?.recipient_usernames) ? meta.recipient_usernames.filter(Boolean) : [];
    if (names.length) return names.join(", ");
    const ids = Array.isArray(meta?.recipient_user_ids) ? meta.recipient_user_ids.filter(Boolean) : [];
    return ids.join(", ");
  }

  function auditSecretRef(id) {
    const title = vault.secretsCache.find((it) => it.id === id)?._title;
    return title ? `Secret „${title}“` : `Secret ${id}`;
  }

  function auditSummary(entry) {
    const actor = auditActorLabel(entry);
    const meta = entry?.metadata && typeof entry.metadata === "object" ? entry.metadata : {};
    if (entry.action === "vault.onboard") {
      return `${actor} hat den eigenen Vault eingerichtet.`;
    }
    if (entry.action === "secret.share_group" && meta.share_mode === "catch_up") {
      const users = auditUserList(meta);
      const group = auditGroupRef(meta.group_id, meta);
      const detail = users ? ` für ${users}` : "";
      return `${actor} hat den Zugriff${detail} über ${group} automatisch ergänzt (${auditSecretRef(entry.resource_id)}).`;
    }
    if (entry.action === "secret.share_group") {
      const users = auditUserList(meta);
      const group = auditGroupRef(meta.group_id, meta);
      const detail = users ? ` für ${users}` : "";
      return `${actor} hat eine Gruppenfreigabe${detail} für ${group} geändert (${auditSecretRef(entry.resource_id)}).`;
    }
    const target = meta.target_username || entry.resource_id;
    const secret = auditSecretRef(entry.resource_id);
    const roles = (list) => (Array.isArray(list) ? list.join(", ") : "—");
    const from = entry.ip ? ` von ${entry.ip}` : "";
    const reasons = {
      password: "falsches Passwort", totp: "falscher 2FA-Code", passkey: "Passkey nicht bestätigt",
      disabled: "Konto gesperrt", unknown_user: "unbekannter Benutzer",
      sso: "SSO-Antwort ungültig", sso_name_taken: "SSO-Benutzername schon vergeben",
    };
    switch (entry.action) {
      case "auth.login": return `${actor} hat sich${meta.method === "sso" ? " über SSO" : ""} angemeldet${from}.`;
      case "auth.login_failed": return `Anmeldung fehlgeschlagen: ${actor}${from} (${reasons[meta.reason] || meta.reason || "—"}).`;
      case "auth.ldap_provision": return `${actor} wurde bei der ersten LDAP-Anmeldung angelegt.`;
      case "auth.sso_provision": return `${actor} wurde bei der ersten SSO-Anmeldung angelegt.`;
      case "account.sso_link": return `${actor} hat das Konto mit SSO verknüpft.`;
      case "account.sso_unlink": return `${actor} hat die SSO-Verknüpfung entfernt.`;
      case "admin.oidc.update": return `${actor} hat SSO eingerichtet (${meta.issuer || "—"}, ${meta.enabled ? "aktiv" : "aus"}).`;
      case "admin.oidc.delete": return `${actor} hat die SSO-Einstellungen gelöscht.`;
      case "account.password_change": return `${actor} hat das eigene Login-Passwort geändert.`;
      case "account.totp_enable": return `${actor} hat 2FA eingerichtet.`;
      case "account.reauth_failed": return `${actor}: Bestätigung der Identität fehlgeschlagen${from}.`;
      case "admin.ldap.connection_save": return `${actor} hat die LDAP-Verbindung zu ${meta.host || "—"} gespeichert.`;
      case "admin.ldap.connection_delete": return `${actor} hat die LDAP-Verbindung zu ${meta.host || "—"} gelöscht.`;
      case "admin.ldap.sync_disable": return `LDAP-Sync hat Benutzer ${target} gesperrt.`;
      case "setup.commit": return `${actor} hat TeamVault eingerichtet.`;
      case "secret.create": return `${actor} hat ${secret} angelegt.`;
      case "secret.update": return `${actor} hat ${secret} geändert.`;
      case "secret.delete": return `${actor} hat ein Secret in den Papierkorb verschoben (${entry.resource_id}).`;
      case "secret.restore": return `${actor} hat ${secret} aus dem Papierkorb wiederhergestellt.`;
      case "secret.purge": return meta.reason === "retention"
        ? `Secret nach Ablauf der Frist endgültig gelöscht (${entry.resource_id}).`
        : `${actor} hat ein Secret endgültig gelöscht (${entry.resource_id}).`;
      case "admin.tenant.create": return `${actor} hat einen Tenant angelegt (${entry.resource_id}).`;
      case "admin.tenant.disable": return `${actor} hat einen Tenant deaktiviert (${entry.resource_id}).`;
      case "admin.tenant.enable": return `${actor} hat einen Tenant wieder aktiviert (${entry.resource_id}).`;
      case "admin.backup.restore": return `${actor} hat die Instanz aus einem Backup wiederhergestellt.`;
      case "admin.backup.create": return `${actor} hat ein Instanz-Backup auf dem Server angelegt.`;
      case "admin.user.totp_reset": return `${actor} hat die 2FA von ${target} zurückgesetzt.`;
      case "secret.share": return `${actor} hat die Freigaben von ${secret} geändert.`;
      case "secret.key_rotated": return `${actor} hat ${secret} neu verschlüsselt.`;
      case "vault.change_master": return `${actor} hat das eigene Master-Passwort geändert.`;
      case "webauthn.register": return `${actor} hat einen Passkey angelegt.`;
      case "webauthn.delete": return `${actor} hat einen Passkey gelöscht.`;
      case "admin.group.create": return `${actor} hat ${auditGroupRef(entry.resource_id, meta)} angelegt.`;
      case "admin.group.update": return `${actor} hat ${auditGroupRef(entry.resource_id, meta)} geändert.`;
      case "admin.group.member_add": return `${actor} hat ${auditUserRef(meta.user_id)} zu ${auditGroupRef(entry.resource_id, meta)} hinzugefügt.`;
      case "group.member_remove": return `${actor} hat ein Mitglied aus ${auditGroupRef(entry.resource_id, meta)} entfernt.`;
      case "admin.group.delete": return `${actor} hat eine Gruppe gelöscht (${entry.resource_id}).`;
      case "admin.apikey.create": return `${actor} hat einen API-Key erzeugt.`;
      case "admin.apikey.revoke": return `${actor} hat einen API-Key widerrufen.`;
      case "admin.user.create": return `${actor} hat Benutzer ${target} angelegt.`;
      case "admin.user.update": return `${actor} hat Benutzer ${target} bearbeitet.`;
      case "admin.user.disable": return `${actor} hat Benutzer ${target} gesperrt.`;
      case "admin.user.password_reset": return `${actor} hat das Login-Passwort von ${target} zurückgesetzt.`;
      case "admin.user.roles": return `${actor} hat die Rollen von ${target} geändert: ${roles(meta.old_roles)} → ${roles(meta.roles)}.`;
    }
    return `${entry.action} · ${actor} · ${entry.resource_type}/${entry.resource_id}`;
  }

  function renderAuditList(items) {
    const box = n.querySelector("#alist");
    if (!box) return;
    box.innerHTML = items.map((e) =>
      `<div>${escapeHtml(new Date(e.created_at).toLocaleString("de-DE"))} · ${escapeHtml(auditSummary(e))}</div>`
    ).join("") || "<p>Keine Events</p>";
  }
  function ldapFormPayload() {
    return {
      enabled: n.querySelector("#ldap_en").checked,
      host: n.querySelector("#ldap_host").value.trim(),
      port: Number(n.querySelector("#ldap_port").value) || 0,
      base_dn: n.querySelector("#ldap_base").value.trim(),
      bind_dn: n.querySelector("#ldap_bind").value.trim(),
      bind_password: n.querySelector("#ldap_pw").value || "***",
      user_filter: n.querySelector("#ldap_filter").value.trim(),
      use_tls: n.querySelector("#ldap_tls").checked,
      insecure_skip_verify: n.querySelector("#ldap_skip_tls").checked,
    };
  }
  function paintTrustCAStatus() {
    const pem = (n.querySelector("#trust_ca_pem").value || "").trim();
    const st = n.querySelector("#trust_ca_status");
    if (!st) return;
    if (!pem) {
      st.textContent = "Kein Firmen-CA hinterlegt — ausgehende TLS-Verbindungen (LDAP, SMTP, …) prüfen gegen System-CAs.";
      return;
    }
    const blocks = pem.split("-----BEGIN CERTIFICATE-----").length - 1;
    st.textContent = blocks > 0
      ? `CA hinterlegt (${blocks} Zertifikat${blocks === 1 ? "" : "e"}, ${pem.length} Zeichen). Gilt instanzweit.`
      : "Text enthält kein PEM-Zertifikat (erwartet -----BEGIN CERTIFICATE-----).";
  }
  n.querySelector("#trust_ca_file").onchange = async (ev) => {
    const f = ev.target.files && ev.target.files[0];
    if (!f) return;
    n.querySelector("#trust_ca_pem").value = (await f.text()).trim();
    paintTrustCAStatus();
  };
  n.querySelector("#trust_ca_pem").oninput = paintTrustCAStatus;
  n.querySelector("#trust_ca_clear").onclick = () => {
    n.querySelector("#trust_ca_pem").value = "";
    n.querySelector("#trust_ca_file").value = "";
    paintTrustCAStatus();
  };
  n.querySelector("#trust_ca_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await api("/api/admin/trust", {
        method: "PUT",
        body: JSON.stringify({ ca_cert_pem: n.querySelector("#trust_ca_pem").value.trim() }),
      });
      await refreshAdmin();
      err.hidden = false; err.style.color = "var(--color-ok)"; err.textContent = "Firmen-CA gespeichert";
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  n.querySelector("#pa_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await api("/api/admin/public-access", {
        method: "PUT",
        body: JSON.stringify({
          base_path: n.querySelector("#pa_base").value.trim(),
          public_url: n.querySelector("#pa_url").value.trim(),
          trust_forwarded: n.querySelector("#pa_trust").checked,
          use_forwarded_prefix: n.querySelector("#pa_prefix").checked,
        }),
      });
      err.hidden = false; err.style.color = "var(--color-ok)";
      err.textContent = "Zugriffseinstellungen gespeichert — bei Pfadänderung ggf. Seite neu laden.";
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  n.querySelector("#ldap_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await api("/api/admin/ldap", {
        method: "PUT",
        body: JSON.stringify(ldapFormPayload()),
      });
      n.querySelector("#ldap_pw").value = "";
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  n.querySelector("#ldap_test").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await api("/api/admin/ldap/test", {
        method: "POST",
        body: JSON.stringify(ldapFormPayload()),
      });
      err.hidden = false; err.style.color = "var(--color-ok)"; err.textContent = "LDAP Test OK";
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  function ssoFormPayload() {
    const value = (id) => n.querySelector("#sso_" + id).value.trim();
    return {
      enabled: n.querySelector("#sso_en").checked,
      auto_provision: n.querySelector("#sso_auto").checked,
      issuer: value("issuer"),
      client_id: value("client"),
      client_secret: value("secret") || "***",
      label: value("label"),
      username_claim: value("claim"),
      allowed_domains: value("domains").split(",").map((d) => d.trim()).filter(Boolean),
    };
  }
  for (const [id, method, path, done] of [
    ["#sso_save", "PUT", "/api/admin/oidc", "SSO gespeichert"],
    ["#sso_test", "POST", "/api/admin/oidc/test", "SSO-Anbieter erreichbar. Client-ID und Secret prüft erst eine echte Anmeldung."],
  ]) {
    n.querySelector(id).onclick = async () => {
      const err = n.querySelector("#aerr"); err.hidden = true;
      try {
        await api(path, { method, body: JSON.stringify(ssoFormPayload()) });
        if (method === "PUT") {
          await refreshAdmin();
          await ui.reloadSSOState();
        }
        err.hidden = false; err.style.color = "var(--color-ok)"; err.textContent = done;
      } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
    };
  }
  n.querySelector("#mail_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await api("/api/admin/mail", {
        method: "PUT",
        body: JSON.stringify({
          enabled: n.querySelector("#mail_en").checked,
          host: n.querySelector("#mail_host").value.trim(),
          port: Number(n.querySelector("#mail_port").value) || 0,
          from: n.querySelector("#mail_from").value.trim(),
          username: n.querySelector("#mail_user").value.trim(),
          password: n.querySelector("#mail_pw").value || "***",
          use_tls: true,
        }),
      });
      n.querySelector("#mail_pw").value = "";
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  n.querySelector("#mail_test").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      const res = await api("/api/admin/mail/test", { method: "POST", body: "{}" });
      err.hidden = false; err.style.color = "var(--color-ok)"; err.textContent = res.note || "OK";
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  n.querySelector("#crypto_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await api("/api/admin/crypto", {
        method: "PUT",
        body: JSON.stringify({
          Memory: Number(n.querySelector("#arg_mem").value),
          Time: Number(n.querySelector("#arg_time").value),
          Threads: Number(n.querySelector("#arg_threads").value) || 1,
          KeyLen: 32,
        }),
      });
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  function fillClientPolicy(pol) {
    n.querySelector("#pol_idle").value = pol.unlock_idle_minutes ?? 5;
    n.querySelector("#pol_clipboard").value = pol.clipboard_clear_seconds ?? 12;
    n.querySelector("#pol_retention").value = pol.offline_retention_days ?? 30;
    n.querySelector("#pol_minimize").checked = pol.lock_on_minimize !== false;
    n.querySelector("#pol_screenlock").checked = pol.lock_on_screen_lock !== false;
    n.querySelector("#pol_ssh_agent").value = pol.ssh_agent_minutes ?? 0;
    n.querySelector("#pol_print").checked = pol.block_printing !== false;
    n.querySelector("#pol_passkey").value = pol.passkey_required || "";
    n.querySelector("#pol_breach_online").checked = pol.breach_check_online === true;
    n.querySelector("#pol_breach_state").textContent = vault.policy?.breach_check === "local"
      ? "Auf dem Server liegt eine eigene Datenleck-Liste. Sie wird immer verwendet, der Online-Dienst nie."
      : "Auf dem Server liegt keine eigene Datenleck-Liste. Wie Sie eine einrichten, steht im Admin-Handbuch. Beim Online-Dienst fragt der TeamVault-Server nur mit einem kurzen Teil des Hash-Werts an (5 von 40 Zeichen).";
    n.querySelector("#pol_readonly").checked = pol.read_only_shares_allowed === true;
    n.querySelector("#pol_trash").value = pol.trash_retention_days ?? 30;
    n.querySelector("#pol_versions").value = pol.secret_versions_kept ?? 10;
    n.querySelector("#pol_backup_hours").value = pol.auto_backup_hours ?? 0;
    n.querySelector("#pol_backup_keep").value = pol.auto_backup_keep ?? 7;
  }
  function syncMinVersion() {
    const mode = n.querySelector("#pol_minver_mode").value;
    n.querySelector("#pol_minver_row").hidden = mode !== "fixed";
    n.querySelector("#pol_minver").required = mode === "fixed";
    n.querySelector("#pol_minver_keys_row").hidden = !mode;
  }
  async function fillMinVersion(pol) {
    const min = pol.min_client_version || "";
    n.querySelector("#pol_minver_mode").value = min === "server" || !min ? min : "fixed";
    n.querySelector("#pol_minver_keys").checked = pol.client_version_api_keys === true;
    syncMinVersion();
    const server = String((await loadAboutInfo()).version || "").replace(/^v/, "");
    const release = /^\d+\.\d+\.\d+/.exec(server)?.[0] || "";
    n.querySelector("#pol_minver").dataset.max = release;
    n.querySelector("#pol_minver").value = min && min !== "server" ? min : release;
    n.querySelector("#pol_minver_hint").textContent = release
      ? `Server: ${release}. Gesperrte Clients können sich nicht mehr anmelden und zeigen den Download der neuen Version. Clients bis 1.5.41 melden keine Version und gelten immer als veraltet.`
      : "Dieser Server ist ein Entwicklungs-Build ohne Versionsnummer. Die Sperre wirkt erst mit einem Release.";
  }
  n.querySelector("#pol_minver_mode").onchange = syncMinVersion;
  // Fills in the company defaults; retention periods and backups are not part of it.
  n.querySelector("#policy_defaults").onclick = () => {
    const kept = (id) => n.querySelector(id).value;
    fillClientPolicy({
      offline_retention_days: Number(kept("#pol_retention")) || 30, trash_retention_days: kept("#pol_trash"),
      secret_versions_kept: kept("#pol_versions"), auto_backup_hours: kept("#pol_backup_hours"), auto_backup_keep: kept("#pol_backup_keep"),
      passkey_required: kept("#pol_passkey"),
    });
  };
  n.querySelector("#policy_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      const number = (id) => {
        const input = n.querySelector(id);
        if (!input.checkValidity()) {
          throw new Error(`${n.querySelector(`label[for="${input.id}"]`).textContent}: ungültiger Wert`);
        }
        return Number(input.value);
      };
      const minMode = n.querySelector("#pol_minver_mode").value;
      const minInput = n.querySelector("#pol_minver");
      if (minMode === "fixed" && !minInput.checkValidity()) throw new Error("Mindestversion der Clients: bitte eine Version wie 1.5.42 eingeben");
      const maxVersion = minInput.dataset.max;
      if (minMode === "fixed" && maxVersion && minInput.value.trim().replace(/^v/, "").localeCompare(maxVersion, "en", { numeric: true }) > 0) {
        throw new Error(`Mindestversion der Clients: höchstens die Serverversion ${maxVersion}, sonst wären alle Clients gesperrt`);
      }
      const values = {
        min_client_version: minMode === "fixed" ? minInput.value.trim() : minMode,
        client_version_api_keys: !!minMode && n.querySelector("#pol_minver_keys").checked,
        unlock_idle_minutes: number("#pol_idle"),
        clipboard_clear_seconds: number("#pol_clipboard"),
        offline_retention_days: number("#pol_retention"),
        ssh_agent_minutes: number("#pol_ssh_agent"),
        trash_retention_days: number("#pol_trash"),
        secret_versions_kept: number("#pol_versions"),
        auto_backup_hours: number("#pol_backup_hours"),
        auto_backup_keep: number("#pol_backup_keep"),
      };
      const versionsBefore = vault.policy?.secret_versions_kept ?? 10;
      if (values.secret_versions_kept < versionsBefore &&
        !confirm(`Künftig werden nur noch ${values.secret_versions_kept} statt ${versionsBefore} frühere Versionen je Secret aufbewahrt. Überzählige Versionen werden endgültig gelöscht. Fortfahren?`)) return;
      // Start from the stored policy so that values not shown here are kept.
      const pol = await api("/api/admin/policy");
      await api("/api/admin/policy", {
        method: "PUT",
        body: JSON.stringify({
          ...pol,
          ...values,
          lock_on_minimize: n.querySelector("#pol_minimize").checked,
          lock_on_screen_lock: n.querySelector("#pol_screenlock").checked,
          block_printing: n.querySelector("#pol_print").checked,
          read_only_shares_allowed: n.querySelector("#pol_readonly").checked,
          totp_required: n.querySelector("#totp_req").checked,
          passkey_required: n.querySelector("#pol_passkey").value,
          breach_check_online: n.querySelector("#pol_breach_online").checked,
          admin_secrets_envelope_only: n.querySelector("#admin_env_only").checked,
          offline_cache_allowed: n.querySelector("#offline_cache").checked,
          offline_key_requirement: n.querySelector("#platform_offline_requirement").value,
        }),
      });
      applyClientPolicy(await api("/api/policy/client"));
      ui.updateOfflineAccountUI(vault.offlineCacheEnvelope);
      ui.syncReadOnlyOption();
      err.hidden = false; err.style.color = "var(--color-ok)"; err.textContent = "Policy gespeichert.";
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  n.querySelector("#client_policy_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      const pol = await api("/api/admin/policy");
      await api("/api/admin/policy", {
        method: "PUT",
        body: JSON.stringify({
          ...pol,
          cli_integration_enabled: n.querySelector("#admin_cli_integration").checked,
          desktop_integration_enabled: n.querySelector("#admin_desktop_integration").checked,
        }),
      });
      applyClientPolicy(await api("/api/policy/client"));
      ui.syncAccountClientsUI();
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  n.querySelector("#tenant_policy_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await api("/api/admin/tenant/settings", {
        method: "PUT",
        body: JSON.stringify({
          totp_required: n.querySelector("#tenant_totp_req").checked,
          offline_key_requirement: n.querySelector("#tenant_offline_requirement").value,
        }),
      });
      applyClientPolicy(await api("/api/policy/client"));
      ui.updateOfflineAccountUI(vault.offlineCacheEnvelope);
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  n.querySelector("#rec_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      if (n.querySelector("#rec_confirm").value.trim() !== "REONBOARD") {
        throw new Error('Bestätigung muss genau "REONBOARD" sein');
      }
      await api("/api/admin/tenant/recovery", {
        method: "POST",
        body: JSON.stringify({
          recovery_mode: n.querySelector("#rec_mode").value,
          escrow_allowed: n.querySelector("#rec_escrow").checked,
          confirm: "REONBOARD",
        }),
      });
      n.querySelector("#rec_confirm").value = "";
      err.hidden = false; err.style.color = "var(--color-ok)";
      err.textContent = "Recovery-Modus geändert — alle Benutzer müssen ihren Vault neu einrichten.";
    } catch (e) {
      err.hidden = false; err.style.color = ""; err.textContent = e.message;
    }
  };
  n.querySelector("#escrow_gen").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    const out = n.querySelector("#escrow_out");
    try {
      const st = await api("/api/vault/status");
      if (st.has_escrow_pubkey) {
        throw new Error("Escrow-Key ist bereits gesetzt. Ersetzen nur über die k-aus-n-Zeremonie.");
      }
      const k = Number(n.querySelector("#shamir_k").value) || 3;
      const nn = Number(n.querySelector("#shamir_n").value) || 5;
      const kp = TVCrypto.generateBoxKeyPair();
      await api("/api/admin/tenant/escrow-pubkey", {
        method: "POST",
        body: JSON.stringify({ public_key_b64: TVCrypto.b64enc(kp.publicKey) }),
      });
      showEscrowShares(out, kp, k, nn, "Escrow Public Key gespeichert.");
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  n.querySelector("#escrow_replace").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    const out = n.querySelector("#escrow_out");
    try {
      if (typeof secrets === "undefined" || !secrets.combine) {
        throw new Error("secrets.js fehlt — nutze tvcli escrow-combine und die Zeremonie-API.");
      }
      const rawShares = (n.querySelector("#escrow_shares").value || "")
        .split(/\r?\n/)
        .map((line) => line.replace(/^share_\d+=\s*/i, "").trim())
        .filter(Boolean);
      const begin = await api("/api/admin/tenant/escrow/replace/begin", { method: "POST", body: "{}" });
      const need = Number(begin.shamir_k) || 3;
      if (rawShares.length < need) {
        throw new Error("Mindestens " + need + " Shares erforderlich");
      }
      const hex = secrets.combine(rawShares);
      const sk = hexToU8(hex);
      const challenge = TVCrypto.openDataKeyEnvelope(
        TVCrypto.b64dec(begin.ephemeral_pub_b64),
        TVCrypto.b64dec(begin.nonce_b64),
        TVCrypto.b64dec(begin.wrapped_dk_b64),
        sk,
      );
      sk.fill(0);
      if (!challenge) throw new Error("Challenge konnte nicht geöffnet werden — Shares prüfen");
      const k = Number(n.querySelector("#shamir_k").value) || need;
      const nn = Number(n.querySelector("#shamir_n").value) || 5;
      const kp = TVCrypto.generateBoxKeyPair();
      await api("/api/admin/tenant/escrow/replace/finish", {
        method: "POST",
        body: JSON.stringify({
          challenge_b64: TVCrypto.b64enc(challenge),
          public_key_b64: TVCrypto.b64enc(kp.publicKey),
        }),
      });
      showEscrowShares(out, kp, k, nn, "Escrow Public Key ersetzt (k-aus-n bestätigt).");
      n.querySelector("#escrow_shares").value = "";
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  function hexToU8(hex) {
    const h = String(hex || "").replace(/^0x/i, "").trim();
    if (!h || h.length % 2) throw new Error("ungültiges Shamir-Secret");
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  function showEscrowShares(out, kp, k, nn, title) {
    const hex = Array.from(kp.secretKey).map((b) => b.toString(16).padStart(2, "0")).join("");
    let shares = null;
    let sharesHtml = "";
    if (typeof secrets !== "undefined" && secrets.share) {
      shares = secrets.share(hex, nn, k);
      sharesHtml = "<br/><strong>Shamir-Shares (einzeln verwahren):</strong><ol>" +
        shares.map((s, i) => `<li><code class="mono">share_${i + 1}=${s}</code></li>`).join("") +
        "</ol>";
    } else {
      sharesHtml = "<br/>secrets.js fehlt — nutze <code>tvcli escrow-split</code>.";
    }
    kp.secretKey.fill(0);
    out.hidden = false;
    out.innerHTML = "<strong>" + escapeHtml(title) + "</strong> Privater Key wird nicht im DOM gehalten." +
      sharesHtml +
      (shares ? "<div class='row'><button class='btn-ghost' type='button' id='escrow_dl'>Shares als Datei speichern</button></div>" : "");
    const dl = out.querySelector("#escrow_dl");
    if (dl && shares) {
      dl.onclick = () => {
        const blob = new Blob([shares.map((s, i) => `share_${i + 1}=${s}`).join("\n") + "\n"], { type: "text/plain" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "teamvault-escrow-shares.txt";
        a.click();
        URL.revokeObjectURL(a.href);
      };
    }
  }
  n.querySelector("#ldap_sync").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      const res = await api("/api/admin/ldap/sync", { method: "POST", body: "{}" });
      err.hidden = false; err.style.color = "var(--color-ok)";
      err.textContent = `LDAP-Sync: geprüft ${res.checked}, deaktiviert ${res.disabled}`;
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  n.querySelector("#kcreate").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    const box = n.querySelector("#ktoken");
    try {
      const scopes = [];
      if (n.querySelector("#kscope_read").checked) scopes.push("read");
      if (n.querySelector("#kscope_vault").checked) scopes.push("vault");
      if (n.querySelector("#kscope_admin").checked) scopes.push("admin");
      if (!scopes.length) throw new Error("Mindestens einen Scope wählen");
      const res = await api("/api/admin/api-keys", {
        method: "POST",
        body: JSON.stringify({ name: n.querySelector("#kname").value.trim(), scopes, expires_in_days: Number(n.querySelector("#kexpiry").value) }),
      });
      box.hidden = false;
      box.textContent = "Token (einmalig): " + res.token;
      n.querySelector("#kname").value = "";
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  n.querySelector("#tcreate").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await api("/api/admin/tenants", {
        method: "POST",
        body: JSON.stringify({ name: n.querySelector("#tname").value.trim(), slug: n.querySelector("#tslug").value.trim() }),
      });
      n.querySelector("#tname").value = "";
      n.querySelector("#tslug").value = "";
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  n.querySelector("#mig_go").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      const res = await api("/api/admin/storage/migrate", {
        method: "POST",
        body: JSON.stringify({
          backend: n.querySelector("#mig_backend").value,
          dsn: n.querySelector("#mig_dsn").value.trim(),
          confirm: n.querySelector("#mig_confirm").value.trim(),
        }),
      });
      err.hidden = false; err.style.color = "var(--color-ok)";
      err.textContent = "Migration OK → " + JSON.stringify(res.storage);
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  n.querySelector("#inst_bak_dl").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      const res = await fetch(tvPath("/api/admin/backup"), { credentials: "same-origin", headers: CLIENT_HEADER });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || res.statusText);
      ui.downloadBlob("teamvault-instance-backup.json", JSON.stringify(data, null, 2), "application/json");
      const ok = n.querySelector("#inst_bak_ok");
      ok.hidden = false;
      ok.textContent = "Snapshot heruntergeladen (Inhalte verschlüsselt). Unlock-Keyfile separat sichern.";
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  async function loadServerBackups() {
    const { items, directory, last_error: lastError } = await api("/api/admin/backups");
    const hours = Number(n.querySelector("#pol_backup_hours").value);
    n.querySelector("#srv_bak_info").textContent = (hours ? `Automatisch alle ${hours} Stunden` : "Automatische Backups sind aus (unter Krypto & Policy einschalten)") +
      `. Ablage: ${directory}. Bitte zusätzlich auf ein anderes System kopieren, ebenso das Unlock-Keyfile.`;
    const warn = n.querySelector("#srv_bak_warn");
    warn.hidden = !lastError;
    warn.textContent = lastError ? `Letztes automatisches Backup fehlgeschlagen: ${lastError}` : "";
    const box = n.querySelector("#srv_bak_list");
    box.replaceChildren();
    if (!items.length) box.append(el(`<p class="hint">Noch keine Backups auf dem Server.</p>`));
    for (const b of items) {
      const when = ui.formatTime(b.created_at);
      const row = el(`<div class="list-row">
        <div class="list-row-main"><strong>${ui.escHtml(when)}</strong>
          <div class="hint">${ui.escHtml(b.name)} · ${Math.max(1, Math.round(b.size / 1024)).toLocaleString("de-DE")} KB</div></div>
        <div class="row row-compact">
          <button type="button" class="btn-ghost btn-sm" data-dl>Herunterladen</button>
          <button type="button" class="btn-danger btn-sm" data-restore>Wiederherstellen</button>
        </div></div>`);
      const path = "/api/admin/backups/" + encodeURIComponent(b.name);
      row.querySelector("[data-dl]").onclick = backupAction(async () => {
        const res = await fetch(tvPath(path), { credentials: "same-origin", headers: CLIENT_HEADER });
        if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || res.statusText);
        ui.downloadBlob(b.name, await res.text(), "application/json");
      });
      row.querySelector("[data-restore]").onclick = backupAction(async () => {
        const typed = prompt(`Alle Daten der Instanz auf den Stand vom ${when} zurücksetzen? Der jetzige Stand wird vorher als Backup auf dem Server gesichert.\n\nZum Bestätigen RESTORE eingeben:`);
        if (typed === null) return "";
        const res = await api(path + "/restore", { method: "POST", body: JSON.stringify({ confirm: typed.trim() }) });
        await loadServerBackups().catch(() => {}); // now lists the previous state
        return `Stand vom ${when} wiederhergestellt. Der vorherige Stand liegt auf dem Server: ${res.previous_state}. Bitte die Seite neu laden.`;
      });
      box.append(row);
    }
  }

  /** Runs a backup action; its result text is shown as success. */
  function backupAction(fn) {
    return async () => {
      const err = n.querySelector("#aerr"); err.hidden = true;
      const ok = n.querySelector("#inst_bak_ok"); ok.hidden = true;
      try {
        ok.textContent = (await fn()) || "";
        ok.hidden = !ok.textContent;
      } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
    };
  }
  n.querySelector("#srv_bak_run").onclick = backupAction(async () => {
    await api("/api/admin/backups", { method: "POST", body: "{}" });
    await loadServerBackups();
    return "Backup auf dem Server angelegt.";
  });
  n.querySelector('[data-panel-group="platform"] [data-panel-tab="instance"]').addEventListener("click", backupAction(loadServerBackups));

  n.querySelector("#inst_bak_restore").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    const ok = n.querySelector("#inst_bak_ok"); ok.hidden = true;
    try {
      const file = n.querySelector("#inst_bak_file").files?.[0];
      if (!file) throw new Error("Snapshot-Datei wählen");
      const confirm = n.querySelector("#inst_bak_confirm").value.trim();
      const text = await file.text();
      const res = await fetch(tvPath("/api/admin/backup/restore?confirm=" + encodeURIComponent(confirm)), {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", ...CLIENT_HEADER },
        body: text,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || res.statusText);
      ok.hidden = false;
      ok.textContent = `Restore OK (${data.exported_at || ""}). Der vorherige Stand liegt auf dem Server: ${data.previous_state}. Bei Abweichungen neu anmelden.`;
      await loadServerBackups().catch(() => {});
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
}
