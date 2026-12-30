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
    const ldap = await api("/api/admin/ldap");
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
        if (hint) hint.hidden = !(envOv.base_path || envOv.trust_forwarded || envOv.public_url);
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
        const notes = [
          t.has_admin ? "" : "noch kein Administrator angemeldet",
          t.own_ldap ? "eigene LDAP-Verbindung" : t.shared_ldap && ldap.enabled ? "zentrales LDAP" : "",
        ].filter(Boolean).join(" · ");
        const btn = (attr, text) => `<button class="btn-ghost btn-sm" ${attr}="${escapeHtml(t.id)}" type="button" aria-label="Tenant ${escapeHtml(t.name)}: ${text}">${text}</button>`;
        return `<div class="list-row"><span>${escapeHtml(label)}${notes ? `<br><span class="hint">${escapeHtml(notes)}</span>` : ""}</span>` +
          (t.has_admin ? "" : btn("data-tenant-admin", "Administrator anlegen")) +
          (ldap.enabled && !t.own_ldap ? btn("data-tenant-ldap", t.shared_ldap ? "Zentrales LDAP sperren" : "Zentrales LDAP erlauben") : "") +
          (t.current ? "" : `<button class="btn-ghost btn-sm" data-tenant="${escapeHtml(t.id)}" type="button" aria-label="Tenant ${escapeHtml(t.name)} ${action}">${off ? "Aktivieren" : "Deaktivieren"}</button>`) + `</div>`;
      }).join("");
      const tenantAction = (attr, fn) => n.querySelector("#tlist").querySelectorAll(`[${attr}]`).forEach((btn) => {
        const t = tenants.find((x) => x.id === btn.getAttribute(attr));
        btn.onclick = async () => {
          const err = n.querySelector("#aerr"); err.hidden = true;
          try { await fn(t); } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
        };
      });
      tenantAction("data-tenant-ldap", async (t) => {
        if (!confirm(t.shared_ldap
          ? `Zentrales LDAP für „${t.name}“ sperren? Benutzer, die sich dort über LDAP anmelden, werden abgemeldet und kommen nicht mehr hinein.`
          : `Zentrales LDAP für „${t.name}“ erlauben? Jede Person aus dem Verzeichnis kann sich dann bei diesem Tenant anmelden und wird dort Mitglied.`)) return;
        await apiConfirmed(`/api/admin/tenants/${encodeURIComponent(t.id)}/ldap`, { method: "PUT", body: JSON.stringify({ allowed: !t.shared_ldap }) });
        await refreshAdmin();
      });
      tenantAction("data-tenant-admin", async (t) => {
        const username = prompt(`Benutzername des ersten Administrators für „${t.name}“. Hat sich ein angelegter Administrator noch nie angemeldet, erhält er mit demselben Namen ein neues Einmalpasswort.`);
        if (!username?.trim()) return;
        const res = await postConfirmed(`/api/admin/tenants/${encodeURIComponent(t.id)}/admin`, { username: username.trim() });
        await showTenantAdmin(t.name, t.slug, res);
      });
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
            await apiConfirmed(`/api/admin/tenants/${encodeURIComponent(t.id)}/${t.status === "disabled" ? "enable" : "disable"}`, { method: "POST", body: "{}" });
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
      n.querySelector("#tenant_block_plain").checked = !!tenantSettings.block_plain_exports;
      n.querySelector("#tenant_export_key").value = tenantSettings.export_public_key || "";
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

    n.querySelector("#ldap_en").checked = !!ldap.enabled;
    const ldapImport = n.querySelector("#ldapUserImport");
    if (ldapImport) ldapImport.hidden = !ldap.enabled;
    n.querySelector("#ldap_host").value = ldap.host || "";
    n.querySelector("#ldap_port").value = ldap.port || "";
    n.querySelector("#ldap_tls").value = ldap.use_tls || !ldap.host ? "ldaps" : ldap.start_tls ? "starttls" : "none";
    paintLdapWarning();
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
    await ui.loadRecoveryRequests();
    await ui.loadEscrow();
    await ui.loadDirectory();
    ui.syncAdminNavVisibility();
  }

  const auditProblems = {
    entry: "Mindestens ein Eintrag wurde geändert, entfernt oder eingefügt",
    truncated: "Am Ende fehlen Einträge",
    head_missing: "Die Prüfangabe zum letzten Eintrag wurde entfernt",
    head_changed: "Die Prüfangabe zum letzten Eintrag wurde verändert",
    unchained: "Es gibt Einträge ohne Prüfsumme, zum Beispiel aus dem Betrieb mit einer älteren TeamVault-Version",
  };
  let auditItems = [];
  let auditQuery = "";

  async function loadAudit() {
    auditQuery = n.querySelector("#audit_filter").value.trim();
    auditItems = [];
    await loadAuditPage();
    await checkAudit();
  }

  async function loadAuditPage() {
    const raw = await api(`/api/admin/audit?limit=100&offset=${auditItems.length}&action=${encodeURIComponent(auditQuery)}`);
    // Entries written in the meantime shift the pages.
    const known = new Set(auditItems.map((e) => e.id));
    auditItems.push(...raw.items.filter((e) => !known.has(e.id)));
    renderAuditList(auditItems);
    n.querySelector("#audit_more").hidden = !raw.has_more;
  }

  async function checkAudit() {
    const box = n.querySelector("#audit_state");
    try {
      const st = await api("/api/admin/audit/verify");
      box.className = st.ok ? "hint" : "error";
      box.textContent = st.ok
        ? `Protokoll geprüft: unverändert. Prüfbar seit ${ui.formatTime(st.since)}.`
        : `${auditProblems[st.problem] || st.problem}${st.problem_at ? ` (ab ${ui.formatTime(st.problem_at)})` : ""}. Bitte klären, wer Zugriff auf die Datenbank hat.`;
    } catch (e) {
      box.className = "error";
      box.textContent = `Protokoll konnte nicht geprüft werden: ${e.message}`;
    }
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

  function custodianText(meta) {
    return meta.custodians ? ` (Verwahrer: ${meta.custodians.join(", ")}; nötig: ${meta.k})` : "";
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
      ldap_not_found: "LDAP-Suche ohne Treffer. Suchbasis und Benutzer-Filter prüfen",
      ldap_bind_rejected: "LDAP hat die Benutzeranmeldung abgelehnt. Kontostatus und Anmeldedaten prüfen",
      ldap_off: "LDAP ist ausgeschaltet", tenant_disabled: "Organisation gesperrt", ldap_down: "LDAP nicht erreichbar, Passwort nicht geprüft",
      ldap_error: "LDAP-Suche fehlgeschlagen, Passwort nicht geprüft; Einstellungen prüfen", no_password: "Konto ohne Login-Passwort",
      sso: "SSO-Antwort ungültig", sso_name_taken: "SSO-Benutzername schon vergeben",
    };
    switch (entry.action) {
      case "vault.export":
      case "vault.export.blocked": {
        const format = EXPORT_FORMATS[meta.format]?.name || ({ "pgp-key": "OpenPGP mit Firmenschlüssel", "zip-json": "ZIP mit JSON", "zip-csv": "ZIP mit CSV" })[meta.format] || meta.format;
        const status = entry.action === "vault.export.blocked" ? "blockiert" : "freigegeben";
        return `Export für ${actor} ${status} · ${meta.count} ${meta.count === 1 ? "Eintrag" : "Einträge"} · ${format} (${meta.encrypted ? "verschlüsselt" : "Klartext"})`;
      }
      case "tenant.policy.export": return `${actor} hat die Exportvorgaben der Organisation geändert.`;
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
      case "admin.ldap.sync_kept": return `LDAP-Sync: ${target} fehlt im Verzeichnis, bleibt aber als letzter Plattform-Administrator aktiv.`;
      case "admin.ldap.sync_refused": return `LDAP-Sync abgebrochen: ${meta.missing || "Benutzer"} nicht im Verzeichnis gefunden (${meta.checked || "?"} geprüft). Niemand wurde gesperrt. Bitte Base DN und Benutzer-Filter prüfen.`;
      case "admin.ldap.sync_disable": return `LDAP-Sync hat Benutzer ${target} gesperrt.`;
      case "setup.commit": return `${actor} hat TeamVault eingerichtet.`;
      case "secret.create": return `${actor} hat ${secret} angelegt.`;
      case "secret.convert": return `${actor} hat ${secret} auf das neue Format umgestellt.`;
      case "secret.update": return `${actor} hat ${secret} geändert.`;
      case "secret.delete": return `${actor} hat ein Secret in den Papierkorb verschoben (${entry.resource_id}).`;
      case "secret.restore": return `${actor} hat ${secret} aus dem Papierkorb wiederhergestellt.`;
      case "secret.purge": return meta.reason === "retention"
        ? `Secret nach Ablauf der Frist endgültig gelöscht (${entry.resource_id}).`
        : `${actor} hat ein Secret endgültig gelöscht (${entry.resource_id}).`;
      case "recovery.request": return `${actor} hat die Wiederherstellung des Master-Passworts beantragt.`;
      case "recovery.cancel": return `${actor} hat den Antrag auf Wiederherstellung zurückgezogen.`;
      case "recovery.approve": return `${actor} hat die Wiederherstellung von ${target} freigegeben.`;
      case "recovery.open": return `${actor} hat die Escrow-Hülle von ${target} abgerufen.`;
      case "recovery.complete": return `${actor} hat den Vault-Schlüssel von ${target} wiederhergestellt (freigegeben von ${meta.approved_by || "—"}).`;
      case "recovery.reject": return `${actor} hat den Antrag auf Wiederherstellung von ${target} abgelehnt.`;
      case "recovery.finish": return `${actor} hat die Wiederherstellung mit einem neuen Master-Passwort abgeschlossen.`;
      case "escrow.pubkey_set": return `${actor} hat den Escrow-Schlüssel erzeugt${custodianText(meta)}.`;
      case "escrow.pubkey_replaced": return `${actor} hat den Escrow-Schlüssel ersetzt${custodianText(meta)}.`;
      case "escrow.replace_begin": return `${actor} möchte den Escrow-Schlüssel ersetzen und bittet um Shares.`;
      case "escrow.replace_cancel": return `${actor} hat das Ersetzen des Escrow-Schlüssels abgebrochen.`;
      case "escrow.share_release": return meta.kind === "replace"
        ? `${actor} hat den eigenen Escrow-Share für ${meta.recipient || "—"} freigegeben, um den Schlüssel zu ersetzen.`
        : `${actor} hat den eigenen Escrow-Share für ${meta.recipient || "—"} freigegeben, um den Vault von ${meta.target_username || "—"} wiederherzustellen.`;
      case "escrow.share_accept": return `${actor} hat die Rolle als Verwahrer angenommen.`;
      case "escrow.share_decline": return `${actor} hat die Rolle als Verwahrer abgelehnt. Der neue Escrow-Schlüssel von ${meta.created_by || "—"} wurde verworfen.`;
      case "escrow.pending_discard": return `${actor} hat den neuen Escrow-Schlüssel zurückgezogen, bevor alle Verwahrer angenommen hatten.`;
      case "tenant.escrow_migration": return `${actor} hat die Umstellung auf Admin-Escrow ohne Zurücksetzen der Vaults gestartet.`;
      case "escrow.deposit": return `${actor} hat den Vault-Schlüssel für den aktuellen Escrow-Schlüssel hinterlegt.`;
      case "admin.tenant.create": return `${actor} hat einen Tenant angelegt (${entry.resource_id}).`;
      case "admin.tenant.admin_create": return `${actor} hat ${target} als ersten Administrator des Tenants ${meta.tenant_name || "—"} angelegt.`;
      case "admin.tenant.ldap_allow": return `${actor} hat einem Tenant das zentrale LDAP erlaubt (${entry.resource_id}).`;
      case "admin.tenant.ldap_deny": return `${actor} hat einem Tenant das zentrale LDAP gesperrt (${entry.resource_id}).`;
      case "admin.tenant.disable": return `${actor} hat einen Tenant deaktiviert (${entry.resource_id}).`;
      case "admin.tenant.enable": return `${actor} hat einen Tenant wieder aktiviert (${entry.resource_id}).`;
      case "secret.read": return `${actor} hat ${secret} abgerufen${meta.api_key_id ? " (API-Key)" : ""}.`;
      case "secret.history_read": return `${actor} hat frühere Stände von ${secret} abgerufen.`;
      case "admin.mail.templates": return `${actor} hat die Mailvorlagen geändert.`;
      case "admin.storage.migrate": return `${actor} hat den Speicher gewechselt (${entry.resource_id}).`;
      case "admin.backup.export": return `${actor} hat ein Instanz-Backup heruntergeladen.`;
      case "admin.backup.restore": return `${meta.mode === "new_instance" ? "Die Instanz wurde auf dem Server neu aufgebaut" : `${actor} hat die Instanz wiederhergestellt`} (Backup vom ${meta.exported_at ? ui.formatTime(meta.exported_at) : "—"}${meta.verified === false ? ", unverschlüsselt, Herkunft nicht prüfbar" : ""}).`;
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
      case "admin.user.update": return `${actor} hat Benutzer ${target} bearbeitet.` +
        (meta.email === undefined ? "" : ` Mailadresse: ${meta.old_email || "keine"} → ${meta.email || "keine"}.`);
      case "admin.user.enable": return `${actor} hat Benutzer ${target} wieder aktiviert.`;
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
  function paintLdapWarning() {
    n.querySelector("#ldap_plain_warn").hidden = n.querySelector("#ldap_tls").value !== "none";
  }
  n.querySelector("#ldap_tls").onchange = paintLdapWarning;
  function ldapFormPayload() {
    return {
      enabled: n.querySelector("#ldap_en").checked,
      host: n.querySelector("#ldap_host").value.trim(),
      port: Number(n.querySelector("#ldap_port").value) || 0,
      base_dn: n.querySelector("#ldap_base").value.trim(),
      bind_dn: n.querySelector("#ldap_bind").value.trim(),
      bind_password: n.querySelector("#ldap_pw").value || "***",
      user_filter: n.querySelector("#ldap_filter").value.trim(),
      use_tls: n.querySelector("#ldap_tls").value === "ldaps",
      start_tls: n.querySelector("#ldap_tls").value === "starttls",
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
      await apiConfirmed("/api/admin/trust", {
        method: "PUT",
        body: JSON.stringify({ ca_cert_pem: n.querySelector("#trust_ca_pem").value.trim() }),
      });
      await refreshAdmin();
      err.hidden = false; err.style.color = "var(--color-ok)"; err.textContent = "Firmen-CA gespeichert";
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  /** Asks for the new host if it is not the one in use: a typo would lock out everybody. */
  async function savePublicAccess(values) {
    const send = (body) => apiConfirmed("/api/admin/public-access", { method: "PUT", body: JSON.stringify(body) });
    try {
      return await send(values);
    } catch (e) {
      if (e.code !== "public_url_other_host" || !values.public_url) throw e;
      const typed = prompt(`${e.message}\n\nNur fortfahren, wenn TeamVault dort schon erreichbar ist. Zum Bestätigen den Namen ${e.host} eingeben:`);
      if (typed === null) throw new Error("Abgebrochen. Es wurde nichts geändert.");
      if (typed.trim().toLowerCase() !== e.host.toLowerCase()) throw new Error("Der Name stimmt nicht überein. Es wurde nichts gespeichert.");
      return send({ ...values, confirm_host: e.host });
    }
  }
  n.querySelector("#pa_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await savePublicAccess({
        base_path: n.querySelector("#pa_base").value.trim(),
        public_url: n.querySelector("#pa_url").value.trim(),
        trust_forwarded: n.querySelector("#pa_trust").checked,
        use_forwarded_prefix: n.querySelector("#pa_prefix").checked,
      });
      err.hidden = false; err.style.color = "var(--color-ok)";
      err.textContent = "Zugriffseinstellungen gespeichert — bei Pfadänderung ggf. Seite neu laden.";
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  n.querySelector("#ldap_save").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await apiConfirmed("/api/admin/ldap", {
        method: "PUT",
        body: JSON.stringify(ldapFormPayload()),
      });
      n.querySelector("#ldap_pw").value = "";
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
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
        await (method === "PUT" ? apiConfirmed : api)(path, { method, body: JSON.stringify(ssoFormPayload()) });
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
      await apiConfirmed("/api/admin/mail", {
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
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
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
    showOldFormat().catch((e) => console.warn("old format", e));
    const server = String((await loadAboutInfo()).version || "").replace(/^v/, "");
    const release = /^\d+\.\d+\.\d+/.exec(server)?.[0] || "";
    n.querySelector("#pol_minver").dataset.max = release;
    n.querySelector("#pol_minver").value = min && min !== "server" ? min : release;
    n.querySelector("#pol_minver_hint").textContent = release
      ? `Server: ${release}. Gesperrte Clients können sich nicht mehr anmelden und zeigen den Download der neuen Version. Clients bis 1.5.41 melden keine Version und gelten immer als veraltet.`
      : "Dieser Server ist ein Entwicklungs-Build ohne Versionsnummer. Die Sperre wirkt erst mit einem Release.";
  }
  async function showOldFormat() {
    const box = n.querySelector("#pol_oldformat");
    const st = await api("/api/secrets/old-format");
    const stuck = (st.stuck || []).reduce((sum, o) => sum + o.count, 0);
    box.textContent = !st.total ? "Alle Einträge dieser Organisation haben das neue Format."
      : `Einträge dieser Organisation im alten Format: ${st.total}. ` +
        (st.ready ? "TeamVault stellt sie um, sobald Personen mit Schreibrecht ihren Vault in der Web-App entsperren."
          : "TeamVault stellt sie um, sobald hier mindestens Version 1.7.0 verlangt wird.") +
        (stuck ? ` Bei ${stuck} davon kann das niemand Aktives, Besitzer: ${st.stuck.map((o) => `${o.username} (${o.count})`).join(", ")}.` : "");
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
      await apiConfirmed("/api/admin/policy", {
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
      await apiConfirmed("/api/admin/policy", {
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
      const armor = n.querySelector("#tenant_export_key").value.trim();
      let key = "";
      if (armor && armor !== vault.policy?.export_public_key) {
        const recipient = await TVEncryptedExport.recipient(armor);
        if (!confirm("OpenPGP-Empfänger für die Organisation speichern? Prüfen Sie den Fingerabdruck über einen unabhängigen Kanal.\n\n" +
            recipient.getFingerprint().toUpperCase().match(/.{1,4}/g).join(" "))) return;
        key = recipient.armor().replace(/\r/g, "").trim();
      } else key = armor;
      await apiConfirmed("/api/admin/tenant/settings", {
        method: "PUT",
        body: JSON.stringify({
          totp_required: n.querySelector("#tenant_totp_req").checked,
          block_plain_exports: n.querySelector("#tenant_block_plain").checked,
          export_public_key: key,
          offline_key_requirement: n.querySelector("#tenant_offline_requirement").value,
        }),
      });
      applyClientPolicy(await api("/api/policy/client"));
      ui.updateOfflineAccountUI(vault.offlineCacheEnvelope);
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  n.querySelector("#ldap_sync").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      const sync = (body) => api("/api/admin/ldap/sync", { method: "POST", body: JSON.stringify(body) });
      const plan = await sync({ dry_run: true });
      if (plan.missing.length) {
        const shown = plan.missing.slice(0, 20).join(", ") + (plan.missing.length > 20 ? ` und ${plan.missing.length - 20} weitere` : "");
        const warn = plan.suspicious ? "ACHTUNG: Es fehlen auffällig viele. Wahrscheinlich stimmen Base DN oder Benutzer-Filter nicht. Brechen Sie dann ab und prüfen Sie die Einstellungen.\n\n" : "";
        if (!confirm(`${warn}${plan.missing.length} von ${plan.checked} LDAP-Benutzern fehlen im Verzeichnis und werden deaktiviert:\n${shown}`)) return;
      }
      const res = plan.missing.length ? await sync({ confirm: plan.missing }) : { checked: plan.checked, disabled: 0 };
      err.hidden = false; err.style.color = "var(--color-ok)";
      err.textContent = `LDAP-Sync: geprüft ${res.checked}, deaktiviert ${res.disabled}` +
        (res.kept_last_admin ? `. ${res.kept_last_admin} fehlt im Verzeichnis, bleibt als letzter Plattform-Administrator aber aktiv.` : "");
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
      const res = await apiConfirmed("/api/admin/api-keys", {
        method: "POST",
        body: JSON.stringify({ name: n.querySelector("#kname").value.trim(), scopes, expires_in_days: Number(n.querySelector("#kexpiry").value) }),
      });
      box.hidden = false;
      box.textContent = "Token (einmalig): " + res.token;
      n.querySelector("#kname").value = "";
      await refreshAdmin();
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  // Shown before the lists are loaded again: the password exists only here.
  async function showTenantAdmin(name, slug, admin) {
    const box = n.querySelector("#tadmin_out");
    const code = document.createElement("code");
    code.textContent = admin.password;
    box.replaceChildren(
      `Administrator für „${name}“ angelegt. Benutzername: ${admin.username} · Organisation: ${slug} · Einmalpasswort: `, code,
      " — Es wird nur jetzt angezeigt und muss bei der ersten Anmeldung geändert werden.",
    );
    box.hidden = false;
    try { await refreshAdmin(); } finally { box.scrollIntoView({ block: "center" }); }
  }
  n.querySelector("#tcreate").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      const value = (id) => n.querySelector(id).value.trim();
      if (!value("#tadmin")) throw new Error("Bitte einen Benutzernamen für den ersten Administrator angeben.");
      const name = value("#tname");
      const res = await apiConfirmed("/api/admin/tenants", {
        method: "POST",
        body: JSON.stringify({ name, slug: value("#tslug"), recovery_mode: value("#trecovery"), admin: { username: value("#tadmin"), email: value("#tadminmail") } }),
      });
      for (const id of ["#tname", "#tslug", "#tadmin", "#tadminmail"]) n.querySelector(id).value = "";
      await showTenantAdmin(name, res.slug, res.admin);
    } catch (e) { err.hidden = false; err.textContent = e.message; }
  };
  n.querySelector("#mig_go").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      const res = await apiConfirmed("/api/admin/storage/migrate", {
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
      const res = await fetchConfirmed("/api/admin/backup");
      ui.downloadBlob(`teamvault-backup-${new Date().toISOString().slice(0, 10)}.tvsnap`, await res.blob(), "application/octet-stream");
      const ok = n.querySelector("#inst_bak_ok");
      ok.hidden = false;
      ok.textContent = "Backup heruntergeladen. Es lässt sich nur mit dem Unlock-Keyfile dieser Instanz öffnen. Das Keyfile getrennt vom Backup sichern.";
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
  async function loadServerBackups() {
    const { items, directory, with_data: withData, last_error: lastError } = await api("/api/admin/backups");
    const hours = Number(n.querySelector("#pol_backup_hours").value);
    n.querySelector("#srv_bak_info").textContent = (hours ? `Automatisch alle ${hours} Stunden` : "Automatische Backups sind aus (unter Krypto & Policy einschalten)") +
      `. Ablage: ${directory}. Bitte zusätzlich auf ein anderes System kopieren und das Unlock-Keyfile getrennt davon aufbewahren.`;
    const warn = n.querySelector("#srv_bak_warn");
    warn.textContent = [
      lastError && `Letztes automatisches Backup fehlgeschlagen: ${lastError}`,
      withData && "Die Backups liegen im selben Verzeichnis wie die Daten. Geht es verloren, sind beide weg. Die IT kann mit TEAMVAULT_BACKUP_DIR einen anderen Ort festlegen.",
    ].filter(Boolean).join(" ");
    warn.hidden = !warn.textContent;
    const box = n.querySelector("#srv_bak_list");
    box.replaceChildren();
    if (!items.length) box.append(el(`<p class="hint">Noch keine Backups auf dem Server.</p>`));
    for (const b of items) {
      const when = ui.formatTime(b.created_at);
      const row = el(`<div class="list-row">
        <div class="list-row-main"><strong>${ui.escHtml(when)}</strong>
          <div class="hint">${ui.escHtml(b.name)} · ${Math.max(1, Math.round(b.size / 1024)).toLocaleString("de-DE")} KB${b.encrypted ? "" : " · <strong>unverschlüsselt</strong> (ältere Version)"}</div></div>
        <div class="row row-compact">
          <button type="button" class="btn-ghost btn-sm" data-dl>Herunterladen</button>
          <button type="button" class="btn-danger btn-sm" data-restore>Wiederherstellen</button>
        </div></div>`);
      const path = "/api/admin/backups/" + encodeURIComponent(b.name);
      row.querySelector("[data-dl]").onclick = backupAction(async () => {
        const res = await fetchConfirmed(path);
        ui.downloadBlob(b.name, await res.blob(), "application/octet-stream");
      });
      row.querySelector("[data-restore]").onclick = backupAction(async () => {
        const typed = prompt(`Alle Daten der Instanz auf den Stand vom ${when} zurücksetzen? Der jetzige Stand wird vorher als Backup auf dem Server gesichert. Alle Benutzer werden abgemeldet, auch Sie.\n\nZum Bestätigen RESTORE eingeben:`);
        if (typed === null) return "";
        const res = await apiConfirmed(path + "/restore", { method: "POST", body: JSON.stringify({ confirm: typed.trim() }) });
        return restoreDone(`Stand vom ${when}`, res);
      });
      box.append(row);
    }
  }

  const backupProblems = {
    backup_invalid: "Die Datei ist kein TeamVault-Backup.",
    backup_wrong_key: "Das Backup wurde verändert oder gehört zu einem anderen Unlock-Keyfile.",
    backup_not_encrypted: "Unverschlüsselte Backups älterer Versionen lassen sich nicht hochladen, weil ihre Herkunft nicht prüfbar ist. Der Betreiber kann die Datei in den Backup-Ordner des Servers legen (siehe Admin-Anleitung, Abschnitt 5).",
  };

  /** The restore has ended every session, this one included. */
  function restoreDone(what, res) {
    return `${what} wiederhergestellt. Der vorherige Stand liegt auf dem Server: ${res.previous_state}. Alle Benutzer wurden abgemeldet, auch Sie. Bitte die Seite neu laden und neu anmelden.`;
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

  n.querySelector("#audit_form").onsubmit = auditAction(loadAudit);
  n.querySelector("#audit_more").onclick = auditAction(loadAuditPage);
  function auditAction(fn) {
    return (event) => {
      event.preventDefault();
      fn().catch((e) => {
        n.querySelector("#audit_state").className = "error";
        n.querySelector("#audit_state").textContent = e.message;
      });
    };
  }

  n.querySelector("#inst_bak_restore").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    const ok = n.querySelector("#inst_bak_ok"); ok.hidden = true;
    try {
      const file = n.querySelector("#inst_bak_file").files?.[0];
      if (!file) throw new Error("Backup-Datei wählen");
      const confirm = n.querySelector("#inst_bak_confirm").value.trim();
      const res = await fetchConfirmed("/api/admin/backup/restore?confirm=" + encodeURIComponent(confirm), {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: file,
      }).catch((e) => { throw new Error(backupProblems[e.code] || e.message); });
      const data = await res.json();
      ok.hidden = false;
      ok.textContent = restoreDone(`Stand vom ${ui.formatTime(data.exported_at)}`, data);
    } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; }
  };
}
