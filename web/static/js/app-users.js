// Administration of users and groups.
// Classic script: all files in js/ and app.js share one global scope.

function setupUsers(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, {
    paintGroupsWorkspace,
    paintUsersList,
  });

  let editingUser = null;
  let groupsDnDBusy = false;

  function parseUserRoles(rolesJson) {
    try {
      const r = JSON.parse(rolesJson || "[]");
      return Array.isArray(r) ? r : [];
    } catch (_) {
      return [];
    }
  }

  function formatUserRoles(rolesJson) {
    const r = parseUserRoles(rolesJson);
    if (!r.length) return roleLabel("member");
    return r.map(roleLabel).join(", ");
  }

  function closeUserEditor() {
    editingUser = null;
    const modal = n.querySelector("#userEditModal");
    document.body.classList.remove("admin-modal-open");
    closeModal(modal);
  }

  function openUserEditor(user) {
    editingUser = user;
    const modal = n.querySelector("#userEditModal");
    if (!modal) return;
    n.querySelector("#userEditTitle").textContent = `Benutzer: ${user.username}`;
    n.querySelector("#userEditMeta").textContent =
      `${formatUserStatus(user.status)}${user.onboarded ? " · Vault eingerichtet" : ""} · ${formatAuthBackend(user.auth_backend)}`;
    n.querySelector("#ue_display").value = user.display_name || "";
    n.querySelector("#ue_email").value = user.email || "";
    n.querySelector("#ue_password").value = "";
    paintStrength(n.querySelector("#ue_password"));
    const roles = parseUserRoles(user.roles);
    n.querySelector("#ue_role_member").checked = roles.includes("member");
    n.querySelector("#ue_role_admin").checked = roles.includes("tenant_admin");
    n.querySelector("#ue_role_auditor").checked = roles.includes("auditor");
    n.querySelector("#ue_role_plat").checked = roles.includes("platform_admin");
    const platWrap = n.querySelector("#ue_role_plat_wrap");
    if (platWrap) {
      platWrap.hidden = !(vault.me?.roles || []).includes("platform_admin");
    }
    const localBlock = n.querySelector("#ue_local_block");
    if (localBlock) localBlock.hidden = user.auth_backend === "ldap";
    n.querySelector("#ue_err").hidden = true;
    openModal(modal, closeUserEditor, { focus: n.querySelector("#ue_display") });
    document.body.classList.add("admin-modal-open");
  }

  function readDragPayload(ev) {
    try {
      return JSON.parse(ev.dataTransfer.getData("text/plain") || "{}");
    } catch (_) {
      return {};
    }
  }

  function wireDragUser(el, uid, username, fromGid) {
    el.draggable = true;
    el.dataset.uid = uid;
    el.dataset.username = username;
    if (fromGid) el.dataset.gid = fromGid;
    el.addEventListener("dragstart", (ev) => {
      ev.dataTransfer.setData("text/plain", JSON.stringify({ uid, fromGid: fromGid || "" }));
      ev.dataTransfer.effectAllowed = "move";
      el.classList.add("dragging");
    });
    el.addEventListener("dragend", () => el.classList.remove("dragging"));
  }

  async function groupsMemberAdd(gid, uid) {
    await api("/api/admin/groups/" + encodeURIComponent(gid) + "/members", {
      method: "POST",
      body: JSON.stringify({ user_id: uid }),
    });
    if (vault.sk && !vault.offlineMode) {
      try {
        ui.reportGroupAccess(await ui.confirmGroupShareGaps({ groupId: gid, userId: uid }));
      } catch (e) {
        console.warn("access for new member", e);
      }
    }
  }

  /** Deletes a group and renews the keys its members knew, where possible. */
  async function groupDelete(gid) {
    const res = await api("/api/admin/groups/" + encodeURIComponent(gid), { method: "DELETE" });
    const open = [];
    for (const sid of res.rotate_secret_ids || []) {
      try {
        if (!vault.sk || vault.offlineMode) throw new Error("Vault gesperrt");
        await ui.renewDataKey(await api("/api/secrets/" + sid));
      } catch (e) {
        console.warn("rotate after group delete", sid, e);
        open.push(sid);
      }
    }
    if (vault.sk && !vault.offlineMode) await ui.refreshSecrets().catch(() => {}); // shown above the list
    if (open.length) {
      ui.addNotice("groupRotateNotice", `Der Zugriff ist entzogen. Für ${open.length === 1 ? "1 Secret" : open.length + " Secrets"} konnte der Schlüssel nicht erneuert werden (${secretNames(open)}). Bitte den Eigentümer, das nachzuholen und das Passwort im Zielsystem zu ändern.`);
    }
  }

  async function groupsMemberRemove(gid, uid) {
    const res = await api("/api/admin/groups/" + encodeURIComponent(gid) + "/members/" + encodeURIComponent(uid), {
      method: "DELETE",
    });
    const ids = res.rotate_secret_ids || [];
    if (vault.sk && !vault.offlineMode && ids.length) {
      for (const sid of ids) {
        try {
          await rotateSecretExcludingUser(sid, uid);
        } catch (e) {
          console.warn("rotate after member remove", sid, e);
        }
      }
    }
  }

  async function rotateSecretExcludingUser(secretId, dropUserId) {
    const prev = ui.currentSecret;
    const prevBusy = ui.accessDnDBusy;
    try {
      ui.currentSecret = await api("/api/secrets/" + secretId);
      ui.accessDnDBusy = false;
      await ui.unshareSecret({ userIds: [dropUserId], groupIds: [], dropDirect: false });
    } finally {
      ui.currentSecret = prev;
      ui.accessDnDBusy = prevBusy;
    }
  }

  async function handleGroupDrop(gid, payload) {
    if (groupsDnDBusy || !payload.uid) return;
    groupsDnDBusy = true;
    const errEl = n.querySelector("#aerr");
    try {
      if (payload.fromGid && payload.fromGid === gid) return;
      await groupsMemberAdd(gid, payload.uid);
      await ui.refreshAdmin();
      await ui.refreshSharePickers();
      return true;
    } catch (e) {
      if (errEl) { errEl.hidden = false; errEl.textContent = e.message; }
    } finally {
      groupsDnDBusy = false;
    }
  }

  async function handlePoolDrop(payload) {
    if (groupsDnDBusy || !payload.uid || !payload.fromGid) return;
    groupsDnDBusy = true;
    const errEl = n.querySelector("#aerr");
    try {
      await groupsMemberRemove(payload.fromGid, payload.uid);
      await ui.refreshAdmin();
      await ui.refreshSharePickers();
      return true;
    } catch (e) {
      if (errEl) { errEl.hidden = false; errEl.textContent = e.message; }
    } finally {
      groupsDnDBusy = false;
    }
  }

  function wireDropZone(zone, onDrop) {
    zone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      ev.dataTransfer.dropEffect = "move";
      zone.classList.add("drag-over");
    });
    zone.addEventListener("dragleave", (ev) => {
      if (!zone.contains(ev.relatedTarget)) zone.classList.remove("drag-over");
    });
    zone.addEventListener("drop", async (ev) => {
      ev.preventDefault();
      zone.classList.remove("drag-over");
      const payload = readDragPayload(ev);
      await onDrop(payload);
    });
  }

  /** Keeps the keyboard focus in the group after the list was painted again. */
  function focusGroup(gid, text) {
    const card = [...n.querySelectorAll("#glist .group-card")].find((c) => c.dataset.gid === gid);
    const select = card?.querySelector(".group-add select");
    (select && !select.disabled ? select : card?.querySelector(".group-name"))?.focus();
    announceA11y(text);
  }

  function paintGroupsWorkspace(users, groups) {
    const pool = n.querySelector("#userPool");
    const glist = n.querySelector("#glist");
    if (!pool || !glist) return;

    pool.innerHTML = "";
    users.filter((u) => u.status !== "disabled").forEach((u) => {
      const chip = document.createElement("div");
      chip.className = "drag-user";
      chip.textContent = u.display_name || u.username;
      wireDragUser(chip, u.id, u.username, "");
      pool.appendChild(chip);
    });
    wireDropZone(pool, handlePoolDrop);

    if (!groups.length) {
      glist.innerHTML = "<p class='hint'>Noch keine Gruppen — oben anlegen.</p>";
      return;
    }

    const active = users.filter((u) => u.status !== "disabled");
    glist.innerHTML = groups.map((g) => {
      const inGroup = new Set((g.members || []).map((m) => (typeof m === "string" ? m : m.user_id)));
      const others = active.filter((u) => !inGroup.has(u.id));
      const members = (g.members || []).map((m) => {
        const uid = typeof m === "string" ? m : m.user_id;
        const un = typeof m === "string" ? m : (m.username || m.user_id);
        return `<div class="drag-user in-group" data-uid="${ui.escHtml(uid)}" data-gid="${ui.escHtml(g.id)}" data-username="${ui.escHtml(un)}"><span>${ui.escHtml(un)}</span><button type="button" class="group-member-del" title="Aus der Gruppe entfernen" aria-label="${ui.escHtml(un)} aus Gruppe ${ui.escHtml(g.name)} entfernen">×</button></div>`;
      }).join("");
      return `<div class="group-card" data-gid="${ui.escHtml(g.id)}">
        <div class="group-card-head">
          <input class="group-name" value="${ui.escHtml(g.name)}" data-gid="${ui.escHtml(g.id)}" aria-label="Gruppenname" />
          <button type="button" class="btn-ghost btn-icon btn-icon-sm group-del" data-gid="${ui.escHtml(g.id)}" title="Gruppe löschen" aria-label="Gruppe löschen">${icon("trash")}</button>
        </div>
        <input class="group-desc" placeholder="Beschreibung (optional)" value="${ui.escHtml(g.description || "")}" data-gid="${ui.escHtml(g.id)}" aria-label="Beschreibung" />
        <div class="group-drop" data-gid="${ui.escHtml(g.id)}">
          ${members || '<span class="hint group-drop-hint">Noch keine Mitglieder</span>'}
        </div>
        <div class="group-add">
          <select aria-label="Mitglied für Gruppe ${ui.escHtml(g.name)} auswählen"${others.length ? "" : " disabled"}>
            <option value="">${others.length ? "Mitglied hinzufügen…" : "Alle sind Mitglied"}</option>
            ${others.map((u) => `<option value="${ui.escHtml(u.id)}">${ui.escHtml(u.display_name || u.username)}</option>`).join("")}
          </select>
          <button type="button" class="btn-ghost btn-sm" aria-label="Zur Gruppe ${ui.escHtml(g.name)} hinzufügen"${others.length ? "" : " disabled"}>Hinzufügen</button>
        </div>
      </div>`;
    }).join("");

    glist.querySelectorAll(".drag-user.in-group").forEach((el) => {
      wireDragUser(el, el.dataset.uid, el.dataset.username, el.dataset.gid);
    });
    glist.querySelectorAll(".group-drop").forEach((zone) => {
      wireDropZone(zone, (payload) => handleGroupDrop(zone.dataset.gid, payload));
    });
    glist.querySelectorAll(".group-member-del").forEach((btn) => {
      btn.onclick = async () => {
        const { uid, gid, username } = btn.closest(".drag-user").dataset;
        if (await handlePoolDrop({ uid, fromGid: gid })) focusGroup(gid, `${username} entfernt.`);
      };
    });
    glist.querySelectorAll(".group-add").forEach((row) => {
      const gid = row.closest(".group-card").dataset.gid;
      const select = row.querySelector("select");
      row.querySelector("button").onclick = async () => {
        if (!select.value) { select.focus(); return; }
        const name = select.selectedOptions[0].textContent;
        if (await handleGroupDrop(gid, { uid: select.value })) focusGroup(gid, `${name} hinzugefügt.`);
      };
    });
    glist.querySelectorAll(".group-del").forEach((btn) => {
      btn.onclick = async () => {
        if (!confirm("Gruppe wirklich löschen?\n\nDie Mitglieder verlieren den Zugriff auf alle Secrets, die nur über diese Gruppe mit ihnen geteilt sind. Bereits gelesene Passwörter kennen sie weiterhin; ändern Sie diese im Zielsystem.")) return;
        const errEl = n.querySelector("#aerr");
        try {
          await groupDelete(btn.dataset.gid);
          await ui.refreshAdmin();
          await ui.refreshSharePickers();
        } catch (e) {
          if (errEl) { errEl.hidden = false; errEl.textContent = e.message; }
        }
      };
    });
    const saveGroupField = async (gid, name, description) => {
      const errEl = n.querySelector("#aerr");
      try {
        await api("/api/admin/groups/" + encodeURIComponent(gid), {
          method: "PUT",
          body: JSON.stringify({ name: name.trim(), description: description.trim() }),
        });
        await ui.refreshAdmin();
        await ui.refreshSharePickers();
      } catch (e) {
        if (errEl) { errEl.hidden = false; errEl.textContent = e.message; }
      }
    };
    glist.querySelectorAll(".group-name").forEach((inp) => {
      inp.addEventListener("change", () => {
        const card = inp.closest(".group-card");
        const desc = card?.querySelector(".group-desc")?.value || "";
        if (inp.value.trim()) saveGroupField(inp.dataset.gid, inp.value, desc);
      });
    });
    glist.querySelectorAll(".group-desc").forEach((inp) => {
      inp.addEventListener("change", () => {
        const card = inp.closest(".group-card");
        const name = card?.querySelector(".group-name")?.value || "";
        if (name.trim()) saveGroupField(inp.dataset.gid, name, inp.value);
      });
    });
  }

  function userActionButtons(u) {
    return `<div class="row user-row-actions">
      <button class="btn-ghost btn-icon btn-icon-sm" data-edit-user="${ui.escHtml(u.id)}" type="button" title="Benutzer bearbeiten" aria-label="Benutzer bearbeiten">${icon("edit")}</button>
      ${u.status !== "disabled" ? u.id === vault.me?.user_id ? "" : `<button class="btn-ghost btn-icon btn-icon-sm" data-dis="${ui.escHtml(u.id)}" type="button" title="Benutzer deaktivieren" aria-label="${ui.escHtml(u.username)} deaktivieren">${icon("lock")}</button>` : `<button class="btn-ghost btn-sm" data-enable="${ui.escHtml(u.id)}" type="button" aria-label="${ui.escHtml(u.username)} wieder aktivieren">Aktivieren</button>`}
      ${u.totp_enabled && u.id !== vault.me?.user_id ? `<button class="btn-ghost btn-sm" data-reset-totp="${ui.escHtml(u.id)}" type="button" aria-label="2FA von ${ui.escHtml(u.username)} zurücksetzen">2FA zurücksetzen</button>` : ""}
      ${u.has_passkey && u.id !== vault.me?.user_id ? `<button class="btn-ghost btn-sm" data-reset-passkeys="${ui.escHtml(u.id)}" type="button" aria-label="Passkeys von ${ui.escHtml(u.username)} zurücksetzen">Passkeys zurücksetzen</button>` : ""}
    </div>`;
  }

  /** Titles are only known for secrets the admin can open; the rest is counted. */
  function secretNames(ids) {
    const titles = ids.map((id) => vault.secretsCache.find((it) => it.id === id)?._title).filter(Boolean);
    const rest = ids.length - titles.length;
    if (!titles.length) return `ohne Ihren Zugriff, Kennung ${ids.join(", ")}`;
    return titles.map((t) => `„${t}“`).join(", ") + (rest ? ` und ${rest} ohne Ihren Zugriff` : "");
  }

  function bindUserRowActions(container, users) {
    container.querySelectorAll("[data-edit-user]").forEach((btn) => {
      btn.onclick = () => {
        const u = users.find((x) => x.id === btn.dataset.editUser);
        if (u) openUserEditor(u);
      };
    });
    container.querySelectorAll("[data-reset-totp]").forEach((btn) => {
      btn.onclick = async () => {
        const u = users.find((x) => x.id === btn.dataset.resetTotp);
        const hint = n.querySelector("#udisable_hint");
        if (!u || !confirm(`2FA von ${u.username} zurücksetzen?\n\nDanach genügt zur Anmeldung das Login-Passwort, bis 2FA neu eingerichtet ist. Prüfen Sie vorher, dass die Anfrage wirklich von dieser Person kommt. Offene Sitzungen werden beendet.`)) return;
        try {
          await postConfirmed(`/api/admin/users/${u.id}/totp/reset`, {});
          await ui.refreshAdmin();
          hint.textContent = `2FA von ${u.username} zurückgesetzt. Die Person kann sich jetzt mit dem Login-Passwort anmelden und 2FA neu einrichten.`;
        } catch (e) {
          hint.textContent = e.message;
        }
        hint.hidden = false;
      };
    });
    container.querySelectorAll("[data-reset-passkeys]").forEach((btn) => {
      btn.onclick = async () => {
        const u = users.find((x) => x.id === btn.dataset.resetPasskeys);
        const hint = n.querySelector("#udisable_hint");
        if (!u || !confirm(`Alle Passkeys von ${u.username} entfernen?\n\nDanach ist die Anmeldung mit dem Login-Passwort wieder möglich. Prüfen Sie vorher, dass die Anfrage wirklich von dieser Person kommt. Offene Sitzungen werden beendet.`)) return;
        try {
          await postConfirmed(`/api/admin/users/${u.id}/passkeys/reset`, {});
          await ui.refreshAdmin();
          hint.textContent = `Passkeys von ${u.username} entfernt.`;
        } catch (e) {
          hint.textContent = e.message;
        }
        hint.hidden = false;
      };
    });
    container.querySelectorAll("[data-enable]").forEach((btn) => {
      btn.onclick = async () => {
        const u = users.find((x) => x.id === btn.dataset.enable);
        const hint = n.querySelector("#udisable_hint");
        if (!u || !confirm(`${u.username} wieder aktivieren?\n\nDie Person kann sich danach mit den bisherigen Passwörtern anmelden und hat wieder Zugriff auf alle Secrets, bei denen die Freigabe noch besteht.`)) return;
        try {
          await postConfirmed(`/api/admin/users/${u.id}/enable`, {});
          await ui.refreshAdmin();
          hint.textContent = `${u.username} ist wieder aktiv. Secrets, die inzwischen neu verschlüsselt wurden, müssen neu geteilt werden.` +
            (u.auth_backend === "ldap" ? " Fehlt die Person weiter im LDAP-Verzeichnis, sperrt sie der nächste Abgleich wieder." : "");
        } catch (e) {
          hint.textContent = e.message;
        }
        hint.hidden = false;
      };
    });
    container.querySelectorAll("[data-dis]").forEach((btn) => {
      btn.onclick = async () => {
        const uid = btn.dataset.dis;
        const name = users.find((x) => x.id === uid)?.username || "Benutzer";
        const hint = n.querySelector("#udisable_hint");
        if (!confirm(`${name} deaktivieren?\n\nDie Person wird sofort abgemeldet und kann sich nicht mehr anmelden, bis das Konto wieder aktiviert wird.`)) return;
        try {
          await apiConfirmed("/api/admin/users/" + uid + "/disable", { method: "POST", body: "{}" });
        } catch (e) {
          hint.textContent = e.message;
          hint.hidden = false;
          return;
        }
        try {
          const secrets = await api("/api/admin/users/" + uid + "/accessible-secrets");
          hint.hidden = false;
          hint.textContent = secrets.length
            ? `Benutzer deaktiviert. Zugriff bestand auf ${secrets.length === 1 ? "1 Secret" : secrets.length + " Secrets"}: ${secretNames(secrets.map((x) => x.id))}. ` +
              "Bitte dort die Freigabe entfernen und das Passwort ändern, da es bekannt sein kann."
            : "Benutzer deaktiviert. Es bestand kein Zugriff auf Secrets.";
        } catch (_) {
          hint.hidden = false;
          hint.textContent = "Benutzer deaktiviert. Die Liste der betroffenen Secrets konnte nicht geladen werden. " +
            "Bitte bei Secrets mit dessen Zugriff die Freigabe entfernen und das Passwort ändern.";
        }
        await ui.refreshAdmin();
      };
    });
  }

  function syncUsersViewToggle() {
    n.querySelectorAll("[data-users-view]").forEach((btn) => {
      const on = btn.dataset.usersView === vault.usersViewMode;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }

  function setUsersViewMode(mode) {
    if (mode !== "list" && mode !== "table" && mode !== "tiles") return;
    vault.usersViewMode = mode;
    try { localStorage.setItem("tv-users-view", mode); } catch (_) {}
    syncUsersViewToggle();
    paintUsersList(vault.adminUsers);
  }

  function paintUsersList(users) {
    vault.adminUsers = users || [];
    const list = n.querySelector("#ulist");
    if (!list) return;
    list.innerHTML = "";
    list.className = "list users-list users-view-" + vault.usersViewMode;
    if (!vault.adminUsers.length) {
      list.innerHTML = "<p class='hint'>Keine Benutzer</p>";
      return;
    }
    if (vault.usersViewMode === "table") {
      const table = el(`<table class="secrets-table users-table"><thead><tr>
        <th>Benutzername</th><th>Anzeigename</th><th>E-Mail</th><th>Status</th><th>Auth</th><th>Rollen</th><th></th>
      </tr></thead><tbody></tbody></table>`);
      const tbody = table.querySelector("tbody");
      for (const u of vault.adminUsers) {
        const tr = el(`<tr>
          <td class="st-title">${ui.escHtml(u.username)}</td>
          <td>${ui.escHtml(u.display_name || "—")}</td>
          <td class="muted">${ui.escHtml(u.email || "—")}</td>
          <td>${ui.escHtml(formatUserStatus(u.status))}${u.onboarded ? " · Vault" : ""}</td>
          <td>${ui.escHtml(formatAuthBackend(u.auth_backend))}</td>
          <td>${ui.escHtml(formatUserRoles(u.roles))}</td>
          <td class="st-act"></td>
        </tr>`);
        tr.querySelector(".st-act").innerHTML = userActionButtons(u);
        tbody.appendChild(tr);
      }
      list.appendChild(table);
    } else if (vault.usersViewMode === "tiles") {
      const grid = el(`<div class="users-tiles"></div>`);
      for (const u of vault.adminUsers) {
        const tile = el(`<article class="user-tile">
          <h2 class="user-tile-title">${ui.escHtml(u.username)}</h2>
          <p class="hint user-tile-meta"></p>
          <div class="user-tile-actions"></div>
        </article>`);
        const meta = [
          u.display_name || "—",
          formatUserStatus(u.status) + (u.onboarded ? " · Vault" : ""),
          formatAuthBackend(u.auth_backend),
          formatUserRoles(u.roles),
        ];
        tile.querySelector(".user-tile-meta").textContent = meta.join(" · ");
        tile.querySelector(".user-tile-actions").innerHTML = userActionButtons(u);
        grid.appendChild(tile);
      }
      list.appendChild(grid);
    } else {
      list.innerHTML = vault.adminUsers.map((u) =>
        `<div class="list-row user-row">
          <div class="list-row-main">
            <strong>${ui.escHtml(u.username)}</strong>
            <span class="hint">${ui.escHtml(u.display_name || "—")} · ${ui.escHtml(formatUserStatus(u.status))}${u.onboarded ? " · Vault" : ""} · ${ui.escHtml(formatAuthBackend(u.auth_backend))} · ${ui.escHtml(formatUserRoles(u.roles))}</span>
          </div>
          ${userActionButtons(u)}
        </div>`
      ).join("");
    }
    bindUserRowActions(list, vault.adminUsers);
  }

  function closeUserCreateModal() {
    const modal = n.querySelector("#userCreateModal");
    document.body.classList.remove("admin-modal-open");
    closeModal(modal);
  }

  function openUserCreateModal() {
    const modal = n.querySelector("#userCreateModal");
    if (!modal) return;
    n.querySelector("#nuser").value = "";
    n.querySelector("#ndisplay").value = "";
    n.querySelector("#nemail").value = "";
    n.querySelector("#npw").value = "";
    paintStrength(n.querySelector("#npw"));
    n.querySelector("#nauth").value = "local";
    const err = n.querySelector("#uc_err");
    if (err) err.hidden = true;
    syncNewUserAuthUI();
    openModal(modal, closeUserCreateModal, { focus: n.querySelector("#nuser") });
    document.body.classList.add("admin-modal-open");
  }

  n.querySelector("#uopenCreate")?.addEventListener("click", openUserCreateModal);
  n.querySelector("#userCreateClose")?.addEventListener("click", closeUserCreateModal);
  n.querySelector("#userCreateBackdrop")?.addEventListener("click", closeUserCreateModal);
  n.querySelectorAll("[data-users-view]").forEach((btn) => {
    btn.onclick = () => setUsersViewMode(btn.dataset.usersView);
  });
  syncUsersViewToggle();

  const userEditModal = n.querySelector("#userEditModal");
  if (userEditModal) {
    n.querySelector("#userEditClose").onclick = closeUserEditor;
    n.querySelector("#userEditBackdrop").onclick = closeUserEditor;
    n.querySelector("#ue_save").onclick = async () => {
      if (!editingUser) return;
      const errEl = n.querySelector("#ue_err");
      errEl.hidden = true;
      try {
        const roles = [];
        if (n.querySelector("#ue_role_member").checked) roles.push("member");
        if (n.querySelector("#ue_role_admin").checked) roles.push("tenant_admin");
        if (n.querySelector("#ue_role_auditor").checked) roles.push("auditor");
        if (n.querySelector("#ue_role_plat").checked) roles.push("platform_admin");
        if (!roles.length) throw new Error("Mindestens eine Rolle wählen");
        const body = {
          display_name: n.querySelector("#ue_display").value.trim(),
          email: n.querySelector("#ue_email").value.trim(),
          roles,
        };
        const pw = n.querySelector("#ue_password").value;
        if (pw) {
          if (editingUser.auth_backend === "ldap") throw new Error("Login-Passwort nur für lokale Benutzer");
          const pwErr = localLoginPasswordError(pw, [editingUser.username, body.display_name, body.email]);
          if (pwErr) throw new Error(pwErr);
          body.password = pw;
        }
        const save = () => postConfirmed("/api/admin/users/" + encodeURIComponent(editingUser.id), body, "PUT");
        try {
          await save();
        } catch (e) {
          if (e.code !== "ldap_platform_admin" || !e.ldapServer) throw e;
          if (!confirm(`${e.message}\n\nTrotzdem zum Plattform-Administrator machen?`)) return;
          body.ldap_server = e.ldapServer;
          await save();
        }
        closeUserEditor();
        await ui.refreshAdmin();
      } catch (e) {
        errEl.hidden = false;
        errEl.textContent = e.message;
      }
    };
  }

  let ldapSearchHits = [];

  function paintLDAPSearchResults(users) {
    ldapSearchHits = users || [];
    const box = n.querySelector("#ldap_user_results");
    const importBtn = n.querySelector("#ldap_user_import");
    if (!box) return;
    if (!ldapSearchHits.length) {
      box.innerHTML = "<p class='hint'>Keine Treffer</p>";
      if (importBtn) importBtn.hidden = true;
      return;
    }
    const importable = ldapSearchHits.filter((u) => !u.provisioned);
    box.innerHTML = ldapSearchHits.map((u, i) =>
      `<label class="list-row ldap-hit-row">
        <input type="checkbox" data-ldap-hit="${i}" ${u.provisioned ? "disabled" : "checked"} />
        <span><strong>${ui.escHtml(u.username)}</strong>
          <span class="hint">${ui.escHtml(u.display_name || "—")}${u.email ? " · " + ui.escHtml(u.email) : ""}${u.provisioned ? " · bereits angelegt" : ""}</span>
        </span>
      </label>`
    ).join("");
    if (importBtn) importBtn.hidden = importable.length === 0;
  }

  function syncNewUserAuthUI() {
    const ldap = n.querySelector("#nauth")?.value === "ldap";
    const pwBlock = n.querySelector("#npw_block");
    if (pwBlock) pwBlock.hidden = !!ldap;
  }
  n.querySelector("#nauth")?.addEventListener("change", syncNewUserAuthUI);
  syncNewUserAuthUI();

  n.querySelector("#ldap_user_search")?.addEventListener("click", async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    const q = (n.querySelector("#ldap_user_q")?.value || "").trim();
    if (q.length < 2) {
      err.hidden = false; err.textContent = "Suchbegriff mindestens 2 Zeichen";
      return;
    }
    try {
      const res = await api("/api/admin/ldap/users?q=" + encodeURIComponent(q));
      paintLDAPSearchResults(res.users || []);
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  });
  n.querySelector("#ldap_user_q")?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      n.querySelector("#ldap_user_search")?.click();
    }
  });
  n.querySelector("#ldap_user_import")?.addEventListener("click", async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    const names = [];
    n.querySelectorAll("[data-ldap-hit]").forEach((cb) => {
      if (!cb.checked || cb.disabled) return;
      const hit = ldapSearchHits[Number(cb.dataset.ldapHit)];
      if (hit?.username) names.push(hit.username);
    });
    if (!names.length) return;
    try {
      const res = await api("/api/admin/ldap/users/import", {
        method: "POST",
        body: JSON.stringify({ usernames: names }),
      });
      const failed = (res.failed || []).length;
      err.hidden = false;
      err.style.color = failed ? "" : "var(--color-ok)";
      err.textContent = `Import: ${res.created || 0} neu, ${res.skipped || 0} bereits vorhanden` +
        (failed ? `, ${failed} fehlgeschlagen` : "");
      await ui.refreshAdmin();
      if (n.querySelector("#ldap_user_q")?.value.trim().length >= 2) {
        n.querySelector("#ldap_user_search")?.click();
      }
    } catch (e) {
      err.hidden = false; err.style.color = "";
      err.textContent = e.message;
    }
  });

  n.querySelector("#ucreate").onclick = async () => {
    const err = n.querySelector("#uc_err");
    err.hidden = true;
    try {
      const authBackend = n.querySelector("#nauth")?.value || "local";
      const body = {
        username: n.querySelector("#nuser").value.trim(),
        display_name: n.querySelector("#ndisplay").value.trim(),
        email: n.querySelector("#nemail").value.trim(),
        auth_backend: authBackend,
      };
      if (authBackend === "local") {
        const pw = n.querySelector("#npw").value;
        const pwErr = localLoginPasswordError(pw, ["#nuser", "#ndisplay", "#nemail"].map((id) => n.querySelector(id).value));
        if (pwErr) throw new Error(pwErr);
        body.password = pw;
      }
      await apiConfirmed("/api/admin/users", { method: "POST", body: JSON.stringify(body) });
      closeUserCreateModal();
      await ui.refreshAdmin();
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  };
  n.querySelector("#gcreate").onclick = async () => {
    const err = n.querySelector("#aerr"); err.hidden = true;
    try {
      await api("/api/admin/groups", {
        method: "POST",
        body: JSON.stringify({ name: n.querySelector("#gname").value.trim() }),
      });
      n.querySelector("#gname").value = "";
      await ui.refreshAdmin();
    } catch (e) {
      err.hidden = false; err.textContent = e.message;
    }
  };
}
