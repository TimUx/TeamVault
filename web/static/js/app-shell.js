// Markup of the app page.
// Classic script: all files in js/ and app.js share one global scope.

const EXPORT_FORMATS = {
  backup: { id: "sExportBak", icon: "appBackup", name: "TeamVault", ext: "tvbak", encrypted: true },
  kdbx: { id: "sExportKdbx", icon: "key", name: "KeePass", ext: "kdbx", encrypted: true },
  "bitwarden-encrypted": { id: "sExportBwEncrypted", icon: "appBitwarden", name: "Bitwarden", ext: "json", encrypted: true },
  pgp: { id: "sExportPgp", icon: "mail", name: "OpenPGP", ext: "gpg", encrypted: true },
  zip: { id: "sExportZip", icon: "appBackup", name: "ZIP (AES-256)", ext: "zip", encrypted: true },
  teamvault: { id: "sExportTv", icon: "appTeamvault", name: "TeamVault", ext: "json" },
  bitwarden: { id: "sExportJson", icon: "appBitwarden", name: "Bitwarden", ext: "json" },
  xml: { id: "sExportXml", icon: "key", name: "KeePass", ext: "xml" },
  csv: { id: "sExportCsv", icon: "appCsv", name: "Tabelle", ext: "csv" },
};

function exportFormatsHTML(single = false) {
  function group(encrypted, label, symbol) {
    const buttons = Object.entries(EXPORT_FORMATS).filter(([, f]) => !!f.encrypted === encrypted)
      .map(([format, f]) => `<button type="button" class="btn-ghost btn-sm btn-with-ico"
        ${single ? "" : `id="${f.id}"`} data-export="${format}">
        ${btnLabel(f.icon, f.name)} <span class="export-ext">.${f.ext}</span></button>`).join("");
    const heading = icon(symbol) + label;
    const tools = `<div class="secrets-actions-tools" role="group" aria-label="${label}">${buttons}</div>`;
    if (encrypted) return `<div class="export-group encrypted"><div class="export-heading">${heading}</div>${tools}</div>`;
    const blocked = vault.policy?.block_plain_exports === true;
    return `<details class="export-group" data-plain-export ${blocked ? "hidden" : ""}>
      <summary class="export-heading">${heading}</summary>${tools}
    </details>
    <p class="hint export-policy" data-export-blocked ${blocked ? "" : "hidden"}>Ihre Organisation erlaubt nur verschlüsselte Exporte.</p>`;
  }
  return group(true, "Verschlüsselt", "lock") + group(false, "Unverschlüsselt", "unlock");
}

function appShellHTML() {
  return `<div class="app-frame">
    <aside class="app-sidebar" id="appSidebar">
      <div class="app-sidebar-brand">${brandMark("brand-ico")} <span>TeamVault</span></div>
      <nav class="app-sidebar-nav" id="appSidebarNav">
        ${navSection("vault", "Vault", `
          ${navLink("vault:mine", "key", "Meine Secrets", "active")}
          ${navLink("vault:shared", "share", "Geteilte Secrets")}
          ${navLink("vault:favorites", "star", "Favoriten")}
          ${navLink("vault:check", "shield", "Passwort-Check")}
          ${navLink("vault:trash", "trash", "Papierkorb")}
          ${navLink("vault:create", "plus", "Neu anlegen")}
          ${navLink("vault:import", "upload", "Import")}
          ${navLink("vault:backup", "download", "Sicherung")}
        `)}
        ${navSection("account", "Konto &amp; Sicherheit", `
          ${navLink("account:security", "shield", "Passwörter &amp; 2FA")}
          ${navLink("account:offline", "lock", "Offline-Vault")}
          ${navLink("account:clients", "download", "Clients")}
          ${navLink("account:profile", "user", "Einstellungen")}
          <a class="sidebar-link" href="${tvPath("/help")}" target="_blank" rel="noopener"><span class="nav-ico">${icon("book")}</span><span>Hilfe</span></a>
        `)}
        ${navSection("admin", "Administration", `
          <div class="sidebar-nav-group-label">Tenant-Administration</div>
          ${navSubSection("admin-org", "Benutzer &amp; Gruppen", `
            ${navLink("admin:users", "users", "Benutzer", "admin-link", 'data-admin-only')}
            ${navLink("admin:groups", "group", "Gruppen", "admin-link", 'data-admin-only')}
          `)}
          ${navSubSection("admin-connect", "Verbindungen", `
            ${navLink("admin:trust", "cert", "Firmen-CA", "admin-link", 'data-admin-only data-platform-only')}
            ${navLink("admin:access", "network", "Zugriff &amp; Proxy", "admin-link", 'data-admin-only data-platform-only')}
            ${navLink("admin:ldap", "network", "LDAP", "admin-link", 'data-admin-only')}
            ${navLink("admin:sso", "unlock", "SSO", "admin-link", 'data-admin-only')}
            ${navLink("admin:smtp", "mail", "SMTP", "admin-link", 'data-admin-only data-platform-only')}
            ${navLink("admin:clients", "download", "Client-Integrationen", "admin-link", 'data-admin-only data-platform-only')}
          `)}
          ${navSubSection("admin-security", "Sicherheit", `
            ${navLink("admin:crypto", "shield", "Krypto &amp; Policy", "admin-link", 'data-admin-only data-platform-only')}
            ${navLink("admin:recovery", "lock", "Recovery &amp; Escrow", "admin-link", 'data-admin-only')}
            ${navLink("admin:apikeys", "key", "API-Keys", "admin-link", 'data-admin-only data-platform-only')}
          `)}
          <div class="sidebar-nav-group-label">Plattform-Administration</div>
          ${navSubSection("admin-platform", "Plattform", `
            ${navLink("admin:platform", "building", "Tenants &amp; Migration", "admin-link platform-link", 'data-admin-only data-platform-only hidden')}
            ${navLink("admin:system", "info", "System", "admin-link", 'data-admin-only data-platform-only')}
            ${navLink("admin:audit", "clipboard", "Audit", "admin-link", 'data-admin-only')}
          `)}
        `, 'id="navAdminSection" hidden')}
      </nav>
      <div class="app-sidebar-foot">
        <p class="offline-sync-bar hint" id="offlineSyncBar" hidden role="status"></p>
        <button class="btn-ghost btn-with-ico btn-sm" type="button" id="out">${btnLabel("logout", "Abmelden")}</button>
      </div>
    </aside>

    <div class="app-main">
      <header class="app-topbar">
        <button type="button" class="menu-toggle btn-icon" id="menuToggle" aria-label="Menü">${icon("menu")}</button>
        <h1 id="pageTitle">Vault</h1>
        <div class="app-topbar-actions">
          <span class="app-security-status" id="securityStatus" role="status">Vault entsperrt</span>
          <button type="button" class="btn-ghost btn-sm btn-with-ico" id="lockNow">${btnLabel("lock", "Sperren")}</button>
          <button type="button" class="btn-icon" data-theme-toggle aria-label="Dunkelmodus" title="Dunkelmodus">${icon("moon")}</button>
        </div>
      </header>
      <div class="offline-banner hint" id="offlineBanner" hidden role="status">Offline-Modus — nur Lesen. Änderungen sind erst nach Online-Anmeldung möglich.</div>

      <div class="notice-bar" id="noticeBar"></div>

      <div class="app-content">
        <div id="lockOverlay" class="lock-overlay" hidden role="dialog" aria-modal="true" aria-labelledby="lockTitle">
          <div class="lock-card">
            <h1 id="lockTitle">${icon("lock", "heading-ico")} Vault gesperrt</h1>
            ${hintBox("Zum Entsperren das Master-Passwort erneut eingeben.")}
            <label for="lockMpw">Master-Passwort</label>
            <input id="lockMpw" type="password" autocomplete="current-password" />
            <label id="lockOfflineKeyFileWrap" hidden>Software-Key-Datei
              <input id="lockOfflineKeyFile" type="file" accept=".json,application/json" />
            </label>
            <label id="lockOfflineKeyTextWrap" hidden>Software-Key (Base64)
              <input id="lockOfflineKeyText" type="password" autocomplete="off" />
            </label>
            <label id="lockOfflineHardwareWrap" hidden>FIDO2-Security-Key
              <select id="lockOfflineHardwareKey"></select>
            </label>
            <button type="button" class="btn-ghost" id="lockRecover">Master-Passwort vergessen?</button>
            <p class="hint" id="lockRecoverHelp" role="status" hidden></p>
            <div class="error" id="lockErr" hidden role="alert"></div>
            <div class="row"><button class="btn-accent btn-with-ico" type="button" id="lockUnlock">${btnLabel("unlock", "Entsperren")}</button></div>
          </div>
        </div>

        <div class="panel app-unlock-panel" id="unlock">
          <h1>${icon("unlock", "heading-ico")} Vault entsperren</h1>
          ${hintBox("Das Master-Passwort bleibt im Browser.", { id: "unlockLead" })}
          ${hintBox("Offline: Master-Passwort und Software-Key sind erforderlich. Der Key wird nicht im Cache gespeichert.", { id: "offlineUnlockHint", hidden: true })}
          <label id="offlineSnapLabel" hidden for="offlineSnap">Gespeicherte Offline-Kopie</label>
          <select id="offlineSnap" hidden></select>
          <label id="offlineKeyFileWrap" hidden>Software-Key-Datei
            <input id="offlineKeyFile" type="file" accept=".json,application/json" />
          </label>
          <label id="offlineKeyTextWrap" hidden>oder Software-Key (Base64)
            <input id="offlineKeyText" type="password" autocomplete="off" />
          </label>
          <label id="offlineHardwareUnlockWrap" hidden>FIDO2-Security-Key
            <select id="offlineHardwareUnlockKey"></select>
          </label>
          <label for="mpw">Master-Passwort</label><input id="mpw" type="password" autocomplete="current-password" />
          <div class="error" id="uerr" hidden role="alert" aria-live="assertive"></div>
          <div class="row"><button class="btn-accent btn-with-ico" type="button" id="ulock">${btnLabel("unlock", "Entsperren")}</button></div>
          <div class="unlock-recovery-section" id="unlockRecoverySection" hidden>
            <details id="unlockRecoveryDetails">
              <summary>Recovery-Optionen anzeigen</summary>
              <p class="hint unlock-recovery-hint" id="unlockRecoveryHint">Wiederherstellung mit Recovery-Kit oder nach Online-Anmeldung starten.</p>
              <div class="row unlock-secondary-row" id="unlockOnlineRecoveryRow" hidden><button class="btn-ghost btn-sm" type="button" id="unlockOnlineRecovery">Online anmelden für Recovery</button></div>
              <div class="row unlock-secondary-row" id="unlockRecoveryRow" hidden><button class="btn-ghost btn-sm" type="button" id="unlockRecoveryToggle" aria-controls="unlockRecoveryWrap" aria-expanded="false">Master-Passwort wiederherstellen</button></div>
              <div id="unlockRecoveryWrap" hidden>
                <label for="recoverKit">Recovery-Kit (Base64)</label><input id="recoverKit" type="password" autocomplete="off" spellcheck="false" />
                <button class="btn-ghost" id="toggleKit" type="button" aria-controls="recoverKit">Kit anzeigen</button>
                <label for="recoverMpw">Neues Master-Passwort (${MASTER_PASSWORD_POLICY})</label><input id="recoverMpw" type="password" data-strength autocomplete="new-password" />
                <label for="recoverMpw2">Neues Master-Passwort wiederholen</label><input id="recoverMpw2" type="password" autocomplete="new-password" />
                <div class="row"><button class="btn-accent" type="button" id="unlockRecover">Mit Recovery-Kit wiederherstellen</button></div>
              </div>
              <div id="escrowRecovery" hidden>
                <div id="escrowNone" hidden><p class="hint">Für Ihr Konto ist keine Wiederherstellung hinterlegt. Bitte wenden Sie sich an Ihre Administration.</p></div>
                <div id="escrowBlocked" hidden><p class="hint" id="escrowBlockedText"></p></div>
                <div id="escrowAsk" hidden>
                  <p class="hint">Master-Passwort vergessen? Wählen Sie ein neues und stellen Sie einen Antrag. Die Administration und die Verwahrer der Escrow-Shares müssen zustimmen.</p>
                  <label for="escrowMpw">Neues Master-Passwort (${MASTER_PASSWORD_POLICY})</label><input id="escrowMpw" type="password" data-strength autocomplete="new-password" />
                  <label for="escrowMpw2">Neues Master-Passwort wiederholen</label><input id="escrowMpw2" type="password" autocomplete="new-password" />
                  <div class="row"><button class="btn-accent" type="button" id="escrowAskGo">Wiederherstellung beantragen</button></div>
                </div>
                <div id="escrowWait" hidden>
                  <p id="escrowWaitState"></p>
                  <p class="hint" id="escrowCodeHint"></p>
                  <code id="escrowCode" class="fingerprint"></code>
                  <div class="row"><button class="btn-ghost btn-sm" type="button" id="escrowReload">Stand aktualisieren</button></div>
                </div>
                <div id="escrowReady" hidden>
                  <p>Ihre Wiederherstellung ist freigegeben.</p>
                  <label for="escrowFinishMpw">Neues Master-Passwort, das Sie beim Antrag gewählt haben</label><input id="escrowFinishMpw" type="password" autocomplete="current-password" />
                  <div class="row"><button class="btn-accent" type="button" id="escrowFinish">Wiederherstellung abschließen</button></div>
                </div>
                <div class="row unlock-secondary-row" id="escrowCancelRow" hidden><button class="btn-ghost btn-sm" type="button" id="escrowCancel">Antrag zurückziehen</button></div>
              </div>
            </details>
          </div>
        </div>

        <div id="vaultui" hidden>
          <div class="app-tab active" data-pane="vault">
            <div class="vault-section active" data-vault="secrets">
              <div class="secrets-workspace">
                <div class="panel secrets-stage">
                  <div class="secrets-search" role="search">
                    ${icon("search", "secrets-search-ico")}
                    <input id="ssearch" type="search" placeholder="Suchen: Titel, Tags, Benutzer, Gruppen…" aria-label="Secrets durchsuchen" autocomplete="off" />
                  </div>
                  <div id="expiryBanner" class="expiry-banner" role="status" hidden>
                    <span id="expiryBannerText"></span>
                    <button type="button" class="btn-ghost btn-sm" id="expiryBannerOpen">Ansehen</button>
                  </div>
                  <div class="secrets-stage-head">
                    <div class="secrets-stage-tools">
                      <button type="button" class="btn-ghost btn-sm btn-with-ico" id="selAllVisible" role="checkbox" title="Alle Einträge dieser Ansicht auswählen oder abwählen" aria-describedby="selAllVisibleState" aria-checked="false">${btnLabel("checkSquare", "Alle auswählen")}</button>
                      <span id="selAllVisibleState" class="visually-hidden">Keine Einträge dieser Ansicht sind ausgewählt</span>
                    </div>
                    <button type="button" class="btn-ghost btn-sm btn-with-ico secrets-sidebar-toggle" id="sSidebarToggle" aria-expanded="true" aria-controls="sSecretsSidebar">${btnLabel("open", "Optionen ausblenden")}</button>
                  </div>
                  <div id="slistErr" class="panel" role="alert" hidden>
                    <p class="error" id="slistErrText"></p>
                    <div class="row">
                      <button class="btn-ghost" type="button" id="slistRetry">Erneut versuchen</button>
                      <button class="btn-ghost" type="button" id="slistLogin">Zur Anmeldung</button>
                    </div>
                  </div>
                  <div id="slist" class="list secrets-list"></div>
                </div>
                <aside class="vault-chrome vault-chrome-side" id="sSecretsSidebar">
                  <div class="secrets-sidebar-section secrets-sidebar-static">
                    <p class="secrets-actions-heading">Ansicht</p>
                    <div class="secrets-toolbar-row">
                      <div class="secrets-view-toggle" role="group" aria-label="Ansicht">
                        <button type="button" class="btn-icon" data-view="list" title="Liste" aria-label="Liste">${icon("layoutList")}</button>
                        <button type="button" class="btn-icon" data-view="table" title="Tabelle" aria-label="Tabelle">${icon("layoutTable")}</button>
                        <button type="button" class="btn-icon" data-view="tiles" title="Kacheln" aria-label="Kacheln">${icon("layoutGrid")}</button>
                      </div>
                      <div class="secrets-view-toggle secrets-sort-toggle" role="group" aria-label="Sortierung">
                        <button type="button" class="btn-icon" data-sort="title-asc" title="Titel A–Z" aria-label="Titel A–Z">${icon("sortAsc")}</button>
                        <button type="button" class="btn-icon" data-sort="title-desc" title="Titel Z–A" aria-label="Titel Z–A">${icon("sortDesc")}</button>
                        <button type="button" class="btn-icon" data-sort="recent" title="Zuletzt geändert" aria-label="Zuletzt geändert">${icon("recent")}</button>
                      </div>
                    </div>
                  </div>
                  <div class="secrets-sidebar-section secrets-sidebar-static" id="sActionsWrap">
                    <p class="secrets-actions-heading">Export</p>
                    ${exportFormatsHTML()}
                    <div class="secrets-sidebar-status">
                      <span class="hint" id="sCount"></span>
                      <span class="hint secrets-status-sep">–</span>
                      <span class="hint secrets-actions-meta" id="selCount">Keine Auswahl</span>
                    </div>
                    ${hintBox("Ohne Auswahl werden alle Einträge der aktuellen Ansicht exportiert, auch die noch nicht angezeigten.", { className: "hint-box-compact secrets-export-note", id: "sExportSummary" })}
                    <div class="secrets-load-more" id="sLoadMoreWrap" hidden>
                      <p class="hint" id="sLoadMoreHint"></p>
                      <button type="button" class="btn-ghost btn-sm" id="sMore">Weitere anzeigen</button>
                    </div>
                  </div>
                  <div class="secrets-sidebar-section secrets-sidebar-static" id="sBatchWrap" hidden>
                    <p class="secrets-actions-heading">Auswahl bearbeiten</p>
                    <label for="sBatchTags">Tags ergänzen</label>
                    <input id="sBatchTags" type="text" placeholder="prod, storage (Komma)" autocomplete="off" />
                    <div class="secrets-batch-row">
                      <button type="button" class="btn-ghost btn-sm" id="sBatchApplyTags">Auf Auswahl anwenden</button>
                    </div>
                    <label class="secrets-batch-share-label" for="sBatchTagsRemove">Tags entfernen</label>
                    <input id="sBatchTagsRemove" type="text" placeholder="alt, test (Komma)" autocomplete="off" />
                    <div class="secrets-batch-row">
                      <button type="button" class="btn-ghost btn-sm" id="sBatchRemoveTags">Von Auswahl entfernen</button>
                    </div>
                    <label class="secrets-batch-share-label" for="sBatchFavMode">Favorit</label>
                    <div class="secrets-batch-share-grid">
                      <select id="sBatchFavMode" aria-label="Auswahl: Favorit">
                        <option value="on">Als Favorit markieren</option>
                        <option value="off">Favorit entfernen</option>
                      </select>
                      <button type="button" class="btn-ghost btn-sm" id="sBatchApplyFavorite">Auf Auswahl anwenden</button>
                    </div>
                    <label class="secrets-batch-share-label" for="sBatchShareKind">Teilen</label>
                    <div class="secrets-batch-share-grid">
                      <select id="sBatchShareKind" aria-label="Auswahl: Teilen Typ">
                        <option value="user" selected>Benutzer</option>
                        <option value="group">Gruppe</option>
                      </select>
                      <select id="sBatchShareTarget" aria-label="Auswahl: Teilen Ziel"></select>
                    </div>
                    <label class="inline access-cap-pick">Rechte
                      <select id="sBatchShareCap" aria-label="Auswahl: Teilen Rechte">
                        <option value="write" selected>Bearbeiten</option>
                        <option value="share">Teilen</option>
                        <option value="admin">Verwalten</option>
                      </select>
                    </label>
                    <div class="secrets-batch-row">
                      <button type="button" class="btn-ghost btn-sm" id="sBatchApplyShare">Teilen auf Auswahl</button>
                      <button type="button" class="btn-ghost btn-sm" id="sBatchSetShareCap">Rechte ändern</button>
                      <button type="button" class="btn-ghost btn-sm" id="sBatchUnshare">Freigabe entfernen</button>
                    </div>
                    <div class="secrets-batch-row">
                      <button type="button" class="btn-danger btn-sm" id="sBatchDelete">Auswahl löschen</button>
                    </div>
                    <span class="hint secrets-actions-meta" id="sBatchStatus">Auswahl erforderlich</span>
                    ${hintBox("Ändert nur ausgewählte, sichtbare Secrets mit Zugriff.", { className: "hint-box-compact secrets-batch-note" })}
                  </div>
                  <div class="secrets-sidebar-section secrets-sidebar-static tag-filter-wrap">
                    <p class="secrets-actions-heading">Filter</p>
                    <p class="field-title">Tags</p>
                    <div class="tag-filter panel-inset" id="stagFilter">
                      <div class="tag-filter-head">
                        <button type="button" class="btn-ghost btn-sm btn-with-ico tag-filter-clear" id="stagClear" title="Tag-Filter leeren" aria-label="Tag-Filter leeren">${btnLabel("close", "Leeren")}</button>
                      </div>
                      ${hintBox("Bei mehreren Tags müssen alle passen.", { className: "hint-box-compact tag-filter-hint-box", id: "stagSummary" })}
                      <div id="stagOptions" class="tag-filter-options tags"></div>
                    </div>
                  </div>
                </aside>
              </div>
              <div class="secret-modal" id="sdetail" hidden role="dialog" aria-modal="true" aria-labelledby="dtitle">
                <div class="secret-modal-backdrop" id="sdetailBackdrop"></div>
                <div class="secret-modal-panel panel">
                  <div class="secret-modal-head">
                    <h1 id="dtitle">Secret</h1>
                    <div class="row row-compact">
                      <button class="btn-accent btn-sm btn-with-ico" type="button" id="dedit">${btnLabel("edit", "Bearbeiten")}</button>
                      ${closeButtonHtml("sdetailClose")}
                    </div>
                  </div>
                  <div id="dview">
                    <div id="dfields" class="secret-fields"></div>
                    <p class="hint" id="drec"></p>
                    <div id="accessPanel" class="access-panel" hidden>
                      <h3 class="access-panel-title">Zugriff</h3>
                      ${hintBox("Empfänger auswählen, Rechte prüfen, dann unten bestätigen. Wer das Secret einmal gesehen hat, kennt es auch nach dem Entziehen. Ändern Sie dann das Passwort selbst.")}
                      <label class="inline access-cap-pick">Rechte für neue Freigaben
                        <select id="dShareCap" aria-label="Rechte für neue Freigaben">
                          <option value="write" selected>Bearbeiten</option>
                          <option value="share">Teilen</option>
                          <option value="admin">Verwalten</option>
                        </select>
                      </label>
                      <div class="access-workspace">
                        <div class="panel-inset access-col">
                          <h3>Verfügbar</h3>
                          <input id="accessAvailSearch" type="search" aria-label="Verfügbare Empfänger suchen" placeholder="Suchen…" autocomplete="off" />
                          <div id="accessAvailable" class="access-list drag-pool" data-zone="available"></div>
                          <div class="row access-confirm">
                            <button type="button" class="btn-accent btn-sm" id="dShareGo" disabled>Erst Empfänger auswählen</button>
                            <button type="button" class="btn-ghost btn-sm" id="dShareClear" hidden>Auswahl aufheben</button>
                          </div>
                        </div>
                        <div class="panel-inset access-col">
                          <h3>Aktueller Zugriff</h3>
                          <div id="accessCurrent" class="access-list group-drop" data-zone="current"></div>
                        </div>
                      </div>
                    </div>
                    <details id="dversions" class="versions-panel" hidden>
                      <summary>Frühere Versionen</summary>
                      <div id="dversionList"></div>
                    </details>
                    <div class="row row-compact">
                      <button class="btn-danger btn-sm btn-with-ico" type="button" id="sdel">${btnLabel("trash", "Löschen")}</button>
                      <button class="btn-ghost btn-sm btn-with-ico" type="button" id="sExportOne">${btnLabel("download", "Exportieren")}</button>
                    </div>
                  </div>
                  <div id="deditForm" hidden>
                    <label for="edtitle">Titel</label><input id="edtitle" aria-required="true" aria-describedby="derr" />
                    <label for="edtags">Tags</label><input id="edtags" placeholder="storage, prod (Komma)" autocomplete="off" />
                    <label for="eduser">Benutzername</label><input id="eduser" autocomplete="off" />
                    <label for="edpw">Passwort</label>
                    <div class="row gen-row" style="margin-top:0.35rem">
                      <input id="edpw" type="password" data-strength autocomplete="off" style="flex:1" />
                      <button class="btn-ghost btn-sm btn-with-ico" type="button" id="edpwShow">${btnLabel("eye", "Anzeigen")}</button>
                      <button class="btn-ghost btn-sm btn-with-ico" type="button" id="edpwGen">${btnLabel("spark", "Generator")}</button>
                    </div>
                    <div class="gen-opts hint">
                      <label class="inline" for="edpwLen">Länge</label> <input id="edpwLen" type="number" min="12" max="64" value="20" style="width:4rem" />
                      <label class="inline"><input id="edpwSym" type="checkbox" checked /> Symbole</label>
                    </div>
                    <div id="eextraSlots" class="extra-slots"></div>
                    <div class="row extra-add-row">
                      <label class="inline">Feld hinzufügen
                        <select id="eextraAdd">
                          <option value="">— wählen —</option>
                          ${extraAddSelectHtml()}
                        </select>
                      </label>
                      <button class="btn-ghost btn-sm" type="button" id="eextraAddBtn">Hinzufügen</button>
                    </div>
                    <div class="row row-compact">
                      <button class="btn-accent btn-sm" type="button" id="dsave">Speichern</button>
                      <button class="btn-ghost btn-sm" type="button" id="dcancel">Abbrechen</button>
                    </div>
                  </div>
                  <div class="error" id="derr" role="alert" hidden></div>
                </div>
              </div>
              <div class="secret-modal" id="shareAccessModal" hidden role="dialog" aria-modal="true" aria-labelledby="shareAccessTitle">
                <div class="secret-modal-backdrop" id="shareAccessBackdrop"></div>
                <div class="secret-modal-panel panel share-access-panel">
                  <div class="secret-modal-head">
                    <h1 id="shareAccessTitle">Zugriff</h1>
                    ${closeButtonHtml("shareAccessClose")}
                  </div>
                  <p class="hint" id="shareAccessSubtitle"></p>
                  ${hintBox("Empfänger auswählen, Rechte prüfen, dann unten bestätigen. Wer das Secret einmal gesehen hat, kennt es auch nach dem Entziehen. Ändern Sie dann das Passwort selbst.")}
                  <label class="inline access-cap-pick">Rechte für neue Freigaben
                    <select id="smShareCap" aria-label="Rechte für neue Freigaben">
                      <option value="write" selected>Bearbeiten</option>
                      <option value="share">Teilen</option>
                      <option value="admin">Verwalten</option>
                    </select>
                  </label>
                  <div class="access-workspace">
                    <div class="panel-inset access-col">
                      <h3>Verfügbar</h3>
                      <input id="smAccessSearch" type="search" aria-label="Verfügbare Empfänger suchen" placeholder="Suchen…" autocomplete="off" />
                      <div id="smAccessAvailable" class="access-list drag-pool" data-zone="available"></div>
                      <div class="row access-confirm">
                        <button type="button" class="btn-accent btn-sm" id="smShareGo" disabled>Erst Empfänger auswählen</button>
                        <button type="button" class="btn-ghost btn-sm" id="smShareClear" hidden>Auswahl aufheben</button>
                      </div>
                    </div>
                    <div class="panel-inset access-col">
                      <h3>Aktueller Zugriff</h3>
                      <div id="smAccessCurrent" class="access-list group-drop" data-zone="current"></div>
                    </div>
                  </div>
                  <div class="error" id="smAccessErr" hidden></div>
                </div>
              </div>
            </div>

            <div class="vault-section" data-vault="create">
              <div class="panel">
                ${hintBox("Privat = nur Sie unter „Meine Secrets“. Geteilt = Team-Eintrag unter „Geteilte Secrets“; Rechte der Empfänger unten wählbar.")}
                <div class="panel-tabs" role="tablist" aria-label="Secret-Typ" id="svisTabs">
                  <button type="button" class="panel-tab active" role="tab" data-svis="private" aria-selected="true">Privat</button>
                  <button type="button" class="panel-tab" role="tab" data-svis="shared" aria-selected="false">Geteilt</button>
                </div>
                <input type="hidden" id="svis" value="private" />
                <label for="stitle">Titel</label><input id="stitle" aria-required="true" aria-describedby="serr" />
                <label for="stagsIn">Tags</label><input id="stagsIn" placeholder="storage, prod (Komma)" autocomplete="off" />
                <label for="suser">Benutzername</label><input id="suser" autocomplete="off" />
                <label for="spw">Passwort</label>
                <div class="row gen-row" style="margin-top:0.35rem">
                  <input id="spw" type="password" data-strength autocomplete="new-password" style="flex:1" />
                  <button class="btn-ghost btn-with-ico" type="button" id="spwShow">${btnLabel("eye", "Anzeigen")}</button>
                  <button class="btn-ghost btn-with-ico" type="button" id="spwGen">${btnLabel("spark", "Generator")}</button>
                </div>
                <div class="gen-opts hint">
                  <label class="inline" for="spwLen">Länge</label> <input id="spwLen" type="number" min="12" max="64" value="20" style="width:4rem" />
                  <label class="inline"><input id="spwSym" type="checkbox" checked /> Symbole</label>
                </div>
                <div id="sextraSlots" class="extra-slots"></div>
                <div class="row extra-add-row">
                  <label class="inline">Feld hinzufügen
                    <select id="sextraAdd">
                      <option value="">— wählen —</option>
                      ${extraAddSelectHtml()}
                    </select>
                  </label>
                  <button class="btn-ghost" type="button" id="sextraAddBtn">Hinzufügen</button>
                </div>
                <div id="sshareWrap" hidden>
                  <label for="screateUsers">Teilen mit Benutzern</label>
                  <select id="screateUsers" multiple size="4"></select>
                  ${hintBox("Strg/Cmd-Klick für Mehrfachauswahl. Mindestens ein Benutzer oder eine Gruppe.")}
                  <div id="screateGroupsWrap" hidden>
                    <label for="screateGroups">Gruppen</label>
                    <select id="screateGroups" multiple size="3"></select>
                  </div>
                  <label class="inline access-cap-pick">Rechte der Empfänger
                    <select id="screateCap" aria-label="Rechte der Empfänger">
                      <option value="write" selected>Bearbeiten</option>
                      <option value="share">Teilen</option>
                      <option value="admin">Verwalten</option>
                    </select>
                  </label>
                </div>
                <div class="error" id="serr" role="alert" hidden></div>
                <div class="row"><button class="btn-accent btn-with-ico" type="button" id="screate">${btnLabel("save", "Speichern (clientseitig verschlüsselt)")}</button></div>
              </div>
            </div>

            <div class="vault-section" data-vault="import">
              <div class="panel">
                ${hintBox("Unterstützt: TeamVault JSON/.tvbak, Bitwarden JSON, KeePass XML und passwortgeschützte KDBX, KeePassXC/Chrome/Firefox/LastPass/1Password-CSV, Proton Pass JSON, 1Password 1PUX (<code>export.data</code>). Parsing und Verschlüsselung nur im Browser.")}
                <input id="simport" type="file" aria-label="Datei für den Import" accept=".json,.csv,.xml,.tvbak,.kdbx,text/csv,application/json,text/xml" />
                <div id="simportPwWrap" hidden>
                  <label for="simportPw">Dateipasswort</label>
                  <input id="simportPw" type="password" autocomplete="off" />
                  <div class="row">
                    <button class="btn-accent btn-with-ico" type="button" id="simportUnlock">${btnLabel("unlock", "Datei entsperren")}</button>
                  </div>
                </div>
                <div id="simportPreviewWrap" hidden>
                  <label class="inline"><input type="checkbox" id="simportAll" checked /> Alle Einträge</label>
                  <span class="hint" id="simportCount"></span>
                  <div class="import-preview-wrap">
                    <table class="secrets-table" id="simportPreview">
                      <thead><tr><th></th><th>Titel</th><th>Benutzer</th><th>URL</th><th>Tags</th></tr></thead>
                      <tbody></tbody>
                    </table>
                  </div>
                </div>
                <div class="row">
                  <button class="btn-ghost btn-with-ico" type="button" id="simportRun" disabled>${btnLabel("upload", "Auswahl importieren")}</button>
                  <span class="hint" id="simportHint"></span>
                </div>
                <div class="error" id="ierr" hidden></div>
                <div class="ok" id="iok" hidden></div>
              </div>
            </div>

            <div class="vault-section" data-vault="trash">
              <div class="panel">
                ${hintBox("Gelöschte Secrets lassen sich hier wiederherstellen. Freigaben bleiben dabei erhalten.", { id: "trashHint" })}
                <div class="error" id="trashErr" role="alert" hidden></div>
                <div id="trashList" class="list"></div>
              </div>
            </div>

            <div class="vault-section" data-vault="check">
              <div class="panel">
                ${hintBox("Sucht nach schwachen, mehrfach verwendeten, alten und ablaufenden Passwörtern. Die Prüfung läuft nur in diesem Browser.")}
                <div class="row"><button class="btn-ghost btn-with-ico" type="button" id="checkRun">${btnLabel("shield", "Erneut prüfen")}</button>
                  <button class="btn-ghost btn-with-ico" type="button" id="checkLeaks" hidden>${btnLabel("search", "Mit Datenlecks abgleichen")}</button></div>
                <p class="hint" id="checkLeaksHint" hidden></p>
                <p id="checkStatus" role="status"></p>
                <div id="checkList" class="list"></div>
              </div>
            </div>

            <div class="vault-section" data-vault="backup">
              <div class="panel" data-panel-group="backup">
                ${hintBox("Clientseitige Sicherung — der Server sieht keinen Klartext.")}
                <div class="panel-tabs" role="tablist" aria-label="Sicherung">
                  <button type="button" class="panel-tab active" role="tab" data-panel-tab="export" aria-selected="true">Sicherung erstellen</button>
                  <button type="button" class="panel-tab" role="tab" data-panel-tab="restore" aria-selected="false">Wiederherstellen</button>
                </div>
                <div class="panel-tab-pane active" role="tabpanel" data-panel-pane="export">
                  ${hintBox("Alle Secrets, die Sie entschlüsseln können, als <code>.tvbak</code> (Argon2id + AES-GCM). Backup-Passwort mindestens 12 Zeichen — getrennt vom Master-Passwort wählen.")}
                  <div class="row">
                    <button class="btn-accent btn-with-ico" type="button" id="bak_create">${btnLabel("download", "Sicherung herunterladen")}</button>
                  </div>
                </div>
                <div class="panel-tab-pane" role="tabpanel" data-panel-pane="restore" hidden>
                  ${hintBox("TeamVault-Sicherung (<code>.tvbak</code>) oder Klartext-Export. Einträge werden als neue Secrets angelegt (kein Überschreiben bestehender IDs).")}
                  <input id="bak_file" type="file" aria-label="Sicherungsdatei" accept=".tvbak,.json,application/json" />
                  <label for="bak_restore_pw">Backup-Passwort (bei .tvbak)</label>
                  <input id="bak_restore_pw" type="password" autocomplete="off" />
                  <div class="row">
                    <button class="btn-ghost btn-with-ico" type="button" id="bak_restore">${btnLabel("upload", "Wiederherstellen")}</button>
                    <span class="hint" id="bak_hint"></span>
                  </div>
                </div>
                <div class="error" id="bak_err" hidden></div>
                <div class="ok" id="bak_ok" role="status" hidden></div>
              </div>
            </div>
          </div>

          <div class="app-tab" data-pane="account">
            <div class="panel account-panel" data-panel-group="account">
              <div class="panel-tabs" role="tablist" aria-label="Konto und Sicherheit">
                 <button type="button" class="panel-tab active" role="tab" data-panel-tab="totp" aria-selected="true">2FA</button>
                 <button type="button" class="panel-tab" role="tab" data-panel-tab="passkeys" aria-selected="false">Passkeys</button>
                 <button type="button" class="panel-tab" role="tab" data-panel-tab="sso" aria-selected="false" hidden>SSO</button>
                 <button type="button" class="panel-tab" role="tab" data-panel-tab="login" aria-selected="false">Login-Passwort</button>
                 <button type="button" class="panel-tab" role="tab" data-panel-tab="master" aria-selected="false">Master-Passwort</button>
                 <button type="button" class="panel-tab" role="tab" data-panel-tab="keys" aria-selected="false">Schlüssel</button>
              </div>
              <div class="panel-tab-pane account-page active" role="tabpanel" data-panel-pane="totp">
                ${hintBox("Zwei-Faktor per Authenticator-App (nur Login). QR-Code kommt vom Server (scannbar).")}
                <div class="row">
                  <button class="btn-accent" type="button" id="totpSetup">TOTP einrichten</button>
                </div>
                <div id="totpReauth" hidden>
                  <label for="totpReauthValue">Aktueller 2FA-Code oder Login-Passwort</label>
                  <input id="totpReauthValue" type="password" autocomplete="off" aria-describedby="totpReauthMsg" />
                  <p class="error" id="totpReauthMsg" role="alert"></p>
                  <div class="row"><button class="btn-accent" type="button" id="totpReauthGo">Bestätigen und neu einrichten</button></div>
                </div>
                ${hintBox("Nach dem Scannen den <strong>aktuellen</strong> 6-stelligen Code eingeben. „TOTP einrichten“ nicht erneut klicken — sonst stimmt der Authenticator-Eintrag nicht mehr.", { id: "totpSetupHint", hidden: true })}
                <div id="totpbox" hidden>
                  <div class="totp-setup-grid">
                    <div class="totp-qr-wrap" id="otpQr" aria-live="polite"></div>
                    <div>
                      <p class="hint">otpauth-URL:</p>
                      <pre class="mono" id="otpurl"></pre>
                      <div class="row">
                        <button class="btn-ghost btn-icon" type="button" id="otpCopy" title="otpauth kopieren" aria-label="otpauth kopieren">${icon("copy")}</button>
                        <button class="btn-ghost btn-icon" type="button" id="otpReveal" title="Secret kurz anzeigen" aria-label="Secret kurz anzeigen">${icon("eye")}</button>
                      </div>
                      <p class="hint secret-reveal" id="otpSecret" hidden></p>
                    </div>
                  </div>
                  <label for="code">Code bestätigen</label><input id="code" inputmode="numeric" autocomplete="one-time-code" />
                  <div class="row"><button class="btn-accent" type="button" id="en">Aktivieren</button></div>
                  <div class="error" id="terr" hidden></div>
                </div>
              </div>

              <div class="panel-tab-pane account-page" role="tabpanel" data-panel-pane="passkeys">
                ${hintBox("Passkeys werden vom Browser bzw. Betriebssystem eingerichtet (Windows Hello, Face ID, Sicherheitsschlüssel). TeamVault erzeugt dafür keinen eigenen QR.")}
                <label for="pkname">Name</label><input id="pkname" value="Mein Passkey" />
                <div id="pklist" class="list"></div>
                <div class="row"><button class="btn-accent" type="button" id="pkreg">Registrieren</button></div>
                <div class="error" id="pkerr" hidden></div>
              </div>

              <div class="panel-tab-pane account-page" role="tabpanel" data-panel-pane="sso">
                ${hintBox("Anmeldung über Ihr Firmenkonto. Zum Entschlüsseln brauchen Sie weiterhin Ihr Master-Passwort.")}
                <p id="ssoState" role="status"></p>
                <div class="row">
                  <button class="btn-accent" type="button" id="ssoLink">Verknüpfen</button>
                  <button class="btn-ghost" type="button" id="ssoUnlink">Verknüpfung entfernen</button>
                </div>
                <div class="error" id="ssoErr" role="alert" hidden></div>
              </div>

              <div class="panel-tab-pane account-page" role="tabpanel" data-panel-pane="login">
                ${hintBox("Nur für lokale Konten. LDAP- und SSO-Benutzer ändern das Passwort im Firmenverzeichnis.")}
                <label for="lpw_cur">Aktuelles Login-Passwort</label><input id="lpw_cur" type="password" autocomplete="current-password" />
                <label for="lpw_new">Neues Login-Passwort (${PASSWORD_POLICY})</label><input id="lpw_new" type="password" data-strength autocomplete="new-password" minlength="16" />
                <div class="row"><button class="btn-accent" type="button" id="lpw_save">Login-Passwort speichern</button></div>
              </div>

              <div class="panel-tab-pane account-page" role="tabpanel" data-panel-pane="master">
                ${hintBox("Ihr Vault-Schlüssel wird auf diesem Gerät neu verschlüsselt; der Server sieht das Master-Passwort nie. Die Wiederherstellung wird dabei mit erneuert. Niemand kann das neue Passwort zurücksetzen. Ein neues Recovery-Kit ersetzt das alte; bewahren Sie es außerhalb von TeamVault auf, am besten ausgedruckt.")}
                <label for="mpw_cur">Aktuelles Master-Passwort</label><input id="mpw_cur" type="password" autocomplete="current-password" />
                <label for="mpw_new">Neues Master-Passwort (${MASTER_PASSWORD_POLICY})</label><input id="mpw_new" type="password" data-strength autocomplete="new-password" minlength="16" />
                <label for="mpw_kit">Recovery-Kit speichern (bei user_kit)</label><input id="mpw_kit" type="text" readonly placeholder="wird erzeugt…" />
                <div class="row"><button class="btn-accent" type="button" id="mpw_save">Master-Passwort speichern</button></div>
              </div>

              <div class="panel-tab-pane account-page" role="tabpanel" data-panel-pane="keys">
                <p>Ihr Fingerabdruck:</p>
                <p><code id="keyFingerprint" class="fingerprint">wird nach dem Entsperren angezeigt</code></p>
                <p class="hint">Andere vergleichen ihn mit Ihnen, bevor sie zum ersten Mal etwas mit Ihnen teilen oder wenn sich Ihr Schlüssel geändert hat. Geben Sie ihn persönlich oder am Telefon weiter.</p>
                <div id="accDirectory" hidden>
                  <p>Fingerabdruck des Schlüsselverzeichnisses Ihrer Organisation: <span id="accDirState" class="hint"></span></p>
                  <p><code id="accDirFingerprint" class="fingerprint"></code></p>
                </div>
                <h3>Schlüssel erneuern</h3>
                ${hintBox("Nötig, wenn jemand Ihr Master-Passwort oder Recovery-Kit und eine Kopie Ihrer Vault-Daten haben könnte. Nur das Master-Passwort zu ändern reicht dann nicht. Sie erhalten ein neues Schlüsselpaar, eigene und von Ihnen verwaltete Secrets werden neu verschlüsselt, andere Sitzungen beendet. Ändern Sie danach auch die gespeicherten Passwörter selbst.")}
                <label for="rk_pw">Master-Passwort</label><input id="rk_pw" type="password" autocomplete="current-password" />
                <div id="rk_kitWrap" hidden><label for="rk_kit">Neues Recovery-Kit (jetzt speichern, das alte ist ungültig)</label><input id="rk_kit" type="text" readonly /></div>
                <p id="rk_status" role="status"></p>
                <div class="row"><button class="btn-accent" type="button" id="rk_go">Schlüssel erneuern</button></div>
              </div>

              <div class="panel-tab-pane account-page" role="tabpanel" data-panel-pane="offline" hidden>
                ${hintBox("Das Master-Passwort bleibt immer erforderlich. STANDARD nutzt einen Software-Key; HARDWARE einen FIDO2-Key mit PRF; COMBINED benötigt beide. Software-Keys werden nur im Arbeitsspeicher gehalten und dürfen nicht neben dem Cache liegen. TOTP ist kein Offline-Faktor.", { id: "offlineAccHint" })}
                <label for="offlineProfile">Sicherheitsprofil</label>
                <select id="offlineProfile">
                  <option value="STANDARD">STANDARD — Master-Passwort + Software-Key</option>
                  <option value="HARDWARE">HARDWARE — Master-Passwort + FIDO2-Key</option>
                  <option value="COMBINED">COMBINED — Master-Passwort + Software-Key + FIDO2-Key</option>
                </select>
                <p class="hint" id="offlinePolicyStatus"></p>
                <p class="hint">Software-Key einrichten oder laden (keine automatische Speicherung):</p>
                <label>Software-Key-Datei
                  <input id="offlineKeySetupFile" type="file" accept=".json,application/json" />
                </label>
                <div class="row"><button class="btn-ghost btn-sm" type="button" id="offlineKeyGenerate">Neuen Software-Key erzeugen und herunterladen</button></div>
                <p class="hint" id="offlineKeyStatus">Kein Software-Key im Arbeitsspeicher.</p>
                <div id="offlineHardwareSetup" hidden>
                  <p class="hint">FIDO2-Key mit PRF-Unterstützung und Benutzerverifikation (PIN oder Biometrie). Hardware-Echtheit wird nicht attestiert. Beim Entfernen müssen alle verbleibenden Keys bestätigt werden; ältere Kopien können nicht nachträglich gesperrt werden.</p>
                  <label for="offlineHardwareName">Name des neuen Hardware-Keys</label>
                  <input id="offlineHardwareName" value="Mein Security-Key" maxlength="80" />
                  <div class="row"><button class="btn-ghost btn-sm" type="button" id="offlineHardwareRegister">FIDO2-Key hinzufügen</button></div>
                  <label for="offlineHardwareKeys">Registrierte Hardware-Keys</label>
                  <select id="offlineHardwareKeys"></select>
                  <div class="row">
                    <button class="btn-ghost btn-sm" type="button" id="offlineHardwareTest">Key testen</button>
                    <button class="btn-ghost btn-sm" type="button" id="offlineHardwareRemove">Key entfernen</button>
                  </div>
                  <p class="hint" id="offlineHardwareStatus">Noch kein FIDO2-Key eingerichtet.</p>
                </div>
                <p class="hint" id="offlineAccStatus">—</p>
                <p class="hint" id="offlineStorageStatus"></p>
                <label class="inline"><input id="offline_optin" type="checkbox" /> Offline-Kopie auf diesem Gerät erlauben (Opt-in)</label>
                <div class="row">
                  <button class="btn-ghost btn-sm" type="button" id="offline_sync">Jetzt synchronisieren</button>
                  <button class="btn-ghost btn-sm" type="button" id="offline_wipe">Offline-Kopie löschen</button>
                </div>
              </div>

              <div class="panel-tab-pane account-page" role="tabpanel" data-panel-pane="clients" hidden>
                ${hintBox("CLI und Desktop-App von diesem Server. Entschlüsselt wird nur auf Ihrem Gerät. Für besonders wichtige Konten installieren Sie die Desktop-App bitte aus der geprüften Quelle Ihrer IT, nicht von hier.")}
                <div id="clientDownloadsApp" class="client-dl-grid"></div>
                <div id="cliConnectionInfo" class="client-cli-connection"></div>
                <div class="hint-box" id="accClientsHelp" hidden></div>
              </div>
              <div class="panel-tab-pane account-page" role="tabpanel" data-panel-pane="profile" hidden>
                ${hintBox("Persönliche Angaben für Ihr Konto. Änderungen betreffen nur Ihren TeamVault-Benutzer.")}
                <label for="profile_username">Benutzername (nicht änderbar)</label>
                <input id="profile_username" readonly tabindex="-1" />
                <label for="profile_display">Name</label>
                <input id="profile_display" autocomplete="name" />
                <label for="profile_email">E-Mail-Adresse</label>
                <input id="profile_email" type="email" autocomplete="email" />
                <div class="row"><button class="btn-accent" type="button" id="profile_save">Einstellungen speichern</button></div>
                <div class="error" id="profile_err" hidden></div>
                <div class="ok" id="profile_ok" hidden></div>

                <h2>App installieren</h2>
                <p class="hint" id="installStatus"></p>
                <div class="row"><button class="btn-ghost" type="button" id="installApp" hidden>TeamVault installieren</button></div>

                <h2>Darstellung</h2>
                ${hintBox("Web-App und Desktop-App übernehmen Ihre persönlichen Anzeigeeinstellungen nach der Anmeldung.")}
                <div class="setting-label">Design</div>
                <div class="segmented-control" role="group" aria-label="Design">
                  <button type="button" data-theme-choice="system">${btnLabel("spark", "System")}</button>
                  <button type="button" data-theme-choice="light">${btnLabel("sun", "Hell")}</button>
                  <button type="button" data-theme-choice="dark">${btnLabel("moon", "Dunkel")}</button>
                </div>
                <div class="setting-label">Farbdesign</div>
                <div class="accent-scale" role="group" aria-label="Farbdesign">
                  <button type="button" data-accent-choice="blue"><span class="accent-dot accent-blue"></span><span>Blau</span></button>
                  <button type="button" data-accent-choice="indigo"><span class="accent-dot accent-indigo"></span><span>Indigo</span></button>
                  <button type="button" data-accent-choice="teal"><span class="accent-dot accent-teal"></span><span>Teal</span></button>
                  <button type="button" data-accent-choice="graphite"><span class="accent-dot accent-graphite"></span><span>Graphit</span></button>
                  <button type="button" data-accent-choice="rose"><span class="accent-dot accent-rose"></span><span>Rose</span></button>
                  <button type="button" data-accent-choice="amber"><span class="accent-dot accent-amber"></span><span>Amber</span></button>
                  <button type="button" data-accent-choice="emerald"><span class="accent-dot accent-emerald"></span><span>Emerald</span></button>
                </div>
              </div>

              <div class="error" id="acc_err" hidden></div>
              <div class="ok" id="acc_ok" hidden></div>
            </div>
          </div>

          <div class="app-tab" data-pane="admin" id="adminPane" hidden>
            <div class="panel" id="admin">
              <div class="error" id="aerr" hidden></div>
              <div id="adminFull">
                <div class="admin-section" data-admin-section="users">
                  <div class="users-toolbar row">
                    <button class="btn-accent" type="button" id="uopenCreate">Benutzer anlegen</button>
                    <div class="secrets-view-toggle" role="group" aria-label="Benutzer-Ansicht">
                      <button type="button" class="btn-icon" data-users-view="list" title="Liste" aria-label="Liste">${icon("layoutList")}</button>
                      <button type="button" class="btn-icon" data-users-view="table" title="Tabelle" aria-label="Tabelle">${icon("layoutTable")}</button>
                      <button type="button" class="btn-icon" data-users-view="tiles" title="Kacheln" aria-label="Kacheln">${icon("layoutGrid")}</button>
                    </div>
                  </div>
                  <div id="ulist" class="list users-list"></div>
                  <div class="hint" id="udisable_hint" hidden></div>
                  <div id="ldapUserImport" class="panel-inset" hidden>
                    <h2 class="admin-subhead">LDAP-Verzeichnis</h2>
                    ${hintBox("Benutzer vor der ersten Anmeldung importieren — danach in Gruppen zuweisen.")}
                    <div class="row">
                      <input id="ldap_user_q" aria-label="LDAP-Verzeichnis durchsuchen" placeholder="Suche (mind. 2 Zeichen)…" />
                      <button class="btn-ghost" type="button" id="ldap_user_search">Suchen</button>
                    </div>
                    <div id="ldap_user_results" class="list"></div>
                    <div class="row">
                      <button class="btn-accent" type="button" id="ldap_user_import" hidden>Auswahl importieren</button>
                    </div>
                  </div>
                </div>
                <div class="admin-section" data-admin-section="groups">
                  <div class="groups-workspace">
                    <aside class="groups-pool panel-inset">
                      <h2>Benutzer</h2>
                      ${hintBox("Benutzer in eine Gruppe ziehen oder in der Gruppe unter „Mitglied hinzufügen“ auswählen.")}
                      <div id="userPool" class="drag-pool"></div>
                    </aside>
                    <div class="groups-board">
                      <div class="groups-toolbar row">
                        <input id="gname" aria-label="Name der neuen Gruppe" placeholder="Neue Gruppe…" />
                        <button class="btn-accent" type="button" id="gcreate">Gruppe anlegen</button>
                      </div>
                      <div id="glist" class="groups-grid"></div>
                    </div>
                  </div>
                  <div class="row"><button class="btn-ghost" type="button" id="ldap_sync">Mit LDAP abgleichen</button></div>
                </div>
                <div id="userCreateModal" class="admin-modal" hidden role="dialog" aria-modal="true" aria-labelledby="userCreateTitle">
                  <div class="admin-modal-backdrop" id="userCreateBackdrop"></div>
                  <div class="admin-modal-panel panel">
                    <div class="admin-modal-head">
                      <h2 id="userCreateTitle">Neuer Benutzer</h2>
                      ${closeButtonHtml("userCreateClose")}
                    </div>
                    <label for="nauth">Auth-Backend</label>
                    <select id="nauth">
                      <option value="local">Lokal (Passwort)</option>
                      <option value="ldap">LDAP / AD</option>
                    </select>
                    <label for="nuser">Benutzername</label><input id="nuser" autocomplete="off" />
                    <label for="ndisplay">Anzeigename</label><input id="ndisplay" />
                    <label for="nemail">E-Mail</label><input id="nemail" type="email" autocomplete="off" />
                    <div id="npw_block">
                      <label for="npw">Einmalpasswort (${PASSWORD_POLICY}). Bei der ersten Anmeldung muss die Person ein eigenes festlegen.</label><input id="npw" type="password" data-strength data-strength-names="nuser,ndisplay,nemail" autocomplete="new-password" minlength="16" />
                    </div>
                    <div class="error" id="uc_err" hidden></div>
                    <div class="row">
                      <button class="btn-accent" type="button" id="ucreate">Benutzer anlegen</button>
                    </div>
                  </div>
                </div>
                <div id="userEditModal" class="admin-modal" hidden role="dialog" aria-modal="true" aria-labelledby="userEditTitle">
                  <div class="admin-modal-backdrop" id="userEditBackdrop"></div>
                  <div class="admin-modal-panel panel">
                    <div class="admin-modal-head">
                      <h2 id="userEditTitle">Benutzer bearbeiten</h2>
                      ${closeButtonHtml("userEditClose")}
                    </div>
                    <p class="hint" id="userEditMeta"></p>
                    <label for="ue_display">Anzeigename</label><input id="ue_display" />
                    <label for="ue_email">E-Mail</label><input id="ue_email" type="email" autocomplete="off" />
                    <div id="ue_local_block">
                      <label for="ue_password">Neues Einmalpasswort (optional, ${PASSWORD_POLICY}). Bei der nächsten Anmeldung muss die Person ein eigenes festlegen.</label><input id="ue_password" type="password" data-strength data-strength-names="ue_display,ue_email" autocomplete="new-password" minlength="16" />
                    </div>
                    <fieldset class="role-fieldset">
                      <legend>Rollen</legend>
                      <label class="inline" title="Vault nutzen, Secrets lesen und bearbeiten (Standard)"><input type="checkbox" id="ue_role_member" value="member" /> Mitglied</label>
                      <label class="inline" title="Benutzer, Gruppen, LDAP und Recovery im eigenen Tenant"><input type="checkbox" id="ue_role_admin" value="tenant_admin" /> Organisations-Administrator</label>
                      <label class="inline" title="Audit-Log einsehen (ohne Schreibrechte)"><input type="checkbox" id="ue_role_auditor" value="auditor" /> Auditor (nur Lesen)</label>
                      <label class="inline" id="ue_role_plat_wrap" title="Tenants, Storage-Migration, plattformweite Übersicht"><input type="checkbox" id="ue_role_plat" value="platform_admin" /> Plattform-Administrator</label>
                    </fieldset>
                    <div class="error" id="ue_err" hidden></div>
                    <div class="row">
                      <button class="btn-accent" type="button" id="ue_save">Speichern</button>
                    </div>
                  </div>
                </div>
                <div class="admin-section" data-admin-section="trust">
                  ${hintBox("Instanzweites Firmen-Root-Zertifikat (PEM). Gilt für LDAPS, SMTP und spätere TLS-Verbindungen (z. B. interne Dienste). Mehrere Zertifikate in einer Datei sind möglich (Root + Zwischen-CAs).")}
                  <label for="trust_ca_file">Firmen-Root-Zertifikat (PEM)</label>
                  <input id="trust_ca_file" type="file" accept=".pem,.crt,.cer,.txt,application/x-pem-file,application/x-x509-ca-cert" />
                  <textarea id="trust_ca_pem" aria-label="Firmen-Root-Zertifikat als Text (PEM)" rows="8" class="mono" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
                  <p class="hint" id="trust_ca_status"></p>
                  <div class="row">
                    <button class="btn-accent" type="button" id="trust_ca_save">CA speichern</button>
                    <button class="btn-ghost btn-sm" type="button" id="trust_ca_clear">Zertifikat entfernen</button>
                  </div>
                </div>
                <div class="admin-section" data-admin-section="access">
                  ${hintBox("Öffentlicher Zugriff: Domain, Subdomain oder Unterpfad. Standalone ohne Proxy: Felder leer lassen, „Proxy-Header vertrauen“ aus.")}
                  ${hintBox("Einige Werte werden durch Umgebungsvariablen überschrieben (Container-Bootstrap).", { id: "pa_env_hint", hidden: true })}
                  <label for="pa_base">URL-Pfad-Präfix</label>
                  <input id="pa_base" placeholder="/vault (leer = Domain-Root)" />
                  <label for="pa_url">Öffentliche URL (optional)</label>
                  <input id="pa_url" placeholder="https://storage.example.com/vault" />
                  <label class="inline"><input id="pa_trust" type="checkbox" /> Proxy-Header vertrauen (X-Forwarded-Proto/Host/For)</label>
                  <label class="inline"><input id="pa_prefix" type="checkbox" /> Pfad aus X-Forwarded-Prefix ableiten (wenn Präfix leer)</label>
                  <p class="hint" id="pa_effective"></p>
                  <div class="row">
                    <button class="btn-accent" type="button" id="pa_save">Zugriff speichern</button>
                  </div>
                </div>
                <div class="admin-section" data-admin-section="ldap">
                  ${hintBox("LDAP/AD nur für Login-Bind (tenant-spezifisch). Host muss zum Zertifikatsnamen (CN/SAN) passen. Die instanzweite Firmen-CA verwaltet der Plattform-Administrator.")}
                  <label class="inline"><input id="ldap_en" type="checkbox" /> Aktiv</label>
                  <label for="ldap_host">Host</label><input id="ldap_host" />
                  <label for="ldap_port">Port</label><input id="ldap_port" type="number" placeholder="636 bei LDAPS" />
                  <label for="ldap_tls">Verschlüsselung</label>
                  <select id="ldap_tls">
                    <option value="ldaps">LDAPS (meist Port 636)</option>
                    <option value="starttls">StartTLS (meist Port 389)</option>
                    <option value="none">Keine</option>
                  </select>
                  <p class="error" id="ldap_plain_warn" role="status" hidden>Ohne TLS gehen alle Anmeldepasswörter und das Bind-Passwort im Klartext durchs Netz. Der Server speichert das nur noch, wenn der Betrieb es ausdrücklich erlaubt hat. Bitte LDAPS oder StartTLS verwenden.</p>
                  <label for="ldap_base">Base DN</label><input id="ldap_base" />
                  <label for="ldap_bind">Bind DN</label><input id="ldap_bind" />
                  <label for="ldap_pw">Bind-Passwort</label><input id="ldap_pw" type="password" placeholder="leer = behalten; bei neuem Server neu eingeben" />
                  <label for="ldap_filter">Benutzer-Filter</label><input id="ldap_filter" placeholder="(uid=%s)" />
                  <p class="hint" id="ldap_trust_hint"></p>
                  <label class="inline"><input id="ldap_skip_tls" type="checkbox" /> TLS-Zertifikatsfehler ignorieren</label>
                  ${hintBox("Unsicher: Signatur und Hostname werden nicht geprüft. Nur wenn keine Firmen-CA hinterlegt werden kann. Anschließend Test-Bind nutzen.")}
                  ${hintBox("Im Modus Admin-Escrow: Wer Server, Port, Verschlüsselung, Base DN oder Filter ändert, kann 30 Tage lang keine Wiederherstellung von LDAP-Konten ohne TeamVault-2FA freigeben. Das muss dann ein anderer Admin tun.")}
                  <div class="row">
                    <button class="btn-accent" type="button" id="ldap_save">LDAP speichern</button>
                    <button class="btn-ghost" type="button" id="ldap_test">Test-Bind</button>
                  </div>
                </div>
                <div class="admin-section" data-admin-section="sso">
                  ${hintBox("Anmeldung über einen OpenID-Connect-Anbieter (z. B. Entra ID, Keycloak, Authentik, Google Workspace). Gilt nur für diese Organisation. Master-Passwort und TeamVault-2FA bleiben unverändert.")}
                  <label class="inline"><input id="sso_en" type="checkbox" /> Aktiv</label>
                  <label for="sso_redirect">Redirect-URI (beim Anbieter eintragen)</label><input id="sso_redirect" readonly />
                  <label for="sso_issuer">Issuer-URL</label><input id="sso_issuer" placeholder="https://login.example.com/realms/firma" />
                  <label for="sso_client">Client-ID</label><input id="sso_client" autocomplete="off" />
                  <label for="sso_secret">Client-Secret</label><input id="sso_secret" type="password" autocomplete="off" placeholder="unverändert lassen = behalten" />
                  <label for="sso_label">Text auf dem Login-Knopf</label><input id="sso_label" placeholder="Mit SSO anmelden" />
                  <label for="sso_claim">Claim für den Benutzernamen (optional)</label><input id="sso_claim" placeholder="preferred_username, sonst email" />
                  <label for="sso_domains">Nur diese E-Mail-Domains (optional, durch Komma getrennt)</label><input id="sso_domains" placeholder="example.com" />
                  <label class="inline"><input id="sso_auto" type="checkbox" /> Unbekannte Personen beim ersten Login als Mitglied anlegen</label>
                  ${hintBox("Bestehende Benutzer verknüpfen SSO selbst unter Konto → Passwörter & 2FA → SSO. Eine neue Issuer-URL macht alle Verknüpfungen ungültig, je nach Anbieter auch eine neue Client-ID.")}
                  <div class="row">
                    <button class="btn-accent" type="button" id="sso_save">SSO speichern</button>
                    <button class="btn-ghost" type="button" id="sso_test">Verbindung testen</button>
                  </div>
                </div>
                <div class="admin-section" data-admin-section="smtp">
                  ${hintBox("SMTP-TLS nutzt die zentrale Firmen-CA (Administration → Firmen-CA).")}
                  <label class="inline"><input id="mail_en" type="checkbox" /> Aktiv</label>
                  <label for="mail_host">Host</label><input id="mail_host" />
                  <label for="mail_port">Port</label><input id="mail_port" type="number" />
                  <label for="mail_from">From</label><input id="mail_from" />
                  <label for="mail_user">Benutzername</label><input id="mail_user" />
                  <label for="mail_pw">Passwort</label><input id="mail_pw" type="password" placeholder="leer = behalten; nach Änderung am Server neu eingeben" />
                  <div class="row">
                    <button class="btn-accent" type="button" id="mail_save">Mail speichern</button>
                    <button class="btn-ghost" type="button" id="mail_test">SMTP testen</button>
                  </div>
                </div>
                <div class="admin-section" data-admin-section="clients">
                  ${hintBox("Steuern Sie, welche Client-Integrationen in den Konto-Einstellungen und der Hilfe angeboten werden.")}
                  <label class="inline"><input id="admin_cli_integration" type="checkbox" /> CLI-Integration aktivieren</label>
                  <label class="inline"><input id="admin_desktop_integration" type="checkbox" /> Desktop-App aktivieren</label>
                  <p class="hint">Ist keine Integration aktiviert, wird der Menüeintrag Konto → Clients ausgeblendet.</p>
                  <div class="row"><button class="btn-accent" type="button" id="client_policy_save">Client-Einstellungen speichern</button></div>
                </div>
                <div class="admin-section" data-admin-section="crypto" data-panel-group="crypto">
                  <div class="panel-tabs" role="tablist" aria-label="Krypto und Policy">
                    <button type="button" class="panel-tab active" role="tab" data-panel-tab="kdf" aria-selected="true">Argon2 / KDF</button>
                    <button type="button" class="panel-tab" role="tab" data-panel-tab="policy" aria-selected="false">Policy</button>
                  </div>
                  <div class="panel-tab-pane active" role="tabpanel" data-panel-pane="kdf">
                    ${hintBox("Argon2id-Presets (Vault-KDF):")}
                    <div class="preset-row" id="presetRow"></div>
                    <label for="arg_mem">Argon2 Memory (KiB)</label><input id="arg_mem" type="number" min="19456" />
                    <label for="arg_time">Argon2 Time</label><input id="arg_time" type="number" min="2" />
                    <label for="arg_threads">Argon2 Threads</label><input id="arg_threads" type="number" value="1" />
                    <div class="row">
                      <button class="btn-accent" type="button" id="crypto_save">Krypto speichern</button>
                    </div>
                  </div>
                  <div class="panel-tab-pane" role="tabpanel" data-panel-pane="policy" hidden>
                    ${hintBox("Firmen-Policies der Plattform. Sie gelten für alle Mandanten und können von Benutzern und Mandanten-Admins nicht geändert werden.")}
                    <label class="inline"><input id="totp_req" type="checkbox" /> 2FA (TOTP) für alle Benutzer verlangen</label>
                    <p class="hint">Gilt sofort, auch für bereits angemeldete Benutzer. Wer noch kein 2FA hat, muss es beim nächsten Zugriff im Browser einrichten.</p>
                    <label for="pol_passkey">Anmeldung nur mit Passkey</label>
                    <select id="pol_passkey">
                      <option value="">Freiwillig</option>
                      <option value="admins">Für Administratoren verlangen</option>
                      <option value="all">Für alle Benutzer verlangen</option>
                    </select>
                    <p class="hint">Betroffene können sich mit ihrem Login-Passwort nicht mehr anmelden, auch nicht in Desktop-App und CLI, denn diese unterstützen keine Passkeys. Die Anmeldung über SSO bleibt möglich. Wer noch keinen Passkey hat, richtet ihn bei der nächsten Anmeldung ein. Empfohlen für Administratoren, wenn der Server aus dem Internet erreichbar ist.</p>
                    <label class="inline"><input id="pol_breach_online" type="checkbox" /> Passwort-Check darf Datenlecks online abfragen (Have I Been Pwned)</label>
                    <p class="hint" id="pol_breach_state"></p>
                    <label class="inline"><input id="admin_env_only" type="checkbox" /> Admins sehen in der Liste nur Secrets, auf die sie selbst Zugriff haben</label>
                    <label class="inline"><input id="offline_cache" type="checkbox" checked /> Offline-Kopie auf Geräten erlauben (verschlüsselt)</label>
                    <label for="platform_offline_requirement">Offline-Mindestanforderung der Plattform</label>
                    <select id="platform_offline_requirement" disabled>
                      <option value="ANY">Benutzerwahl</option>
                      <option value="SOFTWARE">Software-Key verpflichtend</option>
                      <option value="HARDWARE">FIDO2-Key verpflichtend</option>
                      <option value="COMBINED">Software-Key und FIDO2-Key verpflichtend</option>
                    </select>
                    <label for="pol_retention">Lokale Offline-Daten löschen, wenn nicht synchronisiert seit (Tage, 1–365)</label>
                    <input id="pol_retention" type="number" min="1" max="365" required />
                    <label for="pol_clipboard">Zwischenablage leeren nach (Sekunden, 5–300)</label>
                    <input id="pol_clipboard" type="number" min="5" max="300" required />
                    <label for="pol_idle">Vault sperren nach Inaktivität (Minuten, 1–1440)</label>
                    <input id="pol_idle" type="number" min="1" max="1440" required />
                    <label class="inline"><input id="pol_minimize" type="checkbox" /> Beim Minimieren sperren (Desktop-Client)</label>
                    <label class="inline"><input id="pol_screenlock" type="checkbox" /> Bei Standby und Sperren des Arbeitsplatzes sperren</label>
                    <label for="pol_ssh_agent">SSH-Agent im Desktop-Client: freigegebene Schlüssel nach dem Sperren nutzbar (Minuten, 0–480, 0 = SSH-Agent aus)</label>
                    <input id="pol_ssh_agent" type="number" min="0" max="480" required />
                    <p class="hint">Gilt nach Sperre durch Inaktivität oder Minimieren. Bei Arbeitsplatzsperre, Standby, manuellem Sperren und Abmelden entfernt der Client die Schlüssel sofort.</p>
                    <label class="inline"><input id="pol_print" type="checkbox" /> Drucken verhindern</label>
                    <label class="inline"><input id="pol_readonly" type="checkbox" /> Freigaben mit dem Recht „Nur lesen“ erlauben</label>
                    <label for="pol_trash">Papierkorb endgültig leeren nach (Tage, 1–365)</label>
                    <input id="pol_trash" type="number" min="1" max="365" required />
                    <label for="pol_versions">Frühere Versionen je Secret aufbewahren (0–50, 0 = keine)</label>
                    <input id="pol_versions" type="number" min="0" max="50" required />
                    <label for="pol_backup_hours">Automatisches Instanz-Backup alle (Stunden, 0–720, 0 = aus)</label>
                    <input id="pol_backup_hours" type="number" min="0" max="720" required />
                    <label for="pol_backup_keep">Automatische Backups aufbewahren (Anzahl, 1–365)</label>
                    <input id="pol_backup_keep" type="number" min="1" max="365" required />
                    <label for="pol_minver_mode">Veraltete Clients sperren</label>
                    <select id="pol_minver_mode">
                      <option value="">Nein, alle Versionen zulassen</option>
                      <option value="fixed">Ja, unterhalb einer Mindestversion</option>
                      <option value="server">Ja, alles unterhalb der Serverversion</option>
                    </select>
                    <div id="pol_minver_row" hidden>
                      <label for="pol_minver">Mindestversion der Clients</label>
                      <input id="pol_minver" type="text" inputmode="decimal" pattern="v?[0-9]+\\.[0-9]+\\.[0-9]+" placeholder="1.5.42" autocomplete="off" />
                    </div>
                    <label class="inline" id="pol_minver_keys_row" hidden><input id="pol_minver_keys" type="checkbox" /> Auch API-Keys ohne Versionsangabe sperren (eigene Skripte und alte CLI-Versionen)</label>
                    <p class="hint" id="pol_minver_hint"></p>
                    <p class="hint" id="pol_oldformat"></p>
                    <p class="hint">Verkürzte Fristen gelten auch für bereits vorhandene Offline-Kopien, sobald der Client die Policy abgerufen hat. Browser können Minimieren und Arbeitsplatzsperre nicht erkennen; dort greifen Inaktivität und Standby.</p>
                    <p class="hint">Nur aktuelle Clients berücksichtigen diese Vorgaben. FIDO2-Hardware wird nicht attestiert. Desktop-FIDO2 und TPM sind noch nicht verfügbar.</p>
                    <p class="error" id="platform_offline_error" hidden></p>
                    <div class="row">
                      <button class="btn-accent" type="button" id="policy_save" disabled>Policy speichern</button>
                      <button class="btn-ghost" type="button" id="policy_defaults">Firmenstandard eintragen</button>
                    </div>
                  </div>
                </div>
                <div class="admin-section" data-admin-section="recovery" data-panel-group="recovery">
                  <div class="panel-tabs" role="tablist" aria-label="Recovery, Escrow und Schlüsselverzeichnis">
                    <button type="button" class="panel-tab active" role="tab" data-panel-tab="mode" aria-selected="true">Recovery-Modus</button>
                    <button type="button" class="panel-tab" role="tab" data-panel-tab="escrow" aria-selected="false">Escrow-Schlüssel</button>
                    <button type="button" class="panel-tab" role="tab" data-panel-tab="requests" aria-selected="false">Anträge</button>
                    <button type="button" class="panel-tab" role="tab" data-panel-tab="directory" aria-selected="false">Schlüsselverzeichnis</button>
                  </div>
                  <section class="escrow-summary" aria-labelledby="rec_status" aria-live="polite">
                    <div class="row row-compact">
                      <strong id="rec_status">Escrow-Status wird geladen …</strong>
                      <button class="btn-ghost btn-sm" type="button" id="rec_refresh">Aktualisieren</button>
                    </div>
                    <p class="hint" id="rec_next"></p>
                    <dl id="rec_counts" hidden>
                      <div><dt>Vaults hinterlegt</dt><dd id="rec_deposited"></dd></div>
                      <div><dt>Hinterlegung offen</dt><dd id="rec_missing"></dd></div>
                      <div><dt>Verwahrer verfügbar</dt><dd id="rec_available"></dd></div>
                      <div><dt>Zusagen offen</dt><dd id="rec_waiting"></dd></div>
                    </dl>
                    <p class="hint" id="rec_coverage" hidden></p>
                  </section>
                  <div class="panel-tab-pane active" role="tabpanel" data-panel-pane="mode">
                    ${hintBox("2FA-Pflicht für diesen Tenant. Sie gilt sofort, auch für bereits angemeldete Benutzer: Wer noch kein 2FA hat, muss es beim nächsten Zugriff einrichten. Ist sie auf Plattform-Ebene aktiviert, ist diese Option hier gesperrt.", { id: "tenant_totp_hint" })}
                    <label class="inline"><input id="tenant_totp_req" type="checkbox" /> 2FA für diesen Tenant verpflichtend</label>
                    <label for="tenant_offline_requirement">Offline-Mindestanforderung dieses Tenants</label>
                    <select id="tenant_offline_requirement" disabled>
                      <option value="ANY">Plattformvorgabe übernehmen</option>
                      <option value="SOFTWARE">Software-Key zusätzlich verlangen</option>
                      <option value="HARDWARE">FIDO2-Key zusätzlich verlangen</option>
                      <option value="COMBINED">Software-Key und FIDO2-Key verlangen</option>
                    </select>
                    <p class="hint" id="tenant_offline_hint"></p>
                    <h3>Exporte</h3>
                    <label class="inline"><input id="tenant_block_plain" type="checkbox" /> Nur verschlüsselte Exporte erlauben</label>
                    <label for="tenant_export_key">Öffentlicher OpenPGP-Schlüssel der Organisation (optional)</label>
                    <textarea id="tenant_export_key" rows="5" spellcheck="false" autocomplete="off" maxlength="65536" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"></textarea>
                    <p class="hint" id="tenant_key_hint">Der Schlüssel kann für OpenPGP-Exporte gewählt werden. Nur den öffentlichen Schlüssel einfügen.</p>
                    <div class="row"><button class="btn-accent" type="button" id="tenant_policy_save" disabled>Tenant-Policy speichern</button></div>
                    <hr />
                    <h3>Wiederherstellung</h3>
                    <p class="hint" id="rec_inventory"></p>
                    <label for="rec_mode">Modus</label>
                    <select id="rec_mode" disabled>
                      <option value="user_kit">Recovery-Kit pro Benutzer</option>
                      <option value="admin_escrow">Admin-Escrow</option>
                    </select>
                    <label class="inline"><input id="rec_escrow" type="checkbox" disabled aria-describedby="rec_permission" /> Escrow erlauben</label>
                    <p class="hint" id="rec_permission"></p>
                    <p class="hint" id="rec_warning" role="status" hidden></p>
                    <div id="rec_confirmation" hidden>
                      <label for="rec_confirm" id="rec_phrase"></label>
                      <input id="rec_confirm" autocomplete="off" spellcheck="false" aria-describedby="rec_warning" />
                    </div>
                    <div class="row"><button class="btn-accent" type="button" id="rec_save" disabled>Änderungen speichern</button></div>
                    <p id="rec_result" role="status" hidden></p>
                  </div>
                  <div class="panel-tab-pane" role="tabpanel" data-panel-pane="escrow" hidden>
                    ${hintBox("Der Escrow-Schlüssel öffnet die hinterlegten Vault-Schlüssel, wenn jemand das Master-Passwort vergisst. Er entsteht im Browser und wird sofort in Shares geteilt. Jeder Share liegt verschlüsselt im Vault einer Person, des Verwahrers. Angezeigt oder als Datei gespeichert wird nichts.")}
                    <p id="escrowState"></p>
                    <div id="escrowKey" hidden>
                      <p class="hint">Fingerabdruck des Escrow-Schlüssels. Geben Sie ihn persönlich, am Telefon oder als Aushang weiter, nicht über TeamVault.</p>
                      <code id="escrowFingerprint" class="fingerprint"></code>
                      <p class="error" id="escrowKeyWarn" hidden></p>
                      <div class="row"><button class="btn-ghost btn-sm" type="button" id="escrow_confirm" hidden></button></div>
                    </div>
                    <div class="ok" id="escrow_out" role="status" hidden></div>
                    <div class="row" id="escrowWaiting" hidden>
                      <button class="btn-ghost btn-sm" type="button" id="escrow_waiting_reload">Stand aktualisieren</button>
                      <button class="btn-ghost btn-sm" type="button" id="escrow_discard">Neuen Schlüssel zurückziehen</button>
                    </div>
                    <div id="escrowPending" hidden>
                      <p id="escrowPendingText"></p>
                      <code id="escrowPendingCode" class="fingerprint"></code>
                      <div class="row">
                        <button class="btn-ghost btn-sm" type="button" id="escrow_reload">Stand aktualisieren</button>
                        <button class="btn-ghost btn-sm" type="button" id="escrow_cancel">Ersetzen abbrechen</button>
                      </div>
                    </div>
                    <div class="row" id="escrowBeginRow" hidden><button class="btn-danger" type="button" id="escrow_begin">Ersetzen und Shares anfragen</button></div>
                    <div id="escrowForm" hidden>
                      <fieldset class="role-fieldset">
                        <legend>Neue Verwahrer</legend>
                        <p class="hint">Wählen Sie mehr Personen, als Shares nötig sind, sonst scheitert die Wiederherstellung, sobald eine ausfällt. Empfohlen: 3 von 5. Jede ausgewählte Person muss nach dem Entsperren selbst annehmen, erst dann gilt der Schlüssel. Alle Benutzer sehen die Namen der Verwahrer. Wer sein eigenes Master-Passwort vergisst, kann den eigenen Share nicht freigeben.</p>
                        <div id="escrowCustodians"></div>
                        <p class="hint" id="escrowFewPeople" hidden>Es müssen mindestens zwei Personen ihren Vault eingerichtet haben.</p>
                      </fieldset>
                      <label for="shamir_k">Nötige Shares für eine Wiederherstellung</label><input id="shamir_k" type="number" min="2" value="3" />
                      <div id="escrowLegacy" hidden>
                        <label for="escrow_shares">Bisherige Shares (eine Zeile je Share)</label>
                        <textarea id="escrow_shares" rows="5" autocomplete="off" spellcheck="false" placeholder="share_1=…&#10;share_2=…"></textarea>
                      </div>
                      <div class="row">
                        <button class="btn-accent" type="button" id="escrow_gen">Escrow-Schlüssel erzeugen</button>
                        <button class="btn-danger" type="button" id="escrow_replace">Escrow-Schlüssel ersetzen</button>
                      </div>
                    </div>
                  </div>
                  <div class="panel-tab-pane" role="tabpanel" data-panel-pane="directory" hidden>
                    ${hintBox("Vor dem Teilen muss feststehen, dass ein Schlüssel wirklich der richtigen Person gehört. Sie vergleichen hier jeden Schlüssel einmal und signieren ihn. Alle anderen vergleichen dann nur noch den Fingerabdruck dieses Verzeichnisses. Der Signaturschlüssel entsteht im Browser und liegt nur in den Vaults der berechtigten Administratoren.")}
                    <p id="dirState"></p>
                    <div class="error" id="dirWarn" role="alert" hidden></div>
                    <div class="ok" id="dirOk" role="status" hidden></div>
                    <div id="dirKey" hidden>
                      <p class="hint">Fingerabdruck des Verzeichnisses, persönlich oder am Telefon weitergeben:</p>
                      <code id="dirFingerprint" class="fingerprint"></code>
                      <button class="btn-ghost" type="button" id="dirConfirm" hidden>Fingerabdruck vergleichen</button>
                    </div>
                    <div class="row">
                      <button class="btn-accent" type="button" id="dirCreate" hidden>Schlüsselverzeichnis anlegen</button>
                      <button class="btn-danger" type="button" id="dirReplace" hidden>Verzeichnis ersetzen</button>
                    </div>
                    <div id="dirList" class="list"></div>
                  </div>
                  <div class="panel-tab-pane" role="tabpanel" data-panel-pane="requests" hidden>
                    ${hintBox("Anträge von Benutzern, die im Modus Admin-Escrow ihr Master-Passwort vergessen haben. Ein Admin gibt frei, dann geben die Verwahrer ihre Shares für diesen Admin frei. Alle vergleichen vorher den Prüfcode mit der Person. Der Schlüssel wird nur im Browser geöffnet.")}
                    <div class="ok" id="recoveryOk" role="status" hidden></div>
                    <div id="recoveryList" class="list"></div>
                  </div>
                </div>
                <div class="admin-section" data-admin-section="apikeys">
                  ${hintBox("Vergeben Sie nur die nötigen Rechte. Die Rollen des Benutzers gelten zusätzlich.")}
                  <div id="klist" class="list"></div>
                  <label for="kname">Name</label><input id="kname" />
                  <label class="inline"><input id="kscope_read" type="checkbox" checked /> Lesen (<code>read</code>)</label>
                  <label class="inline"><input id="kscope_vault" type="checkbox" /> Secrets ändern (<code>vault</code>)</label>
                  <label class="inline"><input id="kscope_admin" type="checkbox" /> Administration (<code>admin</code>)</label>
                  <label for="kexpiry">Gültigkeit</label>
                  <select id="kexpiry">
                    <option value="30">30 Tage</option>
                    <option value="90">90 Tage</option>
                    <option value="365" selected>1 Jahr</option>
                    <option value="0">Unbegrenzt (nicht empfohlen)</option>
                  </select>
                  <div class="row"><button class="btn-accent" type="button" id="kcreate">API-Key erzeugen</button></div>
                  <div class="ok" id="ktoken" hidden></div>
                </div>
                <div class="admin-section" data-admin-section="platform" id="plat" hidden data-panel-group="platform">
                  <div class="panel-tabs" role="tablist" aria-label="Plattform">
                    <button type="button" class="panel-tab active" role="tab" data-panel-tab="tenants" aria-selected="true">Tenants</button>
                    <button type="button" class="panel-tab" role="tab" data-panel-tab="migrate" aria-selected="false">Storage-Migration</button>
                    <button type="button" class="panel-tab" role="tab" data-panel-tab="instance" aria-selected="false">Instanz-Backup</button>
                  </div>
                  <div class="panel-tab-pane active" role="tabpanel" data-panel-pane="tenants">
                    ${hintBox("Tenants anlegen und verwalten (Plattform-Administrator).")}
                    <div id="tlist" class="list"></div>
                    <label for="tname">Name</label><input id="tname" />
                    <label for="tslug">Slug</label><input id="tslug" autocapitalize="none" spellcheck="false" placeholder="z. B. zweigstelle-nord" />
                    <label for="trecovery">Recovery</label>
                    <select id="trecovery"><option value="user_kit">Recovery-Kit je Benutzer</option><option value="admin_escrow">Zusätzlich durch Administratoren (Escrow)</option></select>
                    <label for="tadmin">Benutzername des ersten Administrators</label><input id="tadmin" autocomplete="off" />
                    <label for="tadminmail">E-Mail des Administrators (optional)</label><input id="tadminmail" type="email" autocomplete="off" />
                    <div class="row"><button class="btn-accent" type="button" id="tcreate">Tenant anlegen</button></div>
                    <div class="ok" id="tadmin_out" role="status" hidden></div>
                  </div>
                  <div class="panel-tab-pane" role="tabpanel" data-panel-pane="migrate" hidden>
                    ${hintBox("Überträgt nur verschlüsselte Daten. Bestätigung: MIGRATE")}
                    <label for="mig_backend">Ziel-Backend</label>
                    <select id="mig_backend"><option value="json">json</option><option value="sqlite">sqlite</option></select>
                    <label for="mig_dsn">DSN / Pfad</label><input id="mig_dsn" placeholder="leer = data/vault-migrated.*" />
                    <label for="mig_confirm">Bestätigung</label><input id="mig_confirm" placeholder="MIGRATE" />
                    <div class="row"><button class="btn-danger" type="button" id="mig_go">Migrieren</button></div>
                  </div>
                  <div class="panel-tab-pane" role="tabpanel" data-panel-pane="instance" hidden>
                    ${hintBox("Backups sind mit dem Unlock-Keyfile verschlüsselt. Sie enthalten alle Daten der Instanz und ihre Konfiguration, aber nicht das Audit-Log. <strong>Ohne das Keyfile sind sie wertlos</strong>: getrennt vom Backup sichern. Wiederherstellen mit <code>RESTORE</code> ersetzt alle Daten; der jetzige Stand wird vorher auf dem Server gesichert, Konfiguration und Audit-Log bleiben. Danach müssen sich alle neu anmelden.")}
                    <div class="row">
                      <button class="btn-accent btn-with-ico" type="button" id="inst_bak_dl">${btnLabel("download", "Backup herunterladen")}</button>
                    </div>
                    <h3>Backups auf dem Server</h3>
                    <p class="hint" id="srv_bak_info"></p>
                    <p class="error" id="srv_bak_warn" role="alert" hidden></p>
                    <div class="row"><button class="btn-ghost" type="button" id="srv_bak_run">Jetzt auf dem Server sichern</button></div>
                    <div id="srv_bak_list" class="list"></div>
                    <h3>Aus Datei wiederherstellen</h3>
                    <label for="inst_bak_file">Backup-Datei</label>
                    <input id="inst_bak_file" type="file" accept=".tvsnap" />
                    <label for="inst_bak_confirm">Bestätigung</label>
                    <input id="inst_bak_confirm" placeholder="RESTORE" autocomplete="off" />
                    <div class="row">
                      <button class="btn-danger" type="button" id="inst_bak_restore">Wiederherstellen</button>
                    </div>
                    <div class="ok" id="inst_bak_ok" hidden></div>
                  </div>
                </div>
              </div>
              <div class="admin-section" data-admin-section="audit">
                <p id="audit_state" class="hint" role="status"></p>
                <form id="audit_form" class="row">
                  <label for="audit_filter">Aktion enthält</label>
                  <input id="audit_filter" autocomplete="off" placeholder="z. B. secret.read oder login" />
                  <button class="btn-ghost" type="submit">Suchen</button>
                </form>
                <div id="alist" class="list hint"></div>
                <div class="row"><button class="btn-ghost" type="button" id="audit_more" hidden>Ältere laden</button></div>
              </div>
              <div class="admin-section" data-admin-section="system">
                <h2>System &amp; Instanz</h2>
                ${hintBox("Storage, Vault-Gesundheit und angebundene Dienste.")}
                <dl class="system-overview" id="sysOverview"></dl>
                <h3 class="admin-subhead">Version</h3>
                <p class="hint" id="sysVersion">—</p>
              </div>
            </div>
          </div>
        </div>
      </div>

      <footer class="app-footer">
        <div class="app-footer-inner">
          <p class="app-footer-session hint" id="info">Lade…</p>
          <p class="app-footer-about about-line" id="about"></p>
        </div>
      </footer>
    </div>
  </div>`;
}
