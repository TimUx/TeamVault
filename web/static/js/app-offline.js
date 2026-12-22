// Offline copy and hardware keys.
// Classic script: all files in js/ and app.js share one global scope.

function setupOffline(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, {
    configureOfflineUnlockInputs,
    updateOfflineAccountUI,
    maybePromptOfflineOptIn,
    afterOfflineUnlock,
    syncOfflineSnapshot,
  });

  function applyOfflineReadOnlyUI() {
    if (!vault.offlineMode) return;
    const banner = n.querySelector("#offlineBanner");
    if (banner) banner.hidden = false;
    n.querySelectorAll(
      '.sidebar-link[data-nav="vault:trash"], .sidebar-link[data-nav="vault:create"], .sidebar-link[data-nav="vault:import"], .sidebar-link[data-nav="vault:backup"]'
    ).forEach((el) => {
      el.disabled = true;
      el.classList.add("disabled");
      el.title = "Nur online verfügbar";
    });
    const adminSec = n.querySelector("#navAdminSection");
    if (adminSec) adminSec.hidden = true;
    n.querySelectorAll("#sExportGroup, #sMore, #sActionsWrap").forEach((el) => {
      if (el) el.hidden = true;
    });
    const accHint = n.querySelector("#offlineAccHint");
    if (accHint) {
      setHintBox(accHint, "Im Offline-Modus nur Lesen. Online anmelden für Synchronisation und Einstellungen.");
    }
    const optIn = n.querySelector("#offline_optin");
    const syncBtn = n.querySelector("#offline_sync");
    const wipeBtn = n.querySelector("#offline_wipe");
    if (optIn) optIn.disabled = true;
    if (syncBtn) syncBtn.disabled = true;
    if (wipeBtn) wipeBtn.disabled = false;
    configureOfflineUnlockInputs(vault.offlineCacheEnvelope);
  }

  function fillHardwareSelect(select, slots) {
    const previous = select.value;
    select.replaceChildren();
    for (const slot of slots || []) {
      const option = document.createElement("option");
      option.value = slot.id;
      option.textContent = slot.label;
      select.appendChild(option);
    }
    if ([...select.options].some((option) => option.value === previous)) select.value = previous;
  }

  function configureOfflineUnlockInputs(cache) {
    const hardware = cache?.version === OFFLINE_HARDWARE_VERSION;
    const software = !hardware || cache.profile === "COMBINED";
    n.querySelector("#offlineKeyFileWrap").hidden = !software;
    n.querySelector("#offlineKeyTextWrap").hidden = !software;
    n.querySelector("#lockOfflineKeyFileWrap").hidden = !software;
    n.querySelector("#lockOfflineKeyTextWrap").hidden = !software;
    n.querySelector("#offlineHardwareUnlockWrap").hidden = !hardware;
    n.querySelector("#lockOfflineHardwareWrap").hidden = !hardware;
    if (hardware) {
      fillHardwareSelect(n.querySelector("#offlineHardwareUnlockKey"), cache.keyslots);
      fillHardwareSelect(n.querySelector("#lockOfflineHardwareKey"), cache.keyslots);
    }
    const hint = n.querySelector("#offlineUnlockHint");
    if (hint) {
      setHintBox(hint, hardware && !offlineHardwareReady()
        ? "FIDO2-Offline-Modul fehlt oder ist veraltet. TeamVault einmal online neu laden."
        : hardware
        ? (software
          ? "Offline: Master-Passwort, Software-Key und ein registrierter FIDO2-Key sind erforderlich."
          : "Offline: Master-Passwort und ein registrierter FIDO2-Key sind erforderlich.")
        : "Offline: Master-Passwort und Software-Key sind erforderlich. Der Key wird nicht im Cache gespeichert.");
    }
  }

  function currentHardwareKeyset() {
    const profile = n.querySelector("#offlineProfile").value;
    if (vault.offlineHardwareKeyset?.profile === profile) return vault.offlineHardwareKeyset;
    const cache = vault.offlineCacheEnvelope;
    return cache?.version === OFFLINE_HARDWARE_VERSION && cache.profile === profile ? cache : null;
  }

  let offlineOperationRunning = false;

  function setOfflineOperationRunning(running) {
    offlineOperationRunning = running;
    updateOfflineAccountUI(vault.offlineCacheEnvelope);
  }

  function beginOfflineOperation() {
    if (offlineOperationRunning) throw new Error("Ein Offline-Vorgang läuft bereits");
    setOfflineOperationRunning(true);
  }

  function assertOfflineSession(session, softwareKey, profile) {
    if (!session || vault.sk !== session || vault.offlineMode || !offlinePolicyAllowed()) {
      throw new Error("Vault wurde gesperrt oder Offline ist nicht mehr erlaubt");
    }
    if (!offlineProfileAllowed(profile)) {
      throw new Error("Das Offline-Profil entspricht nicht der aktuellen Administratorrichtlinie.");
    }
    if (vault.offlineKey !== softwareKey || n.querySelector("#offlineProfile").value !== profile) {
      throw new Error("Offline-Einstellungen wurden geändert. Vorgang erneut starten.");
    }
  }

  async function refreshOfflinePolicy(session) {
    let policy;
    try {
      policy = await api("/api/policy/client");
    } catch (e) {
      if (vault.sk === session) vault.policy = null;
      throw new Error(`Offline-Richtlinie konnte nicht geprüft werden: ${e.message}`);
    }
    if (!session || vault.sk !== session || vault.offlineMode) {
      throw new Error("Vault wurde während der Richtlinienprüfung gesperrt.");
    }
    applyClientPolicy(policy);
    if (!offlinePolicyAllowed()) throw new Error(offlinePolicyError());
  }

  function renderHardwareSetup() {
    const profile = n.querySelector("#offlineProfile").value;
    const panel = n.querySelector("#offlineHardwareSetup");
    const hardware = profile === "HARDWARE" || profile === "COMBINED";
    panel.hidden = !hardware;
    if (!hardware) return;
    const keyset = currentHardwareKeyset();
    const slots = keyset?.keyslots || [];
    const select = n.querySelector("#offlineHardwareKeys");
    fillHardwareSelect(select, slots);
    const unavailable = !offlineStoreReady() || !offlineHardwareReady();
    const disabled = offlineOperationRunning || vault.offlineMode || !offlineProfileAllowed(profile) || unavailable;
    n.querySelector("#offlineHardwareName").disabled = disabled;
    select.disabled = disabled || !slots.length;
    n.querySelector("#offlineHardwareRegister").disabled = disabled;
    n.querySelector("#offlineHardwareTest").disabled = disabled || !slots.length;
    n.querySelector("#offlineHardwareRemove").disabled = disabled || slots.length < 2;
    n.querySelector("#offlineHardwareStatus").textContent = unavailable
      ? "FIDO2-Offline-Komponenten fehlen oder sind veraltet. TeamVault einmal online neu laden."
      : slots.length
      ? `${slots.length} FIDO2-Key(s) ${keyset?.ciphertext_b64 ? "gespeichert" : "vorbereitet; zum Speichern synchronisieren"}.`
      : "Noch kein FIDO2-Key eingerichtet.";
  }

  async function ensureHardwareRoot(keyset) {
    if (!keyset) throw new Error("Zuerst einen FIDO2-Key hinzufügen");
    if (keyset.profile === "COMBINED" && !vault.offlineKey) {
      throw new Error("Für COMBINED zuerst den Software-Key laden");
    }
    if (vault.offlineHardwareRoot && vault.offlineHardwareKeyset?.keyset_id === keyset.keyset_id) {
      return vault.offlineHardwareRoot;
    }
    const session = vault.sk;
    const softwareKey = vault.offlineKey;
    const profile = n.querySelector("#offlineProfile").value;
    const selected = n.querySelector("#offlineHardwareKeys").value;
    const root = await requireOfflineHardware().unlockRoot(keyset, selected, softwareKey, location.origin);
    try {
      if (keyset.ciphertext_b64) await requireOfflineHardware().verifyRoot(keyset, root, location.origin);
      assertOfflineSession(session, softwareKey, profile);
    } catch (e) {
      root.fill(0);
      throw e;
    }
    clearOfflineHardwareRoot();
    vault.offlineHardwareRoot = root;
    vault.offlineHardwareKeyset = keyset;
    return root;
  }

  function updateOfflineAccountUI(snapshot) {
    const status = n.querySelector("#offlineAccStatus");
    const optIn = n.querySelector("#offline_optin");
    const hint = n.querySelector("#offlineAccHint");
    const keyStatus = n.querySelector("#offlineKeyStatus");
    const keyFile = n.querySelector("#offlineKeySetupFile");
    const keyGenerate = n.querySelector("#offlineKeyGenerate");
    const profile = n.querySelector("#offlineProfile");
    const policyStatus = n.querySelector("#offlinePolicyStatus");
    if (keyStatus && !vault.offlineKey) keyStatus.textContent = "Kein Software-Key im Arbeitsspeicher.";
    if (!status || !optIn) return;
    const available = !!window.TVOfflineStore?.isAvailable();
    n.querySelector("#offline_sync").disabled = offlineOperationRunning || vault.offlineMode ||
      !available || !offlinePolicyAllowed() || !offlineStoreReady();
    n.querySelector("#offline_wipe").disabled = offlineOperationRunning || !available;
    if (!available) {
      status.textContent = window.TVOfflineStore
        ? "IndexedDB nicht verfügbar."
        : "Offline-Komponente fehlt. TeamVault einmal online neu laden.";
      optIn.disabled = true;
      if (keyFile) keyFile.disabled = true;
      if (keyGenerate) keyGenerate.disabled = true;
      profile.disabled = true;
      return;
    }
    if (vault.offlineMode) {
      status.textContent = `Offline-Kopie: ${snapshot?.profile || "unbekannt"}. Einstellungen sind nur online verfügbar.`;
      if (policyStatus) policyStatus.textContent = "Die aktuelle Administratorrichtlinie kann offline nicht abgerufen werden.";
      optIn.disabled = true;
      if (keyFile) keyFile.disabled = true;
      if (keyGenerate) keyGenerate.disabled = true;
      profile.disabled = true;
      renderHardwareSetup();
      return;
    }
    if (!offlinePolicyAllowed()) {
      status.textContent = offlinePolicyError();
      if (policyStatus) policyStatus.textContent = "";
      optIn.checked = false;
      optIn.disabled = true;
      if (keyFile) keyFile.disabled = true;
      if (keyGenerate) keyGenerate.disabled = true;
      profile.disabled = true;
      if (hint) setHintBox(hint, offlinePolicyError());
      renderHardwareSetup();
      return;
    }
    optIn.disabled = vault.offlineMode || offlineOperationRunning;
    if (keyFile) keyFile.disabled = vault.offlineMode || offlineOperationRunning || !offlineStoreReady();
    if (keyGenerate) keyGenerate.disabled = vault.offlineMode || offlineOperationRunning || !offlineStoreReady();
    const previousProfile = profile.value;
    for (const option of profile.options) option.disabled = !offlineProfileAllowed(option.value);
    if (!profile.dataset.changed && snapshot?.profile && offlineProfileAllowed(snapshot.profile)) {
      profile.value = snapshot.profile;
    }
    if (!offlineProfileAllowed(profile.value)) {
      profile.value = [...profile.options].find((option) => !option.disabled)?.value || "";
    }
    if (profile.value !== previousProfile) clearOfflineHardwareRoot();
    profile.disabled = offlineOperationRunning || [...profile.options].filter((option) => !option.disabled).length < 2;
    if (policyStatus) {
      policyStatus.textContent = `Administratorvorgabe: ${offlineRequirementLabel(vault.policy.offline_key_requirement)}.`;
    }
    optIn.checked = TVOfflineStore.getOptIn();
    if (snapshot && !TVOfflineStore.isExpired(snapshot)) {
      const exp = snapshot.expires_at ? new Date(snapshot.expires_at).toLocaleString("de-DE") : "—";
      status.textContent = `Zuletzt synchronisiert: ${new Date(snapshot.created_at).toLocaleString("de-DE")} · gültig bis ${exp} · ${snapshot.secret_count || 0} Secrets · ${snapshot.profile}`;
      if (!offlineProfileAllowed(snapshot.profile)) {
        status.textContent += " · Entspricht nicht der aktuellen Richtlinie. Bitte mit einem zulässigen Profil neu einrichten; ältere Kopien bleiben verwendbar.";
      }
    } else {
      status.textContent = "Keine gültige geschützte Offline-Kopie. Frühere master-only Kopien müssen neu synchronisiert werden.";
    }
    renderHardwareSetup();
  }

  n.querySelector("#offline_optin").onchange = () => {
    if (!window.TVOfflineStore?.isAvailable()) return;
    TVOfflineStore.setOptIn(n.querySelector("#offline_optin").checked);
  };
  n.querySelector("#offlineProfile").onchange = () => {
    clearOfflineHardwareRoot();
    n.querySelector("#offlineProfile").dataset.changed = "1";
    renderHardwareSetup();
  };
  n.querySelector("#offlineKeySetupFile").onchange = async () => {
    const input = n.querySelector("#offlineKeySetupFile");
    let started = false;
    let key;
    try {
      if (!input.files?.[0]) return;
      requireOfflineStore();
      const session = vault.sk;
      const softwareKey = vault.offlineKey;
      const profile = n.querySelector("#offlineProfile").value;
      beginOfflineOperation();
      started = true;
      key = TVOfflineStore.parseSoftwareKeyFile(await input.files[0].text());
      assertOfflineSession(session, softwareKey, profile);
      setOfflineSoftwareKey(key);
      key = null;
      renderHardwareSetup();
      input.value = "";
    } catch (e) {
      n.querySelector("#acc_err").hidden = false;
      n.querySelector("#acc_err").textContent = e.message;
    } finally {
      if (key) key.fill(0);
      if (started) setOfflineOperationRunning(false);
    }
  };
  n.querySelector("#offlineKeyGenerate").onclick = () => {
    const err = n.querySelector("#acc_err");
    err.hidden = true;
    try {
      requireOfflineStore();
      if (!offlinePolicyAllowed()) throw new Error(offlinePolicyError());
      const key = TVOfflineStore.generateSoftwareKey();
      setOfflineSoftwareKey(key);
      renderHardwareSetup();
      downloadOfflineSoftwareKey(key);
      n.querySelector("#offlineKeyStatus").textContent =
        "Key heruntergeladen und nur im Arbeitsspeicher geladen. Sicher außerhalb dieses Geräts aufbewahren; Sperren löscht den Arbeitsspeicher-Key.";
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    }
  };
  n.querySelector("#offlineHardwareRegister").onclick = async () => {
    const err = n.querySelector("#acc_err");
    const ok = n.querySelector("#acc_ok");
    err.hidden = true;
    ok.hidden = true;
    let newRoot = null;
    let started = false;
    try {
      requireOfflineStore();
      const hardware = requireOfflineHardware();
      if (vault.offlineMode || !vault.sk || !offlinePolicyAllowed()) throw new Error("Nur nach erlaubtem Online-Unlock verfügbar");
      const profile = n.querySelector("#offlineProfile").value;
      const session = vault.sk;
      const softwareKey = vault.offlineKey;
      if (profile === "COMBINED" && !vault.offlineKey) throw new Error("Für COMBINED zuerst den Software-Key laden");
      beginOfflineOperation();
      started = true;
      await refreshOfflinePolicy(session);
      assertOfflineSession(session, softwareKey, profile);
      const requirement = vault.policy.offline_key_requirement;
      let keyset = currentHardwareKeyset();
      let root;
      if (keyset) {
        root = await ensureHardwareRoot(keyset);
      } else {
        const created = hardware.createKeyset(vault.me, location.origin, profile);
        keyset = created.keyset;
        root = created.root;
        newRoot = root;
      }
      const slot = await hardware.registerKey(
        keyset, root, n.querySelector("#offlineHardwareName").value, softwareKey
      );
      assertOfflineSession(session, softwareKey, profile);
      let updated = { ...keyset, keyslots: [...keyset.keyslots, slot] };
      if (vault.offlineCacheEnvelope?.keyset_id === updated.keyset_id) {
        const snapshot = await hardware.openSnapshot(keyset, root, location.origin);
        updated = await hardware.sealSnapshot(updated, root, snapshot, requirement);
        await refreshOfflinePolicy(session);
        assertOfflineSession(session, softwareKey, profile);
        if (vault.policy.offline_key_requirement !== requirement) {
          throw new Error("Die Administratorrichtlinie wurde geändert. Bitte erneut versuchen.");
        }
        updated = await TVOfflineStore.putSnapshot(updated, keyset);
        vault.offlineCacheEnvelope = updated;
      }
      assertOfflineSession(session, softwareKey, profile);
      vault.offlineHardwareRoot = root;
      vault.offlineHardwareKeyset = updated;
      newRoot = null;
      renderHardwareSetup();
      n.querySelector("#offlineHardwareKeys").value = slot.id;
      ok.hidden = false;
      ok.textContent = updated.ciphertext_b64
        ? "FIDO2-Key zur Offline-Kopie hinzugefügt."
        : "FIDO2-Key vorbereitet. Jetzt synchronisieren, um die Offline-Kopie zu erstellen.";
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    } finally {
      if (newRoot) newRoot.fill(0);
      if (started) setOfflineOperationRunning(false);
    }
  };
  n.querySelector("#offlineHardwareTest").onclick = async () => {
    const err = n.querySelector("#acc_err");
    const ok = n.querySelector("#acc_ok");
    err.hidden = true;
    ok.hidden = true;
    let root;
    let started = false;
    try {
      requireOfflineStore();
      const hardware = requireOfflineHardware();
      const session = vault.sk;
      const softwareKey = vault.offlineKey;
      const profile = n.querySelector("#offlineProfile").value;
      assertOfflineSession(session, softwareKey, profile);
      beginOfflineOperation();
      started = true;
      const keyset = currentHardwareKeyset();
      if (!keyset) throw new Error("Kein FIDO2-Key eingerichtet");
      root = await hardware.unlockRoot(
        keyset, n.querySelector("#offlineHardwareKeys").value, softwareKey, location.origin
      );
      if (keyset.ciphertext_b64) {
        await hardware.verifyRoot(keyset, root, location.origin);
      } else if (!vault.offlineHardwareRoot ||
          !root.every((byte, i) => byte === vault.offlineHardwareRoot[i])) {
        throw new Error("Hardware-Key passt nicht zum vorbereiteten Offline-Schutz");
      }
      assertOfflineSession(session, softwareKey, profile);
      clearOfflineHardwareRoot();
      vault.offlineHardwareRoot = root;
      vault.offlineHardwareKeyset = keyset;
      root = null;
      ok.hidden = false;
      ok.textContent = "FIDO2-Key erfolgreich geprüft.";
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    } finally {
      if (root) root.fill(0);
      if (started) setOfflineOperationRunning(false);
    }
  };
  n.querySelector("#offlineHardwareRemove").onclick = async () => {
    const err = n.querySelector("#acc_err");
    const ok = n.querySelector("#acc_ok");
    err.hidden = true;
    ok.hidden = true;
    let rotatedRoot;
    let previousRoot;
    let started = false;
    try {
      requireOfflineStore();
      const hardware = requireOfflineHardware();
      const session = vault.sk;
      const softwareKey = vault.offlineKey;
      const profile = n.querySelector("#offlineProfile").value;
      assertOfflineSession(session, softwareKey, profile);
      const keyset = currentHardwareKeyset();
      const selected = n.querySelector("#offlineHardwareKeys").value;
      if (!keyset || keyset.keyslots.length < 2) throw new Error("Der letzte Hardware-Key kann nicht entfernt werden");
      if (!confirm("Diesen Hardware-Key entfernen? Dafür müssen alle verbleibenden Keys nacheinander bestätigt werden. Ältere Kopien bleiben bis zu ihrem Ablauf nutzbar.")) return;
      beginOfflineOperation();
      started = true;
      await refreshOfflinePolicy(session);
      assertOfflineSession(session, softwareKey, profile);
      const requirement = vault.policy.offline_key_requirement;
      const rotated = await hardware.rotateKeyset(
        keyset, keyset.keyslots.filter((slot) => slot.id !== selected).map((slot) => slot.id),
        softwareKey,
        (label) => { n.querySelector("#offlineHardwareStatus").textContent = `Bitte FIDO2-Key „${label}“ bestätigen.`; }
      );
      rotatedRoot = rotated.root;
      previousRoot = rotated.previousRoot;
      assertOfflineSession(session, softwareKey, profile);
      const snapshot = keyset.ciphertext_b64
        ? await hardware.openSnapshot(keyset, previousRoot, location.origin)
        : null;
      previousRoot.fill(0);
      previousRoot = null;
      let updated = snapshot
        ? await hardware.sealSnapshot(rotated.keyset, rotatedRoot, snapshot, requirement)
        : rotated.keyset;
      assertOfflineSession(session, softwareKey, profile);
      if (snapshot) {
        await refreshOfflinePolicy(session);
        assertOfflineSession(session, softwareKey, profile);
        if (vault.policy.offline_key_requirement !== requirement) {
          throw new Error("Die Administratorrichtlinie wurde geändert. Bitte erneut versuchen.");
        }
        updated = await TVOfflineStore.putSnapshot(updated, keyset);
        vault.offlineCacheEnvelope = updated;
      }
      assertOfflineSession(session, softwareKey, profile);
      clearOfflineHardwareRoot();
      vault.offlineHardwareRoot = rotatedRoot;
      vault.offlineHardwareKeyset = updated;
      rotatedRoot = null;
      renderHardwareSetup();
      ok.hidden = false;
      ok.textContent = "FIDO2-Key aus der aktuellen Offline-Kopie entfernt.";
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
      renderHardwareSetup();
    } finally {
      if (rotatedRoot) rotatedRoot.fill(0);
      if (previousRoot) previousRoot.fill(0);
      if (started) setOfflineOperationRunning(false);
    }
  };
  const paintStorage = async (request) => {
    n.querySelector("#offlineStorageStatus").textContent = await persistentStorageStatus(request);
  };
  paintStorage(false);
  n.querySelector("#offline_sync").onclick = async () => {
    const err = n.querySelector("#acc_err");
    const ok = n.querySelector("#acc_ok");
    err.hidden = true;
    ok.hidden = true;
    let started = false;
    try {
      requireOfflineStore();
      if (vault.offlineMode) throw new Error("Nur online verfügbar");
      if (!vault.sk) throw new Error("Vault zuerst entsperren");
      if (!offlinePolicyAllowed()) throw new Error(offlinePolicyError());
      const existing = vault.offlineCacheEnvelope;
      const profile = n.querySelector("#offlineProfile").value;
      if (existing?.profile && existing.profile !== profile && !confirm(
        `Das Profil ${existing.profile} durch ${profile} ersetzen? Ältere Offline-Kopien behalten ihren bisherigen Schutz bis zum Ablauf.`
      )) return;
      beginOfflineOperation();
      started = true;
      TVOfflineStore.setOptIn(true);
      n.querySelector("#offline_optin").checked = true;
      await syncOfflineSnapshot();
      ok.hidden = false;
      ok.textContent = "Offline-Kopie aktualisiert.";
      setOfflineSyncProgress("", false);
      paintStorage(true);
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    } finally {
      if (started) setOfflineOperationRunning(false);
    }
  };
  n.querySelector("#offline_wipe").onclick = async () => {
    const err = n.querySelector("#acc_err");
    const ok = n.querySelector("#acc_ok");
    err.hidden = true;
    ok.hidden = true;
    let started = false;
    try {
      if (!window.TVOfflineStore?.isAvailable()) throw new Error("IndexedDB nicht verfügbar");
      beginOfflineOperation();
      started = true;
      const tid = vault.me?.tenant_id || vault.offlineSnapshot?.tenant_id;
      const uid = vault.me?.user_id || vault.offlineSnapshot?.user_id;
      if (tid && uid) await TVOfflineStore.deleteSnapshot(tid, uid);
      clearOfflineHardwareRoot();
      vault.offlineSnapshot = null;
      vault.offlineCacheEnvelope = null;
      n.querySelector("#offlineProfile").value = "STANDARD";
      delete n.querySelector("#offlineProfile").dataset.changed;
      updateOfflineAccountUI(null);
      ok.hidden = false;
      ok.textContent = "Offline-Kopie gelöscht.";
      if (vault.offlineMode) {
        clearVaultKey();
        tvGo("/login");
      }
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    } finally {
      if (started) setOfflineOperationRunning(false);
    }
  };

  function setOfflineSyncProgress(text, show) {
    const bar = n.querySelector("#offlineSyncBar");
    if (!bar) return;
    bar.hidden = !show;
    bar.textContent = text || "";
  }

  async function syncOfflineSnapshot(opts = {}) {
    const silent = !!opts.silent;
    requireOfflineStore();
    if (!window.TVOfflineStore?.isAvailable()) throw new Error("IndexedDB nicht verfügbar");
    if (vault.offlineMode || !vault.sk || !vault.me) throw new Error("Vault online entsperren");
    if (!offlinePolicyAllowed()) throw new Error(offlinePolicyError());
    if (!TVOfflineStore.getOptIn()) throw new Error("Offline-Opt-in ist nicht aktiviert");
    if (vault.offlineSyncRunning) throw new Error("Offline-Synchronisierung läuft bereits");
    const profile = n.querySelector("#offlineProfile").value;
    const session = vault.sk;
    const softwareKey = vault.offlineKey;
    vault.offlineSyncRunning = true;
    try {
      await refreshOfflinePolicy(session);
      assertOfflineSession(session, softwareKey, profile);
      const requirement = vault.policy.offline_key_requirement;
      if (profile !== "HARDWARE" && !softwareKey) {
        throw new Error("Vor dem Offline-Sync muss ein Software-Key geladen oder erzeugt werden");
      }
      const hardware = profile === "STANDARD" ? null : requireOfflineHardware();
      if (!silent) setOfflineSyncProgress("Offline-Kopie: vorbereiten…", true);
      const keys = await api("/api/vault/keys");
      const params = vault.params || (await api("/api/vault/crypto-params"));
      await ui.ensureAllSecretsLoaded();

      const prevEnvelope = await TVOfflineStore.getSnapshotRaw(vault.me.tenant_id, vault.me.user_id);
      assertOfflineSession(session, softwareKey, profile);
      let prev = null;
      let hardwareKeyset = null;
      let hardwareRoot = null;
      if (profile !== "STANDARD") {
        hardwareKeyset = currentHardwareKeyset();
        if (hardwareKeyset?.ciphertext_b64 && !TVOfflineStore.sameSnapshot(prevEnvelope, hardwareKeyset)) {
          throw new Error("Offline-Kopie wurde in einem anderen Tab geändert. Seite neu laden und erneut versuchen.");
        }
        hardwareRoot = await ensureHardwareRoot(hardwareKeyset);
        if (prevEnvelope?.version === OFFLINE_HARDWARE_VERSION &&
            prevEnvelope.keyset_id === hardwareKeyset.keyset_id && !TVOfflineStore.isExpired(prevEnvelope)) {
          prev = await hardware.openSnapshot(prevEnvelope, hardwareRoot, location.origin);
        }
      } else if (prevEnvelope?.format === "teamvault-offline" && prevEnvelope.version === 2 &&
          !TVOfflineStore.isExpired(prevEnvelope)) {
        prev = await TVOfflineStore.openSnapshot(prevEnvelope, softwareKey, location.origin);
      }
      // Entries sealed for a replaced key pair could not be opened any more.
      if (prev && prev.keys?.public_key_b64 !== keys.public_key_b64) prev = null;
      const plan = TVOfflineStore.planSync(vault.secretsCache, prev?.secrets || []);
      const total = plan.expectedCount;
      let done = plan.reuse.length;
      if (!silent) setOfflineSyncProgress(`Offline-Kopie: ${done}/${total}`, true);

      const fetched = [];
      for (const it of plan.toFetch) {
        const det = await ui.fetchSecretDetailWithRetry(it.id);
        fetched.push(TVOfflineStore.buildSecretEntry(it, det));
        done += 1;
        if (!silent) setOfflineSyncProgress(`Offline-Kopie: ${done}/${total}`, true);
      }

      const secrets = TVOfflineStore.assembleSecrets(plan.reuse, fetched, plan.expectedIds);
      if (!secrets) {
        throw new Error("Snapshot unvollständig — bisherige Offline-Kopie bleibt erhalten");
      }

      const snap = TVOfflineStore.buildSnapshot({ me: vault.me, keys, params, secrets });
      assertOfflineSession(session, softwareKey, profile);
      const protectedSnap = profile === "STANDARD"
        ? await TVOfflineStore.sealSnapshot(snap, softwareKey, location.origin, requirement)
        : await hardware.sealSnapshot(hardwareKeyset, hardwareRoot, snap, requirement);
      await refreshOfflinePolicy(session);
      assertOfflineSession(session, softwareKey, profile);
      if (vault.policy.offline_key_requirement !== requirement) {
        throw new Error("Die Administratorrichtlinie wurde geändert. Bitte erneut versuchen.");
      }
      const stored = await TVOfflineStore.putSnapshot(protectedSnap, prevEnvelope);
      vault.offlineCacheEnvelope = stored;
      assertOfflineSession(session, softwareKey, profile);
      if (profile !== "STANDARD") vault.offlineHardwareKeyset = stored;
      vault.offlineSnapshot = null;
      delete n.querySelector("#offlineProfile").dataset.changed;
      updateOfflineAccountUI(stored);
      if (!silent) {
        const skipped = plan.reuse.length;
        const msg = skipped
          ? `Offline-Kopie aktualisiert (${fetched.length} neu, ${skipped} unverändert).`
          : `Offline-Kopie aktualisiert (${secrets.length} Secrets).`;
        setOfflineSyncProgress(msg, true);
        setTimeout(() => setOfflineSyncProgress("", false), 4000);
      }
    } catch (e) {
      if (!silent) {
        setOfflineSyncProgress(e.message || "Offline-Sync fehlgeschlagen", true);
        setTimeout(() => setOfflineSyncProgress("", false), 6000);
      }
      throw e;
    } finally {
      vault.offlineSyncRunning = false;
    }
  }

  async function maybePromptOfflineOptIn() {
    if (!offlineStoreReady() || !window.TVOfflineStore?.isAvailable() || !offlinePolicyAllowed()) return;
    if (TVOfflineStore.hasOptInChoice()) return;
    const ok = confirm(
      "Vault auf diesem Gerät auch ohne Netzwerk vorhalten?\n\n" +
        "Eine verschlüsselte Kopie kann mit Software-Key und/oder FIDO2-Key geschützt werden. Ohne erneute Synchronisierung wird sie nach " +
        companyPolicy().retentionDays + " Tagen gelöscht. " +
        "Schreiben und Teilen bleiben nur online möglich."
    );
    TVOfflineStore.setOptIn(ok);
    if (ok) updateOfflineAccountUI(vault.offlineCacheEnvelope);
  }

  async function afterOfflineUnlock() {
    const snap = vault.offlineSnapshot;
    if (!snap) throw new Error("Keine Offline-Kopie");
    vault.offlineMode = true;
    vault.offlinePicker = false;
    vault.me = {
      user_id: snap.user_id,
      username: snap.username,
      tenant_id: snap.tenant_id,
      tenant_slug: snap.tenant_slug,
      tenant_name: snap.tenant_name,
      roles: [],
    };
    loadUserFavoritesFromStorage();
    applyClientPolicy(null);
    bindIdleListeners();
    touchIdle();
    n.querySelector("#unlock").hidden = true;
    n.querySelector("#lockOverlay").hidden = true;
    n.querySelector("#vaultui").hidden = false;
    n.querySelector("#mpw").value = "";
    paintSessionBar(n, { snapshot: snap });
    vault.secretsCache = (snap.secrets || []).map((it) => ({ ...it }));
    vault.secretsTotal = vault.secretsCache.length;
    vault.secretsOffset = vault.secretsCache.length;
    await ui.decryptListTitles(vault.secretsCache);
    applyOfflineReadOnlyUI();
    updateOfflineAccountUI(vault.offlineCacheEnvelope);
    ui.navigateTo("vault:mine");
    announceA11y("Offline-Modus — nur Lesen");
  }
}
