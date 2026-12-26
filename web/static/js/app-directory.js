// Whose vault key may be used: keys the user compared, and the signed key directory.
// Classic script: all files in js/ and app.js share one global scope.

const DIRECTORY = "@directory"; // the directory's own key in the list of known keys
const ESCROW = "@escrow"; // the tenant's escrow key, also in the directory's signatures

function setupDirectory(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, { confirmEscrowKey, confirmRecipientKey, directoryFingerprint, escrowKeyState, fingerprintOfB64, loadDirectory, renewDirectorySeed, signEscrowKey, trustNewEscrowKey });

  const storageKey = () => "tv_keydir_" + (vault.me?.tenant_id || "");
  function knownKeys() {
    try {
      return JSON.parse(localStorage.getItem(storageKey()) || "{}");
    } catch (_) {
      return {};
    }
  }
  function remember(id, username, fp) {
    const known = knownKeys();
    known[id] = { fp, username, at: Date.now(), confirmed: true };
    localStorage.setItem(storageKey(), JSON.stringify(known));
  }
  // Versions up to 1.6.11 remembered the first key unchecked, without `confirmed`.
  const isConfirmed = (id, fp) => {
    const k = knownKeys()[id];
    return !!k?.confirmed && k.fp === fp;
  };

  async function fingerprintOfB64(b64) {
    const raw = TVCrypto.b64dec(b64);
    const hash = await crypto.subtle.digest("SHA-256", raw);
    const hex = [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
    return hex.replace(/(.{4})/g, "$1 ").trim().toUpperCase();
  }

  function isSigned(dir, userId, publicKeyB64) {
    const sig = dir.signatures?.[userId];
    if (!dir.public_key_b64 || !sig) return false;
    try {
      return TVCrypto.verifyDirectoryEntry(TVCrypto.b64dec(dir.public_key_b64), TVCrypto.b64dec(sig),
        vault.me.tenant_id, userId, TVCrypto.b64dec(publicKeyB64));
    } catch (_) {
      return false;
    }
  }

  let dirCache = null; // for the recipients of one batch
  async function directory() {
    if (!dirCache || dirCache.tenant !== vault.me?.tenant_id || Date.now() - dirCache.at > 10000) {
      dirCache = { tenant: vault.me?.tenant_id, at: Date.now(), dir: await api("/api/vault/directory") };
    }
    return dirCache.dir;
  }

  /** The directory's fingerprint and whether it is the one the user confirmed here. */
  async function directoryFingerprint(dir) {
    dir = dir || (await freshDirectory());
    const pin = knownKeys()[DIRECTORY];
    if (!dir.public_key_b64) return { fp: "", state: pin?.confirmed ? "changed" : "none" };
    const fp = await fingerprintOfB64(dir.public_key_b64);
    if (!pin?.confirmed) return { fp, state: "new" };
    return { fp, state: pin.fp === fp ? "confirmed" : "changed" };
  }

  const DECLINED_MS = 30000; // one "no" counts for all entries of a batch
  const declinedKeys = new Map();
  let keyDialog = Promise.resolve(); // batches ask one question at a time

  /**
   * True if data may be sealed for this key: the user compared it before, or
   * the key directory the user trusts has signed it. Otherwise opts.ask lets
   * the user compare it now; without that the person is skipped.
   */
  async function confirmRecipientKey(userId, username, publicKeyB64, opts = {}) {
    if (!userId || !publicKeyB64) return false;
    requirePersonId(userId);
    if (userId === vault.me?.user_id) return true;
    return confirmSignedKey(userId, username, publicKeyB64, opts);
  }

  async function confirmSignedKey(userId, username, publicKeyB64, opts) {
    const fp = await fingerprintOfB64(publicKeyB64);
    if (isConfirmed(userId, fp)) return true;
    const dir = await directory();
    if (isSigned(dir, userId, publicKeyB64)) {
      const dirFp = await fingerprintOfB64(dir.public_key_b64);
      if (await confirmKey(DIRECTORY, "Schlüsselverzeichnis", dirFp, opts)) return true;
      if (knownKeys()[DIRECTORY]?.confirmed) return false; // exchanged directory: do not go on with single keys
    }
    return confirmKey(userId, username || userId, fp, opts);
  }

  /** The same for the escrow key: who holds it can open the whole vault. */
  async function confirmEscrowKey(publicKeyB64, opts = {}) {
    if (opts.ask) {
      declinedKeys.clear(); // asked for on purpose
      opts = { ...opts, note: custodianNote(await api("/api/vault/status")) };
    }
    if (!publicKeyB64) return false;
    return confirmSignedKey(ESCROW, "Escrow-Schlüssel", publicKeyB64, opts);
  }

  /** The server names the people. None may pass for the directory or escrow key. */
  function requirePersonId(id) {
    if (String(id).startsWith("@")) throw new Error("Der Server hat eine ungültige Benutzer-ID geliefert. Es wurde nichts freigegeben.");
  }

  async function confirmKey(id, name, fp, opts) {
    if (isConfirmed(id, fp)) return true;
    if (!opts.ask) return false;
    const answer = keyDialog.then(async () => {
      if (isConfirmed(id, fp)) return true;
      if (Date.now() - (declinedKeys.get(id + fp) || 0) < DECLINED_MS) return false;
      if (await askKey(id, name, knownKeys()[id]?.fp, fp, opts.note)) {
        remember(id, name, fp);
        return true;
      }
      declinedKeys.set(id + fp, Date.now());
      return false;
    });
    keyDialog = answer.catch(() => {});
    return answer;
  }

  function keyQuestion(id, name, changed) {
    if (id === DIRECTORY) {
      return changed
        ? "Das Schlüsselverzeichnis Ihrer Organisation hat einen anderen Schlüssel als bisher. Das ist normal, wenn die Administration es ersetzt hat. Es kann aber auch ein untergeschobener Schlüssel sein. Fragen Sie die Administration persönlich oder am Telefon nach dem Fingerabdruck."
        : "Ihre Organisation bestätigt die Schlüssel aller Personen mit einem Schlüsselverzeichnis. Vergleichen Sie dessen Fingerabdruck einmal mit der Administration, persönlich oder am Telefon. Danach entfällt diese Frage für alle bestätigten Personen.";
    }
    if (id === ESCROW) {
      return (changed
        ? "Der Escrow-Schlüssel Ihrer Organisation ist ein anderer als bisher. Das ist normal, wenn die Administration ihn ersetzt hat. Es kann aber auch ein untergeschobener Schlüssel sein."
        : "Ihre Organisation möchte Ihren Vault-Schlüssel für den Notfall hinterlegen.")
        + " Wer den Escrow-Schlüssel besitzt, kann Ihren ganzen Vault öffnen. Fragen Sie die Administration persönlich oder am Telefon nach dem Fingerabdruck. Hat niemand die Hinterlegung angekündigt, brechen Sie ab.";
    }
    const where = `Fragen Sie ${name} persönlich oder am Telefon nach dem Fingerabdruck. Er steht unter „Passwörter & 2FA“ im Reiter „Schlüssel“.`;
    return changed
      ? `${name} verwendet einen anderen Vault-Schlüssel als bisher. Das ist normal, wenn ${name} die Schlüssel erneuert hat. Es kann aber auch ein untergeschobener Schlüssel sein. ${where}`
      : `Der Schlüssel von ${name} wurde auf diesem Gerät noch nicht verglichen. Der Vergleich stellt sicher, dass wirklich ${name} mitlesen kann und niemand sonst. ${where}`;
  }

  function askKey(id, name, before, now, note = "") {
    const changed = !!before && before !== now;
    return new Promise((resolve) => {
      const dlg = el(`<dialog class="panel reauth-dialog key-dialog" aria-labelledby="keyDlgTitle">
        <form method="dialog">
          <h2 id="keyDlgTitle"></h2>
          <p id="keyDlgMsg"></p>
          ${note ? `<p data-note></p>` : ""}
          ${changed ? `<p class="hint">Bisheriger Fingerabdruck</p><code data-before></code>` : ""}
          <p class="hint">${changed ? "Neuer Fingerabdruck" : "Fingerabdruck"}</p><code data-now></code>
          <label class="inline"><input type="checkbox" id="keyDlgOk" required /> Ich habe den Fingerabdruck verglichen, er stimmt überein.</label>
          <div class="row">
            <button class="btn-accent" type="submit" value="ok" disabled>Schlüssel bestätigen</button>
            <button class="btn-ghost" type="button" autofocus>Abbrechen</button>
          </div>
        </form></dialog>`);
      dlg.querySelector("#keyDlgTitle").textContent = changed ? "Schlüssel hat sich geändert" : "Schlüssel vergleichen";
      dlg.querySelector("#keyDlgMsg").textContent = keyQuestion(id, name, changed);
      if (note) dlg.querySelector("[data-note]").textContent = note;
      if (changed) dlg.querySelector("[data-before]").textContent = before;
      dlg.querySelector("[data-now]").textContent = now;
      const ok = dlg.querySelector('button[type="submit"]');
      dlg.querySelector("#keyDlgOk").onchange = (ev) => { ok.disabled = !ev.target.checked; };
      dlg.querySelector('button[type="button"]').onclick = () => dlg.close();
      dlg.onclose = () => { dlg.remove(); resolve(dlg.returnValue === "ok"); };
      document.body.appendChild(dlg);
      dlg.showModal();
    });
  }

  // --- Administration ---

  /** Runs fn with the signing key from the admin's own vault. */
  async function withSeed(dir, sk, fn) {
    if (!dir.own_sealed_b64) throw new Error("Sie dürfen nicht signieren.");
    let seed;
    try {
      seed = TVCrypto.openEscrowEnvelope(TVCrypto.b64dec(dir.own_sealed_b64), sk);
    } catch (_) {
      throw new Error("Der Signaturschlüssel passt nicht zu Ihrem Vault. Bitte neu berechtigen lassen oder das Verzeichnis ersetzen.");
    }
    try {
      if (TVCrypto.b64enc(TVCrypto.directoryPublicKey(seed)) !== dir.public_key_b64) {
        throw new Error("Das Verzeichnis auf dem Server hat einen anderen Schlüssel als Ihr Vault. Bitte nichts signieren und die Ursache klären.");
      }
      return await fn(seed);
    } finally {
      seed.fill(0);
    }
  }

  const signFor = (seed, userId, pub) => TVCrypto.b64enc(TVCrypto.signDirectoryEntry(seed, vault.me.tenant_id, userId, pub));

  async function postSignatures(signatures) {
    await api("/api/admin/directory/signatures", { method: "POST", body: JSON.stringify({ signatures }) });
    dirCache = null;
  }

  /** For admins: the escrow key's fingerprint, whether it is trusted here, and whether they still have to sign it. */
  async function escrowKeyState(publicKeyB64) {
    const dir = await freshDirectory();
    return {
      fp: await fingerprintOfB64(publicKeyB64),
      trusted: await confirmEscrowKey(publicKeyB64),
      unsigned: !!dir.own_sealed_b64 && !isSigned(dir, ESCROW, publicKeyB64),
    };
  }

  async function postEscrowSignature(publicKeyB64) {
    const dir = await freshDirectory();
    if (!dir.own_sealed_b64) return;
    await withSeed(dir, vault.sk, (seed) => postSignatures({ [ESCROW]: signFor(seed, ESCROW, TVCrypto.b64dec(publicKeyB64)) }));
  }

  /** Signing needs the admin's own comparison, an older signature is not enough. */
  async function signEscrowKey(publicKeyB64) {
    declinedKeys.clear();
    if (!(await confirmKey(ESCROW, "Escrow-Schlüssel", await fingerprintOfB64(publicKeyB64), { ask: true }))) return false;
    await postEscrowSignature(publicKeyB64);
    return true;
  }

  /** The escrow key was made right here, there is nothing to compare. */
  async function trustNewEscrowKey(publicKeyB64) {
    remember(ESCROW, "Escrow-Schlüssel", await fingerprintOfB64(publicKeyB64));
    await postEscrowSignature(publicKeyB64);
  }

  async function createDirectory(replace) {
    requirePersonId(vault.me.user_id);
    const { seed, publicKey } = TVCrypto.newDirectoryKey();
    const own = TVCrypto.publicKeyFromSecret(vault.sk);
    const public_key_b64 = TVCrypto.b64enc(publicKey);
    try {
      await postConfirmed("/api/admin/directory", {
        public_key_b64, sealed_b64: TVCrypto.b64enc(TVCrypto.sealForEscrow(seed, own)), replace,
      }, "PUT");
      remember(DIRECTORY, "Schlüsselverzeichnis", await fingerprintOfB64(public_key_b64)); // made right here
      await postSignatures({ [vault.me.user_id]: signFor(seed, vault.me.user_id, own) });
    } finally {
      seed.fill(0);
    }
  }

  /** After the admin's own vault key was renewed: keeps the right to sign. */
  async function renewDirectorySeed(oldSk, newPub) {
    requirePersonId(vault.me.user_id);
    const dir = await api("/api/vault/directory");
    if (!dir.own_sealed_b64) return;
    await withSeed(dir, oldSk, async (seed) => {
      await api("/api/admin/directory/holders", {
        method: "POST",
        body: JSON.stringify({ user_id: vault.me.user_id, sealed_b64: TVCrypto.b64enc(TVCrypto.sealForEscrow(seed, newPub)) }),
      });
      await postSignatures({ [vault.me.user_id]: signFor(seed, vault.me.user_id, newPub) });
    });
  }

  const me = () => vault.me?.user_id;

  async function signUser(p) {
    if (!(await confirmKeyOf(p))) return false;
    await withSeed(await freshDirectory(), vault.sk, (seed) =>
      postSignatures({ [p.user_id]: signFor(seed, p.user_id, keyOf(p)) }));
    return true;
  }

  const keyOf = (p) => (p.user_id === me() ? TVCrypto.publicKeyFromSecret(vault.sk) : TVCrypto.b64dec(p.public_key_b64));

  /** Signing needs the admin's own comparison, an older signature is not enough. */
  async function confirmKeyOf(p) {
    requirePersonId(p.user_id);
    if (p.user_id === me()) return true;
    declinedKeys.clear(); // asked for on purpose
    return confirmKey(p.user_id, p.username, await fingerprintOfB64(p.public_key_b64), { ask: true });
  }

  async function freshDirectory() {
    dirCache = null;
    return directory();
  }

  async function allowSigner(p) {
    if (!(await confirmKeyOf(p))) return false;
    await withSeed(await freshDirectory(), vault.sk, (seed) =>
      api("/api/admin/directory/holders", {
        method: "POST",
        body: JSON.stringify({ user_id: p.user_id, sealed_b64: TVCrypto.b64enc(TVCrypto.sealForEscrow(seed, keyOf(p))) }),
      }));
    return true;
  }

  function action(btn, fn) {
    btn.onclick = async () => {
      const err = n.querySelector("#aerr"); err.hidden = true;
      const ok = n.querySelector("#dirOk"); ok.hidden = true;
      btn.disabled = true;
      try {
        if (!vault.sk) throw new Error("Bitte zuerst den Vault entsperren.");
        const done = await fn();
        await loadDirectory();
        if (done) { ok.textContent = done; ok.hidden = false; }
      } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; } finally { btn.disabled = false; }
    };
  }

  /** Shows the directory and who is signed to admins. */
  async function loadDirectory() {
    const dir = await freshDirectory();
    const [people, users] = await Promise.all([api("/api/users/public-keys"), api("/api/admin/users")]);
    const admins = new Set((users.items || users).filter((u) => /tenant_admin|platform_admin/.test(JSON.stringify(u.roles || ""))).map((u) => u.id));
    const exists = !!dir.public_key_b64;
    const maySign = !!dir.own_sealed_b64;
    const open = people.filter((p) => !isSigned(dir, p.user_id, p.public_key_b64));
    const names = people.filter((p) => dir.holders.includes(p.user_id)).map((p) => p.username);
    n.querySelector("#dirState").textContent = !exists
      ? "Es gibt noch kein Schlüsselverzeichnis. Jede Person muss die Schlüssel der anderen einzeln vergleichen."
      : `${people.length - open.length} von ${people.length} Schlüsseln sind bestätigt. Signieren dürfen: ${names.join(", ") || "niemand mehr"}.` +
        (names.length ? "" : " Bitte das Verzeichnis ersetzen.") +
        (maySign ? "" : " Sie selbst dürfen nicht signieren.");
    n.querySelector("#dirKey").hidden = !exists;
    const { fp, state } = await directoryFingerprint(dir);
    // Reading out a fingerprint the server exchanged would confirm it to everybody.
    const warn = n.querySelector("#dirWarn");
    warn.hidden = state !== "changed" && !(exists && state === "new");
    warn.textContent = state === "changed"
      ? "Achtung: Das Verzeichnis auf dem Server ist nicht das, das Sie auf diesem Gerät bestätigt haben. Geben Sie den Fingerabdruck nicht weiter, bevor geklärt ist, wer es ersetzt hat."
      : "Sie haben dieses Verzeichnis auf diesem Gerät noch nicht bestätigt. Vergleichen Sie den Fingerabdruck erst mit der Person, die es angelegt hat, bevor Sie ihn weitergeben.";
    n.querySelector("#dirConfirm").hidden = !exists || state === "confirmed";
    n.querySelector("#dirFingerprint").textContent = fp;
    n.querySelector("#dirCreate").hidden = exists;
    n.querySelector("#dirReplace").hidden = !exists;
    const list = n.querySelector("#dirList");
    list.replaceChildren();
    if (!exists) return;
    for (const p of people) {
      const signed = !open.includes(p);
      const state = signed ? "bestätigt" : dir.signatures[p.user_id] ? "Schlüssel geändert, bitte neu vergleichen" : "noch nicht bestätigt";
      const canAllow = maySign && signed && admins.has(p.user_id) && !dir.holders.includes(p.user_id);
      const row = el(`<div class="list-row">
        <div class="list-row-main"><strong>${escapeHtml(p.username)}</strong> <span class="hint">${escapeHtml(state)}</span>
          <code class="fingerprint">${escapeHtml(await fingerprintOfB64(p.public_key_b64))}</code></div>
        <div class="row row-compact">
          ${maySign && !signed ? `<button type="button" class="btn-accent btn-sm" data-sign aria-label="Schlüssel von ${escapeHtml(p.username)} vergleichen und signieren">Vergleichen und signieren</button>` : ""}
          ${canAllow ? `<button type="button" class="btn-ghost btn-sm" data-allow aria-label="${escapeHtml(p.username)} das Signieren erlauben">Signieren erlauben</button>` : ""}
        </div></div>`);
      const sign = row.querySelector("[data-sign]");
      const allow = row.querySelector("[data-allow]");
      if (sign) action(sign, async () => (await signUser(p)) && `Schlüssel von ${p.username} signiert.`);
      if (allow) action(allow, async () => (await allowSigner(p)) && `${p.username} darf jetzt signieren.`);
      list.append(row);
    }
  }

  // Keys may have changed since the admin area was loaded.
  const reload = () => { if (vault.sk) loadDirectory().catch(() => {}); };
  n.querySelector('[data-panel-tab="directory"]').addEventListener("click", reload);
  n.querySelector('[data-nav="admin:recovery"]').addEventListener("click", reload);

  action(n.querySelector("#dirCreate"), async () => {
    await createDirectory(false);
    return "Schlüsselverzeichnis angelegt. Geben Sie den Fingerabdruck allen Personen persönlich oder am Telefon weiter.";
  });
  action(n.querySelector("#dirConfirm"), async () => {
    declinedKeys.clear();
    const { fp } = await directoryFingerprint();
    return (await confirmKey(DIRECTORY, "Schlüsselverzeichnis", fp, { ask: true })) && "Verzeichnis bestätigt.";
  });
  action(n.querySelector("#dirReplace"), async () => {
    if (!confirm("Schlüsselverzeichnis ersetzen? Alle Signaturen gehen verloren, und jede Person muss den neuen Fingerabdruck vergleichen. Nötig ist das nur, wenn niemand mehr signieren kann, jemand mit diesem Recht ausscheidet oder der Schlüssel in falsche Hände geraten ist.")) return "";
    await createDirectory(true);
    return "Schlüsselverzeichnis ersetzt. Bitte alle Schlüssel neu signieren.";
  });
}
