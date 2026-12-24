// Admin recovery (escrow): escrow key and shares, the user's request, the admins' part.
// Classic script: all files in js/ and app.js share one global scope.

function hexToU8(hex) {
  const h = String(hex || "").replace(/^0x/i, "").trim();
  if (!h || h.length % 2) throw new Error("ungültiges Shamir-Secret");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Rebuilds the escrow key from one share per line. The caller wipes the result. */
function combineEscrowShares(text) {
  if (typeof secrets === "undefined" || !secrets.combine) throw new Error("secrets.js fehlt, die Shares können nicht zusammengesetzt werden.");
  const shares = [...new Set(String(text || "").split(/\r?\n/).map((line) => line.replace(/^\s*share_\d+=\s*/i, "").trim()).filter(Boolean))];
  if (shares.length < 2) throw new Error("Bitte die nötige Anzahl Shares eingeben, einen je Zeile.");
  let sk;
  try {
    sk = hexToU8(secrets.combine(shares));
  } catch (_) {
    throw new Error("Die Shares sind ungültig. Bitte auf Tippfehler prüfen.");
  }
  if (sk.length !== 32) throw new Error("Die Shares passen nicht zusammen, oder es sind zu wenige.");
  return sk;
}

/** Shows the shares of a new escrow key once and wipes the key. */
function showEscrowShares(out, kp, k, nn, title) {
  const hex = Array.from(kp.secretKey).map((b) => b.toString(16).padStart(2, "0")).join("");
  let shares = null;
  let sharesHtml = "";
  if (typeof secrets !== "undefined" && secrets.share) {
    shares = secrets.share(hex, nn, k);
    sharesHtml = `<br/><strong>Shamir-Shares (einzeln verwahren, ${k} von ${nn} sind für eine Wiederherstellung nötig):</strong><ol>` +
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
    dl.onclick = () => downloadText("teamvault-escrow-shares.txt", shares.map((s, i) => `share_${i + 1}=${s}`).join("\n") + "\n");
  }
}

/** Creates the first escrow key of the tenant and shows its shares in out. */
async function createEscrowKey(out, k, nn) {
  if (typeof secrets === "undefined" || !secrets.share) throw new Error("secrets.js fehlt, es wurde kein Schlüssel erzeugt.");
  if (!(k >= 2 && nn >= k && nn <= 255)) throw new Error("Ungültige Aufteilung: mindestens 2 Shares nötig, n darf nicht kleiner als k sein.");
  const kp = TVCrypto.generateBoxKeyPair();
  await api("/api/admin/tenant/escrow-pubkey", {
    method: "POST",
    body: JSON.stringify({ public_key_b64: TVCrypto.b64enc(kp.publicKey) }),
  });
  showEscrowShares(out, kp, k, nn, "Escrow Public Key gespeichert.");
}

/** Short code of a recovery request, read out by the user and typed in by the admins (80 bits). */
async function recoveryCheckCode(publicKeyB64) {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", TVCrypto.b64dec(publicKeyB64)));
  const hex = [...hash.slice(0, 10)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  return hex.replace(/(.{4})(?=.)/g, "$1 ");
}

function sameCheckCode(a, b) {
  const norm = (s) => String(s || "").replace(/[^0-9a-f]/gi, "").toUpperCase();
  return norm(a).length === 20 && norm(a) === norm(b);
}

function sameBytes(a, b) {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/** Asks for recovery. The one-time key is sealed with the new master password. */
async function requestAdminRecovery(newMasterPassword) {
  const params = await api("/api/vault/crypto-params");
  const once = await TVCrypto.createIdentity(newMasterPassword, params);
  once.secretKey.fill(0);
  await postConfirmed("/api/vault/recovery", {
    public_key_b64: TVCrypto.b64enc(once.publicKey),
    encrypted_private_key_b64: TVCrypto.b64enc(once.sealedPrivateKey),
    encrypted_private_key_nonce_b64: TVCrypto.b64enc(once.nonce),
    salt_b64: TVCrypto.b64enc(once.salt),
    argon2: params,
  });
}

/** Opens what the admins sealed and stores the private key under the new master password. */
async function finishAdminRecovery(newMasterPassword) {
  const [q, keys, st] = await Promise.all([api("/api/vault/recovery"), api("/api/vault/keys"), api("/api/vault/status")]);
  if (q.status !== "ready") throw new Error("Die Wiederherstellung ist noch nicht freigegeben.");
  if (!st.escrow_public_key_b64) throw new Error("Escrow-Schlüssel nicht verfügbar. Bitte die Administration informieren.");
  let once = null;
  let sk = null;
  try {
    try {
      once = await TVCrypto.unlockPrivateKey(newMasterPassword, TVCrypto.b64dec(q.salt_b64),
        TVCrypto.b64dec(q.encrypted_private_key_nonce_b64), TVCrypto.b64dec(q.encrypted_private_key_b64), q.argon2);
    } catch (_) {
      throw new Error("Falsches Passwort. Gemeint ist das neue Master-Passwort, das Sie beim Antrag gewählt haben.");
    }
    sk = TVCrypto.openEscrowEnvelope(TVCrypto.b64dec(q.transfer_b64), once);
    if (!sameBytes(TVCrypto.publicKeyFromSecret(sk), TVCrypto.b64dec(keys.public_key_b64))) {
      throw new Error("Der wiederhergestellte Schlüssel gehört nicht zu Ihrem Vault. Bitte einen neuen Antrag stellen.");
    }
    const sealed = await TVCrypto.sealPrivateKey(sk, newMasterPassword, q.argon2);
    await postConfirmed("/api/vault/change-master", {
      encrypted_private_key_b64: TVCrypto.b64enc(sealed.sealedPrivateKey),
      encrypted_private_key_nonce_b64: TVCrypto.b64enc(sealed.nonce),
      salt_b64: TVCrypto.b64enc(sealed.salt),
      escrow_envelope_b64: TVCrypto.b64enc(TVCrypto.sealForEscrow(sk, TVCrypto.b64dec(st.escrow_public_key_b64))),
      argon2: q.argon2,
    });
  } finally {
    once?.fill(0);
    sk?.fill(0);
  }
  await unlockVault(newMasterPassword);
}

/** The second admin's part: opens the escrow envelope and seals the key for the user. */
async function completeAdminRecovery(item, sharesText) {
  const base = "/api/admin/recovery/" + encodeURIComponent(item.user_id);
  let escrow = null;
  let sk = null;
  try {
    escrow = combineEscrowShares(sharesText);
    const res = await postConfirmed(base + "/open", { public_key_b64: item.public_key_b64 });
    try {
      sk = TVCrypto.openEscrowEnvelope(TVCrypto.b64dec(res.escrow_envelope_b64), escrow);
    } catch (_) {
      throw new Error("Die Shares öffnen diese Hülle nicht. Sind es genug Shares? Wurde der Escrow-Schlüssel ersetzt, seit die Person ihren Vault eingerichtet hat, sind die alten Shares nötig.");
    }
    if (!sameBytes(TVCrypto.publicKeyFromSecret(sk), TVCrypto.b64dec(res.user_public_key_b64))) {
      throw new Error("Der hinterlegte Schlüssel gehört nicht zum Vault dieser Person. Es wurde nichts übergeben.");
    }
    await api(base + "/complete", {
      method: "POST",
      body: JSON.stringify({
        public_key_b64: item.public_key_b64,
        transfer_b64: TVCrypto.b64enc(TVCrypto.sealForEscrow(sk, TVCrypto.b64dec(item.public_key_b64))),
      }),
    });
  } finally {
    escrow?.fill(0);
    sk?.fill(0);
  }
}

function setupRecovery(ui) {
  const n = ui.n;
  // Used by other parts of the app page.
  Object.assign(ui, {
    refreshOwnRecovery,
    loadRecoveryRequests,
  });

  const box = n.querySelector("#escrowRecovery");

  /** Shows the user's own request in the unlock panel. */
  async function refreshOwnRecovery() {
    const inEscrow = !!vault.me && !vault.offlineMode && vault.me.recovery_mode === "admin_escrow";
    box.hidden = !inEscrow;
    if (!inEscrow) return;
    const q = await api("/api/vault/recovery");
    const show = (id, on) => { n.querySelector(id).hidden = !on; };
    show("#escrowAsk", q.status === "none" && q.available);
    show("#escrowNone", q.status === "none" && !q.available);
    show("#escrowWait", q.status === "requested" || q.status === "approved");
    show("#escrowReady", q.status === "ready");
    show("#escrowCancelRow", q.status !== "none");
    if (q.status !== "none") {
      n.querySelector("#unlockRecoveryDetails").open = true;
      n.querySelector("#escrowCode").textContent = await recoveryCheckCode(q.public_key_b64);
      n.querySelector("#escrowWaitState").textContent = (q.status === "approved"
        ? "Eine Person aus der Administration hat zugestimmt, die zweite fehlt noch."
        : "Ihr Antrag wartet auf die Freigabe.") + ` Er gilt bis ${ui.formatTime(q.expires_at)}.`;
    }
  }

  function action(btn, fn) {
    n.querySelector(btn).onclick = async (ev) => {
      const err = n.querySelector("#uerr"); err.hidden = true;
      ev.currentTarget.disabled = true;
      const target = ev.currentTarget;
      try { await fn(); } catch (e) { err.hidden = false; err.textContent = e.message; } finally { target.disabled = false; }
    };
  }

  action("#escrowAskGo", async () => {
    const pw = n.querySelector("#escrowMpw");
    const pw2 = n.querySelector("#escrowMpw2");
    if (pw.value !== pw2.value) throw new Error("Neues Master-Passwort stimmt nicht überein");
    const pwErr = masterPasswordError(pw.value);
    if (pwErr) throw new Error(pwErr);
    await requestAdminRecovery(pw.value);
    pw.value = pw2.value = "";
    await refreshOwnRecovery();
  });
  action("#escrowReload", refreshOwnRecovery);
  action("#escrowCancel", async () => {
    if (!confirm("Antrag auf Wiederherstellung zurückziehen?")) return;
    await api("/api/vault/recovery", { method: "DELETE" });
    await refreshOwnRecovery();
  });
  action("#escrowFinish", async () => {
    const pw = n.querySelector("#escrowFinishMpw");
    await finishAdminRecovery(pw.value);
    pw.value = "";
    await ui.afterUnlock();
  });

  /** Lists the open requests for admins and announces them. */
  async function loadRecoveryRequests() {
    const list = n.querySelector("#recoveryList");
    const { items } = await api("/api/admin/recovery");
    list.replaceChildren();
    if (!items.length) list.append(el("<p class='hint'>Keine offenen Anträge</p>"));
    for (const it of items) {
      const state = { requested: "wartet auf Freigabe", approved: `freigegeben von ${it.approved_by}, wartet auf einen zweiten Admin`, ready: "bereit, die Person muss abschließen" }[it.status];
      const row = el(`<div class="list-row">
        <div class="list-row-main"><strong>${escapeHtml(it.display_name || it.username)}</strong>
          <div class="hint">${escapeHtml(it.username)} · ${escapeHtml(state)} · beantragt am ${escapeHtml(ui.formatTime(it.requested_at))}</div></div>
        <div class="row row-compact">
          ${it.can_approve ? `<button type="button" class="btn-accent btn-sm" data-approve>Freigeben</button>` : ""}
          ${it.can_open ? `<button type="button" class="btn-accent btn-sm" data-open>Mit Shares wiederherstellen</button>` : ""}
          ${it.user_id !== vault.me?.user_id ? `<button type="button" class="btn-ghost btn-sm" data-reject>Ablehnen</button>` : ""}
        </div></div>`);
      const bind = (sel, fn) => {
        const btn = row.querySelector(sel);
        if (!btn) return;
        btn.onclick = async () => {
          const err = n.querySelector("#aerr"); err.hidden = true;
          const ok = n.querySelector("#recoveryOk"); ok.hidden = true;
          btn.disabled = true;
          try {
            const msg = await fn();
            if (!msg) return;
            await loadRecoveryRequests();
            ok.textContent = msg; ok.hidden = false;
          } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; } finally { btn.disabled = false; }
        };
      };
      bind("[data-approve]", async () => {
        if (!(await askCheckCode(it, false))) return "";
        await postConfirmed(`/api/admin/recovery/${encodeURIComponent(it.user_id)}/approve`, { public_key_b64: it.public_key_b64 });
        return `Antrag von ${it.username} freigegeben. Jetzt muss ein zweiter Admin die Shares eingeben.`;
      });
      bind("[data-open]", async () => {
        const answer = await askCheckCode(it, true);
        if (!answer) return "";
        await completeAdminRecovery(it, answer.shares);
        return `Wiederherstellung übergeben. ${it.username} kann sie jetzt mit dem neuen Master-Passwort abschließen.`;
      });
      bind("[data-reject]", async () => {
        if (!confirm(`Antrag von ${it.username} ablehnen?`)) return "";
        await api(`/api/admin/recovery/${encodeURIComponent(it.user_id)}/reject`, { method: "POST", body: JSON.stringify({ public_key_b64: it.public_key_b64 }) });
        return `Antrag von ${it.username} abgelehnt.`;
      });
      list.append(row);
    }
    const todo = items.filter((it) => it.can_approve || it.can_open).length;
    n.querySelector("#recoveryNotice")?.remove();
    if (todo) {
      ui.addNotice("recoveryNotice", todo === 1 ? "Ein Antrag auf Wiederherstellung wartet auf Sie." : `${todo} Anträge auf Wiederherstellung warten auf Sie.`, {
        action: "Ansehen", onAction: () => {
          ui.navigateTo("admin:recovery");
          n.querySelector('[data-panel-group="recovery"] [data-panel-tab="requests"]').click();
        },
      });
    }
  }

  /** Resolves to null when cancelled. The code is not shown, the admin has to ask for it. */
  function askCheckCode(it, withShares) {
    return new Promise((resolve) => {
      let answer = null;
      const dlg = el(`<dialog class="panel reauth-dialog key-dialog" aria-labelledby="recDlgTitle">
        <form>
          <h2 id="recDlgTitle">${withShares ? "Mit Shares wiederherstellen" : "Wiederherstellung freigeben"}</h2>
          <p id="recDlgMsg"></p>
          <label for="recDlgCode">Prüfcode</label>
          <input id="recDlgCode" type="text" autocomplete="off" spellcheck="false" required aria-describedby="recDlgMsg" autofocus />
          ${withShares ? `<label for="recDlgShares">Escrow-Shares (eine Zeile je Share)</label>
          <textarea id="recDlgShares" rows="5" autocomplete="off" spellcheck="false" required placeholder="share_1=…&#10;share_2=…"></textarea>` : ""}
          <p class="error" role="alert" hidden></p>
          <div class="row">
            <button class="btn-accent" type="submit">${withShares ? "Wiederherstellen" : "Freigeben"}</button>
            <button class="btn-ghost" type="button">Abbrechen</button>
          </div>
        </form></dialog>`);
      dlg.querySelector("#recDlgMsg").textContent =
        `Fragen Sie ${it.display_name || it.username} persönlich oder am Telefon nach dem Prüfcode. Nur so ist sicher, dass der Antrag wirklich von dieser Person kommt. Der Code steht dort im Entsperrbildschirm.`;
      dlg.querySelector("form").onsubmit = async (ev) => {
        ev.preventDefault();
        const err = dlg.querySelector(".error");
        if (!sameCheckCode(dlg.querySelector("#recDlgCode").value, await recoveryCheckCode(it.public_key_b64))) {
          err.hidden = false;
          err.textContent = "Der Prüfcode stimmt nicht. Bitte den Antrag nicht freigeben, solange der Code abweicht.";
          return;
        }
        answer = { shares: dlg.querySelector("#recDlgShares")?.value || "" };
        dlg.close();
      };
      dlg.querySelector('button[type="button"]').onclick = () => dlg.close();
      dlg.onclose = () => { dlg.remove(); resolve(answer); };
      document.body.appendChild(dlg);
      dlg.showModal();
    });
  }
}
