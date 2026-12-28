// Admin recovery (escrow): escrow key and its custodians, the user's request, the admins' part.
// Classic script: all files in js/ and app.js share one global scope.

function hexToU8(hex) {
  const h = String(hex || "").replace(/^0x/i, "").trim();
  if (!h || h.length % 2) throw new Error("ungültiges Shamir-Secret");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Rebuilds the escrow key from one share per line (typed in or released). The caller wipes the result. */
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

/**
 * Creates an escrow key and seals one share for each person. Neither the key
 * nor a share is shown or stored in the clear.
 */
function createEscrowKey(k, people) {
  if (typeof secrets === "undefined" || !secrets.share) throw new Error("secrets.js fehlt, es wurde kein Schlüssel erzeugt.");
  const nn = people.length;
  if (nn < 2) throw new Error("Bitte mindestens zwei Verwahrer auswählen.");
  if (!(k >= 2 && k <= nn && nn <= 255)) throw new Error(`Nötig sind mindestens 2 und höchstens ${nn} Shares.`);
  const kp = TVCrypto.generateBoxKeyPair();
  const pub = TVCrypto.b64enc(kp.publicKey);
  const hex = Array.from(kp.secretKey).map((b) => b.toString(16).padStart(2, "0")).join("");
  const shares = secrets.share(hex, nn, k);
  const check = combineEscrowShares(shares.slice(nn - k).join("\n"));
  const ok = sameBytes(check, kp.secretKey);
  check.fill(0);
  kp.secretKey.fill(0);
  if (!ok) throw new Error("Die Shares ließen sich nicht prüfen, es wurde nichts gespeichert.");
  return {
    public_key_b64: pub,
    k,
    shares: people.map((p, i) => ({ user_id: p.id, public_key_b64: p.public_key_b64, sealed_b64: sealShare(shares[i], pub, p.public_key_b64) })),
  };
}

/** The share is sealed together with the escrow key it belongs to. */
function sealShare(share, escrowPubB64, recipientB64) {
  const plain = new TextEncoder().encode(JSON.stringify({ key: escrowPubB64, share }));
  return TVCrypto.b64enc(TVCrypto.sealForEscrow(plain, TVCrypto.b64dec(recipientB64)));
}

function openShare(sealedB64, escrowPubB64, sk) {
  let d;
  try {
    d = JSON.parse(new TextDecoder().decode(TVCrypto.openEscrowEnvelope(TVCrypto.b64dec(sealedB64), sk)));
  } catch (_) {
    throw new Error("Ein Share ließ sich nicht öffnen.");
  }
  if (d.key !== escrowPubB64) throw new Error("Ein Share gehört zu einem anderen Escrow-Schlüssel.");
  return d.share;
}

/** Opens the caller's own share, null if there is none. */
async function ownShare(escrowPubB64) {
  const { shares } = await api("/api/vault/escrow-shares");
  const own = shares.find((s) => s.escrow_public_key_b64 === escrowPubB64);
  return own ? openShare(own.sealed_b64, escrowPubB64, vault.sk) : null;
}

/** Joins released shares with the caller's own. The caller wipes the result. */
async function joinReleasedShares(releases, escrowPubB64) {
  const shares = releases.map((r) => openShare(r, escrowPubB64, vault.sk));
  const own = await ownShare(escrowPubB64);
  if (own) shares.push(own);
  const sk = combineEscrowShares(shares.join("\n"));
  if (!sameBytes(TVCrypto.publicKeyFromSecret(sk), TVCrypto.b64dec(escrowPubB64))) {
    sk.fill(0);
    throw new Error("Die freigegebenen Shares ergeben nicht den Escrow-Schlüssel.");
  }
  return sk;
}

/** Passes the caller's share on to the admin in charge. */
async function releaseEscrowShare(c) {
  const share = await ownShare(c.escrow_public_key_b64);
  if (!share) throw new Error("Für diese Anfrage verwahren Sie keinen Share.");
  await postConfirmed("/api/vault/escrow-shares/release", {
    kind: c.kind, id: c.id, check_key_b64: c.check_key_b64, recipient_key_b64: c.recipient_key_b64,
    sealed_b64: sealShare(share, c.escrow_public_key_b64, c.recipient_key_b64),
  });
}

/** Who can use the escrow key together. Empty for keys from before the custodians. */
function custodianNote(st) {
  if (!st.escrow_k) return "";
  return `Den Escrow-Schlüssel verwahren: ${st.escrow_custodians.join(", ")}. Je ${st.escrow_k} davon können ihn gemeinsam verwenden. Kennen Sie eine dieser Personen nicht, fragen Sie nach, bevor Sie zustimmen.`;
}

/** The custodian's answer. Accepting requires that the share can really be opened. */
async function answerShare(s, accept) {
  if (accept) openShare(s.sealed_b64, s.escrow_public_key_b64, vault.sk);
  await postConfirmed("/api/vault/escrow-shares/accept", { escrow_public_key_b64: s.escrow_public_key_b64, accept });
}

/** Moves the caller's shares to a new vault key. An unreadable one is dropped. */
async function resealOwnShares(oldSk, newPub) {
  const { shares } = await api("/api/vault/escrow-shares");
  return shares.map(({ escrow_public_key_b64: key, sealed_b64: sealed }) => {
    let next = "";
    try { next = sealShare(openShare(sealed, key, oldSk), key, TVCrypto.b64enc(newPub)); } catch (e) { console.warn("Escrow-Share unlesbar", e); }
    return { escrow_public_key_b64: key, sealed_b64: next };
  });
}

/** The private key sealed for the tenant's escrow key. Empty while there is none, see depositEscrowCopy. */
function escrowCopy(sk, escrowPubB64) {
  if (!escrowPubB64) return {};
  return { escrow_public_key_b64: escrowPubB64, escrow_envelope_b64: TVCrypto.b64enc(TVCrypto.sealForEscrow(sk, TVCrypto.b64dec(escrowPubB64))) };
}

/**
 * After unlocking: provides the copy if it is missing or belongs to a former
 * escrow key. The server names that key and could name its own, so trusted(key)
 * has to accept it first. Returns "stored", "unconfirmed" or "" if nothing is due.
 */
async function depositEscrowCopy(trusted, migrate = false) {
  const sk = vault.sk;
  const st = await api("/api/vault/status");
  if (!sk || sk !== vault.sk) return "";
  if (!st.escrow_deposit_needed) return st.kit_pending ? "waiting" : "";
  if (st.kit_pending && !migrate) return "kit";
  if (!(await trusted(st.escrow_public_key_b64))) return st.kit_pending ? "kit" : "unconfirmed";
  if (sk !== vault.sk) return ""; // locked while the question was open
  const body = escrowCopy(sk, st.escrow_public_key_b64);
  if (st.kit_pending) {
    body.user_public_key_b64 = TVCrypto.b64enc(TVCrypto.publicKeyFromSecret(sk));
    await withReauth((proof) => {
      if (sk !== vault.sk) throw new Error("Bitte den Vault erneut entsperren.");
      return api("/api/vault/escrow-envelope", { method: "POST", body: JSON.stringify({ ...body, ...proof }) });
    });
    vault.me.kit_pending = false;
  } else {
    await api("/api/vault/escrow-envelope", { method: "POST", body: JSON.stringify(body) });
  }
  return "stored";
}

/** Replaces the escrow key: proves that enough shares were joined and stores the new one. */
async function replaceEscrowKey(oldSk, challenge, k, people) {
  let opened;
  try {
    opened = TVCrypto.openDataKeyEnvelope(TVCrypto.b64dec(challenge.ephemeral_pub_b64), TVCrypto.b64dec(challenge.nonce_b64), TVCrypto.b64dec(challenge.wrapped_dk_b64), oldSk);
  } catch (_) {
    throw new Error("Die Shares gehören nicht zum aktuellen Escrow-Schlüssel.");
  }
  const made = createEscrowKey(k, people);
  await api("/api/admin/tenant/escrow/replace/finish", {
    method: "POST",
    body: JSON.stringify({ challenge_b64: TVCrypto.b64enc(opened), ...made }),
  });
  return made.public_key_b64;
}

/** Short code of a key, read out by its owner and typed in by the others (80 bits). */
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
  const [q, keys] = await Promise.all([api("/api/vault/recovery"), api("/api/vault/keys")]);
  if (q.status !== "ready") throw new Error("Die Wiederherstellung ist noch nicht freigegeben.");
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
    const params = await api("/api/vault/crypto-params");
    const sealed = await TVCrypto.sealPrivateKey(sk, newMasterPassword, params);
    await postConfirmed("/api/vault/change-master", {
      encrypted_private_key_b64: TVCrypto.b64enc(sealed.sealedPrivateKey),
      encrypted_private_key_nonce_b64: TVCrypto.b64enc(sealed.nonce),
      salt_b64: TVCrypto.b64enc(sealed.salt),
      argon2: params, // without a new escrow copy the present one stays
    });
  } finally {
    once?.fill(0);
    sk?.fill(0);
  }
  await unlockVault(newMasterPassword);
}

/** Opens the escrow envelope and seals the key for the user. sharesText only for keys from before the custodians. */
async function completeAdminRecovery(item, sharesText) {
  const base = "/api/admin/recovery/" + encodeURIComponent(item.user_id);
  let escrow = null;
  let sk = null;
  try {
    if (item.legacy) escrow = combineEscrowShares(sharesText);
    const res = await postConfirmed(base + "/open", { public_key_b64: item.public_key_b64 });
    if (!item.legacy) escrow = await joinReleasedShares(res.releases, res.escrow_public_key_b64);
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
    loadEscrow,
    loadShareCases,
    offerEscrowCopy,
  });

  const box = n.querySelector("#escrowRecovery");

  /** Shows the user's own request in the unlock panel. */
  async function refreshOwnRecovery() {
    const inEscrow = !!vault.me && !vault.offlineMode && vault.me.recovery_mode === "admin_escrow" && !vault.me.kit_pending;
    box.hidden = !inEscrow;
    if (!inEscrow) return;
    const q = await api("/api/vault/recovery");
    const show = (id, on) => { n.querySelector(id).hidden = !on; };
    const wait = q.status === "none" && q.available && q.not_before;
    show("#escrowBlocked", !!wait);
    if (wait) n.querySelector("#escrowBlockedText").textContent = `Ihre Anmeldung wurde vor Kurzem durch die Administration zurückgesetzt. Zum Schutz Ihres Vaults ist ein Antrag erst ab ${ui.formatTime(q.not_before)} möglich. Haben Sie das Zurücksetzen nicht veranlasst, informieren Sie bitte sofort eine andere Person aus der Administration.`;
    show("#escrowAsk", q.status === "none" && q.available && !wait);
    show("#escrowNone", q.status === "none" && !q.available);
    show("#escrowWait", q.status === "requested" || q.status === "approved");
    show("#escrowReady", q.status === "ready");
    show("#escrowCancelRow", q.status !== "none");
    if (q.status !== "none") {
      n.querySelector("#unlockRecoveryDetails").open = true;
      n.querySelector("#escrowCode").textContent = await recoveryCheckCode(q.public_key_b64);
      n.querySelector("#escrowWaitState").textContent = (q.status === "approved"
        ? (q.k ? "Die Administration hat zugestimmt. Es fehlen noch Freigaben der Verwahrer." : "Eine Person aus der Administration hat zugestimmt, die zweite fehlt noch.")
        : "Ihr Antrag wartet auf die Freigabe.") + ` Er gilt bis ${ui.formatTime(q.expires_at)}.`;
      n.querySelector("#escrowCodeHint").textContent = q.k
        ? `Nennen Sie diesen Prüfcode persönlich oder am Telefon, nicht per E-Mail: einer Person aus der Administration und ${q.k} dieser Verwahrer: ${q.custodians.join(", ")}. Wer beides ist, zählt für beides.`
        : "Nennen Sie der Administration diesen Prüfcode persönlich oder am Telefon, nicht per E-Mail:";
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

  /** Tells an admin who reset the person's sign-in whom to ask instead. */
  function involvedHint(it) {
    if (!it.involved_until) return "";
    const others = it.independent_admins.length
      ? `Bitten Sie eine dieser Personen: ${it.independent_admins.join(", ")}.`
      : `Zurzeit gibt es niemanden, der das darf. Sie selbst können ab ${ui.formatTime(it.involved_until)} freigeben.`;
    return `Die Anmeldung dieser Person wurde vor Kurzem von Ihnen oder einem mit Ihnen verbundenen Konto zurückgesetzt oder auf einen anderen LDAP-Server umgestellt. Freigeben muss jemand Unbeteiligtes. ${others}`;
  }

  /** Lists the open requests for admins and announces them. */
  async function loadRecoveryRequests() {
    const list = n.querySelector("#recoveryList");
    const { items } = await api("/api/admin/recovery");
    list.replaceChildren();
    if (!items.length) list.append(el("<p class='hint'>Keine offenen Anträge</p>"));
    for (const it of items) {
      const waiting = it.legacy ? "wartet auf einen zweiten Admin" : `${it.have} von ${it.need} Shares freigegeben (Verwahrer: ${it.custodians.join(", ")})`;
      const state = { requested: "wartet auf Freigabe", approved: `freigegeben von ${it.approved_by}, ${waiting}`, ready: "bereit, die Person muss abschließen" }[it.status];
      const row = el(`<div class="list-row">
        <div class="list-row-main"><strong>${escapeHtml(it.display_name || it.username)}</strong>
          <div class="hint">${escapeHtml(it.username)} · ${escapeHtml(state)} · beantragt am ${escapeHtml(ui.formatTime(it.requested_at))}</div>
          ${it.involved_until ? `<div class="hint" data-involved>${escapeHtml(involvedHint(it))}</div>` : ""}</div>
        <div class="row row-compact">
          ${it.can_approve ? `<button type="button" class="btn-accent btn-sm" data-approve>Freigeben</button>` : ""}
          ${it.can_open ? `<button type="button" class="btn-accent btn-sm" data-open>${it.legacy ? "Mit Shares wiederherstellen" : "Wiederherstellen"}</button>` : ""}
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
        if (!(await askRequestCode(it, "Wiederherstellung freigeben", "Freigeben"))) return "";
        await postConfirmed(`/api/admin/recovery/${encodeURIComponent(it.user_id)}/approve`, { public_key_b64: it.public_key_b64 });
        return it.legacy
          ? `Antrag von ${it.username} freigegeben. Jetzt muss ein zweiter Admin die Shares eingeben.`
          : `Antrag von ${it.username} freigegeben. Jetzt müssen die Verwahrer ihre Shares für Sie freigeben, danach schließen Sie hier ab.`;
      });
      bind("[data-open]", async () => {
        let shares = "";
        if (it.legacy) {
          const answer = await askRequestCode(it, "Mit Shares wiederherstellen", "Wiederherstellen", true);
          if (!answer) return "";
          shares = answer.shares;
        }
        if (!confirm(`Bei der Übergabe verarbeitet dieser Browser vorübergehend den privaten Vault-Schlüssel von ${it.username}. Ist die Identität geprüft und dieser Arbeitsplatz für die Wiederherstellung freigegeben?`)) return "";
        await completeAdminRecovery(it, shares);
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
          openTab("requests");
        },
      });
    }
  }

  /** For admins and custodians alike: the code comes from the person who has forgotten the password. */
  function askRequestCode(it, title, action, withShares) {
    return askCheckCode({
      title, action, withShares, key: it.public_key_b64,
      text: `Fragen Sie ${it.display_name || it.username} persönlich oder am Telefon nach dem Prüfcode. Nur so ist sicher, dass der Antrag wirklich von dieser Person kommt. Der Code steht dort im Entsperrbildschirm.`,
    });
  }

  /** Resolves to null when cancelled. The code is not shown, it has to be asked for. */
  function askCheckCode({ title, action, text, key, withShares }) {
    return new Promise((resolve) => {
      let answer = null;
      const dlg = el(`<dialog class="panel reauth-dialog key-dialog" aria-labelledby="recDlgTitle">
        <form>
          <h2 id="recDlgTitle">${escapeHtml(title)}</h2>
          <p id="recDlgMsg"></p>
          <label for="recDlgCode">Prüfcode</label>
          <input id="recDlgCode" type="text" autocomplete="off" spellcheck="false" required aria-describedby="recDlgMsg" autofocus />
          ${withShares ? `<label for="recDlgShares">Escrow-Shares (eine Zeile je Share)</label>
          <textarea id="recDlgShares" rows="5" autocomplete="off" spellcheck="false" required placeholder="share_1=…&#10;share_2=…"></textarea>` : ""}
          <p class="error" role="alert" hidden></p>
          <div class="row">
            <button class="btn-accent" type="submit">${escapeHtml(action)}</button>
            <button class="btn-ghost" type="button">Abbrechen</button>
          </div>
        </form></dialog>`);
      dlg.querySelector("#recDlgMsg").textContent = text;
      dlg.querySelector("form").onsubmit = async (ev) => {
        ev.preventDefault();
        const err = dlg.querySelector(".error");
        if (!sameCheckCode(dlg.querySelector("#recDlgCode").value, await recoveryCheckCode(key))) {
          err.hidden = false;
          err.textContent = "Der Prüfcode stimmt nicht. Bitte nichts freigeben, solange der Code abweicht.";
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

  /** Tells custodians that their share is needed. */
  async function loadShareCases() {
    n.querySelectorAll("[id^=shareNotice]").forEach((x) => x.remove());
    if (!vault.sk || vault.offlineMode || vault.me?.recovery_mode !== "admin_escrow") return;
    const { shares, cases } = await api("/api/vault/escrow-shares");
    const offer = shares.find((s) => s.waiting);
    if (offer) {
      ui.addNotice("shareNoticeOffer", `${offer.by} hat Sie als Verwahrer für den Escrow-Schlüssel ausgewählt. Er gilt erst, wenn alle Verwahrer angenommen haben.`, {
        action: "Ansehen", onAction: () => decideShare(offer).catch((e) => alert(e.message)),
      });
    }
    cases.filter((c) => !c.released).forEach((c, i) => {
      const what = c.kind === "replace"
        ? `${c.name} möchte den Escrow-Schlüssel ersetzen. Dafür wird Ihr Share gebraucht.`
        : `${c.name} hat das Master-Passwort vergessen. Für die Wiederherstellung wird Ihr Share gebraucht.`;
      ui.addNotice("shareNotice" + i, what, { action: "Share freigeben", onAction: () => release(c).catch((e) => alert(e.message)) });
    });
  }

  async function decideShare(s) {
    const accept = await askCustodian(s);
    if (accept === null) return;
    await answerShare(s, accept);
    await loadShareCases();
    await offerEscrowCopy();
    if (!n.querySelector("#adminFull").hidden && !n.querySelector("#adminPane").hidden) await loadEscrow();
  }

  /** Resolves to true, false or null when closed without an answer. */
  function askCustodian(s) {
    return new Promise((resolve) => {
      let answer = null;
      const dlg = el(`<dialog class="panel reauth-dialog key-dialog" aria-labelledby="custDlgTitle">
        <h2 id="custDlgTitle">Escrow-Share verwahren</h2>
        <p data-who></p>
        <p>Vergisst jemand das Master-Passwort, werden Sie um Ihren Share gebeten. Geben Sie ihn nur frei, wenn Sie persönlich oder am Telefon mit der Person gesprochen haben. Genug Shares zusammen öffnen jeden hinterlegten Vault.</p>
        <p>Nehmen Sie nur an, wenn Sie alle genannten Personen kennen und jede davon ein eigenes Konto hat. Lehnen Sie ab, wird dieser Escrow-Schlüssel verworfen.</p>
        <div class="row">
          <button class="btn-accent" type="button" data-yes>Annehmen</button>
          <button class="btn-danger" type="button" data-no>Ablehnen</button>
          <button class="btn-ghost" type="button" data-later autofocus>Später</button>
        </div></dialog>`);
      dlg.querySelector("[data-who]").textContent = `${s.by} hat den Escrow-Schlüssel erzeugt. Verwahrer sind: ${s.custodians.join(", ")}. Nötig sind ${s.k} Shares.`;
      dlg.querySelector("[data-yes]").onclick = () => { answer = true; dlg.close(); };
      dlg.querySelector("[data-no]").onclick = () => { answer = false; dlg.close(); };
      dlg.querySelector("[data-later]").onclick = () => dlg.close();
      dlg.onclose = () => { dlg.remove(); resolve(answer); };
      document.body.appendChild(dlg);
      dlg.showModal();
    });
  }

  async function release(c) {
    const ok = await askCheckCode({
      title: "Escrow-Share freigeben", action: "Share freigeben", key: c.check_key_b64,
      text: c.kind === "replace"
        ? `Fragen Sie ${c.name} persönlich oder am Telefon nach dem Prüfcode und dem Grund. Er steht unter „Recovery & Escrow“. Mit genug Shares lassen sich alle hinterlegten Vault-Schlüssel öffnen.`
        : `Fragen Sie ${c.name} persönlich oder am Telefon nach dem Prüfcode. Nur so ist sicher, dass der Antrag wirklich von dieser Person kommt. Ihr Share geht verschlüsselt an ${c.recipient_name}.`,
    });
    if (!ok) return;
    if (!(await ui.confirmRecipientKey(c.recipient_id, c.recipient_name, c.recipient_key_b64, { ask: true }))) return;
    await releaseEscrowShare(c);
    await loadShareCases();
    if (!n.querySelector("#adminFull").hidden && !n.querySelector("#adminPane").hidden) await loadRecoveryRequests();
  }

  let escrowState = null;
  let loading = 0;
  const rec = (id) => n.querySelector("#rec_" + id);
  const mode = rec("mode"), allowed = rec("escrow"), save = rec("save"), phrase = rec("confirm");

  function showRecoveryMode(st) {
    const active = st.recovery_mode === "admin_escrow";
    const waiting = st.waiting.length;
    const steps = !active ? ["Deaktiviert", "Jede Person verwendet ihr eigenes Recovery-Kit."]
      : !st.has_key ? ["Schlüssel fehlt", "Unter „Escrow-Schlüssel“ Verwahrer auswählen und den Schlüssel erzeugen."]
      : waiting ? ["Zustimmungen offen", `Noch nicht zugesagt haben ${st.waiting.join(", ")}.`]
      : st.legacy ? ["Alter Schlüssel", "Bitte den bisherigen Schlüssel durch einen Schlüssel mit Verwahrern ersetzen."]
      : st.available < st.k ? ["Zu wenige Verwahrer", "Für die Wiederherstellung fehlen verfügbare Schlüsselanteile."]
      : st.outdated ? ["Hinterlegung läuft", "Die betroffenen Personen müssen ihren Vault im Browser entsperren und den Escrow-Schlüssel prüfen."]
      : st.limited_vaults ? ["Eingeschränkt", "Für einzelne Konten fehlt eine weitere Person zur Wiederherstellung."]
      : ["Betriebsbereit", "Alle aktiven Vaults sind für den aktuellen Schlüssel hinterlegt."];
    rec("status").textContent = "Admin-Escrow · " + steps[0];
    rec("next").textContent = steps[1];
    rec("counts").hidden = !active;
    rec("coverage").hidden = !active;
    rec("deposited").textContent = `${st.deposited} von ${st.vaults}`;
    rec("missing").textContent = st.outdated;
    rec("available").textContent = st.k ? `${st.available} von ${st.n} · ${st.k} nötig` : "–";
    rec("waiting").textContent = waiting;
    rec("coverage").textContent = [
      "Gezählt werden aktive, eingerichtete Vaults für den aktuellen Schlüssel.",
      st.disabled_vaults && `Deaktivierte Vaults sind ausgenommen (${st.disabled_vaults}).`,
      st.pending_kits && `Noch gültige persönliche Recovery-Kits: ${st.pending_kits}.`,
      st.limited_vaults && `Für ${st.limited_vaults} Vaults fehlt ein weiterer Admin oder es fehlen genügend andere Verwahrer. Das eigene Konto kann bei der Wiederherstellung nicht mitwirken.`,
      st.blocked_kits && `Daher bleiben ${st.blocked_kits} Kits vorerst gültig.`,
    ].filter(Boolean).join(" ");
    rec("inventory").textContent = `Secrets in dieser Organisation: ${st.active_secrets} aktiv, ${st.trashed_secrets} im Papierkorb.`;
    mode.disabled = false;
    mode.value = st.recovery_mode;
    resetChoice();
  }

  function resetChoice() {
    phrase.value = "";
    const targetEscrow = mode.value === "admin_escrow";
    allowed.checked = mode.value === escrowState.recovery_mode ? escrowState.escrow_allowed : targetEscrow;
    allowed.disabled = targetEscrow || mode.value !== escrowState.recovery_mode;
    rec("permission").textContent = targetEscrow
      ? "Admin-Escrow setzt die Erlaubnis voraus. Die Hinterlegung erfolgt für jeden Vault einzeln."
      : "Die Erlaubnis allein aktiviert keine Hinterlegung. Persönliche Recovery-Kits bleiben das gewählte Verfahren.";
    updateChoice();
  }

  function updateChoice() {
    const changed = mode.value !== escrowState.recovery_mode;
    const migrate = changed && mode.value === "admin_escrow";
    const blocked = changed && !migrate && escrowState.active_secrets + escrowState.trashed_secrets > 0;
    const warning = rec("warning");
    warning.hidden = !changed;
    warning.className = migrate ? "hint" : "error";
    warning.textContent = !changed ? "" : migrate
      ? "Vaults, Zugriffsrechte, Secrets und Papierkorb bleiben erhalten. Richten Sie danach unter „Escrow-Schlüssel“ die Verwahrer ein. Persönliche Kits bleiben bis zur jeweiligen bestätigten Hinterlegung gültig. Genügend Schlüsselanteile können alle hinterlegten Vaults öffnen."
      : blocked ? "Der Rückwechsel ist gesperrt, solange Secrets oder Einträge im Papierkorb vorhanden sind. Er würde alle Vault-Schlüssel zurücksetzen."
        : "Dieser Rückwechsel verwirft alle Vault-Schlüssel, Escrow-Anteile und das Schlüsselverzeichnis. Alle Benutzer müssen ihren Vault neu einrichten.";
    const expected = migrate ? "MIGRATE" : "REONBOARD";
    rec("confirmation").hidden = !changed || blocked;
    rec("phrase").textContent = `Zur Bestätigung ${expected} eingeben`;
    save.textContent = migrate ? "Admin-Escrow einrichten" : changed ? "Vaults zurücksetzen" : "Erlaubnis speichern";
    save.className = changed && !migrate ? "btn-danger" : "btn-accent";
    save.disabled = changed ? blocked || phrase.value.trim() !== expected : allowed.checked === escrowState.escrow_allowed;
  }

  mode.onchange = () => { rec("result").hidden = true; resetChoice(); };
  allowed.onchange = phrase.oninput = updateChoice;
  save.onclick = async () => {
    if (save.disabled || !vault.sk || !escrowState) return;
    const changed = mode.value !== escrowState.recovery_mode;
    const reset = changed && mode.value === "user_kit";
    const result = rec("result");
    const body = { recovery_mode: mode.value, escrow_allowed: allowed.checked, confirm: changed ? phrase.value.trim() : "SETTINGS" };
    save.disabled = mode.disabled = allowed.disabled = phrase.disabled = true;
    result.hidden = true;
    try {
      await apiConfirmed("/api/admin/tenant/recovery", { method: "POST", body: JSON.stringify(body) });
      if (reset) { tvGo("/onboard"); return; }
      vault.me = await api("/api/me");
      await loadEscrow();
      result.className = "hint";
      result.textContent = changed ? "Admin-Escrow eingerichtet. Erzeugen Sie jetzt unter „Escrow-Schlüssel“ den Schlüssel. Die Vaults bleiben erhalten." : "Erlaubnis gespeichert.";
    } catch (e) {
      result.className = "error";
      result.textContent = e.message;
      if (escrowState) { mode.disabled = false; resetChoice(); }
    } finally {
      result.hidden = false;
      phrase.disabled = false;
    }
  };

  /** Shows the escrow key, its custodians and a running replacement to admins. */
  async function loadEscrow() {
    const version = ++loading;
    let st;
    try {
      st = await api("/api/admin/tenant/escrow");
      if (version !== loading) return;
      if (!Number.isInteger(st.active_secrets) || !Number.isInteger(st.trashed_secrets)) {
        throw new Error("Bitte den Server aktualisieren.");
      }
    } catch (e) {
      if (version !== loading) return;
      escrowState = null;
      mode.disabled = allowed.disabled = save.disabled = true;
      rec("confirmation").hidden = rec("warning").hidden = rec("counts").hidden = rec("coverage").hidden = true;
      rec("status").textContent = "Escrow-Status nicht verfügbar";
      rec("next").textContent = e.message;
      rec("inventory").textContent = "";
      throw e;
    }
    escrowState = st;
    showRecoveryMode(st);
    const show = (id, on) => { n.querySelector(id).hidden = !on; };
    const inMode = st.recovery_mode === "admin_escrow";
    const rep = st.replace;
    const ready = !!rep?.mine && rep.have >= rep.need;
    const waiting = inMode && st.waiting.length > 0;
    const lines = [];
    if (!inMode) lines.push("Diese Organisation verwendet Recovery-Kits. Ein Escrow-Schlüssel wird erst im Modus Admin-Escrow gebraucht.");
    else if (!st.has_key) lines.push("Es gibt noch keinen Escrow-Schlüssel. Bestehende persönliche Kits bleiben gültig. Ohne Kit ist noch keine Wiederherstellung möglich.");
    else if (waiting) lines.push(`Der neue Escrow-Schlüssel von ${st.by} gilt erst, wenn alle Verwahrer angenommen haben. Es fehlen: ${st.waiting.join(", ")}.` + (st.has_former_key ? " Bis dahin gilt der bisherige Schlüssel weiter, neue Vaults werden aber noch nicht hinterlegt." : " Bis dahin ist nur die Wiederherstellung mit vorhandenen persönlichen Kits möglich."));
    else if (st.legacy) lines.push("Der Escrow-Schlüssel stammt aus einer früheren Version. Seine Shares lagen in einer Datei. Bitte ersetzen Sie ihn und bewahren Sie die alten Shares auf, bis alle Vaults umgestellt sind.");
    else {
      lines.push(`Für eine Wiederherstellung sind ${st.k} Shares nötig. Verwahrer: ${st.custodians.join(", ") || "keine"}.`);
      if (st.lost.length) lines.push(`Nicht verfügbar: ${st.lost.join(", ")}.`);
      if (st.custodians.length < st.k) lines.push("Das reicht nicht mehr für eine Wiederherstellung. Aktivieren Sie gesperrte Verwahrer wieder.");
      else if (tooFew(st)) lines.push("Fällt noch jemand aus, ist keine Wiederherstellung mehr möglich. Bitte den Schlüssel jetzt ersetzen.");
    }
    if (inMode && st.has_key && !waiting && st.outdated) lines.push(`${st.outdated === 1 ? "Ein Vault ist" : `${st.outdated} Vaults sind`} noch nicht für diesen Schlüssel hinterlegt. Das geschieht beim nächsten Entsperren im Browser, sobald die Person dem Schlüssel vertraut.`);
    n.querySelector("#escrowState").textContent = lines.join(" ");
    await paintEscrowKey(inMode && st.has_key && !waiting && st.public_key_b64);
    show("#escrowWaiting", waiting);
    show("#escrowForm", inMode && (!st.has_key || st.legacy || ready));
    show("#escrowLegacy", inMode && st.legacy);
    show("#escrow_gen", !st.has_key);
    show("#escrow_replace", st.has_key);
    show("#escrowBeginRow", inMode && st.has_key && !st.legacy && !rep && !waiting);
    show("#escrowPending", !!rep && !st.legacy);
    if (rep && !st.legacy) {
      n.querySelector("#escrowPendingText").textContent = `${rep.mine ? "Sie ersetzen" : `${rep.by} ersetzt`} gerade den Schlüssel: ${rep.have} von ${rep.need} Shares freigegeben, gültig bis ${ui.formatTime(rep.expires_at)}.` +
        (rep.mine && !ready ? " Nennen Sie den Verwahrern diesen Prüfcode persönlich oder am Telefon:" : "");
      n.querySelector("#escrowPendingCode").textContent = rep.mine && !ready ? await recoveryCheckCode(rep.recipient_key_b64) : "";
    }
    if (!n.querySelector("#escrowForm").hidden) await paintCustodians();
    n.querySelector("#escrowNotice")?.remove();
    const warn = !inMode ? "" : !st.has_key ? "Der Escrow-Schlüssel fehlt noch. Bestehende persönliche Recovery-Kits bleiben gültig."
      : st.legacy ? "Die Shares des Escrow-Schlüssels lagen in einer Datei. Bitte den Schlüssel ersetzen."
        : tooFew(st) ? "Es gibt zu wenige Verwahrer für den Escrow-Schlüssel." : "";
    if (warn) ui.addNotice("escrowNotice", warn, { action: "Ansehen", onAction: () => openTab("escrow") });
  }

  /** Members ask the admins for this fingerprint, so an exchanged key must stand out here. */
  async function paintEscrowKey(key) {
    n.querySelector("#escrowKey").hidden = !key;
    if (!key) return;
    const { fp, trusted, unsigned } = await ui.escrowKeyState(key);
    n.querySelector("#escrowFingerprint").textContent = fp;
    const warn = n.querySelector("#escrowKeyWarn");
    warn.hidden = trusted;
    warn.textContent = "Sie haben diesen Schlüssel auf diesem Gerät noch nicht bestätigt. Vergleichen Sie den Fingerabdruck erst mit der Person, die ihn erzeugt hat, bevor Sie ihn weitergeben.";
    const btn = n.querySelector("#escrow_confirm");
    btn.hidden = trusted && !unsigned;
    btn.textContent = unsigned ? "Vergleichen und signieren" : "Fingerabdruck vergleichen";
  }

  /** Deposits the escrow copy if the key is trusted, otherwise asks for the comparison. */
  async function offerEscrowCopy(ask = false) {
    if (vault.offlineMode || vault.me?.recovery_mode !== "admin_escrow") return;
    const wasKit = vault.me.kit_pending;
    const state = await depositEscrowCopy((key) => ui.confirmEscrowKey(key, { ask }), ask);
    if (state === "waiting") {
      ui.addNotice("escrowDeposit", "Admin-Escrow wird eingerichtet. Für Ihren Vault ist die Hinterlegung noch nicht möglich. Ihr persönliches Recovery-Kit gilt weiterhin.");
    } else if (state === "kit") {
      ui.addNotice("escrowDeposit", "Ihre Organisation stellt auf Admin-Escrow um. Prüfen Sie den Fingerabdruck mit der Administration. Nach der bestätigten Hinterlegung ersetzt die Wiederherstellung durch Admin und Verwahrer Ihr bisheriges Recovery-Kit.", {
        action: "Prüfen und hinterlegen", onAction: () => offerEscrowCopy(true).catch((e) => alert(e.message)),
      });
    } else if (state === "stored") {
      const st = await api("/api/vault/status");
      ui.addNotice("escrowDeposit", "Ihr Vault-Schlüssel ist jetzt für den aktuellen Escrow-Schlüssel hinterlegt. Vergessen Sie Ihr Master-Passwort, kann die Administration mit den Verwahrern helfen." +
        (wasKit ? " Ihr bisheriges Recovery-Kit ist nicht mehr gültig." : "") +
        (st.escrow_k ? ` Verwahrer sind: ${st.escrow_custodians.join(", ")}. Kennen Sie eine dieser Personen nicht, fragen Sie bitte nach.` : ""));
      if (!n.querySelector("#adminFull").hidden && !n.querySelector("#adminPane").hidden) await loadEscrow();
    } else if (state === "unconfirmed") {
      ui.addNotice("escrowDeposit", "Ihre Organisation möchte Ihren Vault-Schlüssel für den Notfall hinterlegen. Vergleichen Sie dazu einmal den Fingerabdruck des Escrow-Schlüssels. Bis dahin ist ein vergessenes Master-Passwort nicht wiederherstellbar.", {
        action: "Fingerabdruck vergleichen", onAction: () => offerEscrowCopy(true).catch((e) => alert(e.message)),
      });
    } else {
      n.querySelector("#escrowDeposit")?.remove();
    }
  }

  function tooFew(st) {
    return !st.legacy && st.has_key && !st.waiting.length && (st.custodians.length < st.k || (st.lost.length > 0 && st.custodians.length === st.k));
  }

  function openTab(tab) {
    ui.navigateTo("admin:recovery");
    n.querySelector(`[data-panel-group="recovery"] [data-panel-tab="${tab}"]`).click();
  }

  // People may have set up their vault since the admin area was loaded.
  const reloadEscrow = () => { if (vault.sk) loadEscrow().catch((e) => console.warn("escrow", e)); };
  rec("refresh").onclick = reloadEscrow;
  n.querySelector('[data-panel-group="recovery"] [data-panel-tab="escrow"]').addEventListener("click", reloadEscrow);
  n.querySelector('[data-nav="admin:recovery"]').addEventListener("click", reloadEscrow);

  async function paintCustodians() {
    const list = n.querySelector("#escrowCustodians");
    if (!list.children.length) n.querySelector("#shamir_k").value = (await api("/api/policy/client")).escrow_shamir_k || 3;
    const chosen = new Set([...list.querySelectorAll("input:checked")].map((x) => x.value));
    const people = (await api("/api/users/public-keys")).filter((p) => p.onboarded !== false && p.public_key_b64);
    list.replaceChildren(...people.map((p) => {
      const row = el(`<label class="inline"><input type="checkbox" /> <span></span></label>`);
      row.querySelector("input").value = p.user_id;
      row.querySelector("input").checked = chosen.has(p.user_id);
      row.querySelector("span").textContent = p.username || p.user_id;
      return row;
    }));
    n.querySelector("#escrowFewPeople").hidden = people.length >= 2;
  }

  async function chosenCustodians() {
    const ids = [...n.querySelectorAll("#escrowCustodians input:checked")].map((x) => x.value);
    const all = await api("/api/users/public-keys"); // always fresh
    const people = [];
    for (const p of all.filter((x) => ids.includes(x.user_id))) {
      const name = p.username || p.user_id;
      if (!(await ui.confirmRecipientKey(p.user_id, name, p.public_key_b64, { ask: true }))) throw new Error(`Der Schlüssel von ${name} ist nicht bestätigt. Es wurde nichts geändert.`);
      people.push({ id: p.user_id, public_key_b64: p.public_key_b64 });
    }
    if (people.length >= 2 && people.length === neededShares() &&
        !confirm("Alle ausgewählten Verwahrer werden benötigt. Fällt eine Person aus, ist keine Wiederherstellung möglich. Trotzdem ohne Ersatzperson fortfahren?")) {
      throw new Error("Abgebrochen. Wählen Sie zusätzliche Verwahrer aus.");
    }
    return people;
  }

  function escrowAction(btn, done, fn) {
    n.querySelector(btn).onclick = async (ev) => {
      const target = ev.currentTarget;
      const err = n.querySelector("#aerr"); err.hidden = true;
      const ok = n.querySelector("#escrow_out"); ok.hidden = true;
      target.disabled = true;
      try {
        if (!vault.sk) throw new Error("Bitte zuerst den Vault entsperren.");
        await fn();
        await offerEscrowCopy();
        await loadEscrow();
        ok.textContent = done; ok.hidden = !done;
      } catch (e) { err.hidden = false; err.style.color = ""; err.textContent = e.message; } finally { target.disabled = false; }
    };
  }
  const neededShares = () => Number(n.querySelector("#shamir_k").value);

  escrowAction("#escrow_gen", "Escrow-Schlüssel gespeichert. Er gilt, sobald alle Verwahrer ihre Rolle angenommen haben. Sie werden nach dem Entsperren gefragt.", async () => {
    const made = createEscrowKey(neededShares(), await chosenCustodians());
    await postConfirmed("/api/admin/tenant/escrow-pubkey", made);
    await ui.trustNewEscrowKey(made.public_key_b64);
  });
  escrowAction("#escrow_begin", "Die Verwahrer sehen Ihre Anfrage nach dem Entsperren.", () => postConfirmed("/api/admin/tenant/escrow/replace/begin", {}));
  escrowAction("#escrow_cancel", "Ersetzen abgebrochen. Der bisherige Schlüssel gilt weiter.", () => api("/api/admin/tenant/escrow/replace", { method: "DELETE" }));
  escrowAction("#escrow_confirm", "", async () => {
    if (!(await ui.signEscrowKey(escrowState.public_key_b64))) throw new Error("Abgebrochen. Der Escrow-Schlüssel ist nicht bestätigt.");
  });
  escrowAction("#escrow_reload", "Stand aktualisiert.", async () => {});
  escrowAction("#escrow_waiting_reload", "Stand aktualisiert.", async () => {});
  escrowAction("#escrow_discard", "", async () => {
    if (!confirm("Neuen Escrow-Schlüssel zurückziehen? Die Verwahrer müssen danach neu gewählt werden.")) return;
    await api("/api/admin/tenant/escrow/pending", { method: "DELETE" });
  });
  escrowAction("#escrow_replace", "Neuer Escrow-Schlüssel gespeichert. Er gilt, sobald alle Verwahrer ihre Rolle angenommen haben. Danach werden die Vaults beim nächsten Entsperren umgestellt.", async () => {
    let old = null;
    try {
      const people = await chosenCustodians();
      createEscrowKey(neededShares(), people); // reports a wrong choice before the shares are used
      let challenge = escrowState.replace?.challenge;
      if (escrowState.legacy) {
        old = combineEscrowShares(n.querySelector("#escrow_shares").value);
        challenge = (await postConfirmed("/api/admin/tenant/escrow/replace/begin", {})).challenge;
      } else {
        await loadEscrow();
        const rep = escrowState.replace;
        if (!rep?.mine) throw new Error("Die Anfrage ist abgelaufen. Bitte neu beginnen.");
        challenge = rep.challenge;
        old = await joinReleasedShares(rep.releases, rep.escrow_public_key_b64);
      }
      await ui.trustNewEscrowKey(await replaceEscrowKey(old, challenge, neededShares(), people));
      n.querySelector("#escrow_shares").value = "";
    } catch (e) {
      if (escrowState.legacy) await api("/api/admin/tenant/escrow/replace", { method: "DELETE" }).catch(() => {});
      throw e;
    } finally {
      old?.fill(0);
    }
  });
}
