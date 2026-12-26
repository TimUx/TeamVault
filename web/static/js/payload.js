// Content of a secret: fields, tags, additional entries.
// Classic script: all files in js/ and app.js share one global scope.

function openDKFromEnvelope(env) {
  return TVCrypto.openDataKeyEnvelope(
    TVCrypto.b64dec(env.ephemeral_pub_b64),
    TVCrypto.b64dec(env.nonce_b64),
    TVCrypto.b64dec(env.wrapped_dk_b64),
    vault.sk
  );
}

const entryRef = (id, keyVersion) => ({ tenantId: vault.me?.tenant_id, secretId: id, keyVersion: keyVersion || 1 });
const encField = (ct, nonce) => ({ ciphertext: TVCrypto.b64dec(ct), nonce: TVCrypto.b64dec(nonce) });

/** Encrypts title and content for the secret id, as fields of an API request. */
async function encryptSecret(id, title, payload, dk, keyVersion) {
  const utf8 = new TextEncoder();
  return sealSecretBytes(id, utf8.encode(title), utf8.encode(JSON.stringify(payload)), dk, keyVersion);
}

async function sealSecretBytes(id, titleBytes, bodyBytes, dk, keyVersion) {
  const enc = await TVCrypto.sealEntry(titleBytes, bodyBytes, dk, entryRef(id, keyVersion));
  return {
    title_ciphertext_b64: TVCrypto.b64enc(enc.title.ciphertext),
    title_nonce_b64: TVCrypto.b64enc(enc.title.nonce),
    ciphertext_b64: TVCrypto.b64enc(enc.body.ciphertext),
    nonce_b64: TVCrypto.b64enc(enc.body.nonce),
    key_version: keyVersion,
  };
}

/** Title and content as bytes. */
function openSecretBytes(id, det, dk) {
  return TVCrypto.openEntry(
    encField(det.title_ciphertext_b64, det.title_nonce_b64),
    encField(det.ciphertext_b64, det.nonce_b64),
    dk, entryRef(id, det.key_version || det.envelope.key_version));
}

/** The same content and data key in format 2, checked before anybody relies on it. */
async function convertSecret(id, det) {
  const dk = openDKFromEnvelope(det.envelope);
  try {
    const old = await openSecretBytes(id, det, dk);
    const sealed = await sealSecretBytes(id, old.title, old.body, dk, det.key_version);
    const now = await openSecretBytes(id, sealed, dk);
    const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
    if (!same(old.title, now.title) || !same(old.body, now.body)) throw new Error("Prüfung nach dem Umstellen fehlgeschlagen.");
    return sealed;
  } finally {
    dk.fill(0);
  }
}

/** Decrypts the secret that was requested as id. */
async function decryptSecret(id, det) {
  const dk = openDKFromEnvelope(det.envelope);
  try {
    const { title, body } = await openSecretBytes(id, det, dk);
    const text = new TextDecoder();
    return { title: text.decode(title), payload: JSON.parse(text.decode(body)) };
  } finally {
    dk.fill(0);
  }
}

async function decryptSecretTitle(it) {
  const dk = openDKFromEnvelope(it.envelope);
  try {
    const title = await TVCrypto.openEntryTitle(
      encField(it.title_ciphertext_b64, it.title_nonce_b64), dk, entryRef(it.id, it.envelope.key_version || it.key_version));
    return new TextDecoder().decode(title);
  } finally {
    dk.fill(0);
  }
}

function escapeHtml(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function fieldRow(label, value, opts = {}) {
  const { copy = true, mask = false, multiline = false, download = false } = opts;
  const display = value == null || value === "" ? "—" : String(value);
  const safe = escapeHtml(display);
  const copyAttr = copy && display !== "—" ? `data-copy="${encodeURIComponent(String(value))}"` : "";
  const dlAttr = download && display !== "—" ? `data-download="${encodeURIComponent(String(value))}" data-dlname="${encodeURIComponent(opts.filename || label || "download.txt")}"` : "";
  const actions = [];
  if (copy && display !== "—") actions.push(`<button type="button" class="copy-btn" ${copyAttr} aria-label="${escapeHtml(label)} kopieren">${icon("copy")}<span>Kopieren</span></button>`);
  if (download && display !== "—") actions.push(`<button type="button" class="copy-btn copy-btn-icon" ${dlAttr} title="Download" aria-label="Download">${icon("download")}</button>`);
  return `<div class="secret-field${multiline ? " secret-field-block" : ""}">
    <div class="sf-label">${escapeHtml(label)}</div>
    <div class="sf-value${mask ? " masked" : ""}${multiline ? " mono prewrap" : ""}">${mask && display !== "—" ? "••••••••" : safe}</div>
    ${actions.length ? `<div class="sf-actions">${actions.join("")}</div>` : "<span></span>"}
  </div>`;
}

/** Normalize decrypted secret payload (legacy url → urls[], ensure extra[]). */
function normalizeSecretPayload(raw) {
  const p = raw && typeof raw === "object" ? raw : {};
  let urls = Array.isArray(p.urls) ? p.urls.map((u) => String(u || "").trim()).filter(Boolean) : [];
  if (!urls.length && p.url) urls = [String(p.url).trim()].filter(Boolean);
  const tags = Array.isArray(p.tags)
    ? p.tags.map((t) => String(t).trim()).filter(Boolean)
    : String(p.tags || "")
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
  const extra = Array.isArray(p.extra)
    ? p.extra
        .filter((e) => e && typeof e === "object")
        .map((e) => ({
          id: String(e.id || ""),
          type: String(e.type || "text"),
          label: String(e.label || e.type || "Feld"),
          value: String(e.value == null ? "" : e.value),
        }))
    : [];
  return {
    username: String(p.username || ""),
    password: String(p.password || ""),
    urls,
    notes: String(p.notes || ""),
    totp_seed: String(p.totp_seed || "").trim(),
    tags,
    favorite: !!p.favorite,
    extra,
  };
}

function parseTagsInput(raw) {
  return String(raw || "")
    .split(",")
    .map((t) => t.trim())
    .filter(Boolean);
}

const NO_TAGS_FILTER = "__NO_TAGS__";

function mergeTags(...lists) {
  const seen = new Set();
  const out = [];
  for (const list of lists) {
    for (const t of list) {
      if (t && !seen.has(t)) {
        seen.add(t);
        out.push(t);
      }
    }
  }
  return out;
}

function mergeFolderIntoTags(payload, collectionId) {
  const folder = String(collectionId || "").trim();
  if (!folder) return payload;
  return { ...payload, tags: mergeTags(payload.tags || [], [folder]) };
}

function importItemTags(it) {
  return mergeTags(it.tags || [], parseTagsInput(it.collection_id));
}

function newExtraId() {
  return "x_" + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
}

const EXTRA_ADD_OPTIONS = [
  { type: "url", label: "Website (URL)", singleton: false },
  { type: "totp", label: "TOTP-Seed", singleton: true },
  { type: "notes", label: "Notizen", singleton: true },
  { type: "tags", label: "Tags", singleton: true },
  { type: "expiry", label: "Ablaufdatum", singleton: true },
  { type: "favorite", label: "Favorit", singleton: true },
  { type: "ssh_private_key", label: "SSH Private Key", singleton: false, file: true },
  { type: "ssh_public_key", label: "SSH Public Key", singleton: false, file: true },
  { type: "s3_access_key", label: "S3 Access Key", singleton: false },
  { type: "s3_secret_key", label: "S3 Secret Key", singleton: false, secret: true },
  { type: "certificate", label: "Zertifikat (PEM)", singleton: false, file: true },
  { type: "text", label: "Freitext", singleton: false },
  { type: "secret", label: "Geheimnis (Custom)", singleton: false, secret: true },
];

function isMultilineExtraType(type) {
  return type === "ssh_private_key" || type === "ssh_public_key" || type === "certificate" || type === "notes";
}

function isSecretExtraType(type) {
  return type === "s3_secret_key" || type === "secret" || type === "ssh_private_key";
}

function extraSupportsFile(type) {
  return type === "ssh_private_key" || type === "ssh_public_key" || type === "certificate";
}

function extraAddSelectHtml() {
  return EXTRA_ADD_OPTIONS.map((o) => `<option value="${o.type}">${o.label}</option>`).join("");
}

function slotContainerHasType(slotsEl, type) {
  return !!slotsEl?.querySelector(`[data-slot-type="${type}"]`);
}

/** Append an extra field row; optional prefill: { id, value, label, favorite }. */
function addExtraSlot(slotsEl, type, prefill) {
  const def = EXTRA_ADD_OPTIONS.find((o) => o.type === type);
  if (!def || !slotsEl) return null;
  if (def.singleton && slotContainerHasType(slotsEl, type)) {
    throw new Error(def.label + " ist bereits hinzugefügt");
  }
  const pf = prefill && typeof prefill === "object" ? prefill : {};
  const id = String(pf.id || newExtraId());
  const row = document.createElement("div");
  row.className = "extra-slot";
  row.dataset.slotType = type;
  row.dataset.slotId = id;
  const label = def.label;
  // Stored ids may repeat between secrets or hold anything; the label needs a unique one.
  const fieldId = newExtraId();
  let body = "";
  if (type === "url") {
    body = `<label for="${fieldId}">Website (URL)</label><input type="url" id="${fieldId}" class="slot-val" placeholder="https://…" />`;
  } else if (type === "totp") {
    body = `<label for="${fieldId}">TOTP-Seed (base32 oder otpauth://)</label><input id="${fieldId}" class="slot-val" autocomplete="off" />`;
  } else if (type === "notes") {
    body = `<label for="${fieldId}">Notizen</label><textarea id="${fieldId}" class="slot-val" rows="3"></textarea>`;
  } else if (type === "tags") {
    body = `<label for="${fieldId}">Tags (Komma)</label><input id="${fieldId}" class="slot-val" placeholder="vpn, prod" />`;
  } else if (type === "expiry") {
    body = `<label for="${fieldId}">Ablaufdatum (Erinnerung ab ${TVSecretCheck.EXPIRY_NOTICE_DAYS} Tage vorher)</label><input type="date" id="${fieldId}" class="slot-val" />`;
  } else if (type === "favorite") {
    body = `<label class="inline"><input type="checkbox" class="slot-fav" /> Favorit</label>`;
  } else if (type === "text" || type === "secret") {
    const inpType = type === "secret" ? "password" : "text";
    const lab = String(pf.label || label).replace(/"/g, "&quot;");
    body = `<label for="${fieldId}_label">Bezeichnung</label><input id="${fieldId}_label" class="slot-label" value="${lab}" />
      <label for="${fieldId}">Wert</label><input type="${inpType}" id="${fieldId}" class="slot-val" autocomplete="off" />`;
  } else {
    const multiline = isMultilineExtraType(type);
    const secret = isSecretExtraType(type);
    body = `<label for="${fieldId}">${label}</label>`;
    if (multiline) {
      body += `<textarea id="${fieldId}" class="slot-val mono" rows="4" autocomplete="off"></textarea>`;
    } else {
      body += `<input type="${secret ? "password" : "text"}" id="${fieldId}" class="slot-val" autocomplete="off" />`;
    }
    if (extraSupportsFile(type)) {
      body += `<div class="row gen-row"><input type="file" class="slot-file" aria-label="${label} aus Datei laden" accept=".pem,.crt,.cer,.key,.pub,.txt,text/plain" />
        <span class="hint slot-file-hint"></span></div>`;
    }
  }
  row.innerHTML = body + `<div class="row"><button type="button" class="btn-ghost btn-icon btn-icon-sm slot-remove" title="Feld entfernen" aria-label="Feld entfernen">${icon("close")}</button></div>`;
  row.querySelector(".slot-remove").onclick = () => row.remove();
  const fileInp = row.querySelector(".slot-file");
  if (fileInp) {
    fileInp.onchange = async () => {
      const f = fileInp.files && fileInp.files[0];
      if (!f) return;
      const text = await f.text();
      row.querySelector(".slot-val").value = text;
      const hint = row.querySelector(".slot-file-hint");
      if (hint) hint.textContent = f.name + " geladen";
    };
  }
  if (type === "favorite") {
    const cb = row.querySelector(".slot-fav");
    if (cb) cb.checked = !!pf.favorite;
  } else if (pf.value != null && pf.value !== "") {
    const val = row.querySelector(".slot-val");
    if (val) val.value = String(pf.value);
  }
  slotsEl.appendChild(row);
  return row;
}

/** Build payload from core fields + extra slots (same shape as create). */
function collectPayloadFromSlots(slotsEl, core) {
  const payload = {
    username: String(core?.username || ""),
    password: String(core?.password || ""),
    urls: [],
    notes: "",
    totp_seed: "",
    tags: [],
    favorite: false,
    extra: [],
  };
  (slotsEl ? slotsEl.querySelectorAll(".extra-slot") : []).forEach((row) => {
    const type = row.dataset.slotType;
    if (type === "url") {
      const u = (row.querySelector(".slot-val")?.value || "").trim();
      if (u) payload.urls.push(u);
      return;
    }
    if (type === "totp") {
      payload.totp_seed = (row.querySelector(".slot-val")?.value || "").trim();
      return;
    }
    if (type === "notes") {
      payload.notes = row.querySelector(".slot-val")?.value || "";
      return;
    }
    if (type === "tags") {
      payload.tags = mergeTags(payload.tags, parseTagsInput(row.querySelector(".slot-val")?.value));
      return;
    }
    if (type === "favorite") {
      payload.favorite = !!row.querySelector(".slot-fav")?.checked;
      return;
    }
    const def = EXTRA_ADD_OPTIONS.find((o) => o.type === type);
    const labelInp = row.querySelector(".slot-label");
    const label = (labelInp?.value || def?.label || type).trim() || type;
    const value = row.querySelector(".slot-val")?.value || "";
    if (type === "expiry" && !value) return;
    payload.extra.push({ id: row.dataset.slotId || newExtraId(), type, label, value });
  });
  payload.tags = mergeTags(payload.tags, parseTagsInput(core?.tagsInput));
  return payload;
}

/** Fill slot container from an existing normalized payload. */
function hydrateExtraSlots(slotsEl, payload) {
  if (!slotsEl) return;
  slotsEl.innerHTML = "";
  const p = normalizeSecretPayload(payload);
  for (const u of p.urls) addExtraSlot(slotsEl, "url", { value: u });
  if (p.totp_seed) addExtraSlot(slotsEl, "totp", { value: p.totp_seed });
  if (p.notes) addExtraSlot(slotsEl, "notes", { value: p.notes });
  if (p.favorite) addExtraSlot(slotsEl, "favorite", { favorite: true });
  for (const e of p.extra) {
    // A date field cannot show anything but one valid date; keep other values as text.
    const known = EXTRA_ADD_OPTIONS.some((o) => o.type === e.type) && (e.type !== "expiry" ||
      (TVSecretCheck.daysUntil(e.value, Date.now()) !== null && !slotContainerHasType(slotsEl, "expiry")));
    addExtraSlot(slotsEl, known ? e.type : "text", {
      id: e.id,
      label: e.label,
      value: e.value,
    });
  }
}
