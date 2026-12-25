/* TeamVault browser cryptocore — client-side only (Zero-Knowledge).
 * Uses vendored tweetnacl + hash-wasm argon2 + WebCrypto AES-GCM.
 * Must never send master password to server.
 */
(function (global) {
  function b64enc(u8) {
    let s = "";
    u8.forEach((b) => (s += String.fromCharCode(b)));
    return btoa(s);
  }
  function b64dec(s) {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function concat(a, b) {
    const o = new Uint8Array(a.length + b.length);
    o.set(a, 0);
    o.set(b, a.length);
    return o;
  }
  function u32be(n) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n >>> 0, false);
    return b;
  }

  async function argon2id(password, salt, params) {
    const time = params.Time || params.time || 3;
    const mem = params.Memory || params.memory || 65536;
    const para = params.Threads || params.threads || 1;
    const hashLength = params.KeyLen || params.keyLen || 32;
    const hw = global.hashwasm || global.hashWasm;
    if (!hw || !hw.argon2id) throw new Error("argon2 library missing");
    const hex = await hw.argon2id({
      password,
      salt,
      parallelism: para,
      iterations: time,
      memorySize: mem,
      hashLength,
      outputType: "hex",
    });
    const out = new Uint8Array(hashLength);
    for (let i = 0; i < hashLength; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  /** Floor for newly sealed keys, whatever the server suggests (OWASP minimum). */
  function checkNewParams(params) {
    const time = params?.Time || params?.time || 0;
    const mem = params?.Memory || params?.memory || 0;
    if (time < 2 || mem < 19456) throw new Error("Argon2-Parameter zu schwach. Bitte die IT informieren.");
  }

  async function createIdentity(masterPassword, params) {
    checkNewParams(params);
    const salt = nacl.randomBytes(16);
    const mk = await argon2id(masterPassword, salt, params);
    const kp = nacl.box.keyPair();
    const nonce = nacl.randomBytes(24);
    const sealed = nacl.secretbox(kp.secretKey, nonce, mk);
    mk.fill(0);
    return {
      publicKey: kp.publicKey,
      secretKey: kp.secretKey,
      salt,
      nonce,
      sealedPrivateKey: sealed,
    };
  }

  function publicKeyFromSecret(sk) {
    return nacl.box.keyPair.fromSecretKey(sk).publicKey;
  }

  async function unlockPrivateKey(masterPassword, salt, nonce, sealed, params) {
    const mk = await argon2id(masterPassword, salt, params);
    const sk = nacl.secretbox.open(sealed, nonce, mk);
    mk.fill(0);
    if (!sk) throw new Error("Falsches Master-Passwort.");
    return sk;
  }

  async function sealPrivateKey(secretKey, masterPassword, params) {
    checkNewParams(params);
    const salt = nacl.randomBytes(16);
    const mk = await argon2id(masterPassword, salt, params);
    const nonce = nacl.randomBytes(24);
    const sealed = nacl.secretbox(secretKey, nonce, mk);
    mk.fill(0);
    return { salt, nonce, sealedPrivateKey: sealed };
  }

  async function sealWithRecoveryKit(secretKey, kitSecret, params) {
    checkNewParams(params);
    const salt = nacl.randomBytes(16);
    const rk = await argon2id(kitSecret, salt, params);
    const nonce = nacl.randomBytes(24);
    const sealed = nacl.secretbox(secretKey, nonce, rk);
    rk.fill(0);
    return { salt, nonce, sealed };
  }

  function sealForEscrow(secretKey, escrowPub) {
    const eph = nacl.box.keyPair();
    const nonce = nacl.randomBytes(24);
    const ct = nacl.box(secretKey, nonce, escrowPub, eph.secretKey);
    return concat(eph.publicKey, concat(nonce, ct));
  }

  function openEscrowEnvelope(packed, secretKey) {
    const sk = packed.length > 72 && nacl.box.open(packed.slice(56), packed.slice(32, 56), packed.slice(0, 32), secretKey);
    if (!sk) throw new Error("escrow envelope open failed");
    return sk;
  }

  function randomKitSecret() {
    return nacl.randomBytes(32);
  }

  function generateDataKey() {
    return nacl.randomBytes(32);
  }

  async function importAesKey(dk) {
    return crypto.subtle.importKey("raw", dk, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }

  // Backups, and secrets in format 1.
  async function encryptPayload(plaintextU8, dataKey, keyVersion) {
    const key = await importAesKey(dataKey);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const aad = u32be(keyVersion);
    const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, plaintextU8);
    return { nonce, ciphertext: new Uint8Array(ctBuf), keyVersion };
  }

  async function decryptPayload(ciphertextU8, nonce, dataKey, keyVersion) {
    const key = await importAesKey(dataKey);
    const aad = u32be(keyVersion);
    const ptBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, ciphertextU8);
    return new Uint8Array(ptBuf);
  }

  // --- Format 2 of a stored secret, see internal/cryptocore/entry.go ---
  // "TVENTRY2" | edition (16) | AES-GCM ciphertext. The additional data name
  // tenant, secret, field, key version and edition. Format 1 has no prefix.

  const utf8 = (s) => new TextEncoder().encode(s);
  const ENTRY_MAGIC = utf8("TVENTRY2");
  const EDITION = 16;
  const ENTRY_HEAD = ENTRY_MAGIC.length + EDITION;

  /** Joins fields with their lengths, so that no two lists look the same. */
  function joinFields(...fields) {
    return fields.map((f) => (typeof f === "string" ? utf8(f) : f))
      .reduce((out, f) => concat(out, concat(u32be(f.length), f)), new Uint8Array(0));
  }

  /** ref: { tenantId, secretId, keyVersion } — the place the secret is stored in. */
  function entryAad(ref, field, edition) {
    if (!ref.tenantId || !ref.secretId) throw new Error("tenant and secret required");
    return concat(joinFields("teamvault/entry/v2", ref.tenantId, ref.secretId, field), concat(u32be(ref.keyVersion), edition));
  }

  const isBoundEntry = (ct) => ct.length > ENTRY_HEAD && ENTRY_MAGIC.every((b, i) => ct[i] === b);
  const editionOf = (ct) => ct.slice(ENTRY_MAGIC.length, ENTRY_HEAD);

  /** The client chooses the ID, because the ciphertext is bound to it. */
  function newSecretId() {
    return "sec_" + [...nacl.randomBytes(16)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  /** Encrypts title and body (bytes) of one save. */
  async function sealEntry(title, body, dataKey, ref) {
    const key = await importAesKey(dataKey);
    const edition = nacl.randomBytes(EDITION);
    const seal = async (field, plain) => {
      const nonce = nacl.randomBytes(12);
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: entryAad(ref, field, edition) }, key, plain);
      return { nonce, ciphertext: concat(concat(ENTRY_MAGIC, edition), new Uint8Array(ct)) };
    };
    return { title: await seal("title", title), body: await seal("body", body) };
  }

  async function openField(field, enc, dataKey, ref) {
    if (!isBoundEntry(enc.ciphertext)) return decryptPayload(enc.ciphertext, enc.nonce, dataKey, ref.keyVersion);
    const key = await importAesKey(dataKey);
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: enc.nonce, additionalData: entryAad(ref, field, editionOf(enc.ciphertext)) },
      key, enc.ciphertext.slice(ENTRY_HEAD));
    return new Uint8Array(pt);
  }

  /** Decrypts the title alone, for lists. */
  const openEntryTitle = (title, dataKey, ref) => openField("title", title, dataKey, ref);

  /** Decrypts title and body and checks that they were saved together. */
  async function openEntry(title, body, dataKey, ref) {
    const bound = isBoundEntry(title.ciphertext);
    if (bound !== isBoundEntry(body.ciphertext) || (bound && !editionOf(title.ciphertext).every((b, i) => b === editionOf(body.ciphertext)[i]))) {
      throw new Error("Titel und Inhalt dieses Eintrags gehören nicht zusammen.");
    }
    return { title: await openField("title", title, dataKey, ref), body: await openField("body", body, dataKey, ref) };
  }

  // --- Key directory, see internal/keydir/directory.go ---

  const directoryMessage = (tenantId, userId, publicKey) =>
    joinFields("teamvault/key-directory/v1", tenantId, userId, publicKey);

  function newDirectoryKey() {
    const seed = nacl.randomBytes(32);
    return { seed, publicKey: nacl.sign.keyPair.fromSeed(seed).publicKey };
  }

  const directoryPublicKey = (seed) => nacl.sign.keyPair.fromSeed(seed).publicKey;

  function signDirectoryEntry(seed, tenantId, userId, publicKey) {
    const { secretKey } = nacl.sign.keyPair.fromSeed(seed);
    const sig = nacl.sign.detached(directoryMessage(tenantId, userId, publicKey), secretKey);
    secretKey.fill(0);
    return sig;
  }

  function verifyDirectoryEntry(directoryKey, signature, tenantId, userId, publicKey) {
    return directoryKey.length === 32 && signature.length === 64 && publicKey.length === 32 &&
      nacl.sign.detached.verify(directoryMessage(tenantId, userId, publicKey), signature, directoryKey);
  }

  function sealDataKeyForRecipient(dataKey, recipientPub, keyVersion) {
    const eph = nacl.box.keyPair();
    const nonce = nacl.randomBytes(24);
    const wrapped = nacl.box(dataKey, nonce, recipientPub, eph.secretKey);
    return {
      keyVersion,
      ephemeralPub: eph.publicKey,
      nonce,
      wrappedDK: wrapped,
    };
  }

  function openDataKeyEnvelope(ephemeralPub, nonce, wrappedDK, recipientPriv) {
    const dk = nacl.box.open(wrappedDK, nonce, ephemeralPub, recipientPriv);
    if (!dk) throw new Error("envelope open failed");
    return dk;
  }

  function envelopeToAPI(userId, env) {
    return {
      user_id: userId,
      key_version: env.keyVersion,
      wrapped_dk_b64: b64enc(env.wrappedDK),
      ephemeral_pub_b64: b64enc(env.ephemeralPub),
      nonce_b64: b64enc(env.nonce),
    };
  }

  async function wrapWithPassword(plaintextU8, password, params) {
    const salt = nacl.randomBytes(16);
    const key = await argon2id(password, salt, params || {});
    try {
      const enc = await encryptPayload(plaintextU8, key, 1);
      return { salt, nonce: enc.nonce, ciphertext: enc.ciphertext };
    } finally {
      key.fill(0);
    }
  }

  async function unwrapWithPassword(ciphertextU8, nonce, salt, password, params) {
    const key = await argon2id(password, salt, params || {});
    try {
      return await decryptPayload(ciphertextU8, nonce, key, 1);
    } catch {
      throw new Error("wrong backup password");
    } finally {
      key.fill(0);
    }
  }

  function generateBoxKeyPair() {
    return nacl.box.keyPair();
  }

  global.TVCrypto = {
    b64enc,
    b64dec,
    createIdentity,
    publicKeyFromSecret,
    unlockPrivateKey,
    sealPrivateKey,
    sealWithRecoveryKit,
    sealForEscrow,
    openEscrowEnvelope,
    randomKitSecret,
    generateDataKey,
    generateBoxKeyPair,
    encryptPayload,
    decryptPayload,
    newSecretId,
    isBoundEntry,
    sealEntry,
    openEntry,
    openEntryTitle,
    newDirectoryKey,
    directoryPublicKey,
    signDirectoryEntry,
    verifyDirectoryEntry,
    sealDataKeyForRecipient,
    openDataKeyEnvelope,
    envelopeToAPI,
    wrapWithPassword,
    unwrapWithPassword,
  };
})(window);
