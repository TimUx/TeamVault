// Password-protected Bitwarden JSON, OpenPGP and WinZip AES-256.
// All cryptographic operations and data conversion stay in this browser.
(function (global) {
  const utf8 = new TextEncoder();
  const random = (length) => crypto.getRandomValues(new Uint8Array(length));
  const sha256 = async (text) => new Uint8Array(await crypto.subtle.digest("SHA-256", utf8.encode(text)));

  function requirePassword(password) {
    if (!password || password.length < 12) throw new Error("Exportpasswort mit mindestens 12 Zeichen erforderlich.");
  }

  // Bitwarden PinKey uses the Base64 salt as text, followed by SHA-256 for Argon2id.
  // https://sdk-api-docs.bitwarden.com/src/bitwarden_exporters/encrypted_json.rs.html
  async function bitwarden(rows, password) {
    requirePassword(password);
    const salt = TVCrypto.b64enc(random(16));
    const kdf = { kdfType: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 };
    const secret = await hashwasm.argon2id({
      password, salt: await sha256(salt), parallelism: kdf.kdfParallelism,
      iterations: kdf.kdfIterations, memorySize: kdf.kdfMemory * 1024, hashLength: 32, outputType: "binary",
    });
    const hmac = { name: "HMAC", hash: "SHA-256" };
    // HKDF-Expand only. Each subkey is exactly one SHA-256 block.
    async function subkey(label, algorithm, usage) {
      const prk = await crypto.subtle.importKey("raw", secret, hmac, false, ["sign"]);
      const bytes = new Uint8Array(await crypto.subtle.sign("HMAC", prk, utf8.encode(label + "\x01")));
      try {
        return await crypto.subtle.importKey("raw", bytes, algorithm, false, [usage]);
      } finally { bytes.fill(0); }
    }
    let enc, mac;
    try {
      enc = await subkey("enc", "AES-CBC", "encrypt");
      mac = await subkey("mac", hmac, "sign");
    } finally { secret.fill(0); }

    async function encrypt(text) {
      const iv = random(16);
      const plain = utf8.encode(text);
      try {
        const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, enc, plain));
        const signed = new Uint8Array(iv.length + ciphertext.length);
        signed.set(iv);
        signed.set(ciphertext, iv.length);
        const tag = new Uint8Array(await crypto.subtle.sign("HMAC", mac, signed));
        return "2." + [iv, ciphertext, tag].map(TVCrypto.b64enc).join("|");
      } finally { plain.fill(0); }
    }
    return {
      encrypted: true, passwordProtected: true, salt, ...kdf,
      encKeyValidation_DO_NOT_EDIT: await encrypt(crypto.randomUUID()),
      data: await encrypt(JSON.stringify(TVVaultIO.toBitwardenJSON(rows))),
    };
  }

  async function recipient(armoredKey) {
    try {
      if (!armoredKey.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----") ||
          armoredKey.length > 65536 || armoredKey.split("-----BEGIN").length !== 2) throw new Error();
      const keys = await openpgp.readKeys({ armoredKeys: armoredKey });
      if (keys.length !== 1 || keys[0].isPrivate()) throw new Error();
      await keys[0].getEncryptionKey();
      return keys[0];
    } catch {
      throw new Error("Bitte genau einen gültigen öffentlichen OpenPGP-Schlüssel zum Verschlüsseln angeben.");
    }
  }

  async function pgp(rows, password, key) {
    if (!key) requirePassword(password);
    const message = await openpgp.createMessage({
      binary: utf8.encode(JSON.stringify(TVVaultIO.toTeamVaultJSON(rows))), filename: "teamvault.json",
    });
    const protection = key ? { encryptionKeys: key } : { passwords: [password] };
    return openpgp.encrypt({ message, ...protection, format: "binary" });
  }

  async function archive(rows, password, csv) {
    requirePassword(password);
    const writer = new zip.ZipWriter(new zip.Uint8ArrayWriter(), { useWebWorkers: false });
    const content = csv ? TVVaultIO.toCSV(rows) : JSON.stringify(TVVaultIO.toTeamVaultJSON(rows));
    await writer.add(csv ? "teamvault.csv" : "teamvault.json", new zip.TextReader(content), {
      password, encryptionStrength: 3, zipCrypto: false, level: 0,
    });
    return writer.close();
  }

  const keyHash = async (armor) => Array.from(await sha256(armor), b => b.toString(16).padStart(2, "0")).join("");
  global.TVEncryptedExport = { bitwarden, recipient, pgp, archive, keyHash };
})(window);
