// KeePass 2 XML and KDBX 4.1 export. Format and key schedule:
// https://keepass.info/help/kb/kdbx.html
(function (global) {
  const utf8 = new TextEncoder();
  const random = (length) => crypto.getRandomValues(new Uint8Array(length));
  const uuid = () => TVCrypto.b64enc(random(16));

  function xml(value) {
    // Reject invalid XML instead of silently changing a credential.
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ud800-\udfff\ufffe\uffff]/u.test(value)) {
      throw new Error("Ein Feld enthält ungültige XML-Zeichen. Bitte als TeamVault-Datei exportieren.");
    }
    return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\r/g, "&#13;");
  }

  function entryFields(it, protect) {
    const fields = [
      ["Title", it.title], ["UserName", it.username], ["Password", it.password, protect],
      ["URL", it.urls[0] || ""], ["Notes", it.notes],
    ];
    it.urls.slice(1).forEach((url, i) => fields.push(["KP2A_URL_" + (i + 1), url]));
    if (it.totp_seed) {
      const otp = /^otpauth:\/\//i.test(it.totp_seed) ? it.totp_seed
        : "otpauth://totp/" + encodeURIComponent(it.title) + "?secret=" + encodeURIComponent(it.totp_seed);
      fields.push(["otp", otp, protect]);
    }
    if (it.favorite) fields.push(["TeamVault Favorit", "Ja"]);
    const used = new Set(fields.map(([key]) => key.toLowerCase()));
    for (const extra of it.extra) {
      const label = extra.label || extra.type || "Feld";
      let key = label;
      for (let i = 2; used.has(key.toLowerCase()); i++) key = label + " (" + i + ")";
      used.add(key.toLowerCase());
      fields.push([key, extra.value, protect]);
    }
    return fields;
  }

  function databaseXML(entries) {
    const body = entries.map(({ fields, tags }) => {
      const strings = fields.map(([key, value, protect]) => {
        const attr = protect ? ' Protected="True"' : "";
        return `<String><Key>${xml(key)}</Key><Value${attr}>${xml(value)}</Value></String>`;
      }).join("");
      return `<Entry><UUID>${uuid()}</UUID><Tags>${xml(tags.join(";"))}</Tags>${strings}</Entry>`;
    }).join("");
    return '<?xml version="1.0" encoding="utf-8"?>\n<KeePassFile>' +
      '<Meta><Generator>TeamVault</Generator><DatabaseName>TeamVault</DatabaseName></Meta>' +
      `<Root><Group><UUID>${uuid()}</UUID><Name>TeamVault</Name>${body}</Group></Root></KeePassFile>`;
  }

  function entriesFor(rows, protect) {
    return TVVaultIO.toExportItems(rows).map((it) => ({ fields: entryFields(it, protect), tags: it.tags }));
  }

  function toXML(rows) {
    return databaseXML(entriesFor(rows, false));
  }

  function join(...parts) {
    const out = new Uint8Array(parts.reduce((size, p) => size + p.length, 0));
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }

  function u32(number) {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setUint32(0, number, true);
    return bytes;
  }

  const u64 = (number) => join(u32(number), u32(0)); // all sizes and block indices fit in 32 bits
  const sized = (bytes) => join(u32(bytes.length), bytes);
  const field = (id, value) => join([id], sized(value));
  const hex = (s) => Uint8Array.from(s.match(/../g), (pair) => parseInt(pair, 16));
  const argon = { memorySize: 65536, iterations: 3, parallelism: 1 };

  function fileHeader(seed, iv, salt) {
    const param = (type, key, value) => join([type], sized(utf8.encode(key)), sized(value));
    const kdf = join([0, 1],
      param(0x42, "$UUID", hex("9E298B1956DB4773B23DFC3EC6F0A1E6")), // Argon2id
      param(0x04, "V", u32(0x13)), param(0x42, "S", salt),
      param(0x05, "I", u64(argon.iterations)), param(0x05, "M", u64(argon.memorySize * 1024)),
      param(0x04, "P", u32(argon.parallelism)), [0]);
    return join(u32(0x9aa2d903), u32(0xb54bfb67), u32(0x00040001),
      field(2, hex("31C1F2E6BF714350BE5805216AFC5AFF")), // AES-256
      field(3, u32(0)), field(4, seed), field(7, iv), field(11, kdf), field(0, [13, 10, 13, 10]));
  }

  async function digest(algorithm, data) {
    return new Uint8Array(await crypto.subtle.digest(algorithm, data));
  }

  // KeePass uses one continuous stream across all protected values, in XML order.
  async function innerData(rows) {
    const entries = entriesFor(rows, true);
    const protectedFields = entries.flatMap((e) => e.fields.filter((f) => f[2]));
    const values = protectedFields.map((f) => utf8.encode(f[1]));
    const data = new Uint8Array(values.reduce((sum, v) => sum + v.length, 0));
    const innerKey = random(32);
    const key = await digest("SHA-256", innerKey);
    try {
      let offset = 0;
      for (const value of values) {
        data.set(value, offset);
        offset += value.length;
        value.fill(0);
      }
      nacl.lowlevel.crypto_stream_salsa20_xor(data, 0, data, 0, data.length, hex("E830094B97205D2A"), key);
      offset = 0;
      values.forEach((value, i) => {
        protectedFields[i][1] = TVCrypto.b64enc(data.subarray(offset, offset + value.length));
        offset += value.length;
      });
      return join(field(1, u32(2)), field(2, innerKey), field(0, []), utf8.encode(databaseXML(entries)));
    } finally {
      key.fill(0);
      innerKey.fill(0);
      data.fill(0);
    }
  }

  async function authenticatedFile(header, ciphertext, macKey) {
    async function sign(index, data) {
      const raw = await digest("SHA-512", join(index, macKey));
      const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      raw.fill(0);
      return new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
    }
    const parts = [header, await digest("SHA-256", header), await sign(new Uint8Array(8).fill(255), header)];
    const blockSize = 1024 * 1024;
    for (let i = 0; ; i++) {
      const block = ciphertext.subarray(i * blockSize, (i + 1) * blockSize);
      const index = u64(i);
      const size = u32(block.length);
      parts.push(await sign(index, join(index, size, block)), size, block);
      if (!block.length) break; // mandatory authenticated end marker
    }
    return join(...parts);
  }

  async function toKDBX(rows, password) {
    if (!password || password.length < 12) throw new Error("Mindestens 12 Zeichen für das KeePass-Passwort erforderlich.");
    const seed = random(32), iv = random(16), salt = random(32);
    const header = fileHeader(seed, iv, salt);
    const composite = await digest("SHA-256", await digest("SHA-256", utf8.encode(password)));
    let transformed, raw, macKey, plaintext;
    try {
      transformed = await hashwasm.argon2id({ ...argon, password: composite, salt, hashLength: 32, outputType: "binary" });
      raw = await digest("SHA-256", join(seed, transformed));
      macKey = await digest("SHA-512", join(seed, transformed, [1]));
      const key = await crypto.subtle.importKey("raw", raw, "AES-CBC", false, ["encrypt"]);
      plaintext = await innerData(rows);
      const encrypted = await crypto.subtle.encrypt({ name: "AES-CBC", iv }, key, plaintext);
      return await authenticatedFile(header, new Uint8Array(encrypted), macKey);
    } finally {
      for (const bytes of [composite, transformed, raw, macKey, plaintext]) bytes?.fill(0);
    }
  }

  // KDBX 3.1/4.x readers also need AES-KDF or Argon2d for older databases.
  // Limit work requested by an untrusted file before starting the KDF.
  async function loadDatabase(bytes, password) {
    const { Kdbx, KdbxHeader, BinaryStream, KdbxContext, Credentials, ProtectedValue, CryptoEngine } = kdbxweb;
    const header = KdbxHeader.read(new BinaryStream(bytes), new KdbxContext({ kdbx: new Kdbx() }));
    const rounds = header.keyEncryptionRounds || Number(header.kdfParameters?.get("R") || 0);
    if (!Number.isSafeInteger(rounds) || rounds > 100000000) throw new RangeError();
    CryptoEngine.setArgon2Impl(async (input, salt, memorySize, iterations, hashLength, parallelism, type, version) => {
      if (version !== 0x13 || memorySize > 524288 || iterations > 100 ||
          memorySize * iterations > 4194304 || parallelism > 64) throw new RangeError();
      const derive = type === CryptoEngine.Argon2TypeArgon2id ? hashwasm.argon2id : hashwasm.argon2d;
      const out = await derive({
        password: new Uint8Array(input), salt: new Uint8Array(salt), memorySize,
        iterations, parallelism, hashLength, outputType: "binary",
      });
      return out.buffer;
    });
    const credentials = new Credentials(ProtectedValue.fromString(password));
    return Kdbx.load(bytes, credentials);
  }

  function importEntry(entry, path) {
    const fields = entry.fields;
    const text = (name) => {
      const field = fields.get(name);
      return typeof field === "string" ? field : field?.getText() || "";
    };
    const urls = [text("URL")];
    const extra = [];
    for (const [label, value] of fields) {
      if (["Title", "UserName", "Password", "URL", "Notes", "otp", "TOTP", "TeamVault Favorit"].includes(label)) continue;
      if (/^KP2A_URL_\d+$/.test(label)) urls.push(text(label));
      else extra.push({ label, type: typeof value === "string" ? "text" : "secret", value: text(label) });
    }
    if (entry.times.expires && entry.times.expiryTime) {
      extra.push({ label: "Ablaufdatum", type: "expiry", value: entry.times.expiryTime.toISOString().slice(0, 10) });
    }
    return TVImport.normalizeItem({
      title: text("Title"), username: text("UserName"), password: text("Password"), notes: text("Notes"),
      urls, totp_seed: text("otp") || text("TOTP"), favorite: text("TeamVault Favorit") === "Ja",
      tags: path ? [...entry.tags, path] : entry.tags, extra,
    });
  }

  async function fromKDBX(bytes, password) {
    if (!password) throw new Error("Bitte das KeePass-Passwort eingeben.");
    let db;
    try {
      db = await loadDatabase(bytes, password);
    } catch (e) {
      if (e instanceof RangeError) throw new Error("Die Datei ist beschädigt oder verwendet nicht unterstützte KDF-Parameter.");
      throw new Error("KeePass-Datei konnte nicht geöffnet werden. Prüfen Sie Passwort und Datei. Schlüsseldateien werden nicht unterstützt.");
    }
    const items = [];
    let attachments = 0;
    function visit(group, path) {
      if (group.uuid.id === db.meta.recycleBinUuid?.id) return;
      for (const entry of group.entries) {
        items.push(importEntry(entry, path));
        attachments += entry.binaries.size;
      }
      for (const child of group.groups) visit(child, [path, child.name].filter(Boolean).join("/"));
    }
    for (const root of db.groups) visit(root, "");
    return { items, attachments };
  }

  global.TVKeePass = { toXML, toKDBX, fromKDBX };
})(window);
