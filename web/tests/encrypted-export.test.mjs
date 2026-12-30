import test from "node:test";
import assert from "node:assert/strict";
import { createDecipheriv, createHash, createHmac, webcrypto } from "node:crypto";
import { createRequire } from "node:module";
import fs from "node:fs";
import vm from "node:vm";

const require = createRequire(import.meta.url);
const zip = require("../static/vendor/zip-core.min.js");
const hashwasm = require("../static/vendor/argon2.umd.min.js");
const ctx = vm.createContext({ crypto: webcrypto, btoa, TextEncoder, Uint8Array, zip, hashwasm });
ctx.window = ctx;
for (const f of ["cryptocore.js", "vault-io.js", "js/encrypted-export.js"]) {
  vm.runInContext(fs.readFileSync(new URL("../static/" + f, import.meta.url), "utf8"), ctx);
}
const { bitwarden, archive, pgp } = ctx.TVEncryptedExport;
const password = "Synthetic export password";
const rows = [{ title: "Test", payload: {
  username: "A", password: "Test <&> Ä", urls: ["https://example.test"], extra: [{ label: "Info", value: "Extra" }],
} }];

test("no encrypted format falls back to plaintext on missing or short password", async () => {
  for (const encode of [bitwarden, archive, pgp]) {
    await assert.rejects(encode(rows, ""), /12 Zeichen/);
    await assert.rejects(encode(rows, "short"), /12 Zeichen/);
  }
});

test("Bitwarden password-protected JSON: validate both type 2 strings independently", async () => {
  const doc = await bitwarden(rows, password);
  assert.ok(doc.encrypted && doc.passwordProtected);
  assert.equal(doc.kdfType, 1);
  assert.ok(!JSON.stringify(doc).includes(rows[0].payload.password));
  const key = await hashwasm.argon2id({
    password, salt: createHash("sha256").update(doc.salt).digest(), memorySize: doc.kdfMemory * 1024,
    parallelism: doc.kdfParallelism, iterations: doc.kdfIterations, hashLength: 32, outputType: "binary",
  });
  const expand = label => createHmac("sha256", key).update(label + "\x01").digest();
  const decrypt = str => {
    assert.ok(str.startsWith("2."));
    const [iv, ciphertext, tag] = str.slice(2).split("|").map(s => Buffer.from(s, "base64"));
    assert.deepEqual(createHmac("sha256", expand("mac")).update(iv).update(ciphertext).digest(), tag);
    const aes = createDecipheriv("aes-256-cbc", expand("enc"), iv);
    return Buffer.concat([aes.update(ciphertext), aes.final()]).toString();
  };
  assert.match(decrypt(doc.encKeyValidation_DO_NOT_EDIT), /^[0-9a-f-]{36}$/);
  const [item] = JSON.parse(decrypt(doc.data)).items;
  assert.equal(item.login.password, rows[0].payload.password);
  assert.equal(item.fields[0].value, "Extra");
  assert.notEqual(doc.data.slice(2).split("|")[0], doc.encKeyValidation_DO_NOT_EDIT.slice(2).split("|")[0]);
});

test("ZIP exports contain one AES-256 encrypted JSON or CSV file", async () => {
  for (const csv of [false, true]) {
    const bytes = await archive(rows, password, csv);
    assert.ok(!Buffer.from(bytes).includes(rows[0].payload.password));
    const reader = new zip.ZipReader(new zip.Uint8ArrayReader(bytes), { useWebWorkers: false });
    const files = await reader.getEntries();
    assert.equal(files.length, 1);
    const [file] = files;
    assert.equal(file.filename, csv ? "teamvault.csv" : "teamvault.json");
    assert.ok(file.encrypted && !file.zipCrypto);
    assert.equal(file.extraFieldAES.strength, 3);
    const data = await file.getData(new zip.TextWriter(), { password, checkSignature: true });
    assert.ok(data.includes(rows[0].payload.password));
    await reader.close();
  }
});
