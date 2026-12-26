import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { webcrypto } from "node:crypto";

const root = new URL("../../", import.meta.url);
const read = (f) => fs.readFileSync(new URL(f, root), "utf8");

/** The browser code with one known server state. */
function setup({ dir = {}, known = {}, answers = [] } = {}) {
  const store = { tv_keydir_t1: JSON.stringify(known) };
  const ctx = {
    crypto: webcrypto, TextEncoder, TextDecoder, console, atob, btoa, URLSearchParams,
    vault: { me: { tenant_id: "t1", user_id: "me" } },
    localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = v; } },
    asked: [],
  };
  ctx.window = ctx.self = ctx.globalThis = ctx;
  vm.createContext(ctx);
  for (const f of ["web/static/vendor/nacl-fast.min.js", "web/static/cryptocore.js", "web/static/js/payload.js"]) vm.runInContext(read(f), ctx, { filename: f });
  // NaCl accepts only byte arrays of its own realm.
  vm.runInContext("{ const Outer = TextEncoder; globalThis.TextEncoder = class { encode(s) { return Uint8Array.from(new Outer().encode(s)); } }; }", ctx);
  ctx.api = async (path) => {
    assert.equal(path, "/api/vault/directory");
    return ctx.dir;
  };
  ctx.dir = { public_key_b64: "", signatures: {}, holders: [], ...dir };
  ctx.answers = answers;
  // Without the dialog, which needs a page.
  const source = read("web/static/js/app-directory.js").replace("  function askKey(", "  function unusedDialog(")
    .replace("  // --- Administration ---", "  async function askKey(id, name, before, now) { asked.push({ id, before, now }); return answers.shift() ?? false; }\n")
    .replace(/  \/\/ Keys may have changed since[\s\S]*$/, "}\n");
  vm.runInContext(source, ctx, { filename: "app-directory.js" });
  ctx.ui = {};
  ctx.setupDirectory(ctx.ui);
  return ctx;
}

const vectors = JSON.parse(read("internal/cryptocore/testdata/entry-v2.json"));
const un = (ctx, hex) => vm.runInContext(`new Uint8Array(${JSON.stringify([...Buffer.from(hex, "hex")])})`, ctx);

test("the web app opens the same entry as Go", async () => {
  const ctx = setup();
  const enc = (ct, nonce) => ({ ciphertext: un(ctx, ct), nonce: un(ctx, nonce) });
  const got = await ctx.TVCrypto.openEntry(enc(vectors.titleCT, vectors.titleNonce), enc(vectors.bodyCT, vectors.bodyNonce),
    un(ctx, vectors.dataKey), { tenantId: vectors.tenant, secretId: vectors.secret, keyVersion: vectors.keyVersion });
  assert.equal(Buffer.from(got.title).toString(), vectors.title);
  assert.equal(Buffer.from(got.body).toString(), vectors.body);
});

async function sealed(ctx, id, title, dk, kv = 1) {
  const me = ctx.TVCrypto.generateBoxKeyPair();
  ctx.vault.sk = me.secretKey;
  const env = ctx.TVCrypto.envelopeToAPI("me", ctx.TVCrypto.sealDataKeyForRecipient(dk, me.publicKey, kv));
  return { id, ...(await ctx.encryptSecret(id, title, { password: title }, dk, kv)), envelope: env };
}

test("an entry opens only in its own place and only as a whole", async () => {
  const ctx = setup();
  const dk = ctx.TVCrypto.generateDataKey();
  const a = await sealed(ctx, "sec_a", "neu", dk);
  const old = await ctx.encryptSecret("sec_a", "alt", { password: "alt" }, dk, 1);
  assert.equal((await ctx.decryptSecret("sec_a", a)).payload.password, "neu");
  assert.equal(await ctx.decryptSecretTitle(a), "neu");
  await assert.rejects(ctx.decryptSecret("sec_b", a), "foreign id");
  await assert.rejects(ctx.decryptSecret("sec_a", { ...a, key_version: 2 }), "other key version");
  await assert.rejects(ctx.decryptSecret("sec_a", { ...a, ciphertext_b64: old.ciphertext_b64, nonce_b64: old.nonce_b64 }), /gehören nicht zusammen/);
  await assert.rejects(ctx.decryptSecret("sec_a", {
    ...a, ciphertext_b64: a.title_ciphertext_b64, nonce_b64: a.title_nonce_b64,
    title_ciphertext_b64: a.ciphertext_b64, title_nonce_b64: a.nonce_b64,
  }), "swapped fields");
  ctx.vault.me.tenant_id = "t2";
  await assert.rejects(ctx.decryptSecret("sec_a", a), "foreign tenant");
});

test("entries of older versions stay readable, but do not mix with new ones", async () => {
  const ctx = setup();
  const C = ctx.TVCrypto;
  const dk = C.generateDataKey();
  const a = await sealed(ctx, "sec_a", "neu", dk);
  const v1 = async (s) => { const e = await C.encryptPayload(new ctx.TextEncoder().encode(s), dk, 1); return [C.b64enc(e.ciphertext), C.b64enc(e.nonce)]; };
  const [tc, tn] = await v1("alt");
  const [bc, bn] = await v1('{"password":"alt"}');
  const old = { ...a, title_ciphertext_b64: tc, title_nonce_b64: tn, ciphertext_b64: bc, nonce_b64: bn };
  assert.equal((await ctx.decryptSecret("sec_a", old)).payload.password, "alt");
  await assert.rejects(ctx.decryptSecret("sec_a", { ...a, title_ciphertext_b64: tc, title_nonce_b64: tn }), /gehören nicht zusammen/);
});

const keyB64 = (n) => Buffer.from(Array(32).fill(n)).toString("base64");

function withDirectory(ctx, users) {
  const C = ctx.TVCrypto;
  const d = C.newDirectoryKey();
  const signatures = {};
  for (const [id, pub] of Object.entries(users)) signatures[id] = C.b64enc(C.signDirectoryEntry(d.seed, "t1", id, C.b64dec(pub)));
  ctx.dir = { public_key_b64: C.b64enc(d.publicKey), signatures, holders: [] };
}

test("the first key of a person is used only after a comparison", async () => {
  const ctx = setup({ answers: [false, true] });
  assert.equal(await ctx.ui.confirmRecipientKey("bob", "bob", keyB64(1)), false);
  assert.equal(ctx.asked.length, 0, "without ask nobody is bothered");
  assert.equal(await ctx.ui.confirmRecipientKey("bob", "bob", keyB64(1), { ask: true }), false);
  assert.equal(await ctx.ui.confirmRecipientKey("eve", "eve", keyB64(2), { ask: true }), true);
  assert.equal(await ctx.ui.confirmRecipientKey("eve", "eve", keyB64(2)), true, "remembered");
  assert.equal(await ctx.ui.confirmRecipientKey("eve", "eve", keyB64(3)), false, "exchanged key");
});

test("keys remembered unchecked by older versions are compared once", async () => {
  const ctx = setup({ answers: [true] });
  const fp = await ctx.ui.fingerprintOfB64(keyB64(1));
  ctx.localStorage.setItem("tv_keydir_t1", JSON.stringify({ bob: { fp, username: "bob" } }));
  assert.equal(await ctx.ui.confirmRecipientKey("bob", "bob", keyB64(1)), false);
  assert.equal(await ctx.ui.confirmRecipientKey("bob", "bob", keyB64(9), { ask: true }), true);
  assert.equal(ctx.asked[0].before, fp);
});

test("the directory is compared once and vouches for everybody it signed", async () => {
  const ctx = setup({ answers: [true] });
  withDirectory(ctx, { bob: keyB64(1), eve: keyB64(2) });
  for (const [id, n] of [["bob", 1], ["eve", 2]]) assert.equal(await ctx.ui.confirmRecipientKey(id, id, keyB64(n), { ask: true }), true);
  assert.deepEqual(ctx.asked.map((q) => q.id), ["@directory"]);
  assert.equal(await ctx.ui.confirmRecipientKey("bob", "bob", keyB64(7)), false, "exchanged key");
  assert.equal(await ctx.ui.confirmRecipientKey("mia", "mia", keyB64(1)), false, "signature of another person");
});

test("an exchanged directory is not accepted", async () => {
  const ctx = setup({ answers: [true, false] });
  withDirectory(ctx, { bob: keyB64(1) });
  assert.equal(await ctx.ui.confirmRecipientKey("bob", "bob", keyB64(1), { ask: true }), true);
  assert.equal((await ctx.ui.directoryFingerprint()).state, "confirmed");
  const other = setup({ answers: [false, true] });
  other.localStorage.setItem("tv_keydir_t1", ctx.localStorage.getItem("tv_keydir_t1"));
  withDirectory(other, { bob: keyB64(6) });
  assert.equal(await other.ui.confirmRecipientKey("bob", "bob", keyB64(6), { ask: true }), false);
  assert.equal(other.asked.length, 1);
  assert.equal((await other.ui.directoryFingerprint()).state, "changed");
  assert.ok(other.asked[0].before, "the former fingerprint is shown");
});

test("both copies of the crypto module are the same", () => {
  assert.equal(read("clients/js/cryptocore.js"), read("web/static/cryptocore.js"));
});

test("nobody can pass for the directory or the escrow key", async () => {
  for (const id of ["@escrow", "@directory"]) {
    const ctx = setup({ answers: [true] });
    await assert.rejects(ctx.ui.confirmRecipientKey(id, "bob", keyB64(1), { ask: true }), /ungültige Benutzer-ID/);
    assert.equal(ctx.asked.length, 0);
    assert.equal(ctx.localStorage.getItem("tv_keydir_t1"), "{}");
  }
  const ctx = setup();
  assert.equal(await ctx.ui.confirmEscrowKey(keyB64(1)), false, "unknown escrow key");
});
