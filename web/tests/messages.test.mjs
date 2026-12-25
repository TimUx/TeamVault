import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { webcrypto } from "node:crypto";

const read = (f) => fs.readFileSync(new URL(`../static/${f}`, import.meta.url), "utf8");
const PARAMS = { Time: 2, Memory: 19456, Threads: 1, KeyLen: 32 };

/** The functions of vault.js that open the vault, with a server that only answers. */
async function setup() {
  const ctx = { crypto: webcrypto, TextEncoder, TextDecoder, console, setTimeout, clearTimeout, atob, btoa, vault: { me: { recovery_mode: "user_kit" } } };
  ctx.window = ctx.self = ctx.globalThis = ctx;
  vm.createContext(ctx);
  for (const f of ["vendor/nacl-fast.min.js", "vendor/argon2.umd.min.js", "cryptocore.js"]) vm.runInContext(read(f), ctx, { filename: f });
  vm.runInContext("{ const Outer = TextEncoder; globalThis.TextEncoder = class { encode(s) { return Uint8Array.from(new Outer().encode(s)); } }; }", ctx);
  const src = read("js/vault.js");
  const from = src.indexOf("async function unlockVault(");
  const rec = src.indexOf("async function recoverVaultWithKit(");
  vm.runInContext(src.slice(from, src.indexOf("\n}\n", rec) + 3), ctx);
  const C = ctx.TVCrypto;
  const id = await C.createIdentity("richtig", PARAMS);
  const kit = C.nacl ? null : vm.runInContext("nacl.randomBytes(32)", ctx);
  const rk = await C.sealWithRecoveryKit(id.secretKey, kit, PARAMS);
  const sealed = await C.sealPrivateKey(id.secretKey, "richtig", PARAMS);
  let keys = {
    argon2: PARAMS,
    salt_b64: C.b64enc(sealed.salt), encrypted_private_key_nonce_b64: C.b64enc(sealed.nonce), encrypted_private_key_b64: C.b64enc(sealed.sealedPrivateKey),
    recovery_salt_b64: C.b64enc(rk.salt), recovery_nonce_b64: C.b64enc(rk.nonce), encrypted_private_key_recovery_b64: C.b64enc(rk.sealed),
  };
  ctx.api = async (path) => (path === "/api/vault/keys" ? keys : PARAMS);
  ctx.postConfirmed = async (_path, body) => { keys = { ...keys, ...body }; };
  return { ctx, C, kit: C.b64enc(kit), other: C.b64enc(vm.runInContext("nacl.randomBytes(32)", ctx)) };
}

test("a wrong master password is reported in German", async () => {
  const { ctx } = await setup();
  await assert.rejects(ctx.unlockVault("falsch"), { message: "Falsches Master-Passwort." });
  await ctx.unlockVault("richtig");
  assert.ok(ctx.vault.sk);
});

test("a wrong recovery kit is named as such", async () => {
  const { ctx, kit, other } = await setup();
  for (const bad of ["kein Kit!", kit.slice(0, 20), kit.slice(0, 21), other]) {
    await assert.rejects(ctx.recoverVaultWithKit(bad, "neu"), /^Error: Das Recovery-Kit ist falsch oder unvollständig/, bad);
  }
  // Line breaks from a printed or mailed kit do not matter.
  await ctx.recoverVaultWithKit(` ${kit.slice(0, 20)}\n${kit.slice(20)} `, "neu");
  await ctx.unlockVault("neu");
});
