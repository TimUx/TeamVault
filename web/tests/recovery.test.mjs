import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { webcrypto } from "node:crypto";

const read = (f) => fs.readFileSync(new URL(`../static/${f}`, import.meta.url), "utf8");
const PARAMS = { Time: 1, Memory: 64, Threads: 1, KeyLen: 32 };
const OLD = "altes Passwort";
const NEW = "neues Passwort";

/** The real browser code against a server that only stores what it gets. */
async function setup() {
  const ctx = {
    crypto: webcrypto, TextEncoder, TextDecoder, console, setTimeout, clearTimeout,
    atob, btoa, vault: {}, escapeHtml: (s) => s,
  };
  ctx.window = ctx.self = ctx.globalThis = ctx;
  vm.createContext(ctx);
  for (const f of ["vendor/nacl-fast.min.js", "vendor/argon2.umd.min.js", "vendor/secrets.min.js", "cryptocore.js", "js/app-recovery.js"]) vm.runInContext(read(f), ctx, { filename: f });
  const C = ctx.TVCrypto;
  const escrow = C.generateBoxKeyPair();
  const hex = Buffer.from(escrow.secretKey).toString("hex");
  const shares = ctx.secrets.share(hex, 5, 3);
  const user = await C.createIdentity(OLD, PARAMS);
  const db = { req: null, envelope: C.b64enc(C.sealForEscrow(user.secretKey, escrow.publicKey)), changed: null, calls: [] };
  const pub = C.b64enc(user.publicKey);
  ctx.api = async (path, opts = {}) => {
    const body = opts.body ? JSON.parse(opts.body) : null;
    db.calls.push(path);
    if (path === "/api/vault/crypto-params") return PARAMS;
    if (path === "/api/vault/keys") return { public_key_b64: pub };
    if (path === "/api/vault/status") return { escrow_public_key_b64: C.b64enc(escrow.publicKey) };
    if (path === "/api/vault/recovery" && !body) return db.req;
    if (path === "/api/vault/recovery") { db.req = { status: "requested", ...body }; return {}; }
    if (path === "/api/vault/change-master") { db.changed = body; return {}; }
    if (path.endsWith("/open")) return { escrow_envelope_b64: db.envelope, user_public_key_b64: pub };
    if (path.endsWith("/complete")) { db.req = { ...db.req, status: "ready", transfer_b64: body.transfer_b64 }; return {}; }
    throw new Error("unexpected " + path);
  };
  ctx.postConfirmed = (path, body) => ctx.api(path, { method: "POST", body: JSON.stringify(body) });
  ctx.unlockVault = async (pw) => {
    const m = db.changed;
    ctx.vault.sk = await C.unlockPrivateKey(pw, C.b64dec(m.salt_b64), C.b64dec(m.encrypted_private_key_nonce_b64), C.b64dec(m.encrypted_private_key_b64), m.argon2);
  };
  return { ctx, C, db, shares, escrow, user };
}

const item = (db) => ({ user_id: "u1", username: "alice", public_key_b64: db.req.public_key_b64 });
const lines = (shares) => shares.map((s, i) => `share_${i + 1}=${s}`).join("\n");

test("a forgotten master password is replaced with three shares", async () => {
  const { ctx, C, db, shares, escrow, user } = await setup();
  const secret = Buffer.from(user.secretKey).toString("hex");
  await ctx.requestAdminRecovery(NEW);
  await ctx.completeAdminRecovery(item(db), lines([shares[4], shares[1], shares[2]]));
  await assert.rejects(ctx.finishAdminRecovery("vertippt"), /Falsches Passwort/);
  assert.equal(db.changed, null);
  await ctx.finishAdminRecovery(NEW);
  assert.equal(Buffer.from(ctx.vault.sk).toString("hex"), secret);
  const again = C.openEscrowEnvelope(C.b64dec(db.changed.escrow_envelope_b64), escrow.secretKey);
  assert.equal(Buffer.from(again).toString("hex"), secret, "the next recovery works as well");
});

test("too few, wrong or damaged shares hand nothing over", async () => {
  const { ctx, db, shares } = await setup();
  await ctx.requestAdminRecovery(NEW);
  const other = await setup();
  for (const text of ["", shares[0], lines(shares.slice(0, 2)), lines(other.shares.slice(0, 3)), "share_1=xyz\nshare_2=abc"]) {
    await assert.rejects(ctx.completeAdminRecovery(item(db), text));
  }
  assert.ok(!db.calls.some((c) => c.endsWith("/complete")));
});

test("a key that is not the user's own is never handed over or stored", async () => {
  const { ctx, C, db, shares, escrow } = await setup();
  await ctx.requestAdminRecovery(NEW);
  const foreign = C.generateBoxKeyPair();
  db.envelope = C.b64enc(C.sealForEscrow(foreign.secretKey, escrow.publicKey));
  await assert.rejects(ctx.completeAdminRecovery(item(db), lines(shares.slice(0, 3))), /gehört nicht/);
  db.req = { ...db.req, status: "ready", transfer_b64: C.b64enc(C.sealForEscrow(foreign.secretKey, C.b64dec(db.req.public_key_b64))) };
  await assert.rejects(ctx.finishAdminRecovery(NEW), /gehört nicht/);
  assert.equal(db.changed, null);
});

test("the check code belongs to one request and tolerates spacing", async () => {
  const { ctx, db } = await setup();
  await ctx.requestAdminRecovery(NEW);
  const code = await ctx.recoveryCheckCode(db.req.public_key_b64);
  assert.match(code, /^([0-9A-F]{4} ){4}[0-9A-F]{4}$/);
  assert.ok(ctx.sameCheckCode(code.toLowerCase().replaceAll(" ", "-"), code));
  assert.ok(!ctx.sameCheckCode(code.slice(0, 9), code));
  assert.ok(!ctx.sameCheckCode("", ""));
  await ctx.requestAdminRecovery(NEW);
  assert.ok(!ctx.sameCheckCode(code, await ctx.recoveryCheckCode(db.req.public_key_b64)));
});
