import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { webcrypto } from "node:crypto";

const read = (f) => fs.readFileSync(new URL(`../static/${f}`, import.meta.url), "utf8");
const PARAMS = { Time: 2, Memory: 19456, Threads: 1, KeyLen: 32 };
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
  // NaCl accepts only byte arrays of its own realm.
  vm.runInContext("{ const Outer = TextEncoder; globalThis.TextEncoder = class { encode(s) { return Uint8Array.from(new Outer().encode(s)); } }; }", ctx);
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

// A key from before the custodians: its shares are typed in.
const item = (db) => ({ user_id: "u1", username: "alice", legacy: true, public_key_b64: db.req.public_key_b64 });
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
  assert.ok(!("escrow_envelope_b64" in db.changed), "the present escrow copy stays, no key named by the server gets a new one");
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

test("no private key for an escrow key the user has not confirmed", async () => {
  const { ctx, C, user } = await setup();
  const evil = C.generateBoxKeyPair();
  const sent = [];
  ctx.api = async (path, opts) => {
    if (opts?.body) sent.push([path, JSON.parse(opts.body)]);
    return { escrow_deposit_needed: true, escrow_public_key_b64: C.b64enc(evil.publicKey) };
  };
  ctx.vault.sk = user.secretKey;
  const asked = [];
  assert.equal(await ctx.depositEscrowCopy(async (k) => { asked.push(k); return false; }), "unconfirmed");
  assert.equal(sent.length, 0);
  assert.deepEqual(asked, [C.b64enc(evil.publicKey)]);
  assert.equal(await ctx.depositEscrowCopy(async () => { ctx.vault.sk = null; return true; }), "", "locked meanwhile");
  assert.equal(sent.length, 0);
  ctx.vault.sk = user.secretKey;
  assert.equal(await ctx.depositEscrowCopy(async () => true), "stored");
  assert.equal(sent[0][0], "/api/vault/escrow-envelope");
});

test("a personal kit survives until the owner confirms the current escrow deposit", async () => {
  const { ctx, C, user, escrow } = await setup();
  const key = C.b64enc(escrow.publicKey);
  ctx.vault.me = { kit_pending: true };
  ctx.vault.sk = user.secretKey;
  const sent = [];
  const status = { kit_pending: true, escrow_deposit_needed: false, escrow_public_key_b64: key };
  ctx.api = async (path, opts) => {
    if (path === "/api/vault/status") return status;
    assert.equal(path, "/api/vault/escrow-envelope");
    sent.push(JSON.parse(opts.body));
    return {};
  };
  const yes = async k => k === key;
  assert.equal(await ctx.depositEscrowCopy(yes, true), "waiting");
  status.escrow_deposit_needed = true;
  assert.equal(await ctx.depositEscrowCopy(yes), "kit", "trust alone must not retire the kit");
  assert.equal(await ctx.depositEscrowCopy(async () => false, true), "kit");
  ctx.withReauth = async () => { throw new Error("cancelled"); };
  await assert.rejects(ctx.depositEscrowCopy(yes, true), /cancelled/);
  ctx.withReauth = async send => { ctx.vault.sk = null; return send({}); };
  await assert.rejects(ctx.depositEscrowCopy(yes, true), /entsperren/);
  assert.equal(sent.length, 0);
  assert.equal(ctx.vault.me.kit_pending, true);
  ctx.vault.sk = user.secretKey;
  ctx.withReauth = send => send({ reauth_code: "test" });
  assert.equal(await ctx.depositEscrowCopy(yes, true), "stored");
  assert.equal(sent.length, 1);
  assert.equal(sent[0].user_public_key_b64, C.b64enc(user.publicKey));
  assert.equal(sent[0].reauth_code, "test");
  assert.deepEqual(C.openEscrowEnvelope(C.b64dec(sent[0].escrow_envelope_b64), escrow.secretKey), user.secretKey);
  assert.equal(ctx.vault.me.kit_pending, false);
});

test("nothing seals a private key for the escrow key without asking for trust", () => {
  const files = fs.readdirSync(new URL("../static/js", import.meta.url)).map((f) => [f, read("js/" + f)]);
  const uses = files.flatMap(([f, src]) => src.split("\n").filter((l) => /escrowCopy\(/.test(l) && !/function escrowCopy/.test(l)).map((l) => [f, l]));
  assert.equal(uses.length, 2, JSON.stringify(uses));
  assert.match(uses.find(([f]) => f === "app-account.js")[1], /await ui\.confirmEscrowKey\(key\) \?/);
  assert.ok(uses.some(([f]) => f === "app-recovery.js")); // depositEscrowCopy, see above
});

/** Three custodians with their own vault keys; view(i) is the page as custodian i sees it. */
async function custodians(k = 2) {
  const env = await setup();
  const { ctx, C, db } = env;
  const people = [0, 1, 2].map((i) => ({ id: "c" + i, kp: C.generateBoxKeyPair() }));
  const made = ctx.createEscrowKey(k, people.map((p) => ({ id: p.id, public_key_b64: C.b64enc(p.kp.publicKey) })));
  const base = ctx.api;
  let current = 0;
  db.released = [];
  db.replaced = null;
  ctx.api = async (path, opts = {}) => {
    const body = opts.body ? JSON.parse(opts.body) : null;
    if (path === "/api/vault/escrow-shares") {
      const s = made.shares.find((x) => x.user_id === people[current].id);
      return { shares: [{ escrow_public_key_b64: made.public_key_b64, sealed_b64: s.sealed_b64 }], cases: [] };
    }
    if (path === "/api/vault/escrow-shares/release") { db.released.push(body); return {}; }
    if (path === "/api/admin/tenant/escrow/replace/finish") { db.replaced = body; return {}; }
    if (path.endsWith("/open")) return { ...(await base(path, opts)), releases: db.released.map((x) => x.sealed_b64), escrow_public_key_b64: made.public_key_b64 };
    return base(path, opts);
  };
  const as = (i) => { current = i; ctx.vault.sk = people[i].kp.secretKey; };
  db.envelope = C.b64enc(C.sealForEscrow(env.user.secretKey, C.b64dec(made.public_key_b64)));
  const request = (kind) => ({
    kind, id: "u1", check_key_b64: "x", escrow_public_key_b64: made.public_key_b64,
    recipient_key_b64: C.b64enc(people[0].kp.publicKey),
  });
  return { ...env, people, made, as, request };
}

test("every custodian gets a different share that only they can open", async () => {
  const { ctx, C, made, people } = await custodians(3);
  assert.deepEqual(Object.keys(made).sort(), ["k", "public_key_b64", "shares"]);
  const opened = made.shares.map((s, i) => ctx.openShare(s.sealed_b64, made.public_key_b64, people[i].kp.secretKey));
  assert.equal(new Set(opened).size, 3);
  assert.ok(!opened.some((s) => JSON.stringify(made).includes(s)), "no share in the clear");
  assert.throws(() => ctx.openShare(made.shares[0].sealed_b64, made.public_key_b64, people[1].kp.secretKey), /nicht öffnen/);
  assert.throws(() => ctx.openShare(made.shares[0].sealed_b64, "anderer", people[0].kp.secretKey), /anderen Escrow-Schlüssel/);
  const list = people.map((p) => ({ id: p.id, public_key_b64: C.b64enc(p.kp.publicKey) }));
  for (const [k, n] of [[1, 3], [4, 3], [2, 1], [NaN, 3]]) assert.throws(() => ctx.createEscrowKey(k, list.slice(0, n)));
});

test("released shares recover a vault, one share does not", async () => {
  const { ctx, db, user, as, request, made } = await custodians(2);
  const secret = Buffer.from(user.secretKey).toString("hex");
  await ctx.requestAdminRecovery(NEW);
  const it = { ...item(db), legacy: false };
  as(0);
  await assert.rejects(ctx.completeAdminRecovery(it, ""), /Anzahl Shares/);
  as(1);
  await ctx.releaseEscrowShare(request("recovery"));
  assert.throws(() => ctx.openShare(db.released[0].sealed_b64, made.public_key_b64, ctx.vault.sk), /nicht öffnen/, "sealed for the admin in charge only");
  as(0);
  await ctx.completeAdminRecovery(it, "");
  await ctx.finishAdminRecovery(NEW);
  assert.equal(Buffer.from(ctx.vault.sk).toString("hex"), secret);
});

test("a substitute custodian completes a two-of-three recovery", async () => {
  const { ctx, db, user, as, request } = await custodians(2);
  const original = Buffer.from(user.secretKey);
  await ctx.requestAdminRecovery(NEW);
  const it = { ...item(db), legacy: false };
  as(0);
  await assert.rejects(ctx.completeAdminRecovery(it, ""), /Anzahl Shares/);
  as(2); // custodian 1 is unavailable
  await ctx.releaseEscrowShare(request("recovery"));
  as(0);
  await ctx.completeAdminRecovery(it, "");
  await ctx.finishAdminRecovery(NEW);
  assert.ok(original.equals(Buffer.from(ctx.vault.sk)));
});

test("the escrow key is replaced with released shares", async () => {
  const { ctx, C, db, as, request, made, people } = await custodians(2);
  const env = C.sealDataKeyForRecipient(C.randomKitSecret().fill(5), C.b64dec(made.public_key_b64), 1);
  const challenge = C.envelopeToAPI("", env);
  as(2);
  await ctx.releaseEscrowShare(request("replace"));
  as(0);
  const old = await ctx.joinReleasedShares(db.released.map((x) => x.sealed_b64), made.public_key_b64);
  await ctx.replaceEscrowKey(old, challenge, 2, people.map((p) => ({ id: p.id, public_key_b64: C.b64enc(p.kp.publicKey) })));
  assert.equal(db.replaced.challenge_b64, C.b64enc(C.randomKitSecret().fill(5)));
  assert.notEqual(db.replaced.public_key_b64, made.public_key_b64);
  assert.equal(db.replaced.shares.length, 3);
});

test("a custodian keeps the share when renewing the vault key", async () => {
  const { ctx, C, as, people, made } = await custodians(2);
  as(1);
  const next = C.generateBoxKeyPair();
  const before = ctx.openShare(made.shares[1].sealed_b64, made.public_key_b64, people[1].kp.secretKey);
  const [moved] = await ctx.resealOwnShares(people[1].kp.secretKey, next.publicKey);
  assert.equal(ctx.openShare(moved.sealed_b64, made.public_key_b64, next.secretKey), before);
});

test("a custodian accepts only a share that opens, and refusing needs none", async () => {
  const { ctx, C } = await setup();
  const own = C.generateBoxKeyPair();
  const other = C.generateBoxKeyPair();
  const key = C.b64enc(C.generateBoxKeyPair().publicKey);
  const sent = [];
  ctx.postConfirmed = async (path, body) => { sent.push([path, body.accept]); };
  ctx.vault.sk = own.secretKey;
  const good = { escrow_public_key_b64: key, sealed_b64: ctx.sealShare("801ab", key, C.b64enc(own.publicKey)) };
  const foreign = { escrow_public_key_b64: key, sealed_b64: ctx.sealShare("801ab", key, C.b64enc(other.publicKey)) };
  await ctx.answerShare(good, true);
  await assert.rejects(ctx.answerShare(foreign, true), /nicht öffnen/);
  await ctx.answerShare(foreign, false);
  assert.deepEqual(sent, [["/api/vault/escrow-shares/accept", true], ["/api/vault/escrow-shares/accept", false]]);
});

test("everybody is told who the custodians are", async () => {
  const { ctx } = await setup();
  const text = ctx.custodianNote({ escrow_k: 2, escrow_custodians: ["Anna A. (anna)", "bob"] });
  assert.match(text, /Anna A\. \(anna\), bob/);
  assert.match(text, /Je 2 davon/);
  assert.equal(ctx.custodianNote({ escrow_custodians: [] }), "");
  assert.match(read("js/app-directory.js"), /note: custodianNote\(/);
});
