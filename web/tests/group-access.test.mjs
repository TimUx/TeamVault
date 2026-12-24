import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const read = (f) => fs.readFileSync(new URL(`../static/js/${f}`, import.meta.url), "utf8");
const sharing = read("app-sharing.js");
const source = sharing.slice(sharing.indexOf("  async function fetchGroupShareGaps("), sharing.indexOf("  async function refreshGroupShareUI()"));

const gap = (user_id, secret_id) => ({ user_id, username: user_id, group_id: "g", group_name: "Ops", secret_id, public_key_b64: "k", key_version: 1, envelope: {} });

function harness(items, { choose = [], keyOk = () => true } = {}) {
  const posts = [];
  const notices = [];
  const ctx = {
    vault: { sk: new Uint8Array(1) },
    n: { querySelector: () => null },
    ui: { addNotice: (id, text, opts) => notices.push({ text, ...opts }) },
    api: async (path, opts) => {
      if (opts?.method !== "POST") return { items };
      posts.push({ path, body: JSON.parse(opts.body) });
      return {};
    },
    TVCrypto: { envelopeToAPI: (user_id) => ({ user_id }), sealDataKeyForRecipient: () => ({}) },
    openDKFromEnvelope: () => new Uint8Array(32),
    recipientPubForUser: () => null,
    confirmRecipientKey: async (uid) => keyOk(uid),
    announceA11y() {}, alert() {}, URLSearchParams, console: { warn() {} },
  };
  vm.createContext(ctx);
  vm.runInContext(`${source}
    askGroupAccess = async () => new Set(${JSON.stringify(choose)});
    Object.assign(this, { confirmGroupShareGaps, offerGroupShareGaps });`, ctx);
  return { ctx, posts, notices };
}

test("after unlocking new members are only announced, nothing is sealed", async () => {
  const h = harness([gap("admin", "s1"), gap("admin", "s2")]);
  await h.ctx.offerGroupShareGaps();
  assert.equal(h.posts.length, 0);
  assert.equal(h.notices.length, 1);
  assert.match(h.notices[0].text, /admin/);
  const session = read("app-session.js");
  assert.ok(session.includes("ui.offerGroupShareGaps()"));
  assert.ok(!session.includes("confirmGroupShareGaps"), "unlocking must not grant access");
});

test("declining gives nobody access", async () => {
  const h = harness([gap("admin", "s1")]);
  assert.equal((await h.ctx.confirmGroupShareGaps()).skipped, 1);
  assert.equal(h.posts.length, 0);
});

test("only chosen members with a confirmed key get access", async () => {
  const h = harness([gap("bob", "s1"), gap("eve", "s1"), gap("admin", "s1")], {
    choose: ["bob\0g", "eve\0g"], keyOk: (uid) => uid !== "eve",
  });
  const r = await h.ctx.confirmGroupShareGaps();
  assert.deepEqual({ ...r }, { sealed: 1, failed: 0, skipped: 2 });
  assert.deepEqual(h.posts.map((p) => p.body.envelopes.map((e) => e.user_id)), [["bob"]]);
});
