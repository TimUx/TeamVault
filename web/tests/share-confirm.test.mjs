import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const sharing = fs.readFileSync(new URL("../static/js/app-sharing.js", import.meta.url), "utf8");
const picking = sharing.slice(sharing.indexOf("  const picked = {"), sharing.indexOf("  function accessPanelTargets("));
const naming = sharing.slice(sharing.indexOf("function recipientsText("));

function harness(fail = []) {
  const sent = [];
  const button = () => ({ disabled: false, hidden: false, textContent: "" });
  const els = { availEl: { querySelectorAll: () => [] }, errEl: { hidden: true, textContent: "" }, shareBtn: button(), clearBtn: button(), searchEl: { focus() { ctx.document.activeElement = this; } } };
  const ctx = {
    document: { activeElement: null },
    ui: { currentSecret: { id: "s1" }, accessDnDBusy: false }, els, sent, refreshed: 0,
    accessPanelTargets: () => els,
    capLabel: () => "Nur lesen",
    selectedShareCapability: () => "read",
    sendUserShare: async (id, cap) => { if (fail.includes(id)) throw new Error("ging nicht"); sent.push(["user", id, cap]); return true; },
    sendGroupShare: async (id, cap) => { sent.push(["group", id, cap]); return true; },
    afterShareMutation: async () => { ctx.refreshed++; },
  };
  vm.createContext(ctx);
  vm.runInContext(`${naming}\n${picking}\npickedFor = "s1"; Object.assign(this, { pickRecipient, shareWithPicked, picked });`, ctx);
  return ctx;
}
const berta = { kind: "user", id: "u1", name: "berta" };
const ops = { kind: "group", id: "g1", name: "Betrieb" };

test("picking recipients shares nothing until it is confirmed", async () => {
  const h = harness();
  h.pickRecipient("detail", berta);
  assert.equal(h.els.shareBtn.textContent, "Mit berta teilen (Nur lesen)");
  h.pickRecipient("detail", ops);
  assert.equal(h.els.shareBtn.textContent, "Mit 1 Person und 1 Gruppe teilen (Nur lesen)");
  assert.equal(h.sent.length, 0);
  h.document.activeElement = h.els.shareBtn;
  await h.shareWithPicked("detail");
  assert.deepEqual(JSON.parse(JSON.stringify(h.sent)), [["user", "u1", "read"], ["group", "g1", "read"]]);
  assert.equal(h.refreshed, 1);
});

test("a second click takes the recipient back", () => {
  const h = harness();
  h.pickRecipient("detail", berta);
  h.document.activeElement = h.els.clearBtn;
  h.pickRecipient("detail", berta);
  assert.equal(h.document.activeElement, h.els.searchEl); // not lost with the button
  assert.equal(h.els.shareBtn.disabled, true);
  assert.equal(h.picked.detail.size, 0);
});

test("a pick never carries over to another secret", async () => {
  const h = harness();
  h.pickRecipient("detail", berta);
  h.ui.currentSecret = { id: "s2" };
  await h.shareWithPicked("detail");
  assert.equal(h.sent.length, 0);
});

test("failures are named and stay picked", async () => {
  const h = harness(["u1"]);
  h.pickRecipient("detail", berta);
  h.pickRecipient("detail", ops);
  await h.shareWithPicked("detail");
  assert.match(h.els.errEl.textContent, /berta: ging nicht/);
  assert.deepEqual([...h.picked.detail.keys()], ["user:u1"]);
});

test("nothing but the button and rights of existing shares sends a share", () => {
  const panel = sharing.slice(sharing.indexOf("  async function renderAccessPanel("), sharing.indexOf("  async function afterShareMutation("));
  assert.equal((panel.match(/shareSecretWith(User|Group)\(/g) || []).length, 2); // the two rights selectors
});
