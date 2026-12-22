// The clipboard must be cleared after the policy period even if the popup is
// closed. background.js runs unmodified in a sandbox with stubbed browser APIs.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const source = fs.readFileSync(new URL("../background.js", import.meta.url), "utf8");

function load(extra) {
  let listener;
  const timers = [];
  const written = [];
  const api = {
    runtime: {
      onInstalled: { addListener() {} },
      onMessage: { addListener: (fn) => { listener = fn; } },
      getPlatformInfo() {},
      ...extra.runtime,
    },
    offscreen: extra.offscreen,
  };
  vm.runInNewContext(source, {
    chrome: api,
    navigator: { clipboard: { writeText: async (t) => { written.push(t); } } },
    setTimeout: (fn, ms) => timers.push({ fn, ms }),
    clearTimeout() {}, setInterval() {}, clearInterval() {},
  });
  const send = (msg) => new Promise((resolve) => {
    if (listener(msg, {}, resolve) !== true) resolve("ignored");
  });
  return { send, timers, written };
}

test("Firefox: background page clears the clipboard after the policy period", async () => {
  const bg = load({});
  assert.equal((await bg.send({ type: "tv-clear-clipboard", seconds: 12 })).ok, true);
  assert.equal(bg.timers[0].ms, 12000);
  assert.deepEqual(bg.written, []);
  await bg.timers[0].fn();
  assert.deepEqual(bg.written, [""]);
  assert.equal(await bg.send({ type: "other" }), "ignored");
});

test("Chrome: an already open offscreen page restarts its timer, other errors are reported", async () => {
  const sent = [];
  const runtime = { sendMessage: async (m) => { sent.push(m); } };
  const failing = (message) => ({ createDocument: async () => { throw new Error(message); } });
  const open = load({ runtime, offscreen: failing("Only a single offscreen document may be created.") });
  assert.equal((await open.send({ type: "tv-clear-clipboard", seconds: 30 })).ok, true);
  assert.equal(sent[0].type, "tv-offscreen-clear");
  assert.equal(sent[0].seconds, 30);
  const broken = load({ runtime, offscreen: failing("boom") });
  assert.equal((await broken.send({ type: "tv-clear-clipboard", seconds: 30 })).ok, false);
  assert.equal(sent.length, 1);
});
