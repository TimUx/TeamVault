// After closing, the popup may leave the key in memory for a short time only.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const read = (f) => fs.readFileSync(new URL("../" + f, import.meta.url), "utf8");

function browser() {
  const store = {};
  const alarms = {};
  const on = {};
  return {
    store, alarms, on,
    api: {
      runtime: { onInstalled: { addListener() {} }, onMessage: { addListener() {} } },
      storage: { session: {
        set: async (o) => { Object.assign(store, o); },
        get: async (k) => (k in store ? { [k]: store[k] } : {}),
        remove: async (k) => { delete store[k]; },
      } },
      alarms: {
        create: async (n, o) => { alarms[n] = o.when; },
        clear: async (n) => { delete alarms[n]; },
        onAlarm: { addListener: (fn) => { on.alarm = fn; } },
      },
      idle: { onStateChanged: { addListener: (fn) => { on.idle = fn; } } },
    },
  };
}

const ctx = { Uint8Array, Date, Math, Array };
vm.runInNewContext(read("lib/tv-key-session.js"), ctx);
const { save, load, clear } = ctx.TVKeySession;
const sk = new Uint8Array([1, 2, 3]);
const now = 1_000_000;
const base = { owner: "A", idleSeconds: 60 };

test("key survives closing the popup only within the policy time", async () => {
  const { api, store, alarms } = browser();
  await save(api, { ...base, sk, now });
  assert.equal(alarms["tv-key-expiry"], now + 60_000);
  assert.deepEqual([...(await load(api, { ...base, now: now + 59_999 }))], [1, 2, 3]);
  assert.equal(await load(api, { ...base, now: now + 60_000 }), null);
  assert.deepEqual([store, alarms], [{}, {}]);
});

test("never longer than 5 minutes, not after a clock change, a shorter policy applies at once", async () => {
  const { api, alarms } = browser();
  const long = { owner: "A", idleSeconds: 86400 };
  for (const at of [now + 300_000, now - 1]) {
    await save(api, { ...long, sk, now });
    assert.equal(alarms["tv-key-expiry"], now + 300_000);
    assert.equal(await load(api, { ...long, now: at }), null);
  }
  await save(api, { ...long, sk, now });
  assert.equal(await load(api, { owner: "A", idleSeconds: 60, now: now + 61_000 }), null);
});

test("another account or server does not get the key, locking removes it", async () => {
  const { api, store } = browser();
  await save(api, { ...base, sk, now });
  assert.equal(await load(api, { ...base, owner: "B", now }), null);
  assert.deepEqual(store, {});
  await save(api, { ...base, sk, now });
  await clear(api);
  assert.equal(await load(api, { ...base, now }), null);
});

test("without memory storage or alarms the key is not kept", async () => {
  const { api, store } = browser();
  delete api.alarms;
  await save(api, { ...base, sk, now });
  assert.deepEqual(store, {});
  assert.equal(await load({ storage: {} }, { ...base, now }), null);
});

test("background deletes the key when the time is up or the workstation is locked", async () => {
  const b = browser();
  vm.runInNewContext(read("background.js"), { chrome: b.api });
  await save(b.api, { ...base, sk, now });
  await b.on.alarm({ name: "other" });
  await b.on.idle("idle");
  assert.ok(b.store.unlockedKey);
  await b.on.alarm({ name: "tv-key-expiry" });
  assert.deepEqual(b.store, {});
  await save(b.api, { ...base, sk, now });
  await b.on.idle("locked");
  assert.deepEqual(b.store, {});
});
