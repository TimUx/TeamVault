import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const read = (f) => fs.readFileSync(new URL(`../static/js/${f}`, import.meta.url), "utf8");
function fn(source, name) {
  const start = source.search(new RegExp(`^ *(async )?function ${name}\\(`, "m"));
  assert.ok(start >= 0, name);
  const indent = source.slice(start).match(/^ */)[0];
  return source.slice(start, source.indexOf(`\n${indent}}\n`, start) + indent.length + 3);
}

test("every lock empties the page, also without a lock screen", () => {
  let cleared = 0;
  const context = {
    vault: { sk: new Uint8Array([7, 7]), lockCount: 0, clearView: () => cleared++ },
    document: { getElementById: () => null },
    clearTimeout() {},
    clearOfflineHardwareRoot() {},
  };
  const key = context.vault.sk;
  vm.createContext(context);
  vm.runInContext(["clearVaultKey", "assertStillOpen", "lockVaultNow"].map((f) => fn(read("vault.js"), f)).join("\n"), context);
  context.assertStillOpen(0);
  context.lockVaultNow();
  assert.deepEqual([cleared, context.vault.sk, [...key]], [1, null, [0, 0]]);
  assert.throws(() => context.assertStillOpen(0), /gesperrt/);
  context.lockVaultNow(); // already locked
  assert.equal(cleared, 1);
});

const secrets = read("app-secrets.js");
const listSource = secrets.slice(secrets.indexOf("  const LIST_PAGE"), secrets.indexOf("  async function autoRefreshSecrets("));

test("a list that was still loading does not come back after a lock", async () => {
  const el = { hidden: true, textContent: "" };
  const context = {
    vault: { lockCount: 0, pageLimit: 50, secretsCache: [{ id: "a", _title: "Bank" }] },
    n: { querySelector: () => el },
    normalizeSecretsList: (x) => x,
    api: async () => ({ total: 1, items: [{ id: "a" }] }),
    decryptListTitles: async (items) => {
      items[0]._title = "Bank";
      context.vault.lockCount++; // locked right now
      context.vault.secretsCache = [];
    },
    updateTagOptions() {},
    paintSecretList: () => assert.fail("painted"),
  };
  vm.createContext(context);
  vm.runInContext(fn(read("vault.js"), "assertStillOpen") + fn(read("app-secrets.js"), "refreshSecrets") + listSource, context);
  await assert.rejects(context.refreshSecrets(), /gesperrt/);
  assert.equal(context.vault.secretsCache.length, 0);
});

test("the page clears every place that shows decrypted data", () => {
  const body = fn(read("app-session.js"), "clearView");
  const shell = read("app-shell.js");
  const ids = [...body.matchAll(/#([\w]+)/g)].map((m) => m[1]);
  assert.deepEqual([...new Set(ids)].filter((id) => !shell.includes(`id="${id}"`)), []);
  for (const id of ["dfields", "dtitle", "dversionList", "slist", "alist", "tadmin_out", "stagOptions", "trashList", "checkList", "edpw", "ssearch", "shareAccessTitle"]) {
    assert.ok(ids.includes(id), id);
  }
});
