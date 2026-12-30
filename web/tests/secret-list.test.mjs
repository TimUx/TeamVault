import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const read = (f) => fs.readFileSync(new URL(`../static/js/${f}`, import.meta.url), "utf8");
const secrets = read("app-secrets.js");
const source = secrets.slice(secrets.indexOf("  const LIST_PAGE"), secrets.indexOf("  async function autoRefreshSecrets("));

function harness(server) {
  const calls = [];
  const ctx = {
    vault: { lockCount: 0, secretsCache: [] },
    normalizeSecretsList: (x) => x,
    assertStillOpen() {},
    api: async (path) => {
      const q = new URL(path, "http://x").searchParams;
      calls.push(q);
      const [limit, offset] = [Number(q.get("limit")), Number(q.get("offset"))];
      return { total: server.length, items: server.slice(offset, offset + limit).map((it) => ({ ...it })) };
    },
    decryptListTitles: async (items) => { for (const it of items) it._title = "T" + it.id; },
    updateTagOptions() {}, paintSecretList() {},
  };
  vm.createContext(ctx);
  vm.runInContext(source + "; this.loadSecrets = loadSecrets;", ctx);
  return { ctx, calls };
}
const entry = (i, nonce = "n") => ({ id: String(i), has_access: true, title_nonce_b64: nonce + i, key_version: 1 });

test("the whole list is loaded, without entries the user cannot open", async () => {
  const h = harness(Array.from({ length: 450 }, (_, i) => entry(i)));
  await h.ctx.loadSecrets();
  assert.equal(h.ctx.vault.secretsCache.length, 450);
  assert.ok(h.ctx.vault.secretsCache.every((it) => it._title));
  assert.equal(h.calls.length, 3);
  assert.ok(h.calls.every((q) => q.get("accessible") === "1"));
});

test("reloading keeps what is decrypted, except for changed entries", async () => {
  const server = [entry(1), entry(2)];
  const h = harness(server);
  await h.ctx.loadSecrets();
  for (const it of h.ctx.vault.secretsCache) { it._payload = { username: "u" }; it._metaLoaded = true; }
  server[1] = entry(2, "changed");
  await h.ctx.loadSecrets();
  assert.deepEqual([...h.ctx.vault.secretsCache].map((it) => !!it._payload), [true, false]);
});

test("all sidebar exports wait for the filter before choosing entries", async () => {
  const calls = [];
  const ctx = vm.createContext({
    vault: { selectedIds: new Set() }, alert: (msg) => calls.push(msg),
    icon: () => "", btnLabel: (_, name) => name,
  });
  vm.runInContext(read("app-shell.js") + "\n" + read("app-transfer.js"), ctx);
  const html = ctx.exportFormatsHTML();
  const buttons = [...html.matchAll(/data-export="([\w-]+)"/g)].map(([, format]) => ({ dataset: { export: format } }));
  assert.deepEqual(buttons.map(b => b.dataset.export), ["backup", "kdbx", "bitwarden-encrypted", "pgp", "zip", "teamvault", "bitwarden", "xml", "csv"]);
  ctx.setupTransfer({
    n: {
      querySelector: () => ({}),
      querySelectorAll: (selector) => selector === "#sActionsWrap [data-export]" ? buttons : [],
    },
    ensureFilterReady: async () => { await Promise.resolve(); calls.push("ready"); },
    filterVisibleSecrets: () => { calls.push("filter"); return []; },
  });
  for (const button of buttons) {
    await button.onclick();
    assert.deepEqual(calls.splice(0), ["ready", "filter", "Keine Einträge zum Export"], button.dataset.export);
  }
});
