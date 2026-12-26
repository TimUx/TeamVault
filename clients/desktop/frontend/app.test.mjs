import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const source = fs.readFileSync(new URL("./app.js", import.meta.url), "utf8");
const start = source.indexOf("  function renderList() {");
const end = source.indexOf("\n  function escapeHtml(", start);
assert.ok(start >= 0 && end > start, "renderList source not found");

function renderRows(filter, { search = "", tagFilters = [] } = {}) {
  const list = {
    children: [],
    innerHTML: "",
    appendChild(row) { this.children.push(row); },
  };
  const secrets = [
    { id: "own", title: "Private", has_access: true, is_owner: true, visibility: "private" },
    { id: "own-shared", title: "Own shared", has_access: true, is_owner: true, visibility: "shared" },
    { id: "received", title: "Received", has_access: true, is_owner: false, visibility: "shared" },
    { id: "inventory-private", title: "(kein Zugriff)", has_access: false, visibility: "private" },
    { id: "inventory-shared", title: "(kein Zugriff)", has_access: false, visibility: "shared" },
    { id: "missing-access", title: "(kein Zugriff)", visibility: "private" },
  ].map((s) => ({ favorite: true, tags: ["test"], ...s }));
  const context = {
    state: { secrets, filter, search, tagFilters, selectedId: null },
    $: () => list,
    document: {
      createElement: () => ({
        innerHTML: "",
        addEventListener() {},
      }),
    },
    escapeHtml: (s) => String(s || ""),
  };
  vm.createContext(context);
  vm.runInContext(`${source.slice(start, end)}\nrenderList();`, context);
  return list;
}

for (const [filter, titles] of [
  ["all", ["Private", "Own shared", "Received"]],
  ["mine", ["Private"]],
  ["shared", ["Own shared", "Received"]],
  ["favorites", ["Private", "Own shared", "Received"]],
]) {
  test(`${filter} only renders accessible entries and preserves visibility scope`, () => {
    const list = renderRows(filter);
    assert.equal(list.children.length, titles.length);
    for (const [i, title] of titles.entries()) {
      assert.ok(list.children[i].innerHTML.includes(`<span class="title">${title}</span>`));
    }
    assert.ok(list.children.every((row) => !row.innerHTML.includes("(kein Zugriff)")));
  });
}

test("search and tag filters cannot reveal inaccessible inventory", () => {
  const list = renderRows("all", { search: "kein Zugriff", tagFilters: ["test"] });
  assert.equal(list.children.length, 0);
  assert.ok(list.innerHTML.includes("Keine Secrets gefunden."));
});

test("accessible secrets remain searchable with tag filters", () => {
  const list = renderRows("all", { search: "received", tagFilters: ["test"] });
  assert.equal(list.children.length, 1);
  assert.ok(list.children[0].innerHTML.includes('<span class="title">Received</span>'));
});

async function sshSection(agentState) {
  const from = source.indexOf("  function hasSSHKey(");
  const to = source.indexOf("  function renderDetail(", from);
  assert.ok(from >= 0 && to > from, "SSH agent source not found");
  const element = () => ({ children: [], append(...c) { this.children.push(...c); }, appendChild(c) { this.children.push(c); }, addEventListener(_, fn) { this.click = fn; } });
  const calls = [];
  const app = {
    SSHAgentState: async () => agentState,
    ReleaseSSHKeys: async (id) => { calls.push(["release", id]); agentState.released = [id]; },
    RevokeSSHKeys: async (id) => { calls.push(["revoke", id]); agentState.released = []; },
  };
  const context = { state: {}, document: { createElement: element }, App: () => app, alert: assert.fail, errMsg: String, box: element() };
  vm.createContext(context);
  vm.runInContext(`${source.slice(from, to)}\nrenderSSHAgent("sec_1", box);`, context);
  await new Promise(setImmediate);
  const [wrap] = context.box.children;
  return { context, calls, wrap, btn: wrap.children[1] };
}

test("SSH keys can be released and taken back", async () => {
  const { calls, wrap, btn } = await sshSection({ available: true, minutes: 60, released: [] });
  assert.equal(wrap.hidden, false);
  assert.equal(btn.textContent, "Für SSH freigeben");
  await btn.click();
  assert.equal(btn.textContent, "SSH-Freigabe beenden");
  await btn.click();
  assert.deepEqual(calls, [["release", "sec_1"], ["revoke", "sec_1"]]);
});

test("the SSH agent stays hidden when it is not available", async () => {
  const { context, wrap } = await sshSection({ available: false, minutes: 0, released: [] });
  assert.equal(wrap.hidden, true);
  assert.equal(context.hasSSHKey({ extra: [{ type: "ssh_public_key", value: "x" }] }), false);
  assert.equal(context.hasSSHKey({ extra: [{ type: "ssh_private_key", value: "x" }] }), true);
});

test("backend errors keep text and code after passing the Wails runtime", () => {
  const from = source.indexOf("  function parseError(err) {");
  const to = source.indexOf("\n  let toastTimer", from);
  assert.ok(from >= 0 && to > from, "error helpers not found");
  const context = {};
  vm.createContext(context);
  vm.runInContext(`${source.slice(from, to)}\nObject.assign(globalThis, { errText, errCode });`, context);
  // The runtime rejects with new Error(<value of the Go ErrorFormatter>).
  const err = new Error('{"code":"unauthorized","message":"Bitte erneut anmelden."}');
  assert.equal(context.errText(err), "Bitte erneut anmelden.");
  assert.equal(context.errCode(err), "unauthorized");
  for (const plain of [new Error("Nur Text"), "Nur Text"]) {
    assert.equal(context.errText(plain), "Nur Text");
    assert.equal(context.errCode(plain), "");
  }
  assert.equal(context.errText(new Error("{kaputt")), "{kaputt");
  assert.equal(context.errText(null), "Unbekannter Fehler");
});

test("the software key is only asked for when an offline action needs it", async () => {
  const from = source.indexOf("  async function withOfflineKey(");
  const to = source.indexOf("\n  // --- Resizable panels", from);
  assert.ok(from >= 0 && to > from, "withOfflineKey source not found");
  const html = fs.readFileSync(new URL("./index.html", import.meta.url), "utf8");
  const unlock = html.slice(html.indexOf('id="screenUnlock"'), html.indexOf("</section>", html.indexOf('id="screenUnlock"')));
  assert.ok(!unlock.includes("Software-Key"));

  const answers = [];
  const asked = [];
  const remembered = [];
  const context = {
    state: { offlineSoftwareKeyB64: "", rememberOfflineKey: false, lockCount: 0 },
    errCode: (e) => e.code,
    errText: (e) => e.message,
    toast() {},
    askOfflineKey: async (reason) => { asked.push(reason); return answers.shift() ?? null; },
    App: () => ({ RememberOfflineKey: async (key) => { remembered.push(key); } }),
  };
  vm.createContext(context);
  vm.runInContext(`${source.slice(from, to)}\nglobalThis.run = withOfflineKey;`, context);
  const fail = (code) => { throw Object.assign(new Error(code), { code }); };
  const needs = (right) => async (key) => (key === right ? "ok" : fail(key ? "key_invalid" : "key_required"));

  assert.equal(await context.run(false, async () => "online"), "online");
  assert.deepEqual(asked, []);
  answers.push({ key: "falsch", remember: true }, { key: "gut", remember: true });
  assert.equal(await context.run(false, needs("gut")), "ok");
  assert.deepEqual(asked, ["key_required", "key_invalid"]);
  assert.deepEqual(remembered, ["gut"]);
  assert.equal(await context.run(false, needs("neu")), null); // cancelled
  await assert.rejects(context.run(false, async () => fail("unauthorized")), /unauthorized/);
});

function part(from, to) {
  const a = source.indexOf(from);
  const b = source.indexOf(to, a);
  assert.ok(a >= 0 && b > a, `source not found: ${from}`);
  return source.slice(a, b);
}

test("Enter presses the button of the start screens, once", async () => {
  const els = {};
  const $ = (id) => (els[id] ||= {
    disabled: false, on: {},
    addEventListener(type, fn) { this.on[type] = fn; },
    click() { return this.on.click?.(); },
  });
  const ctx = { $, runs: 0, finish: null };
  vm.createContext(ctx);
  vm.runInContext(part("  function onSubmit(", '  $("cConnect").addEventListener("click"') +
    '\nonSubmit("lTotpSubmit", () => { runs++; return new Promise((r) => { finish = r; }); });' +
    '\nonSubmit("uUnlock", async () => { runs += 10; });', ctx);
  const press = (id, more = {}) => $(id).on.keydown({ key: "Enter", preventDefault() {}, ...more });
  press("lTotp");
  press("lTotp"); // still running: the code must not be sent twice
  assert.equal(ctx.runs, 1);
  ctx.finish();
  await new Promise((r) => setTimeout(r));
  press("uPass", { key: "a" });
  press("uPass", { repeat: true });
  assert.equal(ctx.runs, 1);
  press("uPass");
  assert.equal(ctx.runs, 11);
  for (const id of ["cServer", "lUser", "lPass", "lOrg", "lTenant"]) assert.ok($(id).on.keydown, id);
});

test("the expiry date is shown as in the web app", () => {
  const ctx = {};
  vm.createContext(ctx);
  vm.runInContext(part("  function expiryText(", "  function hasSSHKey("), ctx);
  const at = (value) => ctx.expiryText({ extra: [{ type: "text", value: "x" }, { type: "expiry", value }] }, new Date(2026, 11, 25, 23, 30));
  assert.equal(at("2026-12-31"), "31.12.2026 (läuft in 6 Tagen ab)");
  assert.equal(at("2026-12-26"), "26.12.2026 (läuft morgen ab)");
  assert.equal(at("2026-12-25"), "25.12.2026 (läuft heute ab)");
  assert.equal(at("2026-12-24"), "24.12.2026 (gestern abgelaufen)");
  assert.equal(at("2026-12-20"), "20.12.2026 (seit 5 Tagen abgelaufen)");
  assert.equal(at("2026-02-30"), "");
  assert.equal(ctx.expiryText({}, new Date()), "");
});

test("a new screen puts the cursor into its first field", () => {
  const els = {};
  const focused = [];
  const $ = (id) => (els[id] ||= { id, hidden: true, value: "", focus() { focused.push(id); } });
  const ctx = { $, state: { outdated: false } };
  vm.createContext(ctx);
  vm.runInContext(part("  const screens = [", "  function lockOffline("), ctx);
  const open = (id) => { focused.length = 0; ctx.showScreen(id); return focused.join(); };
  assert.equal(open("screenConnect"), "cServer");
  assert.equal(open("screenConnect"), "", "already open: leave the cursor alone");
  assert.equal(open("screenLogin"), "lUser");
  open("screenConnect");
  $("lUser").value = "anna";
  assert.equal(open("screenLogin"), "lPass");
  assert.equal(open("screenTenant"), "lTenant");
  assert.equal(open("screenTotp"), "lTotp");
  assert.equal(open("screenUnlock"), "uPass");
  assert.equal(open("screenForm"), "fTitle");
  assert.equal(open("screenVault"), "");
});

test("buttons that need the server are locked offline and say why", () => {
  const ctx = { state: { offline: false } };
  vm.createContext(ctx);
  vm.runInContext(part("  function lockOffline(", "\n\n  const state = {"), ctx);
  const btn = { disabled: false, title: "Bearbeiten" };
  ctx.lockOffline(btn);
  assert.deepEqual(btn, { disabled: false, title: "Bearbeiten" });
  ctx.state.offline = true;
  ctx.lockOffline(btn);
  assert.deepEqual(btn, { disabled: true, title: "Offline nicht möglich" });
  const detail = part("  function renderDetail(", "  // --- Create / Edit form");
  for (const b of ["editBtn", "shareBtn", "delBtn"]) assert.ok(detail.includes(`lockOffline(${b})`), b);
});

test("update links say that the file comes from the server", () => {
  const code = part("  const UPDATE_SOURCE = ", "  function outdatedText(") + part("  function showOutdatedDownload(", "\n\n  $(\"oRetry\")");
  const made = {};
  const $ = (id) => (made[id] ||= { hidden: true, textContent: "", kids: [], append(...x) { this.kids.push(...x); }, replaceChildren() { this.kids = []; } });
  const ctx = { $, document: { createElement: () => ({}) } };
  vm.createContext(ctx);
  vm.runInContext(code, ctx);
  const text = (id) => made[id].kids.map((k) => k.textContent ?? k).join("");
  ctx.showUpdate({ update: true, latest: "9.9.9", download_url: "https://vault.test/x" });
  assert.match(text("cUpdate"), /9\.9\.9.*Download\. Der Download kommt von Ihrem TeamVault-Server/);
  ctx.showOutdatedDownload("https://vault.test/x");
  assert.match(text("oDownload"), /kommt von Ihrem TeamVault-Server/);
  ctx.showUpdate({ update: true, latest: "9.9.9" });
  assert.equal($("cUpdate").hidden, false);
});
