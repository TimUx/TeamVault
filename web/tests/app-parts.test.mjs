import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const read = (f) => fs.readFileSync(new URL(`../static/${f}`, import.meta.url), "utf8");
const parts = fs.readdirSync(new URL("../static/js/", import.meta.url)).sort();

test("every part of the web app is loaded and available offline", () => {
  const html = read("index.html");
  const loaded = [...html.matchAll(/__TV_BASE__\/js\/([\w-]+\.js)"/g)].map((m) => m[1]);
  assert.deepEqual([...loaded].sort(), parts);
  assert.ok(html.indexOf("/js/core.js") < html.indexOf("/js/app-shell.js"));
  assert.ok(html.lastIndexOf("/js/") < html.indexOf('/app.js"'), "app.js starts the app and comes last");
  const cached = [...read("sw.js").matchAll(/"\/js\/([\w-]+\.js)"/g)].map((m) => m[1]);
  assert.deepEqual(cached.sort(), parts);
});

test("shared functions of the app page exist", () => {
  const files = [...parts.map((f) => `js/${f}`), "app.js"].map(read);
  const all = files.join("\n");
  const defined = new Set(["n", "backdrop"]);
  for (const m of all.matchAll(/Object\.assign\(ui, \{([^}]*)\}/g)) {
    for (const name of m[1].split(",")) if (name.trim()) defined.add(name.trim());
  }
  for (const m of all.matchAll(/\bui\.(\w+) = /g)) defined.add(m[1]);
  const missing = [...all.matchAll(/\bui\.(\w+)/g)].map((m) => m[1]).filter((name) => !defined.has(name));
  assert.deepEqual([...new Set(missing)], []);
  for (const m of all.matchAll(/^function (setup\w+)\(ui\)/gm)) {
    assert.ok(files.at(-1).includes(`  ${m[1]}(ui);`), `${m[1]} is never called`);
  }
});
