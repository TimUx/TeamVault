import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const dir = new URL("../static/js/", import.meta.url);

/** Fields in the templates of the web app that a screen reader could not name. */
function unnamedFields(source) {
  const targets = new Set([...source.matchAll(/<label[^>]*\sfor="([^"]+)"/g)].map((m) => m[1]));
  const missing = [];
  for (const m of source.matchAll(/<(?:input|select|textarea)\b(?:\$\{[^}]*\}|[^>])*>/g)) {
    const tag = m[0];
    if (/type="hidden"|aria-label(ledby)?=/.test(tag)) continue;
    const id = tag.match(/\sid="([^"]+)"/)?.[1];
    if (id && targets.has(id)) continue;
    const before = source.slice(0, m.index);
    if (before.lastIndexOf("<label") > before.lastIndexOf("</label>")) continue; // wrapped
    missing.push(`${before.split("\n").length}: ${tag.slice(0, 100)}`);
  }
  return missing;
}

test("every input field has a name", () => {
  for (const f of fs.readdirSync(dir)) {
    assert.deepEqual(unnamedFields(fs.readFileSync(new URL(f, dir), "utf8")), [], f);
  }
});

test("every label belongs to a field of the same file", () => {
  for (const f of fs.readdirSync(dir)) {
    const source = fs.readFileSync(new URL(f, dir), "utf8");
    for (const [label, attrs, body] of source.matchAll(/<label\b([^>]*)>([\s\S]*?)<\/label>/g)) {
      const id = attrs.match(/\sfor="([^"]+)"/)?.[1];
      if (id) assert.ok(source.includes(` id="${id}"`), `${f}: no field for ${label.slice(0, 100)}`);
      else assert.match(body, /<(input|select|textarea)\b/, `${f}: ${label.slice(0, 100)}`);
    }
  }
});

test("missing names are found", () => {
  assert.equal(unnamedFields('<label>A</label><input id="a" />').length, 1);
  assert.equal(unnamedFields('<label for="a">A</label><input id="a" /><label>B <input /></label>').length, 0);
});
