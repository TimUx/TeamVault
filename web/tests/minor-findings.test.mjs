import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const read = (f) => fs.readFileSync(new URL("../static/" + f, import.meta.url), "utf8");
const core = read("js/core.js");

function generator() {
  const from = core.indexOf("/** Evenly distributed random number");
  const src = core.slice(from, core.indexOf("/** RFC6238 TOTP"));
  return vm.runInNewContext(`${src}; generatePassword`, { crypto: globalThis.crypto, Uint8Array });
}

test("generated passwords have no pattern and no favourite characters", () => {
  const gen = generator();
  const sets = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/];
  const runs = 100000, len = 20;
  const count = new Map();
  const firstKind = [0, 0, 0, 0];
  for (let i = 0; i < runs; i++) {
    const pw = gen(len);
    assert.equal(pw.length, len);
    assert.ok(sets.every((s) => s.test(pw)), pw);
    firstKind[sets.findIndex((s) => s.test(pw[0]))]++;
    for (const c of pw) count.set(c, (count.get(c) || 0) + 1);
  }
  assert.equal(count.size, 25 + 24 + 8 + 13);
  assert.ok(firstKind.every((k) => k > runs * 0.05), `first character: ${firstKind}`);
  // Requiring every kind favours the small sets a little, so compare within a set.
  for (const s of sets) {
    const c = [...count].filter(([ch]) => s.test(ch)).map(([, v]) => v);
    const mean = c.reduce((a, b) => a + b) / c.length;
    for (const v of c) assert.ok(Math.abs(v - mean) < 6 * Math.sqrt(mean), `${v} instead of ${mean}`);
  }
  assert.ok(!/[^a-zA-Z0-9]/.test(gen(64, { symbols: false })));
});

// ---- colours ----
const css = read("styles.css");
function vars(selector) {
  const at = css.indexOf(`\n${selector} {`);
  if (at < 0 && !css.startsWith(`${selector} {`)) return {};
  const body = css.slice(Math.max(at, 0), css.indexOf("\n}", Math.max(at, 0)));
  return Object.fromEntries([...body.matchAll(/--color-([\w-]+):\s*(#[0-9A-Fa-f]{6})/g)].map((m) => [m[1], m[2]]));
}
function luminance(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

test("text is readable in both themes and with every accent colour", () => {
  assert.ok(Math.abs(contrast("#FFFFFF", "#6B9BD2") - 2.9) < 0.05); // the finding
  const accents = new Set([...css.matchAll(/html\[data-accent="(\w+)"\]/g)].map((m) => m[1]));
  assert.ok(accents.size >= 6);
  for (const dark of [false, true]) {
    for (const accent of ["", ...accents]) {
      const v = {
        ...vars(":root"),
        ...(accent && vars(`html[data-accent="${accent}"]`)),
        ...(dark && vars('html[data-theme="dark"]')),
        ...(dark && accent && vars(`html[data-theme="dark"][data-accent="${accent}"]`)),
      };
      for (const [text, ground] of [
        ["on-accent", "accent"], ["accent", "surface"], ["accent", "bg"], ["error", "surface"], ["error", "bg"],
        ["hint", "surface"], ["hint", "bg"], ["hint", "navbar-bg"], ["ok", "surface"], ["text", "surface"],
      ]) {
        const c = contrast(v[text], v[ground]);
        assert.ok(c >= 4.5, `${dark ? "dark" : "light"} ${accent || "blue"}: ${text} on ${ground} ${c.toFixed(2)}`);
      }
    }
  }
});

test("the page says Benutzername, not Username", () => {
  for (const f of fs.readdirSync(new URL("../static/js/", import.meta.url))) {
    assert.doesNotMatch(read("js/" + f), />[^<`$]*\bUsername\b/, f);
  }
});

// ---- dialogs ----
function page() {
  const listeners = [];
  const doc = { activeElement: null, addEventListener: (_, fn) => listeners.push(fn), querySelector: () => null };
  const node = (name, ...children) => {
    const e = {
      name, children, parentElement: null, inert: false, hidden: false, isConnected: true,
      focus() { doc.activeElement = e; },
      contains: (x) => { for (; x; x = x.parentElement) if (x === e) return true; return false; },
      closest() { for (let x = e; x; x = x.parentElement) if (x.hidden || x.inert) return x; return null; },
    };
    children.forEach((c) => { c.parentElement = e; });
    return e;
  };
  const src = core.slice(core.indexOf("const openModals = []"));
  const api = vm.runInNewContext(`${src}; ({ openModal, closeModal, closeAllModals })`, { document: doc });
  const key = (k, target = {}) => {
    const ev = { key: k, target, defaultPrevented: false, preventDefault() { ev.defaultPrevented = true; } };
    listeners.forEach((fn) => fn(ev));
  };
  return { doc, node, key, ...api };
}

test("a dialog keeps the focus, closes with Escape and gives the focus back", () => {
  const p = page();
  const [opener, detail, share, lock] = ["opener", "detail", "share", "lock"].map((x) => p.node(x));
  detail.hidden = share.hidden = true;
  const ui = p.node("ui", opener, detail, share);
  p.doc.body = p.node("body", p.node("app", lock, ui), p.node("live"));
  opener.focus();
  p.openModal(detail, () => p.closeModal(detail));
  assert.equal(p.doc.activeElement, detail);
  assert.deepEqual([opener.inert, share.inert, lock.inert, ui.inert, detail.inert], [true, true, true, false, false]);

  // Another one on top: Escape closes only that.
  p.openModal(share, () => p.closeModal(share));
  p.key("Escape", { type: "search", value: "abc" });
  assert.equal(share.hidden, false);
  p.key("Escape");
  assert.deepEqual([share.hidden, detail.hidden, p.doc.activeElement], [true, false, detail]);
  p.key("Escape");
  assert.deepEqual([detail.hidden, p.doc.activeElement, opener.inert, lock.inert], [true, opener, false, false]);

  // Locking closes everything, so that the lock screen can be reached.
  p.openModal(detail, () => assert.fail("must not ask"));
  p.closeAllModals();
  assert.deepEqual([detail.hidden, lock.inert], [true, false]);

  // The list was painted anew.
  const again = p.node("again");
  p.openModal(detail, () => {}, { back: () => again });
  opener.isConnected = false;
  p.closeModal(detail);
  assert.equal(p.doc.activeElement, again);
});

// ---- accessibility ----
test("missing titles are announced and lead to the field", () => {
  const from = core.indexOf("/** Leads to a field");
  const invalidField = vm.runInNewContext(core.slice(from, core.indexOf("function announceA11y")) + "; invalidField");
  const attrs = {}, on = {};
  let focused = false;
  const err = invalidField({
    setAttribute: (k, v) => { attrs[k] = v; }, removeAttribute: (k) => { delete attrs[k]; },
    addEventListener: (k, f) => { on[k] = f; }, focus: () => { focused = true; },
  }, "Titel erforderlich");
  assert.equal(err.message, "Titel erforderlich");
  assert.ok(focused);
  assert.equal(attrs["aria-invalid"], "true");
  on.input();
  assert.deepEqual(attrs, {});
  const shell = read("js/app-shell.js");
  for (const id of ["serr", "derr"]) assert.match(shell, new RegExp(`id="${id}" role="alert"`));
});

test("the app page has one live region", () => {
  assert.equal([read("index.html"), read("app.js"), ...["core", "app-shell"].map((f) => read(`js/${f}.js`))].join("").match(/id="a11yLive"|\.id = "a11yLive"/g).length, 1);
});
