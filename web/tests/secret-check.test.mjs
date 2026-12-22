import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import "../static/secret-check.js";

const C = globalThis.TVSecretCheck;
const NOW = new Date(2026, 11, 22, 23, 30).getTime();

test("weak passwords are recognised, strong ones are not", () => {
  for (const pw of ["Sommer2026!", "Passwort12345", "aaaaaaaaaaaaaaaa", "abcdefghijklmnop", "1234567890123456", "kurz1!", "qwertzuiop12"]) {
    assert.equal(C.isWeak(pw), true, pw);
  }
  for (const pw of ["vT9#kLq2!zRw", "korrekt pferd batterie", "xK4mP9qR7sT2vW", "8f3a91c0d7e2b645"]) {
    assert.equal(C.isWeak(pw), false, pw);
  }
  assert.equal(C.isWeak(""), false);
});

test("expiry counts whole days in local time", () => {
  assert.equal(C.daysUntil("2026-12-22", NOW), 0);
  assert.equal(C.daysUntil("2026-12-23", NOW), 1);
  assert.equal(C.daysUntil("2026-12-20", NOW), -2);
  assert.equal(C.daysUntil("2026-02-31", NOW), null);
  assert.equal(C.daysUntil("morgen", NOW), null);
});

test("check reports reuse, age and expiry, most urgent first", () => {
  const strong = "vT9#kLq2!zRw";
  const item = (id, password, extra = {}, updated_at = "2026-12-01T00:00:00Z") =>
    ({ id, title: id, updated_at, payload: { password, extra: extra.expiry ? [{ type: "expiry", value: extra.expiry }] : [] } });
  const res = C.check([
    item("ok", "xK4mP9qR7sT2vW"),
    item("a", strong), item("b", strong),
    item("old", "8f3a91c0d7e2b645", {}, "2025-01-01T00:00:00Z"),
    item("later", "Lq8!vR2#nT5xWz", { expiry: "2027-06-01" }),
    item("soon", "Zm7$wE4kP1uYtR", { expiry: "2026-12-25" }),
    item("gone", "", { expiry: "2026-12-01" }),
    item("note", ""), item("note2", ""),
  ], NOW);
  assert.deepEqual(res.map((r) => r.id), ["gone", "soon", "a", "b", "old"]);
  assert.equal(res[1].findings[0].text, "läuft in 3 Tagen ab");
  assert.equal(res[2].findings[0].text, "gleiches Passwort in 2 Einträgen");
});

test("browser and server agree on guessable passwords", () => {
  const cases = JSON.parse(readFileSync(new URL("../../internal/auth/password/testdata/strength.json", import.meta.url), "utf8"));
  for (const [pw, ...names] of cases.weak) assert.equal(C.strength(pw, names).level, 1, pw);
  for (const [pw, ...names] of cases.strong) assert.ok(C.strength(pw, names).level > 1, pw);
  assert.equal(C.strength(""), null);
});

test("only hash prefixes are looked up for the leak check", async () => {
  const asked = [];
  // SHA-1 of "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
  const leaked = await C.findLeaked(["password", "password", "", "nicht-im-leck"], async (prefix) => {
    asked.push(prefix);
    return prefix === "5BAA6" ? ["1E4C9B93F3F0682250B6CF8331B7EE68FD8"] : ["0".repeat(35)];
  });
  assert.deepEqual([...leaked], ["password"]);
  assert.equal(asked.length, 2);
  assert.ok(asked.every((p) => /^[0-9A-F]{5}$/.test(p)));
  const [row] = C.check([{ id: "1", title: "A", payload: { password: "password" } }], Date.now(), leaked);
  assert.equal(row.findings[0].kind, "leaked");
  await assert.rejects(C.findLeaked(["x"], async () => { throw new Error("weg"); }));
});
