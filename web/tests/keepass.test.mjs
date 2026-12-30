import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";

const require = createRequire(import.meta.url);
const ctx = vm.createContext({
  crypto: webcrypto, btoa, TextEncoder, Uint8Array,
  nacl: require("../static/vendor/nacl-fast.min.js"),
  hashwasm: require("../static/vendor/argon2.umd.min.js"),
});
ctx.window = ctx;
for (const f of ["cryptocore.js", "vault-io.js", "js/keepass.js"]) {
  vm.runInContext(fs.readFileSync(new URL("../static/" + f, import.meta.url), "utf8"), ctx);
}
const { toXML, toKDBX } = ctx.TVKeePass;
const password = "Synthetic test password";
const rows = [
  { title: "Test <&> Ä", payload: {
    username: "test", password: "p<&>🔑", notes: "Line 1\r\nLine 2",
    urls: ["https://example.org", "https://example.com"], tags: ["A", "B"],
    totp_seed: "JBSWY3DPEHPK3PXP",
    extra: [{ label: "Password", value: "Extra 1" }, { label: "Password", value: "Extra 2" }],
  } },
  { title: "Second", payload: { password: "Another test value" } },
];

test("KeePass XML escapes text and keeps distinct fields and entry IDs", () => {
  const xml = toXML(rows);
  assert.match(xml, /<Key>Title<\/Key><Value>Test &lt;&amp;&gt; Ä<\/Value>/);
  assert.match(xml, /<Key>Password<\/Key><Value>p&lt;&amp;&gt;🔑<\/Value>/);
  assert.match(xml, /Line 1&#13;\nLine 2/);
  assert.match(xml, /<Tags>A;B<\/Tags>/);
  assert.match(xml, /<Key>KP2A_URL_1<\/Key><Value>https:\/\/example.com/);
  assert.match(xml, /<Key>otp<\/Key><Value>otpauth:\/\/totp\/.+\?secret=JBSWY3DPEHPK3PXP/);
  assert.match(xml, /<Key>Password \(3\)<\/Key><Value>Extra 2/);
  assert.equal(new Set(xml.match(/<UUID>[^<]+/g)).size, 3);
  assert.doesNotMatch(xml, /Protected=/);
  assert.throws(() => toXML([{ title: "bad\0xml" }]), /XML/);
});

test("KDBX requires a separate password and produces randomized binary output", async () => {
  await assert.rejects(toKDBX(rows, "short"), /12 Zeichen/);
  const first = Buffer.from(await toKDBX(rows, password));
  assert.equal(first.subarray(0, 12).toString("hex"), "03d9a29a67fb4bb501000400");
  assert.ok(!first.includes("Another test value") && !first.includes("example.org"));
  assert.notDeepEqual(first, Buffer.from(await toKDBX(rows, password)));
});

test("KeePassXC reads multiple blocks and protected fields and rejects a wrong password", async t => {
  if (spawnSync("keepassxc-cli", ["--version"]).error?.code === "ENOENT") {
    return t.skip("keepassxc-cli unavailable");
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tv-kdbx-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, "test.kdbx");
  const large = { title: "Large", payload: { notes: "a".repeat(1024 * 1024) } };
  fs.writeFileSync(file, await toKDBX([...rows, large], password));
  const read = pw => spawnSync("keepassxc-cli", ["export", "-q", file], {
    input: pw + "\n", encoding: "utf8", maxBuffer: 2 * 1024 * 1024,
  });
  const result = read(password);
  assert.equal(result.status, 0, result.stderr);
  for (const value of ["p&lt;&amp;&gt;🔑", "JBSWY3DPEHPK3PXP", "Extra 1", "Extra 2", "Another test value", "Large"]) {
    assert.ok(result.stdout.includes(value), value);
  }
  assert.notEqual(read("different test password").status, 0);
});
