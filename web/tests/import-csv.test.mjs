import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const read = (f) => fs.readFileSync(new URL(`../static/${f}`, import.meta.url), "utf8");
const ctx = { URL, TextEncoder, TextDecoder };
ctx.window = ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInContext(read("import-parse.js"), ctx);
vm.runInContext(read("vault-io.js"), ctx);
const parse = (name, text) => JSON.parse(JSON.stringify(ctx.TVImport.detectAndParse(name, text)));

test("our own CSV export comes back complete", () => {
  const payload = {
    username: "müller", password: ' Grö"ße, 1 ', notes: "Zeile 1\nZeile 2, mit Komma\r\n\r\nEnde \"zitiert\"",
    urls: ["https://a.test/x;id=1?a=1;b=2", "https://b.test/;c"], totp_seed: "JBSWY3DPEHPK3PXP", tags: ["prod", "Büro"], favorite: true, extra: [],
  };
  const csv = ctx.TVVaultIO.toCSV([{ title: "Eins", payload }, { title: "Zwei", payload: { ...payload, notes: "" } }]);
  const { items } = parse("x.csv", csv);
  assert.deepEqual(items.map((it) => it.title), ["Eins", "Zwei"]);
  for (const key of ["username", "password", "urls", "totp_seed", "tags", "favorite"]) {
    assert.deepEqual(items[0][key], payload[key], key);
  }
  assert.equal(items[0].notes, payload.notes);
});

test("other exports: line ends, empty lines, unquoted cells", () => {
  const { format, items } = parse("c.csv", '\uFEFFname,url,username,password,note\r\nA,https://a.test, u ,p"w,\r\n\r\n"B",https://b.test,u,"x,""y",n\r\n,https://host.test,u,p,');
  assert.equal(format, "chrome-csv");
  assert.deepEqual(items.map((it) => [it.title, it.username, it.password, it.notes]), [
    ["A", "u", 'p"w', ""], ["B", "u", 'x,"y', "n"], ["host.test", "u", "p", ""],
  ]);
});

test("semicolons in addresses, also from exports up to 1.6.11", () => {
  const urls = (url, list) => parse("x.csv", `title,username,password,url,urls\nA,u,p,"${url}","${list}"`).items[0].urls;
  assert.deepEqual(urls("https://a.test/x;y", "https://a.test/x;y"), ["https://a.test/x;y"]);
  assert.deepEqual(urls("https://a.test/x;y", "https://a.test/x;y;https://b.test/;z"), ["https://a.test/x;y", "https://b.test/;z"]);
  assert.deepEqual(urls("a.test", "a.test;b.test"), ["a.test", "b.test"]);
  assert.deepEqual(urls("https://a.test/x;y", ""), ["https://a.test/x;y"]);
  assert.deepEqual(urls("https://a.test;https://b.test", ""), ["https://a.test", "https://b.test"]);
});

test("a file that ends inside a quoted cell is refused, not imported in part", () => {
  assert.throws(() => parse("x.csv", 'name,url,username,password\nA,,u,"offen\nB,,u,p\n'), /unvollständig/);
});
