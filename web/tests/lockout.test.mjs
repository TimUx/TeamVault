import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const admin = readFileSync(new URL("../static/js/app-admin.js", import.meta.url), "utf8");
const from = admin.indexOf("  async function savePublicAccess");
const code = admin.slice(from, admin.indexOf('  n.querySelector("#pa_save")', from));

function page(answer) {
  const sent = [];
  const ctx = vm.createContext({
    prompt: () => answer,
    apiConfirmed: async (_path, opts) => {
      const body = JSON.parse(opts.body);
      sent.push(body);
      if (body.confirm_host !== "neu.example.test") throw Object.assign(new Error("Andere Adresse."), { code: "public_url_other_host", host: "neu.example.test" });
    },
  });
  vm.runInContext(code, ctx);
  return { sent, save: (url) => vm.runInContext(`savePublicAccess({ public_url: ${JSON.stringify(url)} })`, ctx) };
}

test("another public address is only saved after typing its name", async () => {
  const ok = page(" Neu.example.test ");
  await ok.save("https://neu.example.test");
  assert.equal(ok.sent.length, 2);

  for (const [answer, message] of [[null, /Abgebrochen/], ["alt.example.test", /stimmt nicht/]]) {
    const p = page(answer);
    await assert.rejects(p.save("https://neu.example.test"), message);
    assert.equal(p.sent.length, 1);
  }
  const empty = page("neu.example.test");
  await assert.rejects(empty.save(""), /Andere Adresse/);
  assert.equal(empty.sent.length, 1);
});
