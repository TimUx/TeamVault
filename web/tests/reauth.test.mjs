import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("../static/js/core.js", import.meta.url), "utf8");
const cut = (from, to) => src.slice(src.indexOf(from), src.indexOf(to));

test("a request is repeated with the proof in ASCII headers", async () => {
  const sent = [];
  const ctx = vm.createContext({
    api: async (path, opts) => {
      sent.push(opts.headers);
      if (!opts.headers["X-Reauth-Password"]) throw Object.assign(new Error("Bitte bestätigen"), { code: "reauth_required" });
      return "ok";
    },
    askReauth: async () => ({ reauth_password: "Größe 1%", reauth_code: "" }),
  });
  vm.runInContext(cut("function reauthHeaders", "function el(html)"), ctx);
  assert.equal(await vm.runInContext('apiConfirmed("/x", { method: "PUT" })', ctx), "ok");
  assert.equal(sent.length, 2);
  assert.equal(Object.keys(sent[0]).length, 0);
  assert.equal(sent[1]["X-Reauth-Password"], "Gr%C3%B6%C3%9Fe%201%25");
  ctx.askReauth = async () => null;
  await assert.rejects(vm.runInContext('apiConfirmed("/x")', ctx), /Abgebrochen/);
});
