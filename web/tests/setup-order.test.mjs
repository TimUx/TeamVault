import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const source = fs.readFileSync(new URL("../static/js/core.js", import.meta.url), "utf8");
const start = source.indexOf("function pendingSetupPage(");
const context = vm.createContext({});
vm.runInContext(source.slice(start, source.indexOf("\n}\n", start) + 2), context);

test("steps come in the order the server demands", () => {
  const all = { needs_password_change: true, needs_totp_setup: true, needs_passkey_setup: true, needs_vault_onboard: true };
  const seen = [];
  for (const key of Object.keys(all)) {
    seen.push(context.pendingSetupPage(all));
    all[key] = false;
  }
  assert.deepEqual(seen, ["/onboard-password", "/onboard-2fa", "/onboard-passkey", "/onboard"]);
  assert.equal(context.pendingSetupPage(all), "");
});

test("mandatory 2FA is set up before the vault onboarding", () => {
  const page = (needs_totp_setup, needs_vault_onboard) => context.pendingSetupPage({ needs_totp_setup, needs_vault_onboard });
  assert.equal(page(true, true), "/onboard-2fa");
  assert.equal(page(true, false), "/onboard-2fa");
  assert.equal(page(false, true), "/onboard");
  assert.equal(page(false, false), "");
});
