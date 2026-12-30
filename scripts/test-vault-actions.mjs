import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { createHash, randomBytes } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:net";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { mkdtempSync, writeFileSync, readFileSync, existsSync, rmSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";

const { chromium } = createRequire(import.meta.url)("playwright");
const generate = () => "Fo9!" + randomBytes(18).toString("hex");

async function start(t) {
  const dir = mkdtempSync(join(tmpdir(), "tv-browser-"));
  const port = createServer().listen(0, "127.0.0.1");
  await once(port, "listening");
  const addr = "127.0.0.1:" + port.address().port;
  await new Promise(done => port.close(done));
  const key = join(dir, "key");
  writeFileSync(key, randomBytes(48), { mode: 0o600 });
  const token = join(dir, "data", "setup.token");
  const server = spawn(resolve(process.env.TV_TEST_SERVER), ["-addr", addr, "-data", join(dir, "data")], {
    cwd: dir, env: { HOME: dir, TEAMVAULT_MASTER_UNLOCK_KEY_FILE: key }, stdio: "ignore",
  });
  t.after(async () => {
    if (server.exitCode === null && server.kill()) await once(server, "exit");
    rmSync(dir, { recursive: true, force: true });
  });
  for (let i = 0; i < 100; ++i) {
    if (server.exitCode !== null) throw new Error("test server stopped");
    if (existsSync(token) && await fetch("http://" + addr + "/setup").then(r => r.ok, () => false)) {
      return { base: "http://" + addr, setup_token: readFileSync(token, "utf8").trim() };
    }
    await sleep(100);
  }
  throw new Error("test server not ready");
}

async function openRecovery(p) {
  for (const selector of ["#navAdminSection > .sidebar-section-toggle", '[data-nav-subsection="admin-security"] .sidebar-subsection-toggle']) {
    if (await p.getAttribute(selector, "aria-expanded") === "false") await p.click(selector);
  }
  await p.click('[data-nav="admin:recovery"]');
  await p.waitForSelector("#rec_mode:enabled");
}

test("vault export, clipboard, lock and confirmed recovery", { timeout: 180000 }, async t => {
  const { base, setup_token } = await start(t);
  const browser = await chromium.launch({ executablePath: process.env.TV_BROWSER_EXECUTABLE || undefined });
  t.after(() => browser.close());
  const ctx = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"] });
  const p = await ctx.newPage();
  await p.clock.install();
  p.setDefaultTimeout(12000);
  const fill = async fields => {
    for (const [id, value] of Object.entries(fields)) await p.fill("#" + id, value);
  };
  const pw = generate(), mpw = generate(), spw = generate(), backup = generate();
  const user = "demokonto";
  await p.goto(base + "/setup");
  const next = () => p.click("#panel button.btn-accent");
  await next();
  await next();
  await fill({ tname: "Musterbetrieb", tslug: "muster", user, pw, pw2: pw });
  await next();
  await p.waitForSelector("#mem");
  await next();
  await p.waitForSelector("#mode");
  await next();
  await p.uncheck("#require2fa");
  await p.uncheck("#autoBackup");
  await fill({ setup_token });
  await next();
  await p.waitForSelector("#doLogin");
  await fill({ user, pw });
  await p.click("#doLogin");
  await p.waitForSelector("#doOnboard");
  await fill({ mpw, mpw2: mpw });
  await p.click("#doOnboard");
  await p.waitForSelector("#kitSaved");
  const kit = (await p.textContent("#kitval")).trim();
  await p.check("#kitSaved");
  await p.click("#goApp");
  await p.fill("#unlock #mpw", mpw);
  await p.click("#ulock");
  await p.waitForSelector('#vaultui:not([hidden])');
  await p.locator('[data-nav="vault:create"]:visible').first().click();
  await checkContrast(p, '#svisTabs .panel-tab.active');
  await fill({ stitle: "Pruefobjekt", suser: "Eintragskonto", spw });
  await p.click("#screate");
  await fill({ ssearch: "Pruefobjekt" });
  const entry = p.getByText("Pruefobjekt", { exact: true }).first();
  await entry.waitFor();

  await checkContrast(p, "#stagOptions .tag-filter-option.active");
  if (process.env.TV_TEST_CLI) {
    const cli = spawnSync("python3", [fileURLToPath(new URL("./test-terminal.py", import.meta.url)),
      resolve(process.env.TV_TEST_CLI), base], {
      input: JSON.stringify({ pw, mpw, spw }), timeout: 30000,
    });
    assert.equal(cli.status, 0, cli.stderr?.toString());
  }

  let downloads = 0;
  p.on("download", () => downloads++);
  await p.click("#sExportBak");
  await p.waitForSelector("#bak_pw:focus");
  await fill({ bak_pw: backup, bak_pw2: generate() });
  await p.press("#bak_pw2", "Enter");
  await p.waitForSelector('#bak_pw2[aria-invalid="true"]:focus');
  await p.keyboard.press("Escape");
  await p.waitForSelector("#bak_pw", { state: "detached" });
  assert.equal(downloads, 0);
  await p.click("#sExportBak");
  assert.equal(await p.inputValue("#bak_pw"), "");
  await fill({ bak_pw: backup, bak_pw2: backup });
  const file = p.waitForEvent("download");
  await p.press("#bak_pw2", "Enter");
  const raw = readFileSync(await (await file).path(), "utf8");
  assert.ok(!raw.includes(spw));
  assert.ok(await p.evaluate(async ({raw, backup, spw}) => {
    const data = await TVVaultIO.unwrapBackup(JSON.parse(raw), backup);
    return data.items.length === 1 && data.items[0].password === spw;
  }, {raw, backup, spw}));

  const encrypted = p.getByRole("group", { name: "Verschlüsselt", exact: true });
  const plain = p.getByRole("group", { name: "Unverschlüsselt", exact: true });
  await encrypted.locator("#sExportKdbx").click();
  await fill({ bak_pw: backup, bak_pw2: backup });
  const database = p.waitForEvent("download");
  await p.press("#bak_pw2", "Enter");
  const kdbx = await database;
  assert.equal(kdbx.suggestedFilename(), "teamvault-export.kdbx");
  const bytes = readFileSync(await kdbx.path());
  assert.equal(bytes.readUInt32LE(0), 0x9aa2d903);
  assert.ok(!bytes.includes(spw));

  await encrypted.locator("#sExportZip").click();
  await p.click("#bak_gen");
  await p.waitForSelector("dialog .pw-strength:visible");
  assert.equal((await p.inputValue("#bak_pw")).length, 28);
  assert.equal(await p.inputValue("#bak_pw2"), "");
  await p.click("#bak_cancel");
  assert.ok(await p.isHidden("#sExportXml"));
  await p.click("#sActionsWrap summary");
  const xmlFile = p.waitForEvent("download");
  p.once("dialog", dialog => {
    assert.match(dialog.message(), /Klartext/);
    return dialog.accept();
  });
  await plain.locator("#sExportXml").click();
  const xml = readFileSync(await (await xmlFile).path(), "utf8");
  assert.ok(await p.evaluate(({xml, spw}) => {
    const { items } = TVImport.detectAndParse("test.xml", xml);
    return items.length === 1 && items[0].password === spw;
  }, {xml, spw}));

  const expire = () => p.evaluate(() => { clipboardCopy.due = true; return clearClipboard(); });
  await p.click('[data-copy-field="password"]:visible');
  await p.waitForFunction(() => !!clipboardCopy?.hash);
  await p.clock.fastForward(13000);
  await p.waitForFunction(() => !clipboardCopy);
  assert.equal(await p.evaluate(() => navigator.clipboard.readText()), "");
  const other = await ctx.newPage();
  await other.goto(base + "/sw.js");
  await p.bringToFront();
  await p.evaluate(() => copyText("first"));
  await other.bringToFront();
  await other.evaluate(() => navigator.clipboard.writeText("second"));
  await expire();
  await p.bringToFront();
  await p.waitForFunction(() => !clipboardCopy);
  assert.equal(await p.evaluate(() => navigator.clipboard.readText()), "second");
  await other.close();
  await p.evaluate(async () => {
    await copyText("old");
    await copyText("new");
    Object.defineProperty(navigator.permissions, "query", { configurable: true, value: async () => ({state:"denied"}) });
  });
  await expire();
  await p.waitForSelector("#clipboardReminder");
  await p.click("#clipboardReminder button");
  assert.equal(await p.evaluate(() => navigator.clipboard.readText()), "new");
  await p.evaluate(() => { delete navigator.permissions.query; return navigator.clipboard.writeText(""); });

  await p.evaluate(() => { vault.lastActivity -= companyPolicy().idleSeconds * 1000; lockIfIdle(); });
  await p.waitForSelector("#lockRecover");
  await fill({ lockMpw: mpw });
  await p.click("#lockUnlock");
  await entry.waitFor();
  await p.clock.fastForward(125000);
  await p.waitForSelector("#lockRecover");
  await fill({ lockMpw: mpw });
  await p.click("#lockUnlock");
  await entry.waitFor();
  await p.click(".secret-open-btn:visible");
  await p.click("#sExportOne");
  await p.click('dialog [data-export="backup"]');
  await p.waitForSelector("#bak_pw:focus");
  await p.click("#bak_cancel");
  await p.click("#sdetailClose");
  await p.locator('[data-nav="vault:backup"]:visible').first().click();
  await p.click("#bak_create");
  await p.waitForSelector("#bak_pw:focus");
  await fill({ bak_pw: "short", bak_pw2: "short" });
  await p.press("#bak_pw2", "Enter");
  await p.waitForSelector('#bak_pw[aria-invalid="true"]:focus');
  await p.keyboard.press("Escape");
  assert.equal(downloads, 3);
  await p.click('[data-panel-group="backup"] [data-panel-tab="restore"]');
  await p.setInputFiles("#bak_file", { name: "test.tvbak", mimeType: "application/json", buffer: Buffer.from(raw) });
  await fill({ bak_restore_pw: backup });
  p.once("dialog", dialog => dialog.accept());
  await p.click("#bak_restore");
  await p.waitForFunction(() => document.getElementById("bak_restore_pw").value === "");
  assert.equal(await p.textContent("#bak_ok"), "1 Eintrag importiert");

  // Load a real KDBX download, reject a bad password and import the selected entry.
  await p.locator('[data-nav="vault:import"]:visible').first().click();
  await p.setInputFiles("#simport", { name: "test.kdbx", mimeType: "application/octet-stream", buffer: bytes });
  await fill({ simportPw: generate() });
  await p.click("#simportUnlock");
  await p.waitForSelector("#ierr:visible");
  assert.ok(await p.isHidden("#simportPreviewWrap"));
  await fill({ simportPw: backup });
  await p.click("#simportUnlock");
  await p.waitForSelector("#simportPreviewWrap:visible");
  assert.equal(await p.inputValue("#simportPw"), "");
  assert.equal(await p.textContent("#simportPreview tbody tr td:nth-child(2)"), "Pruefobjekt");
  await p.click("#simportRun");
  await p.waitForSelector("#iok:visible");
  assert.equal(await p.textContent("#iok"), "1 Eintrag importiert");

  // Tenant configuration still uses the existing admin confirmation.
  await openRecovery(p);
  const publicKey = await p.evaluate(async () => {
    const keys = await openpgp.generateKey({
      type: "ecc", curve: "curve25519Legacy", userIDs: [{ name: "Test" }],
    });
    window.testExportRecipient = await openpgp.readPrivateKey({ armoredKey: keys.privateKey });
    return keys.publicKey;
  });
  await p.check("#tenant_block_plain");
  await p.fill("#tenant_export_key", publicKey);
  p.once("dialog", dialog => dialog.accept());
  await p.click("#tenant_policy_save");
  await fill({ reauthValue: pw });
  await p.press("#reauthValue", "Enter");
  await p.waitForFunction(() => vault.policy?.export_public_key && vault.policy.block_plain_exports);
  await p.locator('[data-nav="vault:mine"]:visible').first().click();
  assert.ok(await p.isHidden("#sActionsWrap [data-plain-export]"));
  await p.click("#sExportPgp");
  await p.selectOption("#export_recipient", "pgp-key");
  await p.waitForSelector("dialog .export-fingerprint:not(:empty)");
  const pgpDownload = p.waitForEvent("download");
  await p.click('dialog button[type="submit"]');
  const pgp = readFileSync(await (await pgpDownload).path());
  assert.ok(await p.evaluate(async ({ file, spw }) => {
    const message = await openpgp.readMessage({ binaryMessage: TVCrypto.b64dec(file) });
    const result = await openpgp.decrypt({ message, decryptionKeys: window.testExportRecipient });
    delete window.testExportRecipient;
    return JSON.parse(result.data).items.every(it => it.password === spw);
  }, { file: pgp.toString("base64"), spw }));

  // A populated tenant can start managed recovery. Its original personal
  // kit must still unlock the encrypted entry below, even after reloading.
  await openRecovery(p);
  assert.match(await p.textContent("#rec_status"), /Deaktiviert/);
  assert.ok(await p.isHidden("#rec_warning"));
  assert.equal(await p.isChecked("#rec_escrow"), false);
  await p.check("#rec_escrow");
  assert.ok(await p.isHidden("#rec_confirmation"));
  await p.click("#rec_save");
  await fill({ reauthValue: pw });
  await p.press("#reauthValue", "Enter");
  await p.waitForSelector("#rec_result");
  assert.equal(await p.textContent("#rec_result"), "Erlaubnis gespeichert.");
  assert.ok(await p.isChecked("#rec_escrow"));
  assert.match(await p.textContent("#rec_status"), /Deaktiviert/);
  await p.selectOption("#rec_mode", "admin_escrow");
  assert.ok(await p.isChecked("#rec_escrow"));
  await p.fill("#rec_confirm", "REONBOARD");
  assert.ok(await p.isDisabled("#rec_save"));
  await p.fill("#rec_confirm", "MIGRATE");
  await p.click("#rec_save");
  await fill({ reauthValue: pw });
  await p.press("#reauthValue", "Enter");
  await p.waitForSelector("#rec_result");
  assert.match(await p.textContent("#rec_result"), /Vaults bleiben erhalten/);
  assert.match(await p.textContent("#rec_status"), /Schlüssel fehlt/);
  assert.ok(await p.isChecked("#rec_escrow"));
  assert.ok(await p.isHidden("#rec_warning"));
  await p.selectOption("#rec_mode", "user_kit");
  assert.match(await p.textContent("#rec_warning"), /gesperrt/);
  assert.ok(await p.isDisabled("#rec_save"));
  await p.selectOption("#rec_mode", "admin_escrow");
  await p.reload();
  await p.fill("#unlock #mpw", mpw);
  await p.click("#ulock");
  await entry.waitFor();
  await p.waitForSelector("#escrowDeposit");
  assert.match(await p.textContent("#escrowDeposit"), /Recovery-Kit gilt weiterhin/);
  await p.click("#lockNow");
  await ctx.setOffline(true);
  await p.waitForFunction(() => !navigator.onLine);
  await p.click("#lockRecover");
  await p.waitForSelector("#lockRecoverHelp");
  await ctx.setOffline(false);
  await p.waitForFunction(() => navigator.onLine);
  await p.click("#lockRecover");
  await p.waitForSelector("#recoverKit");
  assert.equal(await p.getAttribute("#recoverKit", "type"), "password");
  await p.click("#toggleKit");
  assert.equal(await p.getAttribute("#recoverKit", "type"), "text");
  await p.click("#toggleKit");
  const replacement = generate();
  await fill({ recoverKit: kit, recoverMpw: replacement, recoverMpw2: replacement });
  await p.click("#unlockRecover");
  await fill({ reauthValue: pw });
  await p.press("#reauthValue", "Enter");
  await entry.waitFor();
});

// Composite the computed backgrounds of the actual ancestors, including alpha.
async function checkContrast(p, selector) {
  const button = p.locator(selector).first();
  await button.waitFor();
  const old = await p.evaluate(() => ({...document.documentElement.dataset}));
  let minimum = Infinity;
  for (const theme of ["light", "dark"]) {
    for (const accent of ["", "indigo", "teal", "graphite", "rose", "amber", "emerald"]) {
      await p.evaluate(({theme,accent}) => Object.assign(document.documentElement.dataset, {theme,accent}), {theme,accent});
      await button.blur();
      await p.mouse.move(0, 0);
      for (const state of ["normal", "focus", "hover"]) {
        if (state === "focus") await button.focus();
        if (state === "hover") { await button.blur(); await button.hover(); }
        const contrast = await button.evaluate(el => {
          for (const a of el.getAnimations()) a.finish();
          const c = document.createElement("canvas").getContext("2d");
          const paint = color => { c.fillStyle = color; c.fillRect(0, 0, 1, 1); };
          const luminance = () => {
            const rgb = Array.from(c.getImageData(0, 0, 1, 1).data).map(n => n / 255)
              .map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
            return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
          };
          const parents = [];
          for (let n = el; n; n = n.parentElement) parents.unshift(n);
          paint("white");
          for (const n of parents) paint(getComputedStyle(n).backgroundColor);
          const bg = luminance();
          if (!getComputedStyle(el).textDecorationLine.includes("underline")) return 0;
          paint(getComputedStyle(el).color);
          const fg = luminance();
          return (Math.max(fg,bg) + 0.05) / (Math.min(fg,bg) + 0.05);
        });
        assert.ok(contrast >= 4.5, `${selector} ${theme} ${accent} ${state} ${contrast}`);
        minimum = Math.min(minimum, contrast);
      }
    }
  }
  console.log(selector, "minimum contrast", minimum.toFixed(2));
  await p.evaluate(old => {
    const dataset = document.documentElement.dataset;
    for (const key of ["theme","accent"]) {
      if (key in old) dataset[key] = old[key];
      else delete dataset[key];
    }
  }, old);
}

test("migrated vault opens after recovery with two custodians in separate browsers", { timeout: 120000 }, async t => {
  const { base, setup_token } = await start(t);
  const browser = await chromium.launch({ executablePath: process.env.TV_BROWSER_EXECUTABLE || undefined });
  t.after(() => browser.close());
  const adminPW = generate();
  const setup = await fetch(base + "/api/setup/commit", {
    method: "POST",
    headers: { Origin: base, "Content-Type": "application/json", "X-TeamVault-Setup-Token": setup_token },
    body: JSON.stringify({
      storage: { backend: "sqlite" }, tenant: { name: "Migration", slug: "migration", recovery_mode: "user_kit" },
      admin: { username: "admin", password: adminPW }, require_2fa: false, auto_backup: false,
      argon2: { Time: 2, Memory: 19456, Threads: 1, KeyLen: 32 },
    }),
  });
  assert.equal(setup.status, 200);
  async function join(username, creator) {
    const page = await browser.newPage();
    page.setDefaultTimeout(10000);
    const pw = creator ? generate() : adminPW, initial = creator ? generate() : pw, mpw = generate();
    if (creator) await creator.evaluate(({ username, initial, adminPW }) => api("/api/admin/users", {
      method: "POST", headers: { "X-Reauth-Password": encodeURIComponent(adminPW) },
      body: JSON.stringify({ username, password: initial }),
    }), { username, initial, adminPW });
    await page.goto(base + "/login");
    await page.fill("#user", username);
    await page.fill("#pw", initial);
    await page.click("#doLogin");
    if (creator) {
      await page.fill("#opw_cur", initial);
      await page.fill("#opw_new", pw);
      await page.fill("#opw_new2", pw);
      await page.press("#opw_new2", "Enter");
    }
    await page.fill("#mpw", mpw);
    await page.fill("#mpw2", mpw);
    await page.click("#doOnboard");
    await page.check("#kitSaved");
    await page.click("#goApp");
    async function unlock(password = mpw) {
      await page.fill("#unlock #mpw", password);
      await page.click("#ulock");
      await page.waitForSelector("#vaultui:not([hidden])");
    }
    await unlock();
    async function confirm(action) {
      await Promise.all([action, (async () => {
        await page.fill("#reauthValue", pw);
        await page.press("#reauthValue", "Enter");
      })()]);
    }
    return { page, unlock, confirm };
  }
  const admin = await join("admin");
  const holder = await join("holder", admin.page);
  const owner = await join("owner", admin.page);
  const p = owner.page;
  await p.click('[data-nav="vault:create"]:visible');
  await p.fill("#stitle", "Vor der Migration");
  await p.fill("#suser", "Test");
  const storedPassword = generate();
  await p.fill("#spw", storedPassword);
  await p.click("#screate");
  const entry = p.getByText("Vor der Migration", { exact: true }).first();
  await entry.waitFor();
  const escrowKey = await admin.page.evaluate(async pw => {
    const headers = { "X-Reauth-Password": encodeURIComponent(pw) };
    await api("/api/admin/tenant/recovery", { method: "POST", headers, body: JSON.stringify({
      recovery_mode: "admin_escrow", confirm: "MIGRATE",
    }) });
    const people = (await api("/api/users/public-keys")).filter(x => ["admin", "holder"].includes(x.username));
    const key = createEscrowKey(2, people.map(x => ({ id: x.user_id, public_key_b64: x.public_key_b64 })));
    await api("/api/admin/tenant/escrow-pubkey", { method: "POST", body: JSON.stringify({ ...key, reauth_password: pw }) });
    return key.public_key_b64;
  }, adminPW);
  const fingerprint = createHash("sha256").update(Buffer.from(escrowKey, "base64")).digest("hex").toUpperCase();
  await openRecovery(admin.page);
  await admin.page.waitForFunction(() => document.querySelector("#rec_waiting").textContent === "1");
  assert.match(await admin.page.textContent("#rec_status"), /Zustimmungen offen/);
  assert.match(await admin.page.textContent("#rec_available"), /1 von 2/);
  await holder.confirm(holder.page.evaluate(async () => {
    const { shares } = await api("/api/vault/escrow-shares");
    await answerShare(shares.find(s => s.waiting), true);
  }));
  await p.reload();
  await owner.unlock();
  await p.click("#escrowDeposit [data-action]");
  assert.equal((await p.textContent("dialog [data-now]")).replaceAll(" ", ""), fingerprint);
  await p.check("#keyDlgOk");
  await owner.confirm(p.click("dialog.key-dialog .btn-accent"));
  await p.waitForFunction(() => vault.me.kit_pending === false);
  assert.equal(await p.evaluate(async () => !!(await api("/api/vault/keys")).recovery_salt_b64), false);

  // The old key leaves memory before the real request and share release.
  await p.reload();
  await p.waitForSelector("#unlock #mpw");
  const replacement = generate();
  await owner.confirm(p.evaluate(password => requestAdminRecovery(password), replacement));
  const request = await p.evaluate(() => api("/api/vault/recovery"));
  await admin.confirm(admin.page.evaluate(async pub => {
    const { items } = await api("/api/admin/recovery");
    const q = items.find(x => x.public_key_b64 === pub && x.can_approve);
    if (!q) throw new Error("request missing");
    await postConfirmed("/api/admin/recovery/" + q.user_id + "/approve", { public_key_b64: pub });
  }, request.public_key_b64));
  await holder.confirm(holder.page.evaluate(async pub => {
    const { cases } = await api("/api/vault/escrow-shares");
    const c = cases.find(x => x.check_key_b64 === pub);
    if (!c) throw new Error("share request missing");
    await releaseEscrowShare(c);
  }, request.public_key_b64));
  await admin.confirm(admin.page.evaluate(async () => {
    const { items } = await api("/api/admin/recovery");
    await completeAdminRecovery(items.find(x => x.can_open));
  }));
  await owner.confirm(p.evaluate(password => finishAdminRecovery(password), replacement));
  await p.reload();
  await owner.unlock(replacement);
  await entry.waitFor();
  assert.ok(await p.evaluate(async expected => {
    const { id } = (await api("/api/secrets")).items[0];
    const { payload } = await decryptSecret(id, await api("/api/secrets/" + id));
    return payload.password === expected;
  }, storedPassword));
  await admin.page.click("#rec_refresh");
  await admin.page.waitForFunction(() => document.querySelector("#rec_deposited").textContent === "1 von 3");
  assert.equal(await admin.page.textContent("#rec_missing"), "2");
  assert.equal(await admin.page.textContent("#rec_waiting"), "0");
  assert.match(await admin.page.textContent("#rec_available"), /2 von 2/);
  const stats = await admin.page.evaluate(() => api("/api/admin/tenant/escrow"));
  assert.deepEqual([stats.deposited, stats.outdated, stats.available, stats.waiting.length, stats.blocked_kits], [1, 2, 2, 0, 2]);
});
