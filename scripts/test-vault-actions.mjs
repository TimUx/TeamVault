import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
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
  p.once("dialog", dialog => dialog.accept("backup"));
  await p.click("#sExportOne");
  await p.waitForSelector("#bak_pw:focus");
  await p.click('dialog button[type="button"]');
  await p.click("#sdetailClose");
  await p.locator('[data-nav="vault:backup"]:visible').first().click();
  await p.click("#bak_create");
  await p.waitForSelector("#bak_pw:focus");
  await fill({ bak_pw: "short", bak_pw2: "short" });
  await p.press("#bak_pw2", "Enter");
  await p.waitForSelector('#bak_pw[aria-invalid="true"]:focus');
  await p.keyboard.press("Escape");
  assert.equal(downloads, 1);
  await p.click('[data-panel-group="backup"] [data-panel-tab="restore"]');
  await p.setInputFiles("#bak_file", { name: "test.tvbak", mimeType: "application/json", buffer: Buffer.from(raw) });
  await fill({ bak_restore_pw: backup });
  p.once("dialog", dialog => dialog.accept());
  await p.click("#bak_restore");
  await p.waitForFunction(() => document.getElementById("bak_restore_pw").value === "");
  assert.equal(await p.textContent("#bak_ok"), "1 Eintrag importiert");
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
