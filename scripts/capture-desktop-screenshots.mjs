#!/usr/bin/env node
/**
 * Capture the desktop app screenshots for docs/ and /help.
 *
 * Renders the real desktop frontend (clients/desktop/frontend) in Chromium
 * with a mocked Go backend and synthetic demo data: no server, no vault and
 * no WebKitGTK/WebView2 needed.
 *
 * Usage: node scripts/capture-desktop-screenshots.mjs
 */
import fs from "fs";
import http from "http";
import path from "path";
import { fileURLToPath } from "url";
import { chromium } from "playwright";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const FRONTEND = path.join(ROOT, "clients", "desktop", "frontend");
const OUT = [path.join(ROOT, "docs", "images"), path.join(ROOT, "web", "static", "help", "img")];
const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml" };

function mockBackend() {
  const state = (window.demo = { reachable: true });
  const secrets = [
    { id: "s1", title: "Produktions-Datenbank", visibility: "shared", is_owner: false, owner: "anna.mueller", favorite: true, tags: ["infra", "datenbank"] },
    { id: "s2", title: "Cloud-Konsole", visibility: "shared", is_owner: true, owner: "demo-user", favorite: true, tags: ["cloud"] },
    { id: "s3", title: "Git-Server", visibility: "shared", is_owner: true, owner: "demo-user", favorite: false, tags: ["dev"] },
    { id: "s4", title: "VPN-Zugang", visibility: "private", is_owner: true, owner: "demo-user", favorite: false, tags: ["infra"] },
  ].map((s) => ({ ...s, has_access: true }));
  const online = () => {
    if (!state.reachable) {
      throw { code: "unreachable", message: "Der Server vault.example.com ist nicht erreichbar. Bitte Netzwerk bzw. VPN prüfen." };
    }
  };
  const backend = {
    GetSettings: () => ({ server_url: "https://vault.example.com", tenant_slug: "demo", username: "demo-user" }),
    SaveSettings: () => {},
    OfflineInfo: () => ({ available: false, message: "Auf diesem Gerät ist keine Offline-Kopie für dieses Konto vorhanden." }),
    CheckForUpdate: () => state.update || null,
    Connect: () => {},
    CheckServer: online,
    CurrentUser: () => ({ username: "demo-user", tenant_slug: "demo" }),
    ClientPolicy: () => ({
      unlock_idle_seconds: 300, clipboard_clear_seconds: 12, offline_retention_days: 30,
      lock_on_minimize: true, lock_on_screen_lock: true, block_printing: true,
    }),
    Unlock: () => ({ offline: false }),
    Lock: () => {},
    Activity: () => {},
    ListSecrets: () => secrets,
    GetSecret: (id) => ({
      ...secrets.find((s) => s.id === id),
      body: {
        username: "svc-demo",
        password: "demo-secret-pw!",
        urls: ["https://db.demo-app.example"],
        tags: ["infra", "datenbank"],
        notes: "Demo-Eintrag",
      },
    }),
    GetAppearancePreferences: () => ({}),
    Platform: () => "windows",
    IsAutostartEnabled: () => false,
  };
  const App = {};
  for (const name of Object.keys(backend)) App[name] = async (...args) => backend[name](...args);
  window.go = { main: { App } };
  window.runtime = { EventsOn: () => {} };
}

const server = http.createServer((req, res) => {
  const file = path.join(FRONTEND, path.basename(req.url === "/" ? "index.html" : req.url));
  if (!fs.existsSync(file)) return void res.writeHead(404).end();
  res.writeHead(200, { "Content-Type": MIME[path.extname(file)] || "application/octet-stream" }).end(fs.readFileSync(file));
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));

const launch = { headless: true };
if (process.env.TV_BROWSER_EXECUTABLE) launch.executablePath = process.env.TV_BROWSER_EXECUTABLE;
if (process.env.TV_BROWSER_CHANNEL) launch.channel = process.env.TV_BROWSER_CHANNEL;
const browser = await chromium.launch(launch);
try {
  const page = await browser.newPage({ viewport: { width: 1100, height: 720 }, locale: "de-DE", colorScheme: "light" });
  const shot = async (name) => {
    await page.waitForTimeout(300);
    const png = await page.screenshot();
    for (const dir of OUT) fs.writeFileSync(path.join(dir, name), png);
    console.log("  →", name);
  };
  await page.addInitScript(mockBackend);
  await page.goto(`http://127.0.0.1:${server.address().port}/`);

  await page.evaluate(() => { window.demo.reachable = false; });
  await page.click("#cConnect");
  await page.waitForSelector("#cError:visible");
  await shot("desktop-no-connection.png");

  await page.evaluate(() => {
    window.demo.reachable = true;
    window.demo.update = {
      current: "1.5.42", latest: "1.6.0", min: "1.6.0", update: true, required: true,
      download_url: "https://vault.example.com/downloads/teamvault-desktop-windows-amd64.exe",
    };
  });
  await page.click("#cConnect");
  await page.waitForSelector("#oDownload a");
  await shot("desktop-outdated.png");
  await page.evaluate(() => { window.demo.update = null; });
  await page.click("#oServer");

  await page.click("#cConnect");
  await page.waitForSelector("#uPass:visible");
  await page.fill("#uPass", "demo");
  await page.click("#uUnlock");
  await page.waitForSelector(".list-item");
  await page.click(".list-item");
  await page.waitForSelector("#vDetail .copy-icon-btn");
  await shot("help-desktop.png");

  await page.click("#vSettings");
  await page.waitForSelector("#sPolicy:visible");
  await page.locator("#sPolicy").scrollIntoViewIfNeeded();
  await shot("desktop-settings.png");
} finally {
  await browser.close();
  server.close();
}
