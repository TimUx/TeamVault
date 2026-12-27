// Run with node --test scripts/test-setup-login.mjs after installing Playwright.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import test from "node:test";

const { chromium } = createRequire(import.meta.url)("playwright");
const file = (name) => fileURLToPath(new URL("../web/static/" + name, import.meta.url));

async function openPage(t) {
  const browser = await chromium.launch({ executablePath: process.env.TV_BROWSER_EXECUTABLE || undefined });
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  await page.route("https://test.invalid/*", (route) => route.fulfill({
    contentType: "text/html", body: "<!doctype html><main></main>",
  }));
  await page.goto("https://test.invalid/");
  await page.addStyleTag({ path: file("styles.css") });
  for (const name of ["secret-check.js", "js/core.js", "js/pages.js"]) {
    await page.addScriptTag({ path: file(name) });
  }
  return page;
}

test("wizard moves focus and explains invalid fields on the current step", async (t) => {
  const page = await openPage(t);
  await page.evaluate(() => renderWizard(document.querySelector("main")));
  async function next() {
    await page.locator("#panel .btn-accent").press("Enter");
  }
  for (const step of [1, 2, 3]) {
    assert.equal(await page.locator("h1:focus").count(), 1);
    assert.ok((await page.locator('[aria-current="step"]').innerText()).startsWith(step + "."));
    await next();
  }
  assert.equal(await page.locator("#tname:focus[aria-invalid=true]").count(), 1);
  assert.equal(await page.locator("#tname").getAttribute("aria-describedby"), "err");
  await page.fill("#tname", "Nord");
  await page.fill("#tslug", "Nord West");
  await next();
  assert.equal(await page.locator("#tslug:focus").count(), 1);
  await page.fill("#tslug", "nord");
  const password = "Tk7#wQz-Lx92mRb4";
  await page.fill("#pw", password);
  await next();
  assert.equal(await page.locator("#pw2:focus").count(), 1);
  await page.fill("#pw2", password);
  await next();
  await page.fill("#mem", "1");
  await next();
  assert.equal(await page.locator("#mem:focus[aria-invalid=true]").count(), 1);
  await page.fill("#mem", "19456");
  await next();
  await next();
  assert.equal((await page.locator("#sum").innerText()).includes(password), false);
  await next();
  assert.equal(await page.locator("#setup_token:focus[aria-invalid=true]").count(), 1);
});

test("input borders contrast with field and panel in both themes", async (t) => {
  const page = await openPage(t);
  await page.evaluate(() => renderWizard(document.querySelector("main")));
  await page.click("#panel button");
  for (const theme of ["light", "dark"]) {
    const contrasts = await page.evaluate((theme) => {
      document.documentElement.dataset.theme = theme;
      const luminance = (color) => color.match(/\d+/g).slice(0, 3).reduce((sum, channel, i) => {
        const c = Number(channel) / 255;
        const linear = c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
        return sum + linear * [0.2126, 0.7152, 0.0722][i];
      }, 0);
      const field = getComputedStyle(document.querySelector("#dsn"));
      const border = luminance(field.borderTopColor);
      return [field.backgroundColor, getComputedStyle(document.querySelector("#panel")).backgroundColor]
        .map(luminance).map((bg) => (Math.max(bg, border) + .05) / (Math.min(bg, border) + .05));
    }, theme);
    assert.ok(contrasts.every((value) => value >= 3), theme + " " + contrasts.join(", "));
  }
});

test("login only offers authenticated choices, then moves to 2FA", async (t) => {
  const page = await openPage(t);
  await page.evaluate(() => {
    localStorage.setItem("tv-login-org", "stale");
    window.requests = [];
    window.api = async (path, opts) => {
      if (path === "/api/auth/options") return { several_tenants: true, sso: [] };
      if (path !== "/api/auth/login") return {};
      window.requests.push(JSON.parse(opts.body));
      if (window.requests.length === 1) return {
        needs_tenant: true, login_token: "select",
        tenants: [{ name: "Nord", slug: "nord" }, { name: "West", slug: "west" }],
      };
      return { needs_totp: true, login_token: "verify" };
    };
    renderLogin(document.querySelector("main"));
  });
  assert.equal(await page.locator("#orgBox").isHidden(), true);
  assert.equal(await page.locator("#slug option").count(), 0);
  await page.fill("#user", "anna");
  await page.fill("#pw", "synthetic");
  await page.click("#doLogin");
  await page.waitForSelector("#slug:focus");
  assert.equal(await page.inputValue("#pw"), "");
  assert.equal(await page.evaluate(() => window.requests[0].tenant_slug), "");
  assert.deepEqual(await page.locator("#slug option").evaluateAll((opts) => opts.map(o => o.value)), ["nord", "west"]);
  await page.selectOption("#slug", "west");
  await page.click("#loginStepTenant button[type=submit]");
  await page.waitForSelector("#loginTotp0");
  assert.deepEqual(await page.evaluate(() => window.requests[1]), { login_token: "select", tenant_slug: "west" });
});

test("a separate directory accepts only an explicitly entered organization", async (t) => {
  const page = await openPage(t);
  await page.evaluate(() => {
    localStorage.setItem("tv-login-org", "stale");
    window.api = async (path, opts) => {
      if (path === "/api/auth/options") return { several_tenants: true, directory_hint: true, sso: [] };
      if (path !== "/api/auth/login") return {};
      window.selection = JSON.parse(opts.body).tenant_slug;
      return { needs_totp: true, login_token: "verify" };
    };
    renderLogin(document.querySelector("main"));
  });
  await page.click("#orgBox summary");
  assert.equal(await page.inputValue("#org"), "");
  await page.fill("#org", "Nord");
  await page.click("#doLogin");
  await page.waitForSelector("#loginTotp0");
  assert.equal(await page.evaluate(() => window.selection), "nord");
  assert.equal(await page.locator("#slug option").count(), 0);
});
