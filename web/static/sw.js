/* TeamVault PWA service worker — app shell only; never caches /api or /downloads. */
const TV_SW_BASE = (() => {
  const p = self.location.pathname;
  const marker = "/sw.js";
  const i = p.lastIndexOf(marker);
  return i >= 0 ? p.slice(0, i) : "";
})();

// The server fills in its version, so every release refreshes the offline shell.
const CACHE = "teamvault-shell-v48-__TV_VERSION__";
// Same value as in the page (see addAssetVersion): files of different versions
// never share an address, so they cannot be mixed.
const ASSETS = "?v=__TV_ASSETS__";
// Parts of the web app; they belong together with app.js.
const APP_PARTS = [
  "/js/core.js",
  "/js/payload.js",
  "/js/encrypted-export.js",
  "/js/keepass.js",
  "/js/vault.js",
  "/js/pages.js",
  "/js/app-shell.js",
  "/js/app-session.js",
  "/js/app-offline.js",
  "/js/app-account.js",
  "/js/app-secrets.js",
  "/js/app-detail.js",
  "/js/app-transfer.js",
  "/js/app-sharing.js",
  "/js/app-batch.js",
  "/js/app-directory.js",
  "/js/app-users.js",
  "/js/app-admin.js",
  "/js/app-recovery.js",
];
const NETWORK_FIRST = ["/styles.css", "/app.js", ...APP_PARTS, "/secret-check.js", "/offline-store.js", "/offline-hardware.js"].map((path) => TV_SW_BASE + path);
const PRECACHE = [
  "/",
  "/index.html",
  "/styles.css",
  "/app.js",
  ...APP_PARTS,
  "/cryptocore.js",
  "/import-parse.js",
  "/vault-io.js",
  "/secret-check.js",
  "/offline-store.js",
  "/offline-hardware.js",
  "/qrcode.js",
  "/sw-register.js",
  "/manifest.webmanifest",
  "/vendor/nacl-fast.min.js",
  "/vendor/argon2.umd.min.js",
  "/vendor/kdbxweb.min.js",
  "/vendor/openpgp.min.js",
  "/vendor/zip-core.min.js",
  "/vendor/secrets.min.js",
  "/icons/icon.svg",
].map((path) => TV_SW_BASE + path);
const VERSIONED = /\.(js|css)$/;

function isPrecachePath(pathname) {
  return PRECACHE.includes(pathname);
}

// Browsers reject redirected responses for navigations (e.g. cached
// /index.html → 301 /), so serve a fresh, non-redirected copy.
function navigationSafe(res) {
  if (!res || !res.redirected) return res;
  return res.blob().then((body) => new Response(body, {
    status: res.status,
    statusText: res.statusText,
    headers: res.headers,
  }));
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then((cache) => cache.addAll(PRECACHE.map((path) => (VERSIONED.test(path) ? path + ASSETS : path))))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith(TV_SW_BASE + "/api/")) return;
  if (TV_SW_BASE === "" && url.pathname.startsWith("/api/")) return;
  if (url.pathname.startsWith(TV_SW_BASE + "/downloads/")) return;
  if (TV_SW_BASE === "" && url.pathname.startsWith("/downloads/")) return;

  if (req.mode === "navigate") {
    event.respondWith(
      fetch(req, { cache: "no-store" }).catch(() => {
        const index = TV_SW_BASE + "/index.html";
        return caches
          .match(TV_SW_BASE + "/")
          .then((cached) => cached || caches.match(index))
          .then(navigationSafe);
      })
    );
    return;
  }

  if (!isPrecachePath(url.pathname)) return;

  event.respondWith(
    caches.match(req).then((cached) => {
      if (NETWORK_FIRST.includes(url.pathname)) {
        return fetch(req, { cache: "no-store" })
          .then((res) => {
            if (res && res.status === 200 && url.pathname === TV_SW_BASE + "/styles.css") {
              const copy = res.clone();
              caches.open(CACHE).then((cache) => cache.put(req, copy));
            }
            return res;
          })
          .catch(() => cached);
      }
      if (cached) return cached;
      return fetch(req, { cache: "no-store" }).then((res) => {
        if (!res || res.status !== 200) return res;
        const copy = res.clone();
        caches.open(CACHE).then((cache) => cache.put(req, copy));
        return res;
      });
    })
  );
});
