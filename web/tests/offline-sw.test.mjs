import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const source = fs.readFileSync(new URL("../static/sw.js", import.meta.url), "utf8");

test("network-first security scripts do not replace the matching offline shell", async () => {
  const handlers = new Map();
  const cached = new Map([
    ["/app.js", "old app"],
    ["/offline-store.js", "old store"],
    ["/offline-hardware.js", "old hardware"],
  ]);
  let online = true;
  const self = {
    location: { pathname: "/sw.js", origin: "http://localhost" },
    addEventListener(type, handler) { handlers.set(type, handler); },
  };
  const caches = {
    async match(req) {
      const path = new URL(req.url || req, "http://localhost").pathname;
      return cached.has(path) ? new Response(cached.get(path)) : undefined;
    },
    async open() {
      return {
        async put(req, response) {
          cached.set(new URL(req.url).pathname, await response.text());
        },
      };
    },
  };
  vm.runInNewContext(source, {
    self, caches, URL, Response,
    fetch: async (req, options) => {
      assert.equal(options.cache, "no-store");
      if (!online) throw new Error("offline");
      return new Response(`new ${new URL(req.url).pathname}`);
    },
  });
  async function fetchThroughWorker(path) {
    let response;
    handlers.get("fetch")({
      request: { url: `http://localhost${path}`, method: "GET", mode: "cors" },
      respondWith(promise) { response = promise; },
    });
    return (await response).text();
  }
  for (const [path, oldValue] of cached) {
    assert.equal(await fetchThroughWorker(path), `new ${path}`);
    assert.equal(cached.get(path), oldValue);
  }
  online = false;
  for (const [path, oldValue] of cached) assert.equal(await fetchThroughWorker(path), oldValue);
});

test("an old copy of a script does not answer for the versioned address", async () => {
  const handlers = new Map();
  const added = [];
  const cached = new Map([["/cryptocore.js", "old"]]); // left by the version before the update
  const key = (req) => { const u = new URL(req.url || req, "http://localhost"); return u.pathname + u.search; };
  const self = { location: { pathname: "/sw.js", origin: "http://localhost" }, addEventListener: (t, h) => handlers.set(t, h), skipWaiting() {} };
  const caches = {
    match: async (req) => (cached.has(key(req)) ? new Response(cached.get(key(req))) : undefined),
    open: async () => ({ addAll: async (list) => added.push(...list), put: async (req, res) => cached.set(key(req), await res.text()) }),
  };
  vm.runInNewContext(source.replaceAll("__TV_ASSETS__", "abc"), { self, caches, URL, Response, fetch: async () => new Response("new") });
  let response;
  handlers.get("fetch")({
    request: { url: "http://localhost/cryptocore.js?v=abc", method: "GET", mode: "cors" },
    respondWith(p) { response = p; },
  });
  assert.equal(await (await response).text(), "new");
  let done;
  handlers.get("install")({ waitUntil(p) { done = p; } });
  await done;
  assert.ok(added.includes("/cryptocore.js?v=abc") && added.includes("/"));
  assert.ok(added.filter((p) => /\.(js|css)/.test(p)).every((p) => p.endsWith("?v=abc")));
});
