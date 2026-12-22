// Service worker — never reads vault keys. The popup may leave the key in
// storage.session (memory only) for a short time, see lib/tv-key-session.js;
// this file only deletes it.
// Chrome/Edge: MV3 service_worker (this file). Firefox: same MV3 background;
// load via about:debugging → Temporary Add-on → manifest.json.
const api = typeof browser !== "undefined" ? browser : chrome;
api.runtime.onInstalled.addListener(() => {
  /* installed */
});

// Company policy: a copied password is removed from the clipboard after a few
// seconds, even if the popup has been closed meanwhile. Only the period is
// passed here, never the password.
let clearTimer = null;
let keepAlive = null;

async function scheduleClipboardClear(seconds) {
  if (api.offscreen) {
    try {
      await api.offscreen.createDocument({
        url: "offscreen.html",
        reasons: ["CLIPBOARD"],
        justification: "Clear a copied password from the clipboard",
      });
    } catch (e) {
      // Still open from the previous copy: its timer is simply restarted.
      if (!/single offscreen/i.test(e.message)) throw e;
    }
    await api.runtime.sendMessage({ type: "tv-offscreen-clear", seconds });
    return;
  }
  // Firefox: the background page can write to the clipboard itself, but is
  // unloaded after 30 s without extension activity.
  clearTimeout(clearTimer);
  clearInterval(keepAlive);
  keepAlive = setInterval(() => api.runtime.getPlatformInfo(), 10000);
  clearTimer = setTimeout(async () => {
    clearInterval(keepAlive);
    await navigator.clipboard.writeText("");
  }, seconds * 1000);
}

api.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type !== "tv-clear-clipboard") return false;
  scheduleClipboardClear(msg.seconds).then(
    () => sendResponse({ ok: true }),
    (e) => sendResponse({ ok: false, error: e.message })
  );
  return true;
});

// Names as in lib/tv-key-session.js.
const forgetKey = () => api.storage.session.remove("unlockedKey");
api.alarms?.onAlarm.addListener((alarm) => {
  if (alarm.name === "tv-key-expiry") return forgetKey();
});
// Firefox does not report a locked workstation; there the time limit applies.
api.idle?.onStateChanged.addListener((state) => {
  if (state === "locked") return forgetKey();
});
