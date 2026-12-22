// Chrome/Edge only: empties the clipboard after the period set by the company
// policy. The popup is usually closed by then and a service worker has no
// clipboard access. No vault data ever reaches this page.
let clearTimer = null;

function clearClipboard() {
  // navigator.clipboard needs a focused page, which this one never is.
  document.addEventListener("copy", (ev) => {
    ev.preventDefault();
    ev.clipboardData.setData("text/plain", "");
  }, { once: true });
  document.execCommand("copy");
  window.close();
}

chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type !== "tv-offscreen-clear") return;
  clearTimeout(clearTimer);
  clearTimer = setTimeout(clearClipboard, msg.seconds * 1000);
});
