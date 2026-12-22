/* Keeps the vault key for a short time after the popup has closed.
 *
 * storage.session lives in browser memory only: it is never written to disk,
 * is gone after a browser restart, and is not readable by content scripts or
 * websites. background.js removes the entry when the time is up or the
 * workstation is locked; load() checks the age again in case that was missed
 * (for example during standby). */
(function (root) {
  const ITEM = "unlockedKey"; // also used in background.js
  const ALARM = "tv-key-expiry"; // also used in background.js
  const MAX_SECONDS = 300;

  /** The company policy may shorten the time, never extend it. */
  const windowSeconds = (idleSeconds) => Math.min(idleSeconds, MAX_SECONDS);
  const available = (api) => !!(api.storage?.session && api.alarms);

  async function save(api, { sk, owner, idleSeconds, now = Date.now() }) {
    if (!available(api)) return;
    // Alarm first: without it the key must not be stored.
    await api.alarms.create(ALARM, { when: now + windowSeconds(idleSeconds) * 1000 });
    await api.storage.session.set({ [ITEM]: { sk: Array.from(sk), owner, savedAt: now } });
  }

  async function clear(api) {
    if (!available(api)) return;
    await api.storage.session.remove(ITEM);
    await api.alarms.clear(ALARM);
  }

  /** Returns the key only for the same server and account and within the time. */
  async function load(api, { owner, idleSeconds, now = Date.now() }) {
    if (!available(api)) return null;
    const item = (await api.storage.session.get(ITEM))[ITEM];
    if (!item) return null;
    const age = now - item.savedAt;
    if (item.owner !== owner || !(age >= 0 && age < windowSeconds(idleSeconds) * 1000)) {
      await clear(api);
      return null;
    }
    return new Uint8Array(item.sk);
  }

  root.TVKeySession = { save, load, clear, windowSeconds };
})(globalThis);
