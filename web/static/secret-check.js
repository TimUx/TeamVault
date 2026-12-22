/* Local checks of decrypted secrets: weak, reused, old or expiring. No network. */
(function (root) {
  const DAY = 24 * 60 * 60 * 1000;
  const OLD_DAYS = 365;
  const EXPIRY_NOTICE_DAYS = 14;
  const MIN_BITS = 55;
  const WORD_BITS = 10;
  const COVERED = "\u0000";
  const SEQUENCES = "abcdefghijklmnopqrstuvwxyz 01234567890 qwertzuiop asdfghjkl yxcvbnm qwertyuiop zxcvbnm";
  const LEET = { "@": "a", 4: "a", 0: "o", 1: "i", "!": "i", 3: "e", 5: "s", $: "s", 7: "t" };
  // Same words as internal/auth/password/common-words.txt, longest first.
  const COMMON_WORDS = ("administrator sonnenschein deutschland donnerstag prinzessin willkommen anmeldung frankfurt fruehling microsoft september stuttgart teamvault baseball benutzer changeme computer december dezember dienstag dortmund february football frühling fussball hannover iloveyou internet kennwort mittwoch muenchen november password passwort princess standard starwars sunshine superman andreas company default februar freedom freitag germany hamburg january letmein michael münchen october oktober pokemon samstag schalke sonntag trustno welcome windows august autumn batman bayern berlin daniel dragon ficken friday geheim google herbst januar master monday monkey montag office passwd qwerty qwertz schatz secret server shadow sommer spring stefan summer sunday tester thomas tresor winter admin april buero firma hallo hello jesus koeln liebe linux login maerz march sonne start vault abcd asdf demo fuck juli juni köln love märz root test user yxcv zxcv").split(" ");

  /** The part a password consists of when it is repeated. */
  function repeatedUnit(s) {
    for (let p = 1; p * 2 <= s.length; p++) {
      if (s.every((c, i) => i < p || c === s[i - p])) return s.slice(0, p);
    }
    return s;
  }

  /** Leaves out characters that only continue a run or sequence: "aaaa1234" → 2. */
  function informativeLength(s) {
    let count = 0;
    s.forEach((c, i) => {
      if (c === COVERED) return;
      const prev = s[i - 1];
      if (i && prev !== COVERED) {
        if (prev === c) return;
        if (/^[a-z0-9]{2}$/.test(prev + c) && SEQUENCES.includes(prev + c) &&
          (i < 2 || SEQUENCES.includes(s[i - 2] + prev + c))) return;
      }
      count++;
    });
    return count;
  }

  /**
   * Rough upper estimate in bits. Common words, names of the account, years,
   * repetitions and keyboard sequences count little. The server has the same
   * estimate in internal/auth/password/strength.go.
   */
  function estimateBits(pw, names = []) {
    const raw = String(pw || "");
    const pool = (/[a-z]/.test(raw) ? 26 : 0) + (/[A-Z]/.test(raw) ? 26 : 0) +
      (/[0-9]/.test(raw) ? 10 : 0) + (/[^a-zA-Z0-9]/.test(raw) ? 33 : 0);
    if (!pool) return 0;
    const text = repeatedUnit([...raw].map((c) => c.toLowerCase()));
    const leet = text.map((c) => LEET[c] || c);
    let found = 0;
    const hide = (at, len) => {
      for (let i = at; i < at + len; i++) text[i] = leet[i] = COVERED;
      found++;
    };
    const own = names.flatMap((n) => String(n || "").toLowerCase().split(/[^\p{L}\p{Nd}]+/u)).filter((w) => [...w].length >= 4);
    for (const word of [...own, ...COMMON_WORDS]) {
      const len = [...word].length;
      for (let i = 0; i + len <= text.length; i++) {
        if (text.slice(i, i + len).join("") === word || leet.slice(i, i + len).join("") === word) hide(i, len);
      }
    }
    for (let i = 0; i + 4 <= text.length; i++) {
      if (/^(19|20)[0-9]{2}$/.test(text.slice(i, i + 4).join(""))) hide(i, 4);
    }
    return informativeLength(text) * Math.log2(pool) + found * WORD_BITS;
  }

  function isWeak(pw, names) {
    const text = String(pw || "");
    return !!text && (text.length < 10 || estimateBits(text, names) < MIN_BITS);
  }

  /** What to show while somebody types a password; null for an empty field. */
  function strength(pw, names) {
    if (!pw) return null;
    if (isWeak(pw, names)) return { level: 1, text: "schwach" };
    return estimateBits(pw, names) < 80 ? { level: 2, text: "mittel" } : { level: 3, text: "stark" };
  }

  /** Whole days until the last valid day; negative once it has passed. */
  function daysUntil(date, now) {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(date || "").trim());
    if (!m) return null;
    const today = new Date(now);
    const end = Date.UTC(+m[1], +m[2] - 1, +m[3]);
    if (new Date(end).toISOString().slice(0, 10) !== m[0]) return null;
    return Math.round((end - Date.UTC(today.getFullYear(), today.getMonth(), today.getDate())) / DAY);
  }

  function expiryOf(payload) {
    return ((payload && payload.extra) || []).find((e) => e.type === "expiry")?.value || "";
  }

  function expiryText(days) {
    if (days < 0) return days === -1 ? "gestern abgelaufen" : `seit ${-days} Tagen abgelaufen`;
    if (days === 0) return "läuft heute ab";
    return days === 1 ? "läuft morgen ab" : `läuft in ${days} Tagen ab`;
  }

  /** items: [{ id, title, payload, updated_at }] → only entries with findings, expiring first. */
  function check(items, now = Date.now(), leaked = new Set()) {
    const uses = new Map();
    for (const it of items) {
      const pw = it.payload?.password;
      if (pw) uses.set(pw, (uses.get(pw) || 0) + 1);
    }
    const out = [];
    for (const it of items) {
      const pw = it.payload?.password || "";
      const findings = [];
      const days = daysUntil(expiryOf(it.payload), now);
      if (days !== null && days <= EXPIRY_NOTICE_DAYS) findings.push({ kind: "expiry", days, text: expiryText(days) });
      if (leaked.has(pw)) findings.push({ kind: "leaked", text: "in einem Datenleck enthalten" });
      if (isWeak(pw)) findings.push({ kind: "weak", text: "schwaches Passwort" });
      if (uses.get(pw) > 1) findings.push({ kind: "reused", text: `gleiches Passwort in ${uses.get(pw)} Einträgen` });
      const age = it.updated_at ? (now - Date.parse(it.updated_at)) / DAY : 0;
      if (pw && age > OLD_DAYS) findings.push({ kind: "old", text: "seit über einem Jahr nicht geändert" });
      if (findings.length) out.push({ id: it.id, title: it.title, findings });
    }
    const rank = (r) => (r.findings[0].kind === "expiry" ? r.findings[0].days - 1e6 : -r.findings.length);
    return out.sort((a, b) => rank(a) - rank(b) || String(a.title).localeCompare(String(b.title), "de"));
  }

  /**
   * Which of the passwords are in the leak list. lookup(prefix) returns the
   * rest of all leaked hashes with this start; it never gets the full hash.
   */
  async function findLeaked(passwords, lookup, concurrency = 4) {
    const byPrefix = new Map();
    for (const pw of new Set(passwords)) {
      if (!pw) continue;
      const sum = new Uint8Array(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(pw)));
      const hash = [...sum].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
      const prefix = hash.slice(0, 5);
      if (!byPrefix.has(prefix)) byPrefix.set(prefix, []);
      byPrefix.get(prefix).push([hash.slice(5), pw]);
    }
    const leaked = new Set();
    const queue = [...byPrefix];
    await Promise.all(Array.from({ length: concurrency }, async () => {
      while (queue.length) {
        const [prefix, entries] = queue.pop();
        const found = new Set(await lookup(prefix));
        for (const [rest, pw] of entries) if (found.has(rest)) leaked.add(pw);
      }
    }));
    return leaked;
  }

  root.TVSecretCheck = { check, findLeaked, daysUntil, expiryOf, expiryText, estimateBits, isWeak, strength, EXPIRY_NOTICE_DAYS };
})(typeof window !== "undefined" ? window : globalThis);
