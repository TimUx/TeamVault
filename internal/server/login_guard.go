package server

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

const (
	guardFreeAttempts = 5 // before the first wait
	guardFirstWait    = 30 * time.Second
	guardMaxWait      = 15 * time.Minute
	guardForget       = 24 * time.Hour
	guardKnownIPs     = 5
	guardMaxEntries   = 10_000
)

type guardEntry struct {
	failures int
	last     time.Time
	until    time.Time
}

// failureNotice is what the owner of the account is told at the next login.
type failureNotice struct {
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
}

// loginGuard slows down guessing against one account, no matter from how many
// addresses. An address the account has signed in from is counted separately, so
// that a stranger cannot keep the owner out by failing on purpose.
type loginGuard struct {
	mu      sync.Mutex
	path    string
	entries map[string]guardEntry
	known   map[string][]string // account → addresses
	notices map[store.UserID]failureNotice
	now     func() time.Time
}

func newLoginGuard(path string) *loginGuard {
	g := &loginGuard{
		path: path, entries: map[string]guardEntry{}, known: map[string][]string{},
		notices: map[store.UserID]failureNotice{}, now: time.Now,
	}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &g.notices)
		if g.notices == nil {
			g.notices = map[store.UserID]failureNotice{}
		}
	}
	return g
}

// guardKey names an account, existing or not: unknown names must wait as well,
// or the wait would show which names exist.
func guardKey(tenant store.TenantID, username string) string {
	return string(tenant) + "/" + strings.ToLower(strings.TrimSpace(username))
}

func (g *loginGuard) entryKey(account, ip string) string {
	if slices.Contains(g.known[account], ip) {
		return account + "\x00" + ip
	}
	return account
}

func (g *loginGuard) wait(account, ip string) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return max(0, g.entries[g.entryKey(account, ip)].until.Sub(g.now()))
}

// failed counts one wrong password or code. u is nil for unknown names.
func (g *loginGuard) failed(account, ip string, u *store.UserRecord) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	key := g.entryKey(account, ip)
	e := g.entries[key]
	if now.Sub(e.last) > guardForget {
		e = guardEntry{}
	}
	e.failures++
	e.last = now
	if over := e.failures - guardFreeAttempts; over >= 0 {
		e.until = now.Add(min(guardMaxWait, guardFirstWait<<min(over, 10)))
	}
	if len(g.entries) >= guardMaxEntries {
		g.prune(now)
	}
	g.entries[key] = e
	if u != nil {
		n := g.notices[u.ID]
		n.Count++
		n.Last = now.UTC()
		g.notices[u.ID] = n
		g.save()
	}
}

// prune drops what no longer makes anybody wait, then arbitrary entries.
func (g *loginGuard) prune(now time.Time) {
	for k, e := range g.entries {
		if now.After(e.until) {
			delete(g.entries, k)
		}
	}
	for k := range g.entries {
		if len(g.entries) < guardMaxEntries {
			return
		}
		delete(g.entries, k)
	}
}

// succeeded ends the wait and returns the failures since the previous login.
func (g *loginGuard) succeeded(account, ip string, u *store.UserRecord) (int, time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	// A stranger's failures stay counted: they go on guessing.
	delete(g.entries, account+"\x00"+ip)
	if e := g.entries[account]; e.failures < guardFreeAttempts {
		delete(g.entries, account)
	}
	if ips := g.known[account]; !slices.Contains(ips, ip) {
		g.known[account] = append(ips, ip)[max(0, len(ips)+1-guardKnownIPs):]
	}
	n, ok := g.notices[u.ID]
	if ok {
		delete(g.notices, u.ID)
		g.save()
	}
	return n.Count, n.Last
}

// clear is for an admin who has set a new password.
func (g *loginGuard) clear(u *store.UserRecord) {
	g.mu.Lock()
	defer g.mu.Unlock()
	account := guardKey(u.TenantID, u.Username)
	for k := range g.entries {
		if k == account || strings.HasPrefix(k, account+"\x00") {
			delete(g.entries, k)
		}
	}
}

func (g *loginGuard) save() {
	raw, err := json.Marshal(g.notices)
	if err != nil {
		return
	}
	tmp := g.path + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, g.path)
	}
}

func writeLoginWait(w http.ResponseWriter, wait time.Duration) {
	secs := int(math.Ceil(wait.Seconds()))
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	text := fmt.Sprintf("%d Sekunden", secs)
	if secs == 1 {
		text = "1 Sekunde"
	}
	if secs > 90 {
		text = fmt.Sprintf("%d Minuten", (secs+59)/60)
	}
	writeJSON(w, http.StatusTooManyRequests, map[string]any{
		"error": "Zu viele fehlgeschlagene Anmeldungen. Bitte in " + text + " erneut versuchen.",
		"code":  "login_wait", "retry_after": secs,
	})
}
