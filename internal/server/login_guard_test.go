package server

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

func TestLoginGuard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "failures.json")
	now := time.Now()
	g := newLoginGuard(path)
	g.now = func() time.Time { return now }
	u := &store.UserRecord{ID: "u1", TenantID: "t", Username: "Anna"}
	key := guardKey(u.TenantID, " anna")
	g.succeeded(key, "office", u)

	for i := 1; i < guardFreeAttempts; i++ {
		g.failed(key, "evil", u)
	}
	if w := g.wait(key, "evil2"); w != 0 {
		t.Fatalf("waits too early: %v", w)
	}
	want := guardFirstWait
	for i := 0; i < 20; i++ {
		g.failed(key, "evil", u)
		if w := g.wait(key, "evil2"); w != want {
			t.Fatalf("failure %d: wait %v, want %v", i, w, want)
		}
		now = now.Add(want)
		if g.wait(key, "evil") != 0 {
			t.Fatal("wait does not end")
		}
		want = min(want*2, guardMaxWait)
	}
	g.failed(key, "evil", u)
	if g.wait(key, "office") != 0 {
		t.Fatal("a stranger keeps the owner out")
	}
	// The owner learns about it, also after a restart, and only once.
	g = newLoginGuard(path)
	if n, last := g.succeeded(key, "office", u); n != guardFreeAttempts+20 || last.IsZero() {
		t.Fatalf("notice: %d %v", n, last)
	}
	if n, _ := g.succeeded(key, "office", u); n != 0 {
		t.Fatalf("notice repeated: %d", n)
	}
	// Known addresses have to wait as well once they fail themselves.
	for i := 0; i < guardFreeAttempts; i++ {
		g.failed(key, "office", u)
	}
	if g.wait(key, "office") == 0 || g.wait(key, "elsewhere") != 0 {
		t.Fatal("known address is not counted on its own")
	}
	g.clear(u)
	if g.wait(key, "office") != 0 {
		t.Fatal("not cleared")
	}
}
