package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/store"
)

func TestDeleteByUserAndTenant(t *testing.T) {
	s := New(time.Hour)
	a := s.Create("usr_a", "ten_1", "alice", []string{"member"})
	b := s.Create("usr_b", "ten_1", "bob", []string{"member"})
	c := s.Create("usr_c", "ten_2", "cara", []string{"member"})
	if _, ok := s.Get(a.ID); !ok {
		t.Fatal("alice session missing")
	}
	s.DeleteByUser(store.UserID("usr_a"))
	if _, ok := s.Get(a.ID); ok {
		t.Fatal("alice session should be revoked")
	}
	if _, ok := s.Get(b.ID); !ok {
		t.Fatal("bob session should remain")
	}
	s.DeleteByTenant(store.TenantID("ten_1"))
	if _, ok := s.Get(b.ID); ok {
		t.Fatal("bob session should be revoked with tenant")
	}
	if _, ok := s.Get(c.ID); !ok {
		t.Fatal("cara in other tenant should remain")
	}
}

func TestIdleTimeout(t *testing.T) {
	s := New(time.Hour)
	s.SetIdle(50 * time.Millisecond)
	sess := s.Create("usr_a", "ten_1", "alice", []string{"member"})
	if _, ok := s.Get(sess.ID); !ok {
		t.Fatal("fresh session should be valid")
	}
	time.Sleep(80 * time.Millisecond)
	if _, ok := s.Get(sess.ID); ok {
		t.Fatal("idle session should expire")
	}
}

func TestFileKeepsSessionsButNoTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	token := NewPersistent(path, time.Hour).Create("usr_a", "ten_1", "alice", nil).ID
	assertNoToken := func(token string) {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(raw), token) {
			t.Fatalf("token stored in %s, %v", raw, err)
		}
	}
	assertNoToken(token)
	s := NewPersistent(path, time.Hour)
	if got, ok := s.Get(token); !ok || got.ID != token || got.Username != "alice" {
		t.Fatalf("session lost after restart: %+v", got)
	}
	s.Delete(token)
	if _, ok := NewPersistent(path, time.Hour).Get(token); ok {
		t.Fatal("logout did not reach the file")
	}

	// Files up to 1.5.42 are keyed by the token itself.
	old := strings.Repeat("ab", 32)
	raw, _ := json.Marshal(map[string]Session{old: {ID: old, UserID: "usr_a", Username: "alice", ExpiresAt: time.Now().Add(time.Hour)}})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok := NewPersistent(path, time.Hour).Get(old); !ok || got.ID != old {
		t.Fatal("old session file no longer works")
	}
	assertNoToken(old)
}
