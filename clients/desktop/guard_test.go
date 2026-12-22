package main

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/teamvault/teamvault/clients/desktop/backend"
)

func TestLockReason(t *testing.T) {
	now := time.Now()
	strict := backend.DefaultClientPolicy()
	loose := strict
	loose.LockOnMinimize, loose.LockOnScreenLock = false, false
	for name, tc := range map[string]struct {
		policy          backend.ClientPolicy
		sinceTick, idle time.Duration
		minimized       bool
		want            string
	}{
		"active":            {strict, time.Second, 299 * time.Second, false, ""},
		"idle":              {strict, time.Second, 300 * time.Second, false, lockIdle},
		"minimized":         {strict, time.Second, 0, true, lockMinimize},
		"standby":           {strict, time.Hour, time.Hour, false, lockSystem},
		"minimize allowed":  {loose, time.Second, 0, true, ""},
		"idle after wakeup": {loose, time.Hour, time.Hour, false, lockIdle},
	} {
		if got := lockReason(tc.policy, now, now.Add(-tc.sinceTick), now.Add(-tc.idle), tc.minimized); got != tc.want {
			t.Errorf("%s = %q, want %q", name, got, tc.want)
		}
	}
}

func TestUnlockWithoutServerAndOfflineCopyIsExplained(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	a := NewApp()
	if _, err := a.Unlock("TEST_ONLY_pw", "acme", "alice", ""); err == nil {
		t.Fatal("unlock without a server address succeeded")
	}
	if err := a.Connect("http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	_, err := a.Unlock("TEST_ONLY_pw", "acme", "alice", "")
	if backend.ErrorCode(err) != "unreachable" || !strings.Contains(err.Error(), "nicht erreichbar") || !strings.Contains(err.Error(), "keine Offline-Kopie") {
		t.Fatalf("message must name both reasons: %v", err)
	}
	if _, err := a.ListSecrets(); backend.ErrorCode(err) != "locked" {
		t.Fatalf("list on locked vault: %v", err)
	}
	if err := a.Connect("vault without scheme"); err == nil {
		t.Fatal("invalid URL accepted")
	}
}

func TestExpiredOfflineCopyIsDeletedAndExplained(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cache, err := backend.SealOfflineSnapshot(backend.OfflineSnapshot{
		TenantID: "t", TenantSlug: "acme", UserID: "u", Username: "alice", SyncedAt: time.Now().Add(-8 * 24 * time.Hour),
	}, make([]byte, 32), "https://vault.example.test", "ANY", 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.SaveOfflineCache(cache); err != nil {
		t.Fatal(err)
	}
	a := NewApp()
	if info := a.OfflineInfo("acme", "alice"); info.Available || !strings.Contains(info.Message, "abgelaufen") {
		t.Fatalf("info = %+v", info)
	}
	if _, ok, err := backend.LoadOfflineCache("acme", "alice"); ok || err != nil {
		t.Fatalf("expired copy still present: %v %v", ok, err)
	}
}

func TestOfflineUnlockAsksForKeyOnlyWhenNeeded(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AppData", dir)
	key := make([]byte, 32)
	cache, err := backend.SealOfflineSnapshot(backend.OfflineSnapshot{
		TenantID: "t", TenantSlug: "acme", UserID: "u", Username: "alice", SyncedAt: time.Now(),
	}, key, "http://127.0.0.1:1", "ANY", 30)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.SaveOfflineCache(cache); err != nil {
		t.Fatal(err)
	}
	a := NewApp()
	if err := a.Connect("http://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	right := base64.StdEncoding.EncodeToString(key)
	wrong := base64.StdEncoding.EncodeToString(append([]byte{1}, key[1:]...))
	for _, tc := range []struct{ key, code string }{{"", "key_required"}, {wrong, "key_invalid"}, {right, ""}} {
		_, err := a.UnlockOffline("TEST_ONLY_pw", "acme", "alice", tc.key)
		if err == nil || backend.ErrorCode(err) != tc.code {
			t.Fatalf("offline unlock: code %q, want %q (%v)", backend.ErrorCode(err), tc.code, err)
		}
	}
	// The server is tried first; its failure stays visible in the message.
	_, err = a.Unlock("TEST_ONLY_pw", "acme", "alice", "")
	if backend.ErrorCode(err) != "key_required" || !strings.Contains(err.Error(), "nicht erreichbar") {
		t.Fatalf("online unlock without server: %v", err)
	}
}
