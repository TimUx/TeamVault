package backend

import (
	"bytes"
	"encoding/base64"
	"os"
	"testing"
)

func TestRememberedOfflineKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AppData", dir)
	code := func(given string) string {
		_, err := ResolveOfflineKey("acme", "alice", given)
		return ErrorCode(err)
	}
	if code("") != "key_required" || code("falsch") != "key_invalid" {
		t.Fatalf("codes = %q, %q", code(""), code("falsch"))
	}
	key := bytes.Repeat([]byte{7}, 32)
	b64 := base64.StdEncoding.EncodeToString(key)
	if got, err := ResolveOfflineKey("acme", "alice", b64); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("given key = %v, %v", got, err)
	}
	err := SaveOfflineKey("acme", "alice", b64)
	if !CanRememberOfflineKey {
		if err == nil || HasOfflineKey("acme", "alice") {
			t.Fatal("key stored without account protection")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveOfflineKey("acme", "alice", ""); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("remembered key = %v, %v", got, err)
	}
	if _, err := ResolveOfflineKey("acme", "bob", ""); ErrorCode(err) != "key_required" {
		t.Fatalf("key of another account used: %v", err)
	}
	p, _ := offlineKeyPath("acme", "alice")
	if raw, err := os.ReadFile(p); err != nil || bytes.Contains(raw, []byte(b64)) || bytes.Contains(raw, key) {
		t.Fatalf("key readable on disk: %v", err)
	}
	if err := os.WriteFile(p, []byte("TVDPAPI1\nkaputt"), 0o600); err != nil || code("") != "key_invalid" {
		t.Fatalf("damaged key: %q, %v", code(""), err)
	}
	if err := DeleteOfflineKey("acme", "alice"); err != nil || code("") != "key_required" {
		t.Fatalf("after delete: %q, %v", code(""), err)
	}
}
