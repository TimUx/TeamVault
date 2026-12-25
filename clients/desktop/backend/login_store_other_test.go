//go:build !windows

package backend

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRememberedLoginOnlyInKeyring(t *testing.T) {
	const server, session = "https://vault.example.com", "sess-secret"
	bin, home := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("PATH", bin)
	old, err := rememberedLoginPath()
	if err != nil {
		t.Fatal(err)
	}
	writeOld := func() {
		if err := os.MkdirAll(filepath.Dir(old), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(old, []byte(`{"session_id":"`+session+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gone := func() {
		t.Helper()
		if _, err := os.Stat(old); !os.IsNotExist(err) {
			t.Errorf("session file still there: %v", err)
		}
	}

	// Without a keyring nothing is remembered, and an old file goes away.
	writeOld()
	if _, ok := LoadRememberedLogin(server); ok {
		t.Error("old file was used")
	}
	gone()
	if err := SaveRememberedLogin(server, session); err == nil {
		t.Error("no error without a keyring")
	}
	gone()

	// Stand-in for secret-tool. It refuses the secret as an argument.
	ring := filepath.Join(home, "ring")
	script := "#!/bin/sh\ncase \"$*\" in *" + session + "*) exit 9;; esac\ncase \"$1\" in\n" +
		"store) /bin/cat > '" + ring + "';;\nlookup) /bin/cat '" + ring + "';;\nclear) /bin/rm -f '" + ring + "';;\nesac\n"
	if err := os.WriteFile(filepath.Join(bin, "secret-tool"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	writeOld()
	if err := SaveRememberedLogin(server, session); err != nil {
		t.Fatal(err)
	}
	gone()
	if got, ok := LoadRememberedLogin(server); !ok || got != session {
		t.Errorf("got %q, %v", got, ok)
	}
	if _, ok := LoadRememberedLogin("https://other.example.com"); ok {
		t.Error("session of another server")
	}
	if err := SaveRememberedLogin(server, session); err != nil {
		t.Fatal(err)
	}
	if err := ClearRememberedLogin(); err != nil {
		t.Fatal(err)
	}
	if _, ok := LoadRememberedLogin(server); ok {
		t.Error("session left after signing out")
	}
}
