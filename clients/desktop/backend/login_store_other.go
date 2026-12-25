//go:build !windows

package backend

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

// A session in a file could be copied and used elsewhere. It therefore goes to
// the keyring of the desktop (Secret Service) or is not remembered at all.
// secret-tool belongs to libsecret and works with GNOME Keyring and KWallet.
var errNoKeyring = errors.New("Kein Schlüsselbund verfügbar. Unter Debian und Ubuntu fehlt meist das Paket „libsecret-tools“.")

var loginAttributes = []string{"application", "teamvault-desktop", "kind", "remembered-login"}

func secretTool(stdin []byte, args ...string) ([]byte, error) {
	tool, err := exec.LookPath("secret-tool")
	if err != nil {
		return nil, errNoKeyring
	}
	// Long enough to unlock the keyring in its own dialog.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Stdin = bytes.NewReader(stdin) // never as an argument, others could read it
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("Der Schlüsselbund hat nicht geantwortet oder ist gesperrt.")
	}
	return out, nil
}

func storeLogin(path string, raw []byte) error {
	_ = os.Remove(path) // versions up to 1.6.11 kept the session here
	_, err := secretTool(raw, append([]string{"store", "--label=TeamVault: gemerkte Anmeldung"}, loginAttributes...)...)
	return err
}

func readLogin(path string) ([]byte, error) {
	_ = os.Remove(path)
	raw, err := secretTool(nil, append([]string{"lookup"}, loginAttributes...)...)
	if err == nil && len(raw) == 0 {
		err = os.ErrNotExist
	}
	return raw, err
}

func removeLogin(path string) error {
	err := os.Remove(path)
	if _, e := secretTool(nil, append([]string{"clear"}, loginAttributes...)...); e != nil && !errors.Is(e, errNoKeyring) {
		return e
	}
	return err
}
