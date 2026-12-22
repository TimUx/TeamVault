package keydir

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func key(id string, b byte) Key {
	raw := make([]byte, 32)
	raw[0] = b
	return Key{UserID: id, Username: "name-" + id, PublicKeyB64: base64.StdEncoding.EncodeToString(raw)}
}

func TestChangedKeyNeedsConfirmation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "known.json")
	d := Open(path)
	if err := d.Check("s", []Key{key("a", 1), key("b", 1)}); err != nil {
		t.Fatal(err)
	}
	if err := Open(path).Check("s", []Key{key("a", 1)}); err != nil {
		t.Fatal(err)
	}
	err := d.Check("s", []Key{key("a", 2), key("b", 1), key("c", 1)})
	var changed *ChangedError
	if !errors.As(err, &changed) || len(changed.Keys) != 1 || changed.Keys[0].UserID != "a" {
		t.Fatal(err)
	}
	for _, want := range []string{Marker, "name-a", Fingerprint(key("a", 1).PublicKeyB64), Fingerprint(key("a", 2).PublicKeyB64)} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q missing in %q", want, err)
		}
	}
	if err := d.Check("s", []Key{key("a", 2)}); err == nil {
		t.Fatal("asking once must not accept the key")
	}
	if err := d.Check("other", []Key{key("a", 2)}); err != nil {
		t.Fatal("scopes are separate", err)
	}
	if err := d.Accept("s", changed.Keys); err != nil {
		t.Fatal(err)
	}
	if err := d.Check("s", []Key{key("a", 2)}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Check("s", []Key{key("a", 3)}); err == nil {
		t.Fatal("a damaged list must not count as empty")
	}
}

func TestParallelChecksKeepAllKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known.json")
	const n = 30
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if err := Open(path).Check("s", []Key{key(strconv.Itoa(i), 1)}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for i := range n {
		if err := Open(path).Check("s", []Key{key(strconv.Itoa(i), 2)}); err == nil {
			t.Fatalf("key %d was forgotten", i)
		}
	}
}
