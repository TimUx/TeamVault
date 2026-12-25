package keydir

import (
	"crypto/ed25519"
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

func newDirectory(t *testing.T, tenant string) (Directory, func(Key)) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	d := Directory{TenantID: tenant, PublicKeyB64: base64.StdEncoding.EncodeToString(pub), Signatures: map[string]string{}}
	return d, func(k Key) {
		raw, _ := base64.StdEncoding.DecodeString(k.PublicKeyB64)
		d.Signatures[k.UserID] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, SignedMessage(tenant, k.UserID, raw)))
	}
}

// open returns the keys Check wants to have compared.
func open(t *testing.T, err error) []Key {
	t.Helper()
	var u *UnconfirmedError
	if err != nil && !errors.As(err, &u) {
		t.Fatal(err)
	}
	if err == nil {
		return nil
	}
	return u.Keys
}

func TestUnknownAndChangedKeysNeedConfirmation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "known.json")
	d := Open(path)
	first := []Key{key("a", 1), key("b", 1)}
	for range 2 { // asking must not confirm
		if got := open(t, d.Check("s", Directory{}, first)); len(got) != 2 {
			t.Fatalf("asked for %v", got)
		}
	}
	if err := d.Accept("s", first); err != nil {
		t.Fatal(err)
	}
	if err := Open(path).Check("s", Directory{}, first); err != nil {
		t.Fatal(err)
	}
	err := d.Check("s", Directory{}, []Key{key("a", 2), key("b", 1)})
	if got := open(t, err); len(got) != 1 || got[0].UserID != "a" {
		t.Fatalf("asked for %v", got)
	}
	for _, want := range []string{Marker, "name-a", Fingerprint(key("a", 1).PublicKeyB64), Fingerprint(key("a", 2).PublicKeyB64)} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q missing in %q", want, err)
		}
	}
	if d.Check("other", Directory{}, first) == nil {
		t.Fatal("scopes are separate")
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d.Check("s", Directory{}, first) == nil {
		t.Fatal("a damaged list must not count as empty")
	}
}

func TestKeysOfOlderVersionsAreShownButNotTrusted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known.json")
	old := Fingerprint(key("a", 1).PublicKeyB64)
	if err := os.WriteFile(path, []byte(`{"s|a":"`+old+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(open(t, Open(path).Check("s", Directory{}, []Key{key("a", 1)}))) != 1 {
		t.Fatal("a key nobody compared was trusted")
	}
	if err := Open(path).Check("s", Directory{}, []Key{key("a", 2)}); !strings.Contains(err.Error(), "Bisher: "+old) {
		t.Fatal(err)
	}
}

func TestDirectoryVouchesForSignedKeys(t *testing.T) {
	d := Open(filepath.Join(t.TempDir(), "known.json"))
	dir, sign := newDirectory(t, "t1")
	a, b := key("a", 1), key("b", 1)
	sign(a)
	sign(b)
	asked := open(t, d.Check("s", dir, []Key{a, b}))
	if len(asked) != 1 || asked[0].PublicKeyB64 != dir.PublicKeyB64 {
		t.Fatalf("only the directory should be compared: %v", asked)
	}
	if err := d.Accept("s", asked); err != nil {
		t.Fatal(err)
	}
	if err := d.Check("s", dir, []Key{a, b}); err != nil {
		t.Fatal(err)
	}
	renewed := key("a", 9)
	if len(open(t, d.Check("s", dir, []Key{renewed}))) != 1 {
		t.Fatal("exchanged key accepted")
	}
	sign(renewed)
	if err := d.Check("s", dir, []Key{renewed}); err != nil {
		t.Fatal("renewed and signed again:", err)
	}
	// Signatures count for one user, one tenant and one directory.
	swapped := Directory{TenantID: "t1", PublicKeyB64: dir.PublicKeyB64, Signatures: map[string]string{"c": dir.Signatures["b"]}}
	if len(open(t, d.Check("s", swapped, []Key{key("c", 1)}))) != 1 {
		t.Fatal("signature of another user accepted")
	}
	foreign := dir
	foreign.TenantID = "t2"
	if len(open(t, d.Check("s", foreign, []Key{b}))) != 1 {
		t.Fatal("signature of another tenant accepted")
	}
	forged, forge := newDirectory(t, "t1")
	forge(b)
	if got := open(t, d.Check("s", forged, []Key{b})); len(got) != 1 || got[0].PublicKeyB64 != forged.PublicKeyB64 {
		t.Fatalf("exchanged directory not noticed: %v", got)
	}
}

func TestParallelAcceptsKeepAllKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known.json")
	const n = 30
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if err := Open(path).Accept("s", []Key{key(strconv.Itoa(i), 1)}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for i := range n {
		if err := Open(path).Check("s", Directory{}, []Key{key(strconv.Itoa(i), 1)}); err != nil {
			t.Fatalf("key %d was forgotten", i)
		}
	}
}
