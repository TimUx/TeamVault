// Package keydir remembers the public keys of recipients on this device, so
// that a replaced key is noticed before data is encrypted for it.
package keydir

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type Key struct {
	UserID, Username, PublicKeyB64 string
}

// ChangedError names recipients whose key differs from the remembered one.
type ChangedError struct {
	Keys   []Key
	Before map[string]string // user ID → remembered fingerprint
}

// Marker starts every ChangedError text; user interfaces recognise it.
const Marker = "Schlüssel geändert"

func (e *ChangedError) Error() string {
	var b strings.Builder
	b.WriteString(Marker + ". Bitte den neuen Fingerabdruck persönlich oder am Telefon vergleichen:")
	for _, k := range e.Keys {
		fmt.Fprintf(&b, "\n\n%s\nbisher: %s\nneu: %s", k.name(), e.Before[k.UserID], Fingerprint(k.PublicKeyB64))
	}
	return b.String()
}

func (k Key) name() string {
	if k.Username != "" {
		return k.Username
	}
	return k.UserID
}

// Fingerprint has the same form as in the web app and on the server.
func Fingerprint(publicKeyB64 string) string {
	raw, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(h)/4)
	for ; len(h) >= 4; h = h[4:] {
		parts = append(parts, h[:4])
	}
	return strings.Join(parts, " ")
}

// Dir is the list of known keys, stored in one file per device and user.
type Dir struct{ path string }

// updateMu covers every Dir, because callers open the same file repeatedly:
// two updates at once would drop one of the remembered keys.
var updateMu sync.Mutex

func Open(path string) *Dir { return &Dir{path: path} }

func (d *Dir) load() (map[string]string, error) {
	raw, err := os.ReadFile(d.path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	known := map[string]string{}
	if err := json.Unmarshal(raw, &known); err != nil {
		return nil, fmt.Errorf("Liste bekannter Schlüssel ist beschädigt (%s): %w", d.path, err) //nolint:staticcheck // shown to the user
	}
	return known, nil
}

// Check remembers new recipients and returns a ChangedError if a key is not
// the remembered one. scope separates servers and tenants.
func (d *Dir) Check(scope string, keys []Key) error { return d.update(scope, keys, false) }

// Accept remembers keys the user has compared.
func (d *Dir) Accept(scope string, keys []Key) error { return d.update(scope, keys, true) }

func (d *Dir) update(scope string, keys []Key, accept bool) error {
	updateMu.Lock()
	defer updateMu.Unlock()
	known, err := d.load()
	if err != nil {
		return err
	}
	changed := &ChangedError{Before: map[string]string{}}
	dirty := false
	for _, k := range keys {
		id, fp := scope+"|"+k.UserID, Fingerprint(k.PublicKeyB64)
		if fp == "" || known[id] == fp {
			continue
		}
		if known[id] != "" && !accept {
			changed.Keys = append(changed.Keys, k)
			changed.Before[k.UserID] = known[id]
			continue
		}
		known[id], dirty = fp, true
	}
	if dirty {
		raw, err := json.MarshalIndent(known, "", " ")
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
			return err
		}
		tmp := d.path + ".tmp"
		if err := os.WriteFile(tmp, raw, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, d.path); err != nil {
			return err
		}
	}
	if len(changed.Keys) > 0 {
		return changed
	}
	return nil
}
