// Package keydir decides whether data may be encrypted for a recipient's public
// key. The server delivers these keys and could exchange them, so a key counts
// only if the user compared it on this device or the key directory signed it.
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

// directoryID stands for the key directory itself in the list of known keys.
const directoryID = "@directory"

// UnconfirmedError names keys the user has to compare before data is encrypted
// for them: unknown ones and ones that differ from the confirmed key.
type UnconfirmedError struct {
	Keys   []Key
	Before map[string]string // user ID → fingerprint used so far
}

// Marker starts every UnconfirmedError text; user interfaces recognise it.
const Marker = "Schlüssel bestätigen"

func (e *UnconfirmedError) Error() string {
	var b strings.Builder
	b.WriteString(Marker + ". Bitte den Fingerabdruck persönlich oder am Telefon vergleichen:")
	for _, k := range e.Keys {
		fmt.Fprintf(&b, "\n\n%s\n", k.name())
		if before := e.Before[k.UserID]; before != "" {
			fmt.Fprintf(&b, "ACHTUNG, geändert. Bisher: %s\nneu: ", before)
		}
		b.WriteString(Fingerprint(k.PublicKeyB64))
	}
	return b.String()
}

func (k Key) name() string {
	switch {
	case k.UserID == directoryID:
		return "Schlüsselverzeichnis (bei der Administration nachfragen)"
	case k.Username != "":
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

// Check returns an UnconfirmedError unless every key was confirmed by the user
// or is signed by the confirmed key directory. scope separates servers and
// tenants.
func (d *Dir) Check(scope string, signed Directory, keys []Key) error {
	updateMu.Lock()
	defer updateMu.Unlock()
	known, err := d.load()
	if err != nil {
		return err
	}
	open := &UnconfirmedError{Before: map[string]string{}}
	ask := func(k Key) {
		open.Keys = append(open.Keys, k)
		open.Before[k.UserID] = known[scope+"|"+k.UserID] // also keys remembered unchecked by older versions
	}
	confirmed := func(k Key) bool {
		fp := Fingerprint(k.PublicKeyB64)
		return fp != "" && known[confirmedPrefix+scope+"|"+k.UserID] == fp
	}
	directory := Key{UserID: directoryID, PublicKeyB64: signed.PublicKeyB64}
	trusted, asked := confirmed(directory), false
	for _, k := range keys {
		if confirmed(k) {
			continue
		}
		if !signed.Valid(k) {
			ask(k)
		} else if !trusted && !asked {
			ask(directory)
			asked = true
		}
	}
	if len(open.Keys) > 0 {
		return open
	}
	return nil
}

const confirmedPrefix = "confirmed|"

// Accept remembers keys the user has compared.
func (d *Dir) Accept(scope string, keys []Key) error {
	updateMu.Lock()
	defer updateMu.Unlock()
	known, err := d.load()
	if err != nil {
		return err
	}
	for _, k := range keys {
		if fp := Fingerprint(k.PublicKeyB64); fp != "" {
			known[scope+"|"+k.UserID], known[confirmedPrefix+scope+"|"+k.UserID] = fp, fp
		}
	}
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
	return os.Rename(tmp, d.path)
}
