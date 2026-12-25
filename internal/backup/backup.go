// Package backup reads and writes instance backups. They are encrypted with a
// key derived from the unlock key, which also proves that they come from an
// instance with this key and were not altered.
package backup

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/teamvault/teamvault/internal/configstore"
	"github.com/teamvault/teamvault/internal/store"
)

// Extension of encrypted backup files. Versions up to 1.6.11 wrote plain JSON.
const Extension = ".tvsnap"

const magic = "TEAMVAULT-BACKUP-1\n"

var (
	ErrKey       = errors.New("backup was altered or belongs to another unlock key")
	ErrPlain     = errors.New("backup is not encrypted, so its origin cannot be verified")
	errNoContent = errors.New("backup contains no records")
)

type Contents struct {
	Snapshot store.StoreSnapshot `json:"snapshot"`
	// Config is only used to rebuild a lost instance. A restore into a running
	// one keeps its configuration.
	Config *configstore.Data `json:"config"`
}

func Seal(cs *configstore.Store, c Contents) ([]byte, error) {
	plain, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	sealed, err := cs.SealBackup(plain, []byte(magic))
	if err != nil {
		return nil, err
	}
	return append([]byte(magic), sealed...), nil
}

// Open returns ErrPlain for a file of an older version; OpenPlain reads those.
func Open(cs *configstore.Store, raw []byte) (*Contents, error) {
	sealed, ok := bytes.CutPrefix(raw, []byte(magic))
	if !ok {
		if _, err := OpenPlain(raw); err != nil {
			return nil, errors.New("not a TeamVault backup")
		}
		return nil, ErrPlain
	}
	plain, err := cs.OpenBackup(sealed, []byte(magic))
	if err != nil {
		return nil, ErrKey
	}
	var c Contents
	if err := json.Unmarshal(plain, &c); err != nil {
		return nil, err
	}
	if len(c.Snapshot.Records) == 0 {
		return nil, errNoContent
	}
	return &c, nil
}

func OpenPlain(raw []byte) (*Contents, error) {
	var c Contents
	if err := json.Unmarshal(raw, &c.Snapshot); err != nil {
		return nil, err
	}
	if c.Snapshot.FormatVersion == 0 || len(c.Snapshot.Records) == 0 {
		return nil, errNoContent
	}
	return &c, nil
}
