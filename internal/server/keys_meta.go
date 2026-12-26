package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

func argonParamsJSON(p cryptocore.Argon2Params) string {
	if p.Time == 0 || p.Memory == 0 {
		return ""
	}
	if p.KeyLen == 0 {
		p.KeyLen = 32
	}
	b, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return string(b)
}

// newKeyParams are the parameters for newly sealed keys. Settings from before
// the floor existed are replaced by the default.
func newKeyParams(p cryptocore.Argon2Params) cryptocore.Argon2Params {
	if p.CheckNew() != nil {
		return cryptocore.DefaultArgon2
	}
	return p
}

// checkSealParams answers the request if a key was sealed with too little work.
func checkSealParams(w http.ResponseWriter, p cryptocore.Argon2Params) bool {
	if err := p.CheckNew(); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("Die Argon2-Werte sind zu schwach. Mindestens nötig: Speicher %d KiB, Zeit %d, 1 Thread.", cryptocore.MinArgon2Memory, cryptocore.MinArgon2Time))
		return false
	}
	return true
}

func parseArgonParamsJSON(s string) (cryptocore.Argon2Params, bool) {
	var p cryptocore.Argon2Params
	if strings.TrimSpace(s) == "" {
		return cryptocore.Argon2Params{}, false
	}
	if err := json.Unmarshal([]byte(s), &p); err != nil || p.Time == 0 || p.Memory == 0 {
		return cryptocore.Argon2Params{}, false
	}
	if p.KeyLen == 0 {
		p.KeyLen = 32
	}
	return p, true
}

func userArgonParams(u store.UserRecord, fallback cryptocore.Argon2Params) (cryptocore.Argon2Params, bool) {
	if p, ok := parseArgonParamsJSON(u.KdfParamsJSON); ok {
		return p, true
	}
	return fallback, false
}

func publicKeyFingerprint(pub []byte) string {
	if len(pub) == 0 {
		return ""
	}
	sum := sha256.Sum256(pub)
	h := hex.EncodeToString(sum[:])
	var b strings.Builder
	for i := 0; i < len(h); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		end := i + 4
		if end > len(h) {
			end = len(h)
		}
		b.WriteString(strings.ToUpper(h[i:end]))
	}
	return b.String()
}
