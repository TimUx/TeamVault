package keydir

import (
	"crypto/ed25519"
	"encoding/base64"

	"github.com/teamvault/teamvault/internal/cryptocore"
)

const directoryDomain = "teamvault/key-directory/v1"

// EscrowID stands for the tenant's escrow key in the signatures.
const EscrowID = "@escrow"

// Directory holds the vault keys an admin has signed for a tenant. The private
// signing key exists only in the vaults of admins.
type Directory struct {
	TenantID     string
	PublicKeyB64 string            // Ed25519
	Signatures   map[string]string // user ID → signature
}

// SignedMessage is what the directory signs for one user.
func SignedMessage(tenantID, userID string, publicKey []byte) []byte {
	return cryptocore.AppendFields(nil, directoryDomain, tenantID, userID, string(publicKey))
}

// Valid reports whether the directory signed this key for this user.
func (d Directory) Valid(k Key) bool {
	dirKey, err := base64.StdEncoding.DecodeString(d.PublicKeyB64)
	pub, err2 := base64.StdEncoding.DecodeString(k.PublicKeyB64)
	sig, err3 := base64.StdEncoding.DecodeString(d.Signatures[k.UserID])
	if err != nil || err2 != nil || err3 != nil || len(dirKey) != ed25519.PublicKeySize || len(pub) != cryptocore.PublicKeySize {
		return false
	}
	return ed25519.Verify(dirKey, SignedMessage(d.TenantID, k.UserID, pub), sig)
}
