package password

import (
	"crypto/rand"
	"errors"
	"math/big"
	"unicode"
)

const MinLocalLen = 16

// TestLocalPassword satisfies ValidateLocal for unit and integration tests.
const TestLocalPassword = "Tk7#wQz-Lx92mRb4"

// ErrLocalPolicy is returned when a local login password does not meet complexity rules.
// LDAP passwords are never validated here — the directory policy applies.
var ErrLocalPolicy = errors.New("password must be at least 16 characters with uppercase, lowercase, digit, special character, and no umlauts")

// ErrTooGuessable is shown to the user as it is.
var ErrTooGuessable = errors.New("Das Passwort ist zu leicht zu erraten. Bitte keine gängigen Wörter, Namen, Jahreszahlen oder Wiederholungen verwenden.")

// ValidateLocal enforces the TeamVault login-password policy for local users.
// Master-password policy is client-side (Zero-Knowledge); this is only the server-side login hash.
// names (user name, display name …) must not make up most of the password.
func ValidateLocal(pw string, names ...string) error {
	if len([]rune(pw)) < MinLocalLen {
		return ErrLocalPolicy
	}
	var upper, lower, digit, special bool
	for _, r := range pw {
		if r == 'ä' || r == 'ö' || r == 'ü' || r == 'Ä' || r == 'Ö' || r == 'Ü' || r == 'ß' {
			return ErrLocalPolicy
		}
		if r < 0x21 || r > 0x7E {
			return ErrLocalPolicy
		}
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case unicode.IsDigit(r):
			digit = true
		default:
			special = true
		}
	}
	if !upper || !lower || !digit || !special {
		return ErrLocalPolicy
	}
	if EstimateBits(pw, names...) < MinBits {
		return ErrTooGuessable
	}
	return nil
}

// Generate returns a random password that satisfies ValidateLocal, without
// characters that are easily mixed up when typed from paper.
func Generate() string {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-+=#%"
	for {
		b := make([]byte, 20)
		for i := range b {
			n, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
			if err != nil {
				panic(err) // no randomness, no password
			}
			b[i] = chars[n.Int64()]
		}
		if ValidateLocal(string(b)) == nil {
			return string(b)
		}
	}
}
