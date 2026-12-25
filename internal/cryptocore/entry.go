package cryptocore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
)

// Format 2 of a stored secret: entryMagic | edition | AES-256-GCM ciphertext.
// The additional data name tenant, secret, field, key version and edition, so
// a ciphertext opens only in the place it was made for. Title and body of one
// save share a random edition; a mix of two saves is refused.
//
// Format 1 (EncryptPayload, no magic) stays readable. The next save converts it.

const (
	entryMagic  = "TVENTRY2"
	entryDomain = "teamvault/entry/v2"
	editionSize = 16

	fieldTitle = "title"
	fieldBody  = "body"
)

// ErrMixedEntry: title and body do not come from the same save.
var ErrMixedEntry = errors.New("title and body do not belong together")

// EntryRef is the place a secret is stored in.
type EntryRef struct {
	TenantID, SecretID string
	KeyVersion         uint32
}

// AppendFields appends each field with its length, so that no two lists of
// fields have the same encoding.
func AppendFields(dst []byte, fields ...string) []byte {
	for _, f := range fields {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(f)))
		dst = append(dst, f...)
	}
	return dst
}

func (r EntryRef) aad(field string, edition []byte) []byte {
	out := AppendFields(nil, entryDomain, r.TenantID, r.SecretID, field)
	out = binary.BigEndian.AppendUint32(out, r.KeyVersion)
	return append(out, edition...)
}

// NewSecretID returns an ID for a new secret. The client chooses it, because
// the ciphertext is bound to it.
func NewSecretID() (string, error) {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return "sec_" + hex.EncodeToString(b), nil
}

// IsBoundEntry reports whether a ciphertext has format 2.
func IsBoundEntry(ciphertext []byte) bool {
	return len(ciphertext) > len(entryMagic)+editionSize && string(ciphertext[:len(entryMagic)]) == entryMagic
}

func edition(ciphertext []byte) []byte {
	return ciphertext[len(entryMagic) : len(entryMagic)+editionSize]
}

func gcm(dataKey []byte) (cipher.AEAD, error) {
	if len(dataKey) != KeySize {
		return nil, ErrInvalidKeySize
	}
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealEntry encrypts title and body of a secret for the place ref.
func SealEntry(title, body, dataKey []byte, ref EntryRef) (titleCT, bodyCT Ciphertext, err error) {
	if ref.TenantID == "" || ref.SecretID == "" {
		return titleCT, bodyCT, errors.New("tenant and secret required")
	}
	aead, err := gcm(dataKey)
	if err != nil {
		return titleCT, bodyCT, err
	}
	random := make([]byte, editionSize+2*NonceSizeGCM)
	if _, err := io.ReadFull(rand.Reader, random); err != nil {
		return titleCT, bodyCT, err
	}
	ed, nonces := random[:editionSize], random[editionSize:]
	seal := func(field string, nonce, plain []byte) Ciphertext {
		head := append([]byte(entryMagic), ed...)
		return Ciphertext{Nonce: nonce, Ciphertext: aead.Seal(head, nonce, plain, ref.aad(field, ed)), KeyVersion: ref.KeyVersion}
	}
	return seal(fieldTitle, nonces[:NonceSizeGCM:NonceSizeGCM], title), seal(fieldBody, nonces[NonceSizeGCM:], body), nil
}

func openField(c Ciphertext, dataKey []byte, ref EntryRef, field string) ([]byte, error) {
	if !IsBoundEntry(c.Ciphertext) {
		c.KeyVersion = ref.KeyVersion
		return DecryptPayload(c, dataKey, nil)
	}
	if len(c.Nonce) != NonceSizeGCM {
		return nil, ErrInvalidNonce
	}
	aead, err := gcm(dataKey)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, c.Nonce, c.Ciphertext[len(entryMagic)+editionSize:], ref.aad(field, edition(c.Ciphertext)))
	if err != nil {
		return nil, ErrAuthFailed
	}
	return pt, nil
}

// OpenEntryTitle decrypts the title alone, for lists.
func OpenEntryTitle(title Ciphertext, dataKey []byte, ref EntryRef) ([]byte, error) {
	return openField(title, dataKey, ref, fieldTitle)
}

// OpenEntry decrypts title and body and checks that they were saved together.
func OpenEntry(titleCT, bodyCT Ciphertext, dataKey []byte, ref EntryRef) (title, body []byte, err error) {
	bound := IsBoundEntry(titleCT.Ciphertext)
	if bound != IsBoundEntry(bodyCT.Ciphertext) || bound && !bytes.Equal(edition(titleCT.Ciphertext), edition(bodyCT.Ciphertext)) {
		return nil, nil, ErrMixedEntry
	}
	if title, err = openField(titleCT, dataKey, ref, fieldTitle); err != nil {
		return nil, nil, err
	}
	if body, err = openField(bodyCT, dataKey, ref, fieldBody); err != nil {
		return nil, nil, err
	}
	return title, body, nil
}
