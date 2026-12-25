package cryptocore

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestEntryIsBoundToItsPlace(t *testing.T) {
	dk, _ := GenerateDataKey()
	ref := EntryRef{TenantID: "t1", SecretID: "sec_1", KeyVersion: 3}
	title, body, err := SealEntry([]byte("Bank"), []byte(`{"a":1}`), dk, ref)
	if err != nil {
		t.Fatal(err)
	}
	gotTitle, gotBody, err := OpenEntry(title, body, dk, ref)
	if err != nil || string(gotTitle) != "Bank" || string(gotBody) != `{"a":1}` {
		t.Fatalf("%q %q %v", gotTitle, gotBody, err)
	}
	if only, err := OpenEntryTitle(title, dk, ref); err != nil || string(only) != "Bank" {
		t.Fatalf("%q %v", only, err)
	}
	for name, other := range map[string]EntryRef{
		"tenant":      {TenantID: "t2", SecretID: "sec_1", KeyVersion: 3},
		"secret":      {TenantID: "t1", SecretID: "sec_2", KeyVersion: 3},
		"key version": {TenantID: "t1", SecretID: "sec_1", KeyVersion: 4},
		"shifted":     {TenantID: "t1s", SecretID: "ec_1", KeyVersion: 3},
	} {
		if _, _, err := OpenEntry(title, body, dk, other); err == nil {
			t.Errorf("opened with other %s", name)
		}
	}
	if _, _, err := OpenEntry(body, title, dk, ref); err == nil {
		t.Error("title and body can be swapped")
	}
	oldTitle, oldBody, _ := SealEntry([]byte("Bank"), []byte(`{"a":0}`), dk, ref)
	for name, mix := range map[string][2]Ciphertext{"body": {title, oldBody}, "title": {oldTitle, body}} {
		if _, _, err := OpenEntry(mix[0], mix[1], dk, ref); err != ErrMixedEntry {
			t.Errorf("old %s with new rest: %v", name, err)
		}
	}
	// Moving the edition along does not help either.
	forged := Ciphertext{Nonce: oldBody.Nonce, Ciphertext: append([]byte{}, oldBody.Ciphertext...)}
	copy(forged.Ciphertext[len(entryMagic):], edition(title.Ciphertext))
	if _, _, err := OpenEntry(title, forged, dk, ref); err != ErrAuthFailed {
		t.Errorf("forged edition: %v", err)
	}
}

func TestUnboundEntriesStayReadable(t *testing.T) {
	dk, _ := GenerateDataKey()
	ref := EntryRef{TenantID: "t1", SecretID: "sec_1", KeyVersion: 2}
	title, _ := EncryptPayload([]byte("Alt"), dk, 2)
	body, _ := EncryptPayload([]byte("{}"), dk, 2)
	if got, _, err := OpenEntry(title, body, dk, ref); err != nil || string(got) != "Alt" {
		t.Fatalf("%q %v", got, err)
	}
	newTitle, newBody, _ := SealEntry([]byte("Neu"), []byte("{}"), dk, ref)
	if _, _, err := OpenEntry(title, newBody, dk, ref); err != ErrMixedEntry {
		t.Error("old title with new body:", err)
	}
	if _, _, err := OpenEntry(newTitle, body, dk, ref); err != ErrMixedEntry {
		t.Error("new title with old body:", err)
	}
}

// The same file is read by web/tests/entry-format.test.mjs.
func TestEntryVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/entry-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Tenant, Secret, Title, Body            string
		KeyVersion                             uint32
		DataKey                                string
		TitleNonce, TitleCT, BodyNonce, BodyCT string
		PrivateKey, PublicKey                  string
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	un := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	title, body, err := OpenEntry(Ciphertext{Nonce: un(v.TitleNonce), Ciphertext: un(v.TitleCT)}, Ciphertext{Nonce: un(v.BodyNonce), Ciphertext: un(v.BodyCT)},
		un(v.DataKey), EntryRef{TenantID: v.Tenant, SecretID: v.Secret, KeyVersion: v.KeyVersion})
	if err != nil || string(title) != v.Title || string(body) != v.Body {
		t.Fatalf("%q %q %v", title, body, err)
	}
	if pub, err := PublicKey(un(v.PrivateKey)); err != nil || hex.EncodeToString(pub) != v.PublicKey {
		t.Fatalf("%x %v", pub, err)
	}
}
