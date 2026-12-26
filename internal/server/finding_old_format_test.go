package server_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/store"
)

// sealTest encrypts one field in format 2. The server cannot tell what an
// entry is bound to, so tests need no real reference.
func sealTest(plain, dk []byte, kv uint32) (cryptocore.Ciphertext, error) {
	ct, _, err := cryptocore.SealEntry(plain, nil, dk, cryptocore.EntryRef{TenantID: "test", SecretID: "test", KeyVersion: kv})
	return ct, err
}

func openTest(ct cryptocore.Ciphertext, dk, _ []byte) ([]byte, error) {
	return cryptocore.OpenEntryTitle(ct, dk, cryptocore.EntryRef{TenantID: "test", SecretID: "test", KeyVersion: ct.KeyVersion})
}

// unbound is e.sealed as versions up to 1.6.11 wrote it.
func (e *policyEnv) unbound(kv uint32, users ...policyUser) map[string]any {
	e.t.Helper()
	m := e.sealed(kv, users...)
	dk, _ := cryptocore.GenerateDataKey()
	enc := base64.StdEncoding.EncodeToString
	for field, plain := range map[string]string{"title_": "Doc", "": "{}"} {
		ct, err := cryptocore.EncryptPayload([]byte(plain), dk, kv)
		if err != nil {
			e.t.Fatal(err)
		}
		m[field+"ciphertext_b64"], m[field+"nonce_b64"] = enc(ct.Ciphertext), enc(ct.Nonce)
	}
	return m
}

var longAgo = time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)

// age turns a secret into one of an old version.
func (e *policyEnv) age(id string) {
	e.t.Helper()
	ctx := context.Background()
	meta, err := e.app.Vault.GetSecretMeta(ctx, e.tenant(), store.SecretID(id))
	if err != nil {
		e.t.Fatal(err)
	}
	dk, _ := cryptocore.GenerateDataKey()
	title, _ := cryptocore.EncryptPayload([]byte("Alt"), dk, 1)
	body, _ := cryptocore.EncryptPayload([]byte("{}"), dk, 1)
	meta.TitleCiphertext, meta.TitleNonce, meta.UpdatedAt = title.Ciphertext, title.Nonce, longAgo
	if err := e.app.Vault.UpdateSecret(ctx, *meta, store.CiphertextBlob{Ciphertext: body.Ciphertext, Nonce: body.Nonce, KeyVersion: 1},
		meta.CreatedBy, store.NoArchive, nil); err != nil {
		e.t.Fatal(err)
	}
}

// Audit S-09: old entries are converted without looking like an edit.
func TestOldEntriesAreConverted(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		e.policy(map[string]any{"read_only_shares_allowed": true, "secret_versions_kept": 1})
		bob, eve := e.user("bob"), e.user("eve")
		id := e.create(bob, "read", eve)
		url := e.url + "/api/secrets/" + id
		list := func(u policyUser) map[string]any {
			t.Helper()
			return getJSONCookie(t, e.url+"/api/secrets/old-format", u.jar)
		}
		count := func(u policyUser) int { return len(list(u)["secret_ids"].([]any)) }
		date := func() time.Time {
			t.Helper()
			m, err := e.app.Vault.GetSecretMeta(context.Background(), e.tenant(), store.SecretID(id))
			if err != nil {
				t.Fatal(err)
			}
			return m.UpdatedAt
		}
		versions := func() int { return len(getJSONCookie(t, url+"/versions", bob.jar)["items"].([]any)) }
		put := func(m map[string]any, jar *cookieJar) (int, map[string]any) {
			t.Helper()
			return putJSONCookieStatus(t, url, m, jar)
		}
		convert := e.bound(id, 1, bob)
		convert["convert"] = true

		if count(bob) != 0 {
			t.Fatal("a new entry counts as old")
		}
		putJSONCookie(t, url, e.bound(id, 1, bob), bob.jar) // one earlier version
		e.age(id)
		if l := list(bob); count(bob) != 1 || l["ready"] != false || l["total"] != nil {
			t.Fatalf("owner: %v", l)
		}
		if count(eve) != 0 {
			t.Fatal("a reader cannot convert")
		}
		if code, _ := put(convert, bob.jar); code != http.StatusConflict {
			t.Fatalf("converted although old clients are allowed: %d", code)
		}

		e.policy(map[string]any{"min_client_version": "server"})
		if l := list(admin); l["ready"] != true || l["total"] != 1.0 || len(l["stuck"].([]any)) != 0 || len(l["secret_ids"].([]any)) != 0 {
			t.Fatalf("admin: %v", l)
		}
		if code, _ := put(convert, eve.jar); code != http.StatusForbidden {
			t.Fatalf("a reader converts: %d", code)
		}
		wrongKey := e.bound(id, 2, bob)
		wrongKey["convert"] = true
		if code, _ := put(wrongKey, bob.jar); code != http.StatusBadRequest {
			t.Fatalf("other key version: %d", code)
		}
		back := e.unbound(1, bob)
		back["convert"] = true
		if code, _ := put(back, bob.jar); code != http.StatusConflict {
			t.Fatalf("format 1 again: %d", code)
		}
		convert["base_revision"] = "outdated"
		if code, res := put(convert, bob.jar); code != http.StatusConflict || res["code"] != "edit_conflict" {
			t.Fatalf("outdated state: %d %v", code, res)
		}
		delete(convert, "base_revision")
		if !date().Equal(longAgo) || versions() != 1 {
			t.Fatal("a refused request changed something")
		}

		if code, res := put(convert, bob.jar); code != http.StatusOK {
			t.Fatalf("convert: %d %v", code, res)
		}
		if !date().Equal(longAgo) {
			t.Fatalf("the password looks new: %v", date())
		}
		if versions() != 2 {
			t.Fatalf("versions: %d, the old state must be added", versions())
		}
		if code, _ := getJSONCookieStatus(t, url, eve.jar); code != http.StatusOK || count(bob) != 0 {
			t.Fatal("reader lost access or the entry still counts as old")
		}
		if code, _ := put(convert, bob.jar); code != http.StatusConflict {
			t.Fatalf("converted twice: %d", code)
		}
		events, err := e.app.Vault.ListAudit(context.Background(), e.tenant(), store.AuditQuery{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, ev := range events {
			if ev.Action == "secret.convert" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("%d audit entries", n)
		}

		// Same content: favourite mark, new data key. Then a real change.
		same := e.bound(id, 1, bob)
		same["skip_history"] = true
		putJSONCookie(t, url, same, bob.jar)
		if code := e.post("/api/secrets/"+id+"/rotate", e.bound(id, 2, bob, eve), bob.jar); code != http.StatusOK || !date().Equal(longAgo) {
			t.Fatalf("rotate: %d, date %v", code, date())
		}
		putJSONCookie(t, url, e.bound(id, 2, bob), bob.jar)
		if time.Since(date()) > time.Minute {
			t.Fatal("a real change must renew the date")
		}
	})
}

func TestOldEntriesNobodyCanConvert(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		e, admin := newPolicyEnv(t, backend)
		e.policy(map[string]any{"read_only_shares_allowed": true})
		bob, eve := e.user("bob"), e.user("eve")
		e.age(e.create(bob, "read", eve))
		e.age(e.create(bob, "write", eve))
		ctx := context.Background()
		u, err := e.app.Vault.GetUser(ctx, e.tenant(), store.UserID(bob.id))
		if err != nil {
			t.Fatal(err)
		}
		off := *u
		off.Status = "disabled"
		if err := e.app.Vault.UpdateUser(ctx, *u, off); err != nil {
			t.Fatal(err)
		}
		l := getJSONCookie(t, e.url+"/api/secrets/old-format", admin.jar)
		stuck, _ := l["stuck"].([]any)
		if l["total"] != 2.0 || len(stuck) != 1 || stuck[0].(map[string]any)["count"] != 1.0 || !strings.Contains(stuck[0].(map[string]any)["username"].(string), "bob") {
			t.Fatalf("%v", l)
		}
	})
}
