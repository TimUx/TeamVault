package store_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/internal/store/jsonfile"
	"github.com/teamvault/teamvault/internal/store/sqlite"
)

func TestCompactSnapshotReadsIndentedAudit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	v, err := jsonfile.Open(path)
	must(t, err)
	must(t, v.StartAuditChain(t.Context(), chain, false))
	appendN(t, v, "before", 2)
	must(t, v.Close())
	read := func() []byte {
		raw, err := os.ReadFile(path)
		must(t, err)
		return raw
	}
	var legacy bytes.Buffer
	must(t, json.Indent(&legacy, read(), "", "  "))
	must(t, os.WriteFile(path, legacy.Bytes(), 0600))
	v, err = jsonfile.Open(path)
	must(t, err)
	must(t, v.StartAuditChain(t.Context(), chain, true))
	appendN(t, v, "after", 1)
	must(t, v.Close())
	if bytes.Contains(read(), []byte("\n  ")) {
		t.Fatal("indented snapshot")
	}
	v, err = jsonfile.Open(path)
	must(t, err)
	defer v.Close()
	if p := problem(t, v); p != "" {
		t.Fatal(p)
	}
}

// Use a fixed -benchtime=240x and set TMPDIR to the test filesystem.
// Fixture construction and final chain verification are outside the timer.
func BenchmarkAuditWrite(b *testing.B) {
	for _, backend := range []string{"sqlite", "json"} {
		for _, writers := range []int{1, 30} {
			for _, history := range []int{50, 500} {
				b.Run(fmt.Sprintf("%s/writers=%d/events=%d", backend, writers, history), func(b *testing.B) {
					check := func(err error) {
						if err != nil {
							b.Fatal(err)
						}
					}
					path := filepath.Join(b.TempDir(), "vault")
					var v store.VaultStore
					var err error
					if backend == "sqlite" {
						v, err = sqlite.Open(path)
					} else {
						v, err = jsonfile.Open(path)
					}
					check(err)
					defer v.Close()
					ctx := b.Context()
					check(v.StartAuditChain(ctx, chain, false))
					check(v.PutTenant(ctx, store.Tenant{ID: "t", Slug: "test", Name: "Test", Status: "active", RecoveryMode: "user_kit"}))
					for i := range 30 {
						name := fmt.Sprintf("u%02d", i)
						check(v.UpsertUser(ctx, store.UserRecord{ID: store.UserID(name), TenantID: "t", Username: name, Status: "active", AuthBackend: "local"}))
					}
					for i := range 5 {
						name := fmt.Sprintf("g%d", i)
						check(v.PutGroup(ctx, store.Group{ID: store.GroupID(name), TenantID: "t", Name: name}))
					}
					for i := range 50 {
						owner := store.UserID(fmt.Sprintf("u%02d", i%30))
						meta := store.SecretMeta{ID: store.SecretID(fmt.Sprintf("s%d", i)), TenantID: "t", CreatedBy: owner, Visibility: "private", TitleCiphertext: make([]byte, 48), TitleNonce: make([]byte, 24)}
						blob := store.CiphertextBlob{KeyVersion: 1, Nonce: make([]byte, 24), Ciphertext: make([]byte, 1024)}
						env := store.KeyEnvelope{SecretID: meta.ID, TenantID: "t", UserID: owner, KeyVersion: 1, WrappedDK: make([]byte, 80)}
						check(v.CreateSecret(ctx, meta, blob, []store.KeyEnvelope{env}, store.ShareSet{}, nil))
						for j := range 2 {
							blob.Ciphertext[0] = byte(j + 1)
							check(v.UpdateSecret(ctx, meta, blob, owner, 2, nil))
						}
					}
					add := func(i int) error {
						return v.AppendAudit(ctx, store.AuditEvent{ID: fmt.Sprintf("a%06d", i), TenantID: "t", ActorID: fmt.Sprintf("u%02d", i%30), Action: "secret.read", ResourceType: "secret", ResourceID: fmt.Sprintf("s%d", i%50)})
					}
					for i := range history {
						check(add(i))
					}
					times := make([]time.Duration, b.N)
					var wg sync.WaitGroup
					b.ResetTimer()
					for w := range writers {
						wg.Go(func() {
							for i := w; i < b.N; i += writers {
								start := time.Now()
								err := add(history + i)
								times[i] = time.Since(start)
								if err != nil {
									b.Error(err)
									return
								}
							}
						})
					}
					wg.Wait()
					b.StopTimer()
					status, err := store.VerifyAudit(ctx, v, chain)
					check(err)
					if !status.OK {
						b.Fatal(status.Problem)
					}
					slices.Sort(times)
					b.ReportMetric(float64(times[(95*b.N-1)/100])/1e6, "ms/p95")
				})
			}
		}
	}
}
