package configstore_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/teamvault/teamvault/internal/configstore"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x42}, 32)
	s, err := configstore.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	in := &configstore.Data{
		Initialized: false,
		Storage:     configstore.StorageConfig{Backend: "sqlite", DSN: filepath.Join(dir, "vault.db")},
	}
	if err := s.Save(in); err != nil {
		t.Fatal(err)
	}
	out, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if out.Storage.Backend != "sqlite" || out.Storage.DSN != in.Storage.DSN {
		t.Fatalf("mismatch: %+v", out.Storage)
	}
	if out.Version != 1 {
		t.Fatalf("version=%d", out.Version)
	}
}

func TestWrongKeyFails(t *testing.T) {
	dir := t.TempDir()
	s1, err := configstore.Open(dir, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Save(&configstore.Data{Storage: configstore.StorageConfig{Backend: "sqlite"}}); err != nil {
		t.Fatal(err)
	}
	s2, err := configstore.Open(dir, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Load(); err == nil {
		t.Fatal("expected decrypt failure")
	}
}

func TestSealBlobRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := configstore.Open(dir, bytes.Repeat([]byte{0x7a}, 32))
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("totp-secret-material")
	blob, err := s.SealBlob(plain)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.OpenBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != string(plain) {
		t.Fatalf("got %q", out)
	}
	bound, err := s.SealBlob(plain, "totp", "t1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenBlob(bound, "totp", "t1", "u1"); err != nil {
		t.Fatal(err)
	}
	for _, other := range [][]string{{"totp", "t1", "u2"}, {"totp", "t2", "u1"}, {"totp", "t1u1"}, nil} {
		if _, err := s.OpenBlob(bound, other...); err == nil {
			t.Fatalf("opened for %v", other)
		}
	}
	if _, err := s.OpenLegacyBlob(bound); err == nil {
		t.Fatal("bound blob opened as an unbound one")
	}
}

func TestLoadMissing(t *testing.T) {
	s, err := configstore.Open(t.TempDir(), bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Load()
	if !errors.Is(err, configstore.ErrNotExist) {
		t.Fatalf("got %v", err)
	}
}

func TestInterruptedSaveIsRecovered(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{7}, 32)
	s, err := configstore.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(&configstore.Data{Initialized: true}); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%v err=%v", files, err)
	}
	// Up to 1.6.11 a crash could leave only the finished temporary file.
	if err := os.Rename(files[0], files[0]+".tmp"); err != nil {
		t.Fatal(err)
	}
	s, err = configstore.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := s.Load(); err != nil || !d.Initialized {
		t.Fatalf("not recovered: %+v %v", d, err)
	}
}
