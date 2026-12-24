package clients

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestChecksums(t *testing.T) {
	bundled, dir := t.TempDir(), t.TempDir()
	const name = "tvcli-linux-amd64"
	stamp := time.Now().Add(-time.Hour)
	write := func(dir, name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		stamp = stamp.Add(time.Second)
		if err := os.Chtimes(filepath.Join(dir, name), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	write(bundled, name, "good")
	write(dir, name, "good")
	write(dir, "notes.txt", "private")
	var c Checksums
	check := func(content string, differing []string) {
		t.Helper()
		want := fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(content)), name)
		if got, err := c.List(dir); err != nil || string(got) != want {
			t.Fatalf("list = %q, %v, want %q", got, err, want)
		}
		if got := c.Differing(bundled, dir); !slices.Equal(got, differing) {
			t.Fatalf("differing = %v, want %v", got, differing)
		}
	}
	check("good", nil)
	write(dir, name, "evil") // same size
	check("evil", []string{name})
}
