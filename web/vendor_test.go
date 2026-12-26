package web_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Audit B-05: every copied library is a known release and unchanged.
func TestVendoredLibrariesMatchTheirRelease(t *testing.T) {
	raw, err := os.ReadFile("vendor.json")
	if err != nil {
		t.Fatal(err)
	}
	var libs []struct{ File, Package, Version, Source, SHA256 string }
	if err := json.Unmarshal(raw, &libs); err != nil {
		t.Fatal(err)
	}
	known := map[string]string{}
	for _, l := range libs {
		if l.Package == "" || l.Version == "" || l.Source == "" {
			t.Errorf("%s: package, version or source missing", l.File)
		}
		known[l.File] = l.SHA256
	}
	files, err := filepath.Glob("static/vendor/*")
	if err != nil || len(files) != len(libs) {
		t.Errorf("%d files in static/vendor, %d in vendor.json (%v)", len(files), len(libs), err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != known[filepath.Base(f)] {
			t.Errorf("%s: SHA-256 %s is not the one in vendor.json", f, got)
		}
	}
}
