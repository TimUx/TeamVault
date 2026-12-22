package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestApplyReleaseVersion(t *testing.T) {
	raw, err := os.ReadFile("../../clients/extension/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := readManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	committed := m.Version
	for _, tt := range []struct{ release, want string }{
		{"dev", committed}, {"", committed}, {"v1.5.42", "1.5.42"}, {"1.6.0-2-gabc", "1.6.0"},
	} {
		if err := applyReleaseVersion(path, &m, tt.release); err != nil {
			t.Fatal(err)
		}
		got, err := readManifest(path)
		if err != nil || got.Version != tt.want || m.Version != tt.want || got.Key != m.Key {
			t.Fatalf("release %q: %+v, %v; want %s", tt.release, got, err, tt.want)
		}
	}
}
