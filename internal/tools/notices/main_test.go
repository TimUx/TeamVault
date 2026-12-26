package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Audit B-06: a component without a license text stops the build.
func TestNoticesCoverEveryComponent(t *testing.T) {
	t.Chdir("../../..")
	text, err := collect([]target{server})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"golang.org/x/crypto v", "modernc.org/sqlite v", "hash-wasm 4.11.0", "tweetnacl 1.0.3",
		"secrets.js-grempe 2.0.0", "package shamir", "Mozilla Public License", "Copyright 2009 The Go Authors"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("%q is missing", want)
		}
	}
	if strings.Contains(string(text), "  - "+ownModule) {
		t.Error("TeamVault lists itself")
	}
}

func TestLicenseFilesAreRecognised(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"LICENSE", "LICENCE.md", "LICENSE-MIT", "COPYING", "NOTICE.txt", "UNLICENSE", "license.go", "README.md"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	found := texts{}
	if err := found.addDir("x", dir); err != nil || len(found["x"]) != 6 {
		t.Fatalf("%v %v", found, err)
	}
}
