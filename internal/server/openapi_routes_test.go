package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Audit D-02: every endpoint is described, and nothing is described that does
// not exist. Pages and static files are registered with mux.Handle and are not
// part of the API.
func TestOpenAPIDescribesEveryRoute(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`\.HandleFunc\(`)
	route := regexp.MustCompile(`\.HandleFunc\("([A-Z]+) (/[^"]*)"`)
	registered := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		found := route.FindAllStringSubmatch(string(src), -1)
		if n := len(call.FindAll(src, -1)); n != len(found) {
			t.Errorf("%s: %d of %d routes are not written as \"METHOD /path\"", f, n-len(found), n)
		}
		for _, m := range found {
			registered[m[1]+" "+strings.ReplaceAll(m[2], "...}", "}")] = true
		}
	}

	described := map[string]bool{}
	pathLine := regexp.MustCompile(`^  (/\S*):$`)
	methodLine := regexp.MustCompile(`^    (get|put|post|delete|patch|head|options):$`)
	path := ""
	_, paths, ok := strings.Cut(string(openAPISpec), "\npaths:\n")
	if !ok {
		t.Fatal("no paths in openapi.yaml")
	}
	for _, line := range strings.Split(paths, "\n") {
		if m := pathLine.FindStringSubmatch(line); m != nil {
			path = m[1]
		} else if m := methodLine.FindStringSubmatch(line); m != nil {
			described[strings.ToUpper(m[1])+" "+path] = true
		}
	}

	if len(registered) == 0 || len(described) == 0 {
		t.Fatalf("%d routes, %d descriptions", len(registered), len(described))
	}
	for r := range registered {
		if !described[r] {
			t.Errorf("%s is missing in docs/openapi.yaml", r)
		}
	}
	for d := range described {
		if !registered[d] {
			t.Errorf("%s is described but does not exist", d)
		}
	}
}
