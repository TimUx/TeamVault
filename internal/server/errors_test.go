package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// germanSentence is what people may see as it is; anything else has to be a
// key of germanErrors.
var germanSentence = regexp.MustCompile(`^[A-ZÄÖÜ0-9].*[.!?]$`)

// Audit U-01: messages are German, and internal errors stay in the log.
func TestErrorsAreGerman(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	calls := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 3 {
				return true
			}
			if fn, ok := call.Fun.(*ast.Ident); !ok || fn.Name != "writeErr" {
				return true
			}
			calls++
			at := fset.Position(call.Pos())
			status, _ := call.Args[1].(*ast.SelectorExpr)
			internal := status != nil && status.Sel.Name == "StatusInternalServerError"
			ast.Inspect(call.Args[2], func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" && internal {
					t.Errorf("%s: internal error sent to the client, use writeInternal", at)
				}
				return true
			})
			if lit, ok := call.Args[2].(*ast.BasicLit); ok {
				msg, _ := strconv.Unquote(lit.Value)
				if _, known := germanErrors[msg]; !known && !germanSentence.MatchString(msg) {
					t.Errorf("%s: %q is neither a German sentence nor in germanErrors", at, msg)
				}
			}
			return true
		})
	}
	if calls < 100 {
		t.Fatalf("only %d calls found", calls)
	}
	codes := map[string]string{}
	for msg, text := range germanErrors {
		if !germanSentence.MatchString(text) {
			t.Errorf("%q: %q is no sentence", msg, text)
		}
		if other, taken := codes[errorCode(msg)]; taken {
			t.Errorf("%q and %q share a code", msg, other)
		}
		codes[errorCode(msg)] = msg
	}
}

func TestInternalErrorsOnlyGoToTheLog(t *testing.T) {
	var logged bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(previous)
	rec := httptest.NewRecorder()
	(&API{}).storeOK(rec, errors.New("UNIQUE constraint failed: users.username (2067)"))
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusInternalServerError || out["code"] != "internal" || strings.Contains(rec.Body.String(), "UNIQUE") {
		t.Fatalf("%d %v", rec.Code, out)
	}
	if ref := out["ref"]; len(ref) != 8 || !strings.Contains(out["error"], ref) || !strings.Contains(logged.String(), ref) || !strings.Contains(logged.String(), "UNIQUE") || !strings.Contains(logged.String(), "TestInternalErrors") {
		t.Fatalf("reference missing: %v, log %q", out, logged.String())
	}
}
