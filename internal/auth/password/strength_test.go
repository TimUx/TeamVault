package password_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/auth/password"
)

func TestGuessablePasswords(t *testing.T) {
	raw, err := os.ReadFile("testdata/strength.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct{ Weak, Strong [][]string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases.Weak {
		if err := password.ValidateLocal(c[0], c[1:]...); !errors.Is(err, password.ErrTooGuessable) {
			t.Errorf("%q: %v (%.0f bits)", c[0], err, password.EstimateBits(c[0], c[1:]...))
		}
	}
	for _, c := range cases.Strong {
		if err := password.ValidateLocal(c[0], c[1:]...); err != nil {
			t.Errorf("%q: %v (%.0f bits)", c[0], err, password.EstimateBits(c[0], c[1:]...))
		}
	}
}

// The browser needs its own copy of the list.
func TestCommonWordsMatchBrowser(t *testing.T) {
	list, err := os.ReadFile("common-words.txt")
	if err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile("../../../web/static/secret-check.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"`+strings.TrimSpace(string(list))+`"`) {
		t.Fatal("common words differ between common-words.txt and secret-check.js")
	}
}
