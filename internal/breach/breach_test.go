package breach

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func hash(s string) string {
	sum := sha1.Sum([]byte(s))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func TestSingleFile(t *testing.T) {
	for _, eol := range []string{"\n", "\r\n"} {
		var lines []string
		byPrefix := map[string][]string{}
		for i := range 3000 {
			h := hash(fmt.Sprint("leaked-", i))
			lines = append(lines, h+fmt.Sprintf(":%d", i%977+1))
			byPrefix[h[:5]] = append(byPrefix[h[:5]], h[5:])
		}
		slices.Sort(lines)
		dir := t.TempDir()
		l := Open("", dir)
		if err := l.Available(); !errors.Is(err, ErrNoList) {
			t.Fatal(err)
		}
		_ = os.MkdirAll(filepath.Join(dir, "breach"), 0o700)
		if err := os.WriteFile(filepath.Join(dir, "breach", listName), []byte(strings.Join(lines, eol)), 0o600); err != nil {
			t.Fatal(err)
		}
		for p, want := range byPrefix {
			got, err := l.Range(p)
			slices.Sort(want)
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("%s: %v %v %v", p, got, want, err)
			}
		}
		for i := range 3000 {
			if ok, err := l.Contains(fmt.Sprint("leaked-", i)); err != nil || !ok {
				t.Fatal(i, ok, err)
			}
			if ok, err := l.Contains(fmt.Sprint("safe-", i)); err != nil || ok {
				t.Fatal(i, ok, err)
			}
		}
	}
}

func TestUnsortedListIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.txt")
	var b strings.Builder
	for i := range 500 {
		b.WriteString(hash(fmt.Sprint(i)) + ":1\n")
	}
	_ = os.WriteFile(path, []byte(b.String()), 0o600)
	if ok, err := Open(path, "").Contains("1"); !errors.Is(err, ErrUnsorted) {
		t.Fatal(ok, err)
	}
}

func TestFolderAndOnline(t *testing.T) {
	h := hash("hunter2")
	body := h[5:] + ":17\r\n" + strings.Repeat("0", 35) + ":0"
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "00000.txt"), nil, 0o600)
	_ = os.WriteFile(filepath.Join(dir, h[:5]+".txt"), []byte(body), 0o600)
	l := Open(dir, "")
	if ok, err := l.Contains("hunter2"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := l.Contains("anything else"); err == nil {
		t.Fatal("a missing prefix file must be an error")
	}
	if _, err := l.Range("../.."); err == nil {
		t.Fatal("path accepted as prefix")
	}
	var asked string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	OnlineURL = ts.URL + "/"
	got, err := OnlineRange(context.Background(), h[:5])
	if err != nil || len(got) != 1 || got[0] != h[5:] || asked != "/"+h[:5] {
		t.Fatal(got, err, asked)
	}
}
