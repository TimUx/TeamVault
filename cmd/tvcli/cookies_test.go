package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sessionServer(t *testing.T) (*httptest.Server, *string) {
	t.Helper()
	seen := new(string)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = r.Header.Get("Cookie")
		switch r.URL.Path {
		case "/api/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "tv_session", Value: "s-" + r.Host, Path: "/"})
		case "/api/auth/logout":
			http.SetCookie(w, &http.Cookie{Name: "tv_session", Path: "/", MaxAge: -1})
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(s.Close)
	return s, seen
}

func testClient(t *testing.T, base, key string) *client {
	t.Helper()
	c, err := newClient(base, key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSessionIsSentOnlyToItsServer(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("AppData", dir)
	a, seenA := sessionServer(t)
	b, seenB := sessionServer(t)
	for _, s := range []*httptest.Server{a, b} {
		if s == b { // before the login at b: nothing of a may arrive
			if _, err := testClient(t, b.URL, "").getJSON("/api/me"); err != nil || *seenB != "" {
				t.Fatalf("foreign server got %q, %v", *seenB, err)
			}
		}
		if err := testClient(t, s.URL, "").login("t", "u", "p", ""); err != nil {
			t.Fatal(err)
		}
	}
	get := func(base, key string) {
		t.Helper()
		if _, err := testClient(t, base, key).getJSON("/api/me"); err != nil {
			t.Fatal(err)
		}
	}
	get(a.URL, "")
	if *seenA != "tv_session=s-"+strings.TrimPrefix(a.URL, "http://") {
		t.Fatalf("own session missing: %q", *seenA)
	}
	get(a.URL, "tvk_x")
	if *seenA != "" {
		t.Fatalf("session sent along with an API key: %q", *seenA)
	}
	if err := testClient(t, a.URL, "").logout(); err != nil {
		t.Fatal(err)
	}
	get(a.URL, "")
	get(b.URL, "")
	if *seenA != "" || *seenB == "" {
		t.Fatalf("after logout: a=%q b=%q", *seenA, *seenB)
	}
	b.Close()
	if err := testClient(t, b.URL, "").logout(); err == nil {
		t.Fatal("unreachable server not reported")
	}
	if cf := testClient(t, b.URL, "").readCookieFile(); len(cf.Servers) != 0 {
		t.Fatalf("session kept: %v", cf.Servers)
	}
}

func TestOldCookieFileIsNotSent(t *testing.T) {
	s, seen := sessionServer(t)
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("AppData", dir)
	state := testClient(t, s.URL, "").state
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte(`{"cookies":[{"Name":"tv_session","Value":"old"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := testClient(t, s.URL, "").getJSON("/api/me"); err != nil || *seen != "" {
		t.Fatalf("sent %q, %v", *seen, err)
	}
}

func TestServerKey(t *testing.T) {
	same := []string{"https://Vault.example", "https://vault.example:443/", " HTTPS://vault.example"}
	for _, base := range same {
		if k, _, err := serverKey(base); err != nil || k != "https://vault.example:443" {
			t.Errorf("%q -> %q, %v", base, k, err)
		}
	}
	for _, base := range []string{"http://vault.example:443", "https://vault.example/tv", "https://vault.example:8443"} {
		if k, _, err := serverKey(base); err != nil || k == "https://vault.example:443" {
			t.Errorf("%q -> %q, %v", base, k, err)
		}
	}
	for _, base := range []string{"", "vault.example", "ftp://vault.example"} {
		if _, _, err := serverKey(base); err == nil {
			t.Errorf("%q accepted", base)
		}
	}
}

func TestSecretFlags(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(file, []byte(" ge heim \r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value := ""
	provided := map[string]bool{"password-file": true}
	if err := resolveSecretFile(provided, "password", "x", file, &value); err != nil || value != " ge heim " || !provided["password"] {
		t.Fatalf("%q %v %v", value, provided, err)
	}
	if err := resolveSecretFile(provided, "password", "x", file, &value); err == nil {
		t.Fatal("both flags accepted")
	}

	stdin := os.Stdin
	defer func() { os.Stdin, stdinUsed = stdin, false }()
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	os.Stdin = f
	if v, err := readInput("-", "x", true); err != nil || v != " ge heim " {
		t.Fatalf("stdin: %q, %v", v, err)
	}
	if _, err := readInput("-", "x", true); err == nil {
		t.Fatal("standard input used twice")
	}
}

func TestSecretArgumentsRejected(t *testing.T) {
	for _, spec := range []string{"secret=label:private", "ssh_private_key=label:private", "bad-private"} {
		if _, err := parseExtraFlag(spec, false); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatal("accepted or echoed confidential field")
		}
	}
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if v, err := parseExtraFlag("secret=label:"+path, true); err != nil || v["value"] != "private" {
		t.Fatal("secret file failed")
	}
	if err := escrowCombine([]string{"deadbeef", "cafebabe"}); err == nil || strings.Contains(err.Error(), "deadbeef") {
		t.Fatal("expected a safe error for missing files")
	}
}
