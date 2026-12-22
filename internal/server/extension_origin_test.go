package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExtensionOrigin(t *testing.T) {
	const ext = "extension/1.5.42"
	for _, c := range []struct {
		origin, client string
		want           bool
	}{
		{"chrome-extension://jemjafcjmmjpeecmnlbhjkdneoodffeh", ext, true},
		{"moz-extension://6f1d2c3b-0000-4000-8000-000000000000", ext, true},
		{"chrome-extension://jemjafcjmmjpeecmnlbhjkdneoodffeh", "", false},
		{"chrome-extension://jemjafcjmmjpeecmnlbhjkdneoodffeh", "web/1.5.42", false},
		{"chrome-extension://", ext, false},
		{"https://evil.example.test", ext, false},
		{"https://chrome-extension", ext, false},
		{"null", ext, false},
		{"", ext, false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
		if c.client != "" {
			r.Header.Set(ClientHeader, c.client)
		}
		if got := extensionOrigin(r, c.origin); got != c.want {
			t.Errorf("origin %q client %q: got %v", c.origin, c.client, got)
		}
	}
}
