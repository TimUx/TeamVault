package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestsStateVersionAndOrigin(t *testing.T) {
	old := version
	version = "1.5.41"
	defer func() { version = old }()
	outdated := false
	var got http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/client-downloads" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		got = r.Header.Clone()
		if outdated {
			w.WriteHeader(http.StatusUpgradeRequired)
			_, _ = w.Write([]byte(`{"code":"client_outdated","min_client_version":"1.5.42"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	c := &client{base: server.URL, http: server.Client()}
	if _, err := c.do(http.MethodPost, "/api/secrets", map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if got.Get("X-TeamVault-Client") != "cli/1.5.41" || got.Get("Origin") != server.URL {
		t.Fatalf("headers: %v", got)
	}
	outdated = true
	if _, err := c.getJSON("/api/me"); err == nil || !strings.Contains(err.Error(), "1.5.42") || !strings.Contains(err.Error(), "veraltet") {
		t.Fatalf("outdated: %v", err)
	}
}
