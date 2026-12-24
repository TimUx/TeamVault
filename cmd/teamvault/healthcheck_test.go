package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthcheck(t *testing.T) {
	answer := `{"ok":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/health" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(answer))
	}))
	addr := strings.TrimPrefix(srv.URL, "http://")
	_, port, _ := strings.Cut(addr, ":")
	for _, a := range []string{addr, ":" + port, "0.0.0.0:" + port} {
		if err := healthcheck(a); err != nil {
			t.Errorf("healthcheck(%q): %v", a, err)
		}
	}
	answer = `{"ok":false}`
	if healthcheck(addr) == nil {
		t.Error("unhealthy storage reported as healthy")
	}
	srv.Close()
	if healthcheck(addr) == nil {
		t.Error("stopped server reported as healthy")
	}
}
