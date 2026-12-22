package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every page the web app can send someone to must exist on the server.
func TestAppPagesServed(t *testing.T) {
	core, err := os.ReadFile("static/js/core.js")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`const routes = \[([^\]]*)\]`).FindSubmatch(core)
	if list == nil {
		t.Fatal("list of pages not found in core.js")
	}
	h := Handler("")
	for _, page := range strings.Split(string(list[1]), ",") {
		page = strings.Trim(strings.TrimSpace(page), `"`)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, page, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `id="app"`) {
			t.Errorf("%s: %d", page, rec.Code)
		}
	}
}
