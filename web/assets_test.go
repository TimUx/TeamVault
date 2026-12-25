package web

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// After an update the old service worker still answers the first page load from
// its cache. It must not find the scripts of the new page there.
func TestPageAndServiceWorkerUseVersionedAssets(t *testing.T) {
	get := func(path string) string {
		rec := httptest.NewRecorder()
		Handler("/vault").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		return rec.Body.String()
	}
	page, sw := get("/app"), get("/sw.js")
	m := regexp.MustCompile(`const ASSETS = "(\?v=[0-9a-f]{12})";`).FindStringSubmatch(sw)
	if m == nil {
		t.Fatal("service worker has no asset version")
	}
	refs := regexp.MustCompile(`(?:src|href)="/vault(/[^"]+\.(?:js|css)[^"]*)"`).FindAllStringSubmatch(page, -1)
	if len(refs) < 20 {
		t.Fatalf("only %d scripts and stylesheets found", len(refs))
	}
	for _, ref := range refs {
		path, ok := strings.CutSuffix(ref[1], m[1])
		if !ok {
			t.Errorf("%s has no version", ref[1])
		}
		if !strings.Contains(sw, `"`+path+`"`) {
			t.Errorf("%s is missing in the offline copy", path)
		}
		get(ref[1])
	}
	for _, name := range []string{"cryptocore.js", "app.js", "js/core.js"} {
		if !strings.Contains(page, `/`+name+m[1]+`" integrity="sha384-`) {
			t.Errorf("%s has no integrity value", name)
		}
	}
}
