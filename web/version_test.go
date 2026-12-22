package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/teamvault/teamvault/internal/buildinfo"
)

func TestServerVersionReachesPageAndServiceWorker(t *testing.T) {
	old := buildinfo.Version
	defer func() { buildinfo.Version = old }()
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		Handler("/vault").ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}
	for version, want := range map[string]string{"v1.5.42": "v1.5.42", `1.0"><x>`: "1.0x"} {
		buildinfo.Version = version
		if page := get("/app").Body.String(); !strings.Contains(page, `<meta name="tv-version" content="`+want+`" />`) {
			t.Fatalf("version %q missing in page", version)
		}
		sw := get("/sw.js")
		if !strings.Contains(sw.Body.String(), `-`+want+`";`) || strings.Contains(sw.Body.String(), "__TV_VERSION__") {
			t.Fatalf("version %q missing in service worker", version)
		}
		if ct := sw.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
			t.Fatalf("service worker type %q", ct)
		}
	}
}
