package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image/png"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestNormalizeBasePath(t *testing.T) {
	if NormalizeBasePath("") != "" {
		t.Fatal("empty")
	}
	if NormalizeBasePath("/") != "" {
		t.Fatal("slash")
	}
	if NormalizeBasePath("/vault/") != "/vault" {
		t.Fatal("trim")
	}
	if NormalizeBasePath("vault") != "/vault" {
		t.Fatal("prefix")
	}
}

func TestInjectBase(t *testing.T) {
	in := []byte(`<a href="__TV_BASE__/app">x</a>`)
	out := string(InjectBase(in, "/vault"))
	if !strings.Contains(out, `href="/vault/app"`) {
		t.Fatalf("got %q", out)
	}
	outRoot := string(InjectBase(in, ""))
	if !strings.Contains(outRoot, `href="/app"`) {
		t.Fatalf("root got %q", outRoot)
	}
}

func TestStripBasePath(t *testing.T) {
	var got string
	h := StripBasePath("/vault", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Path
	}))
	req := httptest.NewRequest(http.MethodGet, "/vault/api/me", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || got != "/api/me" {
		t.Fatalf("code=%d path=%q", rr.Code, got)
	}
	req2 := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusNotFound {
		t.Fatalf("want 404 for unprefixed, got %d", rr2.Code)
	}
}

func TestHelpBaseRewrite(t *testing.T) {
	raw := []byte(`<head><link href="/styles.css" /><a href="/app">x</a><script src="/help/index.js"></script></head>`)
	out := string(HelpBaseRewrite(raw, "/vault"))
	if !strings.Contains(out, `href="/vault/app"`) || !strings.Contains(out, `src="/vault/help/index.js"`) {
		t.Fatalf("got %q", out)
	}
	if !strings.Contains(out, `meta name="tv-base" content="/vault"`) {
		t.Fatal("missing tv-base meta")
	}
	if strings.Contains(out, `window.__TV_BASE__`) {
		t.Fatal("inline __TV_BASE__ script must not be injected (CSP)")
	}
}

func TestQRCodeJSServed(t *testing.T) {
	h := Handler("/vault")
	req := httptest.NewRequest(http.MethodGet, "/qrcode.js", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d", rr.Code)
	}
	ct := rr.Header().Get("Content-Type")
	if !strings.Contains(ct, "javascript") && !strings.Contains(ct, "ecmascript") {
		// Go FileServer may use application/javascript or text/javascript
		t.Fatalf("content-type %q (body starts %q)", ct, rr.Body.String()[:min(40, rr.Body.Len())])
	}
	if !strings.Contains(rr.Body.String(), "TVQR") {
		t.Fatal("expected TVQR in qrcode.js")
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store, no-cache, must-revalidate, proxy-revalidate" {
		t.Fatalf("cache-control %q", got)
	}
	if got := rr.Header().Get("Pragma"); got != "no-cache" {
		t.Fatalf("pragma %q", got)
	}
}

func TestOfflineHardwareScriptHasIntegrity(t *testing.T) {
	h := Handler("/vault")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/app", nil))
	if rr.Code != http.StatusOK ||
		!regexp.MustCompile(`src="/vault/offline-hardware\.js\?v=[0-9a-f]+" integrity="sha384-`).MatchString(rr.Body.String()) {
		t.Fatal("offline hardware script must be included with integrity protection")
	}
}

func TestManifestScope(t *testing.T) {
	body := ManifestJSONForTest("/vault")
	if !strings.Contains(string(body), `"/vault/app"`) || !strings.Contains(string(body), `"/vault/"`) {
		t.Fatalf("manifest: %s", body)
	}
}

func TestManifestIconsExist(t *testing.T) {
	var m struct {
		Icons []struct{ Src, Sizes, Type, Purpose string }
	}
	rec := httptest.NewRecorder()
	Handler("").ServeHTTP(rec, httptest.NewRequest("GET", "/manifest.webmanifest", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	maskable := false
	for _, icon := range m.Icons {
		data, err := ReadStaticFile(strings.TrimPrefix(icon.Src, "/"))
		if err != nil {
			t.Fatalf("%s: %v", icon.Src, err)
		}
		if icon.Type != "image/png" {
			continue
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil || fmt.Sprintf("%dx%d", cfg.Width, cfg.Height) != icon.Sizes {
			t.Fatalf("%s is %dx%d, manifest says %s (%v)", icon.Src, cfg.Width, cfg.Height, icon.Sizes, err)
		}
		maskable = maskable || icon.Purpose == "maskable"
	}
	if !maskable {
		t.Fatal("no maskable icon")
	}
	if _, err := ReadStaticFile("icons/apple-touch-icon.png"); err != nil {
		t.Fatal(err)
	}
}
