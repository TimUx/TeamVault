package backend

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOutdatedClientIsRefusedOnlineAndOffline(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	old := ClientVersion
	ClientVersion = "1.5.41"
	defer func() { ClientVersion = old }()

	minVersion, stated := "1.5.42", ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/version":
			_, _ = w.Write([]byte(`{"version":"1.5.43","min_client_version":"` + minVersion + `"}`))
		case "/api/client-downloads":
			_, _ = w.Write([]byte(`{}`))
		default:
			stated = r.Header.Get("X-TeamVault-Client")
			if minVersion != "" {
				w.WriteHeader(http.StatusUpgradeRequired)
				_, _ = w.Write([]byte(`{"error":"x","code":"client_outdated","min_client_version":"` + minVersion + `"}`))
				return
			}
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer server.Close()
	origin, err := OfflineOrigin(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := NewClient(server.URL, "")

	if _, err := Unlock(c, []byte("TEST_ONLY_master"), nil); !IsOutdated(err) || ErrorCode(err) != "outdated" || !strings.Contains(err.Error(), "1.5.42") {
		t.Fatalf("unlock: %v", err)
	}
	if stated != "desktop/1.5.41" {
		t.Fatalf("stated client = %q", stated)
	}
	// The refusal is remembered for the time without a server.
	if err := LoadClientPolicy(origin).CheckVersion(); !IsOutdated(err) {
		t.Fatalf("offline check: %v", err)
	}
	info, err := CheckForUpdate(server.URL, ClientVersion)
	if err != nil || !info.Required || info.Min != "1.5.42" {
		t.Fatalf("update info: %+v, %v", info, err)
	}

	// The updated app opens the offline copy again without a server.
	ClientVersion = "1.5.42"
	if err := LoadClientPolicy(origin).CheckVersion(); err != nil {
		t.Fatalf("after update: %v", err)
	}
	// Lifting the limit on the server reaches an outdated app, too.
	ClientVersion, minVersion = "1.5.41", ""
	if info, err := CheckForUpdate(server.URL, ClientVersion); err != nil || info.Required {
		t.Fatalf("limit lifted: %+v, %v", info, err)
	}
	if err := LoadClientPolicy(origin).CheckVersion(); err != nil {
		t.Fatalf("limit lifted, offline: %v", err)
	}
}
