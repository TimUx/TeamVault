package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/buildinfo"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/versioncheck"
)

// ClientHeader carries "<kind>/<version>" of a TeamVault client, for example
// "desktop/1.5.42". It is a statement of the client, not a proof: the minimum
// version keeps honest users off outdated clients and is no access control.
const ClientHeader = "X-TeamVault-Client"

// versionExempt lists what an outdated client still needs in order to learn
// about the update, to download it and to log out.
func versionExempt(path string) bool {
	switch path {
	case "/api/health", "/api/version", "/api/openapi.yaml", "/api/client-downloads",
		"/api/public/config", "/api/setup/status", "/api/setup/commit", "/api/auth/logout":
		return true
	default:
		return !strings.HasPrefix(path, "/api/")
	}
}

// effectiveMinClientVersion is the oldest version that may use the API, or ""
// if there is no limit. It never exceeds the server version, because this
// server could then not hand out any acceptable client, and it is inactive on
// builds without a release version.
func effectiveMinClientVersion(p instcfg.Policy, server string) string {
	want := p.MinClientVersionValue()
	current, ok := versioncheck.Core(server)
	if want == "" || !ok {
		return ""
	}
	if want == instcfg.MinClientVersionServer || !versioncheck.AtLeast(server, want) {
		return current
	}
	return want
}

func (a *API) minClientVersion() string {
	return effectiveMinClientVersion(a.bundle().Policy, buildinfo.Version)
}

// clientVersionOK rejects outdated clients and reports whether to go on.
func (a *API) clientVersionOK(w http.ResponseWriter, r *http.Request) bool {
	if versionExempt(r.URL.Path) {
		return true
	}
	p := a.bundle().Policy
	minVersion := effectiveMinClientVersion(p, buildinfo.Version)
	if minVersion == "" {
		return true
	}
	stated := r.Header.Get(ClientHeader)
	if stated == "" && !p.APIKeysNeedClientVersion() && isAPIKeyRequest(r) {
		return true // own scripts; recorded by auditUnversionedAPIKey
	}
	_, version, _ := strings.Cut(stated, "/")
	if versioncheck.AtLeast(version, minVersion) {
		return true
	}
	writeJSON(w, http.StatusUpgradeRequired, map[string]string{
		"error": fmt.Sprintf("Diese TeamVault-Version ist veraltet und wird vom Server nicht mehr zugelassen. "+
			"Bitte auf Version %s oder neuer aktualisieren (im Browser: Seite neu laden).", minVersion),
		"code":               "client_outdated",
		"min_client_version": minVersion,
	})
	return false
}

// isAPIKeyRequest mirrors sessionFrom: a session cookie takes precedence.
func isAPIKeyRequest(r *http.Request) bool {
	if _, err := r.Cookie("tv_session"); err == nil {
		return false
	}
	return strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tvk_")
}

// auditUnversionedAPIKey records at most once a day per key that it is used
// without a client version although a minimum version is in force.
func (a *API) auditUnversionedAPIKey(r *http.Request, sess session.Session) {
	if r.Header.Get(ClientHeader) != "" || a.minClientVersion() == "" {
		return
	}
	id, today := strings.TrimPrefix(sess.ID, "apk:"), time.Now().UTC().Format(time.DateOnly)
	a.unversionedMu.Lock()
	seen := a.unversionedKeys[id] == today
	if a.unversionedKeys == nil {
		a.unversionedKeys = map[string]string{}
	}
	a.unversionedKeys[id] = today
	a.unversionedMu.Unlock()
	if !seen {
		_ = a.App.Vault.AppendAudit(r.Context(), a.mutationAudit(r, sess, "client.version.missing", "api_key", id))
	}
}
