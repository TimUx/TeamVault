package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/teamvault/teamvault/internal/auth/session"
)

func isAPIKeySession(sess session.Session) bool {
	return strings.HasPrefix(sess.ID, "apk:")
}

func hasAPIKeyScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}

// isReadOnlyAPIKey is true when scopes are non-empty and only contain "read".
func isReadOnlyAPIKey(scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}
	for _, s := range scopes {
		if s != "read" {
			return false
		}
	}
	return true
}

func apiKeyReadAllowed(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	p := r.URL.Path
	switch {
	case p == "/api/me", p == "/api/vault/status", p == "/api/vault/crypto-params", p == "/api/vault/keys",
		p == "/api/secrets", p == "/api/users/public-keys", p == "/api/crypto/presets", p == "/api/groups",
		p == "/api/policy/client":
		return true
	case strings.HasPrefix(p, "/api/secrets/") && !strings.Contains(p[len("/api/secrets/"):], "/"):
		return true // GET /api/secrets/{id}
	case strings.HasPrefix(p, "/api/secrets/") && strings.HasSuffix(p, "/access"):
		return true
	case p == "/api/secrets/group-share-gaps":
		return true
	case strings.HasPrefix(p, "/api/secrets/") && strings.HasSuffix(p, "/group-member-keys"):
		return true
	default:
		return false
	}
}

// apiKeyScopesOK enforces API-key scopes. Cookie sessions (non-apk) are unrestricted by scopes.
// Model: read = GET allowlist; vault = vault/secret mutations (+ read GETs); admin = /api/admin/* (+ vault).
func apiKeyScopesOK(sess session.Session, r *http.Request) bool {
	if !isAPIKeySession(sess) {
		return true
	}
	scopes := sess.Scopes
	if len(scopes) == 0 {
		// Legacy keys without scopes: read-only GET allowlist (re-issue key with explicit scopes).
		return apiKeyReadAllowed(r)
	}
	p := r.URL.Path
	if isAccountAuthAPIPath(p) {
		return false
	}
	if isReadOnlyAPIKey(scopes) {
		return apiKeyReadAllowed(r)
	}
	if strings.HasPrefix(p, "/api/admin/") {
		return hasAPIKeyScope(scopes, "admin")
	}
	mutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
	if mutating {
		if !apiKeyVaultMutationAllowed(p) {
			return false
		}
		return hasAPIKeyScope(scopes, "vault") || hasAPIKeyScope(scopes, "admin")
	}
	// Non-admin GETs: read, vault, or admin
	return hasAPIKeyScope(scopes, "read") || hasAPIKeyScope(scopes, "vault") || hasAPIKeyScope(scopes, "admin")
}

func isAccountAuthAPIPath(p string) bool {
	return p == "/api/me/password" ||
		strings.HasPrefix(p, "/api/totp/") ||
		strings.HasPrefix(p, "/api/webauthn/") ||
		strings.HasPrefix(p, "/api/oidc/")
}

func apiKeyVaultMutationAllowed(p string) bool {
	if strings.HasPrefix(p, "/api/secrets") {
		return true
	}
	switch p {
	case "/api/vault/onboard", "/api/vault/change-master", "/api/vault/kdf-params":
		return true
	default:
		return false
	}
}

func normalizeAPIKeyScopes(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("scopes required: read, vault, and/or admin")
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(strings.ToLower(s))
		switch s {
		case "read", "vault", "admin":
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		default:
			return nil, errors.New("Unbekannter Scope " + s + ". Erlaubt sind read, vault und admin.")
		}
	}
	return out, nil
}
