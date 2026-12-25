package server

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/auth/totp"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/store"
)

// requestSecure reports whether the client connection should be treated as HTTPS
// (direct TLS or reverse-proxy X-Forwarded-Proto).
func requestSecure(r *http.Request, trustForwarded bool) bool {
	if r.TLS != nil {
		return true
	}
	if !trustForwarded {
		return false
	}
	proto := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
	return proto == "https"
}

func trustForwarded() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("TEAMVAULT_TRUST_FORWARDED")))
	return trustForwardedValue(v)
}

func trustForwardedValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

// TrustForwardedEnabled reports whether forwarded headers are trusted (for startup warnings).
func TrustForwardedEnabled() bool {
	return trustForwarded()
}

func (a *API) cookiePath(r *http.Request) string {
	if bp := a.resolveBasePath(r); bp != "" {
		return bp
	}
	return "/"
}

func (a *API) setSessionCookie(w http.ResponseWriter, r *http.Request, sess session.Session) {
	http.SetCookie(w, &http.Cookie{
		Name:     "tv_session",
		Value:    sess.ID,
		Path:     a.cookiePath(r),
		HttpOnly: true,
		Secure:   a.requestSecure(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  sess.ExpiresAt,
	})
}

func (a *API) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: "tv_session", Value: "", Path: a.cookiePath(r), MaxAge: -1,
		HttpOnly: true, Secure: a.requestSecure(r), SameSite: http.SameSiteLaxMode,
	})
}

func (a *API) sealTOTP(u *store.UserRecord, plain string) ([]byte, error) {
	return totp.SealWith(a.App.ConfigStore, string(u.TenantID), string(u.ID), plain)
}

func (a *API) openTOTP(u *store.UserRecord) (string, error) {
	if !totp.IsBound(u.TotpSecretEnc) && !a.bundle().TOTPBound {
		return totp.OpenUnbound(a.App.ConfigStore, u.TotpSecretEnc)
	}
	return totp.OpenWith(a.App.ConfigStore, string(u.TenantID), string(u.ID), u.TotpSecretEnc)
}

// bindTOTPSecrets converts secrets of older versions once. Afterwards only
// secrets bound to their account count: one copied from another account in the
// database does not work. restored: the accounts come from a backup.
func (a *API) bindTOTPSecrets(restored bool) {
	if a.App == nil || a.App.Vault == nil || !a.App.Config.Initialized || a.bundle().TOTPBound && !restored {
		return
	}
	ctx := context.Background()
	err := func() error {
		tenants, err := a.App.Vault.ListTenants(ctx)
		if err != nil {
			return err
		}
		for _, t := range tenants {
			users, err := a.tenantUsers(ctx, t.ID)
			if err != nil {
				return err
			}
			for _, u := range users {
				if len(u.TotpSecretEnc) == 0 || totp.IsBound(u.TotpSecretEnc) {
					continue
				}
				plain, err := totp.OpenUnbound(a.App.ConfigStore, u.TotpSecretEnc)
				if err != nil { // did not work before either
					log.Printf("WARN: 2FA secret of user %s is unreadable; an admin has to reset it", u.ID)
					continue
				}
				before := u
				if u.TotpSecretEnc, err = a.sealTOTP(&u, plain); err != nil {
					return err
				}
				if err := a.App.Vault.UpdateUser(ctx, before, u); err != nil {
					return err
				}
			}
		}
		_, err = a.changeBundle(func(b *instcfg.Bundle) bool {
			changed := !b.TOTPBound
			b.TOTPBound = true
			return changed
		})
		return err
	}()
	if err != nil {
		log.Printf("WARN: 2FA secrets not converted: %v", err)
	}
}

// withSecurity wraps the mux: security headers + Origin check for cookie-auth mutating requests.
func (a *API) withSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; worker-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if a.requestSecure(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		// First, so that an outdated client learns the actual reason.
		if !a.clientVersionOK(w, r) {
			return
		}
		if isMutating(r.Method) && strings.HasPrefix(r.URL.Path, "/api/") {
			if !a.originOK(r) {
				writeErr(w, http.StatusForbidden, "origin check failed")
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			a.vaultGate.RLock()
			defer a.vaultGate.RUnlock()
		}
		next.ServeHTTP(w, r)
	})
}

// lockVault waits until no other request uses the vault and holds up new ones, so
// that nothing is written to a store that is about to be replaced. The timeouts of
// the HTTP server limit how long a slow request can delay it. Only for API handlers,
// which hold the gate for reading; they must call unlock before returning.
func (a *API) lockVault() (unlock func()) {
	a.vaultGate.RUnlock()
	a.vaultGate.Lock()
	return func() {
		a.vaultGate.Unlock()
		a.vaultGate.RLock()
	}
}

func isMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func (a *API) originOK(r *http.Request) bool {
	if ah := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(ah), "bearer ") {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		if _, err := r.Cookie("tv_session"); err != nil {
			return true // no cookie session (e.g. unauthenticated) — other checks apply
		}
		ref := r.Header.Get("Referer")
		if ref == "" {
			return false // cookie + mutating without Origin/Referer
		}
		return a.sameHost(r, ref)
	}
	return a.sameHost(r, origin)
}

func (a *API) sameHost(r *http.Request, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, a.csrfHost(r))
}

// csrfHost is the host used for Origin/Referer CSRF checks.
// Prefer configured PublicURL; never trust client X-Forwarded-Host for CSRF.
func (a *API) csrfHost(r *http.Request) string {
	if pub := strings.TrimSpace(a.bundle().PublicAccess.PublicURL); pub != "" {
		if u, err := url.Parse(pub); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return r.Host
}
