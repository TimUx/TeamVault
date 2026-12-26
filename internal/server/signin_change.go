package server

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/store"
)

// Whoever points LDAP to a server of their own decides which password is right
// there. For a recovery that is the same as resetting the sign-in of everybody
// in the directory, see recovery_involved.go. Single sign-on does not need
// this: accounts are linked to the issuer, another one cannot open them.

// ldapTarget names what decides about LDAP passwords in the tenant, "" without
// LDAP. The bind account does not matter.
func ldapTarget(b *instcfg.Bundle, tenant store.TenantID) string {
	c := b.LDAPForTenant(string(tenant))
	if !c.Enabled {
		return ""
	}
	return fmt.Sprintf("%q %d %t %t %t %q %q", strings.ToLower(strings.TrimSpace(c.Host)), c.Port, c.UseTLS, c.StartTLS, c.InsecureSkipVerify, c.BaseDN, c.UserFilter)
}

// editLDAP is editBundle for changes of LDAP connections. The accounts are
// marked first: a mark without the change does little harm.
func (a *API) editLDAP(w http.ResponseWriter, r *http.Request, sess session.Session, change func(b *instcfg.Bundle) bool) bool {
	tenants, err := a.App.Vault.ListTenants(r.Context())
	if err != nil {
		writeInternal(w, err)
		return false
	}
	return a.editBundle(w, func(b *instcfg.Bundle) bool {
		before := map[store.TenantID]string{}
		for _, t := range tenants {
			before[t.ID] = ldapTarget(b, t.ID)
		}
		if !change(b) {
			return false
		}
		for _, t := range tenants {
			if now := ldapTarget(b, t.ID); now == "" || now == before[t.ID] {
				continue
			}
			if err := a.noteLDAPChange(r, sess, t.ID); err != nil {
				writeInternal(w, err)
				return false
			}
		}
		return true
	})
}

// noteLDAPChange marks the accounts the server could let somebody into. 2FA in
// TeamVault protects the others, and resetting it leaves a mark of its own.
func (a *API) noteLDAPChange(r *http.Request, sess session.Session, tenant store.TenantID) error {
	users, err := a.tenantUsers(r.Context(), tenant)
	if err != nil {
		return err
	}
	for _, u := range users {
		if u.ID == sess.UserID || u.AuthBackend != "ldap" || u.TotpEnabled {
			continue
		}
		if _, err := a.changeUser(r.Context(), tenant, u.ID, func(u *store.UserRecord) error {
			noteHandling(sess, u, true)
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}
