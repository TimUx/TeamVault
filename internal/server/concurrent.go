package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"

	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/store"
)

// changeBundle is the only way to change the instance settings besides
// savePolicy: change gets the current state while no one else can save. It
// returns false to leave everything as it is.
func (a *API) changeBundle(change func(b *instcfg.Bundle) bool) (bool, error) {
	a.configMu.Lock()
	defer a.configMu.Unlock()
	b := instcfg.Load(a.App.Config)
	if !change(&b) {
		return false, nil
	}
	return true, instcfg.Save(a.App.Config, a.App.ConfigStore, b)
}

// editBundle is changeBundle for handlers: change answers the request itself
// when it returns false.
func (a *API) editBundle(w http.ResponseWriter, change func(b *instcfg.Bundle) bool) bool {
	ok, err := a.changeBundle(change)
	if err != nil {
		writeInternal(w, err)
		return false
	}
	return ok
}

// saveUser stores what changed between before and u, and answers the request
// if that fails.
func (a *API) saveUser(w http.ResponseWriter, r *http.Request, before store.UserRecord, u *store.UserRecord) bool {
	return a.storeOK(w, a.App.Vault.UpdateUser(r.Context(), before, *u))
}

// saveUserRoles is saveUser for changes that may make someone platform admin,
// see mayChangeTenantLDAP, or take that role from the last one.
func (a *API) saveUserRoles(w http.ResponseWriter, r *http.Request, before store.UserRecord, u *store.UserRecord, ldapServer string) bool {
	a.tenantStatusMu.Lock()
	defer a.tenantStatusMu.Unlock()
	if !userHasRoleJSON(u.RolesJSON, "platform_admin") {
		if err := a.keepsPlatformAdmin(r.Context(), before); err != nil {
			a.writeLockout(w, err)
			return false
		}
	}
	a.ldapRightsMu.Lock()
	defer a.ldapRightsMu.Unlock()
	// Again: the connection may have changed since the caller asked.
	return a.ldapServerConfirmed(w, before, u, ldapServer) && a.saveUser(w, r, before, u)
}

// ldapServerConfirmed asks before an LDAP account of a tenant with its own
// connection becomes platform admin. The tenant's admin chose that server, and
// it decides who can sign in to the account. ldapServer is the one the platform
// admin was shown.
func (a *API) ldapServerConfirmed(w http.ResponseWriter, before store.UserRecord, u *store.UserRecord, ldapServer string) bool {
	if u.AuthBackend != "ldap" || userHasRoleJSON(before.RolesJSON, "platform_admin") || !userHasRoleJSON(u.RolesJSON, "platform_admin") {
		return true
	}
	b := a.bundle()
	if !b.HasOwnLDAP(string(u.TenantID)) {
		return true
	}
	cfg := b.LDAPForTenant(string(u.TenantID))
	server := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if ldapServer == server {
		return true
	}
	writeJSON(w, http.StatusConflict, map[string]string{
		"code": "ldap_platform_admin", "ldap_server": server,
		"error": "Dieses Konto meldet sich über den LDAP-Server " + server + " an, den die Organisation selbst eingetragen hat. Wer ihn betreibt, kann sich damit als Plattform-Administrator anmelden. Sicherer ist ein lokales Konto mit 2FA.",
	})
	return false
}

func (a *API) storeOK(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "Die Daten wurden gleichzeitig an anderer Stelle geändert. Es wurde nichts gespeichert; bitte die Seite neu laden und noch einmal versuchen.")
	default:
		writeInternal(w, err)
	}
	return false
}

// changeUser applies change to the current record. If the same fields change
// at the same moment, it starts again with the new state.
func (a *API) changeUser(ctx context.Context, tenant store.TenantID, id store.UserID, change func(u *store.UserRecord) error) (*store.UserRecord, error) {
	for try := 1; ; try++ {
		u, err := a.App.Vault.GetUser(ctx, tenant, id)
		if err != nil {
			return nil, err
		}
		before := *u
		if err := change(u); err != nil {
			return nil, err
		}
		err = a.App.Vault.UpdateUser(ctx, before, *u)
		if err == nil {
			return u, nil
		}
		if !errors.Is(err, store.ErrConflict) || try == 5 {
			return nil, err
		}
	}
}

var errLastPlatformAdmin = errors.New("last platform admin")

// keepsPlatformAdmin returns errLastPlatformAdmin if nobody could administrate
// the instance without u. The caller holds tenantStatusMu until the change is stored.
func (a *API) keepsPlatformAdmin(ctx context.Context, u store.UserRecord) error {
	if u.Status == "disabled" || !userHasRoleJSON(u.RolesJSON, "platform_admin") {
		return nil
	}
	return a.otherPlatformAdmin(ctx, func(o store.UserRecord) bool { return o.ID == u.ID })
}

// otherPlatformAdmin looks for a usable platform admin besides those that are
// about to be locked out.
func (a *API) otherPlatformAdmin(ctx context.Context, leaving func(store.UserRecord) bool) error {
	tenants, err := a.App.Vault.ListTenants(ctx)
	if err != nil {
		return err
	}
	for _, t := range tenants {
		if t.Status == "disabled" {
			continue
		}
		users, err := a.tenantUsers(ctx, t.ID)
		if err != nil {
			return err
		}
		for _, u := range users {
			if u.Status != "disabled" && !unusedAccount(u) && userHasRoleJSON(u.RolesJSON, "platform_admin") && !leaving(u) {
				return nil
			}
		}
	}
	return errLastPlatformAdmin
}

func (a *API) writeLockout(w http.ResponseWriter, err error) {
	if errors.Is(err, errLastPlatformAdmin) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeInternal(w, err)
}

var errNothingToDo = errors.New("nothing to do")

// disableLDAPUser disables an account that is gone from the directory, unless
// it was disabled or moved to another login meanwhile. The last platform admin
// stays, or nobody could administrate the instance any more.
func (a *API) disableLDAPUser(ctx context.Context, tenant store.TenantID, id store.UserID) (*store.UserRecord, error) {
	a.tenantStatusMu.Lock()
	defer a.tenantStatusMu.Unlock()
	return a.changeUser(ctx, tenant, id, func(u *store.UserRecord) error {
		if u.AuthBackend != "ldap" || u.Status == "disabled" {
			return errNothingToDo
		}
		if err := a.keepsPlatformAdmin(ctx, *u); err != nil {
			return err
		}
		u.Status = "disabled"
		return nil
	})
}
