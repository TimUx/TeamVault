package server

import (
	"context"
	"errors"
	"net/http"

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
		writeErr(w, http.StatusInternalServerError, err.Error())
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
// see mayChangeTenantLDAP.
func (a *API) saveUserRoles(w http.ResponseWriter, r *http.Request, before store.UserRecord, u *store.UserRecord) bool {
	a.ldapRightsMu.Lock()
	defer a.ldapRightsMu.Unlock()
	return a.saveUser(w, r, before, u)
}

func (a *API) storeOK(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, "Die Daten wurden gleichzeitig an anderer Stelle geändert. Es wurde nichts gespeichert; bitte die Seite neu laden und noch einmal versuchen.")
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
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

var errNothingToDo = errors.New("nothing to do")

// disableLDAPUser disables an account that is gone from the directory, unless
// it was disabled or moved to another login meanwhile.
func (a *API) disableLDAPUser(ctx context.Context, tenant store.TenantID, id store.UserID) (*store.UserRecord, error) {
	return a.changeUser(ctx, tenant, id, func(u *store.UserRecord) error {
		if u.AuthBackend != "ldap" || u.Status == "disabled" {
			return errNothingToDo
		}
		u.Status = "disabled"
		return nil
	})
}
