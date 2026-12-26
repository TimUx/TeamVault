package server

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/internal/versioncheck"
)

var clientSecretID = regexp.MustCompile(`^sec_[0-9a-f]{32}$`)

// newSecretID takes over the ID a client chose for a new secret. It has answered the request when it returns false.
func (a *API) newSecretID(w http.ResponseWriter, r *http.Request, tenant store.TenantID, wanted string, title, body []byte) (store.SecretID, bool) {
	if !checkEntryFormat(w, title, body) {
		return "", false
	}
	if !clientSecretID.MatchString(wanted) {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return "", false
	}
	id := store.SecretID(wanted)
	_, err := a.App.Vault.GetSecretMeta(r.Context(), tenant, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeInternal(w, err)
		return "", false
	}
	taken := err == nil
	trash, err := a.App.Vault.ListTrashedSecrets(r.Context(), tenant)
	if err != nil {
		writeInternal(w, err)
		return "", false
	}
	for _, t := range trash {
		taken = taken || t.Meta.ID == id
	}
	if taken {
		writeErr(w, http.StatusConflict, "id already in use")
		return "", false
	}
	return id, true
}

// checkEntryFormat accepts only entries in format 2. Clients up to 1.6.11
// write format 1, which is not bound to the secret.
func checkEntryFormat(w http.ResponseWriter, title, body []byte) bool {
	bound := cryptocore.IsBoundEntry(body)
	if bound != cryptocore.IsBoundEntry(title) {
		writeErr(w, http.StatusBadRequest, "title and body need the same format")
		return false
	}
	if !bound {
		writeErr(w, http.StatusConflict, "Es wurde nichts gespeichert: Dieses Programm ist zu alt. Bitte auf Version "+boundEntryClient+" oder neuer aktualisieren.")
		return false
	}
	return true
}

// boundEntryClient is the first client version that reads format 2.
const boundEntryClient = "1.7.0"

// conversionReady reports whether clients that cannot read format 2 are locked
// out. Before that, converting would take entries away from them.
func conversionReady(p instcfg.Policy) bool {
	want := p.MinClientVersionValue()
	return want == instcfg.MinClientVersionServer || versioncheck.AtLeast(want, boundEntryClient)
}

// handleOldFormat lists the entries in format 1 that the caller may convert.
// Admins also learn how many the tenant has, and whose entries nobody can convert.
func (a *API) handleOldFormat(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	ctx, tenant := r.Context(), sess.TenantID
	metas, err := a.App.Vault.ListSecretMetas(ctx, tenant)
	if err != nil {
		writeInternal(w, err)
		return
	}
	metas = slices.DeleteFunc(metas, func(m store.SecretMeta) bool { return cryptocore.IsBoundEntry(m.TitleCiphertext) })
	out := map[string]any{"ready": conversionReady(a.bundle().Policy), "secret_ids": []store.SecretID{}}
	admin := hasRole(sess.Roles, "tenant_admin") || hasRole(sess.Roles, "platform_admin")
	if len(metas) == 0 {
		if admin {
			out["total"], out["stuck"] = 0, []any{}
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	envs, err := a.App.Vault.ListKeyEnvelopesByTenant(ctx, tenant)
	if err != nil {
		writeInternal(w, err)
		return
	}
	holders := map[store.SecretID][]store.UserID{}
	for _, e := range envs {
		holders[e.SecretID] = append(holders[e.SecretID], e.UserID)
	}
	mayWrite := func(m *store.SecretMeta, u store.UserID) bool {
		have := a.capabilityOn(r, m, u)
		return have != "" && store.CapAtLeast(have, store.CapWrite)
	}
	active := map[store.UserID]bool{}
	isActive := func(u store.UserID) bool {
		if _, ok := active[u]; !ok {
			active[u] = a.userActive(ctx, tenant, u)
		}
		return active[u]
	}
	own := []store.SecretID{}
	stuck := map[store.UserID]int{}
	for i := range metas {
		m := &metas[i]
		if slices.Contains(holders[m.ID], sess.UserID) && mayWrite(m, sess.UserID) {
			own = append(own, m.ID)
		} else if admin && !slices.ContainsFunc(holders[m.ID], func(u store.UserID) bool { return isActive(u) && mayWrite(m, u) }) {
			stuck[m.CreatedBy]++
		}
	}
	out["secret_ids"] = own
	if admin {
		names := a.usernames(ctx, tenant)
		type owner struct {
			Username string `json:"username"`
			Count    int    `json:"count"`
		}
		owners := []owner{}
		for id, n := range stuck {
			name := names[id]
			if name == "" {
				name = string(id)
			}
			owners = append(owners, owner{name, n})
		}
		slices.SortFunc(owners, func(x, y owner) int { return strings.Compare(x.Username, y.Username) })
		out["total"], out["stuck"] = len(metas), owners
	}
	writeJSON(w, http.StatusOK, out)
}
