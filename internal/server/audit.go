package server

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/store"
)

// appendAuditStrict writes an audit event and returns false after writing a 500 response on failure.
func (a *API) appendAuditStrict(w http.ResponseWriter, r *http.Request, e store.AuditEvent) bool {
	if e.ID == "" {
		e.ID = newID("aud")
	}
	if e.IP == "" {
		e.IP = a.clientIP(r)
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	if err := a.App.Vault.AppendAudit(r.Context(), e); err != nil {
		writeFailure(w, "Das Audit-Log konnte nicht geschrieben werden.", err)
		return false
	}
	return true
}

func (a *API) mutationAudit(r *http.Request, sess session.Session, action, resourceType, resourceID string) store.AuditEvent {
	return store.AuditEvent{
		ID: newID("aud"), TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: action, ResourceType: resourceType, ResourceID: resourceID,
		IP: a.clientIP(r), CreatedAt: time.Now().UTC(),
	}
}

// userAudit describes an administrative change to target.
func (a *API) userAudit(r *http.Request, sess session.Session, action string, target store.UserRecord, extra map[string]any) store.AuditEvent {
	e := a.mutationAudit(r, sess, action, "user", string(target.ID))
	meta := map[string]any{"actor_username": sess.Username, "target_username": target.Username}
	for k, v := range extra {
		meta[k] = v
	}
	e.Metadata, _ = json.Marshal(meta)
	return e
}

// groupAudit describes an administrative change to a group.
func (a *API) groupAudit(r *http.Request, sess session.Session, action string, id store.GroupID, extra map[string]any) store.AuditEvent {
	e := a.mutationAudit(r, sess, action, "group", string(id))
	meta := map[string]any{"actor_username": sess.Username}
	for k, v := range extra {
		meta[k] = v
	}
	e.Metadata, _ = json.Marshal(meta)
	return e
}

// ldapAudit records where directory logins are sent, never the bind password.
func (a *API) ldapAudit(r *http.Request, sess session.Session, action, id string, cfg ldapauth.Config) store.AuditEvent {
	e := a.mutationAudit(r, sess, action, "ldap", id)
	e.Metadata, _ = json.Marshal(map[string]any{
		"actor_username": sess.Username, "host": cfg.Host, "port": cfg.Port, "enabled": cfg.Enabled,
	})
	return e
}

// auditAccount records what users do to their own account, logins included.
// Best effort: a failing audit store must not lock everybody out.
func (a *API) auditAccount(r *http.Request, tenant store.TenantID, u *store.UserRecord, action string, extra map[string]any) {
	e := store.AuditEvent{
		ID: newID("aud"), TenantID: tenant, Action: action, ResourceType: "user",
		IP: a.clientIP(r), CreatedAt: time.Now().UTC(),
	}
	meta := map[string]any{}
	if u != nil {
		e.ActorID, e.ResourceID = string(u.ID), string(u.ID)
		meta["actor_username"] = u.Username
	}
	for k, v := range extra {
		meta[k] = v
	}
	e.Metadata, _ = json.Marshal(meta)
	_ = a.App.Vault.AppendAudit(r.Context(), e)
}

// auditLoginFailed never records the typed name of an unknown user: people
// sometimes type their password into that field.
func (a *API) auditLoginFailed(r *http.Request, tenant store.TenantID, u *store.UserRecord, reason string) {
	a.auditAccount(r, tenant, u, "auth.login_failed", map[string]any{"reason": reason})
}
