package server

import (
	"net/http"
)

func (a *API) registerPhase5(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/admin/users", a.requireAuth(a.requireAdmin(a.handleListUsers)))
	mux.HandleFunc("POST /api/admin/users", a.requireAuth(a.requireAdmin(a.handleCreateUser)))
	mux.HandleFunc("PUT /api/admin/users/{id}", a.requireAuth(a.requireAdmin(a.handleUpdateUser)))
	mux.HandleFunc("POST /api/admin/users/{id}/disable", a.requireAuth(a.requireAdmin(a.handleDisableUser)))
	mux.HandleFunc("POST /api/admin/users/{id}/enable", a.requireAuth(a.requireAdmin(a.handleEnableUser)))
	mux.HandleFunc("GET /api/admin/users/{id}/accessible-secrets", a.requireAuth(a.requireAdmin(a.handleUserAccessibleSecrets)))
	mux.HandleFunc("GET /api/admin/groups", a.requireAuth(a.requireAdmin(a.handleListGroups)))
	mux.HandleFunc("POST /api/admin/groups", a.requireAuth(a.requireAdmin(a.handleCreateGroup)))
	mux.HandleFunc("PUT /api/admin/groups/{id}", a.requireAuth(a.requireAdmin(a.handleUpdateGroup)))
	mux.HandleFunc("DELETE /api/admin/groups/{id}", a.requireAuth(a.requireAdmin(a.handleDeleteGroup)))
	mux.HandleFunc("POST /api/admin/groups/{id}/members", a.requireAuth(a.requireAdmin(a.handleAddMember)))
	mux.HandleFunc("DELETE /api/admin/groups/{id}/members/{userId}", a.requireAuth(a.requireAdmin(a.handleRemoveMember)))
	mux.HandleFunc("GET /api/users/public-keys", a.requireAuth(a.handleListPublicKeys))
	mux.HandleFunc("GET /api/groups", a.requireAuth(a.requireOnboarded(a.handleMyGroups)))

	mux.HandleFunc("GET /api/secrets", a.requireAuth(a.requireOnboarded(a.handleListSecrets)))
	mux.HandleFunc("POST /api/secrets", a.requireAuth(a.requireOnboarded(a.handleCreateSecret)))
	mux.HandleFunc("GET /api/secrets/{id}", a.requireAuth(a.requireOnboarded(a.handleGetSecret)))
	mux.HandleFunc("GET /api/secrets/{id}/access", a.requireAuth(a.requireOnboarded(a.handleSecretAccess)))
	mux.HandleFunc("PUT /api/secrets/{id}", a.requireAuth(a.requireOnboarded(a.handleUpdateSecret)))
	mux.HandleFunc("POST /api/secrets/{id}/share", a.requireAuth(a.requireOnboarded(a.handleShareSecret)))
	mux.HandleFunc("POST /api/secrets/{id}/rotate", a.requireAuth(a.requireOnboarded(a.handleRotateSecret)))
	mux.HandleFunc("DELETE /api/secrets/{id}", a.requireAuth(a.requireOnboarded(a.handleDeleteSecret)))
	mux.HandleFunc("GET /api/secrets/{id}/versions", a.requireAuth(a.requireOnboarded(a.handleListVersions)))
	mux.HandleFunc("GET /api/trash", a.requireAuth(a.requireOnboarded(a.handleListTrash)))
	mux.HandleFunc("POST /api/trash/{id}/restore", a.requireAuth(a.requireOnboarded(a.handleRestoreSecret)))
	mux.HandleFunc("DELETE /api/trash/{id}", a.requireAuth(a.requireOnboarded(a.handlePurgeSecret)))
}

func (a *API) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := a.sessionFrom(r)
		if !hasRole(sess.Roles, "tenant_admin") && !hasRole(sess.Roles, "platform_admin") {
			writeErr(w, http.StatusForbidden, "admin required")
			return
		}
		next(w, r)
	}
}

func (a *API) requireAdminOrAuditor(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := a.sessionFrom(r)
		if hasRole(sess.Roles, "tenant_admin") || hasRole(sess.Roles, "platform_admin") || hasRole(sess.Roles, "auditor") {
			next(w, r)
			return
		}
		writeErr(w, http.StatusForbidden, "admin or auditor required")
	}
}

func (a *API) requireOnboarded(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := a.sessionFrom(r)
		u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
		if err != nil || u.OnboardedAt == nil {
			writeErr(w, http.StatusForbidden, "vault onboarding required")
			return
		}
		next(w, r)
	}
}
