package server

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/smtp"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/buildinfo"
	"github.com/teamvault/teamvault/internal/configstore"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/offlinepolicy"
	"github.com/teamvault/teamvault/internal/store"
	"github.com/teamvault/teamvault/internal/tlsutil"
)

func (a *API) registerPhase6(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/admin/overview", a.requireAuth(a.requirePlatformAdmin(a.handleAdminOverview)))
	mux.HandleFunc("GET /api/admin/ldap", a.requireAuth(a.requireAdmin(a.handleGetLDAP)))
	mux.HandleFunc("PUT /api/admin/ldap", a.requireAuth(a.requireAdmin(a.handlePutLDAP)))
	mux.HandleFunc("POST /api/admin/ldap/test", a.requireAuth(a.requireAdmin(a.handleTestLDAP)))
	mux.HandleFunc("GET /api/admin/ldap/users", a.requireAuth(a.requireAdmin(a.handleLDAPSearchUsers)))
	mux.HandleFunc("POST /api/admin/ldap/users/import", a.requireAuth(a.requireAdmin(a.handleLDAPImportUsers)))
	mux.HandleFunc("GET /api/admin/trust", a.requireAuth(a.requirePlatformAdmin(a.handleGetTrust)))
	mux.HandleFunc("PUT /api/admin/trust", a.requireAuth(a.requirePlatformAdmin(a.handlePutTrust)))
	mux.HandleFunc("GET /api/admin/mail", a.requireAuth(a.requirePlatformAdmin(a.handleGetMail)))
	mux.HandleFunc("PUT /api/admin/mail", a.requireAuth(a.requirePlatformAdmin(a.handlePutMail)))
	mux.HandleFunc("POST /api/admin/mail/test", a.requireAuth(a.requirePlatformAdmin(a.handleTestMail)))
	mux.HandleFunc("GET /api/admin/crypto", a.requireAuth(a.requirePlatformAdmin(a.handleGetCrypto)))
	mux.HandleFunc("PUT /api/admin/crypto", a.requireAuth(a.requirePlatformAdmin(a.handlePutCrypto)))
	mux.HandleFunc("GET /api/admin/policy", a.requireAuth(a.requirePlatformAdmin(a.handleGetPolicy)))
	mux.HandleFunc("PUT /api/admin/policy", a.requireAuth(a.requirePlatformAdmin(a.handlePutPolicy)))
	mux.HandleFunc("GET /api/admin/tenants", a.requireAuth(a.requirePlatformAdmin(a.handleListTenants)))
	mux.HandleFunc("POST /api/admin/tenants", a.requireAuth(a.requirePlatformAdmin(a.handleCreateTenant)))
	mux.HandleFunc("POST /api/admin/tenants/{id}/disable", a.requireAuth(a.requirePlatformAdmin(a.handleDisableTenant)))
	mux.HandleFunc("POST /api/admin/tenants/{id}/enable", a.requireAuth(a.requirePlatformAdmin(a.handleEnableTenant)))
	mux.HandleFunc("GET /api/admin/audit", a.requireAuth(a.requireAdminOrAuditor(a.handleListAudit)))
	mux.HandleFunc("GET /api/admin/api-keys", a.requireAuth(a.requirePlatformAdmin(a.handleListAPIKeys)))
	mux.HandleFunc("POST /api/admin/api-keys", a.requireAuth(a.requirePlatformAdmin(a.handleCreateAPIKey)))
	mux.HandleFunc("POST /api/admin/api-keys/{id}/revoke", a.requireAuth(a.requirePlatformAdmin(a.handleRevokeAPIKey)))
	mux.HandleFunc("GET /api/admin/storage", a.requireAuth(a.requirePlatformAdmin(a.handleGetStorage)))
	mux.HandleFunc("POST /api/admin/storage/migrate", a.requireAuth(a.requirePlatformAdmin(a.handleMigrateStorage)))
	mux.HandleFunc("GET /api/admin/backup", a.requireAuth(a.requirePlatformAdmin(a.handleBackupExport)))
	mux.HandleFunc("POST /api/admin/backup/restore", a.requireAuth(a.requirePlatformAdmin(a.handleBackupRestore)))
	mux.HandleFunc("GET /api/admin/backups", a.requireAuth(a.requirePlatformAdmin(a.handleListBackups)))
	mux.HandleFunc("POST /api/admin/backups", a.requireAuth(a.requirePlatformAdmin(a.handleRunBackup)))
	mux.HandleFunc("GET /api/admin/backups/{name}", a.requireAuth(a.requirePlatformAdmin(a.handleDownloadBackup)))
	mux.HandleFunc("POST /api/admin/backups/{name}/restore", a.requireAuth(a.requirePlatformAdmin(a.handleRestoreBackup)))
	mux.HandleFunc("GET /api/admin/tenant/settings", a.requireAuth(a.requireAdmin(a.handleGetTenantSettings)))
	mux.HandleFunc("PUT /api/admin/tenant/settings", a.requireAuth(a.requireAdmin(a.handlePutTenantSettings)))
	mux.HandleFunc("GET /api/vault/escrow-pubkey", a.requireAuth(a.handleEscrowPubKeyGet))
}

func (a *API) requirePlatformAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, _ := a.sessionFrom(r)
		if !hasRole(sess.Roles, "platform_admin") {
			writeErr(w, http.StatusForbidden, "platform_admin required")
			return
		}
		next(w, r)
	}
}

func (a *API) bundle() instcfg.Bundle {
	a.configMu.RLock()
	defer a.configMu.RUnlock()
	return instcfg.Load(a.App.Config)
}

func (a *API) saveBundle(b instcfg.Bundle) error {
	a.configMu.Lock()
	defer a.configMu.Unlock()
	b.Policy = instcfg.Load(a.App.Config).Policy
	return instcfg.Save(a.App.Config, a.App.ConfigStore, b)
}

func (a *API) savePolicy(p instcfg.Policy) (instcfg.Policy, error) {
	a.configMu.Lock()
	defer a.configMu.Unlock()
	b := instcfg.Load(a.App.Config)
	if p.OfflineCacheAllowed == nil {
		p.OfflineCacheAllowed = b.Policy.OfflineCacheAllowed
	}
	if p.OfflineKeyRequirement == nil {
		p.OfflineKeyRequirement = b.Policy.OfflineKeyRequirement
	}
	if p.UnlockIdleMinutes <= 0 {
		p.UnlockIdleMinutes = b.Policy.UnlockIdleMinutes
	}
	if p.ClipboardClearSeconds == nil {
		p.ClipboardClearSeconds = b.Policy.ClipboardClearSeconds
	}
	if p.OfflineRetentionDays == nil {
		p.OfflineRetentionDays = b.Policy.OfflineRetentionDays
	}
	if p.LockOnMinimize == nil {
		p.LockOnMinimize = b.Policy.LockOnMinimize
	}
	if p.LockOnScreenLock == nil {
		p.LockOnScreenLock = b.Policy.LockOnScreenLock
	}
	if p.BlockPrinting == nil {
		p.BlockPrinting = b.Policy.BlockPrinting
	}
	if p.SSHAgentMinutes == nil {
		p.SSHAgentMinutes = b.Policy.SSHAgentMinutes
	}
	if p.MinClientVersion == nil {
		p.MinClientVersion = b.Policy.MinClientVersion
	}
	if p.ClientVersionForAPIKeys == nil {
		p.ClientVersionForAPIKeys = b.Policy.ClientVersionForAPIKeys
	}
	p.InheritStorage(b.Policy)
	if err := offlinepolicy.Validate(p.OfflineKeyRequirementValue()); err != nil {
		return p, err
	}
	b.Policy = p
	return p, instcfg.Save(a.App.Config, a.App.ConfigStore, b)
}

func (a *API) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	h, err := a.App.Vault.Health(r.Context())
	b := a.bundle()
	tenants, _ := a.App.Vault.ListTenants(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized":   a.App.Config.Initialized,
		"storage":       a.App.Config.Storage,
		"vault_ok":      err == nil && h.OK,
		"vault_detail":  h.Detail,
		"ldap_enabled":  b.LDAP.Enabled,
		"ldap_host":     b.LDAP.Host,
		"ldap_insecure": ldapInsecure(b),
		"mail_enabled":  b.Mail.Enabled,
		"tenant_count":  len(tenants),
		"policy":        b.Policy,
		"argon2":        b.Argon2,
	})
}

func (a *API) handleGetLDAP(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	b := a.bundle()
	if hasRole(sess.Roles, "platform_admin") {
		writeJSON(w, http.StatusOK, instcfg.RedactLDAP(b.LDAP))
		return
	}
	cfg := b.WithTrust(b.LDAPForTenant(string(sess.TenantID)))
	writeJSON(w, http.StatusOK, instcfg.RedactLDAP(cfg))
}

func (a *API) handlePutLDAP(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var cfg ldapauth.Config
	if err := readJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if hasRole(sess.Roles, "platform_admin") {
		a.putGlobalLDAP(w, r, sess, cfg)
		return
	}
	a.putTenantLDAP(w, r, sess, cfg)
}

func (a *API) putGlobalLDAP(w http.ResponseWriter, r *http.Request, sess session.Session, cfg ldapauth.Config) {
	b := a.bundle()
	if !keepBindPassword(w, &cfg, b.LDAP) {
		return
	}
	cfg.CACertPEM = ""
	if err := ldapauth.ValidateTLS(cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	b.LDAP = cfg
	if err := a.saveBundle(b); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.ldap.update", ResourceType: "config", ResourceID: "ldap",
	}) {
		return
	}
	writeJSON(w, http.StatusOK, instcfg.RedactLDAP(cfg))
}

func (a *API) putTenantLDAP(w http.ResponseWriter, r *http.Request, sess session.Session, cfg ldapauth.Config) {
	b := a.bundle()
	tid := string(sess.TenantID)
	var connID string
	var stored ldapauth.Config
	for _, c := range b.LDAPConnections {
		if c.TenantID == tid {
			connID = c.ID
			stored = c.Config
			break
		}
	}
	if !keepBindPassword(w, &cfg, stored) {
		return
	}
	cfg.CACertPEM = ""
	if err := ldapauth.ValidateTLS(cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if connID == "" {
		connID = newID("ldap")
	}
	conn := instcfg.LDAPConnection{
		ID:       connID,
		TenantID: tid,
		Name:     "default",
		Config:   cfg,
	}
	found := false
	for i := range b.LDAPConnections {
		if b.LDAPConnections[i].ID == connID {
			b.LDAPConnections[i] = conn
			found = true
			break
		}
	}
	if !found {
		b.LDAPConnections = append(b.LDAPConnections, conn)
	}
	if err := a.saveBundle(b); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.ldap.update", ResourceType: "config", ResourceID: "ldap",
	}) {
		return
	}
	writeJSON(w, http.StatusOK, instcfg.RedactLDAP(cfg))
}

func (a *API) handleGetTrust(w http.ResponseWriter, r *http.Request) {
	pem := strings.TrimSpace(a.bundle().CACertPEM)
	writeJSON(w, http.StatusOK, map[string]any{
		"ca_cert_pem": pem,
		"present":     pem != "",
		"cert_count":  tlsutil.CertCount(pem),
	})
}

func (a *API) handlePutTrust(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		CACertPEM string `json:"ca_cert_pem"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := tlsutil.ValidatePEM(body.CACertPEM); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	b := a.bundle()
	b.CACertPEM = strings.TrimSpace(body.CACertPEM)
	b.LDAP.CACertPEM = ""
	for i := range b.LDAPConnections {
		b.LDAPConnections[i].CACertPEM = ""
	}
	if err := a.saveBundle(b); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.trust.update", ResourceType: "config", ResourceID: "ca",
	}) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ca_cert_pem": b.CACertPEM,
		"present":     b.CACertPEM != "",
		"cert_count":  tlsutil.CertCount(b.CACertPEM),
	})
}

func (a *API) handleTestLDAP(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	stored := a.ldapConfigFor(sess.TenantID)
	cfg := stored
	var override ldapauth.Config
	if err := readJSON(r, &override); err == nil && strings.TrimSpace(override.Host) != "" {
		if ldapTargetChanged(override, stored) && (override.BindPassword == "" || override.BindPassword == "***") {
			writeErr(w, http.StatusBadRequest, "bind password required when testing a different LDAP host")
			return
		}
		if override.BindPassword == "***" || override.BindPassword == "" {
			override.BindPassword = stored.BindPassword
		}
		if strings.TrimSpace(override.BindDN) == "" {
			override.BindDN = stored.BindDN
		}
		cfg = override
	}
	cfg = a.bundle().WithTrust(cfg)
	if err := ldapauth.ValidateTLS(cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := ldapauth.TestServiceBind(cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// keepBindPassword fills in the stored bind password when the form leaves it
// blank, but only for the server it was entered for: otherwise an admin could
// have it sent to a host of their own.
func keepBindPassword(w http.ResponseWriter, cfg *ldapauth.Config, stored ldapauth.Config) bool {
	if cfg.BindPassword != "" && cfg.BindPassword != "***" {
		return true
	}
	cfg.BindPassword = ""
	if stored.BindPassword == "" {
		return true
	}
	if ldapTargetChanged(*cfg, stored) {
		if strings.TrimSpace(cfg.BindDN) == "" {
			return true // no service account, nothing to send
		}
		writeErr(w, http.StatusBadRequest, "Host, Port, Bind-DN oder TLS-Einstellung wurden geändert. Bitte das Bind-Passwort neu eingeben.")
		return false
	}
	cfg.BindPassword = stored.BindPassword
	return true
}

func ldapPort(c ldapauth.Config) int {
	if c.Port != 0 {
		return c.Port
	}
	if c.UseTLS {
		return 636
	}
	return 389
}

// ldapInsecure reports whether an active connection sends passwords without
// encryption or without checking the certificate.
func ldapInsecure(b instcfg.Bundle) bool {
	weak := func(c ldapauth.Config) bool { return c.Enabled && c.Host != "" && (!c.UseTLS || c.InsecureSkipVerify) }
	if weak(b.LDAP) {
		return true
	}
	for _, c := range b.LDAPConnections {
		if weak(c.Config) {
			return true
		}
	}
	return false
}

func ldapTargetChanged(override, stored ldapauth.Config) bool {
	if !strings.EqualFold(strings.TrimSpace(override.Host), strings.TrimSpace(stored.Host)) {
		return true
	}
	if ldapPort(override) != ldapPort(stored) {
		return true
	}
	// Less protection on the way there exposes the password just the same.
	if (stored.UseTLS && !override.UseTLS) || (stored.UseTLS && !stored.InsecureSkipVerify && override.InsecureSkipVerify) {
		return true
	}
	// Upper and lower case count: a directory may tell two accounts apart by it.
	if dn := strings.TrimSpace(override.BindDN); dn != "" && dn != strings.TrimSpace(stored.BindDN) {
		return true
	}
	return false
}

func (a *API) handleGetMail(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, instcfg.RedactMail(a.bundle().Mail))
}

func (a *API) handlePutMail(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var cfg instcfg.MailConfig
	if err := readJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	b := a.bundle()
	if cfg.Password == "***" || cfg.Password == "" {
		cfg.Password = b.Mail.Password
	}
	b.Mail = cfg
	if err := a.saveBundle(b); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.mail.update", ResourceType: "config", ResourceID: "mail",
	}) {
		return
	}
	writeJSON(w, http.StatusOK, instcfg.RedactMail(cfg))
}

func (a *API) handleTestMail(w http.ResponseWriter, r *http.Request) {
	cfg := a.bundle().Mail
	if cfg.Host == "" {
		writeErr(w, http.StatusBadRequest, "mail host not configured")
		return
	}
	port := cfg.Port
	if port == 0 {
		port = 587
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "smtp dial: "+err.Error())
		return
	}
	_ = conn.Close()
	// Optional STARTTLS probe when credentials present (no message body with secrets).
	if cfg.Username != "" && cfg.Password != "" && cfg.Password != "***" {
		var auth smtp.Auth
		auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		if cfg.UseTLS {
			tlsCfg, err := tlsutil.ClientConfig(cfg.Host, a.bundle().CACertPEM, false)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			c, err := smtp.Dial(addr)
			if err == nil {
				_ = c.StartTLS(tlsCfg)
				_ = c.Auth(auth)
				_ = c.Quit()
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "note": "tcp reachable"})
}

func (a *API) handleGetCrypto(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, newKeyParams(a.bundle().Argon2))
}

func (a *API) handlePutCrypto(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var p cryptocore.Argon2Params
	if err := readJSON(r, &p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if p.KeyLen == 0 {
		p.KeyLen = cryptocore.KeySize
	}
	if !checkSealParams(w, p) {
		return
	}
	b := a.bundle()
	b.Argon2 = p
	if err := a.saveBundle(b); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.crypto.update", ResourceType: "config", ResourceID: "argon2",
	}) {
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (a *API) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	p := a.bundle().Policy
	requirement := p.OfflineKeyRequirementValue()
	if err := offlinepolicy.Validate(requirement); err != nil {
		writeErr(w, http.StatusInternalServerError, "invalid offline key policy")
		return
	}
	p.OfflineKeyRequirement = &requirement
	writeJSON(w, http.StatusOK, p.WithDefaults())
}

func (a *API) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var p instcfg.Policy
	if err := readJSON(r, &p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if p.OfflineKeyRequirement != nil {
		if err := offlinepolicy.Validate(*p.OfflineKeyRequirement); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := p.NormalizeMinClientVersion(buildinfo.Version); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if p.SessionHours <= 0 {
		p.SessionHours = 8
	}
	idleCheck := p
	if idleCheck.UnlockIdleMinutes <= 0 { // omitted: savePolicy keeps the stored value
		idleCheck.UnlockIdleMinutes = instcfg.DefaultUnlockIdleMinutes
	}
	if err := idleCheck.ValidateClientPolicy(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.checkPasskeyPolicy(w, r, sess, p) {
		return
	}
	if p.EscrowShamirK < 2 {
		p.EscrowShamirK = 3
	}
	if p.EscrowShamirN < p.EscrowShamirK {
		p.EscrowShamirN = 5
	}
	var err error
	p, err = a.savePolicy(p)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Sessions.SetTTL(time.Duration(p.SessionHours) * time.Hour)
	a.Sessions.SetIdle(p.SessionIdle())
	if err := a.App.Vault.TrimSecretVersions(r.Context(), p.SecretVersionsKeptValue()); err != nil {
		writeErr(w, http.StatusInternalServerError, "trim versions: "+err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.policy.update", ResourceType: "config", ResourceID: "policy",
	}) {
		return
	}
	writeJSON(w, http.StatusOK, p.WithDefaults())
}

func (a *API) handleListTenants(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	list, err := a.App.Vault.ListTenants(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type row struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Slug         string `json:"slug"`
		Status       string `json:"status"`
		RecoveryMode string `json:"recovery_mode"`
		Current      bool   `json:"current"` // the caller's own tenant, cannot be disabled
	}
	out := make([]row, 0, len(list))
	for _, t := range list {
		out = append(out, row{ID: string(t.ID), Name: t.Name, Slug: t.Slug, Status: t.Status, RecoveryMode: t.RecoveryMode, Current: t.ID == sess.TenantID})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Name         string `json:"name"`
		Slug         string `json:"slug"`
		RecoveryMode string `json:"recovery_mode"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.Slug) == "" {
		writeErr(w, http.StatusBadRequest, "name and slug required")
		return
	}
	if body.RecoveryMode == "" {
		body.RecoveryMode = "user_kit"
	}
	t := store.Tenant{
		ID: store.TenantID(newID("ten")), Name: body.Name, Slug: strings.ToLower(body.Slug),
		RecoveryMode: body.RecoveryMode, EscrowAllowed: body.RecoveryMode == "admin_escrow", Status: "active",
	}
	if err := a.App.Vault.PutTenant(r.Context(), t); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.tenant.create", ResourceType: "tenant", ResourceID: string(t.ID),
	}) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": string(t.ID), "slug": t.Slug})
}

func (a *API) handleDisableTenant(w http.ResponseWriter, r *http.Request) {
	a.setTenantStatus(w, r, "disabled", "admin.tenant.disable")
}

func (a *API) handleEnableTenant(w http.ResponseWriter, r *http.Request) {
	a.setTenantStatus(w, r, "active", "admin.tenant.enable")
}

// setTenantStatus never touches the caller's own tenant. Since that one must be
// active, at least one tenant with a platform admin always stays usable.
func (a *API) setTenantStatus(w http.ResponseWriter, r *http.Request, status, action string) {
	sess, _ := a.sessionFrom(r)
	id := store.TenantID(r.PathValue("id"))
	// Two admins must not be able to disable each other's tenant at the same time.
	a.tenantStatusMu.Lock()
	defer a.tenantStatusMu.Unlock()
	own, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil || own.Status == "disabled" {
		writeErr(w, http.StatusForbidden, "tenant disabled")
		return
	}
	t, err := a.App.Vault.GetTenant(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "tenant not found")
		return
	}
	if status == "disabled" && t.ID == own.ID {
		writeErr(w, http.StatusConflict, "cannot disable your own tenant")
		return
	}
	wasDisabled := t.Status == "disabled"
	t.Status = status
	if err := a.App.Vault.PutTenant(r.Context(), *t); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Also when enabling: a login that was under way while the tenant got disabled
	// may have left a session, which must not come back to life.
	if status == "disabled" || wasDisabled {
		a.Sessions.DeleteByTenant(id)
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: action, ResourceType: "tenant", ResourceID: string(id),
	}) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": status})
}

func (a *API) handleGetTenantSettings(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	t, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "tenant not found")
		return
	}
	policy := a.bundle().Policy
	platformTOTP := policy.TOTPRequired
	effectiveTOTP := platformTOTP || t.TOTPRequired
	platformOffline := policy.OfflineKeyRequirementValue()
	effectiveOffline, err := offlinepolicy.Combine(platformOffline, t.OfflineKeyRequirement)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "invalid offline key policy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": t.ID, "name": t.Name, "slug": t.Slug, "status": t.Status,
		"recovery_mode": t.RecoveryMode, "escrow_allowed": t.EscrowAllowed,
		"has_escrow_pubkey":                len(t.EscrowPublicKey) > 0,
		"platform_totp_required":           platformTOTP,
		"tenant_totp_required":             t.TOTPRequired,
		"totp_required":                    effectiveTOTP,
		"totp_locked_by_platform":          platformTOTP,
		"platform_offline_key_requirement": platformOffline,
		"tenant_offline_key_requirement":   offlinepolicy.Stored(t.OfflineKeyRequirement),
		"offline_key_requirement":          effectiveOffline,
	})
}

func (a *API) handlePutTenantSettings(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		TOTPRequired          bool    `json:"totp_required"`
		OfflineKeyRequirement *string `json:"offline_key_requirement"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.OfflineKeyRequirement != nil {
		if err := offlinepolicy.Validate(*body.OfflineKeyRequirement); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	t, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "tenant not found")
		return
	}
	policy := a.bundle().Policy
	platformTOTP := policy.TOTPRequired
	platformOffline := policy.OfflineKeyRequirementValue()
	tenantOffline := t.OfflineKeyRequirement
	if body.OfflineKeyRequirement != nil {
		tenantOffline = *body.OfflineKeyRequirement
	}
	effectiveOffline, err := offlinepolicy.Combine(platformOffline, tenantOffline)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "invalid offline key policy")
		return
	}
	if platformTOTP && !body.TOTPRequired {
		writeErr(w, http.StatusConflict, "platform policy requires totp")
		return
	}
	tenantTOTP := body.TOTPRequired || platformTOTP
	if err := a.App.Vault.SetTenantSecurityPolicy(r.Context(), t.ID, tenantTOTP, body.OfflineKeyRequirement); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "tenant.policy.totp_required", ResourceType: "tenant", ResourceID: string(t.ID),
	}) {
		return
	}
	if body.OfflineKeyRequirement != nil && !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "tenant.policy.offline_key_requirement", ResourceType: "tenant", ResourceID: string(t.ID),
	}) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"platform_totp_required":           platformTOTP,
		"tenant_totp_required":             tenantTOTP,
		"totp_required":                    platformTOTP || tenantTOTP,
		"totp_locked_by_platform":          platformTOTP,
		"platform_offline_key_requirement": platformOffline,
		"tenant_offline_key_requirement":   offlinepolicy.Stored(tenantOffline),
		"offline_key_requirement":          effectiveOffline,
	})
}

func (a *API) handleListAudit(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	limit, offset := parseLimitOffset(r, 100, 0)
	q := store.AuditQuery{
		ActionContains: r.URL.Query().Get("action"),
		ActorID:        r.URL.Query().Get("actor"),
		Limit:          limit + offset,
	}
	events, err := a.App.Vault.ListAudit(r.Context(), sess.TenantID, q)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	type row struct {
		ID           string          `json:"id"`
		ActorID      string          `json:"actor_id"`
		ActorName    string          `json:"actor_username,omitempty"`
		Action       string          `json:"action"`
		ResourceType string          `json:"resource_type"`
		ResourceID   string          `json:"resource_id"`
		IP           string          `json:"ip,omitempty"`
		Metadata     json.RawMessage `json:"metadata,omitempty"`
		CreatedAt    time.Time       `json:"created_at"`
	}
	total := len(events)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	page := events[offset:end]
	// Older and automatic entries carry only the ID of the acting user.
	users, err := a.App.Vault.ListUsers(r.Context(), sess.TenantID, store.UserQuery{Limit: 10000})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	names := make(map[string]string, len(users))
	for _, u := range users {
		names[string(u.ID)] = u.Username
	}
	out := make([]row, 0, len(page))
	for _, e := range page {
		out = append(out, row{
			ID:           e.ID,
			ActorID:      e.ActorID,
			ActorName:    names[e.ActorID],
			Action:       e.Action,
			ResourceType: e.ResourceType,
			ResourceID:   e.ResourceID,
			IP:           e.IP,
			Metadata:     e.Metadata,
			CreatedAt:    e.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "total": total, "limit": limit, "offset": offset})
}

func (a *API) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	b := a.bundle()
	type row struct {
		ID             string     `json:"id"`
		Name           string     `json:"name"`
		Scopes         []string   `json:"scopes"`
		LegacyNoScopes bool       `json:"legacy_no_scopes"`
		CreatedAt      time.Time  `json:"created_at"`
		ExpiresAt      *time.Time `json:"expires_at,omitempty"`
		Revoked        bool       `json:"revoked"`
	}
	out := make([]row, 0, len(b.APIKeys))
	for _, k := range b.APIKeys {
		out = append(out, row{k.ID, k.Name, k.Scopes, len(k.Scopes) == 0, k.CreatedAt, k.ExpiresAt, k.Revoked})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
		// ExpiresInDays: missing = default, 0 = never.
		ExpiresInDays *int `json:"expires_in_days"`
	}
	if err := readJSON(r, &body); err != nil || strings.TrimSpace(body.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	scopes, err := normalizeAPIKeyScopes(body.Scopes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	days := instcfg.APIKeyDefaultDays
	if body.ExpiresInDays != nil {
		days = *body.ExpiresInDays
	}
	if days < 0 || days > 3650 {
		writeErr(w, http.StatusBadRequest, "expires_in_days must be between 0 (never) and 3650")
		return
	}
	plain, rec, err := instcfg.NewAPIKey(body.Name, scopes, string(sess.UserID), string(sess.TenantID))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if days > 0 {
		expires := rec.CreatedAt.AddDate(0, 0, days)
		rec.ExpiresAt = &expires
	}
	b := a.bundle()
	b.APIKeys = append(b.APIKeys, rec)
	if err := a.saveBundle(b); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.apikey.create", ResourceType: "api_key", ResourceID: rec.ID,
	}) {
		return
	}
	// Klartext nur einmal — nie in Logs.
	writeJSON(w, http.StatusOK, map[string]any{
		"id": rec.ID, "name": rec.Name, "token": plain, "expires_at": rec.ExpiresAt, "note": "store token now; not shown again",
	})
}

func (a *API) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	id := r.PathValue("id")
	b := a.bundle()
	found := false
	for i := range b.APIKeys {
		if b.APIKeys[i].ID == id {
			b.APIKeys[i].Revoked = true
			found = true
			break
		}
	}
	if !found {
		writeErr(w, http.StatusNotFound, "api key not found")
		return
	}
	if err := a.saveBundle(b); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.apikey.revoke", ResourceType: "api_key", ResourceID: id,
	}) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (a *API) handleGetStorage(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.App.Config.Storage)
}

func (a *API) handleMigrateStorage(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var body struct {
		Backend string `json:"backend"`
		DSN     string `json:"dsn"`
		Confirm string `json:"confirm"`
	}
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Confirm != "MIGRATE" {
		writeErr(w, http.StatusBadRequest, `confirm must be exactly "MIGRATE"`)
		return
	}
	switch body.Backend {
	case "sqlite", "json", "jsonfile":
	default:
		writeErr(w, http.StatusBadRequest, "backend must be sqlite or json")
		return
	}
	if strings.TrimSpace(body.DSN) == "" {
		if body.Backend == "sqlite" {
			body.DSN = filepath.Join(a.App.DataDir, "vault-migrated.db")
		} else {
			body.DSN = filepath.Join(a.App.DataDir, "vault-migrated.json")
		}
	}
	// Export all ciphertext + metadata (never plaintext vault secrets).
	snap, err := a.App.Vault.ExportSnapshot(r.Context(), nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "export: "+err.Error())
		return
	}
	target := configstore.StorageConfig{Backend: body.Backend, DSN: body.DSN}
	dst, err := bootstrap.OpenVault(target)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "open target: "+err.Error())
		return
	}
	if err := dst.ImportSnapshot(r.Context(), *snap, store.ImportReplace); err != nil {
		_ = dst.Close()
		writeErr(w, http.StatusInternalServerError, "import: "+err.Error())
		return
	}
	_ = dst.Close()
	a.App.Config.Storage = target
	if err := a.App.ConfigStore.Save(a.App.Config); err != nil {
		writeErr(w, http.StatusInternalServerError, "save config: "+err.Error())
		return
	}
	if err := a.App.ReopenVault(); err != nil {
		writeErr(w, http.StatusInternalServerError, "reopen: "+err.Error())
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.storage.migrate", ResourceType: "storage", ResourceID: body.Backend,
	}) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "storage": target})
}

func (a *API) handleEscrowPubKeyGet(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	ten, err := a.App.Vault.GetTenant(r.Context(), sess.TenantID)
	if err != nil || len(ten.EscrowPublicKey) != 32 {
		writeErr(w, http.StatusNotFound, "escrow public key not configured")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"public_key_b64": base64.StdEncoding.EncodeToString(ten.EscrowPublicKey),
	})
}
