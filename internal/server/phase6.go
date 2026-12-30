package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/bootstrap"
	"github.com/teamvault/teamvault/internal/buildinfo"
	"github.com/teamvault/teamvault/internal/configstore"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/instcfg"
	"github.com/teamvault/teamvault/internal/mailer"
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
	mux.HandleFunc("POST /api/admin/tenants/{id}/admin", a.requireAuth(a.requirePlatformAdmin(a.handleCreateTenantAdmin)))
	mux.HandleFunc("PUT /api/admin/tenants/{id}/ldap", a.requireAuth(a.requirePlatformAdmin(a.handleShareLDAP)))
	mux.HandleFunc("GET /api/admin/audit", a.requireAuth(a.requireAdminOrAuditor(a.handleListAudit)))
	mux.HandleFunc("GET /api/admin/audit/verify", a.requireAuth(a.requireAdminOrAuditor(a.handleVerifyAudit)))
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
	mux.HandleFunc("POST /api/vault/export", a.requireAuth(a.handleVaultExport))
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
	if !a.confirmRequest(w, r, sess, "Die LDAP-Verbindung wird geändert.") {
		return
	}
	if hasRole(sess.Roles, "platform_admin") {
		a.putGlobalLDAP(w, r, sess, cfg)
		return
	}
	a.putTenantLDAP(w, r, sess, cfg)
}

func (a *API) putGlobalLDAP(w http.ResponseWriter, r *http.Request, sess session.Session, cfg ldapauth.Config) {
	if !a.editLDAP(w, r, sess, func(b *instcfg.Bundle) bool {
		if !keepBindPassword(w, &cfg, b.LDAP) {
			return false
		}
		cfg.CACertPEM = ""
		if !validLDAP(w, cfg) {
			return false
		}
		b.LDAP = cfg
		return true
	}) {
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

// mayChangeTenantLDAP refuses tenant admins while a platform admin signs in
// through the tenant's LDAP: a server of their own would accept any password
// and make them platform admin. The caller holds ldapRightsMu until the change
// is saved.
func (a *API) mayChangeTenantLDAP(w http.ResponseWriter, r *http.Request, sess session.Session) bool {
	if hasRole(sess.Roles, "platform_admin") {
		return true
	}
	users, err := a.tenantUsers(r.Context(), sess.TenantID)
	if err != nil {
		writeInternal(w, err)
		return false
	}
	if slices.ContainsFunc(users, func(u store.UserRecord) bool {
		return u.AuthBackend == "ldap" && userHasRoleJSON(u.RolesJSON, "platform_admin")
	}) {
		writeErr(w, http.StatusForbidden, "In dieser Organisation meldet sich ein Plattform-Administrator über LDAP an. Deshalb können nur Plattform-Administratoren die Verbindung ändern.")
		return false
	}
	return true
}

// validLDAP checks a connection before it is used or stored. Existing ones
// without encryption go on working until they are changed.
func validLDAP(w http.ResponseWriter, cfg ldapauth.Config) bool {
	err := ldapauth.ValidateTLS(cfg)
	if err == nil && cfg.Enabled && !cfg.Encrypted() && os.Getenv("TEAMVAULT_LDAP_ALLOW_PLAINTEXT") != "1" {
		err = ldapauth.ErrPlaintext
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
	}
	return err == nil
}

func (a *API) putTenantLDAP(w http.ResponseWriter, r *http.Request, sess session.Session, cfg ldapauth.Config) {
	a.ldapRightsMu.Lock()
	defer a.ldapRightsMu.Unlock()
	if !a.mayChangeTenantLDAP(w, r, sess) {
		return
	}
	if !a.editLDAP(w, r, sess, func(b *instcfg.Bundle) bool {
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
			return false
		}
		cfg.CACertPEM = ""
		if !validLDAP(w, cfg) {
			return false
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
		return true
	}) {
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
	if !a.confirmRequest(w, r, sess, "Die Firmen-CA wird geändert.") {
		return
	}
	pem := strings.TrimSpace(body.CACertPEM)
	if !a.editBundle(w, func(b *instcfg.Bundle) bool {
		b.CACertPEM = pem
		b.LDAP.CACertPEM = ""
		for i := range b.LDAPConnections {
			b.LDAPConnections[i].CACertPEM = ""
		}
		return true
	}) {
		return
	}
	if !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "admin.trust.update", ResourceType: "config", ResourceID: "ca",
	}) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ca_cert_pem": pem,
		"present":     pem != "",
		"cert_count":  tlsutil.CertCount(pem),
	})
}

func (a *API) handleTestLDAP(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	stored := a.ldapConfigFor(sess.TenantID)
	if hasRole(sess.Roles, "platform_admin") { // whose form shows the instance-wide connection
		b := a.bundle()
		stored = b.WithTrust(b.LDAP)
	}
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
	cfg.Enabled = true // a test sends the password as well
	if !validLDAP(w, cfg) {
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
	weak := func(c ldapauth.Config) bool {
		return c.Enabled && c.Host != "" && (!c.Encrypted() || c.InsecureSkipVerify)
	}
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
	if stored.Encrypted() && (!override.Encrypted() || !stored.InsecureSkipVerify && override.InsecureSkipVerify) {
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

// keepMailPassword fills in the stored password if the form left it out, but
// never for another server or a less protected connection: the password would
// be sent there with the next mail.
func keepMailPassword(w http.ResponseWriter, cfg *instcfg.MailConfig, stored instcfg.MailConfig) bool {
	if cfg.Password != "" && cfg.Password != "***" {
		return true
	}
	cfg.Password = ""
	if stored.Password == "" || strings.TrimSpace(cfg.Username) == "" {
		return true // nothing stored, or no login at the mail server
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Host), strings.TrimSpace(stored.Host)) || cfg.Port != stored.Port ||
		cfg.Username != stored.Username || stored.UseTLS && !cfg.UseTLS {
		writeErr(w, http.StatusBadRequest, "Host, Port, Benutzername oder TLS-Einstellung wurden geändert. Bitte das Passwort neu eingeben.")
		return false
	}
	cfg.Password = stored.Password
	return true
}

func (a *API) handlePutMail(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	var cfg instcfg.MailConfig
	if err := readJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.confirmRequest(w, r, sess, "Die Mail-Einstellungen werden geändert.") {
		return
	}
	if !a.editBundle(w, func(b *instcfg.Bundle) bool {
		if !keepMailPassword(w, &cfg, b.Mail) {
			return false
		}
		b.Mail = cfg
		return true
	}) {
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

// handleTestMail sends a mail to the caller, the same way as real ones.
func (a *API) handleTestMail(w http.ResponseWriter, r *http.Request) {
	sess, _ := a.sessionFrom(r)
	b := a.bundle()
	if b.Mail.Host == "" {
		writeErr(w, http.StatusBadRequest, "Bitte zuerst einen Mailserver eintragen und speichern.")
		return
	}
	u, err := a.App.Vault.GetUser(r.Context(), sess.TenantID, sess.UserID)
	if err != nil {
		writeInternal(w, err)
		return
	}
	if strings.TrimSpace(u.Email) == "" {
		writeErr(w, http.StatusBadRequest, "In Ihrem Konto fehlt eine E-Mail-Adresse. Die Testmail geht an Ihre eigene Adresse.")
		return
	}
	if err := mailer.SendTest(b.Mail, b.CACertPEM, u.Email, "TeamVault: Testmail",
		"Diese Testmail wurde in der Administration von TeamVault ausgelöst. Der Mailversand funktioniert."); err != nil {
		writeErr(w, http.StatusBadGateway, "Testmail nicht gesendet: "+err.Error())
		return
	}
	note := "Testmail an " + u.Email + " gesendet."
	if !b.Mail.Enabled {
		note += " Der Mailversand ist noch ausgeschaltet."
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "note": note})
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
	if !a.editBundle(w, func(b *instcfg.Bundle) bool { b.Argon2 = p; return true }) {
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
	if !a.confirmRequest(w, r, sess, "Die Richtlinien werden geändert.") {
		return
	}
	var err error
	p, err = a.savePolicy(p)
	if err != nil {
		writeInternal(w, err)
		return
	}
	a.Sessions.SetTTL(time.Duration(p.SessionHours) * time.Hour)
	a.Sessions.SetIdle(p.SessionIdle())
	if err := a.App.Vault.TrimSecretVersions(r.Context(), p.SecretVersionsKeptValue()); err != nil {
		writeFailure(w, "Die Richtlinien sind gespeichert, aber alte Versionen ließen sich nicht löschen.", err)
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
	reason := "Ein Tenant wird aktiviert."
	if status == "disabled" {
		reason = "Ein Tenant wird deaktiviert."
	}
	if !a.confirmRequest(w, r, sess, reason) {
		return
	}
	if status == "disabled" {
		if err := a.otherPlatformAdmin(r.Context(), func(u store.UserRecord) bool { return u.TenantID == t.ID }); err != nil {
			a.writeLockout(w, err)
			return
		}
	}
	wasDisabled := t.Status == "disabled"
	before := *t
	t.Status = status
	if !a.storeOK(w, a.App.Vault.UpdateTenant(r.Context(), before, *t)) {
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
		"block_plain_exports":              t.BlockPlainExports,
		"export_public_key":                t.ExportPublicKey,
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
	var body store.TenantSecurityPolicy
	if err := readJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.ExportPublicKey != nil {
		key := strings.TrimSpace(strings.ReplaceAll(*body.ExportPublicKey, "\r\n", "\n"))
		if key != "" && !validExportKeyArmor(key) {
			writeErr(w, http.StatusBadRequest, "Ungültiger öffentlicher OpenPGP-Schlüssel.")
			return
		}
		body.ExportPublicKey = &key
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
	if platformTOTP && body.TOTPRequired != nil && !*body.TOTPRequired {
		writeErr(w, http.StatusConflict, "platform policy requires totp")
		return
	}
	if !a.confirmRequest(w, r, sess, "Die Sicherheitsvorgaben der Organisation werden geändert.") {
		return
	}
	tenantTOTP := t.TOTPRequired
	if body.TOTPRequired != nil {
		tenantTOTP = *body.TOTPRequired
	}
	if err := a.App.Vault.SetTenantSecurityPolicy(r.Context(), t.ID, body); err != nil {
		writeInternal(w, err)
		return
	}
	if body.TOTPRequired != nil && !a.appendAuditStrict(w, r, store.AuditEvent{
		TenantID: sess.TenantID, ActorID: string(sess.UserID),
		Action: "tenant.policy.totp_required", ResourceType: "tenant", ResourceID: string(t.ID),
	}) {
		return
	}
	blockPlain := t.BlockPlainExports
	if body.BlockPlainExports != nil {
		blockPlain = *body.BlockPlainExports
	}
	recipientChanged := body.ExportPublicKey != nil && *body.ExportPublicKey != t.ExportPublicKey
	if blockPlain != t.BlockPlainExports || recipientChanged {
		event := a.mutationAudit(r, sess, "tenant.policy.export", "tenant", string(t.ID))
		event.Metadata, _ = json.Marshal(map[string]any{
			"block_plain_exports": blockPlain, "recipient_changed": recipientChanged,
		})
		if !a.appendAuditStrict(w, r, event) {
			return
		}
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
		Limit:          limit + 1,
		Offset:         offset,
	}
	page, err := a.App.Vault.ListAudit(r.Context(), sess.TenantID, q)
	if err != nil {
		writeInternal(w, err)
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
	more := len(page) > limit
	if more {
		page = page[:limit]
	}
	// Older and automatic entries carry only the ID of the acting user.
	users, err := a.App.Vault.ListUsers(r.Context(), sess.TenantID, store.UserQuery{Limit: 10000})
	if err != nil {
		writeInternal(w, err)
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
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "has_more": more, "limit": limit, "offset": offset})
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
	if !a.confirmRequest(w, r, sess, "Ein API-Key wird angelegt.") {
		return
	}
	plain, rec, err := instcfg.NewAPIKey(body.Name, scopes, string(sess.UserID), string(sess.TenantID))
	if err != nil {
		writeInternal(w, err)
		return
	}
	if days > 0 {
		expires := rec.CreatedAt.AddDate(0, 0, days)
		rec.ExpiresAt = &expires
	}
	if !a.editBundle(w, func(b *instcfg.Bundle) bool { b.APIKeys = append(b.APIKeys, rec); return true }) {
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
	if !a.editBundle(w, func(b *instcfg.Bundle) bool {
		for i := range b.APIKeys {
			if b.APIKeys[i].ID == id {
				b.APIKeys[i].Revoked = true
				return true
			}
		}
		writeErr(w, http.StatusNotFound, "api key not found")
		return false
	}) {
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
	if !a.confirmRequest(w, r, sess, "Der Speicher der Instanz wird umgezogen.") {
		return
	}
	defer a.lockVault()()
	// Export all ciphertext + metadata (never plaintext vault secrets).
	snap, err := a.App.Vault.ExportSnapshot(r.Context(), nil)
	if err != nil {
		writeFailure(w, "Das Backup konnte nicht erstellt werden.", err)
		return
	}
	target := configstore.StorageConfig{Backend: body.Backend, DSN: body.DSN}
	dst, err := bootstrap.OpenVault(target)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Der neue Speicher ließ sich nicht öffnen: "+err.Error())
		return
	}
	if err := dst.ImportSnapshot(r.Context(), *snap, store.ImportReplace); err != nil {
		_ = dst.Close()
		writeFailure(w, "Die Daten konnten nicht übernommen werden. Der bisherige Speicher bleibt in Betrieb.", err)
		return
	}
	if err := dst.ImportAudit(r.Context(), a.App.Vault); err != nil {
		_ = dst.Close()
		writeFailure(w, "Das Audit-Log konnte nicht übernommen werden. Der bisherige Speicher bleibt in Betrieb.", err)
		return
	}
	_ = dst.Close()
	a.configMu.Lock()
	previous := a.App.Config.Storage
	a.App.Config.Storage = target
	if err = a.App.ConfigStore.Save(a.App.Config); err != nil {
		a.App.Config.Storage = previous
	}
	a.configMu.Unlock()
	if err != nil {
		writeFailure(w, "Die Konfiguration konnte nicht gespeichert werden.", err)
		return
	}
	if err := a.App.ReopenVault(); err != nil {
		writeFailure(w, "Der neue Speicher ließ sich nicht öffnen.", err)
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
	ten, err := a.tenantWithActiveKey(r.Context(), sess.TenantID)
	if err != nil || len(ten.EscrowPublicKey) != 32 {
		writeErr(w, http.StatusNotFound, "escrow public key not configured")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"public_key_b64": base64.StdEncoding.EncodeToString(ten.EscrowPublicKey),
	})
}
