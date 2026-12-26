package instcfg

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/oidc"
	"github.com/teamvault/teamvault/internal/configstore"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/offlinepolicy"
	"github.com/teamvault/teamvault/internal/versioncheck"
)

type MailConfig struct {
	Enabled  bool   `json:"enabled"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
	UseTLS   bool   `json:"use_tls"`
}

type MailTemplates struct {
	InviteSubject   string `json:"invite_subject"`
	InviteBody      string `json:"invite_body"` // placeholders: {{username}} {{tenant}}
	DisabledSubject string `json:"disabled_subject"`
	DisabledBody    string `json:"disabled_body"`
}

type Policy struct {
	TOTPRequired             bool    `json:"totp_required"`
	SessionHours             int     `json:"session_hours"`                     // default 8 (OQ-17)
	UnlockIdleMinutes        int     `json:"unlock_idle_minutes"`               // default 5
	EscrowShamirK            int     `json:"escrow_shamir_k"`                   // default 3
	EscrowShamirN            int     `json:"escrow_shamir_n"`                   // default 5
	LDAPSyncHours            int     `json:"ldap_sync_hours"`                   // default 24; 0 = manual only
	AdminSecretsEnvelopeOnly bool    `json:"admin_secrets_envelope_only"`       // false = admins see all secret metadata in list (default)
	OfflineCacheAllowed      *bool   `json:"offline_cache_allowed,omitempty"`   // nil = enabled (default)
	OfflineKeyRequirement    *string `json:"offline_key_requirement,omitempty"` // nil = user may choose
	// Company-wide client policies. Platform level only, so no
	// tenant or user can weaken them. nil = company default.
	ClipboardClearSeconds *int  `json:"clipboard_clear_seconds,omitempty"`
	OfflineRetentionDays  *int  `json:"offline_retention_days,omitempty"`
	LockOnMinimize        *bool `json:"lock_on_minimize,omitempty"`
	LockOnScreenLock      *bool `json:"lock_on_screen_lock,omitempty"` // also standby
	BlockPrinting         *bool `json:"block_printing,omitempty"`
	// SSHAgentMinutes is how long the desktop client may keep released SSH keys
	// usable after an idle or minimize lock. nil/0 = SSH agent off.
	SSHAgentMinutes *int `json:"ssh_agent_minutes,omitempty"`

	// MinClientVersion is "" (no limit), MinClientVersionServer or a version.
	MinClientVersion *string `json:"min_client_version,omitempty"`
	// ClientVersionForAPIKeys also blocks API keys used without a client
	// version, i.e. own scripts and old CLI versions.
	ClientVersionForAPIKeys *bool `json:"client_version_api_keys,omitempty"`

	// ReadOnlySharesAllowed lets users share secrets as "read only". nil/false:
	// everyone who may see a shared secret may also edit it.
	ReadOnlySharesAllowed *bool `json:"read_only_shares_allowed,omitempty"`
	BreachCheckOnline     *bool `json:"breach_check_online,omitempty"` // nil = off
	TrashRetentionDays    *int  `json:"trash_retention_days,omitempty"`
	SecretVersionsKept    *int  `json:"secret_versions_kept,omitempty"` // 0 = no history
	AutoBackupHours       *int  `json:"auto_backup_hours,omitempty"`    // nil/0 = off
	AutoBackupKeep        *int  `json:"auto_backup_keep,omitempty"`

	// PasskeyRequired is "", PasskeyAdmins or PasskeyAll.
	PasskeyRequired *string `json:"passkey_required,omitempty"`

	CLIIntegrationEnabled     *bool `json:"cli_integration_enabled,omitempty"`     // nil/false = hide CLI in Konto/Hilfe
	DesktopIntegrationEnabled *bool `json:"desktop_integration_enabled,omitempty"` // nil/false = hide Desktop-App in Konto/Hilfe
}

// Company defaults and accepted ranges of the client policies.
const (
	DefaultUnlockIdleMinutes     = 5
	MaxUnlockIdleMinutes         = 24 * 60
	DefaultClipboardClearSeconds = 12
	MinClipboardClearSeconds     = 5
	MaxClipboardClearSeconds     = 300
	DefaultOfflineRetentionDays  = 30
	MinOfflineRetentionDays      = 1
	MaxOfflineRetentionDays      = 365
	DefaultTrashRetentionDays    = 30
	MaxTrashRetentionDays        = 365
	DefaultSecretVersionsKept    = 10
	MaxSecretVersionsKept        = 50
	MaxAutoBackupHours           = 30 * 24
	DefaultAutoBackupKeep        = 7
	MaxAutoBackupKeep            = 365
	MaxSSHAgentMinutes           = 8 * 60
	SetupAutoBackupHours         = 24 // new instances only

	// minSessionIdleMinutes keeps the login session usable after a short
	// client lock; the lock itself follows UnlockIdleMinutes.
	minSessionIdleMinutes = 15
)

func intOr(v *int, def int) int {
	if v == nil {
		return def
	}
	return *v
}

func (p Policy) ClipboardClearSecondsValue() int {
	return intOr(p.ClipboardClearSeconds, DefaultClipboardClearSeconds)
}

func (p Policy) OfflineRetentionDaysValue() int {
	return intOr(p.OfflineRetentionDays, DefaultOfflineRetentionDays)
}

func (p Policy) ReadOnlySharesEnabled() bool {
	return p.ReadOnlySharesAllowed != nil && *p.ReadOnlySharesAllowed
}

func (p Policy) BreachCheckOnlineEnabled() bool {
	return p.BreachCheckOnline != nil && *p.BreachCheckOnline
}

func (p Policy) TrashRetentionDaysValue() int {
	return intOr(p.TrashRetentionDays, DefaultTrashRetentionDays)
}

func (p Policy) SecretVersionsKeptValue() int {
	return intOr(p.SecretVersionsKept, DefaultSecretVersionsKept)
}

// Who has to sign in with a passkey instead of a password.
const (
	PasskeyAdmins = "admins"
	PasskeyAll    = "all"
)

func (p Policy) PasskeyRequiredValue() string {
	if p.PasskeyRequired == nil {
		return ""
	}
	return *p.PasskeyRequired
}

func (p Policy) AutoBackupHoursValue() int { return intOr(p.AutoBackupHours, 0) }

func (p Policy) AutoBackupKeepValue() int { return intOr(p.AutoBackupKeep, DefaultAutoBackupKeep) }

func (p Policy) SSHAgentMinutesValue() int { return intOr(p.SSHAgentMinutes, 0) }

// InheritStorage takes storage settings missing in p from the stored policy.
func (p *Policy) InheritStorage(old Policy) {
	if p.ReadOnlySharesAllowed == nil {
		p.ReadOnlySharesAllowed = old.ReadOnlySharesAllowed
	}
	if p.BreachCheckOnline == nil {
		p.BreachCheckOnline = old.BreachCheckOnline
	}
	if p.PasskeyRequired == nil {
		p.PasskeyRequired = old.PasskeyRequired
	}
	for _, f := range []struct{ dst, src **int }{
		{&p.TrashRetentionDays, &old.TrashRetentionDays},
		{&p.SecretVersionsKept, &old.SecretVersionsKept},
		{&p.AutoBackupHours, &old.AutoBackupHours},
		{&p.AutoBackupKeep, &old.AutoBackupKeep},
	} {
		if *f.dst == nil {
			*f.dst = *f.src
		}
	}
}

func (p Policy) LockOnMinimizeEnabled() bool { return p.LockOnMinimize == nil || *p.LockOnMinimize }
func (p Policy) LockOnScreenLockEnabled() bool {
	return p.LockOnScreenLock == nil || *p.LockOnScreenLock
}
func (p Policy) BlockPrintingEnabled() bool { return p.BlockPrinting == nil || *p.BlockPrinting }

// MinClientVersionServer requires clients to be at least as new as the server.
const MinClientVersionServer = "server"

func (p Policy) MinClientVersionValue() string {
	if p.MinClientVersion == nil {
		return ""
	}
	return *p.MinClientVersion
}

func (p Policy) APIKeysNeedClientVersion() bool {
	return p.ClientVersionForAPIKeys != nil && *p.ClientVersionForAPIKeys
}

// NormalizeMinClientVersion checks a new minimum version. One above the server
// version is refused: this server could not offer any acceptable client.
func (p *Policy) NormalizeMinClientVersion(server string) error {
	v := strings.TrimSpace(p.MinClientVersionValue())
	if p.MinClientVersion == nil {
		return nil
	}
	if v != "" && v != MinClientVersionServer {
		core, ok := versioncheck.Core(v)
		if !ok {
			return errors.New("min_client_version must be empty, \"server\" or a version such as 1.5.42")
		}
		if current, ok := versioncheck.Core(server); ok && !versioncheck.AtLeast(current, core) {
			return fmt.Errorf("Die Mindestversion %s ist neuer als dieser Server (%s).", core, current)
		}
		v = core
	}
	p.MinClientVersion = &v
	return nil
}

// SessionIdle is the server-side idle limit of a login session.
func (p Policy) SessionIdle() time.Duration {
	return time.Duration(max(p.UnlockIdleMinutes, minSessionIdleMinutes)) * time.Minute
}

// WithDefaults resolves every unset client policy to its effective value.
func (p Policy) WithDefaults() Policy {
	clip, days := p.ClipboardClearSecondsValue(), p.OfflineRetentionDaysValue()
	minimize, screen, printing := p.LockOnMinimizeEnabled(), p.LockOnScreenLockEnabled(), p.BlockPrintingEnabled()
	p.ClipboardClearSeconds, p.OfflineRetentionDays = &clip, &days
	p.LockOnMinimize, p.LockOnScreenLock, p.BlockPrinting = &minimize, &screen, &printing
	sshAgent := p.SSHAgentMinutesValue()
	p.SSHAgentMinutes = &sshAgent
	minVersion, apiKeys := p.MinClientVersionValue(), p.APIKeysNeedClientVersion()
	p.MinClientVersion, p.ClientVersionForAPIKeys = &minVersion, &apiKeys
	readOnly, trash, versions := p.ReadOnlySharesEnabled(), p.TrashRetentionDaysValue(), p.SecretVersionsKeptValue()
	p.ReadOnlySharesAllowed, p.TrashRetentionDays, p.SecretVersionsKept = &readOnly, &trash, &versions
	hours, keep := p.AutoBackupHoursValue(), p.AutoBackupKeepValue()
	p.AutoBackupHours, p.AutoBackupKeep = &hours, &keep
	passkey := p.PasskeyRequiredValue()
	p.PasskeyRequired = &passkey
	online := p.BreachCheckOnlineEnabled()
	p.BreachCheckOnline = &online
	return p
}

// ValidateClientPolicy rejects periods outside the supported ranges.
func (p Policy) ValidateClientPolicy() error {
	check := func(name string, v, lo, hi int) error {
		if v < lo || v > hi {
			return fmt.Errorf("%s muss zwischen %d und %d liegen.", name, lo, hi)
		}
		return nil
	}
	return errors.Join(
		check("unlock_idle_minutes", p.UnlockIdleMinutes, 1, MaxUnlockIdleMinutes),
		check("clipboard_clear_seconds", p.ClipboardClearSecondsValue(), MinClipboardClearSeconds, MaxClipboardClearSeconds),
		check("offline_retention_days", p.OfflineRetentionDaysValue(), MinOfflineRetentionDays, MaxOfflineRetentionDays),
		check("ssh_agent_minutes", p.SSHAgentMinutesValue(), 0, MaxSSHAgentMinutes),
		check("trash_retention_days", p.TrashRetentionDaysValue(), 1, MaxTrashRetentionDays),
		check("secret_versions_kept", p.SecretVersionsKeptValue(), 0, MaxSecretVersionsKept),
		check("auto_backup_hours", p.AutoBackupHoursValue(), 0, MaxAutoBackupHours),
		check("auto_backup_keep", p.AutoBackupKeepValue(), 1, MaxAutoBackupKeep),
	)
}

// PublicAccess configures how clients reach this instance (reverse proxy, subpath, canonical URL).
// Env vars TEAMVAULT_BASE_PATH / TEAMVAULT_TRUST_FORWARDED override these when set (container bootstrap).
type PublicAccess struct {
	BasePath           string `json:"base_path,omitempty"`            // e.g. "/vault" when mounted under a directory
	PublicURL          string `json:"public_url,omitempty"`           // optional canonical URL (scheme+host+path)
	TrustForwarded     *bool  `json:"trust_forwarded,omitempty"`      // trust X-Forwarded-* from reverse proxy
	UseForwardedPrefix bool   `json:"use_forwarded_prefix,omitempty"` // derive base_path from X-Forwarded-Prefix when BasePath empty
}

// OfflineCacheEnabled reports whether tenant policy allows client-side offline ciphertext cache.
func (p Policy) OfflineCacheEnabled() bool {
	if p.OfflineCacheAllowed == nil {
		return true
	}
	return *p.OfflineCacheAllowed
}

// OfflineKeyRequirementValue returns the platform requirement, including the
// default for a policy stored before offline key requirements existed.
func (p Policy) OfflineKeyRequirementValue() string {
	if p.OfflineKeyRequirement == nil {
		return offlinepolicy.Any
	}
	return *p.OfflineKeyRequirement
}

// ShowCLIIntegration reports whether CLI downloads/guides are shown in Konto and Hilfe.
func (p Policy) ShowCLIIntegration() bool {
	return p.CLIIntegrationEnabled != nil && *p.CLIIntegrationEnabled
}

// ShowDesktopIntegration reports whether the desktop client is shown in Konto and Hilfe.
func (p Policy) ShowDesktopIntegration() bool {
	return p.DesktopIntegrationEnabled != nil && *p.DesktopIntegrationEnabled
}

// LDAPConnection is a per-tenant LDAP bind config (OQ-09).
type LDAPConnection struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
	ldapauth.Config
}

type APIKeyRecord struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	HashHex   string     `json:"hash_hex"`
	Scopes    []string   `json:"scopes"`
	UserID    string     `json:"user_id"`
	TenantID  string     `json:"tenant_id"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Revoked   bool       `json:"revoked"`
}

type Bundle struct {
	Argon2          cryptocore.Argon2Params `json:"argon2"`
	LDAP            ldapauth.Config         `json:"ldap"` // legacy single; used if LDAPConnections empty
	LDAPConnections []LDAPConnection        `json:"ldap_connections"`
	// LDAPTenants may use the instance-wide connection LDAP. nil: written by a
	// version without this list, every tenant may.
	LDAPTenants []string `json:"ldap_tenants"`
	// TOTPBound: all TOTP secrets are bound to their account, older formats no
	// longer count.
	TOTPBound         bool             `json:"totp_bound"`
	OIDCConnections   []OIDCConnection `json:"oidc_connections,omitempty"` // one per tenant
	Mail              MailConfig       `json:"mail"`
	MailTemplates     MailTemplates    `json:"mail_templates"`
	Policy            Policy           `json:"policy"`
	PublicAccess      PublicAccess     `json:"public_access"`
	APIKeys           []APIKeyRecord   `json:"api_keys"`
	PrimaryTenantID   string           `json:"primary_tenant_id"`
	PrimaryTenantSlug string           `json:"primary_tenant_slug"`
	LastLDAPSyncAt    *time.Time       `json:"last_ldap_sync_at,omitempty"`
	// CACertPEM is the instance company-root / trust bundle (PEM). Used for LDAPS, SMTP, …
	CACertPEM string `json:"ca_cert_pem,omitempty"`
}

func DefaultMailTemplates() MailTemplates {
	return MailTemplates{
		InviteSubject:   "TeamVault Einladung",
		InviteBody:      "Hallo {{username}},\n\ndu wurdest zu Tenant {{tenant}} eingeladen. Bitte melde dich an und schließe das Vault-Onboarding ab.\n",
		DisabledSubject: "TeamVault Konto deaktiviert",
		DisabledBody:    "Hallo {{username}},\n\ndein Konto in Tenant {{tenant}} wurde deaktiviert.\n",
	}
}

func Load(cfg *configstore.Data) Bundle {
	b := Bundle{
		Argon2:        cryptocore.DefaultArgon2,
		Policy:        Policy{SessionHours: 8, UnlockIdleMinutes: DefaultUnlockIdleMinutes, EscrowShamirK: 3, EscrowShamirN: 5, LDAPSyncHours: 24},
		MailTemplates: DefaultMailTemplates(),
	}
	if cfg == nil || len(cfg.Extra) == 0 {
		return b
	}
	_ = json.Unmarshal(cfg.Extra, &b)
	if b.Policy.SessionHours <= 0 {
		b.Policy.SessionHours = 8
	}
	if b.Policy.UnlockIdleMinutes <= 0 {
		b.Policy.UnlockIdleMinutes = DefaultUnlockIdleMinutes
	}
	if b.Policy.EscrowShamirK < 2 {
		b.Policy.EscrowShamirK = 3
	}
	if b.Policy.EscrowShamirN < b.Policy.EscrowShamirK {
		b.Policy.EscrowShamirN = 5
	}
	if b.Argon2.KeyLen == 0 {
		b.Argon2 = cryptocore.DefaultArgon2
	}
	if b.MailTemplates.InviteSubject == "" {
		b.MailTemplates = DefaultMailTemplates()
	}
	migrateCompanyCA(&b)
	return b
}

func Save(cfg *configstore.Data, store *configstore.Store, b Bundle) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	old := cfg.Extra
	cfg.Extra = raw
	if err := store.Save(cfg); err != nil {
		cfg.Extra = old // what is in force is what is stored
		return err
	}
	return nil
}

func (b Bundle) LDAPForTenant(tenantID string) ldapauth.Config {
	for _, c := range b.LDAPConnections {
		if c.TenantID == tenantID && c.Enabled {
			return c.Config
		}
	}
	// Prefer any enabled connection for tenant (even if matching disabled skipped)
	for _, c := range b.LDAPConnections {
		if c.TenantID == tenantID {
			return c.Config
		}
	}
	if !b.LDAPShared(tenantID) {
		return ldapauth.Config{}
	}
	return b.LDAP
}

// HasOwnLDAP reports whether the tenant has a connection of its own. Its admin
// decides which server that is.
func (b Bundle) HasOwnLDAP(tenantID string) bool {
	return slices.ContainsFunc(b.LDAPConnections, func(c LDAPConnection) bool { return c.TenantID == tenantID })
}

// LDAPShared reports whether the tenant may use the instance-wide connection.
func (b Bundle) LDAPShared(tenantID string) bool {
	return b.LDAPTenants == nil || slices.Contains(b.LDAPTenants, tenantID)
}

// OIDCConnection is the single sign-on provider of one tenant. There is no
// fallback to another tenant's provider.
type OIDCConnection struct {
	TenantID string `json:"tenant_id"`
	oidc.Config
}

func (b Bundle) OIDCForTenant(tenantID string) oidc.Config {
	for _, c := range b.OIDCConnections {
		if c.TenantID == tenantID {
			return c.Config
		}
	}
	return oidc.Config{}
}

func RedactOIDC(c oidc.Config) oidc.Config {
	if c.ClientSecret != "" {
		c.ClientSecret = "***"
	}
	return c
}

func migrateCompanyCA(b *Bundle) {
	if strings.TrimSpace(b.CACertPEM) != "" {
		b.LDAP.CACertPEM = ""
		for i := range b.LDAPConnections {
			b.LDAPConnections[i].CACertPEM = ""
		}
		return
	}
	if p := strings.TrimSpace(b.LDAP.CACertPEM); p != "" {
		b.CACertPEM = p
	} else {
		for _, c := range b.LDAPConnections {
			if p := strings.TrimSpace(c.CACertPEM); p != "" {
				b.CACertPEM = p
				break
			}
		}
	}
	b.LDAP.CACertPEM = ""
	for i := range b.LDAPConnections {
		b.LDAPConnections[i].CACertPEM = ""
	}
}

// WithTrust copies the instance company CA onto an LDAP config when it has none.
func (b Bundle) WithTrust(cfg ldapauth.Config) ldapauth.Config {
	if strings.TrimSpace(cfg.CACertPEM) == "" {
		cfg.CACertPEM = b.CACertPEM
	}
	return cfg
}

func RedactLDAP(c ldapauth.Config) ldapauth.Config {
	out := c
	if out.BindPassword != "" {
		out.BindPassword = "***"
	}
	return out
}

func RedactLDAPConn(c LDAPConnection) LDAPConnection {
	out := c
	out.Config = RedactLDAP(c.Config)
	return out
}

func RedactMail(m MailConfig) MailConfig {
	out := m
	if out.Password != "" {
		out.Password = "***"
	}
	return out
}

// APIKeyDefaultDays is the lifetime of new API keys unless chosen otherwise.
const APIKeyDefaultDays = 365

func NewAPIKey(name string, scopes []string, userID, tenantID string) (plaintext string, rec APIKeyRecord, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", APIKeyRecord{}, err
	}
	plaintext = "tvk_" + hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(plaintext))
	rec = APIKeyRecord{
		ID:   "apk_" + hex.EncodeToString(b[:8]),
		Name: name, HashHex: hex.EncodeToString(sum[:]), Scopes: scopes,
		UserID: userID, TenantID: tenantID,
		CreatedAt: time.Now().UTC(),
	}
	return plaintext, rec, nil
}

func HashAPIKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
