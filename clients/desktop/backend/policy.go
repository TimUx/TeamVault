package backend

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/teamvault/teamvault/internal/versioncheck"
)

// Company defaults and accepted ranges; the server enforces the same ones
// (internal/instcfg). They apply whenever the server policy is unknown.
const (
	defaultIdleSeconds      = 300
	maxIdleSeconds          = 24 * 60 * 60
	defaultClipboardSeconds = 12
	minClipboardSeconds     = 5
	maxClipboardSeconds     = 300
	defaultRetentionDays    = 30
	minRetentionDays        = 1
	maxRetentionDays        = 365
	maxSSHAgentMinutes      = 8 * 60
)

// ClientPolicy is the company policy set by the platform administrator. It is
// read-only for the user: the app offers no setting for any of these values.
type ClientPolicy struct {
	IdleSeconds      int  `json:"unlock_idle_seconds"`
	ClipboardSeconds int  `json:"clipboard_clear_seconds"`
	RetentionDays    int  `json:"offline_retention_days"`
	LockOnMinimize   bool `json:"lock_on_minimize"`
	LockOnScreenLock bool `json:"lock_on_screen_lock"`
	BlockPrinting    bool `json:"block_printing"`
	// SSHAgentMinutes is how long released SSH keys stay usable after an idle
	// or minimize lock; 0 = SSH agent off.
	SSHAgentMinutes int `json:"ssh_agent_minutes"`
	// MinClientVersion is empty if the server admits every version.
	MinClientVersion string `json:"min_client_version"`
}

// CheckVersion fails if this app is older than the policy allows.
func (p ClientPolicy) CheckVersion() error {
	if p.MinClientVersion == "" || versioncheck.AtLeast(ClientVersion, p.MinClientVersion) {
		return nil
	}
	return &OutdatedError{Min: p.MinClientVersion}
}

// rememberMinVersion keeps the last known minimum version of a server, so that
// an outdated app does not open its offline copy either.
func rememberMinVersion(base, min string) {
	origin, err := OfflineOrigin(base)
	if err != nil {
		return
	}
	p := LoadClientPolicy(origin)
	if p.MinClientVersion == min {
		return
	}
	p.MinClientVersion = min
	_ = saveClientPolicy(origin, p)
}

// outdatedAnswer handles the refusal of this version by the server.
func outdatedAnswer(base string, body []byte) error {
	var m struct {
		Code string `json:"code"`
		Min  string `json:"min_client_version"`
	}
	if json.Unmarshal(body, &m) != nil || m.Code != "client_outdated" {
		return errNotTeamVault
	}
	rememberMinVersion(base, m.Min)
	return &OutdatedError{Min: m.Min}
}

// DefaultClientPolicy returns the company defaults.
func DefaultClientPolicy() ClientPolicy {
	return ClientPolicy{
		IdleSeconds: defaultIdleSeconds, ClipboardSeconds: defaultClipboardSeconds, RetentionDays: defaultRetentionDays,
		LockOnMinimize: true, LockOnScreenLock: true, BlockPrinting: true,
	}
}

// SSHAgentGrace is how long SSH keys outlive an idle or minimize lock.
func (p ClientPolicy) SSHAgentGrace() time.Duration {
	return time.Duration(p.SSHAgentMinutes) * time.Minute
}

func (p ClientPolicy) Retention() time.Duration {
	return time.Duration(p.RetentionDays) * 24 * time.Hour
}

// normalized replaces values outside the supported range with the default.
func (p ClientPolicy) normalized() ClientPolicy {
	def := DefaultClientPolicy()
	if p.IdleSeconds < 60 || p.IdleSeconds > maxIdleSeconds {
		p.IdleSeconds = def.IdleSeconds
	}
	if p.ClipboardSeconds < minClipboardSeconds || p.ClipboardSeconds > maxClipboardSeconds {
		p.ClipboardSeconds = def.ClipboardSeconds
	}
	if p.RetentionDays < minRetentionDays || p.RetentionDays > maxRetentionDays {
		p.RetentionDays = def.RetentionDays
	}
	if p.SSHAgentMinutes < 0 || p.SSHAgentMinutes > maxSSHAgentMinutes {
		p.SSHAgentMinutes = 0
	}
	return p
}

// parseClientPolicy keeps the default for every field an older server omits.
func parseClientPolicy(raw []byte) (ClientPolicy, error) {
	p := DefaultClientPolicy()
	if err := json.Unmarshal(raw, &p); err != nil {
		return DefaultClientPolicy(), err
	}
	return p.normalized(), nil
}

// FetchClientPolicy loads the policy and remembers it for offline use.
func FetchClientPolicy(c *Client) (ClientPolicy, error) {
	raw, err := c.GetRaw("/api/policy/client")
	if err != nil {
		return ClientPolicy{}, err
	}
	p, err := parseClientPolicy(raw)
	if err != nil {
		return ClientPolicy{}, errNotTeamVault
	}
	origin, err := OfflineOrigin(c.BaseURL())
	if err != nil {
		return p, nil
	}
	return p, saveClientPolicy(origin, p)
}

func policyPath() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "policy.json"), nil
}

func loadPolicies() map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	p, err := policyPath()
	if err != nil {
		return out
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return out
	}
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return map[string]json.RawMessage{}
	}
	return out
}

// LoadClientPolicy returns the last policy received from this server origin,
// or the company defaults if there is none.
func LoadClientPolicy(origin string) ClientPolicy {
	p, err := parseClientPolicy(loadPolicies()[origin])
	if err != nil {
		return DefaultClientPolicy()
	}
	return p
}

func saveClientPolicy(origin string, p ClientPolicy) error {
	path, err := policyPath()
	if err != nil {
		return err
	}
	all := loadPolicies()
	entry, err := json.Marshal(p)
	if err != nil {
		return err
	}
	all[origin] = entry
	raw, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw)
}
