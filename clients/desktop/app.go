package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/teamvault/teamvault/clients/desktop/backend"
	"github.com/teamvault/teamvault/internal/auth/password"
)

// App is the Wails-bound backend. Every exported method becomes callable
// from the frontend as window.go.main.App.<Method>(...). It only ever
// exposes decrypted data to the local UI process — the network calls and
// crypto happen here, never in remote JS.
type App struct {
	mu              sync.Mutex // guards the fields below
	ctx             context.Context
	client          *backend.Client
	session         *backend.Session
	offlineSnapshot *backend.OfflineSnapshot
	policy          backend.ClientPolicy
	activity        time.Time // last user input, wall clock

	tray      *backend.Tray
	quitting  atomic.Bool
	stopWatch context.CancelFunc
	clip      clipboardGuard
	ssh       *backend.SSHAgent
}

// Set by build scripts via -ldflags "-X main.version=…".
var version = "dev"

func NewApp() *App {
	backend.ClientVersion = version
	a := &App{policy: backend.DefaultClientPolicy()}
	a.ssh = backend.NewSSHAgent(func() {
		if ctx := a.appContext(); ctx != nil {
			wailsruntime.EventsEmit(ctx, "sshagent:changed")
		}
	})
	return a
}

func (a *App) startup(ctx context.Context) {
	a.mu.Lock()
	a.ctx = ctx
	a.mu.Unlock()
	if err := backend.PurgeExpiredOfflineCaches(); err != nil {
		wailsruntime.LogErrorf(ctx, "delete expired offline copies: %v", err)
	}
	a.startWatch(ctx)
	if s, err := backend.LoadSettings(); err == nil {
		_ = backend.ApplyWindowCaptureProtection(s.PreventScreenCapture)
	}
}

// beforeClose intercepts the window close button: minimize to tray
// instead of quitting, unless the user disabled that behaviour. Wails also
// calls it for Quit, which must always end the app.
func (a *App) beforeClose(ctx context.Context) bool {
	settings, _ := backend.LoadSettings()
	if !a.quitting.Load() && settings.CloseToTray {
		a.HideWindow()
		return true
	}
	a.quitting.Store(true)
	a.clip.clearNow(ctx)
	return false
}

func (a *App) shutdown(context.Context) {
	if a.stopWatch != nil {
		a.stopWatch()
	}
	a.dropSession()
	a.ssh.Clear()
	a.tray.Quit()
}

// --- Settings -------------------------------------------------------------

func (a *App) GetSettings() backend.Settings {
	s, _ := backend.LoadSettings()
	return s
}

// ClientPolicy returns the company policy in force. It cannot be changed here.
func (a *App) ClientPolicy() backend.ClientPolicy {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.policy
}

func (a *App) SaveSettings(s backend.Settings) error {
	if err := backend.SaveSettings(s); err != nil {
		return err
	}
	return backend.ApplyWindowCaptureProtection(s.PreventScreenCapture)
}

func (a *App) Platform() string {
	return goruntime.GOOS
}

func (a *App) GetAppearancePreferences() (map[string]any, error) {
	c := a.currentClient()
	if c == nil {
		return map[string]any{}, nil
	}
	me, err := c.GetJSON("/api/me")
	if err != nil {
		return nil, err
	}
	if prefs, ok := me["preferences"].(map[string]any); ok {
		return prefs, nil
	}
	return map[string]any{}, nil
}

func (a *App) SaveAppearancePreferences(theme, accent string) error {
	c := a.currentClient()
	if c == nil {
		return nil
	}
	_, err := c.PutJSON("/api/me/preferences", map[string]string{
		"theme":  theme,
		"accent": accent,
	})
	return err
}

func (a *App) CheckForUpdate(serverURL string) (backend.UpdateInfo, error) {
	return backend.CheckForUpdate(serverURL, version)
}

func (a *App) IsAutostartEnabled() (bool, error) {
	return backend.IsAutostartEnabled()
}

func (a *App) SetAutostart(enabled bool) error {
	if enabled {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		return backend.EnableAutostart(exe)
	}
	return backend.DisableAutostart()
}

// --- Auth / session ---------------------------------------------------

// Connect prepares the client for a server; it does not use the network yet.
func (a *App) Connect(serverURL string) error {
	origin, err := backend.OfflineOrigin(serverURL)
	if err != nil {
		return errors.New("Die Server-URL ist ungültig. Beispiel: https://vault.example.com")
	}
	c, err := backend.NewClient(serverURL, "")
	if err != nil {
		return err
	}
	if sessionID, ok := backend.LoadRememberedLogin(serverURL); ok {
		c.SetSessionCookie(sessionID)
	}
	a.dropSession()
	a.ssh.Clear()
	a.mu.Lock()
	a.client = c
	a.policy = backend.LoadClientPolicy(origin)
	a.mu.Unlock()
	return nil
}

func (a *App) currentClient() *backend.Client {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.client
}

func (a *App) connected() (*backend.Client, error) {
	if c := a.currentClient(); c != nil {
		return c, nil
	}
	return nil, errors.New("Keine Server-Adresse eingestellt. Bitte zuerst die Server-URL eingeben.")
}

// CheckServer reports a clear error if no TeamVault server answers.
func (a *App) CheckServer() error {
	c, err := a.connected()
	if err != nil {
		return err
	}
	return c.CheckServer()
}

func (a *App) CurrentUser() (map[string]any, error) {
	c, err := a.connected()
	if err != nil {
		return nil, err
	}
	return c.GetJSON("/api/me")
}

func (a *App) Login(tenant, username, password, totpCode string, remember bool) (map[string]any, error) {
	return a.loginStep("", tenant, username, password, totpCode, remember)
}

func (a *App) LoginStep(loginToken, tenant, username string, totpCode string, remember bool) (map[string]any, error) {
	return a.loginStep(loginToken, tenant, username, "", totpCode, remember)
}

func (a *App) loginStep(loginToken, tenant, username, password, totpCode string, remember bool) (map[string]any, error) {
	c, err := a.connected()
	if err != nil {
		return nil, err
	}
	res, err := backend.LoginStep(c, tenant, username, password, totpCode, loginToken, remember)
	if err == nil {
		saveRememberedLoginIfComplete(c, remember, res)
	}
	return res, err
}

// PasswordStrength rates a password while it is typed into an entry.
func (a *App) PasswordStrength(pw string) string { return password.Strength(pw) }

func saveRememberedLoginIfComplete(c *backend.Client, remember bool, res map[string]any) {
	if res == nil || res["needs_tenant"] == true || res["needs_totp"] == true {
		return
	}
	if !remember {
		_ = backend.ClearRememberedLogin()
		return
	}
	if err := backend.SaveRememberedLogin(c.BaseURL(), c.SessionCookieValue()); err != nil {
		res["remember_failed"] = err.Error()
	}
}

// UnlockResult tells the frontend whether the vault was unlocked online
// or served from the local offline cache.
type UnlockResult struct {
	Offline bool   `json:"offline"`
	Warning string `json:"warning,omitempty"`
}

// Unlock opens the vault online. Only if the server cannot be reached does it
// use the offline copy; every other error is shown as it is.
func (a *App) Unlock(masterPassword string, tenant, username, softwareKeyB64 string) (UnlockResult, error) {
	pw := []byte(masterPassword)
	defer zero(pw)
	c, err := a.connected()
	if err != nil {
		return UnlockResult{}, err
	}
	sess, err := backend.Unlock(c, pw, nil)
	if err == nil {
		a.setSession(sess, nil)
		a.refreshPolicy(c)
		return UnlockResult{}, nil
	}
	if !backend.IsUnreachable(err) {
		return UnlockResult{}, err
	}
	return a.unlockOffline(c, pw, tenant, username, softwareKeyB64, err)
}

// UnlockOffline opens the offline copy without contacting the server.
func (a *App) UnlockOffline(masterPassword string, tenant, username, softwareKeyB64 string) (UnlockResult, error) {
	pw := []byte(masterPassword)
	defer zero(pw)
	c, err := a.connected()
	if err != nil {
		return UnlockResult{}, err
	}
	return a.unlockOffline(c, pw, tenant, username, softwareKeyB64, nil)
}

func (a *App) unlockOffline(c *backend.Client, pw []byte, tenant, username, softwareKeyB64 string, onlineErr error) (UnlockResult, error) {
	// fail keeps the reason why the server could not be used visible.
	fail := func(err error) (UnlockResult, error) {
		if onlineErr != nil {
			err = &backend.UnreachableError{Msg: onlineErr.Error() + " " + err.Error(), Cause: err}
		}
		return UnlockResult{}, err
	}
	origin, err := backend.OfflineOrigin(c.BaseURL())
	if err != nil {
		return fail(err)
	}
	if err := backend.LoadClientPolicy(origin).CheckVersion(); err != nil {
		return UnlockResult{}, err
	}
	cache, info, err := loadOfflineCopy(tenant, username)
	if err != nil {
		return fail(err)
	}
	if !info.Available {
		return fail(errors.New(info.Message))
	}
	if cache.TenantSlug != tenant || cache.Username != username {
		return fail(errors.New("Die Offline-Kopie gehört zu einem anderen Konto."))
	}
	softwareKey, err := backend.ResolveOfflineKey(tenant, username, softwareKeyB64)
	if err != nil {
		return fail(err)
	}
	defer zero(softwareKey)
	snap, err := backend.OpenOfflineSnapshot(cache, softwareKey, origin, cache.TenantID, cache.UserID)
	if err != nil {
		return fail(err)
	}
	sess, err := backend.Unlock(c, pw, &snap)
	if err != nil {
		return UnlockResult{}, err
	}
	a.setSession(sess, &snap)
	warning := "Offline-Modus: Anlegen und Ändern ist erst nach erneuter Online-Anmeldung möglich. " + info.Message
	if onlineErr != nil {
		warning = onlineErr.Error() + " " + warning
	}
	return UnlockResult{Offline: true, Warning: warning}, nil
}

func (a *App) setSession(sess *backend.Session, snap *backend.OfflineSnapshot) {
	a.mu.Lock()
	old := a.session
	a.session, a.offlineSnapshot, a.activity = sess, snap, wallClock()
	a.mu.Unlock()
	old.Lock()
	a.ssh.Reopen(sess.TenantSlug + "/" + sess.Username)
}

// dropSession wipes the key and reports whether the vault was open.
func (a *App) dropSession() bool {
	a.mu.Lock()
	old := a.session
	a.session, a.offlineSnapshot = nil, nil
	a.mu.Unlock()
	old.Lock()
	return old != nil
}

func (a *App) Lock() {
	a.dropSession()
	a.ssh.Clear()
}

func (a *App) Logout() {
	c := a.currentClient()
	a.dropSession()
	a.ssh.Clear()
	_ = backend.ClearRememberedLogin()
	if c != nil {
		backend.Logout(c)
	}
	a.mu.Lock()
	a.client = nil
	a.mu.Unlock()
}

func (a *App) Me() map[string]any {
	sess, _, err := a.current()
	if err != nil {
		return nil
	}
	return sess.Me
}

// current returns the open session and, in offline mode, its snapshot.
func (a *App) current() (*backend.Session, *backend.OfflineSnapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.session == nil {
		return nil, nil, backend.ErrLocked
	}
	return a.session, a.offlineSnapshot, nil
}

// online returns the open session for an action that needs the server.
func (a *App) online(action string) (*backend.Session, error) {
	sess, _, err := a.current()
	if err != nil {
		return nil, err
	}
	if sess.Offline {
		return nil, errors.New(action + " ist offline nicht möglich. Bitte online anmelden.")
	}
	return sess, nil
}

// --- Vault --------------------------------------------------------------

func (a *App) ListSecrets() ([]backend.SecretListItem, error) {
	sess, snap, err := a.current()
	if err != nil {
		return nil, err
	}
	if snap != nil {
		return sess.ListSecretsOffline(*snap)
	}
	return sess.ListSecrets()
}

func (a *App) GetSecret(id string) (*backend.SecretDetail, error) {
	sess, snap, err := a.current()
	if err != nil {
		return nil, err
	}
	if snap != nil {
		return sess.GetSecretOffline(*snap, id)
	}
	return sess.GetSecret(id)
}

func (a *App) CreateSecret(in backend.SecretInput) (string, error) {
	sess, err := a.online("Anlegen")
	if err != nil {
		return "", err
	}
	return sess.CreateSecret(in)
}

func (a *App) UpdateSecret(id string, in backend.SecretInput) error {
	sess, err := a.online("Ändern")
	if err != nil {
		return err
	}
	return sess.UpdateSecret(id, in)
}

func (a *App) DeleteSecret(id string) error {
	sess, err := a.online("Löschen")
	if err != nil {
		return err
	}
	if err := sess.DeleteSecret(id); err != nil {
		return err
	}
	a.ssh.Remove(id)
	return nil
}

// SyncOfflineCache renews the offline copy. An empty key means the remembered
// one; the key is only asked for if the server allows a copy at all.
func (a *App) SyncOfflineCache(softwareKeyB64 string) (OfflineInfo, error) {
	sess, err := a.online("Offline-Sync")
	if err != nil {
		return OfflineInfo{}, err
	}
	if err := sess.CheckOfflineAllowed(); err != nil {
		return OfflineInfo{}, err
	}
	softwareKey, err := backend.ResolveOfflineKey(sess.TenantSlug, sess.Username, softwareKeyB64)
	if err != nil {
		return OfflineInfo{}, err
	}
	defer zero(softwareKey)
	if err := sess.SyncOfflineSnapshot(softwareKey); err != nil {
		return OfflineInfo{}, err
	}
	return a.OfflineInfo(sess.TenantSlug, sess.Username), nil
}

// --- Sharing --------------------------------------------------------------

const sharingAction = "Freigaben verwalten"

func (a *App) ListPublicKeys() ([]backend.PublicKeyInfo, error) {
	sess, err := a.online(sharingAction)
	if err != nil {
		return nil, err
	}
	return sess.ListPublicKeys()
}

func (a *App) ListMyGroups() ([]backend.MyGroup, error) {
	sess, err := a.online(sharingAction)
	if err != nil {
		return nil, err
	}
	return sess.ListMyGroups()
}

func (a *App) GetSecretAccess(id string) (*backend.SecretAccess, error) {
	sess, err := a.online(sharingAction)
	if err != nil {
		return nil, err
	}
	return sess.GetSecretAccess(id)
}

func (a *App) ShareSecretWithUser(id, userID, capability string) error {
	sess, err := a.online(sharingAction)
	if err != nil {
		return err
	}
	return sess.ShareSecretWithUser(id, userID, capability)
}

// AcceptKeys confirms the recipient keys the last call refused.
func (a *App) AcceptKeys() error {
	sess, err := a.online(sharingAction)
	if err != nil {
		return err
	}
	return sess.AcceptKeys()
}

func (a *App) ShareSecretWithGroup(id, groupID, capability string) error {
	sess, err := a.online(sharingAction)
	if err != nil {
		return err
	}
	return sess.ShareSecretWithGroup(id, groupID, capability)
}

func (a *App) UnshareSecret(id string, dropUserIDs, dropGroupIDs []string) error {
	sess, err := a.online(sharingAction)
	if err != nil {
		return err
	}
	return sess.UnshareSecret(id, dropUserIDs, dropGroupIDs)
}

func (a *App) ListGroupShareGaps() ([]backend.GroupShareGap, error) {
	sess, err := a.online(sharingAction)
	if err != nil {
		return nil, err
	}
	return sess.ListGroupShareGaps()
}

func (a *App) FixGroupShareGap(gap backend.GroupShareGap) error {
	sess, err := a.online(sharingAction)
	if err != nil {
		return err
	}
	return sess.FixGroupShareGap(gap)
}

// --- Offline copy -----------------------------------------------------------

// OfflineInfo describes the local offline copy of an account.
type OfflineInfo struct {
	Available bool   `json:"available"`
	Message   string `json:"message"`
	KeySaved  bool   `json:"key_saved"`
}

const offlineDateFormat = "02.01.2006 15:04"

// loadOfflineCopy reads the copy and deletes it if it may no longer be kept.
func loadOfflineCopy(tenant, username string) (backend.OfflineCacheEnvelope, OfflineInfo, error) {
	cache, ok, err := backend.LoadOfflineCache(tenant, username)
	if err != nil {
		return cache, OfflineInfo{}, err
	}
	if !ok {
		return cache, OfflineInfo{Message: "Auf diesem Gerät ist keine Offline-Kopie für dieses Konto vorhanden."}, nil
	}
	drop := func(msg string) (backend.OfflineCacheEnvelope, OfflineInfo, error) {
		return cache, OfflineInfo{Message: msg}, backend.DeleteOfflineSnapshot(tenant, username)
	}
	if cache.Format != "teamvault-offline" || cache.Version != 2 {
		return drop("Die Offline-Kopie hatte ein veraltetes Format und wurde gelöscht. Bitte online neu synchronisieren.")
	}
	deadline, valid := cache.Deadline()
	if !valid || !time.Now().Before(deadline) {
		return drop("Die Offline-Kopie wurde nicht rechtzeitig neu synchronisiert, ist abgelaufen und wurde gelöscht. Bitte online anmelden und neu synchronisieren.")
	}
	synced, _ := time.Parse(time.RFC3339Nano, cache.CreatedAt)
	return cache, OfflineInfo{Available: true, Message: fmt.Sprintf("Offline-Kopie vom %s, wird ohne neuen Sync am %s gelöscht.",
		synced.Local().Format(offlineDateFormat), deadline.Local().Format(offlineDateFormat))}, nil
}

func (a *App) OfflineInfo(tenant, username string) OfflineInfo {
	_, info, err := loadOfflineCopy(tenant, username)
	if err != nil {
		info = OfflineInfo{Message: err.Error()}
	}
	info.KeySaved = backend.HasOfflineKey(tenant, username)
	return info
}

// ForgetOfflineCache removes the offline copy and its remembered key.
func (a *App) ForgetOfflineCache(tenant, username string) error {
	return errors.Join(backend.DeleteOfflineSnapshot(tenant, username), backend.DeleteOfflineKey(tenant, username))
}

func (a *App) CanRememberOfflineKey() bool { return backend.CanRememberOfflineKey }

// RememberOfflineKey stores the key of the open vault for this OS account.
func (a *App) RememberOfflineKey(softwareKeyB64 string) error {
	sess, _, err := a.current()
	if err != nil {
		return err
	}
	return backend.SaveOfflineKey(sess.TenantSlug, sess.Username, softwareKeyB64)
}

func (a *App) ForgetOfflineKey(tenant, username string) error {
	return backend.DeleteOfflineKey(tenant, username)
}

// --- Window / tray --------------------------------------------------------

// appContext is nil until Wails has started; its runtime aborts the process
// when called without a context.
func (a *App) appContext() context.Context {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ctx
}

func (a *App) ShowWindow() {
	if ctx := a.appContext(); ctx != nil {
		wailsruntime.WindowShow(ctx)
		wailsruntime.WindowUnminimise(ctx)
	}
}

// HideWindow puts the app into the tray, which counts as minimizing.
func (a *App) HideWindow() {
	if ctx := a.appContext(); ctx != nil {
		if a.ClientPolicy().LockOnMinimize {
			a.lockVault(lockMinimize)
		}
		wailsruntime.WindowHide(ctx)
	}
}

func (a *App) Quit() {
	a.quitting.Store(true)
	if ctx := a.appContext(); ctx != nil {
		wailsruntime.Quit(ctx)
	}
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
