package backend

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/teamvault/teamvault/internal/cryptocore"
	"github.com/teamvault/teamvault/internal/keydir"
	"github.com/teamvault/teamvault/internal/offlinepolicy"
)

// Session holds everything needed to talk to a TeamVault server and
// decrypt the current user's vault locally. SK/DK-style keys only ever
// live in process memory; nothing plaintext is written to disk.
type Session struct {
	Client     *Client
	TenantSlug string
	Username   string
	Me         map[string]any

	mu     sync.RWMutex // guards sk: a lock may come while requests are running
	sk     []byte       // Ed25519/X25519 private key (unlocked identity)
	params cryptocore.Argon2Params

	keysMu      sync.Mutex
	pendingKeys []keydir.Key // changed keys the user was asked about

	Offline bool // true if the current view is served from the local cache
}

// ErrInvalidMasterPassword indicates the master password did not match the
// sealed identity (as opposed to a network/connectivity failure). Callers
// use this to decide whether falling back to the offline cache makes sense.
var ErrInvalidMasterPassword = errors.New("Master-Passwort falsch oder Schlüssel beschädigt")

func mustB64(s string) []byte {
	if s == "" {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func str(v any) string {
	s, _ := v.(string)
	return s
}

// Login authenticates against /api/auth/login (local or LDAP bind); the
// server sets a session cookie tracked by the client's cookie jar.
func Login(c *Client, tenant, username, password, totpCode string, remember bool) (map[string]any, error) {
	return LoginStep(c, tenant, username, password, totpCode, "", remember)
}

func LoginStep(c *Client, tenant, username, password, totpCode, loginToken string, remember bool) (map[string]any, error) {
	body := map[string]any{
		"tenant_slug":    tenant,
		"username":       username,
		"password":       password,
		"totp_code":      totpCode,
		"remember_login": remember,
	}
	if loginToken != "" {
		body["login_token"] = loginToken
	}
	return c.PostJSON("/api/auth/login", body)
}

// Logout ends the server session (best-effort).
func Logout(c *Client) {
	_, _ = c.PostJSON("/api/auth/logout", map[string]string{})
}

func parseArgon2Params(raw any) cryptocore.Argon2Params {
	var p cryptocore.Argon2Params
	if raw == nil {
		return p
	}
	b, _ := json.Marshal(raw)
	_ = json.Unmarshal(b, &p)
	if p.KeyLen == 0 {
		// Offline caches store snake_case "key_len", which does not match KeyLen.
		var alt struct {
			KeyLen uint32 `json:"key_len"`
		}
		_ = json.Unmarshal(b, &alt)
		p.KeyLen = alt.KeyLen
	}
	return p
}

func appendUniqueParams(dst []cryptocore.Argon2Params, p cryptocore.Argon2Params, seen map[string]struct{}) []cryptocore.Argon2Params {
	if p.KeyLen == 0 {
		return dst
	}
	b, _ := json.Marshal(p)
	key := string(b)
	if _, ok := seen[key]; ok {
		return dst
	}
	seen[key] = struct{}{}
	return append(dst, p)
}

// Unlock derives SK from the master password against the server-provided
// (or offline-cached) sealed identity, never sending the password anywhere.
func Unlock(c *Client, masterPassword []byte, cached *OfflineSnapshot) (*Session, error) {
	sess := &Session{Client: c}

	var keys map[string]any
	paramsCandidates := make([]cryptocore.Argon2Params, 0, 3)
	seenParams := map[string]struct{}{}
	if cached == nil {
		var err error
		keys, err = c.GetJSON("/api/vault/keys")
		if err != nil {
			return nil, err
		}
		if raw, ok := keys["argon2"]; ok {
			paramsCandidates = appendUniqueParams(paramsCandidates, parseArgon2Params(raw), seenParams)
		}
		paramsRaw, err := c.GetJSON("/api/vault/crypto-params")
		if err == nil {
			paramsCandidates = appendUniqueParams(paramsCandidates, parseArgon2Params(paramsRaw), seenParams)
		}
	} else {
		keys = map[string]any{
			"salt_b64":                        cached.Keys.SaltB64,
			"encrypted_private_key_nonce_b64": cached.Keys.EncryptedPrivateKeyNonceB64,
			"encrypted_private_key_b64":       cached.Keys.EncryptedPrivateKeyB64,
			"public_key_b64":                  cached.Keys.PublicKeyB64,
		}
		paramsCandidates = appendUniqueParams(paramsCandidates, parseArgon2Params(cached.CryptoParams), seenParams)
		sess.Offline = true
	}
	paramsCandidates = appendUniqueParams(paramsCandidates, cryptocore.DefaultArgon2, seenParams)

	salt := mustB64(str(keys["salt_b64"]))
	nonce := mustB64(str(keys["encrypted_private_key_nonce_b64"]))
	ct := mustB64(str(keys["encrypted_private_key_b64"]))

	var (
		sk     []byte
		params cryptocore.Argon2Params
		err    error
	)
	for _, candidate := range paramsCandidates {
		var mk []byte
		sk, mk, err = cryptocore.UnlockIdentity(masterPassword, cryptocore.SealedPrivateKey{
			Salt: salt, Nonce: nonce, Ciphertext: ct, Params: candidate,
		})
		if mk != nil {
			zero(mk)
		}
		if err == nil {
			params = candidate
			break
		}
	}
	if err != nil {
		return nil, ErrInvalidMasterPassword
	}
	sess.sk = sk
	sess.params = params

	if !sess.Offline {
		me, err := c.GetJSON("/api/me")
		if err != nil {
			sess.Lock()
			return nil, err
		}
		sess.Me = me
		sess.TenantSlug = str(me["tenant_slug"])
		sess.Username = str(me["username"])
		stored, _ := keys["kdf_params_stored"].(bool)
		if !stored {
			_, _ = c.PostJSON("/api/vault/kdf-params", map[string]any{"argon2": params})
		}
	} else {
		sess.TenantSlug = cached.TenantSlug
		sess.Username = cached.Username
		sess.Me = map[string]any{
			"tenant_id":   cached.TenantID,
			"tenant_slug": cached.TenantSlug,
			"user_id":     cached.UserID,
			"username":    cached.Username,
		}
	}
	return sess, nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Lock wipes the in-memory private key. The session object must not be
// used afterwards for decryption.
func (s *Session) Lock() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	zero(s.sk)
	s.sk = nil
}

func (s *Session) locked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sk == nil
}

// openDataKey unwraps the data key of an envelope. Callers must zero it.
// ownPublicKey is derived from the unlocked key, not taken from the server.
func (s *Session) ownPublicKey() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.sk == nil {
		return nil, ErrLocked
	}
	return cryptocore.PublicKey(s.sk)
}

// sealFor seals a data key for a recipient whose key checkRecipients accepted.
func (s *Session) sealFor(userID, publicKeyB64 string, dk []byte, kv uint32) (map[string]any, error) {
	pub := mustB64(publicKeyB64)
	if userID == str(s.Me["user_id"]) {
		var err error
		if pub, err = s.ownPublicKey(); err != nil {
			return nil, err
		}
	}
	env, err := cryptocore.SealDataKeyForRecipient(dk, pub, kv)
	if err != nil {
		return nil, err
	}
	return sealedEnvelopeBody(userID, env, kv), nil
}

func (s *Session) openDataKey(env map[string]any) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.sk == nil {
		return nil, ErrLocked
	}
	return cryptocore.OpenDataKeyEnvelope(cryptocore.Envelope{
		EphemeralPub: mustB64(str(env["ephemeral_pub_b64"])),
		Nonce:        mustB64(str(env["nonce_b64"])),
		Ciphertext:   mustB64(str(env["wrapped_dk_b64"])),
	}, s.sk)
}

// SecretListItem is a UI-friendly, already-decrypted (title) row.
type SecretListItem struct {
	ID           string   `json:"id"`
	Title        string   `json:"title"`
	HasAccess    bool     `json:"has_access"`
	Visibility   string   `json:"visibility"`
	Favorite     bool     `json:"favorite"`
	Tags         []string `json:"tags"`
	Owner        string   `json:"owner"`
	IsOwner      bool     `json:"is_owner"`
	SharedUsers  []string `json:"shared_users"`
	SharedGroups []string `json:"shared_groups"`
}

// isMine reports whether the item was created by the current user. The
// user_id comparison is authoritative; the username fallback keeps the
// own/shared split working when /api/me yields no user_id.
func (s *Session) isMine(createdBy, createdByUsername string) bool {
	if meID := str(s.Me["user_id"]); meID != "" {
		return createdBy == meID
	}
	return s.Username != "" && createdByUsername == s.Username
}

func stringSlice(v any) []string {
	if arr, ok := v.([]string); ok {
		return append([]string(nil), arr...)
	}
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// FetchAllSecrets pages through GET /api/secrets.
func (c *Client) FetchAllSecrets() ([]map[string]any, error) {
	const pageSize = 200
	var all []map[string]any
	for offset := 0; ; offset += pageSize {
		raw, err := c.GetRaw(fmt.Sprintf("/api/secrets?limit=%d&offset=%d", pageSize, offset))
		if err != nil {
			return nil, err
		}
		var page struct {
			Items []map[string]any `json:"items"`
			Total int              `json:"total"`
		}
		if err := json.Unmarshal(raw, &page); err == nil && page.Items != nil {
			all = append(all, page.Items...)
			if len(all) >= page.Total || len(page.Items) == 0 {
				return all, nil
			}
			continue
		}
		var legacy []map[string]any
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return nil, err
		}
		return legacy, nil
	}
}

// entryRef names the place of a secret its ciphertext is bound to.
func (s *Session) entryRef(id string, keyVersion any) cryptocore.EntryRef {
	return cryptocore.EntryRef{TenantID: str(s.Me["tenant_id"]), SecretID: id, KeyVersion: uint32(numberOr(keyVersion, 1))}
}

func titleOf(m map[string]any) cryptocore.Ciphertext {
	return cryptocore.Ciphertext{Nonce: mustB64(str(m["title_nonce_b64"])), Ciphertext: mustB64(str(m["title_ciphertext_b64"]))}
}

func (s *Session) decryptTitle(item map[string]any) (string, error) {
	env, _ := item["envelope"].(map[string]any)
	if env == nil {
		return "", errors.New("kein Envelope")
	}
	dk, err := s.openDataKey(env)
	if err != nil {
		return "", err
	}
	defer zero(dk)
	titlePT, err := cryptocore.OpenEntryTitle(titleOf(item), dk, s.entryRef(str(item["id"]), item["key_version"]))
	if err != nil {
		return "", err
	}
	return string(titlePT), nil
}

func numberOr(v any, def float64) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return def
}

// ListSecrets returns decrypted-title rows, sorted A-Z, including tags and
// favorite/sharing metadata (own vs. shared with me). When online it also
// refreshes the on-disk offline snapshot (best-effort).
func (s *Session) ListSecrets() ([]SecretListItem, error) {
	if s.locked() {
		return nil, ErrLocked
	}
	items, err := s.Client.FetchAllSecrets()
	if err != nil {
		return nil, err
	}
	out := make([]SecretListItem, 0, len(items))
	for _, it := range items {
		// Admin inventory rows without a user envelope are not vault entries.
		if it["has_access"] != true {
			continue
		}
		li := SecretListItem{
			ID:           str(it["id"]),
			HasAccess:    it["has_access"] == true,
			Visibility:   str(it["visibility"]),
			Owner:        str(it["created_by_username"]),
			IsOwner:      s.isMine(str(it["created_by"]), str(it["created_by_username"])),
			SharedUsers:  stringSlice(it["shared_users"]),
			SharedGroups: stringSlice(it["shared_groups"]),
		}
		if li.Visibility == "" {
			li.Visibility = "private"
		}
		if t, err := s.decryptTitle(it); err == nil {
			li.Title = t
		} else {
			li.Title = li.ID
		}
		out = append(out, li)
	}
	// Enrich tags/favorite from each accessible secret's encrypted body, with
	// bounded concurrency (mirrors the web app's enrichSecretMeta pool).
	if err := s.enrichListMeta(out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title) })
	return out, nil
}

// enrichListMeta fills in Tags/Favorite for accessible items by fetching and
// decrypting each secret's full body, using a small worker pool. It stops when
// the connection, the login or the unlocked key is lost: every further request
// would only run into the same error or timeout.
func (s *Session) enrichListMeta(items []SecretListItem) error {
	const workers = 4
	jobs := make(chan int, len(items))
	var wg sync.WaitGroup
	var fatal atomic.Pointer[error]
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if !items[idx].HasAccess || fatal.Load() != nil {
					continue
				}
				det, err := s.GetSecret(items[idx].ID)
				if err != nil {
					if ErrorCode(err) != "" {
						fatal.CompareAndSwap(nil, &err)
					}
					continue
				}
				items[idx].Tags = det.Tags
				items[idx].Favorite = det.Favorite
			}
		}()
	}
	for i := range items {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	if err := fatal.Load(); err != nil {
		return *err
	}
	return nil
}

// SecretDetail is the fully decrypted secret shown in the UI.
type SecretDetail struct {
	ID           string         `json:"id"`
	Title        string         `json:"title"`
	KeyVersion   uint32         `json:"key_version"`
	Revision     string         `json:"revision"`
	Body         map[string]any `json:"body"`
	TOTPCode     string         `json:"totp_code,omitempty"`
	TOTPSecs     int            `json:"totp_seconds_left,omitempty"`
	Visibility   string         `json:"visibility"`
	Favorite     bool           `json:"favorite"`
	Tags         []string       `json:"tags"`
	Owner        string         `json:"owner"`
	IsOwner      bool           `json:"is_owner"`
	SharedUsers  []string       `json:"shared_users"`
	SharedGroups []string       `json:"shared_groups"`
	MyCapability string         `json:"my_capability"`
}

// GetSecret fetches and fully decrypts one secret (title + body payload).
func (s *Session) GetSecret(id string) (*SecretDetail, error) {
	if s.locked() {
		return nil, ErrLocked
	}
	det, err := s.Client.GetJSON("/api/secrets/" + pathEscape(id))
	if err != nil {
		return nil, err
	}
	return s.decryptDetail(id, det)
}

// decryptDetail decrypts the secret that was requested as id.
func (s *Session) decryptDetail(id string, det map[string]any) (*SecretDetail, error) {
	env, _ := det["envelope"].(map[string]any)
	if env == nil {
		return nil, errors.New("kein Envelope (kein Zugriff)")
	}
	dk, err := s.openDataKey(env)
	if err != nil {
		return nil, err
	}
	defer zero(dk)
	ref := s.entryRef(id, det["key_version"])
	titlePT, bodyPT, err := cryptocore.OpenEntry(titleOf(det), cryptocore.Ciphertext{
		Nonce: mustB64(str(det["nonce_b64"])), Ciphertext: mustB64(str(det["ciphertext_b64"])),
	}, dk, ref)
	if err != nil {
		return nil, err
	}
	var body map[string]any
	if err := json.Unmarshal(bodyPT, &body); err != nil {
		body = map[string]any{"raw": string(bodyPT)}
	}
	out := &SecretDetail{
		ID:           id,
		Title:        string(titlePT),
		KeyVersion:   ref.KeyVersion,
		Revision:     str(det["revision"]),
		Body:         body,
		Visibility:   str(det["visibility"]),
		Favorite:     body["favorite"] == true,
		Tags:         stringSlice(body["tags"]),
		Owner:        str(det["created_by_username"]),
		IsOwner:      s.isMine(str(det["created_by"]), str(det["created_by_username"])),
		SharedUsers:  stringSlice(det["shared_users"]),
		SharedGroups: stringSlice(det["shared_groups"]),
		MyCapability: str(det["my_capability"]),
	}
	if seed, ok := body["totp_seed"].(string); ok && strings.TrimSpace(seed) != "" {
		if code, err := totp.GenerateCode(strings.TrimSpace(seed), time.Now().UTC()); err == nil {
			out.TOTPCode = code
			out.TOTPSecs = 30 - int(time.Now().UTC().Unix()%30)
		}
	}
	return out, nil
}

// SecretInput is the editable, plaintext form model for create/update
// (own-key secrets only; sharing continues to be managed in the Web-UI).
type SecretInput struct {
	Title    string              `json:"title"`
	Username string              `json:"username"`
	Password string              `json:"password"`
	URLs     []string            `json:"urls"`
	Notes    string              `json:"notes"`
	TOTPSeed string              `json:"totp_seed"`
	Tags     []string            `json:"tags"`
	Favorite bool                `json:"favorite"`
	Extra    []map[string]string `json:"extra"`
	// Revision is the state the form was filled from (update only).
	Revision string `json:"revision"`
}

func buildBody(in SecretInput) map[string]any {
	urls := in.URLs
	if urls == nil {
		urls = []string{}
	}
	tags := in.Tags
	if tags == nil {
		tags = []string{}
	}
	extra := in.Extra
	if extra == nil {
		extra = []map[string]string{}
	}
	return map[string]any{
		"username":  in.Username,
		"password":  in.Password,
		"urls":      urls,
		"notes":     in.Notes,
		"totp_seed": in.TOTPSeed,
		"tags":      tags,
		"favorite":  in.Favorite,
		"extra":     extra,
	}
}

// CreateSecret creates a new private, own-key-only secret.
func (s *Session) CreateSecret(in SecretInput) (string, error) {
	if s.locked() {
		return "", ErrLocked
	}
	me, err := s.Client.GetJSON("/api/me")
	if err != nil {
		return "", err
	}
	if numberOr(me["entry_format"], 0) < 2 {
		return "", errors.New("Der Server ist zu alt für diese App. Bitte zuerst den Server aktualisieren.") //nolint:staticcheck // shown to the user
	}
	dk, err := cryptocore.GenerateDataKey()
	if err != nil {
		return "", err
	}
	defer zero(dk)
	const kv uint32 = 1
	id, err := cryptocore.NewSecretID()
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(buildBody(in))
	if err != nil {
		return "", err
	}
	titleCT, bodyCT, err := cryptocore.SealEntry([]byte(in.Title), payload, dk, s.entryRef(id, float64(kv)))
	if err != nil {
		return "", err
	}
	pub, err := s.ownPublicKey()
	if err != nil {
		return "", err
	}
	env, err := cryptocore.SealDataKeyForRecipient(dk, pub, kv)
	if err != nil {
		return "", err
	}
	meID := str(s.Me["user_id"])
	body := map[string]any{
		"id":                   id,
		"title_ciphertext_b64": b64(titleCT.Ciphertext),
		"title_nonce_b64":      b64(titleCT.Nonce),
		"ciphertext_b64":       b64(bodyCT.Ciphertext),
		"nonce_b64":            b64(bodyCT.Nonce),
		"key_version":          kv,
		"visibility":           "private",
		"envelopes": []map[string]any{
			{
				"user_id":           meID,
				"key_version":       kv,
				"ephemeral_pub_b64": b64(env.EphemeralPub),
				"nonce_b64":         b64(env.Nonce),
				"wrapped_dk_b64":    b64(env.Ciphertext),
			},
		},
	}
	resp, err := s.Client.PostJSON("/api/secrets", body)
	if err != nil {
		return "", err
	}
	return str(resp["id"]), nil
}

// UpdateSecret re-encrypts title+body of an existing (own-key) secret in
// place, keeping the existing key_version and envelopes untouched. Fields that
// this app does not know or show (extra fields, web-only data) are kept.
func (s *Session) UpdateSecret(id string, in SecretInput) error {
	if s.locked() {
		return ErrLocked
	}
	det, err := s.Client.GetJSON("/api/secrets/" + pathEscape(id))
	if err != nil {
		return err
	}
	env, _ := det["envelope"].(map[string]any)
	if env == nil {
		return errors.New("kein Envelope (kein Schreibzugriff)")
	}
	dk, err := s.openDataKey(env)
	if err != nil {
		return err
	}
	defer zero(dk)
	current, err := s.decryptDetail(id, det)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(mergeBody(current.Body, in))
	if err != nil {
		return err
	}
	ref := s.entryRef(id, det["key_version"])
	titleCT, bodyCT, err := cryptocore.SealEntry([]byte(in.Title), payload, dk, ref)
	if err != nil {
		return err
	}
	base := in.Revision
	if base == "" {
		base = str(det["revision"])
	}
	_, err = s.Client.PutJSON("/api/secrets/"+pathEscape(id), map[string]any{
		"title_ciphertext_b64": b64(titleCT.Ciphertext),
		"title_nonce_b64":      b64(titleCT.Nonce),
		"ciphertext_b64":       b64(bodyCT.Ciphertext),
		"nonce_b64":            b64(bodyCT.Nonce),
		"key_version":          ref.KeyVersion,
		"base_revision":        base,
	})
	return err
}

// DeleteSecret removes an owned secret.
func (s *Session) DeleteSecret(id string) error {
	return s.Client.Delete("/api/secrets/" + pathEscape(id))
}

// mergeBody applies the form to the stored body without losing other fields.
func mergeBody(stored map[string]any, in SecretInput) map[string]any {
	for k, v := range buildBody(in) {
		if _, exists := stored[k]; k == "extra" && in.Extra == nil && exists {
			continue
		}
		stored[k] = v
	}
	return stored
}

func (s *Session) checkOfflinePolicy(profile string) (string, error) {
	policy, err := s.Client.GetJSON("/api/policy/client")
	if err != nil {
		return "", err
	}
	offlineAllowed, ok := policy["offline_cache_allowed"].(bool)
	if !ok {
		return "", errors.New("Der Server liefert keine Offline-Richtlinie. Bitte Server und Client aktualisieren.")
	}
	if !offlineAllowed {
		return "", errors.New("Offline-Kopien sind vom Administrator deaktiviert.")
	}
	requirement, ok := policy["offline_key_requirement"].(string)
	if !ok {
		return "", errors.New("Der Server liefert keine Schlüsselvorgabe für Offline-Kopien. Bitte Server und Client aktualisieren.")
	}
	allowed, err := offlinepolicy.Allows(requirement, profile)
	if err != nil {
		return "", fmt.Errorf("Ungültige Offline-Richtlinie des Servers: %w", err)
	}
	if !allowed {
		return "", fmt.Errorf("Der Administrator verlangt für Offline-Kopien %s; der Desktop-Client unterstützt nur STANDARD (Software-Key).", requirement)
	}
	return requirement, nil
}

// CheckOfflineAllowed fails if this app may not keep an offline copy.
func (s *Session) CheckOfflineAllowed() error {
	_, err := s.checkOfflinePolicy(offlineCacheProfile)
	return err
}

// SyncOfflineSnapshot fetches every accessible ciphertext and persists a
// software-key-protected snapshot. Plaintext key material is never written.
func (s *Session) SyncOfflineSnapshot(softwareKey []byte) error {
	if s.Offline {
		return errors.New("bereits offline: kein Sync möglich")
	}
	if len(softwareKey) != 32 {
		return errors.New("Der Software-Key ist ungültig.")
	}
	requirement, err := s.checkOfflinePolicy(offlineCacheProfile)
	if err != nil {
		return err
	}
	keys, err := s.Client.GetJSON("/api/vault/keys")
	if err != nil {
		return err
	}
	items, err := s.Client.FetchAllSecrets()
	if err != nil {
		return err
	}
	secrets := make([]OfflineSecret, 0, len(items))
	for _, it := range items {
		if it["has_access"] != true {
			continue
		}
		id := str(it["id"])
		det, err := s.Client.GetJSON("/api/secrets/" + pathEscape(id))
		if err != nil {
			return fmt.Errorf("Offline-Sync abgebrochen, ein Secret konnte nicht geladen werden: %w", err)
		}
		env, _ := det["envelope"].(map[string]any)
		secrets = append(secrets, OfflineSecret{
			ID:                 id,
			TitleCiphertextB64: str(det["title_ciphertext_b64"]),
			TitleNonceB64:      str(det["title_nonce_b64"]),
			CiphertextB64:      str(det["ciphertext_b64"]),
			NonceB64:           str(det["nonce_b64"]),
			KeyVersion:         uint32(numberOr(det["key_version"], 1)),
			Envelope:           env,
			Visibility:         str(det["visibility"]),
			HasAccess:          true,
			CreatedBy:          str(det["created_by"]),
			CreatedByUsername:  str(det["created_by_username"]),
			SharedUsers:        stringSlice(det["shared_users"]),
			SharedGroups:       stringSlice(det["shared_groups"]),
		})
	}
	params := s.params
	if params.KeyLen == 0 {
		params = parseArgon2Params(keys["argon2"])
	}
	paramsMap := map[string]any{"time": params.Time, "memory": params.Memory, "threads": params.Threads, "key_len": params.KeyLen}
	snap := OfflineSnapshot{
		Version:    offlineCacheVersion,
		TenantID:   str(s.Me["tenant_id"]),
		TenantSlug: s.TenantSlug,
		TenantName: str(s.Me["tenant_name"]),
		UserID:     str(s.Me["user_id"]),
		Username:   s.Username,
		SyncedAt:   time.Now().UTC(),
		Keys: OfflineKeys{
			SaltB64:                     str(keys["salt_b64"]),
			EncryptedPrivateKeyNonceB64: str(keys["encrypted_private_key_nonce_b64"]),
			EncryptedPrivateKeyB64:      str(keys["encrypted_private_key_b64"]),
			PublicKeyB64:                str(keys["public_key_b64"]),
		},
		CryptoParams: paramsMap,
		Secrets:      secrets,
	}
	origin, err := OfflineOrigin(s.Client.BaseURL())
	if err != nil {
		return err
	}
	policy, err := FetchClientPolicy(s.Client)
	if err != nil {
		return err
	}
	cache, err := SealOfflineSnapshot(snap, softwareKey, origin, requirement, policy.RetentionDays)
	if err != nil {
		return err
	}
	currentRequirement, err := s.checkOfflinePolicy(offlineCacheProfile)
	if err != nil {
		return err
	}
	if currentRequirement != requirement {
		return errors.New("Die Offline-Richtlinie wurde während des Abgleichs geändert. Bitte erneut synchronisieren.")
	}
	return SaveOfflineCache(cache)
}

// ListSecretsOffline decrypts titles and tags/favorite straight from the
// local snapshot (no network needed — the body ciphertext is cached too).
func (s *Session) ListSecretsOffline(snap OfflineSnapshot) ([]SecretListItem, error) {
	if s.locked() {
		return nil, ErrLocked
	}
	out := make([]SecretListItem, 0, len(snap.Secrets))
	for _, it := range snap.Secrets {
		if !it.HasAccess {
			continue
		}
		item := map[string]any{
			"id":                   it.ID,
			"envelope":             it.Envelope,
			"key_version":          float64(it.KeyVersion),
			"title_nonce_b64":      it.TitleNonceB64,
			"title_ciphertext_b64": it.TitleCiphertextB64,
		}
		li := SecretListItem{
			ID: it.ID, HasAccess: true, Visibility: it.Visibility,
			Owner: it.CreatedByUsername, IsOwner: s.isMine(it.CreatedBy, it.CreatedByUsername),
			SharedUsers: it.SharedUsers, SharedGroups: it.SharedGroups,
		}
		if li.Visibility == "" {
			li.Visibility = "private"
		}
		if t, err := s.decryptTitle(item); err == nil {
			li.Title = t
		} else {
			li.Title = li.ID
		}
		if det, err := s.decryptDetail(it.ID, offlineSecretToDetailMap(it)); err == nil {
			li.Tags = det.Tags
			li.Favorite = det.Favorite
		}
		out = append(out, li)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title) })
	return out, nil
}

// offlineSecretToDetailMap rebuilds the map[string]any shape decryptDetail
// expects from a cached OfflineSecret.
func offlineSecretToDetailMap(it OfflineSecret) map[string]any {
	return map[string]any{
		"id":                   it.ID,
		"envelope":             it.Envelope,
		"key_version":          float64(it.KeyVersion),
		"title_nonce_b64":      it.TitleNonceB64,
		"title_ciphertext_b64": it.TitleCiphertextB64,
		"nonce_b64":            it.NonceB64,
		"ciphertext_b64":       it.CiphertextB64,
		"visibility":           it.Visibility,
		"created_by":           it.CreatedBy,
		"created_by_username":  it.CreatedByUsername,
		"shared_users":         toAnySlice(it.SharedUsers),
		"shared_groups":        toAnySlice(it.SharedGroups),
	}
}

func toAnySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// GetSecretOffline decrypts one cached secret by ID.
func (s *Session) GetSecretOffline(snap OfflineSnapshot, id string) (*SecretDetail, error) {
	if s.locked() {
		return nil, ErrLocked
	}
	for _, it := range snap.Secrets {
		if it.ID != id {
			continue
		}
		return s.decryptDetail(it.ID, offlineSecretToDetailMap(it))
	}
	return nil, errors.New("Secret nicht im Offline-Cache")
}
