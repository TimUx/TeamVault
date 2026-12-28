package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/teamvault/teamvault/internal/cryptocore"
)

const (
	testLogin  = "test-login-only"
	testMaster = "test-master-only"
	testToken  = "test-session-only"
	testKey    = "test-api-only"
	testValue  = "test-private-field"
)

// A fresh process for every invocation. Only the interactive terminal is
// replaced here, so the Windows and Linux CI jobs can run without a console.
func TestCLIProcessHelper(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 || os.Getenv("TV_CLI_HELPER") != "1" {
		return
	}
	runCLI(os.Args[i+1:], func(prompt string) ([]byte, error) {
		if prompt == "Login password: " {
			return []byte(testLogin), nil
		}
		if prompt == "Master password: " {
			return []byte(testMaster), nil
		}
		t.Fatal("unexpected prompt")
		return nil, nil
	})
	os.Exit(0)
}

func TestCLIProcess(t *testing.T) {
	_, sealed, err := cryptocore.CreateIdentity([]byte(testMaster), cryptocore.DefaultArgon2)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := cryptocore.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var expired, created, loggedOut atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		send := func(v any) {
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Error(err)
			}
		}
		if r.URL.Path == "/api/auth/login" {
			var in map[string]string
			if json.NewDecoder(r.Body).Decode(&in) != nil || in["username"] != "alice" || in["password"] != testLogin || in["totp_code"] != "123456" {
				t.Error("wrong login data")
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: testToken, Path: "/"})
			send(map[string]bool{"ok": true})
			return
		}
		cookie, _ := r.Cookie("session")
		if auth := r.Header.Get("Authorization"); auth != "" {
			if auth != "Bearer "+testKey || cookie != nil {
				t.Error("unexpected credentials")
			}
			send(map[string]string{"user_id": "api-user"})
			return
		}
		if expired.Load() || cookie == nil || cookie.Value != testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/me":
			send(map[string]any{"entry_format": 2, "tenant_id": "org", "user_id": "alice"})
		case "/api/vault/keys":
			send(map[string]any{"argon2": sealed.Params, "salt_b64": sealed.Salt, "encrypted_private_key_nonce_b64": sealed.Nonce, "encrypted_private_key_b64": sealed.Ciphertext, "kdf_params_stored": true})
		case "/api/users/public-keys":
			send([]map[string]any{{"user_id": "bob", "username": "bob", "public_key_b64": recipient.Public[:]}})
		case "/api/vault/directory":
			send(map[string]any{})
		case "/api/secrets":
			var in map[string]any
			if json.NewDecoder(r.Body).Decode(&in) != nil || in["visibility"] != "shared" {
				t.Error("missing share")
				return
			}
			envs, _ := in["envelopes"].([]any)
			if len(envs) != 2 {
				t.Error("wrong number of recipients")
				return
			}
			for _, v := range envs {
				if e := v.(map[string]any); e["user_id"] == "bob" {
					in["envelope"] = e
				}
			}
			c := client{tenantID: "org"}
			_, body, dk, err := c.openEntry(str(in["id"]), in, recipient.Private[:])
			defer zero(dk)
			var payload map[string]any
			if err != nil || json.Unmarshal(body, &payload) != nil || payload["password"] != testValue {
				t.Error("recipient could not read test field")
				return
			}
			created.Store(true)
			send(map[string]any{})
		case "/api/auth/logout":
			loggedOut.Store(true)
			send(map[string]any{})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME"} {
		t.Setenv(k, dir)
	}
	t.Setenv("TEAMVAULT_API_KEY", "")
	config, err := os.UserConfigDir()
	if err != nil || !strings.HasPrefix(config, dir) {
		t.Fatal("profile is not isolated")
	}
	invoke := func(ok bool, stdin string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"-test.run=^TestCLIProcessHelper$", "--", "-base", srv.URL}, args...)...)
		cmd.Env = append(os.Environ(), "TV_CLI_HELPER=1")
		cmd.Dir = dir
		var out, stderr bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		cmd.Stdin = strings.NewReader(stdin)
		err := cmd.Run()
		for _, value := range []string{testLogin, testMaster, testToken, testKey, testValue, "123456"} {
			if strings.Contains(out.String(), value) || strings.Contains(stderr.String(), value) {
				t.Fatal("sensitive output")
			}
		}
		if (err == nil) != ok {
			t.Fatalf("unexpected exit: %v (%s)", err, stderr.String())
		}
		return strings.TrimSpace(out.String())
	}
	if invoke(true, "123456\n", "login", "-tenant", "org", "-user", "alice") != "logged in (session cookie stored)" {
		t.Fatal("login output")
	}
	path := filepath.Join(config, "teamvault", "cookies.json")
	for _, file := range []string{path, filepath.Dir(path)} {
		info, err := os.Stat(file)
		if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
			t.Fatal("missing or non-private session file/directory")
		}
	}
	if !strings.Contains(invoke(true, "", "whoami"), "alice") {
		t.Fatal("session not persisted")
	}
	if !strings.Contains(invoke(true, testKey+"\n", "-api-key-file", "-", "whoami"), "api-user") {
		t.Fatal("API key ignored")
	}
	file := filepath.Join(dir, "field")
	if err := os.WriteFile(file, []byte(testValue+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if invoke(true, "", "secrets", "create", "-title", "demo", "-password-file", file, "-share-user", "bob", "-accept-changed-keys") != "created" || !created.Load() {
		t.Fatal("share failed")
	}
	expired.Store(true)
	if invoke(false, "", "whoami") != "" {
		t.Fatal("unexpected stdout on expiry")
	}
	expired.Store(false)
	if invoke(true, "", "logout") != "logged out" || !loggedOut.Load() {
		t.Fatal("logout failed")
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte(testToken)) {
		t.Fatal("session was not cleared")
	}
	invoke(false, "", "whoami")
}
