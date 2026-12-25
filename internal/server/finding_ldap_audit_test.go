package server_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
	"github.com/teamvault/teamvault/internal/auth/ldapauth/ldaptest"
	"github.com/teamvault/teamvault/internal/store"
)

const testPW = "Tk7#wQz-Lx92mRb4"

type fakeLDAP struct{ *ldaptest.Server }

func newFakeLDAP(t *testing.T, entries map[string]ldapauth.DirectoryUser) *fakeLDAP {
	return &fakeLDAP{ldaptest.New(t, entries)}
}

func (f *fakeLDAP) config(baseDN string) map[string]any {
	return map[string]any{"enabled": true, "host": "127.0.0.1", "port": f.Port, "base_dn": baseDN}
}

func (f *fakeLDAP) sawPassword(pw string) bool { return f.SawPassword(pw) }

func newJar() *cookieJar { return &cookieJar{m: map[string]string{}} }

func (e *policyEnv) tenant() store.TenantID {
	e.t.Helper()
	ten, err := e.app.Vault.GetTenantBySlug(context.Background(), "tenant")
	if err != nil {
		e.t.Fatal(err)
	}
	return ten.ID
}

func (e *policyEnv) signIn(name, pw string) (*cookieJar, map[string]any) {
	e.t.Helper()
	jar := newJar()
	res := postJSON(e.t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "tenant", "username": name, "password": pw}, jar)
	return jar, res
}

// audit returns the audit entries of an action, newest first.
func (e *policyEnv) audit(action string) []map[string]any {
	e.t.Helper()
	var out []map[string]any
	for _, x := range getJSONListCookie(e.t, e.url+"/api/admin/audit?limit=200", e.admin) {
		if x["action"] == action {
			out = append(out, x)
		}
	}
	return out
}

// Up to 1.5.42 the user id covered only nine bytes of the DN: a second person
// with the same DN start took over the first account and erased its keys.
func TestFindingLDAPUsersWithSimilarDNStaySeparate(t *testing.T) {
	for _, backend := range []string{"sqlite", "json"} {
		t.Run(backend, func(t *testing.T) {
			e, _ := newPolicyEnv(t, backend)
			dir := newFakeLDAP(t, nil)
			putJSONCookie(t, e.url+"/api/admin/ldap", dir.config("ou=people,dc=example,dc=org"), e.admin)

			first := e.login("max.mueller", newJar())
			secret := postJSONCookie(t, e.url+"/api/secrets", e.sealed(1, first), first.jar)
			second := e.login("max.mustermann", newJar())
			if again := getJSONCookie(t, e.url+"/api/me", func() *cookieJar { j, _ := e.signIn("Max.Mueller", "secret"); return j }()); again["user_id"] != first.id {
				t.Fatalf("other spelling of the same uid got account %v", again["user_id"])
			}

			if first.id == second.id {
				t.Fatal("two directory users share one account")
			}
			u, err := e.app.Vault.GetUser(context.Background(), e.tenant(), store.UserID(first.id))
			if err != nil || u.Username != "max.mueller" || u.OnboardedAt == nil || len(u.EncryptedPrivateKey) == 0 {
				t.Fatalf("first account damaged: %+v %v", u, err)
			}
			if code := deleteStatus(t, e.url+"/api/secrets/"+secret["id"].(string), second.jar); code != http.StatusForbidden {
				t.Fatalf("foreign secret delete: HTTP %d", code)
			}
		})
	}
}

// Users may sign in with a full DN. Two DNs that differ only by case can be two
// people; the second one must never end up in the first one's account.
func TestFindingLDAPTypedDNKeepsCase(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	dir := newFakeLDAP(t, nil)
	dir.Passwords = map[string]string{
		"employeeId=ab1,dc=corp": "pw-1", "employeeId=AB1,dc=corp": "pw-2",
		"employeeId=ö1,dc=corp": "pw-3", "employeeId=Ö1,dc=corp": "pw-4",
	}
	putJSONCookie(t, e.url+"/api/admin/ldap", dir.config("dc=corp"), e.admin)
	idOf := func(login, pw string) any {
		t.Helper()
		jar, _ := e.signIn(login, pw)
		return getJSONCookie(t, e.url+"/api/me", jar)["user_id"]
	}

	first := idOf("employeeId=ab1,dc=corp", "pw-1")
	// Usernames ignore case, so the second person gets no account of their own.
	code, _ := postJSONCookieStatus(t, e.url+"/api/auth/login", map[string]string{
		"tenant_slug": "tenant", "username": "employeeId=AB1,dc=corp", "password": "pw-2",
	}, newJar())
	if code != http.StatusUnauthorized {
		t.Fatalf("second person signed in to the first account: HTTP %d", code)
	}
	if again := idOf("employeeId=ab1,dc=corp", "pw-1"); again != first {
		t.Fatalf("first account changed: %v want %v", again, first)
	}
	// SQLite folds only ASCII: these reach the lookup by DN.
	if a, b := idOf("employeeId=ö1,dc=corp", "pw-3"), idOf("employeeId=Ö1,dc=corp", "pw-4"); a == b {
		t.Fatal("two directory users share one account")
	}
}

// Accounts from before the fix keep their id, also when the user signs in with
// another name the directory accepts, and a colliding newcomer gets a new one.
func TestFindingLDAPLegacyAccountIsKept(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	mueller := ldapauth.DirectoryUser{DN: "CN=Thomas Mueller,OU=Users,DC=corp", Username: "tmueller"}
	schmidt := ldapauth.DirectoryUser{DN: "CN=Thomas Schmidt,OU=Users,DC=corp", Username: "tschmidt"}
	dir := newFakeLDAP(t, map[string]ldapauth.DirectoryUser{
		"tmueller": mueller, "t.mueller@corp.example": mueller, "tschmidt": schmidt, "t.schmidt@corp.example": schmidt,
	})
	cfg := dir.config("DC=corp")
	cfg["bind_dn"], cfg["bind_password"] = "cn=svc", "svc"
	cfg["user_filter"] = "(sAMAccountName=%s)"
	putJSONCookie(t, e.url+"/api/admin/ldap", cfg, e.admin)

	ctx, now := context.Background(), time.Now().UTC()
	legacyID := store.UserID(ldapauth.LegacyUserIDFromDN(mueller.DN))
	if legacyID != store.UserID(ldapauth.LegacyUserIDFromDN(schmidt.DN)) {
		t.Fatal("test needs colliding legacy ids")
	}
	if err := e.app.Vault.UpsertUser(ctx, store.UserRecord{
		ID: legacyID, TenantID: e.tenant(), Username: "tmueller", AuthBackend: "ldap", Status: "active",
		RolesJSON: `["member"]`, PublicKey: make([]byte, 32), EncryptedPrivateKey: make([]byte, 88), OnboardedAt: &now,
	}); err != nil {
		t.Fatal(err)
	}
	idOf := func(login string) string {
		t.Helper()
		jar, _ := e.signIn(login, "secret")
		return getJSONCookie(t, e.url+"/api/me", jar)["user_id"].(string)
	}
	if a, b := idOf("tmueller"), idOf("t.mueller@corp.example"); a != string(legacyID) || b != a {
		t.Fatalf("legacy account not kept: %s %s want %s", a, b, legacyID)
	}
	// First login by mail address, then by short name: still one account each.
	s1 := idOf("t.schmidt@corp.example")
	if s2 := idOf("tschmidt"); s1 == string(legacyID) || s2 != s1 {
		t.Fatalf("second person: %s then %s, legacy %s", s1, s2, legacyID)
	}
	u, err := e.app.Vault.GetUser(ctx, e.tenant(), legacyID)
	if err != nil || u.Username != "tmueller" || len(u.EncryptedPrivateKey) != 88 {
		t.Fatalf("legacy account damaged: %+v %v", u, err)
	}
	// Creating or importing the same person must not overwrite the account.
	code, _ := postJSONCookieStatus(t, e.url+"/api/admin/users", map[string]string{"username": "tmueller", "auth_backend": "ldap"}, e.admin)
	if code != http.StatusConflict {
		t.Fatalf("create existing directory user: HTTP %d", code)
	}
	res := postJSONCookie(t, e.url+"/api/admin/ldap/users/import", map[string]any{"usernames": []string{"tmueller", "tschmidt"}}, e.admin)
	if res["created"] != 0.0 || res["skipped"] != 2.0 {
		t.Fatalf("import: %v", res)
	}
}

func TestFindingTenantAdminCannotRedirectGlobalLDAP(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	good, evil := newFakeLDAP(t, nil), newFakeLDAP(t, nil)
	putJSONCookie(t, e.url+"/api/admin/ldap", good.config("dc=corp"), e.admin)
	other := postJSONCookie(t, e.url+"/api/admin/tenants", map[string]string{"name": "Other", "slug": "other"}, e.admin)["id"].(string)
	putJSONCookie(t, e.url+"/api/admin/tenants/"+other+"/ldap", map[string]bool{"allowed": true}, e.admin)
	org := e.user("orgadmin")
	postJSONCookie(t, e.url+"/api/admin/users/"+org.id+"/roles", map[string]any{"reauth_password": testPW, "roles": []string{"tenant_admin"}}, e.admin)
	orgJar, _ := e.signIn("orgadmin", testPW)

	conn := postJSONCookie(t, e.url+"/api/admin/ldap/connections", evil.config("dc=evil"), orgJar)

	postJSON(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": "other", "username": "victim", "password": "TEST_ONLY_victim"}, newJar())
	if evil.sawPassword("TEST_ONLY_victim") || !good.sawPassword("TEST_ONLY_victim") {
		t.Fatal("login of another tenant went to the tenant admin's server")
	}
	// The own tenant does use the new connection.
	e.signIn("colleague", "TEST_ONLY_own")
	if !evil.sawPassword("TEST_ONLY_own") {
		t.Fatal("tenant connection not used for its own tenant")
	}
	deleteStatus(t, e.url+"/api/admin/ldap/connections/"+conn["id"].(string), orgJar)
	for _, action := range []string{"admin.ldap.connection_save", "admin.ldap.connection_delete"} {
		if got := e.audit(action); len(got) != 1 || got[0]["metadata"].(map[string]any)["host"] != "127.0.0.1" {
			t.Errorf("%s: %v", action, got)
		}
	}
}

func TestFindingTOTPReplacementNeedsConfirmation(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	setup := func(body map[string]string) (int, map[string]any) {
		return postJSONCookieStatus(t, e.url+"/api/totp/setup", body, e.admin)
	}
	codeFor := func(secret string, at time.Time) string {
		c, err := totp.GenerateCode(secret, at)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	needsTOTP := func() bool {
		_, res := e.signIn("admin", testPW)
		return res["needs_totp"] == true
	}
	enable := func(secret string) {
		t.Helper()
		postJSONCookie(t, e.url+"/api/totp/enable", map[string]string{"code": codeFor(secret, time.Now())}, e.admin)
	}

	_, first := setup(nil)
	if needsTOTP() {
		t.Fatal("2FA active before it was confirmed")
	}
	enable(first["secret"].(string))

	for _, body := range []map[string]string{{}, {"password": "wrong"}, {"code": "000000"}} {
		if code, res := setup(body); code != http.StatusForbidden || res["code"] != "reauth_required" || res["secret"] != nil {
			t.Fatalf("setup with %v: HTTP %d %v", body, code, res)
		}
	}
	if !needsTOTP() {
		t.Fatal("rejected setup switched 2FA off")
	}
	// The next time step is accepted (clock skew) and not yet used.
	if code, res := setup(map[string]string{"code": codeFor(first["secret"].(string), time.Now().Add(30*time.Second))}); code != http.StatusOK {
		t.Fatalf("setup with current code: HTTP %d %v", code, res)
	}
	code, second := setup(map[string]string{"password": testPW})
	if code != http.StatusOK {
		t.Fatalf("setup with password: HTTP %d %v", code, second)
	}
	if !needsTOTP() {
		t.Fatal("unconfirmed replacement switched 2FA off")
	}
	// Right after the old secret was used, the new one must work at once.
	enable(second["secret"].(string))
	if !needsTOTP() || len(e.audit("account.totp_enable")) != 2 || len(e.audit("account.reauth_failed")) != 2 {
		t.Fatal("2FA or audit state wrong after replacement")
	}
}

func TestFindingPasskeyDeleteOnlyOwn(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	victim, other := e.user("victim"), e.user("other")
	if err := e.app.Vault.PutWebAuthnCredential(context.Background(), store.WebAuthnCredential{
		ID: "wak_1", TenantID: e.tenant(), UserID: store.UserID(victim.id), CredentialID: []byte("c"), PublicKey: []byte("p"),
	}); err != nil {
		t.Fatal(err)
	}
	url := e.url + "/api/webauthn/credentials/wak_1"
	if code := deleteStatus(t, url, other.jar); code != http.StatusNotFound {
		t.Fatalf("foreign passkey: HTTP %d", code)
	}
	if n := len(getJSONListCookie(t, e.url+"/api/webauthn/credentials", victim.jar)); n != 1 {
		t.Fatalf("victim has %d passkeys", n)
	}
	if code := deleteStatus(t, url, victim.jar); code != http.StatusOK {
		t.Fatalf("own passkey: HTTP %d", code)
	}
	if len(e.audit("webauthn.delete")) != 1 {
		t.Fatal("passkey deletion not audited")
	}
}

func TestFindingAccountChangesAreAudited(t *testing.T) {
	e, _ := newPolicyEnv(t, "sqlite")
	u := e.user("nina")
	fail := func(tenant, name, pw string) {
		t.Helper()
		code, _ := postJSONCookieStatus(t, e.url+"/api/auth/login", map[string]string{"tenant_slug": tenant, "username": name, "password": pw}, newJar())
		if code < 400 {
			t.Fatalf("login %s: HTTP %d", name, code)
		}
	}
	fail("tenant", "nina", "wrong")
	fail("", "nina", "wrong")
	fail("tenant", "TEST_ONLY_typed_password", "x")

	path := e.url + "/api/admin/users/" + u.id
	postJSONCookie(t, path+"/roles", map[string]any{"reauth_password": testPW, "roles": []string{"auditor"}}, e.admin)
	putJSONCookie(t, path, map[string]any{"reauth_password": testPW, "display_name": "Nina", "roles": []string{"auditor"}}, e.admin)
	putJSONCookie(t, path, map[string]any{"reauth_password": testPW, "display_name": "Nina", "roles": []string{"member"}, "password": testPW}, e.admin)
	postJSONCookie(t, path+"/password", map[string]string{"reauth_password": testPW, "password": testPW}, e.admin)
	g := postJSONCookie(t, e.url+"/api/admin/groups", map[string]string{"name": "Ops"}, e.admin)
	gpath := e.url + "/api/admin/groups/" + g["id"].(string)
	postJSONCookie(t, gpath+"/members", map[string]string{"user_id": u.id}, e.admin)
	putJSONCookie(t, gpath, map[string]string{"name": "Ops2"}, e.admin)
	deleteStatus(t, gpath, e.admin)
	postJSONCookie(t, path+"/disable", map[string]any{}, e.admin)
	fail("tenant", "nina", testPW)

	// Entries without a stored name still say who acted.
	postJSONCookie(t, e.url+"/api/admin/api-keys", map[string]any{"name": "k", "scopes": []string{"read"}}, e.admin)
	if got := e.audit("admin.apikey.create"); len(got) != 1 || got[0]["actor_username"] != "admin" {
		t.Errorf("API key entry: %v", got)
	}

	for action, want := range map[string]int{
		"auth.login": 3, "auth.login_failed": 4, // incl. the one with the one-time password
		"admin.user.create": 1, "admin.user.update": 2, "admin.user.roles": 2,
		"admin.user.password_reset": 2, "admin.user.disable": 1,
		"admin.group.create": 1, "admin.group.update": 1, "admin.group.member_add": 1, "admin.group.delete": 1,
	} {
		if got := len(e.audit(action)); got != want {
			t.Errorf("%s: %d entries, want %d", action, got, want)
		}
	}
	reasons := map[string]int{}
	for _, x := range e.audit("auth.login_failed") {
		if x["ip"] != "127.0.0.1" {
			t.Errorf("no client address: %v", x)
		}
		reasons[x["metadata"].(map[string]any)["reason"].(string)]++
	}
	if fmt.Sprint(reasons) != "map[disabled:1 password:2 unknown_user:1]" {
		t.Errorf("reasons: %v", reasons)
	}
	all := fmt.Sprint(getJSONListCookie(t, e.url+"/api/admin/audit?limit=200", e.admin))
	if strings.Contains(all, "TEST_ONLY_typed_password") || strings.Contains(all, testPW) {
		t.Error("audit log contains typed credentials")
	}
	if m := e.audit("admin.user.disable")[0]["metadata"].(map[string]any); m["target_username"] != "nina" || m["actor_username"] != "admin" {
		t.Errorf("metadata: %v", m)
	}
}
