package server_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestVaultExportPolicyAndAudit(t *testing.T) {
	for _, backend := range []string{"sqlite", "json"} {
		t.Run(backend, func(t *testing.T) {
			e, _ := newPolicyEnv(t, backend)
			member := e.user("exporter")
			settings := e.url + "/api/admin/tenant/settings"
			request := func(format string, count, want int) {
				t.Helper()
				code, result := postJSONCookieStatus(t, e.url+"/api/vault/export", map[string]any{
					"format": format, "count": count, "encrypted": true, "title": "ignored-test-value",
				}, member.jar)
				if code != want || (want == 200 && result["allowed"] != true) {
					t.Fatalf("%s: %d %v", format, code, result)
				}
			}
			request("xml", 1, 200)
			request("invalid", 1, 400)
			request("csv", 0, 400)
			request("pgp-key", 2, 409)
			if code, _ := putJSONCookieStatus(t, settings, map[string]any{"block_plain_exports": true}, member.jar); code != http.StatusForbidden {
				t.Fatal(code)
			}
			if code, _ := putJSONCookieStatus(t, settings, map[string]any{"export_public_key": "-----BEGIN PGP PRIVATE KEY BLOCK-----"}, e.admin); code != 400 {
				t.Fatal(code)
			}
			putJSONCookie(t, settings, map[string]any{"reauth_password": testPW, "block_plain_exports": true}, e.admin)
			putJSONCookie(t, settings, map[string]any{"reauth_password": testPW, "totp_required": false}, e.admin)
			for _, policy := range []map[string]any{getJSONCookie(t, settings, e.admin), getJSONCookie(t, e.url+"/api/policy/client", member.jar)} {
				if policy["block_plain_exports"] != true {
					t.Fatal("missing tenant policy")
				}
			}
			for _, f := range []string{"csv", "teamvault", "bitwarden", "xml"} {
				request(f, 1, 403)
			}
			for _, f := range []string{"backup", "kdbx", "bitwarden-encrypted", "pgp", "zip-csv", "zip-json"} {
				request(f, 2, 200)
			}
			events := e.audit("vault.export")
			if len(events) != 7 || len(e.audit("vault.export.blocked")) != 4 || strings.Contains(fmt.Sprint(events), "ignored-test-value") {
				t.Fatal("incorrect export audit")
			}
			if meta := events[0]["metadata"].(map[string]any); meta["encrypted"] != true || meta["count"] != 2.0 || meta["format"] != "zip-json" || events[0]["actor_id"] != member.id {
				t.Fatal("incorrect audit metadata")
			}
			putJSONCookie(t, settings, map[string]any{"reauth_password": testPW, "block_plain_exports": false}, e.admin)
			request("csv", 1, 200)

			// A client changing only the export policy must not turn off 2FA.
			enableTOTP(t, e.url, e.admin)
			putJSONCookie(t, settings, map[string]any{"totp_required": true}, e.admin)
			putJSONCookie(t, settings, map[string]any{"block_plain_exports": true}, e.admin)
			if getJSONCookie(t, settings, e.admin)["tenant_totp_required"] != true {
				t.Fatal("export policy update disabled tenant TOTP")
			}
		})
	}
}
