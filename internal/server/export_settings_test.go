package server

import (
	"net/http/httptest"

	"github.com/teamvault/teamvault/internal/auth/ldapauth"
)

var (
	NewKeyParams = newKeyParams
	LDAPInsecure = ldapInsecure
)

func KeepBindPassword(cfg *ldapauth.Config, stored ldapauth.Config) (bool, int) {
	rec := httptest.NewRecorder()
	ok := keepBindPassword(rec, cfg, stored)
	return ok, rec.Code
}
