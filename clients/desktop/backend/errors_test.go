package backend

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestFormatErrorKeepsTextAndCode(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{&APIError{Status: http.StatusUnauthorized, Msg: `Bitte "neu" anmelden.`}, "unauthorized"},
		{&UnreachableError{Msg: "nicht erreichbar"}, "unreachable"},
		{ErrLocked, "locked"},
		{errNotTeamVault, ""},
	} {
		var got struct{ Message, Code string }
		if err := json.Unmarshal([]byte(FormatError(tc.err)), &got); err != nil || got.Message != tc.err.Error() || got.Code != tc.code {
			t.Fatalf("FormatError(%v) = %+v, %v", tc.err, got, err)
		}
	}
}
