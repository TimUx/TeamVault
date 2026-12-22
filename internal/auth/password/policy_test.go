package password_test

import (
	"testing"

	"github.com/teamvault/teamvault/internal/auth/password"
)

func TestValidateLocal(t *testing.T) {
	if err := password.ValidateLocal("Tk7#wQz-Lx92mRb4"); err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{
		"short",
		"tk7#wqz-lx92mrb4", // no uppercase
		"TK7#WQZ-LX92MRB4", // no lowercase
		"Tkx#wQz-LxyzmRbq", // no digit
		"Tk7wwQzzLx92mRb4", // no special
		"Tä7#wQz-Lx92mRb4", // umlaut ä
		"Tk7#wQz-Lx92mR 4", // space
	} {
		if err := password.ValidateLocal(pw); err == nil {
			t.Fatalf("accepted %q", pw)
		}
	}
}
