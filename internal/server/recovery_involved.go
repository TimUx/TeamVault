package server

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/store"
)

// An admin who resets somebody's sign-in can act as that person, file a
// recovery request and answer the call about the check code. The approval must
// therefore come from someone else. A second account of the same admin is not
// someone else, so accounts count together with whoever made them admin or
// reset their sign-in.

// involvedFor ends the restriction. By then the owner, whose sign-in has
// stopped working, has noticed, and small teams are not blocked for good.
const involvedFor = 30 * 24 * time.Hour

// handling records that an admin gained influence over an account.
type handling struct {
	By store.UserID `json:"by"`
	At time.Time    `json:"at"`
	// Reset: of login password, 2FA or passkeys, or of what checks the
	// LDAP password, see signin_change.go. Otherwise By made it an admin.
	Reset bool `json:"reset,omitempty"`
}

// handlings returns what still counts.
func handlings(u *store.UserRecord) []handling {
	var all []handling
	_ = json.Unmarshal([]byte(u.HandledJSON), &all)
	return slices.DeleteFunc(all, func(h handling) bool { return time.Since(h.At) >= involvedFor })
}

func noteHandling(sess session.Session, u *store.UserRecord, reset bool) {
	if u.ID == sess.UserID {
		return
	}
	list := slices.DeleteFunc(handlings(u), func(h handling) bool { return h.By == sess.UserID && h.Reset == reset })
	raw, _ := json.Marshal(append(list, handling{By: sess.UserID, At: time.Now().UTC(), Reset: reset}))
	u.HandledJSON = string(raw)
}

func isAdminJSON(roles string) bool {
	return userHasRoleJSON(roles, "tenant_admin") || userHasRoleJSON(roles, "platform_admin")
}

// noteAppointment is called before new roles are saved.
func noteAppointment(sess session.Session, before store.UserRecord, u *store.UserRecord) {
	if !isAdminJSON(before.RolesJSON) && isAdminJSON(u.RolesJSON) {
		noteHandling(sess, u, false)
	}
}

// influence is id and everybody who recently had influence over it, directly
// or through others.
func influence(users []store.UserRecord, id store.UserID) map[store.UserID]bool {
	seen := map[store.UserID]bool{id: true}
	for todo := []store.UserID{id}; len(todo) > 0; todo = todo[1:] {
		for i := range users {
			if users[i].ID != todo[0] {
				continue
			}
			for _, h := range handlings(&users[i]) {
				if !seen[h.By] {
					seen[h.By] = true
					todo = append(todo, h.By)
				}
			}
		}
	}
	return seen
}

// involvedUntil says how long admin cannot approve a request of u because the
// same person may be behind the reset of u's sign-in. Zero: not involved.
func involvedUntil(users []store.UserRecord, u *store.UserRecord, admin store.UserID) time.Time {
	var until time.Time
	mine := influence(users, admin)
	for _, h := range handlings(u) {
		if !h.Reset {
			continue
		}
		for id := range influence(users, h.By) {
			if end := h.At.Add(involvedFor); mine[id] && end.After(until) {
				until = end
			}
		}
	}
	return until
}

// independentAdmins can approve a request of u. With custodians they need a
// vault, because the shares are sealed for them.
func independentAdmins(users []store.UserRecord, u *store.UserRecord, needVault bool) []string {
	out := []string{}
	for i := range users {
		x := &users[i]
		if x.ID != u.ID && isAdminJSON(x.RolesJSON) && x.Status != "disabled" && (!needVault || canHoldShare(x)) && involvedUntil(users, u, x.ID).IsZero() {
			out = append(out, x.Username)
		}
	}
	return out
}
