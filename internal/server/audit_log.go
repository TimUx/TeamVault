package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/teamvault/teamvault/internal/auth/session"
	"github.com/teamvault/teamvault/internal/store"
)

const auditStreamPeriod = 2 * time.Second

func (a *API) auditChain() *store.AuditChain {
	return store.NewAuditChain(a.App.ConfigStore.AuditKey())
}

// firstToday reports whether key was not seen yet today. It keeps frequent
// events from filling the audit log.
func (a *API) firstToday(key string) bool {
	today := time.Now().UTC().Format(time.DateOnly)
	a.seenMu.Lock()
	defer a.seenMu.Unlock()
	if a.seenDay != today {
		a.seenDay, a.seen = today, map[string]bool{}
	}
	first := !a.seen[key]
	a.seen[key] = true
	return first
}

// auditSecretRead records once a day per user and secret that the content was
// handed out. Reading still works if the log cannot be written.
func (a *API) auditSecretRead(r *http.Request, sess session.Session, action string, id store.SecretID) {
	via, _ := strings.CutPrefix(sess.ID, "apk:")
	if via == sess.ID {
		via = ""
	}
	if !a.firstToday(strings.Join([]string{action, string(sess.TenantID), string(sess.UserID), via, string(id)}, "\x00")) {
		return
	}
	e := a.mutationAudit(r, sess, action, "secret", string(id))
	meta := map[string]string{"actor_username": sess.Username}
	if via != "" {
		meta["api_key_id"] = via
	}
	e.Metadata, _ = json.Marshal(meta)
	if err := a.App.Vault.AppendAudit(r.Context(), e); err != nil {
		log.Printf("WARN: audit log: %v", err)
	}
}

// handleVerifyAudit checks the log of the whole instance, but tells only when
// something is wrong, not what other tenants did.
func (a *API) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	st, err := store.VerifyAudit(r.Context(), a.App.Vault, a.auditChain())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"ok": st.OK, "since": st.Since, "problem": st.Problem}
	if !st.At.IsZero() {
		out["problem_at"] = st.At
	}
	writeJSON(w, http.StatusOK, out)
}

// checkAudit writes a warning to the server log once a day.
func (a *API) checkAudit(ctx context.Context) {
	if !a.firstToday("audit check") {
		return
	}
	st, err := store.VerifyAudit(ctx, a.App.Vault, a.auditChain())
	if err != nil {
		log.Printf("WARN: audit log could not be checked: %v", err)
	} else if !st.OK {
		log.Printf("WARN: audit log was altered outside TeamVault: %s (entry %d)", st.Problem, st.Seq)
	}
}

// streamAudit writes new entries as JSON lines, for a log collector outside the
// reach of whoever controls the database. It returns the position reached.
func (a *API) streamAudit(ctx context.Context, w io.Writer, after int64) (int64, error) {
	_, err := a.App.Vault.EachAudit(ctx, after, func(e store.AuditEvent) error {
		line, err := json.Marshal(map[string]any{
			"log": "teamvault-audit", "seq": e.Seq, "time": e.CreatedAt, "tenant_id": e.TenantID, "actor_id": e.ActorID,
			"action": e.Action, "resource_type": e.ResourceType, "resource_id": e.ResourceID, "ip": e.IP,
			"metadata": e.Metadata, "mac": hex.EncodeToString(e.MAC),
		})
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "%s\n", line); err != nil {
			return err
		}
		after = e.Seq
		return nil
	})
	return after, err
}

func (a *API) auditStreamLoop(w io.Writer) {
	ctx := context.Background()
	after := int64(-1)
	for failed := false; ; time.Sleep(auditStreamPeriod) {
		if a.App == nil || a.App.Vault == nil {
			continue
		}
		var err error
		if after < 0 { // start with what happens from now on
			var head *store.AuditHead
			if head, err = a.App.Vault.EachAudit(ctx, 1<<62, func(store.AuditEvent) error { return nil }); err == nil && head != nil {
				after = head.Seq
			}
		} else {
			after, err = a.streamAudit(ctx, w, after)
		}
		if err != nil && !failed {
			log.Printf("WARN: audit log could not be streamed: %v", err)
		}
		failed = err != nil
	}
}
