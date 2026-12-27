package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// Problems found in the audit log, as named by AuditStatus and AuditHead.
const (
	AuditHeadMissing = "head_missing" // the record of the last entry was removed
	AuditHeadChanged = "head_changed" // the record of the last entry was altered
	AuditEntry       = "entry"        // an entry was altered, removed or inserted
	AuditTruncated   = "truncated"    // the newest entries are missing
	AuditUnchained   = "unchained"    // entries were written without the key
)

// AuditChain links every audit entry to the one before it with a keyed hash.
// Whoever can write to the database but does not know the key cannot change,
// remove or insert entries unnoticed. Exchanging the whole database for an older
// copy of itself stays possible; only an external log shows that.
type AuditChain struct{ key []byte }

func NewAuditChain(key []byte) *AuditChain { return &AuditChain{key: key} }

// AuditHead describes the newest entry, so that missing ones at the end show.
type AuditHead struct {
	Seq    int64     `json:"seq"`
	MAC    []byte    `json:"mac"`
	Since  time.Time `json:"since"`            // when the chain was started
	Broken string    `json:"broken,omitempty"` // a problem met while writing; never cleared
	Sig    []byte    `json:"sig"`
}

func (c *AuditChain) mac(kind string, v any) []byte {
	raw, _ := json.Marshal(v) // strings, numbers and valid JSON only
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(kind + "\x00"))
	m.Write(raw)
	return m.Sum(nil)
}

func (c *AuditChain) entryMAC(prev []byte, e AuditEvent) []byte {
	meta := e.Metadata
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	return c.mac("entry", []any{prev, e.Seq, e.ID, e.TenantID, e.ActorID, e.Action, e.ResourceType, e.ResourceID,
		e.IP, e.UserAgent, meta, e.CreatedAt.UTC().Format(time.RFC3339Nano)})
}

func (c *AuditChain) headSig(h AuditHead) []byte {
	return c.mac("head", []any{h.Seq, h.MAC, h.Since.UTC().Format(time.RFC3339Nano), h.Broken})
}

// Start returns the head for a log that has none yet. sealed tells that the
// chain was started before, so the head must have been removed.
func (c *AuditChain) Start(sealed bool) *AuditHead {
	h := &AuditHead{Since: time.Now().UTC()}
	if sealed {
		h.Broken = AuditHeadMissing
	}
	h.Sig = c.headSig(*h)
	return h
}

// Append links e to the log and returns the new head. A missing or altered head
// is not silently replaced: the new one keeps a note of it.
func (c *AuditChain) Append(head *AuditHead, e *AuditEvent) *AuditHead {
	if head == nil {
		head = c.Start(true)
	}
	h := *head
	if h.Broken == "" && !hmac.Equal(h.Sig, c.headSig(h)) {
		h.Broken = AuditHeadChanged
	}
	// Persist the same empty object that entryMAC uses. Otherwise a nil
	// RawMessage becomes JSON null after reopening the file.
	if len(e.Metadata) == 0 {
		e.Metadata = json.RawMessage(`{}`)
	}
	h.Seq++
	e.Seq = h.Seq
	e.MAC = c.entryMAC(h.MAC, *e)
	h.MAC = e.MAC
	h.Sig = c.headSig(h)
	return &h
}

type AuditStatus struct {
	OK      bool
	Since   time.Time
	Problem string
	// First altered entry and the time it states, if Problem is AuditEntry.
	Seq int64
	At  time.Time
	// Unchained counts entries that were written without the key.
	Unchained int
}

// VerifyAudit recomputes the whole chain.
func VerifyAudit(ctx context.Context, s VaultStore, c *AuditChain) (AuditStatus, error) {
	var st AuditStatus
	var n int64
	var prev []byte
	head, err := s.EachAudit(ctx, 0, func(e AuditEvent) error {
		if e.Seq == 0 {
			st.Unchained++
			return nil
		}
		n++
		if st.Problem == "" && (e.Seq != n || !hmac.Equal(e.MAC, c.entryMAC(prev, e))) {
			st.Problem, st.Seq, st.At = AuditEntry, n, e.CreatedAt
		}
		prev = e.MAC
		return nil
	})
	if err != nil {
		return st, err
	}
	switch {
	case head == nil:
		st.Problem = AuditHeadMissing
	case !hmac.Equal(head.Sig, c.headSig(*head)):
		st.Problem = AuditHeadChanged
	case head.Broken != "":
		st.Problem = head.Broken
	case st.Problem != "":
	case head.Seq != n || !hmac.Equal(head.MAC, prev):
		st.Problem = AuditTruncated
	case st.Unchained > 0:
		st.Problem = AuditUnchained
	}
	if head != nil {
		st.Since = head.Since
	}
	st.OK = st.Problem == ""
	return st, nil
}
