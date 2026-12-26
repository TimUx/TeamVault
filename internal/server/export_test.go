package server

import (
	"context"
	"io"
	"time"
)

// RunMaintenanceAt runs the background work as if the time were now.
func (a *API) RunMaintenanceAt(now time.Time) { a.runMaintenance(context.Background(), now) }

// LDAPSyncDue runs the automatic comparison with the directory.
func (a *API) LDAPSyncDue() { a.ldapSyncDue() }

func (a *API) StreamAudit(w io.Writer, after int64) (int64, error) {
	return a.streamAudit(context.Background(), w, after)
}
