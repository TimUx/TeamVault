package server

import (
	"context"
	"io"
	"time"
)

// RunMaintenanceAt runs the background work as if the time were now.
func (a *API) RunMaintenanceAt(now time.Time) { a.runMaintenance(context.Background(), now) }

func (a *API) StreamAudit(w io.Writer, after int64) (int64, error) {
	return a.streamAudit(context.Background(), w, after)
}
