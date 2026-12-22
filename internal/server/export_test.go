package server

import (
	"context"
	"time"
)

// RunMaintenanceAt runs the background work as if the time were now.
func (a *API) RunMaintenanceAt(now time.Time) { a.runMaintenance(context.Background(), now) }
