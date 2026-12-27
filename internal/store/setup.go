package store

import "encoding/json"

// InitialSetup lives only in the sealed configuration until initialization
// completes. Admin contains the login hash, never the submitted password.
type InitialSetup struct {
	Tenant Tenant
	Admin  UserRecord
	Event  AuditEvent
	Extra  json.RawMessage
}

func (p InitialSetup) Validate() error {
	if p.Tenant.ID == "" || p.Admin.ID == "" || p.Admin.TenantID != p.Tenant.ID ||
		p.Event.TenantID != p.Tenant.ID || p.Event.Action != "setup.commit" ||
		p.Event.ActorID != string(p.Admin.ID) || p.Event.ResourceID != string(p.Tenant.ID) {
		return ErrAuditInvalid
	}
	return ValidateAudit(&p.Event)
}
