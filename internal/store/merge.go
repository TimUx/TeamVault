package store

import (
	"fmt"
	"reflect"
)

// Merge applies the edit from before to after to the current record. Fields
// the edit left alone keep their current value, so changes made meanwhile
// survive. If someone else changed one of the edited fields to something
// different, the result is ErrConflict.
func Merge[T Tenant | UserRecord](current, before, after T) (T, error) {
	c, b, a := reflect.ValueOf(&current).Elem(), reflect.ValueOf(before), reflect.ValueOf(after)
	for i := range c.NumField() {
		name := c.Type().Field(i).Name
		if name == "CreatedAt" || name == "UpdatedAt" {
			continue
		}
		cur, old, next := c.Field(i), b.Field(i).Interface(), a.Field(i).Interface()
		if reflect.DeepEqual(old, next) || reflect.DeepEqual(cur.Interface(), next) {
			continue
		}
		if !reflect.DeepEqual(cur.Interface(), old) {
			return current, fmt.Errorf("%s was changed meanwhile: %w", name, ErrConflict)
		}
		cur.Set(a.Field(i))
	}
	return current, nil
}

// MergeUser is Merge for accounts. Whether someone may change an account
// depends on its roles, so if these changed since before was read, the result
// is ErrConflict and the caller has to check again.
func MergeUser(current, before, after UserRecord) (UserRecord, error) {
	if current.RolesJSON != before.RolesJSON {
		return current, fmt.Errorf("roles were changed meanwhile: %w", ErrConflict)
	}
	return Merge(current, before, after)
}

// MergeKeyChange preserves concurrent edits to unrelated fields and distinguishes
// a repeated request from a new change. The caller holds the store's write lock.
func MergeKeyChange(current, before, after UserRecord, audit AuditEvent) (UserRecord, bool, error) {
	if err := ValidateAudit(&audit); err != nil {
		return current, false, err
	}
	if before.TenantID != after.TenantID || before.ID != after.ID ||
		audit.TenantID != before.TenantID || audit.ResourceType != "user" || audit.ResourceID != string(before.ID) {
		return current, false, ErrAuditInvalid
	}
	merged, err := MergeUser(current, before, after)
	return merged, err == nil && !reflect.DeepEqual(current, merged), err
}

// StartEscrowMigration preserves the directory and all existing vault keys.
// Each personal kit stays usable until its owner confirms a deposit.
func StartEscrowMigration(t Tenant, event *AuditEvent) (Tenant, error) {
	if err := ValidateAudit(event); err != nil {
		return t, err
	}
	if event.TenantID != t.ID || event.ResourceType != "tenant" || event.ResourceID != string(t.ID) || event.Action != "tenant.escrow_migration" {
		return t, ErrAuditInvalid
	}
	if t.RecoveryMode != "user_kit" || len(t.EscrowPublicKey) != 0 {
		return t, ErrConflict
	}
	t.RecoveryMode, t.EscrowAllowed = "admin_escrow", true
	return t, nil
}
