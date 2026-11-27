// +build go1.22

// Legacy +build syntax: the floor is go1.22, lifting this file to
// per-iteration semantics despite the module's go 1.21 directive.

package authz

import "context"

// legacyConstraintCapture resolves to per-iteration through the
// legacy-constraint floor.
func legacyConstraintCapture(ctx context.Context, tenants []TenantContext) {
	for i := range tenants {
		defer func() {
			auditLog(ctx, tenants[i].TenantID, "legacy-defer")
		}()
	}
}
