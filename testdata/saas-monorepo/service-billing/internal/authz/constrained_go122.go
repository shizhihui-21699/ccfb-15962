//go:build go1.22

// This file lives in a module whose go.mod says go 1.21, but its build
// constraint makes it compilable only on Go 1.22+. The audit must treat
// its effective version as go1.22 (per-iteration), not the module floor.

package authz

import "context"

// constrainedFileCapture is a goroutine capture whose effective semantics
// are per-iteration solely because of the //go:build go1.22 floor.
func constrainedFileCapture(ctx context.Context, tenants []TenantContext) {
	for _, tc := range tenants {
		go func() {
			_ = checkPermission(ctx, &tc, "doc:delete")
		}()
	}
}
