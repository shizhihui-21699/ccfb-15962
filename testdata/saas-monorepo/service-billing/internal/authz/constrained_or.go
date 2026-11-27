//go:build (go1.20 && linux) || (go1.23 && darwin)

// The OR expression's guaranteed floor is go1.20 (the smaller branch),
// combined with the module directive via max(). This file should remain
// on the module's shared semantics.

package authz

import "context"

// orConstraintCapture stays shared: the expression floor is go1.20.
func orConstraintCapture(ctx context.Context, tenants []TenantContext) {
	for _, tc := range tenants {
		go func() {
			_ = checkPermission(ctx, &tc, "doc:share")
		}()
	}
}
