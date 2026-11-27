// Package authz is synthetic test data for loocap-audit. It deliberately
// contains both buggy capture patterns and the correct copy idiom.
package authz

import "context"

// TenantContext carries the per-tenant identity used by every downstream
// permission check.
type TenantContext struct {
	TenantID string
	UserID   string
	Roles    []string
}

type grant struct {
	TenantID string
	Resource string
	Permit   bool
}

type hook func(ctx context.Context, tc *TenantContext) error

var registeredHooks []hook

var pendingCallbacks []func() bool

// fanOutGoroutines captures the range value inside a goroutine. Pre-1.22
// every goroutine may observe the last tenant; 1.22+ each sees its own.
func fanOutGoroutines(ctx context.Context, tenants []TenantContext) {
	for _, tc := range tenants {
		go func() {
			_ = checkPermission(ctx, &tc, "doc:read")
		}()
	}
}

// deferInLoop registers a deferred audit callback per iteration. Under
// shared semantics every deferred call logs the final tenant id.
func deferInLoop(ctx context.Context, tenants []TenantContext) {
	for _, tc := range tenants {
		defer func() {
			auditLog(ctx, tc.TenantID, "permission-eval")
		}()
		_ = checkPermission(ctx, &tc, "doc:write")
	}
}

// registerHook hands a capturing closure to package-level callback
// storage — the classic middleware registration pattern.
func registerHook(ctx context.Context, tenants []TenantContext) {
	for _, tc := range tenants {
		registeredHooks = append(registeredHooks, func(_ context.Context, got *TenantContext) error {
			if got.TenantID != tc.TenantID {
				return ErrTenantMismatch
			}
			return nil
		})
	}
}

// addressIntoSlice stores &tc in a slice. Pre-1.22 all entries alias one
// object and end up equal to the last tenant; 1.22+ they are distinct.
func addressIntoSlice(tenants []TenantContext) []*TenantContext {
	var refs []*TenantContext
	for _, tc := range tenants {
		refs = append(refs, &tc)
	}
	return refs
}

// addressIntoMap stores pointers keyed by resource id.
func addressIntoMap(tenants []TenantContext, grants []grant) map[string]*TenantContext {
	out := map[string]*TenantContext{}
	for i, g := range grants {
		tc := tenants[i]
		out[g.Resource] = &tc
		_ = g.Permit
	}
	return out
}

// threeClauseGoroutine uses the three-clause form; only the init short
// declaration is a loop variable.
func threeClauseGoroutine(ctx context.Context, tenants []TenantContext) {
	for i := 0; i < len(tenants); i++ {
		tc := tenants[i]
		go func(tid string) {
			_ = tid
		}(tc.TenantID)
		go func() {
			_ = tenants[i].TenantID
		}()
	}
}

// copyIdiom is the explicitly-correct pattern that must NOT be reported:
// an iteration-local copy shadows nothing and the closure captures the
// copy object, not the loop variable.
func copyIdiom(ctx context.Context, tenants []TenantContext) {
	for _, tc := range tenants {
		tc := tc // iteration-local copy
		go func() {
			_ = checkPermission(ctx, &tc, "doc:read")
		}()
	}
}

// localCopyEscaping is subtler: the local pointer copy is stored into an
// outer slice, so it DOES escape the iteration. Behavior still differs
// across versions (pre-1.22 every local pointer is reassigned to &shared,
// so all entries alias), and it must be reported.
func localCopyEscaping(tenants []TenantContext) []*TenantContext {
	var refs []*TenantContext
	for _, tc := range tenants {
		local := &tc
		refs = append(refs, local)
	}
	return refs
}

// localCopyContained must NOT be reported: &tc is parked in an
// iteration-local variable whose every use stays inside the iteration
// (field reads only; nothing stores or passes it on).
func localCopyContained(tenants []TenantContext) []string {
	ids := make([]string, 0, len(tenants))
	for _, tc := range tenants {
		local := &tc
		id := local.TenantID
		ids = append(ids, id)
	}
	return ids
}

// synchronousIIFE must NOT be reported: the closure runs before the
// iteration advances, so both regimes behave identically.
func synchronousIIFE(ctx context.Context, tenants []TenantContext) {
	for _, tc := range tenants {
		func() {
			_ = checkPermission(ctx, &tc, "doc:read")
		}()
	}
}

// methodValueCapture uses a method value as a stored callback. With a
// pointer receiver the method value carries the loop variable's address.
func methodValueCapture(tenants []TenantContext) {
	for _, tc := range tenants {
		pendingCallbacks = append(pendingCallbacks, tc.HasAccess)
	}
}

// rangeOverInt lives in the go1.22 module (integer range is 1.22 syntax).

// HasAccess is a method with a pointer receiver used above.
func (tc *TenantContext) HasAccess() bool { return len(tc.Roles) > 0 }

func checkPermission(_ context.Context, _ *TenantContext, _ string) error { return nil }
func auditLog(_ context.Context, _, _ string)                             {}

// ErrTenantMismatch is a sentinel used by the hook example.
var ErrTenantMismatch = errString("tenant id mismatch")

type errString string

func (e errString) Error() string { return string(e) }
