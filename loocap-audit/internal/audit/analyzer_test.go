package audit

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/example/loocap-audit/internal/version"
)

func analyzeSrc(t *testing.T, src string) []*Finding {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "x.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	meta := FileMeta{
		AbsPath:   "/repo/x.go",
		RelPath:   "x.go",
		Source:    src,
		Effective: version.Version{Major: 1, Minor: 21},
	}
	return Analyze(fset, file, meta, nil)
}

const containedSrc = `package x

func f(tenants []T) []string {
	ids := make([]string, 0)
	for _, tc := range tenants {
		local := &tc
		id := local.TenantID
		ids = append(ids, id)
	}
	return ids
}

type T struct{ TenantID string }
`

func TestLocalContainedSuppressed(t *testing.T) {
	got := analyzeSrc(t, containedSrc)
	for _, f := range got {
		t.Errorf("unexpected finding: line %d kind %s vars %v", f.Line, f.CaptureKind, f.Vars)
	}
}

const escapingSrc = `package x

var refs []*T

func f(tenants []T) {
	for _, tc := range tenants {
		local := &tc
		refs = append(refs, local)
	}
}

type T struct{ TenantID string }
`

func TestLocalEscapingReported(t *testing.T) {
	got := analyzeSrc(t, escapingSrc)
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
	}
	if got[0].CaptureKind != CaptureAddressStorage {
		t.Fatalf("want address-storage, got %s", got[0].CaptureKind)
	}
}

const copyIdiomSrc = `package x

func f(tenants []T) {
	for _, tc := range tenants {
		tc := tc
		go func() { _ = tc.TenantID }()
	}
}

type T struct{ TenantID string }
`

func TestCopyIdiomSuppressed(t *testing.T) {
	got := analyzeSrc(t, copyIdiomSrc)
	for _, f := range got {
		t.Errorf("unexpected finding: line %d kind %s", f.Line, f.CaptureKind)
	}
}

const iifeSrc = `package x

func f(tenants []T) {
	for _, tc := range tenants {
		func() { _ = tc.TenantID }()
	}
}

type T struct{ TenantID string }
`

func TestSyncIIFESuppressed(t *testing.T) {
	got := analyzeSrc(t, iifeSrc)
	for _, f := range got {
		t.Errorf("unexpected finding: line %d kind %s", f.Line, f.CaptureKind)
	}
}

const fieldReadSrc = `package x

func f(grants []G) {
	for _, g := range grants {
		_ = g.Resource
		_ = g.Permit
	}
}

type G struct{ Resource string; Permit bool }
`

func TestPlainFieldReadNotMethodValue(t *testing.T) {
	got := analyzeSrc(t, fieldReadSrc)
	for _, f := range got {
		if strings.Contains(string(f.CaptureKind), "method") {
			t.Errorf("field read misclassified as method: %+v", f)
		}
	}
}

const appendStorageSrc = `package x

func f(tenants []T) []*T {
	var refs []*T
	for _, tc := range tenants {
		refs = append(refs, &tc)
	}
	return refs
}

type T struct{ TenantID string }
`

func TestAppendAddressIsStorage(t *testing.T) {
	got := analyzeSrc(t, appendStorageSrc)
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
	}
	if got[0].CaptureKind != CaptureAddressStorage {
		t.Fatalf("want address-storage, got %s", got[0].CaptureKind)
	}
}

const plainArgSrc = `package x

func check(_ ...*T) {}

func f(tenants []T) {
	for _, tc := range tenants {
		_ = check(&tc)
	}
}

type T struct{ TenantID string }
`

func TestPlainCallAddressIsArgument(t *testing.T) {
	got := analyzeSrc(t, plainArgSrc)
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(got), got)
	}
	if got[0].CaptureKind != CaptureAddressArgument {
		t.Fatalf("want address-argument, got %s", got[0].CaptureKind)
	}
}

const nestedLoopSrc = `package x

func f(outer []T) {
	for _, o := range outer {
		for _, inner := range o.Children {
			go func() {
				_ = o.TenantID
				_ = inner.Name
			}()
		}
	}
}

type T struct {
	TenantID string
	Children []T2
}
type T2 struct{ Name string }
`

func TestNestedLoopCapturesBothVars(t *testing.T) {
	got := analyzeSrc(t, nestedLoopSrc)
	if len(got) != 2 {
		t.Fatalf("want 2 findings (one per owning loop), got %d: %+v", len(got), got)
	}
	seen := map[string]bool{}
	for _, f := range got {
		for _, v := range f.Vars {
			seen[v.Name] = true
		}
	}
	if !seen["o"] || !seen["inner"] {
		t.Fatalf("expected both o and inner captured, got %v", seen)
	}
}

const rangeAssignFormSrc = `package x

func f(tenants []T) {
	var tc T
	for tc = range tenants {
		go func() { _ = tc.TenantID }()
	}
}

type T struct{ TenantID string }
`

func TestRangeAssignFormNotLoopOwned(t *testing.T) {
	// The = (not :=) range target is a pre-declared variable with
	// ordinary scope semantics; nothing changes at the 1.22 boundary.
	got := analyzeSrc(t, rangeAssignFormSrc)
	for _, f := range got {
		t.Errorf("unexpected finding for =-form range: %+v", f)
	}
}

const localCopyInMapSrc = `package x

func f(tenants []T, keys []string) map[string]*T {
	out := map[string]*T{}
	for i, key := range keys {
		tc := tenants[i]
		out[key] = &tc
	}
	return out
}

type T struct{ TenantID string }
`

func TestLocalCopyAddressInMapIsSafe(t *testing.T) {
	// tc is an iteration-local short declaration: a fresh variable each
	// iteration under BOTH regimes, so &tc never aliases across
	// iterations. No loop-variable finding should be emitted.
	got := analyzeSrc(t, localCopyInMapSrc)
	for _, f := range got {
		t.Errorf("unexpected finding for safe local copy: %+v", f)
	}
}

const paramGoroutineSrc = `package x

func f(tenants []T) {
	for _, tc := range tenants {
		go func(id string) { _ = id }(tc.TenantID)
	}
}

type T struct{ TenantID string }
`

func TestParameterizedGoroutineNoCapture(t *testing.T) {
	// The value is passed as an argument, not captured by reference.
	got := analyzeSrc(t, paramGoroutineSrc)
	for _, f := range got {
		t.Errorf("unexpected finding for parameterized goroutine: %+v", f)
	}
}

const localClosureGoSrc = `package x

func f(ids []string) {
	for _, id := range ids {
		fn := func() { _ = id }
		go fn()
	}
}
`

func TestLocalClosureLaunchedAsGoroutine(t *testing.T) {
	// The closure is parked in an iteration-local var but then launched
	// with `go`, so it outlives the iteration and still diverges.
	got := analyzeSrc(t, localClosureGoSrc)
	if len(got) == 0 {
		t.Fatal("expected a finding for go fn() of a local capturing closure")
	}
	found := false
	for _, f := range got {
		if f.CaptureKind == CaptureStoredClosure {
			found = true
		}
	}
	if !found {
		t.Fatalf("want stored-closure (escaped via go), got %+v", got)
	}
}

const localClosurePassedSrc = `package x

func run(func()) {}

func f(ids []string) {
	for _, id := range ids {
		fn := func() { _ = id }
		run(fn)
	}
}
`

func TestLocalClosurePassedAsArgument(t *testing.T) {
	// Passing the local closure to another call escapes the iteration
	// because the callee may retain or invoke it later.
	got := analyzeSrc(t, localClosurePassedSrc)
	if len(got) == 0 {
		t.Fatal("expected a finding: closure handed to another call escapes")
	}
}
