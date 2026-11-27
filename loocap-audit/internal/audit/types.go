// Package audit implements the static analysis that finds loop variables
// captured by closures or pointer storage, and decides whether the capture
// behaves differently before and after the Go 1.22 per-iteration semantics.
package audit

import (
	"go/ast"
	"go/token"
	"go/types"

	"github.com/example/loocap-audit/internal/version"
)

// LoopKind distinguishes the two syntactic loop families. Their variable
// declaration rules differ, so the report must not conflate them.
type LoopKind string

const (
	LoopThreeClause LoopKind = "three-clause" // for i := 0; i < n; i++ {}
	LoopRange       LoopKind = "range"        // for k, v := range x {}
)

// CaptureKind classifies how a loop variable escapes its iteration.
type CaptureKind string

const (
	// CaptureGoroutineClosure: a function literal capturing the variable
	// runs as a goroutine: go func(){...}()
	CaptureGoroutineClosure CaptureKind = "goroutine-closure"
	// CaptureDeferClosure: a function literal capturing the variable is
	// deferred; all defers observe the final iteration under old semantics.
	CaptureDeferClosure CaptureKind = "defer-closure"
	// CaptureStoredClosure: a capturing function literal is assigned,
	// returned, put in a composite literal or sent on a channel.
	CaptureStoredClosure CaptureKind = "stored-closure"
	// CaptureClosureArgument: a capturing function literal is passed as an
	// argument (callback registration, e.g. auth middleware hooks).
	CaptureClosureArgument CaptureKind = "closure-argument"
	// CaptureAddressStorage: the address of the loop variable (or of a
	// field of it) is stored in a slice/map/outer variable or passed out.
	CaptureAddressStorage CaptureKind = "address-storage"
	// CaptureAddressArgument: the address is passed to a call that may
	// retain it.
	CaptureAddressArgument CaptureKind = "address-argument"
	// CaptureMethodValue: a method value v.M is used as a value; with a
	// pointer receiver it carries &v.
	CaptureMethodValue CaptureKind = "method-value"
	// CaptureMethodCallAsync: go/defer v.M() where the implicit receiver
	// may be &v. Only the pointer-receiver case is affected, which
	// requires type information to confirm; flagged for review.
	CaptureMethodCallAsync CaptureKind = "method-call-async"
)

// Semantics labels the loop-variable binding regime in effect for a file.
type Semantics string

const (
	SemanticsShared       Semantics = "shared"        // pre-1.22: one variable for all iterations
	SemanticsPerIteration Semantics = "per-iteration" // 1.22+: fresh variable per iteration
	SemanticsUnknown      Semantics = "unknown"       // no go.mod / unparseable version
)

// CapturedVar describes one loop variable involved in a finding.
type CapturedVar struct {
	Name     string `json:"name"`
	DeclRole string `json:"decl_role"` // init-var, range-key, range-value
}

// Finding is one audited capture site.
type Finding struct {
	Path     string   `json:"path"`
	Line     int      `json:"line"`      // line of the capture expression / func literal
	LoopLine int      `json:"loop_line"` // line of the enclosing for statement
	LoopKind LoopKind `json:"loop_kind"`

	CaptureKind CaptureKind   `json:"capture_kind"`
	Vars        []CapturedVar `json:"vars"`
	// LocalName is the iteration-local variable a closure/address was
	// stored into, when that is how the site was reached.
	LocalName string `json:"local_name,omitempty"`

	EnclosingFunc string   `json:"enclosing_func"`
	Snippet       string   `json:"snippet"`
	VarSelectors  []string `json:"var_selectors,omitempty"` // fields read off captured vars, e.g. v.TenantID

	// Note carries reviewer-facing detail for ambiguous sites.
	Note string `json:"note,omitempty"`

	// localObj is the iteration-local object a finding was parked on
	// pending an escape check; unexported so it never reaches JSON.
	localObj *ast.Object

	// Version provenance.
	ModulePath       string          `json:"module_path,omitempty"`
	ModuleRoot       string          `json:"module_root,omitempty"`
	ModuleGoVersion  string          `json:"module_go_version"`
	BuildFloor       string          `json:"build_floor,omitempty"`
	BuildConstraint  string          `json:"build_constraint,omitempty"`
	EffectiveVersion string          `json:"effective_version"`
	Semantics        Semantics       `json:"semantics"`
	Effective        version.Version `json:"-"`
}

// FileMeta carries everything the analyzer needs to know about one file's
// versioning, resolved outside the AST pass.
type FileMeta struct {
	AbsPath    string
	RelPath    string
	Source     string
	Module     *version.Module
	BuildFloor version.Version
	BuildRaw   string
	Effective  version.Version
}

// SemanticsFor maps a resolved effective version to a binding regime.
func SemanticsFor(v version.Version) Semantics {
	switch {
	case v.IsZero():
		return SemanticsUnknown
	case v.AtLeast(version.PerIterationLoops):
		return SemanticsPerIteration
	default:
		return SemanticsShared
	}
}

// Analyze runs the audit on one parsed file. Findings for files already on
// per-iteration semantics are still returned (with semantics set
// accordingly) so cross-service comparisons see the same site in both.
//
// info may be nil when type checking failed; method-value findings are then
// suppressed rather than guessed from syntax.
func Analyze(fset *token.FileSet, file *ast.File, meta FileMeta, info *types.Info) []*Finding {
	a := &analyzer{
		fset:      fset,
		file:      file,
		meta:      meta,
		info:      info,
		semantics: SemanticsFor(meta.Effective),
		loops:     newLoopStack(),
	}
	ast.Walk(a, file)
	return a.findings
}
