package audit

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"github.com/example/loocap-audit/internal/version"
)

// analyzeWithTypes parses and type-checks src so selector-based findings
// exercise the real go/types path rather than the nil-info fallback.
func analyzeWithTypes(t *testing.T, src string) []*Finding {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "x.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	conf := types.Config{Importer: importer.Default(), Error: func(error) {}}
	if _, err := conf.Check("x", fset, []*ast.File{file}, info); err != nil {
		t.Logf("type check reported (continuing): %v", err)
	}
	meta := FileMeta{
		RelPath:   "x.go",
		Source:    src,
		Effective: version.Version{Major: 1, Minor: 21},
	}
	return Analyze(fset, file, meta, info)
}

const methodReceiversSrc = `package x

var ptrCallbacks []func() bool
var valCallbacks []func() string

func ptrLoop(items []T) {
	for _, t := range items {
		ptrCallbacks = append(ptrCallbacks, t.PtrMethod)
	}
}

func valLoop(items []T) {
	for _, t := range items {
		valCallbacks = append(valCallbacks, t.ValMethod)
	}
}

type T struct{ TenantID string }

func (t *T) PtrMethod() bool  { return t.TenantID != "" }
func (t T) ValMethod() string { return t.TenantID }
`

func TestMethodValueReceiverKind(t *testing.T) {
	got := analyzeWithTypes(t, methodReceiversSrc)
	var ptr, val int
	for _, f := range got {
		if f.CaptureKind != CaptureMethodValue {
			continue
		}
		switch f.EnclosingFunc {
		case "ptrLoop":
			ptr++
		case "valLoop":
			val++
		}
	}
	if ptr != 1 {
		t.Errorf("pointer-receiver method value: want 1 finding, got %d", ptr)
	}
	if val != 0 {
		t.Errorf("value-receiver method value must be suppressed, got %d findings", val)
	}
}

const asyncMethodCallSrc = `package x

func asyncLoop(items []T) {
	for _, t := range items {
		go t.PtrMethod()
		defer t.ValMethod()
	}
}

type T struct{ TenantID string }

func (t *T) PtrMethod()  {}
func (t T) ValMethod()   {}
`

func TestAsyncMethodCallOnlyPointer(t *testing.T) {
	got := analyzeWithTypes(t, asyncMethodCallSrc)
	var asyncPtr int
	for _, f := range got {
		if f.CaptureKind == CaptureMethodCallAsync {
			asyncPtr++
		}
	}
	if asyncPtr != 1 {
		t.Errorf("want exactly 1 async pointer-receiver finding, got %d", asyncPtr)
	}
}
