// Package typeinfo runs go/types over parsed packages so the analyzer can
// tell methods apart from plain fields — something no purely syntactic
// pass can do. Type checking is best-effort: packages that fail to check
// (missing dependencies, generated code, partial repos) simply yield no
// info, and the analyzer degrades to skipping method-value findings
// rather than guessing.
package typeinfo

import (
	"go/ast"
	"go/importer"
	"go/token"
	"go/types"
)

// PackageInfo bundles a parsed package with its check result.
type PackageInfo struct {
	Fset  *token.FileSet
	Files []*ast.File
	Info  *types.Info
}

// Check type-checks one package directory. The returned info is always
// non-nil; errors are returned for reporting but do not prevent partial
// results from being used.
func Check(fset *token.FileSet, pkgPath string, files []*ast.File) (*types.Info, []error) {
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	var errs []error
	conf := types.Config{
		// Source importer would need the whole module graph; the default
		// importer resolves the standard library, which is enough for the
		// selector analysis in most self-contained packages.
		Importer: importer.Default(),
		Error:    func(err error) { errs = append(errs, err) },
	}
	_, _ = conf.Check(pkgPath, fset, files, info)
	return info, errs
}

// IsPointerReceiver reports whether a method-value selection binds a
// pointer receiver. Only pointer-receiver method values carry the loop
// variable's address and therefore diverge at the Go 1.22 boundary.
func IsPointerReceiver(sel *types.Selection) bool {
	if sel == nil || sel.Kind() != types.MethodVal {
		return false
	}
	sig, ok := sel.Obj().Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	_, isPtr := sig.Recv().Type().(*types.Pointer)
	return isPtr
}
