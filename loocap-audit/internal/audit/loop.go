package audit

import (
	"go/ast"
	"go/token"
)

// loopVar binds an AST object (resolved by go/parser's scope resolver) to
// the loop that owns it.
type loopVar struct {
	obj  *ast.Object
	role string // init-var | range-key | range-value
}

// loopFrame is the analysis state for one for statement.
type loopFrame struct {
	stmt ast.Stmt // *ast.ForStmt or *ast.RangeStmt
	kind LoopKind
	vars []loopVar
	// bodyStmts are the immediate statements of the loop body, used to
	// tell iteration-local declarations from outer ones.
	bodyStmts map[ast.Stmt]bool
	// pending closures/addresses stored into iteration-local variables;
	// suppressed if the local never escapes the iteration.
	pending []*Finding
}

func (f *loopFrame) owns(obj *ast.Object) (loopVar, bool) {
	if obj == nil {
		return loopVar{}, false
	}
	for _, lv := range f.vars {
		if lv.obj == obj {
			return lv, true
		}
	}
	return loopVar{}, false
}

type loopStack struct {
	frames []*loopFrame
}

func newLoopStack() *loopStack { return &loopStack{} }

func (s *loopStack) push(f *loopFrame) { s.frames = append(s.frames, f) }
func (s *loopStack) pop() {
	s.frames = s.frames[:len(s.frames)-1]
}
func (s *loopStack) top() *loopFrame {
	if len(s.frames) == 0 {
		return nil
	}
	return s.frames[len(s.frames)-1]
}

// enclosing returns, for a loop-owned object, the innermost frame that
// owns it plus the resolved loopVar. Closures inside nested loops may
// capture variables of several outer loops at once; callers walk the
// whole stack rather than stopping at the first match.
func (s *loopStack) enclosing(obj *ast.Object) (*loopFrame, loopVar, bool) {
	for i := len(s.frames) - 1; i >= 0; i-- {
		if lv, ok := s.frames[i].owns(obj); ok {
			return s.frames[i], lv, true
		}
	}
	return nil, loopVar{}, false
}

// buildFrame extracts the per-iteration variable set of a for statement.
//
// Three-clause loops: only the init short variable declaration
// (i := 0; ...) introduces loop variables. A var statement in init or a
// pre-declared variable used in the post clause is deliberately excluded:
// such variables retain ordinary scope semantics under both regimes.
//
// Range loops: only ":=" form gives loop-owned variables. For the "="
// form (pre-declared targets) nothing changes between Go versions.
func buildFrame(stmt ast.Stmt) *loopFrame {
	frame := &loopFrame{bodyStmts: map[ast.Stmt]bool{}}

	switch n := stmt.(type) {
	case *ast.ForStmt:
		frame.kind = LoopThreeClause
		frame.stmt = n
		if decl, ok := n.Init.(*ast.AssignStmt); ok && decl.Tok == token.DEFINE {
			collectDefs(decl, "init-var", frame)
		}
	case *ast.RangeStmt:
		frame.kind = LoopRange
		frame.stmt = n
		if n.Tok == token.DEFINE {
			if n.Key != nil {
				if id, ok := n.Key.(*ast.Ident); ok && id.Obj != nil {
					frame.vars = append(frame.vars, loopVar{obj: id.Obj, role: "range-key"})
				}
			}
			if n.Value != nil {
				if id, ok := n.Value.(*ast.Ident); ok && id.Obj != nil {
					frame.vars = append(frame.vars, loopVar{obj: id.Obj, role: "range-value"})
				}
			}
		}
	}

	if body, ok := bodyOf(stmt); ok {
		for _, s := range body.List {
			frame.bodyStmts[s] = true
		}
	}
	return frame
}

func collectDefs(decl *ast.AssignStmt, role string, frame *loopFrame) {
	for _, lhs := range decl.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Obj != nil {
			frame.vars = append(frame.vars, loopVar{obj: id.Obj, role: role})
		}
	}
}

func bodyOf(stmt ast.Stmt) (*ast.BlockStmt, bool) {
	switch n := stmt.(type) {
	case *ast.ForStmt:
		return n.Body, true
	case *ast.RangeStmt:
		return n.Body, true
	}
	return nil, false
}

// localDeclaredIn reports whether name is declared by an iteration-local
// statement of frame (i.e. declared inside the loop body, not in init).
func (f *loopFrame) localDeclaredIn(obj *ast.Object) bool {
	if obj == nil || obj.Decl == nil {
		return false
	}
	gen, ok := obj.Decl.(*ast.GenDecl)
	if !ok {
		// Short variable declarations appear as AssignStmt, reachable via
		// the value spec path below only for var; handle assigns by
		// walking the body statements.
		return f.localAssignDeclares(obj)
	}
	for s := range f.bodyStmts {
		if g, ok := s.(*ast.DeclStmt); ok && g.Decl == gen {
			return true
		}
	}
	return false
}

func (f *loopFrame) localAssignDeclares(obj *ast.Object) bool {
	for s := range f.bodyStmts {
		assign, ok := s.(*ast.AssignStmt)
		if !ok || assign.Tok != token.DEFINE {
			continue
		}
		for _, lhs := range assign.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && id.Obj == obj {
				return true
			}
		}
	}
	return false
}
