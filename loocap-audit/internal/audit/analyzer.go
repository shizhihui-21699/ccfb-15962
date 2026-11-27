package audit

import (
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"github.com/example/loocap-audit/internal/typeinfo"
)

// funcLitState accumulates the loop variables captured by one function
// literal while its body is being walked.
type funcLitState struct {
	lit       *ast.FuncLit
	captured  map[*ast.Object]loopVar
	selectors []string // "v.TenantID"-style field reads
}

type analyzer struct {
	fset      *token.FileSet
	file      *ast.File
	meta      FileMeta
	info      *types.Info
	semantics Semantics

	parentStack []ast.Node
	loops       *loopStack
	funcStack   []*funcLitState
	namedFuncs  []string

	findings []*Finding
	seen     map[string]bool
}

// Visit implements ast.Visitor. Enter/leave are split so the node's
// parent chain is always available while processing it.
func (a *analyzer) Visit(node ast.Node) ast.Visitor {
	if node == nil {
		top := a.parentStack[len(a.parentStack)-1]
		a.leave(top)
		a.parentStack = a.parentStack[:len(a.parentStack)-1]
		return nil
	}
	a.parentStack = append(a.parentStack, node)
	a.enter(node)
	return a
}

func (a *analyzer) parent(depth int) ast.Node {
	i := len(a.parentStack) - 1 - depth
	if i < 0 {
		return nil
	}
	return a.parentStack[i]
}

func (a *analyzer) enter(node ast.Node) {
	switch n := node.(type) {
	case *ast.ForStmt:
		a.loops.push(buildFrame(n))
	case *ast.RangeStmt:
		a.loops.push(buildFrame(n))

	case *ast.FuncDecl:
		a.namedFuncs = append(a.namedFuncs, n.Name.Name)

	case *ast.FuncLit:
		a.funcStack = append(a.funcStack, &funcLitState{
			lit:      n,
			captured: map[*ast.Object]loopVar{},
		})

	case *ast.Ident:
		a.ident(n)

	case *ast.SelectorExpr:
		a.selector(n)

	case *ast.UnaryExpr:
		if n.Op == token.AND {
			a.addressOf(n)
		}
	}
}

func (a *analyzer) leave(node ast.Node) {
	switch n := node.(type) {
	case *ast.FuncDecl:
		a.namedFuncs = a.namedFuncs[:len(a.namedFuncs)-1]
	case *ast.FuncLit:
		st := a.funcStack[len(a.funcStack)-1]
		a.funcStack = a.funcStack[:len(a.funcStack)-1]
		a.finalizeFuncLit(st)
	case *ast.ForStmt:
		a.closeLoop(n)
		a.loops.pop()
	case *ast.RangeStmt:
		a.closeLoop(n)
		a.loops.pop()
	}
}

// --- identifiers ---

func (a *analyzer) ident(id *ast.Ident) {
	if id.Obj == nil {
		return
	}
	// Inside a function literal: a reference to a loop-owned object is a
	// capture. Scope resolution does the copy-workaround filtering for us:
	// an iteration-local `tenantID := tenantID` is a *different* object,
	// so references to the local never resolve to the loop variable.
	if st := a.currentFuncLit(); st != nil {
		if _, lv, ok := a.loops.enclosing(id.Obj); ok {
			st.captured[id.Obj] = lv
		}
	}
}

func (a *analyzer) currentFuncLit() *funcLitState {
	if len(a.funcStack) == 0 {
		return nil
	}
	return a.funcStack[len(a.funcStack)-1]
}

// --- selector expressions: field reads and method values ---

func (a *analyzer) selector(sel *ast.SelectorExpr) {
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Obj == nil {
		return
	}
	frame, lv, ok := a.loops.enclosing(id.Obj)
	if !ok {
		return
	}

	if st := a.currentFuncLit(); st != nil {
		// Field read inside a closure: record for the tenant-impact
		// classifier (v.TenantID etc.). The ident pass already captured v.
		st.selectors = append(st.selectors, id.Name+"."+sel.Sel.Name)
		return
	}

	// Outside a closure the selector matters only when it is a method
	// value or an async method call carrying the loop variable as
	// receiver. Fields vs methods cannot be told apart without types.
	selection := a.selectionOf(sel)
	if selection == nil {
		// No type information (failed type check) or plain field access:
		// never guess a method value.
		return
	}

	call, isCall := a.parent(1).(*ast.CallExpr)
	switch {
	case isCall && call.Fun == sel:
		if selection.Kind() != types.MethodVal {
			return // ordinary field call / function-valued field
		}
		grand := a.parent(2)
		if _, goStmt := grand.(*ast.GoStmt); !goStmt {
			if _, defStmt := grand.(*ast.DeferStmt); !defStmt {
				return // synchronous call: receiver is consumed immediately
			}
		}
		if !typeinfo.IsPointerReceiver(selection) {
			// Value receiver: the call copies the receiver value at call
			// time; the binding change does not affect it.
			return
		}
		a.emit(frame, CaptureMethodCallAsync, sel.Pos(),
			[]CapturedVar{{Name: id.Name, DeclRole: lv.role}}, nil, "", nil, false,
			"async method call with pointer receiver binds the loop variable")
	default:
		// Method value used as a value (handed off, stored, registered).
		if selection.Kind() != types.MethodVal {
			return
		}
		if !typeinfo.IsPointerReceiver(selection) {
			// Value-receiver method value copies the receiver now:
			// semantically stable across the version boundary.
			return
		}
		a.emit(frame, CaptureMethodValue, sel.Pos(),
			[]CapturedVar{{Name: id.Name, DeclRole: lv.role}}, nil, "", nil, false,
			id.Name+"."+sel.Sel.Name+" is a pointer-receiver method value")
	}
}

func (a *analyzer) selectionOf(sel *ast.SelectorExpr) *types.Selection {
	if a.info == nil {
		return nil
	}
	return a.info.Selections[sel]
}

// --- &v and &v.Field ---

func (a *analyzer) addressOf(u *ast.UnaryExpr) {
	// Inside a closure the closure itself is the reported construct;
	// &v there adds nothing.
	if a.currentFuncLit() != nil {
		return
	}
	obj := addressTarget(u.X)
	if obj == nil {
		return
	}
	frame, lv, ok := a.loops.enclosing(obj)
	if !ok {
		return
	}
	vars := []CapturedVar{{Name: obj.Name, DeclRole: lv.role}}

	parent := a.parent(1)
	switch p := parent.(type) {
	case *ast.AssignStmt:
		// &v stored into an iteration-local single-definition variable:
		// defer until we know whether that local itself escapes.
		if p.Tok == token.DEFINE && len(p.Lhs) == 1 {
			if lhs, ok := p.Lhs[0].(*ast.Ident); ok && frame.localDeclaredIn(lhs.Obj) {
				a.emit(frame, CaptureAddressStorage, u.Pos(), vars, nil, lhs.Name, lhs.Obj, true, "")
				return
			}
		}
		a.emit(frame, CaptureAddressStorage, u.Pos(), vars, nil, "", nil, false, "")
	case *ast.CompositeLit, *ast.KeyValueExpr:
		// &v inside a slice/map/struct literal: retained storage.
		a.emit(frame, CaptureAddressStorage, u.Pos(), vars, nil, "", nil, false, "")
	case *ast.CallExpr:
		if a.callResultIsRetained(p) {
			a.emit(frame, CaptureAddressStorage, u.Pos(), vars, nil, "", nil, false, "")
		} else {
			a.emit(frame, CaptureAddressArgument, u.Pos(), vars, nil, "", nil, false, "")
		}
	case *ast.ReturnStmt, *ast.SendStmt:
		a.emit(frame, CaptureAddressStorage, u.Pos(), vars, nil, "", nil, false, "")
	case *ast.UnaryExpr:
		if p.Op == token.MUL {
			// Dereferenced in place (*p): single-iteration use, no escape.
			return
		}
		a.emit(frame, CaptureAddressStorage, u.Pos(), vars, nil, "", nil, false, "")
	default:
		// Unknown context: report rather than silently miss an escape.
		a.emit(frame, CaptureAddressStorage, u.Pos(), vars, nil, "", nil, false, "")
	}
}

// addressTarget resolves the object behind &v or &v.Field. Index
// expressions (&m[k]) are not loop-variable captures and are ignored.
func addressTarget(expr ast.Expr) *ast.Object {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Obj
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok {
			return id.Obj
		}
	}
	return nil
}

// callResultIsRetained reports whether a call carrying &v (e.g.
// append(slice, &v)) feeds retained storage. Only the call's immediate
// context counts: an assignment whose RHS the call is, a composite
// literal, a return or a channel send. A standalone call like
// checkPermission(&v) is treated as a plain argument handoff, even when
// the whole statement is itself assigned somewhere.
func (a *analyzer) callResultIsRetained(call *ast.CallExpr) bool {
	// parentStack top is the & unary node; below it is the call. Climb
	// through enclosing calls (nested append(append(...)) chains) and
	// inspect where the outermost one lands.
	depth := len(a.parentStack) - 3 // index of call's parent
	for depth >= 0 {
		node := a.parentStack[depth]
		switch p := node.(type) {
		case *ast.CallExpr:
			depth-- // nested call: keep climbing
			continue
		case *ast.AssignStmt:
			// A blank assignment (`_ = f(&v)`) discards the result; it
			// does not retain the pointer.
			for _, lhs := range p.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == "_" {
					return false
				}
			}
			for _, rhs := range p.Rhs {
				if containsCall(rhs, call) {
					return true
				}
			}
			return false
		case *ast.CompositeLit, *ast.ReturnStmt, *ast.SendStmt, *ast.KeyValueExpr:
			return true
		default:
			return false
		}
	}
	return false
}

// containsCall reports whether root contains the target call node.
func containsCall(root ast.Expr, target *ast.CallExpr) bool {
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		if found {
			return false
		}
		if n == target {
			found = true
			return false
		}
		return true
	})
	return found
}

// --- function literal finalization ---

func (a *analyzer) finalizeFuncLit(st *funcLitState) {
	if len(st.captured) == 0 {
		return
	}
	kind, localName, localObj, syncIIFE := a.classifyFuncLit(st.lit)
	if syncIIFE {
		// func(){...}() invoked synchronously inside the iteration:
		// identical behavior under both binding regimes.
		return
	}

	// Group captured variables by owning loop so each finding points at
	// one for statement.
	byFrame := map[*loopFrame][]CapturedVar{}
	var order []*loopFrame
	for obj, lv := range st.captured {
		frame, _, ok := a.loops.enclosing(obj)
		if !ok {
			continue
		}
		if _, seen := byFrame[frame]; !seen {
			order = append(order, frame)
		}
		byFrame[frame] = append(byFrame[frame], CapturedVar{Name: obj.Name, DeclRole: lv.role})
	}
	for _, frame := range order {
		pending := localObj != nil && frame.localDeclaredIn(localObj)
		a.emit(frame, kind, st.lit.Pos(), byFrame[frame], st.selectors, localName, localObj, pending, "")
	}
}

// classifyFuncLit decides how a function literal reaches code that may run
// in a later iteration (or concurrently), and whether it was first parked
// in an iteration-local variable.
func (a *analyzer) classifyFuncLit(lit *ast.FuncLit) (kind CaptureKind, localName string, localObj *ast.Object, sync bool) {
	parent := a.parent(1)
	call, isCall := parent.(*ast.CallExpr)
	if isCall && call.Fun == lit {
		switch a.parent(2).(type) {
		case *ast.GoStmt:
			return CaptureGoroutineClosure, "", nil, false
		case *ast.DeferStmt:
			return CaptureDeferClosure, "", nil, false
		default:
			return "", "", nil, true // immediate synchronous invocation
		}
	}

	// Not directly invoked: stored or registered.
	if assign, ok := a.parent(1).(*ast.AssignStmt); ok && len(assign.Lhs) == 1 {
		if lhs, ok := assign.Lhs[0].(*ast.Ident); ok {
			localName = lhs.Name
			localObj = lhs.Obj
		}
	}
	if isCall {
		// func literal used as a call argument: callback registration.
		return CaptureClosureArgument, localName, localObj, false
	}
	return CaptureStoredClosure, localName, localObj, false
}

// --- loop close: resolve pending iteration-local findings ---

func (a *analyzer) closeLoop(stmt ast.Stmt) {
	frame := a.loops.top()
	if frame == nil || len(frame.pending) == 0 {
		return
	}
	body, ok := bodyOf(stmt)
	if !ok {
		// No body to inspect: keep the conservative findings.
		a.findings = append(a.findings, frame.pending...)
		frame.pending = nil
		return
	}
	var survivors []*Finding
	for _, f := range frame.pending {
		if a.localEscapes(body, f.localObj) {
			survivors = append(survivors, f)
		}
	}
	a.findings = append(a.findings, survivors...)
	frame.pending = nil
}

// localEscapes reports whether an iteration-local object leaves its
// iteration (stored, returned, sent, captured, or passed to another call).
func (a *analyzer) localEscapes(body *ast.BlockStmt, obj *ast.Object) bool {
	if obj == nil {
		return true
	}
	escapes := false
	var stack []ast.Node
	ast.Inspect(body, func(n ast.Node) bool {
		if escapes {
			return false
		}
		if n == nil {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			return true
		}
		stack = append(stack, n)
		if id, isIdent := n.(*ast.Ident); isIdent && id.Obj == obj {
			parent := stackParent(stack)
			escapes = a.localUseEscapes(id, parent, stack)
		}
		return true
	})
	return escapes
}

func stackParent(stack []ast.Node) ast.Node {
	if len(stack) < 2 {
		return nil
	}
	return stack[len(stack)-2]
}

func (a *analyzer) localUseEscapes(id *ast.Ident, parent ast.Node, stack []ast.Node) bool {
	switch p := parent.(type) {
	case *ast.AssignStmt:
		for _, lhs := range p.Lhs {
			if lhs == id {
				// Re-assignment (including the DEFINE declaration
				// occurrence): the local itself is the target.
				return false
			}
		}
		return true // appears on RHS: value handed somewhere
	case *ast.CallExpr:
		if p.Fun == id {
			// A bare call local() stays within the iteration — unless it
			// is the target of go/defer, in which case the local closure
			// outlives the iteration and does escape.
			if len(stack) >= 3 {
				switch stack[len(stack)-3].(type) {
				case *ast.GoStmt, *ast.DeferStmt:
					return true
				}
			}
			return false
		}
		return true // passed as an argument: value handed somewhere
	case *ast.FuncLit:
		return true // captured by another closure
	case *ast.ReturnStmt, *ast.SendStmt, *ast.CompositeLit, *ast.KeyValueExpr:
		return true
	case *ast.IndexExpr:
		return true // indexed storage / lookup result may be retained
	case *ast.UnaryExpr:
		return p.Op == token.AND // address taken: may be retained
	case *ast.SelectorExpr:
		return false // plain field read/write through the local
	}
	return false
}

// --- finding emission ---

func (a *analyzer) emit(frame *loopFrame, kind CaptureKind, pos token.Pos,
	vars []CapturedVar, selectors []string, localName string,
	localObj *ast.Object, pending bool, note string) {

	loopStmt := frame.stmt
	f := &Finding{
		Path:             a.meta.RelPath,
		Line:             a.fset.Position(pos).Line,
		LoopLine:         a.fset.Position(loopStmt.Pos()).Line,
		LoopKind:         frame.kind,
		CaptureKind:      kind,
		Vars:             vars,
		LocalName:        localName,
		localObj:         localObj,
		EnclosingFunc:    a.enclosingFuncName(),
		Snippet:          a.snippetAt(pos),
		VarSelectors:     dedupSelectors(selectors),
		ModulePath:       a.modulePath(),
		ModuleRoot:       a.moduleRoot(),
		ModuleGoVersion:  a.moduleGo(),
		BuildFloor:       a.buildFloor(),
		BuildConstraint:  a.meta.BuildRaw,
		EffectiveVersion: a.meta.Effective.String(),
		Semantics:        a.semantics,
		Effective:        a.meta.Effective,
		Note:             note,
	}

	key := f.Path + "|" + strconv.Itoa(f.Line) + "|" + string(kind) + "|" +
		strconv.Itoa(f.LoopLine) + "|" + varKey(vars)
	if a.seen == nil {
		a.seen = map[string]bool{}
	}
	if a.seen[key] {
		return
	}
	a.seen[key] = true

	if pending {
		frame.pending = append(frame.pending, f)
		return
	}
	a.findings = append(a.findings, f)
}

func (a *analyzer) enclosingFuncName() string {
	if len(a.namedFuncs) > 0 {
		return a.namedFuncs[len(a.namedFuncs)-1]
	}
	if len(a.funcStack) > 0 {
		return "(func literal)"
	}
	return "(file scope)"
}

func (a *analyzer) snippetAt(pos token.Pos) string {
	line := a.fset.Position(pos).Line
	lines := strings.Split(a.meta.Source, "\n")
	if line < 1 || line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}

func (a *analyzer) modulePath() string {
	if a.meta.Module != nil {
		return a.meta.Module.ImportPath
	}
	return ""
}

func (a *analyzer) moduleRoot() string {
	if a.meta.Module != nil {
		return a.meta.Module.Root
	}
	return ""
}

func (a *analyzer) moduleGo() string {
	if a.meta.Module != nil && !a.meta.Module.GoVersion.IsZero() {
		return a.meta.Module.GoVersion.String()
	}
	return "unknown"
}

func (a *analyzer) buildFloor() string {
	if a.meta.BuildFloor.IsZero() {
		return ""
	}
	return a.meta.BuildFloor.String()
}

func dedupSelectors(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func varKey(vars []CapturedVar) string {
	parts := make([]string, len(vars))
	for i, v := range vars {
		parts[i] = v.DeclRole + ":" + v.Name
	}
	return strings.Join(parts, ",")
}
