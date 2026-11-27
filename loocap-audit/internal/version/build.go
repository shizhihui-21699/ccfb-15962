package version

import (
	"strings"
)

// BuildFloor extracts the minimum Go language version a file is buildable
// under from its build constraints.
//
// Two syntaxes are understood:
//
//   - //go:build expr   (Go 1.17+ boolean expressions)
//   - // +build tags     (legacy syntax: spaces = OR, commas = AND)
//
// A go1.xx tag is a version requirement. The floor of a boolean expression
// is computed as:
//
//	tag go1.xx      -> 1.xx
//	A && B          -> max(floor(A), floor(B))   both requirements hold
//	A || B          -> min(floor(A), floor(B))   either branch may build
//	!A              -> ignored (it is a ceiling, not a floor)
//
// The second return value is the raw constraint text for the report.
func BuildFloor(source string) (Version, string) {
	var raws []string
	var floors []Version

	for _, line := range linesBeforePackage(source) {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "//go:build"):
			expr := strings.TrimSpace(strings.TrimPrefix(trimmed, "//go:build"))
			raws = append(raws, "//go:build "+expr)
			if f, ok := evalBuildExpr(expr); ok {
				floors = append(floors, f)
			}
		case strings.HasPrefix(trimmed, "// +build"), strings.HasPrefix(trimmed, "//+build"):
			expr := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(trimmed, "//"), " "))
			expr = strings.TrimSpace(strings.TrimPrefix(expr, "+build"))
			raws = append(raws, "// +build "+expr)
			if f, ok := evalLegacyBuildLine(strings.TrimSpace(expr)); ok {
				floors = append(floors, f)
			}
		}
	}

	// Multiple constraint lines are ANDed together: take the highest floor.
	var floor Version
	for _, f := range floors {
		if f.AtLeast(floor) {
			floor = f
		}
	}
	return floor, strings.Join(raws, "  ")
}

// linesBeforePackage returns the source lines preceding the package clause.
// Build constraints only have meaning there.
func linesBeforePackage(source string) []string {
	var out []string
	for _, line := range strings.Split(source, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "package ") {
			break
		}
		out = append(out, line)
	}
	return out
}

// --- //go:build expression parser (hand-rolled recursive descent) ---

type buildExprParser struct {
	tokens []string
	pos    int
}

func tokenizeBuildExpr(s string) []string {
	s = strings.ReplaceAll(s, "(", " ( ")
	s = strings.ReplaceAll(s, ")", " ) ")
	s = strings.ReplaceAll(s, "&&", " && ")
	s = strings.ReplaceAll(s, "||", " || ")
	s = strings.ReplaceAll(s, "!", " ! ")
	return strings.Fields(s)
}

// evalBuildExpr returns the version floor of the expression. ok is false
// when the expression contains no positive go1.xx requirement.
func evalBuildExpr(expr string) (Version, bool) {
	p := &buildExprParser{tokens: tokenizeBuildExpr(expr)}
	return p.parseOr()
}

func (p *buildExprParser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}

func (p *buildExprParser) parseOr() (Version, bool) {
	left, okL := p.parseAnd()
	for p.peek() == "||" {
		p.pos++
		right, okR := p.parseAnd()
		switch {
		case okL && okR:
			// OR: the guaranteed floor is the smaller one.
			if right.AtLeast(left) {
				// keep left
			} else {
				left = right
			}
		case okR:
			left, okL = right, true
		}
	}
	return left, okL
}

func (p *buildExprParser) parseAnd() (Version, bool) {
	left, okL := p.parseUnary()
	for p.peek() == "&&" {
		p.pos++
		right, okR := p.parseUnary()
		switch {
		case okL && okR:
			if right.AtLeast(left) {
				left = right
			}
		case okR:
			left, okL = right, true
		}
	}
	return left, okL
}

func (p *buildExprParser) parseUnary() (Version, bool) {
	if p.peek() == "!" {
		p.pos++
		_, _ = p.parseUnary() // negated requirements are ceilings; discard
		return Version{}, false
	}
	if p.peek() == "(" {
		p.pos++
		v, ok := p.parseOr()
		if p.peek() == ")" {
			p.pos++
		}
		return v, ok
	}
	tok := p.peek()
	p.pos++
	if strings.HasPrefix(tok, "go1.") {
		if v, err := Parse(tok); err == nil {
			return v, true
		}
	}
	return Version{}, false
}

// --- legacy // +build syntax ---

func evalLegacyBuildLine(line string) (Version, bool) {
	// Whitespace separates OR options; each option is a comma-separated
	// AND list of tags.
	var orFloors []Version
	any := false
	for _, option := range strings.Fields(line) {
		var andFloor Version
		andOK := false
		for _, tag := range strings.Split(option, ",") {
			tag = strings.TrimSpace(tag)
			if strings.HasPrefix(tag, "!") {
				continue // negated tag: ceiling, ignore
			}
			if strings.HasPrefix(tag, "go1.") {
				if v, err := Parse(tag); err == nil {
					if !andOK || v.AtLeast(andFloor) {
						andFloor = v
					}
					andOK = true
				}
			}
		}
		if andOK {
			orFloors = append(orFloors, andFloor)
			any = true
		}
	}
	if !any {
		return Version{}, false
	}
	// OR of the options: the floor guaranteed on every branch is the min.
	floor := orFloors[0]
	for _, f := range orFloors[1:] {
		if floor.AtLeast(f) {
			floor = f
		}
	}
	return floor, true
}
