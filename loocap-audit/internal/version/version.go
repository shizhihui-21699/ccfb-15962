// Package version resolves the Go language version that is actually in effect
// for an individual .go file.
//
// Background. Starting with Go 1.22, loop variables are per-iteration
// variables (the old "loop variable capture" gotcha was fixed). Which
// semantics apply is decided per *module* by the go directive in go.mod,
// not by the toolchain version used to build the code. A repository may
// contain several modules, and files carrying a //go:build go1.xx
// constraint can in practice pin themselves to a different language
// baseline than the surrounding package.
//
// The effective version used by this tool is:
//
//	effective = max(module go directive, highest //go:build go1.xx floor)
//
// The module directive is the officially authoritative source. The build
// constraint is treated as a per-file floor because such a file is by
// construction only compiled when the language version it names (or a
// newer one) is available, which is exactly the "single file declares a
// different version" case the audit must handle. Both components are
// reported separately so a reviewer can disagree with the max() choice.
package version

import (
	"fmt"
	"strconv"
	"strings"
)

// Version is a parsed Go language version (major is always 1 for now).
type Version struct {
	Major int
	Minor int
}

// Parse parses strings such as "1.22", "go1.22.3", "1.21rc1" or "1.22.0".
// An empty string returns the zero Version and ok == false.
func Parse(s string) (Version, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "go")
	if s == "" {
		return Version{}, fmt.Errorf("empty version string")
	}
	// Strip pre-release / build suffixes: 1.22rc1, 1.21.0-20230801 ...
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return Version{}, fmt.Errorf("unrecognized version %q", s)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return Version{}, fmt.Errorf("bad major in %q: %w", s, err)
	}
	minor, err := strconv.Atoi(leadingDigits(parts[1]))
	if err != nil {
		return Version{}, fmt.Errorf("bad minor in %q: %w", s, err)
	}
	return Version{Major: major, Minor: minor}, nil
}

// leadingDigits returns the run of decimal digits at the front of s
// ("21rc1" -> "21"). Go version suffixes (rc, beta, alpha) attach
// directly to the minor number without a separator.
func leadingDigits(s string) string {
	for i, r := range s {
		if r < '0' || r > '9' {
			return s[:i]
		}
	}
	return s
}

// AtLeast reports whether v >= other.
func (v Version) AtLeast(other Version) bool {
	if v.Major != other.Major {
		return v.Major > other.Major
	}
	return v.Minor >= other.Minor
}

// IsZero reports whether no version information is available.
func (v Version) IsZero() bool {
	return v.Major == 0 && v.Minor == 0
}

func (v Version) String() string {
	if v.IsZero() {
		return "unknown"
	}
	return fmt.Sprintf("go%d.%d", v.Major, v.Minor)
}

// PerIterationLoops is the language version at which loop variables became
// per-iteration: Go 1.22.
var PerIterationLoops = Version{Major: 1, Minor: 22}
