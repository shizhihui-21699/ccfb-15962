package version

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// Module describes one Go module discovered in the repository.
type Module struct {
	// Root is the absolute directory containing go.mod.
	Root string
	// ImportPath is the module path declared in go.mod (may be empty).
	ImportPath string
	// GoVersion is the language version from the go directive. The zero
	// value means the directive is missing.
	GoVersion Version
	// GoDirective is the raw go directive text, for the report.
	GoDirective string
}

// ModuleIndex maps every directory under the scanned roots to the nearest
// enclosing module (nearest go.mod wins, matching Go's own rule).
type ModuleIndex struct {
	modules []Module
}

// BuildModuleIndex walks root and indexes every go.mod found. Vendor trees
// and VCS directories are skipped: vendored dependencies are third-party
// code whose semantics are fixed by their own go.mod and are not audit
// targets.
func BuildModuleIndex(root string) (*ModuleIndex, error) {
	idx := &ModuleIndex{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		name := d.Name()
		if name == ".git" || name == "vendor" || name == "node_modules" {
			return filepath.SkipDir
		}
		goMod := filepath.Join(path, "go.mod")
		if _, statErr := os.Stat(goMod); statErr == nil {
			m, parseErr := parseGoMod(goMod)
			if parseErr != nil {
				return parseErr
			}
			m.Root = path
			idx.modules = append(idx.modules, m)
			// Nested modules are legal: keep descending so the inner
			// go.mod is indexed too. ModuleFor resolves a directory to
			// the deepest enclosing module.
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return idx, nil
}

// ModuleFor returns the module containing dir, or nil when no go.mod was
// found above it. When modules nest (unusual but legal), the deepest match
// wins.
func (idx *ModuleIndex) ModuleFor(dir string) *Module {
	var best *Module
	bestLen := -1
	for i := range idx.modules {
		m := &idx.modules[i]
		if dir == m.Root || strings.HasPrefix(dir, m.Root+string(filepath.Separator)) {
			if len(m.Root) > bestLen {
				best = m
				bestLen = len(m.Root)
			}
		}
	}
	return best
}

// Modules returns all discovered modules, sorted by root path.
func (idx *ModuleIndex) Modules() []Module {
	out := make([]Module, len(idx.modules))
	copy(out, idx.modules)
	// Simple deterministic ordering.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1].Root > out[j].Root; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

func parseGoMod(path string) (Module, error) {
	var m Module
	f, err := os.Open(path)
	if err != nil {
		return m, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	inBlock := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// Strip // comments (go.mod has no quoted slashes in directives
		// we care about).
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "module") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				m.ImportPath = fields[1]
			}
			continue
		}
		if line == "(" {
			inBlock = true
			continue
		}
		if line == ")" {
			inBlock = false
			continue
		}
		if strings.HasPrefix(line, "go ") || (inBlock && strings.HasPrefix(line, "go ")) {
			directive := strings.TrimSpace(strings.TrimPrefix(line, "go"))
			m.GoDirective = directive
			if v, perr := Parse(directive); perr == nil {
				m.GoVersion = v
			}
		}
	}
	return m, scanner.Err()
}
