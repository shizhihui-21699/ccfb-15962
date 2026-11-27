package version

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseGoMod(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "go.mod")
	content := "module example.com/thing // comment\n\ngo 1.22\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := parseGoMod(path)
	if err != nil {
		t.Fatal(err)
	}
	if m.ImportPath != "example.com/thing" {
		t.Errorf("module path = %q", m.ImportPath)
	}
	if m.GoVersion != (Version{1, 22}) {
		t.Errorf("go version = %v", m.GoVersion)
	}
	if m.GoDirective != "1.22" {
		t.Errorf("raw directive = %q", m.GoDirective)
	}
}

func TestModuleIndexDeepestWins(t *testing.T) {
	root := t.TempDir()
	outer := filepath.Join(root, "outer")
	inner := filepath.Join(outer, "inner")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	writeMod := func(dir, path, ver string) {
		if err := os.WriteFile(filepath.Join(dir, "go.mod"),
			[]byte("module "+path+"\n\ngo "+ver+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeMod(outer, "example.com/outer", "1.21")
	writeMod(inner, "example.com/inner", "1.22")

	idx, err := BuildModuleIndex(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := idx.ModuleFor(inner); got == nil || got.ImportPath != "example.com/inner" {
		t.Fatalf("deepest module = %+v", got)
	}
	if got := idx.ModuleFor(outer); got == nil || got.ImportPath != "example.com/outer" {
		t.Fatalf("outer module = %+v", got)
	}
}
