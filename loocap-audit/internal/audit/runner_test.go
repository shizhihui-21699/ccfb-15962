package audit

import (
	"os"
	"path/filepath"
	"testing"
)

// TestScanRepositoryEndToEnd builds a two-module tree on disk and checks
// that the same capture source is labeled shared under a go1.21 module
// and per-iteration under a go1.22 module, including the build-floor
// lifting of a single constrained file.
func TestScanRepositoryEndToEnd(t *testing.T) {
	root := t.TempDir()

	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mod121 := "module example.com/old\n\ngo 1.21\n"
	mod122 := "module example.com/new\n\ngo 1.22\n"
	write("old/go.mod", mod121)
	write("new/go.mod", mod122)

	captureSrc := "package p\n\nfunc f(ids []string) {\n" +
		"\tfor _, id := range ids {\n" +
		"\t\tgo func() { _ = id }()\n" +
		"\t}\n}\n"
	write("old/p/a.go", captureSrc)
	write("new/p/a.go", captureSrc)

	// A go1.22-constrained file inside the old module.
	constrained := "//go:build go1.22\n\npackage p\n\n" +
		"func g(ids []string) {\n" +
		"\tfor _, id := range ids {\n" +
		"\t\tgo func() { _ = id }()\n" +
		"\t}\n}\n"
	write("old/p/b_go122.go", constrained)

	findings, scans, err := ScanRepository(root, Options{SkipGenerated: true})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(scans) != 3 {
		t.Fatalf("want 3 file scans, got %d", len(scans))
	}

	byPath := map[string]*Finding{}
	for _, f := range findings {
		byPath[f.Path] = f
	}

	old, ok := byPath[filepath.Join("old", "p", "a.go")]
	if !ok {
		t.Fatal("missing finding for old/p/a.go")
	}
	if old.Semantics != SemanticsShared {
		t.Errorf("old module semantics = %s, want shared", old.Semantics)
	}
	if old.EffectiveVersion != "go1.21" {
		t.Errorf("old effective = %s, want go1.21", old.EffectiveVersion)
	}

	newF, ok := byPath[filepath.Join("new", "p", "a.go")]
	if !ok {
		t.Fatal("missing finding for new/p/a.go")
	}
	if newF.Semantics != SemanticsPerIteration {
		t.Errorf("new module semantics = %s, want per-iteration", newF.Semantics)
	}

	lifted, ok := byPath[filepath.Join("old", "p", "b_go122.go")]
	if !ok {
		t.Fatal("missing finding for constrained file")
	}
	if lifted.Semantics != SemanticsPerIteration {
		t.Errorf("constrained file semantics = %s, want per-iteration via build floor", lifted.Semantics)
	}
	if lifted.BuildFloor != "go1.22" {
		t.Errorf("build floor = %q, want go1.22", lifted.BuildFloor)
	}
}

func TestScanRepositoryNoModuleIsUnknown(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("orphan/x.go", "package x\n\nfunc f(ids []string) {\n"+
		"\tfor _, id := range ids { go func() { _ = id }() }\n}\n")

	findings, _, err := ScanRepository(root, Options{})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
	if findings[0].Semantics != SemanticsUnknown {
		t.Errorf("orphan semantics = %s, want unknown", findings[0].Semantics)
	}
}
