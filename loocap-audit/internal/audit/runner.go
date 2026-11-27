package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/example/loocap-audit/internal/typeinfo"
	"github.com/example/loocap-audit/internal/version"
)

// Options controls a repository scan.
type Options struct {
	// IncludeTests analyzes *_test.go files as well.
	IncludeTests bool
	// SkipGenerated skips files carrying the standard
	// "Code generated ... DO NOT EDIT." header.
	SkipGenerated bool
	// ExtraSkipDirs are directory names skipped in addition to the
	// built-in set (.git, vendor, node_modules).
	ExtraSkipDirs map[string]bool
}

// FileScan is the analysis result for one file.
type FileScan struct {
	Meta     FileMeta
	Findings []*Finding
	Err      error
	// TypeCheckErrors records non-fatal go/types failures for the report.
	TypeCheckErrors []string
}

// parsedFile holds a parsed file alongside its resolved metadata.
type parsedFile struct {
	meta FileMeta
	file *ast.File
}

// ScanRepository walks root, resolves modules, type-checks each package
// and analyzes every Go file. The returned findings carry semantics labels
// based on each file's effective language version.
func ScanRepository(root string, opts Options) ([]*Finding, []FileScan, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, err
	}
	index, err := version.BuildModuleIndex(root)
	if err != nil {
		return nil, nil, err
	}
	fset := token.NewFileSet()

	// Group parsed files by package directory so go/types sees a whole
	// package, which is its unit of checking.
	groups := map[string][]parsedFile{}
	var groupOrder []string
	var scans []FileScan
	scanByPath := map[string]*FileScan{}

	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "node_modules" || opts.ExtraSkipDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		if !opts.IncludeTests && strings.HasSuffix(path, "_test.go") {
			return nil
		}

		meta := resolveMeta(path, root, index)
		sourceBytes, readErr := os.ReadFile(path)
		if readErr != nil {
			scans = append(scans, FileScan{Meta: meta, Err: readErr})
			return nil
		}
		source := string(sourceBytes)
		meta.Source = source
		ResolveBuildFloor(&meta, source)

		scan := FileScan{Meta: meta}
		scans = append(scans, scan)
		scanByPath[path] = &scans[len(scans)-1]

		if opts.SkipGenerated && isGenerated(source) {
			return nil
		}

		// The analyzer depends on go/parser's scope resolution
		// (Ident.Obj), which is on by default. AllErrors keeps partial
		// ASTs available when a file does not fully parse.
		file, perr := parser.ParseFile(fset, path, source, parser.ParseComments|parser.AllErrors)
		if file == nil {
			scan.Err = perr
			return nil
		}

		dir := filepath.Dir(path)
		if _, seen := groups[dir]; !seen {
			groupOrder = append(groupOrder, dir)
		}
		groups[dir] = append(groups[dir], parsedFile{meta: meta, file: file})
		return nil
	})
	if walkErr != nil {
		return nil, nil, walkErr
	}

	var all []*Finding
	for _, dir := range groupOrder {
		group := groups[dir]
		astFiles := make([]*ast.File, len(group))
		pkgPath := dir
		if len(group) > 0 && group[0].file.Name != nil {
			pkgPath = filepath.Join(dir, group[0].file.Name.Name)
		}
		for i, pf := range group {
			astFiles[i] = pf.file
		}

		info, tcErrs := typeinfo.Check(fset, pkgPath, astFiles)
		for _, pf := range group {
			scan := scanByPath[pf.meta.AbsPath]
			for _, e := range tcErrs {
				scan.TypeCheckErrors = append(scan.TypeCheckErrors, e.Error())
			}
			findings := Analyze(fset, pf.file, pf.meta, info)
			scan.Findings = findings
			all = append(all, findings...)
		}
	}
	return all, scans, nil
}

func resolveMeta(path, root string, index *version.ModuleIndex) FileMeta {
	dir := filepath.Dir(path)
	meta := FileMeta{AbsPath: path}
	if rel, err := filepath.Rel(root, path); err == nil {
		meta.RelPath = rel
	} else {
		meta.RelPath = path
	}
	if m := index.ModuleFor(dir); m != nil {
		meta.Module = m
	}
	return meta
}

// ResolveBuildFloor parses build constraints from source and finalizes the
// effective version: max(module directive, build floor).
func ResolveBuildFloor(meta *FileMeta, source string) {
	floor, raw := version.BuildFloor(source)
	meta.BuildFloor = floor
	meta.BuildRaw = raw

	effective := version.Version{}
	if meta.Module != nil {
		effective = meta.Module.GoVersion
	}
	if !floor.IsZero() && floor.AtLeast(effective) {
		effective = floor
	}
	meta.Effective = effective
}

// isGenerated implements the conventional generated-file marker from
// https://go.dev/s/generatedcode.
func isGenerated(source string) bool {
	head := source
	if len(head) > 2000 {
		head = head[:2000]
	}
	for _, line := range strings.Split(head, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") {
			break
		}
		if strings.Contains(trimmed, "Code generated") &&
			strings.Contains(trimmed, "DO NOT EDIT") {
			return true
		}
	}
	return false
}
