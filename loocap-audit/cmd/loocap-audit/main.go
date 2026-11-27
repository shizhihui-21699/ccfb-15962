// Command loocap-audit audits loop-variable captures against the Go
// language version actually in effect for each file, surfacing closures
// whose behavior changes at the Go 1.22 per-iteration boundary and that
// touch tenant identity, permission decisions or resource ownership.
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/example/loocap-audit/internal/audit"
	"github.com/example/loocap-audit/internal/classify"
	"github.com/example/loocap-audit/internal/report"
)

func main() {
	var (
		root          = flag.String("root", ".", "repository root to scan")
		jsonOut       = flag.Bool("json", false, "emit JSON instead of terminal text")
		tenantOnly    = flag.Bool("tenant-only", false, "show only findings relevant to tenant/permission/resource concepts")
		includeTests  = flag.Bool("tests", false, "include *_test.go files")
		skipGenerated = flag.Bool("skip-generated", true, "skip files marked 'Code generated ... DO NOT EDIT.'")
		semFilter     = flag.String("semantics", "all", "filter findings: all | shared | per-iteration | unknown")
		outFile       = flag.String("o", "", "write the report to this file instead of stdout")
		failOn        = flag.String("fail-on", "never", "exit code 3 when findings exist: never | tenant | any")
	)
	flag.Parse()

	findings, scans, err := audit.ScanRepository(*root, audit.Options{
		IncludeTests:  *includeTests,
		SkipGenerated: *skipGenerated,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "loocap-audit: scan failed: %v\n", err)
		os.Exit(2)
	}

	findings = filterSemantics(findings, *semFilter)
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Line < findings[j].Line
	})

	builder := report.NewBuilder(*root, classify.New(nil), scans)
	rep := builder.Build(findings, *tenantOnly)

	w := os.Stdout
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "loocap-audit: cannot open output: %v\n", err)
			os.Exit(2)
		}
		defer f.Close()
		w = f
	}
	if *jsonOut {
		if err := rep.WriteJSON(w); err != nil {
			fmt.Fprintf(os.Stderr, "loocap-audit: write failed: %v\n", err)
			os.Exit(2)
		}
	} else if err := rep.WriteText(w); err != nil {
		fmt.Fprintf(os.Stderr, "loocap-audit: write failed: %v\n", err)
		os.Exit(2)
	}

	switch *failOn {
	case "any":
		if rep.Counts.Total > 0 {
			os.Exit(3)
		}
	case "tenant":
		if rep.Counts.TenantRelevant > 0 {
			os.Exit(3)
		}
	case "never":
	default:
		fmt.Fprintf(os.Stderr, "loocap-audit: unknown -fail-on value %q\n", *failOn)
		os.Exit(2)
	}
}

func filterSemantics(in []*audit.Finding, mode string) []*audit.Finding {
	if mode == "all" {
		return in
	}
	var want audit.Semantics
	switch mode {
	case "shared":
		want = audit.SemanticsShared
	case "per-iteration":
		want = audit.SemanticsPerIteration
	case "unknown":
		want = audit.SemanticsUnknown
	default:
		fmt.Fprintf(os.Stderr, "loocap-audit: unknown -semantics value %q\n", mode)
		os.Exit(2)
	}
	var out []*audit.Finding
	for _, f := range in {
		if f.Semantics == want {
			out = append(out, f)
		}
	}
	return out
}
