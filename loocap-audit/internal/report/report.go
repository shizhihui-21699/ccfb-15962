// Package report renders audit findings as JSON or terminal text, with an
// explicit explanation of the pre/post Go 1.22 behavior of each site.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/example/loocap-audit/internal/audit"
	"github.com/example/loocap-audit/internal/classify"
)

// Entry is one finding plus its domain-impact verdict.
type Entry struct {
	*audit.Finding
	Impact classify.Impact `json:"impact"`
	// Behavior explains what the code does under each binding regime.
	Behavior Behavior `json:"behavior"`
}

// Behavior states the two regimes concretely for the capture kind.
type Behavior struct {
	Shared       string `json:"shared_semantics"`
	PerIteration string `json:"per_iteration_semantics"`
	Diverges     bool   `json:"diverges"`
}

// ModuleSummary aggregates findings per discovered module.
type ModuleSummary struct {
	Path           string `json:"module_path"`
	Root           string `json:"module_root"`
	GoDirective    string `json:"go_directive"`
	Files          int    `json:"files_audited"`
	TotalFindings  int    `json:"total_findings"`
	TenantFindings int    `json:"tenant_relevant_findings"`
	Semantics      string `json:"semantics_baseline"`
}

// Report is the full output document.
type Report struct {
	Root      string          `json:"root"`
	Generated string          `json:"generated_by"`
	Modules   []ModuleSummary `json:"modules"`
	Entries   []Entry         `json:"findings"`
	Scans     []ScanError     `json:"scan_errors,omitempty"`
	Counts    Counts          `json:"counts"`
}

// ScanError records a file that could not be parsed.
type ScanError struct {
	Path string `json:"path"`
	Err  string `json:"error"`
}

// Counts summarizes the finding population.
type Counts struct {
	FilesScanned    int `json:"files_scanned"`
	FilesWithIssues int `json:"files_with_findings"`
	Total           int `json:"total_findings"`
	SharedSemantics int `json:"shared_semantics_findings"`
	PerIteration    int `json:"per_iteration_findings"`
	UnknownVersion  int `json:"unknown_version_findings"`
	TenantRelevant  int `json:"tenant_relevant_findings"`
	HighRelevance   int `json:"high_relevance_findings"`
}

// Builder accumulates findings and renders them.
type Builder struct {
	root       string
	classifier *classify.Classifier
	scans      []audit.FileScan
}

func NewBuilder(root string, c *classify.Classifier, scans []audit.FileScan) *Builder {
	return &Builder{root: root, classifier: c, scans: scans}
}

// Build assembles the report. tenantOnly filters out findings whose impact
// relevance is low/none.
func (b *Builder) Build(findings []*audit.Finding, tenantOnly bool) *Report {
	r := &Report{Root: b.root, Generated: "loocap-audit"}

	fileSeen := map[string]bool{}
	for _, s := range b.scans {
		if s.Err != nil {
			r.Scans = append(r.Scans, ScanError{Path: s.Meta.RelPath, Err: s.Err.Error()})
			continue
		}
		r.Counts.FilesScanned++
		fileSeen[s.Meta.RelPath] = true
	}

	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Line < findings[j].Line
	})

	filesWith := map[string]bool{}
	for _, f := range findings {
		impact := b.classifier.Classify(f)
		if tenantOnly && (impact.Relevance == classify.RelevanceLow ||
			impact.Relevance == classify.RelevanceNone) {
			continue
		}
		entry := Entry{
			Finding:  f,
			Impact:   impact,
			Behavior: behaviorFor(f),
		}
		r.Entries = append(r.Entries, entry)
		filesWith[f.Path] = true
	}

	r.Counts.Total = len(r.Entries)
	r.Counts.FilesWithIssues = len(filesWith)
	for _, e := range r.Entries {
		switch e.Semantics {
		case audit.SemanticsShared:
			r.Counts.SharedSemantics++
		case audit.SemanticsPerIteration:
			r.Counts.PerIteration++
		default:
			r.Counts.UnknownVersion++
		}
		if e.Impact.Relevance == classify.RelevanceHigh ||
			e.Impact.Relevance == classify.RelevanceMedium {
			r.Counts.TenantRelevant++
		}
		if e.Impact.Relevance == classify.RelevanceHigh {
			r.Counts.HighRelevance++
		}
	}

	// Build per-module summaries.
	r.Modules = r.Modules[:0]
	for _, s := range b.scans {
		if s.Err != nil {
			continue
		}
		key := moduleKey(s.Meta)
		var sum *ModuleSummary
		for i := range r.Modules {
			if moduleSummaryKey(&r.Modules[i]) == key {
				sum = &r.Modules[i]
				break
			}
		}
		if sum == nil {
			r.Modules = append(r.Modules, ModuleSummary{
				Path:        modulePathOf(s.Meta),
				Root:        moduleRootOf(s.Meta),
				GoDirective: directiveOf(s.Meta),
				Semantics:   string(audit.SemanticsFor(s.Meta.Effective)),
			})
			sum = &r.Modules[len(r.Modules)-1]
		}
		sum.Files++
	}
	for i := range r.Entries {
		e := &r.Entries[i]
		for j := range r.Modules {
			m := &r.Modules[j]
			if m.Root == e.ModuleRoot && m.Path == e.ModulePath {
				m.TotalFindings++
				if e.Impact.Relevance == classify.RelevanceHigh ||
					e.Impact.Relevance == classify.RelevanceMedium {
					m.TenantFindings++
				}
			}
		}
	}
	return r
}

func moduleKey(m audit.FileMeta) string {
	if m.Module == nil {
		return "<no-module>"
	}
	return m.Module.Root
}

func modulePathOf(m audit.FileMeta) string {
	if m.Module == nil {
		return ""
	}
	return m.Module.ImportPath
}

func moduleRootOf(m audit.FileMeta) string {
	if m.Module == nil {
		return ""
	}
	return m.Module.Root
}

func moduleSummaryKey(m *ModuleSummary) string {
	if m.Root == "" {
		return "<no-module>"
	}
	return m.Root
}

func directiveOf(m audit.FileMeta) string {
	if m.Module != nil && m.Module.GoDirective != "" {
		return m.Module.GoDirective
	}
	return "unknown"
}

// behaviorFor renders the concrete pre/post 1.22 outcome.
func behaviorFor(f *audit.Finding) Behavior {
	vars := make([]string, len(f.Vars))
	for i, v := range f.Vars {
		vars[i] = v.Name
	}
	names := strings.Join(vars, ", ")
	b := Behavior{Diverges: true}

	switch f.CaptureKind {
	case audit.CaptureGoroutineClosure:
		b.Shared = fmt.Sprintf(
			"all goroutines share one %s; goroutines started in earlier iterations observe its final iteration value (or a racing intermediate value)",
			names)
		b.PerIteration = fmt.Sprintf(
			"each iteration has its own %s; every goroutine observes the value of the iteration that launched it", names)
	case audit.CaptureDeferClosure:
		b.Shared = fmt.Sprintf(
			"all deferred calls share one %s and read its final-iteration value when the function returns", names)
		b.PerIteration = fmt.Sprintf(
			"each deferred call reads the %s value captured at the iteration that registered it", names)
	case audit.CaptureStoredClosure, audit.CaptureClosureArgument:
		b.Shared = fmt.Sprintf(
			"every stored/registered closure shares one %s; invoking them after the loop sees the final iteration value",
			names)
		b.PerIteration = fmt.Sprintf(
			"each closure keeps the %s value of the iteration that created it; callbacks for different tenants no longer alias",
			names)
	case audit.CaptureAddressStorage:
		b.Shared = fmt.Sprintf(
			"every stored pointer aliases the same %s; the slice/map ends with N identical pointers to the final value",
			names)
		b.PerIteration = fmt.Sprintf(
			"each pointer references a distinct per-iteration %s; stored entries keep their own tenant's value", names)
	case audit.CaptureAddressArgument:
		b.Shared = fmt.Sprintf(
			"the callee receives a pointer to the shared %s and may later read the final iteration's value", names)
		b.PerIteration = fmt.Sprintf(
			"the callee receives a pointer to this iteration's %s only", names)
	case audit.CaptureMethodValue:
		b.Shared = fmt.Sprintf(
			"the method value carries the shared receiver %s; with a pointer receiver all copies point at the final iteration",
			names)
		b.PerIteration = fmt.Sprintf(
			"the method value binds this iteration's receiver; requires a pointer receiver to actually diverge")
	case audit.CaptureMethodCallAsync:
		b.Shared = fmt.Sprintf(
			"go/defer call with shared receiver %s; a pointer receiver observes the final iteration", names)
		b.PerIteration = fmt.Sprintf(
			"receiver is per-iteration; no cross-iteration aliasing (pointer receiver case only)")
	default:
		b.Diverges = false
	}
	return b
}

// WriteJSON emits the machine-readable report.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
