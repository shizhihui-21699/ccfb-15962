package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/example/loocap-audit/internal/audit"
	"github.com/example/loocap-audit/internal/classify"
)

// WriteText renders a reviewer-friendly report to w.
func (r *Report) WriteText(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "loocap-audit report — root: %s\n", r.Root)
	fmt.Fprintf(&b, "files scanned: %d, files with findings: %d\n\n",
		r.Counts.FilesScanned, r.Counts.FilesWithIssues)

	if len(r.Modules) > 0 {
		b.WriteString("modules:\n")
		for _, m := range r.Modules {
			label := m.Path
			if label == "" {
				label = "(no module path)"
			}
			fmt.Fprintf(&b, "  - %s  go=%s  baseline=%s  files=%d  findings=%d (tenant-relevant %d)\n",
				label, orUnknown(m.GoDirective), m.Semantics,
				m.Files, m.TotalFindings, m.TenantFindings)
		}
		b.WriteString("\n")
	}

	if len(r.Entries) == 0 {
		b.WriteString("no loop-variable capture sites found.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}

	current := ""
	for _, e := range r.Entries {
		if e.Path != current {
			current = e.Path
			fmt.Fprintf(&b, "\n%s\n", current)
			fmt.Fprintf(&b, "  module: %s  go directive: %s  build floor: %s  effective: %s  semantics: %s\n",
				orEmpty(e.ModulePath), orUnknown(e.ModuleGoVersion),
				orDash(e.BuildFloor), e.EffectiveVersion, e.Semantics)
			if e.BuildConstraint != "" {
				fmt.Fprintf(&b, "  constraint: %s\n", e.BuildConstraint)
			}
		}
		b.WriteString(renderEntry(&e))
	}

	b.WriteString("\nsummary:\n")
	fmt.Fprintf(&b, "  total findings:              %d\n", r.Counts.Total)
	fmt.Fprintf(&b, "  pre-1.22 shared semantics:   %d\n", r.Counts.SharedSemantics)
	fmt.Fprintf(&b, "  1.22+ per-iteration:         %d\n", r.Counts.PerIteration)
	if r.Counts.UnknownVersion > 0 {
		fmt.Fprintf(&b, "  unknown version:             %d\n", r.Counts.UnknownVersion)
	}
	fmt.Fprintf(&b, "  tenant-relevant (high+med):  %d\n", r.Counts.TenantRelevant)
	fmt.Fprintf(&b, "  high relevance:              %d\n", r.Counts.HighRelevance)

	_, err := io.WriteString(w, b.String())
	return err
}

func renderEntry(e *Entry) string {
	var b strings.Builder
	rel := relevanceLabel(e.Impact.Relevance)
	domain := e.Impact.Domain
	if domain == "" {
		domain = "-"
	}
	fmt.Fprintf(&b, "  [%s] %s:%d  loop @%d (%s)  impact=%s domain=%s\n",
		e.CaptureKind, e.Path, e.Line, e.LoopLine, e.LoopKind,
		rel, domain)
	fmt.Fprintf(&b, "      in %s  vars: %s\n", e.EnclosingFunc, renderVars(e.Finding))
	fmt.Fprintf(&b, "      > %s\n", e.Snippet)
	if e.LocalName != "" {
		fmt.Fprintf(&b, "      parked in iteration-local: %s (emitted only because it escapes the iteration)\n",
			e.LocalName)
	}
	if len(e.VarSelectors) > 0 {
		fmt.Fprintf(&b, "      fields read: %s\n", strings.Join(e.VarSelectors, ", "))
	}
	if e.Note != "" {
		fmt.Fprintf(&b, "      note: %s\n", e.Note)
	}
	if len(e.Impact.Reasons) > 0 {
		fmt.Fprintf(&b, "      relevance evidence: %s\n", strings.Join(e.Impact.Reasons, "; "))
	}
	fmt.Fprintf(&b, "      before 1.22: %s\n", e.Behavior.Shared)
	fmt.Fprintf(&b, "      1.22 onward: %s\n", e.Behavior.PerIteration)
	return b.String()
}

func renderVars(f *audit.Finding) string {
	parts := make([]string, len(f.Vars))
	for i, v := range f.Vars {
		parts[i] = fmt.Sprintf("%s(%s)", v.Name, v.DeclRole)
	}
	return strings.Join(parts, ", ")
}

func relevanceLabel(r classify.Relevance) string {
	switch r {
	case classify.RelevanceHigh:
		return "HIGH"
	case classify.RelevanceMedium:
		return "MED"
	case classify.RelevanceNone:
		return "none"
	default:
		return "low"
	}
}

func orUnknown(s string) string {
	if s == "" || s == "unknown" {
		return "unknown"
	}
	return s
}

func orEmpty(s string) string {
	if s == "" {
		return "(no module)"
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
