package classify

import (
	"testing"

	"github.com/example/loocap-audit/internal/audit"
)

func TestIdentifierTokens(t *testing.T) {
	cases := map[string][]string{
		"TenantID":            {"tenant", "id"},
		"tenant_id":           {"tenant", "id"},
		"user_acl.go":         {"user", "acl", "go"},
		"CheckRBACPolicy":     {"check", "rbacpolicy"},
		"internal/authz/x.go": {"internal", "authz", "x", "go"},
	}
	for in, want := range cases {
		got := identifierTokens(in)
		if len(got) != len(want) {
			t.Errorf("%q -> %v, want %v", in, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%q -> %v, want %v", in, got, want)
				break
			}
		}
	}
}

func TestClassify(t *testing.T) {
	c := New(nil)
	cases := []struct {
		name string
		f    *audit.Finding
		want Relevance
		dom  string
	}{
		{
			"tenant var high",
			&audit.Finding{
				Vars:          []audit.CapturedVar{{Name: "tc", DeclRole: "range-value"}},
				VarSelectors:  []string{"tc.TenantID"},
				EnclosingFunc: "fanOut",
				Path:          "x.go",
			},
			RelevanceHigh, "tenant",
		},
		{
			"permission function",
			&audit.Finding{
				Vars:          []audit.CapturedVar{{Name: "v", DeclRole: "range-value"}},
				EnclosingFunc: "CheckRBACPolicy",
				Path:          "x.go",
			},
			RelevanceHigh, "permission",
		},
		{
			"generic index excluded",
			&audit.Finding{
				Vars:          []audit.CapturedVar{{Name: "i", DeclRole: "init-var"}},
				EnclosingFunc: "f",
				Path:          "x.go",
			},
			RelevanceNone, "",
		},
		{
			"resource path signal",
			&audit.Finding{
				Vars:          []audit.CapturedVar{{Name: "v", DeclRole: "range-value"}},
				EnclosingFunc: "f",
				Path:          "internal/buckets/assign.go",
			},
			RelevanceHigh, "resource",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := c.Classify(tc.f)
			if got.Relevance != tc.want {
				t.Errorf("relevance = %s, want %s (matched %v)", got.Relevance, tc.want, got.Matched)
			}
			if got.Domain != tc.dom {
				t.Errorf("domain = %q, want %q", got.Domain, tc.dom)
			}
		})
	}
}

func TestCustomVocabulary(t *testing.T) {
	c := New(&Vocabulary{
		Tenant:     []string{"workspace"},
		Permission: []string{"capability"},
		Resource:   []string{"ledger"},
		Excluded:   []string{"i"},
	})
	got := c.Classify(&audit.Finding{
		Vars:          []audit.CapturedVar{{Name: "workspaceID", DeclRole: "range-value"}},
		EnclosingFunc: "f",
		Path:          "x.go",
	})
	if got.Relevance != RelevanceHigh || got.Domain != "tenant" {
		t.Fatalf("custom vocab verdict = %+v", got)
	}
}
