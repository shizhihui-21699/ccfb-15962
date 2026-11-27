// Package classify tags audit findings with their likely impact on
// tenant identity, permission decisions or resource ownership. The audit
// itself is purely syntactic; this layer applies domain heuristics so a
// reviewer can triage thousands of generic captures down to the handful
// that can cross tenancy boundaries.
//
// All keyword lists are exported and overridable: SaaS vendors name their
// domain objects differently (org, workspace, account, ...) and the
// default vocabulary cannot anticipate every codebase.
package classify

import (
	"strings"

	"github.com/example/loocap-audit/internal/audit"
)

// Relevance levels, strongest first.
type Relevance string

const (
	RelevanceHigh   Relevance = "high"   // variable/field directly names a tenancy concept
	RelevanceMedium Relevance = "medium" // enclosing function or file is tenancy-related
	RelevanceLow    Relevance = "low"    // generic loop var, no tenancy signal
	RelevanceNone   Relevance = "none"   // explicitly excluded name (i/j/k/idx ...)
)

// Vocabulary is the keyword set used by the classifier. Matching is
// case-insensitive substring matching against snake_case or CamelCase
// identifiers split into word tokens.
type Vocabulary struct {
	// Tenant identity concepts: which tenant the work belongs to.
	Tenant []string
	// Permission / authorization concepts: what the tenant may do.
	Permission []string
	// Resource ownership concepts: whose data is touched.
	Resource []string
	// Generic loop indices that can never carry tenant meaning.
	Excluded []string
}

// DefaultVocabulary covers common SaaS naming conventions.
func DefaultVocabulary() *Vocabulary {
	return &Vocabulary{
		Tenant: []string{
			"tenant", "tenancy", "org", "organization", "workspace",
			"account", "customer", "customerid", "owner", "ownerid",
			"domain", "instance", "site", "team", "group", "namespace",
			"project", "issuer", "sub", "subject", "principal",
		},
		Permission: []string{
			"permission", "permissions", "perm", "role", "roles", "rbac",
			"auth", "authz", "acl", "policy", "policies", "grant", "grants",
			"entitlement", "scope", "scopes", "access", "credential",
			"token", "apikey", "secret", "session",
		},
		Resource: []string{
			"resource", "bucket", "object", "key", "file", "document",
			"record", "dataset", "table", "partition", "shard", "queue",
			"topic", "subscription", "database", "schema", "registry",
			"repository", "repo", "asset", "item", "order", "invoice",
			"subscriptionid", "deployment",
		},
		Excluded: []string{
			"i", "j", "k", "n", "idx", "index", "pos", "cnt", "count",
			"ii", "kk",
		},
	}
}

// Impact is the classifier verdict for one finding.
type Impact struct {
	Relevance Relevance `json:"relevance"`
	// Domain is tenant | permission | resource, when relevance != low/none.
	Domain string `json:"domain,omitempty"`
	// Matched lists the concrete keyword hits that drove the verdict.
	Matched []string `json:"matched,omitempty"`
	// Reasons explains where the hits came from (variable, field, function, path).
	Reasons []string `json:"reason,omitempty"`
}

// Classifier scores findings with a fixed or customized vocabulary.
type Classifier struct {
	vocab *Vocabulary
}

func New(v *Vocabulary) *Classifier {
	if v == nil {
		v = DefaultVocabulary()
	}
	return &Classifier{vocab: v}
}

// Classify evaluates one finding.
func (c *Classifier) Classify(f *audit.Finding) Impact {
	impact := Impact{Relevance: RelevanceLow}

	// 1. Variable names and captured field selectors are the strongest
	//    signal: the value itself carries tenancy meaning.
	for _, v := range f.Vars {
		tokens := identifierTokens(v.Name)
		if hasAny(tokens, c.vocab.Excluded) && len(tokens) == 1 {
			impact.Relevance = RelevanceNone
			continue
		}
		c.matchTokens(tokens, "variable "+v.Name, &impact)
	}
	for _, sel := range f.VarSelectors {
		c.matchTokens(identifierTokens(sel), "field "+sel, &impact)
	}

	// 2. Enclosing function name: the callback participates in auth logic.
	if f.EnclosingFunc != "" {
		c.matchTokens(identifierTokens(f.EnclosingFunc),
			"function "+f.EnclosingFunc, &impact)
	}

	// 3. File path: e.g. internal/authz/tenant_middleware.go.
	c.matchTokens(identifierTokens(f.Path), "path "+f.Path, &impact)

	// A bare generic index gets "none"; everything else without a hit
	// stays "low" so --tenant-only never shows it but full runs do.
	if impact.Relevance == RelevanceLow && impact.Domain == "" {
		for _, v := range f.Vars {
			tokens := identifierTokens(v.Name)
			if len(tokens) == 1 && hasAny(tokens, c.vocab.Excluded) {
				impact.Relevance = RelevanceNone
			}
		}
	}
	if impact.Relevance == RelevanceLow && impact.Domain != "" {
		impact.Relevance = RelevanceMedium
	}
	return impact
}

func (c *Classifier) matchTokens(tokens []string, where string, impact *Impact) {
	joined := strings.ToLower(strings.Join(tokens, ""))
	check := func(list []string, domain string) {
		for _, kw := range list {
			// Match either a full word token or a substring of the joined
			// identifier (tenantID -> "tenantid" contains "tenantid").
			kwLower := strings.ToLower(kw)
			tokenHit := false
			for _, t := range tokens {
				if strings.ToLower(t) == kwLower {
					tokenHit = true
					break
				}
			}
			if tokenHit || strings.Contains(joined, kwLower) {
				impact.Matched = append(impact.Matched, kw)
				impact.Reasons = append(impact.Reasons, where+" ~= "+kw)
				if impact.Relevance != RelevanceHigh {
					impact.Relevance = RelevanceHigh
				}
				if impact.Domain == "" {
					impact.Domain = domain
				}
			}
		}
	}
	check(c.vocab.Tenant, "tenant")
	check(c.vocab.Permission, "permission")
	check(c.vocab.Resource, "resource")
}

// identifierTokens splits Go identifiers and file paths into comparable
// word tokens: TenantID -> [tenant id], user_acl.go -> [user, acl, go].
func identifierTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		switch {
		case r == '_' || r == '/' || r == '.' || r == '-' || r == '*':
			flush()
		case isUpper(r):
			// Boundary before an uppercase rune when the previous char is
			// lowercase/digit (tenantID -> tenant, I...D handled below).
			if i > 0 && (isLower(runes[i-1]) || isDigit(runes[i-1])) {
				flush()
			}
			cur.WriteRune(toLowerRune(r))
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return tokens
}

func hasAny(tokens []string, list []string) bool {
	set := map[string]bool{}
	for _, t := range tokens {
		set[t] = true
	}
	for _, kw := range list {
		if set[strings.ToLower(kw)] {
			return true
		}
	}
	return false
}

func isUpper(r rune) bool { return r >= 'A' && r <= 'Z' }
func isLower(r rune) bool { return r >= 'a' && r <= 'z' }
func isDigit(r rune) bool { return r >= '0' && r <= '9' }
func toLowerRune(r rune) rune {
	if isUpper(r) {
		return r + ('a' - 'A')
	}
	return r
}
