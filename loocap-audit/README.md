# loocap-audit

A static audit tool for the Go loop-variable semantics change that landed
in Go 1.22. It finds closures and pointer storage that capture loop
variables, decides — **per file** — whether the file runs under the old
shared-variable or the new per-iteration semantics, and flags the sites
that can cross tenant, permission or resource-ownership boundaries in a
multi-tenant SaaS codebase.

## Why this exists

Before Go 1.22 every iteration of a loop reused one set of variables. A
goroutine, deferred call or stored closure that captured a loop variable
observed whatever value the variable held when the callback finally ran —
usually the last iteration. Code that *relied* on this bug and code that
was silently broken by it look identical.

Go 1.22 made loop variables per-iteration. Which semantics apply is
chosen by the **`go` directive in `go.mod`**, not by the compiler
version, so a monorepo with several modules — or single files carrying
`//go:build go1.xx` constraints — can execute the same source under two
different semantics in two services. This tool makes the effective
version of every file explicit and reports the behavioral delta at each
capture site.

## What it detects

| Capture kind             | Example                                   |
|--------------------------|-------------------------------------------|
| `goroutine-closure`      | `go func(){ use(v) }()`                   |
| `defer-closure`          | `defer func(){ use(v) }()`                |
| `stored-closure`         | closure assigned/returned/composited/sent|
| `closure-argument`       | closure passed as a callback argument     |
| `address-storage`        | `&v` (or `&v.Field`) stored in a slice/map/outer var, including via `append` |
| `address-argument`       | `&v` passed to an ordinary call           |
| `method-value`           | `v.M` used as a value, pointer receiver only |
| `method-call-async`      | `go v.M()` / `defer v.M()`, pointer receiver only |

Both loop families are handled with their different declaration rules:

- **three-clause** `for i := 0; …` — only the init short declaration's
  variables are loop-owned; a pre-declared variable in `for …; …; i++`
  is not.
- **range** `for k, v := range …` — only the `:=` form introduces
  loop-owned variables; the `=` form targets pre-declared variables with
  ordinary scope semantics and is ignored.

## What it deliberately does not report

- **The copy idiom.** `tc := tc` inside the loop body declares a new
  iteration-local object; the closure captures that object, not the loop
  variable. Scope resolution makes the distinction exact.
- **Synchronous IIFEs.** `func(){ … }()` invoked before the iteration
  advances behaves identically under both regimes.
- **Contained local pointers.** `local := &tc` whose every use stays
  within the iteration (field reads only) is suppressed; the same local
  stored into an outer slice/map is still reported.
- **Value-receiver method values/calls**, which copy the receiver at use
  time and do not alias the loop variable. Requires `go/types`; when type
  checking fails the tool skips method findings rather than guess.
- **Plain field reads** (`g.Resource`), which never escape by themselves.

## Effective-version resolution

For each file the tool computes:

```
effective = max(module go directive, highest //go:build go1.xx floor)
```

- The module `go` directive is the authoritative language-level selector.
- Build-constraint floors handle the "single file declares a different
  version" case. Boolean expressions are evaluated properly:
  `A && B → max`, `A || B → min`, `!A → ignored` (a ceiling, not a
  floor). Both the modern `//go:build` and legacy `// +build` syntaxes
  are understood.
- Both components appear in every finding, so a reviewer can audit the
  `max()` choice rather than trust it. Files outside any module are
  labeled `unknown` instead of being guessed.

The binding boundary is `go1.22`: below it findings are labeled
`shared`, at/above it `per-iteration`. Findings are emitted under both
labels — the same source line in two modules then shows up once per
regime, which is the cross-service comparison the audit is built around.

## Tenant-impact classification

Each finding is scored `high` / `medium` / `low` / `none` from
identifiers, captured field selectors, enclosing function names and file
paths, against an overridable vocabulary of tenant identity
(`tenant`, `org`, `workspace`, `subject`, …), permission
(`rbac`, `policy`, `scope`, `token`, …) and resource ownership
(`bucket`, `object`, `repository`, …) terms. Generic indices
(`i`, `idx`, …) are excluded. Pass `-tenant-only` to triage down to the
findings that can cross tenancy boundaries.

## Usage

```sh
# build
go build ./cmd/loocap-audit

# full text report over a repository
loocap-audit -root /path/to/repo

# machine-readable output, tenant-relevant sites only
loocap-audit -root /path/to/repo -json -tenant-only -o report.json

# only files still on pre-1.22 semantics
loocap-audit -root /path/to/repo -semantics shared

# CI gate: exit 3 when tenant-relevant findings exist
loocap-audit -root /path/to/repo -tenant-only -fail-on tenant
```

Flags: `-json`, `-tenant-only`, `-tests`, `-skip-generated`,
`-semantics all|shared|per-iteration|unknown`, `-fail-on never|tenant|any`,
`-o file`.

## Layout

```
cmd/loocap-audit      CLI
internal/version      go.mod parsing, build-constraint floor, effective version
internal/typeinfo     best-effort go/types checking (field vs method)
internal/audit        AST capture analysis and false-positive suppression
internal/classify     tenant/permission/resource relevance heuristics
internal/report       text + JSON rendering with pre/post behavior text
testdata/             two modules (go 1.21 vs go 1.22) sharing one source
                      tree plus build-constrained and orphan files
```

## Known limitations

- Type checking uses the standard-library importer; packages whose full
  dependency graph is unavailable still get the syntactic analysis, but
  method-value findings are withheld for them.
- Relevance classification is heuristic vocabulary matching, not data
  flow — it tells you where tenancy concepts appear, it does not prove a
  value reaches an authorization decision.
- The build-constraint floor is treated as a per-file language version.
  Officially the `go` directive alone selects loop semantics; the floor
  is a conservative modeling of files that can only compile on newer
  toolchains, and both inputs are reported for manual review.
