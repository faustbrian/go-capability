# Contributing

## Before Editing

1. Read [`AGENTS.md`](AGENTS.md) and the affected package's docs.
2. Run the affected package's deterministic tests as described below.
3. Inspect direct consumers when changing a public or composition contract.
4. Preserve unrelated work and generated/corpus provenance.

## Changes

Keep commits focused and conventional. Update every affected changelog with
the behavior and migration impact. Public API changes require compatibility
evidence and documentation. Specification behavior requires a decision record,
fixture coverage, and interoperability evidence.

New direct dependencies and dependency updates must follow the
[dependency governance policy](AGENTS.md#dependencies-and-supply-chain). Package-local
update bots are forbidden; the root policy owns every module and action update.

Specification-backed changes must follow the
[specification governance contract](AGENTS.md#design), update
the affected stable decision entries, and complete the Specification Decisions
section of the pull request template. An unresolved interpretation or stale
source pin is release-blocking; peer behavior cannot silently select policy.
The [specification decision register](docs/specification-decisions.md) and its
machine conformance bindings must preserve superseded entries and add a new
history digest whenever a recorded decision changes.

Selected full/release mutation gates must finish with zero surviving viable
mutants; mutation is not an ordinary local or pull-request prerequisite.

Do not add package-local workflows, permanent replacements, machine-specific
paths, bypass flags, broad mutation exclusions, or aggregate quality metrics
that hide a failing package.

## Verification

Use Go 1.27.4 for verification; the module/API minimum remains Go 1.27.0.
An isolated checkout needs no sibling repositories or coordination goal files.
Begin with deterministic tests and one active target when its parser boundary
changes, using a disposable cache for each bounded session:

```bash
(
  GOCACHE="$(mktemp -d)"
  export GOCACHE
  trap 'rm -rf "${GOCACHE}"' EXIT
  GOWORK=off go test ./...
  GOWORK=off go test . -run '^$' -fuzz '^FuzzParseTokenIsBounded$' -fuzztime=2s -timeout=2m
)
```

Deterministic tests execute fuzz seeds/corpus, not active fuzzing. The direct
command above omits `integration` tests and does not qualify durable backends.
`scripts/check.sh` runs the same checks as CI: `go vet`, `go test -race` with
the `integration` tag, the glippy lint configured in `.glippy.toml`,
govulncheck and gosec, for the root and `postgres/identity` modules. Tool
versions are pinned in `tools/go.mod`, so the Go toolchain is the only
prerequisite. Run one step with `scripts/check.sh test` (or `vet`, `lint`,
`vuln`, `gosec`). `API_BASE=<commit> scripts/check.sh api` fails on
incompatible API changes since that commit; CI runs it against the pull
request's base. The `integration` tests need disposable PostgreSQL and Valkey
servers in `POSTGRES_URL`, `IDENTITY_CAPABILITY_TEST_DSN` (an `identity_test`
database) and `VALKEY_ADDR`; CI provides them as service containers.

CI also runs the owned protocol guards, which need Go and Python 3:
`scripts/check-clean-consumer.sh`, `scripts/check-conformance.sh` (seven
native vector, canonicalization, URL-refusal, atomic replay, revocation and
Python-token tests, plus the seven-source/eleven-decision inventory guards)
and `python3 scripts/check-interoperability.py`, and a 10000x fuzz smoke for
each fuzz target. Report unavailable or failing commands.

glippy accepts the existing findings recorded in each module's
`.glippy-baseline.json`; new findings fail. Fix a finding, or suppress it
inline with `//glippy:ignore <rule> <reason>`. Regenerate a module's baseline
after fixing findings, from its directory, with:

```bash
GOWORK=off go tool -modfile=<repo>/tools/go.mod glippy lint --config=<repo>/.glippy.toml --generate-baseline=.glippy-baseline.json ./...
```

Secret scanning runs gitleaks with `.gitleaks.toml`. Reviewed false positives
go in `.gitleaksignore` as exact finding fingerprints.

## Adding A Module

Follow [repository structure policy](AGENTS.md#repository-structure). New modules
require an explicit purpose, ownership boundary, dependency review, full
quality gates, documentation, changelog, license, security policy and
compatibility plan.
