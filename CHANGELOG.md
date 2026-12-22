# Changelog

All notable changes follow [Keep a Changelog](https://keepachangelog.com/) and
the module follows semantic versioning.

## 2.1.0 - 2026-10-22

### Changed

- Publish the current source and documentation with a fresh immutable tag.

## [Unreleased]

### Added

- Add idempotent `Proof.Destroy` for local secret erasure after canceled
  consumers, invalidating aliases without transport or authority consumption.
  An already-admitted transfer retains its callback and deferred erasure.

- Inspect authenticated expired capability metadata through an explicit,
  non-authorizing API. Ordinary verification retains its fail-closed behavior
  and never returns a grant for expired material.

### Changed

- Run CI with this repository's own `scripts/check.sh` and standard tools
  pinned in `tools/go.mod`: `go vet`, race-enabled tests, glippy, govulncheck,
  gosec, gitleaks and apidiff, with PostgreSQL and Valkey as service
  containers. The repository no longer depends on go-library-tools;
  `.golib.yaml`, `modules.json`, `packages.json`, the Makefiles, the cspell
  setup, the API baselines and the `.verification` evidence are removed.

### Documentation

- Refresh the specification authority review: record RFC 8259 Erratum 9095,
  RFC 3986 Erratum 9147 and the rejection of RFC 9110 Errata 9162 and 9164
  as behavior-neutral, with no decision or conformance-binding changes.

### Security

- Select Go 1.27.4 for verification and runtime builds to include the
  `net/http` fix for GO-2026-6859 and the earlier `crypto/x509` fix for
  GO-2026-6809. Consumers must also build with a patched Go toolchain.

### Added

- Add opaque identity proof custody, exact purpose/reference contracts and a
  configured service over the existing capability protocol. Pin the trusted
  issuer explicitly for both issuance and verification; verification does not
  consume one-time authority. Transfer clears shared custody once, and command
  digests bind exact original token bytes without revealing them.
- Expose immutable authenticated envelope digests for original command and
  recovery correlation, without replacing signature or current authority checks.

### Documentation

- Clarify explicit issuer/key trust, borrowed collaborators, parsing versus
  authorization/consumption, store-clock precision and unknown outcomes.
- Document HTTP pre-authentication body work, process-local admission/lifecycle,
  durable owner/migration boundaries and synthetic test/benchmark limitations.

## [2.0.1] - 2026-10-07

### Changed

- Refresh the shared CI workflow while retaining the v2 public API, runtime
  dependencies, and configured tooling.

### Fixed

- Use the patched TOML parser in Cspell's development dependency graph to
  prevent quadratic parsing of untrusted TOML tooling configuration.

## [2.0.0] - 2026-10-05

### Fixed

- Reject expired PostgreSQL consumption before any quota write using its
  transaction clock. A skew-accepted identical grant cannot regain allowance
  from an expired or cleaned row; genuinely future-expiry replacement of an
  expired row retains its established renewal behavior.

- Sanitize wrapped replay-policy errors returned by `Grant.Consume`, preserving
  `errors.Is` policy and safe context classifications without exposing store
  diagnostics or arbitrary causes. Bare policy sentinels retain their identity;
  callers inspecting the original wrapped store error must use the stable
  classifications instead. Use accounting and unknown-outcome behavior are
  unchanged; direct adapter errors remain caller-owned.

### Changed

- Use the root `github.com/faustbrian/go-capability/v2` module and all seven
  package imports for the intentionally breaking major adoption. Retain both
  deprecated facades and the unchanged v1 token wire. Consumers must migrate
  imports together with explicit issuer/key ownership, issuer-scoped replay
  and persistence migration, finite memory limits and safe error categories.
  Establish a new v2 exported-API baseline. Local consumer rehearsal uses a
  disposable replacement; release qualification requires a separate clean
  public consumer without replacements or workspace assistance.

- Align CAPABILITY-DEC-008 and CAPABILITY-DEC-009 with finite memory admission,
  safe capacity classification and explicit revocation-writer error ownership;
  retain their prior decisions in the history.
  CAPABILITY-DEC-008 sha256:91cf9947d66ba1104672959458381135bc76806ff30de79e8edb75b63ea64b0a
  CAPABILITY-DEC-009 sha256:a59ebb80f0a6f22db885258b1ce30173d3ba237443816e0a768114e0f2f6f7e8

- Bound both process-local memory paths by finite record-count and owned
  retained-string budgets, defaulting to 10,000 records and 4 MiB per store.
  Add explicit positive-limit constructors; share one allowance across all
  five revocation maps without eviction. Cleanup releases removed replay
  admission, while duplicates and monotonic cutoff updates remain successful
  at capacity. Bound input strings before hashing and clone admitted keys.
  This major-version behavior requires explicit administrative insertion-error
  handling and application-owned cleanup/overload policy; signatures of the
  original constructors remain unchanged.

- Preserve sanitized `ErrCapacity` through `Grant.Consume` as known no-consume
  policy rather than an unknown commit outcome. Custom adapters must assert
  that classification only before committing a use; arbitrary diagnostics and
  causes remain discarded. Revocation-query failures still fail verification
  closed as `ErrRevocationUnknown`.

- Align CAPABILITY-DEC-008 with issuer-scoped replay, explicit migration and
  the still-open aggregate memory bound; preserve its superseded decision.
  CAPABILITY-DEC-008 sha256:c52bd015b8580939acdd4e948d207792883daf4f6c58fedf17316f0cc4bb94e9

- Key bounded consumption by authenticated issuer and capability ID across
  core, both memory paths, PostgreSQL and Valkey. Require issuer in direct
  consumption requests, explicit caller-owned PostgreSQL schema-v2 backfill,
  and mandatory Valkey legacy-owner configuration preserving its exact old key
  and quota. This major contract requires fencing all old writers: prove one
  legacy issuer or retire old grants before activation; no implicit owner or
  live quota reset is supported.

- Require explicit trusted issuer selection in core and both HTTP verification
  paths, trusted issuer ownership on resolved keys and `KeySet` entries, and
  exact attempted-use issuer authorization. Missing issuer configuration no
  longer defaults to token authority. This intentionally breaking major
  contract requires consumer migration; token serialization and globally unique
  key IDs remain unchanged. This issuer-selection step preceded the separate
  issuer-scoped consumption and migration changes described above.

- Update PostgreSQL interoperability to pgx 5.11.0, including Go 1.27
  `database/sql` scanning and driver codec fixes. Callers configuring a
  pgx-backed database should review its libpq-compatible DSN parsing
  changes; capability storage semantics and database ownership are unchanged.

### Maintenance

- Upgrade the Valkey integration-test client to v1.0.78; production adapters
  retain their caller-owned `Evaler` boundary. The upstream optional
  connection-lifetime retention defect remains pre-existing and unresolved.
- Adopt the immutable shared CI workflow while retaining checksum-verified
  go-library-tools v1.6.2.

## [1.1.0] - 2026-09-10

### Added

- Add `adapters/http` and `adapters/memory` as the target-oriented HTTP and
  process-local state paths while preserving the complete released behavior.

### Changed

- Deprecate `caphttp` and `memory` in favor of their additive successors while
  retaining the legacy packages' distinct named-type and reflection identities,
  error behavior, defaults, ownership, concurrency, and context interoperability.
  PostgreSQL and Valkey remain at their domain-owned paths.
- Adopt the checksum-verified `go-library-tools` v1.6.2 contract and immutable
  reusable workflow for current release and module-selection validation.

- Adopt the checksum-verified `go-library-tools` v1.4.0 CLI and immutable
  W14-enforcement workflow as the final authoritative tooling identity.
- Require the local `make ci` contract to validate declared specification
  authorities online before running the complete module gate.

- Publish schema-v2 cohesion metadata for capability issuance, verification,
  HTTP composition, replay and revocation state, and durable storage adapters.
- Adopt the checksum-verified `go-library-tools` v1.3.0 CLI, expose the local
  `make cohesion` gate, and pin reusable-workflow cohesion enforcement to its
  final immutable revision.

- Adopt the pinned `go-library-tools` v1.2.0 CLI and reusable workflow so CI
  enforces specification decisions, conformance bindings, source monitoring,
  and change control while retaining package-owned policy and verification
  evidence.

### Documentation

- Record RFC 9110 Erratum 9164 as behavior-neutral for the capability HTTP
  adapter and preserve the existing decisions and conformance bindings.
- Record RFC 9110 Erratum 9162 as behavior-neutral for capability v1 and its
  HTTP adapter, with no decision or conformance-binding changes.

- Link consumers to the immutable v1.3.0 Golib ecosystem index and Service edge
  package-family guidance.

- Replace the archived monorepo link with package-owned documentation.
- Add machine-validated source monitoring, conformance bindings, change
  control, and append-only history for the [capability specification decision
  register](docs/specification-decisions.md). The recorded choices preserve
  existing capability-v1 behavior.

### Specification Decisions

- CAPABILITY-DEC-001 sha256:1107fd84dbd9852b589f4b12a1351aed9b5e74191b854e777223800fb96c9cef
- CAPABILITY-DEC-002 sha256:d456c41ac0360f68c49735a010fc92792d7dc736f5c1eb769ec3a6e5c766706d
- CAPABILITY-DEC-003 sha256:516adafa8914f8d8a0df34e3e463b0c205cdcfe40b5f76dc5cc6fe04ed1602a4
- CAPABILITY-DEC-004 sha256:fb77e88e5663fdbb9dc2d791ed363c91284bdd375aae3bc0f129c91d85d4a6c7
- CAPABILITY-DEC-005 sha256:e273f0a3be717a603ab549112ca6a17b4dddf63aa9822ea439512044d7eaa334
- CAPABILITY-DEC-006 sha256:eb9a9c432b3f6077538ec0df68d9f774587eea8ec5c03855e3d815d436e9fef7
- CAPABILITY-DEC-007 sha256:490891032e747f235527996acc36073b4a75115e5c37ae22ba7a925d30959e81
- CAPABILITY-DEC-008 sha256:b9f2c3c55dd271192f3b33581c9bd51542c0b04e30671b397f4503690c342468
- CAPABILITY-DEC-009 sha256:827d866d641c94c5f8238ada6aa89ecacaf883596c040b29dda676f85da54106
- CAPABILITY-DEC-010 sha256:69e3e668def16e00dd7cf0ed4ef345a71b5f8b38805d0e15c891a1da6767f926
- CAPABILITY-DEC-011 sha256:ccbb5b4d4206f52b03b96fb73ba1ee792ec83f9afbd48bce25edc20905e05d14

## [1.0.0] - 2026-08-25

### Changed

- Exclude intentional nested modules from root local-proxy archives so local,
  bootstrap, CI, and public module checksums describe the same source
  boundary.

- Track the pinned documentation-tool lockfile so clean CI checkouts install
  the exact validated cspell dependency.

- Reconcile standalone dependency checksums against deterministic current
  module archives so CI, local verification, and release consumers resolve
  identical content.

- Harden standalone documentation validation with deterministic spelling and
  link checks, package-specific documentation gates, and repository-local
  contributor guidance.

### Documentation

- Link the package README to package-owned documentation.

### Added

- Auditable capability-v1 specification decisions, expanded RFC provenance,
  and one conformance gate linking every protocol choice to executable
  evidence.

- Canonical versioned capability payloads with explicit issuer, audience,
  subject or bearer mode, resource, operation, time, ID, tenant, correlation,
  bounded use, and caveat semantics.
- HMAC-SHA-256 and Ed25519 signing with protected algorithm/key identifiers,
  immutable rotation key sets, bounded remote resolution, lifecycle policy,
  and downgrade rejection.
- Deterministic absolute and explicitly relative signed URLs covering method,
  authority, path, allowlisted query parameters, expiration, and optional body
  digests while rejecting ambiguous or smuggled representations.
- Separate parsing, verification, authorization, replay consumption, and
  revocation contracts with process-local, PostgreSQL, and Valkey atomic
  consumption adapters.
- Live PostgreSQL and Valkey integration coverage for replay durability across
  client recreation, with required services declared in the module manifest.
- Secret-safe failure categories that discard arbitrary provider and adapter
  causes while preserving cancellation and deadline classification.
- Explicit `net/http` middleware and HTTP-client integration that keeps
  application authorization and consumption visible.
- Threat model, protocol, proxy, replay, revocation, migration, adoption,
  failure-mode, and FAQ documentation.

### Changed

- Publish the module from its standalone `github.com/faustbrian/go-capability` identity while preserving its documented API and behavior.
- Invalid-profile verification now isolates every required URL-profile field,
  preventing logical-condition mutations from surviving through timeouts.
- Verification now preserves trusted unknown-key and algorithm-mismatch policy
  failures through bounded resolver layers while continuing to redact private
  resolver diagnostics.
- Durable replay integration now proves acknowledged consumption survives an
  abrupt caller-process exit in both PostgreSQL and Valkey deployments.

[Unreleased]: https://github.com/faustbrian/go-capability/compare/v2.0.1...HEAD
[2.0.1]: https://github.com/faustbrian/go-capability/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/faustbrian/go-capability/compare/v1.1.1...v2.0.0
[1.1.0]: https://github.com/faustbrian/go-capability/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/faustbrian/go-capability/releases/tag/v1.0.0
