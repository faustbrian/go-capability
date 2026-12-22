# Original current-address change proof

`Issuer.PrepareCurrentAddressChangeConsumption` is a narrow read-only bridge to
the existing one-use capability participant. It does not consume a proof, mutate
an address, acknowledge delivery or enable the native email continuation.

The original request uses Kernel
`identity.email.change-request.current-address-v1`. Its signed grant has purpose
`identity.email.change-request` and the existing Kernel
`management-current-address-v1` caveat grammar. Its resource is the original
verified primary address, not the pending candidate. New-address
`identity.identifier.verify`, OTP and OneTap purposes remain distinct.

The native email owner first authenticates the original encrypted request and
durable issuance origin. It constructs immutable comparison context using:

```go
scope, err := identitycapability.NewCurrentAddressChangeConsumptionScope(
    originalRequestID, originalVerifiedPrimary, originalIntentDigest,
)
```

`originalVerifiedPrimary` is the actual original `kernel.RecipientRecord`, not a
refreshed snapshot. `originalIntentDigest` is the native owner's retained full
candidate/callback/initiating-proof commitment, not caller clearance. The pure
constructor does not authenticate these values or grant permission.

The native owner then prepares only the self-user
`identity.email.change-request.current-confirm-v1` continuation. Its command is
distinct from original issuance and targets the server-selected pending
candidate. Pass the original authenticated envelope fingerprint and durable
replay-key version, even after the active key changes:

```go
plan, err := issuer.PrepareCurrentAddressChangeConsumption(
    ctx, continuationBinding, originalProof, originalEnvelope,
    originalReplayKeyVersion, scope,
)
```

The bridge performs the existing configured verification exactly once and
compares original tenant, user, old resource, request correlation, exact
identifier/verification/security versions and full candidate intent. It rejects
unknown metadata and alternate operation/schema/profile. Skew never extends the
original exclusive expiry. The returned plan preserves original purpose,
envelope, expiry and keyed replay identity; it has no proof bytes or current
authority. Copies of scope own no resources and redact implicit diagnostics.
Concurrent calls borrow proof custody; cancellation and the issuer's timeout
bound execution. Failure returns a zero plan with stable redacted errors.

The existing native coordinator and capability participant must still match
durable issuance, authenticate current account/session/recent-proof/factor/risk
authority and consume the original grant atomically with the protected email
transition. Scanner-safe validation, original-key replay/conflict, new-address
issuance and eventual primary replacement belong to that native continuation.
No new store, raw transaction, generic public consumption helper, token format or
cryptographic primitive is introduced here. Existing identifier verification,
OTP and OneTap wrappers retain their original semantics.
