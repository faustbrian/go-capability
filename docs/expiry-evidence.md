# Authenticated historical expiry

`NewService` also implements the optional `ExpiryInspector` interface. Its
`InspectExpiry(ctx, proof, purpose, audience)` method returns an opaque
`AuthenticatedExpiry` only for an expired original proof authenticated under the
same configured issuer, resolver, trusted clock, skew and limits. It checks the
current signing-key policy and exact purpose/audience before consulting the
configured revocation authority and releasing historical metadata.

Ordinary `Service`, `Verify`, `Grant`, authorization and consumption contracts
are unchanged. In particular, ordinary verification still returns a zero grant
with `ErrExpired` and cannot authenticate a usable expired credential. The new
path reuses the same verification implementation without shifting time,
constructing a replacement verifier, signing, transferring or consuming proof.

The expiry value exposes copied `Payload`, `Header` and `EnvelopeDigest`
metadata for trusted native origin matching. It has no authorization,
consumption, renewal or conversion-to-`Grant` method, no public constructor, and
rejects implicit serialization. Its metadata is sensitive, not a public expired
response or proof that the current requester matches the signed workflow.

The optional PostgreSQL identity adapter's `ReadExpiredMagicLinkOrigin` adds the
existing exact durable issuer/payload/envelope/replay/supersession comparison and
returns an opaque `MagicLinkExpiredOrigin`. That native metadata still grants no
current authority. A callback must authenticate its original retained request,
browser/flow/callback binding, current authority and supersession state before
classifying an otherwise matching request as expired. Wrong scope, invalid
proof, missing provenance or withdrawn authority must not become an expired
response. No usable `Grant` can be reconstructed from the expiry projection.

Adoption requires publishing this additive root API and pinning it in the
optional identity adapter. Existing integrations need not select the new path.
