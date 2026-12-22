# Expired MagicLink origin metadata

`Issuer.ReadExpiredMagicLinkOrigin(ctx, pool, proof)` returns a sealed
`MagicLinkExpiredOrigin` after authenticated expiry and the existing exact
durable original-issuance match. `Payload`, `Header`, `EnvelopeDigest`,
`OriginalCommandID`, `ReplayKeyVersion` and `Superseded` expose copied historical
metadata only. There is no `Grant`, use plan, raw token, session or callback
permission in the result. Zero values contain no metadata; formatting redacts
it and implicit JSON/text export fails.

The reader shares the original verifier, key/revocation policy, clock/skew,
timeout, original query, payload/envelope matching, retained replay derivation
and supersession checks. No schema, query text, key derivation, issuance,
consumption or recovery policy changes. Original `ReadMagicLinkOrigin`, generic
origin readers and ordinary `Verify` retain their existing fail-closed behavior.

This is a trusted native composition seam, not a public expiry oracle. The
consumer must reconstruct and authenticate its exact original request,
tenant/recipient, browser flow and callback and check current authority before
selecting any credential-free expired response. Superseded, foreign, invalid or
otherwise ineligible requests remain denied. Historical provenance does not
prove current eligibility, non-consumption or the request's commit outcome.

Calls borrow the configured primary pool and opaque proof without transfer or
mutation. Verification/storage availability errors are redacted; cancellation
wins and failures return zero metadata. The new optional core expiry API must
be published and pinned before standalone adoption of this adapter.
