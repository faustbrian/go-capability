# Native deletion confirmation consumption

`Issuer.PrepareDeletionConsumption(ctx, command, proof, replayKeyVersion)`
authenticates the original opaque confirmation proof for an exact typed
`identity.Command` created by `identity.NewDeletionConfirmCommand`. The command's
retained grant pins the original envelope and the complete original request
through its sole `deletion_intent` caveat. The signed purpose stays
`identity.deletion.confirm`; tenant, user, resource, audience and one-use scope
remain those of the original issuer.

Supply the original retained replay-key version, not the current default or a
client-selected key. Repeated preparation and key rotation preserve the same
capability ID, original fingerprint, expiry and replay metadata. Missing or
substituted proofs return no usable plan. The call borrows proof custody and
does not sign, reveal, transfer, reserve, consume or renew it, open a transaction,
or change the identity's deletion state.

This is bounded read-only preparation, not current authentication, deletion
admission or a committed consumption result. The native deletion owner must
authenticate the committed original request and issuance, recheck the original
request/session/authority/policy and legal-hold versions, and atomically consume
the original grant with its pending-deletion transition in the sole coordinator
Work. Exclusive primary expiry is enforced there; preparation retains the
issuer's existing configured verification/skew policy without adding another
clock or replay authority.

The command API and native Kernel deletion profile must be available together
before adopting this adapter. Existing generic issuer preparation and existing
identifier/privacy consumption contracts remain unchanged.
