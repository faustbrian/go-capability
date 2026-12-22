# Exact original One Tap callback-grant retirement

The registered native owner authenticates the committed provider-disable
generation and the original sealed provider/configuration epoch before grant
retirement. Inside that same Apply, obtain the non-bearer locator from
`Work.OneTapOriginRetirementGrant`, then pass it to
`RetireOneTapOriginGrant` with the original Work, owner and command. Propagate
every error so the coordinator aborts all provisional effects together.

Only `identity.oauth.onetap-callback` is accepted. The existing one-use row
owner matches tenant, original Start command, flow, purpose, replay-key version,
replay digest, capability ID, proof fingerprint, original expiry and one-use
limit. Unused issued/reserved grants become revoked. Known consumed/revoked
and other terminal rows retain their state and all original reservation,
issuance and deadline metadata. An absent row never proves settlement.

`ConfirmOneTapOriginGrantTerminal` uses the same registered retirement scope and
original locator. It is read-only and takes no row lock; active, absent or
mismatched grants deny. It can confirm terminal state before sealed Start
ciphertext erasure, but does not itself prove that erasure occurred.

Neither function accepts callback credentials or proof, verifies a new grant,
renews an expired deadline, issues a session, calls a provider, acknowledges a
cascade or owns a separate transaction/retry ledger. The original native
coordinator remains the command/replay/commit owner. OAuth proxy retirement
retains its separate typed scope and original two-purpose restriction.

The public-coordinator integration witness uses actual native capability
issuance and retained One Tap Start history, then registered retirement Work,
foreign-input denials, exact command replay and terminal confirmation.
Browser/provider admission and prior disable authentication are explicit trusted
fixture seams; this is not a full One Tap authentication or cascade witness.
