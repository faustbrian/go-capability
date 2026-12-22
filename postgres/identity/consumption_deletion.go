package identitycapability

import (
	"context"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// PrepareDeletionConsumption reauthenticates the original opaque proof for an
// exact typed deletion-confirmation command. The command constructor binds the
// retained grant to the complete original request intent. Another valid signed
// envelope cannot substitute for that grant. replayKeyVersion is the trusted
// retained issuance version, never a current default or caller-selected key.
//
// This concurrent-safe read-only phase uses the issuer's configured verification
// policy and bounded timeout without transferring, signing, renewing, reserving
// or consuming proof custody. It returns unchanged original replay metadata,
// not authentication or deletion authority. The native owner must authenticate
// committed original issuance and enforce current original-request/session
// eligibility and exclusive primary expiry, then consume once atomically with
// the pending-deletion transition in the sole coordinator Work.
//
// Invalid composition returns InvalidInput; invalid, foreign or expired proof
// returns Forbidden; unavailable verification or collaborator panic returns
// Unavailable. Cancellation remains classified; failure returns a zero plan.
func (i *Issuer) PrepareDeletionConsumption(ctx context.Context, command identity.Command, proof capability.Proof, replayKeyVersion uint32) (out kernel.CapabilityPlan, err error) {
	spec, ok := command.ConfirmDeletion()
	if !ok || spec.Grant.EnvelopeDigest() == ([32]byte{}) {
		return out, invalid()
	}
	return i.prepareConsumption(ctx, spec.Binding, spec.Grant.EnvelopeDigest(), proof, replayKeyVersion)
}
