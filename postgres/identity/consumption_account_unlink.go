package identitycapability

import (
	"context"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// PrepareAccountUnlinkConsumption reauthenticates the original opaque proof for
// one canonical bare self-user unlink command, before native counter enrichment.
// The root constructor binds the complete account, session, expected versions,
// policy, command and provider-revocation choice. Only its exact original signed
// envelope is accepted under this issuer's configured verification policy.
// replayKeyVersion comes from trusted original issuance custody, not the current
// issuance default or a request. Original expiry and replay identity are retained.
//
// Preparation is read-only and bounded by PreparationTimeout and the earlier
// caller deadline. Concurrent calls borrow shared proof custody without signing,
// transferring, reserving, consuming or renewing it. The native unlink owner
// must still authenticate current primary/session/remaining-method authority and
// attach original issuance through AccountUnlinkUnitOfWork. The registered
// Participant consumes atomically with the protected mutation and all effects;
// this plan is neither unlink permission nor a commit receipt.
//
// Invalid composition returns InvalidInput; invalid, foreign or expired proof
// returns Forbidden; unavailable verification or panic returns Unavailable.
// Cancellation remains classified, errors are redacted and failures return zero.
func (i *Issuer) PrepareAccountUnlinkConsumption(ctx context.Context, command identity.Command, proof capability.Proof, replayKeyVersion uint32) (kernel.CapabilityPlan, error) {
	spec, ok := command.UnlinkAccount()
	if !ok || spec.Proof.EnvelopeDigest() == ([32]byte{}) {
		return kernel.CapabilityPlan{}, invalid()
	}
	return i.prepareConsumptionProfile(ctx, spec.Binding, spec.Proof.EnvelopeDigest(), proof, replayKeyVersion, "")
}
