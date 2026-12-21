package identitycapability

import (
	"context"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// PrepareOTPPasswordResetConsumption authenticates only the original hidden
// proof retained by a sealed joint email-code reset input or generated command.
// The exact OTPPasswordResetOperation, signed tenant, user, password resource,
// configured audience and one-use bound must match. Password or typed verifier,
// submitted email code and original browser remain in that command's custody;
// metadata-only, ordinary link/phone reset and alternate proof inputs cannot
// substitute for it.
//
// replayKeyVersion is trusted original issuance metadata, not a current default
// or request-selected version. The configured signature, time and revocation
// policy applies. Repeated preparation preserves original envelope, absolute
// expiry and replay identity without SQL, signing, transfer, reservation or use.
// Calls may overlap and are bounded by PreparationTimeout and earlier deadlines.
// Invalid composition returns InvalidInput; invalid proof/scope Forbidden;
// unavailable verification or collaborator panic Unavailable. Cancellation stays
// typed. Every failure returns a zero plan and redacted error.
//
// This is not code/browser verification or reset permission. The native owners
// must authenticate original durable issuance, full recovery scope and current
// account, credential and factor authority. The sole coordinator and existing
// capability participant must match durable provenance and consume capability
// and OTP with password replacement and required session effects in the same
// Work. Preparation neither enables the Kernel's closed native execution nor
// renews expired or terminal custody or establishes a transaction outcome.
func (i *Issuer) PrepareOTPPasswordResetConsumption(ctx context.Context, command identity.Command, replayKeyVersion uint32) (out kernel.CapabilityPlan, err error) {
	spec, metadata := command.OTPPasswordResetFeature()
	_, proof, _, _, custody := command.OTPPasswordResetCustody()
	if !metadata {
		spec, metadata = command.OTPPasswordResetInputFeature()
		_, proof, _, _, custody = command.OTPPasswordResetInputCustody()
	}
	op := identity.OTPPasswordResetOperation()
	if i == nil || i.service == nil || ctx == nil || i.keys[replayKeyVersion] == ([32]byte{}) || !metadata || !custody || spec.Operation != op || spec.Binding.ValidateFor(op) != nil {
		return out, invalid()
	}
	ctx, cancel := context.WithTimeout(ctx, i.timeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			out, err = kernel.CapabilityPlan{}, identity.UnavailableError{}
		}
	}()
	grant, err := i.verifyConsumptionProof(ctx, proof, capability.Purpose(op.OperationID))
	if err != nil {
		return out, err
	}
	payload := grant.Payload()
	if payload.Resource != "identity.password/"+spec.Binding.RecordID || payload.Tenant != string(spec.Binding.TenantID) || payload.Subject != string(spec.Binding.UserID) || payload.Bearer || payload.MaxUses != 1 || len(payload.Audiences) != 1 || payload.Audiences[0] != i.audience {
		return out, identity.ForbiddenError{}
	}
	out, err = i.grantPlan(spec.Binding, spec.Binding.UserID, grant, replayKeyVersion)
	if err != nil {
		return kernel.CapabilityPlan{}, err
	}
	if err = issuerContext(ctx); err != nil {
		return kernel.CapabilityPlan{}, err
	}
	return out, nil
}
