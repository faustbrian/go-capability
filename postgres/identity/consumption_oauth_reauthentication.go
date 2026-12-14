package identitycapability

import (
	"context"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
)

const oauthReauthenticationCallbackPurpose capability.Purpose = "identity.oauth.reauthentication-callback"

// PrepareOAuthReauthenticationConsumption authenticates original callback-state
// custody for the exact self-user identity.oauth.reauthentication-start.rp-v1
// start. Native authenticated custody supplies the original subject, tenant,
// transaction record, correlation and retained replayKeyVersion, never callback
// assertions or the current issuance default. The distinct non-bearer one-use
// purpose, trusted issuer and sole configured audience must match. Whole-second
// UTC validity is at most ten minutes; verification skew cannot extend it.
//
// Calls may overlap and borrow proof custody under PreparationTimeout and the
// earlier caller deadline. This read-only preparation does not sign, transfer,
// reserve, consume, perform SQL or grant callback, code-exchange, proof-issuance
// or session authority. The native owner must separately authenticate full
// original RP/browser/provider intent and current policy. Existing participant
// Work admission and exact durable issuance remain necessary before effects.
// Retain the original replay key until that issuance no longer needs it.
//
// Invalid composition returns InvalidInput; malformed, foreign, expired or
// revoked proof returns Forbidden; verification uncertainty, invalid clocks
// and panic return Unavailable. Cancellation remains classified, diagnostics
// are redacted and every failure returns a zero plan.
func (i *Issuer) PrepareOAuthReauthenticationConsumption(ctx context.Context, originalStart identity.CommandBinding, proof capability.Proof, replayKeyVersion uint32) (out identitypostgres.CapabilityPlan, err error) {
	if i == nil || i.service == nil || ctx == nil || i.keys[replayKeyVersion] == ([32]byte{}) || !oauthReauthenticationConsumptionBinding(originalStart) {
		return out, invalid()
	}
	ctx, cancel := context.WithTimeout(ctx, i.timeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			err = issuerFailure(ctx)
		}
		if cause := issuerContext(ctx); cause != nil {
			err = cause
		}
		if err != nil {
			out = identitypostgres.CapabilityPlan{}
		}
	}()
	grant, err := i.verifyConsumptionProof(ctx, proof, oauthReauthenticationCallbackPurpose)
	if err != nil {
		return out, err
	}
	payload := grant.Payload()
	if payload.Issuer != i.issuer || payload.Tenant != string(originalStart.TenantID) || payload.Subject != string(originalStart.UserID) ||
		payload.Operation != string(oauthReauthenticationCallbackPurpose) || payload.Resource != originalStart.RecordID || payload.CorrelationID != originalStart.CorrelationID {
		return out, identity.ForbiddenError{}
	}
	// Match the native start's original ten-minute profile rather than letting
	// verifier skew admit earlier or later callback-state authority.
	if payload.IssuedAt.Location() != time.UTC || payload.IssuedAt.Unix() <= 0 || payload.IssuedAt.Nanosecond() != 0 ||
		payload.NotBefore.Location() != time.UTC || !payload.NotBefore.Equal(payload.IssuedAt) ||
		payload.ExpiresAt.Location() != time.UTC || payload.ExpiresAt.Nanosecond() != 0 || !payload.ExpiresAt.After(payload.IssuedAt) || payload.ExpiresAt.Sub(payload.IssuedAt) > 10*time.Minute {
		return out, identity.ForbiddenError{}
	}
	now := i.clock()
	if err := issuerContext(ctx); err != nil {
		return out, err
	}
	if now.IsZero() {
		return out, identity.UnavailableError{}
	}
	if now.Before(payload.NotBefore) || !now.Before(payload.ExpiresAt) {
		return out, identity.ForbiddenError{}
	}
	out, err = i.grantSubjectPlan(originalStart, string(originalStart.UserID), grant, replayKeyVersion)
	if err != nil {
		return identitypostgres.CapabilityPlan{}, identity.ForbiddenError{}
	}
	return out, nil
}

func oauthReauthenticationConsumptionBinding(start identity.CommandBinding) bool {
	// Mirror only the closed native start descriptor without admitting another
	// workflow through this adapter's older pinned Work contract.
	op := identity.FeatureOperation{Owner: "identity/oauth", OperationID: "identity.oauth.reauthentication-start", SchemaID: "identity.oauth.reauthentication-start.rp-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser}
	return start.ActorKind == authorization.SubjectUser && start.ActorID == identity.ActorID(start.UserID) && start.ValidateFor(op) == nil
}
