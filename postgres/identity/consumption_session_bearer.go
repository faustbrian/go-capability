package identitycapability

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

const sessionBearerIssuePurpose capability.Purpose = "identity.session.bearer-issue"
const sessionBearerIssueBindingCaveat = "identity.session.bearer-issue.binding"

// PrepareSessionBearerIssueConsumption authenticates an issued, unused original
// authorization proof for the exact self-user session-bearer-issue v1 command.
// Native custody supplies binding, its distinct original authorize command and
// the nonzero scopeDigest of the complete authenticated capsule and original
// authorize command identity. RecordID is the original source session. These expected
// values must never come from request assertions. The published original
// capsule has no signed correlation; the signed capsule digest includes its
// authorize command, which must also equal the durable issuance origin.
//
// The dedicated purpose and sole binding caveat must match the configured
// issuer/audience and exact tenant, user, source session and origin. The
// non-bearer one-use proof has a whole-second UTC lifetime of at most one minute;
// verifier skew cannot extend it. Original replay version, fingerprint and
// exclusive expiry are retained. The borrowed pool and proof are used under
// PreparationTimeout and the earlier caller deadline; immutable issuers permit
// concurrent calls. No transaction, signing, transfer, reservation, consumption
// or session mutation occurs. Native owners must recheck current authority and
// atomically consume with issuance through the existing capability participant.
//
// Invalid composition returns InvalidInput; invalid, foreign, used or expired
// proof returns Forbidden; unavailable storage/verification, invalid clocks and
// panic return Unavailable. Cancellation remains typed and diagnostics redacted.
// Every failure returns a zero plan. Successful preparation grants no authority.
func (i *Issuer) PrepareSessionBearerIssueConsumption(ctx context.Context, pool *database.Pool, binding identity.CommandBinding, origin identity.CommandID, scopeDigest [32]byte, proof capability.Proof) (out kernel.CapabilityPlan, err error) {
	if i == nil || i.service == nil || ctx == nil || pool == nil || pool.Raw() == nil || !sessionBearerIssueBindingValid(binding, origin, scopeDigest) {
		return out, invalid()
	}
	ctx, cancel := context.WithTimeout(ctx, i.timeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			err = issuerFailure(ctx)
		}
		if contextErr := issuerContext(ctx); contextErr != nil {
			err = contextErr
		}
		if err != nil {
			out = kernel.CapabilityPlan{}
		}
	}()
	grant, issuedOrigin, replayVersion, err := i.ValidateIssuedProof(ctx, pool, proof, sessionBearerIssuePurpose)
	if err != nil {
		return out, err
	}
	if issuedOrigin != origin {
		return out, identity.ForbiddenError{}
	}
	now := i.clock()
	if now.IsZero() {
		return out, identity.UnavailableError{}
	}
	if !i.sessionBearerIssuePayloadMatches(binding, scopeDigest, grant.Payload(), now) {
		return out, identity.ForbiddenError{}
	}
	out, err = i.grantReplayPlan(grant, replayVersion)
	if err != nil {
		return kernel.CapabilityPlan{}, identity.ForbiddenError{}
	}
	return out, nil
}

func sessionBearerIssueBindingValid(binding identity.CommandBinding, origin identity.CommandID, scopeDigest [32]byte) bool {
	// This mirrors the closed native issue registration without upgrading this
	// optional module's pinned kernel or admitting any transfer-purpose alias.
	op := identity.FeatureOperation{Owner: "identity/session", OperationID: string(sessionBearerIssuePurpose), SchemaID: "session-bearer-issue", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	if binding.ValidateFor(op) != nil || binding.ActorKind != authorization.SubjectUser || string(binding.ActorID) != string(binding.UserID) || scopeDigest == ([32]byte{}) {
		return false
	}
	parsedOrigin, err := identity.ParseCommandID(string(origin))
	return err == nil && parsedOrigin == origin && binding.CommandID != origin
}

func (i *Issuer) sessionBearerIssuePayloadMatches(binding identity.CommandBinding, scopeDigest [32]byte, p capability.Payload, now time.Time) bool {
	if p.Version != 1 || p.Issuer != i.issuer || p.Tenant != string(binding.TenantID) || p.Subject != string(binding.UserID) || p.Resource != binding.RecordID || p.Operation != string(sessionBearerIssuePurpose) {
		return false
	}
	// go-identity/session/postgres bearerAuthorizeCapsule.payload at f4b192c
	// signs the full capsule, including the original command, as its sole caveat,
	// not a correlation field. Accept only that published profile, not an alias.
	if p.CorrelationID != "" {
		return false
	}
	if p.Bearer || p.MaxUses != 1 || len(p.Audiences) != 1 || p.Audiences[0] != i.audience || len(p.Caveats) != 1 || p.Caveats[sessionBearerIssueBindingCaveat] != base64.RawURLEncoding.EncodeToString(scopeDigest[:]) {
		return false
	}
	if p.IssuedAt.Location() != time.UTC || p.IssuedAt.Unix() <= 0 || p.IssuedAt.Nanosecond() != 0 || p.NotBefore.Location() != time.UTC || !p.NotBefore.Equal(p.IssuedAt) {
		return false
	}
	// The native bearer authorization profile fixes the original one-minute
	// deadline. General signature-verifier skew cannot renew that authority.
	if p.ExpiresAt.Location() != time.UTC || p.ExpiresAt.Nanosecond() != 0 || !p.ExpiresAt.After(p.IssuedAt) || p.ExpiresAt.Sub(p.IssuedAt) > time.Minute {
		return false
	}
	return !now.Before(p.NotBefore) && now.Before(p.ExpiresAt)
}
