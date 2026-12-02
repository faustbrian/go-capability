package identitycapability

import (
	"context"
	"encoding/base64"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// PrepareOAuthSessionTokenConsumption authenticates the unused durable original
// proof for the exact native authenticated-session token exchange. Native custody
// must supply the authenticated self-user binding, distinct prior issuing origin
// and canonical nonzero scopeDigest covering issuer, environment, session and
// family, client, consent, configured audience, scopes, claims and authority;
// caller assertions must never select these expectations. RecordID is the new
// grant ID allocated during proof creation. Completion correlation is independent
// of the signed issuing origin.
//
// The sole configured issuer/audience, exact tenant/subject/resource/origin and
// binding caveat must match. The non-bearer one-use proof has a whole-second UTC
// lifetime of at most one minute, without verification-skew extension. Original
// replay-key version, fingerprint and expiry are retained, never renewed.
// This read-only preparation borrows the primary pool and proof, creates no
// transaction, and does not sign, transfer, reserve or consume. The native owner
// must still recheck current session/authority and atomically consume with token
// issuance through the existing participant; validation alone grants no authority.
// Immutable issuers support concurrent calls bounded by PreparationTimeout and
// the earlier caller deadline. Invalid composition returns InvalidInput; invalid
// or foreign proof returns Forbidden; unavailable storage/verification, invalid
// clock or panic returns Unavailable. Cancellation remains typed and redacted;
// every failure returns a zero plan.
func (i *Issuer) PrepareOAuthSessionTokenConsumption(ctx context.Context, pool *database.Pool, binding identity.CommandBinding, origin identity.CommandID, scopeDigest [32]byte, proof capability.Proof) (out identitypostgres.CapabilityPlan, err error) {
	if i == nil || i.service == nil || ctx == nil || pool == nil || pool.Raw() == nil || !oauthSessionTokenBindingValid(binding, origin, scopeDigest) {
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
			out = identitypostgres.CapabilityPlan{}
		}
	}()
	grant, issuedOrigin, replayVersion, err := i.ValidateIssuedProof(ctx, pool, proof, capability.Purpose(binding.OperationID))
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
	if !i.oauthSessionTokenPayloadMatches(binding, origin, scopeDigest, grant.Payload(), now) {
		return out, identity.ForbiddenError{}
	}
	out, err = i.grantReplayPlan(grant, replayVersion)
	if err != nil {
		return identitypostgres.CapabilityPlan{}, identity.ForbiddenError{}
	}
	return out, nil
}

func oauthSessionTokenBindingValid(binding identity.CommandBinding, origin identity.CommandID, scopeDigest [32]byte) bool {
	op := identity.FeatureOperation{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server.session-token", SchemaID: "identity.oauth-server.session-token.native-session-access-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if binding.ValidateFor(op) != nil || binding.ActorKind != authorization.SubjectUser || string(binding.ActorID) != string(binding.UserID) || scopeDigest == ([32]byte{}) {
		return false
	}
	parsedOrigin, err := identity.ParseCommandID(string(origin))
	return err == nil && parsedOrigin == origin && binding.CommandID != origin
}

func (i *Issuer) oauthSessionTokenPayloadMatches(binding identity.CommandBinding, origin identity.CommandID, scopeDigest [32]byte, payload capability.Payload, now time.Time) bool {
	if payload.Version != 1 || payload.Issuer != i.issuer || payload.Tenant != string(binding.TenantID) || payload.Subject != string(binding.UserID) || payload.Resource != binding.RecordID || payload.Operation != binding.OperationID || payload.CorrelationID != string(origin) {
		return false
	}
	if payload.Bearer || payload.MaxUses != 1 || len(payload.Audiences) != 1 || payload.Audiences[0] != i.audience || len(payload.Caveats) != 1 || payload.Caveats["identity.oauth-server.session-token.binding"] != base64.RawURLEncoding.EncodeToString(scopeDigest[:]) {
		return false
	}
	if payload.IssuedAt.Location() != time.UTC || payload.IssuedAt.Unix() <= 0 || payload.IssuedAt.Nanosecond() != 0 || payload.NotBefore.Location() != time.UTC || !payload.NotBefore.Equal(payload.IssuedAt) {
		return false
	}
	// This native session-exchange profile retains its one-minute original proof
	// deadline: the general verifier's skew must not extend usable authority.
	if payload.ExpiresAt.Location() != time.UTC || payload.ExpiresAt.Nanosecond() != 0 || !payload.ExpiresAt.After(payload.IssuedAt) || payload.ExpiresAt.Sub(payload.IssuedAt) > time.Minute {
		return false
	}
	return !now.Before(payload.NotBefore) && now.Before(payload.ExpiresAt)
}
