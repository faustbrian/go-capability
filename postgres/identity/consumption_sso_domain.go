package identitycapability

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// PrepareSSODomainChallengeConsumption authenticates the original selected SSO
// domain challenge for the closed Organization ApplyDomainProof operation.
// binding.RecordID is the organization; the signed resource remains the original
// immutable claim. The authenticated user is both the current actor and original
// issuer. expected and replayKeyVersion must come from the native owner's
// retained original issuance, never from HTTP input or a proof-selected key.
// Selection scalars do not establish historical provenance or current authority.
//
// This bounded concurrent-safe preparation borrows proof custody without SQL,
// consumption, transfer, signing, renewal or network observation. It returns the
// original purpose, envelope, expiry and keyed replay identity, not proof rights.
// The native Organization/SSO owners must authenticate the historical issuance,
// recheck current session/claim/selected generation and consume once in the same
// coordinator Work as the organization proof effect. The original issue command
// is not the current proof command, and their identifiers must not be conflated.
// Domain-only selection requires exactly the original six caveats. A selected
// provider ID/version pair additionally requires the exact provider and canonical
// provider-version caveats; neither profile accepts missing or extra caveats.
//
// Invalid composition returns InvalidInput; foreign or expired proof returns
// Forbidden; unavailable verification or collaborator panic returns Unavailable.
// Earlier cancellation wins; every failure returns a zero plan.
func (i *Issuer) PrepareSSODomainChallengeConsumption(ctx context.Context, binding identity.CommandBinding, proof capability.Proof, replayKeyVersion uint32, expected kernel.SSODomainChallengeIssuanceSelection) (out kernel.CapabilityPlan, err error) {
	op := identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.domain.evidence.apply", SchemaID: "organization-domain-evidence", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if i == nil || i.service == nil || ctx == nil || i.keys[replayKeyVersion] == ([32]byte{}) ||
		binding.ValidateFor(op) != nil || binding.ActorKind != authorization.SubjectUser || string(binding.ActorID) != string(binding.UserID) ||
		binding.UserID == "" || binding.UserID != expected.IssuerID || binding.TenantID != expected.TenantID ||
		binding.RecordID != expected.Intent.OrganizationID || !validSSODomainConsumptionSelection(expected) {
		return out, invalid()
	}
	ctx, cancel := context.WithTimeout(ctx, i.timeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			out, err = kernel.CapabilityPlan{}, identity.UnavailableError{}
		}
		if cause := issuerContext(ctx); cause != nil {
			out, err = kernel.CapabilityPlan{}, cause
		}
	}()
	grant, err := i.verifyConsumptionProof(ctx, proof, "identity.sso.domain-verify")
	if err != nil {
		return out, err
	}
	if grant.EnvelopeDigest() != expected.Digest || !i.ssoDomainConsumptionPayload(grant.Payload(), expected) {
		return out, identity.ForbiddenError{}
	}
	// This explicit profile bridges the Organization command to the original SSO
	// purpose. Generic command/purpose admission remains unchanged.
	out, err = i.grantReplayPlan(grant, replayKeyVersion)
	if err != nil {
		return kernel.CapabilityPlan{}, err
	}
	return out, nil
}

func validSSODomainConsumptionSelection(s kernel.SSODomainChallengeIssuanceSelection) bool {
	if _, err := kernel.SSODomainChallengeFields(s.Intent); err != nil {
		return false
	}
	if _, err := identity.ParseCommandID(string(s.CommandID)); err != nil {
		return false
	}
	exactTime := func(at time.Time) bool { return at.Location() == time.UTC && at.Nanosecond() == 0 && at.Unix() > 0 }
	return s.Fingerprint != ([32]byte{}) && s.PreparationGeneration != 0 && s.Digest != ([32]byte{}) &&
		exactTime(s.IssuedAt) && exactTime(s.ExpiresAt) && s.ExpiresAt.After(s.IssuedAt) && s.ExpiresAt.Sub(s.IssuedAt) <= 24*time.Hour
}

func (i *Issuer) ssoDomainConsumptionPayload(p capability.Payload, s kernel.SSODomainChallengeIssuanceSelection) bool {
	method := "dns-txt"
	if s.Intent.Method == "https" {
		method = "https-well-known"
	}
	expectedCaveats := 6
	if s.Intent.ProviderID != "" {
		expectedCaveats = 8
		if p.Caveats["provider"] != s.Intent.ProviderID || p.Caveats["provider-version"] != strconv.FormatUint(s.Intent.ProviderVersion, 10) {
			return false
		}
	}
	now := i.clock()
	return p.Issuer == i.issuer && p.Tenant == string(s.TenantID) && p.Subject == string(s.IssuerID) &&
		p.Resource == s.Intent.ClaimID && p.Operation == "identity.sso.domain-verify" && !p.Bearer && p.MaxUses == 1 &&
		len(p.Audiences) == 1 && p.Audiences[0] == i.audience && p.IssuedAt.Equal(s.IssuedAt) && p.NotBefore.Equal(s.IssuedAt) && p.ExpiresAt.Equal(s.ExpiresAt) &&
		!now.IsZero() && !now.Before(p.IssuedAt) && now.Before(p.ExpiresAt) && len(p.Caveats) == expectedCaveats &&
		p.Caveats["organization"] == s.Intent.OrganizationID && p.Caveats["domain"] == s.Intent.Domain &&
		p.Caveats["claim-version"] == strconv.FormatUint(s.Intent.ClaimVersion, 10) && p.Caveats["method"] == method &&
		p.Caveats["ownership-version"] == strconv.FormatUint(s.Intent.OwnershipVersion, 10) && p.Caveats["challenge-generation"] == strconv.FormatUint(s.Intent.Generation, 10)
}
