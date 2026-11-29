package identitycapability

import (
	"context"
	"strconv"
	"unicode/utf8"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

type ssoBreakGlassOriginScope struct {
	tenant       identity.TenantID
	organization string
	policy       uint64
}

// ReadSSOBreakGlassOrigin authenticates one original scoped recovery grant and
// matches its complete issued, unused primary issuance provenance. Tenant,
// organization and enforcement revision are trusted expected scope, not values
// selected from the bearer. The original signed recipient and canonical command
// correlation must match durable custody; retained replay keys are never replaced
// by the current key. Original expiry is exclusive, with no future issue time or
// clock-skew extension. Generic origin readers do not admit this purpose.
//
// This bounded read-only seam grants no reservation, consumption, eligibility,
// policy change or session authority. Pool and proof are borrowed, no raw token
// is exposed, and concurrent calls share only immutable issuer configuration.
// The existing issuance reader owns verification/storage error classification;
// cancellation or any failure returns zero projections. Native consumption must
// repeat current admission and one-use checks in its sole protected transaction.
func (i *Issuer) ReadSSOBreakGlassOrigin(ctx context.Context, pool *database.Pool, proof capability.Proof, tenant identity.TenantID, organization string, policyVersion uint64) (grant capability.Grant, command identity.CommandID, metadata kernel.CapabilityPlan, err error) {
	if i == nil || i.service == nil || ctx == nil || i.audience != ssoBreakGlassAudience ||
		!ssoBreakGlassDirectoryID(string(tenant)) || !ssoBreakGlassDirectoryID(organization) || policyVersion == 0 || policyVersion == ^uint64(0) {
		return grant, command, metadata, invalid()
	}
	ctx, cancel := context.WithTimeout(ctx, i.timeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if contextErr := issuerContext(ctx); contextErr != nil {
			err = contextErr
		}
		if err != nil {
			grant, command, metadata = capability.Grant{}, "", kernel.CapabilityPlan{}
		}
	}()
	scope := &ssoBreakGlassOriginScope{tenant: tenant, organization: organization, policy: policyVersion}
	var version uint32
	grant, command, version, _, err = i.readSelectedIssuanceOrigin(ctx, pool, proof, ssoBreakGlassConsumePurpose, true, false, scope)
	if err != nil {
		return
	}
	metadata, err = i.grantReplayPlan(grant, version)
	if err != nil || !i.ssoBreakGlassOriginPayload(grant.Payload(), tenant, organization, policyVersion) {
		err = identity.ForbiddenError{}
	}
	return
}

func (i *Issuer) authenticateSSOBreakGlassOrigin(ctx context.Context, proof capability.Proof, tenant identity.TenantID, organization string, policyVersion uint64) (capability.Grant, error) {
	if i == nil || i.service == nil || ctx == nil || i.audience != ssoBreakGlassAudience ||
		!ssoBreakGlassDirectoryID(string(tenant)) || !ssoBreakGlassDirectoryID(organization) || policyVersion == 0 || policyVersion == ^uint64(0) {
		return capability.Grant{}, invalid()
	}
	grant, err := i.verifyConsumptionProof(ctx, proof, ssoBreakGlassConsumePurpose)
	if err != nil {
		return capability.Grant{}, err
	}
	if !i.ssoBreakGlassOriginPayload(grant.Payload(), tenant, organization, policyVersion) {
		return capability.Grant{}, identity.ForbiddenError{}
	}
	if err := issuerContext(ctx); err != nil {
		return capability.Grant{}, err
	}
	return grant, nil
}

func (i *Issuer) ssoBreakGlassOriginPayload(p capability.Payload, tenant identity.TenantID, organization string, policyVersion uint64) bool {
	_, correlationErr := identity.ParseCommandID(p.CorrelationID)
	now := i.clock()
	return ssoBreakGlassPayloadProfile(p) && ssoBreakGlassDirectoryID(p.Subject) &&
		p.Tenant == string(tenant) && p.Resource == organization && correlationErr == nil &&
		p.Caveats[ssoBreakGlassPolicyCaveat] == strconv.FormatUint(policyVersion, 10) &&
		!now.IsZero() && !now.Before(p.IssuedAt) && !now.Before(p.NotBefore) && now.Before(p.ExpiresAt)
}

// Match go-identity's directory-ID rules without fabricating a command or actor
// merely to validate the signed recipient and trusted expected read scope.
func ssoBreakGlassDirectoryID(value string) bool {
	if value == "" || len(value) > 128 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}
