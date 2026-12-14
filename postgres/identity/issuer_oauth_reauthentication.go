package identitycapability

import (
	"encoding/base64"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const oauthReauthenticationBindingCaveat = "identity.oauth.reauthentication.binding"

// Select by either reserved discriminator so a malformed new profile cannot
// fall through the historical generic issuer's intentionally smaller binding.
func oauthReauthenticationIssuanceSelected(b identity.CommandBinding) bool {
	return b.OperationID == "identity.oauth.reauthentication-start" || b.SchemaID == "identity.oauth.reauthentication-start.rp-v1"
}

func oauthReauthenticationIssuanceSubject(b identity.CommandBinding, p kernel.CapabilityIssuancePlan) (string, bool) {
	return string(b.UserID), oauthReauthenticationConsumptionBinding(b) &&
		p.RegistrationUserID == "" && p.ResetRecipientUserID == "" && p.MagicLinkRecipientUserID == "" && p.MFAContinuationUserID == ""
}

// This reserved purpose cannot be manufactured by generic, signin/link or SSO
// issuance. Other existing profiles retain their historical purpose selection.
func oauthReauthenticationIssuancePurposeAllowed(b identity.CommandBinding, purpose capability.Purpose) bool {
	if !oauthReauthenticationIssuanceSelected(b) && purpose != oauthReauthenticationCallbackPurpose {
		return true
	}
	return oauthReauthenticationConsumptionBinding(b) && purpose == oauthReauthenticationCallbackPurpose
}

// Signed original scope is shared with the published read-only consumer. The
// consumer deliberately leaves RP caveat verification to its native owner, so
// this pure check does not add an issuance-only caveat requirement to that API.
// No clock is read: historical Grants and replay identity cannot renew expiry.
func oauthReauthenticationOriginalPayloadAllowed(b identity.CommandBinding, p capability.Payload) bool {
	if !oauthReauthenticationIssuancePurposeAllowed(b, capability.Purpose(p.Operation)) {
		return false
	}
	if !oauthReauthenticationIssuanceSelected(b) {
		return true
	}
	return p.Tenant == string(b.TenantID) && p.Subject == string(b.UserID) && p.Resource == b.RecordID && p.CorrelationID == b.CorrelationID &&
		!p.Bearer && p.MaxUses == 1 && p.IssuedAt.Location() == time.UTC && p.IssuedAt.Unix() > 0 && p.IssuedAt.Nanosecond() == 0 &&
		p.NotBefore.Location() == time.UTC && p.NotBefore.Equal(p.IssuedAt) && p.ExpiresAt.Location() == time.UTC && p.ExpiresAt.Nanosecond() == 0 &&
		p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= 10*time.Minute
}

func oauthReauthenticationIssuancePayloadAllowed(b identity.CommandBinding, p capability.Payload) bool {
	if !oauthReauthenticationOriginalPayloadAllowed(b, p) {
		return false
	}
	if !oauthReauthenticationIssuanceSelected(b) {
		return true
	}
	encoded := p.Caveats[oauthReauthenticationBindingCaveat]
	if len(p.Caveats) != 1 || len(encoded) != 43 {
		return false
	}
	digest, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && len(digest) == 32
}

// Signing/verification skew is not permission to move the original native
// window. Call with the configured clock during preparation and primary time
// during actual issuance. Historical metadata validation remains clock-free.
func oauthReauthenticationIssuanceCutoff(p capability.Payload, now time.Time) error {
	if now.IsZero() {
		return identity.UnavailableError{}
	}
	if now.Before(p.IssuedAt) || !now.Before(p.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}
