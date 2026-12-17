package identitycapability

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const adminMFARecoveryIssueOperation = "identity.admin.mfa-recovery-issue"
const adminMFARecoveryIssueSchema = "mfa-admin-recovery-issue"
const adminMFARecoveryIssuePurpose capability.Purpose = "identity.mfa.admin-account-recovery"

// PrepareAdminMFARecoveryIssue prepares exactly one original administrator
// recovery credential for the binding's existing target user. The existing
// issuer allocates its ID; this is not a subject override or factor permission.
// The kernel's same-Work native owner must prove positive unchanged factor
// lineage, independent approval and exact recipient scope before staging.
// Retain encrypted original preparation across retries and unknown commits;
// restoration never signs a replacement or renews disclosure or expiry.
func (i *Issuer) PrepareAdminMFARecoveryIssue(ctx context.Context, b identity.CommandBinding, input capability.Payload) (PreparedIssuance, error) {
	if input.ID != "" || !adminMFARecoveryIssuePayloadAllowed(b, input) {
		return PreparedIssuance{}, invalid()
	}
	return i.prepareOriginalSelectedPlan(ctx, b, kernel.CapabilityIssuancePlan{}, []capability.Payload{input}, originalIssuanceSelection{adminMFARecoveryIssue: true})
}

func adminMFARecoveryIssueSelected(b identity.CommandBinding) bool {
	return b.OperationID == adminMFARecoveryIssueOperation || b.SchemaID == adminMFARecoveryIssueSchema
}

func adminMFARecoveryIssueBinding(b identity.CommandBinding) bool {
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: adminMFARecoveryIssueOperation, SchemaID: adminMFARecoveryIssueSchema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	return b.ValidateFor(op) == nil && issuerText(string(b.UserID)) && b.AnonymousFlowID == "" && b.RecordID == string(b.UserID) && b.ActorKind == authorization.SubjectUser && string(b.ActorID) != string(b.UserID)
}

func adminMFARecoveryIssuePlanAllowed(b identity.CommandBinding, p kernel.CapabilityIssuancePlan) bool {
	if !adminMFARecoveryIssueSelected(b) {
		for _, grant := range p.Grants {
			if grant.Purpose == adminMFARecoveryIssuePurpose {
				return false
			}
		}
		return true
	}
	return adminMFARecoveryIssueBinding(b) && p.RegistrationUserID == "" && p.ResetRecipientUserID == "" && p.MagicLinkRecipientUserID == "" && p.MFAContinuationUserID == "" && len(p.Grants) == 1 && p.Grants[0].Purpose == adminMFARecoveryIssuePurpose
}

func adminMFARecoveryIssuePayloadAllowed(b identity.CommandBinding, p capability.Payload) bool {
	if p.Operation != string(adminMFARecoveryIssuePurpose) {
		return !adminMFARecoveryIssueSelected(b)
	}
	// This signed shape is owned by identity/mfa's
	// AdminMFARecoveryCapabilityProfile.PreparePayload, not generic issuance.
	if !adminMFARecoveryIssueBinding(b) || p.Version != 1 || p.Subject != string(b.UserID) || p.Tenant != string(b.TenantID) || p.CorrelationID != string(b.CommandID) || p.Resource != "identity.mfa.admin-recovery/"+string(b.CommandID) || p.Bearer || p.MaxUses != 1 || len(p.Caveats) != 3 || p.Caveats["mfa.profile"] != "identity-admin-mfa-account-recovery-v1" || p.Caveats["authentication.recovery_path"] != "administrator" {
		return false
	}
	for _, instant := range []time.Time{p.IssuedAt, p.NotBefore, p.ExpiresAt} {
		if instant.Location() != time.UTC || instant.Nanosecond() != 0 || instant.Unix() <= 0 || instant.Year() > 9999 {
			return false
		}
	}
	if !p.NotBefore.Equal(p.IssuedAt) || !p.ExpiresAt.After(p.IssuedAt) || p.ExpiresAt.Sub(p.IssuedAt) > 5*time.Minute {
		return false
	}
	scope := p.Caveats["mfa.scope"]
	decoded, err := hex.DecodeString(scope)
	if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != scope {
		return false
	}
	var nonzero byte
	for _, value := range decoded {
		nonzero |= value
	}
	return nonzero != 0
}
