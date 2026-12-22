package identitycapability

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const adminRecoverySupersessionPurpose capability.Purpose = "identity.mfa.admin-account-recovery"

func adminRecoverySupersessionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-recovery-issue",
		SchemaID: "mfa-admin-recovery-issue", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
}

func adminRecoverySupersessionBinding(b identity.CommandBinding) bool {
	return b.ValidateFor(adminRecoverySupersessionOperation()) == nil && b.ActorKind == authorization.SubjectUser && b.RecordID == string(b.UserID)
}

// AdminMFARecoverySupersessionScope identifies one tenant, target and internal
// recovery purpose. Reset/channel/factor generations, audience, issuer and time
// cannot divide this family: issuing a successor invalidates every unused
// predecessor for this target. It is correlation metadata, not permission.
// Copies are immutable; the zero value is invalid.
type AdminMFARecoverySupersessionScope struct{ digest [32]byte }

// Digest returns the domain-separated target family, not bearer authority.
func (s AdminMFARecoverySupersessionScope) Digest() [32]byte { return s.digest }

// Format redacts target correlation metadata.
func (AdminMFARecoverySupersessionScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("identitycapability.AdminMFARecoverySupersessionScope(redacted)"))
}

// MarshalJSON denies implicit export of target correlation metadata.
func (AdminMFARecoverySupersessionScope) MarshalJSON() ([]byte, error) { return nil, invalid() }

// AdminMFARecoveryScopeFromBinding projects the immutable issue target before
// native account/factor/channel locks. No SQL, signing or authorization occurs.
func AdminMFARecoveryScopeFromBinding(b identity.CommandBinding) (AdminMFARecoverySupersessionScope, error) {
	if !adminRecoverySupersessionBinding(b) {
		return AdminMFARecoverySupersessionScope{}, invalid()
	}
	return adminRecoverySupersessionScope(string(b.TenantID), string(b.UserID)), nil
}

func adminRecoverySupersessionScope(tenant, target string) AdminMFARecoverySupersessionScope {
	wire, _ := json.Marshal([]string{tenant, target, string(adminRecoverySupersessionPurpose)})
	return AdminMFARecoverySupersessionScope{digest: sha256.Sum256(append([]byte("golib.capability.admin-mfa-recovery.supersession.v1\x00"), wire...))}
}

// LockAdminMFARecoverySupersession serializes the exact target family inside the
// registered native MFA issuance Apply, before user/factor/channel locks. The
// factor generation must remain positive and unchanged: issuing recovery does
// not reset factors again. The original Work owns the transaction and release.
// This does not stage a grant, consume a predecessor or establish approval.
func LockAdminMFARecoverySupersession(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, scope AdminMFARecoverySupersessionScope) error {
	if ctx == nil || scope.digest == ([32]byte{}) {
		return invalid()
	}
	b, _, _, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return err
	}
	bound, registered, life, err := w.FeatureScope(owner)
	native := kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || bound != b || !adminRecoverySupersessionBinding(b) ||
		registered != (kernel.FeatureRegistration{Contributor: native, Operation: adminRecoverySupersessionOperation()}) ||
		life.BeforeVersion == 0 || life.AfterVersion != life.BeforeVersion ||
		adminRecoverySupersessionScope(string(b.TenantID), string(b.UserID)) != scope {
		return invalid()
	}
	return lockMagicLinkScope(ctx, MagicLinkSupersessionScope(scope), w.Exec)
}

// Called only by Issuer.PersistCapabilityIssuance immediately after its real
// authenticated new-grant INSERT succeeds. Its sealed phase supplies the same
// original Work, staged Grant and frozen issuance plan; a consumer reservation
// or a caller-supplied capability ID is never successor authority. The kernel's
// closed issue plan owns exact native-MFA registration and original intent.
func persistAdminRecoverySupersession(ctx context.Context, b kernel.CapabilityIssuanceBinding, cp kernel.CapabilityPlan, grant capability.Grant, exec func(context.Context, string, ...any) (int64, error)) error {
	if ctx == nil || exec == nil || !adminRecoverySupersessionWinner(b, cp, grant) {
		return invalid()
	}
	scope := adminRecoverySupersessionScope(string(b.Command.TenantID), string(b.Command.UserID))
	if err := lockMagicLinkScope(ctx, MagicLinkSupersessionScope(scope), exec); err != nil {
		return err
	}
	args := inputArgs(kernel.CapabilityReservationBinding{Command: b.Command, Plan: cp})
	args = append(args, string(b.Command.CommandID), b.Fingerprint[:], strconv.FormatUint(b.Generation, 10), string(b.Command.UserID), scope.digest[:])
	n, err := exec(ctx, adminRecoveryRegisterScopeSQL, args...)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	_, err = exec(ctx, adminRecoverySupersedeSQL, string(b.Command.TenantID), string(b.Command.UserID), scope.digest[:], string(b.Command.CommandID))
	return err
}

func adminRecoverySupersessionWinner(b kernel.CapabilityIssuanceBinding, cp kernel.CapabilityPlan, grant capability.Grant) bool {
	p := b.Plan
	if !adminRecoverySupersessionBinding(b.Command) || b.Generation == 0 || b.PreviousGeneration != 0 || b.Fingerprint == ([32]byte{}) ||
		p.Contributor != (&Issuer{}).Descriptor() || len(p.Grants) != 1 || p.Grants[0] != cp ||
		p.RegistrationUserID != "" || p.ResetRecipientUserID != "" || p.MagicLinkRecipientUserID != "" || p.MFAContinuationUserID != "" ||
		cp.Purpose != adminRecoverySupersessionPurpose || cp.MaxUses != 1 || cp.ProofFingerprint == ([32]byte{}) ||
		grant.EnvelopeDigest() != cp.ProofFingerprint {
		return false
	}
	payload := grant.Payload()
	return payload.Version == 1 && payload.Operation == string(adminRecoverySupersessionPurpose) &&
		payload.Tenant == string(b.Command.TenantID) && payload.Subject == string(b.Command.UserID) &&
		payload.ID == cp.CapabilityID && !payload.Bearer && payload.MaxUses == cp.MaxUses && payload.ExpiresAt == cp.ExpiresAt
}

// Registration is a CAS of the complete original input and just-inserted origin,
// not a lookup of an old issued/consumed row. Supersession deliberately selects
// tenant+subject+purpose even if an earlier profile omitted its scope marker.
// Consumption command/fingerprint/generation/state/uses remain recoverable.
const adminRecoveryRegisterScopeSQL = `UPDATE public.capability_identity_one_use SET supersession_scope=$13 WHERE ` + issuedInputSQL + ` AND purpose='identity.mfa.admin-account-recovery' AND origin_command_id=$9 AND origin_fingerprint=$10 AND origin_generation=$11::numeric AND subject_id=$12 AND state='issued' AND uses=0 AND command_id IS NULL AND supersession_scope IS NULL AND superseded_by_command_id IS NULL`
const adminRecoverySupersedeSQL = `UPDATE public.capability_identity_one_use SET supersession_scope=$3,superseded_by_command_id=$4 WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.mfa.admin-account-recovery' AND origin_command_id<>$4 AND state IN ('issued','reserved') AND uses=0 AND superseded_by_command_id IS NULL`
