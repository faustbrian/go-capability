package identitycapability

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const privacyDownloadIssueOperation = "identity.privacy-export.download-capability-issue"
const privacyDownloadIssueSchema = privacyDownloadIssueOperation + ".native-v1"
const privacyDownloadPurpose capability.Purpose = "identity.privacy-export.download"

// Original signing selection is explicit; a fixed ID is not a generic caller
// option. Existing MFA, transfer and recovery entry points retain their profile.
type originalIssuanceSelection struct {
	fixedChallengeID       bool
	breakGlass             bool
	sessionTransfer        bool
	privacyDownload        bool
	adminMFARecoveryIssue  bool
	requiredPasswordChange bool
}

// PreparePrivacyExportDownload signs exactly one original self-user download
// grant under download-capability-issue.native-v1 v1, whose canonical record is
// the export ID. The trusted native owner preassigns the canonical capability ID
// and supplies the complete nine-caveat root download profile. This method
// preserves its ID, artifact/session metadata and at-most-five-minute UTC-second
// window. It does not prove current session, publication, epochs, hold or fresh
// authority, perform SQL, disclose a bearer, reserve or consume a download.
//
// Stage and persistence use the original coordinator Work. The native owner must
// take LockPrivacyExportDownloadSupersession before account/session/export locks
// and recheck current authority before staging. Retain the original preparation
// across retries and unknown acknowledgements; encrypted restoration cannot
// renew disclosure or expiry. Ownership, cancellation, bounded collaborator work
// and redacted errors follow Prepare. Inputs are borrowed only during this call.
func (i *Issuer) PreparePrivacyExportDownload(ctx context.Context, b identity.CommandBinding, payload capability.Payload) (PreparedIssuance, error) {
	if !privacyDownloadIssuanceBinding(b) || !privacyDownloadGrantAllowed(b, payload) {
		return PreparedIssuance{}, invalid()
	}
	return i.prepareOriginalSelectedPlan(ctx, b, kernel.CapabilityIssuancePlan{}, []capability.Payload{payload}, originalIssuanceSelection{privacyDownload: true})
}

func privacyDownloadIssuanceSelected(b identity.CommandBinding) bool {
	return b.OperationID == privacyDownloadIssueOperation || b.SchemaID == privacyDownloadIssueSchema
}

func privacyDownloadIssuanceBinding(b identity.CommandBinding) bool {
	op := identity.FeatureOperation{Owner: "identity/postgres", OperationID: privacyDownloadIssueOperation, SchemaID: privacyDownloadIssueSchema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	_, exportErr := identity.ParseCommandID(b.RecordID)
	return exportErr == nil && b.ValidateFor(op) == nil && b.ActorKind == authorization.SubjectUser && string(b.ActorID) == string(b.UserID) && b.AnonymousFlowID == ""
}

func privacyDownloadPurposeAllowed(b identity.CommandBinding, purpose capability.Purpose) bool {
	if purpose == privacyDownloadPurpose {
		return privacyDownloadIssuanceBinding(b)
	}
	return !privacyDownloadIssuanceSelected(b)
}

func privacyDownloadGrantAllowed(b identity.CommandBinding, p capability.Payload) bool {
	if p.Operation != string(privacyDownloadPurpose) {
		return !privacyDownloadIssuanceSelected(b)
	}
	if !privacyDownloadPayloadProfile(p) {
		return false
	}
	// The indexed original-issuance reader supplies signed tenant/subject only;
	// it authenticates history, not a fabricated new issuing-command profile.
	if b.OperationID == "" && b.SchemaID == "" {
		return true
	}
	return privacyDownloadIssuanceBinding(b) && p.Tenant == string(b.TenantID) && p.Subject == string(b.UserID) && p.Resource == b.RecordID
}

func privacyDownloadPayloadProfile(p capability.Payload) bool {
	_, idErr := identity.ParseCommandID(p.ID)
	_, exportErr := identity.ParseCommandID(p.Resource)
	if idErr != nil || exportErr != nil || p.Version != 1 || p.Operation != string(privacyDownloadPurpose) || p.CorrelationID != "" || p.Bearer || p.MaxUses != 1 || len(p.Audiences) != 1 || !privacyDownloadIssuer(p.Issuer) || !issuerText(p.Tenant) || !issuerText(p.Subject) || !issuerText(p.Audiences[0]) || len(p.Caveats) != 9 {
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
	for _, key := range []string{"privacy_epoch", "publication_generation", "session_version"} {
		encoded := p.Caveats[key]
		if len(encoded) == 0 || len(encoded) > 20 {
			return false
		}
		value, err := strconv.ParseUint(encoded, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != encoded {
			return false
		}
	}
	for _, key := range []string{"snapshot_digest", "manifest_digest", "archive_digest"} {
		encoded := p.Caveats[key]
		if len(encoded) != 64 {
			return false
		}
		digest, err := hex.DecodeString(encoded)
		if err != nil || hex.EncodeToString(digest) != encoded || [32]byte(digest) == ([32]byte{}) {
			return false
		}
	}
	encodedExpiry := p.Caveats["artifact_expires_us"]
	if len(encodedExpiry) == 0 || len(encodedExpiry) > 18 {
		return false
	}
	expiry, err := strconv.ParseInt(encodedExpiry, 10, 64)
	return err == nil && expiry > 0 && expiry <= 253402300799999999 && strconv.FormatInt(expiry, 10) == encodedExpiry && p.ExpiresAt.UnixMicro() <= expiry && issuerText(p.Caveats["session_id"]) && privacyDownloadOrigin(p.Caveats["origin"])
}

// Keep the raw HTTPS origin accepted by the root download-claim contract. It is
// compared exactly, not normalized to the stricter session-transfer origin.
func privacyDownloadOrigin(raw string) bool {
	if !privacyDownloadText(raw, 512) || strings.ContainsAny(raw, "#\\*") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.String() != raw || strings.HasSuffix(u.Host, ":") {
		return false
	}
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		address, err := netip.ParseAddr(host)
		if err != nil || !address.Is6() || address.Zone() != "" {
			return false
		}
	} else if strings.ContainsAny(host, ":%[]") {
		return false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
	}
	return true
}

func privacyDownloadIssuer(raw string) bool {
	if !privacyDownloadText(raw, 256) || strings.Contains(raw, "#") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawFragment == ""
}

func privacyDownloadText(value string, maximum int) bool {
	if len(value) == 0 || len(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r <= ' ' || r == 127 {
			return false
		}
	}
	return true
}

// PrivacyExportDownloadSupersessionScope identifies one tenant, subject and
// canonical export job. Audience, session, privacy/publication versions, key
// versions and time deliberately do not divide this rotation family. Scope is
// metadata, never authenticated proof or current authority. Copies are immutable
// and safe for concurrent use; the zero value is invalid.
type PrivacyExportDownloadSupersessionScope struct{ digest [32]byte }

// Digest returns the domain-separated exact export family for native fencing.
func (s PrivacyExportDownloadSupersessionScope) Digest() [32]byte { return s.digest }

// Format redacts correlated tenant, subject and export metadata.
func (PrivacyExportDownloadSupersessionScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("identitycapability.PrivacyExportDownloadSupersessionScope(redacted)"))
}

// MarshalJSON denies implicit export of opaque scope metadata.
func (PrivacyExportDownloadSupersessionScope) MarshalJSON() ([]byte, error) { return nil, invalid() }

// PrivacyExportDownloadScopeFromPayload validates the complete root nine-caveat
// download shape and projects only its stable tenant/subject/export family.
// The caller must independently authenticate/reconstruct original metadata; no
// signature, clock, account, session or storage check is performed. Payload is
// borrowed, unchanged. Invalid input returns zero scope and redacted error.
func PrivacyExportDownloadScopeFromPayload(p capability.Payload) (PrivacyExportDownloadSupersessionScope, error) {
	if !privacyDownloadPayloadProfile(p) {
		return PrivacyExportDownloadSupersessionScope{}, invalid()
	}
	return privacyDownloadScope(p.Tenant, p.Subject, p.Resource), nil
}

// PrivacyExportDownloadScopeFromBinding projects the same export-family fence
// from a validated native self-user issuance binding, before its owner takes
// account/session/export row locks or reconstructs the authoritative artifact.
// It performs no I/O or authorization; the exact registered Work must still
// validate this scope when taking the transaction fence.
func PrivacyExportDownloadScopeFromBinding(b identity.CommandBinding) (PrivacyExportDownloadSupersessionScope, error) {
	if !privacyDownloadIssuanceBinding(b) {
		return PrivacyExportDownloadSupersessionScope{}, invalid()
	}
	return privacyDownloadScope(string(b.TenantID), string(b.UserID), b.RecordID), nil
}

func privacyDownloadScope(tenant, subject, export string) PrivacyExportDownloadSupersessionScope {
	// LIFECYCLE_CASCADES and download-capability-issue rotation require every
	// unused predecessor for the job to lose authority, including another session.
	wire, _ := json.Marshal([]string{tenant, subject, export})
	return PrivacyExportDownloadSupersessionScope{digest: sha256.Sum256(append([]byte("golib.capability.privacy-export.download.supersession.v1\x00"), wire...))}
}

// LockPrivacyExportDownloadSupersession takes the exact export-family advisory
// transaction fence in the registered native issuance Apply invocation, before
// account/session/export row locks. Scope must match the Work's self-user export.
// The coordinator owns release; no transaction, I/O provider or handle is created.
// This does not admit a download consumption profile or grant fresh authority.
func LockPrivacyExportDownloadSupersession(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, scope PrivacyExportDownloadSupersessionScope) error {
	if ctx == nil || scope.digest == ([32]byte{}) {
		return invalid()
	}
	b, _, _, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return err
	}
	if !privacyDownloadIssuanceBinding(b) || privacyDownloadScope(string(b.TenantID), string(b.UserID), b.RecordID) != scope {
		return invalid()
	}
	return lockMagicLinkScope(ctx, MagicLinkSupersessionScope(scope), w.Exec)
}

func persistPrivacyDownloadSupersession(ctx context.Context, tenant, command, capabilityID string, scope PrivacyExportDownloadSupersessionScope, exec func(context.Context, string, ...any) (int64, error)) error {
	if err := lockMagicLinkScope(ctx, MagicLinkSupersessionScope(scope), exec); err != nil {
		return err
	}
	args := []any{tenant, scope.digest[:], command, capabilityID}
	n, err := exec(ctx, privacyDownloadRegisterScopeSQL, args...)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	_, err = exec(ctx, privacyDownloadSupersedeSQL, args[:3]...)
	return err
}

const privacyDownloadRegisterScopeSQL = `UPDATE public.capability_identity_one_use SET supersession_scope=$2 WHERE tenant_id=$1 AND purpose='identity.privacy-export.download' AND origin_command_id=$3 AND capability_id=$4 AND state='issued' AND uses=0 AND supersession_scope IS NULL AND superseded_by_command_id IS NULL`
const privacyDownloadSupersedeSQL = `UPDATE public.capability_identity_one_use SET superseded_by_command_id=$3 WHERE tenant_id=$1 AND purpose='identity.privacy-export.download' AND supersession_scope=$2 AND origin_command_id<>$3 AND state IN ('issued','reserved') AND uses=0 AND superseded_by_command_id IS NULL`
