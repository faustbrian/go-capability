package identitycapability

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

const sessionTransferGenerate = "identity.session.transfer-generate"
const sessionTransferSchema = "session-transfer-generate"
const sessionTransferPurpose capability.Purpose = "identity.session.transfer-consume"
const sessionTransferBindingCaveat = "identity.session.transfer.binding"

// SessionTransferScope is the original source and exact configured target of a
// transfer. IDs are bounded printable ASCII; authority versions must be positive.
// TargetOrigin is a canonical HTTPS origin without a path, query or fragment.
// TargetAudience must equal IssuerConfig.Audience. TargetCookies is the target's
// explicit cookie policy, not a request-selected permission. The native owner
// supplies authenticated scope and rechecks source authority during consumption.
type SessionTransferScope struct {
	// TenantID binds the source and target to the same tenant.
	TenantID identity.TenantID
	// UserID is the authenticated source session's user.
	UserID identity.UserID
	// SourceSessionID identifies the source session and issuance command record.
	SourceSessionID string
	// SourceFamilyID preserves the source's session family at the target.
	SourceFamilyID string
	// TargetAudience is the sole configured audience, equal to IssuerConfig.Audience.
	TargetAudience string
	// TargetOrigin is the exact canonical HTTPS origin authorized for the target.
	TargetOrigin string
	// SourceSessionVersion binds the proof to a positive source session revision.
	SourceSessionVersion uint64
	// SourceFamilyVersion binds the proof to a positive source family revision.
	SourceFamilyVersion uint64
	// TargetCookies binds the target's explicit cookie-issuance policy.
	TargetCookies bool
}

// PrepareSessionTransfer signs one original transfer proof for the exact self-user
// transfer-generate command, whose record is the source session. The signed
// correlation is the issuing command, independent of the request correlation.
// UTC whole-second validity is at most three minutes (REFERENCE_PROFILE session
// transfer policy). This bounded preparation performs no SQL, reservation,
// staging or session mutation and proves no source freshness or eligibility.
// Retain the original PreparedIssuance across retries and unknown outcomes;
// encrypted restoration cannot renew expiry or bearer disclosure. The native
// owner must fence the fresh, authenticated, non-impersonated source in the
// coordinator's transaction before staging. Calls borrow input and may overlap;
// cancellation, collaborator failures and diagnostics follow Prepare's contract.
func (i *Issuer) PrepareSessionTransfer(ctx context.Context, binding identity.CommandBinding, scope SessionTransferScope, issuedAt, expiresAt time.Time) (PreparedIssuance, error) {
	if i == nil || !sessionTransferBinding(binding) || !i.sessionTransferScopeValid(scope) || binding.TenantID != scope.TenantID || binding.UserID != scope.UserID || binding.RecordID != scope.SourceSessionID || !sessionTransferTimes(issuedAt, issuedAt, expiresAt) {
		return PreparedIssuance{}, invalid()
	}
	payload := capability.Payload{
		Version: 1, Issuer: i.issuer, Audiences: []string{scope.TargetAudience},
		Tenant: string(scope.TenantID), Subject: string(scope.UserID), Resource: scope.SourceSessionID,
		Operation: string(sessionTransferPurpose), CorrelationID: string(binding.CommandID),
		IssuedAt: issuedAt, NotBefore: issuedAt, ExpiresAt: expiresAt, MaxUses: 1,
		Caveats: map[string]string{sessionTransferBindingCaveat: sessionTransferDigest(scope)},
	}
	return i.prepareTransferSelectedPlan(ctx, binding, identitypostgres.CapabilityIssuancePlan{}, []capability.Payload{payload}, false, false, true)
}

// PrepareSessionTransferConsumption authenticates the exact issued, unused
// original transfer against the primary store and configured verification policy.
// origin and scope are trusted original native custody, never client assertions.
// It preserves the original fingerprint, replay-key version and exclusive
// three-minute deadline; verification skew cannot extend usable authority.
//
// This read-only preparation borrows pool and proof under PreparationTimeout and
// the earlier caller deadline. It does not disclose/transfer proof custody, sign,
// reserve, consume, stage or mutate a session. The target owner must separately
// bind its command, recheck source expiry/revocation/freshness and atomically apply
// the bounded child handle with the existing capability participant. A plan is
// not authentication or permission. Calls may overlap; InvalidInput identifies
// invalid composition, Forbidden denies invalid scope/proof, and Unavailable
// identifies storage/verification uncertainty or panic. Cancellation stays typed
// and redacted. Every failure returns a zero plan.
func (i *Issuer) PrepareSessionTransferConsumption(ctx context.Context, pool *database.Pool, origin identity.CommandID, scope SessionTransferScope, proof capability.Proof) (out identitypostgres.CapabilityPlan, err error) {
	parsedOrigin, parseErr := identity.ParseCommandID(string(origin))
	if i == nil || i.service == nil || ctx == nil || pool == nil || pool.Raw() == nil || parseErr != nil || parsedOrigin != origin || !i.sessionTransferScopeValid(scope) {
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
	grant, issuedOrigin, replayVersion, err := i.ValidateIssuedProof(ctx, pool, proof, sessionTransferPurpose)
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
	if !i.sessionTransferPayloadMatches(origin, scope, grant.Payload(), now) {
		return out, identity.ForbiddenError{}
	}
	out, err = i.grantReplayPlan(grant, replayVersion)
	if err != nil {
		return identitypostgres.CapabilityPlan{}, identity.ForbiddenError{}
	}
	return out, nil
}

func sessionTransferSelected(b identity.CommandBinding) bool {
	return b.OperationID == sessionTransferGenerate || b.SchemaID == sessionTransferSchema
}

func sessionTransferBinding(b identity.CommandBinding) bool {
	op := identity.FeatureOperation{Owner: "identity/session", OperationID: sessionTransferGenerate, SchemaID: sessionTransferSchema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	return b.ValidateFor(op) == nil && b.ActorKind == authorization.SubjectUser && string(b.ActorID) == string(b.UserID) && b.AnonymousFlowID == ""
}

func (i *Issuer) sessionTransferScopeValid(s SessionTransferScope) bool {
	return issuerText(string(s.TenantID)) && issuerText(string(s.UserID)) && issuerText(s.SourceSessionID) && issuerText(s.SourceFamilyID) && issuerText(s.TargetAudience) && s.TargetAudience == i.audience && s.SourceSessionVersion > 0 && s.SourceFamilyVersion > 0 && sessionTransferOrigin(s.TargetOrigin)
}

func sessionTransferOrigin(origin string) bool {
	if len(origin) == 0 || len(origin) > 2048 {
		return false
	}
	for n := range len(origin) {
		if origin[n] < 0x21 || origin[n] > 0x7e {
			return false
		}
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Host == "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || origin != "https://"+u.Host {
		return false
	}
	host := u.Hostname()
	if host == "" || host != strings.ToLower(host) || strings.HasSuffix(host, ".") {
		return false
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || n == 443 || strconv.FormatUint(n, 10) != port {
			return false
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		canonical := ip.String()
		if strings.Contains(canonical, ":") {
			canonical = "[" + canonical + "]"
		}
		if port != "" {
			canonical += ":" + port
		}
		return u.Host == canonical
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for n := range len(label) {
			if label[n] != '-' && (label[n] < 'a' || label[n] > 'z') && (label[n] < '0' || label[n] > '9') {
				return false
			}
		}
	}
	canonical := host
	if port != "" {
		canonical += ":" + port
	}
	return len(host) <= 253 && u.Host == canonical
}

func sessionTransferDigest(scope SessionTransferScope) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("golib/capability/identity-session-transfer/v1\x00"))
	var size [4]byte
	for _, field := range []string{string(scope.TenantID), string(scope.UserID), scope.SourceSessionID, scope.SourceFamilyID, scope.TargetAudience, scope.TargetOrigin} {
		binary.BigEndian.PutUint32(size[:], uint32(len(field)))
		_, _ = hash.Write(size[:])
		_, _ = hash.Write([]byte(field))
	}
	var version [8]byte
	for _, v := range []uint64{scope.SourceSessionVersion, scope.SourceFamilyVersion} {
		binary.BigEndian.PutUint64(version[:], v)
		_, _ = hash.Write(version[:])
	}
	cookies := byte(0)
	if scope.TargetCookies {
		cookies = 1
	}
	_, _ = hash.Write([]byte{cookies})
	return base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
}

func sessionTransferTimes(issued, notBefore, expires time.Time) bool {
	for _, instant := range []time.Time{issued, notBefore, expires} {
		if instant.Location() != time.UTC || instant.Nanosecond() != 0 || instant.Unix() <= 0 || instant.Year() > 9999 {
			return false
		}
	}
	// REFERENCE_PROFILE fixes the original maximum at three minutes. The exact
	// exclusive expiry, rather than the verifier's skew, bounds target authority.
	return notBefore.Equal(issued) && expires.After(issued) && expires.Sub(issued) <= 3*time.Minute
}

func sessionTransferPayloadProfile(p capability.Payload) bool {
	encoded := p.Caveats[sessionTransferBindingCaveat]
	digest, err := base64.RawURLEncoding.DecodeString(encoded)
	_, originErr := identity.ParseCommandID(p.CorrelationID)
	return p.Version == 1 && p.Operation == string(sessionTransferPurpose) && !p.Bearer && p.MaxUses == 1 && len(p.Audiences) == 1 && len(p.Caveats) == 1 && len(encoded) == 43 && err == nil && len(digest) == 32 && base64.RawURLEncoding.EncodeToString(digest) == encoded && originErr == nil && sessionTransferTimes(p.IssuedAt, p.NotBefore, p.ExpiresAt)
}

func sessionTransferGrantAllowed(b identity.CommandBinding, p capability.Payload) bool {
	if p.Operation != string(sessionTransferPurpose) {
		return !sessionTransferSelected(b)
	}
	if !sessionTransferPayloadProfile(p) {
		return false
	}
	// The existing origin reader authenticates durable provenance with only the
	// signed tenant/subject. It does not invent an issuance-command binding.
	if b.OperationID == "" && b.SchemaID == "" {
		return true
	}
	return sessionTransferBinding(b) && p.Tenant == string(b.TenantID) && p.Subject == string(b.UserID) && p.Resource == b.RecordID && p.CorrelationID == string(b.CommandID)
}

func (i *Issuer) sessionTransferPayloadMatches(origin identity.CommandID, scope SessionTransferScope, p capability.Payload, now time.Time) bool {
	return i.sessionTransferScopeValid(scope) && sessionTransferPayloadProfile(p) && p.Issuer == i.issuer && p.Tenant == string(scope.TenantID) && p.Subject == string(scope.UserID) && p.Resource == scope.SourceSessionID && p.CorrelationID == string(origin) && p.Audiences[0] == scope.TargetAudience && p.Caveats[sessionTransferBindingCaveat] == sessionTransferDigest(scope) && !now.Before(p.NotBefore) && now.Before(p.ExpiresAt)
}
