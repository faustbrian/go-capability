package identitycapability

import (
	"context"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const requiredPasswordChangeProfile = "identity-password-required-change-v1"

func requiredPasswordChangeIssuerBinding(b identity.CommandBinding) bool {
	op := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.signin", SchemaID: "password-signin", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	return b.ValidateFor(op) == nil
}

// PrepareRequiredPasswordChange prepares only the native password owner's
// original restricted child under the unchanged anonymous signin command.
// Native execution must prove real password/browser/current pending-generation
// authority before staging it in the same Work. It preserves original ID,
// scope, purpose and short expiry. No session, SQL, consumption or freshness
// renewal occurs. Restore encrypted original custody after ambiguity; do not
// sign a replacement or disclose again.
func (i *Issuer) PrepareRequiredPasswordChange(ctx context.Context, b identity.CommandBinding, p capability.Payload) (PreparedIssuance, error) {
	if !requiredPasswordChangeIssuerBinding(b) || !requiredPasswordChangePayload(b, p) {
		return PreparedIssuance{}, invalid()
	}
	plan := kernel.CapabilityIssuancePlan{RequiredPasswordChangeUserID: identity.UserID(p.Subject)}
	return i.prepareOriginalSelectedPlan(ctx, b, plan, []capability.Payload{p}, originalIssuanceSelection{requiredPasswordChange: true})
}

// PrepareRequiredPasswordChangeConsumption reauthenticates exactly the original
// one-use password-change envelope. Primary and replay version are trusted
// original durable issuance metadata, never request-selected replacements.
// This read-only preparation does not prove browser possession/current account
// eligibility or authorize replacement. The native password owner must verify
// its complete immutable scope and consume with exact-generation replacement in
// the sole coordinator Work, without issuing unrestricted authentication.
func (i *Issuer) PrepareRequiredPasswordChangeConsumption(ctx context.Context, b identity.CommandBinding, primary identity.CommandID, proof capability.Proof, envelope [32]byte, replayVersion uint32) (out kernel.CapabilityPlan, err error) {
	_, primaryErr := identity.ParseCommandID(string(primary))
	if i == nil || i.service == nil || ctx == nil || b.ValidateFor(identity.RequiredPasswordChangeOperation()) != nil || primaryErr != nil || primary == b.CommandID || envelope == ([32]byte{}) || i.keys[replayVersion] == ([32]byte{}) {
		return out, invalid()
	}
	ctx, stop := context.WithTimeout(ctx, i.timeout)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = kernel.CapabilityPlan{}, identity.UnavailableError{}
		}
	}()
	grant, err := i.verifyConsumptionProof(ctx, proof, "identity.password.change")
	if err != nil {
		return out, err
	}
	p := grant.Payload()
	if grant.EnvelopeDigest() != envelope || !requiredPasswordChangePayload(b, p) || p.CorrelationID != string(primary) || p.Subject != string(b.UserID) || p.Tenant != string(b.TenantID) || p.Caveats["password.credential"] != b.RecordID {
		return out, identity.ForbiddenError{}
	}
	out, err = i.grantPlan(b, b.UserID, grant, replayVersion)
	if err != nil {
		return kernel.CapabilityPlan{}, err
	}
	if err = issuerContext(ctx); err != nil {
		return kernel.CapabilityPlan{}, err
	}
	return out, nil
}

// Full password/identifier/browser/policy semantics belong to the native
// password scope. The issuer enforces its closed transport profile and original
// binding, never interprets these passive caveats as authentication authority.
func requiredPasswordChangePayload(b identity.CommandBinding, p capability.Payload) bool {
	_, idErr := identity.ParseCommandID(p.ID)
	_, primaryErr := identity.ParseCommandID(p.CorrelationID)
	_, flowErr := identity.ParsePreAuthTransactionID(p.Caveats["password.preauth"])
	_, credentialErr := identity.ParseIdentifierID(p.Caveats["password.credential"])
	_, identifierErr := identity.ParseIdentifierID(p.Caveats["password.identifier"])
	if idErr != nil || primaryErr != nil || flowErr != nil || credentialErr != nil || identifierErr != nil || p.ID == p.CorrelationID || p.Version != 1 || p.Operation != "identity.password.change" || p.Resource != "password/required-changes/"+p.ID || p.Bearer || p.MaxUses != 1 || len(p.Caveats) != 14 || p.Caveats["password.profile"] != requiredPasswordChangeProfile || p.Tenant != string(b.TenantID) || !issuerText(p.Subject) || p.Caveats["password.policy"] != b.PolicyID || p.Caveats["password.policy-version"] != strconv.FormatUint(b.PolicyVersion, 10) {
		return false
	}
	if requiredPasswordChangeIssuerBinding(b) {
		if p.CorrelationID != string(b.CommandID) || p.Caveats["password.preauth"] != b.AnonymousFlowID {
			return false
		}
	} else if b.ValidateFor(identity.RequiredPasswordChangeOperation()) != nil || p.Subject != string(b.UserID) || p.Caveats["password.credential"] != b.RecordID {
		return false
	}
	for _, name := range []string{"password.version", "password.generation", "password.user-version", "password.identifier-version", "password.verification-version", "password.policy-version"} {
		raw := p.Caveats[name]
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || v == 0 || strconv.FormatUint(v, 10) != raw {
			return false
		}
	}
	authority := strings.Split(p.Caveats["password.authority"], ":")
	if len(authority) != 6 {
		return false
	}
	for _, raw := range authority {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || v == 0 || strconv.FormatUint(v, 10) != raw {
			return false
		}
	}
	version, _ := strconv.ParseUint(p.Caveats["password.version"], 10, 64)
	generation, _ := strconv.ParseUint(p.Caveats["password.generation"], 10, 64)
	if generation > version {
		return false
	}
	for _, name := range []string{"password.scope", "password.origin"} {
		raw := p.Caveats[name]
		decoded, err := hex.DecodeString(raw)
		if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != raw {
			return false
		}
		var nonzero byte
		for _, v := range decoded {
			nonzero |= v
		}
		if nonzero == 0 {
			return false
		}
	}
	for _, at := range []time.Time{p.IssuedAt, p.NotBefore, p.ExpiresAt} {
		if at.Location() != time.UTC || at.Nanosecond() != 0 || at.Unix() <= 0 || at.Year() > 9999 {
			return false
		}
	}
	return p.NotBefore == p.IssuedAt && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= 5*time.Minute
}
