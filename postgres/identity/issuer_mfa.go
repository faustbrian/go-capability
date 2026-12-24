package identitycapability

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
)

// PrepareMFAContinuation signs one original challenge under an anonymous
// magic-link consume, password-signin, username-signin, phone-password-signin
// or phone SMS-code signin command. The native owner allocates the canonical
// ID and freezes the full scope before this bounded call; this method preserves
// that ID, scope and expiry. It performs no SQL, consumption or authentication.
// Kernel staging still requires the same-Work native primary and exact frozen
// challenge scope. Retain original encrypted custody across retries; never sign
// replacements to resolve unknown commit. Restoration cannot renew disclosure.
func (i *Issuer) PrepareMFAContinuation(ctx context.Context, b identity.CommandBinding, input capability.Payload) (PreparedIssuance, error) {
	if !mfaIssuancePayload(input) || b.OperationID != "identity.magic-link.consume" && b.OperationID != "identity.password.signin" && b.OperationID != "identity.username.signin" && b.OperationID != "identity.phone.password-signin" && b.OperationID != "identity.phone.signin" {
		return PreparedIssuance{}, invalid()
	}
	plan := identitypostgres.CapabilityIssuancePlan{MFAContinuationUserID: identity.UserID(input.Subject)}
	return i.preparePlan(ctx, b, plan, []capability.Payload{input}, true)
}

// PrepareVerificationMFAContinuation signs one original challenge for the
// explicit recipient of a separately committed registration verification.
// Binding retains that confirmation's command ID in RecordID, not an anonymous
// primary or a same-transaction consumption. Structural checks do not prove the
// parent or browser; the exact native owner must fence both before kernel
// staging. This bounded call performs no SQL, authentication or session issuance.
// Retain encrypted preparation across retries; restore original bytes without
// extending expiry or signing replacements after an unknown commit.
func (i *Issuer) PrepareVerificationMFAContinuation(ctx context.Context, b identity.CommandBinding, input capability.Payload) (PreparedIssuance, error) {
	if !verificationMFAIssuerBinding(b, identity.UserID(input.Subject)) || !mfaIssuancePayload(input) || input.CorrelationID != b.RecordID {
		return PreparedIssuance{}, invalid()
	}
	plan := identitypostgres.CapabilityIssuancePlan{MFAContinuationUserID: b.UserID}
	return i.preparePlan(ctx, b, plan, []capability.Payload{input}, true)
}

// PreparePasskeyMFAContinuation signs the original child of the explicit native
// UV-passkey primary profile. The self-user command retains its own ID as both
// record and signed correlation; this is not a general subject override. The
// native owner must prove actual assertion/browser/factor authority before the
// kernel stages the child in the same transaction. Preparation performs no SQL,
// authentication or session issuance. Restore original encrypted custody on
// retries rather than signing another child or extending its lifetime.
func (i *Issuer) PreparePasskeyMFAContinuation(ctx context.Context, b identity.CommandBinding, input capability.Payload) (PreparedIssuance, error) {
	if !passkeyMFAIssuerBinding(b, identity.UserID(input.Subject)) || !mfaIssuancePayload(input) || input.CorrelationID != string(b.CommandID) {
		return PreparedIssuance{}, invalid()
	}
	return i.preparePlan(ctx, b, identitypostgres.CapabilityIssuancePlan{MFAContinuationUserID: b.UserID}, []capability.Payload{input}, true)
}

func passkeyMFAIssuerBinding(b identity.CommandBinding, user identity.UserID) bool {
	op := identity.FeatureOperation{Owner: "passkey", OperationID: "identity.passkey.signin-verify", SchemaID: "identity.passkey.signin-verify.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	return issuerText(string(user)) && b.UserID == user && b.AnonymousFlowID == "" && b.RecordID == string(b.CommandID) && b.ActorKind == authorization.SubjectUser && string(b.ActorID) == string(user) && b.ValidateFor(op) == nil
}

// PrepareOAuthMFAContinuation signs the original child of the identity/oauth
// MFA challenge that follows a signin whose sealed output required an
// enrolled factor. The challenge runs under the original anonymous browser
// flow; its record is that signin command, which is also the child's signed
// correlation and never the challenge itself. The native owner must prove the
// retained signin output, browser and factor authority before the kernel
// stages the child in the same transaction. Preparation performs no SQL,
// authentication or session issuance. Restore original encrypted custody on
// retries rather than signing another child or extending its lifetime.
func (i *Issuer) PrepareOAuthMFAContinuation(ctx context.Context, b identity.CommandBinding, input capability.Payload) (PreparedIssuance, error) {
	if !oauthMFAIssuerBinding(b, identity.UserID(input.Subject)) || !mfaIssuancePayload(input) || input.CorrelationID != b.RecordID {
		return PreparedIssuance{}, invalid()
	}
	return i.preparePlan(ctx, b, identitypostgres.CapabilityIssuancePlan{MFAContinuationUserID: identity.UserID(input.Subject)}, []capability.Payload{input}, true)
}

func oauthMFAIssuerBinding(b identity.CommandBinding, user identity.UserID) bool {
	op := identity.FeatureOperation{Owner: "identity/oauth", OperationID: "identity.oauth.mfa-challenge", SchemaID: "oauth-mfa-challenge-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	_, err := identity.ParseCommandID(b.RecordID)
	return err == nil && b.RecordID != string(b.CommandID) && issuerText(string(user)) && b.UserID == "" && b.AnonymousFlowID != "" && b.ValidateFor(op) == nil
}

func verificationMFAIssuerBinding(b identity.CommandBinding, user identity.UserID) bool {
	op := identity.FeatureOperation{Owner: "identity/email", OperationID: "identity.email.verification-signin", SchemaID: "email-verification-signin", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	_, err := identity.ParseCommandID(b.RecordID)
	return err == nil && b.RecordID != string(b.CommandID) && b.UserID == user && issuerText(string(user)) && b.AnonymousFlowID == "" && b.ValidateFor(op) == nil
}

func mfaIssuancePayload(p capability.Payload) bool {
	if _, err := identity.ParseCommandID(p.ID); err != nil {
		return false
	}
	if p.Operation != "identity.mfa.complete" || p.Resource != "mfa/continuations/"+p.ID || len(p.Caveats) != 2 || p.Caveats["mfa.profile"] != "identity-mfa-continuation-v1" || p.IssuedAt.Location() != time.UTC || p.IssuedAt.Nanosecond() != 0 || p.IssuedAt.Unix() <= 0 || !p.NotBefore.Equal(p.IssuedAt) || !p.ExpiresAt.After(p.IssuedAt) || p.ExpiresAt.Sub(p.IssuedAt) > 5*time.Minute {
		return false
	}
	scope := p.Caveats["mfa.scope"]
	if len(scope) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(scope)
	if err != nil || hex.EncodeToString(decoded) != scope {
		return false
	}
	var nonzero byte
	for _, b := range decoded {
		nonzero |= b
	}
	return nonzero != 0
}
