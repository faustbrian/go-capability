package identitycapability

import (
	"context"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestOAuthMFAIssuerRetainsTheOriginalSigninAndChild(t *testing.T) {
	i, config, b, payload := issuerFixture(t)
	user := identity.UserID(payload.Subject)
	b.PolicyID, b.PolicyVersion, b.CorrelationID = "policy", 1, "correlation"
	b.OperationID, b.SchemaID, b.SchemaVersion = "identity.oauth.mfa-challenge", "oauth-mfa-challenge-v1", 1
	b.UserID, b.AnonymousFlowID = "", "AgICAgICAgICAgICAgICAg"
	b.RecordID, b.ActorID, b.ActorKind = "BAQEBAQEBAQEBAQEBAQEBA", "ingress", authorization.SubjectServiceAccount
	payload.ID, payload.Operation = "AQEBAQEBAQEBAQEBAQEBAQ", "identity.mfa.complete"
	payload.CorrelationID, payload.Resource = b.RecordID, "mfa/continuations/"+payload.ID
	payload.IssuedAt, payload.NotBefore = config.Crypto.Clock(), config.Crypto.Clock()
	payload.Caveats = map[string]string{"mfa.profile": "identity-mfa-continuation-v1", "mfa.scope": strings.Repeat("07", 32)}
	prepared, err := i.PrepareOAuthMFAContinuation(context.Background(), b, payload)
	if err != nil {
		t.Fatal("OAuth MFA child preparation denied", err)
	}
	plan, err := prepared.Plan()
	if err != nil || plan.MFAContinuationUserID != user || len(plan.Grants) != 1 || plan.Grants[0].CapabilityID != payload.ID {
		t.Fatal("original subject or child changed", err)
	}
	codec, _ := preparationFixture(t, i, config)
	wire, err := codec.CheckpointPreparation(context.Background(), prepared, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := codec.RestorePreparation(context.Background(), b, 2, plan, wire)
	if err != nil || restored.state == nil || restored.state.grants[0].EnvelopeDigest() != plan.Grants[0].ProofFingerprint || restored.state.grants[0].Payload().ExpiresAt != payload.ExpiresAt {
		t.Fatal("restoration changed the original signed child or expiry", err)
	}
	for name, change := range map[string]func(*identity.CommandBinding){
		"selected user":       func(b *identity.CommandBinding) { b.UserID = user },
		"no browser":          func(b *identity.CommandBinding) { b.AnonymousFlowID = "" },
		"missing signin":      func(b *identity.CommandBinding) { b.RecordID = "" },
		"record is challenge": func(b *identity.CommandBinding) { b.RecordID = string(b.CommandID) },
		"foreign schema":      func(b *identity.CommandBinding) { b.SchemaID = "oauth-mfa-challenge-v2" },
		"foreign version":     func(b *identity.CommandBinding) { b.SchemaVersion++ },
		"signin operation":    func(b *identity.CommandBinding) { b.OperationID = "identity.oauth.callback" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := b
			change(&bad)
			if out, err := i.PrepareOAuthMFAContinuation(context.Background(), bad, payload); err == nil || out.state != nil {
				t.Fatal("foreign challenge acquired a signed child")
			}
			if out, err := codec.RestorePreparation(context.Background(), bad, 2, plan, wire); err == nil || out.state != nil {
				t.Fatal("foreign challenge restored child custody")
			}
		})
	}
	if _, err := i.PrepareMFAContinuation(context.Background(), b, payload); err == nil {
		t.Fatal("historical anonymous API silently broadened")
	}
	for _, correlation := range []string{"", string(b.CommandID), "AwMDAwMDAwMDAwMDAwMDAw"} {
		bad := payload
		bad.CorrelationID = correlation
		if _, err := i.PrepareOAuthMFAContinuation(context.Background(), b, bad); err == nil {
			t.Fatal("signed child detached from its original signin", correlation)
		}
	}
	mixed := plan
	mixed.RegistrationUserID = user
	if _, ok := issuerPlanSubject(b, mixed); ok {
		t.Fatal("mixed authority selected the OAuth child subject")
	}
	if _, err := i.PrepareOAuthMFAContinuation(nilContextForTest(), b, payload); err == nil {
		t.Fatal("nil context admitted")
	}
}
