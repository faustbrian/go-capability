package identitycapability

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func TestRequiredPasswordChangeUsesOriginalIssuerWithoutMFAOrResetAuthority(t *testing.T) {
	i, config, original, payload := issuerFixture(t)
	b := magicLinkIssuerBinding(original)
	b.OperationID, b.SchemaID = "identity.password.signin", "password-signin"
	payload.ID, payload.Subject, payload.Operation = "AQEBAQEBAQEBAQEBAQEBAQ", "existing-user", "identity.password.change"
	payload.Resource = "password/required-changes/" + payload.ID
	payload.CorrelationID = string(b.CommandID)
	payload.IssuedAt, payload.NotBefore = config.Crypto.Clock(), config.Crypto.Clock()
	payload.Caveats = map[string]string{
		"password.profile": "identity-password-required-change-v1", "password.scope": strings.Repeat("07", 32), "password.origin": strings.Repeat("08", 32),
		"password.credential": "password", "password.version": "7", "password.generation": "7", "password.user-version": "11", "password.authority": "1:2:2:4:3:3", "password.identifier": "email", "password.identifier-version": "5", "password.verification-version": "6", "password.preauth": b.AnonymousFlowID, "password.policy": b.PolicyID, "password.policy-version": "1",
	}
	prepared, err := i.PrepareRequiredPasswordChange(context.Background(), b, payload)
	if err != nil {
		t.Fatal("selected original required-change issuance rejected", err)
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 || plan.RequiredPasswordChangeUserID != "existing-user" || plan.MFAContinuationUserID != "" || plan.ResetRecipientUserID != "" || plan.Grants[0].CapabilityID != payload.ID {
		t.Fatal("required change borrowed another subject or continuation owner", err)
	}
	if _, err := i.Prepare(context.Background(), b, []capability.Payload{payload}); err == nil {
		t.Fatal("generic issuance acquired required-change subject")
	}
	proof := prepared.state.proofs[0]
	completion := b
	op := identity.RequiredPasswordChangeOperation()
	completion.OperationID, completion.SchemaID = op.OperationID, op.SchemaID
	completion.UserID, completion.AnonymousFlowID, completion.RecordID = "existing-user", "", "password"
	completion.CommandID = "AgICAgICAgICAgICAgICAg"
	consumption, err := i.PrepareRequiredPasswordChangeConsumption(context.Background(), completion, b.CommandID, proof, plan.Grants[0].ProofFingerprint, plan.Grants[0].ReplayKeyVersion)
	if err != nil || consumption != plan.Grants[0] {
		t.Fatal("same original change-only envelope not preserved for one-use owner", err)
	}
	for name, edit := range map[string]func(*identity.CommandBinding){
		"foreign user":        func(b *identity.CommandBinding) { b.UserID = "other" },
		"foreign tenant":      func(b *identity.CommandBinding) { b.TenantID = "other" },
		"foreign credential":  func(b *identity.CommandBinding) { b.RecordID = "other" },
		"self-change profile": func(b *identity.CommandBinding) { b.SchemaID = "password-change" },
		"reset purpose":       func(b *identity.CommandBinding) { b.OperationID = "identity.password.reset-complete" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := completion
			edit(&changed)
			if _, err := i.PrepareRequiredPasswordChangeConsumption(context.Background(), changed, b.CommandID, proof, plan.Grants[0].ProofFingerprint, plan.Grants[0].ReplayKeyVersion); err == nil {
				t.Fatal("foreign completion admitted")
			}
		})
	}
	// Verify expiry while the original proof is still live. Checkpoint below
	// transfers its custody, which must not accidentally prove this time fence.
	expiredConfig := config
	expiredConfig.Crypto.Clock = func() time.Time { return payload.ExpiresAt }
	expired, err := NewIssuer(expiredConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := expired.PrepareRequiredPasswordChangeConsumption(t.Context(), completion, b.CommandID, proof, plan.Grants[0].ProofFingerprint, plan.Grants[0].ReplayKeyVersion); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("expired change-only proof admitted")
	}
	codec, _ := preparationFixture(t, i, config)
	wire, err := codec.CheckpointPreparation(t.Context(), prepared, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if restored, err := codec.RestorePreparation(t.Context(), b, 1, plan, wire); err != nil || restored.state == nil || restored.state.grants[0].Payload().ExpiresAt != payload.ExpiresAt {
		t.Fatal("original required-change custody did not restore unchanged", err)
	}
	changed := plan
	changed.RequiredPasswordChangeUserID = "other"
	if _, err := codec.RestorePreparation(t.Context(), b, 1, changed, wire); err == nil {
		t.Fatal("encrypted original custody retargeted")
	}
}
