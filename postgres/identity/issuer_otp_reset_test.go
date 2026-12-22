package identitycapability

import (
	"bytes"
	"context"
	"crypto/sha256"
	"maps"
	"testing"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func otpResetIssuerFixture(t *testing.T) (*Issuer, IssuerConfig, identity.CommandBinding, capability.Payload) {
	t.Helper()
	i, config, binding, payload := issuerFixture(t)
	binding = registrationIssuerBinding(binding)
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	op := identity.OTPPasswordResetRequestOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	binding.AnonymousFlowID, binding.CorrelationID = string(flow), string(binding.CommandID)
	payload.Subject, payload.Operation = "existing-user", "identity.otp.password-reset"
	payload.Resource, payload.CorrelationID = "identity.password/password", string(binding.CommandID)
	payload.Caveats = map[string]string{
		"password.reset-profile": "email-otp-v1", "password.otp.flow": string(flow),
		"password.otp.challenge": string(binding.CommandID), "password.otp.policy-version": "1",
		"password.otp.verification-version": "2", "password.factor-version": "3",
		"password.otp.browser-binding": "0101010101010101010101010101010101010101010101010101010101010101",
	}
	return i, config, binding, payload
}

func TestOTPResetRecipientPreservesOriginalCustody(t *testing.T) {
	i, config, binding, payload := otpResetIssuerFixture(t)
	prepared, err := i.PrepareOTPPasswordResetRecipient(context.Background(), binding, "existing-user", payload)
	if err != nil {
		t.Fatal("selected original recipient denied", err)
	}
	plan, err := prepared.Plan()
	if err != nil || plan.ResetRecipientUserID != "existing-user" || plan.RegistrationUserID != "" || plan.MagicLinkRecipientUserID != "" || plan.MFAContinuationUserID != "" || plan.RequiredPasswordChangeUserID != "" || len(plan.Grants) != 1 || plan.Grants[0].Purpose != "identity.otp.password-reset" {
		t.Fatal("selected recipient or purpose changed", err)
	}
	if err := i.ValidateCapabilityIssuance(binding, plan); err != nil {
		t.Fatal("selected original plan rejected", err)
	}
	ordinaryPlan := plan
	ordinaryPlan.Grants = append([]kernel.CapabilityPlan(nil), plan.Grants...)
	ordinaryPlan.Grants[0].Purpose = "identity.password.reset-complete"
	if err := i.ValidateCapabilityIssuance(binding, ordinaryPlan); err == nil {
		t.Fatal("selected issuance plan accepted ordinary reset purpose")
	}
	native := kernel.CommandPlan{
		Feature: &kernel.FeatureRegistration{
			Contributor: kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1},
			Operation:   identity.OTPPasswordResetRequestOperation(),
		},
		SubjectType: "user", Lifecycle: &kernel.LifecyclePlan{EventType: "otp.password-reset.requested.v1"},
		Contributors: []kernel.ContributorDescriptor{
			{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
			{Owner: "audit/postgres", ContractID: "audit.records", Version: 1},
			{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1},
			{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1},
			i.Descriptor(),
		},
		Audits:             []kernel.AuditPlan{{EventType: binding.OperationID, SchemaVersion: 1, BindingDigest: [32]byte{1}, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, RetentionClass: "protected"}},
		CapabilityIssuance: &plan,
	}
	if digest, err := kernel.FeaturePlanDigest(binding, [32]byte{1}, native); err != nil || digest == ([32]byte{}) {
		t.Fatal("original issuer output rejected by public Kernel grammar", err)
	}
	codec, _ := preparationFixture(t, i, config)
	var fingerprint [32]byte
	disclosures := 0
	wire, err := codec.CheckpointPreparation(context.Background(), prepared, 7, func(_ context.Context, index uint16, proof []byte) error {
		if index != 0 {
			t.Fatal("unexpected additional grant")
		}
		disclosures++
		fingerprint = sha256.Sum256(proof)
		return nil
	})
	if err != nil || disclosures != 1 || fingerprint != plan.Grants[0].ProofFingerprint {
		t.Fatal("original hidden proof custody lost", err)
	}
	again, err := codec.CheckpointPreparation(context.Background(), prepared, 7, func(context.Context, uint16, []byte) error {
		t.Fatal("retry renewed original disclosure")
		return nil
	})
	if err != nil || !bytes.Equal(wire, again) {
		t.Fatal("retry changed original encrypted bytes", err)
	}
	restored, err := codec.RestorePreparation(context.Background(), binding, 7, plan, wire)
	if err != nil {
		t.Fatal("original selected custody not restored", err)
	}
	grants, err := restored.Grants()
	if err != nil || len(grants) != 1 {
		t.Fatal("original grant unavailable", err)
	}
	got := grants[0].Payload()
	if got.Subject != payload.Subject || got.Tenant != payload.Tenant || got.Operation != payload.Operation || got.Resource != payload.Resource || got.CorrelationID != payload.CorrelationID || got.ExpiresAt != payload.ExpiresAt || !maps.Equal(got.Caveats, payload.Caveats) || grants[0].EnvelopeDigest() != fingerprint {
		t.Fatal("restoration retargeted or renewed the original grant")
	}
	if err := restored.TransferForDelivery(context.Background(), 0, func(context.Context, []byte) error {
		t.Fatal("restoration disclosed original hidden proof")
		return nil
	}); err == nil {
		t.Fatal("restoration renewed disclosure authority")
	}
	if err := i.Stage(context.Background(), kernel.Work{}, restored); err == nil {
		t.Fatal("selected issuer bypassed coordinator Work authority")
	}
	for name, mutate := range map[string]func(*identity.CommandBinding, *kernel.CapabilityIssuancePlan){
		"ordinary request": func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) { *b = resetIssuerBinding(*b) },
		"ordinary OTP":     func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) { b.SchemaID = "otp-send" },
		"foreign browser": func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) {
			b.AnonymousFlowID = string(b.CommandID)
		},
		"recipient": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) { p.ResetRecipientUserID = "foreign" },
		"ordinary purpose": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.Grants[0].Purpose = "identity.password.reset-complete"
		},
		"additional grant": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.Grants = append(p.Grants, p.Grants[0])
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, changed := binding, plan
			changed.Grants = append([]kernel.CapabilityPlan(nil), plan.Grants...)
			mutate(&b, &changed)
			if out, err := codec.RestorePreparation(context.Background(), b, 7, changed, wire); err == nil || out.state != nil {
				t.Fatal("foreign selected original custody restored")
			}
		})
	}
}

func TestOTPResetRecipientRejectsForeignProfiles(t *testing.T) {
	i, _, binding, payload := otpResetIssuerFixture(t)
	for name, mutate := range map[string]func(*identity.CommandBinding, *identity.UserID, *capability.Payload){
		"ordinary request": func(b *identity.CommandBinding, _ *identity.UserID, _ *capability.Payload) {
			*b = resetIssuerBinding(*b)
		},
		"ordinary OTP": func(b *identity.CommandBinding, _ *identity.UserID, _ *capability.Payload) { b.SchemaID = "otp-send" },
		"wrong operation": func(b *identity.CommandBinding, _ *identity.UserID, _ *capability.Payload) {
			b.OperationID = "identity.password.reset-request"
		},
		"schema version": func(b *identity.CommandBinding, _ *identity.UserID, _ *capability.Payload) { b.SchemaVersion++ },
		"user scope": func(b *identity.CommandBinding, _ *identity.UserID, _ *capability.Payload) {
			b.UserID = "existing-user"
		},
		"record":          func(b *identity.CommandBinding, _ *identity.UserID, _ *capability.Payload) { b.RecordID = "password" },
		"missing browser": func(b *identity.CommandBinding, _ *identity.UserID, _ *capability.Payload) { b.AnonymousFlowID = "" },
		"invalid browser": func(b *identity.CommandBinding, _ *identity.UserID, _ *capability.Payload) {
			b.AnonymousFlowID = "invalid"
		},
		"empty recipient":   func(_ *identity.CommandBinding, u *identity.UserID, _ *capability.Payload) { *u = "" },
		"invalid recipient": func(_ *identity.CommandBinding, u *identity.UserID, _ *capability.Payload) { *u = "\x00" },
		"subject":           func(_ *identity.CommandBinding, _ *identity.UserID, p *capability.Payload) { p.Subject = "foreign" },
		"tenant":            func(_ *identity.CommandBinding, _ *identity.UserID, p *capability.Payload) { p.Tenant = "foreign" },
		"ordinary purpose": func(_ *identity.CommandBinding, _ *identity.UserID, p *capability.Payload) {
			p.Operation = "identity.password.reset-complete"
		},
		"bearer":        func(_ *identity.CommandBinding, _ *identity.UserID, p *capability.Payload) { p.Bearer = true },
		"multiple uses": func(_ *identity.CommandBinding, _ *identity.UserID, p *capability.Payload) { p.MaxUses = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			b, user, p := binding, identity.UserID("existing-user"), payload
			mutate(&b, &user, &p)
			if out, err := i.PrepareOTPPasswordResetRecipient(context.Background(), b, user, p); err == nil || out.state != nil {
				t.Fatal("foreign OTP reset profile accepted")
			}
		})
	}
	if out, err := i.PrepareResetRecipient(context.Background(), binding, "existing-user", payload); err == nil || out.state != nil {
		t.Fatal("ordinary reset admitted selected OTP issuance")
	}
	if out, err := i.PrepareResetRecipient(context.Background(), resetIssuerBinding(binding), "existing-user", payload); err == nil || out.state != nil {
		t.Fatal("ordinary request relabelled selected OTP purpose")
	}
	if out, err := i.Prepare(context.Background(), binding, []capability.Payload{payload}); err == nil || out.state != nil {
		t.Fatal("generic issuance acquired anonymous recipient authority")
	}
	if out, err := i.PrepareRegistration(context.Background(), binding, "existing-user", []capability.Payload{payload}); err == nil || out.state != nil {
		t.Fatal("signup acquired selected OTP recipient authority")
	}
	_, _, ordinary, _ := issuerFixture(t)
	payload.Subject = string(ordinary.UserID)
	if out, err := i.Prepare(context.Background(), ordinary, []capability.Payload{payload}); err == nil || out.state != nil {
		t.Fatal("generic issuance borrowed selected OTP purpose")
	}
}
