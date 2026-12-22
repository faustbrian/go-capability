package identitycapability

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type currentAddressConsumptionFixture struct {
	issuer   *Issuer
	config   IssuerConfig
	binding  identity.CommandBinding
	origin   identity.CommandID
	previous kernel.RecipientRecord
	intent   [32]byte
	scope    CurrentAddressChangeConsumptionScope
	proof    capability.Proof
	payload  capability.Payload
	expected kernel.CapabilityPlan
}

func currentAddressConsumption(t *testing.T) currentAddressConsumptionFixture {
	t.Helper()
	i, config, original, payload := issuerFixture(t)
	now := config.Crypto.Clock()
	r := kernel.RecipientRecord{
		Query:                kernel.RecipientQuery{TenantID: original.TenantID, UserID: original.UserID, Kind: identity.IdentifierEmail, CanonicalValue: "old@example.test", Eligibility: kernel.RecipientVerified},
		User:                 identity.User{TenantID: original.TenantID, ID: original.UserID, Status: identity.StatusActive, Version: 7},
		Identifier:           identity.Identifier{ID: "old-email", UserID: original.UserID, Kind: identity.IdentifierEmail, CanonicalValue: "old@example.test", Verified: true, Primary: true, Version: 3},
		Verification:         identity.Verification{IdentifierID: "old-email", State: identity.VerificationVerified, VerifiedAt: now.Add(-time.Minute), Version: 5},
		UserAuthorityVersion: 9, IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 13, ObservedAt: now,
	}
	intent := [32]byte{17}
	scope, err := NewCurrentAddressChangeConsumptionScope(original.CommandID, r, intent)
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.CurrentAddressChangeRequestOperation()
	original.OperationID, original.SchemaID, original.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	original.ActorID, original.ActorKind = identity.ActorID(original.UserID), authorization.SubjectUser
	original.RecordID, original.PolicyID, original.PolicyVersion, original.CorrelationID = string(r.Identifier.ID), "email-policy", 1, string(original.CommandID)
	payload.Operation, payload.Resource, payload.CorrelationID = original.OperationID, original.RecordID, string(original.CommandID)
	payload.IssuedAt, payload.NotBefore = now, now
	payload.Caveats, err = kernel.CurrentAddressChangeRequestCaveats(r, intent)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := i.Prepare(t.Context(), original, []capability.Payload{payload})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 {
		t.Fatal("original old-address issuance unavailable", err)
	}
	proof := prepared.state.proofs[0]
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	binding := original
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.SchemaID, binding.RecordID, binding.CorrelationID = "identity.email.change-request.current-confirm-v1", "pending-email", string(binding.CommandID)
	return currentAddressConsumptionFixture{issuer: i, config: config, binding: binding, origin: original.CommandID, previous: r, intent: intent, scope: scope, proof: proof, payload: prepared.state.grants[0].Payload(), expected: plan.Grants[0]}
}

func TestPrepareCurrentAddressChangeConsumptionPreservesOriginalIssuance(t *testing.T) {
	f := currentAddressConsumption(t)
	// The default rotates, but the original durable replay-key version must not.
	f.config.CurrentReplayKeyVersion = 1
	verifier, err := NewIssuer(f.config)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := verifier.PrepareCurrentAddressChangeConsumption(t.Context(), f.binding, f.proof, f.expected.ProofFingerprint, f.expected.ReplayKeyVersion, f.scope)
		if err != nil || got != f.expected || got.Purpose != "identity.email.change-request" {
			t.Fatal("original current-address proof identity changed", err)
		}
	}
	if _, err := f.issuer.service.Verify(t.Context(), f.proof, "identity.email.change-request", f.config.Audience); err != nil {
		t.Fatal("preparation consumed or transferred the original proof", err)
	}
}

func TestPrepareCurrentAddressChangeConsumptionRejectsForeignExpectedScope(t *testing.T) {
	f := currentAddressConsumption(t)
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"tenant":             func(b *identity.CommandBinding) { b.TenantID = "another-tenant" },
		"subject":            func(b *identity.CommandBinding) { b.UserID = "another-user" },
		"actor":              func(b *identity.CommandBinding) { b.ActorID = "another-user" },
		"old target":         func(b *identity.CommandBinding) { b.RecordID = string(f.previous.Identifier.ID) },
		"operation":          func(b *identity.CommandBinding) { b.OperationID = "identity.email.change-confirm" },
		"new-address schema": func(b *identity.CommandBinding) { b.SchemaID = "identity.email.change-request.native-v1" },
		"initial schema":     func(b *identity.CommandBinding) { b.SchemaID = kernel.CurrentAddressChangeRequestOperation().SchemaID },
		"future schema":      func(b *identity.CommandBinding) { b.SchemaVersion++ },
		"issuance command":   func(b *identity.CommandBinding) { b.CommandID = f.origin },
	} {
		t.Run(name, func(t *testing.T) {
			binding := f.binding
			mutate(&binding)
			if out, err := f.issuer.PrepareCurrentAddressChangeConsumption(t.Context(), binding, f.proof, f.expected.ProofFingerprint, 2, f.scope); err == nil || out != (kernel.CapabilityPlan{}) {
				t.Fatal("foreign continuation admitted", err)
			}
		})
	}
	for name, mutate := range map[string]func(*identity.CommandID, *kernel.RecipientRecord, *[32]byte){
		"original request": func(origin *identity.CommandID, _ *kernel.RecipientRecord, _ *[32]byte) {
			*origin = f.binding.CommandID
		},
		"previous identifier version":   func(_ *identity.CommandID, r *kernel.RecipientRecord, _ *[32]byte) { r.Identifier.Version++ },
		"previous verification version": func(_ *identity.CommandID, r *kernel.RecipientRecord, _ *[32]byte) { r.Verification.Version++ },
		"candidate intent":              func(_ *identity.CommandID, _ *kernel.RecipientRecord, intent *[32]byte) { intent[1]++ },
	} {
		t.Run(name, func(t *testing.T) {
			origin, previous, intent := f.origin, f.previous, f.intent
			mutate(&origin, &previous, &intent)
			scope, err := NewCurrentAddressChangeConsumptionScope(origin, previous, intent)
			if err != nil {
				t.Fatal("valid foreign comparison fixture failed", err)
			}
			if out, err := f.issuer.PrepareCurrentAddressChangeConsumption(t.Context(), f.binding, f.proof, f.expected.ProofFingerprint, 2, scope); err == nil || out != (kernel.CapabilityPlan{}) {
				t.Fatal("changed old-address or candidate intent admitted")
			}
		})
	}
}

func TestPrepareCurrentAddressChangeConsumptionRejectsForeignSignedScope(t *testing.T) {
	f := currentAddressConsumption(t)
	for name, mutate := range map[string]func(*capability.Payload){
		"new-address purpose":  func(p *capability.Payload) { p.Operation = "identity.identifier.verify" },
		"OTP purpose":          func(p *capability.Payload) { p.Operation = "identity.otp.password-reset" },
		"OneTap purpose":       func(p *capability.Payload) { p.Operation = string(oneTapCallbackPurpose) },
		"tenant":               func(p *capability.Payload) { p.Tenant = "another-tenant" },
		"subject":              func(p *capability.Payload) { p.Subject = "another-user" },
		"old address":          func(p *capability.Payload) { p.Resource = "another-old-email" },
		"request origin":       func(p *capability.Payload) { p.CorrelationID = string(f.binding.CommandID) },
		"old version":          func(p *capability.Payload) { p.Caveats["email.identifier-version"] = "4" },
		"old verification":     func(p *capability.Payload) { p.Caveats["email.verification-version"] = "6" },
		"candidate intent":     func(p *capability.Payload) { p.Caveats["email.intent"] = hex.EncodeToString(make([]byte, 32)) },
		"profile":              func(p *capability.Payload) { p.Caveats["email.profile"] = "management-v1" },
		"unsupported metadata": func(p *capability.Payload) { p.Caveats["extra"] = "unsupported" },
	} {
		t.Run(name, func(t *testing.T) {
			payload := f.payload
			payload.ID, payload.Caveats = "signed-foreign-current-address", maps.Clone(payload.Caveats)
			mutate(&payload)
			proof, _, err := f.issuer.service.Issue(t.Context(), payload)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
			grant, err := f.issuer.service.Verify(t.Context(), proof, capability.Purpose(payload.Operation), f.config.Audience)
			if err != nil {
				t.Fatal("signed scope fixture did not reach selected bridge", err)
			}
			if out, err := f.issuer.PrepareCurrentAddressChangeConsumption(t.Context(), f.binding, proof, grant.EnvelopeDigest(), 2, f.scope); !errors.Is(err, identity.ForbiddenError{}) || out != (kernel.CapabilityPlan{}) {
				t.Fatal("signed foreign scope admitted", err)
			}
		})
	}
}

func TestPrepareCurrentAddressChangeConsumptionPreservesExclusiveExpiry(t *testing.T) {
	f := currentAddressConsumption(t)
	observed := f.payload.ExpiresAt.Add(-time.Nanosecond)
	f.config.Crypto.Clock = func() time.Time { return observed }
	f.config.Crypto.Skew = time.Minute
	verifier, err := NewIssuer(f.config)
	if err != nil {
		t.Fatal(err)
	}
	for _, instant := range []time.Time{observed, f.payload.ExpiresAt, f.payload.ExpiresAt.Add(time.Second)} {
		observed = instant
		if _, err := verifier.service.Verify(t.Context(), f.proof, "identity.email.change-request", f.config.Audience); err != nil {
			t.Fatal("skew fixture did not reach exclusive boundary", err)
		}
		out, err := verifier.PrepareCurrentAddressChangeConsumption(t.Context(), f.binding, f.proof, f.expected.ProofFingerprint, 2, f.scope)
		if instant.Before(f.payload.ExpiresAt) {
			if err != nil || out != f.expected {
				t.Fatal("original expiry changed", err)
			}
		} else if !errors.Is(err, identity.ForbiddenError{}) || out != (kernel.CapabilityPlan{}) {
			t.Fatal("skew renewed original old-address authority", err)
		}
	}
}

func TestPrepareCurrentAddressChangeConsumptionRejectsForeignCustody(t *testing.T) {
	f := currentAddressConsumption(t)
	for name, envelope := range map[string][32]byte{"absent": {}, "substituted": {99}} {
		t.Run(name, func(t *testing.T) {
			if out, err := f.issuer.PrepareCurrentAddressChangeConsumption(t.Context(), f.binding, f.proof, envelope, 2, f.scope); err == nil || out != (kernel.CapabilityPlan{}) {
				t.Fatal("original envelope custody replaced", err)
			}
		})
	}
	for _, key := range []uint32{0, 99} {
		if out, err := f.issuer.PrepareCurrentAddressChangeConsumption(t.Context(), f.binding, f.proof, f.expected.ProofFingerprint, key, f.scope); err == nil || out != (kernel.CapabilityPlan{}) {
			t.Fatal("missing retained replay key substituted", err)
		}
	}
	if out, err := f.issuer.PrepareCurrentAddressChangeConsumption(t.Context(), f.binding, capability.Proof{}, f.expected.ProofFingerprint, 2, f.scope); err == nil || out != (kernel.CapabilityPlan{}) {
		t.Fatal("missing proof custody admitted", err)
	}
	var absent *Issuer
	if out, err := absent.PrepareCurrentAddressChangeConsumption(t.Context(), f.binding, f.proof, f.expected.ProofFingerprint, 2, f.scope); err == nil || out != (kernel.CapabilityPlan{}) {
		t.Fatal("missing issuer admitted", err)
	}
	//glippy:ignore nil-context -- deliberately test rejection of a nil caller context
	if out, err := f.issuer.PrepareCurrentAddressChangeConsumption(nil, f.binding, f.proof, f.expected.ProofFingerprint, 2, f.scope); err == nil || out != (kernel.CapabilityPlan{}) {
		t.Fatal("missing bounded context admitted", err)
	}
	// The underlying signature verifier still has its valid fixed clock; this
	// separately exercises the selected bridge's post-verification time fence.
	f.issuer.clock = func() time.Time { return time.Time{} }
	if out, err := f.issuer.PrepareCurrentAddressChangeConsumption(t.Context(), f.binding, f.proof, f.expected.ProofFingerprint, 2, f.scope); !errors.Is(err, identity.UnavailableError{}) || out != (kernel.CapabilityPlan{}) {
		t.Fatal("unavailable exclusive-expiry clock admitted", err)
	}
}

func TestCurrentAddressChangeConsumptionScopeIsBoundedAndRedacted(t *testing.T) {
	f := currentAddressConsumption(t)
	if _, err := NewCurrentAddressChangeConsumptionScope("", f.previous, f.intent); err == nil {
		t.Fatal("empty origin selected")
	}
	if _, err := NewCurrentAddressChangeConsumptionScope(f.origin, f.previous, [32]byte{}); err == nil {
		t.Fatal("zero candidate intent selected")
	}
	unverified := f.previous
	unverified.Identifier.Verified, unverified.Verification.State, unverified.Verification.VerifiedAt = false, identity.VerificationPending, time.Time{}
	if _, err := NewCurrentAddressChangeConsumptionScope(f.origin, unverified, f.intent); err == nil {
		t.Fatal("unverified old address selected")
	}
	for _, marker := range []string{string(f.origin), f.previous.Identifier.CanonicalValue, hex.EncodeToString(f.intent[:])} {
		if strings.Contains(fmt.Sprintf("%+v", f.scope), marker) {
			t.Fatal("original scope entered diagnostics")
		}
	}
	if _, err := json.Marshal(f.scope); err == nil {
		t.Fatal("scope serialized implicitly")
	}
	if out, err := f.issuer.PrepareCurrentAddressChangeConsumption(t.Context(), f.binding, f.proof, f.expected.ProofFingerprint, 2, CurrentAddressChangeConsumptionScope{}); err == nil || out != (kernel.CapabilityPlan{}) {
		t.Fatal("zero scope admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := f.issuer.PrepareCurrentAddressChangeConsumption(ctx, f.binding, f.proof, f.expected.ProofFingerprint, 2, f.scope); !errors.Is(err, context.Canceled) || out != (kernel.CapabilityPlan{}) {
		t.Fatal("cancellation changed classification or returned proof metadata", err)
	}
}
