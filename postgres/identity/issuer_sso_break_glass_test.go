package identitycapability

import (
	"context"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func ssoBreakGlassIssuerFixture(t testing.TB) (*Issuer, IssuerConfig, identity.CommandBinding, time.Time) {
	t.Helper()
	_, config, b, _ := issuerFixture(t)
	config.Audience = "identity.sso.break-glass"
	i, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	b.ActorID, b.ActorKind = "issuing-administrator", authorization.SubjectUser
	b.UserID = "independent-recipient"
	b.OperationID, b.SchemaID, b.SchemaVersion = "identity.sso.break-glass.issue", "identity.sso.break-glass.issue.native-v1", 1
	b.RecordID, b.PolicyID, b.PolicyVersion = "exact-organization", "administration-policy", 9
	b.CorrelationID = "original-break-glass-issuance"
	return i, config, b, config.Crypto.Clock()
}

func TestSSOBreakGlassIssuerOwnsExactSignedScopeAndRestoration(t *testing.T) {
	i, config, b, issuedAt := ssoBreakGlassIssuerFixture(t)
	prepared, err := i.PrepareSSOBreakGlass(context.Background(), b, 7, issuedAt)
	if err != nil {
		t.Fatal("dedicated break-glass preparation failed", err)
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 || i.ValidateCapabilityIssuance(b, plan) != nil {
		t.Fatal("dedicated break-glass plan invalid", err)
	}
	metadata := plan.Grants[0]
	if metadata.Purpose != "identity.sso.break-glass.consume" || metadata.MaxUses != 1 || metadata.ExpiresAt != issuedAt.Add(15*time.Minute) {
		t.Fatal("break-glass metadata changed purpose, lifetime or one-use custody")
	}
	if b.PolicyVersion != 9 || string(b.ActorID) == string(b.UserID) {
		t.Fatal("fixture collapsed authorization policy or independent recipient")
	}
	codec, _ := preparationFixture(t, i, config)
	wire, err := codec.CheckpointPreparation(context.Background(), prepared, 3, func(ctx context.Context, _ uint16, token []byte) error {
		grant, err := capability.Verify(ctx, string(token), config.Crypto.Resolver, capability.VerifyOptions{Issuer: config.Crypto.Issuer, Now: issuedAt, Limits: config.Crypto.Limits})
		if err != nil {
			t.Fatal("original break-glass envelope did not authenticate", err)
		}
		want := capability.Payload{Version: 1, ID: metadata.CapabilityID, Issuer: config.Crypto.Issuer, Audiences: []string{"identity.sso.break-glass"}, Subject: string(b.UserID), Tenant: string(b.TenantID), Resource: b.RecordID, Operation: "identity.sso.break-glass.consume", CorrelationID: b.CorrelationID, IssuedAt: issuedAt, NotBefore: issuedAt, ExpiresAt: issuedAt.Add(15 * time.Minute), MaxUses: 1, Caveats: map[string]string{"sso.break-glass.policy-version": "7"}}
		if !reflect.DeepEqual(grant.Payload(), want) || grant.EnvelopeDigest() != metadata.ProofFingerprint {
			t.Fatal("signed break-glass scope or policy revision changed")
		}
		return nil
	})
	if err != nil {
		t.Fatal("checkpoint original break-glass custody", err)
	}
	restored, err := codec.RestorePreparation(context.Background(), b, 3, plan, wire)
	if err != nil || restored.state == nil || restored.state.binding != b || !reflect.DeepEqual(restored.state.grants[0].Payload(), prepared.state.grants[0].Payload()) {
		t.Fatal("restoration changed original break-glass authority", err)
	}
	if restored.TransferForDelivery(context.Background(), 0, func(context.Context, []byte) error { t.Fatal("restoration disclosed a credential"); return nil }) == nil {
		t.Fatal("restoration renewed disclosure custody")
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"recipient":            func(b *identity.CommandBinding) { b.UserID += "-foreign" },
		"administrator":        func(b *identity.CommandBinding) { b.ActorID += "-foreign" },
		"organization":         func(b *identity.CommandBinding) { b.RecordID += "-foreign" },
		"correlation":          func(b *identity.CommandBinding) { b.CorrelationID += "-foreign" },
		"authorization policy": func(b *identity.CommandBinding) { b.PolicyVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := b
			mutate(&foreign)
			if _, err := codec.RestorePreparation(context.Background(), foreign, 3, plan, wire); err == nil {
				t.Fatal("foreign original scope restored break-glass custody")
			}
		})
	}
}

func TestSSOBreakGlassIssuerKeyedCorrelationPreservesBindingAndCanonicalGrant(t *testing.T) {
	i, config, b, issuedAt := ssoBreakGlassIssuerFixture(t)
	digest := [32]byte{1}
	b.CorrelationID = "sso-issue-keyed-v1_" + base64.RawURLEncoding.EncodeToString(digest[:])
	prepared, err := i.PrepareSSOBreakGlass(context.Background(), b, 7, issuedAt)
	if err != nil {
		t.Fatal("prepare keyed break-glass issuance", err)
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 || prepared.state.binding != b {
		t.Fatal("keyed preparation changed original binding or plan", err)
	}
	grants, err := prepared.Grants()
	if err != nil || len(grants) != 1 || grants[0].Payload().CorrelationID != string(b.CommandID) {
		t.Fatal("keyed signed grant did not use canonical command correlation", err)
	}
	codec, _ := preparationFixture(t, i, config)
	wire, err := codec.CheckpointPreparation(context.Background(), prepared, 3, nil)
	if err != nil {
		t.Fatal("checkpoint keyed original custody", err)
	}
	restored, err := codec.RestorePreparation(context.Background(), b, 3, plan, wire)
	if err != nil || restored.state == nil || restored.state.binding != b {
		t.Fatal("restore lost original keyed command binding", err)
	}
	restoredGrants, err := restored.Grants()
	if err != nil || len(restoredGrants) != 1 || !reflect.DeepEqual(restoredGrants[0].Payload(), grants[0].Payload()) {
		t.Fatal("restored staging projection changed canonical keyed grant", err)
	}
	canonicalBinding := b
	canonicalBinding.CorrelationID = string(b.CommandID)
	if _, err := codec.RestorePreparation(context.Background(), canonicalBinding, 3, plan, wire); err == nil {
		t.Fatal("canonical grant correlation replaced original keyed checkpoint binding")
	}

	candidate := grants[0].Payload()
	candidate.CorrelationID = b.CorrelationID
	proof, _, err := i.service.Issue(context.Background(), candidate)
	if err != nil {
		t.Fatal("sign noncanonical keyed grant fixture", err)
	}
	t.Cleanup(func() {
		if err := proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }); err != nil {
			t.Error("release noncanonical keyed proof custody", err)
		}
	})
	grant, err := i.service.Verify(context.Background(), proof, ssoBreakGlassConsumePurpose, ssoBreakGlassAudience)
	if err != nil {
		t.Fatal("authenticate noncanonical keyed grant fixture", err)
	}
	if _, err := i.grantSubjectPlan(b, string(b.UserID), grant, i.current); err == nil {
		t.Fatal("keyed journal correlation accepted as signed staging or restoration scope")
	}
}

func TestSSOBreakGlassIssuerRejectsMalformedReservedCorrelation(t *testing.T) {
	i, _, b, issuedAt := ssoBreakGlassIssuerFixture(t)
	digest := [32]byte{1}
	encoded := base64.RawURLEncoding.EncodeToString(digest[:])
	for name, correlation := range map[string]string{
		"empty digest":      "sso-issue-keyed-v1_",
		"short digest":      "sso-issue-keyed-v1_" + encoded[:42],
		"padded digest":     "sso-issue-keyed-v1_" + encoded + "=",
		"invalid alphabet":  "sso-issue-keyed-v1_" + strings.Repeat("!", 43),
		"zero digest":       "sso-issue-keyed-v1_" + strings.Repeat("A", 43),
		"noncanonical bits": "sso-issue-keyed-v1_" + encoded[:42] + "B",
	} {
		t.Run(name, func(t *testing.T) {
			binding := b
			binding.CorrelationID = correlation
			if prepared, err := i.PrepareSSOBreakGlass(context.Background(), binding, 7, issuedAt); err == nil || prepared.state != nil {
				t.Fatal("malformed reserved correlation prepared a break-glass grant")
			}
			payload := capability.Payload{Version: 1, Issuer: i.issuer, Audiences: []string{ssoBreakGlassAudience}, Subject: string(binding.UserID), Tenant: string(binding.TenantID), Resource: binding.RecordID, Operation: string(ssoBreakGlassConsumePurpose), CorrelationID: string(binding.CommandID), IssuedAt: issuedAt, NotBefore: issuedAt, ExpiresAt: issuedAt.Add(ssoBreakGlassLifetime), MaxUses: 1, Caveats: map[string]string{ssoBreakGlassPolicyCaveat: "7"}}
			if ssoBreakGlassPayload(binding, payload) {
				t.Fatal("malformed reserved correlation accepted canonical grant during restoration or staging")
			}
		})
	}
}

// These cases constrain selection of the existing three-way absence proof.
// Durable non-commit still requires the coordinator's native frozen RecoveryWork.
func TestSSOBreakGlassIssuerKeyedAbsenceProfile(t *testing.T) {
	i, _, binding, issuedAt := ssoBreakGlassIssuerFixture(t)
	digest := [32]byte{1}
	binding.CorrelationID = "sso-issue-keyed-v1_" + base64.RawURLEncoding.EncodeToString(digest[:])
	prepared, err := i.PrepareSSOBreakGlass(context.Background(), binding, 7, issuedAt)
	if err != nil {
		t.Fatal("prepare original keyed issuance", err)
	}
	t.Cleanup(func() {
		if err := prepared.TransferForDelivery(context.Background(), 0, func(context.Context, []byte) error { return nil }); err != nil {
			t.Error("release original keyed issuance custody", err)
		}
	})
	original, err := prepared.Plan()
	if err != nil || !i.ssoBreakGlassKeyedAbsenceProfile(binding, original) {
		t.Fatal("exact keyed issuance cannot select frozen absence proof", err)
	}
	want := original
	want.Grants = append([]kernel.CapabilityPlan(nil), original.Grants...)
	expired := original
	expired.Grants = append([]kernel.CapabilityPlan(nil), original.Grants...)
	expired.Grants[0].ExpiresAt = time.Unix(1, 0).UTC()
	if !i.ssoBreakGlassKeyedAbsenceProfile(binding, expired) || expired.Grants[0].ExpiresAt != time.Unix(1, 0).UTC() {
		t.Fatal("historical expiry renewed or mistaken for issuance outcome")
	}
	for name, mutate := range map[string]func(*identity.CommandBinding, *kernel.CapabilityIssuancePlan){
		"ordinary correlation": func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) {
			b.CorrelationID = "original-break-glass-issuance"
		},
		"command correlation": func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) {
			b.CorrelationID = string(b.CommandID)
		},
		"malformed keyed": func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) {
			b.CorrelationID = "sso-issue-keyed-v1_invalid"
		},
		"sibling operation": func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) {
			b.OperationID = "identity.sso.break-glass.consume"
		},
		"sibling schema": func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) {
			b.SchemaID = "identity.sso.break-glass.consume.native-v1"
		},
		"schema version":       func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) { b.SchemaVersion++ },
		"missing recipient":    func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) { b.UserID = "" },
		"missing organization": func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) { b.RecordID = "" },
		"missing actor":        func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) { b.ActorID = "" },
		"service actor": func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"anonymous flow": func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) { b.AnonymousFlowID = "foreign-flow" },
		"registration": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.RegistrationUserID = binding.UserID
		},
		"reset": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.ResetRecipientUserID = binding.UserID
		},
		"magic link": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.MagicLinkRecipientUserID = binding.UserID
		},
		"MFA": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.MFAContinuationUserID = binding.UserID
		},
		"no grant": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) { p.Grants = nil },
		"second grant": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.Grants = append(p.Grants, p.Grants[0])
		},
		"wrong purpose": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.Grants[0].Purpose = "identity.identifier.verify"
		},
		"foreign contributor": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) { p.Contributor.Owner = "foreign" },
		"retired replay key":  func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) { p.Grants[0].ReplayKeyVersion = 99 },
		"multiple uses":       func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) { p.Grants[0].MaxUses = 2 },
		"missing fingerprint": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.Grants[0].ProofFingerprint = [32]byte{}
		},
		"missing replay": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.Grants[0].ReplayDigest = [32]byte{}
		},
		"missing expiry": func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.Grants[0].ExpiresAt = time.Time{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, plan := binding, original
			plan.Grants = append([]kernel.CapabilityPlan(nil), original.Grants...)
			mutate(&b, &plan)
			if i.ssoBreakGlassKeyedAbsenceProfile(b, plan) {
				t.Fatal("foreign or broader issuance selected keyed SSO absence proof")
			}
		})
	}
	if !reflect.DeepEqual(original, want) || prepared.state.binding != binding {
		t.Fatal("absence profile changed original frozen plan or keyed binding")
	}
}

func TestSSOBreakGlassIssuerRejectsGenericAndMalformedPreparation(t *testing.T) {
	i, config, binding, issuedAt := ssoBreakGlassIssuerFixture(t)
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"operation":            func(b *identity.CommandBinding) { b.OperationID = "identity.profile.update" },
		"schema":               func(b *identity.CommandBinding) { b.SchemaID += "-foreign" },
		"schema version":       func(b *identity.CommandBinding) { b.SchemaVersion++ },
		"organization":         func(b *identity.CommandBinding) { b.RecordID = "" },
		"recipient":            func(b *identity.CommandBinding) { b.UserID = "" },
		"actor":                func(b *identity.CommandBinding) { b.ActorID = "" },
		"service actor":        func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		"anonymous flow":       func(b *identity.CommandBinding) { b.AnonymousFlowID = "foreign-flow" },
		"correlation":          func(b *identity.CommandBinding) { b.CorrelationID = "" },
		"authorization policy": func(b *identity.CommandBinding) { b.PolicyVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			b := binding
			mutate(&b)
			if _, err := i.PrepareSSOBreakGlass(context.Background(), b, 7, issuedAt); err == nil {
				t.Fatal("malformed break-glass scope prepared")
			}
		})
	}
	for _, version := range []uint64{0, ^uint64(0)} {
		if _, err := i.PrepareSSOBreakGlass(context.Background(), binding, version, issuedAt); err == nil {
			t.Fatal("non-successor-capable break-glass policy prepared")
		}
	}
	for _, instant := range []time.Time{time.Time{}, issuedAt.Add(time.Nanosecond), issuedAt.In(time.FixedZone("foreign", 3600))} {
		if _, err := i.PrepareSSOBreakGlass(context.Background(), binding, 7, instant); err == nil {
			t.Fatal("noncanonical break-glass issue time prepared")
		}
	}
	config.Audience = "identity"
	foreign, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.PrepareSSOBreakGlass(context.Background(), binding, 7, issuedAt); err == nil {
		t.Fatal("foreign-audience issuer prepared break-glass credential")
	}
	payload := capability.Payload{Version: 1, Issuer: config.Crypto.Issuer, Audiences: []string{"identity.sso.break-glass"}, Subject: string(binding.UserID), Tenant: string(binding.TenantID), Resource: binding.RecordID, Operation: "identity.sso.break-glass.consume", CorrelationID: binding.CorrelationID, IssuedAt: issuedAt, NotBefore: issuedAt, ExpiresAt: issuedAt.Add(15 * time.Minute), MaxUses: 1, Caveats: map[string]string{"sso.break-glass.policy-version": "7"}}
	if _, err := i.Prepare(context.Background(), binding, []capability.Payload{payload}); err == nil {
		t.Fatal("generic preparation manufactured dedicated break-glass credential")
	}
	ordinary := binding
	ordinary.OperationID, ordinary.SchemaID = "identity.profile.update", "profile-update"
	if _, err := i.Prepare(context.Background(), ordinary, []capability.Payload{payload}); err == nil {
		t.Fatal("ordinary operation manufactured break-glass consume purpose")
	}
	payload.Operation = "identity.identifier.verify"
	if _, err := i.Prepare(context.Background(), binding, []capability.Payload{payload}); err == nil {
		t.Fatal("break-glass issue operation manufactured another purpose")
	}
}

func TestSSOBreakGlassIssuerRejectsPlanCrossWorkflowOverrides(t *testing.T) {
	i, _, b, issuedAt := ssoBreakGlassIssuerFixture(t)
	prepared, err := i.PrepareSSOBreakGlass(context.Background(), b, 7, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := prepared.Plan()
	for name, mutate := range map[string]func(*kernel.CapabilityIssuancePlan){
		"registration": func(p *kernel.CapabilityIssuancePlan) { p.RegistrationUserID = b.UserID },
		"reset":        func(p *kernel.CapabilityIssuancePlan) { p.ResetRecipientUserID = b.UserID },
		"magiclink":    func(p *kernel.CapabilityIssuancePlan) { p.MagicLinkRecipientUserID = b.UserID },
		"MFA":          func(p *kernel.CapabilityIssuancePlan) { p.MFAContinuationUserID = b.UserID },
		"second grant": func(p *kernel.CapabilityIssuancePlan) { p.Grants = append(p.Grants, p.Grants[0]) },
		"purpose":      func(p *kernel.CapabilityIssuancePlan) { p.Grants[0].Purpose = "identity.identifier.verify" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := plan
			candidate.Grants = append([]kernel.CapabilityPlan(nil), plan.Grants...)
			mutate(&candidate)
			if i.ValidateCapabilityIssuance(b, candidate) == nil {
				t.Fatal("cross-workflow override borrowed break-glass issuance")
			}
		})
	}
}

func TestSSOBreakGlassIssuerRejectsSignedBroaderGrantOnReplay(t *testing.T) {
	i, _, b, issuedAt := ssoBreakGlassIssuerFixture(t)
	prepared, err := i.PrepareSSOBreakGlass(context.Background(), b, 7, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	original := prepared.state.grants[0].Payload()
	for name, mutate := range map[string]func(*capability.Payload){
		"organization":          func(p *capability.Payload) { p.Resource += "-foreign" },
		"recipient":             func(p *capability.Payload) { p.Subject += "-foreign" },
		"correlation":           func(p *capability.Payload) { p.CorrelationID += "-foreign" },
		"longer lifetime":       func(p *capability.Payload) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
		"different activation":  func(p *capability.Payload) { p.NotBefore = p.NotBefore.Add(-time.Second) },
		"extra caveat":          func(p *capability.Payload) { p.Caveats["foreign"] = "scope" },
		"zero revision":         func(p *capability.Payload) { p.Caveats["sso.break-glass.policy-version"] = "0" },
		"noncanonical revision": func(p *capability.Payload) { p.Caveats["sso.break-glass.policy-version"] = "07" },
		"overflowing successor": func(p *capability.Payload) { p.Caveats["sso.break-glass.policy-version"] = "18446744073709551615" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := original
			candidate.Caveats = map[string]string{"sso.break-glass.policy-version": "7"}
			mutate(&candidate)
			proof, _, err := i.service.Issue(context.Background(), candidate)
			if err != nil {
				t.Fatal("cryptographic fixture could not sign structurally valid broader payload", err)
			}
			t.Cleanup(func() {
				if err := proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }); err != nil {
					t.Error("release test proof custody", err)
				}
			})
			grant, err := i.service.Verify(context.Background(), proof, "identity.sso.break-glass.consume", "identity.sso.break-glass")
			if err != nil {
				t.Fatal("broader signed fixture did not authenticate", err)
			}
			if _, err := i.grantSubjectPlan(b, string(b.UserID), grant, i.current); err == nil {
				t.Fatal("broader signed grant borrowed break-glass staging or restoration metadata")
			}
		})
	}
}

func TestSSOBreakGlassIssuerShortensButNeverExtendsTheLifetime(t *testing.T) {
	i, _, b, issuedAt := ssoBreakGlassIssuerFixture(t)
	for name, expiresAt := range map[string]time.Time{
		"one second":   issuedAt.Add(time.Second),
		"five minutes": issuedAt.Add(5 * time.Minute),
		"exact bound":  issuedAt.Add(15 * time.Minute),
	} {
		t.Run(name, func(t *testing.T) {
			prepared, err := i.PrepareSSOBreakGlassUntil(context.Background(), b, 7, issuedAt, expiresAt)
			if err != nil {
				t.Fatal("bounded expiry refused", err)
			}
			plan, err := prepared.Plan()
			if err != nil || len(plan.Grants) != 1 || plan.Grants[0].ExpiresAt != expiresAt || i.ValidateCapabilityIssuance(b, plan) != nil {
				t.Fatal("shortened grant did not keep its exact expiry", err)
			}
			if payload := prepared.state.grants[0].Payload(); !payload.ExpiresAt.Equal(expiresAt) || !ssoBreakGlassPayload(b, payload) {
				t.Fatal("shortened signed payload failed the replay profile")
			}
		})
	}
	for name, expiresAt := range map[string]time.Time{
		"above the bound": issuedAt.Add(15*time.Minute + time.Second),
		"at issuance":     issuedAt,
		"in the past":     issuedAt.Add(-time.Second),
		"subsecond":       issuedAt.Add(time.Minute + time.Millisecond),
		"non-UTC":         issuedAt.Add(time.Minute).In(time.FixedZone("east", 3600)),
		"zero":            {},
	} {
		t.Run(name, func(t *testing.T) {
			if prepared, err := i.PrepareSSOBreakGlassUntil(context.Background(), b, 7, issuedAt, expiresAt); err == nil || prepared.state != nil {
				t.Fatal("out-of-bound expiry signed a grant")
			}
		})
	}
	fixed, err := i.PrepareSSOBreakGlass(context.Background(), b, 7, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	if plan, err := fixed.Plan(); err != nil || plan.Grants[0].ExpiresAt != issuedAt.Add(15*time.Minute) {
		t.Fatal("original constructor no longer signs exactly fifteen minutes", err)
	}
}

func TestSSOBreakGlassShortenedGrantCannotBorrowTheOriginalPlan(t *testing.T) {
	i, config, b, issuedAt := ssoBreakGlassIssuerFixture(t)
	original, err := i.PrepareSSOBreakGlass(context.Background(), b, 7, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	shortened, err := i.PrepareSSOBreakGlassUntil(context.Background(), b, 7, issuedAt, issuedAt.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	originalPlan, err := original.Plan()
	if err != nil {
		t.Fatal(err)
	}
	shortenedPlan, err := shortened.Plan()
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(originalPlan.Grants[0], shortenedPlan.Grants[0]) ||
		originalPlan.Grants[0].ExpiresAt == shortenedPlan.Grants[0].ExpiresAt ||
		originalPlan.Grants[0].ProofFingerprint == shortenedPlan.Grants[0].ProofFingerprint {
		t.Fatal("shortened grant produced the original plan metadata")
	}
	grant := shortened.state.grants[0]
	if metadata, err := i.grantSubjectPlan(b, string(b.UserID), grant, i.current); err != nil || reflect.DeepEqual(metadata, originalPlan.Grants[0]) {
		t.Fatal("shortened grant restaged as the original plan", err)
	}
	codec, _ := preparationFixture(t, i, config)
	originalWire, err := codec.CheckpointPreparation(context.Background(), original, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	shortenedWire, err := codec.CheckpointPreparation(context.Background(), shortened, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	if restored, err := codec.RestorePreparation(context.Background(), b, 3, originalPlan, shortenedWire); err == nil || restored.state != nil {
		t.Fatal("shortened custody restored under the original plan")
	}
	if restored, err := codec.RestorePreparation(context.Background(), b, 3, shortenedPlan, originalWire); err == nil || restored.state != nil {
		t.Fatal("original custody restored under the shortened plan")
	}
	if restored, err := codec.RestorePreparation(context.Background(), b, 3, shortenedPlan, shortenedWire); err != nil || restored.state == nil {
		t.Fatal("shortened custody did not restore under its own plan", err)
	}
}
