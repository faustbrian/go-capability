package identitycapability

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func ssoBreakGlassOriginFixture(t testing.TB) (*Issuer, IssuerConfig, identity.CommandBinding, PreparedIssuance, capability.Proof) {
	t.Helper()
	i, config, b, issuedAt := ssoBreakGlassIssuerFixture(t)
	b.CorrelationID = string(b.CommandID)
	prepared, err := i.PrepareSSOBreakGlass(context.Background(), b, 7, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	return i, config, b, prepared, prepared.state.proofs[0]
}

func TestSSOBreakGlassOriginAuthenticatesExactOriginalWithoutReissuing(t *testing.T) {
	i, config, b, prepared, proof := ssoBreakGlassOriginFixture(t)
	grant, err := i.authenticateSSOBreakGlassOrigin(context.Background(), proof, b.TenantID, b.RecordID, 7)
	if err != nil || !reflect.DeepEqual(grant.Payload(), prepared.state.grants[0].Payload()) {
		t.Fatal("typed origin authentication changed original signed authority", err)
	}
	plan, err := i.grantReplayPlan(grant, i.current)
	if err != nil || plan != prepared.state.plan.Grants[0] {
		t.Fatal("origin rederived another replay identity", err)
	}
	config.CurrentReplayKeyVersion = 3
	config.RetainedReplayKeys[3] = [32]byte{3}
	rotated, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := rotated.grantReplayPlan(grant, plan.ReplayKeyVersion)
	if err != nil || retained != plan {
		t.Fatal("key rotation replaced retained original replay identity", err)
	}
	if _, err := i.grantSubjectPlan(identity.CommandBinding{TenantID: b.TenantID}, string(b.UserID), grant, i.current); err == nil {
		t.Fatal("generic origin profile admitted dedicated break-glass purpose")
	}
	for _, call := range []func() error{
		func() error {
			_, _, _, err := i.ReadIssuanceOrigin(context.Background(), nil, proof, "identity.sso.break-glass.consume")
			return err
		},
		func() error {
			_, _, _, err := i.ValidateIssuedProof(context.Background(), nil, proof, "identity.sso.break-glass.consume")
			return err
		},
	} {
		if err := call(); err == nil {
			t.Fatal("generic reader accepted dedicated recovery purpose")
		}
	}
	grant, command, metadata, err := i.ReadSSOBreakGlassOrigin(context.Background(), nil, proof, b.TenantID, b.RecordID, 7)
	if err == nil || grant.Payload().Version != 0 || command != "" || metadata != (kernel.CapabilityPlan{}) {
		t.Fatal("missing primary returned original issuance authority")
	}
}

func TestSSOBreakGlassOriginRejectsForeignScopeAndStrictOriginalTime(t *testing.T) {
	i, config, b, _, proof := ssoBreakGlassOriginFixture(t)
	for _, selected := range []struct {
		tenant       identity.TenantID
		organization string
		version      uint64
	}{
		{"foreign", b.RecordID, 7}, {b.TenantID, "foreign", 7}, {b.TenantID, b.RecordID, 8},
		{b.TenantID, b.RecordID, 0}, {b.TenantID, b.RecordID, ^uint64(0)},
	} {
		if grant, err := i.authenticateSSOBreakGlassOrigin(context.Background(), proof, selected.tenant, selected.organization, selected.version); err == nil || grant.Payload().Version != 0 {
			t.Fatal("foreign expected recovery scope retained grant")
		}
	}
	issued := config.Crypto.Clock()
	for _, now := range []time.Time{issued.Add(-time.Nanosecond), issued.Add(15 * time.Minute), issued.Add(15*time.Minute + time.Nanosecond)} {
		i.clock = func() time.Time { return now }
		if grant, err := i.authenticateSSOBreakGlassOrigin(context.Background(), proof, b.TenantID, b.RecordID, 7); err == nil || grant.Payload().Version != 0 {
			t.Fatal("future or exclusively expired original retained authority")
		}
	}
	i.clock = config.Crypto.Clock
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if grant, err := i.authenticateSSOBreakGlassOrigin(cancelled, proof, b.TenantID, b.RecordID, 7); err == nil || grant.Payload().Version != 0 {
		t.Fatal("cancelled origin authentication retained grant")
	}
}

func TestSSOBreakGlassOriginRejectsAuthenticatedBroaderPayload(t *testing.T) {
	i, config, b, prepared, _ := ssoBreakGlassOriginFixture(t)
	original := prepared.state.grants[0].Payload()
	for name, mutate := range map[string]func(*capability.Payload){
		"noncanonical origin":  func(p *capability.Payload) { p.CorrelationID = "not-a-command" },
		"missing subject":      func(p *capability.Payload) { p.Subject = ""; p.Bearer = true },
		"noncanonical subject": func(p *capability.Payload) { p.Subject = "recipient with spaces" },
		"longer lifetime":      func(p *capability.Payload) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
		"extra caveat":         func(p *capability.Payload) { p.Caveats["foreign"] = "scope" },
		"noncanonical version": func(p *capability.Payload) { p.Caveats["sso.break-glass.policy-version"] = "07" },
		"multiple uses":        func(p *capability.Payload) { p.MaxUses = 2 },
		"multiple audiences":   func(p *capability.Payload) { p.Audiences = []string{"identity.sso.break-glass", "foreign"} },
		"foreign purpose":      func(p *capability.Payload) { p.Operation = "identity.identifier.verify" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := original
			candidate.Caveats = map[string]string{"sso.break-glass.policy-version": "7"}
			mutate(&candidate)
			proof, _, err := i.service.Issue(context.Background(), candidate)
			if err != nil {
				t.Fatal("broader signed fixture unavailable", err)
			}
			if grant, err := i.authenticateSSOBreakGlassOrigin(context.Background(), proof, b.TenantID, b.RecordID, 7); err == nil || grant.Payload().Version != 0 {
				t.Fatal("signed broader payload retained recovery authority")
			}
		})
	}
	config.Audience = "foreign"
	foreign, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	if grant, err := foreign.authenticateSSOBreakGlassOrigin(context.Background(), prepared.state.proofs[0], b.TenantID, b.RecordID, 7); err == nil || grant.Payload().Version != 0 {
		t.Fatal("foreign audience selected dedicated origin")
	}
	if grant, err := i.authenticateSSOBreakGlassOrigin(context.Background(), capability.Proof{}, b.TenantID, b.RecordID, 7); !errors.As(err, new(identity.ForbiddenError)) || grant.Payload().Version != 0 {
		t.Fatal("missing signature did not deny without projection", err)
	}
	wrongVerifier, err := capability.NewHMACSHA256Verifier([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	config.Audience = "identity.sso.break-glass"
	config.Crypto.Resolver, err = capability.NewKeySet([]capability.Key{{Issuer: config.Crypto.Issuer, ID: "signing-v1", Verifier: wrongVerifier}})
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	if grant, err := wrongKey.authenticateSSOBreakGlassOrigin(context.Background(), prepared.state.proofs[0], b.TenantID, b.RecordID, 7); !errors.As(err, new(identity.ForbiddenError)) || grant.Payload().Version != 0 {
		t.Fatal("foreign signature key retained original projection", err)
	}
}

func TestSSOBreakGlassOriginAdmitsShortenedLifetimeUntilItsOwnExpiry(t *testing.T) {
	i, config, b, prepared, _ := ssoBreakGlassOriginFixture(t)
	candidate := prepared.state.grants[0].Payload()
	candidate.Caveats = map[string]string{"sso.break-glass.policy-version": "7"}
	candidate.ExpiresAt = candidate.IssuedAt.Add(2 * time.Minute)
	proof, _, err := i.service.Issue(context.Background(), candidate)
	if err != nil {
		t.Fatal("shortened signed fixture unavailable", err)
	}
	i.clock = func() time.Time { return candidate.IssuedAt.Add(time.Minute) }
	if grant, err := i.authenticateSSOBreakGlassOrigin(context.Background(), proof, b.TenantID, b.RecordID, 7); err != nil || !grant.Payload().ExpiresAt.Equal(candidate.ExpiresAt) {
		t.Fatal("shortened original lost recovery authority before its own expiry", err)
	}
	i.clock = func() time.Time { return candidate.ExpiresAt }
	if grant, err := i.authenticateSSOBreakGlassOrigin(context.Background(), proof, b.TenantID, b.RecordID, 7); err == nil || grant.Payload().Version != 0 {
		t.Fatal("shortened original outlived its own expiry")
	}
	i.clock = config.Crypto.Clock
}
