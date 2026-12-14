package identitycapability

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func oauthReauthenticationIssuerFixture(t testing.TB) (*Issuer, IssuerConfig, identity.CommandBinding, capability.Payload) {
	t.Helper()
	i, c, b, p := oauthReauthenticationConsumptionFixture(t)
	p.ID = ""
	p.Caveats = map[string]string{"identity.oauth.reauthentication.binding": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{27}, 32))}
	return i, c, b, p
}

func cleanupOAuthReauthenticationIssuance(t testing.TB, p PreparedIssuance) {
	t.Helper()
	t.Cleanup(func() {
		if p.state == nil {
			return
		}
		for _, proof := range p.state.proofs {
			_ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		}
	})
}

func TestIssuerOAuthReauthenticationPreservesOriginalSignedGrant(t *testing.T) {
	i, c, b, p := oauthReauthenticationIssuerFixture(t)
	prepared, err := i.Prepare(context.Background(), b, []capability.Payload{p})
	if err != nil {
		t.Fatal("exact native reauthentication issuance", err)
	}
	cleanupOAuthReauthenticationIssuance(t, prepared)
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 || plan.Grants[0].Purpose != oauthReauthenticationCallbackPurpose || i.ValidateCapabilityIssuance(b, plan) != nil {
		t.Fatal("original one-use metadata absent", err)
	}
	grants, err := prepared.Grants()
	if err != nil || len(grants) != 1 {
		t.Fatal(err)
	}
	actual := grants[0].Payload()
	if actual.Subject != string(b.UserID) || actual.Tenant != string(b.TenantID) || actual.Resource != b.RecordID || actual.CorrelationID != b.CorrelationID || actual.Bearer || actual.MaxUses != 1 || !actual.IssuedAt.Equal(p.IssuedAt) || !actual.ExpiresAt.Equal(p.ExpiresAt) || actual.Caveats["identity.oauth.reauthentication.binding"] != p.Caveats["identity.oauth.reauthentication.binding"] {
		t.Fatal("issuance changed original scope/cutoff/caveat")
	}
	if actual.ID == "" {
		t.Fatal("issuer did not allocate its original ID")
	}
	want := plan.Grants[0]
	consumed, err := i.PrepareOAuthReauthenticationConsumption(context.Background(), b, prepared.state.proofs[0], want.ReplayKeyVersion)
	if err != nil || consumed != want {
		t.Fatal("published consumer changed original issuance metadata", err)
	}
	c.CurrentReplayKeyVersion = 3
	c.RetainedReplayKeys[3] = [32]byte{3}
	rotated, err := NewIssuer(c)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := rotated.PrepareOAuthReauthenticationConsumption(context.Background(), b, prepared.state.proofs[0], want.ReplayKeyVersion)
	if err != nil || retained != want {
		t.Fatal("original replay identity changed after rotation", err)
	}
	if err := prepared.TransferForDelivery(context.Background(), 0, func(_ context.Context, wire []byte) error {
		if sha256.Sum256(wire) != want.ProofFingerprint {
			t.Error("original signed bytes replaced")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestIssuerOAuthReauthenticationRejectsForeignScopeBeforeSigning(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding, *capability.Payload){
		"foreign actor": func(b *identity.CommandBinding, _ *capability.Payload) { b.ActorID = "other-user" },
		"service actor": func(b *identity.CommandBinding, _ *capability.Payload) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"wrong schema": func(b *identity.CommandBinding, _ *capability.Payload) {
			b.SchemaID = "identity.account.link-start.rp-v1"
		},
		"wrong operation":     func(b *identity.CommandBinding, _ *capability.Payload) { b.OperationID = "identity.account.link-start" },
		"anonymous flow":      func(b *identity.CommandBinding, _ *capability.Payload) { b.AnonymousFlowID = "other-flow" },
		"foreign subject":     func(_ *identity.CommandBinding, p *capability.Payload) { p.Subject = "other-user" },
		"foreign tenant":      func(_ *identity.CommandBinding, p *capability.Payload) { p.Tenant = "other-tenant" },
		"foreign resource":    func(_ *identity.CommandBinding, p *capability.Payload) { p.Resource = "other-transaction" },
		"foreign correlation": func(_ *identity.CommandBinding, p *capability.Payload) { p.CorrelationID = "other-correlation" },
		"ordinary callback":   func(_ *identity.CommandBinding, p *capability.Payload) { p.Operation = "identity.oauth.callback" },
		"SSO callback":        func(_ *identity.CommandBinding, p *capability.Payload) { p.Operation = "identity.sso.oidc-callback" },
		"link grant":          func(_ *identity.CommandBinding, p *capability.Payload) { p.Operation = "identity.account.link-token" },
		"multiple uses":       func(_ *identity.CommandBinding, p *capability.Payload) { p.MaxUses = 2 },
		"bearer":              func(_ *identity.CommandBinding, p *capability.Payload) { p.Bearer = true; p.Subject = "" },
		"foreign audience":    func(_ *identity.CommandBinding, p *capability.Payload) { p.Audiences = []string{"other"} },
		"extended window": func(_ *identity.CommandBinding, p *capability.Payload) {
			p.ExpiresAt = p.IssuedAt.Add(10*time.Minute + time.Second)
		},
		"subsecond issued": func(_ *identity.CommandBinding, p *capability.Payload) {
			p.IssuedAt = p.IssuedAt.Add(time.Nanosecond)
			p.NotBefore = p.IssuedAt
		},
		"changed not-before": func(_ *identity.CommandBinding, p *capability.Payload) { p.NotBefore = p.IssuedAt.Add(-time.Second) },
		"missing caveat":     func(_ *identity.CommandBinding, p *capability.Payload) { p.Caveats = nil },
		"foreign caveat key": func(_ *identity.CommandBinding, p *capability.Payload) {
			p.Caveats = map[string]string{"identity.oauth.rp.binding": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))}
		},
		"noncanonical caveat": func(_ *identity.CommandBinding, p *capability.Payload) {
			p.Caveats = map[string]string{"identity.oauth.reauthentication.binding": "padded-or-unbounded="}
		},
		"extra caveat": func(_ *identity.CommandBinding, p *capability.Payload) { p.Caveats["unselected"] = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			_, c, b, p := oauthReauthenticationIssuerFixture(t)
			c.Crypto.Signer = resetNeverSigner{c.Crypto.Signer}
			i, err := NewIssuer(c)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&b, &p)
			out, err := i.Prepare(context.Background(), b, []capability.Payload{p})
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || out.state != nil {
				t.Fatal("foreign issuance reached signing or acquired custody", err)
			}
		})
	}
}

func TestIssuerOAuthReauthenticationIsNotGenericOAuthSSOOrLink(t *testing.T) {
	i, _, b, p := oauthReauthenticationIssuerFixture(t)
	_, _, generic, _ := issuerFixture(t)
	for _, foreign := range []identity.CommandBinding{generic, oauthRPIssuerBinding(b, false), oauthRPIssuerBinding(b, true)} {
		if out, err := i.Prepare(context.Background(), foreign, []capability.Payload{p}); err == nil || out.state != nil {
			t.Fatal("another operation issued reserved reauthentication purpose")
		}
	}
	if out, err := i.Prepare(context.Background(), b, []capability.Payload{p, p}); err == nil || out.state != nil {
		t.Fatal("reauthentication produced more than one original grant")
	}
	prepared, err := i.Prepare(context.Background(), b, []capability.Payload{p})
	if err != nil {
		t.Fatal(err)
	}
	cleanupOAuthReauthenticationIssuance(t, prepared)
	plan, _ := prepared.Plan()
	if i.ValidateCapabilityIssuance(generic, plan) == nil {
		t.Fatal("generic metadata accepted reserved reauthentication purpose")
	}
	for _, mutate := range []func(*kernel.CapabilityIssuancePlan){
		func(p *kernel.CapabilityIssuancePlan) { p.RegistrationUserID = "other" },
		func(p *kernel.CapabilityIssuancePlan) { p.ResetRecipientUserID = "other" },
		func(p *kernel.CapabilityIssuancePlan) { p.MagicLinkRecipientUserID = "other" },
		func(p *kernel.CapabilityIssuancePlan) { p.MFAContinuationUserID = "other" },
		func(p *kernel.CapabilityIssuancePlan) { p.Grants = append(p.Grants, p.Grants[0]) },
		func(p *kernel.CapabilityIssuancePlan) { p.Grants[0].Purpose = "identity.oauth.callback" },
	} {
		foreign := plan
		foreign.Grants = append([]kernel.CapabilityPlan(nil), plan.Grants...)
		mutate(&foreign)
		if i.ValidateCapabilityIssuance(b, foreign) == nil {
			t.Fatal("foreign issuance metadata admitted")
		}
	}
}

func TestIssuerOAuthReauthenticationDoesNotRenewOriginalCutoff(t *testing.T) {
	for _, mode := range []string{"before original", "at expiry", "after final verification"} {
		t.Run(mode, func(t *testing.T) {
			_, c, b, p := oauthReauthenticationIssuerFixture(t)
			observed := p.IssuedAt
			c.Crypto.Skew = time.Minute
			c.Crypto.Clock = func() time.Time { return observed }
			if mode == "before original" {
				observed = p.IssuedAt.Add(-time.Second)
			}
			if mode == "at expiry" {
				observed = p.ExpiresAt
			}
			if mode == "after final verification" {
				c.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) {
					observed = p.ExpiresAt
					return false, nil
				})
			}
			i, err := NewIssuer(c)
			if err != nil {
				t.Fatal(err)
			}
			if out, err := i.Prepare(context.Background(), b, []capability.Payload{p}); err == nil || out.state != nil {
				t.Fatal("clock/skew renewed the original issuance window")
			}
		})
	}
	// An original local projection is historical metadata, not new issuance.
	i, c, b, p := oauthReauthenticationIssuerFixture(t)
	prepared, err := i.Prepare(context.Background(), b, []capability.Payload{p})
	if err != nil {
		t.Fatal(err)
	}
	cleanupOAuthReauthenticationIssuance(t, prepared)
	i.clock = func() time.Time { t.Fatal("historical Grants consulted the clock"); return c.Crypto.Clock() }
	if _, err := prepared.Grants(); err != nil {
		t.Fatal("historical metadata was renewed or lost", err)
	}
}

func TestIssuerOAuthReauthenticationKeepsCancellationAndOriginalShape(t *testing.T) {
	_, c, b, p := oauthReauthenticationIssuerFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	observed := p.IssuedAt
	c.Crypto.Skew = time.Minute
	c.Crypto.Clock = func() time.Time { return observed }
	c.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) {
		observed = p.ExpiresAt
		cancel()
		return false, nil
	})
	i, err := NewIssuer(c)
	if err != nil {
		t.Fatal(err)
	}
	var cancelled identity.CancelledError
	if out, err := i.Prepare(ctx, b, []capability.Payload{p}); !errors.As(err, &cancelled) || out.state != nil {
		t.Fatal("cancelled final verification acquired issuance or lost its classification", err)
	}
	for _, now := range []time.Time{{}, p.IssuedAt.Add(-time.Nanosecond), p.ExpiresAt, p.ExpiresAt.Add(time.Nanosecond)} {
		if oauthReauthenticationIssuanceCutoff(p, now) == nil {
			t.Fatal("invalid original cutoff admitted")
		}
	}
	if oauthReauthenticationIssuanceCutoff(p, p.IssuedAt) != nil {
		t.Fatal("original inclusive issuance boundary rejected")
	}
}
