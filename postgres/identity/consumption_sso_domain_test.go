package identitycapability

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type ssoDomainChallengeConsumptionPreparer interface {
	PrepareSSODomainChallengeConsumption(context.Context, identity.CommandBinding, capability.Proof, uint32, kernel.SSODomainChallengeIssuanceSelection) (kernel.CapabilityPlan, error)
}

func prepareSSODomainChallengeConsumption(t *testing.T, issuer *Issuer, ctx context.Context, binding identity.CommandBinding, proof capability.Proof, version uint32, selected kernel.SSODomainChallengeIssuanceSelection) (kernel.CapabilityPlan, error) {
	t.Helper()
	preparer, ok := any(issuer).(ssoDomainChallengeConsumptionPreparer)
	if !ok {
		t.Fatal("native SSO domain challenge consumption preparation is unavailable")
	}
	return preparer.PrepareSSODomainChallengeConsumption(ctx, binding, proof, version, selected)
}

func ssoDomainConsumptionFixture(t *testing.T) (*Issuer, IssuerConfig, identity.CommandBinding, capability.Payload, kernel.SSODomainChallengeIssuanceSelection) {
	t.Helper()
	i, config, binding, payload := issuerFixture(t)
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = "identity.organization.domain.evidence.apply", "organization-domain-evidence", 1
	binding.RecordID, binding.ActorID, binding.ActorKind = "organization", identity.ActorID(binding.UserID), authorization.SubjectUser
	binding.PolicyID, binding.PolicyVersion, binding.CorrelationID = "organization", 1, string(binding.CommandID)
	origin, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	selected := kernel.SSODomainChallengeIssuanceSelection{
		TenantID: binding.TenantID, IssuerID: binding.UserID, CommandID: origin,
		Intent:      kernel.SSODomainChallengeIntent{OrganizationID: binding.RecordID, ClaimID: "immutable-claim", Domain: "example.test", OwnershipVersion: 7, ClaimVersion: 1, Method: "dns", Generation: 2},
		Fingerprint: [32]byte{3}, PreparationGeneration: 4, IssuedAt: config.Crypto.Clock(), ExpiresAt: payload.ExpiresAt,
	}
	payload.ID, payload.Resource, payload.Operation = "domain-challenge", selected.Intent.ClaimID, "identity.sso.domain-verify"
	payload.CorrelationID, payload.IssuedAt, payload.NotBefore = string(origin), selected.IssuedAt, selected.IssuedAt
	payload.Caveats = map[string]string{"organization": selected.Intent.OrganizationID, "domain": selected.Intent.Domain, "claim-version": "1", "method": "dns-txt", "ownership-version": "7", "challenge-generation": "2"}
	return i, config, binding, payload, selected
}

func ssoDomainProof(t *testing.T, issuer *Issuer, config IssuerConfig, payload capability.Payload, selected *kernel.SSODomainChallengeIssuanceSelection) (capability.Proof, capability.Grant) {
	t.Helper()
	proof, _, err := issuer.service.Issue(t.Context(), payload)
	if err != nil {
		t.Fatal("original proof fixture could not be issued", err)
	}
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	grant, err := issuer.service.Verify(t.Context(), proof, capability.Purpose(payload.Operation), config.Audience)
	if err != nil {
		t.Fatal("original proof fixture could not be authenticated", err)
	}
	selected.Digest = grant.EnvelopeDigest()
	return proof, grant
}

func TestPrepareSSODomainChallengeConsumptionPreservesOriginalClaimAndReplay(t *testing.T) {
	for _, method := range []string{"dns", "https"} {
		t.Run(method, func(t *testing.T) {
			i, config, binding, payload, selected := ssoDomainConsumptionFixture(t)
			selected.Intent.Method = method
			if method == "https" {
				payload.Caveats["method"] = "https-well-known"
			}
			proof, grant := ssoDomainProof(t, i, config, payload, &selected)
			plan, err := prepareSSODomainChallengeConsumption(t, i, t.Context(), binding, proof, 1, selected)
			want, wantErr := i.grantReplayPlan(grant, 1)
			if err != nil || wantErr != nil || plan != want || plan.Purpose != "identity.sso.domain-verify" || binding.RecordID == payload.Resource || binding.CommandID == selected.CommandID {
				t.Fatal("preparation did not preserve the original claim, purpose and replay metadata", err)
			}
			config.CurrentReplayKeyVersion, config.RetainedReplayKeys = 3, map[uint32][32]byte{1: {1}, 3: {3}}
			config.Crypto.Signer = resetNeverSigner{config.Crypto.Signer}
			rotated, err := NewIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			if again, err := prepareSSODomainChallengeConsumption(t, rotated, t.Context(), binding, proof, 1, selected); err != nil || again != plan {
				t.Fatal("key rotation or repeated preparation changed original replay identity", err)
			}
			if retained, err := i.service.Verify(t.Context(), proof, "identity.sso.domain-verify", config.Audience); err != nil || retained.EnvelopeDigest() != selected.Digest {
				t.Fatal("preparation transferred or changed original proof custody", err)
			}
		})
	}
}

func TestPrepareSSODomainChallengeConsumptionRejectsForeignSignedScope(t *testing.T) {
	for name, mutate := range map[string]func(*capability.Payload){
		"tenant":                   func(p *capability.Payload) { p.Tenant = "foreign" },
		"subject":                  func(p *capability.Payload) { p.Subject = "foreign" },
		"organization-as-resource": func(p *capability.Payload) { p.Resource = "organization" },
		"purpose":                  func(p *capability.Payload) { p.Operation = "identity.organization.domain.evidence.apply" },
		"organization":             func(p *capability.Payload) { p.Caveats["organization"] = "foreign" },
		"domain":                   func(p *capability.Payload) { p.Caveats["domain"] = "foreign.test" },
		"claim-version":            func(p *capability.Payload) { p.Caveats["claim-version"] = "2" },
		"ownership-version":        func(p *capability.Payload) { p.Caveats["ownership-version"] = "8" },
		"method":                   func(p *capability.Payload) { p.Caveats["method"] = "https-well-known" },
		"generation":               func(p *capability.Payload) { p.Caveats["challenge-generation"] = "3" },
		"noncanonical-generation":  func(p *capability.Payload) { p.Caveats["challenge-generation"] = "02" },
		"missing-caveat":           func(p *capability.Payload) { delete(p.Caveats, "ownership-version") },
		"extra-caveat":             func(p *capability.Payload) { p.Caveats["extra"] = "value" },
		"issued-window":            func(p *capability.Payload) { p.IssuedAt = p.IssuedAt.Add(-time.Second) },
		"not-before":               func(p *capability.Payload) { p.NotBefore = p.NotBefore.Add(-time.Second) },
		"expiry":                   func(p *capability.Payload) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
		"multiple-uses":            func(p *capability.Payload) { p.MaxUses = 2 },
		"extra-audience":           func(p *capability.Payload) { p.Audiences = []string{"identity", "other"} },
	} {
		t.Run(name, func(t *testing.T) {
			i, config, binding, payload, selected := ssoDomainConsumptionFixture(t)
			mutate(&payload)
			proof, _ := ssoDomainProof(t, i, config, payload, &selected)
			got, err := prepareSSODomainChallengeConsumption(t, i, t.Context(), binding, proof, 1, selected)
			if !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
				t.Fatal("foreign signed scope produced usable metadata", err)
			}
		})
	}
}

func TestPrepareSSODomainChallengeConsumptionRejectsForeignBindingAndSelection(t *testing.T) {
	i, config, binding, payload, selected := ssoDomainConsumptionFixture(t)
	proof, _ := ssoDomainProof(t, i, config, payload, &selected)
	for name, mutate := range map[string]func(*identity.CommandBinding, *kernel.SSODomainChallengeIssuanceSelection, *uint32){
		"operation": func(b *identity.CommandBinding, _ *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			b.OperationID = "identity.organization.domain.reserve"
		},
		"schema": func(b *identity.CommandBinding, _ *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			b.SchemaID = "other"
		},
		"schema-version": func(b *identity.CommandBinding, _ *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			b.SchemaVersion = 2
		},
		"actor": func(b *identity.CommandBinding, _ *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			b.ActorID = "foreign"
		},
		"tenant": func(b *identity.CommandBinding, _ *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			b.TenantID = "foreign"
		},
		"organization": func(b *identity.CommandBinding, _ *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			b.RecordID = "foreign"
		},
		"selection-user": func(_ *identity.CommandBinding, s *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			s.IssuerID = "foreign"
		},
		"selection-tenant": func(_ *identity.CommandBinding, s *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			s.TenantID = "foreign"
		},
		"selection-claim": func(_ *identity.CommandBinding, s *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			s.Intent.ClaimID = "foreign"
		},
		"selection-domain": func(_ *identity.CommandBinding, s *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			s.Intent.Domain = "foreign.test"
		},
		"selection-version": func(_ *identity.CommandBinding, s *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			s.Intent.OwnershipVersion++
		},
		"selection-generation": func(_ *identity.CommandBinding, s *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			s.Intent.Generation++
		},
		"selection-digest": func(_ *identity.CommandBinding, s *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			s.Digest = [32]byte{9}
		},
		"missing-origin": func(_ *identity.CommandBinding, s *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			s.CommandID = ""
		},
		"missing-fingerprint": func(_ *identity.CommandBinding, s *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			s.Fingerprint = [32]byte{}
		},
		"missing-preparation-generation": func(_ *identity.CommandBinding, s *kernel.SSODomainChallengeIssuanceSelection, _ *uint32) {
			s.PreparationGeneration = 0
		},
		"missing-key": func(_ *identity.CommandBinding, _ *kernel.SSODomainChallengeIssuanceSelection, key *uint32) {
			*key = 99
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, s, key := binding, selected, uint32(1)
			mutate(&b, &s, &key)
			if got, err := prepareSSODomainChallengeConsumption(t, i, t.Context(), b, proof, key, s); err == nil || got != (kernel.CapabilityPlan{}) {
				t.Fatal("foreign context produced usable metadata")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := prepareSSODomainChallengeConsumption(t, i, ctx, binding, proof, 1, selected); !errors.Is(err, context.Canceled) || got != (kernel.CapabilityPlan{}) {
		t.Fatal("cancelled preparation returned usable metadata", err)
	}
	config.Crypto.Skew = time.Minute
	config.Crypto.Clock = func() time.Time { return selected.ExpiresAt }
	expired, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := prepareSSODomainChallengeConsumption(t, expired, t.Context(), binding, proof, 1, selected); !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
		t.Fatal("verification skew renewed the original exclusive deadline", err)
	}
}

func TestPrepareSSODomainChallengeConsumptionClassifiesVerificationFailure(t *testing.T) {
	for _, mode := range []string{"unavailable", "panic", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			i, config, binding, payload, selected := ssoDomainConsumptionFixture(t)
			proof, _ := ssoDomainProof(t, i, config, payload, &selected)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			config.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) {
				if mode == "panic" {
					panic("verification collaborator failure")
				}
				if mode == "cancel" {
					cancel()
					return false, nil
				}
				return false, errors.New("verification unavailable")
			})
			reader, err := NewIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			var want error = identity.UnavailableError{}
			if mode == "cancel" {
				want = context.Canceled
			}
			if got, err := prepareSSODomainChallengeConsumption(t, reader, ctx, binding, proof, 1, selected); !errors.Is(err, want) || got != (kernel.CapabilityPlan{}) {
				t.Fatal("verification failure was misclassified or returned usable metadata", err)
			}
		})
	}
}
