package identitycapability

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPrepareSSODomainChallengeConsumptionProviderBinding(t *testing.T) {
	for _, method := range []string{"dns", "https"} {
		t.Run(method, func(t *testing.T) {
			i, config, binding, payload, selected := ssoDomainConsumptionFixture(t)
			selected.Intent.ProviderID, selected.Intent.ProviderVersion = "selected-provider", 3
			selected.Intent.Method = method
			payload.Caveats["provider"], payload.Caveats["provider-version"] = selected.Intent.ProviderID, "3"
			if method == "https" {
				payload.Caveats["method"] = "https-well-known"
			}
			proof, grant := ssoDomainProof(t, i, config, payload, &selected)
			got, err := prepareSSODomainChallengeConsumption(t, i, t.Context(), binding, proof, 1, selected)
			want, wantErr := i.grantReplayPlan(grant, 1)
			if err != nil || wantErr != nil || got != want || got.Purpose != "identity.sso.domain-verify" {
				t.Fatal("exact provider binding lost original signed claim and replay metadata", err)
			}
			retained, err := i.service.Verify(t.Context(), proof, "identity.sso.domain-verify", config.Audience)
			if err != nil || retained.EnvelopeDigest() != selected.Digest || retained.Payload().Caveats["provider"] != selected.Intent.ProviderID {
				t.Fatal("selected preparation transferred or changed original proof custody", err)
			}
		})
	}
}

func TestPrepareSSODomainChallengeConsumptionRejectsNonexactProviderCaveats(t *testing.T) {
	for name, alter := range map[string]func(*capability.Payload){
		"foreign provider":      func(p *capability.Payload) { p.Caveats["provider"] = "foreign-provider" },
		"provider case":         func(p *capability.Payload) { p.Caveats["provider"] = "Selected-provider" },
		"foreign version":       func(p *capability.Payload) { p.Caveats["provider-version"] = "4" },
		"noncanonical version":  func(p *capability.Payload) { p.Caveats["provider-version"] = "03" },
		"zero version":          func(p *capability.Payload) { p.Caveats["provider-version"] = "0" },
		"missing provider":      func(p *capability.Payload) { delete(p.Caveats, "provider") },
		"missing version":       func(p *capability.Payload) { delete(p.Caveats, "provider-version") },
		"legacy domain only":    func(p *capability.Payload) { delete(p.Caveats, "provider"); delete(p.Caveats, "provider-version") },
		"additional caveat":     func(p *capability.Payload) { p.Caveats["unselected"] = "value" },
		"foreign organization":  func(p *capability.Payload) { p.Caveats["organization"] = "foreign" },
		"foreign claim":         func(p *capability.Payload) { p.Resource = "foreign-claim" },
		"foreign method":        func(p *capability.Payload) { p.Caveats["method"] = "https-well-known" },
		"foreign challenge":     func(p *capability.Payload) { p.Caveats["challenge-generation"] = "3" },
		"foreign ownership":     func(p *capability.Payload) { p.Caveats["ownership-version"] = "8" },
		"missing legacy caveat": func(p *capability.Payload) { delete(p.Caveats, "domain") },
	} {
		t.Run(name, func(t *testing.T) {
			i, config, binding, payload, selected := ssoDomainConsumptionFixture(t)
			selected.Intent.ProviderID, selected.Intent.ProviderVersion = "selected-provider", 3
			payload.Caveats["provider"], payload.Caveats["provider-version"] = selected.Intent.ProviderID, "3"
			alter(&payload)
			proof, _ := ssoDomainProof(t, i, config, payload, &selected)
			got, err := prepareSSODomainChallengeConsumption(t, i, t.Context(), binding, proof, 1, selected)
			if !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
				t.Fatal("nonexact provider profile produced usable consumption metadata", err)
			}
		})
	}
}

func TestPrepareSSODomainChallengeConsumptionProviderSelectionCannotWidenLegacy(t *testing.T) {
	i, config, binding, payload, selected := ssoDomainConsumptionFixture(t)
	payload.Caveats["provider"], payload.Caveats["provider-version"] = "selected-provider", "3"
	proof, _ := ssoDomainProof(t, i, config, payload, &selected)
	if got, err := prepareSSODomainChallengeConsumption(t, i, t.Context(), binding, proof, 1, selected); !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
		t.Fatal("legacy domain-only selection accepted the wider provider-bound caveat set", err)
	}
	for name, alter := range map[string]func(*kernel.SSODomainChallengeIssuanceSelection){
		"provider only": func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Intent.ProviderID = "selected-provider" },
		"version only":  func(s *kernel.SSODomainChallengeIssuanceSelection) { s.Intent.ProviderVersion = 3 },
		"foreign pair": func(s *kernel.SSODomainChallengeIssuanceSelection) {
			s.Intent.ProviderID, s.Intent.ProviderVersion = "foreign-provider", 3
		},
		"foreign selected version": func(s *kernel.SSODomainChallengeIssuanceSelection) {
			s.Intent.ProviderID, s.Intent.ProviderVersion = "selected-provider", 4
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := selected
			alter(&changed)
			if got, err := prepareSSODomainChallengeConsumption(t, i, t.Context(), binding, proof, 1, changed); err == nil || got != (kernel.CapabilityPlan{}) {
				t.Fatal("partial or foreign provider selection produced usable metadata")
			}
		})
	}
}
