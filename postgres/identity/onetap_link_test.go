package identitycapability

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
)

// oneTapLinkIssuerFixture is the signed-in link start: the user is actor and
// subject, the flow is the record, and the grant has the link's own purpose.
func oneTapLinkIssuerFixture(t testing.TB) (*Issuer, IssuerConfig, identity.CommandBinding, capability.Payload) {
	t.Helper()
	i, config, b, payload := oneTapConsumptionFixture(t)
	b.SchemaID = oneTapLinkStartSchema
	b.UserID, b.ActorID, b.ActorKind = "member-a", "member-a", authorization.SubjectUser
	b.AnonymousFlowID = ""
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	b.RecordID = string(flow)
	payload.Subject, payload.Resource, payload.Operation = string(b.UserID), b.RecordID, string(oneTapLinkCallbackPurpose)
	return i, config, b, payload
}

func TestOneTapLinkIssuanceIsScopedToItsUserAndPurpose(t *testing.T) {
	i, config, link, payload := oneTapLinkIssuerFixture(t)
	prepared, err := i.Prepare(context.Background(), link, []capability.Payload{payload})
	if err != nil {
		t.Fatal("signed-in link start could not issue its grant", err)
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 || plan.Grants[0].Purpose != oneTapLinkCallbackPurpose {
		t.Fatal("link grant lost its own purpose", err)
	}
	if err := i.ValidateCapabilityIssuance(link, plan); err != nil {
		t.Fatal("a link grant could not be staged", err)
	}
	swapped := plan
	swapped.Grants = append([]identitypostgres.CapabilityPlan(nil), plan.Grants...)
	swapped.Grants[0].Purpose = oneTapCallbackPurpose
	if err := i.ValidateCapabilityIssuance(link, swapped); err == nil {
		t.Fatal("a link start staged a sign-in grant purpose")
	}
	proof := prepared.state.proofs[0]
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	if _, err := i.PrepareOneTapLinkCallbackConsumption(context.Background(), link, proof, plan.Grants[0].ReplayKeyVersion); err != nil {
		t.Fatal("the link callback could not consume its own grant", err)
	}
	if _, err := i.PrepareOneTapCallbackConsumption(context.Background(), link, proof, plan.Grants[0].ReplayKeyVersion); err == nil {
		t.Fatal("the sign-in consumption accepted a link start")
	}
	codec, _ := preparationFixture(t, i, config)
	wire, err := codec.CheckpointPreparation(t.Context(), prepared, 3, nil)
	if err != nil {
		t.Fatal("a link grant could not be checkpointed", err)
	}
	restored, err := codec.RestorePreparation(t.Context(), link, 3, plan, wire)
	if err != nil || len(restored.state.grants) != 1 || restored.state.grants[0].EnvelopeDigest() != prepared.state.grants[0].EnvelopeDigest() {
		t.Fatal("the original link grant was not restored", err)
	}
	other := link
	other.UserID, other.ActorID = "member-b", "member-b"
	if _, err := codec.RestorePreparation(t.Context(), other, 3, plan, wire); err == nil {
		t.Fatal("another user restored the link grant")
	}
	for name, change := range map[string]func(*identity.CommandBinding, *capability.Payload){
		"signin purpose": func(_ *identity.CommandBinding, p *capability.Payload) { p.Operation = string(oneTapCallbackPurpose) },
		"other subject":  func(_ *identity.CommandBinding, p *capability.Payload) { p.Subject = "member-b" },
		"service actor": func(b *identity.CommandBinding, _ *capability.Payload) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"other actor":    func(b *identity.CommandBinding, _ *capability.Payload) { b.ActorID = "member-b" },
		"anonymous flow": func(b *identity.CommandBinding, _ *capability.Payload) { b.AnonymousFlowID = b.RecordID },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, b, p := oneTapLinkIssuerFixture(t)
			change(&b, &p)
			if prepared, err := i.Prepare(context.Background(), b, []capability.Payload{p}); err == nil {
				if plan, _ := prepared.Plan(); len(plan.Grants) == 1 {
					t.Fatal("link start issued a foreign or sign-in grant")
				}
			}
		})
	}
}

func TestOneTapSigninAndLinkGrantsAreNotInterchangeable(t *testing.T) {
	i, _, signin, payload := oneTapConsumptionFixture(t)
	linkPayload := payload
	linkPayload.Operation = string(oneTapLinkCallbackPurpose)
	if _, err := i.Prepare(context.Background(), signin, []capability.Payload{linkPayload}); err == nil {
		t.Fatal("anonymous start issued a link grant")
	}
	prepared, err := i.Prepare(context.Background(), signin, []capability.Payload{payload})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := prepared.Plan()
	if err != nil {
		t.Fatal(err)
	}
	proof := prepared.state.proofs[0]
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	if _, err := i.PrepareOneTapLinkCallbackConsumption(context.Background(), signin, proof, plan.Grants[0].ReplayKeyVersion); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("link consumption accepted an anonymous start", err)
	}
	_, _, link, _ := oneTapLinkIssuerFixture(t)
	link.TenantID, link.CorrelationID, link.CommandID = signin.TenantID, signin.CorrelationID, signin.CommandID
	if plan, err := i.PrepareOneTapLinkCallbackConsumption(context.Background(), link, proof, plan.Grants[0].ReplayKeyVersion); err == nil || plan != (identitypostgres.CapabilityPlan{}) {
		t.Fatal("a sign-in grant was consumable as a link", err)
	}
}
