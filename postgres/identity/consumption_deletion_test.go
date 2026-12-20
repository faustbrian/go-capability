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

type deletionConsumptionPreparer interface {
	PrepareDeletionConsumption(context.Context, identity.Command, capability.Proof, uint32) (kernel.CapabilityPlan, error)
}

func prepareDeletionConsumption(t *testing.T, issuer *Issuer, ctx context.Context, command identity.Command, proof capability.Proof, version uint32) (kernel.CapabilityPlan, error) {
	t.Helper()
	preparer, ok := any(issuer).(deletionConsumptionPreparer)
	if !ok {
		t.Fatal("native deletion confirmation consumption preparation is unavailable")
	}
	return preparer.PrepareDeletionConsumption(ctx, command, proof, version)
}

func deletionConsumptionFixture(t *testing.T) (*Issuer, IssuerConfig, identity.Command, capability.Proof, kernel.CapabilityPlan) {
	t.Helper()
	issuer, config, binding, _ := issuerFixture(t)
	binding.ActorKind, binding.ActorID = authorization.SubjectUser, identity.ActorID(binding.UserID)
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = identity.DeletionRequestOperation, identity.DeletionRequestSchema, 1
	binding.PolicyID, binding.PolicyVersion, binding.CorrelationID = "deletion", 1, string(binding.CommandID)
	request := identity.DeletionRequestCommandSpec{Binding: binding, ExpectedUserVersion: 3, ExpectedAuthorityVersion: 4, ExpectedPrivacyEpoch: 5,
		ExpectedLegalHoldVersion: 2, SessionID: "original-session", SessionVersion: 7, RetentionPolicyVersion: 1, ConsumerManifestSHA256: [32]byte{8}}
	now := config.Crypto.Clock()
	payload, err := identity.BuildDeletionConfirmationPayload(request, config.Crypto.Issuer, config.Audience, now, now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := issuer.Prepare(t.Context(), request.Binding, []capability.Payload{payload})
	if err != nil {
		t.Fatal("native original confirmation issuance failed", err)
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 {
		t.Fatal("native original confirmation metadata is absent", err)
	}
	proof, grant := prepared.state.proofs[0], prepared.state.grants[0]
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.OperationID, binding.SchemaID, binding.CorrelationID = identity.DeletionConfirmOperation, identity.DeletionConfirmSchema, string(binding.CommandID)
	command, err := identity.NewDeletionConfirmCommand(identity.DeletionConfirmCommandSpec{Binding: binding, Request: request, Grant: grant}, proof)
	if err != nil {
		t.Fatal("typed original confirmation is invalid", err)
	}
	return issuer, config, command, proof, plan.Grants[0]
}

func TestPrepareDeletionConsumptionPreservesOriginalIssuanceAndReplay(t *testing.T) {
	issuer, config, command, proof, original := deletionConsumptionFixture(t)
	plan, err := prepareDeletionConsumption(t, issuer, t.Context(), command, proof, original.ReplayKeyVersion)
	if err != nil || plan != original || plan.Purpose != identity.DeletionConfirmOperation {
		t.Fatal("confirmation preparation changed original purpose, expiry or replay identity", err)
	}
	config.CurrentReplayKeyVersion, config.RetainedReplayKeys = 3, map[uint32][32]byte{2: {2}, 3: {3}}
	config.Crypto.Signer = resetNeverSigner{config.Crypto.Signer}
	rotated, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if got, err := prepareDeletionConsumption(t, rotated, t.Context(), command, proof, original.ReplayKeyVersion); err != nil || got != original {
			t.Fatal("rotation or repeat preparation renewed original confirmation", err)
		}
	}
	retained, err := issuer.service.Verify(t.Context(), proof, identity.DeletionConfirmOperation, config.Audience)
	if err != nil || retained.EnvelopeDigest() != original.ProofFingerprint {
		t.Fatal("read-only preparation transferred or changed original proof custody", err)
	}
}

func TestPrepareDeletionConsumptionRejectsProofSubstitutionAndForeignScope(t *testing.T) {
	for name, mutate := range map[string]func(*capability.Payload){
		"same-scope-new-envelope": func(p *capability.Payload) { p.ID = "replacement" },
		"purpose":                 func(p *capability.Payload) { p.Operation = "identity.identifier.verify" },
		"tenant":                  func(p *capability.Payload) { p.Tenant = "foreign" },
		"subject":                 func(p *capability.Payload) { p.Subject = "foreign" },
		"resource":                func(p *capability.Payload) { p.Resource = "foreign" },
		"intent":                  func(p *capability.Payload) { p.Caveats["deletion_intent"] = "foreign" },
		"extra-caveat":            func(p *capability.Payload) { p.Caveats["extra"] = "foreign" },
		"expiry":                  func(p *capability.Payload) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			issuer, _, command, _, original := deletionConsumptionFixture(t)
			spec, _ := command.ConfirmDeletion()
			payload := spec.Grant.Payload()
			mutate(&payload)
			foreign, _, err := issuer.service.Issue(t.Context(), payload)
			if err != nil {
				t.Fatal("signed foreign fixture could not be issued", err)
			}
			t.Cleanup(func() { _ = foreign.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
			if got, err := prepareDeletionConsumption(t, issuer, t.Context(), command, foreign, original.ReplayKeyVersion); !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
				t.Fatal("substituted signed proof produced usable deletion metadata", err)
			}
		})
	}
}

func TestPrepareDeletionConsumptionRejectsWrongCommandAndUnavailableCustody(t *testing.T) {
	issuer, config, command, proof, original := deletionConsumptionFixture(t)
	spec, _ := command.ConfirmDeletion()
	request, err := identity.NewDeletionRequestCommand(spec.Request)
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []identity.Command{{}, request} {
		var invalid identity.InvalidInputError
		if got, err := prepareDeletionConsumption(t, issuer, t.Context(), wrong, proof, original.ReplayKeyVersion); !errors.As(err, &invalid) || got != (kernel.CapabilityPlan{}) {
			t.Fatal("non-confirmation command produced usable deletion metadata", err)
		}
	}
	for _, key := range []uint32{0, 99} {
		if got, err := prepareDeletionConsumption(t, issuer, t.Context(), command, proof, key); err == nil || got != (kernel.CapabilityPlan{}) {
			t.Fatal("missing original replay key returned usable metadata")
		}
	}
	if got, err := prepareDeletionConsumption(t, issuer, t.Context(), command, capability.Proof{}, original.ReplayKeyVersion); !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
		t.Fatal("missing proof produced usable metadata", err)
	}
	if got, err := prepareDeletionConsumption(t, nil, t.Context(), command, proof, original.ReplayKeyVersion); err == nil || got != (kernel.CapabilityPlan{}) {
		t.Fatal("nil issuer produced usable metadata")
	}
	if got, err := prepareDeletionConsumption(t, issuer, nilContextForTest(), command, proof, original.ReplayKeyVersion); err == nil || got != (kernel.CapabilityPlan{}) {
		t.Fatal("nil context produced usable metadata")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := prepareDeletionConsumption(t, issuer, ctx, command, proof, original.ReplayKeyVersion); !errors.Is(err, context.Canceled) || got != (kernel.CapabilityPlan{}) {
		t.Fatal("caller cancellation returned usable metadata", err)
	}
	config.Crypto.Skew = time.Minute
	config.Crypto.Clock = func() time.Time { return original.ExpiresAt.Add(2 * time.Minute) }
	expired, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := prepareDeletionConsumption(t, expired, t.Context(), command, proof, original.ReplayKeyVersion); !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
		t.Fatal("expired original confirmation produced usable metadata", err)
	}
}
