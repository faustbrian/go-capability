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

type accountUnlinkConsumptionPreparer interface {
	PrepareAccountUnlinkConsumption(context.Context, identity.Command, capability.Proof, uint32) (kernel.CapabilityPlan, error)
}

func prepareAccountUnlinkConsumption(t testing.TB, i *Issuer, ctx context.Context, command identity.Command, proof capability.Proof, version uint32) (kernel.CapabilityPlan, error) {
	t.Helper()
	p, ok := any(i).(accountUnlinkConsumptionPreparer)
	if !ok {
		t.Fatal("original account-unlink consumption preparation is missing")
	}
	return p.PrepareAccountUnlinkConsumption(ctx, command, proof, version)
}

func accountUnlinkConsumptionFixture(t testing.TB) (*Issuer, IssuerConfig, identity.Command, capability.Proof) {
	t.Helper()
	i, config, b, _ := issuerFixture(t)
	b.ActorID, b.ActorKind = identity.ActorID(b.UserID), authorization.SubjectUser
	b.OperationID, b.SchemaID, b.SchemaVersion = "identity.account.unlink", "identity-account", 1
	b.RecordID, b.PolicyID, b.PolicyVersion, b.CorrelationID = "linked-account", "identity", 1, string(b.CommandID)
	now := config.Crypto.Clock()
	payload := capability.Payload{Version: 1, Issuer: config.Crypto.Issuer, Audiences: []string{config.Audience}, Subject: string(b.UserID), Tenant: string(b.TenantID), Resource: b.RecordID, Operation: b.OperationID, ID: "unlink-proof", MaxUses: 1, IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), Caveats: map[string]string{
		"command_id": string(b.CommandID), "session_id": "session", "session_version": "1", "user_version": "2", "account_version": "1", "social_link_version": "2", "credential_version": "2", "policy_version": "1", "revoke_provider": "false",
	}}
	proof, _, err := i.service.Issue(t.Context(), payload)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	grant, err := i.service.Verify(t.Context(), proof, capability.Purpose(b.OperationID), config.Audience)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewAccountUnlinkCommand(identity.AccountUnlinkCommand{Binding: b, Change: identity.AccountUnlinkChange{TenantID: b.TenantID, UserID: b.UserID, AccountID: identity.AccountID(b.RecordID), ExpectedUserVersion: 2, ExpectedAccountVersion: 1, ExpectedSocialLinkVersion: 2, ExpectedCredentialVersion: 2}, SessionID: "session", SessionVersion: 1, Proof: grant})
	if err != nil {
		t.Fatal(err)
	}
	return i, config, command, proof
}

func TestPrepareAccountUnlinkConsumptionPreservesOriginalCustody(t *testing.T) {
	i, config, command, proof := accountUnlinkConsumptionFixture(t)
	spec, _ := command.UnlinkAccount()
	want, err := i.grantPlan(spec.Binding, spec.Binding.UserID, spec.Proof, 1)
	if err != nil {
		t.Fatal(err)
	}
	config.CurrentReplayKeyVersion, config.RetainedReplayKeys = 3, map[uint32][32]byte{1: {1}, 3: {3}}
	rotated, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, issuer := range []*Issuer{i, rotated} {
		for range 2 {
			out, err := prepareAccountUnlinkConsumption(t, issuer, t.Context(), command, proof, 1)
			if err != nil || out != want || out.ProofFingerprint != spec.Proof.EnvelopeDigest() || out.ExpiresAt != spec.Proof.Payload().ExpiresAt {
				t.Fatal("original signed expiry, envelope or retained replay identity changed", err)
			}
		}
	}
	if err := proof.Transfer(t.Context(), func(context.Context, []byte) error { return nil }); err != nil {
		t.Fatal("preparation transferred original custody", err)
	}
	if out, err := prepareAccountUnlinkConsumption(t, i, t.Context(), command, proof, 1); err == nil || out != (kernel.CapabilityPlan{}) {
		t.Fatal("transferred original remained usable")
	}
}

func TestPrepareAccountUnlinkConsumptionRejectsProofSubstitutionAndWrongCommands(t *testing.T) {
	i, _, command, proof := accountUnlinkConsumptionFixture(t)
	_, _, _, otherProof := accountUnlinkConsumptionFixture(t)
	for _, candidate := range []capability.Proof{{}, otherProof} {
		out, err := prepareAccountUnlinkConsumption(t, i, t.Context(), command, candidate, 1)
		var denied identity.ForbiddenError
		if !errors.As(err, &denied) || out != (kernel.CapabilityPlan{}) {
			t.Fatal("substituted proof admitted", err)
		}
	}
	enriched, err := identity.NewAccountUnlinkCounterCommand(command, identity.AccountUnlinkCounterContext{Network: "192.0.2.10", PreparedAt: time.Now().UTC().Truncate(time.Microsecond), KeyVersions: []uint32{1}})
	if err != nil {
		t.Fatal(err)
	}
	_, _, link, _ := accountLinkConsumptionFixture(t, identity.AccountLinkExplicit)
	for _, candidate := range []identity.Command{{}, enriched, link} {
		if out, err := prepareAccountUnlinkConsumption(t, i, t.Context(), candidate, proof, 1); err == nil || out != (kernel.CapabilityPlan{}) {
			t.Fatal("noncanonical bare unlink command admitted")
		}
	}
	for _, version := range []uint32{0, 9} {
		if out, err := prepareAccountUnlinkConsumption(t, i, t.Context(), command, proof, version); err == nil || out != (kernel.CapabilityPlan{}) {
			t.Fatal("unretained replay version admitted")
		}
	}
	if out, err := prepareAccountUnlinkConsumption(t, nil, t.Context(), command, proof, 1); err == nil || out != (kernel.CapabilityPlan{}) {
		t.Fatal("nil issuer admitted")
	}
	if out, err := prepareAccountUnlinkConsumption(t, i, nilContextForTest(), command, proof, 1); err == nil || out != (kernel.CapabilityPlan{}) {
		t.Fatal("nil context admitted")
	}
}

func TestPrepareAccountUnlinkConsumptionRechecksAuthority(t *testing.T) {
	_, original, command, proof := accountUnlinkConsumptionFixture(t)
	spec, _ := command.UnlinkAccount()
	for _, mode := range []string{"expired", "foreign-audience", "revoked", "unavailable", "panic", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			config, ctx := original, t.Context()
			switch mode {
			case "expired":
				config.Crypto.Clock = func() time.Time { return spec.Proof.Payload().ExpiresAt }
			case "foreign-audience":
				config.Audience = "foreign"
			case "revoked":
				config.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) { return true, nil })
			case "unavailable":
				config.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) {
					return false, errors.New("private diagnostics")
				})
			case "panic":
				config.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) { panic("private diagnostics") })
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			i, err := NewIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			out, err := prepareAccountUnlinkConsumption(t, i, ctx, command, proof, 1)
			var denied identity.ForbiddenError
			var unavailable identity.UnavailableError
			var cancelled identity.CancelledError
			classified := errors.As(err, &denied)
			switch mode {
			case "unavailable", "panic":
				classified = errors.As(err, &unavailable)
			case "cancelled":
				classified = errors.As(err, &cancelled)
			}
			if !classified || out != (kernel.CapabilityPlan{}) {
				t.Fatal("configured authority denied incorrectly", err)
			}
		})
	}
}
