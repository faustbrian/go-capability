//go:build integration

package identitycapability_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	identitycapability "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// Password/session/remaining-method admission and risk are explicit other-owner
// doubles. Signing, encrypted original custody, issuance, one-use transitions,
// account mutation, both audits, lifecycle and recovery use the native modules.
// This proves capability composition, not a password or HTTP unlink journey.
type preparedUnlinkConsumer struct {
	issuer      *identitycapability.Issuer
	crypto      capability.Service
	envelopes   *envelope.Service
	declaration kernel.CommandPlan
	now         time.Time
	mode        string
	generated   int
	stage       string
	final       kernel.CapabilityPlan
}

func (*preparedUnlinkConsumer) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.account-unlink", Version: 1}
}
func (*preparedUnlinkConsumer) PrepareAccountUnlink(context.Context, identity.Command) (identity.Command, kernel.CommandCounterPlan, kernel.CapabilityPlan, error) {
	return identity.Command{}, kernel.CommandCounterPlan{}, kernel.CapabilityPlan{}, identity.InvalidInputError{}
}
func (*preparedUnlinkConsumer) ValidateAccountUnlinkPreparation(command identity.Command, plan kernel.CommandPlan) error {
	_, _, ok := command.AccountUnlinkPreparationInput()
	if !ok || plan.Capability != nil {
		return identity.InvalidInputError{}
	}
	return nil
}
func (*preparedUnlinkConsumer) ValidateAccountUnlink(command identity.Command, plan kernel.CommandPlan) error {
	spec, _, ok := command.AccountUnlinkCounterCommand()
	if !ok || plan.Capability == nil || plan.Capability.ProofFingerprint != spec.Proof.EnvelopeDigest() {
		return identity.InvalidInputError{}
	}
	return nil
}
func (p *preparedUnlinkConsumer) AdmitAccountUnlinkPreparation(ctx context.Context, h kernel.AccountUnlinkPreparationWork, original identity.Command) error {
	spec, err := h.Command(p)
	want, _, ok := original.AccountUnlinkPreparationInput()
	if err != nil || !ok || spec.Binding != want.Binding {
		return identity.ForbiddenError{}
	}
	_, err = h.DatabaseTime(ctx)
	return err
}
func unlinkOutputContext(original identity.Command, generation uint64) (envelope.Context, error) {
	spec, _, ok := original.AccountUnlinkPreparationInput()
	if !ok || generation == 0 {
		return envelope.Context{}, identity.InvalidInputError{}
	}
	return envelope.NewContext(map[string]string{"profile": "prepared-unlink-consumer-v1", "tenant": string(spec.Binding.TenantID), "command": string(spec.Binding.CommandID), "generation": strconv.FormatUint(generation, 10)})
}
func (p *preparedUnlinkConsumer) GenerateAccountUnlinkPreparation(ctx context.Context, original identity.Command, generation uint64) ([]byte, error) {
	p.generated++
	payload, err := identity.BuildAccountUnlinkProofPayload(identity.AccountUnlinkProofSpec{Preparation: original, Issuer: "https://identity.example.test", Audience: "identity", ID: "construction-only", IssuedAt: p.now, ExpiresAt: p.now.Add(time.Minute)})
	if err != nil {
		return nil, err
	}
	payload.ID = ""
	spec, _, _ := original.AccountUnlinkPreparationInput()
	prepared, err := p.issuer.Prepare(ctx, spec.Binding, []capability.Payload{payload})
	if err != nil {
		return nil, err
	}
	plan, err := prepared.Plan()
	if err != nil {
		return nil, err
	}
	p.final = plan.Grants[0]
	var wire []byte
	err = prepared.TransferForDelivery(ctx, 0, func(ctx context.Context, raw []byte) error {
		g := p.final
		plain, err := json.Marshal(preparedLinkOutput{Proof: raw, ID: g.CapabilityID, Purpose: string(g.Purpose), ReplayVersion: g.ReplayKeyVersion, MaximumUses: g.MaxUses, Replay: g.ReplayDigest, Envelope: g.ProofFingerprint, ExpiresAt: g.ExpiresAt})
		if err != nil {
			return err
		}
		defer clear(plain)
		aad, err := unlinkOutputContext(original, generation)
		if err != nil {
			return err
		}
		sealed, err := p.envelopes.Encrypt(ctx, envelope.EncryptRequest{KeyReference: "fixture-unlink", Context: aad, Plaintext: plain})
		if err != nil {
			return err
		}
		wire, err = sealed.MarshalBinary()
		return err
	})
	return wire, err
}
func (p *preparedUnlinkConsumer) RestoreAccountUnlinkPreparation(ctx context.Context, original identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, kernel.CapabilityIssuancePlan, error) {
	fail := func() (identity.Command, kernel.CommandPlan, kernel.CapabilityIssuancePlan, error) {
		return identity.Command{}, kernel.CommandPlan{}, kernel.CapabilityIssuancePlan{}, identity.ForbiddenError{}
	}
	aad, err := unlinkOutputContext(original, generation)
	if err != nil {
		return fail()
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return fail()
	}
	plain, err := p.envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return fail()
	}
	defer clear(plain)
	var output preparedLinkOutput
	if json.Unmarshal(plain, &output) != nil {
		return fail()
	}
	defer clear(output.Proof)
	proof, err := capability.ParseProof(string(output.Proof), capability.DefaultLimits())
	if err != nil {
		return fail()
	}
	defer proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	grant, err := p.crypto.Verify(ctx, proof, "identity.account.unlink", "identity")
	if err != nil {
		return fail()
	}
	spec, _, _ := original.AccountUnlinkPreparationInput()
	bare, err := identity.NewAccountUnlinkCommand(identity.AccountUnlinkCommand{Binding: spec.Binding, Change: spec.Change, Proof: grant, SessionID: spec.SessionID, SessionVersion: spec.SessionVersion, RevokeProvider: spec.RevokeProvider})
	if err != nil {
		return fail()
	}
	consumption, err := p.issuer.PrepareAccountUnlinkConsumption(ctx, bare, proof, output.ReplayVersion)
	issuance := output.issuance(p.issuer.Descriptor())
	if err != nil || consumption != issuance.Grants[0] {
		return fail()
	}
	generated, err := identity.NewAccountUnlinkCounterCommand(bare, spec.Counters)
	if err != nil {
		return fail()
	}
	plan := p.declaration
	plan.Capability = &consumption
	return generated, plan, issuance, nil
}
func (p *preparedUnlinkConsumer) CheckAccountUnlink(ctx context.Context, h kernel.AccountUnlinkWork) error {
	spec, final, err := h.Command(p)
	p.stage = "initial check"
	if final {
		p.stage = "final check"
	}
	if err != nil {
		return err
	}
	if final && p.mode == "late-denial" {
		return identity.ForbiddenError{}
	}
	want := spec.Change.ExpectedUserVersion
	if final {
		want++
	}
	rows, err := h.Query(ctx, `SELECT version::text,status FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR SHARE`, string(spec.Binding.TenantID), string(spec.Binding.UserID))
	if err != nil {
		return err
	}
	defer rows.Close()
	var version, status string
	if !rows.Next() || rows.Scan(&version, &status) != nil || rows.Next() || rows.Err() != nil || version != strconv.FormatUint(want, 10) || status != "active" {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *preparedUnlinkConsumer) EligibleAccountUnlinkMethods(_ context.Context, h kernel.AccountUnlinkWork, methods []identity.LoginMethod) ([]identity.LoginMethod, error) {
	p.stage = "eligibility"
	if _, _, err := h.Command(p); err != nil {
		return nil, err
	}
	for i := range methods {
		methods[i].Usable = methods[i].Credential.Kind == identity.CredentialPassword
	}
	return methods, nil
}
func (p *preparedUnlinkConsumer) PersistAccountUnlink(ctx context.Context, h kernel.AccountUnlinkWork) error {
	p.stage = "persist"
	spec, err := h.PersistenceIntent(p)
	if err != nil {
		return err
	}
	_, err = h.Exec(ctx, `INSERT INTO public.capability_prepared_unlink_effect(command_id,finalized) VALUES($1,false)`, string(spec.Binding.CommandID))
	return err
}
func (p *preparedUnlinkConsumer) FinalizeAccountUnlink(ctx context.Context, h kernel.AccountUnlinkWork) error {
	p.stage = "finalize"
	spec, final, err := h.Command(p)
	if err != nil || !final {
		return identity.InvalidInputError{}
	}
	n, err := h.Exec(ctx, `UPDATE public.capability_prepared_unlink_effect SET finalized=true WHERE command_id=$1 AND NOT finalized`, string(spec.Binding.CommandID))
	if err == nil && n != 1 {
		return identity.UnavailableError{}
	}
	return err
}
func (p *preparedUnlinkConsumer) RecoverParticipant(ctx context.Context, h kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, err := h.Scope()
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	rows, err := h.Query(ctx, `SELECT EXISTS(SELECT 1 FROM public.capability_prepared_unlink_effect WHERE command_id=$1)`, string(binding.CommandID))
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var exists bool
	if !rows.Next() || rows.Scan(&exists) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if exists {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryNotCommitted, nil
}

func testNativePreparedAccountUnlink(t *testing.T, ctx context.Context, pool *database.Pool, repo *kernel.Repository, auditing *auditpostgres.IdentityContributor, lifecycle *identityoutbox.Contributor) {
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE IF NOT EXISTS public.capability_link_provider_fixture(command_id text PRIMARY KEY,finalized boolean NOT NULL);
CREATE TABLE public.capability_prepared_unlink_effect(command_id text PRIMARY KEY,finalized boolean NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"success", "late-denial"} {
		t.Run(mode, func(t *testing.T) {
			linkProvider, linkCommand, _ := issueNativeLinkConsumerProof(t, ctx, pool, repo, auditing, lifecycle)
			linkRegistry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, auditing, lifecycle, identitycapability.NewParticipant(), &linkConsumptionCounters{}, linkProvider})
			if err != nil {
				t.Fatal(err)
			}
			config := kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {2}}}
			linkCoordinator, err := kernel.NewCoordinator(pool, linkRegistry, config)
			if err != nil {
				t.Fatal(err)
			}
			linkOwner, err := kernel.NewAccountLinkUnitOfWork(linkCoordinator, repo, kernel.AccountLinkUnitOfWorkConfig{RetentionPolicyVersion: 1})
			if err != nil {
				t.Fatal(err)
			}
			linked, err := linkOwner.Execute(ctx, linkCommand)
			if err != nil || linked.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("original account setup failed", err)
			}
			linkSpec, _ := linkCommand.LinkAccount()
			b := linkSpec.Binding
			b.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			b.OperationID, b.LinkMode, b.CorrelationID = "identity.account.unlink", 0, string(b.CommandID)
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'unlink-password-key',1,'identity/password',1,true)`, string(b.TenantID), string(b.UserID)); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			input := identity.AccountUnlinkPreparationCommand{Binding: b, Change: identity.AccountUnlinkChange{TenantID: b.TenantID, UserID: b.UserID, AccountID: identity.AccountID(b.RecordID), ExpectedUserVersion: 2, ExpectedAccountVersion: 1, ExpectedSocialLinkVersion: 2, ExpectedCredentialVersion: 2}, SessionID: "session", SessionVersion: 1, FactorAuthorityVersion: 1, Counters: identity.AccountUnlinkCounterContext{Network: "192.0.2.10", PreparedAt: now, KeyVersions: []uint32{1}}, Primary: authproof.ReauthenticationProof{Proof: authproof.Proof{ID: "original-primary-proof-0001", Tenant: string(b.TenantID), Subject: string(b.UserID), Method: "password", Assurance: authproof.AssuranceSingleFactor, Purpose: "identity.password.verify", Audience: "identity", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(3 * time.Minute)}, SessionID: "session", SessionVersion: 1, Action: b.OperationID}}
			initial, err := repo.GetAccountUnlinkState(ctx, identity.AccountUnlinkQuery{TenantID: b.TenantID, UserID: b.UserID, AccountID: identity.AccountID(b.RecordID)})
			if err != nil {
				t.Fatal(err)
			}
			for i := range initial.Access.Methods {
				initial.Access.Methods[i].Usable = initial.Access.Methods[i].Credential.Kind == identity.CredentialPassword
			}
			if _, err := identity.ApplyAccountUnlink(initial, input.Change, now); err != nil {
				t.Fatalf("unlink fixture transition rejected: %v; user=%d social=%d credentials=%d methods=%d", err, initial.Access.User.Version, initial.SocialLinkVersion, initial.CredentialVersion, len(initial.Access.Methods))
			}
			original, err := identity.NewAccountUnlinkPreparationCommand(input, authentication.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))))
			if err != nil {
				t.Fatal(err)
			}
			provider := &preparedUnlinkConsumer{issuer: linkProvider.issuer, now: now, mode: mode}
			keyProvider, err := keyring.New(map[string][]byte{"fixture-unlink": bytes.Repeat([]byte{0x63}, 32)})
			if err != nil {
				t.Fatal(err)
			}
			provider.envelopes, err = envelope.NewService(keyProvider)
			if err != nil {
				t.Fatal(err)
			}
			// Use the original issuer's configured verifier, not token-selected trust.
			signer, _ := capability.NewHMACSHA256Signer("link-consumer", []byte("0123456789abcdef0123456789abcdef"))
			verifier, _ := capability.NewHMACSHA256Verifier([]byte("0123456789abcdef0123456789abcdef"))
			keys, _ := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.example.test", ID: "link-consumer", Verifier: verifier}})
			provider.crypto, err = capability.NewService(capability.ServiceConfig{Issuer: "https://identity.example.test", Signer: signer, Resolver: keys, Clock: func() time.Time { return now }, Limits: capability.DefaultLimits()})
			if err != nil {
				t.Fatal(err)
			}
			registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, auditing, lifecycle, identitycapability.NewParticipant(), &linkConsumptionCounters{}, provider, provider.issuer})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := kernel.NewCoordinator(pool, registry, config)
			if err != nil {
				t.Fatal(err)
			}
			owner, err := kernel.NewAccountUnlinkUnitOfWork(coordinator, repo, kernel.AccountUnlinkUnitOfWorkConfig{RetentionPolicyVersion: 1})
			if err != nil {
				t.Fatal(err)
			}
			audits, err := kernel.AccountUnlinkAudits(ctx, original, 1)
			if err != nil {
				t.Fatal(err)
			}
			provider.declaration = kernel.CommandPlan{Contributors: registry.Descriptors()[:6], Audits: audits, Lifecycle: &kernel.LifecyclePlan{EventType: "social_provider.unlinked.v1", BeforeVersion: 1, AfterVersion: 2}, CommandCounters: &kernel.CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{4}}}
			prepared, err := owner.PrepareUnlink(ctx, original, provider.declaration)
			if err != nil {
				t.Fatal("original unlink preparation failed", err)
			}
			intent, ok := prepared.Intent()
			if !ok {
				t.Fatal("original issued unlink did not produce native execution")
			}
			bare, err := identity.NewAccountUnlinkCommand(intent)
			if err != nil {
				t.Fatal(err)
			}
			result, err := prepared.Execute(ctx, bare)
			want, state, uses, userVersion, accounts := identity.CommitOutcomeCommitted, "finalized", 1, uint64(3), 0
			if mode == "late-denial" {
				want, state, uses, userVersion, accounts = identity.CommitOutcomeNotCommitted, "released", 0, 2, 1
			}
			if result.Outcome != want || mode == "success" && (err != nil || result.Unlink == nil) || mode == "late-denial" && result.Unlink != nil {
				t.Fatal("protected unlink outcome incorrect", result.Outcome, err, provider.stage)
			}
			if mode == "late-denial" && provider.stage != "final check" {
				t.Fatal("denial did not exercise rollback after provisional unlink", provider.stage)
			}
			var actualState string
			var actualUses, effects int
			if err := pool.Raw().QueryRow(ctx, `SELECT state,uses,(SELECT count(*) FROM public.capability_prepared_unlink_effect WHERE command_id=$2 AND finalized) FROM public.capability_identity_one_use WHERE capability_id=$1`, provider.final.CapabilityID, string(b.CommandID)).Scan(&actualState, &actualUses, &effects); err != nil || actualState != state || actualUses != uses || effects != uses {
				t.Fatal("one-use consumption and protected effect diverged", actualState, actualUses, effects, err)
			}
			current, err := repo.GetAccountUnlinkState(ctx, identity.AccountUnlinkQuery{TenantID: b.TenantID, UserID: b.UserID, AccountID: identity.AccountID(b.RecordID)})
			if err != nil || current.Access.User.Version != userVersion || len(current.Access.Accounts) != accounts {
				t.Fatal("one-use consumption and account mutation diverged", err)
			}
			query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
			recovery, err := owner.RecoveryHandle(b)
			if err != nil {
				t.Fatal(err)
			}
			if recovered, err := recovery.Recover(ctx, query); err != nil || recovered.Outcome != want || recovered.AuditEventID != result.AuditEventID {
				t.Fatal("native recovery changed original outcome", err)
			}
			retry, err := owner.PrepareUnlink(ctx, original, provider.declaration)
			observed, ok := retry.Observation()
			if err != nil || !ok || observed.Outcome != want || observed.AuditEventID != result.AuditEventID || provider.generated != 1 || observed.Unlink != nil && (result.Unlink == nil || *observed.Unlink != *result.Unlink) {
				t.Fatal("terminal replay regenerated original proof", err)
			}
		})
	}
}
