//go:build integration

package identitycapability_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// Browser/provider admission and prior disable authentication are trusted fixture
// seams. Signing, original grant issuance, retained Start history, retirement
// Work, audit/outbox and replay use their real public owners. This is not a
// One Tap browser-authentication or provider-cascade acceptance claim.
type oneTapGrantRetirementPhase struct {
	command     identity.Command
	issuer      *capabilitypg.Issuer
	prepared    capabilitypg.PreparedIssuance
	final       kernel.CommandPlan
	mode        string
	changeGrant func(*kernel.CapabilityPlan)
}

func (p *oneTapGrantRetirementPhase) Descriptor() kernel.ContributorDescriptor {
	if p.mode == "start" {
		return kernel.ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.onetap-initiation", Version: 1}
	}
	return kernel.OneTapOriginRetirementDescriptor()
}
func (p *oneTapGrantRetirementPhase) FeatureOperations() []identity.FeatureOperation {
	f, _ := p.command.Feature()
	return []identity.FeatureOperation{f.Operation}
}
func (p *oneTapGrantRetirementPhase) ValidateFeatureCommand(c identity.Command, _ kernel.CommandPlan) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *oneTapGrantRetirementPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	f, _ := c.Feature()
	if p.mode == "start" {
		if err := p.issuer.Stage(ctx, w, p.prepared); err != nil {
			return identity.FeatureReceipt{}, err
		}
	} else {
		grant, err := w.OneTapOriginRetirementGrant(ctx, p, c)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if p.changeGrant != nil {
			p.changeGrant(&grant)
		}
		if p.mode != "confirm" {
			if err := capabilitypg.RetireOneTapOriginGrant(ctx, w, p, c, grant); err != nil {
				return identity.FeatureReceipt{}, err
			}
		}
		if err := capabilitypg.ConfirmOneTapOriginGrantTerminal(ctx, w, p, c, grant); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return identity.FeatureReceipt{Operation: f.Operation, AfterVersion: 1}, nil
}
func (p *oneTapGrantRetirementPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if _, _, _, err := w.FeatureScope(p); err != nil {
		return err
	}
	if err := p.ValidateFeatureCommand(c, kernel.CommandPlan{}); err != nil {
		return err
	}
	return ctx.Err()
}
func (*oneTapGrantRetirementPhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}
func (p *oneTapGrantRetirementPhase) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(c, plan)
}
func (p *oneTapGrantRetirementPhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	if _, _, _, err := w.FeatureScope(p); err != nil {
		return err
	}
	if err := p.ValidateFeatureCommand(c, kernel.CommandPlan{}); err != nil {
		return err
	}
	return ctx.Err()
}
func (p *oneTapGrantRetirementPhase) GenerateFeaturePreparation(ctx context.Context, c identity.Command, generation uint64) ([]byte, error) {
	if c != p.command || generation == 0 {
		return nil, identity.ForbiddenError{}
	}
	f, _ := c.Feature()
	return []byte(string(f.Binding.CommandID) + ":" + strconv.FormatUint(generation, 10)), ctx.Err()
}
func (p *oneTapGrantRetirementPhase) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	expected, err := p.GenerateFeaturePreparation(ctx, c, generation)
	if err != nil || string(wire) != string(expected) {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	return c, p.final, nil
}

func (p *oneTapGrantRetirementPhase) PrepareFeatureAdmission(ctx context.Context, c identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if err := p.ValidateFeatureCommand(c, kernel.CommandPlan{}); err != nil {
		return nil, err
	}
	return oneTapGrantRetirementAdmission{p}, ctx.Err()
}
func (p *oneTapGrantRetirementPhase) RestoreFeatureAdmission(ctx context.Context, c identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, c, generation, wire); err != nil {
		return nil, err
	}
	return oneTapGrantRetirementAdmission{p}, nil
}

type oneTapGrantRetirementAdmission struct{ phase *oneTapGrantRetirementPhase }

func (a oneTapGrantRetirementAdmission) Check(ctx context.Context) error { return ctx.Err() }
func (a oneTapGrantRetirementAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	return a.phase.GenerateFeaturePreparation(ctx, a.phase.command, generation)
}

func testOneTapOriginGrantRetirement(t *testing.T, ctx context.Context, pool *database.Pool, repo *kernel.Repository, auditing *auditpg.IdentityContributor, lifecycle *lifecyclepg.Contributor) {
	t.Helper()
	history, err := (kernel.OneTapStartPreparationErasureMigrationSource{Base: kernel.MigrationSource{}, Version: 27}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() <= 9 {
			continue
		}
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install selected One Tap Start preparation history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	key := []byte("0123456789abcdef0123456789abcdef")
	signer, _ := capability.NewHMACSHA256Signer("onetap-original", key)
	verifier, _ := capability.NewHMACSHA256Verifier(key)
	keys, _ := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.example.test", ID: "onetap-original", Verifier: verifier}})
	issuer, err := capabilitypg.NewIssuer(capabilitypg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: "https://identity.example.test", Signer: signer, Resolver: keys, Clock: func() time.Time { return now }, Limits: capability.DefaultLimits()}, Audience: "identity", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {1}}, PreparationTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := authorization.NewDecisionService(testPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	configuration := kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {2}}, QueryPolicy: &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: policy}}
	nextID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	origin, flow := nextID(), nextID()
	op := kernel.OneTapStartOperation()
	binding := identity.CommandBinding{CommandID: origin, TenantID: "tenant-a", ActorID: "onetap-service", ActorKind: authorization.SubjectServiceAccount,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "onetap-policy", PolicyVersion: 1,
		AnonymousFlowID: string(flow), RecordID: string(flow), CorrelationID: string(origin)}
	start, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op})
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := issuer.Prepare(ctx, binding, []capability.Payload{{Version: 1, Issuer: "https://identity.example.test", Audiences: []string{"identity"},
		Tenant: string(binding.TenantID), Subject: string(flow), Resource: string(flow), CorrelationID: string(origin), Operation: "identity.oauth.onetap-callback",
		IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(5 * time.Minute), MaxUses: 1}})
	if err != nil {
		t.Fatal(err)
	}
	issuance, err := prepared.Plan()
	if err != nil {
		t.Fatal(err)
	}

	newCoordinator := func(phase *oneTapGrantRetirementPhase) (*kernel.Coordinator, *kernel.ContributorRegistry) {
		t.Helper()
		contributors := []kernel.Contributor{repo, auditing, lifecycle, phase}
		if phase.mode == "start" {
			contributors = append(contributors, issuer)
		}
		registry, err := kernel.NewContributorRegistry(contributors)
		if err != nil {
			t.Fatal(err)
		}
		coordinator, err := kernel.NewCoordinator(pool, registry, configuration)
		if err != nil {
			t.Fatal(err)
		}
		return coordinator, registry
	}
	startPhase := &oneTapGrantRetirementPhase{command: start, issuer: issuer, prepared: prepared, mode: "start"}
	coordinator, registry := newCoordinator(startPhase)
	startPlan := oneTapGrantRetirementAuditPlan(t, binding, op, "preauth_transaction", op.OperationID, registry.Descriptors())
	startPlan.Feature = &kernel.FeatureRegistration{Contributor: startPhase.Descriptor(), Operation: op}
	startPlan.Lifecycle = &kernel.LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}
	startPhase.final = startPlan
	startPhase.final.CapabilityIssuance = &issuance
	startPlan.Contributors = registry.Descriptors()[:4]
	declaration, err := coordinator.PrepareFeaturePreparationPlan(start, startPlan)
	if err != nil {
		t.Fatal("prepare original native One Tap issuance", err)
	}
	result, err := coordinator.ExecutePreparedFeature(ctx, start, declaration)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit original native One Tap grant", err)
	}
	grant := issuance.Grants[0]
	snapshot := func() (string, string) {
		t.Helper()
		var state, metadata string
		if err := pool.Raw().QueryRow(ctx, `SELECT state,(to_jsonb(g)-'state')::text FROM public.capability_identity_one_use g WHERE tenant_id=$1 AND purpose=$2 AND replay_key_version=$3 AND replay_digest=$4`, string(binding.TenantID), string(grant.Purpose), grant.ReplayKeyVersion, grant.ReplayDigest[:]).Scan(&state, &metadata); err != nil {
			t.Fatal(err)
		}
		return state, metadata
	}
	state, before := snapshot()
	if state != "issued" {
		t.Fatal("original native producer did not issue callback grant")
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	source := kernel.OneTapOriginRetirementSource{CascadeID: cascade, SourceCommandID: nextID(), SourceGeneration: 1, ProviderID: "test-issuer", ProviderEpoch: 11, ProviderVersion: 7, DisabledVersion: 12}
	execute := func(mode string, change func(*kernel.CapabilityPlan), alter func(*identity.CommandBinding)) (identity.CommandResult, error, *kernel.Coordinator, identity.Command, kernel.CommandPlan) {
		t.Helper()
		b := binding
		operation := kernel.OneTapOriginRetirementOperation()
		b.CommandID, b.OperationID, b.SchemaID, b.SchemaVersion = nextID(), operation.OperationID, operation.SchemaID, operation.SchemaVersion
		if alter != nil {
			alter(&b)
		}
		command, err := kernel.NewOneTapOriginRetirementCommand(b, source)
		if err != nil {
			t.Fatal(err)
		}
		phase := &oneTapGrantRetirementPhase{command: command, mode: mode, changeGrant: change}
		c, r := newCoordinator(phase)
		plan := oneTapGrantRetirementAuditPlan(t, b, operation, "onetap_origin_retirement", "identity.oauth.onetap_origin.retire", r.Descriptors())
		plan.Feature = &kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: operation}
		event := kernel.OneTapOriginRetirementLifecycle()
		plan.Lifecycle = &event
		plan, err = c.PrepareCommandPlan(b, command, plan)
		if err != nil {
			t.Fatal("prepare exact retirement Work", err)
		}
		reservation, result, err := c.ReserveCommand(ctx, b, command, plan)
		if err != nil || reservation == (kernel.Reservation{}) {
			return result, err, c, command, plan
		}
		work, err := c.Begin(ctx, reservation)
		if err != nil {
			return identity.CommandResult{}, err, c, command, plan
		}
		defer c.Abort(work, identity.UnavailableError{})
		applied, err := c.ApplyFeature(ctx, work, command)
		if err != nil {
			result, err = c.Abort(work, err)
		} else {
			result, err = c.Commit(work, applied)
		}
		return result, err, c, command, plan
	}
	for _, denial := range []struct {
		name   string
		change func(*kernel.CapabilityPlan)
		alter  func(*identity.CommandBinding)
	}{
		{"active confirmation", nil, nil},
		{"foreign capability", func(g *kernel.CapabilityPlan) { g.CapabilityID += "-foreign" }, nil},
		{"foreign purpose", func(g *kernel.CapabilityPlan) { g.Purpose = "identity.oauth.callback" }, nil},
		{"foreign tenant", nil, func(b *identity.CommandBinding) { b.TenantID = "other-tenant" }},
		{"foreign flow", nil, func(b *identity.CommandBinding) {
			b.AnonymousFlowID, b.RecordID = "BQUFBQUFBQUFBQUFBQUFBQ", "BQUFBQUFBQUFBQUFBQUFBQ"
		}},
	} {
		t.Run(denial.name, func(t *testing.T) {
			mode := "retire"
			if denial.name == "active confirmation" {
				mode = "confirm"
			}
			r, err, _, _, _ := execute(mode, denial.change, denial.alter)
			if err == nil || r.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("unrelated or active original was accepted")
			}
			if state, metadata := snapshot(); state != "issued" || metadata != before {
				t.Fatal("denial changed original callback grant")
			}
		})
	}
	retired, err, retirement, command, plan := execute("retire", nil, nil)
	if err != nil || retired.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("authorized One Tap original retirement failed", err)
	}
	if state, metadata := snapshot(); state != "revoked" || metadata != before {
		t.Fatal("retirement replaced original grant provenance or expiry")
	}
	f, _ := command.Feature()
	reservation, replay, err := retirement.ReserveCommand(ctx, f.Binding, command, plan)
	if err != nil || reservation != (kernel.Reservation{}) || !reflect.DeepEqual(replay, retired) {
		t.Fatal("original retirement replay changed its result", err)
	}
	confirmed, err, _, _, _ := execute("confirm", nil, nil)
	if err != nil || confirmed.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("terminal original confirmation failed", err)
	}
	if state, metadata := snapshot(); state != "revoked" || metadata != before {
		t.Fatal("terminal confirmation changed original row")
	}
	encoded, _ := base64.RawURLEncoding.DecodeString(string(f.Binding.CommandID))
	var auditCount, eventCount int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, encoded).Scan(&auditCount, &eventCount); err != nil || auditCount != 1 || eventCount != 1 {
		t.Fatal("original replay duplicated audit or lifecycle effects", err)
	}
}

func oneTapGrantRetirementAuditPlan(t *testing.T, b identity.CommandBinding, operation identity.FeatureOperation, subject, action string, contributors []kernel.ContributorDescriptor) kernel.CommandPlan {
	t.Helper()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: action, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(b.CommandID), "retention.class": "protected", "aggregate.type": subject, "aggregate.id": b.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, operation, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	return kernel.CommandPlan{Contributors: contributors, SubjectType: subject, Audits: []kernel.AuditPlan{{EventType: action, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}}
}
