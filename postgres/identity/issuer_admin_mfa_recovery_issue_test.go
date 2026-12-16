package identitycapability

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func adminMFARecoveryIssuerFixture(t testing.TB) (*Issuer, IssuerConfig, identity.CommandBinding, capability.Payload) {
	t.Helper()
	i, config, b, p := issuerFixture(t)
	b.ActorKind, b.ActorID = authorization.SubjectUser, "administrator"
	b.OperationID, b.SchemaID, b.SchemaVersion = adminMFARecoveryIssueOperation, adminMFARecoveryIssueSchema, 1
	b.PolicyID, b.PolicyVersion, b.CorrelationID, b.RecordID = "admin-recovery-policy", 1, "correlation", string(b.UserID)
	p.Operation, p.Resource, p.CorrelationID = string(adminMFARecoveryIssuePurpose), "identity.mfa.admin-recovery/"+string(b.CommandID), string(b.CommandID)
	p.IssuedAt, p.NotBefore = config.Crypto.Clock(), config.Crypto.Clock()
	p.Caveats = map[string]string{"mfa.profile": "identity-admin-mfa-account-recovery-v1", "mfa.scope": strings.Repeat("12", 32), "authentication.recovery_path": "administrator"}
	return i, config, b, p
}

func TestAdminMFARecoveryIssuerReservesPurposeAndAllocatesOriginalID(t *testing.T) {
	i, _, b, p := adminMFARecoveryIssuerFixture(t)
	if _, err := i.Prepare(t.Context(), b, []capability.Payload{p}); err == nil {
		t.Fatal("generic mint admitted reserved profile")
	}
	ordinary := b
	ordinary.OperationID, ordinary.SchemaID = "identity.email.verify", "email-verify"
	if _, err := i.Prepare(t.Context(), ordinary, []capability.Payload{p}); err == nil {
		t.Fatal("generic binding admitted reserved purpose")
	}
	prepared, err := i.PrepareAdminMFARecoveryIssue(t.Context(), b, p)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 || i.ValidateCapabilityIssuance(b, plan) != nil {
		t.Fatal("missing exact original metadata", err)
	}
	if _, err := identity.ParseCommandID(plan.Grants[0].CapabilityID); err != nil || plan.Grants[0].CapabilityID == string(b.CommandID) {
		t.Fatal("issuer did not allocate independent canonical ID", err)
	}
	grant := prepared.state.grants[0]
	got := grant.Payload()
	if got.ID != plan.Grants[0].CapabilityID || got.Operation != string(adminMFARecoveryIssuePurpose) || got.Subject != string(b.UserID) || got.Bearer || got.MaxUses != 1 || got.CorrelationID != string(b.CommandID) || !reflect.DeepEqual(got.Caveats, p.Caveats) {
		t.Fatal("signed scope changed")
	}
	if i.ValidateCapabilityIssuance(ordinary, plan) == nil {
		t.Fatal("reserved metadata accepted by another operation")
	}
	if _, err := i.grantSubjectPlan(ordinary, string(b.UserID), grant, plan.Grants[0].ReplayKeyVersion); err == nil {
		t.Fatal("authenticated original accepted under another operation")
	}
	p.ID = plan.Grants[0].CapabilityID
	if _, err := i.PrepareAdminMFARecoveryIssue(t.Context(), b, p); err == nil {
		t.Fatal("caller selected issuer ID")
	}
}

func TestAdminMFARecoveryIssuerRejectsWrongBindingAndSubjectOverride(t *testing.T) {
	i, _, b, p := adminMFARecoveryIssuerFixture(t)
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"operation":      func(b *identity.CommandBinding) { b.OperationID = "identity.admin.mfa-reset" },
		"schema":         func(b *identity.CommandBinding) { b.SchemaID = "another-schema" },
		"schema version": func(b *identity.CommandBinding) { b.SchemaVersion = 2 },
		"record":         func(b *identity.CommandBinding) { b.RecordID = "other-user" },
		"actor kind":     func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectKind("service") },
		"self actor":     func(b *identity.CommandBinding) { b.ActorID = identity.ActorID(b.UserID) },
		"anonymous":      func(b *identity.CommandBinding) { b.UserID, b.AnonymousFlowID = "", "flow" },
		"missing policy": func(b *identity.CommandBinding) { b.PolicyVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := b
			mutate(&changed)
			if _, err := i.PrepareAdminMFARecoveryIssue(t.Context(), changed, p); err == nil {
				t.Fatal("foreign binding accepted")
			}
		})
	}
	prepared, err := i.PrepareAdminMFARecoveryIssue(t.Context(), b, p)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := prepared.Plan()
	for name, mutate := range map[string]func(*kernel.CapabilityIssuancePlan){
		"registration":  func(p *kernel.CapabilityIssuancePlan) { p.RegistrationUserID = b.UserID },
		"reset":         func(p *kernel.CapabilityIssuancePlan) { p.ResetRecipientUserID = b.UserID },
		"magic link":    func(p *kernel.CapabilityIssuancePlan) { p.MagicLinkRecipientUserID = b.UserID },
		"continuation":  func(p *kernel.CapabilityIssuancePlan) { p.MFAContinuationUserID = b.UserID },
		"two grants":    func(p *kernel.CapabilityIssuancePlan) { p.Grants = append(p.Grants, p.Grants[0]) },
		"other purpose": func(p *kernel.CapabilityIssuancePlan) { p.Grants[0].Purpose = "identity.mfa.complete" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := plan
			changed.Grants = append([]kernel.CapabilityPlan(nil), plan.Grants...)
			mutate(&changed)
			if i.ValidateCapabilityIssuance(b, changed) == nil {
				t.Fatal("foreign declaration accepted")
			}
		})
	}
}

func TestAdminMFARecoveryIssuerRejectsNonProfilePayload(t *testing.T) {
	i, _, b, p := adminMFARecoveryIssuerFixture(t)
	for name, mutate := range map[string]func(*capability.Payload){
		"foreign user":   func(p *capability.Payload) { p.Subject = "foreign" },
		"foreign tenant": func(p *capability.Payload) { p.Tenant = "foreign" },
		"bearer":         func(p *capability.Payload) { p.Bearer = true },
		"two uses":       func(p *capability.Payload) { p.MaxUses = 2 },
		"audience":       func(p *capability.Payload) { p.Audiences = []string{"foreign"} },
		"resource":       func(p *capability.Payload) { p.Resource = "identity.mfa.admin-recovery/other" },
		"correlation":    func(p *capability.Payload) { p.CorrelationID = "other" },
		"purpose":        func(p *capability.Payload) { p.Operation = "identity.mfa.complete" },
		"scope":          func(p *capability.Payload) { p.Caveats["mfa.scope"] = strings.Repeat("00", 32) },
		"scope encoding": func(p *capability.Payload) { p.Caveats["mfa.scope"] = strings.Repeat("AB", 32) },
		"extra caveat":   func(p *capability.Payload) { p.Caveats["extra"] = "value" },
		"profile":        func(p *capability.Payload) { p.Caveats["mfa.profile"] = "identity-mfa-continuation-v1" },
		"recovery path":  func(p *capability.Payload) { p.Caveats["authentication.recovery_path"] = "email" },
		"not before":     func(p *capability.Payload) { p.NotBefore = p.IssuedAt.Add(time.Second) },
		"lifetime":       func(p *capability.Payload) { p.ExpiresAt = p.IssuedAt.Add(5*time.Minute + time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := p
			changed.Caveats = make(map[string]string, len(p.Caveats))
			for key, value := range p.Caveats {
				changed.Caveats[key] = value
			}
			mutate(&changed)
			if _, err := i.PrepareAdminMFARecoveryIssue(t.Context(), b, changed); err == nil {
				t.Fatal("foreign payload admitted")
			}
		})
	}
}

func TestAdminMFARecoveryIssuerRestoresExactAuthenticatedOriginalOnly(t *testing.T) {
	i, config, b, p := adminMFARecoveryIssuerFixture(t)
	prepared, err := i.PrepareAdminMFARecoveryIssue(t.Context(), b, p)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := prepared.Plan()
	codec, _ := preparationFixture(t, i, config)
	wire, err := codec.CheckpointPreparation(t.Context(), prepared, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := codec.RestorePreparation(t.Context(), b, 3, plan, wire)
	if err != nil || len(restored.state.grants) != 1 || restored.state.grants[0].EnvelopeDigest() != prepared.state.grants[0].EnvelopeDigest() {
		t.Fatal("original not restored", err)
	}
	if restored.TransferForDelivery(t.Context(), 0, func(context.Context, []byte) error { t.Fatal("restoration renewed disclosure"); return nil }) == nil {
		t.Fatal("restored bearer disclosed")
	}
	for n := 0; n < reflect.TypeOf(b).NumField(); n++ {
		t.Run(reflect.TypeOf(b).Field(n).Name, func(t *testing.T) {
			changed := b
			field := reflect.ValueOf(&changed).Elem().Field(n)
			switch field.Kind() {
			case reflect.String:
				field.SetString(field.String() + "x")
			case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
				field.SetUint(field.Uint() + 1)
			default:
				t.Fatalf("uncovered binding kind %v", field.Kind())
			}
			if _, err := codec.RestorePreparation(t.Context(), changed, 3, plan, wire); err == nil {
				t.Fatal("binding retargeted")
			}
		})
	}
	if _, err := codec.RestorePreparation(t.Context(), b, 4, plan, wire); err == nil {
		t.Fatal("generation retargeted")
	}
	changedPlan := plan
	changedPlan.Grants = append([]kernel.CapabilityPlan(nil), plan.Grants...)
	changedPlan.Grants[0].Purpose = "identity.identifier.verify"
	if _, err := codec.RestorePreparation(t.Context(), b, 3, changedPlan, wire); err == nil {
		t.Fatal("purpose retargeted")
	}
	changedWire := append([]byte(nil), wire...)
	changedWire[len(changedWire)-1] ^= 1
	if _, err := codec.RestorePreparation(t.Context(), b, 3, plan, changedWire); err == nil {
		t.Fatal("unauthenticated checkpoint restored")
	}
}

func TestAdminMFARecoveryIssuerAuthenticatedPayloadStillRequiresExactProfile(t *testing.T) {
	i, _, b, p := adminMFARecoveryIssuerFixture(t)
	p.ID = "AAAAAAAAAAAAAAAAAAAAAQ"
	p.Caveats["authentication.recovery_path"] = "email"
	proof, _, err := i.service.Issue(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := i.service.Verify(t.Context(), proof, adminMFARecoveryIssuePurpose, i.audience)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.grantSubjectPlan(b, string(b.UserID), grant, i.current); err == nil {
		t.Fatal("valid signature bypassed exact original payload policy")
	}
}
