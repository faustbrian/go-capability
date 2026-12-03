package identitycapability

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type privacyDownloadPreparer interface {
	PreparePrivacyExportDownload(context.Context, identity.CommandBinding, capability.Payload) (PreparedIssuance, error)
}

func privacyDownloadFixture(t testing.TB) (*Issuer, IssuerConfig, identity.CommandBinding, capability.Payload) {
	t.Helper()
	i, config, b, p := issuerFixture(t)
	export, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	b.OperationID = "identity.privacy-export.download-capability-issue"
	b.SchemaID, b.SchemaVersion = b.OperationID+".native-v1", 1
	b.PolicyID, b.PolicyVersion = "privacy-export", 1
	b.ActorID, b.ActorKind, b.RecordID = identity.ActorID(b.UserID), authorization.SubjectUser, string(export)
	b.CorrelationID = string(b.CommandID)
	p.ID, p.Resource, p.Operation = string(id), string(export), "identity.privacy-export.download"
	p.IssuedAt, p.NotBefore = config.Crypto.Clock(), config.Crypto.Clock()
	p.Caveats = map[string]string{
		"privacy_epoch": "5", "snapshot_digest": strings.Repeat("1", 64),
		"manifest_digest": strings.Repeat("2", 64), "archive_digest": strings.Repeat("3", 64),
		"artifact_expires_us": "253402300799000000", "publication_generation": "7",
		"session_id": "session-a", "session_version": "9", "origin": "https://identity.example.test",
	}
	return i, config, b, p
}

func preparePrivacyDownload(t *testing.T, i *Issuer, b identity.CommandBinding, p capability.Payload) (PreparedIssuance, error) {
	t.Helper()
	native, ok := any(i).(privacyDownloadPreparer)
	if !ok {
		t.Fatal("explicit native privacy-export download preparation is unavailable")
	}
	return native.PreparePrivacyExportDownload(t.Context(), b, p)
}

func TestPrivacyDownloadIssuerPreservesExactOriginalGrant(t *testing.T) {
	i, config, b, payload := privacyDownloadFixture(t)
	p, err := preparePrivacyDownload(t, i, b, payload)
	if err != nil {
		t.Fatal("exact native download issuance rejected", err)
	}
	plan, err := p.Plan()
	if err != nil || len(plan.Grants) != 1 || plan.Grants[0].CapabilityID != payload.ID || plan.Grants[0].Purpose != "identity.privacy-export.download" || plan.RegistrationUserID != "" || plan.MagicLinkRecipientUserID != "" || plan.ResetRecipientUserID != "" || plan.MFAContinuationUserID != "" {
		t.Fatal("native original preassigned one-use metadata changed", err)
	}
	grants, err := p.Grants()
	if err != nil || len(grants) != 1 {
		t.Fatal("original authenticated grant unavailable", err)
	}
	got := grants[0].Payload()
	if got.ID != payload.ID || got.Resource != b.RecordID || got.CorrelationID != "" || !maps.Equal(got.Caveats, payload.Caveats) || !got.ExpiresAt.Equal(payload.ExpiresAt) {
		t.Fatal("download artifact/session/origin metadata changed")
	}
	codec, _ := preparationFixture(t, i, config)
	wire, err := codec.CheckpointPreparation(t.Context(), p, 3, nil)
	if err != nil {
		t.Fatal("original download checkpoint rejected", err)
	}
	defer clear(wire)
	restored, err := codec.RestorePreparation(t.Context(), b, 3, plan, wire)
	if err != nil {
		t.Fatal("original download restoration rejected", err)
	}
	recovered, err := restored.Grants()
	if err != nil || len(recovered) != 1 || recovered[0].EnvelopeDigest() != grants[0].EnvelopeDigest() {
		t.Fatal("restoration replaced original signed download", err)
	}
	if err := restored.TransferForDelivery(t.Context(), 0, func(context.Context, []byte) error {
		t.Fatal("restoration renewed bearer disclosure")
		return nil
	}); err == nil {
		t.Fatal("restored download proof became revealable")
	}
}

func TestPrivacyDownloadPurposeCannotUseGenericIssuance(t *testing.T) {
	i, _, b, payload := privacyDownloadFixture(t)
	payload.ID = ""
	for _, binding := range []identity.CommandBinding{
		b,
		{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID},
	} {
		if out, err := i.Prepare(t.Context(), binding, []capability.Payload{payload}); err == nil || out.state != nil {
			t.Fatal("generic preparation minted a reserved native download purpose")
		}
	}
	payload.Operation = "identity.identifier.verify"
	if out, err := i.Prepare(t.Context(), b, []capability.Payload{payload}); err == nil || out.state != nil {
		t.Fatal("download issuance command minted a foreign purpose")
	}
}

func TestPrivacyDownloadIssuerRejectsForeignBindingAndIncompleteClaims(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding, *capability.Payload){
		"foreign operation": func(b *identity.CommandBinding, _ *capability.Payload) {
			b.OperationID = "identity.privacy-export.request"
		},
		"foreign schema":         func(b *identity.CommandBinding, _ *capability.Payload) { b.SchemaID = "foreign" },
		"foreign schema version": func(b *identity.CommandBinding, _ *capability.Payload) { b.SchemaVersion = 2 },
		"foreign actor":          func(b *identity.CommandBinding, _ *capability.Payload) { b.ActorID = "another" },
		"non-user actor": func(b *identity.CommandBinding, _ *capability.Payload) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"anonymous flow":         func(b *identity.CommandBinding, _ *capability.Payload) { b.AnonymousFlowID = "flow" },
		"noncanonical export":    func(b *identity.CommandBinding, p *capability.Payload) { b.RecordID, p.Resource = "export", "export" },
		"foreign export":         func(_ *identity.CommandBinding, p *capability.Payload) { p.Resource = "another" },
		"foreign subject":        func(_ *identity.CommandBinding, p *capability.Payload) { p.Subject = "another" },
		"foreign tenant":         func(_ *identity.CommandBinding, p *capability.Payload) { p.Tenant = "another" },
		"foreign audience":       func(_ *identity.CommandBinding, p *capability.Payload) { p.Audiences = []string{"another"} },
		"missing issuer":         func(_ *identity.CommandBinding, p *capability.Payload) { p.Issuer = "" },
		"insecure issuer":        func(_ *identity.CommandBinding, p *capability.Payload) { p.Issuer = "http://identity.example.test" },
		"missing preassigned id": func(_ *identity.CommandBinding, p *capability.Payload) { p.ID = "" },
		"noncanonical id":        func(_ *identity.CommandBinding, p *capability.Payload) { p.ID = "not-canonical" },
		"bearer":                 func(_ *identity.CommandBinding, p *capability.Payload) { p.Bearer = true },
		"multiple uses":          func(_ *identity.CommandBinding, p *capability.Payload) { p.MaxUses = 2 },
		"extra caveat":           func(_ *identity.CommandBinding, p *capability.Payload) { p.Caveats["extra"] = "foreign" },
		"missing caveat":         func(_ *identity.CommandBinding, p *capability.Payload) { delete(p.Caveats, "session_version") },
		"noncanonical epoch":     func(_ *identity.CommandBinding, p *capability.Payload) { p.Caveats["privacy_epoch"] = "05" },
		"zero generation":        func(_ *identity.CommandBinding, p *capability.Payload) { p.Caveats["publication_generation"] = "0" },
		"zero session version":   func(_ *identity.CommandBinding, p *capability.Payload) { p.Caveats["session_version"] = "0" },
		"empty session":          func(_ *identity.CommandBinding, p *capability.Payload) { p.Caveats["session_id"] = "" },
		"noncanonical digest": func(_ *identity.CommandBinding, p *capability.Payload) {
			p.Caveats["archive_digest"] = strings.Repeat("A", 64)
		},
		"unsafe origin": func(_ *identity.CommandBinding, p *capability.Payload) {
			p.Caveats["origin"] = "https://identity.example.test/path"
		},
		"malformed origin": func(_ *identity.CommandBinding, p *capability.Payload) {
			p.Caveats["origin"] = "https://\xff.example.test"
		},
		"foreign correlation": func(_ *identity.CommandBinding, p *capability.Payload) { p.CorrelationID = "foreign" },
		"window too long": func(_ *identity.CommandBinding, p *capability.Payload) {
			p.ExpiresAt = p.IssuedAt.Add(5*time.Minute + time.Second)
		},
		"artifact expired": func(_ *identity.CommandBinding, p *capability.Payload) { p.Caveats["artifact_expires_us"] = "1" },
	} {
		t.Run(name, func(t *testing.T) {
			i, _, b, payload := privacyDownloadFixture(t)
			mutate(&b, &payload)
			if out, err := preparePrivacyDownload(t, i, b, payload); err == nil || out.state != nil {
				t.Fatal("foreign or incomplete download profile signed")
			}
		})
	}
}

func TestPrivacyDownloadPlanCannotEscapeItsNativeProfile(t *testing.T) {
	i, _, b, payload := privacyDownloadFixture(t)
	p, err := preparePrivacyDownload(t, i, b, payload)
	if err != nil {
		t.Fatal(err)
	}
	plan, _ := p.Plan()
	for _, mutate := range []func(*identity.CommandBinding, *kernel.CapabilityIssuancePlan){
		func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) { b.SchemaID = "foreign" },
		func(b *identity.CommandBinding, _ *kernel.CapabilityIssuancePlan) { b.ActorID = "foreign" },
		func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.Grants = append(p.Grants, p.Grants[0])
		},
		func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) {
			p.Grants[0].Purpose = "identity.identifier.verify"
		},
		func(_ *identity.CommandBinding, p *kernel.CapabilityIssuancePlan) { p.MFAContinuationUserID = "user" },
	} {
		binding, changed := b, plan
		changed.Grants = append([]kernel.CapabilityPlan(nil), plan.Grants...)
		mutate(&binding, &changed)
		if err := i.ValidateCapabilityIssuance(binding, changed); err == nil {
			t.Fatal("download metadata escaped explicit self-user single-grant profile")
		}
	}
}

func TestPrivacyDownloadSupersededGrantUsesExistingOneUseFence(t *testing.T) {
	b := kernel.CapabilityReservationBinding{Plan: kernel.CapabilityPlan{Purpose: "identity.privacy-export.download"}}
	const sql = "SELECT state FROM public.capability_identity_one_use WHERE tenant_id=$1 FOR UPDATE"
	if got := activeCapabilitySQL(sql, b); !strings.HasSuffix(got, " AND superseded_by_command_id IS NULL FOR UPDATE") {
		t.Fatal("native one-use boundary does not deny a superseded download grant")
	}
	b.Plan.Purpose = "identity.privacy-export.request"
	if got := activeCapabilitySQL(sql, b); got != sql {
		t.Fatal("request proof acquired the download-only supersession dependency")
	}
}

func TestPrivacyDownloadScopeIsExactJobAcrossFreshSessionsAndVersions(t *testing.T) {
	_, _, b, p := privacyDownloadFixture(t)
	want, err := PrivacyExportDownloadScopeFromPayload(p)
	if err != nil || want.Digest() == ([32]byte{}) {
		t.Fatal("complete download profile has no rotation family", err)
	}
	early, err := PrivacyExportDownloadScopeFromBinding(b)
	if err != nil || early != want {
		t.Fatal("early native fence and reconstructed artifact disagree", err)
	}
	for name, mutate := range map[string]func(*capability.Payload){
		"issuer":          func(p *capability.Payload) { p.Issuer = "https://next.example.test" },
		"audience":        func(p *capability.Payload) { p.Audiences[0] = "next-audience" },
		"session":         func(p *capability.Payload) { p.Caveats["session_id"] = "session-b" },
		"session version": func(p *capability.Payload) { p.Caveats["session_version"] = "10" },
		"epoch":           func(p *capability.Payload) { p.Caveats["privacy_epoch"] = "6" },
		"publication":     func(p *capability.Payload) { p.Caveats["publication_generation"] = "8" },
		"manifest":        func(p *capability.Payload) { p.Caveats["manifest_digest"] = strings.Repeat("4", 64) },
		"archive":         func(p *capability.Payload) { p.Caveats["archive_digest"] = strings.Repeat("4", 64) },
		"snapshot":        func(p *capability.Payload) { p.Caveats["snapshot_digest"] = strings.Repeat("4", 64) },
		"origin":          func(p *capability.Payload) { p.Caveats["origin"] = "https://next.example.test" },
		"window": func(p *capability.Payload) {
			p.IssuedAt = p.IssuedAt.Add(time.Second)
			p.NotBefore = p.IssuedAt
			p.ExpiresAt = p.ExpiresAt.Add(time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := p
			changed.Audiences, changed.Caveats = append([]string(nil), p.Audiences...), maps.Clone(p.Caveats)
			mutate(&changed)
			got, err := PrivacyExportDownloadScopeFromPayload(changed)
			if err != nil || got != want {
				t.Fatal("new session, policy or signing metadata escaped the same job family", err)
			}
		})
	}
	for _, mutate := range []func(*capability.Payload){
		func(p *capability.Payload) { p.Tenant = "tenant-b" },
		func(p *capability.Payload) { p.Subject = "user-b" },
		func(p *capability.Payload) { p.Resource = string(b.CommandID) },
	} {
		changed := p
		mutate(&changed)
		got, err := PrivacyExportDownloadScopeFromPayload(changed)
		if err != nil || got == want {
			t.Fatal("another tenant, subject or export borrowed the job family", err)
		}
	}
	if _, err := json.Marshal(want); err == nil || strings.Contains(fmt.Sprintf("%#v", want), p.Resource) {
		t.Fatal("opaque rotation family leaked through serialization")
	}
	b.RecordID = "not-canonical"
	if got, err := PrivacyExportDownloadScopeFromBinding(b); err == nil || got.Digest() != ([32]byte{}) {
		t.Fatal("invalid early native binding acquired rotation custody")
	}
}
