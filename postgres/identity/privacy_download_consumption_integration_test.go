//go:build integration

package identitycapability

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPrivacyDownloadConsumptionIntegration(t *testing.T) {
	conn, pool := privacyDownloadDatabase(t)
	fixture := privacyDownloadConsumptionFixture(t)
	scope, err := PrivacyExportDownloadScopeFromPayload(fixture.payload)
	if err != nil {
		t.Fatal(err)
	}
	stored := seedPrivacyDownload(t, conn, fixture.issuer, fixture.issuance, fixture.payload, &scope)
	prepare := func(t *testing.T, issuer *Issuer, ctx context.Context, b identity.CommandBinding, expected identity.PrivacyExportDownloadProofSpec, proof capability.Proof) (kernel.CapabilityPlan, error) {
		t.Helper()
		return preparePrivacyDownloadConsumption(t, issuer, ctx, pool, b, expected, proof)
	}
	prepareNative := func(t *testing.T, issuer *Issuer, ctx context.Context, b identity.CommandBinding, expected identity.PrivacyExportDownloadProofSpec, proof capability.Proof) (identity.PrivacyExportDownloadProofSpec, kernel.CapabilityPlan, error) {
		t.Helper()
		expected.ID, expected.IssuedAt, expected.ExpiresAt = "", time.Time{}, time.Time{}
		return issuer.PreparePrivacyExportDownloadConsumptionFromIssued(ctx, pool, b, expected, proof)
	}
	var before, after string
	if err := conn.QueryRow(t.Context(), `SELECT row_to_json(c)::text FROM public.capability_identity_one_use c WHERE capability_id=$1`, stored.plan.CapabilityID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := prepare(t, fixture.issuer, t.Context(), fixture.consumption, fixture.expected, stored.proof)
		if err != nil || got != stored.plan {
			t.Fatal("original durable replay identity or signed expiry changed", err)
		}
	}
	partial := fixture.expected
	partial.ID, partial.IssuedAt, partial.ExpiresAt = "", time.Time{}, time.Time{}
	completed, originalPlan, err := fixture.issuer.PreparePrivacyExportDownloadConsumptionFromIssued(t.Context(), pool, fixture.consumption, partial, stored.proof)
	if err != nil || originalPlan != stored.plan || !reflect.DeepEqual(completed, fixture.expected) {
		t.Fatal("native completion changed independent authority or original retained ID/window", err)
	}
	for name, mutate := range map[string]func(*identity.PrivacyExportDownloadProofSpec){
		"provided ID":          func(s *identity.PrivacyExportDownloadProofSpec) { s.ID = fixture.expected.ID },
		"provided issued time": func(s *identity.PrivacyExportDownloadProofSpec) { s.IssuedAt = fixture.expected.IssuedAt },
		"provided expiry":      func(s *identity.PrivacyExportDownloadProofSpec) { s.ExpiresAt = fixture.expected.ExpiresAt },
	} {
		t.Run(name, func(t *testing.T) {
			input := partial
			mutate(&input)
			completed, plan, err := fixture.issuer.PreparePrivacyExportDownloadConsumptionFromIssued(t.Context(), pool, fixture.consumption, input, stored.proof)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || plan != (kernel.CapabilityPlan{}) || !reflect.DeepEqual(completed, identity.PrivacyExportDownloadProofSpec{}) {
				t.Fatal("native completion accepted caller-selected original fields or returned partial custody", err)
			}
		})
	}
	zoneSpec := fixture.expected
	zoneSpec.IssuedAt = zoneSpec.IssuedAt.In(time.FixedZone("same instant", 3600))
	zoneSpec.ExpiresAt = zoneSpec.ExpiresAt.In(time.FixedZone("same instant", 3600))
	if got, err := prepare(t, fixture.issuer, t.Context(), fixture.consumption, zoneSpec, stored.proof); err != nil || got != stored.plan {
		t.Fatal("root-supported equivalent original instants changed the grant", err)
	}
	checks := 0
	checkedConfig := fixture.config
	checkedConfig.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) {
		checks++
		return false, nil
	})
	checked, err := NewIssuer(checkedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := prepare(t, checked, t.Context(), fixture.consumption, fixture.expected, stored.proof); err != nil || got != stored.plan || checks != 1 {
		t.Fatal("preparation did not use one existing authenticated verification", checks, err)
	}
	checks = 0
	if completed, got, err := prepareNative(t, checked, t.Context(), fixture.consumption, fixture.expected, stored.proof); err != nil || got != stored.plan || !reflect.DeepEqual(completed, fixture.expected) || checks != 1 {
		t.Fatal("native completion used another verification or changed authenticated original custody", checks, err)
	}
	rotatedConfig := fixture.config
	rotatedConfig.CurrentReplayKeyVersion = 3
	rotatedConfig.RetainedReplayKeys = map[uint32][32]byte{2: {2}, 3: {3}}
	rotated, err := NewIssuer(rotatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := prepare(t, rotated, t.Context(), fixture.consumption, fixture.expected, stored.proof); err != nil || got != stored.plan || got.ReplayKeyVersion != 2 {
		t.Fatal("new replay-key default replaced the authoritative retained version", err)
	}
	if completed, got, err := prepareNative(t, rotated, t.Context(), fixture.consumption, fixture.expected, stored.proof); err != nil || got != stored.plan || !reflect.DeepEqual(completed, fixture.expected) {
		t.Fatal("native completion replaced the retained replay version or original window", err)
	}
	if err := conn.QueryRow(t.Context(), `SELECT row_to_json(c)::text FROM public.capability_identity_one_use c WHERE capability_id=$1`, stored.plan.CapabilityID).Scan(&after); err != nil || after != before {
		t.Fatal("read-only preparation mutated or reserved original issuance", err)
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"foreign operation":   func(b *identity.CommandBinding) { b.OperationID = "identity.privacy-export.request" },
		"foreign schema":      func(b *identity.CommandBinding) { b.SchemaID = "identity.privacy-export.download.other-v1" },
		"foreign version":     func(b *identity.CommandBinding) { b.SchemaVersion = 2 },
		"missing record":      func(b *identity.CommandBinding) { b.RecordID = "" },
		"noncanonical record": func(b *identity.CommandBinding) { b.RecordID = "export" },
		"foreign record":      func(b *identity.CommandBinding) { b.RecordID = string(b.CommandID) },
		"foreign tenant":      func(b *identity.CommandBinding) { b.TenantID = "BAQEBAQEBAQEBAQEBAQEBA" },
		"foreign user": func(b *identity.CommandBinding) {
			b.UserID, b.ActorID = "BAQEBAQEBAQEBAQEBAQEBA", "BAQEBAQEBAQEBAQEBAQEBA"
		},
		"foreign actor":  func(b *identity.CommandBinding) { b.ActorID = "BAQEBAQEBAQEBAQEBAQEBA" },
		"non-user actor": func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		"anonymous flow": func(b *identity.CommandBinding) { b.AnonymousFlowID = "BAQEBAQEBAQEBAQEBAQEBA" },
		"missing policy": func(b *identity.CommandBinding) { b.PolicyVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			binding := fixture.consumption
			mutate(&binding)
			out, err := prepare(t, fixture.issuer, t.Context(), binding, fixture.expected, stored.proof)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || out != (kernel.CapabilityPlan{}) {
				t.Fatal("foreign native composition was admitted or misclassified", err)
			}
			completed, out, err := prepareNative(t, fixture.issuer, t.Context(), binding, fixture.expected, stored.proof)
			if !errors.As(err, &invalid) || out != (kernel.CapabilityPlan{}) || !reflect.DeepEqual(completed, identity.PrivacyExportDownloadProofSpec{}) {
				t.Fatal("native completion admitted a foreign binding or returned partial custody", err)
			}
		})
	}
	for name, mutate := range map[string]func(*identity.PrivacyExportDownloadProofSpec){
		"missing manifest": func(s *identity.PrivacyExportDownloadProofSpec) {
			s.Manifest = identity.PrivacyExportSealedManifestV1{}
		},
		"zero generation":             func(s *identity.PrivacyExportDownloadProofSpec) { s.PublicationGeneration = 0 },
		"missing original id":         func(s *identity.PrivacyExportDownloadProofSpec) { s.ID = "" },
		"noncanonical original id":    func(s *identity.PrivacyExportDownloadProofSpec) { s.ID = "caller-selected" },
		"foreign configured issuer":   func(s *identity.PrivacyExportDownloadProofSpec) { s.Issuer = "https://foreign.example.test" },
		"foreign configured audience": func(s *identity.PrivacyExportDownloadProofSpec) { s.Audience = "foreign" },
		"extended window":             func(s *identity.PrivacyExportDownloadProofSpec) { s.ExpiresAt = s.IssuedAt.Add(6 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			expected := fixture.expected
			mutate(&expected)
			out, err := prepare(t, fixture.issuer, t.Context(), fixture.consumption, expected, stored.proof)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || out != (kernel.CapabilityPlan{}) {
				t.Fatal("invalid independent expected authority was admitted or misclassified", err)
			}
		})
	}
	for name, mutate := range map[string]func(*capability.Payload){
		"tenant":                 func(p *capability.Payload) { p.Tenant = "BAQEBAQEBAQEBAQEBAQEBA" },
		"subject":                func(p *capability.Payload) { p.Subject = "BAQEBAQEBAQEBAQEBAQEBA" },
		"export":                 func(p *capability.Payload) { p.Resource = "BAQEBAQEBAQEBAQEBAQEBA" },
		"audience":               func(p *capability.Payload) { p.Audiences = []string{"foreign"} },
		"browser session":        func(p *capability.Payload) { p.Caveats["session_id"] = "BAQEBAQEBAQEBAQEBAQEBA" },
		"session version":        func(p *capability.Payload) { p.Caveats["session_version"] = "4" },
		"publication generation": func(p *capability.Payload) { p.Caveats["publication_generation"] = "8" },
		"privacy epoch":          func(p *capability.Payload) { p.Caveats["privacy_epoch"] = "3" },
		"manifest": func(p *capability.Payload) {
			p.Caveats["manifest_digest"] = hex.EncodeToString(privacyDownloadClaimDigest("foreign manifest"))
		},
		"archive": func(p *capability.Payload) {
			p.Caveats["archive_digest"] = hex.EncodeToString(privacyDownloadClaimDigest("foreign archive"))
		},
		"snapshot": func(p *capability.Payload) {
			p.Caveats["snapshot_digest"] = hex.EncodeToString(privacyDownloadClaimDigest("foreign snapshot"))
		},
		"artifact expiry": func(p *capability.Payload) { p.Caveats["artifact_expires_us"] = "253402300799000000" },
		"origin":          func(p *capability.Payload) { p.Caveats["origin"] = "https://other.example.test" },
	} {
		t.Run(name, func(t *testing.T) {
			payload, issuance, expected := fixture.payload, fixture.issuance, fixture.expected
			payload.Caveats = maps.Clone(payload.Caveats)
			id, err := identity.NewSubjectID()
			if err != nil {
				t.Fatal(err)
			}
			issuance.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			issuance.CorrelationID = string(issuance.CommandID)
			payload.ID, expected.ID = string(id), string(id)
			mutate(&payload)
			issuance.TenantID, issuance.UserID, issuance.ActorID, issuance.RecordID = identity.TenantID(payload.Tenant), identity.UserID(payload.Subject), identity.ActorID(payload.Subject), payload.Resource
			foreignScope, err := PrivacyExportDownloadScopeFromPayload(payload)
			if err != nil {
				t.Fatal(err)
			}
			config := fixture.config
			config.Audience = payload.Audiences[0]
			issuer, err := NewIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			foreign := seedPrivacyDownload(t, conn, issuer, issuance, payload, &foreignScope)
			out, err := prepare(t, fixture.issuer, t.Context(), fixture.consumption, expected, foreign.proof)
			if !errors.Is(err, identity.ForbiddenError{}) || out != (kernel.CapabilityPlan{}) {
				t.Fatal("signed persisted foreign claims replaced independent expected metadata", err)
			}
			completed, out, err := prepareNative(t, fixture.issuer, t.Context(), fixture.consumption, expected, foreign.proof)
			if !errors.Is(err, identity.ForbiddenError{}) || out != (kernel.CapabilityPlan{}) || !reflect.DeepEqual(completed, identity.PrivacyExportDownloadProofSpec{}) {
				t.Fatal("native completion copied foreign authority from authenticated token claims", err)
			}
		})
	}
	for name, mutate := range map[string]func(*identity.PrivacyExportDownloadProofSpec){
		"original capability": func(s *identity.PrivacyExportDownloadProofSpec) { s.ID = string(fixture.consumption.CommandID) },
		"original window":     func(s *identity.PrivacyExportDownloadProofSpec) { s.ExpiresAt = s.ExpiresAt.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			expected := fixture.expected
			mutate(&expected)
			if out, err := prepare(t, fixture.issuer, t.Context(), fixture.consumption, expected, stored.proof); !errors.Is(err, identity.ForbiddenError{}) || out != (kernel.CapabilityPlan{}) {
				t.Fatal("a different original ID/window acquired the grant", err)
			}
		})
	}
	for name, instant := range map[string]time.Time{"before original window": fixture.expected.IssuedAt.Add(-time.Nanosecond), "at exclusive expiry": fixture.expected.ExpiresAt} {
		t.Run(name, func(t *testing.T) {
			config := fixture.config
			config.Crypto.Clock = func() time.Time { return instant }
			config.Crypto.Skew = time.Minute
			outside, err := NewIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			if out, err := prepare(t, outside, t.Context(), fixture.consumption, fixture.expected, stored.proof); !errors.Is(err, identity.ForbiddenError{}) || out != (kernel.CapabilityPlan{}) {
				t.Fatal("verifier skew changed the exact original download window", err)
			}
		})
	}
	t.Run("cancellation preserves zero projection", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if out, err := prepare(t, fixture.issuer, ctx, fixture.consumption, fixture.expected, stored.proof); !errors.Is(err, identity.CancelledError{}) || out != (kernel.CapabilityPlan{}) {
			t.Fatal("cancelled preparation retained original metadata", err)
		}
	})
	t.Run("expired context preserves zero projection", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		if out, err := prepare(t, fixture.issuer, ctx, fixture.consumption, fixture.expected, stored.proof); !errors.Is(err, identity.DeadlineExceededError{}) || out != (kernel.CapabilityPlan{}) {
			t.Fatal("expired invocation retained original metadata", err)
		}
	})
	for _, mode := range []string{"cancel", "zero clock", "clock panic"} {
		t.Run(mode+" after original read", func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			config, calls := fixture.config, 0
			config.Crypto.Clock = func() time.Time {
				calls++
				if calls == 1 {
					return fixture.expected.IssuedAt
				}
				switch mode {
				case "cancel":
					cancel()
				case "zero clock":
					return time.Time{}
				case "clock panic":
					panic("private clock diagnostics")
				}
				return fixture.expected.IssuedAt
			}
			issuer, err := NewIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			var want error = identity.UnavailableError{}
			if mode == "cancel" {
				want = identity.CancelledError{}
			}
			if out, err := prepare(t, issuer, ctx, fixture.consumption, fixture.expected, stored.proof); !errors.Is(err, want) || out != (kernel.CapabilityPlan{}) {
				t.Fatal("lost final authority lifetime or unsafe diagnostics after the read", err)
			}
		})
	}
	for _, state := range []string{"reserved", "finalized", "released", "expired", "revoked"} {
		t.Run(state, func(t *testing.T) {
			uses := 0
			if state == "finalized" {
				uses = 1
			}
			if _, err := conn.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET state=$2,uses=$3,command_id=$4,command_fingerprint=decode(repeat('07',32),'hex'),generation=1 WHERE capability_id=$1`, stored.plan.CapabilityID, state, uses, string(fixture.consumption.CommandID)); err != nil {
				t.Fatal(err)
			}
			if out, err := prepare(t, fixture.issuer, t.Context(), fixture.consumption, fixture.expected, stored.proof); !errors.Is(err, identity.ForbiddenError{}) || out != (kernel.CapabilityPlan{}) {
				t.Fatal("used, reserved or retired original became currently usable", err)
			}
			if completed, out, err := prepareNative(t, fixture.issuer, t.Context(), fixture.consumption, fixture.expected, stored.proof); !errors.Is(err, identity.ForbiddenError{}) || out != (kernel.CapabilityPlan{}) || !reflect.DeepEqual(completed, identity.PrivacyExportDownloadProofSpec{}) {
				t.Fatal("native completion returned retired original custody", err)
			}
		})
	}
	if _, err := conn.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET state='issued',uses=0,command_id=NULL,command_fingerprint=NULL,generation=NULL,superseded_by_command_id=$2 WHERE capability_id=$1`, stored.plan.CapabilityID, string(fixture.consumption.CommandID)); err != nil {
		t.Fatal(err)
	}
	if out, err := prepare(t, fixture.issuer, t.Context(), fixture.consumption, fixture.expected, stored.proof); !errors.Is(err, identity.ForbiddenError{}) || out != (kernel.CapabilityPlan{}) {
		t.Fatal("superseded original became currently usable", err)
	}
	if completed, out, err := prepareNative(t, fixture.issuer, t.Context(), fixture.consumption, fixture.expected, stored.proof); !errors.Is(err, identity.ForbiddenError{}) || out != (kernel.CapabilityPlan{}) || !reflect.DeepEqual(completed, identity.PrivacyExportDownloadProofSpec{}) {
		t.Fatal("native completion returned superseded original custody", err)
	}
	if err := stored.proof.Transfer(t.Context(), func(_ context.Context, raw []byte) error {
		if sha256.Sum256(raw) != stored.plan.ProofFingerprint {
			t.Fatal("read-only preparation replaced original bearer custody")
		}
		return nil
	}); err != nil {
		t.Fatal("read-only preparation transferred original proof custody", err)
	}
}

func privacyDownloadClaimDigest(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}
