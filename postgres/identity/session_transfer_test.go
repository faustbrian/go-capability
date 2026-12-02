package identitycapability

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

func sessionTransferFixture(t testing.TB) (*Issuer, IssuerConfig, identity.CommandBinding, SessionTransferScope) {
	t.Helper()
	i, config, b, _ := issuerFixture(t)
	b.OperationID, b.SchemaID, b.SchemaVersion = "identity.session.transfer-generate", "session-transfer-generate", 1
	b.RecordID, b.CorrelationID = "source-session", "request-correlation"
	b.ActorKind, b.ActorID = authorization.SubjectUser, identity.ActorID(b.UserID)
	b.PolicyID, b.PolicyVersion = "session-transfer-policy", 1
	scope := SessionTransferScope{TenantID: b.TenantID, UserID: b.UserID, SourceSessionID: b.RecordID, SourceFamilyID: "source-family", SourceSessionVersion: 3, SourceFamilyVersion: 5, TargetAudience: config.Audience, TargetOrigin: "https://target.example.test"}
	return i, config, b, scope
}

func TestPrepareSessionTransferPreservesOriginalScopeAndCustody(t *testing.T) {
	i, config, b, scope := sessionTransferFixture(t)
	now := config.Crypto.Clock()
	prepared, err := i.PrepareSessionTransfer(context.Background(), b, scope, now, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal("original transfer rejected", err)
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 || prepared.state.binding != b {
		t.Fatal("original transfer custody changed", err)
	}
	t.Cleanup(func() {
		_ = prepared.state.proofs[0].Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	})
	payload := prepared.state.grants[0].Payload()
	if payload.Operation != "identity.session.transfer-consume" || payload.Resource != scope.SourceSessionID || payload.Subject != string(scope.UserID) || payload.Tenant != string(scope.TenantID) || payload.Issuer != config.Crypto.Issuer || len(payload.Audiences) != 1 || payload.Audiences[0] != scope.TargetAudience || payload.CorrelationID != string(b.CommandID) || payload.CorrelationID == b.CorrelationID || payload.Bearer || payload.MaxUses != 1 || !payload.IssuedAt.Equal(now) || !payload.NotBefore.Equal(now) || !payload.ExpiresAt.Equal(now.Add(3*time.Minute)) {
		t.Fatal("transfer signed scope changed")
	}
	if len(payload.Caveats) != 1 || len(payload.Caveats["identity.session.transfer.binding"]) != 43 {
		t.Fatal("distinct transfer binding absent")
	}
	if err := i.ValidateCapabilityIssuance(b, plan); err != nil {
		t.Fatal("original transfer declaration rejected", err)
	}
	if err := i.Stage(context.Background(), identitypostgres.Work{}, prepared); err == nil {
		t.Fatal("preparation acquired staging authority")
	}
	codec, _ := preparationFixture(t, i, config)
	wire, err := codec.CheckpointPreparation(context.Background(), prepared, 7, func(context.Context, uint16, []byte) error { return nil })
	if err != nil {
		t.Fatal("original custody checkpoint rejected", err)
	}
	restored, err := codec.RestorePreparation(context.Background(), b, 7, plan, wire)
	if err != nil || restored.state.grants[0].EnvelopeDigest() != plan.Grants[0].ProofFingerprint || !restored.state.grants[0].Payload().ExpiresAt.Equal(payload.ExpiresAt) {
		t.Fatal("restoration replaced original transfer", err)
	}
	if err := restored.TransferForDelivery(context.Background(), 0, func(context.Context, []byte) error { t.Fatal("restoration redisclosed transfer"); return nil }); err == nil {
		t.Fatal("restoration renewed disclosure")
	}
}

func TestPrepareSessionTransferRejectsForeignScopeAndLifetime(t *testing.T) {
	i, config, binding, original := sessionTransferFixture(t)
	now := config.Crypto.Clock()
	for name, mutate := range map[string]func(*identity.CommandBinding, *SessionTransferScope, *time.Time, *time.Time){
		"operation": func(b *identity.CommandBinding, _ *SessionTransferScope, _, _ *time.Time) {
			b.OperationID = "identity.session.get"
		},
		"schema":         func(b *identity.CommandBinding, _ *SessionTransferScope, _, _ *time.Time) { b.SchemaID += "-foreign" },
		"schema version": func(b *identity.CommandBinding, _ *SessionTransferScope, _, _ *time.Time) { b.SchemaVersion++ },
		"actor":          func(b *identity.CommandBinding, _ *SessionTransferScope, _, _ *time.Time) { b.ActorID = "another-user" },
		"service actor": func(b *identity.CommandBinding, _ *SessionTransferScope, _, _ *time.Time) {
			b.ActorKind = authorization.SubjectServiceAccount
		},
		"anonymous flow": func(b *identity.CommandBinding, _ *SessionTransferScope, _, _ *time.Time) { b.AnonymousFlowID = "flow" },
		"policy":         func(b *identity.CommandBinding, _ *SessionTransferScope, _, _ *time.Time) { b.PolicyID = "" },
		"record": func(b *identity.CommandBinding, _ *SessionTransferScope, _, _ *time.Time) {
			b.RecordID = "other-session"
		},
		"tenant": func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) {
			s.TenantID = "other-tenant"
		},
		"user":            func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) { s.UserID = "other-user" },
		"session":         func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) { s.SourceSessionID = "" },
		"family":          func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) { s.SourceFamilyID = "" },
		"session version": func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) { s.SourceSessionVersion = 0 },
		"family version":  func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) { s.SourceFamilyVersion = 0 },
		"audience": func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) {
			s.TargetAudience = "another-audience"
		},
		"non-HTTPS": func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) {
			s.TargetOrigin = "http://target.example.test"
		},
		"origin path": func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) { s.TargetOrigin += "/" },
		"origin userinfo": func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) {
			s.TargetOrigin = "https://user@target.example.test"
		},
		"origin query": func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) {
			s.TargetOrigin += "?query=value"
		},
		"origin fragment": func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) {
			s.TargetOrigin += "#fragment"
		},
		"noncanonical origin": func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) {
			s.TargetOrigin = "https://TARGET.example.test"
		},
		"default port": func(_ *identity.CommandBinding, s *SessionTransferScope, _, _ *time.Time) { s.TargetOrigin += ":443" },
		"fractional issued": func(_ *identity.CommandBinding, _ *SessionTransferScope, issued, _ *time.Time) {
			*issued = issued.Add(time.Nanosecond)
		},
		"fractional expiry": func(_ *identity.CommandBinding, _ *SessionTransferScope, _, expiry *time.Time) {
			*expiry = expiry.Add(-time.Nanosecond)
		},
		"non-UTC": func(_ *identity.CommandBinding, _ *SessionTransferScope, issued, _ *time.Time) {
			*issued = issued.In(time.FixedZone("same-offset", 0))
		},
		"zero lifetime": func(_ *identity.CommandBinding, _ *SessionTransferScope, issued, expiry *time.Time) {
			*expiry = *issued
		},
		"long lifetime": func(_ *identity.CommandBinding, _ *SessionTransferScope, issued, expiry *time.Time) {
			*expiry = issued.Add(3*time.Minute + time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, scope, issued, expiry := binding, original, now, now.Add(3*time.Minute)
			mutate(&b, &scope, &issued, &expiry)
			out, err := i.PrepareSessionTransfer(context.Background(), b, scope, issued, expiry)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || out.state != nil {
				t.Fatal("foreign transfer admitted", err)
			}
		})
	}
}

func TestSessionTransferCannotBorrowGenericIssuance(t *testing.T) {
	i, config, b, scope := sessionTransferFixture(t)
	now := config.Crypto.Clock()
	prepared, err := i.PrepareSessionTransfer(context.Background(), b, scope, now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = prepared.state.proofs[0].Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	})
	payload := prepared.state.grants[0].Payload()
	payload.ID = ""
	for _, binding := range []identity.CommandBinding{b, {CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID}} {
		if out, err := i.Prepare(context.Background(), binding, []capability.Payload{payload}); err == nil || out.state != nil {
			t.Fatal("generic issuance borrowed transfer purpose")
		}
	}
	payload.Operation = "identity.identifier.verify"
	if out, err := i.Prepare(context.Background(), b, []capability.Payload{payload}); err == nil || out.state != nil {
		t.Fatal("transfer operation borrowed generic purpose")
	}
}

func TestPrepareSessionTransferConsumptionRequiresDurableOriginal(t *testing.T) {
	i, _, b, scope := sessionTransferFixture(t)
	for _, pool := range []*database.Pool{nil, {}} {
		out, err := i.PrepareSessionTransferConsumption(context.Background(), pool, b.CommandID, scope, capability.Proof{})
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || out != (identitypostgres.CapabilityPlan{}) {
			t.Fatal("missing durable original admitted", err)
		}
	}
}

func TestSessionTransferSignedBindingRejectsChangedSourceAndTarget(t *testing.T) {
	i, config, b, scope := sessionTransferFixture(t)
	now := config.Crypto.Clock()
	prepared, err := i.PrepareSessionTransfer(context.Background(), b, scope, now, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	proof := prepared.state.proofs[0]
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	grant, err := i.verifyConsumptionProof(context.Background(), proof, sessionTransferPurpose)
	if err != nil || !i.sessionTransferPayloadMatches(b.CommandID, scope, grant.Payload(), now) {
		t.Fatal("original signed proof failed authentication", err)
	}
	for name, mutate := range map[string]func(*SessionTransferScope){
		"tenant":          func(s *SessionTransferScope) { s.TenantID += "-foreign" },
		"user":            func(s *SessionTransferScope) { s.UserID += "-foreign" },
		"session":         func(s *SessionTransferScope) { s.SourceSessionID += "-foreign" },
		"family":          func(s *SessionTransferScope) { s.SourceFamilyID += "-foreign" },
		"session version": func(s *SessionTransferScope) { s.SourceSessionVersion++ },
		"family version":  func(s *SessionTransferScope) { s.SourceFamilyVersion++ },
		"audience":        func(s *SessionTransferScope) { s.TargetAudience += "-foreign" },
		"origin":          func(s *SessionTransferScope) { s.TargetOrigin = "https://another.example.test" },
		"cookie mode":     func(s *SessionTransferScope) { s.TargetCookies = true },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := scope
			mutate(&foreign)
			if i.sessionTransferPayloadMatches(b.CommandID, foreign, grant.Payload(), now) {
				t.Fatal("signed transfer admitted another source or target")
			}
		})
	}
	foreignOrigin, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if i.sessionTransferPayloadMatches(foreignOrigin, scope, grant.Payload(), now) {
		t.Fatal("signed transfer admitted another issuing command")
	}
	plan, err := i.grantPlan(identity.CommandBinding{TenantID: b.TenantID}, scope.UserID, grant, i.current)
	if err != nil || plan != prepared.state.plan.Grants[0] {
		t.Fatal("existing origin reader cannot derive exact transfer replay metadata", err)
	}
	config.CurrentReplayKeyVersion = 1
	rotated, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := rotated.grantReplayPlan(grant, plan.ReplayKeyVersion)
	if err != nil || retained != plan {
		t.Fatal("current replay-key selection replaced original identity", err)
	}
}

func TestSessionTransferRejectsForeignSignedProfileAndVerificationSkew(t *testing.T) {
	i, config, b, scope := sessionTransferFixture(t)
	now := config.Crypto.Clock()
	prepared, err := i.PrepareSessionTransfer(context.Background(), b, scope, now, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = prepared.state.proofs[0].Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	})
	payload := prepared.state.grants[0].Payload()
	for name, mutate := range map[string]func(*capability.Payload){
		"issuer":     func(p *capability.Payload) { p.Issuer += "/foreign" },
		"purpose":    func(p *capability.Payload) { p.Operation = "identity.oauth-server.session-token" },
		"bearer":     func(p *capability.Payload) { p.Bearer = true },
		"reusable":   func(p *capability.Payload) { p.MaxUses = 2 },
		"version":    func(p *capability.Payload) { p.Version++ },
		"audiences":  func(p *capability.Payload) { p.Audiences = append(p.Audiences, "another") },
		"not before": func(p *capability.Payload) { p.NotBefore = p.IssuedAt.Add(time.Second) },
		"lifetime":   func(p *capability.Payload) { p.ExpiresAt = p.IssuedAt.Add(3*time.Minute + time.Second) },
		"padded digest": func(p *capability.Payload) {
			p.Caveats = map[string]string{sessionTransferBindingCaveat: p.Caveats[sessionTransferBindingCaveat] + "="}
		},
		"foreign namespace": func(p *capability.Payload) {
			p.Caveats = map[string]string{"identity.oauth-server.session-token.binding": p.Caveats[sessionTransferBindingCaveat]}
		},
		"extra caveat": func(p *capability.Payload) {
			p.Caveats = map[string]string{sessionTransferBindingCaveat: p.Caveats[sessionTransferBindingCaveat], "unexpected": "value"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			foreign := payload
			mutate(&foreign)
			if i.sessionTransferPayloadMatches(b.CommandID, scope, foreign, now) {
				t.Fatal("foreign signed profile admitted")
			}
		})
	}
	for _, instant := range []time.Time{payload.IssuedAt.Add(-time.Nanosecond), payload.IssuedAt, payload.ExpiresAt.Add(-time.Nanosecond), payload.ExpiresAt, payload.ExpiresAt.Add(time.Second)} {
		want := !instant.Before(payload.IssuedAt) && instant.Before(payload.ExpiresAt)
		if got := i.sessionTransferPayloadMatches(b.CommandID, scope, payload, instant); got != want {
			t.Fatalf("original exclusive time boundary: got %t, want %t", got, want)
		}
	}
}

func TestSessionTransferOriginKeepsExactCanonicalHTTPSOrigin(t *testing.T) {
	for _, origin := range []string{"https://target.example.test", "https://target.example.test:8443", "https://127.0.0.1", "https://[::1]:8443"} {
		if !sessionTransferOrigin(origin) {
			t.Fatal("canonical HTTPS target rejected")
		}
	}
	for _, origin := range []string{"https://target.example.test:", "https://[target.example.test]:8443", "https://target.example.test:08443", "https://target.example.test:0", "https://target.example.test.", "https://target.example.test?", "https://target.example.test#", "https://target..example.test", "https://target_example.test"} {
		if sessionTransferOrigin(origin) {
			t.Fatal("noncanonical target admitted")
		}
	}
}

func TestPrepareSessionTransferCancellationAndMissingCompositionReturnNoCustody(t *testing.T) {
	i, config, b, scope := sessionTransferFixture(t)
	now := config.Crypto.Clock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	prepared, err := i.PrepareSessionTransfer(ctx, b, scope, now, now.Add(time.Minute))
	if !errors.Is(err, identity.CancelledError{}) || prepared.state != nil {
		t.Fatal("cancelled preparation returned custody", err)
	}
	for _, issuer := range []*Issuer{nil, {}} {
		prepared, err := issuer.PrepareSessionTransfer(context.Background(), b, scope, now, now.Add(time.Minute))
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || prepared.state != nil {
			t.Fatal("missing issuer admitted", err)
		}
	}
}
