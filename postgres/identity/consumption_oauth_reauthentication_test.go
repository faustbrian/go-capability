package identitycapability

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
)

func oauthReauthenticationConsumptionFixture(t testing.TB) (*Issuer, IssuerConfig, identity.CommandBinding, capability.Payload) {
	t.Helper()
	i, config, start, payload := issuerFixture(t)
	start.OperationID, start.SchemaID, start.SchemaVersion = "identity.oauth.reauthentication-start", "identity.oauth.reauthentication-start.rp-v1", 1
	start.ActorKind, start.ActorID = authorization.SubjectUser, identity.ActorID(start.UserID)
	start.PolicyID, start.PolicyVersion = "provider-reauthentication", 1
	start.RecordID, start.CorrelationID = "original-reauthentication-transaction", "original-reauthentication-correlation"
	payload.ID = "original-reauthentication-state"
	payload.Operation, payload.Resource, payload.CorrelationID = "identity.oauth.reauthentication-callback", start.RecordID, start.CorrelationID
	payload.IssuedAt, payload.NotBefore = config.Crypto.Clock(), config.Crypto.Clock()
	payload.ExpiresAt = payload.IssuedAt.Add(10 * time.Minute)
	return i, config, start, payload
}

func oauthReauthenticationConsumptionProof(t testing.TB, i *Issuer, payload capability.Payload) capability.Proof {
	t.Helper()
	// This is an actual signed envelope, not native issuance or Work admission.
	proof, _, err := i.service.Issue(context.Background(), payload)
	if err != nil {
		t.Fatal("could not sign original reauthentication fixture", err)
	}
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	return proof
}

func TestPrepareOAuthReauthenticationConsumptionPreservesOriginal(t *testing.T) {
	i, config, start, payload := oauthReauthenticationConsumptionFixture(t)
	proof := oauthReauthenticationConsumptionProof(t, i, payload)
	grant, err := i.service.Verify(context.Background(), proof, capability.Purpose(payload.Operation), config.Audience)
	if err != nil {
		t.Fatal(err)
	}
	want, err := i.grantSubjectPlan(start, string(start.UserID), grant, 2)
	if err != nil {
		t.Fatal(err)
	}
	config.Crypto.Signer = resetNeverSigner{config.Crypto.Signer}
	config.CurrentReplayKeyVersion, config.RetainedReplayKeys = 3, map[uint32][32]byte{2: {2}, 3: {3}}
	rotated, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	var calls sync.WaitGroup
	for range 8 {
		calls.Go(func() {
			out, err := rotated.PrepareOAuthReauthenticationConsumption(context.Background(), start, proof, 2)
			if err != nil || out != want || out.Purpose != "identity.oauth.reauthentication-callback" {
				t.Error("preparation changed original proof, deadline or retained replay identity", err)
			}
		})
	}
	calls.Wait()
	other, err := rotated.PrepareOAuthReauthenticationConsumption(context.Background(), start, proof, 3)
	if err != nil || other.ReplayKeyVersion != 3 || other.ReplayDigest == want.ReplayDigest || other.ProofFingerprint != want.ProofFingerprint {
		t.Fatal("another retained key impersonated the original durable replay version", err)
	}
	if err := proof.Transfer(context.Background(), func(_ context.Context, raw []byte) error {
		if sha256.Sum256(raw) != want.ProofFingerprint {
			t.Error("preparation replaced original signed bytes")
		}
		return nil
	}); err != nil {
		t.Fatal("preparation spent original proof custody", err)
	}
	out, err := i.PrepareOAuthReauthenticationConsumption(context.Background(), start, proof, 2)
	if !errors.Is(err, identity.ForbiddenError{}) || out != (identitypostgres.CapabilityPlan{}) {
		t.Fatal("transferred original proof regained custody", err)
	}
}

func TestPrepareOAuthReauthenticationConsumptionRejectsForeignStart(t *testing.T) {
	i, _, start, payload := oauthReauthenticationConsumptionFixture(t)
	proof := oauthReauthenticationConsumptionProof(t, i, payload)
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"ordinary OAuth operation": func(b *identity.CommandBinding) { b.OperationID = "identity.oauth.signin-start" },
		"ordinary OAuth schema":    func(b *identity.CommandBinding) { b.SchemaID = "identity.oauth.signin-start.rp-v1" },
		"SSO schema": func(b *identity.CommandBinding) {
			b.OperationID, b.SchemaID = "identity.sso.signin-start", "identity.sso.signin-start.oidc-link-v1"
		},
		"schema version":      func(b *identity.CommandBinding) { b.SchemaVersion++ },
		"different actor":     func(b *identity.CommandBinding) { b.ActorID = "foreign-user" },
		"service actor":       func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		"API key actor":       func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
		"missing tenant":      func(b *identity.CommandBinding) { b.TenantID = "" },
		"missing subject":     func(b *identity.CommandBinding) { b.UserID = "" },
		"missing command":     func(b *identity.CommandBinding) { b.CommandID = "" },
		"missing transaction": func(b *identity.CommandBinding) { b.RecordID = "" },
		"missing correlation": func(b *identity.CommandBinding) { b.CorrelationID = "" },
		"anonymous flow":      func(b *identity.CommandBinding) { b.AnonymousFlowID = "foreign-flow" },
		"link mode":           func(b *identity.CommandBinding) { b.LinkMode = identity.AccountLinkExplicit },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := start
			mutate(&foreign)
			out, err := i.PrepareOAuthReauthenticationConsumption(context.Background(), foreign, proof, 2)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || out != (identitypostgres.CapabilityPlan{}) {
				t.Fatal("incompatible original descriptor acquired reauthentication metadata", err)
			}
		})
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"tenant":      func(b *identity.CommandBinding) { b.TenantID = "foreign" },
		"subject":     func(b *identity.CommandBinding) { b.UserID, b.ActorID = "foreign", "foreign" },
		"transaction": func(b *identity.CommandBinding) { b.RecordID = "foreign" },
		"correlation": func(b *identity.CommandBinding) { b.CorrelationID = "foreign" },
	} {
		t.Run("signed original "+name, func(t *testing.T) {
			foreign := start
			mutate(&foreign)
			out, err := i.PrepareOAuthReauthenticationConsumption(context.Background(), foreign, proof, 2)
			if !errors.Is(err, identity.ForbiddenError{}) || out != (identitypostgres.CapabilityPlan{}) {
				t.Fatal("valid but foreign original replaced signed custody", err)
			}
		})
	}
}

func TestPrepareOAuthReauthenticationConsumptionRejectsSignedAliases(t *testing.T) {
	for name, mutate := range map[string]func(*capability.Payload){
		"ordinary OAuth":      func(p *capability.Payload) { p.Operation = "identity.oauth.callback" },
		"SSO OIDC":            func(p *capability.Payload) { p.Operation = "identity.sso.oidc-callback" },
		"SSO OAuth":           func(p *capability.Payload) { p.Operation = "identity.sso.oauth-callback" },
		"start as purpose":    func(p *capability.Payload) { p.Operation = "identity.oauth.reauthentication-start" },
		"subject":             func(p *capability.Payload) { p.Subject = "foreign" },
		"tenant":              func(p *capability.Payload) { p.Tenant = "foreign" },
		"transaction":         func(p *capability.Payload) { p.Resource = "foreign" },
		"correlation":         func(p *capability.Payload) { p.CorrelationID = "foreign" },
		"missing correlation": func(p *capability.Payload) { p.CorrelationID = "" },
		"foreign audience":    func(p *capability.Payload) { p.Audiences = []string{"foreign"} },
		"multiple audiences":  func(p *capability.Payload) { p.Audiences = []string{"identity", "foreign"} },
		"multiple uses":       func(p *capability.Payload) { p.MaxUses = 2 },
		"unlimited uses":      func(p *capability.Payload) { p.MaxUses = 0 },
		"bearer":              func(p *capability.Payload) { p.Bearer, p.Subject = true, "" },
		"changed not-before":  func(p *capability.Payload) { p.NotBefore = p.IssuedAt.Add(-time.Second) },
		"extended deadline":   func(p *capability.Payload) { p.ExpiresAt = p.IssuedAt.Add(10*time.Minute + time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			i, _, start, payload := oauthReauthenticationConsumptionFixture(t)
			mutate(&payload)
			proof := oauthReauthenticationConsumptionProof(t, i, payload)
			out, err := i.PrepareOAuthReauthenticationConsumption(context.Background(), start, proof, 2)
			if !errors.Is(err, identity.ForbiddenError{}) || out != (identitypostgres.CapabilityPlan{}) {
				t.Fatal("signed foreign profile admitted as reauthentication", err)
			}
		})
	}
}

func TestPrepareOAuthReauthenticationConsumptionKeepsExclusiveDeadline(t *testing.T) {
	i, config, start, payload := oauthReauthenticationConsumptionFixture(t)
	proof := oauthReauthenticationConsumptionProof(t, i, payload)
	observed := payload.IssuedAt
	config.Crypto.Clock, config.Crypto.Skew = func() time.Time { return observed }, time.Minute
	verifier, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, instant := range []time.Time{payload.IssuedAt.Add(-time.Nanosecond), payload.IssuedAt, payload.ExpiresAt.Add(-time.Nanosecond), payload.ExpiresAt, payload.ExpiresAt.Add(time.Second)} {
		t.Run(instant.Sub(payload.IssuedAt).String(), func(t *testing.T) {
			observed = instant
			out, err := verifier.PrepareOAuthReauthenticationConsumption(context.Background(), start, proof, 2)
			if !instant.Before(payload.NotBefore) && instant.Before(payload.ExpiresAt) {
				if err != nil || out.ExpiresAt != payload.ExpiresAt {
					t.Fatal("original signed validity changed", err)
				}
			} else if !errors.Is(err, identity.ForbiddenError{}) || out != (identitypostgres.CapabilityPlan{}) {
				t.Fatal("verification skew extended original signed deadline", err)
			}
		})
	}
}

func TestPrepareOAuthReauthenticationConsumptionKeepsFailureBoundaries(t *testing.T) {
	i, config, start, payload := oauthReauthenticationConsumptionFixture(t)
	proof := oauthReauthenticationConsumptionProof(t, i, payload)
	if out, err := i.PrepareOAuthReauthenticationConsumption(context.Background(), start, capability.Proof{}, 2); !errors.Is(err, identity.ForbiddenError{}) || out != (identitypostgres.CapabilityPlan{}) {
		t.Fatal("missing original proof acquired reauthentication metadata", err)
	}
	for _, call := range []struct {
		issuer  *Issuer
		ctx     context.Context
		version uint32
	}{
		{nil, context.Background(), 2}, {&Issuer{}, context.Background(), 2}, {i, nil, 2}, {i, context.Background(), 0}, {i, context.Background(), 99},
	} {
		out, err := call.issuer.PrepareOAuthReauthenticationConsumption(call.ctx, start, proof, call.version)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || out != (identitypostgres.CapabilityPlan{}) {
			t.Fatal("invalid preparation composition admitted", err)
		}
	}
	for _, mode := range []string{"revoked", "unavailable", "panic", "cancelled", "cancelled-after-verify", "caller-deadline", "preparation-timeout", "zero-clock"} {
		t.Run(mode, func(t *testing.T) {
			c, ctx := config, context.Background()
			var expected error = identity.ForbiddenError{}
			switch mode {
			case "revoked":
				c.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) { return true, nil })
			case "unavailable", "panic":
				expected = identity.UnavailableError{}
				c.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) {
					if mode == "panic" {
						panic("private reauthentication detail")
					}
					return false, errors.New("private reauthentication detail")
				})
			case "cancelled", "cancelled-after-verify":
				expected = identity.CancelledError{}
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				if mode == "cancelled" {
					cancel()
				} else {
					c.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) { cancel(); return false, nil })
				}
			case "caller-deadline", "preparation-timeout":
				expected = identity.DeadlineExceededError{}
				if mode == "caller-deadline" {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, time.Millisecond)
					defer cancel()
				}
				c.Crypto.Revocations = capability.RevocationCheckerFunc(func(ctx context.Context, _ capability.RevocationQuery) (bool, error) {
					<-ctx.Done()
					return false, ctx.Err()
				})
			case "zero-clock":
				expected = identity.UnavailableError{}
				calls := 0
				c.Crypto.Clock = func() time.Time {
					calls++
					if calls > 1 {
						return time.Time{}
					}
					return config.Crypto.Clock()
				}
			}
			verifier, err := NewIssuer(c)
			if err != nil {
				t.Fatal(err)
			}
			out, err := verifier.PrepareOAuthReauthenticationConsumption(ctx, start, proof, 2)
			if !errors.Is(err, expected) || out != (identitypostgres.CapabilityPlan{}) || strings.Contains(err.Error(), "private reauthentication detail") {
				t.Fatal("preparation failure leaked, admitted or lost its classification", err)
			}
		})
	}
}
