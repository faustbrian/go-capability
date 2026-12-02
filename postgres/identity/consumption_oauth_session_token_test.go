package identitycapability

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

type oauthSessionTokenConsumptionPreparer interface {
	PrepareOAuthSessionTokenConsumption(context.Context, *database.Pool, identity.CommandBinding, identity.CommandID, [32]byte, capability.Proof) (identitypostgres.CapabilityPlan, error)
}

func oauthSessionTokenConsumptionFixture(t testing.TB) (*Issuer, identity.CommandBinding, identity.CommandID, [32]byte, capability.Payload, time.Time) {
	t.Helper()
	issuer, config, binding, payload := issuerFixture(t)
	origin, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.OperationID = "identity.oauth-server.session-token"
	binding.SchemaID = "identity.oauth-server.session-token.native-session-access-v1"
	binding.SchemaVersion = 1
	binding.RecordID = "new-session-grant"
	binding.ActorKind, binding.ActorID = authorization.SubjectUser, identity.ActorID(binding.UserID)
	binding.PolicyID, binding.PolicyVersion = "session-token-policy", 1
	binding.CorrelationID = string(binding.CommandID)
	digest := sha256.Sum256([]byte("original configured issuer environment session family client consent audience scopes claims authority"))
	payload.ID = "original-session-token-proof"
	payload.Resource, payload.Operation, payload.CorrelationID = binding.RecordID, binding.OperationID, string(origin)
	payload.IssuedAt, payload.NotBefore = config.Crypto.Clock(), config.Crypto.Clock()
	payload.ExpiresAt = payload.IssuedAt.Add(time.Minute)
	payload.Caveats = map[string]string{"identity.oauth-server.session-token.binding": base64.RawURLEncoding.EncodeToString(digest[:])}
	return issuer, binding, origin, digest, payload, config.Crypto.Clock()
}

func TestPrepareOAuthSessionTokenConsumptionRequiresOriginalIssuance(t *testing.T) {
	issuer, binding, origin, digest, _, _ := oauthSessionTokenConsumptionFixture(t)
	preparer, ok := any(issuer).(oauthSessionTokenConsumptionPreparer)
	if !ok {
		t.Fatal("original OAuth session-token consumption preparation is missing")
	}
	for _, pool := range []*database.Pool{nil, {}} {
		plan, err := preparer.PrepareOAuthSessionTokenConsumption(context.Background(), pool, binding, origin, digest, capability.Proof{})
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || plan != (identitypostgres.CapabilityPlan{}) {
			t.Fatal("missing original issuance pool admitted or misclassified", err)
		}
	}
}

func TestOAuthSessionTokenBindingRequiresExactNativeSelfOperation(t *testing.T) {
	_, binding, origin, digest, _, _ := oauthSessionTokenConsumptionFixture(t)
	if !oauthSessionTokenBindingValid(binding, origin, digest) {
		t.Fatal("exact native self-operation rejected; completion correlation is distinct from issuance origin")
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"operation":          func(b *identity.CommandBinding) { b.OperationID = "identity.oauth.callback" },
		"schema":             func(b *identity.CommandBinding) { b.SchemaID = "identity.oauth-server.session-token.other-v1" },
		"schema version":     func(b *identity.CommandBinding) { b.SchemaVersion++ },
		"command":            func(b *identity.CommandBinding) { b.CommandID = "" },
		"reused origin":      func(b *identity.CommandBinding) { b.CommandID = origin },
		"tenant":             func(b *identity.CommandBinding) { b.TenantID = "" },
		"subject":            func(b *identity.CommandBinding) { b.UserID = "" },
		"anonymous flow":     func(b *identity.CommandBinding) { b.AnonymousFlowID = "flow" },
		"service actor":      func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		"API key actor":      func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
		"another user actor": func(b *identity.CommandBinding) { b.ActorID = "another-user" },
		"record":             func(b *identity.CommandBinding) { b.RecordID = "" },
		"policy":             func(b *identity.CommandBinding) { b.PolicyID = "" },
		"policy version":     func(b *identity.CommandBinding) { b.PolicyVersion = 0 },
		"correlation":        func(b *identity.CommandBinding) { b.CorrelationID = "" },
		"link mode":          func(b *identity.CommandBinding) { b.LinkMode = identity.AccountLinkExplicit },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := binding
			mutate(&foreign)
			if oauthSessionTokenBindingValid(foreign, origin, digest) {
				t.Fatal("foreign native operation admitted")
			}
		})
	}
	for _, invalidOrigin := range []identity.CommandID{"", "not-a-command", "AAAAAAAAAAAAAAAAAAAAAA"} {
		if oauthSessionTokenBindingValid(binding, invalidOrigin, digest) {
			t.Fatal("noncanonical original issuance command admitted")
		}
	}
	if oauthSessionTokenBindingValid(binding, origin, [32]byte{}) {
		t.Fatal("absent authenticated intent admitted")
	}
}

func TestOAuthSessionTokenPayloadMatchesOnlyExactOriginalScope(t *testing.T) {
	issuer, binding, origin, digest, payload, now := oauthSessionTokenConsumptionFixture(t)
	if !issuer.oauthSessionTokenPayloadMatches(binding, origin, digest, payload, now) {
		t.Fatal("exact original session-token scope rejected")
	}
	for name, mutate := range map[string]func(*capability.Payload){
		"version":          func(p *capability.Payload) { p.Version++ },
		"issuer":           func(p *capability.Payload) { p.Issuer += "/foreign" },
		"tenant":           func(p *capability.Payload) { p.Tenant += "-foreign" },
		"subject":          func(p *capability.Payload) { p.Subject += "-foreign" },
		"grant record":     func(p *capability.Payload) { p.Resource += "-foreign" },
		"purpose":          func(p *capability.Payload) { p.Operation = "identity.oauth.callback" },
		"origin":           func(p *capability.Payload) { p.CorrelationID = string(binding.CommandID) },
		"bearer":           func(p *capability.Payload) { p.Bearer = true },
		"unlimited uses":   func(p *capability.Payload) { p.MaxUses = 0 },
		"multiple uses":    func(p *capability.Payload) { p.MaxUses = 2 },
		"absent audience":  func(p *capability.Payload) { p.Audiences = nil },
		"foreign audience": func(p *capability.Payload) { p.Audiences = []string{"foreign"} },
		"extra audience":   func(p *capability.Payload) { p.Audiences = append(p.Audiences, "foreign") },
		"absent caveat":    func(p *capability.Payload) { p.Caveats = nil },
		"foreign intent": func(p *capability.Payload) {
			p.Caveats = map[string]string{"identity.oauth-server.session-token.binding": "foreign"}
		},
		"extra caveat": func(p *capability.Payload) {
			p.Caveats = map[string]string{"identity.oauth-server.session-token.binding": p.Caveats["identity.oauth-server.session-token.binding"], "unexpected": "value"}
		},
		"padded digest": func(p *capability.Payload) {
			p.Caveats = map[string]string{"identity.oauth-server.session-token.binding": base64.URLEncoding.EncodeToString(digest[:])}
		},
		"not-before":      func(p *capability.Payload) { p.NotBefore = p.IssuedAt.Add(time.Second) },
		"long lifetime":   func(p *capability.Payload) { p.ExpiresAt = p.IssuedAt.Add(time.Minute + time.Second) },
		"zero lifetime":   func(p *capability.Payload) { p.ExpiresAt = p.IssuedAt },
		"negative expiry": func(p *capability.Payload) { p.ExpiresAt = p.IssuedAt.Add(-time.Second) },
		"fractional issued": func(p *capability.Payload) {
			p.IssuedAt = p.IssuedAt.Add(time.Nanosecond)
			p.NotBefore = p.IssuedAt
		},
		"fractional expiry": func(p *capability.Payload) { p.ExpiresAt = p.ExpiresAt.Add(-time.Nanosecond) },
		"non-UTC issued":    func(p *capability.Payload) { p.IssuedAt = p.IssuedAt.In(time.FixedZone("same-offset", 0)) },
		"non-UTC not-before": func(p *capability.Payload) {
			p.NotBefore = p.NotBefore.In(time.FixedZone("same-offset", 0))
		},
		"non-UTC expiry": func(p *capability.Payload) { p.ExpiresAt = p.ExpiresAt.In(time.FixedZone("same-offset", 0)) },
		"epoch issued": func(p *capability.Payload) {
			p.IssuedAt, p.NotBefore = time.Unix(0, 0).UTC(), time.Unix(0, 0).UTC()
			p.ExpiresAt = p.IssuedAt.Add(time.Minute)
		},
	} {
		t.Run(name, func(t *testing.T) {
			foreign := payload
			mutate(&foreign)
			if issuer.oauthSessionTokenPayloadMatches(binding, origin, digest, foreign, now) {
				t.Fatal("foreign or malformed signed scope admitted")
			}
		})
	}
	for _, anotherIntent := range []string{"different session", "different session family", "different client", "different consent", "different configured audience", "different scopes", "different claims", "different authority", "different environment"} {
		t.Run(anotherIntent, func(t *testing.T) {
			if issuer.oauthSessionTokenPayloadMatches(binding, origin, sha256.Sum256([]byte(anotherIntent)), payload, now) {
				t.Fatal("another authenticated native intent admitted")
			}
		})
	}
}

func TestOAuthSessionTokenPayloadEnforcesExclusiveLifetimeWithoutSkew(t *testing.T) {
	issuer, binding, origin, digest, payload, _ := oauthSessionTokenConsumptionFixture(t)
	for _, instant := range []time.Time{payload.IssuedAt.Add(-time.Nanosecond), payload.IssuedAt, payload.ExpiresAt.Add(-time.Nanosecond), payload.ExpiresAt, payload.ExpiresAt.Add(time.Second)} {
		want := !instant.Before(payload.IssuedAt) && instant.Before(payload.ExpiresAt)
		if got := issuer.oauthSessionTokenPayloadMatches(binding, origin, digest, payload, instant); got != want {
			t.Fatalf("instant %s: got %t, want %t", instant.Sub(payload.IssuedAt), got, want)
		}
	}
	payload.ExpiresAt = payload.IssuedAt.Add(time.Second)
	if !issuer.oauthSessionTokenPayloadMatches(binding, origin, digest, payload, payload.IssuedAt) {
		t.Fatal("usable shorter original lifetime rejected")
	}
}
