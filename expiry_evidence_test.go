package capability

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

type expiryMetadata interface {
	Payload() Payload
	Header() Header
	EnvelopeDigest() [32]byte
}

func inspectExpiry(t *testing.T, service Service, ctx context.Context, proof Proof, purpose Purpose, audience string) (expiryMetadata, error) {
	t.Helper()
	inspector, ok := service.(ExpiryInspector)
	if !ok {
		t.Fatal("authenticated non-authorizing expiry inspection is unavailable")
	}
	return inspector.InspectExpiry(ctx, proof, purpose, audience)
}

func TestExpiryInspectionAuthenticatesWithoutGrantOrRenewal(t *testing.T) {
	config, token := identityFixture(t)
	payload := internalPayload()
	config.Clock = func() time.Time { return payload.ExpiresAt }
	checks := 0
	config.Revocations = RevocationCheckerFunc(func(context.Context, RevocationQuery) (bool, error) { checks++; return false, nil })
	service, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	proof := mustProof(t, token)
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	if grant, err := service.Verify(t.Context(), proof, Purpose(payload.Operation), payload.Audiences[0]); !errors.Is(err, ErrExpired) || grant.EnvelopeDigest() != ([32]byte{}) || checks != 0 {
		t.Fatal("ordinary verification's fail-closed expiry contract changed", err)
	}
	evidence, err := inspectExpiry(t, service, t.Context(), proof, Purpose(payload.Operation), payload.Audiences[0])
	if err != nil || checks != 1 || evidence.EnvelopeDigest() == ([32]byte{}) || !reflect.DeepEqual(evidence.Payload(), payload) || evidence.Header().KeyID != "key" {
		t.Fatal("expiry evidence lost authenticated original scope or skipped revocation", err)
	}
	if _, ok := any(evidence).(interface{ Authorize(Use) error }); ok {
		t.Fatal("expiry evidence can authorize a use")
	}
	if _, ok := any(evidence).(Grant); ok {
		t.Fatal("expiry evidence is a usable Grant")
	}
	if _, err := json.Marshal(evidence); err == nil || fmt.Sprintf("%#v", evidence) != "capability.AuthenticatedExpiry(redacted)" {
		t.Fatal("expiry evidence exposes correlated metadata implicitly")
	}
	copy := evidence.Payload()
	copy.Audiences[0] = "changed"
	if evidence.Payload().Audiences[0] != payload.Audiences[0] {
		t.Fatal("caller changed authenticated metadata")
	}
	if grant, err := service.Verify(t.Context(), proof, Purpose(payload.Operation), payload.Audiences[0]); !errors.Is(err, ErrExpired) || grant.EnvelopeDigest() != ([32]byte{}) {
		t.Fatal("inspection renewed or transferred the original proof", err)
	}
}

func TestExpiryInspectionRejectsLiveInvalidAndForeignScope(t *testing.T) {
	for _, scenario := range []string{"live", "missing-proof", "invalid-signature", "wrong-purpose", "wrong-audience", "wrong-issuer", "revoked-key", "inactive-key", "revoked", "revocation-unavailable", "cancelled", "cancelled-revocation"} {
		t.Run(scenario, func(t *testing.T) {
			config, token := identityFixture(t)
			payload := internalPayload()
			config.Clock = func() time.Time { return payload.ExpiresAt }
			proof, purpose, audience := mustProof(t, token), Purpose(payload.Operation), payload.Audiences[0]
			original := proof
			t.Cleanup(func() {
				_ = original.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := ErrUnauthorized
			switch scenario {
			case "live":
				config.Clock = func() time.Time { return payload.IssuedAt }
			case "missing-proof":
				proof, want = Proof{}, ErrInvalidToken
			case "invalid-signature":
				parts := strings.Split(token, ".")
				signature, err := base64.RawURLEncoding.Strict().DecodeString(parts[3])
				if err != nil {
					t.Fatal(err)
				}
				signature[0] ^= 0x80
				parts[3] = base64.RawURLEncoding.EncodeToString(signature)
				proof, want = mustProof(t, strings.Join(parts, ".")), ErrInvalidSignature
				t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
			case "wrong-purpose":
				purpose = "foreign"
			case "wrong-audience":
				audience = "foreign"
			case "wrong-issuer":
				config.Issuer = "foreign"
			case "revoked-key", "inactive-key":
				resolver := config.Resolver
				config.Resolver = ResolverFunc(func(ctx context.Context, id string, algorithm Algorithm) (ResolvedKey, error) {
					key, err := resolver.Resolve(ctx, id, algorithm)
					if scenario == "revoked-key" {
						key.Revoked = true
					} else {
						key.NotAfter = payload.ExpiresAt
					}
					return key, err
				})
				want = ErrKeyRevoked
				if scenario == "inactive-key" {
					want = ErrKeyNotActive
				}
			case "revoked":
				config.Revocations = RevocationCheckerFunc(func(context.Context, RevocationQuery) (bool, error) { return true, nil })
				want = ErrRevoked
			case "revocation-unavailable":
				config.Revocations = RevocationCheckerFunc(func(context.Context, RevocationQuery) (bool, error) {
					return false, errors.New("private revocation diagnostic")
				})
				want = ErrRevocationUnknown
			case "cancelled":
				cancel()
				want = context.Canceled
			case "cancelled-revocation":
				config.Revocations = RevocationCheckerFunc(func(context.Context, RevocationQuery) (bool, error) { cancel(); return false, nil })
				want = context.Canceled
			}
			service, err := NewService(config)
			if err != nil {
				t.Fatal(err)
			}
			evidence, err := inspectExpiry(t, service, ctx, proof, purpose, audience)
			if !errors.Is(err, want) || evidence.EnvelopeDigest() != ([32]byte{}) || evidence.Payload().Version != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("failed expiry inspection exposed authenticated projection", err)
			}
		})
	}
}

func TestExpiryInspectionPreservesConfiguredClockAndSkew(t *testing.T) {
	config, token := identityFixture(t)
	payload := internalPayload()
	now := payload.ExpiresAt
	config.Skew = time.Minute
	config.Clock = func() time.Time { return now }
	service, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	proof := mustProof(t, token)
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	if grant, err := service.Verify(t.Context(), proof, Purpose(payload.Operation), payload.Audiences[0]); err != nil || grant.EnvelopeDigest() == ([32]byte{}) {
		t.Fatal("ordinary configured skew changed", err)
	}
	if evidence, err := inspectExpiry(t, service, t.Context(), proof, Purpose(payload.Operation), payload.Audiences[0]); !errors.Is(err, ErrUnauthorized) || evidence.EnvelopeDigest() != ([32]byte{}) {
		t.Fatal("expiry inspection invented a second time policy", err)
	}
	now = payload.ExpiresAt.Add(config.Skew)
	if evidence, err := inspectExpiry(t, service, t.Context(), proof, Purpose(payload.Operation), payload.Audiences[0]); err != nil || evidence.Payload().ExpiresAt != payload.ExpiresAt {
		t.Fatal("expiry evidence renewed the original deadline", err)
	}
}

func TestExpiryInspectionRejectsForeignScopeBeforeRevocation(t *testing.T) {
	for _, foreign := range []string{"purpose", "audience"} {
		t.Run(foreign, func(t *testing.T) {
			config, token := identityFixture(t)
			payload := internalPayload()
			config.Clock = func() time.Time { return payload.ExpiresAt }
			calls := 0
			config.Revocations = RevocationCheckerFunc(func(context.Context, RevocationQuery) (bool, error) { calls++; return false, ErrRevocationUnknown })
			service, err := NewService(config)
			if err != nil {
				t.Fatal(err)
			}
			proof := mustProof(t, token)
			t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
			purpose, audience := Purpose(payload.Operation), payload.Audiences[0]
			if foreign == "purpose" {
				purpose = "foreign"
			} else {
				audience = "foreign"
			}
			evidence, err := inspectExpiry(t, service, t.Context(), proof, purpose, audience)
			if !errors.Is(err, ErrUnauthorized) || calls != 0 || evidence.EnvelopeDigest() != ([32]byte{}) {
				t.Fatal("foreign signed scope did not remain denied before revocation lookup", err)
			}
		})
	}
}
