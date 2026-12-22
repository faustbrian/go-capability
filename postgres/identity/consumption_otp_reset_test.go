package identitycapability

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

type otpResetConsumptionPreparer interface {
	PrepareOTPPasswordResetConsumption(context.Context, identity.Command, uint32) (kernel.CapabilityPlan, error)
}

const otpResetTestHashEncoding = "$argon2id$v=19$m=8,t=1,p=1$c3ludGhldGljLXNhbHQ$c3ludGhldGljLWRpZ2VzdC1vbmx5"

func prepareOTPResetConsumption(t *testing.T, i *Issuer, ctx context.Context, command identity.Command, version uint32) (kernel.CapabilityPlan, error) {
	t.Helper()
	p, ok := any(i).(otpResetConsumptionPreparer)
	if !ok {
		t.Fatal("original email OTP reset consumption preparation is missing")
	}
	return p.PrepareOTPPasswordResetConsumption(ctx, command, version)
}

// These genuine signatures prove only the read-only original proof boundary,
// not durable issuance, email/code possession or current reset permission.
func otpResetConsumptionFixture(t *testing.T, mutate func(*capability.Payload)) (*Issuer, IssuerConfig, identity.Command, identity.Command, capability.Proof, capability.Grant) {
	t.Helper()
	i, config, b, payload := issuerFixture(t)
	op := identity.OTPPasswordResetOperation()
	b.ActorID, b.ActorKind, b.RecordID = "user", authorization.SubjectUser, "password"
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	b.PolicyID, b.PolicyVersion, b.CorrelationID = "email-otp-reset", 1, string(b.CommandID)
	spec := identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{{Name: "native.scope", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "synthetic"}}}}
	payload.ID, payload.Resource, payload.Operation = "email-otp-reset-proof", "identity.password/password", op.OperationID
	payload.IssuedAt, payload.NotBefore = config.Crypto.Clock(), config.Crypto.Clock()
	if mutate != nil {
		mutate(&payload)
	}
	proof, _, err := i.service.Issue(context.Background(), payload)
	if err != nil {
		t.Fatal("synthetic original issuance failed", err)
	}
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	grant, err := i.service.Verify(context.Background(), proof, capability.Purpose(payload.Operation), config.Audience)
	if err != nil {
		t.Fatal("synthetic original verification failed", err)
	}
	secret, err := primitive.NewSecret([]byte("synthetic-email-otp-reset-password"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secret.Destroy)
	code, err := proofauth.NewOneTimeCode("193847")
	if err != nil {
		t.Fatal(err)
	}
	cookie := auth.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	input, err := identity.NewFeatureOTPPasswordResetInputCommand(spec, secret, proof, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := primitive.ParseEncodedHash(otpResetTestHashEncoding, primitive.Limits{EncodedHashBytes: 16384, MemoryKiB: 8, Argon2Time: 1, Parallelism: 1, SaltBytes: 64, OutputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	generated, err := identity.NewFeatureOTPPasswordResetCommand(spec, hash, proof, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	return i, config, input, generated, proof, grant
}

func TestPrepareOTPResetConsumptionRetainsOriginalJointCustodyAndReplay(t *testing.T) {
	i, config, input, generated, proof, grant := otpResetConsumptionFixture(t, nil)
	plan, err := prepareOTPResetConsumption(t, i, context.Background(), input, 1)
	if err != nil {
		t.Fatal(err)
	}
	payload, envelope := grant.Payload(), grant.EnvelopeDigest()
	key := config.RetainedReplayKeys[1]
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("golib/capability/identity-replay/v1\x00"))
	for _, field := range []string{payload.Tenant, payload.Operation} {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(field)))
		mac.Write(size[:])
		mac.Write([]byte(field))
	}
	mac.Write(envelope[:])
	var expected [32]byte
	copy(expected[:], mac.Sum(nil))
	if plan.ReplayDigest != expected || plan.ProofFingerprint != envelope || plan.ReplayKeyVersion != 1 || plan.CapabilityID != payload.ID || plan.Purpose != "identity.otp.password-reset" || plan.ExpiresAt != payload.ExpiresAt || plan.MaxUses != 1 {
		t.Fatal("selected original scope, expiry or replay identity changed")
	}
	config.CurrentReplayKeyVersion, config.RetainedReplayKeys = 3, map[uint32][32]byte{1: {1}, 3: {3}}
	rotated, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []identity.Command{input, generated} {
		for _, issuer := range []*Issuer{i, rotated} {
			if again, err := prepareOTPResetConsumption(t, issuer, context.Background(), command, 1); err != nil || again != plan {
				t.Fatal("generated state, retry or rotation replaced original replay", err)
			}
		}
		if _, ok := command.Feature(); ok {
			t.Fatal("selected joint custody downgraded to generic metadata")
		}
		if out, err := i.PreparePasswordResetConsumption(context.Background(), command, 1); err == nil || out != (kernel.CapabilityPlan{}) {
			t.Fatal("ordinary link reset admitted selected joint command")
		}
		if out, err := i.PreparePhonePasswordResetConsumption(context.Background(), command, 1); err == nil || out != (kernel.CapabilityPlan{}) {
			t.Fatal("phone reset admitted selected email-code command")
		}
	}
	password, inputProof, inputCode, inputCookie, inputOK := input.OTPPasswordResetInputCustody()
	hash, generatedProof, generatedCode, generatedCookie, generatedOK := generated.OTPPasswordResetCustody()
	if !inputOK || !generatedOK || password.Use(func(raw []byte) error {
		if string(raw) != "synthetic-email-otp-reset-password" {
			t.Fatal("original password custody changed")
		}
		return nil
	}) != nil || hash.String() != otpResetTestHashEncoding || inputProof.ValidateBounds(32, 4096) != nil || generatedProof.ValidateBounds(32, 4096) != nil {
		t.Fatal("preparation changed password, verifier or original proof custody")
	}
	inputDigest, err := inputCode.CommandDigest([32]byte{1}, "test")
	generatedDigest, generatedErr := generatedCode.CommandDigest([32]byte{1}, "test")
	if err != nil || generatedErr != nil || inputDigest != generatedDigest || inputCookie.Token() != generatedCookie.Token() || inputCookie.Token() == "" {
		t.Fatal("original code or browser custody changed")
	}
	if err := proof.Transfer(context.Background(), func(_ context.Context, raw []byte) error {
		if sha256.Sum256(raw) != envelope {
			t.Fatal("preparation substituted original proof")
		}
		return nil
	}); err != nil {
		t.Fatal("read-only preparation transferred original proof", err)
	}
	for _, command := range []identity.Command{input, generated} {
		if out, err := prepareOTPResetConsumption(t, i, context.Background(), command, 1); err == nil || out != (kernel.CapabilityPlan{}) {
			t.Fatal("terminal shared proof custody admitted")
		}
	}
}

func TestPrepareOTPResetConsumptionRejectsForeignSignedScope(t *testing.T) {
	for name, mutate := range map[string]func(*capability.Payload){
		"tenant":                 func(p *capability.Payload) { p.Tenant = "foreign" },
		"user":                   func(p *capability.Payload) { p.Subject = "foreign" },
		"credential":             func(p *capability.Payload) { p.Resource = "identity.password/foreign" },
		"phone resource":         func(p *capability.Payload) { p.Resource = "identity.phone/password" },
		"ordinary reset purpose": func(p *capability.Payload) { p.Operation = "identity.password.reset-complete" },
		"phone reset purpose":    func(p *capability.Payload) { p.Operation = "identity.phone.password-reset-complete" },
		"ordinary OTP purpose":   func(p *capability.Payload) { p.Operation = "identity.otp.check" },
		"bearer":                 func(p *capability.Payload) { p.Bearer, p.Subject = true, "" },
		"multiple uses":          func(p *capability.Payload) { p.MaxUses = 2 },
		"unbounded uses":         func(p *capability.Payload) { p.MaxUses = 0 },
		"audiences":              func(p *capability.Payload) { p.Audiences = []string{"identity", "foreign"} },
	} {
		t.Run(name, func(t *testing.T) {
			i, _, input, generated, _, _ := otpResetConsumptionFixture(t, mutate)
			for _, command := range []identity.Command{input, generated} {
				out, err := prepareOTPResetConsumption(t, i, context.Background(), command, 1)
				var forbidden identity.ForbiddenError
				if !errors.As(err, &forbidden) || out != (kernel.CapabilityPlan{}) {
					t.Fatal("foreign signed scope did not return zero plan and Forbidden")
				}
			}
		})
	}
}

func TestPrepareOTPResetConsumptionRejectsUnsealedAndForeignCommands(t *testing.T) {
	i, _, input, _, _, _ := otpResetConsumptionFixture(t, nil)
	spec, _ := input.OTPPasswordResetInputFeature()
	plain, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	_, _, ordinary, _, _ := resetConsumptionFixture(t, nil)
	_, _, phone, _, _, _ := phoneResetConsumptionFixture(t, nil)
	for _, command := range []identity.Command{{}, plain, ordinary, phone} {
		out, err := prepareOTPResetConsumption(t, i, context.Background(), command, 1)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || out != (kernel.CapabilityPlan{}) {
			t.Fatal("unsealed or foreign command acquired selected consumption")
		}
	}
	for _, version := range []uint32{0, 4} {
		if out, err := prepareOTPResetConsumption(t, i, context.Background(), input, version); err == nil || out != (kernel.CapabilityPlan{}) {
			t.Fatal("unretained original replay key admitted")
		}
	}
	for _, pair := range []struct {
		issuer *Issuer
		ctx    context.Context
	}{{nil, context.Background()}, {i, nil}} {
		if out, err := prepareOTPResetConsumption(t, pair.issuer, pair.ctx, input, 1); err == nil || out != (kernel.CapabilityPlan{}) {
			t.Fatal("invalid selected consumption composition admitted")
		}
	}
}

func TestPrepareOTPResetConsumptionRechecksOriginalAuthority(t *testing.T) {
	_, original, input, generated, _, grant := otpResetConsumptionFixture(t, nil)
	for _, name := range []string{"expired", "not before", "audience", "signature", "revoked", "unavailable", "panic", "cancelled", "cancelled after verification", "deadline"} {
		t.Run(name, func(t *testing.T) {
			config := original
			ctx := context.Background()
			switch name {
			case "expired":
				config.Crypto.Clock = func() time.Time { return grant.Payload().ExpiresAt }
			case "not before":
				config.Crypto.Clock = func() time.Time { return grant.Payload().NotBefore.Add(-time.Second) }
			case "audience":
				config.Audience = "foreign"
			case "signature":
				verifier, _ := capability.NewHMACSHA256Verifier([]byte("different-key-01234567890123456789"))
				config.Crypto.Resolver, _ = capability.NewKeySet([]capability.Key{{Issuer: "https://identity.example.test", ID: "signing-v1", Verifier: verifier}})
			case "revoked":
				config.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) { return true, nil })
			case "unavailable":
				config.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) {
					return false, errors.New("synthetic-private-detail")
				})
			case "panic":
				config.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) { panic("synthetic-private-detail") })
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "cancelled after verification":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				config.Crypto.Revocations = capability.RevocationCheckerFunc(func(context.Context, capability.RevocationQuery) (bool, error) { cancel(); return false, nil })
			case "deadline":
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Millisecond)
				defer cancel()
				config.Crypto.Revocations = capability.RevocationCheckerFunc(func(ctx context.Context, _ capability.RevocationQuery) (bool, error) {
					<-ctx.Done()
					return false, ctx.Err()
				})
			}
			i, err := NewIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			for _, command := range []identity.Command{input, generated} {
				out, err := prepareOTPResetConsumption(t, i, ctx, command, 1)
				if err == nil || out != (kernel.CapabilityPlan{}) || strings.Contains(err.Error(), "synthetic-private-detail") {
					t.Fatal("failed verification returned metadata or private diagnostics")
				}
				var unavailable identity.UnavailableError
				var cancelled identity.CancelledError
				var deadline identity.DeadlineExceededError
				var forbidden identity.ForbiddenError
				switch name {
				case "unavailable", "panic":
					if !errors.As(err, &unavailable) {
						t.Fatal("availability classification lost")
					}
				case "cancelled", "cancelled after verification":
					if !errors.As(err, &cancelled) {
						t.Fatal("cancellation classification lost")
					}
				case "deadline":
					if !errors.As(err, &deadline) {
						t.Fatal("deadline classification lost")
					}
				default:
					if !errors.As(err, &forbidden) {
						t.Fatal("authority denial classification lost")
					}
				}
			}
		})
	}
}

func TestPrepareOTPResetConsumptionIsConcurrentAndNonIssuing(t *testing.T) {
	_, config, input, _, proof, grant := otpResetConsumptionFixture(t, nil)
	config.Crypto.Signer = resetNeverSigner{config.Crypto.Signer}
	i, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	want, err := prepareOTPResetConsumption(t, i, context.Background(), input, 1)
	if err != nil {
		t.Fatal("read-only preparation attempted signing", err)
	}
	type result struct {
		plan kernel.CapabilityPlan
		err  error
	}
	results := make(chan result, 8)
	var group sync.WaitGroup
	for range cap(results) {
		group.Add(1)
		go func() {
			defer group.Done()
			plan, err := prepareOTPResetConsumption(t, i, context.Background(), input, 1)
			results <- result{plan, err}
		}()
	}
	group.Wait()
	close(results)
	for result := range results {
		if result.err != nil || result.plan != want {
			t.Fatal("concurrent preparation changed original metadata", result.err)
		}
	}
	if err := proof.Transfer(context.Background(), func(_ context.Context, raw []byte) error {
		if sha256.Sum256(raw) != grant.EnvelopeDigest() {
			t.Fatal("concurrent preparation substituted proof")
		}
		return nil
	}); err != nil {
		t.Fatal("concurrent preparation consumed proof", err)
	}
}
