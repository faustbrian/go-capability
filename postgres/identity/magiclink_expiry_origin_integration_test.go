//go:build integration

package identitycapability

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Original signed inputs are prepared by the native issuer and retained through
// its existing issuance SQL boundary. This reader test does not claim delivery,
// a request command receipt, current callback eligibility or a login effect.
func TestExpiredMagicLinkOriginIntegration(t *testing.T) {
	conn, pool := privacyDownloadDatabase(t)
	issuer, config, binding, payload := issuerFixture(t)
	binding = magicLinkIssuerBinding(binding)
	payload.Subject, payload.Operation, payload.Resource = "existing-user", "identity.magic-link.consume", "identity.magiclink/email"
	payload.IssuedAt, payload.NotBefore, payload.CorrelationID = config.Crypto.Clock(), config.Crypto.Clock(), string(binding.CommandID)
	payload.Caveats = map[string]string{"magiclink.identifier": "email", "magiclink.canonical-email": "person@example.test", "magiclink.callback": "https://app.example.test/callback", "magiclink.intent": "signin-only", "magiclink.flow": string(binding.CommandID), "magiclink.flow-binding": strings.Repeat("a", 64), "magiclink.profile": strings.Repeat("b", 64)}
	scope, err := MagicLinkScopeFromPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	payload.Caveats["magiclink.supersession"] = hex.EncodeToString(scope.digest[:])
	prepared, err := issuer.PrepareMagicLinkRecipient(t.Context(), binding, "existing-user", payload)
	if err != nil {
		t.Fatal("prepare original native MagicLink", err)
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 {
		t.Fatal("missing original grant", err)
	}
	grants, err := prepared.Grants()
	if err != nil || len(grants) != 1 {
		t.Fatal(err)
	}
	grant, original := grants[0], plan.Grants[0]
	canonical, err := capability.CanonicalPayload(grant.Payload(), issuer.limits)
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest := sha256.Sum256(canonical)
	clear(canonical)
	args := inputArgs(kernel.CapabilityReservationBinding{Command: binding, Plan: original})
	args = append(args, string(binding.CommandID), []byte(strings.Repeat("f", 32)), "1", payload.Subject, payload.IssuedAt, payload.NotBefore, grant.Header().KeyID, payloadDigest[:])
	if tag, err := conn.Exec(t.Context(), issueSQL, args...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retain signed original authority input", err)
	}
	if _, err := conn.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET supersession_scope=$1 WHERE capability_id=$2`, scope.digest[:], original.CapabilityID); err != nil {
		t.Fatal(err)
	}
	proof := prepared.state.proofs[0]
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	live, origin, version, superseded, err := issuer.ReadMagicLinkOrigin(t.Context(), pool, proof)
	if err != nil || live.EnvelopeDigest() != original.ProofFingerprint || origin != binding.CommandID || version != original.ReplayKeyVersion || superseded {
		t.Fatal("live original control failed", err)
	}
	config.Crypto.Clock = func() time.Time { return payload.ExpiresAt }
	config.CurrentReplayKeyVersion, config.RetainedReplayKeys = 3, map[uint32][32]byte{2: {2}, 3: {3}}
	expired, err := NewIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, _, _, _, err := expired.ReadMagicLinkOrigin(t.Context(), pool, proof)
	if !errors.Is(err, identity.ForbiddenError{}) || ordinary.EnvelopeDigest() != ([32]byte{}) {
		t.Fatal("ordinary origin verification admitted expired proof", err)
	}
	var before, after string
	if err := conn.QueryRow(t.Context(), `SELECT row_to_json(c)::text FROM public.capability_identity_one_use c WHERE capability_id=$1`, original.CapabilityID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		observed, err := readExpiredMagicLinkOrigin(t, expired, t.Context(), pool, proof)
		if err != nil || observed.EnvelopeDigest() != original.ProofFingerprint || !reflect.DeepEqual(observed.Payload(), grant.Payload()) || observed.Header() != grant.Header() || observed.OriginalCommandID() != binding.CommandID || observed.ReplayKeyVersion() != original.ReplayKeyVersion || observed.Superseded() {
			t.Fatal("expired original provenance changed", err)
		}
		if _, ok := any(observed).(interface{ Authorize(capability.Use) error }); ok {
			t.Fatal("historical origin can authorize a use")
		}
		if _, err := json.Marshal(observed); err == nil || fmt.Sprintf("%#v", observed) != "identitycapability.MagicLinkExpiredOrigin(redacted)" {
			t.Fatal("historical origin serialized sensitive metadata")
		}
	}
	denied := func(t *testing.T, p capability.Proof) {
		t.Helper()
		got, err := readExpiredMagicLinkOrigin(t, expired, t.Context(), pool, p)
		if err == nil || got.EnvelopeDigest() != ([32]byte{}) || got.OriginalCommandID() != "" || got.ReplayKeyVersion() != 0 || got.Superseded() {
			t.Fatal("foreign or invalid evidence exposed expired provenance", err)
		}
	}
	denied(t, capability.Proof{})
	for name, mutate := range map[string]func(*capability.Payload){
		"unpublished":      func(p *capability.Payload) { p.ID = "unpublished" },
		"foreign-purpose":  func(p *capability.Payload) { p.Operation = "identity.password.reset-complete" },
		"foreign-audience": func(p *capability.Payload) { p.Audiences = []string{"foreign"} },
		"foreign-tenant":   func(p *capability.Payload) { p.Tenant = "foreign" },
		"foreign-subject":  func(p *capability.Payload) { p.Subject = "foreign" },
		"foreign-callback": func(p *capability.Payload) { p.Caveats["magiclink.callback"] = "https://foreign.example.test/callback" },
	} {
		t.Run(name, func(t *testing.T) {
			p := grant.Payload()
			mutate(&p)
			foreign, _, err := issuer.service.Issue(t.Context(), p)
			if err != nil {
				t.Fatal("signed foreign fixture invalid", err)
			}
			t.Cleanup(func() { _ = foreign.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
			denied(t, foreign)
		})
	}
	for _, column := range []string{"payload_digest", "replay_digest", "proof_fingerprint", "supersession_scope"} {
		t.Run("changed-"+column, func(t *testing.T) {
			var saved []byte
			if err := conn.QueryRow(t.Context(), `SELECT `+column+` FROM public.capability_identity_one_use WHERE capability_id=$1`, original.CapabilityID).Scan(&saved); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := conn.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET `+column+`=$1 WHERE capability_id=$2`, saved, original.CapabilityID); err != nil {
					t.Error("restore owned input", err)
				}
			}()
			if _, err := conn.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET `+column+`=$1 WHERE capability_id=$2`, []byte(strings.Repeat("z", 32)), original.CapabilityID); err != nil {
				t.Fatal(err)
			}
			denied(t, proof)
		})
	}
	if err := conn.QueryRow(t.Context(), `SELECT row_to_json(c)::text FROM public.capability_identity_one_use c WHERE capability_id=$1`, original.CapabilityID).Scan(&after); err != nil || before != after {
		t.Fatal("read-only expired inspection changed original authority input", err)
	}
	if got, err := readExpiredMagicLinkOrigin(t, issuer, t.Context(), pool, proof); err == nil || got.EnvelopeDigest() != ([32]byte{}) {
		t.Fatal("live proof reinterpreted as expired", err)
	}
}
