//go:build integration

package identitycapability

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPrepareSessionBearerIssueConsumptionIntegration(t *testing.T) {
	conn, pool := privacyDownloadDatabase(t)
	i, config, b, origin, digest, original := sessionBearerIssueFixture(t)
	seed := func(payload capability.Payload) (capability.Proof, kernel.CapabilityPlan) {
		t.Helper()
		authorize := b
		authorize.CommandID = origin
		authorize.OperationID, authorize.SchemaID = "identity.session.bearer-authorize", "session-bearer-authorize"
		prepared, err := i.Prepare(t.Context(), authorize, []capability.Payload{payload})
		if err != nil {
			t.Fatal("prepare original signed fixture", err)
		}
		plan, err := prepared.Plan()
		if err != nil {
			t.Fatal(err)
		}
		grants, err := prepared.Grants()
		if err != nil {
			t.Fatal(err)
		}
		grant, cp := grants[0], plan.Grants[0]
		canonical, err := capability.CanonicalPayload(grant.Payload(), i.limits)
		if err != nil {
			t.Fatal(err)
		}
		payloadDigest := sha256.Sum256(canonical)
		clear(canonical)
		args := inputArgs(kernel.CapabilityReservationBinding{Command: authorize, Plan: cp})
		args = append(args, string(origin), []byte(strings.Repeat("f", 32)), "1", string(authorize.UserID), grant.Payload().IssuedAt, grant.Payload().NotBefore, grant.Header().KeyID, payloadDigest[:])
		tag, err := conn.Exec(t.Context(), issueSQL, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("retain signed fixture through existing issuance boundary", err)
		}
		var proof capability.Proof
		if err := prepared.TransferForDelivery(t.Context(), 0, func(_ context.Context, raw []byte) error {
			var err error
			proof, err = capability.ParseProof(string(raw), capability.DefaultLimits())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
		return proof, cp
	}
	proof, want := seed(original)
	prepare := func(issuer *Issuer, ctx context.Context, binding identity.CommandBinding, command identity.CommandID, scope [32]byte, p capability.Proof) (kernel.CapabilityPlan, error) {
		return sessionBearerIssuePreparer(t, issuer).PrepareSessionBearerIssueConsumption(ctx, pool, binding, command, scope, p)
	}
	var before, after string
	if err := conn.QueryRow(t.Context(), `SELECT row_to_json(c)::text FROM public.capability_identity_one_use c WHERE capability_id=$1`, want.CapabilityID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := prepare(i, t.Context(), b, origin, digest, proof)
		if err != nil || got != want {
			t.Fatal("original purpose, fingerprint, replay identity or deadline replaced", err)
		}
	}
	rotatedConfig := config
	rotatedConfig.CurrentReplayKeyVersion = 3
	rotatedConfig.RetainedReplayKeys = map[uint32][32]byte{2: {2}, 3: {3}}
	rotated, err := NewIssuer(rotatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := prepare(rotated, t.Context(), b, origin, digest, proof); err != nil || got != want || got.ReplayKeyVersion != 2 {
		t.Fatal("current replay key replaced original retained key", err)
	}
	if err := conn.QueryRow(t.Context(), `SELECT row_to_json(c)::text FROM public.capability_identity_one_use c WHERE capability_id=$1`, want.CapabilityID).Scan(&after); err != nil || before != after {
		t.Fatal("read-only preparation changed original issuance", err)
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"transfer purpose":          func(b *identity.CommandBinding) { b.OperationID = "identity.session.transfer-consume" },
		"authorize purpose":         func(b *identity.CommandBinding) { b.OperationID = "identity.session.bearer-authorize" },
		"schema":                    func(b *identity.CommandBinding) { b.SchemaID += "-foreign" },
		"schema version":            func(b *identity.CommandBinding) { b.SchemaVersion++ },
		"reused authorizer command": func(b *identity.CommandBinding) { b.CommandID = origin },
		"anonymous flow":            func(b *identity.CommandBinding) { b.AnonymousFlowID = "flow" },
		"service actor":             func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		"other actor":               func(b *identity.CommandBinding) { b.ActorID = "other-user" },
		"missing policy":            func(b *identity.CommandBinding) { b.PolicyVersion = 0 },
		"missing record":            func(b *identity.CommandBinding) { b.RecordID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := b
			mutate(&foreign)
			got, err := prepare(i, t.Context(), foreign, origin, digest, proof)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || got != (kernel.CapabilityPlan{}) {
				t.Fatal("foreign native composition admitted or misclassified", err)
			}
		})
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"tenant":         func(b *identity.CommandBinding) { b.TenantID = "other-tenant" },
		"user":           func(b *identity.CommandBinding) { b.UserID, b.ActorID = "other-user", "other-user" },
		"source session": func(b *identity.CommandBinding) { b.RecordID = "other-session" },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := b
			mutate(&foreign)
			got, err := prepare(i, t.Context(), foreign, origin, digest, proof)
			if !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
				t.Fatal("another original native scope admitted", err)
			}
		})
	}
	for name, mutate := range map[string]func(*capability.Payload){
		"another capsule commitment": func(p *capability.Payload) {
			d := sha256.Sum256([]byte("another retained authorization command"))
			p.Caveats["identity.session.bearer-issue.binding"] = base64.RawURLEncoding.EncodeToString(d[:])
		},
		"padded digest": func(p *capability.Payload) {
			p.Caveats["identity.session.bearer-issue.binding"] = base64.URLEncoding.EncodeToString(digest[:])
		},
		"extra caveat":          func(p *capability.Payload) { p.Caveats["extra"] = "value" },
		"missing caveat":        func(p *capability.Payload) { p.Caveats = nil },
		"foreign signed origin": func(p *capability.Payload) { p.CorrelationID = string(b.CommandID) },
		"long lifetime":         func(p *capability.Payload) { p.ExpiresAt = p.IssuedAt.Add(time.Minute + time.Second) },
		"earlier activation":    func(p *capability.Payload) { p.NotBefore = p.IssuedAt.Add(-time.Second) },
		"another purpose":       func(p *capability.Payload) { p.Operation = "identity.session.transfer-consume" },
	} {
		t.Run(name, func(t *testing.T) {
			payload := original
			payload.Caveats = maps.Clone(original.Caveats)
			mutate(&payload)
			if name == "another purpose" {
				// Use the original private signer to isolate purpose rejection from
				// transfer issuance's intentionally closed public constructor.
				payload.ID = "other-signed-purpose-proof"
				p, _, err := i.service.Issue(t.Context(), payload)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = p.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
				got, err := prepare(i, t.Context(), b, origin, digest, p)
				if !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
					t.Fatal("transfer proof admitted for bearer issue", err)
				}
				return
			}
			p, _ := seed(payload)
			got, err := prepare(i, t.Context(), b, origin, digest, p)
			if !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
				t.Fatal("foreign signed original scope admitted", err)
			}
		})
	}
	for _, command := range []identity.CommandID{"", "not-a-command"} {
		got, err := prepare(i, t.Context(), b, command, digest, proof)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || got != (kernel.CapabilityPlan{}) {
			t.Fatal("noncanonical original authorizer admitted", err)
		}
	}
	otherOrigin, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := prepare(i, t.Context(), b, otherOrigin, digest, proof); !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
		t.Fatal("another persisted authorizer admitted", err)
	}
	if got, err := prepare(i, t.Context(), b, origin, sha256.Sum256([]byte("another authenticated capsule")), proof); !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
		t.Fatal("another expected capsule admitted", err)
	}
	var invalid identity.InvalidInputError
	if got, err := prepare(i, t.Context(), b, origin, [32]byte{}, proof); !errors.As(err, &invalid) || got != (kernel.CapabilityPlan{}) {
		t.Fatal("absent authenticated capsule admitted", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := prepare(i, cancelled, b, origin, digest, proof); !errors.Is(err, identity.CancelledError{}) || got != (kernel.CapabilityPlan{}) {
		t.Fatal("cancelled call retained a plan", err)
	}
	for _, status := range []string{"reserved", "finalized", "released", "expired", "revoked"} {
		t.Run(status, func(t *testing.T) {
			uses := 0
			if status == "finalized" {
				uses = 1
			}
			if _, err := conn.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET state=$2,uses=$3,command_id=$4,command_fingerprint=$5,generation=1 WHERE capability_id=$1`, want.CapabilityID, status, uses, string(b.CommandID), []byte(strings.Repeat("g", 32))); err != nil {
				t.Fatal(err)
			}
			got, err := prepare(i, t.Context(), b, origin, digest, proof)
			if !errors.Is(err, identity.ForbiddenError{}) || got != (kernel.CapabilityPlan{}) {
				t.Fatal("non-issued or used proof admitted", err)
			}
		})
	}
	if _, err := conn.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET state='issued',uses=0,command_id=NULL,command_fingerprint=NULL,generation=NULL WHERE capability_id=$1`, want.CapabilityID); err != nil {
		t.Fatal(err)
	}
	for name, clock := range map[string]func() time.Time{
		"before exact activation": func() time.Time { return original.IssuedAt.Add(-time.Nanosecond) },
		"at exclusive expiry":     func() time.Time { return original.ExpiresAt },
		"after exclusive expiry":  func() time.Time { return original.ExpiresAt.Add(time.Nanosecond) },
		"zero clock":              func() time.Time { return time.Time{} },
		"clock panic":             func() time.Time { panic("private clock failure") },
	} {
		t.Run(name, func(t *testing.T) {
			c := config
			c.Crypto.Clock, c.Crypto.Skew = clock, time.Second
			reader, err := NewIssuer(c)
			if err != nil {
				t.Fatal(err)
			}
			got, err := prepare(reader, t.Context(), b, origin, digest, proof)
			wantErr := error(identity.ForbiddenError{})
			if name == "zero clock" || name == "clock panic" {
				wantErr = identity.UnavailableError{}
			}
			if !errors.Is(err, wantErr) || got != (kernel.CapabilityPlan{}) {
				t.Fatal("exact configured clock boundary lost", err)
			}
		})
	}
}
