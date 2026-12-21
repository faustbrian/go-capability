package identitycapability

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// CurrentAddressChangeConsumptionScope copies authenticated original request
// comparison data, not current-address possession or mutation permission. The
// native email owner must obtain it from original encrypted request custody and
// durable issuance provenance, never browser fields or a refreshed snapshot.
// Zero denies; use NewCurrentAddressChangeConsumptionScope. Copies own no
// resources and are immutable/concurrent-safe; implicit diagnostics redact.
type CurrentAddressChangeConsumptionScope struct {
	original identity.CommandID
	previous kernel.RecipientRecord
	intent   [32]byte
}

// NewCurrentAddressChangeConsumptionScope validates and copies original
// correlation, the exact verified primary-address snapshot and the native
// owner's full candidate/callback/proof intent commitment. This pure constructor
// performs no IO, verification, signing, authorization or freshness renewal.
// It returns a zero value and redacted InvalidInput error on invalid structure.
func NewCurrentAddressChangeConsumptionScope(original identity.CommandID, previous kernel.RecipientRecord, intent [32]byte) (CurrentAddressChangeConsumptionScope, error) {
	s := CurrentAddressChangeConsumptionScope{original: original, previous: previous, intent: intent}
	if !s.valid() {
		return CurrentAddressChangeConsumptionScope{}, invalid()
	}
	return s, nil
}

func (s CurrentAddressChangeConsumptionScope) valid() bool {
	if _, err := identity.ParseCommandID(string(s.original)); err != nil {
		return false
	}
	_, err := kernel.CurrentAddressChangeRequestCaveats(s.previous, s.intent)
	return err == nil
}

func (s CurrentAddressChangeConsumptionScope) matches(binding identity.CommandBinding, payload capability.Payload, audience string) bool {
	if payload.Operation != "identity.email.change-request" || payload.Tenant != string(binding.TenantID) || payload.Subject != string(binding.UserID) || payload.Resource != string(s.previous.Identifier.ID) || payload.CorrelationID != string(s.original) || payload.Bearer || payload.MaxUses != 1 || len(payload.Audiences) != 1 || payload.Audiences[0] != audience {
		return false
	}
	expected, err := kernel.CurrentAddressChangeRequestCaveats(s.previous, s.intent)
	if err != nil || len(payload.Caveats) != len(expected) {
		return false
	}
	for key, value := range expected {
		if payload.Caveats[key] != value {
			return false
		}
	}
	return true
}

// PrepareCurrentAddressChangeConsumption reauthenticates only an original
// management-current-address-v1 grant for the self-user
// identity.email.change-request.current-confirm-v1 continuation. The binding
// targets its server-selected pending candidate; the signed resource remains
// the original verified primary address. Original request correlation, exact
// old identifier/verification/security versions and full candidate intent must
// match scope. Initial issuance, legacy/new-address verification, OTP and OneTap
// profiles cannot substitute. Replay key version and envelope must come from
// authenticated original durable custody, never current defaults or requests.
//
// Existing signature, audience, revocation and time verification runs once.
// Skew cannot extend original exclusive expiry. The result preserves original
// signed purpose, envelope, expiry and replay identity but grants no reservation
// or mutation authority. The native owner must still authenticate the original
// retained request, current account/session/recent-proof/factor/risk authority;
// the existing participant must match issuance and consume atomically with the
// protected transition in the sole Work. No SQL, signing, transfer, reservation,
// consumption, new store or goroutine is introduced. Concurrent calls borrow
// proof custody and are bounded by PreparationTimeout and earlier cancellation.
// Invalid composition returns InvalidInput; invalid/foreign/expired proof
// Forbidden; unavailable verification/clock or panic Unavailable. Cancellation
// remains typed and every failure returns a zero plan with redacted diagnostics.
func (i *Issuer) PrepareCurrentAddressChangeConsumption(ctx context.Context, binding identity.CommandBinding, proof capability.Proof, envelope [32]byte, replayKeyVersion uint32, scope CurrentAddressChangeConsumptionScope) (kernel.CapabilityPlan, error) {
	op := identity.FeatureOperation{Owner: "identity/email", OperationID: "identity.email.change-request", SchemaID: "identity.email.change-request.current-confirm-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if envelope == ([32]byte{}) || binding.ValidateFor(op) != nil || binding.ActorKind != authorization.SubjectUser || string(binding.ActorID) != string(binding.UserID) || !scope.valid() || scope.original == binding.CommandID || scope.previous.Query.TenantID != binding.TenantID || scope.previous.User.ID != binding.UserID || string(scope.previous.Identifier.ID) == binding.RecordID {
		return kernel.CapabilityPlan{}, invalid()
	}
	return i.prepareConsumption(ctx, binding, envelope, proof, replayKeyVersion, scope)
}

// Format omits previous mailbox, original command and candidate commitment.
func (CurrentAddressChangeConsumptionScope) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitycapability.CurrentAddressChangeConsumptionScope(redacted)")
}

// MarshalJSON refuses implicit original-custody export.
func (CurrentAddressChangeConsumptionScope) MarshalJSON() ([]byte, error) { return nil, invalid() }

// MarshalText refuses implicit original-custody export.
func (CurrentAddressChangeConsumptionScope) MarshalText() ([]byte, error) { return nil, invalid() }

// LogValue redacts structured diagnostics.
func (CurrentAddressChangeConsumptionScope) LogValue() slog.Value {
	return slog.StringValue("identitycapability.CurrentAddressChangeConsumptionScope(redacted)")
}
