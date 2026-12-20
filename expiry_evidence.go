package capability

import (
	"context"
	"fmt"
)

// ExpiryInspector is an optional historical-metadata boundary implemented by
// NewService. Existing Service implementations and ordinary Verify are unchanged.
// Success authenticates expired metadata, never a usable capability or current
// workflow binding. Implementations must not construct a Grant from expiry data.
type ExpiryInspector interface {
	InspectExpiry(context.Context, Proof, Purpose, string) (AuthenticatedExpiry, error)
}

// AuthenticatedExpiry is opaque authenticated metadata for an expired proof.
// Only the issuer's expiry inspector can construct it. It has no authorization,
// consumption, renewal or Grant-conversion API; zero is invalid. The metadata is
// sensitive historical provenance, not permission or a public expired response.
// Native consumers must first authenticate their exact retained original origin
// and present tenant/browser/flow/callback binding before exposing expiry.
// Copies are immutable and safe for concurrent reads; getters return copies.
type AuthenticatedExpiry struct{ state *authenticatedExpiry }

type authenticatedExpiry struct{ verified verifiedToken }

// Payload returns a copy of the signed historical claims, or zero for invalid
// evidence. It is not a currently valid authority snapshot or credential.
func (e AuthenticatedExpiry) Payload() Payload {
	if e.state == nil {
		return Payload{}
	}
	return clonePayload(e.state.verified.payload)
}

// Header returns the authenticated original key metadata, never a signing key.
func (e AuthenticatedExpiry) Header() Header {
	if e.state == nil {
		return Header{}
	}
	return e.state.verified.header
}

// EnvelopeDigest identifies the exact authenticated original envelope. It is
// zero for invalid evidence and is neither replay identity nor a use receipt.
func (e AuthenticatedExpiry) EnvelopeDigest() [32]byte {
	if e.state == nil {
		return [32]byte{}
	}
	return e.state.verified.digest
}

// Format hides correlated historical metadata.
func (AuthenticatedExpiry) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("capability.AuthenticatedExpiry(redacted)"))
}

// MarshalJSON refuses automatic historical-metadata export.
func (AuthenticatedExpiry) MarshalJSON() ([]byte, error) { return nil, ErrInvalidPayload }

// MarshalText refuses automatic historical-metadata export.
func (AuthenticatedExpiry) MarshalText() ([]byte, error) { return nil, ErrInvalidPayload }

// InspectExpiry authenticates only an already expired proof under this service's
// unchanged configured issuer, resolver, clock, skew and limits. It uses the
// existing verification internals and additionally requires current revocation
// checks and exact purpose/audience before returning metadata. A live proof or
// mismatched scope returns ErrUnauthorized; invalid/revoked/unavailable input
// retains its existing redacted classification. Failure returns zero evidence.
//
// The proof is borrowed without transfer, signing or consumption. This method
// adds no clock, storage, network policy or timeout; collaborators remain
// cooperative and callers must provide a bounded context, as for Verify.
func (s *service) InspectExpiry(ctx context.Context, proof Proof, purpose Purpose, audience string) (AuthenticatedExpiry, error) {
	if err := contextError(ctx); err != nil {
		return AuthenticatedExpiry{}, err
	}
	if s == nil {
		return AuthenticatedExpiry{}, ErrInvalidConfiguration
	}
	if _, err := NewPurpose(string(purpose)); err != nil {
		return AuthenticatedExpiry{}, err
	}
	if !validText(audience, s.config.Limits.MaxFieldBytes, true) {
		return AuthenticatedExpiry{}, ErrInvalidPayload
	}
	wire, err := proof.snapshot()
	if err != nil {
		return AuthenticatedExpiry{}, err
	}
	defer clear(wire[:cap(wire)])
	verified, err := verifyAuthenticatedToken(ctx, string(wire), s.config.Resolver, VerifyOptions{Issuer: s.config.Issuer, Now: s.config.Clock(), Skew: s.config.Skew, Limits: s.config.Limits, Revocations: s.config.Revocations}, expiryEvidenceVerification)
	if err != nil {
		return AuthenticatedExpiry{}, err
	}
	if verified.payload.Operation != string(purpose) || !contains(verified.payload.Audiences, audience) {
		return AuthenticatedExpiry{}, ErrUnauthorized
	}
	if err := verifyCurrentTokenRevocation(ctx, verified, s.config.Revocations); err != nil {
		return AuthenticatedExpiry{}, err
	}
	if err := contextError(ctx); err != nil {
		return AuthenticatedExpiry{}, err
	}
	return AuthenticatedExpiry{state: &authenticatedExpiry{verified: verified}}, nil
}
