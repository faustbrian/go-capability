package identitycapability

import (
	"context"
	"errors"
	"fmt"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// signedOriginMetadata is the common immutable input to the existing original
// issuance matcher. Both producers authenticate it first; it is not a Grant or
// a new issuance/replay authority and never crosses a public boundary.
type signedOriginMetadata struct {
	payload capability.Payload
	header  capability.Header
	digest  [32]byte
}

// MagicLinkExpiredOrigin is opaque authenticated historical expiry plus its
// exact original durable issuance. It is not a credential, current eligibility,
// public expired result, usable Grant or permission to consume. Only the closed
// reader can construct it. Native consumers must first authenticate the original
// request/browser/flow/callback and current authority, and must prefer any
// supersession or binding denial over an expired classification. Copies permit
// concurrent reads; getters return copies. Zero contains no metadata.
type MagicLinkExpiredOrigin struct{ state *magicLinkExpiredOrigin }

type magicLinkExpiredOrigin struct {
	evidence   capability.AuthenticatedExpiry
	command    identity.CommandID
	replayKey  uint32
	superseded bool
}

// Payload returns copied historical claims for exact native request matching.
func (o MagicLinkExpiredOrigin) Payload() capability.Payload {
	if o.state == nil {
		return capability.Payload{}
	}
	return o.state.evidence.Payload()
}

// Header returns the authenticated original signing-key metadata.
func (o MagicLinkExpiredOrigin) Header() capability.Header {
	if o.state == nil {
		return capability.Header{}
	}
	return o.state.evidence.Header()
}

// EnvelopeDigest returns the exact original authenticated envelope identity.
func (o MagicLinkExpiredOrigin) EnvelopeDigest() [32]byte {
	if o.state == nil {
		return [32]byte{}
	}
	return o.state.evidence.EnvelopeDigest()
}

// OriginalCommandID identifies retained historical request provenance, not its
// outcome or permission for the current requester.
func (o MagicLinkExpiredOrigin) OriginalCommandID() identity.CommandID {
	if o.state == nil {
		return ""
	}
	return o.state.command
}

// ReplayKeyVersion retains the original configured key, never the current one.
func (o MagicLinkExpiredOrigin) ReplayKeyVersion() uint32 {
	if o.state == nil {
		return 0
	}
	return o.state.replayKey
}

// Superseded reports retained invalidation; true cannot be treated as expiry
// eligibility or as proof of the original request's commit outcome.
func (o MagicLinkExpiredOrigin) Superseded() bool { return o.state != nil && o.state.superseded }

// Format hides correlated origin and recipient metadata.
func (MagicLinkExpiredOrigin) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("identitycapability.MagicLinkExpiredOrigin(redacted)"))
}

// MarshalJSON refuses automatic historical-metadata export.
func (MagicLinkExpiredOrigin) MarshalJSON() ([]byte, error) { return nil, invalid() }

// MarshalText refuses automatic historical-metadata export.
func (MagicLinkExpiredOrigin) MarshalText() ([]byte, error) { return nil, invalid() }

// ReadExpiredMagicLinkOrigin authenticates an expired original MagicLink under
// the same issuer/key/clock/skew/limits and current revocation policy, then uses
// the existing exact durable origin/payload/envelope/replay/supersession matcher.
// It returns sensitive historical metadata only, never a usable Grant or an
// error that publicly distinguishes expired from foreign/invalid credentials.
// Ordinary ReadMagicLinkOrigin and all generic Verify behavior stay unchanged.
//
// The borrowed pool/proof and concurrent immutable issuer have the same finite
// timeout and redacted failure semantics as ReadMagicLinkOrigin. No SQL changes,
// transfer, signing, renewal, reservation, consumption or mutation occur. Missing
// composition returns InvalidInput; unauthenticated or mismatched evidence
// returns Forbidden; unavailable verification/storage returns Unavailable.
// Cancellation wins and every failure returns zero origin metadata.
func (i *Issuer) ReadExpiredMagicLinkOrigin(ctx context.Context, pool *database.Pool, proof capability.Proof) (out MagicLinkExpiredOrigin, err error) {
	if i == nil || i.service == nil || ctx == nil || pool == nil || pool.Raw() == nil {
		return out, invalid()
	}
	inspector, ok := i.service.(capability.ExpiryInspector)
	if !ok {
		return out, identity.UnavailableError{}
	}
	ctx, cancel := context.WithTimeout(ctx, i.timeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if cause := issuerContext(ctx); cause != nil {
			err = cause
		}
		if err != nil {
			out = MagicLinkExpiredOrigin{}
		}
	}()
	const purpose capability.Purpose = "identity.magic-link.consume"
	evidence, err := inspector.InspectExpiry(ctx, proof, purpose, i.audience)
	if err != nil {
		if errors.Is(err, capability.ErrInvalidConfiguration) || errors.Is(err, capability.ErrKeyResolution) || errors.Is(err, capability.ErrRevocationUnknown) {
			return out, identity.UnavailableError{}
		}
		return out, identity.ForbiddenError{}
	}
	metadata := signedOriginMetadata{payload: evidence.Payload(), header: evidence.Header(), digest: evidence.EnvelopeDigest()}
	command, version, superseded, err := i.readAuthenticatedIssuanceOrigin(ctx, pool, metadata, purpose, false, false, nil)
	if err != nil {
		return out, err
	}
	return MagicLinkExpiredOrigin{state: &magicLinkExpiredOrigin{evidence: evidence, command: command, replayKey: version, superseded: superseded}}, nil
}
