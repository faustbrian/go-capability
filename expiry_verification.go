package capability

import (
	"context"
	"crypto/sha256"
	"errors"
)

type verificationUse uint8

const (
	grantVerification verificationUse = iota
	expiryEvidenceVerification
)

// verifiedToken is private shared verification output, not a Grant. Only the
// ordinary path may construct a Grant; the expired path has no such conversion.
type verifiedToken struct {
	payload Payload
	header  Header
	digest  [32]byte
}

// This is Verify's original parser/key/signature/time pipeline. The
// expiry profile authenticates historical metadata without admitting a live
// credential. Each caller then uses the shared current revocation check before
// returning authority or evidence. Ordinary verification retains its error order.
func verifyAuthenticatedToken(ctx context.Context, token string, resolver Resolver, options VerifyOptions, use verificationUse) (verifiedToken, error) {
	if err := contextError(ctx); err != nil {
		return verifiedToken{}, err
	}
	if resolver == nil || options.Now.IsZero() || options.Skew < 0 ||
		!validText(options.Issuer, options.Limits.MaxFieldBytes, true) {
		return verifiedToken{}, ErrInvalidConfiguration
	}
	parsed, err := Parse(token, options.Limits)
	if err != nil {
		return verifiedToken{}, err
	}
	if parsed.Payload.Issuer != options.Issuer {
		return verifiedToken{}, ErrUnauthorized
	}
	resolved, err := resolver.Resolve(ctx, parsed.Header.KeyID, parsed.Header.Algorithm)
	if err != nil {
		return verifiedToken{}, redactResolver(err)
	}
	if resolved.Verifier == nil {
		return verifiedToken{}, ErrUnknownKey
	}
	if !validText(resolved.Issuer, options.Limits.MaxFieldBytes, true) {
		return verifiedToken{}, ErrInvalidConfiguration
	}
	if resolved.Issuer != options.Issuer {
		return verifiedToken{}, ErrUnauthorized
	}
	if resolved.Verifier.Algorithm() != parsed.Header.Algorithm {
		return verifiedToken{}, ErrAlgorithmMismatch
	}
	if resolved.Revoked {
		return verifiedToken{}, ErrKeyRevoked
	}
	if resolved.Disabled {
		return verifiedToken{}, ErrKeyDisabled
	}
	now := options.Now.UTC()
	if (!resolved.NotBefore.IsZero() && now.Before(resolved.NotBefore)) ||
		(!resolved.NotAfter.IsZero() && !now.Before(resolved.NotAfter)) {
		return verifiedToken{}, ErrKeyNotActive
	}
	if err := resolved.Verifier.Verify(ctx, parsed.signingInput, parsed.signature); err != nil {
		if errors.Is(err, ErrInvalidSignature) {
			return verifiedToken{}, ErrInvalidSignature
		}
		return verifiedToken{}, redact(ErrInvalidSignature, err)
	}
	if now.Add(options.Skew).Before(parsed.Payload.IssuedAt) ||
		now.Add(options.Skew).Before(parsed.Payload.NotBefore) {
		return verifiedToken{}, ErrNotYetValid
	}
	expired := !now.Add(-options.Skew).Before(parsed.Payload.ExpiresAt)
	if use == grantVerification && expired {
		return verifiedToken{}, ErrExpired
	}
	if use == expiryEvidenceVerification && !expired {
		return verifiedToken{}, ErrUnauthorized
	}
	return verifiedToken{payload: parsed.Payload, header: parsed.Header, digest: sha256.Sum256([]byte(token))}, nil
}

func verifyCurrentTokenRevocation(ctx context.Context, verified verifiedToken, checker RevocationChecker) error {
	if checker != nil {
		revoked, checkErr := checker.Check(ctx, RevocationQuery{
			Issuer: verified.payload.Issuer, Tenant: verified.payload.Tenant,
			CapabilityID: verified.payload.ID, KeyID: verified.header.KeyID,
			Subject: verified.payload.Subject, Resource: verified.payload.Resource,
			IssuedAt: verified.payload.IssuedAt,
		})
		if checkErr != nil {
			return redact(ErrRevocationUnknown, checkErr)
		}
		if revoked {
			return ErrRevoked
		}
	}
	return nil
}
