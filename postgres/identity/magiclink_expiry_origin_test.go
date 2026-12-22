package identitycapability

import (
	"context"
	"testing"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

type expiredMagicLinkProjection interface {
	Payload() capability.Payload
	Header() capability.Header
	EnvelopeDigest() [32]byte
	OriginalCommandID() identity.CommandID
	ReplayKeyVersion() uint32
	Superseded() bool
}

func readExpiredMagicLinkOrigin(t *testing.T, issuer *Issuer, ctx context.Context, pool *database.Pool, proof capability.Proof) (expiredMagicLinkProjection, error) {
	t.Helper()
	reader, ok := any(issuer).(interface {
		ReadExpiredMagicLinkOrigin(context.Context, *database.Pool, capability.Proof) (MagicLinkExpiredOrigin, error)
	})
	if !ok {
		t.Fatal("authenticated expired MagicLink origin reader is unavailable")
	}
	return reader.ReadExpiredMagicLinkOrigin(ctx, pool, proof)
}

func TestExpiredMagicLinkOriginRejectsMissingPrimary(t *testing.T) {
	issuer, _, _, _ := issuerFixture(t)
	origin, err := readExpiredMagicLinkOrigin(t, issuer, t.Context(), nil, capability.Proof{})
	if err == nil || origin.EnvelopeDigest() != ([32]byte{}) || origin.OriginalCommandID() != "" || origin.ReplayKeyVersion() != 0 || origin.Superseded() {
		t.Fatal("missing primary returned expired origin metadata")
	}
}
