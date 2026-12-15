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
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

type sessionBearerIssueConsumptionPreparer interface {
	PrepareSessionBearerIssueConsumption(context.Context, *database.Pool, identity.CommandBinding, identity.CommandID, [32]byte, capability.Proof) (kernel.CapabilityPlan, error)
}

func sessionBearerIssueFixture(t testing.TB) (*Issuer, IssuerConfig, identity.CommandBinding, identity.CommandID, [32]byte, capability.Payload) {
	t.Helper()
	i, config, b, p := issuerFixture(t)
	origin, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b.OperationID, b.SchemaID, b.SchemaVersion = "identity.session.bearer-issue", "session-bearer-issue", 1
	b.ActorKind, b.ActorID = authorization.SubjectUser, identity.ActorID(b.UserID)
	b.RecordID, b.CorrelationID = "source-session", "issue-request-correlation"
	b.PolicyID, b.PolicyVersion = "session-bearer-policy", 1
	digest := sha256.Sum256([]byte("authenticated original capsule including authorize command identity"))
	p.Resource, p.Operation, p.CorrelationID = b.RecordID, b.OperationID, ""
	p.IssuedAt, p.NotBefore = config.Crypto.Clock(), config.Crypto.Clock()
	p.ExpiresAt = p.IssuedAt.Add(time.Minute)
	p.Caveats = map[string]string{"identity.session.bearer-issue.binding": base64.RawURLEncoding.EncodeToString(digest[:])}
	return i, config, b, origin, digest, p
}

func sessionBearerIssuePreparer(t testing.TB, i *Issuer) sessionBearerIssueConsumptionPreparer {
	t.Helper()
	p, ok := any(i).(sessionBearerIssueConsumptionPreparer)
	if !ok {
		t.Fatal("dedicated original session-bearer issue consumption preparation is missing")
	}
	return p
}

func TestPrepareSessionBearerIssueConsumptionRequiresOriginalStore(t *testing.T) {
	i, _, b, origin, digest, _ := sessionBearerIssueFixture(t)
	for _, pool := range []*database.Pool{nil, {}} {
		plan, err := sessionBearerIssuePreparer(t, i).PrepareSessionBearerIssueConsumption(t.Context(), pool, b, origin, digest, capability.Proof{})
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || plan != (kernel.CapabilityPlan{}) {
			t.Fatal("missing original issuance store admitted or misclassified", err)
		}
	}
}
