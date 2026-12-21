package identitycapability

import (
	"context"
	"reflect"
	"testing"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func oneTapRetirementGrantFixture(t *testing.T) (kernel.OneTapOriginRetirementScope, kernel.CapabilityPlan) {
	t.Helper()
	issuer, _, origin, payload := oneTapIssuerFixture(t)
	prepared, err := issuer.Prepare(t.Context(), origin, []capability.Payload{payload})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := prepared.Plan()
	if err != nil || len(plan.Grants) != 1 {
		t.Fatal("original One Tap callback grant missing", err)
	}
	return kernel.OneTapOriginRetirementScope{TenantID: origin.TenantID, OriginCommandID: origin.CommandID,
		FlowID: identity.PreAuthTransactionID(origin.AnonymousFlowID), GrantPurpose: string(oneTapCallbackPurpose)}, plan.Grants[0]
}

func TestOneTapOriginGrantRetirementKeepsExactOriginalLocator(t *testing.T) {
	scope, grant := oneTapRetirementGrantFixture(t)
	for _, terminal := range []bool{false, true} {
		name := "retire"
		if terminal {
			name = "confirm terminal"
		}
		t.Run(name, func(t *testing.T) {
			query := func(_ context.Context, statement string, args ...any) (string, error) {
				wantSQL := oauthProxyOriginRetirementSQL
				if terminal {
					wantSQL = oauthProxyOriginTerminalGrantSQL
				}
				want := []any{string(scope.TenantID), string(oneTapCallbackPurpose), int64(grant.ReplayKeyVersion), grant.ReplayDigest[:],
					grant.CapabilityID, grant.ProofFingerprint[:], string(scope.OriginCommandID), string(scope.FlowID), grant.ExpiresAt.UTC()}
				if statement != wantSQL || !reflect.DeepEqual(args, want) {
					t.Fatal("retirement replaced the original One Tap locator or deadline")
				}
				return "retired", nil
			}
			var err error
			if terminal {
				err = confirmOneTapOriginGrantTerminal(t.Context(), scope, grant, query)
			} else {
				err = retireOneTapOriginGrant(t.Context(), scope, grant, query)
			}
			if err != nil {
				t.Fatal("original One Tap grant could not use existing retirement owner", err)
			}
		})
	}
}

func TestOneTapOriginGrantRetirementRequiresRegisteredWorkAndFixedPurpose(t *testing.T) {
	for _, operation := range []func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, kernel.CapabilityPlan) error{
		RetireOneTapOriginGrant, ConfirmOneTapOriginGrantTerminal,
	} {
		if err := operation(t.Context(), kernel.Work{}, nil, identity.Command{}, kernel.CapabilityPlan{}); err == nil {
			t.Fatal("structural input manufactured original retirement Work authority")
		}
	}
	scope, grant := oneTapRetirementGrantFixture(t)
	query := func(context.Context, string, ...any) (string, error) {
		t.Fatal("a foreign purpose reached the original grant row")
		return "", nil
	}
	proxy := kernel.OAuthProxyOriginRetirementScope{TenantID: scope.TenantID, OriginCommandID: scope.OriginCommandID, FlowID: scope.FlowID, GrantPurpose: scope.GrantPurpose}
	if err := retireOAuthProxyOriginGrant(t.Context(), proxy, grant, query); err == nil {
		t.Fatal("OAuth proxy retirement borrowed One Tap scope")
	}
	for _, purpose := range []string{"identity.oauth.callback", "identity.oauth.proxy-forward", "identity.identifier.verify"} {
		candidate := scope
		candidate.GrantPurpose = purpose
		if err := retireOneTapOriginGrant(t.Context(), candidate, grant, query); err == nil {
			t.Fatal("One Tap retirement accepted another callback purpose")
		}
	}
}
