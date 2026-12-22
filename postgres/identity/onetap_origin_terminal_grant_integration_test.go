//go:build integration

package identitycapability

import (
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// These are persisted terminal-state projections, not a claim that the fixture
// ran browser authentication, callback consumption or provider-disable authority.
// The separate public coordinator witness creates its original grant genuinely.
func TestOneTapOriginGrantKnownTerminalRowsRemainUnchanged(t *testing.T) {
	conn := oauthProxyRetirementDatabase(t)
	for _, state := range []string{"revoked", "finalized", "released", "expired"} {
		t.Run(state, func(t *testing.T) {
			tx := oauthProxyRetirementTransaction(t, conn)
			original, grant := oauthProxyRetirementSeed(t, tx, string(oneTapCallbackPurpose), state, "original-onetap")
			scope := kernel.OneTapOriginRetirementScope{TenantID: original.TenantID, OriginCommandID: original.OriginCommandID,
				FlowID: original.FlowID, GrantPurpose: string(oneTapCallbackPurpose)}
			before := oauthProxyRetirementSnapshot(t, tx, original, grant)
			query := oauthProxyRetirementQuery(tx)
			if err := retireOneTapOriginGrant(t.Context(), scope, grant, query); err != nil {
				t.Fatal("known terminal One Tap grant could not settle retirement", err)
			}
			if err := confirmOneTapOriginGrantTerminal(t.Context(), scope, grant, query); err != nil {
				t.Fatal("known terminal One Tap grant was not confirmable", err)
			}
			if after := oauthProxyRetirementSnapshot(t, tx, original, grant); after != before {
				t.Fatal("terminal One Tap observation changed state, use or original metadata")
			}
		})
	}
}
