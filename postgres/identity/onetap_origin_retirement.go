package identitycapability

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RetireOneTapOriginGrant retires the exact original native One Tap callback
// grant in its registered retirement Apply. The native owner must authenticate
// the committed disable and original sealed custody, then obtain grant from
// Work.OneTapOriginRetirementGrant, never callback input or refreshed proof.
// Existing terminal rows and all original reservation/provenance metadata stay
// unchanged. Propagate errors to abort the same Work. This function owns no
// transaction, refresh, provider outcome or cascade acknowledgement.
func RetireOneTapOriginGrant(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, grant kernel.CapabilityPlan) error {
	scope, err := w.OneTapOriginRetirementScope(ctx, owner, command)
	if err != nil {
		return err
	}
	return retireOneTapOriginGrant(ctx, scope, grant, oauthProxyRetirementWorkQuery(w))
}

// ConfirmOneTapOriginGrantTerminal observes only the original One Tap callback
// grant in its registered retirement Work. It accepts known terminal rows,
// including earlier consumption or retirement, without writes or row locks.
// Active, absent or foreign grants deny. This proves neither original custody
// erasure nor a lifecycle acknowledgement, session outcome or local commit.
func ConfirmOneTapOriginGrantTerminal(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, grant kernel.CapabilityPlan) error {
	scope, err := w.OneTapOriginRetirementScope(ctx, owner, command)
	if err != nil {
		return err
	}
	return confirmOneTapOriginGrantTerminal(ctx, scope, grant, oauthProxyRetirementWorkQuery(w))
}

func retireOneTapOriginGrant(ctx context.Context, scope kernel.OneTapOriginRetirementScope, grant kernel.CapabilityPlan, query func(context.Context, string, ...any) (string, error)) error {
	return observeOneTapOriginGrant(ctx, scope, grant, query, oauthProxyOriginRetirementSQL)
}

func confirmOneTapOriginGrantTerminal(ctx context.Context, scope kernel.OneTapOriginRetirementScope, grant kernel.CapabilityPlan, query func(context.Context, string, ...any) (string, error)) error {
	return observeOneTapOriginGrant(ctx, scope, grant, query, oauthProxyOriginTerminalGrantSQL)
}

func observeOneTapOriginGrant(ctx context.Context, scope kernel.OneTapOriginRetirementScope, grant kernel.CapabilityPlan, query func(context.Context, string, ...any) (string, error), statement string) error {
	locator := originGrantLocator{tenant: scope.TenantID, origin: scope.OriginCommandID, flow: scope.FlowID, purpose: scope.GrantPurpose}
	switch {
	case scope.GrantPurpose == string(oneTapCallbackPurpose) && scope.OriginUserID == "":
	case scope.GrantPurpose == string(oneTapLinkCallbackPurpose) && scope.OriginUserID != "":
		// A signed-in link grant is scoped to its user, not the flow.
		locator.subject = string(scope.OriginUserID)
	default:
		return invalid()
	}
	return observeOriginGrant(ctx, locator, grant, query, statement)
}
