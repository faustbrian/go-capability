package identitycapability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func adminRecoverySupersessionFixture(t *testing.T) (kernel.CapabilityIssuanceBinding, capability.Grant) {
	t.Helper()
	i, config, command, payload := issuerFixture(t)
	command.OperationID, command.SchemaID, command.SchemaVersion = "identity.admin.mfa-recovery-issue", "mfa-admin-recovery-issue", 1
	command.ActorID, command.ActorKind, command.RecordID = "administrator", authorization.SubjectUser, string(command.UserID)
	command.PolicyID, command.PolicyVersion, command.CorrelationID = "recovery", 1, string(command.CommandID)
	payload.ID = "AAAAAAAAAAAAAAAAAAAAAg"
	payload.Operation, payload.Subject, payload.Resource = string(adminRecoverySupersessionPurpose), string(command.UserID), string(command.UserID)
	payload.IssuedAt, payload.NotBefore = config.Crypto.Clock(), config.Crypto.Clock()
	proof, _, err := i.service.Issue(t.Context(), payload)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := i.service.Verify(t.Context(), proof, adminRecoverySupersessionPurpose, i.audience)
	if err != nil {
		t.Fatal(err)
	}
	// This hook test deliberately does not claim the issuer's native profile or
	// replay derivation. Production's existing sealed issuer validates those
	// before the INSERT and this successor hook receives the validated plan.
	cp := kernel.CapabilityPlan{Purpose: adminRecoverySupersessionPurpose, CapabilityID: payload.ID,
		ReplayKeyVersion: 1, ReplayDigest: [32]byte{2}, ProofFingerprint: grant.EnvelopeDigest(), ExpiresAt: payload.ExpiresAt, MaxUses: 1}
	return kernel.CapabilityIssuanceBinding{Command: command, Generation: 7, Fingerprint: [32]byte{3},
		Plan: kernel.CapabilityIssuancePlan{Contributor: i.Descriptor(), Grants: []kernel.CapabilityPlan{cp}}}, grant
}

func TestAdminRecoveryScopeRotatesAcrossResetChannelAndPolicyGenerations(t *testing.T) {
	b, _ := adminRecoverySupersessionFixture(t)
	original, err := AdminMFARecoveryScopeFromBinding(b.Command)
	if err != nil || original.Digest() == ([32]byte{}) {
		t.Fatal("native issue target has no supersession family", err)
	}
	changed := b.Command
	changed.CommandID, changed.CorrelationID, changed.ActorID = "AAAAAAAAAAAAAAAAAAAAAw", "another-issue", "another-administrator"
	changed.PolicyID, changed.PolicyVersion = "new-policy", 2
	rotated, err := AdminMFARecoveryScopeFromBinding(changed)
	if err != nil || rotated != original {
		t.Fatal("a fresh issue or issuer divided the target recovery family", err)
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"tenant": func(b *identity.CommandBinding) { b.TenantID = "foreign" },
		"target": func(b *identity.CommandBinding) { b.UserID, b.RecordID = "foreign", "foreign" },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := b.Command
			mutate(&foreign)
			scope, err := AdminMFARecoveryScopeFromBinding(foreign)
			if err != nil || scope == original {
				t.Fatal("foreign target borrowed the original family", err)
			}
		})
	}
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.OperationID = "identity.admin.mfa-reset" },
		func(b *identity.CommandBinding) { b.SchemaID = "foreign" },
		func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
		func(b *identity.CommandBinding) { b.RecordID = "another-target" },
	} {
		foreign := b.Command
		mutate(&foreign)
		if got, err := AdminMFARecoveryScopeFromBinding(foreign); err == nil || got.Digest() != ([32]byte{}) {
			t.Fatal("foreign operation acquired a recovery family")
		}
	}
	if _, err := json.Marshal(original); err == nil || strings.Contains(fmt.Sprintf("%#v", original), string(b.Command.UserID)) {
		t.Fatal("target family leaked through serialization")
	}
	if err := LockAdminMFARecoverySupersession(t.Context(), kernel.Work{}, nil, original); err == nil {
		t.Fatal("scope metadata fabricated native Work authority")
	}
}

func TestAdminRecoverySupersessionRequiresAuthenticatedCurrentWinner(t *testing.T) {
	for name, mutate := range map[string]func(*kernel.CapabilityIssuanceBinding, *kernel.CapabilityPlan, *capability.Grant){
		"no authenticated grant": func(_ *kernel.CapabilityIssuanceBinding, _ *kernel.CapabilityPlan, g *capability.Grant) {
			*g = capability.Grant{}
		},
		"foreign target": func(b *kernel.CapabilityIssuanceBinding, _ *kernel.CapabilityPlan, _ *capability.Grant) {
			b.Command.UserID, b.Command.RecordID = "foreign", "foreign"
		},
		"old consuming generation": func(b *kernel.CapabilityIssuanceBinding, _ *kernel.CapabilityPlan, _ *capability.Grant) {
			b.PreviousGeneration = 6
		},
		"no original generation": func(b *kernel.CapabilityIssuanceBinding, _ *kernel.CapabilityPlan, _ *capability.Grant) {
			b.Generation = 0
		},
		"no original fingerprint": func(b *kernel.CapabilityIssuanceBinding, _ *kernel.CapabilityPlan, _ *capability.Grant) {
			b.Fingerprint = [32]byte{}
		},
		"wrong issuer owner": func(b *kernel.CapabilityIssuanceBinding, _ *kernel.CapabilityPlan, _ *capability.Grant) {
			b.Plan.Contributor.ContractID = "capability.one-use"
		},
		"sibling purpose": func(b *kernel.CapabilityIssuanceBinding, cp *kernel.CapabilityPlan, _ *capability.Grant) {
			cp.Purpose = "identity.mfa.complete"
			b.Plan.Grants[0] = *cp
		},
		"another capability": func(b *kernel.CapabilityIssuanceBinding, cp *kernel.CapabilityPlan, _ *capability.Grant) {
			cp.CapabilityID = "other"
			b.Plan.Grants[0] = *cp
		},
		"different signed expiry": func(b *kernel.CapabilityIssuanceBinding, cp *kernel.CapabilityPlan, _ *capability.Grant) {
			cp.ExpiresAt = cp.ExpiresAt.Add(1)
			b.Plan.Grants[0] = *cp
		},
		"different envelope": func(b *kernel.CapabilityIssuanceBinding, cp *kernel.CapabilityPlan, _ *capability.Grant) {
			cp.ProofFingerprint = [32]byte{9}
			b.Plan.Grants[0] = *cp
		},
		"additional grant": func(b *kernel.CapabilityIssuanceBinding, cp *kernel.CapabilityPlan, _ *capability.Grant) {
			b.Plan.Grants = append(b.Plan.Grants, *cp)
		},
		"subject override": func(b *kernel.CapabilityIssuanceBinding, _ *kernel.CapabilityPlan, _ *capability.Grant) {
			b.Plan.MFAContinuationUserID = "other"
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, grant := adminRecoverySupersessionFixture(t)
			cp := b.Plan.Grants[0]
			mutate(&b, &cp, &grant)
			calls := 0
			err := persistAdminRecoverySupersession(t.Context(), b, cp, grant, func(context.Context, string, ...any) (int64, error) { calls++; return 1, nil })
			if err == nil || calls != 0 {
				t.Fatal("foreign or old-consumption custody reached successor mutation", err)
			}
		})
	}
}

func TestAdminRecoverySupersessionRegistersExactNewOriginBeforePredecessors(t *testing.T) {
	b, grant := adminRecoverySupersessionFixture(t)
	cp := b.Plan.Grants[0]
	scope, _ := AdminMFARecoveryScopeFromBinding(b.Command)
	for _, mode := range []string{"winner", "missing-new-origin", "register-failed", "scope-failed"} {
		t.Run(mode, func(t *testing.T) {
			var statements []string
			sentinel := errors.New("storage failed")
			err := persistAdminRecoverySupersession(t.Context(), b, cp, grant, func(_ context.Context, sql string, args ...any) (int64, error) {
				statements = append(statements, sql)
				switch sql {
				case magicLinkScopeLockSQL:
					if mode == "scope-failed" {
						return 0, sentinel
					}
				case adminRecoveryRegisterScopeSQL:
					want := inputArgs(kernel.CapabilityReservationBinding{Command: b.Command, Plan: cp})
					want = append(want, string(b.Command.CommandID), b.Fingerprint[:], "7", string(b.Command.UserID), scope.digest[:])
					if !reflect.DeepEqual(args, want) {
						t.Fatal("winner CAS lost exact origin/grant metadata")
					}
					if mode == "missing-new-origin" {
						return 0, nil
					}
					if mode == "register-failed" {
						return 0, sentinel
					}
				case adminRecoverySupersedeSQL:
					if !reflect.DeepEqual(args, []any{string(b.Command.TenantID), string(b.Command.UserID), scope.digest[:], string(b.Command.CommandID)}) {
						t.Fatal("predecessor scope gained a reset/channel dimension")
					}
				default:
					t.Fatal("unexpected storage operation")
				}
				return 1, nil
			})
			if mode == "winner" {
				if err != nil || !reflect.DeepEqual(statements, []string{magicLinkScopeLockSQL, adminRecoveryRegisterScopeSQL, adminRecoverySupersedeSQL}) {
					t.Fatal("successor mutation order changed", err)
				}
			} else if err == nil || statements[len(statements)-1] == adminRecoverySupersedeSQL {
				t.Fatal("failed new-origin registration invalidated predecessors")
			}
		})
	}
}

func TestAdminRecoveryNativeConsumptionRetainsSupersessionFence(t *testing.T) {
	b := kernel.CapabilityReservationBinding{Plan: kernel.CapabilityPlan{Purpose: adminRecoverySupersessionPurpose}}
	for _, sql := range []string{reserveSQL, rebindSQL, executionLockSQL, applySQL, finalizeSQL} {
		if got := activeCapabilitySQL(sql, b); !strings.Contains(got, "superseded_by_command_id IS NULL") {
			t.Fatal("actual native reservation or consumption permits superseded recovery")
		}
	}
	// Native recovery deliberately reads durable old-command linkage unchanged.
	// Do not turn supersession into a fabricated consumed or committed outcome.
	if strings.Contains(statusSQL, "superseded_by_command_id") || strings.Contains(releaseSQL, "superseded_by_command_id") {
		t.Fatal("supersession hid original recovery or terminal-release evidence")
	}
	b.Plan.Purpose = "identity.mfa.complete"
	if activeCapabilitySQL(applySQL, b) != applySQL {
		t.Fatal("sibling MFA purpose acquired recovery-only mutation")
	}
}
