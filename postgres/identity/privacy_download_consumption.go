package identitycapability

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// PreparePrivacyExportDownloadConsumption authenticates one unused durable
// original for the exact self-user identity.privacy-export.download.native-v1
// v1 command. Its canonical record is the export ID. expected must come from
// independently authenticated native session/artifact custody, including the
// original capability ID, sealed manifest, publication generation, browser,
// origin, issuer/audience and window; never reconstruct it from proof claims.
// The root exact-claim authorizer checks all nine caveats and original metadata.
// The authoritative stored replay-key version, fingerprint and exclusive
// at-most-five-minute expiry are preserved, including after key rotation.
//
// This read-only preparation borrows the primary pool and proof. It makes one
// existing current-issued origin read and creates no transaction, reservation,
// consumption, signing, transfer, expiry renewal or archive I/O. It grants no
// current session, publication, identity, origin or policy authority. The native
// owner must recheck those authorities and atomically consume with all download
// effects through the existing participant in the sole protected Work.
//
// Immutable issuers permit concurrent calls bounded by PreparationTimeout and
// the earlier caller deadline. Invalid composition/expected metadata returns
// InvalidInput; absent, used, retired, superseded, foreign or expired proof
// returns Forbidden. Storage/verification uncertainty, invalid clock and panic
// return Unavailable. Cancellation stays typed, errors redact diagnostics and
// every failure returns a zero plan. Inputs must remain unchanged during calls.
func (i *Issuer) PreparePrivacyExportDownloadConsumption(ctx context.Context, pool *database.Pool, binding identity.CommandBinding, expected identity.PrivacyExportDownloadProofSpec, proof capability.Proof) (out kernel.CapabilityPlan, err error) {
	_, out, err = i.preparePrivacyDownloadConsumption(ctx, pool, binding, expected, proof, privacyDownloadOriginalExpected)
	return out, err
}

// PreparePrivacyExportDownloadConsumptionFromIssued is the native composition
// variant when original ID/window have not yet been loaded. expected must carry
// the independently authenticated manifest, publication generation, session
// ID/version and server-owned origin/issuer/audience; ID, IssuedAt and ExpiresAt
// must all be zero. No other expected field is populated from proof claims.
//
// The single existing current-issued read authenticates the original envelope
// and matches its retained capability ID, signed timestamps and payload digest.
// Only then are ID/window completed, and the root authorizer compares every
// independent expectation. The returned sensitive spec and plan retain original
// custody, not fresh authority. Current native session/artifact/policy checks and
// atomic one-use consumption remain mandatory. Ownership, lifetime, concurrency,
// no-mutation and redacted error contracts match the strict preparer. Every
// failure returns both zero spec and zero plan; proof custody is never moved.
func (i *Issuer) PreparePrivacyExportDownloadConsumptionFromIssued(ctx context.Context, pool *database.Pool, binding identity.CommandBinding, expected identity.PrivacyExportDownloadProofSpec, proof capability.Proof) (identity.PrivacyExportDownloadProofSpec, kernel.CapabilityPlan, error) {
	return i.preparePrivacyDownloadConsumption(ctx, pool, binding, expected, proof, privacyDownloadOriginalIssued)
}

type privacyDownloadOriginalSource uint8

const (
	privacyDownloadOriginalExpected privacyDownloadOriginalSource = iota
	privacyDownloadOriginalIssued
)

func (i *Issuer) preparePrivacyDownloadConsumption(ctx context.Context, pool *database.Pool, binding identity.CommandBinding, expected identity.PrivacyExportDownloadProofSpec, proof capability.Proof, originalSource privacyDownloadOriginalSource) (completed identity.PrivacyExportDownloadProofSpec, out kernel.CapabilityPlan, err error) {
	if i == nil || i.service == nil || ctx == nil || pool == nil || pool.Raw() == nil {
		return completed, out, invalid()
	}
	if expected.Issuer != i.issuer || expected.Audience != i.audience || !privacyDownloadConsumptionBinding(binding, expected.Manifest) {
		return completed, out, invalid()
	}
	var want capability.Payload
	switch originalSource {
	case privacyDownloadOriginalExpected:
		want, err = identity.BuildPrivacyExportDownloadProofPayload(expected)
		if err != nil || !privacyDownloadPayloadProfile(want) {
			return completed, out, invalid()
		}
	case privacyDownloadOriginalIssued:
		if expected.ID != "" || !expected.IssuedAt.IsZero() || !expected.ExpiresAt.IsZero() || expected.PublicationGeneration == 0 || expected.SessionVersion == 0 || !issuerText(expected.SessionID) || !privacyDownloadOrigin(expected.Origin) || !privacyDownloadIssuer(expected.Issuer) || !issuerText(expected.Audience) {
			return completed, out, invalid()
		}
	default:
		return completed, out, invalid()
	}
	ctx, cancel := context.WithTimeout(ctx, i.timeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			err = issuerFailure(ctx)
		}
		if contextErr := issuerContext(ctx); contextErr != nil {
			err = contextErr
		}
		if err != nil {
			completed = identity.PrivacyExportDownloadProofSpec{}
			out = kernel.CapabilityPlan{}
		}
	}()
	grant, _, replayVersion, err := i.ValidateIssuedProof(ctx, pool, proof, privacyDownloadPurpose)
	if err != nil {
		return completed, out, err
	}
	if originalSource == privacyDownloadOriginalIssued {
		// The reader's exact capability-ID predicate, stored timestamp equality,
		// envelope fingerprint and canonical payload digest authenticate these
		// original fields. No session/artifact/server expectation comes from it.
		original := grant.Payload()
		expected.ID, expected.IssuedAt, expected.ExpiresAt = original.ID, original.IssuedAt, original.ExpiresAt
		want, err = identity.BuildPrivacyExportDownloadProofPayload(expected)
		if err != nil || !privacyDownloadPayloadProfile(want) {
			return completed, out, identity.ForbiddenError{}
		}
	}
	if identity.AuthorizePrivacyExportDownloadProof(expected, grant) != nil {
		return completed, out, identity.ForbiddenError{}
	}
	now := i.clock()
	if now.IsZero() {
		return completed, out, identity.UnavailableError{}
	}
	// The general verifier admits configured skew; the native download contract
	// retains its exact original exclusive window instead of extending authority.
	if now.Before(want.NotBefore) || !now.Before(want.ExpiresAt) {
		return completed, out, identity.ForbiddenError{}
	}
	// This is a consumption command, not the original issuer binding. The
	// existing reader already authenticated provenance; derive only replay
	// metadata after the root's independent exact-claim comparison succeeds.
	out, err = i.grantReplayPlan(grant, replayVersion)
	if err != nil {
		return completed, kernel.CapabilityPlan{}, identity.ForbiddenError{}
	}
	return expected, out, nil
}

func privacyDownloadConsumptionBinding(b identity.CommandBinding, manifest identity.PrivacyExportSealedManifestV1) bool {
	op := identity.FeatureOperation{Owner: "identity/postgres", OperationID: string(privacyDownloadPurpose), SchemaID: "identity.privacy-export.download.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	if !manifest.Valid() || b.ValidateFor(op) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) || b.AnonymousFlowID != "" {
		return false
	}
	for _, value := range []string{string(b.TenantID), string(b.UserID), b.RecordID} {
		if _, err := identity.ParseCommandID(value); err != nil {
			return false
		}
	}
	expected := manifest.Record()
	return expected.TenantID == b.TenantID && expected.SubjectID == b.UserID && string(expected.ExportID) == b.RecordID
}
