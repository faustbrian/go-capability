package identitycapability

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

type privacyDownloadConsumptionPreparer interface {
	PreparePrivacyExportDownloadConsumption(context.Context, *database.Pool, identity.CommandBinding, identity.PrivacyExportDownloadProofSpec, capability.Proof) (kernel.CapabilityPlan, error)
}

type privacyDownloadIssuedConsumptionPreparer interface {
	PreparePrivacyExportDownloadConsumptionFromIssued(context.Context, *database.Pool, identity.CommandBinding, identity.PrivacyExportDownloadProofSpec, capability.Proof) (identity.PrivacyExportDownloadProofSpec, kernel.CapabilityPlan, error)
}

func TestPrivacyDownloadConsumptionFromIssuedAPIRequiresExplicitNativeCustody(t *testing.T) {
	fixture := privacyDownloadConsumptionFixture(t)
	if _, ok := any(fixture.issuer).(privacyDownloadIssuedConsumptionPreparer); !ok {
		t.Fatal("native original-field completion from one current-issued read is unavailable")
	}
}

func preparePrivacyDownloadConsumptionFromIssued(t testing.TB, i *Issuer, ctx context.Context, pool *database.Pool, b identity.CommandBinding, expected identity.PrivacyExportDownloadProofSpec, proof capability.Proof) (identity.PrivacyExportDownloadProofSpec, kernel.CapabilityPlan, error) {
	t.Helper()
	native, ok := any(i).(privacyDownloadIssuedConsumptionPreparer)
	if !ok {
		t.Fatal("native original-field completion from one current-issued read is unavailable")
	}
	return native.PreparePrivacyExportDownloadConsumptionFromIssued(ctx, pool, b, expected, proof)
}

type privacyDownloadConsumptionCase struct {
	issuer                *Issuer
	config                IssuerConfig
	issuance, consumption identity.CommandBinding
	expected              identity.PrivacyExportDownloadProofSpec
	payload               capability.Payload
}

// Every expected claim comes from independently sealed metadata, not from the
// presented proof. This fixture proves only metadata construction, never actual
// primary admission, publication, current session or stored archive authority.
func privacyDownloadConsumptionFixture(t testing.TB) privacyDownloadConsumptionCase {
	t.Helper()
	i, config, issuance, initial := privacyDownloadFixture(t)
	issuance.TenantID, issuance.UserID = "AQEBAQEBAQEBAQEBAQEBAQ", "AgICAgICAgICAgICAgICAg"
	issuance.ActorID = identity.ActorID(issuance.UserID)
	now := config.Crypto.Clock()
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{33})
	if err != nil {
		t.Fatal(err)
	}
	cut := identity.PrivacyExportSnapshotSpecV1{
		ExportID: identity.PrivacyExportJobID(issuance.RecordID), TenantID: issuance.TenantID, SubjectID: issuance.UserID,
		CommandID: issuance.CommandID, IdentityVersion: 1, PrivacyEpoch: 2, LifecycleSequence: 1,
		RequestedAtMicroseconds: now.Add(-time.Hour).UnixMicro(),
	}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		cut.Cuts = append(cut.Cuts, identity.PrivacyExportContributorCutV1{ContributorID: owner, ProjectionID: identity.PrivacyExportSubjectJournalV1, CheckpointPosition: 1})
	}
	snapshot, err := key.SealSnapshotV1(cut)
	if err != nil {
		t.Fatal("construct independent snapshot evidence", err)
	}
	receipt := identity.PrivacyExportRequestReceipt{
		Status: identity.PrivacyExportQueued, Snapshot: snapshot.Record(), ExpectedAuthorityVersion: 1,
		ExpectedPrivacyEpoch: 1, MaximumBytes: 1 << 20, ArtifactTTL: time.Hour,
		IntentDigest: sha256.Sum256([]byte("independent retained export admission")),
	}
	artifact := identity.PrivacyExportSealedManifestSpecV1{
		ArchiveDigest: sha256.Sum256([]byte("canonical archive")), ArchiveByteLength: 1024,
		EncryptionEnvelopeVersion: 1, EncryptionKeyVersion: 1,
		ObjectReferenceDigest: sha256.Sum256([]byte("retained opaque object reference")),
		CreatedAtMicroseconds: now.Add(-time.Minute).UnixMicro(),
		ExpiresAtMicroseconds: now.Add(59 * time.Minute).UnixMicro(),
	}
	for _, owner := range receipt.Snapshot.Contributors {
		artifact.Fragments = append(artifact.Fragments, identity.PrivacyExportFragmentV1{
			ExportID: cut.ExportID, TenantID: cut.TenantID, SubjectID: cut.SubjectID, CommandID: cut.CommandID,
			PrivacyEpoch: cut.PrivacyEpoch, EvidenceKeyVersion: receipt.Snapshot.EvidenceKeyVersion, SnapshotDigest: receipt.Snapshot.Digest,
			ContributorID: owner.ContributorID, ContractMajor: owner.ContractMajor, ContractMinor: owner.ContractMinor,
			ProjectionID: owner.ProjectionID, ScopeKeyDigest: owner.ScopeKeyDigest,
			RequestedCheckpoint: owner.Checkpoint, ObservedCheckpoint: owner.Checkpoint,
			SchemaMajor: 1, Classification: identity.PrivacyExportFragmentNotApplicable, ContentDigest: sha256.Sum256(nil),
		})
	}
	manifest, err := key.SealExportManifestV1(receipt, artifact)
	if err != nil {
		t.Fatal("construct independent sealed artifact evidence", err)
	}
	expected := identity.PrivacyExportDownloadProofSpec{
		Manifest: manifest, PublicationGeneration: 7, SessionID: "AwMDAwMDAwMDAwMDAwMDAw", SessionVersion: 3,
		Origin: "https://Portal.Example:8443", Issuer: config.Crypto.Issuer, Audience: config.Audience, ID: initial.ID,
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	payload, err := identity.BuildPrivacyExportDownloadProofPayload(expected)
	if err != nil {
		t.Fatal("construct independent complete download claims", err)
	}
	consumption := issuance
	consumption.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	consumption.OperationID, consumption.SchemaID = "identity.privacy-export.download", "identity.privacy-export.download.native-v1"
	consumption.CorrelationID = string(consumption.CommandID)
	return privacyDownloadConsumptionCase{issuer: i, config: config, issuance: issuance, consumption: consumption, expected: expected, payload: payload}
}

func preparePrivacyDownloadConsumption(t testing.TB, i *Issuer, ctx context.Context, pool *database.Pool, b identity.CommandBinding, expected identity.PrivacyExportDownloadProofSpec, proof capability.Proof) (kernel.CapabilityPlan, error) {
	t.Helper()
	native, ok := any(i).(privacyDownloadConsumptionPreparer)
	if !ok {
		t.Fatal("exact native privacy-download consumption preparation is unavailable")
	}
	return native.PreparePrivacyExportDownloadConsumption(ctx, pool, b, expected, proof)
}

func TestPrivacyDownloadConsumptionAPIRequiresOwnedComposition(t *testing.T) {
	fixture := privacyDownloadConsumptionFixture(t)
	if _, ok := any(fixture.issuer).(privacyDownloadConsumptionPreparer); !ok {
		t.Fatal("exact native privacy-download consumption preparation is unavailable")
	}
	for name, input := range map[string]struct {
		issuer *Issuer
		ctx    context.Context
		pool   *database.Pool
	}{
		"missing pool":    {fixture.issuer, t.Context(), nil},
		"zero pool":       {fixture.issuer, t.Context(), &database.Pool{}},
		"missing issuer":  {nil, t.Context(), nil},
		"missing context": {fixture.issuer, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := preparePrivacyDownloadConsumption(t, input.issuer, input.ctx, input.pool, fixture.consumption, fixture.expected, capability.Proof{})
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || out != (kernel.CapabilityPlan{}) {
				t.Fatal("unowned consumption composition was admitted or retained metadata", err)
			}
		})
	}
}
