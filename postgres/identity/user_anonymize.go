package identitycapability

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// userAnonymizeConsumer is the frozen v1 anonymization consumer ID of this
// store (LIFECYCLE_CONSUMERS.md identity_anonymize row, capability/postgres).
const userAnonymizeConsumer = "capability/postgres"

// ErrUserAnonymizeCheckpointAbsent means no completed checkpoint is retained
// for the exact scope; it proves neither absence nor revoked grants.
var ErrUserAnonymizeCheckpointAbsent = errors.New("capability/postgres: anonymization checkpoint absent")

// ErrUserAnonymizeOutcomeUnknown requires Status or an exact retry before the
// attempted batch is treated as committed or rolled back.
var ErrUserAnonymizeOutcomeUnknown = errors.New("capability/postgres: anonymization outcome unknown")

// UserAnonymizeState is this consumer's result, not account closure.
type UserAnonymizeState string

const (
	// UserAnonymizeApplied carries the original durable checkpoint: at least
	// one usable grant was revoked.
	UserAnonymizeApplied UserAnonymizeState = "applied"
	// UserAnonymizeNotApplicable means the consumer revoked nothing: the
	// target held no usable grant.
	UserAnonymizeNotApplicable UserAnonymizeState = "not-applicable"
	// UserAnonymizePending retains unfinished revocation batches.
	UserAnonymizePending UserAnonymizeState = "pending"
	// UserAnonymizeOutcomeUnknown never carries an acknowledgement.
	UserAnonymizeOutcomeUnknown UserAnonymizeState = "outcome-unknown"
)

// UserAnonymizeResult exposes evidence only after a known commit.
type UserAnonymizeResult struct {
	State           UserAnonymizeState
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// Format withholds the acknowledgement.
func (UserAnonymizeResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("identitycapability.UserAnonymizeResult(redacted)"))
}

// UserAnonymizeConfig is trusted composition input. The frozen manifest must
// select this exact contract and retention revision. Keep original evidence
// keys while their checkpoints remain readable. MaximumDuration is 1ms..5s.
type UserAnonymizeConfig struct {
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// Format withholds evidence keys.
func (UserAnonymizeConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("identitycapability.UserAnonymizeConfig(redacted)"))
}

// UserAnonymizeContributor is the capability/postgres consumer of identity
// anonymization on the same primary as the issuer. It owns no background work;
// the native identity admission lock serializes each subject.
//
// The one-use ledger holds only pseudonymous identifiers and digests, kept as
// replay evidence that must never be dropped, so nothing is erased. Instead
// every still-usable grant of the user (unused, issued or reserved) is revoked,
// as identifier removal retires verification grants: a consume racing the
// revocation fails at finalization and its release keeps the grant revoked.
// Revocation erases nothing, so a legal hold does not defer it. Grants with no
// subject belong to anonymous flows and are not attributable to the user.
type UserAnonymizeContributor struct {
	pool              *database.Pool
	maximumDuration   time.Duration
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	commit            func(context.Context, pgx.Tx) error
}

// NewUserAnonymizeContributor copies the immutable contract and key selection
// without I/O. Install UserAnonymizeMigrationSource after the one-use ledger
// and the kernel anonymization-cascade schemas before enabling it.
func NewUserAnonymizeContributor(pool *database.Pool, config UserAnonymizeConfig) (*UserAnonymizeContributor, error) {
	invalidConfig := identity.InvalidInputError{Field: "capability_user_anonymize"}
	if pool == nil || pool.Raw() == nil || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second ||
		config.ConsumerContract.Version == 0 || config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 ||
		config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
		return nil, invalidConfig
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, invalidConfig
		}
		// A sealed inert sample proves the map key is the key's real version
		// without exposing key material.
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
			CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: userAnonymizeConsumer, ContractVersion: 1,
			EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1,
			Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationDependencyUnavailable,
		}, key)
		if err != nil || sample.Record().EvidenceKeyVersion != version {
			return nil, invalidConfig
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, invalidConfig
	}
	return &UserAnonymizeContributor{pool: pool, maximumDuration: config.MaximumDuration,
		selection:         kernel.UserAnonymizeConsumerSelection{ID: userAnonymizeConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys,
		commit: func(ctx context.Context, tx pgx.Tx) error { return tx.Commit(ctx) }}, nil
}

// Contribute revokes at most limit (1..1024) of the admitted target's usable
// grants. Every call locks the actual pending native admission. Partial work
// commits only progress; the final batch and the sole capability/postgres
// acknowledgement commit in the same transaction. Exact retries while the
// cascade is pending return the original authenticated evidence; once the
// kernel settles the cascade its admission refuses, so read the retained
// acknowledgement with Status instead. An unknown commit discloses no
// acknowledgement and requires reconciliation.
func (s *UserAnonymizeContributor) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	if s == nil || s.pool == nil || !validUserAnonymizeScope(ctx, scope) || limit < 1 || limit > 1024 {
		return zero, identity.InvalidInputError{Field: "capability_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, userAnonymizeFailure(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- bounded rollback must release this owned transaction after caller cancellation
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	result, err := s.stage(call, tx, scope, limit)
	if err != nil {
		return zero, err
	}
	if err := s.commit(call, tx); err != nil || call.Err() != nil {
		return UserAnonymizeResult{State: UserAnonymizeOutcomeUnknown}, ErrUserAnonymizeOutcomeUnknown
	}
	return result, nil
}

func validUserAnonymizeScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (s *UserAnonymizeContributor) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, s.selection)
	if err != nil {
		return zero, err
	}
	prior, err := s.read(ctx, tx, scope)
	if err == nil {
		return completedUserAnonymizeResult(prior), nil
	}
	if !errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		return zero, err
	}
	progress, err := s.lockProgress(ctx, tx, scope, admission)
	if err != nil {
		return zero, err
	}
	tag, err := tx.Exec(ctx, revokeUserAnonymizeGrantsSQL, string(scope.TenantID), string(scope.UserID), int64(limit))
	if err != nil || tag.RowsAffected() < 0 || tag.RowsAffected() > int64(limit) {
		return zero, userAnonymizeFailure(ctx)
	}
	if changed := tag.RowsAffected(); changed != 0 {
		tag, err := tx.Exec(ctx, advanceUserAnonymizeSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
			strconv.FormatUint(progress.revoked, 10), strconv.FormatInt(changed, 10))
		if err != nil || tag.RowsAffected() != 1 {
			return zero, userAnonymizeFailure(ctx)
		}
		progress.revoked += uint64(changed) // #nosec G115 -- the revocation bounds changed to 1..limit (at most 1024).
	}
	var remaining bool
	if err := tx.QueryRow(ctx, userAnonymizeRemainingSQL, string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	if remaining {
		return UserAnonymizeResult{State: UserAnonymizePending}, nil
	}
	return s.complete(ctx, tx, scope, admission, progress)
}

// userAnonymizeProgress counts grants this owner revoked; the consumer
// applied anything only when it revoked at least one.
type userAnonymizeProgress struct {
	revoked uint64
}

func (s *UserAnonymizeContributor) lockProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission) (userAnonymizeProgress, error) {
	var progress userAnonymizeProgress
	var revoked string
	err := tx.QueryRow(ctx, lockUserAnonymizeProgressSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), string(admission.CommandID), admission.ManifestVersion, strconv.FormatUint(admission.PrivacyEpoch, 10)).Scan(&revoked)
	if err == nil {
		progress.revoked, err = strconv.ParseUint(revoked, 10, 64)
		if err != nil || progress.revoked == math.MaxUint64 {
			return userAnonymizeProgress{}, identity.UnavailableError{}
		}
		return progress, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return progress, userAnonymizeFailure(ctx)
	}
	if _, err := tx.Exec(ctx, insertUserAnonymizeProgressSQL, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		admission.ManifestVersion, string(admission.CommandID), strconv.FormatUint(admission.PrivacyEpoch, 10)); err != nil {
		return userAnonymizeProgress{}, userAnonymizeFailure(ctx)
	}
	return progress, nil
}

func (s *UserAnonymizeContributor) complete(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, progress userAnonymizeProgress) (UserAnonymizeResult, error) {
	var zero UserAnonymizeResult
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.date_trunc('microseconds',pg_catalog.clock_timestamp())`).Scan(&now); err != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	status := identity.LifecycleAcknowledgementApplied
	if progress.revoked == 0 {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	checkpoint := progress.revoked + 1
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: userAnonymizeConsumer, ContractVersion: s.selection.Contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: checkpoint, MutationVersion: checkpoint, Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, s.keys[s.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != s.currentKeyVersion || now.IsZero() || now.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	tag, err := tx.Exec(ctx, completeUserAnonymizeSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(status), now.UTC(), int64(s.currentKeyVersion), wire)
	if err != nil || tag.RowsAffected() != 1 || ctx.Err() != nil {
		return zero, userAnonymizeFailure(ctx)
	}
	return completedUserAnonymizeResult(ack), nil
}

func completedUserAnonymizeResult(ack identity.LifecycleAcknowledgementV1) UserAnonymizeResult {
	return UserAnonymizeResult{State: UserAnonymizeState(ack.Record().Status), Acknowledgement: ack}
}

// Status authenticates completed historical evidence against its original
// retained key and frozen native admission, before and after the kernel
// settles the cascade; it is the read after settlement. It performs no
// mutation and grants no current authority; partial work has no usable
// checkpoint.
func (s *UserAnonymizeContributor) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || !validUserAnonymizeScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "capability_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	return s.read(call, s.pool.Raw(), scope)
}

// ReadUserAnonymizeCapabilityCompletion authenticates the retained checkpoint
// for the exact original scope inside the caller's transaction. The trusted
// identity owner must use the same primary, hold the original pending
// admission lock and own the transaction's complete lifetime; this method
// never begins, commits, rolls back or retains it.
// ErrUserAnonymizeCheckpointAbsent proves neither absent nor revoked grants;
// here it is wrapped in kernel.ErrUserAnonymizeCompletionPending so callers
// retry.
func (s *UserAnonymizeContributor) ReadUserAnonymizeCapabilityCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if s == nil || s.pool == nil || tx == nil || !validUserAnonymizeScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "capability_user_anonymize_scope"}
	}
	call, cancel := context.WithTimeout(ctx, s.maximumDuration)
	defer cancel()
	if err := call.Err(); err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	ack, err := s.read(call, tx, scope)
	if errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		return identity.LifecycleAcknowledgementV1{}, fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return ack, err
}

type userAnonymizeReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *UserAnonymizeContributor) read(ctx context.Context, reader userAnonymizeReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, contractFingerprint, commandKey []byte
	var commandID, manifest, status, revoked, event string
	var keyVersion, contractVersion int64
	var eventSchema uint16
	var occurred time.Time
	err := reader.QueryRow(ctx, readUserAnonymizeCheckpointSQL, string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(scope.UserID), strconv.FormatUint(s.selection.RetentionPolicyVersion, 10)).Scan(
		&wire, &occurred, &keyVersion, &status, &revoked, &commandID, &manifest, &commandKey, &event, &eventSchema, &contractVersion, &contractFingerprint)
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrUserAnonymizeCheckpointAbsent
	}
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	count, countErr := strconv.ParseUint(revoked, 10, 64)
	command, commandErr := identity.ParseCommandID(commandID)
	if countErr != nil || count == math.MaxUint64 || commandErr != nil ||
		string(command) != base64.RawURLEncoding.EncodeToString(commandKey) || manifest != "identity-lifecycle-consumers-v1" ||
		keyVersion <= 0 || keyVersion > math.MaxUint32 || contractVersion != int64(s.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(contractFingerprint, s.selection.Contract.Fingerprint[:]) != 1 || eventSchema != 1 || occurred.IsZero() || occurred.Nanosecond()%1000 != 0 {
		return zero, identity.UnavailableError{}
	}
	key, retained := s.keys[uint32(keyVersion)]
	if !retained {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	want := identity.LifecycleAcknowledgementApplied
	if count == 0 {
		want = identity.LifecycleAcknowledgementNotApplicable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != userAnonymizeConsumer || r.ContractVersion != s.selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != eventSchema || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != count+1 || r.MutationVersion != count+1 || r.Status != want || status != string(want) || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

func userAnonymizeFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return identity.UnavailableError{}
}

// userAnonymizeUsable selects the user's grants that can still be consumed.
const userAnonymizeUsable = `g.tenant_id=$1 AND g.subject_id=$2 AND g.uses=0 AND g.state IN ('issued','reserved')`

const userAnonymizeRemainingSQL = `SELECT EXISTS(SELECT 1 FROM public.capability_identity_one_use g WHERE ` + userAnonymizeUsable + `)`

// Revocation keeps every replay, origin and reservation field; a reserved
// grant's racing consume then fails at finalization and its release keeps it
// revoked.
const revokeUserAnonymizeGrantsSQL = `UPDATE public.capability_identity_one_use SET state='revoked'
 WHERE (tenant_id,purpose,replay_key_version,replay_digest) IN (
 SELECT g.tenant_id,g.purpose,g.replay_key_version,g.replay_digest FROM public.capability_identity_one_use g WHERE ` + userAnonymizeUsable + `
 ORDER BY g.purpose,g.replay_key_version,g.replay_digest LIMIT $3 FOR UPDATE)
 AND uses=0 AND state IN ('issued','reserved')`

const lockUserAnonymizeProgressSQL = `SELECT revoked::text FROM public.capability_identity_user_anonymizations
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND user_id=$4 AND command_id=$5 AND manifest_version=$6
 AND privacy_epoch=$7::text::numeric AND state='pending' FOR UPDATE`

const insertUserAnonymizeProgressSQL = `INSERT INTO public.capability_identity_user_anonymizations(tenant_id,user_id,cascade_id,generation,manifest_version,command_id,privacy_epoch,state)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7::text::numeric,'pending')`

const advanceUserAnonymizeSQL = `UPDATE public.capability_identity_user_anonymizations SET revoked=revoked+$5::text::numeric
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND revoked=$4::text::numeric AND state='pending'`

const completeUserAnonymizeSQL = `UPDATE public.capability_identity_user_anonymizations SET state=$4,occurred_at=$5,key_version=$6,acknowledgement=$7
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' AND acknowledgement IS NULL`

const readUserAnonymizeCheckpointSQL = `SELECT a.acknowledgement,a.occurred_at,a.key_version,a.state,a.revoked::text,a.command_id,a.manifest_version,
 c.command_key,c.trigger_event_id,c.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM public.capability_identity_user_anonymizations a
 JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation,consumer_id)
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.tenant_id,c.operation,c.command_key)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.user_id=$4 AND c.user_id=a.user_id
 AND c.retention_policy_version=$5::text::numeric AND a.consumer_id='capability/postgres' AND a.acknowledgement IS NOT NULL
 AND a.manifest_version=c.manifest_version AND a.privacy_epoch=c.privacy_epoch AND j.state='committed'`
