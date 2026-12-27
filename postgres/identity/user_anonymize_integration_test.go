//go:build integration

package identitycapability

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Every still-usable grant of the anonymized user is revoked in bounded
// batches, even under a legal hold; consumed history, other users and
// anonymous grants are untouched, and the sole acknowledgement is durable,
// replayable and immutable.
func TestUserAnonymizeRevokesUsableGrantsAndAcknowledgesOnce(t *testing.T) {
	ctx, pool := userAnonymizeDatabase(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, sql, args...); err != nil {
			t.Fatal(sql, err)
		}
	}
	exec(`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-a','active',1),('tenant-a','neighbor','active',1),('tenant-a','empty-user','active',1)`)
	for i, grant := range []struct{ subject, state string }{
		{"user-a", "issued"}, {"user-a", "issued"}, {"user-a", "reserved"}, {"user-a", "finalized"}, {"user-a", "revoked"},
		{"neighbor", "issued"}, {"", "issued"},
	} {
		seedUserAnonymizeGrant(t, ctx, pool, byte(i+1), grant.subject, grant.state)
	}
	before := userAnonymizeGrants(t, ctx, pool)
	config := userAnonymizeTestConfig(t)
	worker, err := NewUserAnonymizeContributor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	// The admission carries a lawful hold; revocation erases nothing and
	// proceeds under it.
	scope := seedUserAnonymizeAdmission(t, ctx, pool, "user-a", config)
	var result UserAnonymizeResult
	calls := 0
	for result.State != UserAnonymizeApplied {
		if calls++; calls > 8 {
			t.Fatal("revocation did not converge", result.State)
		}
		result, err = worker.Contribute(ctx, scope, 1)
		if err != nil || (result.State != UserAnonymizePending && result.State != UserAnonymizeApplied) {
			t.Fatal("bounded revocation batch", result.State, err)
		}
		if result.State == UserAnonymizePending && result.Acknowledgement.Valid() {
			t.Fatal("partial revocation disclosed an acknowledgement")
		}
	}
	if calls != 3 {
		t.Fatal("one grant per batch must take three batches", calls)
	}
	after := userAnonymizeGrants(t, ctx, pool)
	for key, state := range before {
		want := state
		if strings.HasPrefix(key, "user-a/") && (state == "issued" || state == "reserved") {
			want = "revoked"
		}
		if after[key] != want {
			t.Fatal("grant state after anonymization", key, state, after[key])
		}
	}
	record := result.Acknowledgement.Record()
	if record.ConsumerID != "capability/postgres" || record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 4 {
		t.Fatal("acknowledgement shape", record.ConsumerID, record.Status, record.CheckpointVersion)
	}
	wire, _ := result.Acknowledgement.MarshalBinary()
	replay, err := worker.Contribute(ctx, scope, 1)
	replayWire, _ := replay.Acknowledgement.MarshalBinary()
	if err != nil || replay.State != UserAnonymizeApplied || !bytes.Equal(wire, replayWire) {
		t.Fatal("retry did not return the original acknowledgement", err)
	}
	status, err := worker.Status(ctx, scope)
	statusWire, _ := status.MarshalBinary()
	if err != nil || !bytes.Equal(wire, statusWire) {
		t.Fatal("status did not authenticate the original acknowledgement", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, err := worker.ReadUserAnonymizeCapabilityCompletion(ctx, tx, scope)
	readWire, _ := read.MarshalBinary()
	_ = tx.Rollback(ctx)
	if err != nil || !bytes.Equal(wire, readWire) {
		t.Fatal("completion source did not read the original acknowledgement", err)
	}
	foreign := scope
	foreign.UserID = "neighbor"
	if _, err := worker.Status(ctx, foreign); !errors.Is(err, ErrUserAnonymizeCheckpointAbsent) {
		t.Fatal("a foreign scope read another checkpoint", err)
	}
	for _, mutation := range []string{
		`UPDATE public.capability_identity_user_anonymizations SET revoked=revoked+1`,
		`DELETE FROM public.capability_identity_user_anonymizations`,
	} {
		if _, err := pool.Raw().Exec(ctx, mutation); err == nil || !strings.Contains(err.Error(), "immutable") {
			t.Fatal("a completed checkpoint was rewritten", mutation, err)
		}
	}

	// A user without usable grants is not applicable, in one call.
	empty := seedUserAnonymizeAdmission(t, ctx, pool, "empty-user", config)
	nothing, err := worker.Contribute(ctx, empty, 16)
	if err != nil || nothing.State != UserAnonymizeNotApplicable || nothing.Acknowledgement.Record().CheckpointVersion != 1 {
		t.Fatal("a user without grants must be not applicable", nothing.State, err)
	}
	pending, err := worker.ReadUserAnonymizeCapabilityCompletion(ctx, mustBegin(t, ctx, pool), foreign)
	if !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) || pending.Valid() {
		t.Fatal("an absent checkpoint must read as completion pending", err)
	}
}

func mustBegin(t *testing.T, ctx context.Context, pool *database.Pool) pgx.Tx {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

func userAnonymizeTestConfig(t *testing.T) UserAnonymizeConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	return UserAnonymizeConfig{MaximumDuration: 3 * time.Second,
		ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{27}}, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
}

// userAnonymizeDatabase owns a disposable database with the kernel
// anonymization cascade, the one-use ledger and this consumer's migrations.
func userAnonymizeDatabase(t *testing.T) (context.Context, *database.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	config := IdentityTestPostgresConfig(t)
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		_ = admin.Close(cleanup)
	})
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "capability_anonymize_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: config.ConnString(), MaxConns: 4, Configure: func(native *database.PoolConfig) error {
		native.ConnConfig.Database = name
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		_ = pool.Close(cleanup)
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted+" WITH (FORCE)"); err != nil {
			t.Error("drop disposable anonymization database", err)
		}
	})
	base, err := (kernel.MigrationSource{}).Load(ctx)
	if err != nil || len(base) == 0 {
		t.Fatal("kernel base history", err)
	}
	v := base[len(base)-1].Version()
	status := kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: v + 1}
	privacy := kernel.PrivacyExportMigrationSource{Base: status, Version: v + 2}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: v + 3, ValidationVersion: v + 4}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: v + 5}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var steps []migrations.Migration
	steps = append(steps, history...)
	for _, file := range []string{"001_identity_one_use.sql", "002_original_issuance.sql"} {
		contents, err := fs.ReadFile(Migrations(), file)
		if err != nil {
			t.Fatal(err)
		}
		step, err := migrations.NewMigration(migrations.Version(9000+len(steps)), "capability_"+strings.TrimSuffix(file, ".sql"), migrations.TransactionModeDefault, strings.Split(string(contents), "-- +migrations Down")[0], "")
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, step)
	}
	consumer, err := (UserAnonymizeMigrationSource{CheckpointVersion: 9600, SubjectIndexVersion: 9601}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	steps = append(steps, consumer...)
	for _, step := range steps {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install", step.Name(), err)
		}
	}
	return ctx, pool
}

// seedUserAnonymizeGrant stores one grant with its signed origin group; an
// empty subject is an anonymous flow's grant with no origin.
func seedUserAnonymizeGrant(t *testing.T, ctx context.Context, pool *database.Pool, n byte, subject, state string) {
	t.Helper()
	digest := bytes.Repeat([]byte{n}, 32)
	uses, command := 0, any(nil)
	if state == "reserved" || state == "finalized" {
		command = "AQEBAQEBAQEBAQEBAQEBAQ"
	}
	if state == "finalized" {
		uses = 1
	}
	var generation, fingerprint any
	if command != nil {
		generation, fingerprint = "1", digest
	}
	var origin, originFingerprint, originGeneration, signedSubject, keyID any
	if subject != "" {
		origin, originFingerprint, originGeneration, signedSubject, keyID = "AgICAgICAgICAgICAgICAg", digest, "1", subject, "key-1"
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,uses,state,command_id,command_fingerprint,generation,
 origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at)
 VALUES('tenant-a','identity.test.consume',1,$1,$2,$1,date_trunc('second',clock_timestamp())+interval '1 hour',1,$3,$4,$5,$6,$7::numeric,
 $8,$9,$10::numeric,$11,CASE WHEN $11::text IS NULL THEN NULL ELSE date_trunc('second',clock_timestamp()) END,CASE WHEN $11::text IS NULL THEN NULL ELSE date_trunc('second',clock_timestamp()) END,$12,CASE WHEN $11::text IS NULL THEN NULL ELSE $1::bytea END,CASE WHEN $11::text IS NULL THEN NULL ELSE clock_timestamp() END)`,
		digest, hex.EncodeToString(digest), uses, state, command, fingerprint, generation, origin, originFingerprint, originGeneration, signedSubject, keyID); err != nil {
		t.Fatal("seed grant", subject, state, err)
	}
}

// userAnonymizeGrants maps subject/capability to state.
func userAnonymizeGrants(t *testing.T, ctx context.Context, pool *database.Pool) map[string]string {
	t.Helper()
	rows, err := pool.Raw().Query(ctx, `SELECT COALESCE(subject_id,'anonymous'),capability_id,state FROM public.capability_identity_one_use`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var subject, id, state string
		if err := rows.Scan(&subject, &id, &state); err != nil {
			t.Fatal(err)
		}
		out[subject+"/"+id] = state
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// seedUserAnonymizeAdmission records a committed anonymization command, a
// held pending cascade and this consumer's frozen row; only lifecycle
// admission is fixture-owned.
func seedUserAnonymizeAdmission(t *testing.T, ctx context.Context, pool *database.Pool, user string, config UserAnonymizeConfig) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(id))
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	owner := make([]byte, 16)
	if _, err := rand.Read(owner); err != nil {
		t.Fatal(err)
	}
	event := sha256.Sum256([]byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id)))
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,'tenant-a','identity.user.anonymize',decode(repeat('07',32),'hex'),1,'\x01'::bytea)`, []any{command}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($1,'tenant-a','identity.user.anonymize','committed',1,1,$2,transaction_timestamp(),transaction_timestamp(),transaction_timestamp(),transaction_timestamp(),1,'committed','\x01'::bytea,transaction_timestamp())`, []any{command, owner}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true
 WHERE tenant_id='tenant-a' AND user_id=$1`, []any{user}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$2,1,user_id,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',$4,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$5,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id='tenant-a' AND user_id=$1`, []any{user, string(cascade), command, config.ConsumerContract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES('tenant-a',$1,1,0,'capability/postgres',1,$2)`, []any{string(cascade), config.ConsumerContract.Fingerprint[:]}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed the exact primary lifecycle admission", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user), CascadeID: cascade, Generation: 1}
}
