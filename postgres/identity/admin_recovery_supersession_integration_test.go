//go:build integration

package identitycapability

import (
	"context"
	"errors"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpostgres "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// adminRecoverySupersessionDatabase is the migration fixture for a future real
// MFA-owner issuance test. It returns the very same disposable database/pool
// used by the default history and selected upgrade, not a second schema.
// It supplies no approval, feature contributor, Work, grant or issuance bypass.
func adminRecoverySupersessionDatabase(t *testing.T) (*pgx.Conn, *database.Pool) {
	t.Helper()
	conn, pool := privacyDownloadDatabase(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	db := stdlib.OpenDB(*conn.Config())
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error("close admin recovery migration connection", err)
		}
	})
	backend, err := migrationpostgres.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := migrations.NewFSSource(adminRecoveryDefaultSourceFiles{}, ".")
	if err != nil {
		t.Fatal(err)
	}
	defaultRunner, err := migrations.NewRunner(ordinary, backend)
	if err != nil {
		t.Fatal(err)
	}
	result, err := defaultRunner.Up(ctx)
	if err != nil || len(result.Records()) != 0 {
		t.Fatal("default source changed the populated 001-008 installation", err)
	}
	var installed int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.migrations`).Scan(&installed); err != nil || installed != 8 {
		t.Fatal("fixture did not retain the default eight-entry ledger", err)
	}
	var selectedIndexExists bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('public.capability_admin_mfa_recovery_supersession_candidates') IS NOT NULL`).Scan(&selectedIndexExists); err != nil || selectedIndexExists {
		t.Fatal("default migration startup installed the opt-in admin index", err)
	}

	// Historical rows are deliberately synthetic migration data, not bearer
	// proofs or evidence of protected native issuance. Include each retained
	// one-use state and incumbent scope purpose before widening the constraint.
	for index, state := range []string{"issued", "reserved", "finalized", "released", "expired", "revoked"} {
		var consuming any
		var fingerprint any
		var generation any
		uses := 0
		if state == "reserved" || state == "finalized" || state == "released" {
			consuming, fingerprint, generation = "AgICAgICAgICAgICAgICAg", make([]byte, 32), "4"
		}
		if state == "finalized" {
			uses = 1
		}
		_, err := conn.Exec(ctx, adminRecoveryMigrationHistorySQL,
			string(adminRecoverySupersessionPurpose), "admin-history-"+state, index+10,
			state, uses, consuming, fingerprint, generation, nil)
		if err != nil {
			t.Fatal("populate retained pre-upgrade admin history", state, err)
		}
	}
	for index, purpose := range []string{"identity.magic-link.consume", "identity.identifier.verify", "identity.privacy-export.download"} {
		_, err := conn.Exec(ctx, adminRecoveryMigrationHistorySQL,
			purpose, "incumbent-history-"+purpose, index+30,
			"issued", 0, nil, nil, nil, make([]byte, 32))
		if err != nil {
			t.Fatal("populate incumbent scoped original history", purpose, err)
		}
	}
	if _, err := conn.Exec(ctx, `UPDATE public.capability_identity_one_use SET supersession_scope=decode(repeat('05',32),'hex') WHERE capability_id='admin-history-issued'`); err == nil {
		t.Fatal("default constraint unexpectedly admitted admin supersession metadata")
	}
	beforeRows := adminRecoveryMigrationSnapshot(t, conn, adminRecoveryMigrationRowsSQL)
	beforeLedger := adminRecoveryMigrationSnapshot(t, conn, adminRecoveryMigrationPrefixSQL)

	selectedRunner, err := migrations.NewRunner(AdminMFARecoverySupersessionMigrationSource{}, backend)
	if err != nil {
		t.Fatal(err)
	}
	result, err = selectedRunner.Up(ctx)
	if err != nil {
		t.Fatal("native populated 009-011 migration lifecycle failed", err)
	}
	if len(result.Records()) != 3 {
		t.Fatal("upgrade did not apply exactly its three new native phases")
	}
	for index, record := range result.Records() {
		if record.Version() != migrations.Version(index+9) || record.Dirty() {
			t.Fatal("upgrade returned an incorrect or unresolved migration phase")
		}
	}
	if after := adminRecoveryMigrationSnapshot(t, conn, adminRecoveryMigrationRowsSQL); after != beforeRows {
		t.Fatal("admin schema expansion changed retained capability custody")
	}
	if after := adminRecoveryMigrationSnapshot(t, conn, adminRecoveryMigrationPrefixSQL); after != beforeLedger {
		t.Fatal("selected upgrade rewrote the populated default ledger prefix")
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.migrations`).Scan(&installed); err != nil || installed != 11 {
		t.Fatal("upgrade did not append to the existing native ledger", err)
	}
	var validated, indexReady bool
	if err := conn.QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='public.capability_identity_one_use'::regclass AND conname='capability_magiclink_supersession_shape'`).Scan(&validated); err != nil || !validated {
		t.Fatal("populated forward constraint was not validated", err)
	}
	if err := conn.QueryRow(ctx, `SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid='public.capability_admin_mfa_recovery_supersession_candidates'::regclass`).Scan(&indexReady); err != nil || !indexReady {
		t.Fatal("native concurrent admin candidate index is unavailable", err)
	}
	selectedLedger := adminRecoveryMigrationSnapshot(t, conn, adminRecoveryMigrationAllLedgerSQL)
	result, err = selectedRunner.Up(ctx)
	if err != nil || len(result.Records()) != 0 {
		t.Fatal("selected startup did not recognize its installed full history", err)
	}
	if _, err := defaultRunner.Up(ctx); !errors.Is(err, migrations.ErrDeletedMigration) {
		t.Fatal("short source silently forgot the retained opt-in suffix", err)
	}
	if after := adminRecoveryMigrationSnapshot(t, conn, adminRecoveryMigrationAllLedgerSQL); after != selectedLedger {
		t.Fatal("repeated selected or rejected short startup changed migration custody")
	}
	return conn, pool
}

func adminRecoveryMigrationSnapshot(t *testing.T, conn *pgx.Conn, query string) string {
	t.Helper()
	var snapshot string
	if err := conn.QueryRow(t.Context(), query).Scan(&snapshot); err != nil {
		t.Fatal("snapshot retained native migration fixture", err)
	}
	return snapshot
}

// This proves PostgreSQL migration/constraint behavior only. Actual successor
// authority must be tested separately through the native MFA issue contributor
// and Issuer.Stage/PersistCapabilityIssuance in its original kernel Work.
func TestAdminRecoverySupersessionPopulatedMigrationIntegration(t *testing.T) {
	conn, _ := adminRecoverySupersessionDatabase(t)
	before := adminRecoveryMigrationSnapshot(t, conn, adminRecoveryMigrationRowsSQL)

	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackPrivacyDownload(t, tx)
	if tag, err := tx.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET supersession_scope=decode(repeat('05',32),'hex'),superseded_by_command_id='AwMDAwMDAwMDAwMDAwMDAw' WHERE capability_id='admin-history-issued'`); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expanded constraint rejected well-shaped admin metadata", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after := adminRecoveryMigrationSnapshot(t, conn, adminRecoveryMigrationRowsSQL); after != before {
		t.Fatal("schema probe escaped its rollback or changed retained originals")
	}

	for _, query := range []string{
		`UPDATE public.capability_identity_one_use SET supersession_scope=decode('01','hex') WHERE capability_id='admin-history-issued'`,
		`UPDATE public.capability_identity_one_use SET supersession_scope=decode(repeat('05',32),'hex'),superseded_by_command_id=origin_command_id WHERE capability_id='admin-history-issued'`,
		`UPDATE public.capability_identity_one_use SET supersession_scope=decode(repeat('05',32),'hex'),superseded_by_command_id='invalid' WHERE capability_id='admin-history-issued'`,
		`UPDATE public.capability_identity_one_use SET supersession_scope=decode(repeat('05',32),'hex') WHERE capability_id='legacy-used'`,
		`UPDATE public.capability_identity_one_use SET purpose='identity.foreign.consume' WHERE capability_id='incumbent-history-identity.privacy-export.download'`,
	} {
		if _, err := conn.Exec(t.Context(), query); err == nil {
			t.Fatal("validated schema admitted malformed or foreign supersession custody")
		}
	}
	if after := adminRecoveryMigrationSnapshot(t, conn, adminRecoveryMigrationRowsSQL); after != before {
		t.Fatal("rejected shape probes changed populated migration history")
	}
}

const adminRecoveryMigrationRowsSQL = `SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,capability_id),'[]'::jsonb)::text FROM public.capability_identity_one_use c`
const adminRecoveryMigrationPrefixSQL = `SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY version),'[]'::jsonb)::text FROM public.migrations m WHERE version<=8`
const adminRecoveryMigrationAllLedgerSQL = `SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY version),'[]'::jsonb)::text FROM public.migrations m`

const adminRecoveryMigrationHistorySQL = `INSERT INTO public.capability_identity_one_use
 (tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,state,uses,command_id,command_fingerprint,generation,
 origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at,supersession_scope)
 VALUES('migration-tenant',$1,1,decode(lpad(to_hex($3::integer),64,'0'),'hex'),$2,decode(repeat('02',32),'hex'),
 date_trunc('second',clock_timestamp())+interval '1 hour',1,$4,$5,$6,$7,$8::numeric,
 'AQEBAQEBAQEBAQEBAQEBAQ',decode(repeat('03',32),'hex'),1,'migration-subject',
 date_trunc('second',clock_timestamp())-interval '1 minute',date_trunc('second',clock_timestamp())-interval '1 minute',
 'migration-key',decode(repeat('04',32),'hex'),date_trunc('second',clock_timestamp()),$9)`
