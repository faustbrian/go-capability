//go:build integration

package identitycapability

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpostgres "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Origin discovery must retain terminal grants: delivery custody is independent
// of whether the original one-time capability can still be consumed.
const magicLinkDeliveryOriginPageSQL = `SELECT origin_command_id
 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2
 AND purpose='identity.magic-link.consume'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL
 AND origin_command_id>$3
 ORDER BY origin_command_id LIMIT $4`

func TestMagicLinkDeliveryIndexMigrationAndBoundedOriginPages(t *testing.T) {
	conn, _ := privacyDownloadDatabase(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	db := stdlib.OpenDB(*conn.Config())
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error("close magic-link delivery migration connection", err)
		}
	})
	backend, err := migrationpostgres.New(db)
	if err != nil {
		t.Fatal(err)
	}
	originalLedger, err := backend.ReadLedger(ctx)
	if err != nil || len(originalLedger) != 8 {
		t.Fatal("existing eight-step migration ledger", len(originalLedger), err)
	}
	var installed bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('public.capability_magic_link_delivery_origins') IS NOT NULL`).Scan(&installed); err != nil || installed {
		t.Fatal("ordinary migrations must not install the optional magic-link delivery index", err)
	}

	resetSource, err := migrations.NewFSSource(resetDeliveryMigrationFiles{files: PasswordResetDeliveryIndexMigrations()}, ".")
	if err != nil {
		t.Fatal(err)
	}
	resetBackend, err := backend.ForNamespace(PasswordResetDeliveryIndexMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	resetRunner, err := migrations.NewRunner(resetSource, resetBackend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resetRunner.Up(ctx); err != nil {
		t.Fatal("install the independent reset delivery migration", err)
	}
	originalResetLedger, err := resetBackend.ReadLedger(ctx)
	if err != nil || len(originalResetLedger) != 1 {
		t.Fatal("existing reset delivery migration ledger", len(originalResetLedger), err)
	}

	states := []string{"issued", "reserved", "finalized", "released", "expired", "revoked"}
	var expected []string
	for index, state := range states {
		origin := fmt.Sprintf("%022d", index+1)
		expected = append(expected, origin)
		seedResetDeliveryOrigin(t, ctx, conn, "magic-tenant", "magic-account", "identity.magic-link.consume", origin, state)
	}
	// Supersession is orthogonal to state: the first grant is still issued but
	// the live supersession index must not hide its retained delivery origin.
	if tag, err := conn.Exec(ctx, `UPDATE public.capability_identity_one_use
 SET supersession_scope=sha256(convert_to('synthetic-magic-scope','UTF8')),
 superseded_by_command_id=CASE WHEN origin_command_id=$1 THEN $2 ELSE NULL END
 WHERE tenant_id='magic-tenant' AND subject_id='magic-account' AND purpose='identity.magic-link.consume'
 AND origin_command_id IN ($1,$2)`, expected[0], expected[1]); err != nil || tag.RowsAffected() != 2 {
		t.Fatal("seed a retained superseded origin with its real successor shape", err)
	}
	seedResetDeliveryOrigin(t, ctx, conn, "other-tenant", "magic-account", "identity.magic-link.consume", "0000000000000000000007", "issued")
	seedResetDeliveryOrigin(t, ctx, conn, "magic-tenant", "magic-account", "identity.password.reset-complete", "0000000000000000000008", "issued")
	if _, err := conn.Exec(ctx, `INSERT INTO public.capability_identity_one_use(
 tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,
 origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at)
 SELECT 'magic-tenant','identity.magic-link.consume',1,sha256(convert_to(n::text,'UTF8')),
 'unrelated-magic-'||n::text,decode(repeat('01',32),'hex'),date_trunc('second',clock_timestamp())+interval '1 hour',1,
 lpad((n+100)::text,22,'0'),decode(repeat('02',32),'hex'),1,'unrelated-account-'||n::text,
 date_trunc('second',clock_timestamp())-interval '1 hour',date_trunc('second',clock_timestamp())-interval '1 hour',
 'fixture-key',decode(repeat('03',32),'hex'),date_trunc('second',clock_timestamp())
 FROM generate_series(1,20000) n`); err != nil {
		t.Fatal("seed unrelated same-tenant subjects", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO public.capability_identity_one_use(
 tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses)
 VALUES('magic-tenant','identity.magic-link.consume',1,decode(repeat('09',32),'hex'),
 'legacy-magic-without-origin',decode(repeat('08',32),'hex'),clock_timestamp()+interval '1 hour',1)`); err != nil {
		t.Fatal("seed retained legacy grant without origin provenance", err)
	}
	const accountSnapshotSQL = `SELECT jsonb_agg(to_jsonb(c) ORDER BY capability_id)::text
 FROM public.capability_identity_one_use c WHERE subject_id='magic-account' OR capability_id='legacy-magic-without-origin'`
	var before string
	if err := conn.QueryRow(ctx, accountSnapshotSQL).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `ANALYZE public.capability_identity_one_use`); err != nil {
		t.Fatal(err)
	}
	baselineArgs := []any{"magic-tenant", "magic-account", "", int32(2)}
	baselineSamples := sampleMagicLinkOrigins(t, ctx, conn, baselineArgs, expected[:2])
	var baseline []byte
	if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+magicLinkDeliveryOriginPageSQL, baselineArgs...).Scan(&baseline); err != nil {
		t.Fatal("explain the exact origin read before opt-in", err)
	}
	t.Logf("before magic-link index, same native bindings, warm client samples=%v, default planner: %s", baselineSamples, baseline)

	source, err := migrations.NewFSSource(resetDeliveryMigrationFiles{files: MagicLinkDeliveryIndexMigrations()}, ".")
	if err != nil {
		t.Fatal(err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("dedicated magic-link delivery migration history", len(history), err)
	}
	if history[0].TransactionMode() != migrations.TransactionModeNone || !strings.Contains(history[0].UpSQL(), "CREATE INDEX CONCURRENTLY") {
		t.Fatal("magic-link delivery index must use the native nontransactional concurrent path")
	}
	selected, err := backend.ForNamespace(MagicLinkDeliveryIndexMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, selected)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply/repeat native opt-in magic-link delivery migration", err)
		}
	}
	ledger, err := selected.ReadLedger(ctx)
	if err != nil || len(ledger) != 1 {
		t.Fatal("dedicated magic-link delivery ledger", len(ledger), err)
	}
	if ledger[0].Dirty() || ledger[0].Version() != history[0].Version() || ledger[0].Checksum() != history[0].Checksum() {
		t.Fatal("dedicated migration did not retain its clean native identity")
	}
	afterLedger, err := backend.ReadLedger(ctx)
	if err != nil || !slices.Equal(originalLedger, afterLedger) {
		t.Fatal("opt-in migration changed existing eight-step ledger", err)
	}
	afterResetLedger, err := resetBackend.ReadLedger(ctx)
	if err != nil || !slices.Equal(originalResetLedger, afterResetLedger) {
		t.Fatal("magic-link migration changed the independent reset delivery ledger", err)
	}
	var after string
	if err := conn.QueryRow(ctx, accountSnapshotSQL).Scan(&after); err != nil || after != before {
		t.Fatal("index installation changed retained original issuance", err)
	}
	var valid, ready, unique bool
	var definition, predicate string
	if err := conn.QueryRow(ctx, `SELECT indisvalid,indisready,indisunique,pg_get_indexdef(indexrelid),pg_get_expr(indpred,indrelid)
 FROM pg_index WHERE indexrelid='public.capability_magic_link_delivery_origins'::regclass`).Scan(&valid, &ready, &unique, &definition, &predicate); err != nil {
		t.Fatal(err)
	}
	if !valid || !ready || unique || !strings.Contains(definition, "(tenant_id, subject_id, origin_command_id)") ||
		!strings.Contains(predicate, "purpose = 'identity.magic-link.consume'::text") ||
		!strings.Contains(predicate, "subject_id IS NOT NULL") || !strings.Contains(predicate, "origin_command_id IS NOT NULL") || strings.Contains(predicate, "state") {
		t.Fatal("physical magic-link delivery index has wrong validity, keys or retained-origin predicate", definition, predicate)
	}
	if _, err := conn.Exec(ctx, `ANALYZE public.capability_identity_one_use`); err != nil {
		t.Fatal(err)
	}
	var total, unrelated int
	if err := conn.QueryRow(ctx, `SELECT count(*),count(DISTINCT subject_id) FILTER(WHERE tenant_id='magic-tenant' AND subject_id LIKE 'unrelated-account-%') FROM public.capability_identity_one_use`).Scan(&total, &unrelated); err != nil || total != 20010 || unrelated != 20000 {
		t.Fatal("scaled native fixture distribution changed", total, unrelated, err)
	}
	var version, columnTypes string
	var indexBytes, tableBytes int64
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attname)
 FROM pg_attribute WHERE attrelid='public.capability_identity_one_use'::regclass
 AND attname IN ('tenant_id','subject_id','origin_command_id','purpose')),
 pg_relation_size('public.capability_magic_link_delivery_origins'),
 pg_total_relation_size('public.capability_identity_one_use')`).Scan(&version, &columnTypes, &indexBytes, &tableBytes); err != nil {
		t.Fatal("read isolated fixture engine and binding column types", err)
	}
	t.Logf("isolated PostgreSQL=%s columns=%s rows=%d unrelated_same_tenant_subjects=%d target_origins=%d states=%v index_bytes=%d table_total_bytes=%d; warm single-client samples, no production or concurrent-load claim", version, columnTypes, total, unrelated, len(expected), states, indexBytes, tableBytes)

	for _, test := range []struct {
		name, tenant, subject, cursor string
		limit                         int32
		want                          []string
	}{
		{"first-page", "magic-tenant", "magic-account", "", 2, expected[:2]},
		{"second-page", "magic-tenant", "magic-account", expected[1], 2, expected[2:4]},
		{"terminal-page", "magic-tenant", "magic-account", expected[3], 2, expected[4:]},
		{"end-page", "magic-tenant", "magic-account", expected[5], 2, nil},
		{"point-range", "magic-tenant", "magic-account", expected[1], 1, expected[2:3]},
		{"absent-subject", "magic-tenant", "absent-account", "", 2, nil},
		{"absent-tenant", "absent-tenant", "magic-account", "", 2, nil},
		{"other-tenant", "other-tenant", "magic-account", "", 2, []string{"0000000000000000000007"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.subject, test.cursor, test.limit}
			samples := sampleMagicLinkOrigins(t, ctx, conn, args, test.want)
			var raw []byte
			if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+magicLinkDeliveryOriginPageSQL, args...).Scan(&raw); err != nil {
				t.Fatal("explain with the same native driver bindings", err)
			}
			var plans []struct{ Plan resetDeliveryOriginQueryPlan }
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal("parse origin query plan", err)
			}
			plan := plans[0].Plan
			if !plan.bounded(float64(test.limit)) || !usesMagicLinkDeliveryOriginRange(plan) || plan.HitBlocks+plan.ReadBlocks > 32 {
				t.Fatalf("origin discovery no longer bounds account-range work: %s", raw)
			}
			t.Logf("binding_types=$1=%T,$2=%T,$3=%T,$4=%T returned=%d native_client_samples=%v default_planner=%s", args[0], args[1], args[2], args[3], len(test.want), samples, raw)
		})
	}
}

func sampleMagicLinkOrigins(t *testing.T, ctx context.Context, conn *pgx.Conn, args []any, want []string) []time.Duration {
	t.Helper()
	var samples []time.Duration
	for sample := range 6 {
		started := time.Now()
		rows, err := conn.Query(ctx, magicLinkDeliveryOriginPageSQL, args...)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		elapsed := time.Since(started)
		if err != nil || !slices.Equal(got, want) {
			t.Fatal("exact tenant/subject origin page, including superseded and terminal grants", err)
		}
		if sample != 0 {
			samples = append(samples, elapsed)
		}
	}
	return samples
}

func usesMagicLinkDeliveryOriginRange(plan resetDeliveryOriginQueryPlan) bool {
	if plan.Index == "capability_magic_link_delivery_origins" && strings.Contains(plan.Condition, "tenant_id =") &&
		strings.Contains(plan.Condition, "subject_id =") && strings.Contains(plan.Condition, "origin_command_id >") {
		return true
	}
	for _, child := range plan.Plans {
		if usesMagicLinkDeliveryOriginRange(child) {
			return true
		}
	}
	return false
}
