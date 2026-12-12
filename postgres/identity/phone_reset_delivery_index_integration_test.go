//go:build integration

package identitycapability

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpostgres "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Origin discovery is not grant validation: generated delivery custody can
// survive consumption, expiry or revocation of its original phone reset grant.
const phoneResetDeliveryOriginPageSQL = `SELECT origin_command_id
 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2
 AND purpose='identity.phone.password-reset-complete'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL
 AND origin_command_id>$3
 ORDER BY origin_command_id LIMIT $4`

func TestPhoneResetDeliveryIndexMigrationAndBoundedOriginPages(t *testing.T) {
	conn, _ := privacyDownloadDatabase(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	db := stdlib.OpenDB(*conn.Config())
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error("close phone reset delivery migration connection", err)
		}
	})
	backend, err := migrationpostgres.New(db)
	if err != nil {
		t.Fatal(err)
	}
	originalLedger, err := backend.ReadLedger(ctx)
	if err != nil || len(originalLedger) != 8 {
		t.Fatal("existing eight-step capability migration ledger", len(originalLedger), err)
	}
	var installed bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('public.capability_identity_one_use_phone_password_reset_origin_idx') IS NOT NULL`).Scan(&installed); err != nil || installed {
		t.Fatal("ordinary migrations must not install the optional phone reset origin index", err)
	}

	// Install both previously published opt-ins before the phone expansion, so
	// their ledger identities are checked alongside the default history.
	optionalLedgers := make(map[string][]migrations.Record)
	for _, existing := range []struct {
		namespace string
		files     fs.FS
	}{
		{PasswordResetDeliveryIndexMigrationNamespace, PasswordResetDeliveryIndexMigrations()},
		{MagicLinkDeliveryIndexMigrationNamespace, MagicLinkDeliveryIndexMigrations()},
	} {
		source, err := migrations.NewFSSource(resetDeliveryMigrationFiles{files: existing.files}, ".")
		if err != nil {
			t.Fatal(err)
		}
		selected, err := backend.ForNamespace(existing.namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(source, selected)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("install existing independent delivery index", existing.namespace, err)
		}
		ledger, err := selected.ReadLedger(ctx)
		if err != nil || len(ledger) != 1 {
			t.Fatal("existing independent delivery ledger", existing.namespace, len(ledger), err)
		}
		optionalLedgers[existing.namespace] = ledger
	}

	states := []string{"issued", "reserved", "finalized", "released", "expired", "revoked"}
	var expected []string
	for index, state := range states {
		origin := fmt.Sprintf("%022d", index+1)
		expected = append(expected, origin)
		seedResetDeliveryOrigin(t, ctx, conn, "phone-tenant", "phone-account", "identity.phone.password-reset-complete", origin, state)
	}
	seedResetDeliveryOrigin(t, ctx, conn, "other-tenant", "phone-account", "identity.phone.password-reset-complete", "0000000000000000000007", "issued")
	seedResetDeliveryOrigin(t, ctx, conn, "phone-tenant", "phone-account", "identity.password.reset-complete", "0000000000000000000008", "issued")
	seedResetDeliveryOrigin(t, ctx, conn, "phone-tenant", "phone-account", "identity.magic-link.consume", "0000000000000000000009", "issued")
	if _, err := conn.Exec(ctx, `INSERT INTO public.capability_identity_one_use(
 tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,
 origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at)
 SELECT 'phone-tenant','identity.phone.password-reset-complete',1,sha256(convert_to(n::text,'UTF8')),
 'unrelated-phone-reset-'||n::text,decode(repeat('01',32),'hex'),date_trunc('second',clock_timestamp())+interval '1 hour',1,
 lpad((n+100)::text,22,'0'),decode(repeat('02',32),'hex'),1,'unrelated-account-'||n::text,
 date_trunc('second',clock_timestamp())-interval '1 hour',date_trunc('second',clock_timestamp())-interval '1 hour',
 'fixture-key',decode(repeat('03',32),'hex'),date_trunc('second',clock_timestamp())
 FROM generate_series(1,20000) n`); err != nil {
		t.Fatal("seed unrelated same-tenant subjects", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO public.capability_identity_one_use(
 tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses)
 VALUES('phone-tenant','identity.phone.password-reset-complete',1,decode(repeat('09',32),'hex'),
 'legacy-phone-reset-without-origin',decode(repeat('08',32),'hex'),clock_timestamp()+interval '1 hour',1)`); err != nil {
		t.Fatal("seed retained legacy grant without subject or origin provenance", err)
	}
	const accountSnapshotSQL = `SELECT jsonb_agg(to_jsonb(c) ORDER BY capability_id)::text
 FROM public.capability_identity_one_use c WHERE subject_id='phone-account' OR capability_id IN ('legacy-phone-reset-without-origin','legacy-used')`
	var before string
	if err := conn.QueryRow(ctx, accountSnapshotSQL).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `ANALYZE public.capability_identity_one_use`); err != nil {
		t.Fatal(err)
	}
	baselineArgs := []any{"phone-tenant", "phone-account", "", int32(2)}
	baselineSamples := samplePhoneResetOrigins(t, ctx, conn, baselineArgs, expected[:2])
	var baseline []byte
	if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+phoneResetDeliveryOriginPageSQL, baselineArgs...).Scan(&baseline); err != nil {
		t.Fatal("explain the exact origin read before phone opt-in", err)
	}
	t.Logf("before phone reset index, same native bindings, warm client samples=%v, default planner: %s", baselineSamples, baseline)

	source, err := migrations.NewFSSource(resetDeliveryMigrationFiles{files: PhoneResetDeliveryIndexMigrations()}, ".")
	if err != nil {
		t.Fatal(err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("dedicated phone reset delivery migration history", len(history), err)
	}
	if history[0].TransactionMode() != migrations.TransactionModeNone || !strings.Contains(history[0].UpSQL(), "CREATE INDEX CONCURRENTLY") {
		t.Fatal("phone reset origin index must use the native nontransactional concurrent path")
	}
	selected, err := backend.ForNamespace(PhoneResetDeliveryIndexMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, selected)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply/repeat native opt-in phone reset origin migration", err)
		}
	}
	ledger, err := selected.ReadLedger(ctx)
	if err != nil || len(ledger) != 1 {
		t.Fatal("dedicated phone reset delivery ledger", len(ledger), err)
	}
	if ledger[0].Dirty() || ledger[0].Version() != history[0].Version() || ledger[0].Checksum() != history[0].Checksum() {
		t.Fatal("dedicated migration did not retain its clean native identity")
	}
	afterLedger, err := backend.ReadLedger(ctx)
	if err != nil || !slices.Equal(originalLedger, afterLedger) {
		t.Fatal("phone opt-in changed the existing eight-step capability ledger", err)
	}
	for namespace, beforeLedger := range optionalLedgers {
		existing, err := backend.ForNamespace(namespace)
		if err != nil {
			t.Fatal(err)
		}
		afterLedger, err := existing.ReadLedger(ctx)
		if err != nil || !slices.Equal(beforeLedger, afterLedger) {
			t.Fatal("phone opt-in changed an existing independent delivery ledger", namespace, err)
		}
	}
	var after string
	if err := conn.QueryRow(ctx, accountSnapshotSQL).Scan(&after); err != nil || after != before {
		t.Fatal("phone origin index installation changed retained original issuance", err)
	}
	var valid, ready, unique bool
	var definition, predicate string
	if err := conn.QueryRow(ctx, `SELECT indisvalid,indisready,indisunique,pg_get_indexdef(indexrelid),pg_get_expr(indpred,indrelid)
 FROM pg_index WHERE indexrelid='public.capability_identity_one_use_phone_password_reset_origin_idx'::regclass`).Scan(&valid, &ready, &unique, &definition, &predicate); err != nil {
		t.Fatal(err)
	}
	if !valid || !ready || unique || !strings.Contains(definition, "(tenant_id, subject_id, origin_command_id)") ||
		!strings.Contains(predicate, "purpose = 'identity.phone.password-reset-complete'::text") ||
		!strings.Contains(predicate, "subject_id IS NOT NULL") || !strings.Contains(predicate, "origin_command_id IS NOT NULL") || strings.Contains(predicate, "state") {
		t.Fatal("physical phone origin index has wrong validity, keys or retained-origin predicate", definition, predicate)
	}
	if _, err := conn.Exec(ctx, `ANALYZE public.capability_identity_one_use`); err != nil {
		t.Fatal(err)
	}
	var total, unrelated int
	if err := conn.QueryRow(ctx, `SELECT count(*),count(DISTINCT subject_id) FILTER(WHERE tenant_id='phone-tenant' AND subject_id LIKE 'unrelated-account-%') FROM public.capability_identity_one_use`).Scan(&total, &unrelated); err != nil || total != 20011 || unrelated != 20000 {
		t.Fatal("scaled native fixture distribution changed", total, unrelated, err)
	}
	var version, columnTypes string
	var indexBytes, tableBytes int64
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attname)
 FROM pg_attribute WHERE attrelid='public.capability_identity_one_use'::regclass
 AND attname IN ('tenant_id','subject_id','origin_command_id','purpose')),
 pg_relation_size('public.capability_identity_one_use_phone_password_reset_origin_idx'),
 pg_total_relation_size('public.capability_identity_one_use')`).Scan(&version, &columnTypes, &indexBytes, &tableBytes); err != nil {
		t.Fatal("read isolated fixture engine and binding column types", err)
	}
	t.Logf("isolated PostgreSQL=%s columns=%s rows=%d unrelated_same_tenant_subjects=%d target_origins=%d states=%v index_bytes=%d table_total_bytes=%d; warm single-client samples, no production or concurrent-load claim", version, columnTypes, total, unrelated, len(expected), states, indexBytes, tableBytes)

	for _, test := range []struct {
		name, tenant, subject, cursor string
		limit                         int32
		want                          []string
	}{
		{"first-page", "phone-tenant", "phone-account", "", 2, expected[:2]},
		{"second-page", "phone-tenant", "phone-account", expected[1], 2, expected[2:4]},
		{"terminal-page", "phone-tenant", "phone-account", expected[3], 2, expected[4:]},
		{"end-page", "phone-tenant", "phone-account", expected[5], 2, nil},
		{"point-range", "phone-tenant", "phone-account", expected[1], 1, expected[2:3]},
		{"absent-subject", "phone-tenant", "absent-account", "", 2, nil},
		{"absent-tenant", "absent-tenant", "phone-account", "", 2, nil},
		{"other-tenant", "other-tenant", "phone-account", "", 2, []string{"0000000000000000000007"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.subject, test.cursor, test.limit}
			samples := samplePhoneResetOrigins(t, ctx, conn, args, test.want)
			var raw []byte
			if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+phoneResetDeliveryOriginPageSQL, args...).Scan(&raw); err != nil {
				t.Fatal("explain with the same native driver bindings", err)
			}
			var plans []struct{ Plan resetDeliveryOriginQueryPlan }
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal("parse phone origin query plan", err)
			}
			plan := plans[0].Plan
			if !plan.bounded(float64(test.limit)) || !usesPhoneResetDeliveryOriginRange(plan) || plan.HitBlocks+plan.ReadBlocks > 32 {
				t.Fatalf("phone origin discovery no longer bounds account-range work: %s", raw)
			}
			t.Logf("binding_types=$1=%T,$2=%T,$3=%T,$4=%T returned=%d native_client_samples=%v default_planner=%s", args[0], args[1], args[2], args[3], len(test.want), samples, raw)
		})
	}
}

func samplePhoneResetOrigins(t *testing.T, ctx context.Context, conn *pgx.Conn, args []any, want []string) []time.Duration {
	t.Helper()
	var samples []time.Duration
	for sample := range 6 {
		started := time.Now()
		rows, err := conn.Query(ctx, phoneResetDeliveryOriginPageSQL, args...)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		elapsed := time.Since(started)
		if err != nil || !slices.Equal(got, want) {
			t.Fatal("exact tenant/subject phone origin page, including terminal grants", got, want, err)
		}
		if sample != 0 {
			samples = append(samples, elapsed)
		}
	}
	return samples
}

func usesPhoneResetDeliveryOriginRange(plan resetDeliveryOriginQueryPlan) bool {
	if plan.Index == "capability_identity_one_use_phone_password_reset_origin_idx" && strings.Contains(plan.Condition, "tenant_id =") &&
		strings.Contains(plan.Condition, "subject_id =") && strings.Contains(plan.Condition, "origin_command_id >") {
		return true
	}
	for _, child := range plan.Plans {
		if usesPhoneResetDeliveryOriginRange(child) {
			return true
		}
	}
	return false
}
