//go:build integration

package identitycapability

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpostgres "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Only migration-file access is adapted. Parsing, concurrent execution and
// independent ledger ownership use the native migration runner.
type resetDeliveryMigrationFiles struct{ files fs.FS }

func (s resetDeliveryMigrationFiles) ReadDir(ctx context.Context, root string, limits migrations.SourceDirectoryLimits) ([]migrations.SourceEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(s.files, root)
	if err != nil {
		return nil, err
	}
	var out []migrations.SourceEntry
	total := 0
	for _, entry := range entries {
		name := entry.Name()
		if len(out) >= limits.MaxEntries || len(name) > limits.MaxNameBytes || len(name) > limits.MaxTotalNameBytes-total {
			return nil, migrations.ErrSourceLimit
		}
		total += len(name)
		out = append(out, migrations.SourceEntry{Name: name, Directory: entry.IsDir()})
	}
	return out, ctx.Err()
}

func (s resetDeliveryMigrationFiles) ReadFile(ctx context.Context, name string, maximum int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wire, err := fs.ReadFile(s.files, name)
	if err != nil {
		return nil, err
	}
	if len(wire) > maximum {
		return nil, migrations.ErrSourceLimit
	}
	return wire, ctx.Err()
}

// This query is an origin-discovery consumer, not a capability validator or a
// delivery reader. Terminal retained grants must still identify their origins.
const resetDeliveryOriginPageSQL = `SELECT origin_command_id
 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2
 AND purpose='identity.password.reset-complete'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL
 AND origin_command_id>$3
 ORDER BY origin_command_id LIMIT $4`

func TestPasswordResetDeliveryIndexMigrationAndBoundedOriginPages(t *testing.T) {
	// This helper uses IdentityTestPostgresConfig and native Migrations() to
	// populate and upgrade an isolated database through the existing eight steps.
	conn, _ := privacyDownloadDatabase(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	db := stdlib.OpenDB(*conn.Config())
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error("close reset delivery migration connection", err)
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
	var optedIn bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('public.capability_password_reset_delivery_origins') IS NOT NULL`).Scan(&optedIn); err != nil || optedIn {
		t.Fatal("ordinary migrations must not install the optional reset delivery index", err)
	}

	states := []string{"issued", "reserved", "finalized", "released", "expired", "revoked"}
	var expected []string
	for index, state := range states {
		origin := fmt.Sprintf("%022d", index+1)
		expected = append(expected, origin)
		seedResetDeliveryOrigin(t, ctx, conn, "reset-tenant", "reset-account", "identity.password.reset-complete", origin, state)
	}
	seedResetDeliveryOrigin(t, ctx, conn, "other-tenant", "reset-account", "identity.password.reset-complete", "0000000000000000000007", "issued")
	seedResetDeliveryOrigin(t, ctx, conn, "reset-tenant", "reset-account", "identity.identifier.verify", "0000000000000000000008", "issued")
	if _, err := conn.Exec(ctx, `INSERT INTO public.capability_identity_one_use(
 tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,
 origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at)
 SELECT 'reset-tenant','identity.password.reset-complete',1,sha256(convert_to(n::text,'UTF8')),
 'unrelated-reset-'||n::text,decode(repeat('01',32),'hex'),date_trunc('second',clock_timestamp())+interval '1 hour',1,
 lpad((n+100)::text,22,'0'),decode(repeat('02',32),'hex'),1,'unrelated-account-'||n::text,
 date_trunc('second',clock_timestamp())-interval '1 hour',date_trunc('second',clock_timestamp())-interval '1 hour',
 'fixture-key',decode(repeat('03',32),'hex'),date_trunc('second',clock_timestamp())
 FROM generate_series(1,20000) n`); err != nil {
		t.Fatal("seed unrelated same-tenant subjects", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO public.capability_identity_one_use(
 tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses)
 VALUES('reset-tenant','identity.password.reset-complete',1,decode(repeat('09',32),'hex'),
 'legacy-reset-without-origin',decode(repeat('08',32),'hex'),clock_timestamp()+interval '1 hour',1)`); err != nil {
		t.Fatal("seed retained legacy grant without origin provenance", err)
	}
	const accountSnapshotSQL = `SELECT jsonb_agg(to_jsonb(c) ORDER BY capability_id)::text
 FROM public.capability_identity_one_use c WHERE subject_id='reset-account' OR capability_id='legacy-reset-without-origin'`
	var before string
	if err := conn.QueryRow(ctx, accountSnapshotSQL).Scan(&before); err != nil {
		t.Fatal(err)
	}

	source, err := migrations.NewFSSource(resetDeliveryMigrationFiles{files: PasswordResetDeliveryIndexMigrations()}, ".")
	if err != nil {
		t.Fatal(err)
	}
	history, err := source.Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("dedicated reset delivery migration history", len(history), err)
	}
	if history[0].TransactionMode() != migrations.TransactionModeNone || !strings.Contains(history[0].UpSQL(), "CREATE INDEX CONCURRENTLY") {
		t.Fatal("reset delivery index must use the native nontransactional concurrent path")
	}
	selected, err := backend.ForNamespace("identity_capability_reset_delivery")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, selected)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply/repeat native opt-in reset delivery migration", err)
		}
	}
	ledger, err := selected.ReadLedger(ctx)
	if err != nil || len(ledger) != 1 {
		t.Fatal("dedicated reset delivery ledger", len(ledger), err)
	}
	if ledger[0].Dirty() || ledger[0].Version() != history[0].Version() || ledger[0].Checksum() != history[0].Checksum() {
		t.Fatal("dedicated migration did not retain its clean native identity")
	}
	afterLedger, err := backend.ReadLedger(ctx)
	if err != nil || !slices.Equal(originalLedger, afterLedger) {
		t.Fatal("opt-in migration changed existing eight-step ledger", err)
	}
	var after string
	if err := conn.QueryRow(ctx, accountSnapshotSQL).Scan(&after); err != nil || after != before {
		t.Fatal("index installation changed retained original issuance", err)
	}
	var valid, ready, unique bool
	var definition, predicate string
	if err := conn.QueryRow(ctx, `SELECT indisvalid,indisready,indisunique,pg_get_indexdef(indexrelid),pg_get_expr(indpred,indrelid)
 FROM pg_index WHERE indexrelid='public.capability_password_reset_delivery_origins'::regclass`).Scan(&valid, &ready, &unique, &definition, &predicate); err != nil {
		t.Fatal(err)
	}
	if !valid || !ready || unique || !strings.Contains(definition, "(tenant_id, subject_id, origin_command_id)") ||
		!strings.Contains(predicate, "purpose = 'identity.password.reset-complete'::text") ||
		!strings.Contains(predicate, "subject_id IS NOT NULL") || !strings.Contains(predicate, "origin_command_id IS NOT NULL") || strings.Contains(predicate, "state") {
		t.Fatal("physical reset delivery index has wrong validity, keys or retained-origin predicate", definition, predicate)
	}
	if _, err := conn.Exec(ctx, `ANALYZE public.capability_identity_one_use`); err != nil {
		t.Fatal(err)
	}
	var total, unrelated int
	if err := conn.QueryRow(ctx, `SELECT count(*),count(DISTINCT subject_id) FILTER(WHERE tenant_id='reset-tenant' AND subject_id LIKE 'unrelated-account-%') FROM public.capability_identity_one_use`).Scan(&total, &unrelated); err != nil || total != 20010 || unrelated != 20000 {
		t.Fatal("scaled native fixture distribution changed", total, unrelated, err)
	}
	t.Logf("local fixture: rows=%d unrelated_same_tenant_subjects=%d target_origins=%d states=%v; default planner, no production or latency claim", total, unrelated, len(expected), states)

	for _, test := range []struct {
		name, tenant, subject, cursor string
		limit                         int
		want                          []string
	}{
		{"first-page", "reset-tenant", "reset-account", "", 2, expected[:2]},
		{"second-page", "reset-tenant", "reset-account", expected[1], 2, expected[2:4]},
		{"terminal-page", "reset-tenant", "reset-account", expected[3], 2, expected[4:]},
		{"end-page", "reset-tenant", "reset-account", expected[5], 2, nil},
		{"point-range", "reset-tenant", "reset-account", expected[1], 1, expected[2:3]},
		{"absent-subject", "reset-tenant", "absent-account", "", 2, nil},
		{"other-tenant", "other-tenant", "reset-account", "", 2, []string{"0000000000000000000007"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.subject, test.cursor, test.limit}
			rows, err := conn.Query(ctx, resetDeliveryOriginPageSQL, args...)
			if err != nil {
				t.Fatal(err)
			}
			got, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || !slices.Equal(got, test.want) {
				t.Fatal("exact tenant/subject origin page (including terminal grants)", got, test.want, err)
			}
			var raw []byte
			if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+resetDeliveryOriginPageSQL, args...).Scan(&raw); err != nil {
				t.Fatal("explain with the same native driver bindings", err)
			}
			var plans []struct{ Plan resetDeliveryOriginQueryPlan }
			if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
				t.Fatal("parse origin query plan", err)
			}
			plan := plans[0].Plan
			if !plan.bounded(float64(test.limit)) || !plan.usesOriginRange() || plan.HitBlocks+plan.ReadBlocks > 32 {
				t.Fatalf("origin discovery no longer bounds account-range work: %s", raw)
			}
			t.Logf("binding_types=$1=%T,$2=%T,$3=%T,$4=%T default_planner=%s", args[0], args[1], args[2], args[3], raw)
		})
	}
}

func seedResetDeliveryOrigin(t *testing.T, ctx context.Context, conn *pgx.Conn, tenant, subject, purpose, origin, state string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	digest := sha256.Sum256([]byte(tenant + "/" + purpose + "/" + origin))
	binding := kernel.CapabilityReservationBinding{
		Command: identity.CommandBinding{TenantID: identity.TenantID(tenant), CommandID: identity.CommandID(origin)},
		Plan: kernel.CapabilityPlan{Purpose: capability.Purpose(purpose), ReplayKeyVersion: 1, ReplayDigest: digest,
			CapabilityID: "reset-account-" + tenant + "-" + origin, ProofFingerprint: digest, ExpiresAt: now.Add(time.Hour), MaxUses: 1},
	}
	// Synthetic provenance uses the existing issuance SQL and its native argument
	// builder. No signing, bearer token or customer data is needed for an index.
	args := inputArgs(binding)
	args = append(args, origin, digest[:], "1", subject, now, now, "fixture-key", digest[:])
	if tag, err := conn.Exec(ctx, issueSQL, args...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("unchanged native issuance insert", err)
	}
	if state != "issued" {
		if _, err := conn.Exec(ctx, `UPDATE public.capability_identity_one_use SET state=$2,
 uses=CASE WHEN $2='finalized' THEN 1 ELSE 0 END,
 command_id=CASE WHEN $2 IN ('reserved','finalized','released') THEN origin_command_id ELSE NULL END,
 command_fingerprint=CASE WHEN $2 IN ('reserved','finalized','released') THEN origin_fingerprint ELSE NULL END,
 generation=CASE WHEN $2 IN ('reserved','finalized','released') THEN 1 ELSE NULL END
 WHERE tenant_id=$1 AND capability_id=$3`, tenant, state, binding.Plan.CapabilityID); err != nil {
			t.Fatal("seed ordinary retained lifecycle state", state, err)
		}
	}
}

type resetDeliveryOriginQueryPlan struct {
	Kind       string                         `json:"Node Type"`
	Index      string                         `json:"Index Name"`
	Condition  string                         `json:"Index Cond"`
	Rows       float64                        `json:"Actual Rows"`
	Loops      float64                        `json:"Actual Loops"`
	Filtered   float64                        `json:"Rows Removed by Filter"`
	Rechecked  float64                        `json:"Rows Removed by Index Recheck"`
	HitBlocks  int                            `json:"Shared Hit Blocks"`
	ReadBlocks int                            `json:"Shared Read Blocks"`
	Plans      []resetDeliveryOriginQueryPlan `json:"Plans"`
}

func (p resetDeliveryOriginQueryPlan) bounded(limit float64) bool {
	if p.Kind == "Seq Scan" || p.Kind == "Sort" || (p.Rows+p.Filtered+p.Rechecked)*p.Loops > limit {
		return false
	}
	for _, child := range p.Plans {
		if !child.bounded(limit) {
			return false
		}
	}
	return true
}

func (p resetDeliveryOriginQueryPlan) usesOriginRange() bool {
	if p.Index == "capability_password_reset_delivery_origins" && strings.Contains(p.Condition, "tenant_id =") &&
		strings.Contains(p.Condition, "subject_id =") && strings.Contains(p.Condition, "origin_command_id >") {
		return true
	}
	for _, child := range p.Plans {
		if child.usesOriginRange() {
			return true
		}
	}
	return false
}
