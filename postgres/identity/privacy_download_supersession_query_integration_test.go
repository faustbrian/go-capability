//go:build integration && queryperformance

package identitycapability

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyDownloadSupersessionQueryStaysFamilyBounded(t *testing.T) {
	conn, _ := privacyDownloadDatabase(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	i, _, base, payload := privacyDownloadFixture(t)
	historyScope, err := PrivacyExportDownloadScopeFromPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO public.capability_identity_one_use(
 tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,state,uses,
 command_id,command_fingerprint,generation,origin_command_id,origin_fingerprint,origin_generation,subject_id,
 signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at,supersession_scope)
 SELECT CASE WHEN n<=16000 THEN 'tenant' ELSE 'sparse-'||((n-16001)/100)::text END,
 'identity.privacy-export.download',1,sha256(convert_to(n::text,'UTF8')),'history-'||n::text,
 decode(repeat('02',32),'hex'),date_trunc('second',clock_timestamp())+interval '1 hour',1,
 CASE WHEN n<=12000 THEN 'finalized' ELSE 'issued' END,CASE WHEN n<=12000 THEN 1 ELSE 0 END,
 CASE WHEN n<=12000 THEN 'BAQEBAQEBAQEBAQEBAQEBA' ELSE NULL END,
 CASE WHEN n<=12000 THEN decode(repeat('03',32),'hex') ELSE NULL END,CASE WHEN n<=12000 THEN 1 ELSE NULL END,
 'AQEBAQEBAQEBAQEBAQEBAQ',decode(repeat('04',32),'hex'),1,'user',
 date_trunc('second',clock_timestamp())-interval '1 hour',date_trunc('second',clock_timestamp())-interval '1 hour',
 'fixture-key',decode(repeat('05',32),'hex'),date_trunc('second',clock_timestamp())-interval '1 hour',
 CASE WHEN n<=12000 THEN $1::bytea ELSE sha256(convert_to(n::text,'UTF8')) END
 FROM generate_series(1,20000) n`, historyScope.digest[:]); err != nil {
		t.Fatal("seed dense retained same-family history and sparse live families", err)
	}
	if _, err := conn.Exec(ctx, `ANALYZE public.capability_identity_one_use`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var rows, dense, sparse int
	if err := conn.QueryRow(ctx, `SELECT version()`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id='tenant'),count(DISTINCT tenant_id) FILTER(WHERE tenant_id LIKE 'sparse-%') FROM public.capability_identity_one_use WHERE purpose='identity.privacy-export.download'`).Scan(&rows, &dense, &sparse); err != nil || rows != 20000 || dense != 16000 || sparse != 40 {
		t.Fatal("scaled native fixture distribution changed", rows, dense, sparse, err)
	}
	t.Logf("engine=%s download_rows=%d dense_rows=%d sparse_tenants=%d rows_each=100 retained_same_family=12000; local one-connection warm samples, no production or cold-cache claim", engine, rows, dense, sparse)
	for _, query := range []string{
		`SELECT column_name||'='||udt_schema||'.'||udt_name FROM information_schema.columns WHERE table_schema='public' AND table_name='capability_identity_one_use' ORDER BY ordinal_position`,
		`SELECT indexdef FROM pg_indexes WHERE schemaname='public' AND tablename='capability_identity_one_use' ORDER BY indexname`,
	} {
		metadata, err := conn.Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		for metadata.Next() {
			var value string
			if err := metadata.Scan(&value); err != nil {
				metadata.Close()
				t.Fatal(err)
			}
			t.Log(value)
		}
		metadata.Close()
		if err := metadata.Err(); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		name, tenant, predecessor string
		retainedFamily            bool
	}{
		{"dense-issued", "tenant", "issued", true},
		{"dense-reserved", "tenant", "reserved", false},
		{"sparse-issued", "sparse-0", "issued", false},
		{"dense-miss", "tenant", "", false},
		{"sparse-miss", "sparse-0", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, p := base, payload
			b.TenantID, p.Tenant = identity.TenantID(test.tenant), test.tenant
			if !test.retainedFamily {
				export, err := identity.NewSubjectID()
				if err != nil {
					t.Fatal(err)
				}
				b.RecordID, p.Resource = string(export), string(export)
			}
			scope, err := PrivacyExportDownloadScopeFromPayload(p)
			if err != nil {
				t.Fatal(err)
			}
			seed := func(selected *PrivacyExportDownloadSupersessionScope) storedPrivacyDownload {
				t.Helper()
				command, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				id, err := identity.NewSubjectID()
				if err != nil {
					t.Fatal(err)
				}
				b.CommandID, b.CorrelationID, p.ID = command, string(command), string(id)
				p.Caveats = maps.Clone(p.Caveats)
				return seedPrivacyDownload(t, conn, i, b, p, selected)
			}
			var prior storedPrivacyDownload
			if test.predecessor != "" {
				prior = seed(&scope)
				if test.predecessor == "reserved" {
					if _, err := conn.Exec(ctx, `UPDATE public.capability_identity_one_use SET state='reserved',command_id=origin_command_id,command_fingerprint=origin_fingerprint,generation=1 WHERE capability_id=$1`, prior.plan.CapabilityID); err != nil {
						t.Fatal(err)
					}
				}
			}
			latest := seed(nil)
			var statements []string
			var bindings [][]any
			if err := persistPrivacyDownloadSupersession(ctx, test.tenant, string(latest.binding.CommandID), latest.plan.CapabilityID, scope, func(_ context.Context, query string, args ...any) (int64, error) {
				statements, bindings = append(statements, query), append(bindings, append([]any(nil), args...))
				return 1, nil
			}); err != nil || len(statements) != 3 {
				t.Fatal("capture native rotation operation and real typed arguments", err)
			}
			for index, statement := range statements {
				var types []string
				for parameter, arg := range bindings[index] {
					types = append(types, fmt.Sprintf("$%d=%T", parameter+1, arg))
				}
				t.Logf("native SQL=%s binding_types=%s", statement, strings.Join(types, ","))
			}
			var samples []time.Duration
			for sample := range 12 {
				tx, err := conn.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer rollbackPrivacyDownload(t, tx)
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					if sample == 0 {
						for index, statement := range statements {
							var raw []byte
							if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) "+statement, bindings[index]...).Scan(&raw); err != nil {
								t.Fatal("explain native rotation statement", err)
							}
							var plans []struct{ Plan privacyDownloadQueryPlan }
							if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || !plans[0].Plan.bounded() || index == 2 && !plans[0].Plan.usesFamilyIndex() {
								t.Fatalf("rotation no longer bounds scanned current-family work: %v\n%s", err, raw)
							}
							t.Logf("default-planner instrumented execution=%s", raw)
						}
						return
					}
					started := time.Now()
					if err := persistPrivacyDownloadSupersession(ctx, test.tenant, string(latest.binding.CommandID), latest.plan.CapabilityID, scope, privacyDownloadExecutor(tx)); err != nil {
						t.Fatal(err)
					}
					elapsed := time.Since(started)
					if test.predecessor != "" {
						var correct bool
						if err := tx.QueryRow(ctx, `SELECT superseded_by_command_id=$2 FROM public.capability_identity_one_use WHERE capability_id=$1`, prior.plan.CapabilityID, string(latest.binding.CommandID)).Scan(&correct); err != nil || !correct {
							t.Fatal("measured rotation did not mark the exact predecessor", err)
						}
					}
					if sample > 1 {
						samples = append(samples, elapsed)
					}
				}()
			}
			slices.Sort(samples)
			t.Logf("incremental_rotation_statements=3 warm_samples=%d median=%s range=%s..%s; includes actual helper and driver round trips; excludes original issuance insert, BEGIN/setup/ROLLBACK/commit, no full-command or production claim", len(samples), samples[len(samples)/2], samples[0], samples[len(samples)-1])
		})
	}
}

type privacyDownloadQueryPlan struct {
	Kind     string                     `json:"Node Type"`
	Relation string                     `json:"Relation Name"`
	Index    string                     `json:"Index Name"`
	Rows     float64                    `json:"Actual Rows"`
	Loops    float64                    `json:"Actual Loops"`
	Filtered float64                    `json:"Rows Removed by Filter"`
	Plans    []privacyDownloadQueryPlan `json:"Plans"`
}

func (p privacyDownloadQueryPlan) bounded() bool {
	if p.Rows*p.Loops > 2 || p.Filtered*p.Loops > 2 || p.Relation == "capability_identity_one_use" && p.Kind == "Seq Scan" {
		return false
	}
	for _, child := range p.Plans {
		if !child.bounded() {
			return false
		}
	}
	return true
}

func (p privacyDownloadQueryPlan) usesFamilyIndex() bool {
	if p.Index == "capability_privacy_download_supersession_candidates" {
		return true
	}
	for _, child := range p.Plans {
		if child.usesFamilyIndex() {
			return true
		}
	}
	return false
}
