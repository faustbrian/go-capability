package identitycapability

import (
	"context"
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// Test adapter for the unchanged public default source, independent of the
// selected source's directory composition and filename routing.
type adminRecoveryDefaultSourceFiles struct{}

func (adminRecoveryDefaultSourceFiles) ReadDir(ctx context.Context, root string, limits migrations.SourceDirectoryLimits) ([]migrations.SourceEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(Migrations(), root)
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

func (adminRecoveryDefaultSourceFiles) ReadFile(ctx context.Context, name string, maximum int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := fs.Stat(Migrations(), name)
	if err != nil {
		return nil, err
	}
	if info.Size() > int64(maximum) {
		return nil, migrations.ErrSourceLimit
	}
	wire, err := fs.ReadFile(Migrations(), name)
	if err != nil {
		return nil, err
	}
	return wire, ctx.Err()
}

func adminRecoveryMigrationRecords(t *testing.T, history []migrations.Migration) []migrations.Record {
	t.Helper()
	var records []migrations.Record
	for _, step := range history {
		record, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Unix(1, 0).UTC(), time.Second, false)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return records
}

func TestAdminRecoveryMigrationSelectionPreservesOriginalLedgerPrefix(t *testing.T) {
	defaultSource, err := migrations.NewFSSource(adminRecoveryDefaultSourceFiles{}, ".")
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := defaultSource.Load(t.Context())
	if err != nil || len(ordinary) != 8 {
		t.Fatal("default source changed its installed capability history", err)
	}
	selected, err := (AdminMFARecoverySupersessionMigrationSource{}).Load(t.Context())
	if err != nil || len(selected) != 11 {
		t.Fatal("selected full capability source unavailable", err)
	}
	if !reflect.DeepEqual(selected[:8], ordinary) {
		t.Fatal("opt-in source rewrote an existing version/name/mode/SQL/checksum")
	}
	for index, step := range selected {
		if step.Version() != migrations.Version(index+1) {
			t.Fatal("native owner suffix is not contiguous")
		}
	}
	installed := adminRecoveryMigrationRecords(t, ordinary)
	plan, err := migrations.PlanUp(selected, installed)
	if err != nil || len(plan.Steps()) != 3 {
		t.Fatal("populated native upgrade did not retain its exact prefix", err)
	}
	for index, step := range plan.Steps() {
		if step.Action() != migrations.ActionApply || step.Migration() != selected[index+8] {
			t.Fatal("upgrade changed suffix order or identity")
		}
	}
	defaultPlan, err := migrations.PlanUp(ordinary, installed)
	if err != nil || len(defaultPlan.Steps()) != 0 {
		t.Fatal("unselected startup acquired admin schema work", err)
	}
	if _, err := migrations.PlanUp(ordinary, adminRecoveryMigrationRecords(t, selected)); !errors.Is(err, migrations.ErrDeletedMigration) {
		t.Fatal("short source silently forgot an installed admin suffix", err)
	}
}

func TestAdminRecoveryMigrationPhasesPreserveConstraintAndIndexContract(t *testing.T) {
	history, err := (AdminMFARecoverySupersessionMigrationSource{}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	expand, validate, index := history[8], history[9], history[10]
	if expand.TransactionMode() != migrations.TransactionModeDefault || validate.TransactionMode() != migrations.TransactionModeDefault || index.TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("expansion/validation/concurrent build transaction boundaries changed")
	}
	shape := func(sql string) string {
		start := strings.Index(sql, "ALTER TABLE public.capability_identity_one_use")
		if start < 0 {
			t.Fatal("same-table shape expansion missing")
		}
		return strings.TrimSpace(sql[start:])
	}
	oldShape := shape(history[5].UpSQL())
	newShape := shape(expand.UpSQL())
	if strings.ReplaceAll(newShape, ",'identity.mfa.admin-account-recovery'", "") != oldShape {
		t.Fatal("purpose expansion changed an incumbent null/origin/digest/successor rule")
	}
	if !strings.Contains(expand.UpSQL(), "SET LOCAL lock_timeout = '5s';") || !strings.HasSuffix(strings.TrimSpace(newShape), ") NOT VALID;") || strings.Contains(newShape, "VALIDATE CONSTRAINT") {
		t.Fatal("constraint expansion acquired an unbounded DDL wait or validation scan")
	}
	if !strings.Contains(validate.UpSQL(), "SET LOCAL lock_timeout = '5s';") || !strings.Contains(validate.UpSQL(), "VALIDATE CONSTRAINT capability_magiclink_supersession_shape;") || strings.Contains(validate.UpSQL(), "DROP CONSTRAINT") {
		t.Fatal("validation did not retain the original named shape separately")
	}
	for _, clause := range []string{
		"CREATE INDEX CONCURRENTLY capability_admin_mfa_recovery_supersession_candidates",
		"ON public.capability_identity_one_use(tenant_id,subject_id)",
		"WHERE purpose='identity.mfa.admin-account-recovery' AND uses=0",
		"AND superseded_by_command_id IS NULL AND state IN ('issued','reserved');",
	} {
		if !strings.Contains(index.UpSQL(), clause) {
			t.Fatal("candidate access path lost exact target/purpose eligibility", clause)
		}
	}
	for _, step := range []migrations.Migration{expand, validate, index} {
		if step.DownSQL() != "" {
			t.Fatal("new forward-only phase acquired rollback SQL")
		}
	}
	if _, err := migrations.PlanDown(history, adminRecoveryMigrationRecords(t, history), 1); !errors.Is(err, migrations.ErrIrreversible) {
		t.Fatal("native planner permitted a destructive or ledger-only downgrade", err)
	}
}

func TestAdminRecoveryMigrationSourcePreservesCancellationAndBounds(t *testing.T) {
	source := AdminMFARecoverySupersessionMigrationSource{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, test := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{name: "missing context", want: migrations.ErrInvalidSource},
		{name: "cancelled context", ctx: ctx, want: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			history, err := source.Load(test.ctx)
			if !errors.Is(err, test.want) || history != nil {
				t.Fatal("invalid context returned a history or wrong error", err)
			}
		})
	}
	files := adminRecoveryMigrationSourceFiles{}
	for _, limits := range []migrations.SourceDirectoryLimits{
		{MaxEntries: 10, MaxNameBytes: 255, MaxTotalNameBytes: 4096},
		{MaxEntries: 11, MaxNameBytes: 1, MaxTotalNameBytes: 4096},
		{MaxEntries: 11, MaxNameBytes: 255, MaxTotalNameBytes: 1},
	} {
		if entries, err := files.ReadDir(t.Context(), ".", limits); !errors.Is(err, migrations.ErrSourceLimit) || entries != nil {
			t.Fatal("complete source exceeded directory budget", err)
		}
	}
	for _, name := range []string{"001_identity_one_use.sql", "009_admin_mfa_recovery_supersession.sql"} {
		if wire, err := files.ReadFile(t.Context(), name, 1); !errors.Is(err, migrations.ErrSourceLimit) || wire != nil {
			t.Fatal("source exceeded file budget", err)
		}
	}
	if _, err := files.ReadFile(t.Context(), "../migrations.go", 1<<20); err == nil {
		t.Fatal("source escaped its fixed embedded directories")
	}
}
