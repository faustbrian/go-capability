//go:build integration

package identitycapability

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io/fs"
	"maps"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpostgres "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// The same immutable files and runner execute both the populated old install
// and its forward expansion. This adapter does no migration or SQL parsing.
type privacyDownloadMigrationFiles struct{ maximum int }

func (s privacyDownloadMigrationFiles) ReadDir(ctx context.Context, root string, limits migrations.SourceDirectoryLimits) ([]migrations.SourceEntry, error) {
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
		version, err := strconv.Atoi(strings.SplitN(name, "_", 2)[0])
		if err != nil {
			return nil, err
		}
		if version > s.maximum {
			continue
		}
		if len(out) >= limits.MaxEntries || len(name) > limits.MaxNameBytes || len(name) > limits.MaxTotalNameBytes-total {
			return nil, migrations.ErrSourceLimit
		}
		total += len(name)
		out = append(out, migrations.SourceEntry{Name: name, Directory: entry.IsDir()})
	}
	return out, ctx.Err()
}

func (privacyDownloadMigrationFiles) ReadFile(ctx context.Context, name string, maximum int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wire, err := fs.ReadFile(Migrations(), name)
	if err != nil {
		return nil, err
	}
	if len(wire) > maximum {
		return nil, migrations.ErrSourceLimit
	}
	return wire, ctx.Err()
}

func privacyDownloadDatabase(t *testing.T) (*pgx.Conn, *database.Pool) {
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
		if err := admin.Close(cleanup); err != nil {
			t.Error("close disposable cluster admin", err)
		}
	})
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "privacy_download_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("drop disposable download database", err)
		}
	})
	config.Database = name
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error("close migration database", err)
		}
	})
	backend, err := migrationpostgres.New(db)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(maximum int) {
		t.Helper()
		source, err := migrations.NewFSSource(privacyDownloadMigrationFiles{maximum: maximum}, ".")
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(source, backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("native migration lifecycle", maximum, err)
		}
	}
	apply(5)
	if _, err := db.ExecContext(ctx, `INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,state,uses,command_id,command_fingerprint,generation)
 VALUES('legacy-tenant','identity.legacy.consume',1,decode(repeat('01',32),'hex'),'legacy-used',decode(repeat('02',32),'hex'),date_trunc('second',clock_timestamp())+interval '1 hour',1,'finalized',1,'AQEBAQEBAQEBAQEBAQEBAQ',decode(repeat('03',32),'hex'),1)`); err != nil {
		t.Fatal("populate pre-expansion retained history", err)
	}
	var before, after string
	if err := db.QueryRowContext(ctx, `SELECT row_to_json(c)::text FROM public.capability_identity_one_use c WHERE capability_id='legacy-used'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	apply(8)
	if err := db.QueryRowContext(ctx, `SELECT row_to_json(c)::text FROM public.capability_identity_one_use c WHERE capability_id='legacy-used'`).Scan(&after); err != nil || after != before {
		t.Fatal("forward migrations changed retained original evidence", err)
	}
	var constrained, indexed bool
	if err := db.QueryRowContext(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='public.capability_identity_one_use'::regclass AND conname='capability_magiclink_supersession_shape'`).Scan(&constrained); err != nil || !constrained {
		t.Fatal("expanded original constraint was not validated", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid='public.capability_privacy_download_supersession_candidates'::regclass`).Scan(&indexed); err != nil || !indexed {
		t.Fatal("native concurrent candidate index is unavailable", err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: config.ConnString(), MaxConns: 4, Configure: func(native *database.PoolConfig) error {
		// ConnString retains the parsed DSN; mutating pgx config.Database above
		// does not change it. Every reader must use this owned disposable database.
		native.ConnConfig.Database = name
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(cleanup); err != nil {
			t.Error("close borrowed original-reader pool", err)
		}
	})
	var databaseName string
	if err := pool.Raw().QueryRow(ctx, `SELECT current_database()`).Scan(&databaseName); err != nil || databaseName != name {
		t.Fatal("original-reader pool escaped the owned migration/issuance database", err)
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := conn.Close(cleanup); err != nil {
			t.Error("close disposable download connection", err)
		}
	})
	return conn, pool
}

type storedPrivacyDownload struct {
	binding identity.CommandBinding
	plan    kernel.CapabilityPlan
	proof   capability.Proof
	grant   capability.Grant
}

func seedPrivacyDownload(t *testing.T, conn *pgx.Conn, issuer *Issuer, b identity.CommandBinding, payload capability.Payload, scope *PrivacyExportDownloadSupersessionScope) storedPrivacyDownload {
	t.Helper()
	p, err := issuer.PreparePrivacyExportDownload(t.Context(), b, payload)
	if err != nil {
		t.Fatal("prepare original fixture grant", err)
	}
	plan, err := p.Plan()
	if err != nil {
		t.Fatal(err)
	}
	grants, err := p.Grants()
	if err != nil {
		t.Fatal(err)
	}
	g := grants[0]
	canonical, err := capability.CanonicalPayload(g.Payload(), issuer.limits)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	clear(canonical)
	cp := plan.Grants[0]
	args := inputArgs(kernel.CapabilityReservationBinding{Command: b, Plan: cp})
	args = append(args, string(b.CommandID), []byte(strings.Repeat("f", 32)), "1", string(b.UserID), payload.IssuedAt, payload.NotBefore, g.Header().KeyID, digest[:])
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackPrivacyDownload(t, tx)
	tag, err := tx.Exec(t.Context(), issueSQL, args...)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("insert original fixture provenance through the native SQL boundary", err)
	}
	if scope != nil {
		if tag, err := tx.Exec(t.Context(), privacyDownloadRegisterScopeSQL, string(b.TenantID), scope.digest[:], string(b.CommandID), cp.CapabilityID); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("register test predecessor without rotating its siblings", err)
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	var proof capability.Proof
	if err := p.TransferForDelivery(t.Context(), 0, func(_ context.Context, raw []byte) error {
		var err error
		proof, err = capability.ParseProof(string(raw), capability.DefaultLimits())
		return err
	}); err != nil {
		t.Fatal("retain synthetic already-delivered fixture witness", err)
	}
	t.Cleanup(func() { _ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }) })
	return storedPrivacyDownload{binding: b, plan: cp, proof: proof, grant: g}
}

func privacyDownloadExecutor(tx pgx.Tx) func(context.Context, string, ...any) (int64, error) {
	return func(ctx context.Context, query string, args ...any) (int64, error) {
		tag, err := tx.Exec(ctx, query, args...)
		return tag.RowsAffected(), err
	}
}

func rollbackPrivacyDownload(t *testing.T, tx pgx.Tx) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) && !tx.Conn().IsClosed() {
		t.Error("rollback owned download test transaction", err)
	}
}

func TestPrivacyDownloadSupersessionIntegration(t *testing.T) {
	conn, pool := privacyDownloadDatabase(t)
	i, config, binding, payload := privacyDownloadFixture(t)
	scope, err := PrivacyExportDownloadScopeFromPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	seed := func(mutate func(*identity.CommandBinding, *capability.Payload), selected *PrivacyExportDownloadSupersessionScope) storedPrivacyDownload {
		t.Helper()
		b, p := binding, payload
		b.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		b.CorrelationID = string(b.CommandID)
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		p.ID, p.Caveats = string(id), maps.Clone(payload.Caveats)
		if mutate != nil {
			mutate(&b, &p)
		}
		return seedPrivacyDownload(t, conn, i, b, p, selected)
	}
	issued := seed(nil, &scope)
	reserved := seed(nil, &scope)
	used := seed(nil, &scope)
	terminal := seed(nil, &scope)
	consuming, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for state, record := range map[string]storedPrivacyDownload{"reserved": reserved, "finalized": used, "released": terminal} {
		uses := 0
		if state == "finalized" {
			uses = 1
		}
		if _, err := conn.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET state=$2,uses=$3,command_id=$4,command_fingerprint=decode(repeat('07',32),'hex'),generation=4 WHERE capability_id=$1`, record.plan.CapabilityID, state, uses, string(consuming)); err != nil {
			t.Fatal(err)
		}
	}
	foreignTenant := seed(func(b *identity.CommandBinding, p *capability.Payload) { b.TenantID, p.Tenant = "tenant-b", "tenant-b" }, &scope)
	foreignPurpose := seed(nil, &scope)
	if _, err := conn.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET purpose='identity.magic-link.consume' WHERE capability_id=$1`, foreignPurpose.plan.CapabilityID); err != nil {
		t.Fatal(err)
	}
	foreignPayload := payload
	foreignPayload.Resource = string(binding.CommandID)
	foreignScope, err := PrivacyExportDownloadScopeFromPayload(foreignPayload)
	if err != nil {
		t.Fatal(err)
	}
	foreignExport := seed(func(b *identity.CommandBinding, p *capability.Payload) {
		b.RecordID, p.Resource = foreignPayload.Resource, foreignPayload.Resource
	}, &foreignScope)
	latest := seed(func(_ *identity.CommandBinding, p *capability.Payload) {
		p.Caveats["session_id"], p.Caveats["session_version"] = "session-b", "10"
		p.Caveats["privacy_epoch"], p.Caveats["publication_generation"] = "6", "8"
	}, nil)
	if _, origin, version, err := i.ValidateIssuedProof(t.Context(), pool, issued.proof, privacyDownloadPurpose); err != nil || origin != issued.binding.CommandID || version != config.CurrentReplayKeyVersion {
		t.Fatal("exact unused original was not readable before rotation", err)
	}
	rotate := func(commit bool) {
		t.Helper()
		tx, err := conn.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackPrivacyDownload(t, tx)
		if err := persistPrivacyDownloadSupersession(t.Context(), string(latest.binding.TenantID), string(latest.binding.CommandID), latest.plan.CapabilityID, scope, privacyDownloadExecutor(tx)); err != nil {
			t.Fatal("rotate exact native export family", err)
		}
		if commit {
			if err := tx.Commit(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	marked := func(record storedPrivacyDownload, want bool) {
		t.Helper()
		var superseded sql.NullString
		if err := conn.QueryRow(t.Context(), `SELECT superseded_by_command_id FROM public.capability_identity_one_use WHERE capability_id=$1`, record.plan.CapabilityID).Scan(&superseded); err != nil || superseded.Valid != want || want && superseded.String != string(latest.binding.CommandID) {
			t.Fatal("rotation changed the wrong retained predecessor", err)
		}
	}
	rotate(false)
	marked(issued, false)
	marked(reserved, false)
	rotate(true)
	marked(issued, true)
	marked(reserved, true)
	for _, record := range []storedPrivacyDownload{used, terminal, foreignTenant, foreignPurpose, foreignExport, latest} {
		marked(record, false)
	}
	protected, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var fingerprint [32]byte
	for index := range fingerprint {
		fingerprint[index] = 7
	}
	consumption := kernel.CapabilityReservationBinding{Command: reserved.binding, Plan: reserved.plan, Fingerprint: fingerprint, Generation: 4}
	consumption.Command.CommandID = consuming
	consumeErr := executeConsumption(t.Context(), consumption, false, privacyDownloadExecutor(protected))
	if err := protected.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(consumeErr, identity.ConflictError{}) {
		t.Fatal("existing native one-use operation admitted a superseded reservation", consumeErr)
	}
	if _, _, _, err := i.ValidateIssuedProof(t.Context(), pool, issued.proof, privacyDownloadPurpose); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("rotated predecessor remained currently issued", err)
	}
	for _, record := range []storedPrivacyDownload{issued, reserved, used, terminal} {
		grant, origin, _, err := i.ReadIssuanceOrigin(t.Context(), pool, record.proof, privacyDownloadPurpose)
		if err != nil || origin != record.binding.CommandID || grant.EnvelopeDigest() != record.grant.EnvelopeDigest() {
			t.Fatal("rotation destroyed original recovery/terminal provenance", err)
		}
	}
	if _, _, _, err := i.ValidateIssuedProof(t.Context(), pool, latest.proof, privacyDownloadPurpose); err != nil {
		t.Fatal("new session's exact replacement lost current authority", err)
	}
	var retained bool
	if err := conn.QueryRow(t.Context(), `SELECT state='reserved' AND uses=0 AND command_id=$2 AND generation=4 FROM public.capability_identity_one_use WHERE capability_id=$1`, reserved.plan.CapabilityID, string(consuming)).Scan(&retained); err != nil || !retained {
		t.Fatal("supersession replaced consuming command recovery custody", err)
	}
	for _, query := range []string{
		`UPDATE public.capability_identity_one_use SET supersession_scope=decode('01','hex') WHERE capability_id=$1`,
		`UPDATE public.capability_identity_one_use SET superseded_by_command_id=origin_command_id WHERE capability_id=$1`,
		`UPDATE public.capability_identity_one_use SET purpose='identity.foreign.consume' WHERE capability_id=$1`,
	} {
		if _, err := conn.Exec(t.Context(), query, latest.plan.CapabilityID); err == nil {
			t.Fatal("expanded forward constraint admitted malformed or foreign scope")
		}
	}
	if _, err := conn.Exec(t.Context(), `UPDATE public.capability_identity_one_use SET supersession_scope=$2 WHERE capability_id=$1`, latest.plan.CapabilityID, foreignScope.digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := i.ReadIssuanceOrigin(t.Context(), pool, latest.proof, privacyDownloadPurpose); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("stored foreign family authenticated against signed original", err)
	}
	privacyDownloadScopeLockOracle(t, conn, pool, scope, foreignScope)
}

func privacyDownloadScopeLockOracle(t *testing.T, conn *pgx.Conn, pool *database.Pool, scope, foreign PrivacyExportDownloadSupersessionScope) {
	t.Helper()
	first, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackPrivacyDownload(t, first)
	if err := lockMagicLinkScope(t.Context(), MagicLinkSupersessionScope(scope), privacyDownloadExecutor(first)); err != nil {
		t.Fatal(err)
	}
	second, err := pool.Raw().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackPrivacyDownload(t, second)
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if err := lockMagicLinkScope(ctx, MagicLinkSupersessionScope(foreign), privacyDownloadExecutor(second)); err != nil {
		t.Fatal("different export family incorrectly shares the transaction fence", err)
	}
	wait, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := lockMagicLinkScope(wait, MagicLinkSupersessionScope(scope), privacyDownloadExecutor(second)); err == nil {
		t.Fatal("same export family escaped the held rotation fence")
	}
}
