package identitycapability

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"strings"

	migrations "github.com/faustbrian/go-migrations/v3"
)

//go:embed admin-recovery-migrations/*.sql
var adminRecoveryMigrationFiles embed.FS

// AdminMFARecoverySupersessionMigrationSource explicitly extends the same native
// capability ledger with 009 expansion, 010 validation and 011 concurrent index.
// The existing Migrations source and its 001–008 bytes remain unchanged. No
// runtime feature, issuer, consumer, worker or new ledger is selected here.
//
// Install this source with the existing capability backend/namespace before
// enabling native administrative recovery issuance. Startup must support the
// native nontransactional index lifecycle, rather than wrapping this complete
// history in one transaction. Keep this full source configured after installation
// even if issuance is disabled; the default shorter source cannot recognize the
// retained suffix. All three new migrations are explicitly irreversible.
//
// Load reads only embedded immutable files, honors context and source budgets,
// and returns no partial history on failure. Copies support concurrent loads.
type AdminMFARecoverySupersessionMigrationSource struct{}

// Load delegates parsing, ordering and identity checks to the native source
// owner, preserving the original eight migration identities and checksums.
func (AdminMFARecoverySupersessionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil {
		return nil, migrations.ErrInvalidSource
	}
	source, err := migrations.NewFSSource(adminRecoveryMigrationSourceFiles{}, ".")
	if err != nil {
		return nil, err
	}
	return source.Load(ctx)
}

// This adapter joins only this owner's two fixed embedded directories. It is
// not a migration registry, caller-provided filesystem or alternate ledger.
type adminRecoveryMigrationSourceFiles struct{}

func (adminRecoveryMigrationSourceFiles) ReadDir(ctx context.Context, root string, limits migrations.SourceDirectoryLimits) ([]migrations.SourceEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if root != "." {
		return nil, fs.ErrNotExist
	}
	suffix, err := fs.Sub(adminRecoveryMigrationFiles, "admin-recovery-migrations")
	if err != nil {
		return nil, err
	}
	var out []migrations.SourceEntry
	total := 0
	for _, source := range []fs.FS{Migrations(), suffix} {
		entries, err := fs.ReadDir(source, ".")
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			name := entry.Name()
			if len(out) >= limits.MaxEntries || len(name) > limits.MaxNameBytes || len(name) > limits.MaxTotalNameBytes-total {
				return nil, migrations.ErrSourceLimit
			}
			total += len(name)
			out = append(out, migrations.SourceEntry{Name: name, Directory: entry.IsDir()})
		}
	}
	return out, ctx.Err()
}

func (adminRecoveryMigrationSourceFiles) ReadFile(ctx context.Context, name string, maximum int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !fs.ValidPath(name) || strings.Contains(name, "/") {
		return nil, fs.ErrNotExist
	}
	source := fs.FS(adminRecoveryMigrationFiles)
	path := "admin-recovery-migrations/" + name
	info, err := fs.Stat(source, path)
	if errors.Is(err, fs.ErrNotExist) {
		source, path = Migrations(), name
		info, err = fs.Stat(source, path)
	}
	if err != nil {
		return nil, err
	}
	if info.Size() > int64(maximum) {
		return nil, migrations.ErrSourceLimit
	}
	wire, err := fs.ReadFile(source, path)
	if err != nil {
		return nil, err
	}
	return wire, ctx.Err()
}
