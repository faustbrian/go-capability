package identitycapability

import (
	"io/fs"
	"testing"
)

func TestMagicLinkDeliveryIndexMigrationIsOptIn(t *testing.T) {
	if MagicLinkDeliveryIndexMigrationNamespace == "" || MagicLinkDeliveryIndexMigrationNamespace == PasswordResetDeliveryIndexMigrationNamespace {
		t.Fatal("magic-link delivery requires a separate migration ledger")
	}
	base, err := fs.ReadDir(Migrations(), ".")
	if err != nil || len(base) != 8 {
		t.Fatal("the existing capability history must not select the optional index", err)
	}
	steps, err := fs.ReadDir(MagicLinkDeliveryIndexMigrations(), ".")
	if err != nil || len(steps) != 1 || steps[0].Name() != "001_magic_link_delivery_origins.sql" || steps[0].IsDir() {
		t.Fatal("magic-link delivery requires a separate one-step index migration", err)
	}
}
