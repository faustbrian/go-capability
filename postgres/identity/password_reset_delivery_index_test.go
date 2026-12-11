package identitycapability

import (
	"io/fs"
	"testing"
)

func TestPasswordResetDeliveryIndexMigrationIsOptIn(t *testing.T) {
	base, err := fs.ReadDir(Migrations(), ".")
	if err != nil || len(base) != 8 {
		t.Fatal("the existing capability ledger must not select the optional index", err)
	}
	got, err := fs.ReadDir(PasswordResetDeliveryIndexMigrations(), ".")
	if err != nil || len(got) != 1 || got[0].Name() != "001_password_reset_delivery_origins.sql" || got[0].IsDir() {
		t.Fatal("reset delivery requires a separate one-step index migration", err)
	}
}
