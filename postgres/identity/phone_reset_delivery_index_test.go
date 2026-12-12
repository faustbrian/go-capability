package identitycapability

import (
	"io/fs"
	"testing"
)

func TestPhoneResetDeliveryIndexMigrationIsOptIn(t *testing.T) {
	if PhoneResetDeliveryIndexMigrationNamespace == "" ||
		PhoneResetDeliveryIndexMigrationNamespace == PasswordResetDeliveryIndexMigrationNamespace ||
		PhoneResetDeliveryIndexMigrationNamespace == MagicLinkDeliveryIndexMigrationNamespace {
		t.Fatal("phone reset delivery requires an independent migration ledger")
	}
	base, err := fs.ReadDir(Migrations(), ".")
	if err != nil || len(base) != 8 {
		t.Fatal("ordinary capability migrations must not select the optional phone origin index", err)
	}
	steps, err := fs.ReadDir(PhoneResetDeliveryIndexMigrations(), ".")
	if err != nil || len(steps) != 1 || steps[0].Name() != "001_phone_password_reset_origins.sql" || steps[0].IsDir() {
		t.Fatal("phone reset delivery requires a separate one-step index migration", err)
	}
}
