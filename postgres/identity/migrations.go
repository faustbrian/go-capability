package identitycapability

import (
	"embed"
	"io/fs"
)

//go:embed migrations/*.sql reset-delivery-migrations/*.sql magic-link-delivery-migrations/*.sql phone-reset-delivery-migrations/*.sql
var files embed.FS

// Migrations returns additive forward-only migrations rooted at filenames. Use
// a separate migration ledger from the legacy consumption store. No legacy row
// is imported, reset or removed. Downgrade is unsupported because deleting
// retained one-time state permits replay. Application roles must not own tables
// or have DDL, TRUNCATE, DELETE or trigger-disable privileges. Issuance and
// retirement must use owned phases, never client-controlled inserts. The native
// Issuer owns original inserts; retention/revocation phases remain unfinished.
func Migrations() fs.FS { source, _ := fs.Sub(files, "migrations"); return source }

// PasswordResetDeliveryIndexMigrationNamespace owns the opt-in index ledger.
const PasswordResetDeliveryIndexMigrationNamespace = "identity_capability_reset_delivery"

// PasswordResetDeliveryIndexMigrations returns the separate forward-only
// concurrent index migration for original native email/password-reset delivery.
// Apply Migrations first and run this source in its own namespace. Applying it
// does not change issuance, proof consumption or the default migration history.
func PasswordResetDeliveryIndexMigrations() fs.FS {
	source, _ := fs.Sub(files, "reset-delivery-migrations")
	return source
}

// MagicLinkDeliveryIndexMigrationNamespace owns the opt-in index ledger.
const MagicLinkDeliveryIndexMigrationNamespace = "identity_capability_magic_link_delivery"

// MagicLinkDeliveryIndexMigrations returns the separate forward-only
// concurrent index migration for original native magic-link deliveries.
// Apply Migrations first and run this source in its own namespace. The index
// finds retained origins but does not authorize delivery cleanup or change
// issuance, proof consumption or the default migration history.
func MagicLinkDeliveryIndexMigrations() fs.FS {
	source, _ := fs.Sub(files, "magic-link-delivery-migrations")
	return source
}

// PhoneResetDeliveryIndexMigrationNamespace owns the opt-in phone reset index ledger.
const PhoneResetDeliveryIndexMigrationNamespace = "identity_capability_phone_reset_delivery"

// PhoneResetDeliveryIndexMigrations returns the separate forward-only
// concurrent origin index migration for original native phone password resets.
// Apply Migrations first and run this source in its own namespace. The index
// finds retained origins but does not authorize delivery cleanup or change
// issuance, proof consumption or any existing migration history.
func PhoneResetDeliveryIndexMigrations() fs.FS {
	source, _ := fs.Sub(files, "phone-reset-delivery-migrations")
	return source
}
