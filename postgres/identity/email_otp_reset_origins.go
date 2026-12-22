package identitycapability

import (
	"embed"
	"io/fs"
)

//go:embed email-otp-reset-origin-migrations/*.sql
var emailOTPResetOriginFiles embed.FS

// EmailOTPResetOriginIndexMigrationNamespace owns the selected origin index's
// separate opt-in ledger. Ordinary capability and reset histories are unchanged.
const EmailOTPResetOriginIndexMigrationNamespace = "identity_capability_email_otp_reset_origins"

// EmailOTPResetOriginIndexMigrations supplies a forward-only concurrent index
// over retained selected email-code reset origins. Apply Migrations first and
// run this source outside a transaction in its separate namespace. It changes
// neither issuance nor consumption and confers no erasure authority. A failed
// build may leave an invalid index; drop that exact index concurrently before
// retrying. Keep it installed while selected origin discovery is enabled.
func EmailOTPResetOriginIndexMigrations() fs.FS {
	source, _ := fs.Sub(emailOTPResetOriginFiles, "email-otp-reset-origin-migrations")
	return source
}
