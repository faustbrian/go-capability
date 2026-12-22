package identitycapability

import (
	"context"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// PrepareOTPPasswordResetRecipient prepares one original hidden email-code reset
// grant under the exact anonymous OTPPasswordResetRequestOperation. It preserves
// that request and selects its existing recipient through ResetRecipientUserID;
// ordinary reset, signup and generic issuance cannot substitute for this profile.
//
// This bounded pre-transaction call performs no SQL, code verification, delivery
// or recovery admission. The native password, OTP and factor owners must prove
// the complete original browser/challenge scope and current recovery authority.
// Staging still requires their exact coordinator Work and its invocation-bound
// verified-email/password recipient fence. Retain the returned original custody
// across retries and unknown outcomes; encrypted restoration renews neither
// disclosure nor expiry. Cancellation, borrowed inputs and redacted errors follow
// Prepare. This method does not enable the Kernel's closed native preparation.
func (i *Issuer) PrepareOTPPasswordResetRecipient(ctx context.Context, b identity.CommandBinding, user identity.UserID, input capability.Payload) (PreparedIssuance, error) {
	if user == "" || !otpResetRecipientBinding(b) {
		return PreparedIssuance{}, invalid()
	}
	return i.prepare(ctx, b, "", user, "", []capability.Payload{input})
}

func otpResetRecipientBinding(b identity.CommandBinding) bool {
	if b.ValidateFor(identity.OTPPasswordResetRequestOperation()) != nil {
		return false
	}
	_, err := identity.ParsePreAuthTransactionID(b.AnonymousFlowID)
	return err == nil
}

func resetRecipientPurpose(b identity.CommandBinding) capability.Purpose {
	if otpResetRecipientBinding(b) {
		return "identity.otp.password-reset"
	}
	return "identity.password.reset-complete"
}

func otpResetRecipientPurposeAllowed(b identity.CommandBinding, purpose capability.Purpose) bool {
	if b.SchemaID == identity.OTPPasswordResetRequestOperation().SchemaID || purpose == "identity.otp.password-reset" {
		return otpResetRecipientBinding(b) && purpose == "identity.otp.password-reset"
	}
	return true
}
