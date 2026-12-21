-- +migrations NoTransaction
-- +migrations Up
-- Original output custody can outlive capability consumption and expiry.
CREATE INDEX CONCURRENTLY capability_email_otp_reset_origins
 ON public.capability_identity_one_use(tenant_id, subject_id, origin_command_id)
 WHERE purpose='identity.otp.password-reset'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;

-- +migrations Down
-- Forward-only while selected output discovery uses this bounded lookup.
