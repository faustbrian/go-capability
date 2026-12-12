-- +migrations NoTransaction
-- +migrations Up
-- Delivery custody can outlive a consumed, expired or revoked phone reset
-- grant. Retain the original account/command lookup independently of state.
CREATE INDEX CONCURRENTLY capability_identity_one_use_phone_password_reset_origin_idx
 ON public.capability_identity_one_use(tenant_id, subject_id, origin_command_id)
 WHERE purpose='identity.phone.password-reset-complete'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;

-- +migrations Down
-- Forward-only while native delivery cleanup depends on the bounded lookup.
