-- +migrations NoTransaction
-- +migrations Up
-- Delivery custody can outlive a consumed or expired grant. Index the
-- original account and command regardless of the retained grant's state.
CREATE INDEX CONCURRENTLY capability_password_reset_delivery_origins
 ON public.capability_identity_one_use(tenant_id, subject_id, origin_command_id)
 WHERE purpose='identity.password.reset-complete'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;

-- +migrations Down
-- Forward-only while native delivery cleanup depends on the bounded lookup.
