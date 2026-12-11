-- +migrations NoTransaction
-- +migrations Up
-- Delivery custody can outlive the original grant, including supersession.
CREATE INDEX CONCURRENTLY capability_magic_link_delivery_origins
 ON public.capability_identity_one_use(tenant_id, subject_id, origin_command_id)
 WHERE purpose='identity.magic-link.consume'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL;

-- +migrations Down
-- Forward-only while native delivery cleanup depends on the bounded lookup.
