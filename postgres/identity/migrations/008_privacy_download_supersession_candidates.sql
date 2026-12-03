-- +migrations NoTransaction
-- +migrations Up
-- Install through the existing migration runner's nontransactional lifecycle.
-- The candidate set excludes used, terminal and already superseded history.
CREATE INDEX CONCURRENTLY capability_privacy_download_supersession_candidates
 ON public.capability_identity_one_use(tenant_id,supersession_scope)
 WHERE purpose='identity.privacy-export.download' AND uses=0
 AND superseded_by_command_id IS NULL AND state IN ('issued','reserved');

-- +migrations Down
-- Unsupported: rotation depends on the retained bounded candidate access path.
