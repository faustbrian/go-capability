-- +migrations NoTransaction
-- +migrations Up
-- Matches the native predecessor UPDATE's exact tenant+target+purpose family,
-- not reset/channel versions or a possibly absent earlier scope marker.
-- The native runner owns dirty-state recovery of interrupted concurrent builds.
-- Forward-only: there is intentionally no Down section.
CREATE INDEX CONCURRENTLY capability_admin_mfa_recovery_supersession_candidates
 ON public.capability_identity_one_use(tenant_id,subject_id)
 WHERE purpose='identity.mfa.admin-account-recovery' AND uses=0
 AND superseded_by_command_id IS NULL AND state IN ('issued','reserved');
