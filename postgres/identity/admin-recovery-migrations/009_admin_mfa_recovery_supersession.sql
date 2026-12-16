-- +migrations Up
-- Expand only the selected purpose set, retaining every original shape rule.
-- NOT VALID avoids scanning retained history while holding the DDL lock.
-- Forward-only: there is intentionally no Down section. A downgrade must not
-- discard invalidation evidence or forget this installed schema identity.
SET LOCAL lock_timeout = '5s';
ALTER TABLE public.capability_identity_one_use
 DROP CONSTRAINT capability_magiclink_supersession_shape,
 ADD CONSTRAINT capability_magiclink_supersession_shape CHECK (
  (supersession_scope IS NULL AND superseded_by_command_id IS NULL)
  OR (supersession_scope IS NOT NULL AND octet_length(supersession_scope)=32
   AND purpose IN ('identity.magic-link.consume','identity.identifier.verify','identity.privacy-export.download','identity.mfa.admin-account-recovery')
   AND origin_command_id IS NOT NULL
   AND (superseded_by_command_id IS NULL OR (
    octet_length(superseded_by_command_id)=22
    AND superseded_by_command_id ~ '^[A-Za-z0-9_-]{22}$'
    AND superseded_by_command_id<>origin_command_id)))
 ) NOT VALID;
