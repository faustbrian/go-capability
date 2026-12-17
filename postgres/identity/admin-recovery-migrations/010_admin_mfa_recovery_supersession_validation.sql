-- +migrations Up
-- Validate after the expansion transaction releases its exclusive DDL lock.
-- Ordinary reads/writes may continue during this retained-history scan.
-- Forward-only: there is intentionally no Down section.
SET LOCAL lock_timeout = '5s';
ALTER TABLE public.capability_identity_one_use
 VALIDATE CONSTRAINT capability_magiclink_supersession_shape;
