-- +migrations Up
-- The validation lock allows concurrent ordinary reads and writes.
SET LOCAL lock_timeout = '5s';
ALTER TABLE public.capability_identity_one_use
 VALIDATE CONSTRAINT capability_magiclink_supersession_shape;

-- +migrations Down
-- Unsupported: retained invalidation evidence must remain constrained.
