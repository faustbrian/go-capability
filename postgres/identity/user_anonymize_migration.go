package identitycapability

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMigrationSource adds the capability/postgres anonymization
// checkpoint and the subject index its bounded revocation batches read.
// Install both phases after the one-use ledger migrations and the kernel
// UserAnonymizeCascadeMigrationSource, before selecting
// UserAnonymizeContributor. The checkpoint phase only adds a table; the index
// builds concurrently outside a transaction, so issuers and consumers keep
// running. An interrupted concurrent build leaves an invalid index of the same
// name: drop it (DROP INDEX CONCURRENTLY
// public.capability_identity_one_use_usable_subject_idx) before rerunning the
// phase. There is no data-loss down migration.
type UserAnonymizeMigrationSource struct {
	CheckpointVersion   migrations.Version
	SubjectIndexVersion migrations.Version
}

// Load returns the ordered phases without I/O. The composition owns the
// permanent version allocations.
func (s UserAnonymizeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.CheckpointVersion == 0 || s.SubjectIndexVersion <= s.CheckpointVersion || s.SubjectIndexVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "capability_user_anonymize_migrations"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	checkpoint, err := migrations.NewMigration(s.CheckpointVersion, "capability_user_anonymize_checkpoint", migrations.TransactionModeDefault, userAnonymizeCheckpointSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	index, err := migrations.NewMigration(s.SubjectIndexVersion, "capability_user_anonymize_subject_index", migrations.TransactionModeNone, userAnonymizeSubjectIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{checkpoint, index}, nil
}

const userAnonymizeCheckpointSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE public.capability_identity_user_anonymizations (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'capability/postgres' CHECK(consumer_id='capability/postgres'),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 command_id identity.directory_id NOT NULL,
 privacy_epoch identity.version NOT NULL,
 revoked numeric NOT NULL DEFAULT 0 CHECK(revoked>=0 AND revoked<18446744073709551615 AND scale(revoked)=0),
 state text COLLATE "C" NOT NULL CHECK(state IN ('pending','applied','not-applicable')),
 occurred_at timestamptz CHECK(isfinite(occurred_at)),
 key_version bigint CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 UNIQUE(tenant_id,user_id,privacy_epoch),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id),
 CHECK((state='pending' AND occurred_at IS NULL AND key_version IS NULL AND acknowledgement IS NULL) OR
 (state IN ('applied','not-applicable') AND occurred_at IS NOT NULL AND key_version IS NOT NULL AND acknowledgement IS NOT NULL)),
 CHECK(state<>'not-applicable' OR revoked=0),
 CHECK(state<>'applied' OR revoked>0)
);
CREATE FUNCTION public.keep_capability_identity_user_anonymization() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR OLD.acknowledgement IS NOT NULL THEN
  RAISE EXCEPTION 'capability anonymization checkpoint is immutable' USING ERRCODE='23514';
 END IF;
 IF NEW.revoked<OLD.revoked OR
    (to_jsonb(NEW)-ARRAY['revoked','state','occurred_at','key_version','acknowledgement']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['revoked','state','occurred_at','key_version','acknowledgement']) THEN
  RAISE EXCEPTION 'capability anonymization binding is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER capability_identity_user_anonymization_guard BEFORE UPDATE OR DELETE
 ON public.capability_identity_user_anonymizations FOR EACH ROW
 EXECUTE FUNCTION public.keep_capability_identity_user_anonymization();`

// The revocation batch and its completion probe read the user's usable grants.
const userAnonymizeSubjectIndexSQL = `CREATE INDEX CONCURRENTLY capability_identity_one_use_usable_subject_idx
 ON public.capability_identity_one_use(tenant_id,subject_id,purpose,replay_key_version,replay_digest)
 WHERE subject_id IS NOT NULL AND uses=0 AND state IN ('issued','reserved')`
