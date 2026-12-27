package identitycapability

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeConfigurationIsValidatedWithoutIO(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	valid := UserAnonymizeConfig{MaximumDuration: time.Second, ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}},
		RetentionPolicyVersion: 1, CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	if _, err := NewUserAnonymizeContributor(nil, valid); err == nil {
		t.Fatal("a nil pool was admitted")
	}
	pool := &database.Pool{}
	for name, mutate := range map[string]func(*UserAnonymizeConfig){
		"duration":    func(c *UserAnonymizeConfig) { c.MaximumDuration = 6 * time.Second },
		"contract":    func(c *UserAnonymizeConfig) { c.ConsumerContract.Version = 0 },
		"fingerprint": func(c *UserAnonymizeConfig) { c.ConsumerContract.Fingerprint = [32]byte{} },
		"retention":   func(c *UserAnonymizeConfig) { c.RetentionPolicyVersion = 0 },
		"current":     func(c *UserAnonymizeConfig) { c.CurrentKeyVersion = 6 },
		"mislabelled": func(c *UserAnonymizeConfig) {
			c.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{6: key}
			c.CurrentKeyVersion = 6
		},
		"no keys": func(c *UserAnonymizeConfig) { c.RetainedKeys = nil },
	} {
		config := valid
		mutate(&config)
		if _, err := NewUserAnonymizeContributor(pool, config); err == nil {
			t.Fatal("invalid configuration admitted:", name)
		}
	}
	if s := fmt.Sprintf("%v %+v", valid, UserAnonymizeResult{}); strings.Contains(s, "map[") || !strings.Contains(s, "redacted") {
		t.Fatal("configuration or result disclosed", s)
	}
	var none *UserAnonymizeContributor
	if _, err := none.Contribute(context.Background(), kernel.UserAnonymizeCascadeScope{}, 1); err == nil {
		t.Fatal("a nil contributor contributed")
	}
	if _, err := none.ReadUserAnonymizeCapabilityCompletion(context.Background(), pgx.Tx(nil), kernel.UserAnonymizeCascadeScope{}); err == nil {
		t.Fatal("a nil contributor read a completion")
	}
}

func TestUserAnonymizeMigrationSource(t *testing.T) {
	for _, s := range []UserAnonymizeMigrationSource{{}, {CheckpointVersion: 2, SubjectIndexVersion: 2}, {CheckpointVersion: 3, SubjectIndexVersion: 2}} {
		if _, err := s.Load(context.Background()); err == nil {
			t.Fatal("invalid versions admitted", s)
		}
	}
	steps, err := (UserAnonymizeMigrationSource{CheckpointVersion: 7, SubjectIndexVersion: 8}).Load(context.Background())
	if err != nil || len(steps) != 2 || steps[0].Version() != 7 || steps[1].Version() != 8 {
		t.Fatal("two ordered phases", err)
	}
	if !strings.Contains(steps[0].UpSQL(), "BEFORE UPDATE OR DELETE") || !strings.Contains(steps[1].UpSQL(), "CREATE INDEX CONCURRENTLY") {
		t.Fatal("the checkpoint must be guarded and the index built concurrently")
	}
}
