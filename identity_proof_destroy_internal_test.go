package capability

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestIdentityProofDestroyErasesOwnedCapacityAndInvalidatesAliases(t *testing.T) {
	config, token := identityFixture(t)
	owned := make([]byte, len(token), len(token)+32)
	copy(owned, token)
	for i := len(owned); i < cap(owned); i++ {
		owned[:cap(owned)][i] = 0xa5
	}
	proof := Proof{state: &proofState{token: owned}}
	alias := proof
	snapshot, err := proof.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(snapshot)
	proof.Destroy()
	alias.Destroy()
	(Proof{}).Destroy()
	if proof.state.token != nil || !bytes.Equal(owned[:cap(owned)], make([]byte, cap(owned))) {
		t.Fatal("destroy retained owned allocation capacity")
	}
	if string(snapshot) != token {
		t.Fatal("destroy changed an independently acquired snapshot")
	}
	if err := alias.ValidateBounds(1, len(token)); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("destroyed alias retained valid custody", err)
	}
	if err := alias.Transfer(t.Context(), func(context.Context, []byte) error {
		t.Error("destroyed proof reached a transport callback")
		return nil
	}); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("destroyed proof transferred", err)
	}
	service, err := NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := service.Verify(t.Context(), alias, Purpose(internalPayload().Operation), internalPayload().Audiences[0])
	if !errors.Is(err, ErrInvalidToken) || grant.Payload().ID != "" || grant.EnvelopeDigest() != ([32]byte{}) {
		t.Fatal("destroyed proof produced verification authority")
	}
}

func TestIdentityProofDestroyAfterCanceledConsumerErasesCustody(t *testing.T) {
	_, token := identityFixture(t)
	proof := mustProof(t, token)
	owned := proof.state.token[:cap(proof.state.token)]
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := proof.Transfer(ctx, func(context.Context, []byte) error {
		t.Error("canceled consumer borrowed proof")
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatal("original canceled transfer semantics changed", err)
	}
	if err := proof.ValidateBounds(1, len(token)); err != nil {
		t.Fatal("pre-cancellation unexpectedly consumed custody", err)
	}
	proof.Destroy()
	if !bytes.Equal(owned, make([]byte, len(owned))) {
		t.Fatal("canceled consumer cleanup retained owned bytes")
	}
	if err := proof.ValidateBounds(1, len(token)); !errors.Is(err, ErrInvalidToken) {
		t.Fatal("canceled consumer cleanup retained custody", err)
	}
}

func TestIdentityProofDestroyDoesNotInterruptAdmittedTransfer(t *testing.T) {
	_, token := identityFixture(t)
	proof := mustProof(t, token)
	alias := proof
	entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	var exposed []byte
	var once sync.Once
	release := func() { once.Do(func() { close(resume) }) }
	t.Cleanup(func() {
		release()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("admitted transfer did not finish")
		}
	})
	go func() {
		defer close(done)
		result <- proof.Transfer(t.Context(), func(_ context.Context, borrowed []byte) error {
			exposed = borrowed[:cap(borrowed)]
			close(entered)
			<-resume
			alias.Destroy()
			if string(borrowed) != token {
				return errors.New("destroy changed an admitted borrow")
			}
			return nil
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("transfer did not reach borrow boundary")
	}
	alias.Destroy()
	release()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal("destroy interrupted admitted transfer", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("admitted transfer did not return")
	}
	proof.Destroy()
	if !bytes.Equal(exposed, make([]byte, len(exposed))) {
		t.Fatal("transfer no longer erased its borrowed allocation")
	}
}

func TestIdentityProofDestroyConcurrentTransferHasOneCustodyWinner(t *testing.T) {
	_, token := identityFixture(t)
	for range 64 {
		proof := mustProof(t, token)
		owned := proof.state.token[:cap(proof.state.token)]
		start := make(chan struct{})
		var wg sync.WaitGroup
		var transferErr error
		wg.Go(func() {
			<-start
			proof.Destroy()
		})
		wg.Go(func() {
			<-start
			transferErr = proof.Transfer(t.Context(), func(_ context.Context, borrowed []byte) error {
				if string(borrowed) != token {
					return errors.New("concurrent destroy changed admitted borrow")
				}
				return nil
			})
		})
		close(start)
		wg.Wait()
		if transferErr != nil && !errors.Is(transferErr, ErrInvalidToken) {
			t.Fatal("custody race returned an unexpected outcome", transferErr)
		}
		if !bytes.Equal(owned, make([]byte, len(owned))) {
			t.Fatal("custody race retained owned bytes")
		}
		if err := proof.ValidateBounds(1, len(token)); !errors.Is(err, ErrInvalidToken) {
			t.Fatal("custody race left a usable alias", err)
		}
	}
}
