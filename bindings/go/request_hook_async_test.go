//go:build !kmipkit_no_async

package kmipkit_test

import (
	"errors"
	"testing"

	kmipkit "github.com/NeverWe1come/KMIPKit/bindings/go"
)

func TestTheAsynchronousPoolAsksTheHookToo(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.RequestHook = noDestroy
	pool, err := kmipkit.NewAsyncPool(options, 1)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	created, err := pool.Create(ctx, aesKey("go-hook-async"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	id := created.UniqueIdentifier
	_, err = pool.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: id})
	expect(t, errors.Is(err, kmipkit.StatusRefused), "refused")
	expect(t, pool.Close() == nil, "close")
	destroy(t, s.connect(t, s.options()), id.Text)
}
