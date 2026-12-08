//go:build !kmipkit_no_async

package kmipkit_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"
)

func TestAsync(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewAsyncPool(s.options(), 3)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	defer pool.Close()
	expect(t, pool.Version() == kmipkit.Version21 && pool.Size() == 3 && pool.Idle() == 1, "pool")

	ask := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key")}
	expect(t, pool.ValidateRequest(ask, nil) == nil, "validate")
	preview, err := pool.PreviewRequest(ask, nil)
	expect(t, err == nil && strings.Contains(preview, "a-key"), "preview")
	var failure *kmipkit.Error
	err = pool.ValidateRequest(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.NameID("a-key")}, nil)
	expect(t, errors.As(err, &failure) && failure.NotInVersion, "not in version")

	// Many requests in flight on one thread of the library.
	const keys = 6
	done := make(chan *kmipkit.Pending, keys+1)
	for range keys {
		_, err := pool.Go(aesKey("go-async-key"), &kmipkit.CreateResponse{}, nil, done)
		expect(t, err == nil, "go")
	}
	_, err = pool.Go(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("no-such-object")}, nil, nil, done)
	expect(t, err == nil, "go refused")
	_, err = pool.Go(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.ID{Kind: 77}}, nil, nil, done)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "unreadable request")
	created, refused := 0, 0
	for range keys + 1 {
		pending := <-done
		if pending.Err != nil {
			expect(t, errors.Is(pending.Err, kmipkit.StatusServer), "refused")
			refused++
			continue
		}
		created++
		id := pending.Response.(*kmipkit.CreateResponse).UniqueIdentifier
		_, err := pool.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: id})
		expect(t, err == nil, "destroy through the pool")
	}
	expect(t, created == keys && refused == 1, "answers")

	// A batch, the second naming the object of the first.
	batch := kmipkit.NewBatch()
	var made kmipkit.CreateResponse
	var gone kmipkit.DestroyResponse
	batch.Add(aesKey("go-async-batch"), &made)
	batch.Add(&kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)}, &gone)
	results, err := pool.SendBatch(ctx, batch)
	expect(t, err == nil && results.Len() == 2 && results.Err(0) == nil && results.Err(1) == nil, fmt.Sprint("batch: ", err))
	expect(t, made.UniqueIdentifier.Text != "" && made.UniqueIdentifier == gone.UniqueIdentifier, "the same object")

	// A context that ends stops the wait, not the request.
	soon, cancel := context.WithCancel(ctx)
	cancel()
	_, err = pool.Get(soon, ask)
	expect(t, errors.Is(err, context.Canceled), "cancelled")
}
