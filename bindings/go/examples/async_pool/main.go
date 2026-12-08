//go:build !kmipkit_no_async

// Use the server without blocking a goroutine while a request is in flight.
//
// The asynchronous pool takes the same options and the same requests as the
// client of the other examples. AsyncPool.Go hands it a request and returns
// at once; the pool has a thread of its own that sends the requests over its
// connections, and the answer arrives on a channel, as with net/rpc. There
// is no event loop to bring.
//
// Send and the methods named after the operations do the same and wait for
// the answer: they are what most programs use, and they stop waiting when
// the context ends (the request goes on; its answer is dropped).
//
//	go run ./examples/async_pool
package main

import (
	"context"
	"fmt"
	"time"

	kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"
	"github.com/NeverWe1come/KMIPKit-Final/bindings/go/examples/internal/common"
)

const (
	tasks       = 8
	connections = 3
	messages    = 10
)

// task is MESSAGES messages to encrypt, one after the other.
type task struct {
	number  int
	message int
}

func (t *task) request(key string, parameters *kmipkit.Item) *kmipkit.EncryptRequest {
	return &kmipkit.EncryptRequest{
		UniqueIdentifier:        kmipkit.TextID(key),
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes(fmt.Appendf(nil, "message %d of task %d", t.message, t.number)),
	}
}

func encryptAll(pool *kmipkit.AsyncPool, key string) error {
	parameters := kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES))

	// One channel receives every answer. It is buffered for all that can be
	// in flight at once, so the pool never waits for this goroutine.
	done := make(chan *kmipkit.Pending, tasks)
	// Which task an answer is for: the response given to Go comes back in
	// the Pending.
	owners := make(map[kmipkit.Response]*task, tasks)
	send := func(t *task) error {
		// The request is read before Go returns: it can be changed or
		// dropped. If Go fails, nothing arrives on the channel.
		response := &kmipkit.EncryptResponse{}
		owners[response] = t
		if _, err := pool.Go(t.request(key, parameters), response, nil, done); err != nil {
			delete(owners, response)
			return err
		}
		return nil
	}

	// The tasks: each sends a message and, when it is answered, the next.
	// All of them are in flight at once, over the connections of the pool,
	// and no goroutine of the program is blocked meanwhile but this one,
	// which only reads the channel.
	for number := range tasks {
		if err := send(&task{number: number}); err != nil {
			return err
		}
	}
	for running := tasks; running > 0; {
		pending := <-done
		if pending.Err != nil {
			// Wait for what is still in flight, then say what failed.
			for running--; running > 0; running-- {
				<-done
			}
			return pending.Err
		}
		t := owners[pending.Response]
		delete(owners, pending.Response)
		if t.message++; t.message < messages {
			if err := send(t); err != nil {
				return err
			}
		} else {
			running--
		}
	}
	return nil
}

func example(ctx context.Context) (err error) {
	// The options are the ones of the synchronous client: what they say
	// about retries, connections per request, the trace or the encoding
	// means the same. The first connection is opened now, to agree with the
	// server on the version of KMIP.
	options := common.Options()
	options.Retry = &kmipkit.Retry{Attempts: 3, Delay: 100 * time.Millisecond}
	pool, err := kmipkit.NewAsyncPool(options, connections)
	if err != nil {
		return err
	}
	// Closing the pool waits for everything in flight, then stops its thread.
	defer pool.Close()

	// Create the key. The program has nothing else to do: it waits.
	created, err := pool.Create(ctx, &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddName(common.UniqueName("async"), kmipkit.NameTypeUninterpretedTextString).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)),
	})
	if err != nil {
		return err
	}
	key := created.UniqueIdentifier.Text
	defer func() {
		// Remove the key, whatever happened. Nothing is in flight here.
		_, _ = pool.Revoke(ctx, &kmipkit.RevokeRequest{
			UniqueIdentifier: kmipkit.TextID(key),
			RevocationReason: common.RevocationReason(""),
		})
		_, _ = pool.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID(key)})
	}()
	if _, err := pool.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: kmipkit.TextID(key)}); err != nil {
		return err
	}

	started := time.Now()
	if err := encryptAll(pool, key); err != nil {
		return err
	}
	fmt.Printf("%d messages encrypted by %d tasks over %d connections in %.3f ms\n",
		tasks*messages, tasks, pool.Idle(), float64(time.Since(started).Microseconds())/1000)
	return nil
}

func main() {
	common.Exit(example(context.Background()))
}
