//go:build !kmipkit_no_async

package kmipkit_test

import (
	"fmt"
	"testing"
	"time"

	kmipkit "github.com/NeverWe1come/KMIPKit/bindings/go"
)

// An asynchronous pool compares the identifiers as a client does, and a
// call that turns it off reads the response as it is.
func TestAnAsyncCallAboutAnotherObject(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, otherOptions(s))
	id := createKey(t, client, "identifier check async")
	defer func() {
		err := client.SendWith(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID(id)}, nil, identifierOff)
		expect(t, err == nil, fmt.Sprint("destroy: ", err))
	}()
	options := otherOptions(s)
	options.ExchangeTimeout = 10 * time.Second
	pool, err := kmipkit.NewAsyncPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	request := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}
	aboutAnother(t, pool.SendWith(ctx, request, &kmipkit.GetResponse{}, nil), id)
	var got kmipkit.GetResponse
	err = pool.SendWith(ctx, request, &got, identifierOff)
	expect(t, err == nil && got.UniqueIdentifier.Text == id+"-other", fmt.Sprint("off for a call: ", err))
}
