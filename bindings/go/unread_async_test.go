//go:build !kmipkit_no_async

package kmipkit_test

import (
	"testing"

	kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"
)

// An asynchronous pool keeps an answer that cannot be read as a client
// does: its error is copied from the one the library lends.
func TestAnAsyncCallKeepsAnUnreadAnswer(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewAsyncPool(unreadableOptions(s, kmipkit.EncodingJSON), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	err = pool.SendWith(ctx, &kmipkit.QueryRequest{}, nil, &kmipkit.CallOptions{KeepUnreadAnswer: 9})
	kept(t, unreadableError(t, err), kmipkit.EncodingJSON, unreadableJSON, 9)
	err = pool.SendWith(ctx, &kmipkit.QueryRequest{}, nil, nil)
	expect(t, unreadableError(t, err).UnreadAnswer() == nil, "kept without being asked")
}
