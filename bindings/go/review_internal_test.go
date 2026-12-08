//go:build !kmipkit_no_async

package kmipkit

import (
	"context"
	"testing"
)

// When the answer arrives as the context of a Send ends, the answer was
// written: Send returns it, not the end of the context (docs/go.md: an
// abandoned Send leaves the response as it was).
func TestAnswerAndEndOfContextTogether(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for n := range 200 {
		pending := &Pending{Done: make(chan *Pending, 1)}
		written := false
		pending.complete(func() { written = true })
		err := wait(ended, pending)
		if written && err != nil {
			t.Fatalf("attempt %d: the response was written and Send says %v", n, err)
		}
	}
	// And an abandoned Pending is not written.
	pending := &Pending{Done: make(chan *Pending, 1)}
	if err := wait(ended, pending); err != context.Canceled {
		t.Fatalf("abandoned: %v", err)
	}
	written := false
	pending.complete(func() { written = true })
	if written {
		t.Fatal("an abandoned Pending was written")
	}
}
