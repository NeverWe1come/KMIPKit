//go:build !kmipkit_no_async

package kmipkit_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	kmipkit "github.com/NeverWe1come/KMIPKit/bindings/go"
)

// Over the asynchronous pool: DetectProfile, and its answer to Query,
// identified.
func TestTheAsynchronousPoolsAnswerToQueryIsIdentified(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.Port = s.identityPorts[cosmianServer]
	pool, err := kmipkit.NewAsyncPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	answer, err := pool.Query(ctx, &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation}})
	if err != nil {
		t.Fatal(err)
	}
	detected, err := kmipkit.IdentifyProfile(answer)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, detected.Profile() != nil && detected.Profile().String() == "Cosmian KMS 5.30.0", detected.String())
	asked, err := pool.DetectProfile(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, asked.String() == detected.String(), asked.String())
	// A context already done: nothing sent.
	done, cancel := context.WithCancel(ctx)
	cancel()
	_, err = pool.DetectProfile(done)
	expect(t, errors.Is(err, context.Canceled), fmt.Sprint(err))
}
