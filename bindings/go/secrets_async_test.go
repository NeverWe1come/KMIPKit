//go:build !kmipkit_no_async

package kmipkit_test

import kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"

// asyncValues are the values of the asynchronous pool that hold a response.
func asyncValues(response kmipkit.Response) map[string]any {
	return map[string]any{"a Pending": &kmipkit.Pending{Request: &kmipkit.GetRequest{}, Response: response}}
}

// asyncResults are those that hold the results of a batch.
func asyncResults(results *kmipkit.BatchResults) map[string]any {
	return map[string]any{"a Pending with results": &kmipkit.Pending{Results: results}}
}
