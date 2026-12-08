//go:build kmipkit_no_async

package kmipkit_test

import kmipkit "github.com/NeverWe1come/KMIPKit-Final/bindings/go"

// Without the asynchronous pool there is no Pending.
func asyncValues(kmipkit.Response) map[string]any { return nil }

func asyncResults(*kmipkit.BatchResults) map[string]any { return nil }
