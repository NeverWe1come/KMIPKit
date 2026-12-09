//go:build kmipkit_no_async

package kmipkit_test

// Built without the asynchronous pool, the guide's Go (which uses it)
// cannot compile: TestDocumentationCompiles is skipped.
func init() { docsAsync = false }
