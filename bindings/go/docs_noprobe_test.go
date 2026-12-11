//go:build kmipkit_no_probe

package kmipkit_test

// Built without the probe, the guide's Go (which uses it) cannot compile:
// TestDocumentationCompiles is skipped.
func init() { docsGo = false }
