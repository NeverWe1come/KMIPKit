//go:build !cgo

package agility

// Without cgo, every file that calls the library is left out. This file is
// built only then, and does not compile on purpose: what the compiler
// shows of it is the reason.
var _ int = "kmipkit-agility needs cgo: set CGO_ENABLED=1 and install a C compiler"
