//go:build !cgo

package kmipkit

// Without cgo, every file that calls the library is left out, and a program
// that imports the package would fail with one "undefined: kmipkit.X" for
// each name it uses. This file is built only then, and does not compile on
// purpose: what the compiler shows of it is the reason, and nothing else.
// docs/go/troubleshooting.md ("kmipkit needs cgo") says when Go turns it off.
var _ int = "kmipkit needs cgo: set CGO_ENABLED=1 and install a C compiler"
