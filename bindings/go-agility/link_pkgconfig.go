//go:build !kmipkit_manual

package agility

// How the C library is found: pkg-config, with the kmipkit_agility.pc that
// `make` in bindings/go-agility writes for the library built in the
// repository. Built with the tag kmipkit_manual, nothing is said here and
// CGO_CFLAGS and CGO_LDFLAGS say where the headers (kmipkit_agility.h and
// the core's kmipkit.h) and the library are: the way on Windows.

// #cgo pkg-config: kmipkit_agility
import "C"
