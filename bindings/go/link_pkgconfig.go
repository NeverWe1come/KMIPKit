//go:build !kmipkit_manual

package kmipkit

// How the C library is found: pkg-config, with the kmipkit.pc that
// `make -C crates/kmipkit-ffi install` installs (or that `make` in
// bindings/go writes for the library built in the repository). Built with
// the tag kmipkit_manual, nothing is said here and CGO_CFLAGS and
// CGO_LDFLAGS say where the header and the library are: the way on Windows,
// which has no pkg-config.

// #cgo pkg-config: kmipkit
import "C"
