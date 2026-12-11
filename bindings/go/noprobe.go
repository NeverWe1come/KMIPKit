//go:build kmipkit_no_probe

package kmipkit

// Built with the tag kmipkit_no_probe, the binding has no Probe: for a
// library built without it (`cargo build -p kmipkit-ffi
// --no-default-features`), which has no kmip_probe_* functions.

// #cgo CFLAGS: -DKMIP_NO_PROBE
import "C"
