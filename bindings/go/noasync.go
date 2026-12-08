//go:build kmipkit_no_async

package kmipkit

// Built with the tag kmipkit_no_async, the binding has no AsyncPool: for a
// library built without its asynchronous pool (`cargo build -p kmipkit-ffi
// --no-default-features`), which has no kmip_async_* functions.

// #cgo CFLAGS: -DKMIP_NO_ASYNC
import "C"
