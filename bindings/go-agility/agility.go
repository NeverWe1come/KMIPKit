// Package agility is crypto-agility for KMIPKit: policies kept outside the
// program, applied to every request a client sends, and keys made as their
// recipes say (docs/agility.md; the guide: docs/go/agility.md).
//
// It is a module of its own, next to the core's
// (github.com/NeverWe1come/KMIPKit/bindings/go), on the C library
// kmipkit_agility_c, as the core runs on kmipkit_c: the two libraries pass
// each other only the request message, in TTLV, and what the policies say
// of it. Everything here may be used from any goroutine.
package agility

// #include <stdlib.h>
// #include "kmipkit_agility.h"
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

// Status is the kind of a failure of the library.
type Status uint32

const (
	// StatusConfiguration: a server profile that does not exist, or a
	// setting that cannot be used.
	StatusConfiguration Status = 1
	// StatusRefused: the guard refused: no policy in force has the recipe,
	// or its policy is deprecated.
	StatusRefused Status = 14
	// StatusInvalidArgument: an argument that cannot be used.
	StatusInvalidArgument Status = 100
	// StatusInvalidPolicy: a policy that cannot be read or is not valid; a
	// signed policy whose signature is missing, of a key not trusted, or
	// wrong.
	StatusInvalidPolicy Status = 120
	// StatusIO: a file that cannot be read.
	StatusIO Status = 121
	// StatusSignature: a key that cannot be read, or a signature that
	// cannot be made.
	StatusSignature Status = 122
	// StatusUnavailable: a store's source could not give its policies the
	// first time.
	StatusUnavailable Status = 123
	// StatusFailed: Deprecate or Restore could not write the new version.
	StatusFailed Status = 124
)

// Error is what went wrong: its Kind and, for a policy that cannot be read,
// where in its text: Line and Column (from 1; 0 if none) and Key
// ("rules[2].allow", or ""). What the server or the connection says is the
// core's *kmipkit.Error.
type Error struct {
	Kind    Status
	Message string
	Line    int
	Column  int
	Key     string
}

func (e *Error) Error() string { return e.Message }

// ErrClosed is the error of an object used after Close.
var ErrClosed = errors.New("kmipkit-agility: used after Close")

// call calls f with a pointer to an error, and gives an *Error if the
// status it returns is not 0.
func call(f func(**C.kmip_agility_error) C.kmip_status) error {
	var failure *C.kmip_agility_error
	status := f(&failure)
	if status == 0 {
		return nil
	}
	if failure == nil {
		return &Error{Kind: Status(status), Message: fmt.Sprintf("kmipkit-agility: status %d", status)}
	}
	defer C.kmip_agility_error_free(failure)
	return &Error{
		Kind:    Status(status),
		Message: C.GoString(C.kmip_agility_error_message(failure)),
		Line:    int(C.kmip_agility_error_line(failure)),
		Column:  int(C.kmip_agility_error_column(failure)),
		Key:     C.GoString(C.kmip_agility_error_key(failure)),
	}
}

// strings holds the C strings of a call, freed by free.
type cstrings []*C.char

// of is text as a C string; "" is NULL.
func (s *cstrings) of(text string) *C.char {
	if text == "" {
		return nil
	}
	c := C.CString(text)
	*s = append(*s, c)
	return c
}

func (s *cstrings) free() {
	for _, c := range *s {
		C.free(unsafe.Pointer(c))
	}
}

// taken is the C string the library gave, which is then freed.
func taken(text *C.char) string {
	defer C.kmip_agility_string_free(text)
	return C.GoString(text)
}

// listOf is the texts of a kmip_agility_strings, which is then freed.
func listOf(list *C.kmip_agility_strings) []string {
	defer C.kmip_agility_strings_free(list)
	texts := []string{}
	for index := range C.kmip_agility_strings_count(list) {
		texts = append(texts, C.GoString(C.kmip_agility_strings_at(list, index)))
	}
	return texts
}

func milliseconds(d time.Duration) C.uint64_t {
	if d <= 0 {
		return 0
	}
	return C.uint64_t(max(d.Milliseconds(), 1))
}

// owned is a pointer P of the library: freed by Close, or once the Go value
// that holds it is no longer reachable.
type owned[P any] struct {
	mu      sync.Mutex
	pointer P
	held    bool
	cleanup runtime.Cleanup
	free    func(P)
}

// own makes holder the owner of pointer, through its field o.
func own[H, P any](holder *H, o *owned[P], pointer P, free func(P)) {
	o.pointer, o.held, o.free = pointer, true, free
	o.cleanup = runtime.AddCleanup(holder, free, pointer)
}

func (o *owned[P]) get() (P, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.held {
		var none P
		return none, ErrClosed
	}
	return o.pointer, nil
}

// take is the pointer, which the caller now owns.
func (o *owned[P]) take() (P, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var none P
	if !o.held {
		return none, ErrClosed
	}
	pointer := o.pointer
	o.pointer, o.held = none, false
	o.cleanup.Stop()
	return pointer, nil
}

func (o *owned[P]) close() {
	if pointer, err := o.take(); err == nil {
		o.free(pointer)
	}
}

// pointers is a C array of keys, allocated with malloc: C may not be given
// Go memory that a C structure points to.
func pointers[P any](keys []P) (*P, func()) {
	if len(keys) == 0 {
		return nil, func() {}
	}
	array := (*P)(C.malloc(C.size_t(len(keys)) * C.size_t(unsafe.Sizeof(uintptr(0)))))
	copy(unsafe.Slice(array, len(keys)), keys)
	return array, func() { C.free(unsafe.Pointer(array)) }
}
