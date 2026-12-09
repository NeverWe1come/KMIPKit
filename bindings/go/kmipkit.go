// Package kmipkit is a client of the Key Management Interoperability Protocol
// (KMIP 2.0, 2.1 and 3.0): every operation, over TLS or HTTPS, in TTLV, JSON
// or XML. It is the Go binding of KMIPKit, built with cgo on its C ABI (the
// library kmipkit_c and the header kmipkit.h); docs/go.md in the repository
// is the guide, and docs/go/ has a page per task.
//
// # Building
//
// The package needs cgo and the native library kmipkit_c, built from the
// repository: it finds it with pkg-config (kmipkit.pc), or, with the build
// tag kmipkit_manual, through CGO_CFLAGS and CGO_LDFLAGS. With cgo off
// every name of the package is undefined. The tag kmipkit_no_async leaves
// out [AsyncPool], for a library built without it. docs/go/install.md has
// the details: run-time paths, Windows, static linking, cross-compiling.
//
// # The shape
//
// A request is a Go structure of the operation, a response is another, and
// a [Client] sends one and fills the other:
//
//	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"})
//	if err != nil { ... }
//	defer client.Close()
//	got, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)})
//
// Every structure of KMIP that a request does not spell out (Cryptographic
// Parameters, a key, a certificate) is an [Item]: a tag and a value, or a
// tag and the items inside it. Attributes are [Attributes], a list of items.
//
// Tags, enumeration values and mask bits are typed constants generated from
// the tables of the specification: [TagUniqueIdentifier],
// [ObjectTypeSymmetricKey], [CryptographicUsageMaskEncrypt].
//
// # Servers that differ
//
// The library writes what KMIP says. For a server that reads only some of
// the forms KMIP allows in JSON and XML, [Options.Profile] (from
// [FindProfile]) sets what that product needs; the fields of [Options] come
// before the profile, and those of [CallOptions] (or of a [Batch]) before
// the connection's, for one request. [Client.SendRaw] gives the payload of
// a response the library will not read, as the server sent it. docs/profiles.md
// lists every setting.
//
// # What a server sends
//
// A [Handler] answers Put, Notify and Query on the connections a server
// opens to a [Listener] ([Listen]), or on the client's own ([Client.Serve]).
// [Listener.Accept] waits 5 minutes unless [ListenerOptions.AcceptTimeout]
// says otherwise, and then fails with [StatusTimeout]: accept again.
// [Listener.Close], from any goroutine, interrupts it: it then fails with
// [StatusListenerClosed], the end of accepting.
//
// # Goroutines and contexts
//
// A [Client] is one connection; goroutines may share it and take turns. A
// [Pool] lends connections to goroutines that send at the same time, and an
// [AsyncPool] keeps many requests in flight on one thread of the library.
//
// A call of a Client or a Pool waits in C, holding its OS thread, and its
// context is looked at only before the request is sent: a request on the
// wire is bounded by [Options.Timeout], and waiting for a connection of a
// pool by [Options.PoolWait]. An AsyncPool stops waiting when the context
// ends (the request goes on, and its answer is dropped).
//
// # Memory
//
// What the library allocates is freed by the call that allocated it: a
// response is copied into Go memory and the C copy freed before the call
// returns. A [Client], a [Pool], an [AsyncPool], a [Listener] and a
// [Connection] hold a connection or a thread and are closed with Close; if
// one is forgotten, the garbage collector closes it (a safety net, not a
// plan). Values that may be secret are of type [Secret], which does not
// print, and every request and response has a Wipe method, because Go does
// not erase memory it collects.
//
// # Errors
//
// Every failure is an [*Error] with its [Status] (the numbered kind of the
// library), the server's Result Reason when the server refused, and a hint
// when the library has one. errors.Is(err, kmipkit.StatusTimeout) asks for
// a kind; errors.As gives the details.
package kmipkit

/*
#include <stdlib.h>
#include "kmipkit.h"
*/
import "C"

import (
	"fmt"
	"strings"
	"unsafe"
)

// Status is the kind of a failure, as the library numbers it. The numbers
// never change. A Status is also an error, so that errors.Is(err,
// StatusTimeout) asks whether err is of that kind.
type Status uint32

// The kinds of failure.
const (
	// StatusOK is not a failure: the call worked.
	StatusOK Status = C.KMIP_STATUS_OK
	// StatusConfiguration: a setting cannot be used (a certificate that
	// cannot be read). Nothing was sent.
	StatusConfiguration Status = C.KMIP_STATUS_CONFIGURATION
	// StatusConnection: the server cannot be reached, or the connection
	// broke. The server may have received the request.
	StatusConnection Status = C.KMIP_STATUS_CONNECTION
	// StatusTimeout: the server did not answer in time. It may have
	// received the request. From Listener.Accept: no server connected in
	// ListenerOptions.AcceptTimeout (5 minutes by default); the listener is
	// still usable, accept again.
	StatusTimeout Status = C.KMIP_STATUS_TIMEOUT
	// StatusTLS: the TLS handshake failed. Nothing was sent.
	StatusTLS Status = C.KMIP_STATUS_TLS
	// StatusInvalidRequest: the request is not valid KMIP in the version in
	// use, cannot be written in the connection's encoding (XML cannot hold
	// a control character), is too large, or uses what the declared
	// product lacks. Nothing was sent.
	StatusInvalidRequest Status = C.KMIP_STATUS_INVALID_REQUEST
	// StatusInvalidResponse: the answer is not a valid KMIP response:
	// invalid TTLV, JSON or XML that is not KMIP in that encoding, or a
	// message the response struct cannot hold (an attribute that is not as
	// KMIP defines it). The server may have done what was asked.
	// Client.SendRaw gives the payload of such a message unread.
	StatusInvalidResponse Status = C.KMIP_STATUS_INVALID_RESPONSE
	// StatusServer: the server refused or failed; see the Result Reason.
	StatusServer Status = C.KMIP_STATUS_SERVER
	// StatusPending: the server is doing it asynchronously; Poll with the
	// correlation value of the error.
	StatusPending Status = C.KMIP_STATUS_PENDING
	// StatusNotPerformed: in a batch, not done because an earlier operation
	// failed.
	StatusNotPerformed Status = C.KMIP_STATUS_NOT_PERFORMED
	// StatusPoolTimeout: every connection of the pool was in use. Nothing
	// was sent.
	StatusPoolTimeout Status = C.KMIP_STATUS_POOL_TIMEOUT
	// StatusNoCommonVersion: the server speaks none of the versions asked
	// for.
	StatusNoCommonVersion Status = C.KMIP_STATUS_NO_COMMON_VERSION
	// StatusHTTP: the HTTPS server did not answer with a KMIP message.
	StatusHTTP Status = C.KMIP_STATUS_HTTP
	// StatusListenerClosed: Listener.Accept on a listener that was closed
	// (Listener.Close), before or while it waited. Not a failure: the end
	// of accepting. Nothing was sent.
	StatusListenerClosed Status = C.KMIP_STATUS_LISTENER_CLOSED
	// StatusInvalidArgument: the caller gave something the library cannot
	// use. Nothing was sent.
	StatusInvalidArgument Status = C.KMIP_STATUS_INVALID_ARGUMENT
	// StatusInternal: the library panicked, a defect to report.
	StatusInternal Status = C.KMIP_STATUS_INTERNAL
)

// String is the name of the status ("TIMEOUT", "SERVER"...).
func (s Status) String() string {
	name := C.kmip_status_name(C.kmip_status(s))
	if name == nil {
		return fmt.Sprintf("STATUS %d", uint32(s))
	}
	return C.GoString(name)
}

// Error makes a Status an error, so that it can be the target of errors.Is.
// It is String: fmt takes Error before String for a value that is an error,
// and a Status printed is its name either way.
func (s Status) Error() string { return s.String() }

// Error is the failure of a call: its kind and what is known of it.
type Error struct {
	// Kind is the kind of failure.
	Kind Status
	// Message says what happened, in English.
	Message string
	// Hint says what may fix it; empty if the library has nothing to add.
	Hint string
	// ResultStatus is the server's Result Status; 0 if the failure is not
	// the server's.
	ResultStatus ResultStatus
	// ResultReason is the server's Result Reason; 0 if there is none.
	ResultReason ResultReason
	// ResultMessage is the server's Result Message; empty if there is none.
	ResultMessage string
	// CorrelationValue is what to give to Poll for an operation the server
	// left pending (StatusPending).
	CorrelationValue []byte
	// NothingWasSent is true when it is certain that the server received
	// nothing: the request can be sent again without doing anything twice.
	NothingWasSent bool
	// ConnectionFailure is true when the connection is what failed.
	ConnectionFailure bool
	// NotInVersion is true when the request was refused because something
	// it uses does not exist in the version of KMIP the connection speaks.
	NotInVersion bool
}

// Error is the kind and the message.
func (e *Error) Error() string {
	var text strings.Builder
	text.WriteString("kmipkit: ")
	text.WriteString(e.Kind.String())
	if e.Message != "" {
		text.WriteString(": ")
		text.WriteString(e.Message)
	}
	return text.String()
}

// Is reports whether target is the Status of the error.
func (e *Error) Is(target error) bool {
	status, ok := target.(Status)
	return ok && status == e.Kind
}

// newError reads and frees an error of the library. error may be nil: then
// only the status is known.
func newError(status C.kmip_status, failure *C.kmip_error) *Error {
	if failure == nil {
		return &Error{Kind: Status(status), Message: Status(status).String()}
	}
	defer C.kmip_error_free(failure)
	return readError(status, failure)
}

// readError copies an error the library only lends (the one a completion
// function receives).
func readError(status C.kmip_status, failure *C.kmip_error) *Error {
	if failure == nil {
		return &Error{Kind: Status(status), Message: Status(status).String()}
	}
	correlation := C.kmip_error_correlation_value(failure)
	kind := Status(C.kmip_error_status(failure))
	message := goText(C.kmip_error_message(failure))
	if kind == StatusInvalidArgument {
		// It may begin with the field it is about, by its name in C.
		message = argumentInGo(message)
	} else {
		message = inGo(message)
	}
	return &Error{
		Kind:              kind,
		Message:           message,
		Hint:              inGo(goText(C.kmip_error_hint(failure))),
		ResultStatus:      ResultStatus(C.kmip_error_result_status(failure)),
		ResultReason:      ResultReason(C.kmip_error_result_reason(failure)),
		ResultMessage:     goText(C.kmip_error_result_message(failure)),
		CorrelationValue:  getBytes(correlation),
		NothingWasSent:    bool(C.kmip_error_nothing_was_sent(failure)),
		ConnectionFailure: bool(C.kmip_error_is_connection_failure(failure)),
		NotInVersion:      bool(C.kmip_error_is_not_in_version(failure)),
	}
}

// argumentError is a failure found on the Go side, before the library is
// called.
func argumentError(format string, values ...any) *Error {
	return &Error{
		Kind:           StatusInvalidArgument,
		Message:        fmt.Sprintf(format, values...),
		NothingWasSent: true,
	}
}

// errClosed is the error of an object used after Close.
func errClosed(what string) *Error {
	return argumentError("the %s is closed", what)
}

// goText is a C text as a Go string; "" for null.
func goText(text *C.char) string {
	if text == nil {
		return ""
	}
	return C.GoString(text)
}

// takeText is a C text the caller frees, as a Go string; it is freed.
func takeText(text *C.char) string {
	defer C.kmip_string_free(text)
	return goText(text)
}

// newBuffer is an empty kmip_buffer for the library to fill, with its size
// set as KMIP_BUFFER_INIT sets it: the library writes only what fits in it.
func newBuffer() C.kmip_buffer {
	return C.kmip_buffer{size: C.sizeof_kmip_buffer}
}

// takeBuffer is a buffer of the library as Go bytes; it is erased and freed.
func takeBuffer(buffer *C.kmip_buffer) []byte {
	defer C.kmip_buffer_free(buffer)
	if buffer.data == nil {
		return nil
	}
	return goBytes(unsafe.Pointer(buffer.data), buffer.len)
}

// LibraryVersion is the version of the C library ("0.1.0"), for
// information: which release of kmipkit_c the program runs with. Whether this
// package can use it is [ABIVersion].
func LibraryVersion() string { return goText(C.kmip_library_version()) }
