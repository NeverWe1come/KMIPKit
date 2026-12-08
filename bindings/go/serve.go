package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"runtime"
	"runtime/cgo"
	"sync"
	"time"
)

// Handler answers what a server sends to the client: Put, Notify and
// Query, over a connection the server opened to a Listener, or over the
// client's own connection after exchanging roles (Client.Serve). Each
// function returns nil to accept the request, or the Refusal to answer
// with; a nil function refuses Put and Notify as not supported, and gives
// the library's answer to Query.
type Handler struct {
	// OnPut is told of an object the server gives.
	OnPut func(request *PutRequest) *Refusal
	// OnNotify is told of a change.
	OnNotify func(request *NotifyRequest) *Refusal
	// OnQuery is asked what the client supports: response arrives filled
	// with the library's answer, and the function changes what it wants.
	OnQuery func(request *QueryRequest, version Version, response *QueryResponse) *Refusal
}

// Refusal is how a handler refuses a request.
type Refusal struct {
	// Reason is the Result Reason. 0: General Failure.
	Reason ResultReason
	// Message is the Result Message, if any.
	Message string
}

// ServeEnd is how serving ended.
type ServeEnd uint32

// How serving ends.
const (
	// ServeEndClosed: the server closed the connection.
	ServeEndClosed ServeEnd = C.KMIP_SERVE_END_CLOSED
	// ServeEndRolesRestored: the server gave the roles back; the
	// connection is the client's again.
	ServeEndRolesRestored ServeEnd = C.KMIP_SERVE_END_ROLES_RESTORED
)

// handlerState is a Handler while it serves, with the C memory its answers
// are written in, which lives until the serving ends.
type handlerState struct {
	handler *Handler
	arenas  []*arena
}

func (s *handlerState) keep() *arena {
	a := newArena()
	s.arenas = append(s.arenas, a)
	return a
}

func (s *handlerState) free() {
	for _, a := range s.arenas {
		a.free()
	}
}

// serving runs f with the C handler of h; what f's answers point to is
// freed when it returns.
func serving(h *Handler, f func(handler *C.kmip_handler) error) error {
	if h == nil {
		return argumentError("no handler")
	}
	state := &handlerState{handler: h}
	handle := cgo.NewHandle(state)
	defer handle.Delete()
	defer state.free()
	c := C.kmip_handler{user: C.kmipkit_go_user(C.uintptr_t(handle))}
	if h.OnPut != nil {
		c.on_put = (*[0]byte)(C.kmipkit_go_on_put)
	}
	if h.OnNotify != nil {
		c.on_notify = (*[0]byte)(C.kmipkit_go_on_notify)
	}
	if h.OnQuery != nil {
		c.on_query = (*[0]byte)(C.kmipkit_go_on_query)
	}
	// c lives in Go memory and holds no Go pointer: it can be given to C.
	return f(&c)
}

// Serve exchanges roles with the server (Set Endpoint Role) and answers
// what it sends over this same connection until it closes it or gives the
// roles back.
func (c *Client) Serve(h *Handler) (ServeEnd, error) {
	var how C.uint32_t
	err := c.with(func(client *C.kmip_client) error {
		return serving(h, func(handler *C.kmip_handler) error {
			var failure *C.kmip_error
			if status := C.kmip_client_serve(client, handler, &how, &failure); status != C.KMIP_STATUS_OK {
				return newError(status, failure)
			}
			return nil
		})
	})
	return ServeEnd(how), err
}

// Respond is the answer to one request message of a server (TTLV), for
// whoever carries the messages on their own; role is the role the client
// has after it.
func Respond(h *Handler, request []byte) (reply []byte, role EndpointRole, err error) {
	err = serving(h, func(handler *C.kmip_handler) error {
		a := newArena()
		defer a.free()
		message := a.bytes(nonNil(request))
		var out C.kmip_buffer
		var after C.uint32_t
		var failure *C.kmip_error
		if status := C.kmip_respond(handler, message, &out, &after, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		reply = takeBuffer(&out)
		role = EndpointRole(after)
		return nil
	})
	return reply, role, err
}

// ListenerOptions says where servers connect to.
type ListenerOptions struct {
	// Address is the address to listen at: "0.0.0.0:5697", "127.0.0.1:0"...
	Address string
	// CertificateFile is the listener's certificate (and its chain), PEM.
	CertificateFile string
	// KeyFile is its private key, PEM.
	KeyFile string
	// CertificatePEM is the certificate, in memory.
	CertificatePEM []byte
	// KeyPEM is the private key, in memory.
	KeyPEM Secret
	// PKCS12 is certificate and key as a PKCS #12 archive.
	PKCS12 Secret
	// PKCS12Password is the password of the archive.
	PKCS12Password string
	// CAFile is a file with the CAs whose servers are accepted, PEM.
	CAFile string
	// CAPEM is the same, in memory.
	CAPEM []byte
	// InsecureAcceptAnyone accepts whoever connects, with or without a
	// certificate. For tests.
	InsecureAcceptAnyone bool
	// Encoding is TTLV, JSON or XML. 0: TTLV.
	Encoding Encoding
	// HTTPS expects the messages in HTTPS POST requests.
	HTTPS bool
	// HTTPSPath is the path of those requests. "": /kmip.
	HTTPSPath string
	// Timeout is how long to wait for a server to speak. 0: the default;
	// negative: for ever.
	Timeout time.Duration
	// MaxMessageSize is the largest message accepted. 0: the default.
	MaxMessageSize int
	// MaxDepth is the deepest nesting accepted. 0: the default.
	MaxDepth int
}

// Listener is a port servers connect to. It can be used by several
// goroutines at once.
type Listener struct {
	mu       sync.RWMutex
	listener *C.kmip_listener
	cleanup  runtime.Cleanup
}

// Listen starts listening.
func Listen(options *ListenerOptions) (*Listener, error) {
	if options == nil {
		return nil, argumentError("no options")
	}
	a := newArena()
	defer a.free()
	c := (*C.kmip_listener_options)(a.alloc(C.sizeof_kmip_listener_options))
	c.size = C.sizeof_kmip_listener_options
	c.address = a.cTextOrNil(options.Address)
	c.certificate_file = a.cTextOrNil(options.CertificateFile)
	c.key_file = a.cTextOrNil(options.KeyFile)
	c.certificate_pem = a.bytes(options.CertificatePEM)
	c.key_pem = a.bytes(options.KeyPEM)
	c.pkcs12 = a.bytes(options.PKCS12)
	c.pkcs12_password = a.cTextOrNil(options.PKCS12Password)
	c.ca_file = a.cTextOrNil(options.CAFile)
	c.ca_pem = a.bytes(options.CAPEM)
	c.insecure_accept_anyone = C.bool(options.InsecureAcceptAnyone)
	c.encoding = C.uint32_t(options.Encoding)
	c.https = C.bool(options.HTTPS)
	c.https_path = a.cTextOrNil(options.HTTPSPath)
	c.timeout_ms = milliseconds(options.Timeout)
	c.max_message_size = C.size_t(options.MaxMessageSize)
	c.max_depth = C.size_t(options.MaxDepth)
	var listener *C.kmip_listener
	var failure *C.kmip_error
	if status := C.kmip_listener_bind(c, &listener, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	l := &Listener{listener: listener}
	l.cleanup = runtime.AddCleanup(l, func(listener *C.kmip_listener) { C.kmip_listener_free(listener) }, listener)
	return l, nil
}

// Port is the port it listens at (useful when the address asked for port
// 0); 0 if it cannot be known.
func (l *Listener) Port() uint16 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.listener == nil {
		return 0
	}
	return uint16(C.kmip_listener_port(l.listener))
}

// Accept waits for a server to connect and does the TLS handshake with it.
func (l *Listener) Accept() (*Connection, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.listener == nil {
		return nil, errClosed("listener")
	}
	var connection *C.kmip_connection
	var failure *C.kmip_error
	if status := C.kmip_listener_accept(l.listener, &connection, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	c := &Connection{connection: connection}
	c.cleanup = runtime.AddCleanup(c, func(connection *C.kmip_connection) { C.kmip_connection_free(connection) }, connection)
	return c, nil
}

// Close stops listening. It waits for an Accept in progress to return.
// Closing twice does nothing.
func (l *Listener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listener != nil {
		l.cleanup.Stop()
		C.kmip_listener_free(l.listener)
		l.listener = nil
	}
	return nil
}

// Connection is a server that connected. Its methods take turns.
type Connection struct {
	mu         sync.Mutex
	connection *C.kmip_connection
	cleanup    runtime.Cleanup
}

func (c *Connection) with(f func(connection *C.kmip_connection) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.connection == nil {
		return errClosed("connection")
	}
	return f(c.connection)
}

// Peer is the address of the server ("192.0.2.1:40312"); "" if it cannot
// be known.
func (c *Connection) Peer() string {
	var peer string
	_ = c.with(func(connection *C.kmip_connection) error {
		if text := C.kmip_connection_peer(connection); text != nil {
			peer = takeText(text)
		}
		return nil
	})
	return peer
}

// PeerCertificate is the certificate the server presented, in DER; nil if
// it gave none.
func (c *Connection) PeerCertificate() []byte {
	var der []byte
	_ = c.with(func(connection *C.kmip_connection) error {
		var out C.kmip_buffer
		C.kmip_connection_peer_certificate(connection, &out)
		der = takeBuffer(&out)
		return nil
	})
	return der
}

// Serve answers what the server sends until it closes the connection or
// gives the roles back.
func (c *Connection) Serve(h *Handler) (ServeEnd, error) {
	var how C.uint32_t
	err := c.with(func(connection *C.kmip_connection) error {
		return serving(h, func(handler *C.kmip_handler) error {
			var failure *C.kmip_error
			if status := C.kmip_connection_serve(connection, handler, &how, &failure); status != C.KMIP_STATUS_OK {
				return newError(status, failure)
			}
			return nil
		})
	})
	return ServeEnd(how), err
}

// Close closes the connection. Closing twice does nothing.
func (c *Connection) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.connection != nil {
		c.cleanup.Stop()
		C.kmip_connection_free(c.connection)
		c.connection = nil
	}
	return nil
}
