//! Accepting the connections a KMIP server opens to send its own requests
//! (*Server-to-Client Operations*), over TLS or HTTPS.
//!
//! A [`Listener`] waits on a port; each [`Connection`] it accepts is a
//! [`Responder`], which [`s2c::serve`](crate::s2c::serve) reads requests from
//! and answers on.
//!
//! The listener presents a certificate, like any TLS server, and accepts
//! only servers whose own certificate is signed by one of the authorities
//! given to it: what arrives here is key material to trust.
//!
//! ```no_run
//! use kmipkit::s2c;
//! use kmipkit::transport::listener::{Listener, ListenerConfig};
//! # struct Keys;
//! # impl s2c::Handler for Keys {
//! #     fn on_put(&mut self, _: kmipkit::protocol::operations::PutRequest) -> Result<(), s2c::Refusal> { Ok(()) }
//! #     fn on_notify(&mut self, _: kmipkit::protocol::operations::NotifyRequest) -> Result<(), s2c::Refusal> { Ok(()) }
//! # }
//! # let mut handler = Keys;
//!
//! let config = ListenerConfig::new()
//!     .identity_files("client-cert.pem", "client-key.pem")
//!     .ca_file("kms-ca.pem");
//! let listener = Listener::bind("0.0.0.0:5696", &config)?;
//! loop {
//!     let mut connection = listener.accept()?;
//!     s2c::serve(&mut connection, &mut handler)?;
//! }
//! # Ok::<(), kmipkit::transport::Error>(())
//! ```

use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use openssl::ssl::{SslAcceptor, SslMethod, SslStream, SslVerifyMode};
use zeroize::Zeroizing;

use super::https::{DEFAULT_PATH, Rest, read_line};
use super::tls::{Identity, Pem, trust_store};
use super::{Encoding, Error, Responder};
use crate::codec::Naming;
use crate::ttlv::Limits;

/// How messages arrive on the connections of a listener.
#[derive(Clone)]
enum Framing {
    /// Straight over TLS, in one encoding.
    Tls(Encoding),
    /// As HTTP `POST` requests to this path, each in the encoding its
    /// `Content-Type` says.
    Https(String),
}

/// How to accept connections from servers: who we are, whom to accept.
///
/// The defaults are: messages in TTLV straight over TLS (1.2 or later), a
/// 30 second wait for each read and write on a connection, and
/// [`Listener::accept`] waiting for as long as it takes for a server to
/// connect.
#[derive(Clone)]
pub struct ListenerConfig {
    identity: Option<Identity>,
    key_passphrase: Option<Zeroizing<String>>,
    authorities: Vec<Pem>,
    verify: bool,
    framing: Framing,
    timeout: Option<Duration>,
    accept_timeout: Option<Duration>,
    limits: Limits,
    names: Naming,
}

impl Default for ListenerConfig {
    fn default() -> ListenerConfig {
        ListenerConfig::new()
    }
}

impl ListenerConfig {
    /// The default settings. A certificate and an authority must be added.
    pub fn new() -> ListenerConfig {
        ListenerConfig {
            identity: None,
            key_passphrase: None,
            authorities: Vec::new(),
            verify: true,
            framing: Framing::Tls(Encoding::Ttlv),
            timeout: Some(Duration::from_secs(30)),
            accept_timeout: None,
            limits: Limits::default(),
            names: Naming::default(),
        }
    }

    /// Presents the certificate in a PEM file (followed by its chain, if
    /// any) with the private key in another. If the key is encrypted,
    /// [`key_passphrase`](ListenerConfig::key_passphrase) gives its
    /// passphrase.
    pub fn identity_files(
        mut self,
        certificates: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> ListenerConfig {
        self.identity = Some(Identity::Pem {
            certificates: Pem::File(certificates.into()),
            key: Pem::File(key.into()),
        });
        self
    }

    /// Like [`ListenerConfig::identity_files`], with the PEM data itself.
    pub fn identity_pem(
        mut self,
        certificates: impl Into<Vec<u8>>,
        key: impl Into<Vec<u8>>,
    ) -> ListenerConfig {
        self.identity = Some(Identity::Pem {
            certificates: Pem::bytes(certificates),
            key: Pem::bytes(key),
        });
        self
    }

    /// Presents the certificate and key of a PKCS#12 archive.
    pub fn identity_pkcs12(
        mut self,
        archive: impl Into<Vec<u8>>,
        password: impl Into<String>,
    ) -> ListenerConfig {
        self.identity = Some(Identity::pkcs12(archive, password));
        self
    }

    /// The passphrase of the private key of the PEM identity, when it is
    /// encrypted, as [`TlsConfig::key_passphrase`](super::tls::TlsConfig::key_passphrase)
    /// says: without it an encrypted key is an error of [`Listener::bind`],
    /// and nothing asks for it on the terminal.
    pub fn key_passphrase(mut self, passphrase: impl Into<String>) -> ListenerConfig {
        self.key_passphrase = Some(Zeroizing::new(passphrase.into()));
        self
    }

    /// Accepts servers whose certificate is signed by an authority in this
    /// PEM file. May be called several times.
    pub fn ca_file(mut self, path: impl Into<PathBuf>) -> ListenerConfig {
        self.authorities.push(Pem::File(path.into()));
        self
    }

    /// Accepts servers whose certificate is signed by an authority in this
    /// PEM data. May be called several times.
    pub fn ca_pem(mut self, pem: impl Into<Vec<u8>>) -> ListenerConfig {
        self.authorities.push(Pem::bytes(pem));
        self
    }

    /// Accepts connections from anyone, with or without a certificate.
    /// Whoever can reach the port can then push keys to the application.
    /// Only for tests.
    pub fn insecure_accept_anyone(mut self) -> ListenerConfig {
        self.verify = false;
        self
    }

    /// Expects messages in `encoding` instead of TTLV, straight over TLS.
    pub fn encoding(mut self, encoding: Encoding) -> ListenerConfig {
        self.framing = Framing::Tls(encoding);
        self
    }

    /// Expects each message as an HTTPS `POST` to `/kmip`, in the encoding
    /// its `Content-Type` says, instead of straight over TLS.
    pub fn https(self) -> ListenerConfig {
        self.https_path(DEFAULT_PATH)
    }

    /// Like [`ListenerConfig::https`], on another path.
    pub fn https_path(mut self, path: impl Into<String>) -> ListenerConfig {
        self.framing = Framing::Https(path.into());
        self
    }

    /// How long to wait for each read and write on a connection (so, also,
    /// for a server's next request); `None` waits for ever.
    pub fn timeout(mut self, timeout: Option<Duration>) -> ListenerConfig {
        self.timeout = timeout;
        self
    }

    /// How long [`Listener::accept`] waits for a server to connect before
    /// it fails with a timeout ([`is_accept_timeout`]); `None`, the default,
    /// waits for as long as it takes. The listener is still usable after
    /// the timeout: the next `accept` waits again.
    ///
    /// The handshake with a server that connected is not part of this
    /// time: it has the [`timeout`](ListenerConfig::timeout) of the reads
    /// and writes.
    pub fn accept_timeout(mut self, timeout: Option<Duration>) -> ListenerConfig {
        self.accept_timeout = timeout;
        self
    }

    /// The largest request accepted (see [`Limits`]).
    pub fn limits(mut self, limits: Limits) -> ListenerConfig {
        self.limits = limits;
        self
    }

    /// How the responses are written in JSON and XML, how strictly the
    /// requests are read, and which vendors' names are understood
    /// ([`Naming`]): the forms of the standard unless told otherwise. To
    /// answer a server as the client talks to it, give the naming of the
    /// client's settings ([`Settings::naming`](crate::client::Settings::naming)).
    /// Nothing changes in TTLV.
    pub fn naming(mut self, names: Naming) -> ListenerConfig {
        self.names = names;
        self
    }

    fn acceptor(&self) -> Result<SslAcceptor, Error> {
        let invalid = |e: openssl::error::ErrorStack| Error::Configuration(e.to_string());
        // TLS 1.2 or later, with the cipher suites Mozilla recommends for
        // servers.
        let mut builder =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).map_err(invalid)?;
        let Some(identity) = &self.identity else {
            return Err(Error::Configuration(
                "a listener needs a certificate".into(),
            ));
        };
        identity.apply(
            &mut builder,
            self.key_passphrase.as_deref().map(String::as_str),
        )?;
        if self.verify {
            if self.authorities.is_empty() {
                return Err(Error::Configuration(
                    "a listener needs the certificate authority of the servers it accepts".into(),
                ));
            }
            builder.set_cert_store(trust_store(&self.authorities)?);
            builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        }
        Ok(builder.build())
    }
}

impl fmt::Debug for ListenerConfig {
    /// Shows the settings, never keys or passwords.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListenerConfig")
            .field("identity", &self.identity.is_some())
            .field("key_passphrase", &self.key_passphrase.is_some())
            .field("authorities", &self.authorities.len())
            .field("verify", &self.verify)
            .field("timeout", &self.timeout)
            .field("accept_timeout", &self.accept_timeout)
            .field("limits", &self.limits)
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

/// A port on which servers may open connections.
pub struct Listener {
    tcp: TcpListener,
    acceptor: SslAcceptor,
    config: ListenerConfig,
}

impl Listener {
    /// Starts listening on `address`, such as `"0.0.0.0:5696"`.
    pub fn bind(address: impl ToSocketAddrs, config: &ListenerConfig) -> Result<Listener, Error> {
        let acceptor = config.acceptor()?;
        let tcp = TcpListener::bind(address)?;
        // With a time limit the socket does not block, and `accept` polls
        // it: the standard library has no accept with a timeout.
        tcp.set_nonblocking(config.accept_timeout.is_some())?;
        Ok(Listener {
            acceptor,
            tcp,
            config: config.clone(),
        })
    }

    /// The address the listener is bound to (useful after binding to port
    /// 0).
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.tcp.local_addr()?)
    }

    /// Waits for a server to connect and completes the TLS handshake with
    /// it. A server that is not accepted is [`Error::Handshake`]; no server
    /// in the [`accept_timeout`](ListenerConfig::accept_timeout), if there
    /// is one, is an [`Error::Io`] of kind `TimedOut`
    /// ([`is_accept_timeout`]). The listener is still usable after either.
    pub fn accept(&self) -> Result<Connection, Error> {
        let tcp = match self.config.accept_timeout {
            None => self.tcp.accept()?.0,
            Some(limit) => self.accept_within(limit)?,
        };
        tcp.set_read_timeout(self.config.timeout)?;
        tcp.set_write_timeout(self.config.timeout)?;
        tcp.set_nodelay(true)?;
        let stream = self
            .acceptor
            .accept(super::tls::Socket(tcp))
            .map_err(|e| Error::Handshake(e.to_string()))?;
        Ok(Connection {
            stream,
            framing: self.config.framing.clone(),
            limits: self.config.limits,
            names: self.config.names.clone(),
            pending: None,
            open: true,
        })
    }

    /// Waits for a connection on the socket, which does not block, for at
    /// most `limit`.
    fn accept_within(&self, limit: Duration) -> Result<TcpStream, Error> {
        let started = Instant::now();
        loop {
            match self.tcp.accept() {
                Ok((tcp, _)) => {
                    // Some systems give the accepted socket the listening
                    // one's mode: the connection blocks, with its timeouts.
                    tcp.set_nonblocking(false)?;
                    return Ok(tcp);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error.into()),
            }
            let waited = started.elapsed();
            if waited >= limit {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    NoServerConnected(limit),
                )));
            }
            std::thread::sleep(POLL_INTERVAL.min(limit - waited));
        }
    }
}

/// How often a listener with an accept timeout looks for a connection.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// What [`Listener::accept`] fails with when no server connected in the
/// time allowed: the inner error of its [`Error::Io`].
#[derive(Debug)]
struct NoServerConnected(Duration);

impl fmt::Display for NoServerConnected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no server connected in {:?}", self.0)
    }
}

impl std::error::Error for NoServerConnected {}

/// Whether `error` is [`Listener::accept`] giving up because no server
/// connected within the [`accept_timeout`](ListenerConfig::accept_timeout):
/// nothing went wrong, and the listener can accept again.
///
/// ```
/// use kmipkit::transport::listener::is_accept_timeout;
/// use kmipkit::transport::Error;
///
/// let lost = Error::Io(std::io::ErrorKind::TimedOut.into());
/// assert!(!is_accept_timeout(&lost)); // a read that timed out, not accept
/// ```
pub fn is_accept_timeout(error: &Error) -> bool {
    match error {
        Error::Io(error) => error
            .get_ref()
            .is_some_and(|inner| inner.is::<NoServerConnected>()),
        _ => false,
    }
}

impl fmt::Debug for Listener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listener")
            .field("address", &self.tcp.local_addr().ok())
            .finish_non_exhaustive()
    }
}

/// A connection a server opened.
pub struct Connection {
    stream: SslStream<super::tls::Socket>,
    framing: Framing,
    limits: Limits,
    names: Naming,
    /// The HTTP request being answered: its encoding and whether the server
    /// keeps the connection open after the response.
    pending: Option<(Encoding, bool)>,
    open: bool,
}

impl Drop for Connection {
    fn drop(&mut self) {
        super::tls::say_goodbye(&mut self.stream);
    }
}

impl Connection {
    /// The address of the server.
    pub fn peer_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.stream.get_ref().peer_addr()?)
    }

    /// The certificate the server presented, in DER, to tell servers apart.
    pub fn peer_certificate(&self) -> Option<Vec<u8>> {
        let certificate = self.stream.ssl().peer_certificate()?;
        certificate.to_der().ok()
    }

    /// Reads HTTP requests until one carries a KMIP message, refusing the
    /// others with an HTTP status.
    fn receive_http(&mut self, path: &str) -> Result<Option<Vec<u8>>, Error> {
        while self.open {
            // Nothing follows a request until it is answered, so the
            // reader's buffer never holds bytes of the next one.
            let mut reader = BufReader::new(&mut self.stream);
            match reader.fill_buf() {
                Ok([]) => break,
                Ok(_) => {}
                // The server closed the connection without saying so.
                Err(error) if super::tls::closed_without_notice(&error) => break,
                Err(error) => return Err(error.into()),
            }
            let request_line = read_line(&mut reader)?;
            let parts: Vec<&str> = request_line.split(' ').collect();
            let &[method, target, version] = parts.as_slice() else {
                return Err(Error::Http(format!(
                    "not an HTTP request: {request_line:?}"
                )));
            };
            let rest = Rest::read(&mut reader, version, false, &self.limits)?;
            let encoding = [Encoding::Ttlv, Encoding::Json, Encoding::Xml]
                .into_iter()
                .find(|encoding| rest.content_type.starts_with(encoding.content_type()));
            let refusal = match (method, target == path, encoding) {
                ("POST", true, Some(encoding)) => {
                    match encoding.read(rest.body, &self.limits, &self.names) {
                        Ok(message) => {
                            self.pending = Some((encoding, rest.keep_alive));
                            return Ok(Some(message));
                        }
                        Err(_) => "400 Bad Request",
                    }
                }
                (_, false, _) => "404 Not Found",
                ("POST", true, None) => "415 Unsupported Media Type",
                _ => "405 Method Not Allowed",
            };
            self.write_http(refusal, "text/plain", &[], rest.keep_alive)?;
        }
        Ok(None)
    }

    fn write_http(
        &mut self,
        status: &str,
        content_type: &str,
        body: &[u8],
        keep_alive: bool,
    ) -> Result<(), Error> {
        let connection = if keep_alive { "keep-alive" } else { "close" };
        let head = format!(
            "HTTP/1.1 {status}\r\n\
             Content-Type: {content_type}\r\n\
             Content-Length: {}\r\n\
             Cache-Control: no-cache\r\n\
             Connection: {connection}\r\n\r\n",
            body.len()
        );
        self.stream.write_all(head.as_bytes())?;
        self.stream.write_all(body)?;
        self.stream.flush()?;
        self.open = keep_alive;
        Ok(())
    }
}

impl Responder for Connection {
    fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        match self.framing.clone() {
            Framing::Tls(encoding) => {
                let request = encoding.read_from_or_end(&mut self.stream, &self.limits)?;
                request
                    .map(|request| encoding.read(request, &self.limits, &self.names))
                    .transpose()
            }
            Framing::Https(path) => self.receive_http(&path),
        }
    }

    fn reply(&mut self, response: &[u8]) -> Result<(), Error> {
        match (&self.framing, self.pending.take()) {
            (Framing::Tls(encoding), _) => {
                let response = encoding.write(response, &self.limits, &self.names)?;
                self.stream.write_all(&response)?;
                Ok(self.stream.flush()?)
            }
            (Framing::Https(_), Some((encoding, keep_alive))) => {
                let body = encoding.write(response, &self.limits, &self.names)?;
                self.write_http("200 OK", encoding.content_type(), &body, keep_alive)
            }
            (Framing::Https(_), None) => Err(Error::Http("there is no request to answer".into())),
        }
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("peer", &self.peer_addr().ok())
            .field("open", &self.open)
            .finish_non_exhaustive()
    }
}
