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
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

use openssl::ssl::{SslAcceptor, SslMethod, SslStream, SslVerifyMode};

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
/// The defaults are: messages in TTLV straight over TLS (1.2 or later), and
/// a 30 second wait for each read and write on a connection.
#[derive(Clone)]
pub struct ListenerConfig {
    identity: Option<Identity>,
    authorities: Vec<Pem>,
    verify: bool,
    framing: Framing,
    timeout: Option<Duration>,
    limits: Limits,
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
            authorities: Vec::new(),
            verify: true,
            framing: Framing::Tls(Encoding::Ttlv),
            timeout: Some(Duration::from_secs(30)),
            limits: Limits::default(),
        }
    }

    /// Presents the certificate in a PEM file (followed by its chain, if
    /// any) with the private key in another, not encrypted.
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

    /// The largest request accepted (see [`Limits`]).
    pub fn limits(mut self, limits: Limits) -> ListenerConfig {
        self.limits = limits;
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
        identity.apply(&mut builder)?;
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
            .field("authorities", &self.authorities.len())
            .field("verify", &self.verify)
            .field("timeout", &self.timeout)
            .field("limits", &self.limits)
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
        Ok(Listener {
            acceptor: config.acceptor()?,
            tcp: TcpListener::bind(address)?,
            config: config.clone(),
        })
    }

    /// The address the listener is bound to (useful after binding to port
    /// 0).
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.tcp.local_addr()?)
    }

    /// Waits for a server to connect and completes the TLS handshake with
    /// it. A server that is not accepted is [`Error::Handshake`]; the
    /// listener is still usable.
    pub fn accept(&self) -> Result<Connection, Error> {
        let (tcp, _) = self.tcp.accept()?;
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
            pending: None,
            open: true,
        })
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
                    match encoding.read(rest.body, &self.limits, &Naming::default()) {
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
                    .map(|request| encoding.read(request, &self.limits, &Naming::default()))
                    .transpose()
            }
            Framing::Https(path) => self.receive_http(&path),
        }
    }

    fn reply(&mut self, response: &[u8]) -> Result<(), Error> {
        match (&self.framing, self.pending.take()) {
            (Framing::Tls(encoding), _) => {
                let response = encoding.write(response, &self.limits, &Naming::default())?;
                self.stream.write_all(&response)?;
                Ok(self.stream.flush()?)
            }
            (Framing::Https(_), Some((encoding, keep_alive))) => {
                let body = encoding.write(response, &self.limits, &Naming::default())?;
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
