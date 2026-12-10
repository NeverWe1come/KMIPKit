//! The transports of the asynchronous client
//! ([`aio::Client`](crate::aio::Client)), on the tokio runtime: the same two
//! as the synchronous one, TLS and HTTPS, with the same
//! [`TlsConfig`], the same OpenSSL and the same bytes on the connection.
//!
//! Only reading and writing are different. What is written, where a message
//! ends and what an HTTP response means are decided by the code the
//! synchronous transports use ([`tls`](super::tls), [`https`](super::https)).
//!
//! The timeout of the [`TlsConfig`] is the longest each step may take: the
//! handshake, writing a request, and each part of reading its response.
//! Opening the connection has its own
//! ([`TlsConfig::connect_timeout`]), which is the same unless set.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use zeroize::Zeroizing;

use super::encoding::document_ends;
use super::https::{
    Body, DEFAULT_PATH, Head, MAX_LINE, Response, chunk_size, request_head, status, text_line,
    too_large,
};
use super::tls::{OpenSslErrors, TlsConfig, tls_failure, with_verification};
use super::{Encoding, Error, Received};
use crate::codec::Naming;
use crate::ttlv::{self, Limits};

/// What [`AsyncTransport::exchange_keeping_text`] returns: the exchange,
/// which happens when awaited.
pub type Exchange<'a> = Pin<Box<dyn Future<Output = Result<Received, Error>> + Send + 'a>>;

/// What [`AsyncTransport::close`] returns: the closing, which happens when
/// awaited.
pub type Closing<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// A way of exchanging messages with one server without blocking a thread:
/// what [`Transport`](super::Transport) is for the synchronous client.
///
/// Anything that implements it can be given to
/// [`aio::Client::over`](crate::aio::Client::over).
pub trait AsyncTransport: Send {
    /// Sends `request`, a message in TTLV, and returns the response to it,
    /// in TTLV and, if the connection uses JSON or XML, as it was written
    /// there.
    ///
    /// After an error the connection is in an unknown state and must not be
    /// used again.
    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a>;

    /// Like [`exchange_keeping_text`](AsyncTransport::exchange_keeping_text),
    /// writing and reading JSON and XML for this exchange as `naming` says
    /// instead of as the transport was told: what
    /// [`Transport::exchange_naming`](super::Transport::exchange_naming)
    /// is for the synchronous client. The default ignores `naming`.
    fn exchange_naming<'a>(&'a mut self, request: &'a [u8], naming: &'a Naming) -> Exchange<'a> {
        let _ = naming;
        self.exchange_keeping_text(request)
    }

    /// Closes the connection in order, before the transport is dropped:
    /// what dropping does for a synchronous transport, and cannot do for
    /// one that has to wait without blocking. The client calls it when it
    /// closes a connection itself. Does nothing unless told otherwise.
    fn close(&mut self) -> Closing<'_> {
        Box::pin(async {})
    }

    /// The encoding the messages travel in on the connection, if the
    /// transport knows it. The client tells it with a refusal of the server
    /// ([`client::Sent`](crate::client::Sent)), for a hint that fits how
    /// the request was written. `None`, the default: not known.
    fn encoding(&self) -> Option<Encoding> {
        None
    }
}

impl<T: AsyncTransport + ?Sized> AsyncTransport for Box<T> {
    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a> {
        (**self).exchange_keeping_text(request)
    }

    fn exchange_naming<'a>(&'a mut self, request: &'a [u8], naming: &'a Naming) -> Exchange<'a> {
        (**self).exchange_naming(request, naming)
    }

    fn close(&mut self) -> Closing<'_> {
        (**self).close()
    }

    fn encoding(&self) -> Option<Encoding> {
        (**self).encoding()
    }
}

/// Tells the other end that this one is closing the connection, as TLS
/// asks (`close_notify`), for as long as `timeout` allows and without
/// waiting for its answer.
async fn say_goodbye(stream: &mut SslStream<TcpStream>, timeout: Option<Duration>) {
    let _ = timed(timeout, stream.shutdown()).await;
}

/// Waits for `step`, for as long as `timeout` allows.
async fn timed<T>(
    timeout: Option<Duration>,
    step: impl Future<Output = io::Result<T>>,
) -> Result<T, Error> {
    match timeout {
        None => Ok(step.await?),
        Some(limit) => match tokio::time::timeout(limit, step).await {
            Ok(done) => Ok(done?),
            Err(_) => Err(Error::Io(io::ErrorKind::TimedOut.into())),
        },
    }
}

/// Connects to the first address of `host` that accepts, as
/// `TcpStream::connect` does, with the error of a host that has no address
/// told apart as the synchronous transports tell it.
async fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let addresses = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| super::tls::unresolved(host, error))?;
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, format!("{host} has no address"))
    }))
}

/// Opens a TCP connection to `host:port` and completes the TLS handshake
/// on it.
async fn open(host: &str, port: u16, config: &TlsConfig) -> Result<SslStream<TcpStream>, Error> {
    let session = config.session(host)?;
    let timeout = config.time_allowed();
    let tcp = timed(config.time_to_connect(), connect_tcp(host, port)).await?;
    tcp.set_nodelay(true)?;
    let mut stream = SslStream::new(session, tcp)
        .map_err(|e| Error::Configuration(OpenSslErrors(&e).to_string()))?;
    let handshake = Pin::new(&mut stream).connect();
    let done = match timeout {
        None => handshake.await,
        Some(limit) => match tokio::time::timeout(limit, handshake).await {
            Ok(done) => done,
            Err(_) => return Err(Error::Io(io::ErrorKind::TimedOut.into())),
        },
    };
    done.map_err(|e| {
        Error::Handshake(with_verification(
            tls_failure(&e),
            stream.ssl().verify_result(),
        ))
    })?;
    Ok(stream)
}

/// Writes a whole message.
async fn write(
    stream: &mut SslStream<TcpStream>,
    parts: &[&[u8]],
    timeout: Option<Duration>,
) -> Result<(), Error> {
    timed(timeout, async {
        for part in parts {
            stream.write_all(part).await?;
        }
        stream.flush().await
    })
    .await
}

/// Reads one message in `encoding` from a stream that has nothing else to
/// say where the message ends (TLS without HTTP): what `Encoding::read_from`
/// does for the synchronous transport.
async fn read_message(
    stream: &mut (impl AsyncRead + Unpin),
    encoding: Encoding,
    limits: &Limits,
    timeout: Option<Duration>,
) -> Result<Vec<u8>, Error> {
    let Some(mut end) = encoding.document_end() else {
        // TTLV carries its length.
        let mut header = [0; ttlv::HEADER_LEN];
        timed(timeout, stream.read_exact(&mut header)).await?;
        let length = ttlv::message_length(&header, limits).map_err(Error::Framing)?;
        let mut message = vec![0; length];
        message[..ttlv::HEADER_LEN].copy_from_slice(&header);
        timed(timeout, stream.read_exact(&mut message[ttlv::HEADER_LEN..])).await?;
        return Ok(message);
    };
    let mut document = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        let read = timed(timeout, stream.read(&mut chunk)).await?;
        if document_ends(&mut document, &chunk[..read], end.as_mut(), limits)? {
            return Ok(document);
        }
    }
}

/// An open TLS connection to a KMIP server, for the asynchronous client:
/// what [`TlsTransport`](super::tls::TlsTransport) is for the synchronous
/// one.
pub struct AsyncTlsTransport {
    stream: SslStream<TcpStream>,
    encoding: Encoding,
    names: Naming,
    limits: Limits,
    timeout: Option<Duration>,
}

impl AsyncTlsTransport {
    /// Opens a connection to `host:port` and completes the TLS handshake.
    pub async fn connect(
        host: &str,
        port: u16,
        config: &TlsConfig,
    ) -> Result<AsyncTlsTransport, Error> {
        Ok(AsyncTlsTransport {
            stream: open(host, port, config).await?,
            encoding: Encoding::Ttlv,
            names: Naming::default(),
            limits: config.response_limits(),
            timeout: config.time_allowed(),
        })
    }

    /// Writes and reads messages in `encoding` instead of TTLV, for servers
    /// that offer the JSON or XML profile on this port.
    pub fn with_encoding(mut self, encoding: Encoding) -> AsyncTlsTransport {
        self.encoding = encoding;
        self
    }

    /// Says which vendors' names are read in JSON and XML messages, and
    /// whether their items are written by name instead of in hexadecimal
    /// (see [`Naming`]). Nothing changes in TTLV.
    pub fn with_naming(mut self, names: Naming) -> AsyncTlsTransport {
        self.names = names;
        self
    }

    /// The TLS version in use, such as `"TLSv1.3"`.
    pub fn tls_version(&self) -> &'static str {
        self.stream.ssl().version_str()
    }

    /// The cipher suite in use, by its OpenSSL name.
    pub fn cipher_suite(&self) -> Option<&'static str> {
        self.stream
            .ssl()
            .current_cipher()
            .map(|cipher| cipher.name())
    }

    /// One exchange, writing and reading JSON and XML as `naming` says, or
    /// as the transport was told.
    async fn exchange(
        &mut self,
        request: &[u8],
        naming: Option<&Naming>,
    ) -> Result<Received, Error> {
        let names = naming.unwrap_or(&self.names);
        let request = self.encoding.write(request, &self.limits, names)?;
        write(&mut self.stream, &[&request], self.timeout).await?;
        let response =
            read_message(&mut self.stream, self.encoding, &self.limits, self.timeout).await?;
        self.encoding
            .read_keeping_text(response, &self.limits, names)
    }
}

impl AsyncTransport for AsyncTlsTransport {
    fn encoding(&self) -> Option<Encoding> {
        Some(self.encoding)
    }

    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a> {
        Box::pin(self.exchange(request, None))
    }

    fn exchange_naming<'a>(&'a mut self, request: &'a [u8], naming: &'a Naming) -> Exchange<'a> {
        Box::pin(self.exchange(request, Some(naming)))
    }

    fn close(&mut self) -> Closing<'_> {
        Box::pin(say_goodbye(&mut self.stream, self.timeout))
    }
}

impl fmt::Debug for AsyncTlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncTlsTransport")
            .field("tls_version", &self.tls_version())
            .field("cipher_suite", &self.cipher_suite())
            .field("encoding", &self.encoding)
            .finish()
    }
}

/// An HTTPS connection to a KMIP server, for the asynchronous client: what
/// [`HttpsTransport`](super::https::HttpsTransport) is for the synchronous
/// one.
pub struct AsyncHttpsTransport {
    host: String,
    port: u16,
    config: TlsConfig,
    path: String,
    encoding: Encoding,
    names: Naming,
    /// `None` after the server closed the connection.
    stream: Option<SslStream<TcpStream>>,
}

impl AsyncHttpsTransport {
    /// Opens a connection to `host:port` and completes the TLS handshake.
    /// Requests go to [`DEFAULT_PATH`] in TTLV until told otherwise.
    pub async fn connect(
        host: &str,
        port: u16,
        config: &TlsConfig,
    ) -> Result<AsyncHttpsTransport, Error> {
        Ok(AsyncHttpsTransport {
            stream: Some(open(host, port, config).await?),
            host: host.to_string(),
            port,
            config: config.clone(),
            path: DEFAULT_PATH.to_string(),
            encoding: Encoding::Ttlv,
            names: Naming::default(),
        })
    }

    /// Sends requests to this path instead of `/kmip`.
    pub fn with_path(mut self, path: impl Into<String>) -> AsyncHttpsTransport {
        self.path = path.into();
        self
    }

    /// Writes and reads messages in `encoding` instead of TTLV.
    pub fn with_encoding(mut self, encoding: Encoding) -> AsyncHttpsTransport {
        self.encoding = encoding;
        self
    }

    /// Says which vendors' names are read in JSON and XML messages, and
    /// whether their items are written by name instead of in hexadecimal
    /// (see [`Naming`]). Nothing changes in TTLV.
    pub fn with_naming(mut self, names: Naming) -> AsyncHttpsTransport {
        self.names = names;
        self
    }

    /// One exchange, writing and reading JSON and XML as `naming` says, or
    /// as the transport was told.
    async fn exchange(
        &mut self,
        request: &[u8],
        naming: Option<&Naming>,
    ) -> Result<Received, Error> {
        let names = naming.unwrap_or(&self.names);
        let limits = self.config.response_limits();
        let timeout = self.config.time_allowed();
        let body: Zeroizing<Vec<u8>> = self.encoding.write(request, &limits, names)?;
        let head = request_head(&self.path, &self.host, self.port, self.encoding, body.len())?;
        let mut stream = match self.stream.take() {
            Some(stream) => stream,
            None => open(&self.host, self.port, &self.config).await?,
        };
        write(&mut stream, &[head.as_bytes(), &body], timeout).await?;

        let response = read_response(&mut stream, &limits, timeout).await?;
        let keep_alive = response.keep_alive;
        // After an answer that is not a message the connection is closed.
        let message = response.message();
        if keep_alive && message.is_ok() {
            self.stream = Some(stream);
        } else {
            say_goodbye(&mut stream, timeout).await;
        }
        let message = message?;
        self.encoding.read_keeping_text(message, &limits, names)
    }
}

impl AsyncTransport for AsyncHttpsTransport {
    fn encoding(&self) -> Option<Encoding> {
        Some(self.encoding)
    }

    fn exchange_keeping_text<'a>(&'a mut self, request: &'a [u8]) -> Exchange<'a> {
        Box::pin(self.exchange(request, None))
    }

    fn exchange_naming<'a>(&'a mut self, request: &'a [u8], naming: &'a Naming) -> Exchange<'a> {
        Box::pin(self.exchange(request, Some(naming)))
    }

    fn close(&mut self) -> Closing<'_> {
        Box::pin(async {
            if let Some(mut stream) = self.stream.take() {
                say_goodbye(&mut stream, self.config.time_allowed()).await;
            }
        })
    }
}

impl fmt::Debug for AsyncHttpsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncHttpsTransport")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("path", &self.path)
            .field("encoding", &self.encoding)
            .field("connected", &self.stream.is_some())
            .finish()
    }
}

/// Reads one line of the head of an HTTP message, without its line break.
async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    timeout: Option<Duration>,
) -> Result<String, Error> {
    let mut line = Vec::new();
    let mut limited = reader.take(MAX_LINE as u64 + 1);
    timed(timeout, limited.read_until(b'\n', &mut line)).await?;
    text_line(line)
}

/// Reads one HTTP response. Without a length, its body is everything until
/// the server closes the connection.
async fn read_response(
    stream: &mut (impl AsyncRead + Unpin),
    limits: &Limits,
    timeout: Option<Duration>,
) -> Result<Response, Error> {
    // Nothing follows a response until the next request is sent, so the
    // reader's buffer never holds bytes that belong to anything else.
    let mut reader = BufReader::new(stream);
    let (status, reason, version) = status(&read_line(&mut reader, timeout).await?)?;
    let mut head = Head::new(&version);
    loop {
        let line = read_line(&mut reader, timeout).await?;
        if line.is_empty() {
            break;
        }
        head.header(&line)?;
    }

    let mut body = Vec::new();
    match head.body(true, limits)? {
        Body::Chunked => loop {
            let line = read_line(&mut reader, timeout).await?;
            let size = chunk_size(&line, body.len(), limits)?;
            if size == 0 {
                // Trailers, if any, up to the empty line.
                while !read_line(&mut reader, timeout).await?.is_empty() {}
                break;
            }
            let start = body.len();
            body.resize(start + size, 0);
            timed(timeout, reader.read_exact(&mut body[start..])).await?;
            read_line(&mut reader, timeout).await?;
        },
        Body::Sized(length) => {
            body.resize(length, 0);
            timed(timeout, reader.read_exact(&mut body)).await?;
        }
        Body::ToTheEnd => {
            let mut limited = (&mut reader).take(limits.max_message_size as u64 + 1);
            timed(timeout, limited.read_to_end(&mut body)).await?;
            if body.len() > limits.max_message_size {
                return Err(too_large(limits));
            }
        }
        Body::Empty => {}
    }
    Ok(Response {
        status,
        reason,
        body,
        keep_alive: head.keep_alive,
    })
}
