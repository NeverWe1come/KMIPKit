//! The client: what applications use to talk to a KMIP server.
//!
//! ```no_run
//! use kmipkit::Client;
//! use kmipkit::spec::CryptographicUsageMask;
//! use kmipkit::transport::tls::TlsConfig;
//!
//! let tls = TlsConfig::new()
//!     .ca_file("ca.pem")
//!     .identity_files("client-cert.pem", "client-key.pem");
//! let mut client = Client::builder("kms.example.com").tls(tls).connect()?;
//!
//! let created = client
//!     .create_aes_key(256)
//!     .name("backups")
//!     .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
//!     .send()?;
//! let key = client.get(&created.unique_identifier).send()?;
//! assert_eq!(key.object.key_bytes().map(<[u8]>::len), Some(32));
//! client.destroy(&created.unique_identifier).send()?;
//! # Ok::<(), kmipkit::Error>(())
//! ```
//!
//! Every operation is a method of [`Client`] that returns a [`Call`]: the
//! request, which further methods refine and [`Call::send`] sends, returning
//! the operation's response type from
//! [`protocol::operations`]. The methods only
//! fill request values; [`Client::send`] is the one place where a request
//! becomes a message, travels, and its response is checked.
//!
//! Two things are said about the message rather than the request:
//! [`Call::asynchronous`] lets the server answer later, and
//! [`Client::batch`] sends several requests in one message ([`Batch`]).
//!
//! The KMIP version is agreed with the server when connecting (*Discover
//! Versions*), unless [`ClientBuilder::version`] fixes it. Requests are
//! written, and responses read, for that version; the calls are the same for
//! every version.

mod batch;
mod calls;

pub use batch::{Batch, BatchResults, Receipt};
pub use calls::Call;

pub use crate::protocol::attributes::WithAttributes;

use std::fmt;

use zeroize::Zeroizing;

use crate::codec::Naming;
use crate::protocol::attributes::Attribute;
use crate::protocol::credential::Credential;
use crate::protocol::message::{
    RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseMessage,
};
use crate::protocol::operations::{
    DiscoverVersionsRequest, Operation, Payload, ProtocolVersion, Raw, RawMessages, Response,
};
use crate::protocol::{self, Enumerated};
use crate::s2c;
use crate::spec::{self, AsynchronousIndicator, EndpointRole, ResultReason, ResultStatus};
use crate::transport::https::{DEFAULT_PATH, HttpsTransport};
use crate::transport::tls::{DEFAULT_PORT, TlsConfig, TlsTransport};
use crate::transport::{self, Encoding, Transport};
use crate::ttlv::{self, Limits};
use crate::vendors::{Product, ProductVersion};
use crate::{Secret, Version};

/// Why a call to the server failed.
#[derive(Debug)]
pub enum Error {
    /// The message could not be exchanged: no connection, a TLS failure, a
    /// timeout.
    Transport(transport::Error),
    /// The request cannot be written for the connection's KMIP version (for
    /// example, it uses something that version does not have), or the
    /// server's response is not valid KMIP.
    Protocol(protocol::Error),
    /// The request is too large or too deeply nested to encode.
    Encode(ttlv::EncodeError),
    /// The server's response is not valid TTLV.
    Decode(ttlv::DecodeError),
    /// The server understood the request and refused or failed to do it.
    Server {
        /// *Result Status*: *Operation Failed*, *Operation Pending* or
        /// *Operation Undone*.
        status: Enumerated<ResultStatus>,
        /// *Result Reason*: why.
        reason: Option<Enumerated<ResultReason>>,
        /// *Result Message*: the server's explanation, for people.
        message: Option<String>,
    },
    /// The response is valid KMIP but is not an answer to the request.
    UnexpectedResponse(String),
    /// The server accepted the request and is performing it asynchronously:
    /// ask for the result later with [`Client::poll`] and this *Asynchronous
    /// Correlation Value*.
    Pending(Vec<u8>),
    /// The server did not perform this request of a [`Batch`], because an
    /// earlier one failed and the batch was to stop there.
    NotPerformed,
    /// The server supports none of the KMIP versions this library does.
    NoCommonVersion {
        /// The versions the server offered.
        server: Vec<ProtocolVersion>,
    },
    /// The request uses something of a vendor that the version of its
    /// product the client was told it talks to does not have (see
    /// [`ClientBuilder::vendor`]). Nothing was sent.
    NotInProduct {
        /// The name of the vendor's tag or value.
        what: &'static str,
        /// The product.
        product: &'static str,
        /// Its version.
        version: ProductVersion,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Transport(error) => error.fmt(f),
            Error::Protocol(error) => error.fmt(f),
            Error::Encode(error) => write!(f, "cannot encode the request: {error}"),
            Error::Decode(error) => write!(f, "the response is not valid TTLV: {error}"),
            Error::Server {
                status,
                reason,
                message,
            } => {
                write!(f, "the server answered {status}")?;
                if let Some(reason) = reason {
                    write!(f, " ({reason})")?;
                }
                if let Some(message) = message {
                    write!(f, ": {message}")?;
                }
                Ok(())
            }
            Error::UnexpectedResponse(what) => write!(f, "unexpected response: {what}"),
            Error::Pending(_) => write!(f, "the server is performing the request asynchronously"),
            Error::NotPerformed => {
                write!(
                    f,
                    "the server did not perform the request: an earlier one of the batch failed"
                )
            }
            Error::NotInProduct {
                what,
                product,
                version,
            } => write!(f, "{what} does not exist in {product} {version}"),
            Error::NoCommonVersion { server } => {
                f.write_str("the server supports no KMIP version this library does; it offers")?;
                for version in server {
                    write!(f, " {}.{}", version.major, version.minor)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Transport(error) => Some(error),
            Error::Protocol(error) => Some(error),
            Error::Encode(error) => Some(error),
            Error::Decode(error) => Some(error),
            Error::Server { .. }
            | Error::UnexpectedResponse(_)
            | Error::Pending(_)
            | Error::NotPerformed
            | Error::NotInProduct { .. }
            | Error::NoCommonVersion { .. } => None,
        }
    }
}

impl From<transport::Error> for Error {
    fn from(error: transport::Error) -> Error {
        Error::Transport(error)
    }
}

impl From<protocol::Error> for Error {
    fn from(error: protocol::Error) -> Error {
        Error::Protocol(error)
    }
}

impl From<ttlv::EncodeError> for Error {
    fn from(error: ttlv::EncodeError) -> Error {
        Error::Encode(error)
    }
}

impl From<ttlv::DecodeError> for Error {
    fn from(error: ttlv::DecodeError) -> Error {
        Error::Decode(error)
    }
}

/// A connection to a KMIP server.
///
/// See the [module documentation](self).
pub struct Client {
    transport: Box<dyn Transport>,
    version: Version,
    credentials: Vec<Credential>,
    products: Vec<Product>,
    unreadable_attributes: UnreadableAttributes,
    limits: Limits,
}

impl Client {
    /// Starts configuring a connection to `host`: TTLV over TLS on port
    /// 5696, unless the builder is told otherwise.
    pub fn builder(host: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            host: host.into(),
            port: DEFAULT_PORT,
            tls: TlsConfig::new(),
            http_path: None,
            encoding: Encoding::Ttlv,
            version: None,
            credentials: Vec::new(),
            products: Vec::new(),
            extension_names: ExtensionNames::Hexadecimal,
            enumeration_names: EnumerationNames::ByName,
            unreadable_attributes: UnreadableAttributes::Fail,
        }
    }

    /// A client that speaks KMIP `version` over an open transport, without
    /// asking the server whether it supports it.
    pub fn over(transport: impl Transport + 'static, version: Version) -> Client {
        Client {
            transport: Box::new(transport),
            version,
            credentials: Vec::new(),
            products: Vec::new(),
            unreadable_attributes: UnreadableAttributes::Fail,
            limits: Limits::default(),
        }
    }

    /// A client over an open transport that speaks the newest KMIP version
    /// the server and this library share.
    ///
    /// It asks with *Discover Versions*, first in a KMIP 3.0 message and, if
    /// the server refuses that or its answer cannot be read, in 2.1 and then
    /// 2.0.
    pub fn negotiate(transport: impl Transport + 'static) -> Result<Client, Error> {
        let mut client = Client::over(transport, Version::LATEST);
        let newest_first = || Version::ALL.into_iter().rev();
        let request = DiscoverVersionsRequest {
            protocol_versions: newest_first().map(ProtocolVersion::from).collect(),
        };
        let mut refusal = None;
        for version in newest_first() {
            client.version = version;
            // Discover Versions needs no authentication, so no credentials.
            match client.exchange(&request, &[], None, &[]) {
                Ok(response) => {
                    let server = response.protocol_versions;
                    let Some(shared) = server.iter().find_map(|listed| listed.supported()) else {
                        return Err(Error::NoCommonVersion { server });
                    };
                    client.version = shared;
                    return Ok(client);
                }
                // A server that does not speak this version refuses the
                // request (`Error::Server`).
                //
                // INTEROP
                // Date:     2026-12-07
                // Server:   Cosmian KMS 5.30.0
                // Change:   an answer that cannot be read (`Protocol`,
                //           `Decode`, `Transport(Encoding)`) also counts as a
                //           refusal of this version, and the next one is tried.
                // Reason:   the server answers a KMIP 3.0 request with a
                //           message whose header says 3.0 but has the 2.x
                //           layout (Batch Count) and, in JSON, the Result
                //           Reason "Unsupported_Protocol_Version".
                // Standard: a message has the layout of the version in its
                //           header (KMIP 2.1 §9.16 and 3.0 §9.14, Protocol
                //           Version), and the names of the Profiles
                //           ("UnsupportedProtocolVersion").
                // Tested:   `negotiation_goes_on_after_an_unreadable_answer`
                //           (tests/client.rs); docs/interop.md.
                Err(
                    error @ (Error::Server { .. }
                    | Error::Protocol(_)
                    | Error::Decode(_)
                    | Error::Transport(transport::Error::Encoding(_))),
                ) => refusal = Some(error),
                Err(error) => return Err(error),
            }
        }
        Err(refusal.expect("there is at least one version"))
    }

    /// Sends `credential` with every request from now on. May be called
    /// several times; the credentials are sent in that order.
    pub fn add_credential(&mut self, credential: Credential) {
        self.credentials.push(credential);
    }

    /// Says which product the server is, so that a request using something
    /// its version does not have fails with [`Error::NotInProduct`] instead
    /// of being sent. May be called several times; a product without a
    /// version checks nothing.
    ///
    /// The names the product uses in JSON and XML are the transport's to
    /// know: [`ClientBuilder::vendor`] tells both.
    pub fn add_vendor(&mut self, product: impl Into<Product>) {
        self.products.push(product.into());
    }

    /// What to do with an attribute of a response that cannot be read: see
    /// [`ClientBuilder::unreadable_attributes`].
    pub fn set_unreadable_attributes(&mut self, unreadable: UnreadableAttributes) {
        self.unreadable_attributes = unreadable;
    }

    /// The KMIP version this client speaks.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Exchanges roles with the server (*Set Endpoint Role*) and answers the
    /// requests it then sends on this connection: objects it pushes,
    /// notifications, queries (see [`s2c`]).
    ///
    /// Returns when the server gives the client role back, after which the
    /// client can send requests again, or closes the connection. Waiting for
    /// each request is subject to the timeout of the transport; set it to
    /// `None` to wait for as long as it takes.
    pub fn serve(&mut self, handler: &mut dyn s2c::Handler) -> Result<s2c::End, Error> {
        let one_way = || {
            let reason = "this transport cannot receive requests from the server";
            Error::Transport(transport::Error::Configuration(reason.into()))
        };
        if self.transport.responder().is_none() {
            return Err(one_way());
        }
        let role = EndpointRole::Server;
        let accepted = self.set_endpoint_role(role).send()?.endpoint_role;
        if accepted != role {
            return Err(Error::UnexpectedResponse(format!(
                "the server took the role {accepted} instead of exchanging roles"
            )));
        }
        let connection = self.transport.responder().ok_or_else(one_way)?;
        Ok(s2c::serve(connection, handler)?)
    }

    /// Sends one request and returns its response, or the server's refusal
    /// as [`Error::Server`].
    ///
    /// The methods for each operation (`create_aes_key`, `get`, ...) end
    /// here; use it directly for a request built by hand.
    pub fn send<O: Operation>(&mut self, request: &O) -> Result<O::Response, Error> {
        self.send_one(request, None, &[])
    }

    /// Sends one request in a message of its own, with the client's
    /// credentials.
    fn send_one<O: Operation>(
        &mut self,
        request: &O,
        asynchronous: Option<AsynchronousIndicator>,
        extensions: &[ttlv::Ttlv],
    ) -> Result<O::Response, Error> {
        let credentials = std::mem::take(&mut self.credentials);
        let result = self.exchange(request, &credentials, asynchronous, extensions);
        self.credentials = credentials;
        result
    }

    fn exchange<O: Operation>(
        &mut self,
        request: &O,
        credentials: &[Credential],
        asynchronous: Option<AsynchronousIndicator>,
        extensions: &[ttlv::Ttlv],
    ) -> Result<O::Response, Error> {
        let mut fields = request.encode(self.version)?;
        fields.extend_from_slice(extensions);
        let item = RequestBatchItem::new(O::OPERATION, fields);
        let mut message = RequestMessage::new(self.version, vec![item]);
        message.header.credentials = credentials.to_vec();
        message.header.asynchronous_indicator = asynchronous.map(Into::into);
        let (response, raw) = self.round_trip(&message)?;
        let [item] = response.batch_items.as_slice() else {
            return Err(Error::UnexpectedResponse(format!(
                "{} batch items for one request",
                response.batch_items.len()
            )));
        };
        result::<O>(
            item,
            response.header.version,
            &raw,
            self.unreadable_attributes,
        )
    }

    /// Sends a message and returns the server's, whatever it says, read and
    /// as it arrived: the one place where messages are encoded, travel and
    /// are decoded.
    fn round_trip(
        &mut self,
        message: &RequestMessage,
    ) -> Result<(ResponseMessage, RawMessages), Error> {
        // Both encoded messages are erased when dropped, like the trees they
        // are converted from and to: a request or a response can carry a key.
        let tree = message.encode()?;
        for product in &self.products {
            if let (Some(what), Some(version)) = (product.missing_in(&tree), product.version) {
                return Err(Error::NotInProduct {
                    what,
                    product: product.vendor.product,
                    version,
                });
            }
        }
        let bytes = Zeroizing::new(ttlv::encode(&tree)?);
        let received = self.transport.exchange_keeping_text(&bytes)?;
        let ttlv = Secret::new(received.ttlv);
        let text = received
            .text
            .map(|(encoding, text)| (encoding, Raw::new(text)));
        let tree = ttlv::decode_with(&ttlv, &self.limits)?;
        let response = ResponseMessage::decode(&tree)?;

        // The response as it arrived: in the encoding of the connection,
        // and only in that one.
        let mut raw = RawMessages::default();
        match text {
            None | Some((Encoding::Ttlv, _)) => raw.ttlv = Raw::new(ttlv),
            Some((Encoding::Json, text)) => raw.json = text,
            Some((Encoding::Xml, text)) => raw.xml = text,
        }
        Ok((response, raw))
    }
}

/// The response to a request of operation `O` that the server answered with
/// `item`, in the message `raw`, written in `version`; or why there is none.
fn result<O: Operation>(
    item: &ResponseBatchItem,
    version: Version,
    raw: &RawMessages,
    unreadable: UnreadableAttributes,
) -> Result<O::Response, Error> {
    if item.result_status == ResultStatus::OperationPending
        && let Some(correlation_value) = &item.asynchronous_correlation_value
    {
        return Err(Error::Pending(correlation_value.clone()));
    }
    if !item.is_success() {
        return Err(Error::Server {
            status: item.result_status,
            reason: item.result_reason,
            message: item.result_message.clone(),
        });
    }
    // A Poll is answered with the result of the operation polled.
    if let Some(operation) = item.operation
        && operation != O::OPERATION
        && O::OPERATION != spec::Operation::Poll
    {
        return Err(Error::UnexpectedResponse(format!(
            "the result of {operation} for a {} request",
            Enumerated::Known(O::OPERATION)
        )));
    }
    // The server says which version it wrote the response in.
    let fields = item.payload.as_deref().unwrap_or_default();
    let mut response = match unreadable {
        UnreadableAttributes::Fail => O::Response::decode(fields, version)?,
        // INTEROP
        // Date:     2026-12-08
        // Server:   Cosmian KMS 5.30.0
        // Change:   an option, off by default (`UnreadableAttributes::Keep`),
        //           reads a response without the attributes that cannot be
        //           read and keeps those, as they arrived, in its
        //           `unread_attributes` field, instead of failing.
        // Reason:   the server sends attributes that are not as KMIP
        //           defines them, in the answer to an ordinary Get
        //           Attributes: Short Unique Identifier as a Text String
        //           (a Byte String), Rotate Interval and others as a Long
        //           Integer (an Interval), and attributes of KMIP 2.1 in a
        //           2.0 response. One of them made the whole response
        //           unreadable.
        // Standard: nothing allows those encodings (KMIP 2.1 §4.56 Short
        //           Unique Identifier; §4.51 Rotate Interval), and nothing
        //           says what a client does with a response that has them:
        //           failing stays the default.
        // Tested:   `unreadable_attributes_fail_unless_kept`
        //           (tests/client_calls.rs); docs/interop.md.
        UnreadableAttributes::Keep => {
            let mut fields = fields.to_vec();
            let unread = Attribute::take_unreadable(&mut fields, version);
            let mut response = O::Response::decode(&fields, version)?;
            response.set_unread_attributes(unread);
            response
        }
    };
    response.set_raw(raw.clone());
    Ok(response)
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("version", &self.version)
            .field("credentials", &self.credentials.len())
            .finish_non_exhaustive()
    }
}

/// The settings of a connection; made by [`Client::builder`].
#[derive(Debug, Clone)]
pub struct ClientBuilder {
    host: String,
    port: u16,
    tls: TlsConfig,
    /// The path to `POST` to, if the connection is HTTPS.
    http_path: Option<String>,
    encoding: Encoding,
    version: Option<Version>,
    credentials: Vec<Credential>,
    products: Vec<Product>,
    extension_names: ExtensionNames,
    enumeration_names: EnumerationNames,
    unreadable_attributes: UnreadableAttributes,
}

/// How the values of KMIP's enumerations are written in JSON and XML
/// ([`ClientBuilder::enumeration_names`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EnumerationNames {
    /// By name (`"SymmetricKey"`, `"SHA_256"`), as the examples and test
    /// cases of KMIP do.
    #[default]
    ByName,
    /// As the number, in hexadecimal (`"0x00000002"`): the other form the
    /// KMIP Profiles define, for a server that does not read every name.
    Hexadecimal,
}

/// What a client does with an attribute of a response that it cannot read
/// ([`ClientBuilder::unreadable_attributes`]): one that does not exist in
/// the KMIP version of the response, or is not encoded as KMIP defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnreadableAttributes {
    /// The response fails ([`Error::Protocol`]): it is not valid KMIP.
    #[default]
    Fail,
    /// The response is read without them, and they are kept as they
    /// arrived in its `unread_attributes` field, for a server whose
    /// attributes are not all as KMIP defines them.
    Keep,
}

/// How the items of vendors are written in JSON and XML
/// ([`ClientBuilder::extension_names`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExtensionNames {
    /// In hexadecimal, as the KMIP Profiles say for what they give no name
    /// to. Every server must read it.
    #[default]
    Hexadecimal,
    /// By the name each product gives them, for a product that only reads
    /// its own items that way. Only the items of the vendors the builder
    /// was told about ([`ClientBuilder::vendor`]) have a name.
    ByName,
}

impl ClientBuilder {
    /// The server's port, if it is not 5696.
    pub fn port(mut self, port: u16) -> ClientBuilder {
        self.port = port;
        self
    }

    /// The TLS settings: certificate authorities, client certificate,
    /// timeout.
    pub fn tls(mut self, tls: TlsConfig) -> ClientBuilder {
        self.tls = tls;
        self
    }

    /// Sends each message as an HTTPS request to the path `/kmip`, instead
    /// of straight over TLS.
    pub fn https(self) -> ClientBuilder {
        self.https_path(DEFAULT_PATH)
    }

    /// Like [`ClientBuilder::https`], to another path.
    pub fn https_path(mut self, path: impl Into<String>) -> ClientBuilder {
        self.http_path = Some(path.into());
        self
    }

    /// Writes messages in JSON or XML instead of TTLV, for servers that
    /// offer those profiles.
    pub fn encoding(mut self, encoding: Encoding) -> ClientBuilder {
        self.encoding = encoding;
        self
    }

    /// Speaks this KMIP version, without asking the server which ones it
    /// supports.
    pub fn version(mut self, version: Version) -> ClientBuilder {
        self.version = Some(version);
        self
    }

    /// Sends this credential with every request (see
    /// [`Client::add_credential`]).
    pub fn credential(mut self, credential: Credential) -> ClientBuilder {
        self.credentials.push(credential);
        self
    }

    /// Says which product the server is: a vendor of
    /// [`vendors`](crate::vendors), at a version
    /// (`vendors::cosmian::version(5, 30, 0)`) or at any
    /// (`&vendors::cosmian::VENDOR`). It is optional and changes nothing in
    /// what a request means; with it,
    ///
    /// - a request that uses something of that vendor which the version
    ///   does not have fails with [`Error::NotInProduct`] before it is
    ///   sent;
    /// - in JSON and XML, the names the product gives to its items are
    ///   read.
    ///
    /// May be called several times, for a server that takes the extensions
    /// of more than one vendor; a name two of them use is read as the first
    /// one's.
    pub fn vendor(mut self, product: impl Into<Product>) -> ClientBuilder {
        self.products.push(product.into());
        self
    }

    /// How the items of vendors are written in JSON and XML: in hexadecimal
    /// unless told otherwise. Reading accepts both.
    pub fn extension_names(mut self, names: ExtensionNames) -> ClientBuilder {
        self.extension_names = names;
        self
    }

    /// How the values of KMIP's enumerations are written in JSON and XML:
    /// by name unless told otherwise. Both forms are KMIP's; reading
    /// accepts both.
    pub fn enumeration_names(mut self, names: EnumerationNames) -> ClientBuilder {
        self.enumeration_names = names;
        self
    }

    /// What to do with an attribute of a response that cannot be read:
    /// fail, unless told to keep it.
    pub fn unreadable_attributes(mut self, unreadable: UnreadableAttributes) -> ClientBuilder {
        self.unreadable_attributes = unreadable;
        self
    }

    /// Connects, and agrees on the KMIP version unless one was fixed.
    pub fn connect(self) -> Result<Client, Error> {
        let (host, port) = (self.host.as_str(), self.port);
        let names = Naming {
            vendors: self.products.iter().map(|product| product.vendor).collect(),
            vendor_names: self.extension_names == ExtensionNames::ByName,
            hexadecimal_enumerations: self.enumeration_names == EnumerationNames::Hexadecimal,
        };
        let transport: Box<dyn Transport> = match self.http_path {
            Some(path) => Box::new(
                HttpsTransport::connect(host, port, &self.tls)?
                    .with_path(path)
                    .with_encoding(self.encoding)
                    .with_naming(names),
            ),
            None => Box::new(
                TlsTransport::connect(host, port, &self.tls)?
                    .with_encoding(self.encoding)
                    .with_naming(names),
            ),
        };
        let mut client = match self.version {
            Some(version) => Client::over(transport, version),
            None => Client::negotiate(transport)?,
        };
        client.credentials = self.credentials;
        client.products = self.products;
        client.unreadable_attributes = self.unreadable_attributes;
        Ok(client)
    }
}
