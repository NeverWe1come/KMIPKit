//! What a client is apart from its connection: the KMIP version it speaks,
//! what it sends with every request, and every decision about what to send
//! and what an answer means.
//!
//! Nothing here does I/O. The synchronous [`Client`](super::Client) and the
//! asynchronous one (`aio::Client`) each have a [`Core`] and differ only in
//! how they carry the bytes it prepares.

use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::trace::Tracer;
use super::{ClientBuilder, Connection, Error, Event, Retry, UnreadableAttributes, result};
use crate::codec;
use crate::protocol::credential::Credential;
use crate::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use crate::protocol::operations::{
    DiscoverVersionsRequest, DiscoverVersionsResponse, Operation, ProtocolVersion, Raw, RawMessages,
};
use crate::spec::AsynchronousIndicator;
use crate::transport::{self, Encoding, Received};
use crate::ttlv::{self, Limits};
use crate::vendors::Product;
use crate::{Secret, Version};

/// The part of a client that does not depend on how messages travel.
pub(crate) struct Core {
    pub(crate) retry: Retry,
    pub(crate) connection: Connection,
    pub(crate) tracer: Option<Tracer>,
    pub(crate) version: Version,
    pub(crate) credentials: Vec<Credential>,
    pub(crate) products: Vec<Product>,
    pub(crate) unreadable_attributes: UnreadableAttributes,
    pub(crate) limits: Limits,
}

/// A request message ready to travel.
pub(crate) struct Outgoing {
    /// The message in TTLV. Erased when dropped: it can carry a key.
    pub(crate) bytes: Zeroizing<Vec<u8>>,
    /// Whether sending it twice cannot do twice what was asked once.
    pub(crate) repeatable: bool,
    /// When it was made, to say how long the answer took.
    pub(crate) started: Instant,
}

impl Core {
    /// The core of a client over a transport somebody else opened: nothing
    /// is repeated, nothing is sent with the requests.
    pub(crate) fn new(version: Version) -> Core {
        Core {
            retry: Retry::never(),
            connection: Connection::Persistent,
            tracer: None,
            version,
            credentials: Vec::new(),
            products: Vec::new(),
            unreadable_attributes: UnreadableAttributes::Fail,
            limits: Limits::default(),
        }
    }

    /// Takes from the builder what it says about a client, once the
    /// connection is open and the version agreed.
    /// A message as text for people (traces, previews), with the items of
    /// the client's vendors by their names.
    pub(crate) fn describe(&self, tree: &crate::ttlv::Ttlv) -> String {
        let names = codec::Naming {
            vendors: self.products.iter().map(|product| product.vendor).collect(),
            ..codec::Naming::default()
        };
        codec::describe_naming(tree, &names)
    }

    pub(crate) fn configure(&mut self, builder: &mut ClientBuilder) {
        self.credentials = std::mem::take(&mut builder.credentials);
        self.products = builder.products.clone();
        self.unreadable_attributes = builder.unreadable_attributes;
        self.retry = builder.retry.clone();
        self.limits = builder.tls_settings().response_limits();
        self.connection = builder.connection;
        self.tracer = builder.tracer.clone();
    }

    /// Tells the trace about the error of a call, if it failed.
    pub(crate) fn traced<T>(&self, result: Result<T, Error>) -> Result<T, Error> {
        if let Err(error) = &result {
            self.emit(|| Event::Failed {
                error: error.to_string(),
                hint: error.hint(),
            });
        }
        result
    }

    /// Gives an event to the trace, if there is one. The event is only
    /// made if somebody listens.
    pub(crate) fn emit(&self, event: impl FnOnce() -> Event) {
        if let Some(tracer) = &self.tracer {
            tracer.emit(&event());
        }
    }

    /// The message that asks for one request, with the client's
    /// credentials if `authenticated`.
    pub(crate) fn message<O: Operation>(
        &self,
        request: &O,
        authenticated: bool,
        asynchronous: Option<AsynchronousIndicator>,
        extensions: &[ttlv::Ttlv],
    ) -> Result<RequestMessage, Error> {
        let mut fields = request
            .encode(self.version)
            .map_err(Error::InvalidRequest)?;
        fields.extend_from_slice(extensions);
        let item = RequestBatchItem::new(O::OPERATION, fields);
        let mut message = RequestMessage::new(self.version, vec![item]);
        if authenticated {
            message.header.credentials = self.credentials.clone();
        }
        message.header.asynchronous_indicator = asynchronous.map(Into::into);
        Ok(message)
    }

    /// A message as the tree that would be sent, after every check that
    /// needs no server: it can be written in the connection's KMIP version
    /// and uses nothing the declared products do not have.
    fn checked(&self, message: &RequestMessage) -> Result<ttlv::Ttlv, Error> {
        let tree = message.encode().map_err(Error::InvalidRequest)?;
        for product in &self.products {
            if let (Some(what), Some(version)) = (product.missing_in(&tree), product.version) {
                return Err(Error::NotInProduct {
                    what,
                    product: product.vendor.product,
                    version,
                });
            }
        }
        Ok(tree)
    }

    /// What `Call::preview` and `Call::validate` do: the message of one
    /// request, checked and encoded, without sending it.
    pub(crate) fn prepared<O: Operation>(
        &self,
        request: &O,
        asynchronous: Option<AsynchronousIndicator>,
        extensions: &[ttlv::Ttlv],
    ) -> Result<ttlv::Ttlv, Error> {
        let message = self.message(request, true, asynchronous, extensions)?;
        let tree = self.checked(&message)?;
        // The size and depth limits of TTLV are checked by encoding.
        drop(Zeroizing::new(ttlv::encode(&tree)?));
        Ok(tree)
    }

    /// The first half of an exchange: a message checked, encoded and told
    /// to the trace. With [`Core::incoming`], the one place where messages
    /// are encoded and decoded.
    pub(crate) fn outgoing(&self, message: &RequestMessage) -> Result<Outgoing, Error> {
        let tree = self.checked(message)?;
        let bytes = Zeroizing::new(ttlv::encode(&tree)?);
        self.emit(|| Event::Request {
            message: self.describe(&tree),
        });
        let repeatable = message
            .batch_items
            .iter()
            .all(|item| self.retry.repeats(&item.operation));
        Ok(Outgoing {
            bytes,
            repeatable,
            started: Instant::now(),
        })
    }

    /// The second half: the server's message, whatever it says, read and as
    /// it arrived.
    pub(crate) fn incoming(
        &self,
        received: Received,
        started: Instant,
    ) -> Result<(ResponseMessage, RawMessages), Error> {
        // Erased when dropped, like the tree it is converted to: a response
        // can carry a key.
        let ttlv = Secret::new(received.ttlv);
        let text = received
            .text
            .map(|(encoding, text)| (encoding, Raw::new(text)));
        let tree = ttlv::decode_with(&ttlv, &self.limits)?;
        self.emit(|| Event::Response {
            message: self.describe(&tree),
            elapsed: started.elapsed(),
        });
        let response = ResponseMessage::decode(&tree).map_err(Error::InvalidResponse)?;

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

    /// The response to the one request of a message, from the server's
    /// message.
    pub(crate) fn answer<O: Operation>(
        &self,
        response: &ResponseMessage,
        raw: &RawMessages,
    ) -> Result<O::Response, Error> {
        let [item] = response.batch_items.as_slice() else {
            return Err(Error::UnexpectedResponse(format!(
                "{} batch items for one request",
                response.batch_items.len()
            )));
        };
        result::<O>(
            item,
            response.header.version,
            raw,
            self.unreadable_attributes,
        )
    }

    /// Whether an exchange that failed with `error` is tried again, and
    /// after how long. `failures` counts the ones before this.
    ///
    /// Only a lost connection is a reason, and only if `may_repeat`: the
    /// client can open another, and sending the request again cannot do
    /// twice what was asked once (it only reads, or nothing was sent).
    pub(crate) fn repeat_after(
        &self,
        error: &transport::Error,
        may_repeat: bool,
        failures: &mut u32,
    ) -> Option<Duration> {
        let lost = matches!(error, transport::Error::Io(_));
        if !(lost && may_repeat && *failures < self.retry.attempts) {
            return None;
        }
        *failures += 1;
        self.emit(|| Event::Retrying {
            attempt: *failures,
            attempts: self.retry.attempts,
            error: error.to_string(),
        });
        Some(self.retry.pause(*failures))
    }
}

/// The versions a client offers when it negotiates, in the order it tries
/// them: those of `allowed` the library has, the newest first.
pub(crate) fn newest_first(allowed: &[Version]) -> impl Iterator<Item = Version> + '_ {
    Version::ALL
        .into_iter()
        .rev()
        .filter(|version| allowed.contains(version))
}

/// The *Discover Versions* request of a negotiation.
pub(crate) fn discover(allowed: &[Version]) -> DiscoverVersionsRequest {
    DiscoverVersionsRequest {
        protocol_versions: newest_first(allowed).map(ProtocolVersion::from).collect(),
    }
}

/// What the answer to [`discover`], asked in one KMIP version, means for
/// the negotiation: the version agreed (`Ok(Ok)`), that the server does
/// not speak the version the question was asked in, so the next is tried
/// (`Ok(Err)`), or that the negotiation failed (`Err`).
pub(crate) fn agreed(
    answer: Result<DiscoverVersionsResponse, Error>,
    allowed: &[Version],
) -> Result<Result<Version, Error>, Error> {
    match answer {
        Ok(response) => {
            let server = response.protocol_versions;
            let shared = server
                .iter()
                .filter_map(|listed| listed.supported())
                .find(|version| allowed.contains(version));
            match shared {
                Some(shared) => Ok(Ok(shared)),
                None => Err(Error::NoCommonVersion { server }),
            }
        }
        // A server that does not speak this version refuses the
        // request (`Error::Server`).
        //
        // INTEROP
        // Date:     2026-12-07
        // Server:   Cosmian KMS 5.30.0
        // Change:   an answer that cannot be read (`InvalidResponse`,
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
            | Error::InvalidResponse(_)
            | Error::Decode(_)
            | Error::Transport(transport::Error::Encoding(_))),
        ) => Ok(Err(error)),
        Err(error) => Err(error),
    }
}
