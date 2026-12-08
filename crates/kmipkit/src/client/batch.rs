//! Batches: several requests in one message.
//!
//! A KMIP message carries one or more requests (*batch items*), which the
//! server performs in order. Besides saving round trips, a request of a batch
//! can leave out the *Unique Identifier* of the object it acts on: the
//! Placeholder*, [`Identifier::placeholder`]), so a key can be created and
//! activated without the client handling its identifier in between.
//!
//! ```no_run
//! # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
//! use kmipkit::protocol::Identifier;
//!
//! // The fluent calls build the requests: `into_request` instead of `send`.
//! let create = client.create_aes_key(256).name("backups").into_request();
//! let activate = client.activate(Identifier::placeholder()).into_request();
//!
//! let mut batch = client.batch();
//! let created = batch.add(&create)?;
//! let activated = batch.add(&activate)?;
//! let results = batch.send()?;      // one message
//!
//! let key = results.get(&created)?.unique_identifier;
//! results.get(&activated)?;
//! # let _ = key;
//! # Ok(())
//! # }
//! ```
//!
//! [`Batch::add`] gives a [`Receipt`] that remembers the operation of the
//! request, so [`BatchResults::get`] returns that operation's response type,
//! or the error of that request alone: one request failing does not make
//! `send` fail.

use std::marker::PhantomData;

use super::{Client, Error, UnreadableAttributes, result};
use crate::Version;
#[cfg(doc)]
use crate::protocol::Identifier;
use crate::protocol::message::{RequestBatchItem, RequestMessage, ResponseBatchItem};
use crate::protocol::operations::{Operation, Raw, RawMessages};
use crate::spec::{AsynchronousIndicator, BatchErrorContinuationOption, Enumeration, Tag};

/// Requests that will travel in one message: [`add`](Batch::add) them, then
/// [`send`](Batch::send). Made by [`Client::batch`].
#[derive(Debug)]
#[must_use = "a batch does nothing until it is sent"]
pub struct Batch<'c> {
    client: &'c mut Client,
    items: Vec<RequestBatchItem>,
    on_error: Option<BatchErrorContinuationOption>,
    asynchronous: Option<AsynchronousIndicator>,
}

/// What [`Batch::add`] returns: the place of a request in its batch and the
/// operation it asks for, to read its response from [`BatchResults`].
#[derive(Debug)]
pub struct Receipt<O> {
    index: usize,
    operation: PhantomData<fn() -> O>,
}

/// The server's answers to the requests of a [`Batch`].
#[derive(Debug)]
pub struct BatchResults {
    /// The version the response message is written in.
    version: Version,
    /// The answer to each request, in the order they were added; `None` for
    /// a request the server did not answer.
    items: Vec<Option<ResponseBatchItem>>,
    /// The response message, which every response of the batch shares.
    raw: RawMessages,
    /// What the client does with the attributes it cannot read.
    unreadable_attributes: UnreadableAttributes,
}

impl Client {
    /// Starts a batch: several requests sent in one message and performed
    /// in order. See [`Batch`].
    pub fn batch(&mut self) -> Batch<'_> {
        Batch {
            client: self,
            items: Vec::new(),
            on_error: None,
            asynchronous: None,
        }
    }
}

impl Batch<'_> {
    /// Adds a request, to be performed after those already added. Fails if
    /// the request cannot be written for the connection's KMIP version.
    ///
    /// The fluent calls build requests too: finish them with
    /// [`Call::into_request`](super::Call::into_request) instead of `send`.
    pub fn add<O: Operation>(&mut self, request: &O) -> Result<Receipt<O>, Error> {
        let payload = request.encode(self.client.version)?;
        self.items
            .push(RequestBatchItem::new(O::OPERATION, payload));
        Ok(Receipt {
            index: self.items.len() - 1,
            operation: PhantomData,
        })
    }

    /// Says what the server does with the rest of the batch when a request
    /// fails (the *Batch Error Continuation Option*): `Stop` there, which is
    /// what happens when nothing is said; `Continue` with the next request;
    /// or `Undo` the ones already performed.
    pub fn on_error(mut self, option: BatchErrorContinuationOption) -> Self {
        self.on_error = Some(option);
        self
    }

    /// Says whether the server may perform the requests asynchronously; see
    /// [`Call::asynchronous`](super::Call::asynchronous). Each request the
    /// server defers answers [`Error::Pending`] in the results.
    pub fn asynchronous(mut self, indicator: AsynchronousIndicator) -> Self {
        self.asynchronous = Some(indicator);
        self
    }

    /// Sends the batch, with the client's credentials, and returns the
    /// answer to each request.
    ///
    /// Fails if the batch is empty, cannot be sent, or the answer is not
    /// valid KMIP. A request the server refuses is not a failure here: its
    /// error is what [`BatchResults::get`] returns for it.
    pub fn send(mut self) -> Result<BatchResults, Error> {
        let version = self.client.version;
        // Where a message has them (KMIP 2.0 and 2.1), the server returns
        // the identifier of each request with its answer.
        let identified = Tag::UniqueBatchItemId.is_defined_in(version);
        if identified {
            for (index, item) in self.items.iter_mut().enumerate() {
                item.unique_batch_item_id = Some(identifier(index));
            }
        }
        let requests = self.items.len();
        let mut message = RequestMessage::new(version, self.items);
        message.header.batch_error_continuation_option = self.on_error.map(Into::into);
        message.header.asynchronous_indicator = self.asynchronous.map(Into::into);

        let credentials = std::mem::take(&mut self.client.credentials);
        message.header.credentials = credentials;
        let response = self.client.round_trip(&message);
        self.client.credentials = std::mem::take(&mut message.header.credentials);
        let (response, raw) = self.client.traced(response)?;

        if response.batch_items.len() > requests {
            return Err(Error::UnexpectedResponse(format!(
                "{} batch items for {requests} requests",
                response.batch_items.len()
            )));
        }
        // An answer goes with the request whose identifier it carries or,
        // without one, with the request in the same position: answers come
        // in the order of the requests.
        let mut items: Vec<Option<ResponseBatchItem>> = vec![None; requests];
        for (position, item) in response.batch_items.into_iter().enumerate() {
            let index = match &item.unique_batch_item_id {
                Some(id) if identified => (0..requests)
                    .find(|index| identifier(*index) == *id)
                    .ok_or_else(|| {
                        Error::UnexpectedResponse("an answer to no request of the batch".into())
                    })?,
                _ => position,
            };
            if items[index].replace(item).is_some() {
                return Err(Error::UnexpectedResponse(
                    "two answers to one request of the batch".into(),
                ));
            }
        }
        Ok(BatchResults {
            version: response.header.version,
            items,
            raw,
            unreadable_attributes: self.client.unreadable_attributes,
        })
    }
}

/// The *Unique Batch Item ID* of the request at `index`.
fn identifier(index: usize) -> Vec<u8> {
    (index as u64).to_be_bytes().to_vec()
}

impl BatchResults {
    /// The response to the request `receipt` was given for, or why there is
    /// none: the server's refusal ([`Error::Server`]), that it will perform
    /// it later ([`Error::Pending`]), or that it never got to it because an
    /// earlier request failed ([`Error::NotPerformed`]).
    pub fn get<O: Operation>(&self, receipt: &Receipt<O>) -> Result<O::Response, Error> {
        match self.items.get(receipt.index) {
            Some(Some(item)) => {
                result::<O>(item, self.version, &self.raw, self.unreadable_attributes)
            }
            Some(None) => Err(Error::NotPerformed),
            None => Err(Error::UnexpectedResponse(
                "the receipt is from a larger batch".into(),
            )),
        }
    }

    /// The response message, as it arrived, if it was TTLV: the `raw_ttlv`
    /// every response of the batch has. Here it can be read even when no
    /// request succeeded.
    pub fn raw_ttlv(&self) -> &Raw {
        &self.raw.ttlv
    }

    /// The response message, as it arrived, if it was JSON.
    pub fn raw_json(&self) -> &Raw {
        &self.raw.json
    }

    /// The response message, as it arrived, if it was XML.
    pub fn raw_xml(&self) -> &Raw {
        &self.raw.xml
    }

    /// How many requests the batch had.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the batch had no requests; never true for a batch that was
    /// sent.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}
