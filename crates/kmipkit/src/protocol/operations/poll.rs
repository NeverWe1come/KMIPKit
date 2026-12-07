//! *Poll*: asks for the result of an operation the server is performing
//! asynchronously.
//!
//! Specification: *Poll* in *Client-to-Server Operations* (KMIP 2.0, 2.1 and
//! 3.0). The same request in the three versions; the response is that of the
//! operation polled, so its payload is kept as it came and read with
//! [`PollResponse::payload`] once the caller says which one it is.

use super::{Payload, Raw, Response};
use crate::Version;
use crate::protocol::fields::Result;
use crate::protocol::layout::{ByteString, Required};
use crate::ttlv::Ttlv;

payload! {
    /// The request payload of *Poll*.
    pub struct PollRequest in RequestPayload {
        /// *Asynchronous Correlation Value* of the request polled.
        pub asynchronous_correlation_value: Vec<u8> = Required<ByteString>[AsynchronousCorrelationValue],
    }
}

operation!(PollRequest, Poll, PollResponse);

/// The response payload of *Poll*: the response payload of the operation
/// polled, not yet read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PollResponse {
    /// The fields of the payload.
    pub fields: Vec<Ttlv>,
    /// The response message this was read from, as it arrived.
    pub raw: Raw,
}

impl PollResponse {
    /// Reads the payload as the response of the operation polled: for
    /// example, `payload::<CreateResponse>(version)` after polling a
    /// *Create*.
    pub fn payload<P: Payload>(&self, version: Version) -> Result<P> {
        P::decode(&self.fields, version)
    }
}

// Written by hand: the fields are those of another operation.
impl Response for PollResponse {
    fn raw(&self) -> &Raw {
        &self.raw
    }

    fn set_raw(&mut self, raw: Raw) {
        self.raw = raw;
    }
}

impl Payload for PollResponse {
    fn encode(&self, _version: Version) -> Result<Vec<Ttlv>> {
        Ok(self.fields.clone())
    }

    fn decode(fields: &[Ttlv], _version: Version) -> Result<PollResponse> {
        Ok(PollResponse {
            fields: fields.to_vec(),
            raw: Raw::default(),
        })
    }
}
