//! *Destroy*: asks the server to destroy the key material of an object.
//!
//! Specification: *Destroy* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use super::{Operation, Payload, put_target, take_target};
use crate::Version;
use crate::protocol::Identifier;
use crate::protocol::fields::{Reader, Result, Writer};
use crate::spec::{self, Tag};
use crate::ttlv::Ttlv;

/// The request payload of *Destroy*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyRequest {
    /// *Unique Identifier* of the object to destroy. `None`, only in KMIP
    /// 2.x, means the ID Placeholder.
    pub unique_identifier: Option<Identifier>,
}

impl Operation for DestroyRequest {
    const OPERATION: spec::Operation = spec::Operation::Destroy;
    type Response = DestroyResponse;
}

impl Payload for DestroyRequest {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        let mut request = Writer::new(Tag::RequestPayload, version)?;
        put_target(&mut request, &self.unique_identifier)?;
        Ok(request.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<DestroyRequest> {
        let mut request = Reader::of_fields(Tag::RequestPayload, fields, version);
        let decoded = DestroyRequest {
            unique_identifier: take_target(&mut request, version)?,
        };
        request.finish()?;
        Ok(decoded)
    }
}

/// The response payload of *Destroy*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestroyResponse {
    /// *Unique Identifier* of the object destroyed.
    pub unique_identifier: Identifier,
}

impl Payload for DestroyResponse {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        let mut response = Writer::new(Tag::ResponsePayload, version)?;
        response.put_item(
            self.unique_identifier
                .encode(Tag::UniqueIdentifier, version)?,
        );
        Ok(response.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<DestroyResponse> {
        let mut response = Reader::of_fields(Tag::ResponsePayload, fields, version);
        let decoded = DestroyResponse {
            unique_identifier: Identifier::decode(
                response.required(Tag::UniqueIdentifier)?,
                version,
            )?,
        };
        response.finish()?;
        Ok(decoded)
    }
}
