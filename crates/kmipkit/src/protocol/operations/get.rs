//! *Get*: asks the server for a managed object.
//!
//! Specification: *Get* in *Client-to-Server Operations* (KMIP 2.0, 2.1 and
//! 3.0). In 2.x the request may omit the *Unique Identifier* (the ID
//! Placeholder is used); in 3.0 it is required.

use super::{KeyWrappingSpecification, Operation, Payload, put_target, take_target};
use crate::Version;
use crate::protocol::fields::{self, Item, Reader, Result, Writer};
use crate::protocol::objects::ManagedObject;
use crate::protocol::{Enumerated, Error, Identifier};
use crate::spec::{self, KeyCompressionType, KeyFormatType, KeyWrapType, ObjectType, Tag};
use crate::ttlv::Ttlv;

/// The request payload of *Get*.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GetRequest {
    /// *Unique Identifier* of the object to return. `None`, only in KMIP
    /// 2.x, means the ID Placeholder.
    pub unique_identifier: Option<Identifier>,
    /// *Key Format Type*: the format to return the key in.
    pub key_format_type: Option<Enumerated<KeyFormatType>>,
    /// *Key Wrap Type*: whether to return a wrapped key as it was registered
    /// or unwrapped.
    pub key_wrap_type: Option<Enumerated<KeyWrapType>>,
    /// *Key Compression Type*, for elliptic curve public keys.
    pub key_compression_type: Option<Enumerated<KeyCompressionType>>,
    /// *Key Wrapping Specification*: wrap the key before returning it.
    pub key_wrapping_specification: Option<KeyWrappingSpecification>,
}

impl Operation for GetRequest {
    const OPERATION: spec::Operation = spec::Operation::Get;
    type Response = GetResponse;
}

impl Payload for GetRequest {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        let mut request = Writer::new(Tag::RequestPayload, version)?;
        put_target(&mut request, &self.unique_identifier)?;
        request.put_optional_enumeration(Tag::KeyFormatType, self.key_format_type)?;
        request.put_optional_enumeration(Tag::KeyWrapType, self.key_wrap_type)?;
        request.put_optional_enumeration(Tag::KeyCompressionType, self.key_compression_type)?;
        if let Some(specification) = &self.key_wrapping_specification {
            request.put_item(specification.encode(Tag::KeyWrappingSpecification, version)?);
        }
        Ok(request.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<GetRequest> {
        let mut request = Reader::of_fields(Tag::RequestPayload, fields, version);
        let decoded = GetRequest {
            unique_identifier: take_target(&mut request, version)?,
            key_format_type: request
                .optional(Tag::KeyFormatType)
                .map(fields::enumeration)
                .transpose()?,
            key_wrap_type: request
                .optional(Tag::KeyWrapType)
                .map(fields::enumeration)
                .transpose()?,
            key_compression_type: request
                .optional(Tag::KeyCompressionType)
                .map(fields::enumeration)
                .transpose()?,
            key_wrapping_specification: request
                .optional(Tag::KeyWrappingSpecification)
                .map(|item| {
                    KeyWrappingSpecification::decode(item, Tag::KeyWrappingSpecification, version)
                })
                .transpose()?,
        };
        request.finish()?;
        Ok(decoded)
    }
}

/// The response payload of *Get*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetResponse {
    /// *Object Type* of the object.
    pub object_type: Enumerated<ObjectType>,
    /// *Unique Identifier* of the object.
    pub unique_identifier: Identifier,
    /// The object.
    pub object: ManagedObject,
}

impl Payload for GetResponse {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        let mut response = Writer::new(Tag::ResponsePayload, version)?;
        response.put_enumeration(Tag::ObjectType, self.object_type)?;
        response.put_item(
            self.unique_identifier
                .encode(Tag::UniqueIdentifier, version)?,
        );
        response.put_item(self.object.encode(version)?);
        Ok(response.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<GetResponse> {
        let mut response = Reader::of_fields(Tag::ResponsePayload, fields, version);
        let object_type = fields::enumeration(response.required(Tag::ObjectType)?)?;
        let unique_identifier =
            Identifier::decode(response.required(Tag::UniqueIdentifier)?, version)?;
        let object = response
            .optional_where(ManagedObject::is_object_tag)
            .ok_or(Error::Invalid {
                tag: Tag::ResponsePayload.into(),
                reason: "has no managed object".into(),
            })?;
        let decoded = GetResponse {
            object_type,
            unique_identifier,
            object: ManagedObject::decode(object, version)?,
        };
        response.finish()?;
        Ok(decoded)
    }
}
