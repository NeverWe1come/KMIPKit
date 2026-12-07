//! *Create*: asks the server to generate a new symmetric key or secret.
//!
//! Specification: *Create* in *Client-to-Server Operations* (KMIP 2.0, 2.1
//! and 3.0). The payloads are the same in the three versions.

use super::{Operation, Payload, put_protection_storage_masks, take_protection_storage_masks};
use crate::Version;
use crate::protocol::attributes::Attribute;
use crate::protocol::fields::{self, Reader, Result, Writer};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{self, ObjectType, ProtectionStorageMask, Tag};
use crate::ttlv::Ttlv;

/// The request payload of *Create*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRequest {
    /// *Object Type*: what to create.
    pub object_type: Enumerated<ObjectType>,
    /// *Attributes* of the new object (algorithm, length, usage, name...).
    pub attributes: Vec<Attribute>,
    /// *Protection Storage Masks*: the acceptable ways of protecting the
    /// object in storage, any of which the server may use.
    pub protection_storage_masks: Vec<ProtectionStorageMask>,
}

impl Operation for CreateRequest {
    const OPERATION: spec::Operation = spec::Operation::Create;
    type Response = CreateResponse;
}

impl Payload for CreateRequest {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        let mut request = Writer::new(Tag::RequestPayload, version)?;
        request.put_enumeration(Tag::ObjectType, self.object_type)?;
        request.put_item(Attribute::encode_all(
            Tag::Attributes,
            &self.attributes,
            version,
        )?);
        put_protection_storage_masks(
            &mut request,
            Tag::ProtectionStorageMasks,
            &self.protection_storage_masks,
        )?;
        Ok(request.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<CreateRequest> {
        let mut request = Reader::of_fields(Tag::RequestPayload, fields, version);
        let decoded = CreateRequest {
            object_type: fields::enumeration(request.required(Tag::ObjectType)?)?,
            attributes: Attribute::decode_all(
                request.required(Tag::Attributes)?,
                Tag::Attributes,
                version,
            )?,
            protection_storage_masks: take_protection_storage_masks(
                &mut request,
                Tag::ProtectionStorageMasks,
                version,
            )?,
        };
        request.finish()?;
        Ok(decoded)
    }
}

/// The response payload of *Create*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateResponse {
    /// *Object Type* of the object created.
    pub object_type: Enumerated<ObjectType>,
    /// *Unique Identifier* of the object created.
    pub unique_identifier: Identifier,
}

impl Payload for CreateResponse {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        let mut response = Writer::new(Tag::ResponsePayload, version)?;
        response.put_enumeration(Tag::ObjectType, self.object_type)?;
        response.put_item(
            self.unique_identifier
                .encode(Tag::UniqueIdentifier, version)?,
        );
        Ok(response.into_fields())
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<CreateResponse> {
        let mut response = Reader::of_fields(Tag::ResponsePayload, fields, version);
        let decoded = CreateResponse {
            object_type: fields::enumeration(response.required(Tag::ObjectType)?)?,
            unique_identifier: Identifier::decode(
                response.required(Tag::UniqueIdentifier)?,
                version,
            )?,
        };
        response.finish()?;
        Ok(decoded)
    }
}
