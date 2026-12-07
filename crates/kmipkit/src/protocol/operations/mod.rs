//! The operations of KMIP: one request and one response type each.
//!
//! Every operation is a file of this module, named after it, with an
//! `XxxRequest` and an `XxxResponse` that have the fields of the
//! specification's *Request Payload* and *Response Payload* tables. Both are a
//! [`Payload`]; the request is also an [`Operation`], which ties it to its
//! number in the protocol and to its response:
//!
//! ```
//! use kmipkit::Version;
//! use kmipkit::protocol::operations::{DestroyRequest, Operation, Payload};
//!
//! let request = DestroyRequest { unique_identifier: Some("key-1".into()) };
//! let fields = request.encode(Version::V2_1)?;
//! assert_eq!(DestroyRequest::decode(&fields, Version::V2_1)?, request);
//! assert_eq!(DestroyRequest::OPERATION, kmipkit::spec::Operation::Destroy);
//! # Ok::<(), kmipkit::protocol::Error>(())
//! ```
//!
//! A payload is encoded to, and decoded from, the list of its fields: the
//! *Request Payload* or *Response Payload* structure around them belongs to
//! the batch item ([`message`](super::message)). Requests and responses can
//! both be written and read, so the same types serve a client and the server
//! side of the server-to-client operations.
//!
//! See `docs/adding-an-operation.md` for how to add one.

mod create;
mod destroy;
mod discover_versions;
mod get;

pub use create::{CreateRequest, CreateResponse};
pub use destroy::{DestroyRequest, DestroyResponse};
pub use discover_versions::{DiscoverVersionsRequest, DiscoverVersionsResponse, ProtocolVersion};
pub use get::{GetRequest, GetResponse};

use super::fields::{self, Item, Reader, Result, Writer};
use super::objects::KeyInformation;
use super::{Enumerated, Error, Identifier};
use crate::Version;
use crate::spec::{self, EncodingOption, Mask, ProtectionStorageMask, Tag, WrappingMethod};
use crate::ttlv::{Ttlv, Value};

/// The payload of a request or of a response.
pub trait Payload: Sized {
    /// Writes the fields of the payload, in the order of the specification.
    /// Fails if a field, or a value in one, does not exist in `version`.
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>>;

    /// Reads the payload from its fields, in any order. Fails if one is
    /// missing, unexpected or not valid in `version`.
    fn decode(fields: &[Ttlv], version: Version) -> Result<Self>;
}

/// A request payload: it knows which operation it asks for and what the
/// answer looks like.
pub trait Operation: Payload {
    /// The operation's value in the *Operation* enumeration.
    const OPERATION: spec::Operation;
    /// The payload of a successful response.
    type Response: Payload;
}

// --- Fields shared by several operations -----------------------------------------

/// Writes the *Unique Identifier* that says which object a request is about.
///
/// KMIP 2.0 and 2.1 let a request omit it, meaning the ID Placeholder (the
/// object of the previous batch item). KMIP 3.0 requires it; the placeholder
/// is then written explicitly, as [`Identifier::Placeholder`].
fn put_target(request: &mut Writer, target: &Option<Identifier>) -> Result<()> {
    let version = request.version();
    match (target, version) {
        (Some(target), _) => request.put_item(target.encode(Tag::UniqueIdentifier, version)?),
        (None, Version::V2_0 | Version::V2_1) => {}
        (None, Version::V3_0) => {
            return Err(Error::Missing {
                parent: Tag::RequestPayload.into(),
                tag: Tag::UniqueIdentifier,
            });
        }
    }
    Ok(())
}

/// Reads the field written by [`put_target`].
fn take_target(request: &mut Reader<'_>, version: Version) -> Result<Option<Identifier>> {
    match version {
        Version::V2_0 | Version::V2_1 => request
            .optional(Tag::UniqueIdentifier)
            .map(|item| Identifier::decode(item, version))
            .transpose(),
        Version::V3_0 => {
            Identifier::decode(request.required(Tag::UniqueIdentifier)?, version).map(Some)
        }
    }
}

/// Writes a *Protection Storage Masks* structure (or one of its *Common*,
/// *Private* and *Public* variants), if there are any masks.
fn put_protection_storage_masks(
    payload: &mut Writer,
    tag: Tag,
    masks: &[ProtectionStorageMask],
) -> Result<()> {
    if masks.is_empty() {
        return Ok(());
    }
    let mut structure = Writer::new(tag, payload.version())?;
    for mask in masks {
        structure.put(
            Tag::ProtectionStorageMask,
            Value::Integer(mask.bits() as i32),
        )?;
    }
    payload.put_item(structure.finish());
    Ok(())
}

/// Reads the structure written by [`put_protection_storage_masks`].
fn take_protection_storage_masks(
    payload: &mut Reader<'_>,
    tag: Tag,
    version: Version,
) -> Result<Vec<ProtectionStorageMask>> {
    let Some(item) = payload.optional(tag) else {
        return Ok(Vec::new());
    };
    let mut structure = Reader::new(item, tag, version)?;
    let masks = structure
        .repeated(Tag::ProtectionStorageMask)
        .into_iter()
        .map(|mask| fields::integer(mask).map(|bits| ProtectionStorageMask::from_bits(bits as u32)))
        .collect::<Result<Vec<_>>>()?;
    structure.finish()?;
    Ok(masks)
}

/// *Key Wrapping Specification*: how the server must wrap a key it returns.
///
/// Specification: *Key Wrapping Specification* (KMIP 2.0, 2.1 and 3.0). The
/// names of the attributes to wrap with the key are *Attribute Name* fields in
/// 2.x and *Attribute Reference* fields in 3.0, Text Strings in both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyWrappingSpecification {
    /// *Wrapping Method*.
    pub wrapping_method: Enumerated<WrappingMethod>,
    /// *Encryption Key Information*: the key to encrypt with.
    pub encryption_key_information: Option<KeyInformation>,
    /// *MAC/Signature Key Information*: the key to MAC or sign with.
    pub mac_signature_key_information: Option<KeyInformation>,
    /// The names of the attributes to wrap together with the key material.
    pub attribute_names: Vec<String>,
    /// *Encoding Option*: how to encode the key value before wrapping (TTLV
    /// if absent).
    pub encoding_option: Option<Enumerated<EncodingOption>>,
}

/// The tag of the attribute names of a [`KeyWrappingSpecification`].
fn attribute_name_tag(version: Version) -> Tag {
    match version {
        Version::V2_0 | Version::V2_1 => Tag::AttributeName,
        Version::V3_0 => Tag::AttributeReference,
    }
}

impl Item for KeyWrappingSpecification {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let mut specification = Writer::new(tag, version)?;
        specification.put_enumeration(Tag::WrappingMethod, self.wrapping_method)?;
        if let Some(information) = &self.encryption_key_information {
            specification.put_item(information.encode(Tag::EncryptionKeyInformation, version)?);
        }
        if let Some(information) = &self.mac_signature_key_information {
            specification.put_item(information.encode(Tag::MacSignatureKeyInformation, version)?);
        }
        for name in &self.attribute_names {
            specification.put(attribute_name_tag(version), Value::TextString(name.clone()))?;
        }
        specification.put_optional_enumeration(Tag::EncodingOption, self.encoding_option)?;
        Ok(specification.finish())
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<KeyWrappingSpecification> {
        let mut specification = Reader::new(item, tag, version)?;
        let mut information = |tag| {
            specification
                .optional(tag)
                .map(|item| KeyInformation::decode(item, tag, version))
                .transpose()
        };
        let decoded = KeyWrappingSpecification {
            encryption_key_information: information(Tag::EncryptionKeyInformation)?,
            mac_signature_key_information: information(Tag::MacSignatureKeyInformation)?,
            wrapping_method: fields::enumeration(specification.required(Tag::WrappingMethod)?)?,
            attribute_names: specification
                .repeated(attribute_name_tag(version))
                .into_iter()
                .map(fields::text)
                .collect::<Result<_>>()?,
            encoding_option: specification
                .optional(Tag::EncodingOption)
                .map(fields::enumeration)
                .transpose()?,
        };
        specification.finish()?;
        Ok(decoded)
    }
}
