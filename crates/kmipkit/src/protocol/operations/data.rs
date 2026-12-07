//! Structures used by the payloads of several operations.
//!
//! Specification: *Operations Data Structures* (KMIP 2.0, 2.1 and 3.0).

use std::fmt;

use crate::Version;
use crate::protocol::attributes::CryptographicParameters;
use crate::protocol::fields::{self, Item, Reader, Result, Writer};
use crate::protocol::layout::{ByteString, Integer, Optional, Repeated, Typed};
use crate::protocol::objects::KeyInformation;
use crate::protocol::{Enumerated, Error};
use crate::spec::{self, EncodingOption, ItemType, Tag, WrappingMethod};
use crate::ttlv::{TagId, Ttlv, Value};

/// *Attribute Reference*: names an attribute, without a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeReference {
    /// An attribute of the specification, by its tag (written as an
    /// Enumeration whose values are the tags).
    Standard(TagId),
    /// A vendor attribute, by the name its vendor gave it.
    Vendor {
        /// *Vendor Identification*.
        vendor_identification: String,
        /// *Attribute Name*.
        attribute_name: String,
    },
}

impl From<Tag> for AttributeReference {
    fn from(tag: Tag) -> AttributeReference {
        AttributeReference::Standard(tag.into())
    }
}

impl Item for AttributeReference {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        match self {
            AttributeReference::Standard(attribute) => {
                if let Some(attribute) = attribute.known() {
                    fields::check_version(attribute, version)?;
                }
                fields::item(tag, Value::Enumeration(attribute.raw()), version)
            }
            AttributeReference::Vendor {
                vendor_identification,
                attribute_name,
            } => {
                let mut reference = Writer::new(tag, version)?;
                reference.put(
                    Tag::VendorIdentification,
                    Value::TextString(vendor_identification.clone()),
                )?;
                reference.put(
                    Tag::AttributeName,
                    Value::TextString(attribute_name.clone()),
                )?;
                Ok(reference.finish())
            }
        }
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<AttributeReference> {
        if let Value::Enumeration(attribute) = item.value {
            let attribute = TagId::new(attribute).map_err(|_| Error::Invalid {
                tag: item.tag,
                reason: format!("{attribute:#08X} is not a tag"),
            })?;
            if let Some(attribute) = attribute.known() {
                fields::check_version(attribute, version)?;
            }
            return Ok(AttributeReference::Standard(attribute));
        }
        let mut reference = Reader::new(item, tag, version)?;
        let decoded = AttributeReference::Vendor {
            vendor_identification: fields::text(reference.required(Tag::VendorIdentification)?)?,
            attribute_name: fields::text(reference.required(Tag::AttributeName)?)?,
        };
        reference.finish()?;
        Ok(decoded)
    }
}

/// *Adjustment Value*: the amount of an *Adjust Attribute*, in the type of
/// the attribute adjusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdjustmentValue {
    /// For Integer attributes.
    Integer(i32),
    /// For Long Integer attributes.
    LongInteger(i64),
    /// For Interval attributes, in seconds.
    Interval(u32),
}

impl Item for AdjustmentValue {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let value = match *self {
            AdjustmentValue::Integer(amount) => Value::Integer(amount),
            AdjustmentValue::LongInteger(amount) => Value::LongInteger(amount),
            AdjustmentValue::Interval(amount) => Value::Interval(amount),
        };
        fields::item(tag, value, version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<AdjustmentValue> {
        match item.value {
            Value::Integer(amount) => Ok(AdjustmentValue::Integer(amount)),
            Value::LongInteger(amount) => Ok(AdjustmentValue::LongInteger(amount)),
            Value::Interval(amount) => Ok(AdjustmentValue::Interval(amount)),
            _ => Err(fields::wrong_type(item, ItemType::Integer)),
        }
    }
}

/// *Key Wrapping Specification*: how the server must wrap a key it returns.
///
/// The names of the attributes to wrap with the key are *Attribute Name*
/// fields in 2.x and *Attribute Reference* fields in 3.0, Text Strings in
/// both.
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

// Written by hand: the tag of one field depends on the version.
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

/// *Data*: the input of a cryptographic operation.
///
/// Besides the bytes themselves, a request can name data produced earlier in
/// the same batch, so that it never leaves the server (for example, to
/// decrypt with one key and encrypt with another).
#[derive(Clone, PartialEq, Eq)]
pub enum Data {
    /// The data.
    Bytes(Vec<u8>),
    /// The output of the most recent operation of this kind in the batch
    /// (the *Data* enumeration).
    OutputOf(Enumerated<spec::Data>),
    /// The nth data of the response, counting from zero; negative values
    /// count backwards from the current batch item.
    Index(i32),
}

impl From<Vec<u8>> for Data {
    fn from(bytes: Vec<u8>) -> Data {
        Data::Bytes(bytes)
    }
}

impl From<&[u8]> for Data {
    fn from(bytes: &[u8]) -> Data {
        Data::Bytes(bytes.to_vec())
    }
}

impl Item for Data {
    fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        match self {
            Data::Bytes(bytes) => fields::item(tag, Value::ByteString(bytes.clone()), version),
            Data::OutputOf(operation) => fields::enumeration_item(tag, *operation, version),
            Data::Index(index) => fields::item(tag, Value::Integer(*index), version),
        }
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<Data> {
        match &item.value {
            Value::ByteString(bytes) => Ok(Data::Bytes(bytes.clone())),
            Value::Enumeration(operation) => Ok(Data::OutputOf(Enumerated::from_value(*operation))),
            Value::Integer(index) => Ok(Data::Index(*index)),
            _ => Err(fields::wrong_type(item, ItemType::ByteString)),
        }
    }
}

impl fmt::Debug for Data {
    /// Shows how much data there is, not the data: it is often a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Data::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            Data::OutputOf(operation) => write!(f, "OutputOf({operation})"),
            Data::Index(index) => write!(f, "Index({index})"),
        }
    }
}

structure! {
    /// *Derivation Parameters*: the inputs of a key derivation besides the
    /// key.
    #[derive(Default)]
    pub struct DerivationParameters {
        /// *Cryptographic Parameters*: the pseudo-random function.
        pub cryptographic_parameters: Option<CryptographicParameters> = Optional<Typed<CryptographicParameters>>[CryptographicParameters],
        /// *Initialization Vector*.
        pub initialization_vector: Option<Vec<u8>> = Optional<ByteString>[InitializationVector],
        /// *Derivation Data*: data to derive from, unless it is in secret
        /// data objects named by the request.
        pub derivation_data: Vec<Vec<u8>> = Repeated<ByteString>[DerivationData],
        /// *Salt*, for PBKDF2.
        pub salt: Option<Vec<u8>> = Optional<ByteString>[Salt],
        /// *Iteration Count*, for PBKDF2.
        pub iteration_count: Option<i32> = Optional<Integer>[IterationCount],
    }
}
