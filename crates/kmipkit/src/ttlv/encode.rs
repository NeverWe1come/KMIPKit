//! TTLV encoder.

use std::fmt;

use super::{HEADER_LEN, Limits, Ttlv, Value, padding};
use crate::spec::Enumeration;

/// Encodes one item (usually a whole message) to bytes.
///
/// Fails only if the tree is deeper than [`Limits::default`] allows or an item
/// is longer than the 4-byte length field can express.
///
/// The buffer is allocated once, at its final size: a buffer that grows
/// leaves copies of what it held, which nothing could erase afterwards.
pub fn encode(item: &Ttlv) -> Result<Vec<u8>, EncodeError> {
    let length = encoded_length(item, 1, Limits::default().max_depth)?;
    let mut out = Vec::with_capacity(length);
    write_item(&mut out, item)?;
    debug_assert_eq!(out.len(), length);
    Ok(out)
}

/// The number of bytes `item` takes when encoded, padding included. Fails
/// if it is nested deeper than `max_depth`.
fn encoded_length(item: &Ttlv, depth: usize, max_depth: usize) -> Result<usize, EncodeError> {
    if depth > max_depth {
        return Err(EncodeError::TooDeep { max_depth });
    }
    let value = match &item.value {
        Value::Structure(children) => {
            let mut total = 0;
            for child in children {
                total += encoded_length(child, depth + 1, max_depth)?;
            }
            total
        }
        Value::Integer(_) | Value::Enumeration(_) | Value::Interval(_) => 4,
        Value::LongInteger(_)
        | Value::DateTime(_)
        | Value::DateTimeExtended(_)
        | Value::Boolean(_) => 8,
        Value::BigInteger(bytes) => bytes.len() + big_integer_extension(bytes),
        Value::TextString(s)
        | Value::Identifier(s)
        | Value::Reference(s)
        | Value::NameReference(s) => s.len(),
        Value::ByteString(bytes) => bytes.len(),
    };
    Ok(HEADER_LEN + value + padding(value))
}

/// Error returned by [`encode`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// Structures are nested deeper than the limit.
    TooDeep {
        /// The maximum nesting depth.
        max_depth: usize,
    },
    /// An item's value is longer than `u32::MAX` bytes.
    TooLong,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::TooDeep { max_depth } => {
                write!(f, "structures are nested deeper than {max_depth} levels")
            }
            EncodeError::TooLong => f.write_str("an item is longer than 4 GiB"),
        }
    }
}

impl std::error::Error for EncodeError {}

/// Appends `item`, whose depth [`encoded_length`] has already checked.
fn write_item(out: &mut Vec<u8>, item: &Ttlv) -> Result<(), EncodeError> {
    let header_at = out.len();
    out.extend_from_slice(&item.tag.raw().to_be_bytes()[1..]);
    out.push(item_type_byte(&item.value));
    out.extend_from_slice(&[0; 4]); // length, filled in below

    let value_at = out.len();
    match &item.value {
        Value::Structure(children) => {
            for child in children {
                write_item(out, child)?;
            }
        }
        Value::Integer(v) => out.extend_from_slice(&v.to_be_bytes()),
        Value::LongInteger(v) | Value::DateTime(v) | Value::DateTimeExtended(v) => {
            out.extend_from_slice(&v.to_be_bytes());
        }
        Value::BigInteger(bytes) => {
            // Sign-extend to a multiple of eight bytes; the extension is part of
            // the value and counted in the length.
            let fill = if bytes.first().is_some_and(|b| b & 0x80 != 0) {
                0xFF
            } else {
                0x00
            };
            out.resize(out.len() + big_integer_extension(bytes), fill);
            out.extend_from_slice(bytes);
        }
        Value::Enumeration(v) | Value::Interval(v) => out.extend_from_slice(&v.to_be_bytes()),
        Value::Boolean(v) => out.extend_from_slice(&u64::from(*v).to_be_bytes()),
        Value::TextString(s)
        | Value::Identifier(s)
        | Value::Reference(s)
        | Value::NameReference(s) => out.extend_from_slice(s.as_bytes()),
        Value::ByteString(bytes) => out.extend_from_slice(bytes),
    }

    let length = out.len() - value_at;
    let length_field = u32::try_from(length).map_err(|_| EncodeError::TooLong)?;
    out[header_at + 4..header_at + HEADER_LEN].copy_from_slice(&length_field.to_be_bytes());
    // Padding follows the value and is not counted in the length.
    out.resize(out.len() + padding(length), 0);
    Ok(())
}

fn item_type_byte(value: &Value) -> u8 {
    u8::try_from(value.item_type().value()).expect("item type values fit in one byte")
}

/// How many bytes of sign go before those of a Big Integer to make its
/// length a multiple of eight. An integer of no bytes is written as zero:
/// eight of them.
fn big_integer_extension(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        super::ALIGNMENT
    } else {
        padding(bytes.len())
    }
}
