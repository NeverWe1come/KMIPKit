//! The XML and JSON encodings of KMIP messages.
//!
//! Both encodings represent exactly the same tree as TTLV ([`crate::ttlv`]);
//! they only change how it is written. The rules come from the KMIP Profiles,
//! identical in 2.0, 2.1 and 3.0 except for the item types 3.0 adds:
//!
//! - XML: Profiles §5.4.1, *XML Encoding*;
//! - JSON: Profiles §5.5.1, *JSON Encoding*.
//!
//! Tags, item types, enumeration values and mask bits are written with the
//! normalized names generated from the specification (`SymmetricKey`,
//! `ActivationDate`; see [`crate::spec::Enumeration::wire_name`]). Tags and
//! values this library does not know are written in hexadecimal, as the
//! Profiles allow, so every tree can be converted and nothing is lost. That
//! includes the items of vendors, unless [`VendorNames`] says that a product
//! names its own.
//!
//! Decoding a document and decoding the TTLV bytes of the same message give
//! equal [`Ttlv`](crate::ttlv::Ttlv) trees.
//!
//! ```
//! use kmipkit::codec::{json, xml};
//! use kmipkit::spec::Tag;
//! use kmipkit::ttlv::{Ttlv, Value};
//!
//! let item = Ttlv::new(Tag::ObjectType, Value::Enumeration(2));
//! assert_eq!(xml::encode(&item)?, "<ObjectType type=\"Enumeration\" value=\"SymmetricKey\"/>\n");
//! assert_eq!(json::encode(&item)?, r#"{"tag":"ObjectType","type":"Enumeration","value":"SymmetricKey"}"#);
//! assert_eq!(xml::decode(&xml::encode(&item)?)?, item);
//! assert_eq!(json::decode(&json::encode(&item)?)?, item);
//! # Ok::<(), kmipkit::codec::Error>(())
//! ```

mod datetime;
pub mod json;
pub mod xml;

use std::fmt;

use crate::spec::{Enumeration, ItemType, Tag, TagValues, tag_values};
use crate::ttlv::{TagId, Value};
use crate::vendors::Vendor;

/// The names vendors give to their tags and enumeration values in XML and
/// JSON (see [`vendors`](crate::vendors)).
///
/// The Profiles give no name to a vendor's items: they are written in
/// hexadecimal, which every server must read, and that is what this library
/// does unless told otherwise. A product may still write its own by name;
/// to talk to it:
///
/// - reading, the names of every vendor in `vendors` are understood, after
///   those of KMIP and, between vendors, in the order of the list;
/// - writing, the items of those vendors go by name only if `write` is set.
///
/// ```
/// use kmipkit::codec::{VendorNames, json};
/// use kmipkit::ttlv::Limits;
/// use kmipkit::vendors::cosmian;
///
/// let item = cosmian::Tag::CertificateAttributes.structure(Vec::new());
/// assert_eq!(json::encode(&item)?, r#"{"tag":"0x540001","value":[]}"#);
///
/// let names = VendorNames { vendors: vec![&cosmian::VENDOR], write: true };
/// let text = json::encode_naming(&item, &names)?;
/// assert_eq!(text, r#"{"tag":"CertificateAttributes","value":[]}"#);
/// assert_eq!(json::decode_naming(&text, &Limits::default(), &names)?, item);
/// # Ok::<(), kmipkit::codec::Error>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct VendorNames {
    /// The vendors whose names are read.
    pub vendors: Vec<&'static Vendor>,
    /// Whether their items are written by name instead of in hexadecimal.
    pub write: bool,
}

impl VendorNames {
    /// The vendor tag with this name.
    fn tag_named(&self, name: &str) -> Option<TagId> {
        let entry = self.vendors.iter().find_map(|v| v.tag_named(name))?;
        TagId::new(entry.value).ok()
    }

    /// The name to write a vendor tag with, if it is written by name.
    fn tag_name(&self, tag: TagId) -> Option<&'static str> {
        let entry = self.vendors.iter().find_map(|v| v.tag(tag))?;
        (self.write && !entry.wire_name.is_empty()).then_some(entry.wire_name)
    }

    /// The vendor value with this name, of the enumeration `tag` holds.
    fn value_named(&self, tag: TagId, name: &str) -> Option<u32> {
        let tag = tag.known()?;
        let entry = self.vendors.iter().find_map(|v| v.value_named(tag, name))?;
        Some(entry.value)
    }

    /// The name to write a vendor value with, if it is written by name.
    fn value_name(&self, tag: TagId, value: u32) -> Option<&'static str> {
        let tag = tag.known()?;
        let entry = self.vendors.iter().find_map(|v| v.value(tag, value))?;
        (self.write && !entry.wire_name.is_empty()).then_some(entry.wire_name)
    }
}

/// An XML or JSON document that is not a valid KMIP encoding, or a tree that
/// cannot be written in one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// Where the problem is: the names of the enclosing items, outermost first
    /// (`"RequestMessage/BatchItem/Operation"`). Empty for document-level errors.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl Error {
    fn new(path: &str, message: impl Into<String>) -> Error {
        Error {
            path: path.to_string(),
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

impl std::error::Error for Error {}

/// Which encoding a text value belongs to, where the two differ.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Syntax {
    Xml,
    Json,
}

impl Syntax {
    /// Separator between the components of a mask (Profiles, *Integer -
    /// Special case for Masks*).
    fn mask_separator(self) -> char {
        match self {
            Syntax::Xml => ' ',
            Syntax::Json => '|',
        }
    }
}

// --- Tags and item types ------------------------------------------------------

/// Parses a tag written as `0x` and six hexadecimal digits, as a
/// normalized name or as the name a vendor in `names` gives it.
fn parse_tag(text: &str, names: &VendorNames) -> Result<TagId, String> {
    if let Some(raw) = parse_hex_number(text, 6) {
        let raw = u32::try_from(raw).expect("six hex digits fit in u32");
        return TagId::new(raw).map_err(|e| e.to_string());
    }
    let known = Tag::from_wire_name(text).map(TagId::from);
    known.or_else(|| names.tag_named(text)).ok_or_else(|| {
        format!(
            "unknown tag {text:?}; tags this library does not know must be written in hexadecimal"
        )
    })
}

/// The name to write a tag with: the normalized name of a tag of KMIP, or
/// a vendor's, if `names` says to write those. `None`: in hexadecimal.
fn tag_name(tag: TagId, names: &VendorNames) -> Option<&'static str> {
    let known = tag.known().map(Enumeration::wire_name);
    known.or_else(|| names.tag_name(tag))
}

/// `0x420001`
fn tag_hex(tag: TagId) -> String {
    format!("0x{:06X}", tag.raw())
}

/// How a tag appears in error paths.
fn tag_label(tag: TagId) -> String {
    let known = tag.known().map(Enumeration::wire_name);
    known.map_or_else(|| tag_hex(tag), str::to_string)
}

fn parse_item_type(text: &str) -> Result<ItemType, String> {
    ItemType::from_wire_name(text).ok_or_else(|| format!("unknown item type {text:?}"))
}

// --- Hexadecimal --------------------------------------------------------------

/// Parses `0x` followed by at most `max_digits` hexadecimal digits.
///
/// The Profiles require the full width (every leading zero), but their own
/// mask example (`0x0000008`) omits one, so shorter values are accepted. The
/// encoders always write the full width.
fn parse_hex_number(text: &str, max_digits: usize) -> Option<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    if digits.is_empty()
        || digits.len() > max_digits
        || !digits.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// Parses an even number of hexadecimal digits, without prefix.
fn parse_hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Uppercase hexadecimal digits, without prefix.
fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// A Big Integer sign-extended to a non-empty multiple of eight bytes, the
/// form TTLV uses and the Profiles require in hexadecimal.
fn sign_extended(bytes: &[u8]) -> Vec<u8> {
    let fill = if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        0xFF
    } else {
        0x00
    };
    let pad = if bytes.is_empty() {
        8
    } else {
        (8 - bytes.len() % 8) % 8
    };
    let mut out = vec![fill; pad];
    out.extend_from_slice(bytes);
    out
}

// --- Values as text -------------------------------------------------------------

/// Parses the text form of a value of type `item_type` whose tag is `tag`.
///
/// Used for every XML value and for JSON values given as strings.
fn value_from_text(
    tag: TagId,
    item_type: ItemType,
    text: &str,
    syntax: Syntax,
    vendors: &VendorNames,
) -> Result<Value, String> {
    let invalid = || format!("invalid {} value {text:?}", item_type.wire_name());
    let names = tag.known().and_then(tag_values);
    Ok(match item_type {
        ItemType::Structure => return Err("a structure cannot have a value".into()),
        ItemType::Integer => {
            if let Some(bits) = parse_hex_number(text, 8) {
                Value::Integer(bits as u32 as i32)
            } else if let Ok(v) = text.parse::<i32>() {
                Value::Integer(v)
            } else if let Some(TagValues::Mask(mask)) = names {
                let mut bits = 0u32;
                for token in text
                    .split(syntax.mask_separator())
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                {
                    bits |= match parse_hex_number(token, 8) {
                        Some(v) => v as u32,
                        None => (mask.value_of)(token)
                            .ok_or_else(|| format!("unknown mask bit {token:?}"))?,
                    };
                }
                Value::Integer(bits as i32)
            } else {
                return Err(invalid());
            }
        }
        ItemType::LongInteger => Value::LongInteger(
            parse_hex_number(text, 16)
                .map(|bits| bits as i64)
                .or_else(|| text.parse().ok())
                .ok_or_else(invalid)?,
        ),
        ItemType::BigInteger => {
            let digits = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(text);
            let bytes = parse_hex_bytes(digits)
                .filter(|b| !b.is_empty())
                .ok_or_else(invalid)?;
            Value::BigInteger(sign_extended(&bytes))
        }
        ItemType::Enumeration => {
            if let Some(v) = parse_hex_number(text, 8) {
                Value::Enumeration(v as u32)
            } else if let Some(TagValues::Enumeration(e)) = names {
                let value = (e.value_of)(text).or_else(|| vendors.value_named(tag, text));
                Value::Enumeration(value.ok_or_else(|| format!("unknown value {text:?}"))?)
            } else if let Some(value) = vendors.value_named(tag, text) {
                // An enumeration for which KMIP defines no values.
                Value::Enumeration(value)
            } else {
                return Err(format!(
                    "no enumeration names are known for this tag; write {text:?} in hexadecimal"
                ));
            }
        }
        ItemType::Boolean => match text {
            "true" | "1" => Value::Boolean(true),
            "false" | "0" => Value::Boolean(false),
            _ => match parse_hex_number(text, 16) {
                Some(0) => Value::Boolean(false),
                Some(1) => Value::Boolean(true),
                _ => return Err(invalid()),
            },
        },
        ItemType::TextString => Value::TextString(text.to_string()),
        ItemType::ByteString => Value::ByteString(parse_hex_bytes(text).ok_or_else(invalid)?),
        ItemType::DateTime => Value::DateTime(
            parse_hex_number(text, 16)
                .map(|bits| bits as i64)
                .or_else(|| datetime::parse(text))
                .ok_or_else(invalid)?,
        ),
        ItemType::Interval => Value::Interval(
            parse_hex_number(text, 8)
                .map(|v| v as u32)
                .or_else(|| text.parse().ok())
                .ok_or_else(invalid)?,
        ),
        ItemType::DateTimeExtended => Value::DateTimeExtended(
            parse_hex_number(text, 16)
                .map(|bits| bits as i64)
                .or_else(|| text.parse().ok())
                .ok_or_else(invalid)?,
        ),
        ItemType::Identifier => Value::Identifier(text.to_string()),
        ItemType::Reference => Value::Reference(text.to_string()),
        ItemType::NameReference => Value::NameReference(text.to_string()),
    })
}

/// The text form of a value that is not a structure.
///
/// JSON writes some types as JSON numbers or booleans instead; it uses this
/// function for the rest.
fn value_text(tag: TagId, value: &Value, syntax: Syntax, vendors: &VendorNames) -> String {
    match value {
        Value::Structure(_) => unreachable!("structures have no text value"),
        Value::Integer(v) => mask_text(tag, *v, syntax).unwrap_or_else(|| v.to_string()),
        Value::LongInteger(v) => v.to_string(),
        Value::BigInteger(bytes) => {
            let digits = hex_bytes(&sign_extended(bytes));
            match syntax {
                Syntax::Xml => digits,
                Syntax::Json => format!("0x{digits}"),
            }
        }
        Value::Enumeration(v) => enumeration_text(tag, *v, vendors),
        Value::Boolean(v) => v.to_string(),
        Value::ByteString(bytes) => hex_bytes(bytes),
        Value::DateTime(seconds) => datetime::format(*seconds),
        Value::Interval(v) => v.to_string(),
        Value::DateTimeExtended(v) => v.to_string(),
        Value::TextString(s)
        | Value::Identifier(s)
        | Value::Reference(s)
        | Value::NameReference(s) => s.clone(),
    }
}

/// The name of an enumeration value (a vendor's, if `vendors` says to write
/// those), or `0x` and eight hexadecimal digits.
fn enumeration_text(tag: TagId, value: u32, vendors: &VendorNames) -> String {
    match tag.known().and_then(tag_values) {
        Some(TagValues::Enumeration(e)) => (e.name_of)(value),
        _ => None,
    }
    .or_else(|| vendors.value_name(tag, value))
    .map_or_else(|| format!("0x{value:08X}"), str::to_string)
}

/// A mask value as the names of its bits, then any bits without a name in
/// hexadecimal. `None` if the tag is not a mask or the value is zero.
fn mask_text(tag: TagId, value: i32, syntax: Syntax) -> Option<String> {
    let Some(TagValues::Mask(mask)) = tag.known().and_then(tag_values) else {
        return None;
    };
    let bits = value as u32;
    if bits == 0 {
        return None;
    }
    let mut parts = Vec::new();
    let mut unnamed = 0;
    for bit in (0..32).map(|i| 1u32 << i).filter(|b| bits & b != 0) {
        match (mask.name_of)(bit) {
            Some(name) => parts.push(name.to_string()),
            None => unnamed |= bit,
        }
    }
    if unnamed != 0 {
        parts.push(format!("0x{unnamed:08X}"));
    }
    Some(parts.join(&syntax.mask_separator().to_string()))
}

#[cfg(test)]
mod tests;
