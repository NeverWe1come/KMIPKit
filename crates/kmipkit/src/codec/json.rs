//! The JSON encoding (KMIP Profiles §5.5.1).
//!
//! Each item is an object with `tag`, `type` and `value` members; a
//! structure's value is the array of its children:
//!
//! ```json
//! {"tag":"ProtocolVersion","value":[
//!   {"tag":"ProtocolVersionMajor","type":"Integer","value":2},
//!   {"tag":"ProtocolVersionMinor","type":"Integer","value":1}]}
//! ```
//!
//! The decoder accepts every form the Profiles define:
//!
//! - `tag` is the tag's normalized name or `0x` followed by six hexadecimal
//!   digits; an optional `name` member must then agree with it;
//! - `type` may be omitted for a structure, whose `value` may also be `null`
//!   or omitted when it is empty;
//! - numeric values may be JSON integers or `0x` hexadecimal strings, masks
//!   may be bit names joined with `|`, and enumerations may be value names
//!   (with or without the underscores of normalization: servers differ).
//!
//! Other members, fractional numbers and values of the wrong JSON type are
//! errors.
//!
//! The encoder writes compact JSON. Integers, Intervals and Booleans are JSON
//! numbers and booleans; Long Integers and Date Time Extended values are JSON
//! numbers when they are within ±2^52 (the range every JSON parser represents
//! exactly) and hexadecimal strings otherwise.

use serde_json::Value as Json;

use super::{
    Error, Syntax, VendorNames, parse_item_type, parse_tag, tag_hex, tag_label, tag_name,
    value_from_text, value_text,
};
use crate::spec::{Enumeration, ItemType, Tag};
use crate::ttlv::{Limits, TagId, Ttlv, Value};

/// Long Integers within ±`EXACT_LIMIT` are written as JSON numbers (Profiles
/// §5.5.1, *Long Integer*).
const EXACT_LIMIT: i64 = 1 << 52;

/// Writes one item (usually a whole message) as a JSON document.
///
/// Fails only if the tree is deeper than [`Limits::default`] allows.
pub fn encode(item: &Ttlv) -> Result<String, Error> {
    encode_naming(item, &VendorNames::default())
}

/// Like [`encode`], writing the items of vendors as `names` says.
pub fn encode_naming(item: &Ttlv, names: &VendorNames) -> Result<String, Error> {
    let mut out = String::new();
    write_item(&mut out, item, 1, Limits::default().max_depth, "", names)?;
    Ok(out)
}

/// Reads a JSON document containing one item (usually a whole message), with
/// the default [`Limits`].
pub fn decode(text: &str) -> Result<Ttlv, Error> {
    decode_with(text, &Limits::default())
}

/// Reads a JSON document containing one item.
///
/// `limits.max_message_size` applies to the length of `text`, in bytes.
pub fn decode_with(text: &str, limits: &Limits) -> Result<Ttlv, Error> {
    decode_naming(text, limits, &VendorNames::default())
}

/// Like [`decode_with`], also reading the names of the vendors in `names`.
pub fn decode_naming(text: &str, limits: &Limits, names: &VendorNames) -> Result<Ttlv, Error> {
    if text.len() > limits.max_message_size {
        return Err(Error::new(
            "",
            format!("document is larger than {} bytes", limits.max_message_size),
        ));
    }
    let json: Json =
        serde_json::from_str(text).map_err(|e| Error::new("", format!("invalid JSON: {e}")))?;
    read_item(&json, 1, limits.max_depth, "", names)
}

// --- Encoding -------------------------------------------------------------------

fn write_item(
    out: &mut String,
    item: &Ttlv,
    depth: usize,
    max_depth: usize,
    parent: &str,
    names: &VendorNames,
) -> Result<(), Error> {
    let path = join(parent, &tag_label(item.tag));
    if depth > max_depth {
        return Err(Error::new(
            &path,
            format!("structures are nested deeper than {max_depth} levels"),
        ));
    }
    let tag = tag_name(item.tag, names).map_or_else(|| tag_hex(item.tag), str::to_string);
    out.push_str("{\"tag\":");
    out.push_str(&string(&tag));
    match &item.value {
        Value::Structure(children) => {
            out.push_str(",\"value\":[");
            for (i, child) in children.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_item(out, child, depth + 1, max_depth, &path, names)?;
            }
            out.push(']');
        }
        value => {
            out.push_str(",\"type\":");
            out.push_str(&string(value.item_type().wire_name()));
            out.push_str(",\"value\":");
            out.push_str(&value_json(item.tag, value, names));
        }
    }
    out.push('}');
    Ok(())
}

/// The JSON text of a value that is not a structure.
fn value_json(tag: TagId, value: &Value, names: &VendorNames) -> String {
    match value {
        // INTEROP
        // Date:     2026-12-07
        // Server:   Cosmian KMS 5.30.0
        // Change:   a mask (Cryptographic Usage Mask...) is written as a
        //           number, like any other Integer, never as bit names
        //           ("Encrypt|Decrypt"). The decoder still reads both.
        // Reason:   the server rejects a request whose mask is written
        //           with names.
        // Standard: both forms are valid: a mask "can also be encoded as a
        //           String containing mask components" (KMIP Profiles 2.1
        //           §5.5.1.6.4, Integer - Special case for Masks).
        // Tested:   `encodes_compactly` (codec/tests.rs); docs/interop.md.
        Value::Integer(v) => v.to_string(),
        Value::LongInteger(v) | Value::DateTimeExtended(v) => {
            if v.unsigned_abs() < EXACT_LIMIT.unsigned_abs() {
                v.to_string()
            } else {
                string(&format!("0x{:016X}", *v as u64))
            }
        }
        Value::Boolean(v) => v.to_string(),
        Value::Interval(v) => v.to_string(),
        value => string(&value_text(tag, value, Syntax::Json, names)),
    }
}

fn string(text: &str) -> String {
    serde_json::to_string(text).expect("strings always serialize")
}

// --- Decoding -------------------------------------------------------------------

fn read_item(
    json: &Json,
    depth: usize,
    max_depth: usize,
    parent: &str,
    names: &VendorNames,
) -> Result<Ttlv, Error> {
    let Json::Object(members) = json else {
        return Err(Error::new(parent, "an item must be a JSON object"));
    };
    let text_member = |key: &str| match members.get(key) {
        None => Ok(None),
        Some(Json::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("{key:?} must be a string")),
    };

    let here = |m: String| Error::new(parent, m);
    let tag_text = text_member("tag")
        .map_err(here)?
        .ok_or_else(|| here("missing \"tag\"".into()))?;
    let tag = parse_tag(tag_text, names).map_err(here)?;
    let path = join(parent, &tag_label(tag));
    let at = |m: String| Error::new(&path, m);
    if depth > max_depth {
        return Err(at(format!(
            "structures are nested deeper than {max_depth} levels"
        )));
    }
    if let Some(key) = members
        .keys()
        .find(|k| !["tag", "name", "type", "value"].contains(&k.as_str()))
    {
        return Err(at(format!("unexpected member {key:?}")));
    }
    if let Some(name) = text_member("name").map_err(at)?
        && Tag::from_wire_name(name).is_some_and(|named| tag != named)
    {
        return Err(at(format!("tag {tag_text} and name {name:?} disagree")));
    }
    let item_type = match text_member("type").map_err(at)? {
        Some(text) => parse_item_type(text).map_err(at)?,
        None => ItemType::Structure,
    };
    let value = members.get("value");

    if item_type == ItemType::Structure {
        let children = match value {
            None | Some(Json::Null) => Vec::new(),
            Some(Json::Array(items)) => items
                .iter()
                .map(|child| read_item(child, depth + 1, max_depth, &path, names))
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(at("a structure's value must be an array".into())),
        };
        return Ok(Ttlv::structure(tag, children));
    }

    let value = match value {
        None => return Err(at("missing \"value\"".into())),
        Some(Json::String(text)) => {
            value_from_text(tag, item_type, text, Syntax::Json, names).map_err(at)?
        }
        Some(Json::Number(n)) => number_value(item_type, n).map_err(at)?,
        Some(Json::Bool(b)) if item_type == ItemType::Boolean => Value::Boolean(*b),
        Some(other) => {
            return Err(at(format!(
                "invalid {} value {other}",
                item_type.wire_name()
            )));
        }
    };
    Ok(Ttlv::new(tag, value))
}

/// A value given as a JSON number.
fn number_value(item_type: ItemType, n: &serde_json::Number) -> Result<Value, String> {
    let invalid = || format!("invalid {} value {n}", item_type.wire_name());
    let int = n.as_i64().ok_or_else(invalid)?;
    Ok(match item_type {
        ItemType::Integer => Value::Integer(i32::try_from(int).map_err(|_| invalid())?),
        ItemType::LongInteger => Value::LongInteger(int),
        ItemType::BigInteger => Value::BigInteger(super::sign_extended(&int.to_be_bytes())),
        ItemType::Enumeration => Value::Enumeration(u32::try_from(int).map_err(|_| invalid())?),
        ItemType::DateTime => Value::DateTime(int),
        ItemType::Interval => Value::Interval(u32::try_from(int).map_err(|_| invalid())?),
        ItemType::DateTimeExtended => Value::DateTimeExtended(int),
        _ => return Err(invalid()),
    })
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}
