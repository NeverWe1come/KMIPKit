//! A readable rendering of a message for logs and traces, with the values
//! that may be secret left out. It is not a KMIP encoding: nothing reads it
//! back.

use std::fmt::Write as _;

use super::{Naming, Syntax, tag_label, value_text};
use crate::spec::Tag;
use crate::ttlv::{Ttlv, Value};

/// The text tags whose value is a secret. Byte Strings and Big Integers
/// are always hidden, whatever their tag.
const SECRET_TEXT: [Tag; 2] = [Tag::Password, Tag::OneTimePassword];

/// Writes `item` as indented text, one item per line, safe to put in a
/// log: every value that may be a secret is replaced by its size.
///
/// A tree cannot tell a key from a certificate, so **every** Byte String
/// and Big Integer is hidden, and so are the passwords of credentials.
/// Tags, enumeration values, numbers, dates, names and identifiers are
/// shown. To see everything, a response keeps the message as it arrived
/// (`raw_ttlv`, `raw_json`, `raw_xml`).
///
/// ```
/// use kmipkit::codec::describe;
/// use kmipkit::spec::Tag;
/// use kmipkit::ttlv::{Ttlv, Value};
///
/// let block = Ttlv::structure(
///     Tag::KeyBlock,
///     vec![
///         Ttlv::new(Tag::KeyFormatType, Value::Enumeration(1)),
///         Ttlv::new(Tag::KeyMaterial, Value::ByteString(vec![7; 32])),
///     ],
/// );
/// assert_eq!(
///     describe(&block),
///     "KeyBlock\n  KeyFormatType: Raw\n  KeyMaterial: (32 bytes, hidden)\n"
/// );
/// ```
pub fn describe(item: &Ttlv) -> String {
    describe_naming(item, &Naming::default())
}

/// [`describe`], with the items and values of the vendors in `names` by
/// their names: the text is for people, so they are named whether or not
/// `names.vendor_names` says to write them so in JSON and XML.
pub fn describe_naming(item: &Ttlv, names: &Naming) -> String {
    let names = Naming {
        vendor_names: true,
        ..names.clone()
    };
    let mut out = String::new();
    write_item(&mut out, item, 0, &names);
    out
}

fn write_item(out: &mut String, item: &Ttlv, depth: usize, names: &Naming) {
    let label = match names.vendors.iter().find_map(|vendor| vendor.tag(item.tag)) {
        Some(entry) => entry.name.to_string(),
        None => tag_label(item.tag),
    };
    let indent = depth * 2;
    let secret_text = item
        .tag
        .known()
        .is_some_and(|tag| SECRET_TEXT.contains(&tag));
    match &item.value {
        Value::Structure(children) => {
            writeln!(out, "{:indent$}{label}", "").unwrap();
            for child in children {
                write_item(out, child, depth + 1, names);
            }
        }
        Value::ByteString(bytes) | Value::BigInteger(bytes) => {
            writeln!(
                out,
                "{:indent$}{label}: ({} bytes, hidden)",
                "",
                bytes.len()
            )
            .unwrap();
        }
        _ if secret_text => writeln!(out, "{:indent$}{label}: (hidden)", "").unwrap(),
        value => {
            let text = value_text(item.tag, value, Syntax::Xml, names);
            writeln!(out, "{:indent$}{label}: {text}", "").unwrap();
        }
    }
}
