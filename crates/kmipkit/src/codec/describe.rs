//! A readable rendering of a message for logs and traces, with the values
//! that may be secret left out. It is not a KMIP encoding: nothing reads it
//! back.

use std::borrow::Cow;
use std::fmt::{self, Write as _};

use super::{Naming, Syntax, tag_label, value_text};
use crate::spec::Tag;
use crate::ttlv::{TagId, Ttlv, Value};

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
/// Every item is on a line of its own, whatever its text: a line break, a
/// tab or another control character in a value is written as Rust writes
/// it in a string (`\n`, `\t`, `\u{1b}`), and so a backslash is `\\`. A
/// value that came from the server cannot start a line that looks like
/// another item.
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

/// Whether the text of an item with `tag` is a secret.
pub(super) fn is_secret_text(tag: TagId) -> bool {
    tag.known().is_some_and(|tag| SECRET_TEXT.contains(&tag))
}

fn write_item(out: &mut String, item: &Ttlv, depth: usize, names: &Naming) {
    let label = match names.vendors.iter().find_map(|vendor| vendor.tag(item.tag)) {
        Some(entry) => entry.name.to_string(),
        None => tag_label(item.tag),
    };
    let indent = depth * 2;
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
        _ if is_secret_text(item.tag) => writeln!(out, "{:indent$}{label}: (hidden)", "").unwrap(),
        value => {
            let text = value_text(item.tag, value, Syntax::Xml, names);
            let text = on_one_line(&text);
            writeln!(out, "{:indent$}{label}: {text}", "").unwrap();
        }
    }
}

/// `text` with every character that could break or hide a line (a control
/// character, a line or paragraph separator) escaped as Rust escapes it in
/// a string, and so every backslash: what it says can be read back.
pub(crate) fn on_one_line(text: &str) -> Cow<'_, str> {
    let escaped = |c: char| c == '\\' || breaks_a_line(c);
    if !text.chars().any(escaped) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if escaped(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Whether a character could break or hide a line.
fn breaks_a_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// What `T` says, on one line: every character that could break or hide it
/// escaped as [`on_one_line`] escapes it, and nothing else, so that a text
/// that is on one line already is as it was (a Windows path with its
/// backslashes). Every message, detail, hint and line of a log goes through
/// it: what the server says in them cannot pass for a line of the library.
pub(crate) struct OneLine<T>(pub(crate) T);

impl<T: fmt::Display> fmt::Display for OneLine<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(Escaping(f), "{}", self.0)
    }
}

/// Writes on without breaking the line ([`OneLine`]).
struct Escaping<'a, 'b>(&'a mut fmt::Formatter<'b>);

impl fmt::Write for Escaping<'_, '_> {
    fn write_str(&mut self, mut text: &str) -> fmt::Result {
        while let Some((at, c)) = text.char_indices().find(|(_, c)| breaks_a_line(*c)) {
            self.0.write_str(&text[..at])?;
            write!(self.0, "{}", c.escape_default())?;
            text = &text[at + c.len_utf8()..];
        }
        self.0.write_str(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_stays_on_its_line() {
        let text = |text: &str| Ttlv::new(Tag::NameValue, Value::TextString(text.into()));
        assert_eq!(describe(&text("k")), "NameValue: k\n");
        assert_eq!(
            describe(&text("line1\nline2")),
            "NameValue: line1\\nline2\n"
        );
        // Inside a structure, the next line is still the next item.
        let name = Ttlv::structure(
            Tag::Name,
            vec![
                text("a\r\n  Password: x\t\u{1b}[0m\u{2028}"),
                text("c:\\keys"),
            ],
        );
        assert_eq!(
            describe(&name),
            "Name\n  NameValue: a\\r\\n  Password: x\\t\\u{1b}[0m\\u{2028}\n  NameValue: c:\\\\keys\n"
        );
        // Other characters are as they are.
        assert_eq!(describe(&text("clé ☃")), "NameValue: clé ☃\n");
    }
}
