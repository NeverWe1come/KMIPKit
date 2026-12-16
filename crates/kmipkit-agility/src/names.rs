//! Values by the names the specification gives them, for the fields a
//! policy names: what a text of the policy means for a tag, and how a value
//! of a request is written in a message of the layer. Everything comes from
//! the tables `kmipkit` generates from the specification, so a field of any
//! version is known.

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute, RotateName};
use kmipkit::spec::{self, Enumeration, Tag};
use kmipkit::ttlv::{Ttlv, Value};

/// The largest value of an enumeration of the specification that is looked
/// for by name, but for the tags, which *Attribute Reference* has as its
/// values and are looked for apart ([`numbers`]). The largest the tables have is `0x12C`; extensions (from
/// `0x8000_0000`) are not named. Kept small: a policy may come from outside,
/// and each name it gives is looked for among these.
const LARGEST_VALUE: u32 = 0x1000;

/// How a tag holds its value, as far as a policy is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// One value of an enumeration of the specification.
    Enumeration,
    /// An Integer made of the bits of a mask.
    Mask,
    /// Anything else: a number, a text, a boolean, a structure.
    Other,
}

/// The numbers that may be a value of an enumeration.
fn numbers() -> impl Iterator<Item = u32> {
    (0..=LARGEST_VALUE).chain(Tag::ENTRIES.iter().map(|entry| entry.value))
}

/// Whether `tag` holds the identifier of an object (*Unique Identifier*, the
/// links of KMIP 3.0): a text, or a value of the *Unique Identifier*
/// enumeration (*ID Placeholder*), which is compared by its name.
fn is_identifier(tag: Tag) -> bool {
    let placeholder = spec::UniqueIdentifier::IdPlaceholder;
    spec::value_name(tag, placeholder.value()) == Some(placeholder.name())
}

/// How `tag` holds its value.
pub fn kind(tag: Tag) -> Kind {
    if spec::holds_mask(tag) {
        Kind::Mask
    } else if is_identifier(tag) {
        Kind::Other
    } else if numbers().any(|value| spec::value_name(tag, value).is_some()) {
        Kind::Enumeration
    } else {
        Kind::Other
    }
}

/// The type of a field that holds neither an enumeration nor a mask, as a
/// policy compares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scalar {
    /// An Integer, Long Integer, Interval or Date-Time.
    Number,
    /// A Text String.
    Text,
    /// A Boolean.
    Boolean,
}

/// The type of the value of `tag`, if it is an attribute `kmipkit` reads,
/// or a field it reads alone inside one (*Tag Length*, in *Cryptographic
/// Parameters*): the first type it reads it with, in some version. `None`
/// for a field it cannot tell the type of (one that is a structure in every
/// version, or that its structure does not take alone).
pub fn scalar(tag: Tag) -> Option<Scalar> {
    if is_identifier(tag) {
        return Some(Scalar::Text);
    }
    let candidates = [
        (Value::Integer(0), Scalar::Number),
        (Value::Interval(0), Scalar::Number),
        (Value::LongInteger(0), Scalar::Number),
        (Value::DateTime(0), Scalar::Number),
        (Value::TextString(String::new()), Scalar::Text),
        (Value::Boolean(false), Scalar::Boolean),
    ];
    for (value, scalar) in candidates {
        let item = Ttlv::new(tag, value);
        // A structure fails on a field it does not have, or of another type.
        let inside = || {
            Tag::ENTRIES
                .iter()
                .any(|entry| reads(&Ttlv::structure(entry.item, vec![item.clone()])))
        };
        if reads(&item) || inside() {
            return Some(scalar);
        }
    }
    None
}

/// Whether `item` is an attribute `kmipkit` reads, in some version.
fn reads(item: &Ttlv) -> bool {
    [Version::V2_1, Version::V3_0, Version::V2_0]
        .iter()
        .any(|version| {
            matches!(Attribute::decode(item, *version), Ok(attribute) if !matches!(attribute, Attribute::Other(_)))
        })
}

/// Whether `tag` is an attribute of an object, in some version: not a field
/// inside one (*Block Cipher Mode*), nor of a request.
pub fn is_attribute(tag: Tag) -> bool {
    let item = Ttlv::new(tag, Value::Integer(0));
    !Version::ALL
        .iter()
        .any(|version| matches!(Attribute::decode(&item, *version), Ok(Attribute::Other(_))))
}

/// The tag the specification calls `name`.
pub fn tag(name: &str) -> Option<Tag> {
    Tag::from_name(name)
}

/// The value of the enumeration of `tag` the specification calls `name`.
pub fn enumeration_value(tag: Tag, name: &str) -> Option<u32> {
    numbers().find(|value| spec::value_name(tag, *value) == Some(name))
}

/// The bit of the mask of `tag` the specification calls `name`.
pub fn mask_bit(tag: Tag, name: &str) -> Option<u32> {
    (0..32)
        .map(|shift| 1u32 << shift)
        .find(|bit| spec::value_name(tag, *bit) == Some(name))
}

/// The names of the values of the enumeration or mask of `tag`: what a
/// refusal of the policy lists, when there are few.
pub fn value_names(tag: Tag) -> Vec<&'static str> {
    match kind(tag) {
        Kind::Enumeration => numbers()
            .filter_map(|value| spec::value_name(tag, value))
            .collect(),
        Kind::Mask => (0..32)
            .filter_map(|shift| spec::value_name(tag, 1u32 << shift))
            .collect(),
        Kind::Other => Vec::new(),
    }
}

/// A value of a request as a policy writes it: the name of an enumeration
/// value, the names of the bits of a mask, a number, a text.
pub fn show(tag: Tag, value: &Value) -> String {
    match (kind(tag), value) {
        (_, Value::Enumeration(number)) => {
            spec::value_name(tag, *number).map_or_else(|| format!("{number:#x}"), str::to_string)
        }
        (Kind::Mask, Value::Integer(bits)) => {
            let bits = *bits as u32;
            let names: Vec<String> = (0..32)
                .map(|shift| 1u32 << shift)
                .filter(|bit| bits & bit != 0)
                .map(|bit| {
                    spec::value_name(tag, bit).map_or_else(|| format!("{bit:#x}"), str::to_string)
                })
                .collect();
            format!("[{}]", names.join(", "))
        }
        (_, Value::Boolean(flag)) => flag.to_string(),
        (_, Value::Structure(_)) => "a structure".to_string(),
        (_, value) => match (number(value), text(value)) {
            (Some(number), _) => number.to_string(),
            (_, Some(text)) => text.to_string(),
            _ => "a value".to_string(),
        },
    }
}

/// [`show`], for what people read and for logs: a value the library hides
/// there (a password, any bytes) is not said.
pub fn told(tag: Tag, value: &Value) -> String {
    // The copy is erased when it is dropped, as every value is.
    let described = kmipkit::codec::describe(&Ttlv::new(tag, value.clone()));
    if described.trim_end().ends_with("hidden)") {
        return "(hidden)".to_string();
    }
    show(tag, value)
}

/// The number of a value that is one: an Integer, Long Integer, Interval or
/// Date-Time.
pub fn number(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(number) => Some(i64::from(*number)),
        Value::LongInteger(number) | Value::DateTime(number) => Some(*number),
        Value::Interval(number) => Some(i64::from(*number)),
        _ => None,
    }
}

/// The text of a value written as text: a Text String, or one of the
/// Identifier, Reference and Name Reference of KMIP 3.0, in which 3.0
/// writes the *Unique Identifier* and the links that 2.x write as text.
pub fn text(value: &Value) -> Option<&str> {
    match value {
        Value::TextString(text)
        | Value::Identifier(text)
        | Value::Reference(text)
        | Value::NameReference(text) => Some(text),
        _ => None,
    }
}

/// The item of attribute `tag` with the value a policy wrote as `texts`
/// (one text, or the names of the bits of a mask): what a recipe sets and a
/// rule fills in. The type is the one `kmipkit` reads the attribute with in
/// some version of KMIP. `Err` says why there is none.
pub fn attribute_item(tag: Tag, texts: &[String]) -> Result<Ttlv, String> {
    let candidates: Vec<Value> = match kind(tag) {
        Kind::Enumeration => {
            let [text] = texts else {
                return Err("an enumeration takes one value".to_string());
            };
            let value = enumeration_value(tag, text).ok_or_else(|| unknown_name(tag, text))?;
            vec![Value::Enumeration(value)]
        }
        Kind::Mask => {
            let mut bits = 0u32;
            for text in texts {
                bits |= mask_bit(tag, text).ok_or_else(|| unknown_name(tag, text))?;
            }
            vec![Value::Integer(bits as i32)]
        }
        Kind::Other => {
            let [text] = texts else {
                return Err("this field takes one value".to_string());
            };
            let mut candidates = Vec::new();
            match text.as_str() {
                // Not the number of an object in a batch.
                _ if is_identifier(tag) => {}
                "true" => candidates.push(Value::Boolean(true)),
                "false" => candidates.push(Value::Boolean(false)),
                _ => {}
            }
            if let Ok(number) = text.parse::<i64>()
                && !is_identifier(tag)
            {
                if let Ok(small) = i32::try_from(number) {
                    candidates.push(Value::Integer(small));
                }
                if let Ok(interval) = u32::try_from(number) {
                    candidates.push(Value::Interval(interval));
                }
                candidates.push(Value::LongInteger(number));
            }
            candidates.push(Value::TextString(text.clone()));
            candidates
        }
    };
    for value in candidates {
        let item = Ttlv::new(tag, value);
        if reads(&item) {
            return Ok(item);
        }
    }
    Err(format!(
        "{} is not an attribute a policy can set, or this is not a value of its type",
        tag.name()
    ))
}

/// Why `text` is not a value of `tag`.
pub fn unknown_name(tag: Tag, text: &str) -> String {
    let names = value_names(tag);
    if names.len() <= 40 {
        format!(
            "{text:?} is not a value of {} (its values: {})",
            tag.name(),
            names.join(", ")
        )
    } else {
        format!(
            "{text:?} is not a value of {}: the names are the specification's",
            tag.name()
        )
    }
}

/// `item`, of a recipe or a `fill` rule ([`attribute_item`]), as `version`
/// writes it: a *Rotate Name* is a text in KMIP 3.0 and a structure before.
pub fn attribute_for(item: &Ttlv, version: Version) -> Result<Ttlv, kmipkit::protocol::Error> {
    match (item.tag.known(), &item.value) {
        (Some(Tag::RotateName), Value::TextString(text)) => {
            Attribute::RotateName(RotateName::new(text)).encode(version)
        }
        _ => Ok(item.clone()),
    }
}

/// Whether `item` is an attribute `kmipkit` reads and writes in `version`,
/// with a value that version has: its type, and for an enumeration, its
/// value (*ML-KEM-768* is of KMIP 3.0 only).
pub fn attribute_in(item: &Ttlv, version: Version) -> bool {
    match attribute_for(item, version).and_then(|item| Attribute::decode(&item, version)) {
        Ok(Attribute::Other(_)) | Err(_) => false,
        Ok(attribute) => attribute.encode(version).is_ok(),
    }
}

/// Whether `text` matches `pattern`, where `*` stands for any text.
pub fn glob(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        // No `*`: the whole text.
        return rest.is_empty();
    };
    for part in middle {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_the_specifications() {
        assert_eq!(
            tag("Cryptographic Algorithm"),
            Some(Tag::CryptographicAlgorithm)
        );
        assert_eq!(kind(Tag::CryptographicAlgorithm), Kind::Enumeration);
        assert_eq!(kind(Tag::CryptographicUsageMask), Kind::Mask);
        assert_eq!(kind(Tag::CryptographicLength), Kind::Other);
        assert_eq!(
            enumeration_value(Tag::CryptographicAlgorithm, "AES"),
            Some(spec::CryptographicAlgorithm::Aes.value())
        );
        assert_eq!(mask_bit(Tag::CryptographicUsageMask, "Encrypt"), Some(4));
        assert_eq!(enumeration_value(Tag::CryptographicAlgorithm, "Aes"), None);
    }

    #[test]
    fn an_attribute_gets_the_type_kmipkit_reads_it_with() {
        let item = |tag, text: &str| attribute_item(tag, &[text.to_string()]).map(|i| i.value);
        assert_eq!(
            item(Tag::CryptographicLength, "256"),
            Ok(Value::Integer(256))
        );
        assert_eq!(
            item(Tag::RotateInterval, "86400"),
            Ok(Value::Interval(86400))
        );
        assert_eq!(item(Tag::RotateAutomatic, "true"), Ok(Value::Boolean(true)));
        assert_eq!(
            item(Tag::ObjectGroup, "payments"),
            Ok(Value::TextString("payments".into()))
        );
        assert!(item(Tag::CryptographicLength, "long").is_err());
        // KMIP 3.0 writes an identifier in a type of its own: still a text.
        assert_eq!(
            show(Tag::UniqueIdentifier, &Value::Identifier("key-1".into())),
            "key-1"
        );
        assert!(item(Tag::Operation, "Create").is_err());
    }

    #[test]
    fn every_value_of_every_enumeration_is_below_the_largest_looked_for() {
        for tag in Tag::ENTRIES.iter().map(|entry| entry.item) {
            assert!(
                spec::holds_mask(tag)
                    || (LARGEST_VALUE + 1..=0xFFFF)
                        .all(|value| spec::value_name(tag, value).is_none()),
                "{}",
                tag.name()
            );
        }
        for tag in [Tag::AttributeReference, Tag::Tag] {
            assert_eq!(kind(tag), Kind::Enumeration);
            assert_eq!(enumeration_value(tag, "Name"), Some(Tag::Name.value()));
        }
    }

    #[test]
    fn a_star_stands_for_any_text() {
        assert!(glob("payments-*", "payments-dek"));
        assert!(glob("*-dek", "payments-dek"));
        assert!(glob("p*s-*k", "payments-dek"));
        assert!(glob("payments", "payments"));
        assert!(!glob("payments", "payments-dek"));
        assert!(!glob("*-kek", "payments-dek"));
        assert!(!glob("ab*ba", "aba"), "the two ends may not overlap");
        assert!(glob("*", ""));
    }
}
