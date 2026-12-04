//! Semantic encoders for the entries in Set Constraints and Delegated Login.

use kmipkit_ttlv::{Item, KmipTag, Structure, Tag, Value};

use crate::cryptographic_operation as common;
use crate::{AttributeSet, ProtocolError, UniqueIdentifier};

fn push_field(structure: &mut Structure, tag: KmipTag, value: Value) -> Result<(), ProtocolError> {
    let item = Item::new(Tag::from(tag), value).map_err(|_| common::request_error())?;
    structure
        .try_push(item)
        .map_err(|_| common::request_error())
}

fn append_group(
    target: &mut Structure,
    outer: KmipTag,
    inner: KmipTag,
    values: impl IntoIterator<Item = Value>,
) -> Result<(), ProtocolError> {
    let mut fields = Structure::new();
    for value in values {
        push_field(&mut fields, inner, value)?;
    }
    if !fields.view().children().is_empty() {
        push_field(target, outer, Value::structure(fields))?;
    }
    Ok(())
}

fn append_object_groups(
    target: &mut Structure,
    groups: &[&str],
    group_links: &[UniqueIdentifier],
) -> Result<(), ProtocolError> {
    let mut fields = Structure::new();
    for name in groups {
        push_field(
            &mut fields,
            KmipTag::ObjectGroup,
            Value::text_string((*name).to_owned()),
        )?;
    }
    for link in group_links {
        if !matches!(
            link,
            UniqueIdentifier::Reference(_) | UniqueIdentifier::NameReference(_)
        ) {
            return Err(common::request_error());
        }
        push_field(&mut fields, KmipTag::GroupLink, link.clone().into_value())?;
    }
    if !fields.view().children().is_empty() {
        push_field(target, KmipTag::ObjectGroups, Value::structure(fields))?;
    }
    Ok(())
}

/// Usage limits for one delegated Right.
#[derive(Clone, Copy, Debug)]
pub struct RightUsageLimits {
    /// Maximum permitted units.
    pub total: i64,
    /// Units still available.
    pub count: i64,
    /// Wire code of the Usage Limits Unit enumeration.
    pub unit: u32,
}

/// Encodes one Constraint from its Object Types, Object Groups and attributes.
///
/// # Errors
/// Returns a protocol error if any field cannot be encoded as TTLV.
pub fn constraint_entry(
    object_types: &[u32],
    groups: &[&str],
    attributes: Option<AttributeSet>,
) -> Result<Item, ProtocolError> {
    constraint_entry_with_group_links(object_types, groups, &[], attributes)
}

/// Encodes one Constraint from its Object Types, Object Groups (KMIP 2.x text
/// and KMIP 3.0 `Group Link` `Reference`/`NameReference` values), and attributes.
///
/// # Errors
/// Returns a protocol error if any `Group Link` is not `Reference` or
/// `NameReference` or if any field cannot be encoded as TTLV.
pub fn constraint_entry_with_group_links(
    object_types: &[u32],
    groups: &[&str],
    group_links: &[UniqueIdentifier],
    attributes: Option<AttributeSet>,
) -> Result<Item, ProtocolError> {
    let mut fields = Structure::new();
    append_group(
        &mut fields,
        KmipTag::ObjectTypes,
        KmipTag::ObjectType,
        object_types.iter().copied().map(Value::enumeration),
    )?;
    append_object_groups(&mut fields, groups, group_links)?;
    if let Some(attributes) = attributes {
        let mut values = Structure::new();
        for item in attributes.into_items() {
            values.try_push(item).map_err(|_| common::request_error())?;
        }
        push_field(&mut fields, KmipTag::Attributes, Value::structure(values))?;
    }
    Item::new(Tag::from(KmipTag::Constraint), Value::structure(fields))
        .map_err(|_| common::request_error())
}

/// Encodes one Right from operations, object identifiers, groups and usage limits.
///
/// # Errors
/// Returns a protocol error if any field cannot be encoded as TTLV.
pub fn right_entry(
    operations: &[u32],
    objects: &[UniqueIdentifier],
    groups: &[&str],
    usage: Option<RightUsageLimits>,
) -> Result<Item, ProtocolError> {
    right_entry_with_group_links(operations, objects, groups, &[], usage)
}

/// Encodes one Right from operations, object identifiers, Object Groups
/// (KMIP 2.x text and KMIP 3.0 `Group Link` `Reference`/`NameReference`
/// values), and usage limits.
///
/// # Errors
/// Returns a protocol error if any `Group Link` is not `Reference` or
/// `NameReference` or if any field cannot be encoded as TTLV.
pub fn right_entry_with_group_links(
    operations: &[u32],
    objects: &[UniqueIdentifier],
    groups: &[&str],
    group_links: &[UniqueIdentifier],
    usage: Option<RightUsageLimits>,
) -> Result<Item, ProtocolError> {
    let mut fields = Structure::new();
    if let Some(usage) = usage {
        let mut values = Structure::new();
        push_field(
            &mut values,
            KmipTag::UsageLimitsTotal,
            Value::long_integer(usage.total),
        )?;
        push_field(
            &mut values,
            KmipTag::UsageLimitsCount,
            Value::long_integer(usage.count),
        )?;
        push_field(
            &mut values,
            KmipTag::UsageLimitsUnit,
            Value::enumeration(usage.unit),
        )?;
        push_field(&mut fields, KmipTag::UsageLimits, Value::structure(values))?;
    }
    append_group(
        &mut fields,
        KmipTag::Operations,
        KmipTag::Operation,
        operations.iter().copied().map(Value::enumeration),
    )?;
    append_group(
        &mut fields,
        KmipTag::Objects,
        KmipTag::UniqueIdentifier,
        objects.iter().cloned().map(UniqueIdentifier::into_value),
    )?;
    append_object_groups(&mut fields, groups, group_links)?;
    Item::new(Tag::from(KmipTag::Right), Value::structure(fields))
        .map_err(|_| common::request_error())
}
