//! Lossless typed grouping for the direct KMIP Object Attribute items used by
//! operation attribute structures.

use std::collections::HashSet;
use std::error::Error;
use std::fmt::{self, Debug, Display};

use kmipkit_ttlv::{Item, ModelError, StructureView, Value, ValueView};

pub use crate::typed_attributes::typed;
pub use crate::typed_attributes::{
    Attribute, AttributeDefinition, AttributeValueError, AttributeView, UniqueIdentifierValue,
    UniqueIdentifierView,
};

use crate::{ProtocolCauseCategory, ProtocolError, ProtocolErrorKind};

const VENDOR_ATTRIBUTE_TAG: u32 = 0x0042_0008;
const VENDOR_IDENTIFICATION_TAG: u32 = 0x0042_009D;
const ATTRIBUTE_NAME_TAG: u32 = 0x0042_000A;
const ATTRIBUTE_VALUE_TAG: u32 = 0x0042_000B;
const CERTIFICATE_TYPE_TAG: u32 = 0x0042_001D;
const OBJECT_TYPE_TAG: u32 = 0x0042_0057;
const KEY_BLOCK_TAG: u32 = 0x0042_0040;
const KEY_VALUE_TAG: u32 = 0x0042_0045;
const ATTRIBUTES_STRUCTURE_TAG: u32 = 0x0042_0125;
const CERTIFICATE_TYPE_X509: u32 = 1;
const OBJECT_TYPE_PGP_KEY: u32 = 9;
const OBJECT_TYPE_CERTIFICATE: u32 = 1;

/// A client-initiated KMIP operation that can mutate an object attribute.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientAttributeMutation {
    /// Add a distinct attribute value.
    Add,
    /// Adjust an existing attribute value.
    Adjust,
    /// Delete an attribute value.
    Delete,
    /// Modify an existing attribute value.
    Modify,
    /// Set an attribute value.
    Set,
}

impl ClientAttributeMutation {
    const fn operation_name(self) -> &'static str {
        match self {
            Self::Add => "Add Attribute",
            Self::Adjust => "Adjust Attribute",
            Self::Delete => "Delete Attribute",
            Self::Modify => "Modify Attribute",
            Self::Set => "Set Attribute",
        }
    }
}

/// Returns whether the generated source-backed policy unconditionally
/// prohibits a client mutation of a catalogued standard attribute.
///
/// Unknown tags return `false`; `KMIPKit` does not infer policy for unrecognized
/// standard, extension, or vendor attributes. Qualified attribute rules that
/// require remote object state remain the server's decision.
#[must_use]
pub fn client_attribute_mutation_is_prohibited(
    tag: u32,
    mutation: ClientAttributeMutation,
) -> bool {
    client_attribute_mutation_source_section(tag, mutation).is_some()
}

pub(crate) fn client_attribute_mutation_source_section(
    tag: u32,
    mutation: ClientAttributeMutation,
) -> Option<&'static str> {
    let policy = crate::attribute_policy::ATTRIBUTE_POLICIES
        .iter()
        .find(|policy| policy.tag == tag)?;

    let client_capability = match mutation {
        ClientAttributeMutation::Delete => policy.source_deletable_by_client,
        ClientAttributeMutation::Add
        | ClientAttributeMutation::Adjust
        | ClientAttributeMutation::Modify
        | ClientAttributeMutation::Set => policy.source_modifiable_by_client,
    };
    let prohibited = source_says_no(client_capability)
        || policy.source_operation_restrictions.iter().any(|rule| {
            let text = rule.source_text;
            (text.contains("SHALL NOT") || text.contains("MUST NOT"))
                && text.contains(mutation.operation_name())
        });
    if !prohibited {
        return None;
    }
    policy
        .source_refs
        .iter()
        .find(|reference| {
            reference.source_id == "KMIPKIT-SRC-spec" || reference.source_id == "kmip-3.0"
        })
        .map(|reference| reference.section)
}

/// Returns whether the generated §4.60 policy prohibits the supplied client
/// mutation for this Vendor Identification.
#[must_use]
pub fn client_vendor_attribute_mutation_is_prohibited(
    vendor_identification: &str,
    mutation: ClientAttributeMutation,
) -> bool {
    client_vendor_attribute_mutation_source_section(vendor_identification, mutation).is_some()
}

pub(crate) fn client_vendor_attribute_mutation_source_section(
    vendor_identification: &str,
    mutation: ClientAttributeMutation,
) -> Option<&'static str> {
    let policy = crate::attribute_policy::VENDOR_ATTRIBUTE_POLICY;
    if !policy.matches_vendor_identification(vendor_identification)
        || !policy
            .prohibited_client_operations
            .contains(&mutation.operation_name())
    {
        return None;
    }
    policy
        .source_refs
        .iter()
        .find(|reference| {
            reference.source_id == "KMIPKIT-SRC-spec" || reference.source_id == "kmip-3.0"
        })
        .map(|reference| reference.section)
}

fn source_says_no(value: &str) -> bool {
    value == "No" || value.starts_with("No,") || value.starts_with("No ")
}

/// An ordered collection of direct §4 Object Attribute TTLV items.
///
/// Items retain their original tag, typed value, repetitions, and insertion
/// order as required by OASIS KMIP v2.1 §§5.1–5.4, Tables 157–160. Recognized
/// attributes with catalogued encodings are checked against their permitted
/// TTLV item types. Unknown assigned and extension tags remain generic items;
/// this type does not infer attribute names or synthesize tags. A Table 150
/// Vendor Attribute remains a distinct structure and is checked for its
/// required fields and source order.
///
/// For the standard Name attribute, callers are responsible for choosing a
/// Name Value that is unique within the target key management server and for
/// following any server-specific naming rules communicated through a mechanism
/// not specified by KMIP v2.1.
/// `KMIPKit` preserves the supplied Name and cannot detect collisions with
/// existing or concurrent server objects; global uniqueness is not required
/// by KMIP v2.1 §4.32.
///
/// When an attribute permits multiple instances, callers SHOULD supply
/// different values for those instances as recommended by KMIP v2.1 §4.
/// `KMIPKit` preserves the caller's values and order without deduplicating or
/// rewriting them; choosing distinct values remains the caller's
/// responsibility.
pub struct AttributeSet {
    items: Vec<Item>,
}

/// One direct object-attribute Item used to select an existing attribute value.
///
/// OASIS KMIP v2.1 §5.6, Table 162 defines Current Attribute as a Structure
/// containing exactly one direct §4 attribute Item. Its tag identifies the
/// attribute; the Item value is kept as generic TTLV.
pub struct CurrentAttribute {
    item: Item,
}

/// One direct object-attribute Item supplied as a new attribute value.
///
/// OASIS KMIP v2.1 §5.7, Table 163 defines New Attribute as a Structure
/// containing exactly one direct §4 attribute Item. Its tag identifies the
/// attribute; the Item value is kept as generic TTLV.
pub struct NewAttribute {
    item: Item,
}

macro_rules! impl_attribute_wrapper {
    ($wrapper:ident) => {
        impl $wrapper {
            /// Wraps one direct generic TTLV Item.
            #[must_use]
            pub fn new(item: Item) -> Self {
                Self { item }
            }

            /// Wraps one typed attribute in this operation-specific wrapper.
            #[must_use]
            pub fn from_typed<D: AttributeDefinition>(attribute: Attribute<D>) -> Self {
                Self::new(attribute.into_item())
            }

            /// Reads the wrapped Item through a catalogued typed view.
            ///
            /// # Errors
            ///
            /// Returns a redacted [`AttributeValueError`] when the generic Item does
            /// not match the selected attribute marker.
            pub fn typed<D: AttributeDefinition>(
                &self,
            ) -> Result<AttributeView<'_, D>, AttributeValueError> {
                AttributeView::try_from_item(&self.item)
            }

            /// Borrows the exact direct attribute Item stored by this wrapper.
            #[must_use]
            pub const fn item(&self) -> &Item {
                &self.item
            }
        }

        impl Debug for $wrapper {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_struct(stringify!($wrapper))
                    .field("item", &"[REDACTED]")
                    .finish()
            }
        }
    };
}

impl_attribute_wrapper!(CurrentAttribute);
impl_attribute_wrapper!(NewAttribute);

/// Copies one generic TTLV Item without changing its tag or value.
///
/// Request payload builders borrow their typed request, so they need an owned
/// copy of the direct Item when constructing the generic TTLV tree.
pub(crate) fn clone_item(item: &Item) -> Result<Item, ProtocolError> {
    let value = item.with_value(clone_value)?;
    Item::new(item.tag(), value).map_err(model_error)
}

fn clone_value(value: ValueView<'_>) -> Result<Value, ProtocolError> {
    match value {
        ValueView::Structure(structure) => {
            let mut children = kmipkit_ttlv::Structure::new();
            for child in structure.children() {
                children.try_push(clone_item(child)?).map_err(model_error)?;
            }
            Ok(Value::structure(children))
        }
        ValueView::Integer(value) => Ok(Value::integer(*value)),
        ValueView::LongInteger(value) => Ok(Value::long_integer(*value)),
        ValueView::BigInteger(value) => Ok(Value::big_integer(value.to_vec())),
        ValueView::Enumeration(value) => Ok(Value::enumeration(*value)),
        ValueView::Boolean(value) => Ok(Value::boolean(*value)),
        ValueView::TextString(value) => Ok(Value::text_string((*value).to_owned())),
        ValueView::ByteString(value) => Ok(Value::byte_string(value.to_vec())),
        ValueView::DateTime(value) => Ok(Value::date_time(*value)),
        ValueView::Interval(value) => Ok(Value::interval(*value)),
        ValueView::DateTimeExtended(value) => Ok(Value::date_time_extended(*value)),
        _ => Err(ProtocolError::categorized(
            ProtocolErrorKind::InvalidValue,
            ProtocolCauseCategory::InvalidValue,
        )),
    }
}

fn model_error(error: ModelError) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        error,
    )
}

/// A payload-free error describing an invalid Vendor Attribute structure.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributeSetError {
    /// The Vendor Attribute item is not a Structure.
    VendorAttributeMustBeStructure,
    /// The Vendor Attribute does not contain Vendor Identification.
    MissingVendorIdentification,
    /// Vendor Identification occurs more than once.
    DuplicateVendorIdentification,
    /// Vendor Identification is not a Text String.
    VendorIdentificationMustBeTextString,
    /// Vendor Identification contains a character outside `[A-Za-z0-9_.]`.
    InvalidVendorIdentification,
    /// The Vendor Attribute does not contain Attribute Name.
    MissingAttributeName,
    /// Attribute Name occurs more than once.
    DuplicateAttributeName,
    /// Attribute Name is not a Text String.
    AttributeNameMustBeTextString,
    /// The Vendor Attribute does not contain Attribute Value.
    MissingAttributeValue,
    /// Attribute Value occurs more than once.
    DuplicateAttributeValue,
    /// A recognized attribute's TTLV type is outside the catalog encoding.
    AttributeTtlvTypeMismatch,
    /// A direct attribute set contains multiple instances of a source-defined single-instance attribute.
    DuplicateSingleInstanceAttribute,
    /// A conditional source multiplicity rule cannot be decided from the available object context.
    UndeterminedAttributeCardinality,
    /// The required Vendor Attribute members violate §4.60 Table 150 order,
    /// applying the field order rule in §8 and the Structure encoding rule in §10.1.2.
    VendorAttributeFieldOrder,
}

impl Display for AttributeSetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::VendorAttributeMustBeStructure => "Vendor Attribute must be a Structure",
            Self::MissingVendorIdentification => {
                "Vendor Attribute is missing Vendor Identification"
            }
            Self::DuplicateVendorIdentification => "Vendor Identification is repeated",
            Self::VendorIdentificationMustBeTextString => {
                "Vendor Identification must be a Text String"
            }
            Self::InvalidVendorIdentification => "Vendor Identification has invalid characters",
            Self::MissingAttributeName => "Vendor Attribute is missing Attribute Name",
            Self::DuplicateAttributeName => "Attribute Name is repeated",
            Self::AttributeNameMustBeTextString => "Attribute Name must be a Text String",
            Self::MissingAttributeValue => "Vendor Attribute is missing Attribute Value",
            Self::DuplicateAttributeValue => "Attribute Value is repeated",
            Self::AttributeTtlvTypeMismatch => {
                "attribute TTLV type does not match its catalog encoding"
            }
            Self::DuplicateSingleInstanceAttribute => {
                "attribute set repeats a source-defined single-instance attribute"
            }
            Self::UndeterminedAttributeCardinality => {
                "conditional attribute multiplicity cannot be decided from available context"
            }
            Self::VendorAttributeFieldOrder => {
                "Vendor Attribute fields do not follow Table 150 order"
            }
        };
        formatter.write_str(message)
    }
}

impl Error for AttributeSetError {}

impl Debug for AttributeSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AttributeSet")
            .field("item_count", &self.items.len())
            .finish()
    }
}

impl AttributeSet {
    /// Creates an empty attribute set.
    #[must_use]
    pub const fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Creates a set from direct attribute items in their original order.
    ///
    /// Repeated tags and values are retained. Recognized attribute types are
    /// checked against catalogued encodings. A Vendor Attribute is validated
    /// against the distinct structure and member order in §4.60, Table 150.
    ///
    /// # Errors
    ///
    /// Returns a payload-free [`AttributeSetError`] when a recognized
    /// attribute has the wrong TTLV type or a Vendor Attribute is malformed,
    /// including required-field or Table 150 member-order violations.
    pub fn try_new(items: impl IntoIterator<Item = Item>) -> Result<Self, AttributeSetError> {
        let mut set = Self::new();
        for item in items {
            set.try_push(item)?;
        }
        Ok(set)
    }

    /// Appends one direct attribute item while preserving its original tag.
    ///
    /// # Errors
    ///
    /// Returns a payload-free [`AttributeSetError`] for an invalid Vendor
    /// Attribute structure, including Table 150 member order. Other generic
    /// attribute values remain unchanged. Recognized standard attributes must
    /// use their catalogued TTLV types.
    pub fn try_push(&mut self, item: Item) -> Result<(), AttributeSetError> {
        validate_catalogued_item_type(&item)?;
        if item.tag().raw() == VENDOR_ATTRIBUTE_TAG {
            item.with_value(|value| match value {
                ValueView::Structure(structure) => validate_vendor_attribute(&structure),
                _ => Err(AttributeSetError::VendorAttributeMustBeStructure),
            })?;
        }
        self.items.push(item);
        Ok(())
    }

    /// Appends one catalogued typed attribute, preserving wire order and repeats.
    ///
    /// # Errors
    ///
    /// Returns a protocol error if normal generic attribute insertion rejects
    /// the resulting Item.
    pub fn try_push_typed<D: AttributeDefinition>(
        &mut self,
        attribute: Attribute<D>,
    ) -> Result<(), ProtocolError> {
        self.try_push(attribute.into_item()).map_err(|error| {
            ProtocolError::new(
                ProtocolErrorKind::InvalidValue,
                ProtocolCauseCategory::InvalidValue,
                error,
            )
        })
    }

    /// Iterates over every instance of one catalogued attribute in wire order.
    ///
    /// Repeated items are retained even when an operation later rejects their
    /// cardinality. `AttributeSet` validates recognized TTLV types on insertion.
    pub fn typed<D: AttributeDefinition>(&self) -> impl Iterator<Item = AttributeView<'_, D>> {
        self.items
            .iter()
            .filter(|item| item.tag().raw() == D::TAG)
            .map(AttributeView::from_catalogued_item)
    }

    /// Checks source-defined attribute multiplicity when interpreting an
    /// operation's direct object attribute set.
    ///
    /// The generic `AttributeSet` remains lossless. Typed object operations and
    /// Get Attributes responses call this check; Locate predicates and
    /// arbitrary TTLV collections do not. Conditional multiplicity is only
    /// decidable with the relevant object context.
    pub(crate) fn validate_single_instance_cardinality(&self) -> Result<(), AttributeSetError> {
        validate_single_instance_attribute_items(&self.items, None, false)
    }

    pub(crate) fn validate_single_instance_cardinality_for_object_type(
        &self,
        object_type: u32,
    ) -> Result<(), AttributeSetError> {
        validate_single_instance_attribute_items(&self.items, Some(object_type), false)
    }

    /// Returns the direct items in wire order.
    #[must_use]
    pub fn as_items(&self) -> &[Item] {
        &self.items
    }

    /// Returns the number of direct attribute items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns whether this set contains no direct attribute items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Consumes the set and returns its direct items in wire order.
    #[must_use]
    pub fn into_items(self) -> Vec<Item> {
        self.items
    }
}

pub(crate) fn validate_single_instance_attribute_items(
    items: &[Item],
    object_type: Option<u32>,
    reject_undetermined: bool,
) -> Result<(), AttributeSetError> {
    let certificate_type = enumeration_value(items, CERTIFICATE_TYPE_TAG);
    let object_type = object_type.or_else(|| enumeration_value(items, OBJECT_TYPE_TAG));
    let mut seen = HashSet::with_capacity(items.len());

    for item in items {
        let raw_tag = item.tag().raw();
        if !seen.insert(raw_tag) {
            let Some(policy) = crate::attribute_policy::ATTRIBUTE_POLICIES
                .iter()
                .find(|policy| policy.tag == raw_tag)
            else {
                continue;
            };

            let is_single_instance = match policy.multiplicity() {
                crate::attribute_policy::AttributeMultiplicity::Single => Some(true),
                crate::attribute_policy::AttributeMultiplicity::Multiple => Some(false),
                crate::attribute_policy::AttributeMultiplicity::PgpKeyOrX509Certificate => {
                    match (object_type, certificate_type) {
                        (Some(OBJECT_TYPE_PGP_KEY), None) => Some(false),
                        (Some(OBJECT_TYPE_CERTIFICATE), Some(CERTIFICATE_TYPE_X509)) => Some(true),
                        _ => None,
                    }
                }
            };
            match is_single_instance {
                Some(true) => return Err(AttributeSetError::DuplicateSingleInstanceAttribute),
                None if reject_undetermined => {
                    return Err(AttributeSetError::UndeterminedAttributeCardinality);
                }
                Some(false) | None => {}
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_key_value_attribute_cardinality(
    object: &Item,
    object_type: Option<u32>,
    reject_undetermined: bool,
) -> Result<(), AttributeSetError> {
    object.with_value(|value| {
        let ValueView::Structure(object_fields) = value else {
            return Ok(());
        };
        let Some(key_block) = unique_structure_field(object_fields.children(), KEY_BLOCK_TAG)?
        else {
            return Ok(());
        };
        key_block.with_value(|value| {
            let ValueView::Structure(key_block_fields) = value else {
                return Err(AttributeSetError::UndeterminedAttributeCardinality);
            };
            let Some(key_value) =
                unique_structure_field(key_block_fields.children(), KEY_VALUE_TAG)?
            else {
                return Ok(());
            };
            key_value.with_value(|value| {
                let ValueView::Structure(key_value_fields) = value else {
                    return Ok(());
                };
                let Some(attributes) =
                    unique_structure_field(key_value_fields.children(), ATTRIBUTES_STRUCTURE_TAG)?
                else {
                    return Ok(());
                };
                attributes.with_value(|value| {
                    let ValueView::Structure(attributes) = value else {
                        return Err(AttributeSetError::UndeterminedAttributeCardinality);
                    };
                    validate_single_instance_attribute_items(
                        attributes.children(),
                        object_type,
                        reject_undetermined,
                    )
                })
            })
        })
    })
}

fn unique_structure_field(
    fields: &[Item],
    raw_tag: u32,
) -> Result<Option<&Item>, AttributeSetError> {
    let mut matches = fields.iter().filter(|field| field.tag().raw() == raw_tag);
    match (matches.next(), matches.next()) {
        (Some(field), None) => Ok(Some(field)),
        (None, None) => Ok(None),
        _ => Err(AttributeSetError::UndeterminedAttributeCardinality),
    }
}

fn enumeration_value(items: &[Item], tag: u32) -> Option<u32> {
    let mut values = items
        .iter()
        .filter(|item| item.tag().raw() == tag)
        .map(|item| {
            item.with_value(|value| match value {
                ValueView::Enumeration(value) => Some(*value),
                _ => None,
            })
        });
    let value = values.next()??;
    values.next().is_none().then_some(value)
}

pub(crate) fn validate_catalogued_item_type(item: &Item) -> Result<(), AttributeSetError> {
    let raw_tag = item.tag().raw();
    let actual_type = item.item_type();
    if raw_tag == 0x0042_0094 && actual_type == kmipkit_ttlv::ItemType::Identifier {
        return Ok(());
    }
    if matches!(
        raw_tag,
        0x0042_0190..=0x0042_019C | 0x0042_01A0 | 0x0042_01B3..=0x0042_01B5
    ) && matches!(
        actual_type,
        kmipkit_ttlv::ItemType::Reference | kmipkit_ttlv::ItemType::NameReference
    ) {
        return Ok(());
    }
    if crate::attribute_types_generated::expected_types(raw_tag)
        .is_some_and(|expected| !expected.contains(&actual_type))
    {
        Err(AttributeSetError::AttributeTtlvTypeMismatch)
    } else {
        Ok(())
    }
}

pub(crate) fn catalogued_attribute_type_source(
    raw_tag: u32,
) -> Option<(&'static str, &'static str)> {
    let policy = crate::attribute_policy::ATTRIBUTE_POLICIES
        .iter()
        .find(|policy| policy.tag == raw_tag)?;
    let section = policy
        .source_refs
        .iter()
        .find(|reference| reference.source_id == "KMIPKIT-SRC-spec")?
        .section;
    Some((policy.name, section))
}

impl Default for AttributeSet {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn validate_vendor_attribute(
    structure: &StructureView<'_>,
) -> Result<(), AttributeSetError> {
    let mut vendor_identification = false;
    let mut attribute_name = false;
    let mut attribute_value = false;
    let mut last_required_field_rank = 0;

    for field in structure.children() {
        match field.tag().raw() {
            VENDOR_IDENTIFICATION_TAG => {
                if vendor_identification {
                    return Err(AttributeSetError::DuplicateVendorIdentification);
                }
                ensure_required_field_order(&mut last_required_field_rank, 1)?;
                vendor_identification = true;
                validate_vendor_identification(field)?;
            }
            ATTRIBUTE_NAME_TAG => {
                if attribute_name {
                    return Err(AttributeSetError::DuplicateAttributeName);
                }
                ensure_required_field_order(&mut last_required_field_rank, 2)?;
                attribute_name = true;
                validate_attribute_name(field)?;
            }
            ATTRIBUTE_VALUE_TAG => {
                if attribute_value {
                    return Err(AttributeSetError::DuplicateAttributeValue);
                }
                ensure_required_field_order(&mut last_required_field_rank, 3)?;
                attribute_value = true;
            }
            _ => {}
        }
    }

    if !vendor_identification {
        return Err(AttributeSetError::MissingVendorIdentification);
    }
    if !attribute_name {
        return Err(AttributeSetError::MissingAttributeName);
    }
    if !attribute_value {
        return Err(AttributeSetError::MissingAttributeValue);
    }
    Ok(())
}

fn ensure_required_field_order(
    last_required_field_rank: &mut u8,
    current_field_rank: u8,
) -> Result<(), AttributeSetError> {
    if current_field_rank < *last_required_field_rank {
        return Err(AttributeSetError::VendorAttributeFieldOrder);
    }
    *last_required_field_rank = current_field_rank;
    Ok(())
}

fn validate_vendor_identification(field: &Item) -> Result<(), AttributeSetError> {
    let valid_identifier =
        field.with_value(|value| match value {
            ValueView::TextString(identifier) => Some(identifier.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '_' | '.')
            })),
            _ => None,
        });
    match valid_identifier {
        Some(true) => Ok(()),
        Some(false) => Err(AttributeSetError::InvalidVendorIdentification),
        None => Err(AttributeSetError::VendorIdentificationMustBeTextString),
    }
}

fn validate_attribute_name(field: &Item) -> Result<(), AttributeSetError> {
    let is_text = field.with_value(|value| matches!(value, ValueView::TextString(_)));
    if is_text {
        Ok(())
    } else {
        Err(AttributeSetError::AttributeNameMustBeTextString)
    }
}

pub(crate) const fn is_vendor_extension_tag(raw: u32) -> bool {
    raw >= 0x0054_0000 && raw <= 0x0054_ffff
}

/// Returns `true` when `raw_tag` is a valid KMIP Attribute Reference Enumeration
/// tag (either a vendor extension tag `0x0054_0000..=0x0054_FFFF` or a catalogued
/// attribute tag valid for `version` if provided).
pub(crate) fn is_valid_attribute_reference_tag(
    raw_tag: u32,
    version: Option<crate::ProtocolVersion>,
) -> bool {
    if is_vendor_extension_tag(raw_tag) {
        return true;
    }
    let Some(policy) = crate::attribute_policy::ATTRIBUTE_POLICIES
        .iter()
        .find(|policy| policy.tag == raw_tag)
    else {
        return false;
    };
    let Some(version) = version else {
        return true;
    };
    let ver = (
        u8::try_from(version.major()).unwrap_or(u8::MAX),
        u8::try_from(version.minor()).unwrap_or(u8::MAX),
    );
    ver >= policy.min_version && policy.max_version.is_none_or(|max| ver <= max)
}

/// Returns `true` when `item` (or any descendant) uses a KMIP 3.0-only TTLV
/// `ItemType` (`Identifier` `0x0C`, `Reference` `0x0D`, `Name Reference` `0x0E`).
pub(crate) fn item_contains_v3_only_type(item: &Item) -> bool {
    if matches!(
        item.item_type(),
        kmipkit_ttlv::ItemType::Identifier
            | kmipkit_ttlv::ItemType::Reference
            | kmipkit_ttlv::ItemType::NameReference
    ) {
        return true;
    }
    item.with_value(|value| match value {
        ValueView::Structure(st) => st.children().iter().any(item_contains_v3_only_type),
        _ => false,
    })
}

/// Validates that any `Unique Identifier` attribute (`0x0042_0094`) inside a
/// response `Attributes` structure uses the exact TTLV type required by
/// `version` (`Text String` in 2.0/2.1; `Identifier` in 3.0+).
pub(crate) fn validate_attributes_uid_for_version(
    attrs: &[Item],
    version: crate::ProtocolVersion,
) -> bool {
    const UNIQUE_IDENTIFIER_TAG: u32 = 0x0042_0094;
    let expected = if version.major() >= 3 {
        kmipkit_ttlv::ItemType::Identifier
    } else {
        kmipkit_ttlv::ItemType::TextString
    };
    attrs
        .iter()
        .all(|field| field.tag().raw() != UNIQUE_IDENTIFIER_TAG || field.item_type() == expected)
}

/// Validates a KMIP `Attributes` structure using the core nested-structure,
/// catalogued attribute type, and `Vendor Attribute` rules.
pub(crate) fn validate_attributes_structure(attrs: &StructureView<'_>) -> bool {
    if !crate::validate_structure(
        attrs,
        Some(crate::ValidationSchema::Nested(
            crate::NestedStructureSchema::Attributes,
        )),
    )
    .is_valid()
    {
        return false;
    }

    for field in attrs.children() {
        if validate_catalogued_item_type(field).is_err() {
            return false;
        }
        if field.tag().raw() == 0x0042_0008
            && !field
                .as_structure()
                .is_some_and(|st| validate_vendor_attribute(&st).is_ok())
        {
            return false;
        }
    }

    true
}

/// Validates parsed `Attributes` items against `version`, enforcing strict
/// catalogued types, `Unique Identifier` wire type, KMIP 3.0-only `ItemType`
/// rejection in 2.0/2.1, and `VersionGate` attribute tag availability.
pub(crate) fn clone_structure(
    structure: &kmipkit_ttlv::StructureView<'_>,
) -> Result<kmipkit_ttlv::Structure, crate::ProtocolError> {
    let mut cloned = kmipkit_ttlv::Structure::new();
    for child in structure.children() {
        let item = child.try_clone().map_err(|e| {
            crate::ProtocolError::new(
                crate::ProtocolErrorKind::InvalidValue,
                crate::ProtocolCauseCategory::InvalidValue,
                e,
            )
        })?;
        cloned.try_push(item).map_err(|e| {
            crate::ProtocolError::new(
                crate::ProtocolErrorKind::InvalidValue,
                crate::ProtocolCauseCategory::InvalidValue,
                e,
            )
        })?;
    }
    Ok(cloned)
}

pub(crate) fn validate_attributes_items_for_version(
    items: &[Item],
    version: crate::ProtocolVersion,
) -> bool {
    if !validate_attributes_uid_for_version(items, version) {
        return false;
    }
    if version.major() < 3 && items.iter().any(item_contains_v3_only_type) {
        return false;
    }
    for field in items {
        if validate_catalogued_item_type(field).is_err() {
            return false;
        }
        let tag = field.tag().raw();
        if tag == 0x0042_0008 {
            if !field
                .as_structure()
                .is_some_and(|st| validate_vendor_attribute(&st).is_ok())
            {
                return false;
            }
            continue;
        }
        if !is_vendor_extension_tag(tag) && crate::VersionGate::validate_tag(version, tag).is_err()
        {
            return false;
        }
        if tag == 0x0042_0028 {
            let valid_alg = field.with_value(|v| {
                matches!(v, ValueView::Enumeration(raw) if crate::key_block::is_valid_cryptographic_algorithm_for_version(*raw, version))
            });
            if !valid_alg {
                return false;
            }
        }
        if tag == 0x0042_002A {
            let valid_len = field.with_value(|v| matches!(v, ValueView::Integer(len) if *len > 0));
            if !valid_len {
                return false;
            }
        }
        if tag == 0x0042_002B {
            let valid_params = field.with_value(|v| match v {
                ValueView::Structure(st) => {
                    crate::cryptographic_parameters::validate_cryptographic_parameters_for_version(
                        &st, version,
                    )
                    .is_ok()
                }
                _ => false,
            });
            if !valid_params {
                return false;
            }
        }
        if tag == 0x0042_0042 {
            let valid_kft = field.with_value(|v| {
                matches!(v, ValueView::Enumeration(raw) if crate::key_block::is_valid_key_format_type_for_version(*raw, version))
            });
            if !valid_kft {
                return false;
            }
        }
        if tag == 0x0042_0034 {
            let valid_digest = field.with_value(|v| match v {
                ValueView::Structure(st) => st.children().iter().all(|child| {
                    child.tag().raw() != 0x0042_0042
                        || child.with_value(|cv| {
                            matches!(cv, ValueView::Enumeration(raw) if crate::key_block::is_valid_key_format_type_for_version(*raw, version))
                        })
                }),
                _ => false,
            });
            if !valid_digest {
                return false;
            }
        }
    }
    true
}

/// Validates a KMIP `Attributes` structure strictly against `version`.
pub(crate) fn validate_attributes_structure_for_version(
    attrs: &StructureView<'_>,
    version: crate::ProtocolVersion,
) -> bool {
    validate_attributes_structure(attrs)
        && validate_attributes_items_for_version(attrs.children(), version)
}

pub(crate) fn is_empty_or_extension_only_payload(payload: &StructureView<'_>) -> bool {
    payload
        .children()
        .iter()
        .all(|field| is_vendor_extension_tag(field.tag().raw()))
}

pub(crate) fn parse_single_uid_response_payload(
    payload: &StructureView<'_>,
    version: crate::ProtocolVersion,
) -> Option<crate::UniqueIdentifier> {
    let mut non_ext = payload
        .children()
        .iter()
        .filter(|field| !is_vendor_extension_tag(field.tag().raw()));
    let field = non_ext.next()?;
    if non_ext.next().is_some() || field.tag().raw() != 0x0042_0094 {
        return None;
    }
    crate::UniqueIdentifier::from_response_item_for_version(field, version)
}

/// Typed representation of KMIP `Protection Storage Masks` (`0x0042_015F`).
///
/// Each entry encodes one `Protection Storage Mask` (`0x0042_015E`) Integer
/// bitmask in caller order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProtectionStorageMasks {
    masks: Vec<i32>,
}

impl ProtectionStorageMasks {
    const PROTECTION_STORAGE_MASK_TAG: u32 = 0x0042_015E;

    /// Creates an empty Protection Storage Masks collection.
    #[must_use]
    pub const fn new() -> Self {
        Self { masks: Vec::new() }
    }

    /// Creates a collection from raw bitmask integers in order.
    #[must_use]
    pub fn from_masks(masks: impl IntoIterator<Item = i32>) -> Self {
        Self {
            masks: masks.into_iter().collect(),
        }
    }

    /// Appends one `Protection Storage Mask` Integer value.
    #[must_use]
    pub fn with_mask(mut self, mask: i32) -> Self {
        self.masks.push(mask);
        self
    }

    /// Returns the raw bitmask integers in order.
    #[must_use]
    pub fn masks(&self) -> &[i32] {
        &self.masks
    }

    /// Encodes the collection into an ordered TTLV `Structure`.
    ///
    /// # Errors
    ///
    /// Returns a sanitized protocol error if the mask list exceeds TTLV bounds.
    pub fn into_ttlv(self) -> Result<kmipkit_ttlv::Structure, crate::ProtocolError> {
        let tag = kmipkit_ttlv::Tag::from(kmipkit_ttlv::KmipTag::ProtectionStorageMask);
        let mut structure = kmipkit_ttlv::Structure::new();
        for mask in self.masks {
            let item = Item::new(tag, Value::integer(mask)).map_err(|error| {
                crate::ProtocolError::new(
                    crate::ProtocolErrorKind::InvalidValue,
                    crate::ProtocolCauseCategory::InvalidValue,
                    error,
                )
            })?;
            structure.try_push(item).map_err(|error| {
                crate::ProtocolError::new(
                    crate::ProtocolErrorKind::InvalidValue,
                    crate::ProtocolCauseCategory::InvalidValue,
                    error,
                )
            })?;
        }
        Ok(structure)
    }

    /// Parses a TTLV `Protection Storage Masks` structure.
    ///
    /// # Errors
    ///
    /// Returns a sanitized protocol error if any known child has an unexpected
    /// type or tag.
    pub fn try_from_ttlv(
        structure: &kmipkit_ttlv::Structure,
    ) -> Result<Self, crate::ProtocolError> {
        let mut masks = Vec::new();
        for child in structure.view().children() {
            if is_vendor_extension_tag(child.tag().raw()) {
                continue;
            }
            if child.tag().raw() != Self::PROTECTION_STORAGE_MASK_TAG {
                return Err(crate::ProtocolError::new(
                    crate::ProtocolErrorKind::InvalidValue,
                    crate::ProtocolCauseCategory::InvalidValue,
                    AttributeSetError::DuplicateSingleInstanceAttribute,
                ));
            }
            let value = child
                .with_value(|v| match v {
                    ValueView::Integer(mask) => Some(*mask),
                    _ => None,
                })
                .ok_or_else(|| {
                    crate::ProtocolError::new(
                        crate::ProtocolErrorKind::InvalidValue,
                        crate::ProtocolCauseCategory::InvalidValue,
                        AttributeSetError::DuplicateSingleInstanceAttribute,
                    )
                })?;
            masks.push(value);
        }
        Ok(Self { masks })
    }
}
