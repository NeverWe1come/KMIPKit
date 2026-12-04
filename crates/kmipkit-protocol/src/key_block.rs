//! Typed KMIP 2.1 Key Block and Key Value models (§§3.1–3.2, Tables 12–13).
#![allow(clippy::missing_errors_doc)] // All fallible APIs return one payload-free schema error documented on ManagedObjectError.

use std::fmt;

use kmipkit_ttlv::{Item, ItemType, StructureView, Value, ValueView};

use crate::{AttributeSet, KeyCompressionType, KeyFormatType, ManagedObjectError, SecretBytes};

use crate::key_material::{
    KeyMaterial, expected_key_material_item_type, validate_key_material_item,
};
use crate::key_wrapping::KeyWrappingData;
use crate::managed_object::{
    checked_tag, make_item, rebuild_ordered_structure, rebuild_ordered_structure_with_removals,
};

const KEY_BLOCK: u32 = 0x0042_0040;
const KEY_COMPRESSION_TYPE: u32 = 0x0042_0041;
const KEY_FORMAT_TYPE: u32 = 0x0042_0042;
const KEY_VALUE: u32 = 0x0042_0045;
const KEY_MATERIAL: u32 = 0x0042_0043;
const KEY_TAG: u32 = 0x0042_003F;
const CRYPTOGRAPHIC_ALGORITHM: u32 = 0x0042_0028;
const CRYPTOGRAPHIC_LENGTH: u32 = 0x0042_002A;
const KEY_WRAPPING_DATA: u32 = 0x0042_0046;
const ATTRIBUTES: u32 = 0x0042_0125;

const SYMMETRIC_KEY_TAG: u32 = 0x0042_008F;
const PRIVATE_KEY_TAG: u32 = 0x0042_0064;
const PUBLIC_KEY_TAG: u32 = 0x0042_006D;
const SPLIT_KEY_TAG: u32 = 0x0042_0089;

use crate::named_values_generated::values::enumeration::cryptographic_algorithm as alg;

/// Returns whether `raw` is a valid KMIP `Key Format Type` Enumeration for
/// `version` (Table 461 in 2.0/2.1, Table 575 adding `Seed Private Key` in 3.0,
/// plus vendor extensions `0x8000_0000..=0x8FFF_FFFF`).
#[must_use]
pub const fn is_valid_key_format_type_for_version(
    raw: u32,
    version: crate::ProtocolVersion,
) -> bool {
    is_valid_key_format_type_for_opt_version(raw, Some(version))
}

const fn is_valid_key_format_type_for_opt_version(
    raw: u32,
    version: Option<crate::ProtocolVersion>,
) -> bool {
    match raw {
        0x0000_0001..=0x0000_000D | 0x0000_0014..=0x0000_0017 => true,
        0x0000_0018 => match version {
            Some(v) => v.major() >= 3,
            None => true,
        },
        0x8000_0000..=0x8FFF_FFFF => true,
        _ => false,
    }
}

/// Returns whether `raw` is a valid KMIP `Cryptographic Algorithm` Enumeration
/// for `version` (`0x01..=0x38` in 2.0/2.1, `0x01..=0x5D` in 3.0 CSD02, plus
/// vendor extensions `0x8000_0000..=0x8FFF_FFFF`).
#[must_use]
pub const fn is_valid_cryptographic_algorithm_for_version(
    raw: u32,
    version: crate::ProtocolVersion,
) -> bool {
    is_valid_cryptographic_algorithm_for_opt_version(raw, Some(version))
}

pub(crate) const fn is_valid_cryptographic_algorithm_for_opt_version(
    raw: u32,
    version: Option<crate::ProtocolVersion>,
) -> bool {
    if raw >= 0x8000_0000 && raw <= 0x8FFF_FFFF {
        return true;
    }
    match version {
        Some(v) if v.major() < 3 => raw >= 0x0000_0001 && raw <= 0x0000_0038,
        _ => raw >= 0x0000_0001 && raw <= 0x0000_005D,
    }
}

/// Returns `true` when `raw` is a valid KMIP `Key Compression Type` enumeration
/// code (`0x0000_0001..=0x0000_0004` or vendor extension `0x8000_0000..=0x8FFF_FFFF`).
#[must_use]
pub const fn is_valid_key_compression_type(raw: u32) -> bool {
    matches!(raw, 0x0000_0001..=0x0000_0004 | 0x8000_0000..=0x8FFF_FFFF)
}

/// A Key Value encoded as plaintext Structure or wrapped Byte String.
pub enum KeyBlockValue {
    /// Plaintext Key Value containing Key Material and optional Attributes.
    Plaintext(KeyValue),
    /// Wrapped key bytes, redacted and zeroized when dropped.
    ///
    /// Construct the value with [`SecretBytes::new`].
    Wrapped(SecretBytes),
}

enum StoredKeyBlockValue {
    Plaintext(KeyValue),
    Wrapped(SecretBytes),
}

struct ParsedKeyBlock {
    key_format_type: KeyFormatType,
    key_compression_type: Option<KeyCompressionType>,
    cryptographic_algorithm: Option<u32>,
    cryptographic_length: Option<i32>,
    key_value_present: bool,
}

/// A typed Key Block builder that emits members in Table 12 order.
pub struct KeyBlock {
    key_format_type: KeyFormatType,
    key_compression_type: Option<KeyCompressionType>,
    key_value: Option<StoredKeyBlockValue>,
    cryptographic_algorithm: Option<u32>,
    cryptographic_length: Option<i32>,
    replace_cryptographic_properties: bool,
    key_wrapping_data: Option<KeyWrappingData>,
    raw_item: Option<Item>,
}

#[allow(clippy::missing_fields_in_debug)] // KeyBlock intentionally reports secret-presence metadata without formatting key or wrapping bytes.
impl fmt::Debug for KeyBlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyBlock")
            .field("key_format_type", &self.key_format_type.raw())
            .field("has_key_value", &self.key_value.is_some())
            .field(
                "has_cryptographic_properties",
                &self.has_cryptographic_properties(),
            )
            .field("has_key_wrapping_data", &self.key_wrapping_data.is_some())
            .finish()
    }
}

impl KeyBlock {
    /// Creates a Key Block builder for the given open Key Format Type value.
    pub fn try_new(key_format_type: KeyFormatType) -> Result<Self, ManagedObjectError> {
        Ok(Self {
            key_format_type,
            key_compression_type: None,
            key_value: None,
            cryptographic_algorithm: None,
            cryptographic_length: None,
            replace_cryptographic_properties: false,
            key_wrapping_data: None,
            raw_item: None,
        })
    }

    /// Reads a source-ordered Key Block while retaining its complete TTLV tree.
    pub fn try_from_item(item: Item) -> Result<Self, ManagedObjectError> {
        let parsed = parse_key_block(&item, None)?;
        Ok(Self {
            key_format_type: parsed.key_format_type,
            key_compression_type: parsed.key_compression_type,
            key_value: None,
            cryptographic_algorithm: parsed.cryptographic_algorithm,
            cryptographic_length: parsed.cryptographic_length,
            replace_cryptographic_properties: false,
            key_wrapping_data: None,
            raw_item: Some(item),
        })
    }

    pub(crate) fn validate_item_for_object_for_version(
        item: &Item,
        object_tag: u32,
        version: Option<crate::ProtocolVersion>,
    ) -> Result<(), ManagedObjectError> {
        let parsed = parse_key_block(item, version)?;
        validate_object_key_block_constraints(item, object_tag, &parsed)
    }

    pub(crate) fn has_cryptographic_properties_item(
        item: &Item,
    ) -> Result<bool, ManagedObjectError> {
        let parsed = parse_key_block(item, None)?;
        Ok(parsed.cryptographic_algorithm.is_some() || parsed.cryptographic_length.is_some())
    }

    pub(crate) fn has_key_value_item(item: &Item) -> Result<bool, ManagedObjectError> {
        parse_key_block(item, None).map(|parsed| parsed.key_value_present)
    }

    /// Returns the source-preserving Key Format Type.
    #[must_use]
    pub const fn key_format_type(&self) -> KeyFormatType {
        self.key_format_type
    }

    /// Returns the Key Value TTLV type, when one is present.
    #[must_use]
    pub fn key_value_type(&self) -> Option<ItemType> {
        if let Some(value) = &self.key_value {
            return Some(match value {
                StoredKeyBlockValue::Plaintext(_) => ItemType::Structure,
                StoredKeyBlockValue::Wrapped(_) => ItemType::ByteString,
            });
        }
        if let Some(item) = &self.raw_item {
            return item.with_value(|value| match value {
                ValueView::Structure(structure) => structure
                    .children()
                    .iter()
                    .find(|child| child.tag().raw() == KEY_VALUE)
                    .map(Item::item_type),
                _ => None, // COVERAGE-EXCLUDE: raw_item is stored only after parse_key_block validates its Structure type.
            });
        }
        None
    }

    /// Lends the current Key Block Structure for callback-scoped inspection.
    ///
    /// Builders are inspectable before completion; final conversion still
    /// validates all required and conditional fields.
    pub fn with_raw<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Result<R, ManagedObjectError> {
        let item = self.snapshot_item()?;
        item.with_value(|value| match value {
            ValueView::Structure(structure) => Ok(callback(structure)),
            _ => Err(ManagedObjectError::InvalidStructure), // COVERAGE-EXCLUDE: raw_item can only be stored after Structure validation.
        })
    }

    /// Sets the optional compression type.
    #[must_use]
    pub fn with_key_compression_type(mut self, value: KeyCompressionType) -> Self {
        self.key_compression_type = Some(value);
        self
    }

    /// Sets the optional plaintext or wrapped Key Value.
    #[must_use]
    pub fn with_key_value(mut self, value: KeyBlockValue) -> Self {
        self.key_value = Some(match value {
            KeyBlockValue::Plaintext(value) => StoredKeyBlockValue::Plaintext(value),
            KeyBlockValue::Wrapped(bytes) => StoredKeyBlockValue::Wrapped(bytes),
        });
        self
    }

    /// Sets the optional Algorithm and Length fields, which must be paired.
    #[must_use]
    pub fn with_cryptographic_properties(
        mut self,
        algorithm: Option<u32>,
        length: Option<i32>,
    ) -> Self {
        self.cryptographic_algorithm = algorithm;
        self.cryptographic_length = length;
        self.replace_cryptographic_properties = true;
        self
    }

    /// Sets Key Wrapping Data.
    #[must_use]
    pub fn with_key_wrapping_data(mut self, value: KeyWrappingData) -> Self {
        self.key_wrapping_data = Some(value);
        self
    }

    /// Reports whether Algorithm or Length was supplied.
    #[must_use]
    pub const fn has_cryptographic_properties(&self) -> bool {
        self.cryptographic_algorithm.is_some() || self.cryptographic_length.is_some()
    }

    /// Consumes the builder into a source-ordered Key Block Item.
    ///
    /// # Errors
    /// Returns a sanitized error when paired fields or wrapping conditions fail.
    pub fn try_into_item(self) -> Result<Item, ManagedObjectError> {
        if self.raw_item.is_some() {
            if self.cryptographic_algorithm.is_some() != self.cryptographic_length.is_some() {
                return Err(ManagedObjectError::InvalidFieldCombination);
            }
            let rebuilt = self.snapshot_item()?;
            parse_key_block(&rebuilt, None)?;
            return Ok(rebuilt);
        }
        if self.cryptographic_algorithm.is_some() != self.cryptographic_length.is_some() {
            return Err(ManagedObjectError::InvalidFieldCombination);
        }
        let wrapped = matches!(
            self.key_value.as_ref(),
            Some(StoredKeyBlockValue::Wrapped(_))
        );
        if wrapped != self.key_wrapping_data.is_some() {
            return Err(ManagedObjectError::InvalidFieldCombination);
        }

        let mut fields = vec![make_item(
            KEY_FORMAT_TYPE,
            Value::enumeration(self.key_format_type.raw()),
        )?];
        if let Some(compression) = self.key_compression_type {
            fields.push(make_item(
                KEY_COMPRESSION_TYPE,
                Value::enumeration(compression.raw()),
            )?);
        }
        if let Some(value) = self.key_value {
            fields.push(match value {
                StoredKeyBlockValue::Plaintext(value) => {
                    if !key_format_accepts_material(
                        self.key_format_type.raw(),
                        value.key_format_type(),
                        value.key_material_type(),
                    ) {
                        return Err(ManagedObjectError::IncorrectFieldType);
                    }
                    value.into_item()
                }
                StoredKeyBlockValue::Wrapped(bytes) => {
                    make_item(KEY_VALUE, bytes.into_ttlv_value())?
                }
            });
        }
        if let Some(algorithm) = self.cryptographic_algorithm {
            fields.push(make_item(
                CRYPTOGRAPHIC_ALGORITHM,
                Value::enumeration(algorithm),
            )?);
        }
        if let Some(length) = self.cryptographic_length {
            fields.push(make_item(CRYPTOGRAPHIC_LENGTH, Value::integer(length))?);
        }
        if let Some(wrapping) = self.key_wrapping_data {
            fields.push(wrapping.try_into_item()?);
        }
        let mut structure = kmipkit_ttlv::Structure::new();
        for field in fields {
            structure
                .try_push(field)
                .map_err(ManagedObjectError::from)?;
        }
        Item::new(checked_tag(KEY_BLOCK)?, Value::structure(structure))
            .map_err(ManagedObjectError::from)
    }

    fn snapshot_item(&self) -> Result<Item, ManagedObjectError> {
        if let Some(item) = &self.raw_item {
            return self.snapshot_item_from(item);
        }
        let mut fields = vec![make_item(
            KEY_FORMAT_TYPE,
            Value::enumeration(self.key_format_type.raw()),
        )?];
        if let Some(compression) = self.key_compression_type {
            fields.push(make_item(
                KEY_COMPRESSION_TYPE,
                Value::enumeration(compression.raw()),
            )?);
        }
        if let Some(value) = &self.key_value {
            fields.push(clone_key_value(value)?);
        }
        if let Some(algorithm) = self.cryptographic_algorithm {
            fields.push(make_item(
                CRYPTOGRAPHIC_ALGORITHM,
                Value::enumeration(algorithm),
            )?);
        }
        if let Some(length) = self.cryptographic_length {
            fields.push(make_item(CRYPTOGRAPHIC_LENGTH, Value::integer(length))?);
        }
        if let Some(wrapping) = &self.key_wrapping_data {
            fields.push(wrapping.snapshot_item()?);
        }
        let mut structure = kmipkit_ttlv::Structure::new();
        for field in fields {
            structure
                .try_push(field)
                .map_err(ManagedObjectError::from)?;
        }
        Item::new(checked_tag(KEY_BLOCK)?, Value::structure(structure))
            .map_err(ManagedObjectError::from)
    }

    fn snapshot_item_from(&self, item: &Item) -> Result<Item, ManagedObjectError> {
        let mut replacements = Vec::new();
        if let Some(compression) = self.key_compression_type {
            replacements.push(make_item(
                KEY_COMPRESSION_TYPE,
                Value::enumeration(compression.raw()),
            )?);
        }
        if let Some(value) = &self.key_value {
            replacements.push(clone_key_value(value)?);
        }
        if let Some(algorithm) = self.cryptographic_algorithm {
            replacements.push(make_item(
                CRYPTOGRAPHIC_ALGORITHM,
                Value::enumeration(algorithm),
            )?);
        }
        if let Some(length) = self.cryptographic_length {
            replacements.push(make_item(CRYPTOGRAPHIC_LENGTH, Value::integer(length))?);
        }
        if let Some(wrapping) = &self.key_wrapping_data {
            replacements.push(wrapping.snapshot_item()?);
        }
        let ordered_tags = [
            KEY_FORMAT_TYPE,
            KEY_COMPRESSION_TYPE,
            KEY_VALUE,
            CRYPTOGRAPHIC_ALGORITHM,
            CRYPTOGRAPHIC_LENGTH,
            KEY_WRAPPING_DATA,
        ];
        if self.replace_cryptographic_properties {
            rebuild_ordered_structure_with_removals(
                item,
                &ordered_tags,
                replacements,
                &[CRYPTOGRAPHIC_ALGORITHM, CRYPTOGRAPHIC_LENGTH],
            )
        } else {
            rebuild_ordered_structure(item, &ordered_tags, replacements)
        }
    }
}

fn clone_key_value(value: &StoredKeyBlockValue) -> Result<Item, ManagedObjectError> {
    match value {
        StoredKeyBlockValue::Plaintext(value) => {
            value.item.try_clone().map_err(ManagedObjectError::from)
        }
        StoredKeyBlockValue::Wrapped(value) => make_item(
            KEY_VALUE,
            value.with_bytes(|bytes| Value::byte_string(bytes.to_vec())),
        ),
    }
}

#[allow(clippy::too_many_lines)] // Table 12 validation stays in one ordered borrowed pass to avoid cloning secret descendants.
fn parse_key_block(
    item: &Item,
    version: Option<crate::ProtocolVersion>,
) -> Result<ParsedKeyBlock, ManagedObjectError> {
    if item.tag().raw() != KEY_BLOCK || item.item_type() != ItemType::Structure {
        return Err(ManagedObjectError::InvalidStructure);
    }
    item.with_value(|value| {
        let ValueView::Structure(structure) = value else {
            return Err(ManagedObjectError::InvalidStructure); // COVERAGE-EXCLUDE: ItemType::Structure guarantees this ValueView variant.
        };
        let mut present = [false; 6];
        let mut last_position = None;
        let mut key_format_type = None;
        let mut key_compression_type = None;
        let mut cryptographic_algorithm = None;
        let mut cryptographic_length = None;
        let mut value_type = None;
        let mut wrapping_method: Option<u32> = None;
        for child in structure.children() {
            let position = match child.tag().raw() {
                KEY_FORMAT_TYPE => 0,
                KEY_COMPRESSION_TYPE => 1,
                KEY_VALUE => 2,
                CRYPTOGRAPHIC_ALGORITHM => 3,
                CRYPTOGRAPHIC_LENGTH => 4,
                KEY_WRAPPING_DATA => 5,
                _ => continue,
            };
            if present[position] {
                return Err(ManagedObjectError::DuplicateField);
            }
            if last_position.is_some_and(|last| position < last) {
                return Err(ManagedObjectError::IncorrectFieldOrder);
            }
            let valid = match (position, child.item_type()) {
                (0, ItemType::Enumeration) => {
                    key_format_type = child.with_value(|value| match value {
                        ValueView::Enumeration(raw) => Some(KeyFormatType::from_raw(*raw)),
                        _ => None, // COVERAGE-EXCLUDE: ItemType::Enumeration guarantees this ValueView variant.
                    });
                    true
                }
                (1, ItemType::Enumeration) => {
                    let Some(raw) = child.with_value(|value| match value {
                        ValueView::Enumeration(raw) => Some(*raw),
                        _ => None, // COVERAGE-EXCLUDE: ItemType::Enumeration guarantees this ValueView variant.
                    }) else {
                        return Err(ManagedObjectError::IncorrectFieldType);
                    };
                    if !is_valid_key_compression_type(raw) {
                        return Err(ManagedObjectError::InvalidFieldCombination);
                    }
                    key_compression_type = Some(crate::KeyCompressionType::from_raw(raw));
                    true
                }
                (2, ItemType::Structure | ItemType::ByteString) => {
                    value_type = Some(child.item_type());
                    true
                }
                (3, ItemType::Enumeration) => {
                    cryptographic_algorithm = child.with_value(|value| match value {
                        ValueView::Enumeration(raw) => Some(*raw),
                        _ => None, // COVERAGE-EXCLUDE: ItemType::Enumeration guarantees this ValueView variant.
                    });
                    true
                }
                (4, ItemType::Integer) => {
                    let len = child.with_value(|value| match value {
                        ValueView::Integer(raw) => Some(*raw),
                        _ => None, // COVERAGE-EXCLUDE: ItemType::Integer guarantees this ValueView variant.
                    });
                    if let Some(bits) = len
                        && bits <= 0
                    {
                        return Err(ManagedObjectError::InvalidFieldCombination);
                    }
                    cryptographic_length = len;
                    true
                }
                (5, ItemType::Structure) => {
                    wrapping_method =
                        Some(KeyWrappingData::validate_item_for_version(child, version)?);
                    true
                }
                _ => false,
            };
            if !valid {
                return Err(ManagedObjectError::IncorrectFieldType);
            }
            present[position] = true;
            last_position = Some(position);
        }
        if !present[0] {
            return Err(ManagedObjectError::MissingRequiredField);
        }
        let _wrapping = wrapping_method.is_some();
        let value_wrapping_ok = match (wrapping_method, value_type) {
            (None, Some(ItemType::ByteString)) => false,
            (None, _) => true,
            (Some(_), None) => false,
            (Some(0x0000_0002), Some(_)) => true,
            (Some(0x0000_0001 | 0x0000_0003 | 0x0000_0004 | 0x0000_0005), Some(kind)) => {
                kind == ItemType::ByteString
            }
            (Some(_), Some(kind)) => kind == ItemType::ByteString,
        };
        if present[3] != present[4] || !value_wrapping_ok {
            return Err(ManagedObjectError::InvalidFieldCombination);
        }
        let format = key_format_type.ok_or(ManagedObjectError::IncorrectFieldType)?;
        if !is_valid_key_format_type_for_opt_version(format.raw(), version) {
            return Err(ManagedObjectError::InvalidFieldCombination);
        }
        if let Some(alg_raw) = cryptographic_algorithm
            && !is_valid_cryptographic_algorithm_for_opt_version(alg_raw, version)
        {
            return Err(ManagedObjectError::InvalidFieldCombination);
        }
        if value_type == Some(ItemType::Structure) {
            let key_value = structure
                .children()
                .iter()
                .find(|child| child.tag().raw() == KEY_VALUE)
                .ok_or(ManagedObjectError::MissingRequiredField)?;
            KeyValue::validate_item_for_version(key_value, format.raw(), version)?;
            let _ = extract_key_value_attribute_crypto_properties(key_value, version)?;
        }
        Ok(ParsedKeyBlock {
            key_format_type: format,
            key_compression_type,
            cryptographic_algorithm,
            cryptographic_length,
            key_value_present: value_type.is_some(),
        })
    })
}

fn extract_key_value_attribute_crypto_properties(
    key_value: &Item,
    version: Option<crate::ProtocolVersion>,
) -> Result<(Option<u32>, Option<i32>), ManagedObjectError> {
    if key_value.item_type() != ItemType::Structure {
        return Ok((None, None));
    }
    key_value.with_value(|value| {
        let ValueView::Structure(kv_fields) = value else {
            return Ok((None, None));
        };
        let Some(attrs) = kv_fields
            .children()
            .iter()
            .find(|child| child.tag().raw() == ATTRIBUTES)
        else {
            return Ok((None, None));
        };
        attrs.with_value(|attrs_val| {
            let ValueView::Structure(attrs_struct) = attrs_val else {
                return Err(ManagedObjectError::InvalidStructure);
            };
            let mut alg_val = None;
            let mut len_val = None;
            for child in attrs_struct.children() {
                match child.tag().raw() {
                    CRYPTOGRAPHIC_ALGORITHM => {
                        if alg_val.is_some() {
                            return Err(ManagedObjectError::InvalidStructure);
                        }
                        let raw = child
                            .with_value(|v| match v {
                                ValueView::Enumeration(raw) => Some(*raw),
                                _ => None,
                            })
                            .ok_or(ManagedObjectError::IncorrectFieldType)?;
                        if !is_valid_cryptographic_algorithm_for_opt_version(raw, version) {
                            return Err(ManagedObjectError::InvalidFieldCombination);
                        }
                        alg_val = Some(raw);
                    }
                    CRYPTOGRAPHIC_LENGTH => {
                        if len_val.is_some() {
                            return Err(ManagedObjectError::InvalidStructure);
                        }
                        let raw = child
                            .with_value(|v| match v {
                                ValueView::Integer(raw) => Some(*raw),
                                _ => None,
                            })
                            .ok_or(ManagedObjectError::IncorrectFieldType)?;
                        if raw <= 0 {
                            return Err(ManagedObjectError::InvalidFieldCombination);
                        }
                        len_val = Some(raw);
                    }
                    _ => {}
                }
            }
            Ok((alg_val, len_val))
        })
    })
}

fn resolve_effective_crypto_properties(
    item: &Item,
    parsed: &ParsedKeyBlock,
) -> Result<(Option<u32>, Option<i32>), ManagedObjectError> {
    let (kv_alg, kv_len) = item.with_value(|value| match value {
        ValueView::Structure(structure) => structure
            .children()
            .iter()
            .find(|child| child.tag().raw() == KEY_VALUE)
            .map_or(Ok((None, None)), |kv| {
                extract_key_value_attribute_crypto_properties(kv, None)
            }),
        _ => Ok((None, None)),
    })?;
    if let (Some(kb_alg), Some(attr_alg)) = (parsed.cryptographic_algorithm, kv_alg)
        && kb_alg != attr_alg
    {
        return Err(ManagedObjectError::InvalidFieldCombination);
    }
    if let (Some(kb_len), Some(attr_len)) = (parsed.cryptographic_length, kv_len)
        && kb_len != attr_len
    {
        return Err(ManagedObjectError::InvalidFieldCombination);
    }
    Ok((
        parsed.cryptographic_algorithm.or(kv_alg),
        parsed.cryptographic_length.or(kv_len),
    ))
}

fn validate_object_key_block_constraints(
    item: &Item,
    object_tag: u32,
    parsed: &ParsedKeyBlock,
) -> Result<(), ManagedObjectError> {
    let is_crypto_key = matches!(
        object_tag,
        SYMMETRIC_KEY_TAG | PRIVATE_KEY_TAG | PUBLIC_KEY_TAG | SPLIT_KEY_TAG
    );
    if !is_crypto_key {
        return Ok(());
    }
    let (effective_alg, effective_len) = resolve_effective_crypto_properties(item, parsed)?;
    validate_object_format_algorithm_coherence(
        object_tag,
        parsed.key_format_type.raw(),
        effective_alg,
    )?;
    if parsed.key_format_type.raw() == 0x0000_0001
        && (effective_alg.is_none() || !effective_len.is_some_and(|len| len > 0))
    {
        return Err(ManagedObjectError::InvalidFieldCombination);
    }
    if object_tag == PUBLIC_KEY_TAG {
        let (effective_kct, is_explicit) = match parsed.key_compression_type {
            Some(kct) => (kct.raw(), true),
            None => (0x0000_0001, false),
        };
        validate_ec_point_key_compression_coherence(
            item,
            parsed.key_format_type.raw(),
            effective_kct,
            is_explicit,
            effective_alg,
            effective_len,
        )?;
    }
    if object_tag == SYMMETRIC_KEY_TAG
        && let (Some(alg_raw), Some(bits)) = (effective_alg, effective_len)
    {
        validate_algorithm_key_length_bits(alg_raw, bits)?;
    }
    if object_tag != SYMMETRIC_KEY_TAG
        || !matches!(parsed.key_format_type.raw(), 0x0000_0001 | 0x0000_0007)
    {
        return Ok(());
    }
    item.with_value(|value| {
        let ValueView::Structure(structure) = value else {
            return Ok(());
        };
        let has_wrapping = structure
            .children()
            .iter()
            .any(|child| child.tag().raw() == KEY_WRAPPING_DATA);
        if has_wrapping {
            return Ok(());
        }
        let Some(key_value) = structure
            .children()
            .iter()
            .find(|child| child.tag().raw() == KEY_VALUE)
        else {
            return Ok(());
        };
        if key_value.item_type() != ItemType::Structure {
            return Ok(());
        }
        let Some(key_bytes_len) =
            unwrapped_symmetric_key_material_len(key_value, parsed.key_format_type.raw())
        else {
            return Ok(());
        };
        validate_symmetric_key_material_length(effective_alg, effective_len, key_bytes_len)
    })
}

fn unwrapped_symmetric_key_material_len(key_value: &Item, format: u32) -> Option<usize> {
    key_value.with_value(|value| {
        let ValueView::Structure(kv_fields) = value else {
            return None;
        };
        let key_material = kv_fields
            .children()
            .iter()
            .find(|child| child.tag().raw() == KEY_MATERIAL)?;
        key_material.with_value(|km_val| match (format, km_val) {
            (0x0000_0001, ValueView::ByteString(bytes)) => Some(bytes.len()),
            (0x0000_0007, ValueView::Structure(km_fields)) => {
                let key_item = km_fields
                    .children()
                    .iter()
                    .find(|child| child.tag().raw() == KEY_TAG)?;
                key_item.with_value(|v| match v {
                    ValueView::ByteString(bytes) => Some(bytes.len()),
                    _ => None,
                })
            }
            _ => None,
        })
    })
}

fn validate_algorithm_key_length_bits(
    algorithm_raw: u32,
    bits: i32,
) -> Result<(), ManagedObjectError> {
    if bits <= 0 {
        return Err(ManagedObjectError::InvalidFieldCombination);
    }
    let valid = match algorithm_raw {
        alg::AES | alg::CAMELLIA | alg::ARIA => matches!(bits, 128 | 192 | 256),
        alg::CHACHA20 | alg::POLY1305 | alg::CHACHA20POLY1305 => bits == 256,
        alg::SEED | alg::SM4 | alg::IDEA => bits == 128,
        alg::SKIPJACK => bits == 80,
        alg::DES => matches!(bits, 56 | 64),
        alg::VALUE_3DES => matches!(bits, 112 | 128 | 168 | 192),
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(ManagedObjectError::InvalidFieldCombination)
    }
}

fn validate_symmetric_key_material_length(
    algorithm: Option<u32>,
    length_bits: Option<i32>,
    key_bytes_len: usize,
) -> Result<(), ManagedObjectError> {
    let (Some(algorithm_raw), Some(bits)) = (algorithm, length_bits) else {
        return Ok(());
    };
    validate_algorithm_key_length_bits(algorithm_raw, bits)?;
    match algorithm_raw {
        alg::DES => {
            return if key_bytes_len == 8 {
                Ok(())
            } else {
                Err(ManagedObjectError::InvalidFieldCombination)
            };
        }
        alg::VALUE_3DES => {
            return if (key_bytes_len == 16 && matches!(bits, 112 | 128))
                || (key_bytes_len == 24 && matches!(bits, 168 | 192))
            {
                Ok(())
            } else {
                Err(ManagedObjectError::InvalidFieldCombination)
            };
        }
        _ => {}
    }
    let is_fixed_or_exact_symmetric = matches!(
        algorithm_raw,
        alg::AES
            | alg::CAMELLIA
            | alg::ARIA
            | alg::CHACHA20
            | alg::POLY1305
            | alg::CHACHA20POLY1305
            | alg::SEED
            | alg::SM4
            | alg::IDEA
            | alg::SKIPJACK
            | alg::HMAC_SHA1
            | alg::HMAC_SHA224
            | alg::HMAC_SHA256
            | alg::HMAC_SHA384
            | alg::HMAC_SHA512
            | alg::HMAC_MD5
            | alg::HMAC_SHA3_224
            | alg::HMAC_SHA3_256
            | alg::HMAC_SHA3_384
            | alg::HMAC_SHA3_512
            | alg::BLOWFISH
            | alg::CAST5
            | alg::MARS
            | alg::RC2
            | alg::RC4
            | alg::RC5
            | alg::TWOFISH
            | alg::ONE_TIME_PAD
            | alg::GOST_28147_89
    );
    if !is_fixed_or_exact_symmetric {
        return Ok(());
    }
    let Ok(expected_bits) = usize::try_from(bits) else {
        return Err(ManagedObjectError::InvalidFieldCombination);
    };
    if key_bytes_len.checked_mul(8) != Some(expected_bits) {
        return Err(ManagedObjectError::InvalidFieldCombination);
    }
    Ok(())
}

/// A plaintext Key Value Structure containing Key Material and optional Attributes.
pub struct KeyValue {
    item: Item,
    key_format_type: u32,
}

impl fmt::Debug for KeyValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyValue")
            .field("key_format_type", &self.key_format_type)
            .field("item", &self.item)
            .finish()
    }
}

impl KeyValue {
    /// Creates a Key Value with required Key Material and optional attributes.
    pub fn try_new(
        key_material: KeyMaterial,
        attributes: Option<AttributeSet>,
    ) -> Result<Self, ManagedObjectError> {
        let key_format_type = key_material.format_raw();
        let key_material_item = key_material.into_item();
        let mut fields = vec![key_material_item];
        if let Some(attributes) = attributes {
            let mut structure = kmipkit_ttlv::Structure::new();
            for item in attributes.into_items() {
                structure.try_push(item).map_err(ManagedObjectError::from)?;
            }
            fields.push(make_item(ATTRIBUTES, Value::structure(structure))?);
        }
        let mut structure = kmipkit_ttlv::Structure::new();
        for field in fields {
            structure
                .try_push(field)
                .map_err(ManagedObjectError::from)?;
        }
        let item = Item::new(checked_tag(KEY_VALUE)?, Value::structure(structure))
            .map_err(ManagedObjectError::from)?;
        Ok(Self {
            item,
            key_format_type,
        })
    }

    /// Reads a plaintext Key Value Structure without dropping unknown children.
    pub fn try_from_item(
        item: Item,
        key_format_type: KeyFormatType,
    ) -> Result<Self, ManagedObjectError> {
        Self::validate_item(&item, key_format_type.raw())?;
        Ok(Self {
            item,
            key_format_type: key_format_type.raw(),
        })
    }

    pub(crate) fn validate_item(item: &Item, format: u32) -> Result<(), ManagedObjectError> {
        Self::validate_item_for_version(item, format, None)
    }

    pub(crate) fn validate_item_for_version(
        item: &Item,
        format: u32,
        version: Option<crate::ProtocolVersion>,
    ) -> Result<(), ManagedObjectError> {
        if item.tag().raw() != KEY_VALUE || item.item_type() != ItemType::Structure {
            return Err(ManagedObjectError::InvalidStructure);
        }
        let mut found_material = false;
        let mut found_attributes = false;
        item.with_value(|value| {
            let ValueView::Structure(structure) = value else {
                return Err(ManagedObjectError::InvalidStructure); // COVERAGE-EXCLUDE: ItemType::Structure guarantees this ValueView variant.
            };
            let mut seen_material = false;
            for child in structure.children() {
                match child.tag().raw() {
                    0x0042_0043 => {
                        if found_material
                            || found_attributes
                            || !matches!(
                                child.item_type(),
                                ItemType::ByteString | ItemType::Structure
                            )
                        {
                            return Err(ManagedObjectError::IncorrectFieldOrder);
                        }
                        found_material = true;
                        seen_material = true;
                        validate_key_material_item(child, format)?;
                    }
                    ATTRIBUTES => {
                        if found_attributes
                            || !seen_material
                            || child.item_type() != ItemType::Structure
                        {
                            return Err(ManagedObjectError::IncorrectFieldOrder);
                        }
                        let valid_attrs = child.as_structure().is_some_and(|st| match version {
                            Some(v) => {
                                crate::attribute::validate_attributes_structure_for_version(&st, v)
                            }
                            None => crate::attribute::validate_attributes_structure(&st),
                        });
                        if !valid_attrs {
                            return Err(ManagedObjectError::InvalidStructure);
                        }
                        found_attributes = true;
                    }
                    _ => {}
                }
            }
            if found_material {
                Ok(())
            } else {
                Err(ManagedObjectError::MissingRequiredField)
            }
        })?;
        if !found_material {
            return Err(ManagedObjectError::MissingRequiredField);
        }
        Ok(())
    }

    /// Lends the Key Value Structure for callback-scoped navigation.
    pub fn with_raw<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Result<R, ManagedObjectError> {
        self.item.with_value(|value| match value {
            ValueView::Structure(structure) => Ok(callback(structure)),
            _ => Err(ManagedObjectError::InvalidStructure), // COVERAGE-EXCLUDE: KeyValue is constructed or parsed only as a Structure.
        })
    }

    fn key_format_type(&self) -> u32 {
        self.key_format_type
    }

    fn key_material_type(&self) -> ItemType {
        self.item.with_value(|value| match value {
            kmipkit_ttlv::ValueView::Structure(structure) => structure
                .children()
                .first()
                .map_or(ItemType::Structure, Item::item_type),
            _ => ItemType::Structure, // COVERAGE-EXCLUDE: the private KeyValue item is invariantly a Structure.
        })
    }

    /// Consumes the plaintext Key Value into its TTLV Item.
    #[must_use]
    pub fn into_item(self) -> Item {
        self.item
    }
}

fn key_format_accepts_material(format: u32, material_format: u32, item_type: ItemType) -> bool {
    if expected_key_material_item_type(format).is_some() && format != material_format {
        return false;
    }
    expected_key_material_item_type(format).is_none_or(|expected| expected == item_type)
}

const fn is_extension_code(raw: u32) -> bool {
    raw >= 0x8000_0000 && raw <= 0x8FFF_FFFF
}

const fn is_symmetric_or_hmac_algorithm(raw: u32) -> bool {
    matches!(
        raw,
        0x0000_0001..=0x0000_0003
            | 0x0000_0007..=0x0000_000C
            | 0x0000_0010..=0x0000_0019
            | 0x0000_001B..=0x0000_002A
            | 0x0000_002C
            | 0x0000_002D
            | 0x0000_002F..=0x0000_0031
    )
}

const fn is_asymmetric_algorithm(raw: u32) -> bool {
    matches!(
        raw,
        0x0000_0004..=0x0000_0006
            | 0x0000_000D..=0x0000_000F
            | 0x0000_001A
            | 0x0000_002B
            | 0x0000_002E
            | 0x0000_0032..=0x0000_005D
    )
}

const fn is_ec_family_algorithm(raw: u32) -> bool {
    matches!(
        raw,
        0x0000_0006
            | 0x0000_000E
            | 0x0000_000F
            | 0x0000_001A
            | 0x0000_002B
            | 0x0000_002E
            | 0x0000_0037
            | 0x0000_0038
            | 0x0000_005A
            | 0x0000_005B
    )
}

pub(crate) fn validate_object_format_algorithm_coherence(
    object_tag: u32,
    key_format_type: u32,
    cryptographic_algorithm: Option<u32>,
) -> Result<(), ManagedObjectError> {
    if !is_extension_code(key_format_type) {
        let format_allowed = match object_tag {
            SYMMETRIC_KEY_TAG => matches!(key_format_type, 0x0000_0001 | 0x0000_0002 | 0x0000_0007),
            PRIVATE_KEY_TAG => matches!(
                key_format_type,
                0x0000_0001
                    | 0x0000_0002
                    | 0x0000_0003
                    | 0x0000_0004
                    | 0x0000_0006
                    | 0x0000_0008
                    | 0x0000_000A
                    | 0x0000_000C
                    | 0x0000_0014
                    | 0x0000_0016
                    | 0x0000_0018
            ),
            PUBLIC_KEY_TAG => matches!(
                key_format_type,
                0x0000_0001
                    | 0x0000_0002
                    | 0x0000_0003
                    | 0x0000_0005
                    | 0x0000_0009
                    | 0x0000_000B
                    | 0x0000_000D
                    | 0x0000_0015
            ),
            _ => true,
        };
        if !format_allowed {
            return Err(ManagedObjectError::InvalidFieldCombination);
        }
    }

    let Some(alg) = cryptographic_algorithm else {
        return Ok(());
    };
    if is_extension_code(alg) {
        return Ok(());
    }

    let alg_allowed_for_object = match object_tag {
        SYMMETRIC_KEY_TAG => !is_asymmetric_algorithm(alg),
        PRIVATE_KEY_TAG | PUBLIC_KEY_TAG => !is_symmetric_or_hmac_algorithm(alg),
        _ => true,
    };
    if !alg_allowed_for_object {
        return Err(ManagedObjectError::InvalidFieldCombination);
    }

    if !is_extension_code(key_format_type) {
        let alg_allowed_for_format = match key_format_type {
            0x0000_0007 => is_symmetric_or_hmac_algorithm(alg),
            0x0000_0003 | 0x0000_000A | 0x0000_000B => alg == 0x0000_0004,
            0x0000_0008 | 0x0000_0009 => alg == 0x0000_0005,
            0x0000_000C | 0x0000_000D => alg == 0x0000_000D,
            0x0000_0006 | 0x0000_0014 | 0x0000_0015 => is_ec_family_algorithm(alg),
            _ => true,
        };
        if !alg_allowed_for_format {
            return Err(ManagedObjectError::InvalidFieldCombination);
        }
    }

    Ok(())
}

pub(crate) fn validate_outbound_object_key_block_coherence(
    object_type_raw: u32,
    object_item: &Item,
    outer_attributes: &crate::AttributeSet,
) -> Result<(), ManagedObjectError> {
    let object_tag = match object_type_raw {
        2 => SYMMETRIC_KEY_TAG,
        3 => PUBLIC_KEY_TAG,
        4 => PRIVATE_KEY_TAG,
        _ => return Ok(()),
    };
    let outer_alg = outer_attributes.as_items().iter().find_map(|item| {
        if item.tag().raw() == CRYPTOGRAPHIC_ALGORITHM {
            item.with_value(|v| match v {
                ValueView::Enumeration(raw) => Some(*raw),
                _ => None,
            })
        } else {
            None
        }
    });
    object_item.with_value(|value| {
        let ValueView::Structure(structure) = value else {
            return Ok(());
        };
        let Some(kb) = structure
            .children()
            .iter()
            .find(|child| child.tag().raw() == KEY_BLOCK)
        else {
            return Ok(());
        };
        kb.with_value(|kb_val| {
            let ValueView::Structure(kb_fields) = kb_val else {
                return Ok(());
            };
            let mut key_format_type = None;
            let mut key_compression_type = None;
            let mut kb_alg = None;
            let mut kb_len = None;
            let mut kv_alg = None;
            let mut kv_len = None;
            let mut kv_item_type: Option<ItemType> = None;
            let mut has_wrapping = false;
            let mut kwd_wrapping_method: Option<u32> = None;
            for child in kb_fields.children() {
                match child.tag().raw() {
                    KEY_FORMAT_TYPE => {
                        if let Some(raw) = child.with_value(|v| match v {
                            ValueView::Enumeration(raw) => Some(*raw),
                            _ => None,
                        }) {
                            key_format_type = Some(raw);
                        }
                    }
                    KEY_COMPRESSION_TYPE => {
                        if let Some(raw) = child.with_value(|v| match v {
                            ValueView::Enumeration(raw) => Some(*raw),
                            _ => None,
                        }) {
                            if !is_valid_key_compression_type(raw) {
                                return Err(ManagedObjectError::InvalidFieldCombination);
                            }
                            key_compression_type = Some(raw);
                        }
                    }
                    CRYPTOGRAPHIC_ALGORITHM => {
                        if let Some(raw) = child.with_value(|v| match v {
                            ValueView::Enumeration(raw) => Some(*raw),
                            _ => None,
                        }) {
                            kb_alg = Some(raw);
                        }
                    }
                    CRYPTOGRAPHIC_LENGTH => {
                        if let Some(raw) = child.with_value(|v| match v {
                            ValueView::Integer(raw) => Some(*raw),
                            _ => None,
                        }) {
                            kb_len = Some(raw);
                        }
                    }
                    KEY_VALUE => {
                        kv_item_type = Some(child.item_type());
                        if let Ok((alg, len)) =
                            extract_key_value_attribute_crypto_properties(child, None)
                        {
                            kv_alg = alg;
                            kv_len = len;
                        }
                    }
                    KEY_WRAPPING_DATA => {
                        has_wrapping = true;
                        child.with_value(|kwd_val| {
                            if let ValueView::Structure(kwd_fields) = kwd_val {
                                let mut wm = None;
                                let mut has_enc = false;
                                let mut has_mac = false;
                                let mut mac_len = 0_usize;
                                let mut has_mac_sig = false;
                                for f in kwd_fields.children() {
                                    match f.tag().raw() {
                                        0x0042_009E => {
                                            wm = f.with_value(|v| match v {
                                                ValueView::Enumeration(raw) => Some(*raw),
                                                _ => None,
                                            });
                                        }
                                        0x0042_0036 => has_enc = true,
                                        0x0042_004E => has_mac = true,
                                        0x0042_004D => {
                                            has_mac_sig = true;
                                            mac_len = f.with_value(|v| match v {
                                                ValueView::ByteString(b) => b.len(),
                                                _ => 0,
                                            });
                                        }
                                        _ => {}
                                    }
                                }
                                if let Some(method) = wm {
                                    kwd_wrapping_method = Some(method);
                                    crate::key_wrapping::validate_key_wrapping_by_method(
                                        method,
                                        has_enc,
                                        has_mac,
                                        Some(if has_mac_sig { mac_len } else { 0 }),
                                    )?;
                                }
                            }
                            Ok::<(), ManagedObjectError>(())
                        })?;
                    }
                    _ => {}
                }
            }
            if let Some(method) = kwd_wrapping_method
                && matches!(
                    method,
                    0x0000_0001 | 0x0000_0003 | 0x0000_0004 | 0x0000_0005
                )
                && kv_item_type.is_some_and(|t| t != ItemType::ByteString)
            {
                return Err(ManagedObjectError::InvalidFieldCombination);
            }
            let effective_alg = kb_alg.or(kv_alg).or(outer_alg);
            let effective_len = kb_len.or(kv_len);
            if let Some(fmt) = key_format_type {
                validate_object_format_algorithm_coherence(object_tag, fmt, effective_alg)?;
                if object_tag == PUBLIC_KEY_TAG && !has_wrapping {
                    let (effective_kct, is_explicit) = match key_compression_type {
                        Some(kct) => (kct, true),
                        None => (0x0000_0001, false),
                    };
                    validate_ec_point_key_compression_coherence(
                        kb,
                        fmt,
                        effective_kct,
                        is_explicit,
                        effective_alg,
                        effective_len,
                    )?;
                }
            } else if let Some(alg) = effective_alg
                && !is_extension_code(alg)
            {
                let alg_allowed_for_object = match object_tag {
                    SYMMETRIC_KEY_TAG => !is_asymmetric_algorithm(alg),
                    PRIVATE_KEY_TAG | PUBLIC_KEY_TAG => !is_symmetric_or_hmac_algorithm(alg),
                    _ => true,
                };
                if !alg_allowed_for_object {
                    return Err(ManagedObjectError::InvalidFieldCombination);
                }
            }
            Ok(())
        })
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum EcCurveFieldKind {
    Prime,
    Binary,
    MontgomeryOrEdwards,
}

const fn ec_curve_metadata(curve_raw: u32) -> Option<(EcCurveFieldKind, usize)> {
    match curve_raw {
        0x0000_0001 | 0x0000_0017 | 0x0000_0022 | 0x0000_0023 | 0x0000_0039 | 0x0000_003A => {
            Some((EcCurveFieldKind::Prime, 24))
        }
        0x0000_0004 | 0x0000_0018 | 0x0000_003B | 0x0000_003C => {
            Some((EcCurveFieldKind::Prime, 28))
        }
        0x0000_0007 | 0x0000_0019 | 0x0000_003D | 0x0000_003E => {
            Some((EcCurveFieldKind::Prime, 32))
        }
        0x0000_000A | 0x0000_0041 | 0x0000_0042 => Some((EcCurveFieldKind::Prime, 48)),
        0x0000_000D => Some((EcCurveFieldKind::Prime, 66)),
        0x0000_0010 | 0x0000_0011 => Some((EcCurveFieldKind::Prime, 14)),
        0x0000_0012 | 0x0000_0013 => Some((EcCurveFieldKind::Prime, 16)),
        0x0000_0014 | 0x0000_0015 | 0x0000_0016 | 0x0000_0037 | 0x0000_0038 => {
            Some((EcCurveFieldKind::Prime, 20))
        }
        0x0000_0024 | 0x0000_0025 | 0x0000_0026 => Some((EcCurveFieldKind::Prime, 30)),
        0x0000_003F | 0x0000_0040 => Some((EcCurveFieldKind::Prime, 40)),
        0x0000_0043 | 0x0000_0044 => Some((EcCurveFieldKind::Prime, 64)),
        0x0000_0002 | 0x0000_0003 | 0x0000_001E | 0x0000_0027 | 0x0000_0028 | 0x0000_0029 => {
            Some((EcCurveFieldKind::Binary, 21))
        }
        0x0000_0005 | 0x0000_0006 | 0x0000_0021 | 0x0000_002F | 0x0000_0030 | 0x0000_0031
        | 0x0000_004A | 0x0000_004B => Some((EcCurveFieldKind::Binary, 30)),
        0x0000_0008 | 0x0000_0009 => Some((EcCurveFieldKind::Binary, 36)),
        0x0000_000B | 0x0000_000C => Some((EcCurveFieldKind::Binary, 52)),
        0x0000_000E | 0x0000_000F => Some((EcCurveFieldKind::Binary, 72)),
        0x0000_001A | 0x0000_001B => Some((EcCurveFieldKind::Binary, 15)),
        0x0000_001C | 0x0000_001D => Some((EcCurveFieldKind::Binary, 17)),
        0x0000_001F | 0x0000_0020 => Some((EcCurveFieldKind::Binary, 25)),
        0x0000_002A | 0x0000_0047 => Some((EcCurveFieldKind::Binary, 22)),
        0x0000_002B | 0x0000_002C | 0x0000_002D | 0x0000_0048 | 0x0000_0049 => {
            Some((EcCurveFieldKind::Binary, 24))
        }
        0x0000_002E => Some((EcCurveFieldKind::Binary, 26)),
        0x0000_0032 => Some((EcCurveFieldKind::Binary, 34)),
        0x0000_0033 => Some((EcCurveFieldKind::Binary, 38)),
        0x0000_0034 => Some((EcCurveFieldKind::Binary, 45)),
        0x0000_0035 => Some((EcCurveFieldKind::Binary, 46)),
        0x0000_0036 => Some((EcCurveFieldKind::Binary, 54)),
        0x0000_0045 | 0x0000_004C | 0x0000_004E | 0x0000_004F => {
            Some((EcCurveFieldKind::MontgomeryOrEdwards, 32))
        }
        0x0000_0046 | 0x0000_004D => Some((EcCurveFieldKind::MontgomeryOrEdwards, 56)),
        _ => None,
    }
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&len_byte, rest) = rest.split_first()?;
    let (len, rest) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let num_bytes = usize::from(len_byte & 0x7F);
        if num_bytes == 0 || num_bytes > 4 || rest.len() < num_bytes {
            return None;
        }
        let mut len = 0_usize;
        for &b in &rest[..num_bytes] {
            len = (len << 8) | usize::from(b);
        }
        (len, &rest[num_bytes..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn spki_ec_curve_from_oid(oid: &[u8]) -> Option<(EcCurveFieldKind, usize)> {
    match oid {
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01] => Some((EcCurveFieldKind::Prime, 24)), // P-192
        [0x2B, 0x81, 0x04, 0x00, 0x21] => Some((EcCurveFieldKind::Prime, 28)), // P-224
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] => Some((EcCurveFieldKind::Prime, 32)), // P-256
        [0x2B, 0x81, 0x04, 0x00, 0x22] => Some((EcCurveFieldKind::Prime, 48)), // P-384
        [0x2B, 0x81, 0x04, 0x00, 0x23] => Some((EcCurveFieldKind::Prime, 66)), // P-521
        [0x2B, 0x81, 0x04, 0x00, 0x0A] => Some((EcCurveFieldKind::Prime, 32)), // secp256k1
        _ => None,
    }
}

fn extract_spki_ec_point(der: &[u8]) -> Option<(Option<(EcCurveFieldKind, usize)>, &[u8])> {
    let (0x30, spki_body, _) = read_der_tlv(der)? else {
        return None;
    };
    let (0x30, alg_body, after_alg) = read_der_tlv(spki_body)? else {
        return None;
    };
    let (0x06, alg_oid, alg_params) = read_der_tlv(alg_body)? else {
        return None;
    };
    let (0x03, bit_string, _) = read_der_tlv(after_alg)? else {
        return None;
    };
    let (&0x00, point) = bit_string.split_first()? else {
        return None;
    };
    // Ed25519 / Ed448 / X25519 / X448 OIDs (1.3.101.110..113)
    if matches!(alg_oid, [0x2B, 0x65, 0x6E | 0x6F | 0x70 | 0x71]) {
        return Some((Some((EcCurveFieldKind::MontgomeryOrEdwards, 32)), point));
    }
    // id-ecPublicKey (1.2.840.10045.2.1)
    if alg_oid == [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] {
        let curve = read_der_tlv(alg_params)
            .and_then(|(tag, oid, _)| (tag == 0x06).then(|| spki_ec_curve_from_oid(oid)).flatten());
        return Some((curve, point));
    }
    None
}

fn validate_ec_point_key_compression_coherence(
    key_block_item: &Item,
    key_format_type: u32,
    key_compression_type: u32,
    is_explicit_kct: bool,
    effective_alg: Option<u32>,
    effective_len: Option<i32>,
) -> Result<(), ManagedObjectError> {
    const RECOMMENDED_CURVE: u32 = 0x0042_0075;
    const Q_STRING: u32 = 0x0042_0072;

    if !matches!(key_compression_type, 0x0000_0001..=0x0000_0004) {
        return Ok(());
    }
    // Montgomery/Edwards algorithms never have X9.62 compression.
    if effective_alg
        .is_some_and(|alg| matches!(alg, 0x0000_0037 | 0x0000_0038 | 0x0000_005A | 0x0000_005B))
    {
        return if is_explicit_kct {
            Err(ManagedObjectError::InvalidFieldCombination)
        } else {
            Ok(())
        };
    }

    key_block_item.with_value(|kb_val| {
        let ValueView::Structure(kb_fields) = kb_val else {
            return Ok(());
        };
        if kb_fields
            .children()
            .iter()
            .any(|c| c.tag().raw() == KEY_WRAPPING_DATA)
        {
            return Ok(());
        }
        let Some(key_value) = kb_fields
            .children()
            .iter()
            .find(|c| c.tag().raw() == KEY_VALUE)
        else {
            return Ok(());
        };
        if key_value.item_type() != ItemType::Structure {
            return Ok(());
        }
        key_value.with_value(|kv_val| {
            let ValueView::Structure(kv_fields) = kv_val else {
                return Ok(());
            };
            let Some(km) = kv_fields
                .children()
                .iter()
                .find(|c| c.tag().raw() == KEY_MATERIAL)
            else {
                return Ok(());
            };
            let mut curve_meta: Option<(EcCurveFieldKind, usize)> = None;
            let mut owned_point: Option<Vec<u8>> = None;

            match (key_format_type, km.item_type()) {
                (0x0000_0015, ItemType::Structure) => {
                    km.with_value(|km_val| {
                        if let ValueView::Structure(km_fields) = km_val {
                            for child in km_fields.children() {
                                if child.tag().raw() == RECOMMENDED_CURVE
                                    && let Some(raw) = child.with_value(|v| match v {
                                        ValueView::Enumeration(raw) => Some(*raw),
                                        _ => None,
                                    })
                                {
                                    curve_meta = ec_curve_metadata(raw);
                                } else if child.tag().raw() == Q_STRING
                                    && let Some(bytes) = child.with_value(|v| match v {
                                        ValueView::ByteString(b) => Some(b.to_vec()),
                                        _ => None,
                                    })
                                {
                                    owned_point = Some(bytes);
                                }
                            }
                        }
                    });
                }
                (0x0000_0001, ItemType::ByteString)
                    if effective_alg.is_some_and(is_ec_family_algorithm) =>
                {
                    owned_point = km.with_value(|v| match v {
                        ValueView::ByteString(b) => Some(b.to_vec()),
                        _ => None,
                    });
                }
                (0x0000_0005, ItemType::ByteString) => {
                    km.with_value(|v| {
                        if let ValueView::ByteString(der) = v
                            && let Some((meta, point)) = extract_spki_ec_point(der)
                        {
                            curve_meta = meta;
                            owned_point = Some(point.to_vec());
                        }
                    });
                }
                _ => return Ok(()),
            }

            if let Some((field_kind, _)) = curve_meta {
                if field_kind == EcCurveFieldKind::MontgomeryOrEdwards {
                    return if is_explicit_kct {
                        Err(ManagedObjectError::InvalidFieldCombination)
                    } else {
                        Ok(())
                    };
                }
                match (field_kind, key_compression_type) {
                    (EcCurveFieldKind::Binary, 0x0000_0002)
                    | (EcCurveFieldKind::Prime, 0x0000_0003) => {
                        return Err(ManagedObjectError::InvalidFieldCombination);
                    }
                    _ => {}
                }
            }

            let Some(point) = owned_point else {
                return Ok(());
            };
            let Some(&prefix) = point.first() else {
                return Err(ManagedObjectError::InvalidFieldCombination);
            };
            let valid_prefix = match key_compression_type {
                0x0000_0001 => prefix == 0x04,
                0x0000_0002 | 0x0000_0003 => matches!(prefix, 0x02 | 0x03),
                0x0000_0004 => matches!(prefix, 0x06 | 0x07),
                _ => true,
            };
            if !valid_prefix {
                return Err(ManagedObjectError::InvalidFieldCombination);
            }

            let field_bytes = curve_meta.map(|(_, bytes)| bytes).or_else(|| {
                effective_len
                    .and_then(|bits| usize::try_from(bits).ok())
                    .filter(|&bits| bits > 0)
                    .map(|bits| bits.div_ceil(8))
            });
            if let Some(fb) = field_bytes {
                let expected_len = match key_compression_type {
                    0x0000_0001 | 0x0000_0004 => 1 + 2 * fb,
                    0x0000_0002 | 0x0000_0003 => 1 + fb,
                    _ => point.len(),
                };
                if point.len() != expected_len {
                    return Err(ManagedObjectError::InvalidFieldCombination);
                }
            }
            Ok(())
        })
    })
}
