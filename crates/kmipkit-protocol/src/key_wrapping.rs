//! Typed KMIP 2.1 Key Wrapping metadata (§3.3, Tables 14–17).
#![allow(clippy::missing_errors_doc)] // Fallible constructors share the sanitized schema error documented on ManagedObjectError.

use kmipkit_ttlv::{Item, ItemType, Structure, StructureView, Value, ValueView};

use crate::ManagedObjectError;
use crate::UniqueIdentifier;
use crate::managed_object::{make_item, make_structure_item, rebuild_ordered_structure};

const KEY_WRAPPING_DATA: u32 = 0x0042_0046;
const KEY_WRAPPING_SPECIFICATION: u32 = 0x0042_0047;
const WRAPPING_METHOD: u32 = 0x0042_009E;
const ENCRYPTION_KEY_INFORMATION: u32 = 0x0042_0036;
const MAC_SIGNATURE_KEY_INFORMATION: u32 = 0x0042_004E;
const MAC_SIGNATURE: u32 = 0x0042_004D;
const IV_COUNTER_NONCE: u32 = 0x0042_003D;
const ATTRIBUTE_NAME: u32 = 0x0042_000A;
const ENCODING_OPTION: u32 = 0x0042_00A3;
const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
const CRYPTOGRAPHIC_PARAMETERS: u32 = 0x0042_002B;

/// Returns `true` when `raw` is a valid KMIP `Wrapping Method` enumeration code
/// (`0x0000_0001..=0x0000_0005` or vendor extension `0x8000_0000..=0x8FFF_FFFF`).
#[must_use]
pub const fn is_valid_wrapping_method(raw: u32) -> bool {
    matches!(raw, 0x0000_0001..=0x0000_0005 | 0x8000_0000..=0x8FFF_FFFF)
}

/// Returns `true` when `raw` is a valid KMIP `Encoding Option` enumeration code
/// (`0x0000_0001..=0x0000_0002` or vendor extension `0x8000_0000..=0x8FFF_FFFF`).
#[must_use]
pub const fn is_valid_encoding_option(raw: u32) -> bool {
    matches!(raw, 0x0000_0001..=0x0000_0002 | 0x8000_0000..=0x8FFF_FFFF)
}

/// Validates `Wrapping Method` coherence against key information and optional `MAC/Signature`
/// presence/length (`Some(len)` for `Key Wrapping Data`, `None` for `Key Wrapping Specification`).
pub fn validate_key_wrapping_by_method(
    wrapping_method: u32,
    has_encryption_key_info: bool,
    has_mac_signature_key_info: bool,
    mac_signature_len: Option<usize>,
) -> Result<(), ManagedObjectError> {
    if !is_valid_wrapping_method(wrapping_method) {
        return Err(ManagedObjectError::InvalidFieldCombination);
    }
    match wrapping_method {
        0x0000_0001 => {
            if !has_encryption_key_info || has_mac_signature_key_info {
                return Err(ManagedObjectError::InvalidFieldCombination);
            }
        }
        0x0000_0005 => {
            if !has_encryption_key_info {
                return Err(ManagedObjectError::InvalidFieldCombination);
            }
        }
        0x0000_0002 => {
            if has_encryption_key_info
                || !has_mac_signature_key_info
                || mac_signature_len.is_some_and(|len| len == 0)
            {
                return Err(ManagedObjectError::InvalidFieldCombination);
            }
        }
        0x0000_0003 | 0x0000_0004 => {
            if !has_encryption_key_info
                || !has_mac_signature_key_info
                || mac_signature_len.is_some_and(|len| len == 0)
            {
                return Err(ManagedObjectError::InvalidFieldCombination);
            }
        }
        _ => {
            if !has_encryption_key_info && !has_mac_signature_key_info {
                return Err(ManagedObjectError::InvalidFieldCombination);
            }
        }
    }
    Ok(())
}

/// Validates a `Key Wrapping Specification` Structure against method coherence rules.
pub fn validate_key_wrapping_specification_structure(
    spec: &StructureView<'_>,
) -> Result<(), crate::ProtocolError> {
    let mut wrapping_method = None;
    let mut has_enc = false;
    let mut has_mac = false;
    for child in spec.children() {
        match child.tag().raw() {
            WRAPPING_METHOD => {
                wrapping_method = child.with_value(|v| match v {
                    ValueView::Enumeration(raw) => Some(*raw),
                    _ => None,
                });
            }
            ENCRYPTION_KEY_INFORMATION => has_enc = true,
            MAC_SIGNATURE_KEY_INFORMATION => has_mac = true,
            _ => {}
        }
    }
    let Some(wm) = wrapping_method else {
        return Err(crate::ProtocolError::categorized(
            crate::ProtocolErrorKind::InvalidSchema,
            crate::ProtocolCauseCategory::InvalidValue,
        ));
    };
    validate_key_wrapping_by_method(wm, has_enc, has_mac, None).map_err(|_| {
        crate::ProtocolError::categorized(
            crate::ProtocolErrorKind::InvalidValue,
            crate::ProtocolCauseCategory::InvalidValue,
        )
    })
}

/// Returns `true` when `item_type` is permitted for `Unique Identifier` inside
/// `Encryption Key Information` or `MAC/Signature Key Information` for `version`.
#[must_use]
pub const fn is_valid_key_information_identifier_type_for_version(
    item_type: ItemType,
    version: crate::ProtocolVersion,
) -> bool {
    if version.major() >= 3 {
        matches!(
            item_type,
            ItemType::Identifier
                | ItemType::Reference
                | ItemType::NameReference
                | ItemType::Enumeration
                | ItemType::Integer
        )
    } else {
        matches!(
            item_type,
            ItemType::TextString | ItemType::Enumeration | ItemType::Integer
        )
    }
}

fn structure_item(
    raw: u32,
    fields: impl IntoIterator<Item = Item>,
) -> Result<Item, ManagedObjectError> {
    make_structure_item(raw, fields)
}

/// Encryption Key Information containing a required Unique Identifier.
pub struct EncryptionKeyInformation {
    item: Item,
}

impl EncryptionKeyInformation {
    /// Creates key information with a text Unique Identifier.
    pub fn try_new(unique_identifier: String) -> Result<Self, ManagedObjectError> {
        Self::try_from_unique_identifier(UniqueIdentifier::TextString(unique_identifier))
    }

    /// Creates key information with any KMIP Unique Identifier alternative.
    pub fn try_from_unique_identifier(
        unique_identifier: UniqueIdentifier,
    ) -> Result<Self, ManagedObjectError> {
        let item = structure_item(
            ENCRYPTION_KEY_INFORMATION,
            [unique_identifier_item(unique_identifier)?],
        )?;
        Ok(Self { item })
    }

    /// Reads a valid Encryption Key Information Structure losslessly.
    pub fn try_from_item(item: Item) -> Result<Self, ManagedObjectError> {
        validate_key_information(&item, ENCRYPTION_KEY_INFORMATION)?;
        Ok(Self { item })
    }

    /// Lends the Structure for callback-scoped inspection.
    pub fn with_raw<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Result<R, ManagedObjectError> {
        with_structure(&self.item, callback)
    }

    /// Adds optional Cryptographic Parameters after Unique Identifier.
    pub fn with_cryptographic_parameters(
        mut self,
        parameters: Structure,
    ) -> Result<Self, ManagedObjectError> {
        self.item =
            append_cryptographic_parameters(&self.item, ENCRYPTION_KEY_INFORMATION, parameters)?;
        Ok(self)
    }

    /// Adds typed Cryptographic Parameters after the Unique Identifier.
    pub fn with_typed_cryptographic_parameters(
        self,
        parameters: crate::CryptographicParameters,
    ) -> Result<Self, ManagedObjectError> {
        self.with_cryptographic_parameters(parameters.into_ttlv())
    }

    /// Consumes this value into its Structure Item.
    #[must_use]
    pub fn into_item(self) -> Item {
        self.item
    }
}

/// MAC/Signature Key Information containing a required Unique Identifier.
pub struct MacSignatureKeyInformation {
    item: Item,
}

impl MacSignatureKeyInformation {
    /// Creates key information with a text Unique Identifier.
    pub fn try_new(unique_identifier: String) -> Result<Self, ManagedObjectError> {
        Self::try_from_unique_identifier(UniqueIdentifier::TextString(unique_identifier))
    }

    /// Creates key information with any KMIP Unique Identifier alternative.
    pub fn try_from_unique_identifier(
        unique_identifier: UniqueIdentifier,
    ) -> Result<Self, ManagedObjectError> {
        Ok(Self {
            item: structure_item(
                MAC_SIGNATURE_KEY_INFORMATION,
                [unique_identifier_item(unique_identifier)?],
            )?,
        })
    }

    /// Reads a valid MAC/Signature Key Information Structure losslessly.
    pub fn try_from_item(item: Item) -> Result<Self, ManagedObjectError> {
        validate_key_information(&item, MAC_SIGNATURE_KEY_INFORMATION)?;
        Ok(Self { item })
    }

    /// Lends the Structure for callback-scoped inspection.
    pub fn with_raw<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Result<R, ManagedObjectError> {
        with_structure(&self.item, callback)
    }

    /// Adds optional Cryptographic Parameters after Unique Identifier.
    pub fn with_cryptographic_parameters(
        mut self,
        parameters: Structure,
    ) -> Result<Self, ManagedObjectError> {
        self.item =
            append_cryptographic_parameters(&self.item, MAC_SIGNATURE_KEY_INFORMATION, parameters)?;
        Ok(self)
    }

    /// Adds typed Cryptographic Parameters after the Unique Identifier.
    pub fn with_typed_cryptographic_parameters(
        self,
        parameters: crate::CryptographicParameters,
    ) -> Result<Self, ManagedObjectError> {
        self.with_cryptographic_parameters(parameters.into_ttlv())
    }

    /// Consumes this value into its Structure Item.
    #[must_use]
    pub fn into_item(self) -> Item {
        self.item
    }
}

/// Typed Key Wrapping Data builder; it carries metadata and performs no cryptography.
pub struct KeyWrappingData {
    wrapping_method: u32,
    encryption_key_information: Option<EncryptionKeyInformation>,
    mac_signature_key_information: Option<MacSignatureKeyInformation>,
    mac_signature: Option<Vec<u8>>,
    iv_counter_nonce: Option<Vec<u8>>,
    encoding_option: Option<u32>,
    raw_item: Option<Item>,
}

impl KeyWrappingData {
    /// Starts Key Wrapping Data with its required, open Wrapping Method value.
    pub fn try_new(wrapping_method: u32) -> Result<Self, ManagedObjectError> {
        Ok(Self {
            wrapping_method,
            encryption_key_information: None,
            mac_signature_key_information: None,
            mac_signature: None,
            iv_counter_nonce: None,
            encoding_option: None,
            raw_item: None,
        })
    }

    /// Reads Key Wrapping Data and retains unknown members, repeats, and order.
    pub fn try_from_item(item: Item) -> Result<Self, ManagedObjectError> {
        let wrapping_method = Self::validate_item(&item)?;
        Ok(Self {
            wrapping_method,
            encryption_key_information: None,
            mac_signature_key_information: None,
            mac_signature: None,
            iv_counter_nonce: None,
            encoding_option: None,
            raw_item: Some(item),
        })
    }

    pub(crate) fn validate_item(item: &Item) -> Result<u32, ManagedObjectError> {
        Self::validate_item_for_version(item, None)
    }

    pub(crate) fn validate_item_for_version(
        item: &Item,
        version: Option<crate::ProtocolVersion>,
    ) -> Result<u32, ManagedObjectError> {
        if item.tag().raw() != KEY_WRAPPING_DATA || item.item_type() != ItemType::Structure {
            return Err(ManagedObjectError::InvalidStructure);
        }
        let mut present = [false; 6];
        let mut last_position = None;
        let mut wrapping_method = None;
        let mut mac_signature_len = 0_usize;
        item.with_value(|value| {
            let ValueView::Structure(structure) = value else {
                return Err(ManagedObjectError::InvalidStructure); // COVERAGE-EXCLUDE: ItemType::Structure guarantees this ValueView variant.
            };
            for child in structure.children() {
                let (position, expected) = match child.tag().raw() {
                    WRAPPING_METHOD => (0, ItemType::Enumeration),
                    ENCRYPTION_KEY_INFORMATION => (1, ItemType::Structure),
                    MAC_SIGNATURE_KEY_INFORMATION => (2, ItemType::Structure),
                    MAC_SIGNATURE => (3, ItemType::ByteString),
                    IV_COUNTER_NONCE => (4, ItemType::ByteString),
                    ENCODING_OPTION => (5, ItemType::Enumeration),
                    _ => continue,
                };
                if present[position] {
                    return Err(ManagedObjectError::DuplicateField);
                }
                if last_position.is_some_and(|last| position < last) {
                    return Err(ManagedObjectError::IncorrectFieldOrder);
                }
                if child.item_type() != expected {
                    return Err(ManagedObjectError::IncorrectFieldType);
                }
                if position == 0 {
                    let method = child.with_value(|value| match value {
                        ValueView::Enumeration(raw) => Some(*raw),
                        _ => None, // COVERAGE-EXCLUDE: ItemType::Enumeration guarantees this ValueView variant.
                    });
                    if method.is_some_and(|raw| !is_valid_wrapping_method(raw)) {
                        return Err(ManagedObjectError::InvalidFieldCombination);
                    }
                    wrapping_method = method;
                }
                if position == 1 {
                    validate_key_information_for_version(
                        child,
                        ENCRYPTION_KEY_INFORMATION,
                        version,
                    )?;
                }
                if position == 2 {
                    validate_key_information_for_version(
                        child,
                        MAC_SIGNATURE_KEY_INFORMATION,
                        version,
                    )?;
                }
                if position == 3 {
                    mac_signature_len = child.with_value(|value| match value {
                        ValueView::ByteString(bytes) => bytes.len(),
                        _ => 0,
                    });
                }
                if position == 5 {
                    let encoding = child.with_value(|value| match value {
                        ValueView::Enumeration(raw) => Some(*raw),
                        _ => None, // COVERAGE-EXCLUDE: ItemType::Enumeration guarantees this ValueView variant.
                    });
                    if encoding.is_some_and(|raw| !is_valid_encoding_option(raw)) {
                        return Err(ManagedObjectError::InvalidFieldCombination);
                    }
                }
                present[position] = true;
                last_position = Some(position);
            }
            if present[0] {
                Ok(())
            } else {
                Err(ManagedObjectError::MissingRequiredField)
            }
        })?;
        let wm = wrapping_method.ok_or(ManagedObjectError::IncorrectFieldType)?;
        validate_key_wrapping_by_method(
            wm,
            present[1],
            present[2],
            Some(if present[3] { mac_signature_len } else { 0 }),
        )?;
        Ok(wm)
    }

    /// Lends the current structure for callback-scoped inspection.
    ///
    /// Builders are inspectable before completion; final conversion still
    /// validates the required key-information fields.
    pub fn with_raw<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Result<R, ManagedObjectError> {
        let item = self.snapshot_item()?;
        with_structure(&item, callback)
    }

    /// Sets Encryption Key Information.
    #[must_use]
    pub fn with_encryption_key_information(mut self, value: EncryptionKeyInformation) -> Self {
        self.encryption_key_information = Some(value);
        self
    }
    /// Sets MAC/Signature Key Information.
    #[must_use]
    pub fn with_mac_signature_key_information(mut self, value: MacSignatureKeyInformation) -> Self {
        self.mac_signature_key_information = Some(value);
        self
    }
    /// Sets MAC/Signature bytes without interpreting or computing them.
    #[must_use]
    pub fn with_mac_signature(mut self, value: Vec<u8>) -> Self {
        self.mac_signature = Some(value);
        self
    }
    /// Sets IV/Counter/Nonce bytes.
    #[must_use]
    pub fn with_iv_counter_nonce(mut self, value: Vec<u8>) -> Self {
        self.iv_counter_nonce = Some(value);
        self
    }
    /// Sets the open Encoding Option value.
    #[must_use]
    pub fn with_encoding_option(mut self, value: u32) -> Self {
        self.encoding_option = Some(value);
        self
    }

    /// Consumes the builder into a source-ordered Key Wrapping Data Item.
    ///
    /// # Errors
    /// Returns a sanitized model error if local TTLV nesting limits are exceeded.
    pub fn into_item(self) -> Result<Item, ManagedObjectError> {
        self.try_into_item()
    }

    /// Consumes the builder into a source-ordered Key Wrapping Data Item.
    pub(crate) fn try_into_item(self) -> Result<Item, ManagedObjectError> {
        if self.raw_item.is_some() {
            let item = self.snapshot_item()?;
            Self::validate_item(&item)?;
            return Ok(item);
        }
        if self.encryption_key_information.is_none() && self.mac_signature_key_information.is_none()
        {
            return Err(ManagedObjectError::InvalidFieldCombination);
        }
        let mut fields = vec![make_item(
            WRAPPING_METHOD,
            Value::enumeration(self.wrapping_method),
        )?];
        if let Some(value) = self.encryption_key_information {
            fields.push(value.into_item());
        }
        if let Some(value) = self.mac_signature_key_information {
            fields.push(value.into_item());
        }
        if let Some(value) = self.mac_signature {
            fields.push(make_item(MAC_SIGNATURE, Value::byte_string(value))?);
        }
        if let Some(value) = self.iv_counter_nonce {
            fields.push(make_item(IV_COUNTER_NONCE, Value::byte_string(value))?);
        }
        if let Some(value) = self.encoding_option {
            fields.push(make_item(ENCODING_OPTION, Value::enumeration(value))?);
        }
        structure_item(KEY_WRAPPING_DATA, fields)
    }

    pub(crate) fn snapshot_item(&self) -> Result<Item, ManagedObjectError> {
        if let Some(source) = &self.raw_item {
            let mut replacements = Vec::new();
            if let Some(value) = &self.encryption_key_information {
                replacements.push(value.item.try_clone().map_err(ManagedObjectError::from)?);
            }
            if let Some(value) = &self.mac_signature_key_information {
                replacements.push(value.item.try_clone().map_err(ManagedObjectError::from)?);
            }
            if let Some(value) = &self.mac_signature {
                replacements.push(make_item(MAC_SIGNATURE, Value::byte_string(value.clone()))?);
            }
            if let Some(value) = &self.iv_counter_nonce {
                replacements.push(make_item(
                    IV_COUNTER_NONCE,
                    Value::byte_string(value.clone()),
                )?);
            }
            if let Some(value) = self.encoding_option {
                replacements.push(make_item(ENCODING_OPTION, Value::enumeration(value))?);
            }
            return rebuild_ordered_structure(
                source,
                &[
                    WRAPPING_METHOD,
                    ENCRYPTION_KEY_INFORMATION,
                    MAC_SIGNATURE_KEY_INFORMATION,
                    MAC_SIGNATURE,
                    IV_COUNTER_NONCE,
                    ENCODING_OPTION,
                ],
                replacements,
            );
        }

        let mut fields = vec![make_item(
            WRAPPING_METHOD,
            Value::enumeration(self.wrapping_method),
        )?];
        if let Some(value) = &self.encryption_key_information {
            fields.push(value.item.try_clone().map_err(ManagedObjectError::from)?);
        }
        if let Some(value) = &self.mac_signature_key_information {
            fields.push(value.item.try_clone().map_err(ManagedObjectError::from)?);
        }
        if let Some(value) = &self.mac_signature {
            fields.push(make_item(MAC_SIGNATURE, Value::byte_string(value.clone()))?);
        }
        if let Some(value) = &self.iv_counter_nonce {
            fields.push(make_item(
                IV_COUNTER_NONCE,
                Value::byte_string(value.clone()),
            )?);
        }
        if let Some(value) = self.encoding_option {
            fields.push(make_item(ENCODING_OPTION, Value::enumeration(value))?);
        }
        structure_item(KEY_WRAPPING_DATA, fields)
    }
}

fn validate_key_information(item: &Item, expected_tag: u32) -> Result<(), ManagedObjectError> {
    validate_key_information_for_version(item, expected_tag, None)
}

fn validate_key_information_for_version(
    item: &Item,
    expected_tag: u32,
    version: Option<crate::ProtocolVersion>,
) -> Result<(), ManagedObjectError> {
    if item.tag().raw() != expected_tag || item.item_type() != ItemType::Structure {
        return Err(ManagedObjectError::InvalidStructure);
    }
    item.with_value(|value| {
        let ValueView::Structure(structure) = value else {
            return Err(ManagedObjectError::InvalidStructure);
        };
        let mut identifier = false;
        let mut parameters = false;
        let mut last = None;
        for child in structure.children() {
            let position = match child.tag().raw() {
                UNIQUE_IDENTIFIER => 0,
                CRYPTOGRAPHIC_PARAMETERS => 1,
                _ => continue,
            };
            if (position == 0 && identifier) || (position == 1 && parameters) {
                return Err(ManagedObjectError::DuplicateField);
            }
            if last.is_some_and(|previous| position < previous) {
                return Err(ManagedObjectError::IncorrectFieldOrder);
            }
            if position == 0 {
                let valid_type = match version {
                    Some(v) => {
                        is_valid_key_information_identifier_type_for_version(child.item_type(), v)
                    }
                    None => key_information_identifier_type(child.item_type()),
                };
                if !valid_type {
                    return Err(ManagedObjectError::IncorrectFieldType);
                }
                identifier = true;
            } else {
                if child.item_type() != ItemType::Structure {
                    return Err(ManagedObjectError::IncorrectFieldType);
                }
                child.with_value(|v| match v {
                    ValueView::Structure(params) => {
                        crate::cryptographic_parameters::validate_cryptographic_parameters_for_opt_version(
                            &params, version,
                        )
                        .map_err(|_| ManagedObjectError::InvalidFieldCombination)
                    }
                    _ => Err(ManagedObjectError::IncorrectFieldType),
                })?;
                parameters = true;
            }
            last = Some(position);
        }
        if identifier {
            Ok(())
        } else {
            Err(ManagedObjectError::MissingRequiredField)
        }
    })
}

fn append_cryptographic_parameters(
    item: &Item,
    information_tag: u32,
    parameters: Structure,
) -> Result<Item, ManagedObjectError> {
    let mut fields = item
        .with_value(|value| match value {
            ValueView::Structure(structure) => structure
                .children()
                .iter()
                .map(Item::try_clone)
                .collect::<Result<Vec<_>, _>>(),
            _ => Ok(Vec::new()),
        })
        .map_err(ManagedObjectError::from)?;
    fields.push(make_item(
        CRYPTOGRAPHIC_PARAMETERS,
        Value::structure(parameters),
    )?);
    structure_item(information_tag, fields)
}

/// Key Information identifiers are Text String in KMIP 2.x (§2.1.5) and
/// Reference, Name Reference, Enumeration or Integer in KMIP 3.0 (§3.3).
const fn key_information_identifier_type(item_type: ItemType) -> bool {
    matches!(
        item_type,
        ItemType::TextString
            | ItemType::Enumeration
            | ItemType::Integer
            | ItemType::Identifier
            | ItemType::Reference
            | ItemType::NameReference
    )
}

fn unique_identifier_item(value: UniqueIdentifier) -> Result<Item, ManagedObjectError> {
    if matches!(value, UniqueIdentifier::Identifier(_)) {
        return Err(ManagedObjectError::IncorrectFieldType);
    }
    make_item(UNIQUE_IDENTIFIER, value.into_value())
}

fn with_structure<R>(
    item: &Item,
    callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
) -> Result<R, ManagedObjectError> {
    item.with_value(|value| match value {
        ValueView::Structure(structure) => Ok(callback(structure)),
        _ => Err(ManagedObjectError::InvalidStructure), // COVERAGE-EXCLUDE: callers validate or construct the expected Structure tag and type.
    })
}

/// Typed KMIP Key Wrapping Specification (§7.18, Table 370).
///
/// Requires `Wrapping Method` and at least one of `Encryption Key Information`
/// or `MAC/Signature Key Information`.
pub struct KeyWrappingSpecification {
    wrapping_method: u32,
    encryption_key_information: Option<EncryptionKeyInformation>,
    mac_signature_key_information: Option<MacSignatureKeyInformation>,
    attribute_names: Vec<String>,
    encoding_option: Option<u32>,
}

impl KeyWrappingSpecification {
    /// Begins constructing a Key Wrapping Specification for an open Wrapping Method code.
    #[must_use]
    pub const fn new(wrapping_method: u32) -> Self {
        Self {
            wrapping_method,
            encryption_key_information: None,
            mac_signature_key_information: None,
            attribute_names: Vec::new(),
            encoding_option: None,
        }
    }

    /// Sets Encryption Key Information (required if MAC/Signature Key Information is absent).
    #[must_use]
    pub fn with_encryption_key_information(mut self, value: EncryptionKeyInformation) -> Self {
        self.encryption_key_information = Some(value);
        self
    }

    /// Sets MAC/Signature Key Information (required if Encryption Key Information is absent).
    #[must_use]
    pub fn with_mac_signature_key_information(mut self, value: MacSignatureKeyInformation) -> Self {
        self.mac_signature_key_information = Some(value);
        self
    }

    /// Appends one Attribute Name to include inside the wrapped key value.
    #[must_use]
    pub fn with_attribute_name(mut self, name: impl Into<String>) -> Self {
        self.attribute_names.push(name.into());
        self
    }

    /// Sets the optional Encoding Option enumeration value.
    #[must_use]
    pub const fn with_encoding_option(mut self, encoding_option: u32) -> Self {
        self.encoding_option = Some(encoding_option);
        self
    }

    /// Encodes the specification into its ordered TTLV Structure body.
    pub fn into_ttlv(self) -> Result<Structure, ManagedObjectError> {
        validate_key_wrapping_by_method(
            self.wrapping_method,
            self.encryption_key_information.is_some(),
            self.mac_signature_key_information.is_some(),
            None,
        )?;
        let mut fields = Structure::new();
        fields
            .try_push(make_item(
                WRAPPING_METHOD,
                Value::enumeration(self.wrapping_method),
            )?)
            .map_err(ManagedObjectError::from)?;
        if let Some(info) = self.encryption_key_information {
            fields
                .try_push(info.into_item())
                .map_err(ManagedObjectError::from)?;
        }
        if let Some(info) = self.mac_signature_key_information {
            fields
                .try_push(info.into_item())
                .map_err(ManagedObjectError::from)?;
        }
        for name in self.attribute_names {
            fields
                .try_push(make_item(ATTRIBUTE_NAME, Value::text_string(name))?)
                .map_err(ManagedObjectError::from)?;
        }
        if let Some(option) = self.encoding_option {
            fields
                .try_push(make_item(ENCODING_OPTION, Value::enumeration(option))?)
                .map_err(ManagedObjectError::from)?;
        }
        Ok(fields)
    }

    /// Encodes the specification as a tagged `Key Wrapping Specification` TTLV Item.
    pub fn into_item(self) -> Result<Item, ManagedObjectError> {
        let structure = self.into_ttlv()?;
        make_item(KEY_WRAPPING_SPECIFICATION, Value::structure(structure))
    }
}
