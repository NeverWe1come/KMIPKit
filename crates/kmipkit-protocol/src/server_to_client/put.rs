//! Typed KMIP 2.1 Server-to-Client Put request and response payloads (§6.2.3, Tables 342, 343, 346).

use std::{error::Error, fmt};

use kmipkit_ttlv::{Item, ItemType, Structure, ValueView};

use crate::{
    ManagedObject, ObjectType, ProtocolError, ProtocolVersion, RequestBatchItemView,
    UniqueIdentifier,
};

/// The KMIP operation code for Put (`0x0000_001C`).
pub const PUT_OPERATION: u32 = 0x0000_001C;
const PUT_FUNCTION: u32 = 0x0042_0070;
const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
const REPLACED_UNIQUE_IDENTIFIER: u32 = 0x0042_0076;
const ATTRIBUTES: u32 = 0x0042_0125;

const ENUMERATION_EXTENSION_MIN: u32 = 0x8000_0000;
const ENUMERATION_EXTENSION_MAX: u32 = 0x8FFF_FFFF;

/// An open KMIP Put Function enumeration value (§11.41, Table 473).
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct PutFunction(u32);

impl PutFunction {
    /// New object (`0x0000_0001`).
    pub const NEW: Self = Self(1);
    /// Replacement object (`0x0000_0002`).
    pub const REPLACE: Self = Self(2);

    /// Constructs a Put Function from an arbitrary unsigned 32-bit integer.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw unsigned 32-bit integer.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Returns true if this value is an assigned standard Put Function.
    #[must_use]
    pub const fn is_known(self) -> bool {
        matches!(self.0, 1 | 2)
    }

    /// Returns true if this value is in the extension range.
    #[must_use]
    pub const fn is_extension(self) -> bool {
        self.0 >= ENUMERATION_EXTENSION_MIN && self.0 <= ENUMERATION_EXTENSION_MAX
    }

    /// Returns the normative wire name for known values.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self.0 {
            1 => "New",
            2 => "Replace",
            _ => "Unknown",
        }
    }
}

impl fmt::Debug for PutFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PutFunction({}: {})", self.0, self.wire_name())
    }
}

impl fmt::Display for PutFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.wire_name())
    }
}

/// A server-to-client Put request (§6.2.3).
#[derive(Debug)]
pub struct ServerPutRequest {
    put_function: PutFunction,
    unique_identifier: String,
    unique_identifier_value: Option<UniqueIdentifier>,
    replaced_unique_identifier: Option<String>,
    replaced_unique_identifier_value: Option<UniqueIdentifier>,
    replaced_identifier_type: ItemType,
    object_item: Item,
    attributes: Option<Structure>,
}

fn uid_text_or_empty(uid: &UniqueIdentifier) -> String {
    match uid {
        UniqueIdentifier::TextString(s)
        | UniqueIdentifier::Identifier(s)
        | UniqueIdentifier::Reference(s)
        | UniqueIdentifier::NameReference(s) => s.clone(),
        _ => String::new(),
    }
}

pub(crate) fn validate_s2c_uid_for_version(
    uid: &UniqueIdentifier,
    version: ProtocolVersion,
) -> Result<(), &'static str> {
    let valid_type = if version.major() >= 3 {
        matches!(
            uid,
            UniqueIdentifier::Identifier(_)
                | UniqueIdentifier::Reference(_)
                | UniqueIdentifier::NameReference(_)
                | UniqueIdentifier::Enumeration(_)
                | UniqueIdentifier::Integer(_)
        )
    } else {
        matches!(
            uid,
            UniqueIdentifier::TextString(_)
                | UniqueIdentifier::Enumeration(_)
                | UniqueIdentifier::Integer(_)
        )
    };
    if !valid_type {
        return Err("Unique Identifier encoding is invalid for KMIP version");
    }
    if uid.as_text().is_some_and(str::is_empty) {
        return Err("Unique Identifier cannot be empty");
    }
    Ok(())
}

impl ServerPutRequest {
    /// Creates a new Server Put request.
    #[must_use]
    pub const fn new(
        put_function: PutFunction,
        unique_identifier: String,
        replaced_unique_identifier: Option<String>,
        object_item: Item,
        attributes: Option<Structure>,
    ) -> Self {
        Self {
            put_function,
            unique_identifier,
            unique_identifier_value: None,
            replaced_unique_identifier,
            replaced_unique_identifier_value: None,
            replaced_identifier_type: ItemType::TextString,
            object_item,
            attributes,
        }
    }

    /// Creates a typed Server Put request from a [`ManagedObject`] and optional
    /// [`AttributeSet`](crate::AttributeSet) without constructing raw TTLV items.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if building the attributes structure fails.
    pub fn from_managed_object(
        put_function: PutFunction,
        unique_identifier: UniqueIdentifier,
        replaced_unique_identifier: Option<UniqueIdentifier>,
        object: ManagedObject,
        attributes: Option<crate::AttributeSet>,
    ) -> Result<Self, ProtocolError> {
        let attrs_struct = match attributes {
            Some(attr_set) => {
                let mut st = Structure::new();
                for item in attr_set.into_items() {
                    st.try_push(item).map_err(|e| {
                        ProtocolError::new(
                            crate::ProtocolErrorKind::InvalidValue,
                            crate::ProtocolCauseCategory::InvalidValue,
                            e,
                        )
                    })?;
                }
                Some(st)
            }
            None => None,
        };
        let mut req = Self::new(
            put_function,
            uid_text_or_empty(&unique_identifier),
            None,
            object.into_item(),
            attrs_struct,
        )
        .with_unique_identifier_value(unique_identifier);
        if let Some(replaced) = replaced_unique_identifier {
            req = req.with_replaced_unique_identifier_value(replaced);
        }
        Ok(req)
    }

    /// Sets the explicit typed `Unique Identifier` (preserving KMIP 3.0 `Identifier` /
    /// `Reference` / `Name Reference` or indirect forms).
    #[must_use]
    pub fn with_unique_identifier_value(mut self, value: UniqueIdentifier) -> Self {
        let text = uid_text_or_empty(&value);
        if !text.is_empty() {
            self.unique_identifier = text;
        }
        self.unique_identifier_value = Some(value);
        self
    }

    /// Sets the explicit typed `Replaced Unique Identifier` (preserving KMIP 3.0
    /// `Identifier` / `Reference` / `Name Reference` or indirect forms).
    #[must_use]
    pub fn with_replaced_unique_identifier_value(mut self, value: UniqueIdentifier) -> Self {
        self.replaced_identifier_type = match &value {
            UniqueIdentifier::Identifier(_) => ItemType::Identifier,
            UniqueIdentifier::Reference(_) => ItemType::Reference,
            UniqueIdentifier::NameReference(_) => ItemType::NameReference,
            UniqueIdentifier::Enumeration(_) => ItemType::Enumeration,
            UniqueIdentifier::Integer(_) => ItemType::Integer,
            UniqueIdentifier::TextString(_) => ItemType::TextString,
        };
        let text = uid_text_or_empty(&value);
        self.replaced_unique_identifier = if text.is_empty() { None } else { Some(text) };
        self.replaced_unique_identifier_value = Some(value);
        self
    }

    /// Returns the explicit typed `Unique Identifier`, if supplied or parsed.
    #[must_use]
    pub const fn unique_identifier_value(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier_value.as_ref()
    }

    /// Returns the indicated Put Function.
    #[must_use]
    pub const fn put_function(&self) -> PutFunction {
        self.put_function
    }

    /// Returns the Unique Identifier of the object being pushed.
    #[must_use]
    pub fn unique_identifier(&self) -> &str {
        &self.unique_identifier
    }

    /// Encodes the Put request payload for `version` (§6.2.3), validating the
    /// Managed Object, Attributes, and Unique Identifiers against `version`.
    ///
    /// # Errors
    ///
    /// Returns a `ProtocolError` if any field is invalid for `version` or TTLV
    /// structure construction fails.
    pub fn to_ttlv_payload_for_version(
        &self,
        version: ProtocolVersion,
    ) -> Result<Structure, ProtocolError> {
        let invalid = |msg: &'static str| {
            ProtocolError::new(
                crate::ProtocolErrorKind::InvalidSchema,
                crate::ProtocolCauseCategory::InvalidValue,
                std::io::Error::new(std::io::ErrorKind::InvalidInput, msg),
            )
        };
        if self.unique_identifier_value.is_none() && self.unique_identifier.is_empty() {
            return Err(invalid("Put request requires non-empty Unique Identifier"));
        }
        if !self.put_function.is_known() && !self.put_function.is_extension() {
            return Err(invalid("Put Function is invalid"));
        }
        if self.put_function == PutFunction::REPLACE
            && self.replaced_unique_identifier.is_none()
            && self.replaced_unique_identifier_value.is_none()
        {
            return Err(invalid(
                "Put Function Replace requires Replaced Unique Identifier",
            ));
        }
        let object_type = put_object_type(self.object_item.tag().raw(), version)
            .ok_or_else(|| invalid("Put Managed Object type is not supported for version"))?;
        ManagedObject::validate_item_for_version(object_type, &self.object_item, version)
            .map_err(|_| invalid("Put Managed Object violates KMIP schema constraints"))?;

        let uid = if let Some(explicit) = &self.unique_identifier_value {
            validate_s2c_uid_for_version(explicit, version).map_err(invalid)?;
            explicit.clone()
        } else if version.major() >= 3 {
            UniqueIdentifier::Identifier(self.unique_identifier.clone())
        } else {
            UniqueIdentifier::TextString(self.unique_identifier.clone())
        };
        let mut structure = Structure::new();
        structure
            .try_push(crate::asynchronous::item(
                UNIQUE_IDENTIFIER,
                uid.into_value(),
            )?)
            .map_err(|e| {
                ProtocolError::new(
                    crate::ProtocolErrorKind::InvalidValue,
                    crate::ProtocolCauseCategory::InvalidValue,
                    e,
                )
            })?;
        structure
            .try_push(crate::asynchronous::item(
                PUT_FUNCTION,
                kmipkit_ttlv::Value::enumeration(self.put_function.raw()),
            )?)
            .map_err(|e| {
                ProtocolError::new(
                    crate::ProtocolErrorKind::InvalidValue,
                    crate::ProtocolCauseCategory::InvalidValue,
                    e,
                )
            })?;
        if let Some(explicit_replaced) = &self.replaced_unique_identifier_value {
            validate_s2c_uid_for_version(explicit_replaced, version).map_err(invalid)?;
            structure
                .try_push(crate::asynchronous::item(
                    REPLACED_UNIQUE_IDENTIFIER,
                    explicit_replaced.clone().into_value(),
                )?)
                .map_err(|e| {
                    ProtocolError::new(
                        crate::ProtocolErrorKind::InvalidValue,
                        crate::ProtocolCauseCategory::InvalidValue,
                        e,
                    )
                })?;
        } else if let Some(replaced) = &self.replaced_unique_identifier {
            if replaced.is_empty() {
                return Err(invalid("Replaced Unique Identifier cannot be empty"));
            }
            let replaced_uid = if version.major() >= 3 {
                match self.replaced_identifier_type {
                    ItemType::Reference => UniqueIdentifier::Reference(replaced.clone()),
                    ItemType::NameReference => UniqueIdentifier::NameReference(replaced.clone()),
                    _ => UniqueIdentifier::Identifier(replaced.clone()),
                }
            } else {
                if matches!(
                    self.replaced_identifier_type,
                    ItemType::Identifier | ItemType::Reference | ItemType::NameReference
                ) {
                    return Err(invalid(
                        "KMIP 3.0 Replaced Unique Identifier encoding is invalid for KMIP 2.x",
                    ));
                }
                UniqueIdentifier::TextString(replaced.clone())
            };
            structure
                .try_push(crate::asynchronous::item(
                    REPLACED_UNIQUE_IDENTIFIER,
                    replaced_uid.into_value(),
                )?)
                .map_err(|e| {
                    ProtocolError::new(
                        crate::ProtocolErrorKind::InvalidValue,
                        crate::ProtocolCauseCategory::InvalidValue,
                        e,
                    )
                })?;
        }
        if let Some(attributes) = &self.attributes {
            if !crate::attribute::validate_attributes_structure_for_version(
                &attributes.view(),
                version,
            ) {
                return Err(invalid("Put Attributes violate version constraints"));
            }
            let cloned = crate::attribute::clone_structure(&attributes.view())?;
            structure
                .try_push(crate::asynchronous::item(
                    ATTRIBUTES,
                    kmipkit_ttlv::Value::structure(cloned),
                )?)
                .map_err(|e| {
                    ProtocolError::new(
                        crate::ProtocolErrorKind::InvalidValue,
                        crate::ProtocolCauseCategory::InvalidValue,
                        e,
                    )
                })?;
        }
        let cloned_obj = self.object_item.try_clone().map_err(|e| {
            ProtocolError::new(
                crate::ProtocolErrorKind::InvalidValue,
                crate::ProtocolCauseCategory::InvalidValue,
                e,
            )
        })?;
        structure.try_push(cloned_obj).map_err(|e| {
            ProtocolError::new(
                crate::ProtocolErrorKind::InvalidValue,
                crate::ProtocolCauseCategory::InvalidValue,
                e,
            )
        })?;
        Ok(structure)
    }

    /// Returns the Replaced Unique Identifier if Put Function is Replace.
    #[must_use]
    pub fn replaced_unique_identifier(&self) -> Option<&str> {
        self.replaced_unique_identifier.as_deref()
    }

    /// Returns the exact wire representation of the identifier being replaced.
    #[must_use]
    pub fn replaced_unique_identifier_value(&self) -> Option<UniqueIdentifier> {
        if let Some(explicit) = &self.replaced_unique_identifier_value {
            return Some(explicit.clone());
        }
        let value = self.replaced_unique_identifier.clone()?;
        Some(match self.replaced_identifier_type {
            ItemType::Reference => UniqueIdentifier::Reference(value),
            ItemType::NameReference => UniqueIdentifier::NameReference(value),
            ItemType::Identifier => UniqueIdentifier::Identifier(value),
            _ => UniqueIdentifier::TextString(value),
        })
    }

    /// Returns a borrowed reference to the explicit typed Replaced Unique
    /// Identifier when present without cloning.
    #[must_use]
    pub const fn replaced_unique_identifier_value_ref(&self) -> Option<&UniqueIdentifier> {
        self.replaced_unique_identifier_value.as_ref()
    }

    /// Returns the Managed Object item being pushed to the client.
    #[must_use]
    pub const fn object_item(&self) -> &Item {
        &self.object_item
    }

    /// Returns optional additional attributes pushed with the object.
    #[must_use]
    pub const fn attributes(&self) -> Option<&Structure> {
        self.attributes.as_ref()
    }

    /// Computes the effective Put Function per OASIS KMIP 2.1 §6.2.3:
    /// "In case the object with the Replaced Unique Identifier does not exist at
    /// the client, the client SHALL interpret this as if the Put Function contained
    /// the value New."
    #[must_use]
    pub fn effective_put_function(&self, replaced_object_exists_locally: bool) -> PutFunction {
        if self.put_function == PutFunction::REPLACE && !replaced_object_exists_locally {
            PutFunction::NEW
        } else {
            self.put_function
        }
    }

    /// Parses a server-to-client Put request from a request batch item.
    ///
    /// # Errors
    ///
    /// Returns `ServerPutError` if required fields are missing or payload is malformed.
    pub fn try_from_request_item(item: RequestBatchItemView<'_>) -> Result<Self, ServerPutError> {
        if item.operation() != Some(PUT_OPERATION) {
            return Err(ServerPutError::UnexpectedOperation);
        }

        let version = item.protocol_version();
        item.with_request_payload(|payload| {
            let mut put_function = None;
            let mut unique_identifier = None;
            let mut unique_identifier_value = None;
            let mut replaced_unique_identifier = None;
            let mut replaced_unique_identifier_value = None;
            let mut object_item = None;
            let mut attributes = None;
            for field in payload.children() {
                if version.major() < 3 && crate::attribute::item_contains_v3_only_type(field) {
                    return Err(ServerPutError::MalformedPayload);
                }
                match field.tag().raw() {
                    PUT_FUNCTION if put_function.is_none() => {
                        put_function = Some(field.with_value(|value| match value {
                            ValueView::Enumeration(raw)
                                if PutFunction::from_raw(*raw).is_known() =>
                            {
                                Ok(PutFunction::from_raw(*raw))
                            }
                            _ => Err(ServerPutError::MalformedPayload),
                        })?);
                    }
                    UNIQUE_IDENTIFIER if unique_identifier_value.is_none() => {
                        let uid = UniqueIdentifier::from_item(field)
                            .ok_or(ServerPutError::MalformedPayload)?;
                        validate_s2c_uid_for_version(&uid, version)
                            .map_err(|_| ServerPutError::MalformedPayload)?;
                        unique_identifier = Some(uid_text_or_empty(&uid));
                        unique_identifier_value = Some(uid);
                    }
                    REPLACED_UNIQUE_IDENTIFIER if replaced_unique_identifier_value.is_none() => {
                        let uid = UniqueIdentifier::from_item(field)
                            .ok_or(ServerPutError::MalformedPayload)?;
                        validate_s2c_uid_for_version(&uid, version)
                            .map_err(|_| ServerPutError::MalformedPayload)?;
                        replaced_unique_identifier =
                            Some((uid_text_or_empty(&uid), field.item_type()));
                        replaced_unique_identifier_value = Some(uid);
                    }
                    ATTRIBUTES if attributes.is_none() => {
                        let st = field
                            .as_structure()
                            .ok_or(ServerPutError::MalformedPayload)?;
                        if !crate::attribute::validate_attributes_structure_for_version(
                            &st, version,
                        ) {
                            return Err(ServerPutError::MalformedPayload);
                        }
                        attributes = Some(
                            st.try_clone()
                                .map_err(|_| ServerPutError::MalformedPayload)?,
                        );
                    }
                    tag if object_item.is_none() => {
                        let object_type = put_object_type(tag, version)
                            .ok_or(ServerPutError::MalformedPayload)?;
                        crate::ManagedObject::validate_item_for_version(
                            object_type,
                            field,
                            version,
                        )
                        .map_err(|_| ServerPutError::MalformedPayload)?;
                        let object = field
                            .try_clone()
                            .map_err(|_| ServerPutError::MalformedPayload)?;
                        object_item = Some(
                            ManagedObject::try_from_item(object_type, object)
                                .map_err(|_| ServerPutError::MalformedPayload)?
                                .into_item(),
                        );
                    }
                    _ => return Err(ServerPutError::MalformedPayload),
                }
            }
            let unique_identifier =
                unique_identifier.ok_or(ServerPutError::MissingUniqueIdentifier)?;
            let put_function = put_function.ok_or(ServerPutError::MalformedPayload)?;
            if put_function == PutFunction::REPLACE && replaced_unique_identifier.is_none() {
                return Err(ServerPutError::MissingReplacedUniqueIdentifier);
            }
            if put_function == PutFunction::NEW && replaced_unique_identifier.is_some() {
                return Err(ServerPutError::MalformedPayload);
            }
            let (replaced_unique_identifier, replaced_identifier_type) =
                match replaced_unique_identifier {
                    Some((text, kind)) => (Some(text), kind),
                    None => (None, ItemType::TextString),
                };
            Ok(Self {
                put_function,
                unique_identifier,
                unique_identifier_value,
                replaced_unique_identifier,
                replaced_unique_identifier_value,
                replaced_identifier_type,
                object_item: object_item.ok_or(ServerPutError::MissingManagedObject)?,
                attributes,
            })
        })
        .ok_or(ServerPutError::MissingPayload)?
    }
}

fn put_object_type(tag: u32, version: ProtocolVersion) -> Option<ObjectType> {
    let raw = match tag {
        0x0042_0013 => 1,
        0x0042_008f => 2,
        0x0042_006d => 3,
        0x0042_0064 => 4,
        0x0042_0089 => 5,
        0x0042_0085 => 7,
        0x0042_005b => 8,
        0x0042_00bd => 9,
        0x0042_0018 => 10,
        0x0042_01a1 if version == ProtocolVersion::V3_0 => 13,
        0x0042_01a6 if version == ProtocolVersion::V3_0 => 14,
        0x0042_01a7 if version == ProtocolVersion::V3_0 => 15,
        0x0042_01af if version == ProtocolVersion::V3_0 => 16,
        _ => return None,
    };
    Some(ObjectType::from_raw(raw))
}

/// A server-to-client Put response payload (§6.2.3, Table 343).
///
/// Contains no payload items ("Response Message containing no payload").
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServerPutResponse {
    _private: (),
}

impl ServerPutResponse {
    /// Creates a new empty Put response.
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: () }
    }

    /// Encodes the response payload (empty structure).
    ///
    /// # Errors
    ///
    /// Returns a `ProtocolError` if structure construction fails.
    pub fn to_ttlv_payload(&self) -> Result<Structure, ProtocolError> {
        Ok(Structure::new())
    }
}

/// Errors returned while processing Server-to-Client Put requests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerPutError {
    /// Operation code in item did not match Put.
    UnexpectedOperation,
    /// Request batch item was missing a request payload.
    MissingPayload,
    /// Request payload was missing the required Unique Identifier.
    MissingUniqueIdentifier,
    /// Put Function was Replace, but Replaced Unique Identifier was omitted.
    MissingReplacedUniqueIdentifier,
    /// Request payload was missing the required Managed Object.
    MissingManagedObject,
    /// Request payload structure was malformed.
    MalformedPayload,
}

impl fmt::Display for ServerPutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedOperation => write!(f, "item operation was not Put"),
            Self::MissingPayload => write!(f, "request item missing payload"),
            Self::MissingUniqueIdentifier => {
                write!(f, "Put request omitted required Unique Identifier")
            }
            Self::MissingReplacedUniqueIdentifier => {
                write!(
                    f,
                    "Put Function Replace requires Replaced Unique Identifier"
                )
            }
            Self::MissingManagedObject => write!(f, "Put request omitted required Managed Object"),
            Self::MalformedPayload => write!(f, "malformed Put payload"),
        }
    }
}

impl Error for ServerPutError {}
