//! Typed KMIP 2.1 Server-to-Client Notify request and response payloads (§6.2.2, Tables 338, 339, 345).

use std::{error::Error, fmt};

use kmipkit_ttlv::{Item, KmipTag, Structure, ValueView};

use crate::enums::OperationCode;
use crate::{ProtocolError, RequestBatchItemView, UniqueIdentifier};

/// The KMIP operation code for Notify (`0x0000_001B`).
pub const NOTIFY_OPERATION: u32 = OperationCode::Notify.as_u32();
const UNIQUE_IDENTIFIER: u32 = KmipTag::UniqueIdentifier.as_u32();
const ATTRIBUTES: u32 = KmipTag::Attributes.as_u32();
const LAST_CHANGE_DATE: u32 = 0x0042_0048;
const DELETED_ATTRIBUTE_REFERENCE: u32 = KmipTag::AttributeReference.as_u32();

fn attributes_contain_valid_last_change_date(attrs: &kmipkit_ttlv::StructureView<'_>) -> bool {
    attrs.children().iter().any(|field| {
        field.tag().raw() == LAST_CHANGE_DATE
            && field.with_value(|v| matches!(v, ValueView::DateTime(_)))
    })
}

/// A server-to-client Notify request (§6.2.2).
#[derive(Debug)]
pub struct ServerNotifyRequest {
    unique_identifier: String,
    attributes: Option<Structure>,
    deleted_attribute_references: Vec<Structure>,
    unique_identifier_value: Option<UniqueIdentifier>,
    attribute_reference_items: Vec<Item>,
}

impl ServerNotifyRequest {
    /// Creates a new Server Notify request.
    #[must_use]
    pub const fn new(
        unique_identifier: String,
        attributes: Option<Structure>,
        deleted_attribute_references: Vec<Structure>,
    ) -> Self {
        Self {
            unique_identifier,
            attributes,
            deleted_attribute_references,
            unique_identifier_value: None,
            attribute_reference_items: Vec::new(),
        }
    }

    /// Sets the explicit typed `Unique Identifier` (preserving KMIP 3.0 `Identifier` /
    /// `Reference` / `Name Reference` or indirect forms).
    #[must_use]
    pub fn with_unique_identifier_value(mut self, value: UniqueIdentifier) -> Self {
        if let Some(text) = value.as_text() {
            self.unique_identifier = text.to_owned();
        }
        self.unique_identifier_value = Some(value);
        self
    }

    /// Sets explicit `Attribute Reference` items (Enumeration or Vendor Attribute Structure)
    /// to emit in `Deleted Attribute` / `Attribute Reference` positions.
    #[must_use]
    pub fn with_attribute_reference_items(mut self, items: Vec<Item>) -> Self {
        self.attribute_reference_items = items;
        self
    }

    /// Creates a typed Server Notify request from [`UniqueIdentifier`], optional
    /// [`AttributeSet`](crate::AttributeSet), and [`AttributeReference`](crate::AttributeReference)
    /// values without constructing raw TTLV items.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if encoding attributes or attribute references fails.
    pub fn from_typed(
        unique_identifier: UniqueIdentifier,
        attributes: Option<crate::AttributeSet>,
        attribute_references: Vec<crate::AttributeReference>,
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
        let mut ref_items = Vec::with_capacity(attribute_references.len());
        for attr_ref in attribute_references {
            ref_items.push(attr_ref.to_ttlv_item()?);
        }
        Ok(Self::new(String::new(), attrs_struct, Vec::new())
            .with_unique_identifier_value(unique_identifier)
            .with_attribute_reference_items(ref_items))
    }

    /// Returns the received Unique Identifier in its original encoding.
    ///
    /// [`Self::unique_identifier`] holds its text form (Text String,
    /// Identifier, Reference or Name Reference).
    #[must_use]
    pub const fn unique_identifier_value(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier_value.as_ref()
    }

    /// Returns every received Attribute Reference item in wire order, in both
    /// the Enumeration (tag) and Structure (vendor name) forms.
    ///
    /// [`Self::deleted_attribute_references`] only contains the Structure form.
    #[must_use]
    pub fn attribute_reference_items(&self) -> &[Item] {
        &self.attribute_reference_items
    }

    /// Returns the Unique Identifier of the object to which the notification applies.
    #[must_use]
    pub fn unique_identifier(&self) -> &str {
        &self.unique_identifier
    }

    /// Returns the optional changed attributes.
    #[must_use]
    pub const fn attributes(&self) -> Option<&Structure> {
        self.attributes.as_ref()
    }

    /// Returns the deleted attribute references.
    #[must_use]
    pub fn deleted_attribute_references(&self) -> &[Structure] {
        &self.deleted_attribute_references
    }

    /// Encodes the Notify request payload for `version` (§6.2.2).
    ///
    /// # Errors
    ///
    /// Returns a `ProtocolError` if the Unique Identifier is empty, invalid for
    /// `version`, or TTLV structure construction fails.
    pub fn to_ttlv_payload_for_version(
        &self,
        version: crate::ProtocolVersion,
    ) -> Result<Structure, ProtocolError> {
        let uid = if let Some(explicit) = &self.unique_identifier_value {
            let valid_for_version = if version.major() >= 3 {
                matches!(
                    explicit,
                    UniqueIdentifier::Identifier(_)
                        | UniqueIdentifier::Reference(_)
                        | UniqueIdentifier::NameReference(_)
                        | UniqueIdentifier::Enumeration(_)
                        | UniqueIdentifier::Integer(_)
                )
            } else {
                matches!(
                    explicit,
                    UniqueIdentifier::TextString(_)
                        | UniqueIdentifier::Enumeration(_)
                        | UniqueIdentifier::Integer(_)
                )
            };
            if !valid_for_version {
                return Err(ProtocolError::new(
                    crate::ProtocolErrorKind::InvalidValue,
                    crate::ProtocolCauseCategory::InvalidValue,
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Notify Unique Identifier encoding is invalid for KMIP version",
                    ),
                ));
            }
            explicit.clone()
        } else if version.major() >= 3 {
            UniqueIdentifier::Identifier(self.unique_identifier.clone())
        } else {
            UniqueIdentifier::TextString(self.unique_identifier.clone())
        };
        if super::put::validate_s2c_uid_for_version(&uid, version).is_err() {
            return Err(ProtocolError::new(
                crate::ProtocolErrorKind::InvalidValue,
                crate::ProtocolCauseCategory::InvalidValue,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Notify request requires a non-empty Unique Identifier valid for version",
                ),
            ));
        }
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
        if let Some(attributes) = &self.attributes {
            let attrs_view = attributes.view();
            if !crate::attribute::validate_attributes_structure_for_version(&attrs_view, version)
                || !attributes_contain_valid_last_change_date(&attrs_view)
            {
                return Err(ProtocolError::new(
                    crate::ProtocolErrorKind::InvalidSchema,
                    crate::ProtocolCauseCategory::InvalidValue,
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Notify Attributes violate version constraints or omit Last Change Date",
                    ),
                ));
            }
            let cloned = crate::asynchronous::item(
                ATTRIBUTES,
                kmipkit_ttlv::Value::structure(crate::attribute::clone_structure(
                    &attributes.view(),
                )?),
            )?;
            structure.try_push(cloned).map_err(|e| {
                ProtocolError::new(
                    crate::ProtocolErrorKind::InvalidValue,
                    crate::ProtocolCauseCategory::InvalidValue,
                    e,
                )
            })?;
        }
        if !self.attribute_reference_items.is_empty() {
            for attr_ref in &self.attribute_reference_items {
                crate::AttributeReference::try_from_ttlv_item_for_version(attr_ref, Some(version))
                    .map_err(|_| {
                        ProtocolError::new(
                            crate::ProtocolErrorKind::InvalidValue,
                            crate::ProtocolCauseCategory::InvalidValue,
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "Notify Attribute Reference is invalid for KMIP version",
                            ),
                        )
                    })?;
                let cloned = attr_ref.try_clone().map_err(|e| {
                    ProtocolError::new(
                        crate::ProtocolErrorKind::InvalidValue,
                        crate::ProtocolCauseCategory::InvalidValue,
                        e,
                    )
                })?;
                structure.try_push(cloned).map_err(|e| {
                    ProtocolError::new(
                        crate::ProtocolErrorKind::InvalidValue,
                        crate::ProtocolCauseCategory::InvalidValue,
                        e,
                    )
                })?;
            }
        } else {
            for attr_ref in &self.deleted_attribute_references {
                let cloned = crate::attribute::clone_structure(&attr_ref.view())?;
                let item = crate::asynchronous::item(
                    DELETED_ATTRIBUTE_REFERENCE,
                    kmipkit_ttlv::Value::structure(cloned),
                )?;
                crate::AttributeReference::try_from_ttlv_item_for_version(&item, Some(version))
                    .map_err(|_| {
                        ProtocolError::new(
                            crate::ProtocolErrorKind::InvalidValue,
                            crate::ProtocolCauseCategory::InvalidValue,
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "Notify Attribute Reference is invalid for KMIP version",
                            ),
                        )
                    })?;
                structure.try_push(item).map_err(|e| {
                    ProtocolError::new(
                        crate::ProtocolErrorKind::InvalidValue,
                        crate::ProtocolCauseCategory::InvalidValue,
                        e,
                    )
                })?;
            }
        }
        Ok(structure)
    }

    /// Parses a server-to-client Notify request from a request batch item.
    ///
    /// # Errors
    ///
    /// Returns `ServerNotifyError` if the operation is wrong, Unique Identifier is missing, or payload is malformed.
    pub fn try_from_request_item(
        item: RequestBatchItemView<'_>,
    ) -> Result<Self, ServerNotifyError> {
        #[derive(Clone, Copy, Eq, PartialEq)]
        enum NotifyFieldStage {
            BeforeUid,
            AfterUid,
            AfterAttributes,
            AfterReference,
        }

        if item.operation() != Some(NOTIFY_OPERATION) {
            return Err(ServerNotifyError::UnexpectedOperation);
        }
        let version = item.protocol_version();

        let parsed = item
            .with_request_payload(|payload| {
                let mut stage = NotifyFieldStage::BeforeUid;
                let mut uid = None;
                let mut attrs = None;
                let mut deleted_refs = Vec::new();
                let mut reference_items = Vec::new();
                let mut uid_value = None;

                for field in payload.children() {
                    if version.major() < 3 && crate::attribute::item_contains_v3_only_type(field) {
                        return Err(ServerNotifyError::MalformedPayload);
                    }
                    match field.tag().raw() {
                        UNIQUE_IDENTIFIER => {
                            if stage != NotifyFieldStage::BeforeUid {
                                return Err(ServerNotifyError::MalformedPayload);
                            }
                            let value = UniqueIdentifier::from_item(field)
                                .ok_or(ServerNotifyError::MalformedPayload)?;
                            let valid_for_version = if version.major() >= 3 {
                                matches!(
                                    value,
                                    UniqueIdentifier::Identifier(_)
                                        | UniqueIdentifier::Reference(_)
                                        | UniqueIdentifier::NameReference(_)
                                )
                            } else {
                                matches!(value, UniqueIdentifier::TextString(_))
                            };
                            if !valid_for_version {
                                return Err(ServerNotifyError::MalformedPayload);
                            }
                            let text = match &value {
                                UniqueIdentifier::TextString(text)
                                | UniqueIdentifier::Identifier(text)
                                | UniqueIdentifier::Reference(text)
                                | UniqueIdentifier::NameReference(text) => text.clone(),
                                _ => return Err(ServerNotifyError::MalformedPayload),
                            };
                            uid = Some(text);
                            uid_value = Some(value);
                            stage = NotifyFieldStage::AfterUid;
                        }
                        ATTRIBUTES => {
                            if stage != NotifyFieldStage::AfterUid {
                                return Err(ServerNotifyError::MalformedPayload);
                            }
                            let cloned = field
                                .with_value(|v| match v {
                                    ValueView::Structure(st)
                                        if crate::attribute::validate_attributes_structure_for_version(
                                            &st, version,
                                        ) && attributes_contain_valid_last_change_date(&st) =>
                                    {
                                        st.try_clone().ok()
                                    }
                                    _ => None,
                                })
                                .ok_or(ServerNotifyError::MalformedPayload)?;
                            attrs = Some(cloned);
                            stage = NotifyFieldStage::AfterAttributes;
                        }
                        DELETED_ATTRIBUTE_REFERENCE => {
                            if stage == NotifyFieldStage::BeforeUid {
                                return Err(ServerNotifyError::MalformedPayload);
                            }
                            crate::AttributeReference::try_from_ttlv_item_for_version(
                                field,
                                Some(version),
                            )
                            .map_err(|_| ServerNotifyError::MalformedPayload)?;
                            reference_items.push(
                                field
                                    .try_clone()
                                    .map_err(|_| ServerNotifyError::MalformedPayload)?,
                            );
                            if let Some(r) = field.with_value(|v| match v {
                                ValueView::Structure(st) => st.try_clone().ok(),
                                _ => None,
                            }) {
                                deleted_refs.push(r);
                            }
                            stage = NotifyFieldStage::AfterReference;
                        }
                        _ => return Err(ServerNotifyError::MalformedPayload),
                    }
                }
                let unique_identifier = uid.ok_or(ServerNotifyError::MissingUniqueIdentifier)?;
                Ok((
                    unique_identifier,
                    attrs,
                    deleted_refs,
                    uid_value,
                    reference_items,
                ))
            })
            .ok_or(ServerNotifyError::MissingPayload)??;

        Ok(Self {
            unique_identifier: parsed.0,
            attributes: parsed.1,
            deleted_attribute_references: parsed.2,
            unique_identifier_value: parsed.3,
            attribute_reference_items: parsed.4,
        })
    }
}

/// A server-to-client Notify response payload (§6.2.2, Table 339).
///
/// Contains no payload items ("Response containing no payload").
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServerNotifyResponse {
    _private: (),
}

impl ServerNotifyResponse {
    /// Creates a new empty Notify response.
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

/// Errors returned while processing Server-to-Client Notify requests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerNotifyError {
    /// Operation code in item did not match Notify.
    UnexpectedOperation,
    /// Request batch item was missing a request payload.
    MissingPayload,
    /// Request payload was missing the required Unique Identifier.
    MissingUniqueIdentifier,
    /// Request payload structure was malformed.
    MalformedPayload,
}

impl fmt::Display for ServerNotifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedOperation => write!(f, "item operation was not Notify"),
            Self::MissingPayload => write!(f, "request item missing payload"),
            Self::MissingUniqueIdentifier => {
                write!(f, "Notify request omitted required Unique Identifier")
            }
            Self::MalformedPayload => write!(f, "malformed Notify payload"),
        }
    }
}

impl Error for ServerNotifyError {}
