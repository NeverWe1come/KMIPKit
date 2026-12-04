//! Typed KMIP 2.1 Set Defaults request and response payloads.
//!
//! OASIS KMIP Specification v2.1 §6.1.53, Tables 328–330 defines the
//! operation; §7.11 defines Defaults Information.

use std::{error::Error, fmt};

use kmipkit_ttlv::{Item, RawTag, Structure, StructureView, Value};

use crate::cryptographic_operation::{self as common, OwnedResponseTtlv};
use crate::{
    AttributeSet, KmipOperationResult, ProtocolError, ResponseBatchItemView, ResultMessage,
    ResultValidationError, UniqueIdentifier,
};

const SET_DEFAULTS_OPERATION: u32 = 0x0000_0036;
const DEFAULTS_INFORMATION_TAG: u32 = 0x0042_0152;
const OBJECT_DEFAULTS_TAG: u32 = 0x0042_0153;
const OBJECT_TYPE_TAG: u32 = 0x0042_0057;
const OBJECT_TYPES_TAG: u32 = 0x0042_0167;
const ATTRIBUTES_TAG: u32 = 0x0042_0125;
const OBJECT_GROUPS_TAG: u32 = 0x0042_0166;
const GROUP_LINK_TAG: u32 = 0x0042_01B3;
const SUCCESS: u32 = 0;

/// One Object Defaults entry inside [`DefaultsInformation`] (OASIS §7.11 / KMIP 3.0).
pub struct ObjectDefaults {
    object_types: Vec<u32>,
    single_object_type: bool,
    attributes: AttributeSet,
    group_links: Vec<UniqueIdentifier>,
}

impl ObjectDefaults {
    /// Creates Object Defaults targeting one Object Type Enumeration.
    #[must_use]
    pub fn for_object_type(object_type: u32, attributes: AttributeSet) -> Self {
        Self {
            object_types: vec![object_type],
            single_object_type: true,
            attributes,
            group_links: Vec::new(),
        }
    }

    /// Creates Object Defaults targeting an `Object Types` Structure of Object Type values.
    #[must_use]
    pub fn for_object_types(object_types: Vec<u32>, attributes: AttributeSet) -> Self {
        Self {
            object_types,
            single_object_type: false,
            attributes,
            group_links: Vec::new(),
        }
    }

    /// Appends an optional Group Link (`Reference` or `Name Reference`) to `Object Groups`.
    #[must_use]
    pub fn with_group_link(mut self, group_link: UniqueIdentifier) -> Self {
        self.group_links.push(group_link);
        self
    }

    /// Encodes this entry as a tagged `Object Defaults` TTLV Item.
    ///
    /// # Errors
    ///
    /// Returns a sanitized protocol error if `object_types` is empty or encoding fails.
    pub fn into_item(self) -> Result<Item, ProtocolError> {
        if self.object_types.is_empty() {
            return Err(common::request_error());
        }
        let mut entry = Structure::new();
        if self.single_object_type && self.object_types.len() == 1 {
            common::push(
                &mut entry,
                OBJECT_TYPE_TAG,
                Value::enumeration(self.object_types[0]),
            )?;
        } else {
            let mut types = Structure::new();
            for ot in self.object_types {
                common::push(&mut types, OBJECT_TYPE_TAG, Value::enumeration(ot))?;
            }
            common::push(&mut entry, OBJECT_TYPES_TAG, Value::structure(types))?;
        }
        let mut attrs = Structure::new();
        for item in self.attributes.into_items() {
            attrs.try_push(item).map_err(|_| common::request_error())?;
        }
        common::push(&mut entry, ATTRIBUTES_TAG, Value::structure(attrs))?;
        if !self.group_links.is_empty() {
            let mut groups = Structure::new();
            for link in self.group_links {
                common::push(&mut groups, GROUP_LINK_TAG, link.into_value())?;
            }
            common::push(&mut entry, OBJECT_GROUPS_TAG, Value::structure(groups))?;
        }
        let tag = RawTag::new(OBJECT_DEFAULTS_TAG)
            .and_then(|raw| raw.try_checked())
            .map_err(|_| common::request_error())?;
        Item::new(tag, Value::structure(entry)).map_err(|_| common::request_error())
    }
}

/// Typed `Defaults Information` structure for [`SetDefaultsRequest`] (§7.11).
#[derive(Default)]
pub struct DefaultsInformation {
    entries: Vec<ObjectDefaults>,
}

impl DefaultsInformation {
    /// Creates an empty `Defaults Information` structure.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Appends one [`ObjectDefaults`] entry.
    #[must_use]
    pub fn with_object_defaults(mut self, entry: ObjectDefaults) -> Self {
        self.entries.push(entry);
        self
    }

    /// Encodes all entries into a `Defaults Information` TTLV Structure.
    ///
    /// # Errors
    ///
    /// Returns a sanitized protocol error if any entry fails to encode.
    pub fn into_ttlv(self) -> Result<Structure, ProtocolError> {
        let mut structure = Structure::new();
        for entry in self.entries {
            structure
                .try_push(entry.into_item()?)
                .map_err(|_| common::request_error())?;
        }
        Ok(structure)
    }
}

/// A client-to-server Set Defaults request from §6.1.53, Table 328.
pub struct SetDefaultsRequest {
    defaults_information: Option<Structure>,
}

impl SetDefaultsRequest {
    /// Creates a request that omits Defaults Information.
    ///
    /// OASIS Table 328 defines omission as a request to remove all Object
    /// Defaults from the server.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            defaults_information: None,
        }
    }

    /// Supplies Defaults Information, including an explicitly empty Structure.
    #[must_use]
    pub fn with_defaults_information(mut self, information: Structure) -> Self {
        self.defaults_information = Some(information);
        self
    }

    /// Supplies typed [`DefaultsInformation`].
    ///
    /// # Errors
    ///
    /// Returns a sanitized protocol error if encoding fails.
    pub fn with_defaults_information_typed(
        mut self,
        information: DefaultsInformation,
    ) -> Result<Self, ProtocolError> {
        self.defaults_information = Some(information.into_ttlv()?);
        Ok(self)
    }

    /// Lends the optional Defaults Information structure.
    #[must_use]
    pub fn defaults_information(&self) -> Option<StructureView<'_>> {
        self.defaults_information.as_ref().map(Structure::view)
    }

    /// Builds the Request Payload Structure defined by Table 328.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if the supplied Defaults Information cannot
    /// be copied into the outgoing TTLV payload.
    pub fn to_ttlv_payload(&self) -> Result<Structure, ProtocolError> {
        let mut payload = Structure::new();
        if let Some(information) = &self.defaults_information {
            let information = information
                .view()
                .try_clone()
                .map_err(|_| common::request_error())?;
            common::push(
                &mut payload,
                DEFAULTS_INFORMATION_TAG,
                Value::structure(information),
            )?;
        }
        Ok(payload)
    }
}

impl Default for SetDefaultsRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SetDefaultsRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SetDefaultsRequest")
            .field(
                "has_defaults_information",
                &self.defaults_information.is_some(),
            )
            .field("defaults_information", &"[REDACTED]")
            .finish()
    }
}

/// A Set Defaults result from §6.1.53, Tables 329–330.
pub struct SetDefaultsResponse {
    result: KmipOperationResult,
    response_ttlv: Option<OwnedResponseTtlv>,
}

impl SetDefaultsResponse {
    /// Converts one validated Set Defaults response batch item.
    ///
    /// On Success, Table 329 defines an empty operation-specific response
    /// payload. Structurally valid unknown fields are retained for forward and
    /// vendor compatibility; the complete response item is available through
    /// [`Self::with_ttlv`]. Failure and Pending retain only common result
    /// metadata and do not retain response-body TTLV.
    ///
    /// # Errors
    ///
    /// Returns a payload-free error for an unexpected operation, invalid
    /// common result, missing successful Response Payload, or malformed TTLV.
    pub fn try_from_response_item(
        item: ResponseBatchItemView<'_>,
    ) -> Result<Self, SetDefaultsError> {
        if item.operation() != Some(SET_DEFAULTS_OPERATION) {
            return Err(SetDefaultsError::UnexpectedOperation);
        }
        let status = item
            .result_status()
            .ok_or(SetDefaultsError::MissingResultStatus)?;
        let result_message = item.with_result_message(|text| ResultMessage::new(text.to_owned()));
        let result = KmipOperationResult::new(status, item.result_reason(), result_message)
            .map_err(SetDefaultsError::InvalidOperationResult)?;
        let response_ttlv = if status.raw() == SUCCESS {
            if item.with_response_payload(|_| ()).is_none() {
                return Err(SetDefaultsError::MissingSuccessPayload); // COVERAGE-EXCLUDE: KMIP v2.1 §8.6 Table 399 rejects Success without a Response Payload before this mapper.
            }
            Some(
                common::clone_response_item(item, "Set Defaults")
                    .map_err(|_| SetDefaultsError::MalformedResponseItem)?,
            )
        } else {
            None
        };

        Ok(Self {
            result,
            response_ttlv,
        })
    }

    /// Returns the complete KMIP status, reason, and optional Result Message.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        &self.result
    }

    /// Lends the complete ordered response item, including unknown fields, on
    /// Success. Failure and Pending expose common result metadata only.
    pub fn with_ttlv<R>(&self, callback: impl for<'a> FnOnce(StructureView<'a>) -> R) -> Option<R> {
        self.response_ttlv
            .as_ref()
            .map(|response_ttlv| response_ttlv.with_ttlv(callback))
    }
}

impl fmt::Debug for SetDefaultsResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SetDefaultsResponse")
            .field("result", &self.result)
            .field("response_ttlv", &"[REDACTED]")
            .finish()
    }
}

/// A payload-free Set Defaults response conversion error.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SetDefaultsError {
    /// The response names another operation.
    UnexpectedOperation,
    /// The response has no Result Status.
    MissingResultStatus,
    /// The common result fields are inconsistent.
    InvalidOperationResult(ResultValidationError),
    /// A successful response omitted its Response Payload.
    MissingSuccessPayload,
    /// The generic response item could not be retained.
    MalformedResponseItem,
}

impl fmt::Display for SetDefaultsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedOperation => formatter.write_str("response item is not Set Defaults"),
            Self::MissingResultStatus => {
                formatter.write_str("Set Defaults result status is missing")
            }
            Self::InvalidOperationResult(error) => {
                write!(formatter, "invalid Set Defaults result: {error}")
            }
            Self::MissingSuccessPayload => {
                formatter.write_str("successful Set Defaults payload is missing")
            }
            Self::MalformedResponseItem => {
                formatter.write_str("Set Defaults response item is malformed")
            }
        }
    }
}

impl Error for SetDefaultsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidOperationResult(error) => Some(error),
            Self::UnexpectedOperation
            | Self::MissingResultStatus
            | Self::MissingSuccessPayload
            | Self::MalformedResponseItem => None,
        }
    }
}
