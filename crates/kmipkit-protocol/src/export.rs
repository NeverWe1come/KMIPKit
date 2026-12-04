//! Typed KMIP 2.1 Export request and response payloads.

use std::error::Error;
use std::fmt;

use kmipkit_ttlv::{Item, ItemType, Structure, StructureView, ValueView};

use crate::cryptographic_operation::{self as common, OwnedResponseTtlv};
use crate::{
    GetRequest, KeyBlock, KeyCompressionType, KeyFormatType, KeyWrapType, KmipOperationResult,
    ManagedObject, ManagedObjectError, ObjectType, ProtocolError, RequestPayloadSchema,
    ResponseBatchItemView, ResultValidationError, UniqueIdentifier, ValidateKmipRequest,
    ValidationReport,
};

const OPERATION: u32 = 0x0000_002B;
const SUCCESS: u32 = 0;
const OBJECT_TYPE: u32 = 0x0042_0057;
const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
const ATTRIBUTES: u32 = 0x0042_0125;
const SYMMETRIC_KEY: u32 = 0x0042_008F;
const PUBLIC_KEY: u32 = 0x0042_006D;
const PRIVATE_KEY: u32 = 0x0042_0064;
const SPLIT_KEY: u32 = 0x0042_0089;
const SECRET_DATA: u32 = 0x0042_0085;
const CERTIFICATE: u32 = 0x0042_0013;
const CERTIFICATE_REQUEST: u32 = 0x0042_0018;
const OPAQUE_OBJECT: u32 = 0x0042_005B;
const PGP_KEY: u32 = 0x0042_00BD;

/// A typed KMIP 2.1 Export request from §6.1.18 Table 217.
///
/// Its optional selectors match the Get request. The request preserves omitted
/// fields so server-side ID Placeholder behavior remains available.
pub struct ExportRequest {
    selectors: GetRequest,
}

impl ExportRequest {
    /// Creates an Export request with all optional fields omitted.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            selectors: GetRequest::new(),
        }
    }

    /// Sets the optional Unique Identifier in its original KMIP wire form.
    #[must_use]
    pub fn with_unique_identifier(mut self, identifier: UniqueIdentifier) -> Self {
        self.selectors = self.selectors.with_unique_identifier(identifier);
        self
    }

    /// Returns the optional Unique Identifier in its original KMIP wire form.
    #[must_use]
    pub const fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.selectors.unique_identifier()
    }

    /// Returns the optional Key Format Type, including unknown future values.
    #[must_use]
    pub const fn key_format_type(&self) -> Option<KeyFormatType> {
        self.selectors.key_format_type()
    }

    /// Sets the optional Key Format Type, including unknown future values.
    #[must_use]
    pub fn with_key_format_type(mut self, value: KeyFormatType) -> Self {
        self.selectors = self.selectors.with_key_format_type(value);
        self
    }

    /// Sets the optional Key Wrap Type, including unknown future values.
    #[must_use]
    pub fn with_key_wrap_type(mut self, value: KeyWrapType) -> Self {
        self.selectors = self.selectors.with_key_wrap_type(value);
        self
    }

    /// Returns the optional Key Wrap Type, including unknown future values.
    #[doc(hidden)]
    #[must_use]
    pub const fn key_wrap_type(&self) -> Option<KeyWrapType> {
        self.selectors.key_wrap_type()
    }

    /// Sets the optional Key Compression Type, including unknown future values.
    #[must_use]
    pub fn with_key_compression_type(mut self, value: KeyCompressionType) -> Self {
        self.selectors = self.selectors.with_key_compression_type(value);
        self
    }

    /// Returns the optional Key Compression Type, if specified.
    #[must_use]
    pub const fn key_compression_type(&self) -> Option<KeyCompressionType> {
        self.selectors.key_compression_type()
    }

    /// Sets the optional caller-supplied Key Wrapping Specification.
    #[must_use]
    pub fn with_key_wrapping_specification(mut self, value: Structure) -> Self {
        self.selectors = self.selectors.with_key_wrapping_specification(value);
        self
    }

    /// Returns the optional caller-supplied Key Wrapping Specification.
    #[doc(hidden)]
    #[must_use]
    pub const fn key_wrapping_specification(&self) -> Option<&Structure> {
        self.selectors.key_wrapping_specification()
    }

    /// Extracts the requested Wrapping Method and wrapping key identifiers.
    #[doc(hidden)]
    #[must_use]
    pub fn requested_key_wrapping_spec(&self) -> Option<crate::get::RequestedKeyWrappingSpec> {
        self.selectors.requested_key_wrapping_spec()
    }

    /// Encodes the caller-selected Table 217 request fields in wire order.
    ///
    /// `KMIPKit` does not perform wrapping, compression, or format conversion.
    ///
    /// # Errors
    /// Returns a payload-free protocol error if the selected fields violate
    /// TTLV model constraints.
    pub fn into_ttlv_payload(self) -> Result<Structure, ProtocolError> {
        self.selectors.to_ttlv_payload()
    }
}

impl Default for ExportRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl ValidateKmipRequest for ExportRequest {
    const SCHEMA: RequestPayloadSchema = RequestPayloadSchema::Export;

    fn validate(&self) -> ValidationReport {
        self.selectors.validate()
    }
}

impl fmt::Debug for ExportRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ExportRequest([REDACTED])")
    }
}

/// A typed Export result from §6.1.18 Tables 218–219.
///
/// Successful object and attribute values remain opaque TTLV. KMIPKit-owned
/// copies are zeroized when dropped; caller-created copies are outside that
/// guarantee.
pub struct ExportResponse {
    result: KmipOperationResult,
    object_type: Option<ObjectType>,
    unique_identifier: Option<UniqueIdentifier>,
    attributes: Option<Item>,
    object: Option<Item>,
    response_ttlv: OwnedResponseTtlv,
}

impl ExportResponse {
    /// Converts one validated Export result and preserves the complete response item.
    ///
    /// # Errors
    /// Returns a payload-free [`ExportError`] for an unexpected operation,
    /// invalid common result fields, or malformed successful payload.
    pub fn try_from_response_item(item: ResponseBatchItemView<'_>) -> Result<Self, ExportError> {
        if item.operation() != Some(OPERATION) {
            return Err(ExportError::UnexpectedOperation);
        }
        let status = item
            .result_status()
            .ok_or(ExportError::MissingResultStatus)?;
        let result = KmipOperationResult::new(
            status,
            item.result_reason(),
            item.with_result_message(|message| crate::ResultMessage::new(message.to_owned())),
        )
        .map_err(ExportError::InvalidOperationResult)?;
        let response_ttlv = common::clone_response_item(item, "Export")
            .map_err(|_| ExportError::MalformedResponseItem)?;
        if status.raw() != SUCCESS {
            return Ok(Self {
                result,
                object_type: None,
                unique_identifier: None,
                attributes: None,
                object: None,
                response_ttlv,
            });
        }

        let (object_type, unique_identifier, attributes, object) = item
            .with_response_payload(|payload| parse_success_payload(&payload))
            .ok_or(ExportError::MissingSuccessPayload)??;
        let version = item.protocol_version();
        if !unique_identifier.is_valid_response_identifier_for_version(version) {
            return Err(ExportError::MalformedSuccessPayload);
        }
        if !attributes.with_value(|v| match v {
            ValueView::Structure(st) => {
                crate::attribute::validate_attributes_structure_for_version(&st, version)
            }
            _ => false,
        }) {
            return Err(ExportError::MalformedSuccessPayload);
        }
        crate::ManagedObject::validate_item_for_version(object_type, &object, version)
            .map_err(|_| ExportError::MalformedSuccessPayload)?;
        Ok(Self {
            result,
            object_type: Some(object_type),
            unique_identifier: Some(unique_identifier),
            attributes: Some(attributes),
            object: Some(object),
            response_ttlv,
        })
    }

    /// Converts one completed Export response batch item and validates any
    /// caller-supplied explicit `Unique Identifier` and `Key Format Type`.
    ///
    /// # Errors
    ///
    /// Returns [`ExportError`] if response parsing fails or the returned object
    /// violates the requested `Unique Identifier` or `Key Format Type`.
    pub fn try_from_response_item_for_request(
        item: ResponseBatchItemView<'_>,
        request: &ExportRequest,
    ) -> Result<Self, ExportError> {
        let response = Self::try_from_response_item(item)?;
        response
            .validate_request_selectors(request.unique_identifier(), request.key_format_type())?;
        let requested_wrapping_spec = request.requested_key_wrapping_spec();
        response.validate_key_wrap_selectors(
            request.key_wrap_type(),
            requested_wrapping_spec.as_ref(),
        )?;
        Ok(response)
    }

    /// Validates a successful Export response against optional request selectors.
    ///
    /// # Errors
    ///
    /// Returns [`ExportError::MalformedSuccessPayload`] if an explicit literal
    /// `Unique Identifier` or `Key Format Type` does not match the response.
    #[doc(hidden)]
    pub fn validate_request_selectors(
        &self,
        expected_uid: Option<&UniqueIdentifier>,
        expected_key_format_type: Option<KeyFormatType>,
    ) -> Result<(), ExportError> {
        if self.result.status().raw() != SUCCESS {
            return Ok(());
        }
        if let Some(resp_uid) = self.unique_identifier.as_ref()
            && !resp_uid.matches_explicit_literal_request(expected_uid)
        {
            return Err(ExportError::MalformedSuccessPayload);
        }
        if let Some(expected_fmt) = expected_key_format_type
            && self
                .object
                .as_ref()
                .and_then(crate::get::object_key_format_type)
                != Some(expected_fmt)
        {
            return Err(ExportError::MalformedSuccessPayload);
        }
        Ok(())
    }

    /// Validates a successful Export response against `Key Wrap Type` and
    /// `Key Wrapping Specification` selectors.
    #[doc(hidden)]
    pub fn validate_key_wrap_selectors(
        &self,
        expected_key_wrap_type: Option<KeyWrapType>,
        requested_key_wrapping_spec: Option<&crate::get::RequestedKeyWrappingSpec>,
    ) -> Result<(), ExportError> {
        if self.result.status().raw() != SUCCESS {
            return Ok(());
        }
        if self.object.as_ref().is_some_and(|object| {
            !crate::get::validate_key_wrap_semantics(
                object,
                expected_key_wrap_type,
                requested_key_wrapping_spec,
            )
        }) {
            return Err(ExportError::MalformedSuccessPayload);
        }
        Ok(())
    }

    /// Validates a successful Export response against the requested `Key Compression Type`.
    #[doc(hidden)]
    pub fn validate_key_compression_selector(
        &self,
        expected_compression: Option<KeyCompressionType>,
    ) -> Result<(), ExportError> {
        if self.result.status().raw() != SUCCESS {
            return Ok(());
        }
        if let Some(req_compression) = expected_compression
            && !self.object.as_ref().is_some_and(|object| {
                crate::get::validate_key_compression_semantics(object, req_compression)
            })
        {
            return Err(ExportError::MalformedSuccessPayload);
        }
        Ok(())
    }

    /// Returns the exact KMIP status, reason, and optional Result Message.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        &self.result
    }

    /// Returns the Object Type on success, including unrecognized values.
    #[must_use]
    pub const fn object_type(&self) -> Option<ObjectType> {
        self.object_type
    }

    /// Returns the object's Unique Identifier in its original wire form.
    #[must_use]
    pub const fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    /// Returns the opaque Attributes item on success.
    #[must_use]
    pub const fn attributes(&self) -> Option<&Item> {
        self.attributes.as_ref()
    }

    /// Returns the opaque Any Object item on success.
    #[must_use]
    pub const fn object(&self) -> Option<&Item> {
        self.object.as_ref()
    }

    /// Returns an owned typed managed object for a successful response.
    ///
    /// The response keeps its original TTLV tree unchanged. This accessor
    /// creates a caller-owned copy, which `KMIPKit` zeroizes when dropped; any
    /// copies subsequently made by the caller are outside that guarantee.
    /// Unknown object types remain available as the generic `Unknown` variant.
    #[must_use]
    pub fn managed_object(&self) -> Option<Result<ManagedObject, ManagedObjectError>> {
        let (object_type, object) = self.object_type.zip(self.object.as_ref())?; // COVERAGE-EXCLUDE: response parsing sets both fields on Success and neither otherwise.
        Some(
            object
                .try_clone()
                .map_err(ManagedObjectError::from)
                .and_then(|item| ManagedObject::try_from_item(object_type, item)),
        )
    }

    /// Returns an owned typed Key Block when the successful object defines one.
    ///
    /// The copy retains unknown fields and source order and is zeroized when
    /// dropped. See [`ManagedObject::key_block`] for object-type behavior.
    #[must_use]
    pub fn key_block(&self) -> Option<Result<KeyBlock, ManagedObjectError>> {
        self.managed_object().and_then(|object| match object {
            Ok(object) => object.key_block(),
            Err(error) => Some(Err(error)),
        })
    }

    /// Lends the complete ordered response item, including unknown fields.
    pub fn with_ttlv<R>(&self, callback: impl for<'a> FnOnce(StructureView<'a>) -> R) -> R {
        self.response_ttlv.with_ttlv(callback)
    }
}

impl fmt::Debug for ExportResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExportResponse")
            .field("result", &self.result)
            .field("object_type", &self.object_type)
            .field("has_unique_identifier", &self.unique_identifier.is_some())
            .field("has_attributes", &self.attributes.is_some())
            .field("has_object", &self.object.is_some())
            .field("payload", &"[REDACTED]")
            .field("response_ttlv", &"[REDACTED]")
            .finish()
    }
}

/// A payload-free Export request or response conversion error.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportError {
    /// The response item identifies another operation.
    UnexpectedOperation,
    /// The validated response omitted Result Status.
    MissingResultStatus,
    /// The common KMIP result fields are inconsistent.
    InvalidOperationResult(ResultValidationError),
    /// A successful result omitted its Response Payload.
    MissingSuccessPayload,
    /// A successful payload omitted, duplicated, or mistyped a required field.
    MalformedSuccessPayload,
    /// The full response item could not be retained.
    MalformedResponseItem,
}

impl fmt::Display for ExportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedOperation => formatter.write_str("response item is not Export"),
            Self::MissingResultStatus => formatter.write_str("Export result status is missing"),
            Self::InvalidOperationResult(error) => {
                write!(formatter, "Export result is invalid: {error}")
            }
            Self::MissingSuccessPayload => {
                formatter.write_str("successful Export result has no payload")
            }
            Self::MalformedSuccessPayload => {
                formatter.write_str("Export response payload is malformed")
            }
            Self::MalformedResponseItem => formatter.write_str("Export response item is malformed"),
        }
    }
}

impl Error for ExportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidOperationResult(error) => Some(error),
            _ => None,
        }
    }
}

fn parse_success_payload(
    payload: &StructureView<'_>,
) -> Result<(ObjectType, UniqueIdentifier, Item, Item), ExportError> {
    let mut object_type = None;
    let mut unique_identifier = None;
    let mut attributes = None;
    let mut object = None;
    let mut unknown_structures = Vec::new();
    for field in payload.children() {
        match field.tag().raw() {
            OBJECT_TYPE => {
                let value = field
                    .with_value(|value| match value {
                        ValueView::Enumeration(raw) => Some(ObjectType::from_raw(*raw)),
                        _ => None,
                    })
                    .ok_or(ExportError::MalformedSuccessPayload)?;
                set_once(&mut object_type, value)?;
            }
            UNIQUE_IDENTIFIER => {
                let value = field
                    .with_value(|value| parse_unique_identifier(&value))
                    .ok_or(ExportError::MalformedSuccessPayload)?;
                set_once(&mut unique_identifier, value)?;
            }
            ATTRIBUTES => {
                if field.item_type() != ItemType::Structure {
                    return Err(ExportError::MalformedSuccessPayload);
                }
                set_once(&mut attributes, clone_field(field)?)?;
            }
            raw if is_object_tag(raw) => {
                if field.item_type() != ItemType::Structure {
                    return Err(ExportError::MalformedSuccessPayload);
                }
                set_once(&mut object, clone_field(field)?)?;
            }
            _ if field.item_type() == ItemType::Structure => unknown_structures.push(field),
            _ => {}
        }
    }
    if object.is_none() && unknown_structures.len() == 1 {
        object = Some(
            unknown_structures[0]
                .try_clone()
                .map_err(|_| ExportError::MalformedSuccessPayload)?,
        );
    }
    let object_type = object_type.ok_or(ExportError::MalformedSuccessPayload)?;
    let object = object.ok_or(ExportError::MalformedSuccessPayload)?;
    if !crate::managed_object::object_tag_matches_type(object_type, object.tag().raw()) {
        return Err(ExportError::MalformedSuccessPayload);
    }
    Ok((
        object_type,
        unique_identifier.ok_or(ExportError::MalformedSuccessPayload)?,
        attributes.ok_or(ExportError::MalformedSuccessPayload)?,
        object,
    ))
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), ExportError> {
    if slot.is_some() {
        return Err(ExportError::MalformedSuccessPayload);
    }
    *slot = Some(value);
    Ok(())
}

fn clone_field(field: &Item) -> Result<Item, ExportError> {
    field
        .try_clone()
        .map_err(|_| ExportError::MalformedSuccessPayload)
}

fn is_object_tag(raw: u32) -> bool {
    matches!(
        raw,
        CERTIFICATE
            | CERTIFICATE_REQUEST
            | SYMMETRIC_KEY
            | PUBLIC_KEY
            | PRIVATE_KEY
            | SPLIT_KEY
            | SECRET_DATA
            | OPAQUE_OBJECT
            | PGP_KEY
    )
}

fn parse_unique_identifier(value: &ValueView<'_>) -> Option<UniqueIdentifier> {
    UniqueIdentifier::from_value_view(value)
}
