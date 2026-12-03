//! Typed KMIP 2.1 Create request and response payloads.

use std::error::Error;
use std::fmt;

use kmipkit_ttlv::{Item, ModelError, RawTag, Structure, StructureView, Tag, Value, ValueView};

use crate::{
    AttributeSet, AttributeSetError, KmipOperationResult, ProtocolCauseCategory, ProtocolError,
    ProtocolErrorKind, RequestPayloadSchema, ResponseBatchItemView, ResultMessage,
    ResultValidationError, ValidateKmipRequest, ValidationCode, ValidationIssue, ValidationPath,
    ValidationReport, ValidationSeverity, ValidationSourceRef,
};

const CREATE_OPERATION: u32 = 0x0000_0001;
const OBJECT_TYPE: u32 = 0x0042_0057;
const ATTRIBUTES: u32 = 0x0042_0125; // §5.1 Attributes Structure, not the Attribute tag.
const PROTECTION_STORAGE_MASKS: u32 = 0x0042_015f;
const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
const SUCCESS: u32 = 0;

/// A KMIP Object Type Enumeration, retaining values unknown to this release.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ObjectType(u32);

impl ObjectType {
    /// KMIP 3.0 User system object (§11.35, Table 582).
    pub const USER: Self = Self(0x0000_000B);
    /// KMIP 3.0 Group system object (§11.35, Table 582).
    pub const GROUP: Self = Self(0x0000_000C);
    /// KMIP 3.0 Password Credential system object (§11.35, Table 582).
    pub const PASSWORD_CREDENTIAL: Self = Self(0x0000_000D);
    /// KMIP 3.0 Device Credential system object (§11.35, Table 582).
    pub const DEVICE_CREDENTIAL: Self = Self(0x0000_000E);
    /// KMIP 3.0 One Time Password Credential system object (§11.35, Table 582).
    pub const ONE_TIME_PASSWORD_CREDENTIAL: Self = Self(0x0000_000F);
    /// KMIP 3.0 Hashed Password Credential system object (§11.35, Table 582).
    pub const HASHED_PASSWORD_CREDENTIAL: Self = Self(0x0000_0010);

    /// KMIP 3.0 User system object alias.
    #[allow(non_upper_case_globals)]
    pub const User: Self = Self::USER;
    /// KMIP 3.0 Group system object alias.
    #[allow(non_upper_case_globals)]
    pub const Group: Self = Self::GROUP;
    /// KMIP 3.0 Password Credential system object alias.
    #[allow(non_upper_case_globals)]
    pub const PasswordCredential: Self = Self::PASSWORD_CREDENTIAL;

    /// Creates an Object Type from its raw unsigned Enumeration value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the exact raw unsigned Enumeration value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Returns the exact raw unsigned Enumeration value (alias for [`Self::raw`]).
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        self.0
    }
}

/// A Unique Identifier value in its original TTLV wire form.
///
/// KMIP 2.x (§4.58, Table 187) encodes it as Text String, Enumeration or
/// Integer. KMIP 3.0 (§4.68) replaces Text String with Identifier and, inside
/// protocol messages, also allows Reference and Name Reference.
///
/// Its [`Debug`] representation redacts the wire value because identifiers can
/// appear in lifecycle operation requests and responses.
#[non_exhaustive]
#[derive(Clone, Eq, PartialEq)]
pub enum UniqueIdentifier {
    /// A KMIP Text String identifier (KMIP 2.x).
    TextString(String),
    /// A raw unsigned KMIP Enumeration identifier, including unknown values.
    Enumeration(u32),
    /// A signed KMIP Integer identifier.
    Integer(i32),
    /// A KMIP 3.0 Identifier primitive (0x0C).
    Identifier(String),
    /// A KMIP 3.0 Reference primitive (0x0D).
    Reference(String),
    /// A KMIP 3.0 Name Reference primitive (0x0E).
    NameReference(String),
}

impl UniqueIdentifier {
    /// The Unique Identifier Enumeration value `ID Placeholder` (§11.60 in KMIP 3.0).
    pub const ID_PLACEHOLDER: u32 = 0x0000_0001;

    /// Returns the `ID Placeholder` Enumeration identifier.
    #[must_use]
    pub const fn id_placeholder() -> Self {
        Self::Enumeration(Self::ID_PLACEHOLDER)
    }

    /// Returns `true` for the `ID Placeholder` Enumeration identifier.
    #[must_use]
    pub const fn is_id_placeholder(&self) -> bool {
        matches!(self, Self::Enumeration(Self::ID_PLACEHOLDER))
    }

    /// Returns `true` when this encoding exists only in KMIP 3.0.
    #[must_use]
    pub const fn requires_kmip_3_0(&self) -> bool {
        matches!(
            self,
            Self::Identifier(_) | Self::Reference(_) | Self::NameReference(_)
        )
    }

    /// Returns `true` when KMIP 3.0 no longer allows this encoding.
    #[must_use]
    pub const fn is_kmip_2_only(&self) -> bool {
        matches!(self, Self::TextString(_))
    }

    /// Returns the same identifier with a textual value re-encoded for the
    /// target major version: Identifier for KMIP 3.0, Text String for 2.x.
    #[must_use]
    pub fn for_major_version(self, major: i32) -> Self {
        match (major >= 3, self) {
            (true, Self::TextString(value)) => Self::Identifier(value),
            (false, Self::Identifier(value)) => Self::TextString(value),
            (_, other) => other,
        }
    }

    /// Returns the textual value of a Text String or Identifier encoding.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::TextString(value) | Self::Identifier(value) => Some(value),
            _ => None,
        }
    }

    /// Encodes the identifier as its TTLV value.
    #[must_use]
    pub fn into_value(self) -> Value {
        match self {
            Self::TextString(value) => Value::text_string(value),
            Self::Enumeration(value) => Value::enumeration(value),
            Self::Integer(value) => Value::integer(value),
            Self::Identifier(value) => Value::identifier(value),
            Self::Reference(value) => Value::reference(value),
            Self::NameReference(value) => Value::name_reference(value),
        }
    }

    /// Decodes an identifier from any TTLV encoding allowed by KMIP 2.x or 3.0.
    #[must_use]
    pub fn from_value_view(value: &ValueView<'_>) -> Option<Self> {
        match value {
            ValueView::TextString(value) => Some(Self::TextString((*value).to_owned())),
            ValueView::Enumeration(value) => Some(Self::Enumeration(**value)),
            ValueView::Integer(value) => Some(Self::Integer(**value)),
            ValueView::Identifier(value) => Some(Self::Identifier((*value).to_owned())),
            ValueView::Reference(value) => Some(Self::Reference((*value).to_owned())),
            ValueView::NameReference(value) => Some(Self::NameReference((*value).to_owned())),
            _ => None,
        }
    }

    /// Decodes an identifier from a TTLV item, regardless of its tag.
    #[must_use]
    pub fn from_item(item: &Item) -> Option<Self> {
        item.with_value(|value| Self::from_value_view(&value))
    }

    /// Returns the literal identifier text when this value is an explicit
    /// `Text String`, KMIP 3.0 `Identifier`, or KMIP 3.0 `Reference`
    /// (excluding `Name Reference`, `Enumeration`, and `Integer` batch references).
    #[doc(hidden)]
    #[must_use]
    pub fn explicit_literal_identifier_text(&self) -> Option<&str> {
        match self {
            Self::TextString(text) | Self::Identifier(text) | Self::Reference(text) => {
                Some(text.as_str())
            }
            _ => None,
        }
    }

    /// Returns `true` when `requested` is absent or indirect, or when `self`
    /// carries the exact same literal identifier text as `requested`.
    #[doc(hidden)]
    #[must_use]
    pub fn matches_explicit_literal_request(&self, requested: Option<&Self>) -> bool {
        let Some(expected) = requested.and_then(Self::explicit_literal_identifier_text) else {
            return true;
        };
        self.explicit_literal_identifier_text() == Some(expected)
    }

    /// Returns `true` when `self` uses the exact `Unique Identifier` TTLV wire
    /// encoding required for a server response in `version` (`Text String` in
    /// KMIP 2.0/2.1; `Identifier` in KMIP 3.0+).
    #[doc(hidden)]
    #[must_use]
    pub const fn is_valid_response_identifier_for_version(
        &self,
        version: crate::ProtocolVersion,
    ) -> bool {
        if version.major() >= 3 {
            matches!(self, Self::Identifier(_))
        } else {
            matches!(self, Self::TextString(_))
        }
    }

    pub(crate) fn from_response_value_for_version(
        value: &ValueView<'_>,
        version: crate::ProtocolVersion,
    ) -> Option<Self> {
        Self::from_value_view(value)
            .filter(|uid| uid.is_valid_response_identifier_for_version(version))
    }

    pub(crate) fn from_response_item_for_version(
        item: &Item,
        version: crate::ProtocolVersion,
    ) -> Option<Self> {
        Self::from_item(item).filter(|uid| uid.is_valid_response_identifier_for_version(version))
    }

    /// Returns `true` when the TTLV value uses a Unique Identifier encoding.
    #[must_use]
    pub const fn is_wire_encoding(value: &ValueView<'_>) -> bool {
        matches!(
            value,
            ValueView::TextString(_)
                | ValueView::Enumeration(_)
                | ValueView::Integer(_)
                | ValueView::Identifier(_)
                | ValueView::Reference(_)
                | ValueView::NameReference(_)
        )
    }
}

impl fmt::Debug for UniqueIdentifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("UniqueIdentifier([REDACTED])")
    }
}

impl From<String> for UniqueIdentifier {
    fn from(value: String) -> Self {
        Self::TextString(value)
    }
}

impl From<&str> for UniqueIdentifier {
    fn from(value: &str) -> Self {
        Self::TextString(value.to_owned())
    }
}

/// A typed KMIP 2.1 Create request payload.
///
/// Object Type remains a raw-value wrapper so future Object Type values are
/// preserved. Attributes are always represented by the required outer
/// Structure, including when the direct attribute set is empty. The encoder
/// rejects repeated source-defined single-instance attributes while retaining
/// allowed repeated and unknown values. Optional Protection Storage Masks are
/// retained as a generic ordered Structure.
pub struct CreateRequest {
    object_type: ObjectType,
    attributes: AttributeSet,
    protection_storage_masks: Option<Structure>,
}

impl CreateRequest {
    /// Creates a request with explicit Object Type and Attributes.
    #[must_use]
    pub const fn new(object_type: ObjectType, attributes: AttributeSet) -> Self {
        Self {
            object_type,
            attributes,
            protection_storage_masks: None,
        }
    }

    /// Sets the optional generic Protection Storage Masks Structure.
    #[must_use]
    pub fn with_protection_storage_masks(mut self, masks: Structure) -> Self {
        self.protection_storage_masks = Some(masks);
        self
    }

    /// Returns the selected Object Type, including its raw Enumeration value.
    #[must_use]
    pub const fn object_type(&self) -> ObjectType {
        self.object_type
    }

    /// Returns the direct ordered attributes supplied by the caller.
    #[must_use]
    pub const fn attributes(&self) -> &AttributeSet {
        &self.attributes
    }

    /// Returns the optional generic Protection Storage Masks Structure.
    #[must_use]
    pub const fn protection_storage_masks(&self) -> Option<&Structure> {
        self.protection_storage_masks.as_ref()
    }

    fn validate_attribute_cardinality(&self) -> Result<(), AttributeSetError> {
        self.attributes
            .validate_single_instance_cardinality_for_object_type(self.object_type.raw())
    }

    /// Builds the ordered generic Structure for the Create request payload.
    ///
    /// The common message model owns the enclosing Request Payload and Batch
    /// Item. No cryptographic attribute, parameter, or storage mask is
    /// synthesized.
    ///
    /// # Errors
    ///
    /// Returns a sanitized protocol error if attributes repeat a source-defined
    /// singleton or an internally defined tag or nested generic Structure
    /// violates the TTLV model constraints.
    pub fn into_ttlv_payload(self) -> Result<Structure, ProtocolError> {
        self.validate_attribute_cardinality().map_err(|error| {
            ProtocolError::new(
                ProtocolErrorKind::InvalidValue,
                ProtocolCauseCategory::InvalidValue,
                error,
            )
        })?;

        let mut attributes = Structure::new();
        for attribute in self.attributes.into_items() {
            attributes.try_push(attribute).map_err(model_error)?;
        }

        let mut payload = Structure::new();
        payload
            .try_push(item(
                OBJECT_TYPE,
                Value::enumeration(self.object_type.raw()),
            )?)
            .map_err(model_error)?;
        payload
            .try_push(item(ATTRIBUTES, Value::structure(attributes))?)
            .map_err(model_error)?;
        if let Some(masks) = self.protection_storage_masks {
            payload
                .try_push(item(PROTECTION_STORAGE_MASKS, Value::structure(masks))?)
                .map_err(model_error)?;
        }
        Ok(payload)
    }
}

impl ValidateKmipRequest for CreateRequest {
    const SCHEMA: RequestPayloadSchema = RequestPayloadSchema::Create;

    fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::default();
        if self.validate_attribute_cardinality().is_err() {
            report.push(ValidationIssue::new(
                ValidationCode::new("PAYLOAD-RULE-R190"),
                ValidationPath::root()
                    .field("Request Payload")
                    .field("Attributes"),
                ValidationSeverity::Error,
                ValidationSourceRef::Oasis {
                    document: "KMIP v2.1",
                    reference: "§4, Table 46",
                },
            ));
        }
        report
    }
}

/// A typed Create result for one validated KMIP response batch item.
///
/// Successful responses expose the exact Object Type and Unique Identifier
/// representation from Table 187. Non-success results retain the shared
/// [`KmipOperationResult`] and have no successful payload fields. The source
/// [`crate::ResponseMessage`] remains the owner of the complete generic tree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateResponse {
    result: KmipOperationResult,
    object_type: Option<ObjectType>,
    unique_identifier: Option<UniqueIdentifier>,
}

impl CreateResponse {
    /// Converts one already validated KMIP response batch item.
    ///
    /// A successful Create result requires exactly one Object Type Enumeration
    /// and one Unique Identifier in a permitted Table 187 wire form. The
    /// borrowed source tree is not consumed or normalized.
    ///
    /// # Errors
    ///
    /// Returns [`CreateError`] for a different operation, invalid result,
    /// absent success payload, or malformed required payload field. Errors do
    /// not include server-provided field values.
    pub fn try_from_response_item(item: ResponseBatchItemView<'_>) -> Result<Self, CreateError> {
        if item.operation() != Some(CREATE_OPERATION) {
            return Err(CreateError::UnexpectedOperation);
        }
        let status = item
            .result_status()
            .ok_or(CreateError::MissingResultStatus)?;
        let result_message = item.with_result_message(|text| ResultMessage::new(text.to_owned()));
        let result = KmipOperationResult::new(status, item.result_reason(), result_message)
            .map_err(CreateError::InvalidOperationResult)?;

        if status.raw() != SUCCESS {
            return Ok(Self {
                result,
                object_type: None,
                unique_identifier: None,
            });
        }

        let version = item.protocol_version();
        let (object_type, unique_identifier) = item
            .with_response_payload(|payload| parse_success_payload(&payload, version))
            .ok_or(CreateError::MissingSuccessPayload)??;
        Ok(Self {
            result,
            object_type: Some(object_type),
            unique_identifier: Some(unique_identifier),
        })
    }

    /// Converts one completed Create response batch item and validates that the
    /// created `Object Type` matches `request.object_type()`.
    ///
    /// # Errors
    ///
    /// Returns [`CreateError`] if response parsing fails or the returned
    /// `Object Type` differs from `request.object_type()`.
    pub fn try_from_response_item_for_request(
        item: ResponseBatchItemView<'_>,
        request: &CreateRequest,
    ) -> Result<Self, CreateError> {
        let response = Self::try_from_response_item(item)?;
        response.validate_object_type(Some(request.object_type()))?;
        Ok(response)
    }

    /// Validates that a successful Create response's `Object Type` matches `expected`.
    ///
    /// # Errors
    ///
    /// Returns [`CreateError::MalformedSuccessPayload`] if `expected` is `Some`
    /// on a successful response and does not match `self.object_type`.
    #[doc(hidden)]
    pub fn validate_object_type(&self, expected: Option<ObjectType>) -> Result<(), CreateError> {
        if self.result.status().raw() != SUCCESS {
            return Ok(());
        }
        if let Some(expected_type) = expected
            && self.object_type != Some(expected_type)
        {
            return Err(CreateError::MalformedSuccessPayload);
        }
        Ok(())
    }

    /// Returns the exact KMIP operation result.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        &self.result
    }

    /// Returns the Object Type for a successful result.
    #[must_use]
    pub const fn object_type(&self) -> Option<ObjectType> {
        self.object_type
    }

    /// Returns the Unique Identifier in the exact Table 187 wire form.
    #[must_use]
    pub const fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }
}

/// A payload-free error converting a validated Create response item.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreateError {
    /// The response item is not the client-to-server Create operation.
    UnexpectedOperation,
    /// The validated response item did not expose a Result Status.
    MissingResultStatus,
    /// The represented KMIP result violates the shared status/reason contract.
    InvalidOperationResult(ResultValidationError),
    /// A successful Create response omitted its Response Payload Structure.
    MissingSuccessPayload,
    /// A success payload omitted, duplicated, or mistyped a required field.
    MalformedSuccessPayload,
}

impl fmt::Display for CreateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnexpectedOperation => "response item is not Create",
            Self::MissingResultStatus => "Create result status is missing",
            Self::InvalidOperationResult(cause) => {
                return write!(formatter, "Create operation result is invalid: {cause}");
            }
            Self::MissingSuccessPayload => "successful Create response has no payload",
            Self::MalformedSuccessPayload => "successful Create response payload is malformed",
        };
        formatter.write_str(message)
    }
}

impl Error for CreateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidOperationResult(cause) => Some(cause),
            _ => None,
        }
    }
}

fn parse_success_payload(
    payload: &StructureView<'_>,
    version: crate::ProtocolVersion,
) -> Result<(ObjectType, UniqueIdentifier), CreateError> {
    let mut object_type = None;
    let mut unique_identifier = None;

    for field in payload.children() {
        match field.tag().raw() {
            OBJECT_TYPE => {
                if object_type.is_some() {
                    return Err(CreateError::MalformedSuccessPayload);
                }
                object_type = parse_object_type(field);
                if object_type.is_none() {
                    return Err(CreateError::MalformedSuccessPayload);
                }
            }
            UNIQUE_IDENTIFIER => {
                if unique_identifier.is_some() {
                    return Err(CreateError::MalformedSuccessPayload);
                }
                unique_identifier = parse_unique_identifier(field, version);
                if unique_identifier.is_none() {
                    return Err(CreateError::MalformedSuccessPayload);
                }
            }
            // The validated source ResponseMessage remains available to callers
            // for exact generic inspection of extension or future fields.
            _ => {}
        }
    }

    match (object_type, unique_identifier) {
        (Some(object_type), Some(unique_identifier)) => Ok((object_type, unique_identifier)),
        _ => Err(CreateError::MalformedSuccessPayload),
    }
}

fn parse_object_type(field: &Item) -> Option<ObjectType> {
    field.with_value(|value| match value {
        ValueView::Enumeration(raw) => Some(ObjectType::from_raw(*raw)),
        _ => None,
    })
}

fn parse_unique_identifier(
    field: &Item,
    version: crate::ProtocolVersion,
) -> Option<UniqueIdentifier> {
    UniqueIdentifier::from_response_item_for_version(field, version)
}

fn item(raw_tag: u32, value: Value) -> Result<Item, ProtocolError> {
    Item::new(tag(raw_tag)?, value).map_err(model_error)
}

fn tag(raw_tag: u32) -> Result<Tag, ProtocolError> {
    RawTag::new(raw_tag)
        .and_then(|raw| raw.try_checked())
        .map_err(model_error)
}

fn model_error(error: ModelError) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        error,
    )
}
