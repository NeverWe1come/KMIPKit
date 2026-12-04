//! Typed KMIP 2.1 Get request and response payloads.

use std::error::Error;
use std::fmt;

use kmipkit_ttlv::{Item, ModelError, RawTag, Structure, StructureView, Tag, Value, ValueView};

use crate::{
    KeyBlock, KmipOperationResult, ManagedObject, ManagedObjectError, ObjectType,
    ProtocolCauseCategory, ProtocolError, ProtocolErrorKind, ResponseBatchItemView, ResultMessage,
    ResultValidationError, UniqueIdentifier,
};

const GET_OPERATION: u32 = 0x0000_000A;
const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
const KEY_FORMAT_TYPE: u32 = 0x0042_0042;
const KEY_WRAP_TYPE: u32 = 0x0042_00F8;
const KEY_COMPRESSION_TYPE: u32 = 0x0042_0041;
const KEY_WRAPPING_SPECIFICATION: u32 = 0x0042_0047;
const OBJECT_TYPE: u32 = 0x0042_0057;
const SUCCESS: u32 = 0;

/// A KMIP Key Format Type Enumeration that preserves unrecognized values.
///
/// Values are defined by OASIS KMIP v2.1 §11.25, Table 461.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct KeyFormatType(u32);

impl From<u32> for KeyFormatType {
    fn from(raw: u32) -> Self {
        Self::from_raw(raw)
    }
}

impl KeyFormatType {
    /// Creates a Key Format Type from its raw unsigned Enumeration value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the exact raw unsigned Enumeration value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// A KMIP Key Wrap Type Enumeration that preserves unrecognized values.
///
/// Values are defined by OASIS KMIP v2.1 §11.29.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct KeyWrapType(u32);

impl From<u32> for KeyWrapType {
    fn from(raw: u32) -> Self {
        Self::from_raw(raw)
    }
}

impl KeyWrapType {
    /// Creates a Key Wrap Type from its raw unsigned Enumeration value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the exact raw unsigned Enumeration value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// A KMIP Key Compression Type Enumeration that preserves unrecognized values.
///
/// Values are defined by OASIS KMIP v2.1 §11.24, Table 459.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct KeyCompressionType(u32);

impl From<u32> for KeyCompressionType {
    fn from(raw: u32) -> Self {
        Self::from_raw(raw)
    }
}

impl KeyCompressionType {
    /// Creates a Key Compression Type from its raw unsigned Enumeration value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the exact raw unsigned Enumeration value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// A typed KMIP 2.1 Get request payload from §6.1.19, Table 220.
///
/// Every selector is optional. An omitted Unique Identifier remains omitted so
/// a caller can use a server-side ID Placeholder when the protocol context
/// provides one.
pub struct GetRequest {
    unique_identifier: Option<UniqueIdentifier>,
    key_format_type: Option<KeyFormatType>,
    key_wrap_type: Option<KeyWrapType>,
    key_compression_type: Option<KeyCompressionType>,
    key_wrapping_specification: Option<Structure>,
}

impl GetRequest {
    /// Creates a Get request with all optional fields absent.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            unique_identifier: None,
            key_format_type: None,
            key_wrap_type: None,
            key_compression_type: None,
            key_wrapping_specification: None,
        }
    }

    /// Sets the optional Unique Identifier in its original KMIP wire form.
    #[must_use]
    pub fn with_unique_identifier(mut self, unique_identifier: UniqueIdentifier) -> Self {
        self.unique_identifier = Some(unique_identifier);
        self
    }

    /// Sets the optional Key Format Type, including a future raw value.
    #[must_use]
    pub const fn with_key_format_type(mut self, key_format_type: KeyFormatType) -> Self {
        self.key_format_type = Some(key_format_type);
        self
    }

    /// Sets the optional Key Wrap Type, including a future raw value.
    #[must_use]
    pub const fn with_key_wrap_type(mut self, key_wrap_type: KeyWrapType) -> Self {
        self.key_wrap_type = Some(key_wrap_type);
        self
    }

    /// Sets the optional Key Compression Type, including a future raw value.
    #[must_use]
    pub const fn with_key_compression_type(
        mut self,
        key_compression_type: KeyCompressionType,
    ) -> Self {
        self.key_compression_type = Some(key_compression_type);
        self
    }

    /// Sets the optional caller-supplied Key Wrapping Specification.
    #[must_use]
    pub fn with_key_wrapping_specification(mut self, specification: Structure) -> Self {
        self.key_wrapping_specification = Some(specification);
        self
    }

    /// Returns the optional Unique Identifier in its original KMIP wire form.
    #[must_use]
    pub const fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    /// Returns the optional Key Format Type raw-value wrapper.
    #[must_use]
    pub const fn key_format_type(&self) -> Option<KeyFormatType> {
        self.key_format_type
    }

    /// Returns the optional Key Wrap Type raw-value wrapper.
    #[must_use]
    pub const fn key_wrap_type(&self) -> Option<KeyWrapType> {
        self.key_wrap_type
    }

    /// Returns the optional Key Compression Type raw-value wrapper.
    #[must_use]
    pub const fn key_compression_type(&self) -> Option<KeyCompressionType> {
        self.key_compression_type
    }

    /// Returns the optional caller-supplied Key Wrapping Specification.
    #[must_use]
    pub const fn key_wrapping_specification(&self) -> Option<&Structure> {
        self.key_wrapping_specification.as_ref()
    }

    /// Extracts the requested Wrapping Method and wrapping key identifiers.
    #[doc(hidden)]
    #[must_use]
    pub fn requested_key_wrapping_spec(&self) -> Option<RequestedKeyWrappingSpec> {
        self.key_wrapping_specification
            .as_ref()
            .map(extract_requested_key_wrapping_spec)
    }

    /// Builds the ordered Request Payload Structure from Table 220.
    ///
    /// This consumes the request so a Key Wrapping Specification can be moved
    /// into the returned zeroizing TTLV tree without an extra secret copy. No
    /// field or cryptographic option is synthesized.
    ///
    /// # Errors
    ///
    /// Returns a sanitized protocol error if a field tag or nested Structure
    /// violates the TTLV model constraints.
    pub fn to_ttlv_payload(self) -> Result<Structure, ProtocolError> {
        let mut payload = Structure::new();
        if let Some(unique_identifier) = self.unique_identifier {
            let value = unique_identifier.into_value();
            payload
                .try_push(item(UNIQUE_IDENTIFIER, value)?)
                .map_err(protocol_model_error)?;
        }
        if let Some(key_format_type) = self.key_format_type {
            payload
                .try_push(item(
                    KEY_FORMAT_TYPE,
                    Value::enumeration(key_format_type.raw()),
                )?)
                .map_err(protocol_model_error)?;
        }
        if let Some(key_wrap_type) = self.key_wrap_type {
            payload
                .try_push(item(
                    KEY_WRAP_TYPE,
                    Value::enumeration(key_wrap_type.raw()),
                )?)
                .map_err(protocol_model_error)?;
        }
        if let Some(key_compression_type) = self.key_compression_type {
            payload
                .try_push(item(
                    KEY_COMPRESSION_TYPE,
                    Value::enumeration(key_compression_type.raw()),
                )?)
                .map_err(protocol_model_error)?;
        }
        if let Some(specification) = self.key_wrapping_specification {
            payload
                .try_push(item(
                    KEY_WRAPPING_SPECIFICATION,
                    Value::structure(specification),
                )?)
                .map_err(protocol_model_error)?;
        }
        Ok(payload)
    }
}

impl Default for GetRequest {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for GetRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GetRequest([REDACTED])")
    }
}

/// The typed result of one KMIP 2.1 Get response from §6.1.19, Tables 221–222.
///
/// A successful response owns the complete generic Any Object item. That item
/// preserves its original tag and descendant order, redacts its values in
/// formatting, and zeroizes KMIPKit-owned payload memory when dropped.
pub struct GetResponse {
    result: KmipOperationResult,
    object_type: Option<ObjectType>,
    unique_identifier: Option<UniqueIdentifier>,
    object: Option<Item>,
}

impl GetResponse {
    /// Converts one already validated KMIP Get response batch item.
    ///
    /// A successful result requires exactly one Object Type Enumeration, one
    /// Unique Identifier in a permitted wire form, and one Structure-valued
    /// Any Object. Other statuses retain only the common operation result.
    /// The Any Object is copied with [`Item::try_clone`] while its
    /// callback-scoped response-tree view is valid.
    ///
    /// # Errors
    ///
    /// Returns a payload-free [`GetError`] for a different operation, invalid
    /// result metadata, a missing success payload, or malformed required
    /// fields. Errors do not include server field values or object contents.
    pub fn try_from_response_item(item: ResponseBatchItemView<'_>) -> Result<Self, GetError> {
        if item.operation() != Some(GET_OPERATION) {
            return Err(GetError::UnexpectedOperation);
        }
        let status = item.result_status().ok_or(GetError::MissingResultStatus)?;
        let result_message = item.with_result_message(|text| ResultMessage::new(text.to_owned()));
        let result = KmipOperationResult::new(status, item.result_reason(), result_message)
            .map_err(GetError::InvalidOperationResult)?;

        if status.raw() != SUCCESS {
            return Ok(Self {
                result,
                object_type: None,
                unique_identifier: None,
                object: None,
            });
        }

        let (object_type, unique_identifier, object) = item
            .with_response_payload(|payload| parse_success_payload(&payload))
            .ok_or(GetError::MissingSuccessPayload)??;
        let version = item.protocol_version();
        if !unique_identifier.is_valid_response_identifier_for_version(version) {
            return Err(GetError::MalformedSuccessPayload);
        }
        crate::ManagedObject::validate_item_for_version(object_type, &object, version)
            .map_err(|_| GetError::MalformedSuccessPayload)?;
        Ok(Self {
            result,
            object_type: Some(object_type),
            unique_identifier: Some(unique_identifier),
            object: Some(object),
        })
    }

    /// Converts one completed Get response batch item and validates any
    /// caller-supplied explicit `Unique Identifier` and `Key Format Type`.
    ///
    /// # Errors
    ///
    /// Returns [`GetError`] if response parsing fails or the returned object
    /// violates the requested `Unique Identifier` or `Key Format Type`.
    pub fn try_from_response_item_for_request(
        item: ResponseBatchItemView<'_>,
        request: &GetRequest,
    ) -> Result<Self, GetError> {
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

    /// Validates a successful Get response against optional request selectors.
    ///
    /// # Errors
    ///
    /// Returns [`GetError::MalformedSuccessPayload`] if an explicit literal
    /// `Unique Identifier` or `Key Format Type` does not match the response.
    #[doc(hidden)]
    pub fn validate_request_selectors(
        &self,
        expected_uid: Option<&UniqueIdentifier>,
        expected_key_format_type: Option<KeyFormatType>,
    ) -> Result<(), GetError> {
        if self.result.status().raw() != SUCCESS {
            return Ok(());
        }
        if let Some(resp_uid) = self.unique_identifier.as_ref()
            && !resp_uid.matches_explicit_literal_request(expected_uid)
        {
            return Err(GetError::MalformedSuccessPayload);
        }
        if let Some(expected_fmt) = expected_key_format_type
            && self.object.as_ref().and_then(object_key_format_type) != Some(expected_fmt)
        {
            return Err(GetError::MalformedSuccessPayload);
        }
        Ok(())
    }

    /// Validates a successful Get response against `Key Wrap Type` and
    /// `Key Wrapping Specification` selectors.
    #[doc(hidden)]
    pub fn validate_key_wrap_selectors(
        &self,
        expected_key_wrap_type: Option<KeyWrapType>,
        requested_key_wrapping_spec: Option<&RequestedKeyWrappingSpec>,
    ) -> Result<(), GetError> {
        if self.result.status().raw() != SUCCESS {
            return Ok(());
        }
        if self.object.as_ref().is_some_and(|object| {
            !validate_key_wrap_semantics(
                object,
                expected_key_wrap_type,
                requested_key_wrapping_spec,
            )
        }) {
            return Err(GetError::MalformedSuccessPayload);
        }
        Ok(())
    }

    /// Validates a successful Get response against the requested `Key Compression Type`.
    #[doc(hidden)]
    pub fn validate_key_compression_selector(
        &self,
        expected_compression: Option<KeyCompressionType>,
    ) -> Result<(), GetError> {
        if self.result.status().raw() != SUCCESS {
            return Ok(());
        }
        if let Some(req_compression) = expected_compression
            && !self
                .object
                .as_ref()
                .is_some_and(|object| validate_key_compression_semantics(object, req_compression))
        {
            return Err(GetError::MalformedSuccessPayload);
        }
        Ok(())
    }

    /// Returns the complete KMIP result, including raw status and optional
    /// reason and redacted Result Message.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        &self.result
    }

    /// Returns the response Object Type for a successful Get result.
    #[must_use]
    pub const fn object_type(&self) -> Option<ObjectType> {
        self.object_type
    }

    /// Returns the successful-response Unique Identifier in its original
    /// KMIP wire form.
    #[must_use]
    pub const fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    /// Returns the owned opaque Any Object item for a successful response.
    ///
    /// Its descendants remain ordered and unparsed. KMIPKit-owned contents are
    /// zeroized when this response is dropped; copies retained by a caller are
    /// outside that guarantee.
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
}

impl fmt::Debug for GetResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GetResponse")
            .field("result", &self.result)
            .field("object_type", &self.object_type)
            .field("unique_identifier", &self.unique_identifier)
            .field("object", &self.object.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// A payload-free Get response conversion error.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GetError {
    /// The response identifies a different operation.
    UnexpectedOperation,
    /// The validated response omitted Result Status.
    MissingResultStatus,
    /// The Result Status/Reason combination violates the common KMIP contract.
    InvalidOperationResult(ResultValidationError),
    /// A successful response omitted its required Response Payload Structure.
    MissingSuccessPayload,
    /// A successful payload omits, duplicates, or mistypes a required field.
    MalformedSuccessPayload,
}

impl fmt::Display for GetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedOperation => formatter.write_str("response item is not Get"),
            Self::MissingResultStatus => formatter.write_str("Get result status is missing"),
            Self::InvalidOperationResult(cause) => {
                write!(formatter, "Get operation result is invalid: {cause}")
            }
            Self::MissingSuccessPayload => {
                formatter.write_str("successful Get response has no payload")
            }
            Self::MalformedSuccessPayload => {
                formatter.write_str("Get response payload is malformed")
            }
        }
    }
}

impl Error for GetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidOperationResult(cause) => Some(cause),
            _ => None,
        }
    }
}

fn parse_success_payload(
    payload: &StructureView<'_>,
) -> Result<(ObjectType, UniqueIdentifier, Item), GetError> {
    let [
        object_type_field,
        unique_identifier_field,
        object_field,
        trailing @ ..,
    ] = payload.children()
    else {
        return Err(GetError::MalformedSuccessPayload);
    };
    if !trailing.is_empty()
        && (crate::attribute::is_vendor_extension_tag(object_field.tag().raw())
            || !trailing.iter().all(|field| {
                crate::attribute::is_vendor_extension_tag(field.tag().raw())
                    && field.tag().raw() != object_field.tag().raw()
            }))
    {
        return Err(GetError::MalformedSuccessPayload);
    }
    if object_type_field.tag().raw() != OBJECT_TYPE
        || unique_identifier_field.tag().raw() != UNIQUE_IDENTIFIER
        || object_field.item_type() != kmipkit_ttlv::ItemType::Structure
    {
        return Err(GetError::MalformedSuccessPayload);
    }

    let object_type = object_type_field
        .with_value(|value| match value {
            ValueView::Enumeration(raw) => Some(ObjectType::from_raw(*raw)),
            _ => None,
        })
        .ok_or(GetError::MalformedSuccessPayload)?;
    let unique_identifier = unique_identifier_field
        .with_value(|value| parse_unique_identifier(&value))
        .ok_or(GetError::MalformedSuccessPayload)?;
    let object = object_field
        .try_clone()
        .map_err(|_| GetError::MalformedSuccessPayload)?;
    if !crate::managed_object::object_tag_matches_type(object_type, object.tag().raw()) {
        return Err(GetError::MalformedSuccessPayload);
    }

    Ok((object_type, unique_identifier, object))
}

pub(crate) fn object_key_format_type(object: &Item) -> Option<KeyFormatType> {
    const KEY_BLOCK: u32 = 0x0042_0040;
    object.with_value(|value| match value {
        ValueView::Structure(obj) => obj
            .children()
            .iter()
            .find(|child| child.tag().raw() == KEY_BLOCK)
            .and_then(|kb| {
                kb.with_value(|kb_val| match kb_val {
                    ValueView::Structure(kb_struct) => kb_struct
                        .children()
                        .iter()
                        .find(|field| field.tag().raw() == KEY_FORMAT_TYPE)
                        .and_then(|fmt_field| {
                            fmt_field.with_value(|fmt_val| match fmt_val {
                                ValueView::Enumeration(raw) => Some(KeyFormatType::from_raw(*raw)),
                                _ => None,
                            })
                        }),
                    _ => None,
                })
            }),
        _ => None,
    })
}

/// Scalar value of one field inside `Cryptographic Parameters` (`0x0042_002B`).
#[doc(hidden)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestedCryptoParamValue {
    Enumeration(u32),
    Integer(i32),
    LongInteger(i64),
    Boolean(bool),
    TextString(String),
    ByteString(Vec<u8>),
    Interval(u32),
    DateTime(i64),
    DateTimeExtended(i64),
    Identifier(String),
    Reference(String),
    NameReference(String),
    Unsupported,
}

impl RequestedCryptoParamValue {
    fn from_value_view(value: &ValueView<'_>) -> Self {
        match value {
            ValueView::Enumeration(v) => Self::Enumeration(**v),
            ValueView::Integer(v) => Self::Integer(**v),
            ValueView::LongInteger(v) => Self::LongInteger(**v),
            ValueView::Boolean(v) => Self::Boolean(**v),
            ValueView::TextString(v) => Self::TextString((*v).to_owned()),
            ValueView::ByteString(v) => Self::ByteString((*v).to_vec()),
            ValueView::Interval(v) => Self::Interval(**v),
            ValueView::DateTime(v) => Self::DateTime(**v),
            ValueView::DateTimeExtended(v) => Self::DateTimeExtended(**v),
            ValueView::Identifier(v) => Self::Identifier((*v).to_owned()),
            ValueView::Reference(v) => Self::Reference((*v).to_owned()),
            ValueView::NameReference(v) => Self::NameReference((*v).to_owned()),
            _ => Self::Unsupported,
        }
    }
}

/// Summary of `Key Wrapping Specification` selectors extracted from a `Get` or `Export` request.
#[doc(hidden)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestedKeyWrappingSpec {
    /// Requested `Wrapping Method` Enumeration value, if present.
    pub wrapping_method: Option<u32>,
    /// Requested `Encryption Key Information` -> `Unique Identifier`, if present.
    pub encryption_key_uid: Option<UniqueIdentifier>,
    /// Requested `Encryption Key Information` -> `Cryptographic Parameters` fields, if present.
    pub encryption_crypto_params: Option<Vec<(u32, RequestedCryptoParamValue)>>,
    /// Requested `MAC/Signature Key Information` -> `Unique Identifier`, if present.
    pub mac_signature_key_uid: Option<UniqueIdentifier>,
    /// Requested `MAC/Signature Key Information` -> `Cryptographic Parameters` fields, if present.
    pub mac_signature_crypto_params: Option<Vec<(u32, RequestedCryptoParamValue)>>,
    /// Requested `Encoding Option` Enumeration value, if present.
    pub encoding_option: Option<u32>,
}

fn extract_key_info_uid(info_item: &Item) -> Option<UniqueIdentifier> {
    info_item.with_value(|value| match value {
        ValueView::Structure(st) => st
            .children()
            .iter()
            .find(|child| child.tag().raw() == UNIQUE_IDENTIFIER)
            .and_then(UniqueIdentifier::from_item),
        _ => None,
    })
}

fn extract_key_info_crypto_params(
    info_item: &Item,
) -> Option<Vec<(u32, RequestedCryptoParamValue)>> {
    const CRYPTOGRAPHIC_PARAMETERS: u32 = 0x0042_002B;
    info_item.with_value(|value| match value {
        ValueView::Structure(st) => st
            .children()
            .iter()
            .find(|child| child.tag().raw() == CRYPTOGRAPHIC_PARAMETERS)
            .and_then(|cp| {
                cp.with_value(|cp_val| match cp_val {
                    ValueView::Structure(cp_struct) => Some(
                        cp_struct
                            .children()
                            .iter()
                            .map(|field| {
                                (
                                    field.tag().raw(),
                                    field.with_value(|v| {
                                        RequestedCryptoParamValue::from_value_view(&v)
                                    }),
                                )
                            })
                            .collect(),
                    ),
                    _ => None,
                })
            }),
        _ => None,
    })
}

fn crypto_params_match(
    requested: Option<&[(u32, RequestedCryptoParamValue)]>,
    response: Option<&[(u32, RequestedCryptoParamValue)]>,
) -> bool {
    let Some(req_fields) = requested else {
        return true;
    };
    let Some(resp_fields) = response else {
        return true;
    };
    req_fields.iter().all(|(req_tag, req_val)| {
        *req_val != RequestedCryptoParamValue::Unsupported
            && resp_fields
                .iter()
                .any(|(resp_tag, resp_val)| resp_tag == req_tag && resp_val == req_val)
    })
}

pub(crate) fn extract_requested_key_wrapping_spec(spec: &Structure) -> RequestedKeyWrappingSpec {
    const WRAPPING_METHOD: u32 = 0x0042_009E;
    const ENCRYPTION_KEY_INFORMATION: u32 = 0x0042_0036;
    const MAC_SIGNATURE_KEY_INFORMATION: u32 = 0x0042_004E;
    const ENCODING_OPTION: u32 = 0x0042_00A3;

    let mut wrapping_method = None;
    let mut encryption_key_uid = None;
    let mut encryption_crypto_params = None;
    let mut mac_signature_key_uid = None;
    let mut mac_signature_crypto_params = None;
    let mut encoding_option = None;
    for field in spec.view().children() {
        match field.tag().raw() {
            WRAPPING_METHOD => {
                wrapping_method = field.with_value(|v| match v {
                    ValueView::Enumeration(raw) => Some(*raw),
                    _ => None,
                });
            }
            ENCRYPTION_KEY_INFORMATION => {
                encryption_key_uid = extract_key_info_uid(field);
                encryption_crypto_params = extract_key_info_crypto_params(field);
            }
            MAC_SIGNATURE_KEY_INFORMATION => {
                mac_signature_key_uid = extract_key_info_uid(field);
                mac_signature_crypto_params = extract_key_info_crypto_params(field);
            }
            ENCODING_OPTION => {
                encoding_option = field.with_value(|v| match v {
                    ValueView::Enumeration(raw) => Some(*raw),
                    _ => None,
                });
            }
            _ => {}
        }
    }
    RequestedKeyWrappingSpec {
        wrapping_method,
        encryption_key_uid,
        encryption_crypto_params,
        mac_signature_key_uid,
        mac_signature_crypto_params,
        encoding_option,
    }
}

pub(crate) fn validate_key_compression_semantics(
    object: &Item,
    requested: KeyCompressionType,
) -> bool {
    const KEY_BLOCK: u32 = 0x0042_0040;
    const PUBLIC_KEY: u32 = 0x0042_006D;
    let is_public_key = object.tag().raw() == PUBLIC_KEY;
    object.with_value(|value| match value {
        ValueView::Structure(obj_fields) => obj_fields
            .children()
            .iter()
            .find(|child| child.tag().raw() == KEY_BLOCK)
            .map_or(true, |kb| {
                kb.with_value(|kb_val| match kb_val {
                    ValueView::Structure(kb_fields) => {
                        let explicit = kb_fields
                            .children()
                            .iter()
                            .find(|c| c.tag().raw() == KEY_COMPRESSION_TYPE)
                            .and_then(|c| {
                                c.with_value(|v| match v {
                                    ValueView::Enumeration(raw) => Some(*raw),
                                    _ => None,
                                })
                            });
                        match explicit {
                            Some(raw) => raw == requested.raw(),
                            None if is_public_key => requested.raw() == 1,
                            None => true,
                        }
                    }
                    _ => false,
                })
            }),
        _ => false,
    })
}

pub(crate) fn validate_key_wrap_semantics(
    object: &Item,
    key_wrap_type: Option<KeyWrapType>,
    requested_wrapping_spec: Option<&RequestedKeyWrappingSpec>,
) -> bool {
    const KEY_BLOCK: u32 = 0x0042_0040;
    const KEY_VALUE: u32 = 0x0042_0045;
    const KEY_WRAPPING_DATA: u32 = 0x0042_0046;
    const WRAPPING_METHOD: u32 = 0x0042_009E;
    const ENCRYPTION_KEY_INFORMATION: u32 = 0x0042_0036;
    const MAC_SIGNATURE_KEY_INFORMATION: u32 = 0x0042_004E;
    const ENCODING_OPTION: u32 = 0x0042_00A3;
    const ENCODING_NO_ENCODING: u32 = 1;
    const ENCODING_TTLV_ENCODING: u32 = 2;
    const KEY_WRAP_TYPE_NOT_WRAPPED: u32 = 1;
    const METHOD_ENCRYPT: u32 = 1;
    const METHOD_MAC_SIGN: u32 = 2;
    const METHOD_ENCRYPT_THEN_MAC_SIGN: u32 = 3;
    const METHOD_MAC_SIGN_THEN_ENCRYPT: u32 = 4;

    let has_key_wrapping_specification = requested_wrapping_spec.is_some();
    let unwrap_requested = !has_key_wrapping_specification
        && key_wrap_type.is_some_and(|wrap_type| wrap_type.raw() == KEY_WRAP_TYPE_NOT_WRAPPED);
    if !unwrap_requested && !has_key_wrapping_specification {
        return true;
    }

    object
        .with_value(|value| match value {
            ValueView::Structure(obj) => obj
                .children()
                .iter()
                .find(|child| child.tag().raw() == KEY_BLOCK)
                .map(|kb| {
                    kb.with_value(|kb_val| match kb_val {
                        ValueView::Structure(kb_struct) => {
                            let wrapping_data_item = kb_struct
                                .children()
                                .iter()
                                .find(|field| field.tag().raw() == KEY_WRAPPING_DATA);
                            let key_value_is_wrapped_bytes = kb_struct
                                .children()
                                .iter()
                                .find(|field| field.tag().raw() == KEY_VALUE)
                                .is_some_and(|kv| {
                                    kv.item_type() == kmipkit_ttlv::ItemType::ByteString
                                });
                            if let Some(req_spec) = requested_wrapping_spec {
                                let Some(wd_item) = wrapping_data_item else {
                                    return false;
                                };
                                wd_item.with_value(|wd_val| match wd_val {
                                    ValueView::Structure(wd_struct) => {
                                        let mut resp_method = None;
                                        let mut resp_enc_uid = None;
                                        let mut resp_enc_crypto_params = None;
                                        let mut resp_mac_uid = None;
                                        let mut resp_mac_crypto_params = None;
                                        let mut resp_encoding_option = None;
                                        let mut has_resp_enc = false;
                                        let mut has_resp_mac = false;
                                        for child in wd_struct.children() {
                                            match child.tag().raw() {
                                                WRAPPING_METHOD => {
                                                    resp_method = child.with_value(|v| match v {
                                                        ValueView::Enumeration(raw) => Some(*raw),
                                                        _ => None,
                                                    });
                                                }
                                                ENCRYPTION_KEY_INFORMATION => {
                                                    has_resp_enc = true;
                                                    resp_enc_uid = extract_key_info_uid(child);
                                                    resp_enc_crypto_params =
                                                        extract_key_info_crypto_params(child);
                                                }
                                                MAC_SIGNATURE_KEY_INFORMATION => {
                                                    has_resp_mac = true;
                                                    resp_mac_uid = extract_key_info_uid(child);
                                                    resp_mac_crypto_params =
                                                        extract_key_info_crypto_params(child);
                                                }
                                                ENCODING_OPTION => {
                                                    resp_encoding_option =
                                                        child.with_value(|v| match v {
                                                            ValueView::Enumeration(raw) => {
                                                                Some(*raw)
                                                            }
                                                            _ => None,
                                                        });
                                                }
                                                _ => {}
                                            }
                                        }
                                        match req_spec.encoding_option {
                                            Some(ENCODING_NO_ENCODING) => {
                                                if resp_encoding_option
                                                    != Some(ENCODING_NO_ENCODING)
                                                {
                                                    return false;
                                                }
                                            }
                                            None | Some(ENCODING_TTLV_ENCODING) => {
                                                if !matches!(
                                                    resp_encoding_option,
                                                    None | Some(ENCODING_TTLV_ENCODING)
                                                ) {
                                                    return false;
                                                }
                                            }
                                            Some(other) => {
                                                if resp_encoding_option != Some(other) {
                                                    return false;
                                                }
                                            }
                                        }
                                        if let Some(expected_method) = req_spec.wrapping_method
                                            && resp_method != Some(expected_method)
                                        {
                                            return false;
                                        }
                                        let effective_method =
                                            req_spec.wrapping_method.or(resp_method);
                                        let requires_encryption = matches!(
                                            effective_method,
                                            Some(
                                                METHOD_ENCRYPT
                                                    | METHOD_ENCRYPT_THEN_MAC_SIGN
                                                    | METHOD_MAC_SIGN_THEN_ENCRYPT
                                            )
                                        );
                                        let requires_mac = matches!(
                                            effective_method,
                                            Some(
                                                METHOD_MAC_SIGN
                                                    | METHOD_ENCRYPT_THEN_MAC_SIGN
                                                    | METHOD_MAC_SIGN_THEN_ENCRYPT
                                            )
                                        );
                                        if requires_encryption
                                            && (!has_resp_enc || !key_value_is_wrapped_bytes)
                                        {
                                            return false;
                                        }
                                        if requires_mac && !has_resp_mac {
                                            return false;
                                        }
                                        if let Some(req_enc_uid) =
                                            req_spec.encryption_key_uid.as_ref()
                                            && req_enc_uid
                                                .explicit_literal_identifier_text()
                                                .is_some()
                                            && !resp_enc_uid.as_ref().is_some_and(|resp| {
                                                resp.matches_explicit_literal_request(Some(
                                                    req_enc_uid,
                                                ))
                                            })
                                        {
                                            return false;
                                        }
                                        if let Some(req_mac_uid) =
                                            req_spec.mac_signature_key_uid.as_ref()
                                            && req_mac_uid
                                                .explicit_literal_identifier_text()
                                                .is_some()
                                            && !resp_mac_uid.as_ref().is_some_and(|resp| {
                                                resp.matches_explicit_literal_request(Some(
                                                    req_mac_uid,
                                                ))
                                            })
                                        {
                                            return false;
                                        }
                                        if !crypto_params_match(
                                            req_spec.encryption_crypto_params.as_deref(),
                                            resp_enc_crypto_params.as_deref(),
                                        ) {
                                            return false;
                                        }
                                        if !crypto_params_match(
                                            req_spec.mac_signature_crypto_params.as_deref(),
                                            resp_mac_crypto_params.as_deref(),
                                        ) {
                                            return false;
                                        }
                                        true
                                    }
                                    _ => false,
                                })
                            } else if unwrap_requested {
                                wrapping_data_item.is_none() && !key_value_is_wrapped_bytes
                            } else {
                                true
                            }
                        }
                        _ => false,
                    })
                }),
            _ => None,
        })
        .unwrap_or(true)
}

fn parse_unique_identifier(value: &ValueView<'_>) -> Option<UniqueIdentifier> {
    UniqueIdentifier::from_value_view(value)
}

fn item(raw_tag: u32, value: Value) -> Result<Item, ProtocolError> {
    Item::new(tag(raw_tag)?, value).map_err(protocol_model_error)
}

fn tag(raw_tag: u32) -> Result<Tag, ProtocolError> {
    RawTag::new(raw_tag)
        .and_then(|raw| raw.try_checked())
        .map_err(protocol_model_error)
}

fn protocol_model_error(error: ModelError) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        error,
    )
}
