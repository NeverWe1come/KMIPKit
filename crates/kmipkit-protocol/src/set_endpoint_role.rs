//! Typed KMIP 2.1 Set Endpoint Role request and response payloads (§6.1.54, Tables 331–333; §6.2.5, Tables 349–351).

use std::{error::Error, fmt};

use kmipkit_ttlv::{ModelError, Structure, Value, ValueView};

use crate::asynchronous::item;
use crate::{
    KmipOperationResult, ProtocolCauseCategory, ProtocolError, ProtocolErrorKind,
    RequestBatchItemView, ResponseBatchItemView, ResultMessage, ResultReason, ResultStatus,
    ResultValidationError,
};

/// The KMIP operation code for Set Endpoint Role (`0x0000_0032`).
pub const SET_ENDPOINT_ROLE_OPERATION: u32 = 0x0000_0032;
/// The KMIP tag for Endpoint Role (`0x0042_0151`).
pub const ENDPOINT_ROLE_TAG: u32 = 0x0042_0151;
/// The KMIP tag for Vendor Identification (`0x0042_009D`).
pub const VENDOR_IDENTIFICATION_TAG: u32 = 0x0042_009D;

const ENUMERATION_EXTENSION_MIN: u32 = 0x8000_0000;
const ENUMERATION_EXTENSION_MAX: u32 = 0x8FFF_FFFF;
const SUCCESS: u32 = 0;

/// An open KMIP Endpoint Role enumeration value (§11.19, Table 451).
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct EndpointRole(u32);

impl EndpointRole {
    /// Client endpoint role (`0x0000_0001`).
    pub const CLIENT: Self = Self(1);
    /// Server endpoint role (`0x0000_0002`).
    pub const SERVER: Self = Self(2);

    /// Constructs an Endpoint Role from an arbitrary unsigned 32-bit integer.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw unsigned 32-bit integer.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Returns true if this value is an assigned standard role.
    #[must_use]
    pub const fn is_known(self) -> bool {
        matches!(self.0, 1 | 2)
    }

    /// Returns true if this value is in the extension range (`0x8000_0000..=0x8FFF_FFFF`).
    #[must_use]
    pub const fn is_extension(self) -> bool {
        self.0 >= ENUMERATION_EXTENSION_MIN && self.0 <= ENUMERATION_EXTENSION_MAX
    }

    /// Returns true if this value is a valid KMIP Endpoint Role (`Client`, `Server`,
    /// or an extension in `0x8000_0000..=0x8FFF_FFFF`).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.is_known() || self.is_extension()
    }

    /// Returns the normative wire name for known roles.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self.0 {
            1 => "Client",
            2 => "Server",
            _ => "Unknown",
        }
    }

    /// Parses an Endpoint Role from its exact wire name.
    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        match name {
            "Client" => Some(Self::CLIENT),
            "Server" => Some(Self::SERVER),
            _ => None,
        }
    }
}

impl fmt::Debug for EndpointRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EndpointRole({}: {})", self.0, self.wire_name())
    }
}

impl fmt::Display for EndpointRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.wire_name())
    }
}

/// A typed KMIP 2.1 Set Endpoint Role request (§6.1.54, Table 331; §6.2.5, Table 349).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetEndpointRoleRequest {
    endpoint_role: EndpointRole,
}

fn parse_role_field(
    payload: &kmipkit_ttlv::StructureView<'_>,
) -> Result<EndpointRole, SetEndpointRoleError> {
    if payload.children().is_empty() {
        return Err(SetEndpointRoleError::MissingRequiredField);
    }
    let [field] = payload.children() else {
        return Err(SetEndpointRoleError::InvalidPayloadStructure);
    };
    if field.tag().raw() != ENDPOINT_ROLE_TAG {
        return Err(SetEndpointRoleError::InvalidPayloadStructure);
    }
    field.with_value(|value| match value {
        ValueView::Enumeration(raw) => {
            let role = EndpointRole::from_raw(*raw);
            if role.is_valid() {
                Ok(role)
            } else {
                Err(SetEndpointRoleError::InvalidPayloadStructure)
            }
        }
        _ => Err(SetEndpointRoleError::InvalidPayloadStructure),
    })
}

fn strict_role(
    payload: &kmipkit_ttlv::StructureView<'_>,
) -> Result<EndpointRole, SetEndpointRoleError> {
    let role = parse_role_field(payload)?;
    if role.is_known() {
        Ok(role)
    } else {
        Err(SetEndpointRoleError::InvalidPayloadStructure)
    }
}

impl SetEndpointRoleRequest {
    /// Creates a new Set Endpoint Role request for the specified role.
    #[must_use]
    pub const fn new(endpoint_role: EndpointRole) -> Self {
        Self { endpoint_role }
    }

    /// Returns the target Endpoint Role.
    #[must_use]
    pub const fn endpoint_role(&self) -> EndpointRole {
        self.endpoint_role
    }

    /// Encodes the request payload into an ordered Structure.
    ///
    /// # Errors
    ///
    /// Returns a `ProtocolError` if TTLV structure construction fails.
    pub fn to_ttlv_payload(&self) -> Result<Structure, ProtocolError> {
        if !self.endpoint_role.is_valid() {
            return Err(ProtocolError::categorized(
                ProtocolErrorKind::InvalidValue,
                ProtocolCauseCategory::InvalidValue,
            ));
        }
        let mut structure = Structure::new();
        structure
            .try_push(item(
                ENDPOINT_ROLE_TAG,
                Value::enumeration(self.endpoint_role.raw()),
            )?)
            .map_err(protocol_model_error)?;
        Ok(structure)
    }

    /// Parses the standard request payload, requiring exactly one assigned Endpoint Role.
    ///
    /// # Errors
    /// Returns an error for a different operation or a non-standard payload.
    pub fn try_from_request_item_strict(
        item: RequestBatchItemView<'_>,
    ) -> Result<Self, SetEndpointRoleError> {
        if item.operation() != Some(SET_ENDPOINT_ROLE_OPERATION) {
            return Err(SetEndpointRoleError::UnexpectedOperation);
        }
        item.with_request_payload(|payload| strict_role(&payload))
            .ok_or(SetEndpointRoleError::MissingPayload)?
            .map(Self::new)
    }

    /// Parses a Set Endpoint Role request from a validated request batch item view (§6.2.5).
    ///
    /// # Errors
    ///
    /// Returns `SetEndpointRoleError` if the batch item is malformed or missing fields.
    pub fn try_from_request_item(
        item: RequestBatchItemView<'_>,
    ) -> Result<Self, SetEndpointRoleError> {
        if item.operation() != Some(SET_ENDPOINT_ROLE_OPERATION) {
            return Err(SetEndpointRoleError::UnexpectedOperation);
        }
        let endpoint_role = item
            .with_request_payload(|payload| parse_role_field(&payload))
            .ok_or(SetEndpointRoleError::MissingPayload)??;

        Ok(Self { endpoint_role })
    }
}

/// A typed Set Endpoint Role response item (§6.1.54, Table 332; §6.2.5, Table 350).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetEndpointRoleResponse {
    result: KmipOperationResult,
    endpoint_role: Option<EndpointRole>,
}

impl SetEndpointRoleResponse {
    /// Creates a successful response item.
    ///
    /// # Panics
    ///
    /// Panics if the internal success result construction fails.
    #[must_use]
    pub fn success(endpoint_role: EndpointRole) -> Self {
        Self {
            result: KmipOperationResult::new(ResultStatus::from_raw(SUCCESS), None, None)
                .expect("success result without reason is valid"),
            endpoint_role: Some(endpoint_role),
        }
    }

    /// Encodes only the assigned Endpoint Role for a successful standard response.
    ///
    /// # Errors
    /// Returns an error if this is not a successful response with an assigned role.
    pub fn to_ttlv_payload_strict(&self) -> Result<Structure, ProtocolError> {
        let role = self
            .endpoint_role
            .filter(|role| role.is_known())
            .ok_or_else(|| {
                ProtocolError::categorized(
                    ProtocolErrorKind::InvalidValue,
                    ProtocolCauseCategory::InvalidValue,
                )
            })?;
        SetEndpointRoleRequest::new(role).to_ttlv_payload()
    }

    /// Encodes the response payload into an ordered Structure.
    ///
    /// # Errors
    ///
    /// Returns a `ProtocolError` if TTLV structure construction fails.
    pub fn to_ttlv_payload(&self) -> Result<Structure, ProtocolError> {
        if self.endpoint_role.is_some_and(|role| !role.is_valid()) {
            return Err(ProtocolError::categorized(
                ProtocolErrorKind::InvalidValue,
                ProtocolCauseCategory::InvalidValue,
            ));
        }
        let mut structure = Structure::new();
        if let Some(role) = self.endpoint_role {
            structure
                .try_push(item(ENDPOINT_ROLE_TAG, Value::enumeration(role.raw()))?)
                .map_err(protocol_model_error)?;
        }
        Ok(structure)
    }

    /// Parses a Set Endpoint Role response from a validated response batch item view.
    ///
    /// # Errors
    ///
    /// Returns `SetEndpointRoleError` if the response batch item structure is malformed.
    pub fn try_from_response_item(
        item: ResponseBatchItemView<'_>,
    ) -> Result<Self, SetEndpointRoleError> {
        if item.operation() != Some(SET_ENDPOINT_ROLE_OPERATION) {
            return Err(SetEndpointRoleError::UnexpectedOperation);
        }
        let status = item
            .result_status()
            .ok_or(SetEndpointRoleError::MissingResultStatus)?;
        let result_message = item.with_result_message(|text| ResultMessage::new(text.to_owned()));
        let result = operation_result(status, item.result_reason(), result_message)?;

        if status.raw() != SUCCESS {
            return Ok(Self {
                result,
                endpoint_role: None,
            });
        }

        let endpoint_role = item
            .with_response_payload(|payload| parse_role_field(&payload))
            .ok_or(SetEndpointRoleError::MissingPayload)??;

        Ok(Self {
            result,
            endpoint_role: Some(endpoint_role),
        })
    }

    /// Parses a standard response. Successful replies carry one assigned role.
    /// Replies with another status omit the payload.
    ///
    /// # Errors
    /// Returns an error for a non-standard or malformed response.
    pub fn try_from_response_item_strict(
        item: ResponseBatchItemView<'_>,
    ) -> Result<Self, SetEndpointRoleError> {
        if item.operation() != Some(SET_ENDPOINT_ROLE_OPERATION) {
            return Err(SetEndpointRoleError::UnexpectedOperation);
        }
        let status = item
            .result_status()
            .ok_or(SetEndpointRoleError::MissingResultStatus)?;
        let payload = item.with_response_payload(|payload| strict_role(&payload));
        let endpoint_role = if status.raw() == SUCCESS {
            Some(payload.ok_or(SetEndpointRoleError::MissingPayload)??)
        } else if payload.is_some() {
            return Err(SetEndpointRoleError::InvalidPayloadStructure);
        } else {
            None
        };
        let result_message = item.with_result_message(|text| ResultMessage::new(text.to_owned()));
        let result = operation_result(status, item.result_reason(), result_message)?;
        Ok(Self {
            result,
            endpoint_role,
        })
    }

    /// Returns the common KMIP operation result metadata.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        &self.result
    }

    /// Returns the accepted Endpoint Role if the operation succeeded.
    #[must_use]
    pub const fn endpoint_role(&self) -> Option<EndpointRole> {
        self.endpoint_role
    }

    /// Unwraps the accepted Endpoint Role, or returns an error if rejected.
    ///
    /// # Errors
    ///
    /// Returns `SetEndpointRoleError` if the server rejected the operation or fields were missing.
    pub fn into_result(self) -> Result<EndpointRole, SetEndpointRoleError> {
        if self.result.status().raw() == SUCCESS {
            self.endpoint_role
                .ok_or(SetEndpointRoleError::MissingRequiredField)
        } else {
            Err(SetEndpointRoleError::ServerRejected(self.result))
        }
    }
}

/// Errors returned while parsing or evaluating Set Endpoint Role operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SetEndpointRoleError {
    /// The response batch item operation did not match Set Endpoint Role.
    UnexpectedOperation,
    /// The response batch item was missing a Result Status.
    MissingResultStatus,
    /// Invalid combination of Result Status and Result Reason.
    InvalidResultCombination(ResultValidationError),
    /// Successful operation response was missing its payload.
    MissingPayload,
    /// Malformed field type in payload structure.
    InvalidPayloadStructure,
    /// Missing required Endpoint Role field in payload.
    MissingRequiredField,
    /// The server rejected the Set Endpoint Role operation.
    ServerRejected(KmipOperationResult),
}

impl fmt::Display for SetEndpointRoleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedOperation => write!(f, "item operation was not Set Endpoint Role"),
            Self::MissingResultStatus => write!(f, "response item is missing a result status"),
            Self::InvalidResultCombination(err) => write!(f, "invalid result status/reason: {err}"),
            Self::MissingPayload => {
                write!(f, "successful Set Endpoint Role response omitted payload")
            }
            Self::InvalidPayloadStructure => {
                write!(f, "malformed Set Endpoint Role payload structure")
            }
            Self::MissingRequiredField => {
                write!(f, "response payload missing required Endpoint Role field")
            }
            Self::ServerRejected(res) => {
                write!(f, "server rejected Set Endpoint Role: {:?}", res.status())
            }
        }
    }
}

impl Error for SetEndpointRoleError {}

pub(crate) fn protocol_model_error(error: ModelError) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        error,
    )
}

pub(crate) fn operation_result(
    status: ResultStatus,
    reason: Option<ResultReason>,
    message: Option<ResultMessage>,
) -> Result<KmipOperationResult, SetEndpointRoleError> {
    KmipOperationResult::new(status, reason, message)
        .map_err(SetEndpointRoleError::InvalidResultCombination)
}
