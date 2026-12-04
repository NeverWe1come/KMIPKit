//! Payload-free message shape validation.

use std::collections::HashSet;
use std::error::Error;
use std::fmt;

use kmipkit_ttlv::{Item, ItemType, StructureView, ValueView};

use crate::{KmipOperationResult, ResultReason, ResultStatus};

use super::version::ProtocolVersion;

const PROTOCOL_VERSION: u32 = 0x0042_0069;
const PROTOCOL_VERSION_MAJOR: u32 = 0x0042_006A;
const PROTOCOL_VERSION_MINOR: u32 = 0x0042_006B;
const ASYNCHRONOUS_INDICATOR: u32 = 0x0042_0007;
const ASYNCHRONOUS_CORRELATION_VALUE: u32 = 0x0042_0006;
const ATTESTATION_CAPABLE_INDICATOR: u32 = 0x0042_00D3;
const ATTESTATION_TYPE: u32 = 0x0042_00C7;
const AUTHENTICATION: u32 = 0x0042_000C;
const BATCH_COUNT: u32 = 0x0042_000D;
const BATCH_ERROR_CONTINUATION_OPTION: u32 = 0x0042_000E;
const BATCH_ITEM: u32 = 0x0042_000F;
const BATCH_ORDER_OPTION: u32 = 0x0042_0010;
const CHECK_OPERATION: u32 = 0x0000_0009;
const CLIENT_CORRELATION_VALUE: u32 = 0x0042_0105;
const CRITICALITY_INDICATOR: u32 = 0x0042_0026;
const EPHEMERAL: u32 = 0x0042_0154;
const MAXIMUM_RESPONSE_SIZE: u32 = 0x0042_0050;
const MESSAGE_EXTENSION: u32 = 0x0042_0051;
const NONCE: u32 = 0x0042_00C8;
const OPERATION: u32 = 0x0042_005C;
const REQUEST_HEADER: u32 = 0x0042_0077;
const REQUEST_PAYLOAD: u32 = 0x0042_0079;
const RESPONSE_HEADER: u32 = 0x0042_007A;
const RESPONSE_PAYLOAD: u32 = 0x0042_007C;
const RESULT_MESSAGE: u32 = 0x0042_007D;
const RESULT_REASON: u32 = 0x0042_007E;
const RESULT_STATUS: u32 = 0x0042_007F;
const SERVER_CORRELATION_VALUE: u32 = 0x0042_0106;
const SERVER_HASHED_PASSWORD: u32 = 0x0042_0155;
const TIME_STAMP: u32 = 0x0042_0092;
const UNIQUE_BATCH_ITEM_ID: u32 = 0x0042_0093;
const VENDOR_EXTENSION: u32 = 0x0042_009C;
const VENDOR_IDENTIFICATION: u32 = 0x0042_009D;

/// Safe category for a rejected request/response message structure.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageValidationErrorKind {
    /// A required message, header, batch item, or field is absent.
    MissingRequiredField,
    /// A singleton message/header/batch field appears more than once.
    DuplicateField,
    /// A known field appears before an earlier field in its KMIP table.
    FieldOutOfOrder,
    /// A known field has a TTLV Item Type different from its table type.
    WrongItemType,
    /// Batch Count is negative, zero, or otherwise outside the represented range.
    InvalidBatchCount,
    /// Batch Count does not equal the number of Batch Items.
    BatchCountMismatch,
    /// A batch option appears on a single-item request.
    InvalidSingleItemOption,
    /// A result's reason, message, payload, or asynchronous fields conflict.
    InvalidResult,
    /// A represented value violates a structural field constraint.
    InvalidFieldValue,
}

impl fmt::Display for MessageValidationErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::MissingRequiredField => "required message field is missing",
            Self::DuplicateField => "message field is duplicated",
            Self::FieldOutOfOrder => "message field is out of order",
            Self::WrongItemType => "message field has the wrong TTLV type",
            Self::InvalidBatchCount => "message Batch Count is invalid",
            Self::BatchCountMismatch => "message Batch Count does not match its items",
            Self::InvalidSingleItemOption => "batch option is invalid for a single-item message",
            Self::InvalidResult => "response result fields are inconsistent",
            Self::InvalidFieldValue => "message field value is invalid",
        };
        formatter.write_str(message)
    }
}

/// A structural error that retains only a safe category and numeric indexes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageValidationError {
    kind: MessageValidationErrorKind,
    structure_index: Option<usize>,
    field_index: Option<usize>,
}

impl MessageValidationError {
    const fn new(
        kind: MessageValidationErrorKind,
        structure_index: Option<usize>,
        field_index: Option<usize>,
    ) -> Self {
        Self {
            kind,
            structure_index,
            field_index,
        }
    }

    /// Returns the safe structural failure category.
    #[must_use]
    pub const fn kind(self) -> MessageValidationErrorKind {
        self.kind
    }

    /// Returns the top-level Structure item index, when available.
    #[must_use]
    pub const fn structure_index(self) -> Option<usize> {
        self.structure_index
    }

    /// Returns the field index within the reported Structure, when available.
    #[must_use]
    pub const fn field_index(self) -> Option<usize> {
        self.field_index
    }
}

impl fmt::Display for MessageValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.kind)?;
        if let Some(structure_index) = self.structure_index {
            write!(formatter, " at structure item {structure_index}")?;
        }
        if let Some(field_index) = self.field_index {
            write!(formatter, ", field {field_index}")?;
        }
        Ok(())
    }
}

impl Error for MessageValidationError {}

/// Metadata retained by a successfully validated request.
#[derive(Clone, Copy)]
pub(super) struct ValidatedRequestHeader {
    pub(super) protocol_version: ProtocolVersion,
    pub(super) batch_count: Option<i32>,
}

/// Metadata retained by a successfully validated response.
#[derive(Clone, Copy)]
pub(super) struct ValidatedResponseHeader {
    pub(super) protocol_version: ProtocolVersion,
    pub(super) time_stamp: i64,
    pub(super) batch_count: Option<i32>,
}

/// Validated positions and the copied required header values for a request.
pub(super) struct ValidatedRequestMessage {
    pub(super) header_index: usize,
    pub(super) batch_indices: Vec<usize>,
    pub(super) header: ValidatedRequestHeader,
}

/// Validated positions and the copied required header values for a response.
pub(super) struct ValidatedResponseMessage {
    pub(super) header_index: usize,
    pub(super) batch_indices: Vec<usize>,
    pub(super) header: ValidatedResponseHeader,
}

#[derive(Clone, Copy)]
struct FieldSpec {
    tag: u32,
    item_type: ItemType,
    repeatable: bool,
}

const fn field(tag: u32, item_type: ItemType) -> FieldSpec {
    FieldSpec {
        tag,
        item_type,
        repeatable: false,
    }
}

const fn repeated_field(tag: u32, item_type: ItemType) -> FieldSpec {
    FieldSpec {
        tag,
        item_type,
        repeatable: true,
    }
}

const VERSION_FIELDS: &[FieldSpec] = &[
    field(PROTOCOL_VERSION_MAJOR, ItemType::Integer),
    field(PROTOCOL_VERSION_MINOR, ItemType::Integer),
];
const REQUEST_HEADER_FIELDS: &[FieldSpec] = &[
    field(PROTOCOL_VERSION, ItemType::Structure),
    field(MAXIMUM_RESPONSE_SIZE, ItemType::Integer),
    field(CLIENT_CORRELATION_VALUE, ItemType::TextString),
    field(SERVER_CORRELATION_VALUE, ItemType::TextString),
    field(ASYNCHRONOUS_INDICATOR, ItemType::Enumeration),
    field(ATTESTATION_CAPABLE_INDICATOR, ItemType::Boolean),
    repeated_field(ATTESTATION_TYPE, ItemType::Enumeration),
    field(AUTHENTICATION, ItemType::Structure),
    field(BATCH_ERROR_CONTINUATION_OPTION, ItemType::Enumeration),
    field(BATCH_ORDER_OPTION, ItemType::Boolean),
    field(TIME_STAMP, ItemType::DateTime),
    field(BATCH_COUNT, ItemType::Integer),
];
const REQUEST_HEADER_FIELDS_V3: &[FieldSpec] = &[
    field(PROTOCOL_VERSION, ItemType::Structure),
    field(MAXIMUM_RESPONSE_SIZE, ItemType::Integer),
    field(CLIENT_CORRELATION_VALUE, ItemType::TextString),
    field(SERVER_CORRELATION_VALUE, ItemType::TextString),
    field(ASYNCHRONOUS_INDICATOR, ItemType::Enumeration),
    field(ATTESTATION_CAPABLE_INDICATOR, ItemType::Boolean),
    repeated_field(ATTESTATION_TYPE, ItemType::Enumeration),
    field(AUTHENTICATION, ItemType::Structure),
    field(BATCH_ERROR_CONTINUATION_OPTION, ItemType::Enumeration),
    field(TIME_STAMP, ItemType::DateTime),
];
const RESPONSE_HEADER_FIELDS: &[FieldSpec] = &[
    field(PROTOCOL_VERSION, ItemType::Structure),
    field(TIME_STAMP, ItemType::DateTime),
    field(NONCE, ItemType::Structure),
    field(SERVER_HASHED_PASSWORD, ItemType::ByteString),
    repeated_field(ATTESTATION_TYPE, ItemType::Enumeration),
    field(CLIENT_CORRELATION_VALUE, ItemType::TextString),
    field(SERVER_CORRELATION_VALUE, ItemType::TextString),
    field(BATCH_COUNT, ItemType::Integer),
];
const RESPONSE_HEADER_FIELDS_V3: &[FieldSpec] = &[
    field(PROTOCOL_VERSION, ItemType::Structure),
    field(TIME_STAMP, ItemType::DateTime),
    field(NONCE, ItemType::Structure),
    field(SERVER_HASHED_PASSWORD, ItemType::ByteString),
    repeated_field(ATTESTATION_TYPE, ItemType::Enumeration),
    field(CLIENT_CORRELATION_VALUE, ItemType::TextString),
    field(SERVER_CORRELATION_VALUE, ItemType::TextString),
];
const REQUEST_BATCH_FIELDS: &[FieldSpec] = &[
    field(OPERATION, ItemType::Enumeration),
    field(EPHEMERAL, ItemType::Boolean),
    field(UNIQUE_BATCH_ITEM_ID, ItemType::ByteString),
    field(REQUEST_PAYLOAD, ItemType::Structure),
    repeated_field(MESSAGE_EXTENSION, ItemType::Structure),
];
const REQUEST_BATCH_FIELDS_WITH_ID: &[FieldSpec] = &[
    field(OPERATION, ItemType::Enumeration),
    field(EPHEMERAL, ItemType::Boolean),
    field(UNIQUE_BATCH_ITEM_ID, ItemType::ByteString),
    field(REQUEST_PAYLOAD, ItemType::Structure),
    repeated_field(MESSAGE_EXTENSION, ItemType::Structure),
];
const REQUEST_BATCH_FIELDS_V3: &[FieldSpec] = &[
    field(OPERATION, ItemType::Enumeration),
    field(EPHEMERAL, ItemType::Enumeration),
    field(REQUEST_PAYLOAD, ItemType::Structure),
    repeated_field(MESSAGE_EXTENSION, ItemType::Structure),
];
const RESPONSE_BATCH_FIELDS: &[FieldSpec] = &[
    field(OPERATION, ItemType::Enumeration),
    field(UNIQUE_BATCH_ITEM_ID, ItemType::ByteString),
    field(RESULT_STATUS, ItemType::Enumeration),
    field(RESULT_REASON, ItemType::Enumeration),
    field(RESULT_MESSAGE, ItemType::TextString),
    field(ASYNCHRONOUS_CORRELATION_VALUE, ItemType::ByteString),
    field(RESPONSE_PAYLOAD, ItemType::Structure),
    field(MESSAGE_EXTENSION, ItemType::Structure),
];
const RESPONSE_BATCH_FIELDS_V3: &[FieldSpec] = &[
    field(OPERATION, ItemType::Enumeration),
    field(RESULT_STATUS, ItemType::Enumeration),
    field(RESULT_REASON, ItemType::Enumeration),
    field(RESULT_MESSAGE, ItemType::TextString),
    field(ASYNCHRONOUS_CORRELATION_VALUE, ItemType::ByteString),
    field(RESPONSE_PAYLOAD, ItemType::Structure),
    field(MESSAGE_EXTENSION, ItemType::Structure),
];
const MESSAGE_EXTENSION_FIELDS: &[FieldSpec] = &[
    field(VENDOR_IDENTIFICATION, ItemType::TextString),
    field(CRITICALITY_INDICATOR, ItemType::Boolean),
    field(VENDOR_EXTENSION, ItemType::Structure),
];
pub(super) fn validate_request_message(
    root: &StructureView<'_>,
) -> Result<ValidatedRequestMessage, MessageValidationError> {
    let mut header: Option<(usize, ValidatedRequestHeader)> = None;
    let mut batch_indices = Vec::new();
    let mut request_ids = HashSet::<Vec<u8>>::new();

    for (index, child) in root.children().iter().enumerate() {
        match child.tag().raw() {
            REQUEST_HEADER => {
                if header.is_some() {
                    return Err(error(
                        MessageValidationErrorKind::DuplicateField,
                        Some(index),
                        None,
                    ));
                }
                let header_value = with_structure(child, index, None, |view| {
                    validate_request_header(&view, index)
                })?;
                header = Some((index, header_value));
            }
            RESPONSE_HEADER => {
                return Err(error(
                    MessageValidationErrorKind::InvalidFieldValue,
                    Some(index),
                    None,
                ));
            }
            BATCH_ITEM => {
                if header.is_none() {
                    return Err(error(
                        MessageValidationErrorKind::FieldOutOfOrder,
                        Some(index),
                        None,
                    ));
                }
                let is_v3 = header
                    .as_ref()
                    .is_some_and(|(_, h)| h.protocol_version.major() == 3);
                let multi_item_request = header.as_ref().is_some_and(|(_, validated_header)| {
                    validated_header.batch_count.is_some_and(|count| count > 1)
                });
                let item_id = with_structure(child, index, None, |view| {
                    validate_request_batch_item(&view, index, multi_item_request, is_v3)
                })?;
                if let Some(item_id) = item_id
                    && !request_ids.insert(item_id)
                {
                    return Err(error(
                        MessageValidationErrorKind::InvalidFieldValue,
                        Some(index),
                        None,
                    ));
                }
                batch_indices.push(index);
            }
            _ => {}
        }
    }

    let Some((header_index, header)) = header else {
        return Err(error(
            MessageValidationErrorKind::MissingRequiredField,
            None,
            None,
        ));
    };
    if batch_indices.is_empty() {
        return Err(error(
            MessageValidationErrorKind::MissingRequiredField,
            Some(header_index),
            None,
        ));
    }
    if let Some(batch_count) = header.batch_count
        && usize::try_from(batch_count).ok() != Some(batch_indices.len())
    {
        return Err(error(
            MessageValidationErrorKind::BatchCountMismatch,
            Some(header_index),
            None,
        ));
    }

    Ok(ValidatedRequestMessage {
        header_index,
        batch_indices,
        header,
    })
}

pub(super) fn validate_response_message(
    root: &StructureView<'_>,
) -> Result<ValidatedResponseMessage, MessageValidationError> {
    let mut header: Option<(usize, ValidatedResponseHeader)> = None;
    let mut batch_indices = Vec::new();

    for (index, child) in root.children().iter().enumerate() {
        match child.tag().raw() {
            RESPONSE_HEADER => {
                if header.is_some() {
                    return Err(error(
                        MessageValidationErrorKind::DuplicateField,
                        Some(index),
                        None,
                    ));
                }
                let header_value = with_structure(child, index, None, |view| {
                    validate_response_header(&view, index)
                })?;
                header = Some((index, header_value));
            }
            REQUEST_HEADER => {
                return Err(error(
                    MessageValidationErrorKind::InvalidFieldValue,
                    Some(index),
                    None,
                ));
            }
            BATCH_ITEM => {
                if header.is_none() {
                    return Err(error(
                        MessageValidationErrorKind::FieldOutOfOrder,
                        Some(index),
                        None,
                    ));
                }
                let is_v3 = header
                    .as_ref()
                    .is_some_and(|(_, h)| h.protocol_version.major() == 3);
                if !is_v3 && crate::attribute::item_contains_v3_only_type(child) {
                    return Err(error(
                        MessageValidationErrorKind::InvalidFieldValue,
                        Some(index),
                        None,
                    ));
                }
                with_structure(child, index, None, |view| {
                    validate_response_batch_item(&view, index, is_v3)
                })?;
                batch_indices.push(index);
            }
            _ => {}
        }
    }

    let Some((header_index, header)) = header else {
        return Err(error(
            MessageValidationErrorKind::MissingRequiredField,
            None,
            None,
        ));
    };
    if batch_indices.is_empty() {
        return Err(error(
            MessageValidationErrorKind::MissingRequiredField,
            Some(header_index),
            None,
        ));
    }
    if let Some(batch_count) = header.batch_count
        && usize::try_from(batch_count).ok() != Some(batch_indices.len())
    {
        return Err(error(
            MessageValidationErrorKind::BatchCountMismatch,
            Some(header_index),
            None,
        ));
    }

    Ok(ValidatedResponseMessage {
        header_index,
        batch_indices,
        header,
    })
}

fn validate_request_header(
    view: &StructureView<'_>,
    top_index: usize,
) -> Result<ValidatedRequestHeader, MessageValidationError> {
    let version_item = required_child(view.children(), PROTOCOL_VERSION, top_index)?;
    let protocol_version = with_structure(version_item, top_index, None, |view| {
        validate_protocol_version(&view)
    })?;

    if protocol_version.major() == 3 {
        for child in view.children() {
            if matches!(child.tag().raw(), BATCH_COUNT | BATCH_ORDER_OPTION) {
                return Err(error(
                    MessageValidationErrorKind::InvalidFieldValue,
                    Some(top_index),
                    None,
                ));
            }
        }
        validate_fields(
            view.children(),
            REQUEST_HEADER_FIELDS_V3,
            &[PROTOCOL_VERSION],
            Some(top_index),
        )?;
        Ok(ValidatedRequestHeader {
            protocol_version,
            batch_count: None,
        })
    } else {
        validate_fields(
            view.children(),
            REQUEST_HEADER_FIELDS,
            &[PROTOCOL_VERSION, BATCH_COUNT],
            Some(top_index),
        )?;
        let count_item = required_child(view.children(), BATCH_COUNT, top_index)?;
        let batch_count = integer_value(count_item).ok_or_else(|| {
            error(
                MessageValidationErrorKind::WrongItemType,
                Some(top_index),
                None,
            )
        })?;
        if batch_count < 1 {
            return Err(error(
                MessageValidationErrorKind::InvalidBatchCount,
                Some(top_index),
                None,
            ));
        }
        if batch_count == 1
            && view.children().iter().any(|item| {
                matches!(
                    item.tag().raw(),
                    BATCH_ORDER_OPTION | BATCH_ERROR_CONTINUATION_OPTION
                )
            })
        {
            return Err(error(
                MessageValidationErrorKind::InvalidSingleItemOption,
                Some(top_index),
                None,
            ));
        }
        Ok(ValidatedRequestHeader {
            protocol_version,
            batch_count: Some(batch_count),
        })
    }
}

fn validate_response_header(
    view: &StructureView<'_>,
    top_index: usize,
) -> Result<ValidatedResponseHeader, MessageValidationError> {
    let version_item = required_child(view.children(), PROTOCOL_VERSION, top_index)?;
    let protocol_version = with_structure(version_item, top_index, None, |view| {
        validate_protocol_version(&view)
    })?;
    let time_stamp = required_child(view.children(), TIME_STAMP, top_index)?
        .with_value(|value| match value {
            ValueView::DateTime(raw) => Some(*raw),
            _ => None,
        })
        .ok_or_else(|| {
            error(
                MessageValidationErrorKind::WrongItemType,
                Some(top_index),
                None,
            )
        })?;

    if protocol_version.major() == 3 {
        for child in view.children() {
            if child.tag().raw() == BATCH_COUNT {
                return Err(error(
                    MessageValidationErrorKind::InvalidFieldValue,
                    Some(top_index),
                    None,
                ));
            }
        }
        validate_fields(
            view.children(),
            RESPONSE_HEADER_FIELDS_V3,
            &[PROTOCOL_VERSION, TIME_STAMP],
            Some(top_index),
        )?;
        Ok(ValidatedResponseHeader {
            protocol_version,
            time_stamp,
            batch_count: None,
        })
    } else {
        validate_fields(
            view.children(),
            RESPONSE_HEADER_FIELDS,
            &[PROTOCOL_VERSION, TIME_STAMP, BATCH_COUNT],
            Some(top_index),
        )?;
        let wrong_type = MessageValidationErrorKind::WrongItemType;
        let Some(batch_count) =
            integer_value(required_child(view.children(), BATCH_COUNT, top_index)?)
        else {
            return Err(error(wrong_type, Some(top_index), None)); // COVERAGE-EXCLUDE: validate_fields checks the type first.
        };
        if batch_count < 1 {
            return Err(error(
                MessageValidationErrorKind::InvalidBatchCount,
                Some(top_index),
                None,
            ));
        }
        Ok(ValidatedResponseHeader {
            protocol_version,
            time_stamp,
            batch_count: Some(batch_count),
        })
    }
}

fn validate_protocol_version(
    view: &StructureView<'_>,
) -> Result<ProtocolVersion, MessageValidationError> {
    validate_fields(
        view.children(),
        VERSION_FIELDS,
        &[PROTOCOL_VERSION_MAJOR, PROTOCOL_VERSION_MINOR],
        None,
    )?;
    let major = integer_value(required_child(view.children(), PROTOCOL_VERSION_MAJOR, 0)?)
        .ok_or_else(|| error(MessageValidationErrorKind::WrongItemType, None, None))?;
    let minor = integer_value(required_child(view.children(), PROTOCOL_VERSION_MINOR, 0)?)
        .ok_or_else(|| error(MessageValidationErrorKind::WrongItemType, None, None))?;
    Ok(ProtocolVersion::from_raw(major, minor))
}

fn validate_request_batch_item(
    view: &StructureView<'_>,
    top_index: usize,
    require_unique_batch_item_id: bool,
    is_v3: bool,
) -> Result<Option<Vec<u8>>, MessageValidationError> {
    if is_v3 {
        for child in view.children() {
            if child.tag().raw() == UNIQUE_BATCH_ITEM_ID {
                return Err(error(
                    MessageValidationErrorKind::InvalidFieldValue,
                    Some(top_index),
                    None,
                ));
            }
        }
        validate_fields(
            view.children(),
            REQUEST_BATCH_FIELDS_V3,
            &[OPERATION, REQUEST_PAYLOAD],
            Some(top_index),
        )?;
        for (index, child) in view.children().iter().enumerate() {
            if child.tag().raw() == MESSAGE_EXTENSION {
                with_structure(child, top_index, Some(index), |view| {
                    validate_message_extension(&view)
                })?;
            }
        }
        Ok(None)
    } else {
        let required_fields = if require_unique_batch_item_id {
            &[OPERATION, UNIQUE_BATCH_ITEM_ID, REQUEST_PAYLOAD][..]
        } else {
            &[OPERATION, REQUEST_PAYLOAD][..]
        };
        validate_fields(
            view.children(),
            if require_unique_batch_item_id {
                REQUEST_BATCH_FIELDS_WITH_ID
            } else {
                REQUEST_BATCH_FIELDS
            },
            required_fields,
            Some(top_index),
        )?;
        let id = view
            .children()
            .iter()
            .find(|child| child.tag().raw() == UNIQUE_BATCH_ITEM_ID)
            .and_then(byte_string_value);
        for (index, child) in view.children().iter().enumerate() {
            if child.tag().raw() == MESSAGE_EXTENSION {
                with_structure(child, top_index, Some(index), |view| {
                    validate_message_extension(&view)
                })?;
            }
        }
        Ok(id)
    }
}

#[allow(clippy::too_many_lines)] // Keep response status and payload rules together for one batch item.
fn validate_response_batch_item(
    view: &StructureView<'_>,
    top_index: usize,
    is_v3: bool,
) -> Result<(), MessageValidationError> {
    if is_v3 {
        for child in view.children() {
            if child.tag().raw() == UNIQUE_BATCH_ITEM_ID {
                return Err(error(
                    MessageValidationErrorKind::InvalidFieldValue,
                    Some(top_index),
                    None,
                ));
            }
        }
        validate_fields(
            view.children(),
            RESPONSE_BATCH_FIELDS_V3,
            &[RESULT_STATUS],
            Some(top_index),
        )?;
    } else {
        validate_fields(
            view.children(),
            RESPONSE_BATCH_FIELDS,
            &[RESULT_STATUS],
            Some(top_index),
        )?;
    }
    let status_value =
        enumeration_value(required_child(view.children(), RESULT_STATUS, top_index)?).ok_or_else(
            || {
                error(
                    MessageValidationErrorKind::WrongItemType,
                    Some(top_index),
                    None,
                )
            },
        )?;
    let status = ResultStatus::from_raw(status_value);
    let reason = view
        .children()
        .iter()
        .find(|child| child.tag().raw() == RESULT_REASON)
        .and_then(enumeration_value)
        .map(ResultReason::from_raw);
    KmipOperationResult::new(status, reason, None).map_err(|_| {
        error(
            MessageValidationErrorKind::InvalidResult,
            Some(top_index),
            None,
        )
    })?;

    let is_success = status.known_name() == Some("Success");
    let is_failure = status.known_name() == Some("Operation Failed");
    let is_pending = status.known_name() == Some("Operation Pending");
    let is_undone = status.known_name() == Some("Operation Undone");
    let result_message = view
        .children()
        .iter()
        .any(|child| child.tag().raw() == RESULT_MESSAGE);
    let response_payload = view
        .children()
        .iter()
        .any(|child| child.tag().raw() == RESPONSE_PAYLOAD);
    let async_correlation = view
        .children()
        .iter()
        .any(|child| child.tag().raw() == ASYNCHRONOUS_CORRELATION_VALUE);
    let operation = view
        .children()
        .iter()
        .find(|child| child.tag().raw() == OPERATION)
        .and_then(enumeration_value);
    // §6.1.7 says Check returns the policy attributes that caused a denial.
    // This operation-specific response payload is the exception to §8.6's
    // general success/failure Response Payload shape.
    let check_denial_with_payload = is_failure && operation == Some(CHECK_OPERATION);
    if (is_success || is_pending) && result_message {
        return Err(error(
            MessageValidationErrorKind::InvalidResult,
            Some(top_index),
            None,
        ));
    }
    // Notify (0x1B) and Put (0x1C) acknowledge success without a Response Payload.
    let s2c_acknowledgement = is_success && matches!(operation, Some(0x1B | 0x1C));
    // Operation Pending and Operation Undone may omit Response Payload.
    // In KMIP 3.0 (is_v3), Ephemeral = Empty may also omit Response Payload on Success;
    // operation-level / request-conditioned parsers enforce required Response Payload otherwise.
    let valid_payload_presence = if is_failure {
        !response_payload || check_denial_with_payload
    } else if is_pending || is_undone {
        true
    } else {
        response_payload || s2c_acknowledgement || is_v3
    };
    if !valid_payload_presence {
        return Err(error(
            MessageValidationErrorKind::InvalidResult,
            Some(top_index),
            None,
        ));
    }
    if is_pending && !async_correlation {
        return Err(error(
            MessageValidationErrorKind::MissingRequiredField,
            Some(top_index),
            None,
        ));
    }
    for (index, child) in view.children().iter().enumerate() {
        if child.tag().raw() == MESSAGE_EXTENSION {
            with_structure(child, top_index, Some(index), |view| {
                validate_message_extension(&view)
            })?;
        }
    }
    Ok(())
}

fn validate_message_extension(view: &StructureView<'_>) -> Result<(), MessageValidationError> {
    validate_fields(
        view.children(),
        MESSAGE_EXTENSION_FIELDS,
        &[
            VENDOR_IDENTIFICATION,
            CRITICALITY_INDICATOR,
            VENDOR_EXTENSION,
        ],
        None,
    )?;
    // §9.13 requires a value that identifies the vendor; empty text cannot do so.
    let vendor_is_valid = required_child(view.children(), VENDOR_IDENTIFICATION, 0)?
        .with_value(|value| match value {
            ValueView::TextString(value) => Some(
                !value.is_empty()
                    && value
                        .as_bytes()
                        .iter()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'.')),
            ),
            _ => None,
        })
        .ok_or_else(|| error(MessageValidationErrorKind::WrongItemType, None, None))?;
    if !vendor_is_valid {
        return Err(error(
            MessageValidationErrorKind::InvalidFieldValue,
            None,
            None,
        ));
    }
    // §9.13 requires vendor-specific contents; §11.56 allocates extension tags in 0x54xxxx.
    let vendor_extension_is_populated = required_child(view.children(), VENDOR_EXTENSION, 0)?
        .with_value(|value| match value {
            ValueView::Structure(structure) => Some(
                structure
                    .children()
                    .iter()
                    .any(|child| (0x0054_0000..=0x0054_FFFF).contains(&child.tag().raw())),
            ),
            _ => None,
        })
        .ok_or_else(|| error(MessageValidationErrorKind::WrongItemType, None, None))?;
    if !vendor_extension_is_populated {
        return Err(error(
            MessageValidationErrorKind::InvalidFieldValue,
            None,
            None,
        ));
    }
    Ok(())
}

fn validate_fields(
    children: &[Item],
    schema: &[FieldSpec],
    required_tags: &[u32],
    structure_index: Option<usize>,
) -> Result<(), MessageValidationError> {
    let mut previous_rank: Option<usize> = None;
    let mut seen = vec![false; schema.len()];
    for (field_index, child) in children.iter().enumerate() {
        let Some((rank, spec)) = schema
            .iter()
            .enumerate()
            .find(|(_, spec)| spec.tag == child.tag().raw())
        else {
            continue;
        };
        if child.item_type() != spec.item_type {
            return Err(error(
                MessageValidationErrorKind::WrongItemType,
                structure_index,
                Some(field_index),
            ));
        }
        if previous_rank.is_some_and(|previous| rank < previous) {
            return Err(error(
                MessageValidationErrorKind::FieldOutOfOrder,
                structure_index,
                Some(field_index),
            ));
        }
        if seen[rank] && !spec.repeatable {
            return Err(error(
                MessageValidationErrorKind::DuplicateField,
                structure_index,
                Some(field_index),
            ));
        }
        seen[rank] = true;
        previous_rank = Some(rank);
    }
    for tag in required_tags {
        if !children.iter().any(|child| child.tag().raw() == *tag) {
            return Err(error(
                MessageValidationErrorKind::MissingRequiredField,
                structure_index,
                None,
            ));
        }
    }
    Ok(())
}

fn required_child(
    children: &[Item],
    tag: u32,
    structure_index: usize,
) -> Result<&Item, MessageValidationError> {
    children
        .iter()
        .find(|child| child.tag().raw() == tag)
        .ok_or_else(|| {
            error(
                MessageValidationErrorKind::MissingRequiredField,
                Some(structure_index),
                None,
            )
        })
}

fn with_structure<R>(
    item: &Item,
    structure_index: usize,
    field_index: Option<usize>,
    callback: impl for<'a> FnOnce(StructureView<'a>) -> Result<R, MessageValidationError>,
) -> Result<R, MessageValidationError> {
    item.with_value(|value| match value {
        ValueView::Structure(view) => callback(view),
        _ => Err(error(
            MessageValidationErrorKind::WrongItemType,
            Some(structure_index),
            field_index,
        )),
    })
}

fn integer_value(item: &Item) -> Option<i32> {
    item.with_value(|value| match value {
        ValueView::Integer(raw) => Some(*raw),
        _ => None,
    })
}

fn enumeration_value(item: &Item) -> Option<u32> {
    item.with_value(|value| match value {
        ValueView::Enumeration(raw) => Some(*raw),
        _ => None,
    })
}

fn byte_string_value(item: &Item) -> Option<Vec<u8>> {
    item.with_value(|value| match value {
        ValueView::ByteString(raw) => Some(raw.to_vec()),
        _ => None,
    })
}

fn error(
    kind: MessageValidationErrorKind,
    structure_index: Option<usize>,
    field_index: Option<usize>,
) -> MessageValidationError {
    MessageValidationError::new(kind, structure_index, field_index)
}

#[cfg(test)]
include!("../../tests/support/message_validation_unit.rs");
