//! Typed KMIP 2.1 Poll request and borrowed response view.

use std::fmt;

use kmipkit_ttlv::{Item, Structure, StructureView, ValueView};

use crate::asynchronous::{
    AsynchronousOperationError, SecretBytes, correlation_tag, is_failure, is_pending, item,
    operation_result, structure,
};
use crate::{
    CryptographicOperationResponseContext, EphemeralMode, KmipOperationResult, ProtocolError,
    ResponseBatchItemView, UniqueIdentifier,
};

const POLL_OPERATION: u32 = 0x0000_001A;
const EPHEMERAL_UID: u32 = 0x0042_0094;
const EPHEMERAL_PRIVATE_UID: u32 = 0x0042_0066;
const EPHEMERAL_PUBLIC_UID: u32 = 0x0042_006F;
const EPHEMERAL_DATA: u32 = 0x0042_00C2;

/// A typed Poll request for one previously Pending operation.
///
/// The correlation bytes are opaque and are kept in zeroizing storage. The
/// request is one-shot; creating or encoding it never initiates another Poll.
///
/// ```
/// use kmipkit_protocol::PollRequest;
///
/// let correlation = [0x00, 0xff, 0x80];
/// let request = PollRequest::new(&correlation);
/// let payload = request
///     .to_ttlv_payload()
///     .expect("the Poll fields are allocated by KMIP 2.1 Table 276");
/// assert_eq!(request.asynchronous_correlation_value(), correlation);
/// assert_eq!(payload.view().children().len(), 1);
/// ```
#[derive(Clone)]
pub struct PollRequest {
    asynchronous_correlation_value: SecretBytes,
    original_operation: Option<u32>,
}

impl PollRequest {
    /// Creates a Poll request from the exact server-issued correlation bytes.
    #[must_use]
    pub fn new(asynchronous_correlation_value: &[u8]) -> Self {
        Self {
            asynchronous_correlation_value: SecretBytes::new(asynchronous_correlation_value),
            original_operation: None,
        }
    }

    /// Associates this Poll request with the raw KMIP Operation enumeration of
    /// the original asynchronous request so terminal responses can be
    /// validated against that operation's synchronous contract even when
    /// returned under `Operation = Poll`.
    #[must_use]
    pub const fn with_original_operation(mut self, operation: u32) -> Self {
        self.original_operation = Some(operation);
        self
    }

    /// Returns the optional raw KMIP Operation enumeration of the original
    /// asynchronous request.
    #[must_use]
    pub const fn original_operation(&self) -> Option<u32> {
        self.original_operation
    }

    /// Returns a borrowed view of the exact correlation bytes supplied to `new`.
    #[must_use]
    pub fn asynchronous_correlation_value(&self) -> &[u8] {
        self.asynchronous_correlation_value.as_slice()
    }

    /// Builds the ordered Poll Request Payload from §6.1.38, Table 276.
    ///
    /// # Errors
    ///
    /// Returns a sanitized model error if an internally defined TTLV field
    /// cannot be represented.
    pub fn to_ttlv_payload(&self) -> Result<Structure, ProtocolError> {
        structure([item(
            correlation_tag(),
            self.asynchronous_correlation_value.clone().into_value(),
        )?])
    }
}

impl fmt::Debug for PollRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PollRequest")
            .field("asynchronous_correlation_value", &"[REDACTED]")
            .finish()
    }
}

/// A Poll result, retaining the original operation's response payload as
/// generic TTLV and lending Pending correlation bytes only to a callback.
pub struct PollResponse<'a> {
    item: ResponseBatchItemView<'a>,
    result: KmipOperationResult,
}

impl<'a> PollResponse<'a> {
    /// Converts one validated Poll response batch item.
    ///
    /// A Pending Poll response uses §6.1.38's special no-payload shape and
    /// requires the correlation field required by §8.6, Table 399. A terminal
    /// response keeps the original operation payload generic.
    ///
    /// # Errors
    ///
    /// Returns [`AsynchronousOperationError`] when the item names a different
    /// operation, omits Pending correlation bytes, or violates Poll response
    /// payload requirements.
    pub fn try_from_response_item(
        item: ResponseBatchItemView<'a>,
    ) -> Result<Self, AsynchronousOperationError> {
        if item.operation() != Some(POLL_OPERATION) {
            return Err(AsynchronousOperationError::UnexpectedOperation);
        }
        Self::try_from_polled_operation_item(item)
    }

    /// Parses a response after the client associated this item with a Poll request.
    ///
    /// When the response is terminal and carries a synchronous operation code
    /// (for example `Operation = Activate`), its payload is validated with that
    /// operation's synchronous response parser. Use
    /// [`Self::try_from_polled_operation_item_for_operation`] when associating a
    /// `Operation = Poll` terminal response with its original operation code.
    ///
    /// # Errors
    /// Rejects malformed result or payload fields and Pending under another opcode.
    pub fn try_from_polled_operation_item(
        item: ResponseBatchItemView<'a>,
    ) -> Result<Self, AsynchronousOperationError> {
        Self::try_from_polled_operation_item_for_operation(item, None)
    }

    /// Parses a Poll response, validating any terminal payload against the
    /// synchronous response validator of `original_operation` (or the item's
    /// own non-Poll operation code).
    ///
    /// # Errors
    /// Rejects malformed result or payload fields, synchronous payload rule
    /// violations, and Pending under another opcode.
    pub fn try_from_polled_operation_item_for_operation(
        item: ResponseBatchItemView<'a>,
        original_operation: Option<u32>,
    ) -> Result<Self, AsynchronousOperationError> {
        Self::try_from_polled_operation_item_for_operation_with_context(
            item,
            original_operation,
            None,
            None,
        )
    }

    /// Parses a Poll response using explicit KMIP 3.0 Ephemeral semantics on any
    /// terminal payload, applying the same shape checks as synchronous execution.
    ///
    /// # Errors
    /// Rejects malformed result or payload fields, Ephemeral shape mismatches,
    /// synchronous payload rule violations, and Pending under another opcode.
    pub fn try_from_polled_operation_item_for_operation_with_ephemeral(
        item: ResponseBatchItemView<'a>,
        original_operation: Option<u32>,
        ephemeral: Option<EphemeralMode>,
    ) -> Result<Self, AsynchronousOperationError> {
        Self::try_from_polled_operation_item_for_operation_with_context(
            item,
            original_operation,
            ephemeral,
            None,
        )
    }

    /// Parses a Poll response using explicit Ephemeral mode and cryptographic
    /// multipart framing context for any terminal payload.
    ///
    /// # Errors
    /// Rejects malformed result or payload fields, Ephemeral shape mismatches,
    /// synchronous payload rule violations, and Pending under another opcode.
    pub fn try_from_polled_operation_item_for_operation_with_context(
        item: ResponseBatchItemView<'a>,
        original_operation: Option<u32>,
        ephemeral: Option<EphemeralMode>,
        response_context: Option<CryptographicOperationResponseContext>,
    ) -> Result<Self, AsynchronousOperationError> {
        let result = operation_result(item)?;
        let Some(received_op) = item.operation() else {
            return Err(AsynchronousOperationError::UnexpectedOperation);
        };
        if is_pending(result.status()) && received_op != POLL_OPERATION {
            return Err(AsynchronousOperationError::UnexpectedOperation);
        }
        if is_pending(result.status()) {
            if item.with_asynchronous_correlation_value(|_| ()).is_none() {
                return Err(AsynchronousOperationError::MissingAsynchronousCorrelationValue);
            }
            if item.with_response_payload(|_| ()).is_some() {
                return Err(AsynchronousOperationError::UnexpectedResponsePayload);
            }
            return Ok(Self { item, result });
        }

        let target_op = if received_op == POLL_OPERATION {
            if original_operation == Some(POLL_OPERATION) {
                return Err(AsynchronousOperationError::UnexpectedOperation);
            }
            original_operation
        } else {
            if original_operation.is_some_and(|expected| expected != received_op) {
                return Err(AsynchronousOperationError::UnexpectedOperation);
            }
            Some(received_op)
        };

        if let Some(op) = target_op {
            item.with_retagged_operation(op, |retagged| {
                validate_terminal_operation_payload_with_context(
                    op,
                    retagged,
                    is_failure(result.status()),
                    ephemeral,
                    response_context,
                )
            })
            .map_err(|_| AsynchronousOperationError::MalformedResponsePayload)??;
        } else if !is_failure(result.status()) {
            let valid = item.with_response_payload(|payload| match ephemeral {
                Some(EphemeralMode::Empty) => payload.children().is_empty(),
                Some(EphemeralMode::Data) => payload
                    .children()
                    .iter()
                    .all(|field| field.tag().raw() != EPHEMERAL_DATA),
                Some(EphemeralMode::UniqueIdentifier) => {
                    let fields = payload.children();
                    let has_pair_tags = fields.iter().any(|field| {
                        matches!(
                            field.tag().raw(),
                            EPHEMERAL_PRIVATE_UID | EPHEMERAL_PUBLIC_UID
                        )
                    });
                    if has_pair_tags {
                        validate_ephemeral_response_identifiers(0x0000_0002, fields)
                    } else {
                        fields.iter().all(|field| {
                            field.tag().raw() == EPHEMERAL_UID
                                && ephemeral_response_identifier(field).is_some()
                        })
                    }
                }
                None => true,
            });
            match valid {
                None => {
                    if ephemeral != Some(EphemeralMode::Empty) {
                        return Err(AsynchronousOperationError::MissingResponsePayload);
                    }
                }
                Some(false) => return Err(AsynchronousOperationError::MalformedResponsePayload),
                Some(true) => {}
            }
        }
        Ok(Self { item, result })
    }

    /// Validates a terminal `Ephemeral = Unique Identifier` Poll response's
    /// `Unique Identifier` against an explicit literal request identifier.
    ///
    /// # Errors
    /// Returns [`AsynchronousOperationError::MalformedResponsePayload`] when
    /// `ephemeral == Some(EphemeralMode::UniqueIdentifier)`, the response is
    /// successful, and an explicit literal `expected_uid` does not match.
    #[doc(hidden)]
    pub fn validate_ephemeral_expected_uid(
        &self,
        ephemeral: Option<EphemeralMode>,
        expected_uid: Option<&UniqueIdentifier>,
    ) -> Result<(), AsynchronousOperationError> {
        if ephemeral == Some(EphemeralMode::UniqueIdentifier)
            && !is_pending(self.result.status())
            && !is_failure(self.result.status())
            && !validate_ephemeral_expected_uid(self.item, expected_uid)
        {
            return Err(AsynchronousOperationError::MalformedResponsePayload);
        }
        Ok(())
    }

    /// Returns the exact Operation code carried by the response.
    ///
    /// # Panics
    /// Panics only if this validated Poll response no longer contains an Operation.
    #[must_use]
    pub fn received_operation(&self) -> u32 {
        self.item
            .operation()
            .expect("validated Poll response has an operation")
    }

    /// Returns the complete original-operation result.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        &self.result
    }

    /// Returns whether the original operation remains Pending.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        is_pending(self.result.status())
    }

    /// Lends the response's Asynchronous Correlation Value to a callback.
    pub fn with_asynchronous_correlation_value<R>(
        &self,
        callback: impl for<'b> FnOnce(&'b [u8]) -> R,
    ) -> Option<R> {
        self.item.with_asynchronous_correlation_value(callback)
    }

    /// Lends the generic original-operation Response Payload to a callback.
    pub fn with_response_payload<R>(
        &self,
        callback: impl for<'b> FnOnce(kmipkit_ttlv::StructureView<'b>) -> R,
    ) -> Option<R> {
        self.item.with_response_payload(callback)
    }
}

impl fmt::Debug for PollResponse<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PollResponse")
            .field("result", &self.result)
            .field("pending_correlation", &"[REDACTED]")
            .field(
                "has_response_payload",
                &self.item.with_response_payload(|_| ()).is_some(),
            )
            .finish()
    }
}

/// Extracts a non-empty `Unique Identifier` from an Ephemeral response item field.
#[must_use]
pub fn ephemeral_response_identifier(field: &Item) -> Option<UniqueIdentifier> {
    field.with_value(|value| match value {
        ValueView::TextString(id) if !id.is_empty() => {
            Some(UniqueIdentifier::TextString(id.to_owned()))
        }
        ValueView::Identifier(id) if !id.is_empty() => {
            Some(UniqueIdentifier::Identifier(id.to_owned()))
        }
        _ => None,
    })
}

/// Validates KMIP 3.0 CSD02 Table 564 `Ephemeral = Unique Identifier` response
/// payload fields for `operation` and `version`.
#[doc(hidden)]
#[must_use]
pub fn validate_ephemeral_response_identifiers_for_version(
    operation: u32,
    fields: &[Item],
    version: Option<crate::ProtocolVersion>,
) -> bool {
    let check_uid = |field: &Item| {
        ephemeral_response_identifier(field)
            .filter(|uid| version.is_none_or(|v| uid.is_valid_response_identifier_for_version(v)))
    };
    // CSD02 Table 564 retains the operation's identifier fields. Key-pair
    // operations assign separate tags to the two required identifiers.
    if matches!(operation, 0x0000_0002 | 0x0000_001D) {
        return fields.len() == 2
            && fields[0].tag().raw() == EPHEMERAL_PRIVATE_UID
            && fields[1].tag().raw() == EPHEMERAL_PUBLIC_UID
            && match (check_uid(&fields[0]), check_uid(&fields[1])) {
                (Some(priv_uid), Some(pub_uid)) => {
                    crate::create_key_pair::validate_distinct_key_pair_identifiers(
                        &priv_uid, &pub_uid,
                    )
                }
                _ => false,
            };
    }
    let count_valid = match operation {
        0x0000_0008 => true,
        0x0000_0028 => !fields.is_empty(),
        0x0000_0035 => fields.len() <= 1,
        0x0000_0012 | 0x0000_000D | 0x0000_0030 | 0x0000_0015 | 0x0000_0006 | 0x0000_0009
        | 0x0000_0001 | 0x0000_003F | 0x0000_003C | 0x0000_003E | 0x0000_0040 | 0x0000_0042
        | 0x0000_0020 | 0x0000_000F | 0x0000_0005 | 0x0000_0014 | 0x0000_0041 | 0x0000_001F
        | 0x0000_002B | 0x0000_000A | 0x0000_000B | 0x0000_000C | 0x0000_0011 | 0x0000_002A
        | 0x0000_0029 | 0x0000_0023 | 0x0000_0024 | 0x0000_000E | 0x0000_0010 | 0x0000_0016
        | 0x0000_0003 | 0x0000_0013 | 0x0000_0007 | 0x0000_0004 | 0x0000_0031 | 0x0000_0021
        | 0x0000_0022 => fields.len() == 1,
        _ => fields.is_empty(),
    };
    if !count_valid {
        return false;
    }
    let mut seen_uids: std::collections::HashSet<String> = if operation == 0x0000_0028 {
        std::collections::HashSet::with_capacity(fields.len())
    } else {
        std::collections::HashSet::new()
    };
    for field in fields {
        if field.tag().raw() != EPHEMERAL_UID {
            return false;
        }
        let Some(uid) = check_uid(field) else {
            return false;
        };
        if operation == 0x0000_0028 {
            let Some(text) = uid.as_text() else {
                return false;
            };
            if !seen_uids.insert(text.to_owned()) {
                return false;
            }
        }
    }
    true
}

/// Validates KMIP 3.0 CSD02 Table 564 `Ephemeral = Unique Identifier` response
/// payload fields for `operation`.
#[must_use]
pub fn validate_ephemeral_response_identifiers(operation: u32, fields: &[Item]) -> bool {
    validate_ephemeral_response_identifiers_for_version(operation, fields, None)
}

/// Validates a successful response payload against the KMIP 3.0 CSD02 Table 564
/// shape rules for `mode` and `version`.
#[doc(hidden)]
#[must_use]
pub fn validate_ephemeral_response_payload_for_version(
    operation: u32,
    mode: EphemeralMode,
    payload: &StructureView<'_>,
    version: crate::ProtocolVersion,
) -> bool {
    let fields = payload.children();
    match mode {
        EphemeralMode::Empty => fields.is_empty(),
        EphemeralMode::UniqueIdentifier => {
            validate_ephemeral_response_identifiers_for_version(operation, fields, Some(version))
        }
        EphemeralMode::Data => fields
            .iter()
            .all(|field| field.tag().raw() != EPHEMERAL_DATA),
    }
}

/// Validates a successful response payload against the KMIP 3.0 CSD02 Table 564
/// shape rules for `mode`.
#[must_use]
pub fn validate_ephemeral_response_payload(
    operation: u32,
    mode: EphemeralMode,
    payload: &StructureView<'_>,
) -> bool {
    let fields = payload.children();
    match mode {
        EphemeralMode::Empty => fields.is_empty(),
        EphemeralMode::UniqueIdentifier => {
            validate_ephemeral_response_identifiers(operation, fields)
        }
        EphemeralMode::Data => fields
            .iter()
            .all(|field| field.tag().raw() != EPHEMERAL_DATA),
    }
}

/// Validates that a successful `Ephemeral = Unique Identifier` response's
/// `Unique Identifier` matches `expected_uid` when `expected_uid` is an
/// explicit literal identifier (`TextString` / `Identifier`).
///
/// Requests with no `expected_uid` (omitted / ID Placeholder / indirect
/// reference) pass unchanged.
#[doc(hidden)]
#[must_use]
pub fn validate_ephemeral_expected_uid(
    item: ResponseBatchItemView<'_>,
    expected_uid: Option<&UniqueIdentifier>,
) -> bool {
    let Some(expected) = expected_uid else {
        return true;
    };
    item.with_response_payload(|payload| {
        payload
            .children()
            .iter()
            .find(|field| field.tag().raw() == EPHEMERAL_UID)
            .and_then(ephemeral_response_identifier)
            .is_some_and(|resp_uid| resp_uid.matches_explicit_literal_request(Some(expected)))
    })
    .unwrap_or(false)
}

fn validate_terminal_ephemeral_payload(
    operation: u32,
    item: ResponseBatchItemView<'_>,
    mode: EphemeralMode,
) -> Result<Option<Result<(), AsynchronousOperationError>>, AsynchronousOperationError> {
    let version = item.protocol_version();
    let shape_valid = match item.with_response_payload(|payload| {
        validate_ephemeral_response_payload_for_version(operation, mode, &payload, version)
    }) {
        Some(valid) => valid,
        None if mode == EphemeralMode::Empty => true,
        None => return Err(AsynchronousOperationError::MissingResponsePayload),
    };
    if !shape_valid {
        return Err(AsynchronousOperationError::MalformedResponsePayload);
    }
    match mode {
        EphemeralMode::Empty | EphemeralMode::UniqueIdentifier => Ok(Some(Ok(()))),
        EphemeralMode::Data => match operation {
            0x0000_0025 => Ok(Some(
                crate::RngRetrieveResponse::try_from_response_item_without_data(item)
                    .map(|_| ())
                    .map_err(|_| AsynchronousOperationError::MalformedResponsePayload),
            )),
            0x0000_0041 => Ok(Some(
                crate::EncapsulateResponse::try_from_response_item_without_data(item)
                    .map(|_| ())
                    .map_err(|_| AsynchronousOperationError::MalformedResponsePayload),
            )),
            _ => Ok(None),
        },
    }
}

fn map_terminal_payload<T, E>(result: Result<T, E>) -> Result<(), AsynchronousOperationError> {
    result
        .map(|_| ())
        .map_err(|_| AsynchronousOperationError::MalformedResponsePayload)
}

fn validate_terminal_lifecycle_and_crypto(
    operation: u32,
    item: ResponseBatchItemView<'_>,
    context: CryptographicOperationResponseContext,
) -> Option<Result<(), AsynchronousOperationError>> {
    match operation {
        0x0000_0001 => Some(map_terminal_payload(
            crate::CreateResponse::try_from_response_item(item),
        )),
        0x0000_0002 => Some(map_terminal_payload(
            crate::CreateKeyPairResponse::try_from_response_item(item),
        )),
        0x0000_0003 => Some(map_terminal_payload(
            crate::RegisterResponse::try_from_response_item(item),
        )),
        0x0000_0004 => Some(map_terminal_payload(
            crate::RekeyResponse::try_from_response_item(item),
        )),
        0x0000_0005 => Some(map_terminal_payload(
            crate::DeriveKeyResponse::try_from_response_item(item),
        )),
        0x0000_0006 => Some(map_terminal_payload(
            crate::CertifyResponse::try_from_response_item(item),
        )),
        0x0000_0007 => Some(map_terminal_payload(
            crate::RecertifyResponse::try_from_response_item(item),
        )),
        0x0000_0008 => Some(map_terminal_payload(
            crate::LocateResponse::try_from_response_item(item),
        )),
        0x0000_0009 => Some(map_terminal_payload(
            crate::CheckResponse::try_from_response_item(item),
        )),
        0x0000_000A => Some(map_terminal_payload(
            crate::GetResponse::try_from_response_item(item),
        )),
        0x0000_000B => Some(map_terminal_payload(
            crate::GetAttributesResponse::try_from_response_item(item),
        )),
        0x0000_000C => Some(map_terminal_payload(
            crate::GetAttributeListResponse::try_from_response_item(item),
        )),
        0x0000_000D => Some(map_terminal_payload(
            crate::AddAttributeResponse::try_from_response_item(item),
        )),
        0x0000_000E => Some(map_terminal_payload(
            crate::ModifyAttributeResponse::try_from_response_item(item),
        )),
        0x0000_000F => Some(map_terminal_payload(
            crate::DeleteAttributeResponse::try_from_response_item(item),
        )),
        0x0000_0010 => Some(map_terminal_payload(
            crate::ObtainLeaseResponse::try_from_response_item(item),
        )),
        0x0000_0011 => Some(map_terminal_payload(
            crate::GetUsageAllocationResponse::try_from_response_item(item),
        )),
        0x0000_0012 => Some(map_terminal_payload(
            crate::ActivateResponse::try_from_response_item(item),
        )),
        0x0000_0013 => Some(map_terminal_payload(
            crate::RevokeResponse::try_from_response_item(item),
        )),
        0x0000_0014 => Some(map_terminal_payload(
            crate::DestroyResponse::try_from_response_item(item),
        )),
        0x0000_0015 => Some(map_terminal_payload(
            crate::ArchiveResponse::try_from_response_item(item),
        )),
        0x0000_0016 => Some(map_terminal_payload(
            crate::RecoverResponse::try_from_response_item(item),
        )),
        0x0000_0017 => Some(map_terminal_payload(
            crate::ValidateResponse::try_from_response_item(item),
        )),
        0x0000_0018 => Some(map_terminal_payload(
            crate::QueryResponse::try_from_response_item(item),
        )),
        0x0000_0019 => Some(map_terminal_payload(
            crate::CancelResponse::try_from_response_item(item),
        )),
        0x0000_001D => Some(map_terminal_payload(
            crate::RekeyKeyPairResponse::try_from_response_item(item),
        )),
        0x0000_001E => Some(map_terminal_payload(
            crate::DiscoverVersionsResponse::try_from_response_item(item),
        )),
        0x0000_001F => Some(map_terminal_payload(
            crate::EncryptResponse::try_from_response_item(item).and_then(|response| {
                response.validate_gcm_response_for_context(context, None, None, None)?;
                Ok(response)
            }),
        )),
        0x0000_0020 => Some(map_terminal_payload(
            crate::DecryptResponse::try_from_response_item(item),
        )),
        0x0000_0021 => Some(map_terminal_payload(
            crate::SignResponse::try_from_response_item_with_context(item, context),
        )),
        0x0000_0022 => Some(map_terminal_payload(
            crate::SignatureVerifyResponse::try_from_response_item_with_context(item, context),
        )),
        0x0000_0023 => Some(map_terminal_payload(
            crate::MacResponse::try_from_response_item_with_context(item, context),
        )),
        0x0000_0024 => Some(map_terminal_payload(
            crate::MacVerifyResponse::try_from_response_item_with_context(item, context),
        )),
        0x0000_0025 => Some(map_terminal_payload(
            crate::RngRetrieveResponse::try_from_response_item(item),
        )),
        0x0000_0026 => Some(map_terminal_payload(
            crate::RngSeedResponse::try_from_response_item(item),
        )),
        0x0000_0027 => Some(map_terminal_payload(
            crate::HashResponse::try_from_response_item_with_context(item, context),
        )),
        _ => None,
    }
}

fn validate_terminal_extended_operation(
    operation: u32,
    item: ResponseBatchItemView<'_>,
) -> Option<Result<(), AsynchronousOperationError>> {
    match operation {
        0x0000_0028 => Some(map_terminal_payload(
            crate::CreateSplitKeyResponse::try_from_response_item(item),
        )),
        0x0000_0029 => Some(map_terminal_payload(
            crate::JoinSplitKeyResponse::try_from_response_item(item),
        )),
        0x0000_002A => Some(map_terminal_payload(
            crate::ImportResponse::try_from_response_item(item),
        )),
        0x0000_002B => Some(map_terminal_payload(
            crate::ExportResponse::try_from_response_item(item),
        )),
        0x0000_002C => Some(map_terminal_payload(
            crate::LogResponse::try_from_response_item(item),
        )),
        0x0000_002D => Some(map_terminal_payload(
            crate::LoginResponse::try_from_response_item(item),
        )),
        0x0000_002E => Some(map_terminal_payload(
            crate::LogoutResponse::try_from_response_item(item),
        )),
        0x0000_002F => Some(map_terminal_payload(
            crate::DelegatedLoginResponse::try_from_response_item(item),
        )),
        0x0000_0030 => Some(map_terminal_payload(
            crate::AdjustAttributeResponse::try_from_response_item(item),
        )),
        0x0000_0031 => Some(map_terminal_payload(
            crate::SetAttributeResponse::try_from_response_item(item),
        )),
        0x0000_0032 => Some(map_terminal_payload(
            crate::SetEndpointRoleResponse::try_from_response_item(item),
        )),
        0x0000_0033 => Some(map_terminal_payload(
            crate::Pkcs11Response::try_from_response_item(item),
        )),
        0x0000_0034 => Some(map_terminal_payload(
            crate::InteropResponse::try_from_response_item(item),
        )),
        0x0000_0035 => Some(map_terminal_payload(
            crate::ReProvisionResponse::try_from_response_item(item),
        )),
        0x0000_0036 => Some(map_terminal_payload(
            crate::SetDefaultsResponse::try_from_response_item(item),
        )),
        0x0000_0037 => Some(map_terminal_payload(
            crate::SetConstraintsResponse::try_from_response_item(item),
        )),
        0x0000_0038 => Some(map_terminal_payload(
            crate::GetConstraintsResponse::try_from_response_item(item),
        )),
        0x0000_0039 => Some(map_terminal_payload(
            crate::QueryAsyncRequestsResponse::try_from_response_item(item),
        )),
        0x0000_003A => Some(map_terminal_payload(
            crate::ProcessResponse::try_from_response_item(item),
        )),
        0x0000_003B => Some(map_terminal_payload(
            crate::PingResponse::try_from_response_item(item),
        )),
        0x0000_003C => Some(map_terminal_payload(
            crate::CreateGroupResponse::try_from_response_item(item),
        )),
        0x0000_003D => Some(map_terminal_payload(
            crate::ObliterateResponse::try_from_response_item(item),
        )),
        0x0000_003E => Some(map_terminal_payload(
            crate::CreateUserResponse::try_from_response_item(item),
        )),
        0x0000_003F => Some(map_terminal_payload(
            crate::CreateCredentialResponse::try_from_response_item(item),
        )),
        0x0000_0040 => Some(map_terminal_payload(
            crate::DeactivateResponse::try_from_response_item(item),
        )),
        0x0000_0041 => Some(map_terminal_payload(
            crate::EncapsulateResponse::try_from_response_item(item),
        )),
        0x0000_0042 => Some(map_terminal_payload(
            crate::DecapsulateResponse::try_from_response_item(item),
        )),
        _ => None,
    }
}

fn validate_terminal_operation_payload_with_context(
    operation: u32,
    item: ResponseBatchItemView<'_>,
    is_failure_status: bool,
    ephemeral: Option<EphemeralMode>,
    response_context: Option<CryptographicOperationResponseContext>,
) -> Result<(), AsynchronousOperationError> {
    let mut effective_context = response_context;
    if !is_failure_status && let Some(mode) = ephemeral {
        if let Some(early) = validate_terminal_ephemeral_payload(operation, item, mode)? {
            return early;
        }
        if mode == EphemeralMode::Data && operation == 0x0000_0027 {
            effective_context = Some(CryptographicOperationResponseContext::MultipartNonFinal);
        }
    }

    let context = effective_context.unwrap_or(CryptographicOperationResponseContext::SinglePart);
    if let Some(res) = validate_terminal_lifecycle_and_crypto(operation, item, context) {
        return res;
    }
    if let Some(res) = validate_terminal_extended_operation(operation, item) {
        return res;
    }

    let result = operation_result(item)?;
    if !is_failure(result.status()) && item.with_response_payload(|_| ()).is_none() {
        return Err(AsynchronousOperationError::MissingResponsePayload);
    }
    Ok(())
}
