//! Typed KMIP 2.1 Poll request and borrowed response view.

use std::fmt;

use kmipkit_ttlv::Structure;

use crate::asynchronous::{
    AsynchronousOperationError, SecretBytes, correlation_tag, is_failure, is_pending, item,
    operation_result, structure,
};
use crate::{KmipOperationResult, ProtocolError, ResponseBatchItemView};

const POLL_OPERATION: u32 = 0x0000_001A;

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
        Self::try_from_polled_operation_item_for_operation_with_ephemeral(
            item,
            original_operation,
            None,
        )
    }

    /// Parses a Poll response, validating any terminal payload against the
    /// synchronous response validator of `original_operation` while respecting
    /// any `Ephemeral` mode from the originating request.
    ///
    /// # Errors
    /// Rejects malformed result or payload fields, synchronous payload rule
    /// violations, and Pending under another opcode.
    pub fn try_from_polled_operation_item_for_operation_with_ephemeral(
        item: ResponseBatchItemView<'a>,
        original_operation: Option<u32>,
        ephemeral: Option<crate::EphemeralMode>,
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

        if result.status().raw() == 0
            && matches!(
                ephemeral,
                Some(crate::EphemeralMode::Empty | crate::EphemeralMode::UniqueIdentifier)
            )
        {
            let shape_ok = match ephemeral {
                Some(crate::EphemeralMode::Empty) => item
                    .with_response_payload(|payload| payload.children().is_empty())
                    .unwrap_or(false),
                Some(crate::EphemeralMode::UniqueIdentifier) => item
                    .with_response_payload(|payload| {
                        let fields = payload.children();
                        if target_op == Some(0x0000_000A) {
                            fields.len() == 1 && fields[0].tag().raw() == 0x0042_0094
                        } else {
                            true
                        }
                    })
                    .unwrap_or(false),
                _ => true,
            };
            if !shape_ok {
                return Err(AsynchronousOperationError::MalformedResponsePayload);
            }
        } else if let Some(op) = target_op {
            item.with_retagged_operation(op, |retagged| {
                validate_terminal_operation_payload(op, retagged)
            })
            .map_err(|_| AsynchronousOperationError::MalformedResponsePayload)??;
        } else if !is_failure(result.status()) && item.with_response_payload(|_| ()).is_none() {
            return Err(AsynchronousOperationError::MissingResponsePayload);
        }
        Ok(Self { item, result })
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

fn validate_terminal_operation_payload(
    operation: u32,
    item: ResponseBatchItemView<'_>,
) -> Result<(), AsynchronousOperationError> {
    fn map<T, E>(result: Result<T, E>) -> Result<(), AsynchronousOperationError> {
        result
            .map(|_| ())
            .map_err(|_| AsynchronousOperationError::MalformedResponsePayload)
    }

    match operation {
        0x0000_0001 => map(crate::CreateResponse::try_from_response_item(item)),
        0x0000_0002 => map(crate::CreateKeyPairResponse::try_from_response_item(item)),
        0x0000_0003 => map(crate::RegisterResponse::try_from_response_item(item)),
        0x0000_0004 => map(crate::RekeyResponse::try_from_response_item(item)),
        0x0000_0005 => map(crate::DeriveKeyResponse::try_from_response_item(item)),
        0x0000_0006 => map(crate::CertifyResponse::try_from_response_item(item)),
        0x0000_0007 => map(crate::RecertifyResponse::try_from_response_item(item)),
        0x0000_0008 => map(crate::LocateResponse::try_from_response_item(item)),
        0x0000_0009 => map(crate::CheckResponse::try_from_response_item(item)),
        0x0000_000A => map(crate::GetResponse::try_from_response_item(item)),
        0x0000_000B => map(crate::GetAttributesResponse::try_from_response_item(item)),
        0x0000_000C => map(crate::GetAttributeListResponse::try_from_response_item(
            item,
        )),
        0x0000_000D => map(crate::AddAttributeResponse::try_from_response_item(item)),
        0x0000_000E => map(crate::ModifyAttributeResponse::try_from_response_item(item)),
        0x0000_000F => map(crate::DeleteAttributeResponse::try_from_response_item(item)),
        0x0000_0010 => map(crate::ObtainLeaseResponse::try_from_response_item(item)),
        0x0000_0011 => map(crate::GetUsageAllocationResponse::try_from_response_item(
            item,
        )),
        0x0000_0012 => map(crate::ActivateResponse::try_from_response_item(item)),
        0x0000_0013 => map(crate::RevokeResponse::try_from_response_item(item)),
        0x0000_0014 => map(crate::DestroyResponse::try_from_response_item(item)),
        0x0000_0015 => map(crate::ArchiveResponse::try_from_response_item(item)),
        0x0000_0016 => map(crate::RecoverResponse::try_from_response_item(item)),
        0x0000_0017 => map(crate::ValidateResponse::try_from_response_item(item)),
        0x0000_0018 => map(crate::QueryResponse::try_from_response_item(item)),
        0x0000_0019 => map(crate::CancelResponse::try_from_response_item(item)),
        0x0000_001D => map(crate::RekeyKeyPairResponse::try_from_response_item(item)),
        0x0000_001E => map(crate::DiscoverVersionsResponse::try_from_response_item(
            item,
        )),
        0x0000_001F => map(crate::EncryptResponse::try_from_response_item(item)),
        0x0000_0020 => map(crate::DecryptResponse::try_from_response_item(item)),
        0x0000_0021 => map(crate::SignResponse::try_from_response_item(item)),
        0x0000_0022 => map(crate::SignatureVerifyResponse::try_from_response_item(item)),
        0x0000_0023 => map(crate::MacResponse::try_from_response_item(item)),
        0x0000_0024 => map(crate::MacVerifyResponse::try_from_response_item(item)),
        0x0000_0025 => map(crate::RngRetrieveResponse::try_from_response_item(item)),
        0x0000_0026 => map(crate::RngSeedResponse::try_from_response_item(item)),
        0x0000_0027 => map(crate::HashResponse::try_from_response_item(item)),
        0x0000_0028 => map(crate::CreateSplitKeyResponse::try_from_response_item(item)),
        0x0000_0029 => map(crate::JoinSplitKeyResponse::try_from_response_item(item)),
        0x0000_002A => map(crate::ImportResponse::try_from_response_item(item)),
        0x0000_002B => map(crate::ExportResponse::try_from_response_item(item)),
        0x0000_002C => map(crate::LogResponse::try_from_response_item(item)),
        0x0000_002D => map(crate::LoginResponse::try_from_response_item(item)),
        0x0000_002E => map(crate::LogoutResponse::try_from_response_item(item)),
        0x0000_002F => map(crate::DelegatedLoginResponse::try_from_response_item(item)),
        0x0000_0030 => map(crate::AdjustAttributeResponse::try_from_response_item(item)),
        0x0000_0031 => map(crate::SetAttributeResponse::try_from_response_item(item)),
        0x0000_0032 => map(crate::SetEndpointRoleResponse::try_from_response_item(item)),
        0x0000_0033 => map(crate::Pkcs11Response::try_from_response_item(item)),
        0x0000_0034 => map(crate::InteropResponse::try_from_response_item(item)),
        0x0000_0035 => map(crate::ReProvisionResponse::try_from_response_item(item)),
        0x0000_0036 => map(crate::SetDefaultsResponse::try_from_response_item(item)),
        0x0000_0037 => map(crate::SetConstraintsResponse::try_from_response_item(item)),
        0x0000_0038 => map(crate::GetConstraintsResponse::try_from_response_item(item)),
        0x0000_0039 => map(crate::QueryAsyncRequestsResponse::try_from_response_item(
            item,
        )),
        0x0000_003A => map(crate::ProcessResponse::try_from_response_item(item)),
        0x0000_003B => map(crate::PingResponse::try_from_response_item(item)),
        0x0000_003C => map(crate::CreateGroupResponse::try_from_response_item(item)),
        0x0000_003D => map(crate::ObliterateResponse::try_from_response_item(item)),
        0x0000_003E => map(crate::CreateUserResponse::try_from_response_item(item)),
        0x0000_003F => map(crate::CreateCredentialResponse::try_from_response_item(
            item,
        )),
        0x0000_0040 => map(crate::DeactivateResponse::try_from_response_item(item)),
        0x0000_0041 => map(crate::EncapsulateResponse::try_from_response_item(item)),
        0x0000_0042 => map(crate::DecapsulateResponse::try_from_response_item(item)),
        _ => {
            let result = operation_result(item)?;
            if !is_failure(result.status()) && item.with_response_payload(|_| ()).is_none() {
                return Err(AsynchronousOperationError::MissingResponsePayload);
            }
            Ok(())
        }
    }
}
