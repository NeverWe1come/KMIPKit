//! Typed KMIP 2.1 MAC request and response models.

use std::fmt;

use kmipkit_ttlv::{Structure, StructureView};

use crate::cryptographic_operation::{self as common, OwnedResponseTtlv};
use crate::{
    CryptographicOperationError, CryptographicOperationErrorKind,
    CryptographicOperationResponseContext, KmipOperationResult, OperationData, ProtocolError,
    ResponseBatchItemView, SecretBytes, UniqueIdentifier,
};

const OPERATION: u32 = 0x0000_0023;

/// A MAC request from KMIP v2.1 §6.1.32, Table 259.
#[derive(Default)]
pub struct MacRequest {
    identifier: Option<UniqueIdentifier>,
    parameters: Option<Structure>,
    data: Option<OperationData>,
    correlation: Option<SecretBytes>,
    init: Option<bool>,
    final_part: Option<bool>,
}

impl MacRequest {
    /// Creates a MAC request with all optional fields omitted.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            identifier: None,
            parameters: None,
            data: None,
            correlation: None,
            init: None,
            final_part: None,
        }
    }

    /// Returns the optional object identifier in its original wire form.
    #[must_use]
    pub const fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.identifier.as_ref()
    }

    /// Supplies the optional Unique Identifier.
    #[must_use]
    pub fn with_unique_identifier(mut self, value: UniqueIdentifier) -> Self {
        self.identifier = Some(value);
        self
    }

    /// Supplies optional ordered Cryptographic Parameters.
    #[must_use]
    pub fn with_cryptographic_parameters(mut self, value: Structure) -> Self {
        self.parameters = Some(value);
        self
    }

    pub(crate) const fn cryptographic_parameters(&self) -> Option<&Structure> {
        self.parameters.as_ref()
    }

    /// Supplies typed Cryptographic Parameters for this request.
    #[must_use]
    pub fn with_typed_cryptographic_parameters(
        self,
        value: crate::CryptographicParameters,
    ) -> Self {
        self.with_cryptographic_parameters(value.into_ttlv())
    }

    /// Supplies single-part request Data (§7.9).
    #[must_use]
    pub fn with_data(mut self, value: OperationData) -> Self {
        self.data = Some(value);
        self
    }

    /// Supplies a multipart Correlation Value (§7.8).
    #[must_use]
    pub fn with_correlation_value(mut self, value: SecretBytes) -> Self {
        self.correlation = Some(value);
        self
    }

    /// Supplies the caller-controlled Init Indicator (§7.17).
    #[must_use]
    pub const fn with_init_indicator(mut self, value: bool) -> Self {
        self.init = Some(value);
        self
    }

    /// Supplies the caller-controlled Final Indicator (§7.14).
    #[must_use]
    pub const fn with_final_indicator(mut self, value: bool) -> Self {
        self.final_part = Some(value);
        self
    }

    /// Validates the locally knowable single-part or multipart shape.
    ///
    /// # Errors
    /// Returns an error if required single-part Data is absent or multipart
    /// framing conflicts with the supplied Data.
    pub fn validate_multipart_shape(&self) -> Result<(), ProtocolError> {
        common::validate_framing(
            self.data.is_some(),
            self.correlation.is_some(),
            self.init,
            self.final_part,
        )
    }

    /// Returns the request-derived response framing context.
    #[must_use]
    pub fn response_context(&self) -> CryptographicOperationResponseContext {
        common::response_context_from_framing(
            self.correlation.is_some(),
            self.init,
            self.final_part,
        )
    }

    /// Returns whether this request initializes a multipart MAC operation.
    #[doc(hidden)]
    #[must_use]
    pub const fn is_multipart_init(&self) -> bool {
        crate::multipart::is_multipart_init(self.init, self.final_part)
    }

    /// Returns whether this request finalizes a multipart MAC operation.
    #[doc(hidden)]
    #[must_use]
    pub const fn is_multipart_final(&self) -> bool {
        self.correlation.is_some()
            && matches!(self.final_part, Some(true))
            && !matches!(self.init, Some(true))
    }

    /// Passes the caller-supplied multipart Correlation Value bytes without cloning.
    #[doc(hidden)]
    pub fn inspect_correlation_value<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.correlation.as_ref().map(|bytes| bytes.with_bytes(f))
    }

    /// Builds a TTLV payload for Table 259.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error for invalid Cryptographic Parameters or
    /// invalid single-part/multipart framing.
    pub fn to_ttlv_payload(self) -> Result<Structure, ProtocolError> {
        common::validate_framing(
            self.data.is_some(),
            self.correlation.is_some(),
            self.init,
            self.final_part,
        )?;
        let mut payload = Structure::new();
        common::encode_common_fields(
            &mut payload,
            self.identifier,
            self.parameters,
            self.data,
            self.correlation,
            self.init,
            self.final_part,
        )?;
        Ok(payload)
    }
}

impl fmt::Debug for MacRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MacRequest")
            .field("has_unique_identifier", &self.identifier.is_some())
            .field("has_cryptographic_parameters", &self.parameters.is_some())
            .field("has_data", &self.data.is_some())
            .field("has_correlation_value", &self.correlation.is_some())
            .field("init_indicator", &self.init)
            .field("final_indicator", &self.final_part)
            .finish()
    }
}

/// A typed MAC response for one KMIP response batch item.
#[derive(Debug)]
pub struct MacResponse {
    result: KmipOperationResult,
    response_ttlv: OwnedResponseTtlv,
    unique_identifier: Option<UniqueIdentifier>,
    mac_data: Option<SecretBytes>,
    correlation_value: Option<SecretBytes>,
}

impl MacResponse {
    /// Converts a Pending MAC response result.
    ///
    /// # Errors
    /// Returns an error if the item is not a Pending MAC result or its common
    /// result fields are malformed.
    pub fn try_from_pending_response_item(
        item: ResponseBatchItemView<'_>,
    ) -> Result<Self, MacError> {
        let result = common::parse_result(item, OPERATION, "MAC", Some(true))?;
        let response_ttlv = common::clone_response_item(item, "MAC")?;
        Ok(Self {
            result,
            response_ttlv,
            unique_identifier: None,
            mac_data: None,
            correlation_value: None,
        })
    }

    /// Converts a completed single-part MAC response item.
    ///
    /// # Errors
    /// Returns an error if the item is not a completed MAC result or its
    /// successful response omits MAC Data or has a malformed payload.
    pub fn try_from_response_item(item: ResponseBatchItemView<'_>) -> Result<Self, MacError> {
        Self::try_from_response_item_with_context(
            item,
            CryptographicOperationResponseContext::SinglePart,
        )
    }

    /// Converts a completed MAC response using the original request framing.
    ///
    /// The response-only [`Self::try_from_response_item`] convenience uses the
    /// single-part interpretation. Multipart callers should pass the context
    /// returned by [`MacRequest::response_context`]. Per KMIP v2.1 §6.1.32,
    /// Table 260, MAC Data is required for single-part responses and absent
    /// for multipart responses.
    ///
    /// # Errors
    /// Returns an error if the item is not a completed MAC result or its
    /// successful response payload disagrees with the request context.
    pub fn try_from_response_item_with_context(
        item: ResponseBatchItemView<'_>,
        context: CryptographicOperationResponseContext,
    ) -> Result<Self, MacError> {
        let result = common::parse_result(item, OPERATION, "MAC", Some(false))?;
        let response_ttlv = common::clone_response_item(item, "MAC")?;
        if result.status().raw() != common::SUCCESS {
            return Ok(Self {
                result,
                response_ttlv,
                unique_identifier: None,
                mac_data: None,
                correlation_value: None,
            });
        }

        let parsed = item
            .with_response_payload(|payload| {
                common::parse_operation_output_payload(
                    &payload,
                    common::MAC_DATA,
                    "MAC",
                    item.protocol_version(),
                )
            })
            .ok_or_else(|| {
                CryptographicOperationError::new(
                    "MAC",
                    CryptographicOperationErrorKind::MissingSuccessPayload,
                )
            })??;
        common::validate_operation_output_shape(parsed.output_data.is_some(), context, "MAC")?;
        Ok(Self {
            result,
            response_ttlv,
            unique_identifier: Some(parsed.unique_identifier),
            mac_data: parsed.output_data,
            correlation_value: parsed.correlation_value,
        })
    }

    /// Returns the exact server-reported operation result.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        &self.result
    }

    /// Lends the complete ordered generic TTLV batch item, including unknown
    /// fields and values that the typed accessors do not interpret.
    pub fn with_ttlv<R>(&self, callback: impl for<'a> FnOnce(StructureView<'a>) -> R) -> R {
        self.response_ttlv.with_ttlv(callback)
    }

    /// Returns the Unique Identifier reported by a successful response.
    #[must_use]
    pub const fn unique_identifier(&self) -> Option<&UniqueIdentifier> {
        self.unique_identifier.as_ref()
    }

    /// Returns MAC Data returned for a completed single-part operation.
    #[must_use]
    pub const fn mac_data(&self) -> Option<&SecretBytes> {
        self.mac_data.as_ref()
    }

    /// Returns the server-provided multipart Correlation Value, when present.
    #[must_use]
    pub const fn correlation_value(&self) -> Option<&SecretBytes> {
        self.correlation_value.as_ref()
    }
}

/// A sanitized error converting a MAC response item.
pub type MacError = CryptographicOperationError;
