//! Server-to-Client operations and listener dispatcher for `KMIPKit`.
//!
//! Implements OASIS KMIP 2.1 §§6.1.54, 6.2.1–6.2.5 and KMIP Profiles v2.1 §5.3.1.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use kmipkit_protocol::server_to_client::{
    ServerDiscoverVersionsRequest, ServerDiscoverVersionsResponse, ServerNotifyRequest,
    ServerNotifyResponse, ServerPutRequest, ServerPutResponse, ServerQueryRequest,
    ServerQueryResponse, ServerResponseBuilder,
};
use kmipkit_protocol::{
    KmipOperationResult, ProtocolCauseCategory, ProtocolError, ProtocolErrorKind, ProtocolVersion,
    RequestBatchItemView, RequestMessage, ResponseMessage, ResultReason, ResultStatus,
    SetEndpointRoleRequest, SetEndpointRoleResponse,
};
use kmipkit_transport::listener::{
    HttpsListener, HttpsServerConnection, ListenerTransportConfig, RawTlsListener,
    RawTlsRoleReversedStream, RawTlsServerConnection,
};
use kmipkit_transport::{
    RequestDeliveryState, TransportCauseCategory, TransportError, WireEncoding,
};
use kmipkit_ttlv::codec::{CodecLimits, decode_with_limits};
use kmipkit_ttlv::{Item, StructureView};

use crate::error::ClientError;

use crate::extension_registry::ClientExtensionRegistry;
use std::sync::Arc;

const DISCOVER_VERSIONS_OPERATION: u32 = 0x0000_001E;
const NOTIFY_OPERATION: u32 = 0x0000_001B;
const PUT_OPERATION: u32 = 0x0000_001C;
const QUERY_OPERATION: u32 = 0x0000_0018;
const SET_ENDPOINT_ROLE_OPERATION: u32 = 0x0000_0032;
const RESPONSE_MESSAGE_TAG: u32 = 0x0042_007B;

fn make_protocol_error<E: fmt::Display>(source: E) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::MalformedMessage,
        ProtocolCauseCategory::InvalidValue,
        std::io::Error::other(source.to_string()),
    )
}

/// Parsed Server-to-Client request item.
pub enum ServerRequestItemPayload {
    /// Discover Versions (§6.2.1).
    DiscoverVersions(ServerDiscoverVersionsRequest),
    /// Notify (§6.2.2).
    Notify(ServerNotifyRequest),
    /// Put (§6.2.3).
    Put(ServerPutRequest),
    /// Query (§6.2.4).
    Query(ServerQueryRequest),
    /// Set Endpoint Role (§6.2.5 / §6.1.54).
    SetEndpointRole(SetEndpointRoleRequest),
    /// Recognized S2C operation whose Request Payload failed OASIS field validation.
    Malformed {
        /// The operation enumeration.
        operation: u32,
    },
    /// Unrecognized or raw vendor operation.
    Unknown {
        /// The operation enumeration.
        operation: u32,
    },
}

impl fmt::Debug for ServerRequestItemPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DiscoverVersions(req) => formatter
                .debug_tuple("DiscoverVersions")
                .field(req)
                .finish(),
            Self::Notify(req) => formatter.debug_tuple("Notify").field(req).finish(),
            Self::Put(req) => formatter.debug_tuple("Put").field(req).finish(),
            Self::Query(req) => formatter.debug_tuple("Query").field(req).finish(),
            Self::SetEndpointRole(req) => {
                formatter.debug_tuple("SetEndpointRole").field(req).finish()
            }
            Self::Malformed { operation } => formatter
                .debug_struct("Malformed")
                .field("operation", operation)
                .finish(),
            Self::Unknown { operation } => formatter
                .debug_struct("Unknown")
                .field("operation", operation)
                .finish(),
        }
    }
}

/// A borrowed view over one incoming request batch item.
pub struct ServerRequestItemView<'a> {
    operation: u32,
    unique_batch_item_id: Option<Vec<u8>>,
    payload: &'a ServerRequestItemPayload,
}

impl<'a> ServerRequestItemView<'a> {
    /// Returns the KMIP operation enumeration.
    #[must_use]
    pub const fn operation(&self) -> u32 {
        self.operation
    }

    /// Returns the unique batch item ID if provided by the server.
    #[must_use]
    pub fn unique_batch_item_id(&self) -> Option<&[u8]> {
        self.unique_batch_item_id.as_deref()
    }

    /// Returns the parsed Discover Versions request if this item represents it.
    #[must_use]
    pub fn as_discover_versions(&self) -> Option<&'a ServerDiscoverVersionsRequest> {
        match self.payload {
            ServerRequestItemPayload::DiscoverVersions(req) => Some(req),
            _ => None,
        }
    }

    /// Returns the parsed Notify request if this item represents it.
    #[must_use]
    pub fn as_notify(&self) -> Option<&'a ServerNotifyRequest> {
        match self.payload {
            ServerRequestItemPayload::Notify(req) => Some(req),
            _ => None,
        }
    }

    /// Returns the parsed Put request if this item represents it.
    #[must_use]
    pub fn as_put(&self) -> Option<&'a ServerPutRequest> {
        match self.payload {
            ServerRequestItemPayload::Put(req) => Some(req),
            _ => None,
        }
    }

    /// Returns the parsed Query request if this item represents it.
    #[must_use]
    pub fn as_query(&self) -> Option<&'a ServerQueryRequest> {
        match self.payload {
            ServerRequestItemPayload::Query(req) => Some(req),
            _ => None,
        }
    }

    /// Returns the parsed Set Endpoint Role request if this item represents it.
    #[must_use]
    pub fn as_set_endpoint_role(&self) -> Option<&'a SetEndpointRoleRequest> {
        match self.payload {
            ServerRequestItemPayload::SetEndpointRole(req) => Some(req),
            _ => None,
        }
    }
}

/// A decoded incoming request batch from the server.
pub struct IncomingServerBatch {
    message: RequestMessage,
    items: Vec<ServerRequestItemPayload>,
    encoding: WireEncoding,
    extension_registry: Option<Arc<ClientExtensionRegistry>>,
}

impl IncomingServerBatch {
    /// Decodes an incoming request batch from encoded bytes using the given wire encoding.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if decoding or validation fails.
    #[allow(clippy::too_many_lines)]
    pub fn from_encoded_bytes(
        bytes: &[u8],
        encoding: WireEncoding,
        limits: &CodecLimits,
    ) -> Result<Self, ClientError> {
        let item = match encoding {
            WireEncoding::Ttlv => decode_with_limits(bytes, limits).map_err(|err| {
                ClientError::protocol(
                    ProtocolError::new(
                        ProtocolErrorKind::MalformedMessage,
                        ProtocolCauseCategory::InvalidEncoding,
                        std::io::Error::other(err.to_string()),
                    ),
                    RequestDeliveryState::PossiblySent,
                )
            })?,
            WireEncoding::Json => crate::json_encoding::decode(bytes, limits).map_err(|err| {
                ClientError::protocol(
                    ProtocolError::new(
                        ProtocolErrorKind::MalformedMessage,
                        ProtocolCauseCategory::InvalidEncoding,
                        err,
                    ),
                    RequestDeliveryState::PossiblySent,
                )
            })?,
            WireEncoding::Xml => crate::xml_codec::decode(bytes, limits).map_err(|err| {
                ClientError::protocol(
                    ProtocolError::new(
                        ProtocolErrorKind::MalformedMessage,
                        ProtocolCauseCategory::InvalidEncoding,
                        err,
                    ),
                    RequestDeliveryState::PossiblySent,
                )
            })?,
            _ => {
                return Err(ClientError::protocol(
                    ProtocolError::new(
                        ProtocolErrorKind::UnsupportedValue,
                        ProtocolCauseCategory::InvalidEncoding,
                        std::io::Error::other("unsupported wire encoding"),
                    ),
                    RequestDeliveryState::PossiblySent,
                ));
            }
        };

        let structure = item
            .with_value(|value| match value {
                kmipkit_ttlv::ValueView::Structure(s) => s.try_clone(),
                _ => Err(kmipkit_ttlv::ModelError::StructureDepthExceeded),
            })
            .map_err(|err| {
                ClientError::protocol(make_protocol_error(err), RequestDeliveryState::PossiblySent)
            })?;

        let message = RequestMessage::try_from_ttlv(structure).map_err(|err| {
            ClientError::protocol(make_protocol_error(err), RequestDeliveryState::PossiblySent)
        })?;

        let mut items = Vec::new();
        for item_view in message.batch_items() {
            let op = item_view.operation();
            let parsed = match op {
                Some(DISCOVER_VERSIONS_OPERATION) => {
                    ServerDiscoverVersionsRequest::try_from_request_item(item_view).map_or(
                        ServerRequestItemPayload::Malformed {
                            operation: DISCOVER_VERSIONS_OPERATION,
                        },
                        ServerRequestItemPayload::DiscoverVersions,
                    )
                }
                Some(NOTIFY_OPERATION) => ServerNotifyRequest::try_from_request_item(item_view)
                    .map_or(
                        ServerRequestItemPayload::Malformed {
                            operation: NOTIFY_OPERATION,
                        },
                        ServerRequestItemPayload::Notify,
                    ),
                Some(PUT_OPERATION) => ServerPutRequest::try_from_request_item(item_view).map_or(
                    ServerRequestItemPayload::Malformed {
                        operation: PUT_OPERATION,
                    },
                    ServerRequestItemPayload::Put,
                ),
                Some(QUERY_OPERATION) => match ServerQueryRequest::try_from_request_item(item_view)
                {
                    Ok(req) if !req.query_functions().is_empty() => {
                        ServerRequestItemPayload::Query(req)
                    }
                    _ => ServerRequestItemPayload::Malformed {
                        operation: QUERY_OPERATION,
                    },
                },
                Some(SET_ENDPOINT_ROLE_OPERATION) => {
                    SetEndpointRoleRequest::try_from_request_item(item_view).map_or(
                        ServerRequestItemPayload::Malformed {
                            operation: SET_ENDPOINT_ROLE_OPERATION,
                        },
                        ServerRequestItemPayload::SetEndpointRole,
                    )
                }
                Some(raw_op) => ServerRequestItemPayload::Unknown { operation: raw_op },
                None => {
                    return Err(ClientError::protocol(
                        make_protocol_error("missing operation in batch item"),
                        RequestDeliveryState::PossiblySent,
                    ));
                }
            };
            items.push(parsed);
        }

        Ok(Self {
            message,
            items,
            encoding,
            extension_registry: None,
        })
    }

    /// Associates the receiver's extension definitions with this batch.
    #[must_use]
    pub fn with_extension_registry(mut self, registry: Arc<ClientExtensionRegistry>) -> Self {
        self.extension_registry = Some(registry);
        self
    }

    fn inherit_extension_registry(
        mut self,
        registry: Option<&Arc<ClientExtensionRegistry>>,
    ) -> Self {
        self.extension_registry = registry.cloned();
        self
    }

    /// Decodes an incoming request batch from TTLV bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if decoding or validation fails.
    pub fn from_ttlv_bytes(bytes: &[u8], limits: &CodecLimits) -> Result<Self, ClientError> {
        Self::from_encoded_bytes(bytes, WireEncoding::Ttlv, limits)
    }

    /// Returns the KMIP protocol version from the request header.
    #[must_use]
    pub fn protocol_version(&self) -> ProtocolVersion {
        self.message.header().protocol_version()
    }

    /// Returns the number of items in this batch.
    #[must_use]
    pub fn batch_count(&self) -> u32 {
        u32::try_from(self.items.len()).unwrap_or(u32::MAX)
    }

    /// Returns the raw Batch Error Continuation Option from the request header, if present.
    #[must_use]
    pub fn batch_error_continuation_option(&self) -> Option<u32> {
        self.message.header().batch_error_continuation_option()
    }

    /// Returns the effective Batch Error Continuation Option (`2 = Stop` when omitted).
    #[must_use]
    pub fn effective_batch_error_continuation_option(&self) -> u32 {
        self.message
            .header()
            .effective_batch_error_continuation_option()
    }

    /// Returns an iterator over the request item views.
    #[must_use]
    pub fn items(&self) -> Vec<ServerRequestItemView<'_>> {
        let mut views = Vec::new();
        let message_items: Vec<RequestBatchItemView<'_>> = self.message.batch_items().collect();
        for (i, payload) in self.items.iter().enumerate() {
            let item_view = message_items[i];
            let unique_batch_item_id = item_view.with_unique_batch_item_id(<[u8]>::to_vec);
            views.push(ServerRequestItemView {
                operation: item_view.operation().unwrap_or(0),
                unique_batch_item_id,
                payload,
            });
        }
        views
    }
}

/// Handler trait implemented by applications to process Server-to-Client operations.
pub trait ServerRequestHandler {
    /// Starts a transaction for a batch whose continuation option is Undo.
    ///
    /// Return true only if commit and full rollback of handler effects are supported.
    fn begin_undo_batch(&mut self) -> bool {
        false
    }

    /// Commits the active Undo transaction.
    fn commit_undo_batch(&mut self) {}

    /// Reverts every effect of the active Undo transaction.
    fn rollback_undo_batch(&mut self) {}

    /// Supplies the optional ID of the batch item currently being dispatched.
    ///
    /// The default [`Self::set_current_batch_item`] implementation calls this hook.
    fn set_current_batch_item_id(&mut self, _unique_batch_item_id: Option<&[u8]>) {}

    /// Supplies metadata before dispatching each batch item.
    ///
    /// Override this hook to receive the full item view. The default forwards
    /// the optional ID to [`Self::set_current_batch_item_id`].
    fn set_current_batch_item(&mut self, item: &ServerRequestItemView<'_>) {
        self.set_current_batch_item_id(item.unique_batch_item_id());
    }

    /// Handles incoming Discover Versions request (§6.2.1).
    ///
    /// # Errors
    ///
    /// Returns [`KmipOperationResult`] with a failure status and reason if handling fails.
    fn handle_discover_versions(
        &mut self,
        request: &ServerDiscoverVersionsRequest,
    ) -> Result<ServerDiscoverVersionsResponse, KmipOperationResult>;

    /// Handles incoming Notify request (§6.2.2).
    ///
    /// # Errors
    ///
    /// Returns [`KmipOperationResult`] with a failure status and reason if handling fails.
    fn handle_notify(
        &mut self,
        request: &ServerNotifyRequest,
    ) -> Result<ServerNotifyResponse, KmipOperationResult>;

    /// Handles incoming Put request (§6.2.3).
    ///
    /// # Errors
    ///
    /// Returns [`KmipOperationResult`] with a failure status and reason if handling fails.
    fn handle_put(
        &mut self,
        request: &ServerPutRequest,
    ) -> Result<ServerPutResponse, KmipOperationResult>;

    /// Handles incoming Query request (§6.2.4).
    ///
    /// # Errors
    ///
    /// Returns [`KmipOperationResult`] with a failure status and reason if handling fails.
    fn handle_query(
        &mut self,
        request: &ServerQueryRequest,
    ) -> Result<ServerQueryResponse, KmipOperationResult>;

    /// Handles incoming Set Endpoint Role request (§6.2.5).
    ///
    /// # Errors
    ///
    /// Returns [`KmipOperationResult`] with a failure status and reason if handling fails.
    fn handle_set_endpoint_role(
        &mut self,
        request: &SetEndpointRoleRequest,
    ) -> Result<SetEndpointRoleResponse, KmipOperationResult>;
}

/// Dispatches an incoming server batch to a [`ServerRequestHandler`] and builds a [`ResponseMessage`].
#[derive(Default)]
pub struct ServerRequestDispatcher {
    strict_endpoint_role: bool,
    hashed_password: Option<ServerHashedPassword>,
}

struct ServerHashedPassword {
    username: String,
    algorithm: u32,
    secrets: (kmipkit_protocol::SecretBytes, kmipkit_protocol::SecretBytes),
    required: bool,
    last_timestamp: Option<i64>,
}

struct VerifiedResponseProof {
    timestamp: i64,
    bytes: zeroize::Zeroizing<Vec<u8>>,
}

/// The compatibility dispatcher value, also available through [`ServerRequestDispatcher::new`].
#[allow(non_upper_case_globals)]
pub const ServerRequestDispatcher: ServerRequestDispatcher = ServerRequestDispatcher::new();

impl ServerRequestDispatcher {
    /// Creates a new dispatcher.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            strict_endpoint_role: false,
            hashed_password: None,
        }
    }

    /// Creates a dispatcher that requires standard Set Endpoint Role payloads.
    #[must_use]
    pub const fn new_strict_endpoint_role() -> Self {
        Self {
            strict_endpoint_role: true,
            hashed_password: None,
        }
    }

    /// Configures the allowed Hashed Password username, algorithm, and derived secrets.
    ///
    /// When required, requests without this credential fail before dispatch. The
    /// monotonic timestamp is tracked for the lifetime of the configured dispatcher.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the algorithm is unsupported or either secret does not
    /// match the digest length required by that algorithm.
    pub fn set_hashed_password(
        &mut self,
        username: String,
        algorithm: u32,
        s1: kmipkit_protocol::SecretBytes,
        s2: kmipkit_protocol::SecretBytes,
        required: bool,
    ) -> Result<(), ClientError> {
        self.hashed_password = Some(ServerHashedPassword::new(
            username, algorithm, s1, s2, required,
        )?);
        Ok(())
    }

    fn authenticate(
        &mut self,
        batch: &IncomingServerBatch,
    ) -> Result<Option<VerifiedResponseProof>, ()> {
        authenticate_hashed_password(self.hashed_password.as_mut(), batch)
    }

    /// Dispatches all items in `batch` to `handler` and compiles the canonical response message.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if response construction fails.
    ///
    /// # Panics
    ///
    /// Panics only if the statically defined KMIP Invalid Field result is rejected by
    /// [`KmipOperationResult::new`].
    #[allow(clippy::too_many_lines)]
    pub fn dispatch(
        &mut self,
        batch: &IncomingServerBatch,
        handler: &mut dyn ServerRequestHandler,
    ) -> Result<ResponseMessage, ClientError> {
        self.validate_envelope(batch)?;

        let Ok(proof) = self.authenticate(batch) else {
            return Self::failure_response(batch, 3, None);
        };
        let undo = batch.effective_batch_error_continuation_option() == 3;
        if undo && !handler.begin_undo_batch() {
            return Self::failure_response(batch, 8, proof.as_ref());
        }
        let outcome = self
            .dispatch_items(batch, handler, undo, proof.as_ref())
            .and_then(|(response, failed)| {
                if Self::response_fits(batch, &response)? {
                    Ok((response, failed))
                } else {
                    Self::failure_response(batch, 2, proof.as_ref())
                        .map(|response| (response, true))
                }
            });
        if undo {
            match &outcome {
                Ok((_, false)) => handler.commit_undo_batch(),
                _ => handler.rollback_undo_batch(),
            }
        }
        outcome.map(|(response, _)| response)
    }

    fn validate_envelope(&self, batch: &IncomingServerBatch) -> Result<(), ClientError> {
        let registry = batch.extension_registry.as_deref();
        for item in batch.message.batch_items() {
            if self.strict_endpoint_role && item.operation() == Some(SET_ENDPOINT_ROLE_OPERATION) {
                SetEndpointRoleRequest::try_from_request_item_strict(item)
                    .map_err(|error| map_protocol_err(make_protocol_error(error)))?;
            }
            for index in 0..item.message_extension_count() {
                let extension = item.message_extension(index).ok_or_else(|| {
                    map_protocol_err(make_protocol_error("missing validated message extension"))
                })?;
                if extension.criticality_indicator() == Some(true)
                    && !registry
                        .map(|registry| {
                            crate::execute::inspect_response_extension(
                                extension,
                                registry,
                                &CodecLimits::defaults(),
                            )
                        })
                        .transpose()
                        .map_err(map_protocol_err)?
                        .unwrap_or(false)
                {
                    return Err(map_protocol_err(make_protocol_error(
                        "unknown critical message extension",
                    )));
                }
            }
        }

        Ok(())
    }

    fn response_fits(
        batch: &IncomingServerBatch,
        response: &ResponseMessage,
    ) -> Result<bool, ClientError> {
        let Some(maximum) = batch.message.header().maximum_response_size() else {
            return Ok(true);
        };
        let Ok(maximum) = usize::try_from(maximum) else {
            return Ok(false);
        };
        // The inspection encoder represents each TTLV byte as two hex characters.
        let render_limit = if batch.encoding == WireEncoding::Ttlv {
            maximum.saturating_mul(2)
        } else {
            maximum
        };
        let limits = CodecLimits::new(
            render_limit,
            CodecLimits::DEFAULT_MAX_STRUCTURE_DEPTH,
            CodecLimits::DEFAULT_MAX_ELEMENTS,
        )
        .map_err(|error| map_protocol_err(make_protocol_error(error)))?;
        match crate::execute::render_response_message(response, &limits, batch.encoding) {
            Ok(_) => Ok(true),
            Err(crate::execute::ResponseEncodingError::LimitExceeded) => Ok(false),
            Err(error) => Err(map_protocol_err(make_protocol_error(error))),
        }
    }

    fn failure_response(
        batch: &IncomingServerBatch,
        reason: u32,
        proof: Option<&VerifiedResponseProof>,
    ) -> Result<ResponseMessage, ClientError> {
        let item =
            batch.items().into_iter().next().ok_or_else(|| {
                map_protocol_err(make_protocol_error("missing request batch item"))
            })?;
        let mut builder = response_builder(batch.protocol_version(), proof);
        builder
            .add_failure_item(
                item.operation(),
                item.unique_batch_item_id().map(<[u8]>::to_vec),
                ResultStatus::from_raw(1),
                Some(ResultReason::from_raw(reason)),
                None,
            )
            .map_err(map_protocol_err)?;
        let response = builder.build().map_err(map_protocol_err)?;
        if !Self::response_fits(batch, &response)? {
            return Err(map_protocol_err(make_protocol_error(
                "response exceeds Maximum Response Size",
            )));
        }
        Ok(response)
    }

    #[allow(clippy::too_many_lines)]
    fn dispatch_items(
        &self,
        batch: &IncomingServerBatch,
        handler: &mut dyn ServerRequestHandler,
        undo: bool,
        proof: Option<&VerifiedResponseProof>,
    ) -> Result<(ResponseMessage, bool), ClientError> {
        let mut builder = response_builder(batch.protocol_version(), proof);
        let continue_on_error = batch.effective_batch_error_continuation_option() == 1;
        let mut completed = Vec::new();
        let mut rolled_back = false;

        for item_view in batch.items() {
            let unique_id = item_view.unique_batch_item_id().map(<[u8]>::to_vec);
            if !matches!(
                item_view.payload,
                ServerRequestItemPayload::Malformed { .. }
            ) {
                handler.set_current_batch_item(&item_view);
            }
            let mut item_failed = false;
            let identity = (item_view.operation(), unique_id.clone());

            match item_view.payload {
                ServerRequestItemPayload::DiscoverVersions(req) => {
                    match handler.handle_discover_versions(req) {
                        Ok(resp) => {
                            let payload = resp.to_ttlv_payload().map_err(map_protocol_err)?;
                            builder
                                .add_success_item(DISCOVER_VERSIONS_OPERATION, unique_id, payload)
                                .map_err(map_protocol_err)?;
                        }
                        Err(result) => {
                            item_failed = true;
                            builder
                                .add_failure_item(
                                    DISCOVER_VERSIONS_OPERATION,
                                    unique_id,
                                    result.status(),
                                    result.reason(),
                                    result.message().map(|m| m.as_str().to_owned()),
                                )
                                .map_err(map_protocol_err)?;
                        }
                    }
                }
                ServerRequestItemPayload::Notify(req) => match handler.handle_notify(req) {
                    Ok(_) => {
                        builder
                            .add_acknowledgement(NOTIFY_OPERATION, unique_id)
                            .map_err(map_protocol_err)?;
                    }
                    Err(result) => {
                        item_failed = true;
                        builder
                            .add_failure_item(
                                NOTIFY_OPERATION,
                                unique_id,
                                result.status(),
                                result.reason(),
                                result.message().map(|m| m.as_str().to_owned()),
                            )
                            .map_err(map_protocol_err)?;
                    }
                },
                ServerRequestItemPayload::Put(req) => match handler.handle_put(req) {
                    Ok(_) => {
                        builder
                            .add_acknowledgement(PUT_OPERATION, unique_id)
                            .map_err(map_protocol_err)?;
                    }
                    Err(result) => {
                        item_failed = true;
                        builder
                            .add_failure_item(
                                PUT_OPERATION,
                                unique_id,
                                result.status(),
                                result.reason(),
                                result.message().map(|m| m.as_str().to_owned()),
                            )
                            .map_err(map_protocol_err)?;
                    }
                },
                ServerRequestItemPayload::Query(req) => {
                    let result = handler.handle_query(req).and_then(|response| {
                        response
                            .to_ttlv_payload_for_version(batch.protocol_version())
                            .map_err(|_| {
                                KmipOperationResult::new(
                                    ResultStatus::from_raw(1),
                                    Some(ResultReason::from_raw(0x07)),
                                    None,
                                )
                                .expect("valid Invalid Field result")
                            })
                    });
                    match result {
                        Ok(payload) => {
                            builder
                                .add_success_item(QUERY_OPERATION, unique_id, payload)
                                .map_err(map_protocol_err)?;
                        }
                        Err(result) => {
                            item_failed = true;
                            builder
                                .add_failure_item(
                                    QUERY_OPERATION,
                                    unique_id,
                                    result.status(),
                                    result.reason(),
                                    result.message().map(|m| m.as_str().to_owned()),
                                )
                                .map_err(map_protocol_err)?;
                        }
                    }
                }
                ServerRequestItemPayload::SetEndpointRole(req) => {
                    match handler.handle_set_endpoint_role(req) {
                        Ok(resp) => {
                            let payload = if self.strict_endpoint_role {
                                resp.to_ttlv_payload_strict()
                            } else {
                                resp.to_ttlv_payload()
                            }
                            .map_err(map_protocol_err)?;
                            builder
                                .add_success_item(SET_ENDPOINT_ROLE_OPERATION, unique_id, payload)
                                .map_err(map_protocol_err)?;
                        }
                        Err(result) => {
                            item_failed = true;
                            builder
                                .add_failure_item(
                                    SET_ENDPOINT_ROLE_OPERATION,
                                    unique_id,
                                    result.status(),
                                    result.reason(),
                                    result.message().map(|m| m.as_str().to_owned()),
                                )
                                .map_err(map_protocol_err)?;
                        }
                    }
                }
                ServerRequestItemPayload::Malformed { operation } => {
                    item_failed = true;
                    builder
                        .add_failure_item(
                            *operation,
                            unique_id,
                            ResultStatus::from_raw(1),
                            Some(ResultReason::from_raw(0x07)),
                            None,
                        )
                        .map_err(map_protocol_err)?;
                }
                ServerRequestItemPayload::Unknown { operation } => {
                    item_failed = true;
                    builder
                        .add_failure_item(
                            *operation,
                            unique_id,
                            ResultStatus::from_raw(1),
                            Some(ResultReason::from_raw(0x05)),
                            Some("operation not supported".to_owned()),
                        )
                        .map_err(map_protocol_err)?;
                }
            }

            if undo && item_failed {
                let mut reverted = response_builder(batch.protocol_version(), proof);
                for (operation, id) in completed {
                    reverted
                        .add_undone_item(operation, id)
                        .map_err(map_protocol_err)?;
                }
                builder.move_last_item_to(&mut reverted);
                builder = reverted;
                rolled_back = true;
                break;
            }
            if item_failed && !continue_on_error {
                break;
            }
            if undo {
                completed.push(identity);
            }
        }

        builder
            .build()
            .map(|response| (response, rolled_back))
            .map_err(map_protocol_err)
    }
}

fn response_builder(
    version: ProtocolVersion,
    proof: Option<&VerifiedResponseProof>,
) -> ServerResponseBuilder {
    let builder = ServerResponseBuilder::with_version(version);
    match proof {
        Some(proof) => builder.with_server_hashed_password(
            proof.timestamp,
            kmipkit_protocol::SecretBytes::new(proof.bytes.to_vec()),
        ),
        None => builder,
    }
}

impl ServerHashedPassword {
    fn new(
        username: String,
        algorithm: u32,
        s1: kmipkit_protocol::SecretBytes,
        s2: kmipkit_protocol::SecretBytes,
        required: bool,
    ) -> Result<Self, ClientError> {
        let invalid =
            || map_protocol_err(make_protocol_error("invalid Hashed Password configuration"));
        let digest = crate::execute::hashed_password_digest(algorithm).ok_or_else(invalid)?;
        if username.is_empty()
            || !s1.with_bytes(|value| value.len() == digest.size())
            || !s2.with_bytes(|value| value.len() == digest.size())
        {
            return Err(invalid());
        }
        Ok(Self {
            username,
            algorithm,
            secrets: (s1, s2),
            required,
            last_timestamp: None,
        })
    }

    fn verify(
        &mut self,
        authentication: &kmipkit_ttlv::StructureView<'_>,
        version: ProtocolVersion,
    ) -> Result<VerifiedResponseProof, ()> {
        let owned = authentication.try_clone().map_err(|_| ())?;
        let authentication =
            kmipkit_protocol::Authentication::try_from_ttlv(owned).map_err(|_| ())?;
        let mut credentials = authentication
            .credentials()
            .filter(|credential| credential.credential_type_raw() == 5);
        let credential = credentials.next().ok_or(())?;
        if credentials.next().is_some() {
            return Err(());
        }
        let value = credential
            .with_ttlv(|fields| {
                fields
                    .children()
                    .iter()
                    .find(|item| item.tag().raw() == 0x0042_0025)
                    .and_then(kmipkit_ttlv::Item::as_structure)
                    .and_then(|value| value.try_clone().ok())
            })
            .flatten()
            .ok_or(())?;
        let value =
            kmipkit_protocol::HashedPasswordCredential::try_from_ttlv(value).map_err(|_| ())?;
        if value.effective_hashing_algorithm_raw() != self.algorithm {
            return Err(());
        }
        let digest = crate::execute::hashed_password_digest(self.algorithm).ok_or(())?;
        let timestamp = value.with_ttlv(|fields| {
            let field = |tag| {
                fields
                    .children()
                    .iter()
                    .find(|item| item.tag().raw() == tag)
            };
            let username_matches = field(0x0042_0099).is_some_and(|item| {
                item.with_value(|value| {
                matches!(value, kmipkit_ttlv::ValueView::TextString(name) if name == self.username)
            })
            });
            let timestamp = field(0x0042_0092)
                .and_then(|item| {
                    item.with_value(|value| match value {
                        kmipkit_ttlv::ValueView::DateTimeExtended(timestamp) => Some(*timestamp),
                        _ => None,
                    })
                })
                .ok_or(())?;
            if !username_matches
                || self
                    .last_timestamp
                    .is_some_and(|previous| timestamp <= previous)
            {
                return Err(());
            }
            let mut hasher = openssl::hash::Hasher::new(digest).map_err(|_| ())?;
            self.secrets
                .0
                .with_bytes(|s1| hasher.update(s1))
                .map_err(|_| ())?;
            hasher.update(&timestamp.to_be_bytes()).map_err(|_| ())?;
            let mut hash = hasher.finish().map_err(|_| ())?;
            let matches = field(0x0042_0157).is_some_and(|item| {
                item.with_value(|value| {
                    let kmipkit_ttlv::ValueView::ByteString(received) = value else {
                        return false;
                    };
                    let length = digest.size();
                    if received.len() != 2 * length {
                        return false;
                    }
                    let (prefix, suffix) = received.split_at(length);
                    let first = openssl::memcmp::eq(&hash, prefix);
                    let second = self
                        .secrets
                        .1
                        .with_bytes(|s2| openssl::memcmp::eq(s2, suffix));
                    first & second
                })
            });
            zeroize::Zeroize::zeroize(&mut *hash);
            matches.then_some(timestamp).ok_or(())
        })?;
        let response_timestamp = ServerResponseBuilder::with_version(version).timestamp();
        let proof =
            crate::execute::server_hashed_password(digest, &self.secrets, response_timestamp)
                .map_err(|_| ())?;
        self.last_timestamp = Some(timestamp);
        Ok(VerifiedResponseProof {
            timestamp: response_timestamp,
            bytes: proof,
        })
    }
}

fn authenticate_hashed_password(
    config: Option<&mut ServerHashedPassword>,
    batch: &IncomingServerBatch,
) -> Result<Option<VerifiedResponseProof>, ()> {
    let auth = batch.message.header();
    let uses_hashed_password = auth
        .with_authentication(|authentication| {
            crate::execute::hashed_password_algorithm(&authentication).is_some()
        })
        .unwrap_or(false);
    if !uses_hashed_password {
        return if config.is_some_and(|c| c.required) {
            Err(())
        } else {
            Ok(None)
        };
    }
    let config = config.ok_or(())?;
    auth.with_authentication(|authentication| {
        config.verify(&authentication, batch.protocol_version())
    })
    .ok_or(())?
    .map(Some)
}

fn map_protocol_err(err: ProtocolError) -> ClientError {
    ClientError::protocol(err, RequestDeliveryState::PossiblySent)
}

/// An established session operating under role reversal.
pub struct RoleReversedSession {
    stream: RawTlsRoleReversedStream,
    extension_registry: Option<Arc<ClientExtensionRegistry>>,
    client_configuration: Option<crate::extension_registry::ClientConfiguration>,
    hashed_password: Option<ServerHashedPassword>,
}

impl RoleReversedSession {
    /// Creates a session wrapping a raw-TLS role-reversed stream.
    #[must_use]
    pub fn new(stream: RawTlsRoleReversedStream) -> Self {
        Self {
            stream,
            extension_registry: None,
            client_configuration: None,
            hashed_password: None,
        }
    }

    /// Configures the allowed Hashed Password username, algorithm, and derived secrets
    /// verified when returning to the client role via [`Self::resume_client`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the algorithm is unsupported or either secret does not
    /// match the digest length required by that algorithm.
    pub fn set_hashed_password(
        &mut self,
        username: String,
        algorithm: u32,
        s1: kmipkit_protocol::SecretBytes,
        s2: kmipkit_protocol::SecretBytes,
        required: bool,
    ) -> Result<(), ClientError> {
        self.hashed_password = Some(ServerHashedPassword::new(
            username, algorithm, s1, s2, required,
        )?);
        Ok(())
    }

    pub(crate) fn with_extension_registry(
        mut self,
        registry: Option<Arc<ClientExtensionRegistry>>,
    ) -> Self {
        self.extension_registry = registry;
        self
    }

    /// Sets the local extension definitions recognized when validating S2C
    /// responses and incoming server requests on this session.
    pub fn set_extension_registry(&mut self, registry: Option<Arc<ClientExtensionRegistry>>) {
        self.extension_registry = registry;
    }

    pub(crate) fn with_client_configuration(
        mut self,
        configuration: crate::extension_registry::ClientConfiguration,
    ) -> Self {
        self.extension_registry = Some(configuration.shared_extension_registry());
        self.client_configuration = Some(configuration);
        self
    }

    /// Receives and acknowledges a standalone Set Endpoint Role requesting the Client role.
    ///
    /// On success the returned Client owns the same TTLV/TLS connection. This
    /// method applies to sessions created by [`crate::Client::reverse_endpoint_role`].
    /// Listener sessions receive and respond to S2C traffic. They do not originate
    /// the five S2C request operations for the server actor.
    ///
    /// # Errors
    ///
    /// Returns an error if the session cannot resume or if the exchange does
    /// not contain a valid Set Endpoint Role request.
    pub fn resume_client(
        &mut self,
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<crate::Client, ClientError> {
        let invalid = || map_protocol_err(make_protocol_error("invalid return to the client role"));
        if self.client_configuration.is_none() {
            return Err(invalid());
        }
        let batch = self.recv_batch(limits, timeout)?;
        ServerRequestDispatcher::new_strict_endpoint_role().validate_envelope(&batch)?;
        let items = batch.items();
        let [item] = items.as_slice() else {
            return Err(invalid());
        };
        let role = kmipkit_protocol::EndpointRole::CLIENT;
        if !item
            .as_set_endpoint_role()
            .is_some_and(|request| request.endpoint_role() == role)
        {
            return Err(invalid());
        }
        let Ok(proof) = authenticate_hashed_password(self.hashed_password.as_mut(), &batch) else {
            if let Ok(failure) = ServerRequestDispatcher::failure_response(&batch, 3, None) {
                let _ = self.send_response(&failure, timeout);
            }
            return Err(invalid());
        };
        let payload = SetEndpointRoleResponse::success(role)
            .to_ttlv_payload_strict()
            .map_err(map_protocol_err)?;
        let mut builder = response_builder(batch.protocol_version(), proof.as_ref());
        builder
            .add_success_item(
                SET_ENDPOINT_ROLE_OPERATION,
                item.unique_batch_item_id().map(<[u8]>::to_vec),
                payload,
            )
            .map_err(map_protocol_err)?;
        let response = builder.build().map_err(map_protocol_err)?;
        if !ServerRequestDispatcher::response_fits(&batch, &response)? {
            return Err(invalid());
        }
        self.send_response(&response, timeout)?;
        let transport = self.stream.resume_client().ok_or_else(invalid)?;
        let configuration = self.client_configuration.take().ok_or_else(invalid)?;
        Ok(crate::Client::from_resumed_transport(
            transport,
            configuration,
        ))
    }

    /// Reads and decodes an incoming request batch from the server.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if receiving or parsing fails.
    pub fn recv_batch(
        &mut self,
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<IncomingServerBatch, ClientError> {
        let max_bytes = limits.max_message_bytes();
        let resp = self
            .stream
            .recv_server_request(max_bytes, timeout)
            .map_err(ClientError::transport)?;
        IncomingServerBatch::from_ttlv_bytes(resp.as_bytes(), limits)
            .map(|batch| batch.inherit_extension_registry(self.extension_registry.as_ref()))
    }

    /// Sends a compiled response message to the server.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if serialization or sending fails.
    pub fn send_response(
        &mut self,
        response: &ResponseMessage,
        timeout: Option<Duration>,
    ) -> Result<(), ClientError> {
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        response.with_ttlv(|view| {
            encode_structure_view(RESPONSE_MESSAGE_TAG, &view, &mut bytes);
        });
        self.stream
            .send_client_response(&bytes, timeout)
            .map_err(ClientError::transport)
    }

    /// Closes the session.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if closing fails.
    pub fn close(&mut self) -> Result<(), ClientError> {
        self.stream.close().map_err(ClientError::transport)
    }

    /// Initiates a Server-to-Client `Discover Versions` (§6.2.1) request over
    /// the active TTLV/TLS session and validates the peer's response.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the version is unsupported, encoding fails,
    /// transport I/O fails, or the response violates KMIP §6.2.1.
    pub fn send_discover_versions(
        &mut self,
        version: ProtocolVersion,
        protocol_versions: &[ProtocolVersion],
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<kmipkit_protocol::DiscoverVersionsResponse, ClientError> {
        let payload = ServerDiscoverVersionsRequest::new(protocol_versions.to_vec())
            .to_ttlv_payload()
            .map_err(map_protocol_err)?;
        let response = self.execute_s2c_single(
            version,
            DISCOVER_VERSIONS_OPERATION,
            None,
            payload,
            limits,
            timeout,
        )?;
        let item = response
            .batch_items()
            .next()
            .ok_or_else(|| map_protocol_err(make_protocol_error("missing S2C batch item")))?;
        let parsed = kmipkit_protocol::DiscoverVersionsResponse::try_from_response_item_for_offer(
            item,
            protocol_versions,
        )
        .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        Ok(parsed)
    }

    /// Initiates a Server-to-Client `Notify` (§6.2.2) request over the active
    /// TTLV/TLS session and validates the peer's response.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the request or version is invalid, transport
    /// I/O fails, or the response violates KMIP §6.2.2.
    pub fn send_notify(
        &mut self,
        version: ProtocolVersion,
        request: &ServerNotifyRequest,
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<KmipOperationResult, ClientError> {
        let payload = request
            .to_ttlv_payload_for_version(version)
            .map_err(map_protocol_err)?;
        let response =
            self.execute_s2c_single(version, NOTIFY_OPERATION, None, payload, limits, timeout)?;
        let item = response
            .batch_items()
            .next()
            .ok_or_else(|| map_protocol_err(make_protocol_error("missing S2C batch item")))?;
        parse_empty_s2c_result(item, NOTIFY_OPERATION)
    }

    /// Initiates a Server-to-Client `Notify` (§6.2.2) request from fully typed
    /// inputs without constructing raw TTLV items.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if typed input conversion, protocol version checks,
    /// transport I/O, or response validation fails.
    pub fn send_notify_typed(
        &mut self,
        version: ProtocolVersion,
        unique_identifier: kmipkit_protocol::UniqueIdentifier,
        attributes: Option<kmipkit_protocol::AttributeSet>,
        attribute_references: Vec<kmipkit_protocol::AttributeReference>,
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<KmipOperationResult, ClientError> {
        let request =
            ServerNotifyRequest::from_typed(unique_identifier, attributes, attribute_references)
                .map_err(map_protocol_err)?;
        self.send_notify(version, &request, limits, timeout)
    }

    /// Initiates a Server-to-Client `Put` (§6.2.3) request over the active
    /// TTLV/TLS session and validates the peer's response.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the request or version is invalid, transport
    /// I/O fails, or the response violates KMIP §6.2.3.
    pub fn send_put(
        &mut self,
        version: ProtocolVersion,
        request: &ServerPutRequest,
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<KmipOperationResult, ClientError> {
        let payload = request
            .to_ttlv_payload_for_version(version)
            .map_err(map_protocol_err)?;
        let response =
            self.execute_s2c_single(version, PUT_OPERATION, None, payload, limits, timeout)?;
        let item = response
            .batch_items()
            .next()
            .ok_or_else(|| map_protocol_err(make_protocol_error("missing S2C batch item")))?;
        parse_empty_s2c_result(item, PUT_OPERATION)
    }

    /// Initiates a Server-to-Client `Put` (§6.2.3) request from a typed
    /// [`kmipkit_protocol::ManagedObject`] and [`kmipkit_protocol::AttributeSet`]
    /// without constructing raw TTLV items.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if typed input conversion, protocol version checks,
    /// transport I/O, or response validation fails.
    pub fn send_put_typed(
        &mut self,
        version: ProtocolVersion,
        put_function: kmipkit_protocol::PutFunction,
        unique_identifier: kmipkit_protocol::UniqueIdentifier,
        replaced_unique_identifier: Option<kmipkit_protocol::UniqueIdentifier>,
        object: kmipkit_protocol::ManagedObject,
        attributes: Option<kmipkit_protocol::AttributeSet>,
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<KmipOperationResult, ClientError> {
        let request = ServerPutRequest::from_managed_object(
            put_function,
            unique_identifier,
            replaced_unique_identifier,
            object,
            attributes,
        )
        .map_err(map_protocol_err)?;
        self.send_put(version, &request, limits, timeout)
    }

    /// Initiates a Server-to-Client `Query` (§6.2.4) request over the active
    /// TTLV/TLS session and validates the peer's response.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the request or version is invalid, transport
    /// I/O fails, or the response violates KMIP §6.2.4.
    pub fn send_query(
        &mut self,
        version: ProtocolVersion,
        functions: &[kmipkit_protocol::QueryFunction],
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<kmipkit_protocol::QueryResponse, ClientError> {
        let payload = ServerQueryRequest::new(functions.to_vec())
            .to_ttlv_payload()
            .map_err(map_protocol_err)?;
        let response =
            self.execute_s2c_single(version, QUERY_OPERATION, None, payload, limits, timeout)?;
        let item = response
            .batch_items()
            .next()
            .ok_or_else(|| map_protocol_err(make_protocol_error("missing S2C batch item")))?;
        let parsed = kmipkit_protocol::QueryResponse::try_from_response_item(item)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        parsed
            .validate_requested_functions(functions)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        if parsed.result().status().raw() == 0
            && functions.contains(&kmipkit_protocol::QueryFunction::SERVER_INFORMATION)
            && (parsed.vendor_identification().is_none() || parsed.server_information().is_none())
        {
            return Err(map_protocol_err(make_protocol_error(
                "S2C Query Server Information requires both Vendor Identification and Server Information",
            )));
        }
        Ok(parsed)
    }

    /// Initiates a Server-to-Client `Set Endpoint Role` (§6.2.5 / §6.1.54)
    /// request over the active TTLV/TLS session and validates the peer's response.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the version is unsupported, transport I/O
    /// fails, or the response violates KMIP §6.2.5.
    pub fn send_set_endpoint_role(
        &mut self,
        version: ProtocolVersion,
        role: kmipkit_protocol::EndpointRole,
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<SetEndpointRoleResponse, ClientError> {
        let payload = SetEndpointRoleRequest::new(role)
            .to_ttlv_payload()
            .map_err(map_protocol_err)?;
        let response = self.execute_s2c_single(
            version,
            SET_ENDPOINT_ROLE_OPERATION,
            None,
            payload,
            limits,
            timeout,
        )?;
        let item = response
            .batch_items()
            .next()
            .ok_or_else(|| map_protocol_err(make_protocol_error("missing S2C batch item")))?;
        let parsed = SetEndpointRoleResponse::try_from_response_item_strict(item)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        if parsed.result().status().raw() == 0 && parsed.endpoint_role() != Some(role) {
            return Err(map_protocol_err(make_protocol_error(
                "Set Endpoint Role response did not echo requested role",
            )));
        }
        Ok(parsed)
    }

    fn execute_s2c_single(
        &mut self,
        version: ProtocolVersion,
        operation: u32,
        unique_batch_item_id: Option<&[u8]>,
        payload: kmipkit_ttlv::Structure,
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<ResponseMessage, ClientError> {
        const REQUEST_MESSAGE_TAG: u32 = 0x0042_0078;
        const REQUEST_HEADER_TAG: u32 = 0x0042_0077;
        const PROTOCOL_VERSION_TAG: u32 = 0x0042_0069;
        const PROTOCOL_VERSION_MAJOR_TAG: u32 = 0x0042_006A;
        const PROTOCOL_VERSION_MINOR_TAG: u32 = 0x0042_006B;
        const BATCH_COUNT_TAG: u32 = 0x0042_000D;
        const BATCH_ITEM_TAG: u32 = 0x0042_000F;
        const OPERATION_TAG: u32 = 0x0042_005C;
        const UNIQUE_BATCH_ITEM_ID_TAG: u32 = 0x0042_0093;
        const REQUEST_PAYLOAD_TAG: u32 = 0x0042_0079;

        if !version.is_catalogued() {
            return Err(map_protocol_err(make_protocol_error(
                "unsupported KMIP protocol version",
            )));
        }
        kmipkit_protocol::VersionGate::validate_operation(version, operation)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;

        let make_item = |raw_tag: u32, value: kmipkit_ttlv::Value| -> Result<Item, ClientError> {
            let tag = kmipkit_ttlv::RawTag::new(raw_tag)
                .and_then(|raw| raw.try_checked())
                .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
            Item::new(tag, value).map_err(|e| map_protocol_err(make_protocol_error(e)))
        };

        let mut pv_struct = kmipkit_ttlv::Structure::new();
        pv_struct
            .try_push(make_item(
                PROTOCOL_VERSION_MAJOR_TAG,
                kmipkit_ttlv::Value::integer(version.major()),
            )?)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        pv_struct
            .try_push(make_item(
                PROTOCOL_VERSION_MINOR_TAG,
                kmipkit_ttlv::Value::integer(version.minor()),
            )?)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;

        let mut header = kmipkit_ttlv::Structure::new();
        header
            .try_push(make_item(
                PROTOCOL_VERSION_TAG,
                kmipkit_ttlv::Value::structure(pv_struct),
            )?)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        if version.major() < 3 {
            header
                .try_push(make_item(BATCH_COUNT_TAG, kmipkit_ttlv::Value::integer(1))?)
                .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        }

        let mut batch_item = kmipkit_ttlv::Structure::new();
        batch_item
            .try_push(make_item(
                OPERATION_TAG,
                kmipkit_ttlv::Value::enumeration(operation),
            )?)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        if let Some(id) = unique_batch_item_id {
            batch_item
                .try_push(make_item(
                    UNIQUE_BATCH_ITEM_ID_TAG,
                    kmipkit_ttlv::Value::byte_string(id.to_vec()),
                )?)
                .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        }
        batch_item
            .try_push(make_item(
                REQUEST_PAYLOAD_TAG,
                kmipkit_ttlv::Value::structure(payload),
            )?)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;

        let mut tree = kmipkit_ttlv::Structure::new();
        tree.try_push(make_item(
            REQUEST_HEADER_TAG,
            kmipkit_ttlv::Value::structure(header),
        )?)
        .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        tree.try_push(make_item(
            BATCH_ITEM_TAG,
            kmipkit_ttlv::Value::structure(batch_item),
        )?)
        .map_err(|e| map_protocol_err(make_protocol_error(e)))?;

        let request_msg = RequestMessage::try_from_ttlv(tree)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        request_msg.with_ttlv(|view| {
            encode_structure_view(REQUEST_MESSAGE_TAG, &view, &mut bytes);
        });
        self.stream
            .send_client_response(&bytes, timeout)
            .map_err(ClientError::transport)?;

        let resp_bytes = self
            .stream
            .recv_server_request(limits.max_message_bytes(), timeout)
            .map_err(ClientError::transport)?;
        let decoded = decode_with_limits(resp_bytes.as_bytes(), limits)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        if decoded.tag().raw() != RESPONSE_MESSAGE_TAG {
            return Err(map_protocol_err(make_protocol_error(
                "expected Response Message tag",
            )));
        }
        let tree = decoded
            .with_value(|value| match value {
                kmipkit_ttlv::ValueView::Structure(structure) => {
                    let mut owned = kmipkit_ttlv::Structure::new();
                    for child in structure.children() {
                        owned.try_push(child.try_clone().ok()?).ok()?;
                    }
                    Some(owned)
                }
                _ => None,
            })
            .ok_or_else(|| map_protocol_err(make_protocol_error("malformed Response Message")))?;
        let response = ResponseMessage::try_from_ttlv(tree)
            .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
        if response.header().protocol_version() != version
            || response.header().batch_count().is_some_and(|c| c != 1)
            || response.batch_items().count() != 1
        {
            return Err(map_protocol_err(make_protocol_error(
                "S2C response header does not match request version or batch count",
            )));
        }
        let item = response
            .batch_items()
            .next()
            .ok_or_else(|| map_protocol_err(make_protocol_error("missing S2C response item")))?;
        if item.operation() != Some(operation) {
            return Err(map_protocol_err(make_protocol_error(
                "S2C response operation does not match request",
            )));
        }
        for index in 0..item.message_extension_count() {
            let extension = item.message_extension(index).ok_or_else(|| {
                map_protocol_err(make_protocol_error("missing validated message extension"))
            })?;
            let critical = extension.criticality_indicator().ok_or_else(|| {
                map_protocol_err(make_protocol_error(
                    "missing criticality indicator in S2C response",
                ))
            })?;
            if critical {
                let recognized = match self.extension_registry.as_deref() {
                    Some(registry) => {
                        crate::execute::inspect_response_extension(extension, registry, limits)
                            .map_err(map_protocol_err)?
                    }
                    None => false,
                };
                if !recognized {
                    return Err(map_protocol_err(make_protocol_error(
                        "unknown critical message extension in S2C response",
                    )));
                }
            }
        }
        if item.result_status() == Some(kmipkit_protocol::ResultStatus::from_raw(2)) {
            return Err(map_protocol_err(make_protocol_error(
                "S2C synchronous request received Operation Pending",
            )));
        }
        if item.result_status() == Some(kmipkit_protocol::ResultStatus::from_raw(3)) {
            return Err(map_protocol_err(make_protocol_error(
                "S2C single request received Operation Undone",
            )));
        }
        let echoed_id = item.with_unique_batch_item_id(<[u8]>::to_vec);
        if echoed_id.as_deref() != unique_batch_item_id {
            return Err(map_protocol_err(make_protocol_error(
                "S2C response Unique Batch Item ID mismatch",
            )));
        }
        Ok(response)
    }
}

fn parse_empty_s2c_result(
    item: kmipkit_protocol::ResponseBatchItemView<'_>,
    expected_operation: u32,
) -> Result<KmipOperationResult, ClientError> {
    if item.operation() != Some(expected_operation) {
        return Err(map_protocol_err(make_protocol_error(
            "unexpected S2C response operation",
        )));
    }
    if item.with_response_payload(|_| ()).is_some() {
        return Err(map_protocol_err(make_protocol_error(
            "S2C Notify and Put responses must omit Response Payload",
        )));
    }
    let status = item
        .result_status()
        .ok_or_else(|| map_protocol_err(make_protocol_error("missing Result Status")))?;
    let msg = item.with_result_message(|t| kmipkit_protocol::ResultMessage::new(t.to_owned()));
    let result = KmipOperationResult::new(status, item.result_reason(), msg)
        .map_err(|e| map_protocol_err(make_protocol_error(e)))?;
    Ok(result)
}

enum ListenerInner {
    RawTls(RawTlsListener),
    Https(HttpsListener),
}

/// A listener for incoming server-initiated KMIP connections.
pub struct ClientListener {
    inner: ListenerInner,
    extension_registry: Option<Arc<ClientExtensionRegistry>>,
}

impl ClientListener {
    /// Binds a raw-TLS listener.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if binding fails.
    pub fn bind_raw_tls(config: ListenerTransportConfig) -> Result<Self, ClientError> {
        let listener = RawTlsListener::bind(config).map_err(ClientError::transport)?;
        Ok(Self {
            inner: ListenerInner::RawTls(listener),
            extension_registry: None,
        })
    }

    /// Binds an HTTPS listener.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if binding fails.
    pub fn bind_https(config: ListenerTransportConfig) -> Result<Self, ClientError> {
        let listener = HttpsListener::bind(config).map_err(ClientError::transport)?;
        Ok(Self {
            inner: ListenerInner::Https(listener),
            extension_registry: None,
        })
    }

    /// Sets the local extension definitions for subsequently accepted connections.
    pub fn set_extension_registry(&mut self, registry: Option<Arc<ClientExtensionRegistry>>) {
        self.extension_registry = registry;
    }

    /// Returns the local bound socket address.
    ///
    /// # Errors
    ///
    /// Returns an IO error if querying fails.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.inner {
            ListenerInner::RawTls(l) => l.local_addr(),
            ListenerInner::Https(l) => l.local_addr(),
        }
    }

    /// Returns the bound TCP port.
    ///
    /// # Errors
    ///
    /// Returns an IO error if querying fails.
    pub fn port(&self) -> io::Result<u16> {
        self.local_addr().map(|addr| addr.port())
    }

    /// Accepts an incoming server connection.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if accepting fails.
    pub fn accept(
        &mut self,
        timeout: Option<Duration>,
    ) -> Result<ClientListenerConnection, ClientError> {
        match &mut self.inner {
            ListenerInner::RawTls(l) => {
                let conn = l.accept(timeout).map_err(ClientError::transport)?;
                Ok(ClientListenerConnection {
                    inner: ConnectionInner::RawTls(conn),
                    extension_registry: self.extension_registry.clone(),
                })
            }
            ListenerInner::Https(l) => {
                let conn = l.accept(timeout).map_err(ClientError::transport)?;
                Ok(ClientListenerConnection {
                    inner: ConnectionInner::Https(
                        conn,
                        WireEncoding::Ttlv,
                        CodecLimits::defaults(),
                    ),
                    extension_registry: self.extension_registry.clone(),
                })
            }
        }
    }
}

enum ConnectionInner {
    RawTls(RawTlsServerConnection),
    Https(HttpsServerConnection, WireEncoding, CodecLimits),
}

/// An established connection accepted by [`ClientListener`].
pub struct ClientListenerConnection {
    inner: ConnectionInner,
    extension_registry: Option<Arc<ClientExtensionRegistry>>,
}

impl ClientListenerConnection {
    /// Returns the peer address.
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddr {
        match &self.inner {
            ConnectionInner::RawTls(conn) => conn.peer_addr(),
            ConnectionInner::Https(conn, _, _) => conn.peer_addr(),
        }
    }

    /// Reads and decodes an incoming request batch from the server.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if reading or decoding fails.
    pub fn recv_batch(
        &mut self,
        limits: &CodecLimits,
        timeout: Option<Duration>,
    ) -> Result<IncomingServerBatch, ClientError> {
        let max_bytes = limits.max_message_bytes();
        match &mut self.inner {
            ConnectionInner::RawTls(conn) => {
                let resp = conn
                    .recv_request(max_bytes, timeout)
                    .map_err(ClientError::transport)?;
                IncomingServerBatch::from_encoded_bytes(resp.as_bytes(), WireEncoding::Ttlv, limits)
            }
            ConnectionInner::Https(conn, encoding, cached_limits) => {
                let (resp, enc) = conn
                    .recv_request(max_bytes, timeout)
                    .map_err(ClientError::transport)?;
                *encoding = enc;
                *cached_limits = CodecLimits::new(
                    limits.max_message_bytes(),
                    limits.max_structure_depth(),
                    limits.max_elements(),
                )
                .map_err(|error| {
                    ClientError::protocol(make_protocol_error(error), RequestDeliveryState::NotSent)
                })?;
                IncomingServerBatch::from_encoded_bytes(resp.as_bytes(), enc, limits)
            }
        }
        .map(|batch| batch.inherit_extension_registry(self.extension_registry.as_ref()))
    }

    /// Sends a response message to the server over the connection.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if serializing or writing fails.
    pub fn send_response(
        &mut self,
        response: &ResponseMessage,
        timeout: Option<Duration>,
    ) -> Result<(), ClientError> {
        let binary_response = || {
            let mut bytes = zeroize::Zeroizing::new(Vec::new());
            response.with_ttlv(|view| {
                encode_structure_view(RESPONSE_MESSAGE_TAG, &view, &mut bytes);
            });
            bytes
        };
        match &mut self.inner {
            ConnectionInner::RawTls(conn) => conn
                .send_response(&binary_response(), timeout)
                .map_err(ClientError::transport),
            ConnectionInner::Https(conn, WireEncoding::Ttlv, _) => conn
                .send_response(&binary_response(), WireEncoding::Ttlv, timeout)
                .map_err(ClientError::transport),
            ConnectionInner::Https(conn, encoding, limits) => {
                let text = crate::execute::render_response_message(response, limits, *encoding)
                    .map_err(|error| {
                        ClientError::protocol(
                            make_protocol_error(error),
                            RequestDeliveryState::NotSent,
                        )
                    })?;
                conn.send_response(text.as_bytes(), *encoding, timeout)
                    .map_err(ClientError::transport)
            }
        }
    }

    /// Converts a raw-TLS connection into a role-reversed session.
    ///
    /// # Errors
    ///
    /// Returns an error if this connection is HTTPS (which does not support raw role reversal).
    pub fn into_role_reversed(self) -> Result<RoleReversedSession, ClientError> {
        match self.inner {
            ConnectionInner::RawTls(conn) => {
                let stream = conn.into_role_reversed();
                Ok(RoleReversedSession::new(stream)
                    .with_extension_registry(self.extension_registry))
            }
            ConnectionInner::Https(..) => Err(ClientError::transport(TransportError::new(
                RequestDeliveryState::NotSent,
                TransportCauseCategory::Other,
                io::Error::other(
                    "HTTPS connections cannot be converted to RawTlsRoleReversedStream",
                ),
            ))),
        }
    }

    /// Closes the connection.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if closing fails.
    pub fn close(&mut self) -> Result<(), ClientError> {
        match &mut self.inner {
            ConnectionInner::RawTls(conn) => conn.close().map_err(ClientError::transport),
            ConnectionInner::Https(conn, _, _) => conn.close().map_err(ClientError::transport),
        }
    }
}

pub(crate) fn encode_structure_view(tag: u32, view: &StructureView<'_>, out: &mut Vec<u8>) {
    let raw_tag = tag.to_be_bytes();
    let tag_bytes = [raw_tag[1], raw_tag[2], raw_tag[3]];
    let mut children_bytes = Vec::new();
    for child in view.children() {
        encode_ttlv_item(child, &mut children_bytes);
    }
    write_ttlv_header(out, tag_bytes, 0x01, children_bytes.len());
    out.extend_from_slice(&children_bytes);
}

fn encode_ttlv_item(item: &Item, out: &mut Vec<u8>) {
    let raw_tag = item.tag().raw().to_be_bytes();
    let tag_bytes = [raw_tag[1], raw_tag[2], raw_tag[3]];

    item.with_value(|view| match view {
        kmipkit_ttlv::ValueView::Structure(structure) => {
            let mut children_bytes = Vec::new();
            for child in structure.children() {
                encode_ttlv_item(child, &mut children_bytes);
            }
            write_ttlv_header(out, tag_bytes, 0x01, children_bytes.len());
            out.extend_from_slice(&children_bytes);
        }
        kmipkit_ttlv::ValueView::Integer(val) => {
            write_ttlv_header(out, tag_bytes, 0x02, 4);
            out.extend_from_slice(&val.to_be_bytes());
            out.extend_from_slice(&[0u8; 4]);
        }
        kmipkit_ttlv::ValueView::LongInteger(val) => {
            write_ttlv_header(out, tag_bytes, 0x03, 8);
            out.extend_from_slice(&val.to_be_bytes());
        }
        kmipkit_ttlv::ValueView::BigInteger(bytes) => {
            write_ttlv_header(out, tag_bytes, 0x04, bytes.len());
            out.extend_from_slice(bytes);
            write_ttlv_padding(out, bytes.len());
        }
        kmipkit_ttlv::ValueView::Enumeration(val) => {
            write_ttlv_header(out, tag_bytes, 0x05, 4);
            out.extend_from_slice(&val.to_be_bytes());
            out.extend_from_slice(&[0u8; 4]);
        }
        kmipkit_ttlv::ValueView::Boolean(val) => {
            write_ttlv_header(out, tag_bytes, 0x06, 8);
            let byte_val = u8::from(*val);
            out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, byte_val]);
        }
        kmipkit_ttlv::ValueView::TextString(s) => {
            let bytes = s.as_bytes();
            write_ttlv_header(out, tag_bytes, 0x07, bytes.len());
            out.extend_from_slice(bytes);
            write_ttlv_padding(out, bytes.len());
        }
        kmipkit_ttlv::ValueView::ByteString(bytes) => {
            write_ttlv_header(out, tag_bytes, 0x08, bytes.len());
            out.extend_from_slice(bytes);
            write_ttlv_padding(out, bytes.len());
        }
        kmipkit_ttlv::ValueView::DateTime(dt) => {
            write_ttlv_header(out, tag_bytes, 0x09, 8);
            out.extend_from_slice(&dt.to_be_bytes());
        }
        kmipkit_ttlv::ValueView::Interval(val) => {
            write_ttlv_header(out, tag_bytes, 0x0A, 4);
            out.extend_from_slice(&val.to_be_bytes());
            out.extend_from_slice(&[0u8; 4]);
        }
        kmipkit_ttlv::ValueView::DateTimeExtended(dt) => {
            write_ttlv_header(out, tag_bytes, 0x0B, 8);
            out.extend_from_slice(&dt.to_be_bytes());
        }
        kmipkit_ttlv::ValueView::Identifier(s) => {
            let bytes = s.as_bytes();
            write_ttlv_header(out, tag_bytes, 0x0C, bytes.len());
            out.extend_from_slice(bytes);
            write_ttlv_padding(out, bytes.len());
        }
        kmipkit_ttlv::ValueView::Reference(s) => {
            let bytes = s.as_bytes();
            write_ttlv_header(out, tag_bytes, 0x0D, bytes.len());
            out.extend_from_slice(bytes);
            write_ttlv_padding(out, bytes.len());
        }
        kmipkit_ttlv::ValueView::NameReference(s) => {
            let bytes = s.as_bytes();
            write_ttlv_header(out, tag_bytes, 0x0E, bytes.len());
            out.extend_from_slice(bytes);
            write_ttlv_padding(out, bytes.len());
        }
        _ => {}
    });
}

fn write_ttlv_header(out: &mut Vec<u8>, tag_bytes: [u8; 3], item_type: u8, len: usize) {
    out.extend_from_slice(&tag_bytes);
    out.push(item_type);
    out.extend_from_slice(&u32::try_from(len).unwrap_or(0).to_be_bytes());
}

fn write_ttlv_padding(out: &mut Vec<u8>, len: usize) {
    let rem = len % 8;
    if rem > 0 {
        let pad = 8 - rem;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
}
