//! The supported high-level Rust API for the `KMIPKit` client library.
//!
//! ## Per-exchange profile validation
//!
//! A profile selection and any caller-known object state are explicit for
//! each call. State is attached to the exact batch item and object ID:
//!
//! ```no_run
//! use kmipkit::{
//!     Client, ClientBatch, ClientBatchResponse, ClientError, ProfileObjectState,
//!     ProfileValidationContext, ProfileValidationSelection,
//! };
//! use kmipkit::ttlv::codec::CodecLimits;
//!
//! fn execute_for_profile(
//!     client: &mut Client,
//!     batch: ClientBatch,
//!     batch_item_index: usize,
//!     unique_identifier: &str,
//!     limits: &CodecLimits,
//! ) -> Result<ClientBatchResponse, ClientError> {
//!     let selection =
//!         ProfileValidationSelection::new(["KMIPKIT-PROFILE-BASELINE-CLIENT"]);
//!     let context = ProfileValidationContext::new().with_object_state(
//!         batch_item_index,
//!         ProfileObjectState::new(unique_identifier)
//!             .with_original_creation_date_present(Some(true)),
//!     );
//!     client.execute_with_profiles_and_context(batch, &selection, &context, limits)
//! }
//! ```
#![forbid(unsafe_code)]

/// Complete typed protocol models and operation helpers.
pub use kmipkit_protocol as protocol;
/// Generic TTLV values and the bounded decoder.
pub use kmipkit_ttlv as ttlv;

/// Configuration for client-owned vendor extension definitions.
pub mod client_config {
    pub use kmipkit_client::extension_registry::{
        ClientConfiguration, ClientExtensionRegistry, client_extension_registry,
    };
}

/// Selected configuration types for the supported TLS 1.3 mutual-TLS transports.
///
/// This namespace configures the high-level client. It intentionally omits the
/// raw transport exchange trait, response byte containers, and concrete
/// transport adapters.
pub mod transport_config {
    pub use kmipkit_transport::{
        CertificateInput, ClientIdentity, Endpoint, PrivateKeyInput, RevocationListInput,
        TimeoutLimit, TimeoutPolicy, TransportConfig, TransportConfigBuilder, TransportConfigError,
        TrustSource,
    };
}

/// The synchronized `KMIPKit` package version compiled into this library.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The stable C ABI revision reported by this release line.
pub const ABI_VERSION: u32 = 1;

/// Synchronized product and C ABI version metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeVersion {
    /// The package's synchronized semantic version.
    pub product_version: &'static str,
    /// The stable C ABI revision.
    pub abi_version: u32,
}

/// Returns the synchronized product version and stable C ABI revision.
#[must_use]
pub const fn runtime_version() -> RuntimeVersion {
    RuntimeVersion {
        product_version: VERSION,
        abi_version: ABI_VERSION,
    }
}

/// Returns the local facade levels provided by this library build.
///
/// The ordered levels describe the `KMIPKit` API surface: high-level builders,
/// typed protocol requests and responses, and generic structurally valid TTLV.
/// This metadata query does not send a request and is distinct from the KMIP
/// Discover Versions operation. It reports the API taxonomy only; it does not
/// assert that every KMIP operation is mapped or complete.
#[must_use]
pub const fn api_levels() -> &'static [&'static str] {
    &["high-level", "typed-protocol", "generic-ttlv"]
}

/// A stable error returned by local runtime metadata queries.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeMetadataError {
    /// The UTF-8 capability identifier exceeded the fixed 128-byte input limit.
    ResourceLimit,
}

impl std::fmt::Display for RuntimeMetadataError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ResourceLimit => {
                formatter.write_str("capability identifier exceeds the 128-byte limit")
            }
        }
    }
}

impl std::error::Error for RuntimeMetadataError {}

/// Returns whether this build includes the named `KMIPKit` API capability.
///
/// This query reports the library's local API surface. It does not determine
/// whether a remote KMIP server supports the capability. Unknown and blocked
/// capability identifiers return `Ok(false)`. Identifiers longer than 128 UTF-8
/// bytes return [`RuntimeMetadataError::ResourceLimit`], matching the fixed-width
/// binding boundary. This local query does not send a KMIP request and therefore
/// has no request-delivery state. The opt-in `kmip30_draft_routes` capability
/// reports route availability and does not assert KMIP 3.0 conformance.
///
/// # Errors
///
/// Returns [`RuntimeMetadataError::ResourceLimit`] when the identifier exceeds
/// 128 UTF-8 bytes.
pub fn capability_is_available(capability_id: &str) -> Result<bool, RuntimeMetadataError> {
    if capability_id.len() > 128 {
        return Err(RuntimeMetadataError::ResourceLimit);
    }

    Ok(matches!(
        capability_id,
        "api_level_discovery"
            | "client_asynchronous_operations"
            | "client_batch_model"
            | "client_execution"
            | "client_kmip30_typed_operations"
            | "client_operation_identity"
            | "wire_encoding_selection"
            | "client_profile_readiness"
            | "client_profile_validation"
            | "credential_secret_parity"
            | "credential_ttlv_parity"
            | "credential_type_parity"
            | "credential_validation_error_parity"
            | "crypto_response_ttlv"
            | "ffi_runtime_metadata"
            | "fluent_add_attribute_parity"
            | "fluent_create_key_pair_parity"
            | "fluent_delete_attribute_parity"
            | "fluent_dx_api"
            | "fluent_locate_revoke_parity"
            | "fluent_named_tag_values"
            | "fluent_set_attribute_parity"
            | "generic_ttlv_model"
            | "hashed_password_timestamp_sequence"
            | "kmip30_draft_routes"
            | "kmip_protocol_version_selection"
            | "named_protocol_values"
            | "nonce_ttlv_parity"
            | "production_transport"
            | "request_message_authentication"
            | "request_validation"
            | "ttlv_wire_codec"
            | "usage_allocation_guard"
            | "vendor_extension_registry"
            | "discover_versions_request_item"
            | "opaque_register_context"
            | "server_generated_creation"
            | "typed_message_model"
            | "public_binding_surface"
            | "response_ttlv_navigation"
            | "typed_async_response_readers"
            | "typed_cryptographic_parameters"
            | "typed_managed_objects_and_key_material"
            | "typed_object_attributes"
            | "server_to_client_operations"
            | "endpoint_role_inversion"
    ))
}

pub use kmipkit_client::fluent::*;
pub use kmipkit_client::extension_registry::ClientRequestMessageExtension;
pub use kmipkit_client::{
    AsyncRequestHeader, AttributeAdjustmentValue, Client, ClientBatch, ClientBatchItem,
    ClientBatchItemResponse, ClientBatchOutcome, ClientBatchResponse, ClientCauseCategory,
    ClientError, ClientErrorCategory, ClientErrorResponseTtlv, ClientListener,
    ClientListenerConnection, ClientMessageExtension, ClientOperation, ClientOperationOutcome,
    ClientRequest, ClientResponseView, CryptographicUsageMask, FluentBuildError,
    IncomingServerBatch, Kmip30OperationResponse, LeaseContext, LeaseContextError, PendingOutcome,
    RequestBuilder, RequestOptions, ResponseEncodingError, RoleReversedSession,
    ServerRequestDispatcher, ServerRequestHandler, ServerRequestItemPayload, ServerRequestItemView,
    UsageAllocationContext, UsageAllocationContextError, WireEncoding, fluent,
};
pub use kmipkit_protocol::{
    Authentication, CancelRequest, CodecContext, DeactivationReason, DefaultsInformation,
    DelegatedLoginError, DelegatedLoginRequest, DelegatedLoginResponse, DeviceCredentialObject,
    EndpointRole, EphemeralMode, GetConstraintsError, GetConstraintsRequest,
    GetConstraintsResponse, GetUsageAllocationError, GetUsageAllocationRequest,
    GetUsageAllocationResponse, HashedPasswordCredentialObject, KeyWrappingSpecification,
    KmipOperationResult, LoginError, LoginRequest, LoginResponse, LogoutError, LogoutRequest,
    LogoutResponse, ObjectDefaults, OneTimePasswordCredentialObject, PasswordCredentialObject,
    Pkcs11Error, Pkcs11Request, Pkcs11Response, PollRequest, ProcessRequest, ProfileObjectState,
    ProfileTransport, ProfileValidationContext, ProfileValidationError, ProfileValidationErrorCode,
    ProfileValidationResult, ProfileValidationSelection, ProtectionStorageMasks,
    ProtocolCauseCategory, ProtocolError, ProtocolErrorKind, ProtocolVersion,
    QueryAsyncRequestsRequest, ResultMessage, ResultReason, ResultStatus, ResultValidationError,
    RngRetrieveError, RngRetrieveRequest, RngRetrieveResponse, RngSeedError, RngSeedRequest,
    RngSeedResponse, SecretBytes, SetConstraintsError, SetConstraintsRequest,
    SetConstraintsResponse, SetDefaultsError, SetDefaultsRequest, SetDefaultsResponse,
    SetEndpointRoleError, SetEndpointRoleRequest, SetEndpointRoleResponse, Ticket, TicketType,
    TicketValidationError, TicketValidationErrorKind, UsageLimits, VersionGate, VersionGateError,
    VersionSpan, VersionedCodec,
};
pub use kmipkit_transport::{
    ListenerTransportConfig, ListenerTransportConfigBuilder, RawTlsRoleReversedStream,
    RequestDeliveryState, TransportCauseCategory, TransportError,
};
