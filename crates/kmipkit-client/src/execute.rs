//! Closed typed request execution for the synchronous KMIP client.

use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::sync::Arc;

use crate::ClientErrorResponseTtlv;
use kmipkit_protocol::attribute::{
    ClientAttributeMutation, client_attribute_mutation_is_prohibited,
    client_vendor_attribute_mutation_is_prohibited,
};
use kmipkit_protocol::extension::ExtensionIdentity;
use kmipkit_protocol::{
    ActivateRequest, ActivateResponse, AddAttributeRequest, AddAttributeResponse,
    AdjustAttributeRequest, AdjustAttributeResponse, ArchiveRequest, ArchiveResponse,
    AsynchronousOperationError, AttributeReference, Authentication, CancelRequest, CancelResponse,
    CancellationResult, CertifyRequest, CertifyResponse, CheckRequest, CheckResponse,
    CreateCredentialRequest, CreateCredentialResponse, CreateGroupRequest, CreateGroupResponse,
    CreateKeyPairRequest, CreateKeyPairResponse, CreateRequest, CreateResponse,
    CreateSplitKeyRequest, CreateSplitKeyResponse, CreateUserRequest, CreateUserResponse,
    CryptographicOperationResponseContext, DeactivateRequest, DeactivateResponse,
    DecapsulateRequest, DecapsulateResponse, DecryptRequest, DecryptResponse,
    DelegatedLoginRequest, DelegatedLoginResponse, DeleteAttributeRequest, DeleteAttributeResponse,
    DeriveKeyRequest, DeriveKeyResponse, DestroyRequest, DestroyResponse, DiscoverVersionsRequest,
    DiscoverVersionsResponse, EncapsulateRequest, EncapsulateResponse, EncryptRequest,
    EncryptResponse, ExportRequest, ExportResponse, GetAttributeListRequest,
    GetAttributeListResponse, GetAttributesRequest, GetAttributesResponse, GetConstraintsRequest,
    GetConstraintsResponse, GetRequest, GetResponse, GetUsageAllocationRequest,
    GetUsageAllocationResponse, HashRequest, HashResponse, ImportRequest, ImportResponse,
    JoinSplitKeyRequest, JoinSplitKeyResponse, KeyFormatType, Kmip30GroupCompatibility,
    KmipOperationResult, LocateRequest, LocateResponse, LoginRequest, LoginResponse, LogoutRequest,
    LogoutResponse, MacRequest, MacResponse, MacVerifyRequest, MacVerifyResponse,
    MessageExtensionView, ModifyAttributeRequest, ModifyAttributeResponse, NewAttribute,
    ObjectType, ObliterateRequest, ObliterateResponse, ObtainLeaseRequest, ObtainLeaseResponse,
    PingRequest, PingResponse, Pkcs11Request, Pkcs11Response, PollRequest, PollResponse,
    ProcessRequest, ProcessResponse, ProfileTransport, ProfileValidationContext,
    ProfileValidationError, ProfileValidationResult, ProfileValidationSelection,
    ProtocolCauseCategory, ProtocolError, ProtocolErrorKind, ProtocolVersion,
    QueryAsyncRequestsRequest, QueryAsyncRequestsResponse, QueryRequest, QueryResponse,
    ReProvisionRequest, ReProvisionResponse, RecertifyRequest, RecertifyResponse, RecoverRequest,
    RecoverResponse, RegisterRequest, RegisterResponse, RekeyKeyPairRequest, RekeyKeyPairResponse,
    RekeyRequest, RekeyResponse, RequestMessage, ResponseBatchItemView, ResponseMessage,
    ResultStatus, RevokeRequest, RevokeResponse, RngRetrieveRequest, RngRetrieveResponse,
    RngSeedRequest, RngSeedResponse, SetAttributeRequest, SetAttributeResponse,
    SetConstraintsRequest, SetConstraintsResponse, SetDefaultsRequest, SetDefaultsResponse,
    SignRequest, SignResponse, SignatureVerifyRequest, SignatureVerifyResponse, UniqueIdentifier,
    ValidateKmipRequest, ValidationReport,
};
use kmipkit_protocol::{InteropRequest, InteropResponse, LogRequest, LogResponse};
use kmipkit_protocol::{SetEndpointRoleRequest, SetEndpointRoleResponse};
use kmipkit_protocol::{ValidateRequest, ValidateResponse};

#[cfg(test)]
use kmipkit_transport::Transport;
use kmipkit_transport::{
    HttpsTransport, RawTlsTransport, RequestDeliveryState, RequestOptions, TransportCauseCategory,
    TransportConfig, TransportConfigError, WireEncoding,
};
use kmipkit_ttlv::codec::{CodecLimits, DecodeError, decode_with_limits};
use kmipkit_ttlv::{Item, ModelError, RawTag, Structure, StructureView, Tag, Value, ValueView};
#[cfg(test)]
use zeroize::Zeroize;
use zeroize::Zeroizing;

#[cfg(test)]
use crate::execute_test_support::TestTransport;
use crate::extension_registry::{
    self, ClientConfiguration, ClientExtensionRegistry, ClientRequestMessageExtension,
};
use crate::{
    ClientCauseCategory, ClientError, UsageAllocationContext, UsageAllocationContextError,
};

#[cfg(test)]
#[path = "../tests/unit/single_item_response_tests.rs"]
mod single_item_response_tests;

#[cfg(test)]
#[path = "../tests/unit/hash_mac_signature_execution_tests.rs"]
mod hash_mac_signature_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/derive_key_execution_tests.rs"]
mod derive_key_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/export_execution_tests.rs"]
mod export_execution_tests;
#[cfg(test)]
#[path = "../tests/unit/import_execution_tests.rs"]
mod import_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/key_transfer_operations_execution_tests.rs"]
mod key_transfer_operations_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/kmip30_operation_surface_tests.rs"]
mod kmip30_operation_surface_tests;

#[cfg(test)]
#[path = "../tests/unit/wave3_batch_surface_unit_tests.rs"]
mod wave3_batch_surface_unit_tests;

#[cfg(test)]
#[path = "../tests/unit/execute_id_placeholder_tests.rs"]
mod id_placeholder_tests;

#[cfg(test)]
#[path = "../tests/unit/delegated_login_execution_tests.rs"]
mod delegated_login_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/login_execution_tests.rs"]
mod login_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/logout_execution_tests.rs"]
mod logout_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/hash_execution_tests.rs"]
mod hash_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/mac_execution_tests.rs"]
mod mac_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/sign_execution_tests.rs"]
mod sign_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/mac_verify_execution_tests.rs"]
mod mac_verify_execution_tests;

#[cfg(test)]
#[path = "../tests/unit/signature_verify_execution_tests.rs"]
mod signature_verify_execution_tests;

#[path = "wire_encoder.rs"]
mod private_wire_writer;

pub(crate) fn render_response_message(
    response: &ResponseMessage,
    limits: &CodecLimits,
    encoding: WireEncoding,
) -> Result<Zeroizing<String>, ResponseEncodingError> {
    let tree = response
        .with_ttlv(|view| view.try_clone())
        .map_err(|_| ResponseEncodingError::InvalidResponseTree)?; // COVERAGE-EXCLUDE: ResponseMessage retains a Structure bounded to the same clone-depth limit.
    let tag = RawTag::new(0x0042_007B)
        .and_then(|raw| raw.try_checked())
        .map_err(|_| ResponseEncodingError::InvalidResponseTree)?; // COVERAGE-EXCLUDE: 0x0042007B is the catalogued Message tag checked here as a constant.
    let item = Item::new(tag, Value::structure(tree))
        .map_err(|_| ResponseEncodingError::InvalidResponseTree)?; // COVERAGE-EXCLUDE: Item::new has no rejecting condition for a checked tag and owned Value.
    private_wire_writer::render_for_inspection(&item, limits, encoding)
        .map_err(|error| map_response_encoding_error(&error))
}

#[cfg(test)]
#[path = "../tests/unit/wire_encoding_tests.rs"]
mod wire_encoding_tests;

#[cfg(test)]
#[path = "../tests/unit/extension_outbound.rs"]
mod extension_outbound_tests;

#[cfg(test)]
pub(super) use private_wire_writer::ZeroizationObserver;

const MESSAGE: u32 = 0x0042_0078;
const REQUEST_HEADER: u32 = 0x0042_0077;
const MAXIMUM_RESPONSE_SIZE: u32 = 0x0042_0050;
const PROTOCOL_VERSION: u32 = 0x0042_0069;
const PROTOCOL_VERSION_MAJOR: u32 = 0x0042_006A;
const PROTOCOL_VERSION_MINOR: u32 = 0x0042_006B;
const BATCH_COUNT: u32 = 0x0042_000D;
const BATCH_ERROR_CONTINUATION_OPTION: u32 = 0x0042_000E;
const BATCH_ITEM: u32 = 0x0042_000F;
const MESSAGE_EXTENSION: u32 = 0x0042_0051;
const BATCH_ORDER_OPTION: u32 = 0x0042_0010;
const ASYNCHRONOUS_INDICATOR: u32 = 0x0042_0007;
const ASYNCHRONOUS_CORRELATION_VALUE: u32 = 0x0042_0006;
const AUTHENTICATION: u32 = 0x0042_000C;
const ATTESTATION_CAPABLE_INDICATOR: u32 = 0x0042_00D3;
const ATTESTATION_TYPE: u32 = 0x0042_00C7;
const SERVER_CORRELATION_VALUE: u32 = 0x0042_0106;
const EPHEMERAL: u32 = 0x0042_0154;
const OPERATION: u32 = 0x0042_005C;
const REQUEST_PAYLOAD: u32 = 0x0042_0079;
const CLIENT_CORRELATION_VALUE: u32 = 0x0042_0105;
const TIME_STAMP: u32 = 0x0042_0092;
const UNIQUE_BATCH_ITEM_ID: u32 = 0x0042_0093;
const DISCOVER_VERSIONS_OPERATION: u32 = 0x0000_001E;
const ENCRYPT_OPERATION: u32 = 0x0000_001F; // KMIP v2.1 §6.1.17, Table 214.
const DECRYPT_OPERATION: u32 = 0x0000_0020; // KMIP v2.1 §6.1.11, Table 196.
const DERIVE_KEY_OPERATION: u32 = 0x0000_0005; // KMIP v2.1 §6.1.14, Table 205.
const EXPORT_OPERATION: u32 = 0x0000_002B; // KMIP v2.1 §6.1.18, Table 217.
const IMPORT_OPERATION: u32 = 0x0000_002A; // KMIP v2.1 §§6.1.25, 11.36, Tables 238, 470.
pub(super) const JOIN_SPLIT_KEY_OPERATION: u32 = 0x0000_0029; // KMIP v2.1 §§6.1.27, 11.36, Tables 244, 470.
const HASH_OPERATION: u32 = 0x0000_0027; // KMIP v2.1 §6.1.24, Table 235.
const MAC_OPERATION: u32 = 0x0000_0023; // KMIP v2.1 §6.1.32, Table 259.
const MAC_VERIFY_OPERATION: u32 = 0x0000_0024; // KMIP v2.1 §6.1.33, Table 262.
const SIGN_OPERATION: u32 = 0x0000_0021; // KMIP v2.1 §6.1.55, Table 334.
const SIGNATURE_VERIFY_OPERATION: u32 = 0x0000_0022; // KMIP v2.1 §6.1.56, Table 337.
const CREATE_OPERATION: u32 = 0x0000_0001;
const CHECK_OPERATION: u32 = 0x0000_0009; // KMIP v2.1 §§6.1.7, 11.36.
const OBTAIN_LEASE_OPERATION: u32 = 0x0000_0010; // KMIP v2.1 §§6.1.35, 11.36.
const CERTIFY_OPERATION: u32 = 0x0000_0006; // KMIP v2.1 §6.1.6, Table 179.
const RECERTIFY_OPERATION: u32 = 0x0000_0007; // KMIP v2.1 §6.1.45, Table 300.
const REKEY_OPERATION: u32 = 0x0000_0004; // KMIP v2.1 §6.1.46, Table 305.
const REKEY_KEY_PAIR_OPERATION: u32 = 0x0000_001d; // KMIP v2.1 §6.1.47, Table 310.
const REPROVISION_OPERATION: u32 = 0x0000_0035; // KMIP v2.1 §6.1.48, Table 313.
const REGISTER_OPERATION: u32 = 0x0000_0003; // KMIP v2.1 §6.1.43, Table 291.
const REVOKE_OPERATION: u32 = 0x0000_0013; // KMIP v2.1 §6.1.44, Table 295.
const DELEGATED_LOGIN_OPERATION: u32 = 0x0000_002F; // KMIP v2.1 §6.1.12, Table 199.
const LOGIN_OPERATION: u32 = 0x0000_002D; // KMIP v2.1 §6.1.30, Table 253.
const LOGOUT_OPERATION: u32 = 0x0000_002E; // KMIP v2.1 §6.1.31, Table 256.
const CREATE_KEY_PAIR_OPERATION: u32 = 0x0000_0002;
const CREATE_SPLIT_KEY_OPERATION: u32 = 0x0000_0028; // KMIP v2.1 §11.36, Table 470.
const ACTIVATE_OPERATION: u32 = 0x0000_0012; // KMIP v2.1 §6.1.1, Table 164.
const ARCHIVE_OPERATION: u32 = 0x0000_0015; // KMIP v2.1 §6.1.4, Table 173.
const DESTROY_OPERATION: u32 = 0x0000_0014; // KMIP v2.1 §6.1.15, Table 208.
const RECOVER_OPERATION: u32 = 0x0000_0016; // KMIP v2.1 §§6.1.42, 11.36, Tables 288, 470.
const ADD_ATTRIBUTE_OPERATION: u32 = 0x0000_000D;
const MODIFY_ATTRIBUTE_OPERATION: u32 = 0x0000_000E;
const DELETE_ATTRIBUTE_OPERATION: u32 = 0x0000_000F;
const ADJUST_ATTRIBUTE_OPERATION: u32 = 0x0000_0030;
const SET_ATTRIBUTE_OPERATION: u32 = 0x0000_0031;
const CANCEL_OPERATION: u32 = 0x0000_0019;
const POLL_OPERATION: u32 = 0x0000_001A;
const QUERY_ASYNCHRONOUS_REQUESTS_OPERATION: u32 = 0x0000_0039;
const PROCESS_OPERATION: u32 = 0x0000_003A;
const PKCS11_OPERATION: u32 = 0x0000_0033; // KMIP v2.1 §6.1.37, Tables 273–275.
const PING_OPERATION: u32 = 0x0000_003B;
const VALIDATE_OPERATION: u32 = 0x0000_0017; // KMIP v2.1 section 6.1.57.
const LOG_OPERATION: u32 = 0x0000_002c; // KMIP v2.1 section 6.1.29.
const INTEROP_OPERATION: u32 = 0x0000_0034; // KMIP v2.1 section 6.1.26.
const GET_CONSTRAINTS_OPERATION: u32 = 0x0000_0038; // KMIP v2.1 §6.1.22, Table 229.
const SET_CONSTRAINTS_OPERATION: u32 = 0x0000_0037; // KMIP v2.1 §6.1.52, Table 325.
const SET_DEFAULTS_OPERATION: u32 = 0x0000_0036; // KMIP v2.1 §6.1.53, Table 328.
const GET_USAGE_ALLOCATION_OPERATION: u32 = 0x0000_0011; // §6.1.23, Table 232.
const QUERY_OPERATION: u32 = 0x0000_0018;
const RNG_RETRIEVE_OPERATION: u32 = 0x0000_0025; // KMIP v2.1 §6.1.49, Tables 316–318.
const RNG_SEED_OPERATION: u32 = 0x0000_0026; // KMIP v2.1 §6.1.50, Tables 319–321.
const SET_ENDPOINT_ROLE_OPERATION: u32 = 0x0000_0032; // KMIP v2.1 §6.1.54, Table 331.
const CREATE_GROUP_OPERATION: u32 = 0x0000_003C; // KMIP 3.0 §11.37, Table 584.
const OBLITERATE_OPERATION: u32 = 0x0000_003D; // KMIP 3.0 §11.37, Table 584.
const CREATE_USER_OPERATION: u32 = 0x0000_003E; // KMIP 3.0 §11.37, Table 584.
const CREATE_CREDENTIAL_OPERATION: u32 = 0x0000_003F; // KMIP 3.0 §11.37, Table 584.
const DEACTIVATE_OPERATION: u32 = 0x0000_0040; // KMIP 3.0 §11.37, Table 584.
const ENCAPSULATE_OPERATION: u32 = 0x0000_0041; // KMIP 3.0 §11.37, Table 584.
const DECAPSULATE_OPERATION: u32 = 0x0000_0042; // KMIP 3.0 §11.37, Table 584.
const ASYNCHRONOUS_MANDATORY: u32 = 1;
const ASYNCHRONOUS_OPTIONAL: u32 = 2;
const ASYNCHRONOUS_PROHIBITED: u32 = 3;
const BATCH_ERROR_CONTINUATION_STOP: u32 = 2;
const BATCH_ERROR_CONTINUATION_UNDO: u32 = 3;
const ENUMERATION_EXTENSION_MIN: u32 = 0x8000_0000;
const ENUMERATION_EXTENSION_MAX: u32 = 0x8fff_ffff;
// KMIP v2.1 §11.58, Table 489 assigns Enumeration 1 to ID Placeholder.
const ID_PLACEHOLDER_ENUMERATION_VALUE: u32 = 1;
const RESULT_STATUS_PENDING: u32 = 2;
const RESULT_STATUS_OPERATION_UNDONE: u32 = 3;
const RESULT_STATUS_OPERATION_FAILED: u32 = 1;

/// An opt-in KMIP 3.0 Working Draft operation exposed through generic TTLV.
///
/// These routes do not imply KMIP 3.0 profile conformance. The caller supplies
/// an ordered Request Payload Structure and remains responsible for its
/// operation-specific schema until the draft models are available in each
/// language binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[doc(hidden)]
pub enum Kmip30DraftOperation {
    /// Create Group (operation `0x3C`).
    CreateGroup,
    /// Obliterate (operation `0x3D`).
    Obliterate,
    /// Create User (operation `0x3E`).
    CreateUser,
    /// Create Credential (operation `0x3F`).
    CreateCredential,
    /// Deactivate (operation `0x40`).
    Deactivate,
    /// Encapsulate (operation `0x41`).
    Encapsulate,
    /// Decapsulate (operation `0x42`).
    Decapsulate,
}

impl Kmip30DraftOperation {
    /// Returns the KMIP 3.0 Working Draft Operation Enumeration.
    #[must_use]
    const fn raw(self) -> u32 {
        match self {
            Self::CreateGroup => CREATE_GROUP_OPERATION,
            Self::Obliterate => OBLITERATE_OPERATION,
            Self::CreateUser => CREATE_USER_OPERATION,
            Self::CreateCredential => CREATE_CREDENTIAL_OPERATION,
            Self::Deactivate => DEACTIVATE_OPERATION,
            Self::Encapsulate => ENCAPSULATE_OPERATION,
            Self::Decapsulate => DECAPSULATE_OPERATION,
        }
    }
}

/// One request variant admitted by the typed client execution path.
///
/// KMIP 2.1 operations use typed request models. The seven opt-in KMIP 3.0
/// Working Draft operations have separate generic-TTLV routes; those routes
/// are version-gated but do not claim operation-specific schema validation.
#[non_exhaustive]
pub enum ClientRequest {
    /// An explicit client-to-server Discover Versions request.
    DiscoverVersions(DiscoverVersionsRequest),
    /// An explicit client-to-server Activate request.
    Activate(ActivateRequest),
    /// An explicit client-to-server Archive request.
    Archive(ArchiveRequest),
    /// An explicit client-to-server Certify request.
    Certify(CertifyRequest),
    /// An explicit client-to-server Check request.
    Check(CheckRequest),
    /// An explicit client-to-server Delegated Login request.
    DelegatedLogin(DelegatedLoginRequest),
    /// An explicit client-to-server Login request.
    Login(LoginRequest),
    /// An explicit client-to-server Logout request with a caller-supplied Ticket.
    Logout(LogoutRequest),
    /// An explicit client-to-server Obtain Lease request.
    ObtainLease(ObtainLeaseRequest),
    /// An explicit client-to-server Re-certify request.
    Recertify(RecertifyRequest),
    /// An explicit client-to-server Re-key request.
    Rekey(RekeyRequest),
    /// An explicit client-to-server Re-key Key Pair request.
    RekeyKeyPair(RekeyKeyPairRequest),
    /// An explicit client-to-server Re-Provision request.
    ReProvision(ReProvisionRequest),
    /// An explicit client-to-server Register request.
    Register(RegisterRequest),
    /// An explicit client-to-server Revoke request.
    Revoke(RevokeRequest),
    /// An explicit client-to-server Destroy request.
    Destroy(DestroyRequest),
    /// An explicit client-to-server Recover request.
    Recover(RecoverRequest),
    /// An explicit client-to-server Get request.
    Get(GetRequest),
    /// An explicit client-to-server Locate request.
    Locate(LocateRequest),
    /// An explicit client-to-server Create request.
    Create(CreateRequest),
    /// An explicit client-to-server Create Key Pair request.
    CreateKeyPair(CreateKeyPairRequest),
    /// An explicit client-to-server Create Split Key request.
    CreateSplitKey(CreateSplitKeyRequest),
    /// An explicit client-to-server Add Attribute request.
    AddAttribute(AddAttributeRequest),
    /// An explicit client-to-server Adjust Attribute request.
    AdjustAttribute(AdjustAttributeRequest),
    /// An explicit client-to-server Delete Attribute request.
    DeleteAttribute(DeleteAttributeRequest),
    /// An explicit client-to-server Modify Attribute request.
    ModifyAttribute(ModifyAttributeRequest),
    /// An explicit client-to-server Set Attribute request.
    SetAttribute(SetAttributeRequest),
    /// An explicit client-to-server Get Attributes request.
    GetAttributes(GetAttributesRequest),
    /// An explicit client-to-server Get Attribute List request.
    GetAttributeList(GetAttributeListRequest),
    /// An explicit client-to-server Ping request.
    Ping(PingRequest),
    /// An explicit typed Interop request with caller-selected parameters.
    Interop(InteropRequest),
    /// An explicit typed Log request with caller-selected parameters.
    Log(LogRequest),
    /// An explicit typed Validate request with caller-selected parameters.
    Validate(ValidateRequest),
    /// An explicit opaque PKCS#11 forwarding request.
    Pkcs11(Pkcs11Request),
    /// An explicit client-to-server Get Constraints request.
    GetConstraints(GetConstraintsRequest),
    /// An explicit client-to-server Set Constraints request.
    SetConstraints(SetConstraintsRequest),
    /// An explicit client-to-server Set Defaults request.
    SetDefaults(SetDefaultsRequest),
    /// An explicit client-to-server Get Usage Allocation request.
    GetUsageAllocation(GetUsageAllocationRequest),
    /// An explicit client-to-server Query request.
    Query(QueryRequest),
    /// An explicit client-to-server Encrypt request.
    Encrypt(EncryptRequest),
    /// An explicit client-to-server Decrypt request.
    Decrypt(DecryptRequest),
    /// An explicit client-to-server Derive Key request.
    DeriveKey(DeriveKeyRequest),
    /// An explicit client-to-server Export request.
    Export(ExportRequest),
    /// An explicit client-to-server Import request.
    Import(ImportRequest),
    /// An explicit client-to-server Join Split Key request.
    JoinSplitKey(JoinSplitKeyRequest),
    /// An explicit client-to-server Hash request.
    Hash(HashRequest),
    /// An explicit client-to-server MAC request.
    Mac(MacRequest),
    /// An explicit client-to-server MAC Verify request.
    MacVerify(MacVerifyRequest),
    /// An explicit client-to-server Sign request.
    Sign(SignRequest),
    /// An explicit client-to-server Signature Verify request.
    SignatureVerify(SignatureVerifyRequest),
    /// An explicit client-to-server RNG Retrieve request.
    RngRetrieve(RngRetrieveRequest),
    /// An explicit client-to-server RNG Seed request.
    RngSeed(RngSeedRequest),
    /// An explicit client-to-server Set Endpoint Role request (§6.1.54).
    SetEndpointRole(SetEndpointRoleRequest),
    /// An explicit client-to-server Cancel request (§6.1.5).
    Cancel(CancelRequest),
    /// An explicit client-to-server Poll request (§6.1.38).
    Poll(PollRequest),
    /// An explicit client-to-server Process request (§6.1.39).
    Process(ProcessRequest),
    /// An explicit client-to-server Query Asynchronous Requests request (§6.1.41).
    QueryAsynchronousRequests(QueryAsyncRequestsRequest),
    /// An explicit KMIP 3.0 Create Group request.
    CreateGroup(CreateGroupRequest),
    /// An explicit KMIP 3.0 Obliterate request.
    Obliterate(ObliterateRequest),
    /// An explicit KMIP 3.0 Create User request.
    CreateUser(CreateUserRequest),
    /// An explicit KMIP 3.0 Create Credential request.
    CreateCredential(CreateCredentialRequest),
    /// An explicit KMIP 3.0 Deactivate request.
    Deactivate(DeactivateRequest),
    /// An explicit KMIP 3.0 Encapsulate request.
    Encapsulate(EncapsulateRequest),
    /// An explicit KMIP 3.0 Decapsulate request.
    Decapsulate(DecapsulateRequest),
    /// An opt-in KMIP 3.0 Working Draft route with caller-supplied generic TTLV.
    Kmip30Draft {
        /// The fixed operation identity selected by the binding route.
        operation: Kmip30DraftOperation,
        /// The ordered, opaque Request Payload; debug formatting never reads it.
        payload: Structure,
    },
}

impl ClientRequest {
    /// Creates a typed KMIP 3.0 Create Group request variant.
    #[must_use]
    pub fn create_group(request: CreateGroupRequest) -> Self {
        Self::CreateGroup(request)
    }

    /// Creates a typed KMIP 3.0 Obliterate request variant.
    #[must_use]
    pub fn obliterate(request: ObliterateRequest) -> Self {
        Self::Obliterate(request)
    }

    /// Creates a typed KMIP 3.0 Create User request variant.
    #[must_use]
    pub fn create_user(request: CreateUserRequest) -> Self {
        Self::CreateUser(request)
    }

    /// Creates a typed KMIP 3.0 Create Credential request variant.
    #[must_use]
    pub fn create_credential(request: CreateCredentialRequest) -> Self {
        Self::CreateCredential(request)
    }

    /// Creates a typed KMIP 3.0 Deactivate request variant.
    #[must_use]
    pub fn deactivate(request: DeactivateRequest) -> Self {
        Self::Deactivate(request)
    }

    /// Creates a typed KMIP 3.0 Encapsulate request variant.
    #[must_use]
    pub fn encapsulate(request: EncapsulateRequest) -> Self {
        Self::Encapsulate(request)
    }

    /// Creates a typed KMIP 3.0 Decapsulate request variant.
    #[must_use]
    pub fn decapsulate(request: DecapsulateRequest) -> Self {
        Self::Decapsulate(request)
    }

    fn kmip30_draft(operation: Kmip30DraftOperation, payload: Structure) -> Self {
        Self::Kmip30Draft { operation, payload }
    }

    /// Creates an explicit client-to-server Set Endpoint Role request variant.
    #[must_use]
    pub fn set_endpoint_role(request: SetEndpointRoleRequest) -> Self {
        Self::SetEndpointRole(request)
    }

    /// Creates an explicit client-to-server Cancel request variant.
    #[must_use]
    pub fn cancel(request: CancelRequest) -> Self {
        Self::Cancel(request)
    }

    /// Creates an explicit client-to-server Poll request variant.
    #[must_use]
    pub fn poll(request: PollRequest) -> Self {
        Self::Poll(request)
    }

    /// Creates an explicit client-to-server Process request variant.
    #[must_use]
    pub fn process(request: ProcessRequest) -> Self {
        Self::Process(request)
    }

    /// Creates an explicit client-to-server Query Asynchronous Requests request variant.
    #[must_use]
    pub fn query_async_requests(request: QueryAsyncRequestsRequest) -> Self {
        Self::QueryAsynchronousRequests(request)
    }

    /// Creates the KMIP 2.1 Discover Versions request variant.
    #[must_use]
    pub const fn discover_versions() -> Self {
        Self::DiscoverVersions(DiscoverVersionsRequest::new())
    }

    /// Creates an explicit opaque PKCS#11 forwarding request variant.
    #[must_use]
    pub const fn pkcs11(request: Pkcs11Request) -> Self {
        Self::Pkcs11(request)
    }

    /// Creates an explicit client-to-server Ping request variant.
    #[must_use]
    pub const fn ping() -> Self {
        Self::Ping(PingRequest::new())
    }

    /// Selects one explicit typed Interop request.
    #[must_use]
    pub fn interop(request: InteropRequest) -> Self {
        Self::Interop(request)
    }

    /// Selects one explicit typed Log request.
    #[must_use]
    pub fn log(request: LogRequest) -> Self {
        Self::Log(request)
    }

    /// Selects one explicit typed Validate request.
    #[must_use]
    pub fn validate(request: ValidateRequest) -> Self {
        Self::Validate(request)
    }

    /// Creates an empty client-to-server Get Constraints request.
    #[must_use]
    pub const fn get_constraints() -> Self {
        Self::GetConstraints(GetConstraintsRequest::new())
    }

    /// Creates a typed client-to-server Set Constraints request.
    #[must_use]
    pub fn set_constraints(request: SetConstraintsRequest) -> Self {
        Self::SetConstraints(request)
    }

    /// Creates a typed client-to-server Set Defaults request.
    #[must_use]
    pub fn set_defaults(request: SetDefaultsRequest) -> Self {
        Self::SetDefaults(request)
    }

    /// Creates a typed client-to-server Get Usage Allocation request.
    #[must_use]
    pub fn get_usage_allocation(request: GetUsageAllocationRequest) -> Self {
        Self::GetUsageAllocation(request)
    }

    /// Creates a typed client-to-server RNG Retrieve request.
    #[must_use]
    pub fn rng_retrieve(request: RngRetrieveRequest) -> Self {
        Self::RngRetrieve(request)
    }

    /// Creates a typed client-to-server RNG Seed request.
    #[must_use]
    pub fn rng_seed(request: RngSeedRequest) -> Self {
        Self::RngSeed(request)
    }

    /// Creates a typed client-to-server Query request variant.
    #[must_use]
    pub fn query(request: QueryRequest) -> Self {
        Self::Query(request)
    }

    /// Creates a typed client-to-server Encrypt request variant.
    #[must_use]
    pub fn encrypt(request: EncryptRequest) -> Self {
        Self::Encrypt(request)
    }

    /// Creates a typed client-to-server Decrypt request variant.
    #[must_use]
    pub fn decrypt(request: DecryptRequest) -> Self {
        Self::Decrypt(request)
    }

    /// Creates a typed client-to-server Derive Key request variant.
    #[must_use]
    pub fn derive_key(request: DeriveKeyRequest) -> Self {
        Self::DeriveKey(request)
    }

    /// Creates a typed client-to-server Export request variant.
    #[must_use]
    pub fn export(request: ExportRequest) -> Self {
        Self::Export(request)
    }

    /// Creates a typed client-to-server Import request variant.
    #[must_use]
    pub fn import(request: ImportRequest) -> Self {
        Self::Import(request)
    }

    /// Creates a typed client-to-server Join Split Key request variant.
    #[must_use]
    pub fn join_split_key(request: JoinSplitKeyRequest) -> Self {
        Self::JoinSplitKey(request)
    }

    /// Creates a typed client-to-server Hash request variant.
    #[must_use]
    pub fn hash(request: HashRequest) -> Self {
        Self::Hash(request)
    }

    /// Creates a typed client-to-server MAC request variant.
    #[must_use]
    pub fn mac(request: MacRequest) -> Self {
        Self::Mac(request)
    }

    /// Creates a typed client-to-server MAC Verify request variant.
    #[must_use]
    pub fn mac_verify(request: MacVerifyRequest) -> Self {
        Self::MacVerify(request)
    }

    /// Creates a typed client-to-server Sign request variant.
    #[must_use]
    pub fn sign(request: SignRequest) -> Self {
        Self::Sign(request)
    }

    /// Creates a typed client-to-server Signature Verify request variant.
    #[must_use]
    pub fn signature_verify(request: SignatureVerifyRequest) -> Self {
        Self::SignatureVerify(request)
    }

    /// Creates a typed Activate request variant.
    #[must_use]
    pub fn activate(request: ActivateRequest) -> Self {
        Self::Activate(request)
    }

    /// Creates a typed Archive request variant.
    #[must_use]
    pub fn archive(request: ArchiveRequest) -> Self {
        Self::Archive(request)
    }

    /// Creates a typed client-to-server Certify request variant.
    #[must_use]
    pub fn certify(request: CertifyRequest) -> Self {
        Self::Certify(request)
    }

    /// Creates a typed client-to-server Check request variant.
    #[must_use]
    pub fn check(request: CheckRequest) -> Self {
        Self::Check(request)
    }

    /// Creates a typed client-to-server Delegated Login request variant.
    #[must_use]
    pub fn delegated_login(request: DelegatedLoginRequest) -> Self {
        Self::DelegatedLogin(request)
    }

    /// Creates a typed client-to-server Login request variant.
    #[must_use]
    pub fn login(request: LoginRequest) -> Self {
        Self::Login(request)
    }

    /// Creates a typed client-to-server Logout request variant.
    #[must_use]
    pub fn logout(request: LogoutRequest) -> Self {
        Self::Logout(request)
    }

    /// Creates a typed client-to-server Obtain Lease request variant.
    #[must_use]
    pub fn obtain_lease(request: ObtainLeaseRequest) -> Self {
        Self::ObtainLease(request)
    }

    /// Creates a typed client-to-server Re-certify request variant.
    #[must_use]
    pub fn recertify(request: RecertifyRequest) -> Self {
        Self::Recertify(request)
    }

    /// Creates a typed client-to-server Re-key request variant.
    #[must_use]
    pub fn rekey(request: RekeyRequest) -> Self {
        Self::Rekey(request)
    }

    /// Creates a typed client-to-server Re-key Key Pair request variant.
    #[must_use]
    pub fn rekey_key_pair(request: RekeyKeyPairRequest) -> Self {
        Self::RekeyKeyPair(request)
    }

    /// Creates an explicit client-to-server Re-Provision request variant.
    #[must_use]
    pub const fn reprovision(request: ReProvisionRequest) -> Self {
        Self::ReProvision(request)
    }

    /// Creates an explicit client-to-server Register request variant.
    #[must_use]
    pub const fn register(request: RegisterRequest) -> Self {
        Self::Register(request)
    }

    /// Creates an explicit client-to-server Revoke request variant.
    #[must_use]
    pub const fn revoke(request: RevokeRequest) -> Self {
        Self::Revoke(request)
    }

    /// Creates a typed Destroy request variant.
    #[must_use]
    pub fn destroy(request: DestroyRequest) -> Self {
        Self::Destroy(request)
    }

    /// Creates a typed Recover request variant.
    #[must_use]
    pub fn recover(request: RecoverRequest) -> Self {
        Self::Recover(request)
    }

    /// Creates a typed client-to-server Get request variant.
    #[must_use]
    pub fn get(request: GetRequest) -> Self {
        Self::Get(request)
    }

    /// Creates a typed client-to-server Locate request variant.
    #[must_use]
    pub fn locate(request: LocateRequest) -> Self {
        Self::Locate(request)
    }

    /// Creates a typed Get Attributes request variant.
    #[must_use]
    pub fn get_attributes(request: GetAttributesRequest) -> Self {
        Self::GetAttributes(request)
    }

    /// Creates a typed Get Attribute List request variant.
    #[must_use]
    pub fn get_attribute_list(request: GetAttributeListRequest) -> Self {
        Self::GetAttributeList(request)
    }

    /// Creates a typed Add Attribute request variant.
    #[must_use]
    pub fn add_attribute(request: AddAttributeRequest) -> Self {
        Self::AddAttribute(request)
    }

    /// Creates a typed Adjust Attribute request variant.
    #[must_use]
    pub fn adjust_attribute(request: AdjustAttributeRequest) -> Self {
        Self::AdjustAttribute(request)
    }

    /// Creates a typed Delete Attribute request variant.
    #[must_use]
    pub fn delete_attribute(request: DeleteAttributeRequest) -> Self {
        Self::DeleteAttribute(request)
    }

    /// Creates a typed Modify Attribute request variant.
    #[must_use]
    pub fn modify_attribute(request: ModifyAttributeRequest) -> Self {
        Self::ModifyAttribute(request)
    }

    /// Creates a typed Set Attribute request variant.
    #[must_use]
    pub fn set_attribute(request: SetAttributeRequest) -> Self {
        Self::SetAttribute(request)
    }

    const fn operation(&self) -> u32 {
        match self {
            Self::DiscoverVersions(_) => DISCOVER_VERSIONS_OPERATION,
            Self::Activate(_) => ACTIVATE_OPERATION,
            Self::Archive(_) => ARCHIVE_OPERATION,
            Self::Certify(_) => CERTIFY_OPERATION,
            Self::Check(_) => CHECK_OPERATION,
            Self::DelegatedLogin(_) => DELEGATED_LOGIN_OPERATION,
            Self::Login(_) => LOGIN_OPERATION,
            Self::Logout(_) => LOGOUT_OPERATION,
            Self::ObtainLease(_) => OBTAIN_LEASE_OPERATION,
            Self::Recertify(_) => RECERTIFY_OPERATION,
            Self::Rekey(_) => REKEY_OPERATION,
            Self::RekeyKeyPair(_) => REKEY_KEY_PAIR_OPERATION,
            Self::ReProvision(_) => REPROVISION_OPERATION,
            Self::Register(_) => REGISTER_OPERATION,
            Self::Revoke(_) => REVOKE_OPERATION,
            Self::Destroy(_) => DESTROY_OPERATION,
            Self::Recover(_) => RECOVER_OPERATION,
            Self::Get(_) => GET_OPERATION,
            Self::Locate(_) => LOCATE_OPERATION,
            Self::Create(_) => CREATE_OPERATION,
            Self::CreateKeyPair(_) => CREATE_KEY_PAIR_OPERATION,
            Self::CreateSplitKey(_) => CREATE_SPLIT_KEY_OPERATION,
            Self::AddAttribute(_) => ADD_ATTRIBUTE_OPERATION,
            Self::AdjustAttribute(_) => ADJUST_ATTRIBUTE_OPERATION,
            Self::DeleteAttribute(_) => DELETE_ATTRIBUTE_OPERATION,
            Self::ModifyAttribute(_) => MODIFY_ATTRIBUTE_OPERATION,
            Self::SetAttribute(_) => SET_ATTRIBUTE_OPERATION,
            Self::GetAttributes(_) => GET_ATTRIBUTES_OPERATION,
            Self::GetAttributeList(_) => GET_ATTRIBUTE_LIST_OPERATION,
            Self::Ping(_) => PING_OPERATION,
            Self::Interop(_) => INTEROP_OPERATION,
            Self::Log(_) => LOG_OPERATION,
            Self::Validate(_) => VALIDATE_OPERATION,
            Self::Pkcs11(_) => PKCS11_OPERATION,
            Self::GetConstraints(_) => GET_CONSTRAINTS_OPERATION,
            Self::SetConstraints(_) => SET_CONSTRAINTS_OPERATION,
            Self::SetDefaults(_) => SET_DEFAULTS_OPERATION,
            Self::GetUsageAllocation(_) => GET_USAGE_ALLOCATION_OPERATION,
            Self::Query(_) => QUERY_OPERATION,
            Self::Encrypt(_) => ENCRYPT_OPERATION,
            Self::Decrypt(_) => DECRYPT_OPERATION,
            Self::DeriveKey(_) => DERIVE_KEY_OPERATION,
            Self::Export(_) => EXPORT_OPERATION,
            Self::Import(_) => IMPORT_OPERATION,
            Self::JoinSplitKey(_) => JOIN_SPLIT_KEY_OPERATION,
            Self::Hash(_) => HASH_OPERATION,
            Self::Mac(_) => MAC_OPERATION,
            Self::MacVerify(_) => MAC_VERIFY_OPERATION,
            Self::Sign(_) => SIGN_OPERATION,
            Self::SignatureVerify(_) => SIGNATURE_VERIFY_OPERATION,
            Self::RngRetrieve(_) => RNG_RETRIEVE_OPERATION,
            Self::RngSeed(_) => RNG_SEED_OPERATION,
            Self::SetEndpointRole(_) => SET_ENDPOINT_ROLE_OPERATION,
            Self::Cancel(_) => CANCEL_OPERATION,
            Self::Poll(_) => POLL_OPERATION,
            Self::Process(_) => PROCESS_OPERATION,
            Self::QueryAsynchronousRequests(_) => QUERY_ASYNCHRONOUS_REQUESTS_OPERATION,
            Self::CreateGroup(_) => CREATE_GROUP_OPERATION,
            Self::Obliterate(_) => OBLITERATE_OPERATION,
            Self::CreateUser(_) => CREATE_USER_OPERATION,
            Self::CreateCredential(_) => CREATE_CREDENTIAL_OPERATION,
            Self::Deactivate(_) => DEACTIVATE_OPERATION,
            Self::Encapsulate(_) => ENCAPSULATE_OPERATION,
            Self::Decapsulate(_) => DECAPSULATE_OPERATION,
            Self::Kmip30Draft { operation, .. } => operation.raw(),
        }
    }

    fn response_context(&self) -> Option<CryptographicOperationResponseContext> {
        match self {
            Self::Encrypt(request) => Some(request.response_context()),
            Self::Decrypt(request) => Some(request.response_context()),
            Self::Hash(request) => Some(request.response_context()),
            Self::Mac(request) => Some(request.response_context()),
            Self::MacVerify(request) => Some(request.verification_response_context()),
            Self::Sign(request) => Some(request.response_context()),
            Self::SignatureVerify(request) => Some(request.verification_response_context()),
            _ => None,
        }
    }

    const fn is_multipart_init(&self) -> bool {
        match self {
            Self::Encrypt(request) => request.is_multipart_init(),
            Self::Decrypt(request) => request.is_multipart_init(),
            Self::Hash(request) => request.is_multipart_init(),
            Self::Mac(request) => request.is_multipart_init(),
            Self::MacVerify(request) => request.is_multipart_init(),
            Self::Sign(request) => request.is_multipart_init(),
            Self::SignatureVerify(request) => request.is_multipart_init(),
            _ => false,
        }
    }

    fn explicit_existing_object_identifier(&self) -> Option<&UniqueIdentifier> {
        match self {
            Self::Get(r) => r.unique_identifier(),
            Self::Export(r) => r.unique_identifier(),
            Self::GetAttributes(r) => r.unique_identifier_value(),
            Self::GetAttributeList(r) => r.unique_identifier_value(),
            Self::Activate(r) => r.unique_identifier(),
            Self::Deactivate(r) => Some(r.unique_identifier()),
            Self::Revoke(r) => r.unique_identifier(),
            Self::Destroy(r) => r.unique_identifier(),
            Self::Archive(r) => r.unique_identifier(),
            Self::Recover(r) => r.unique_identifier(),
            Self::ObtainLease(r) => r.unique_identifier(),
            Self::GetUsageAllocation(r) => r.unique_identifier(),
            Self::Check(r) => r.unique_identifier(),
            Self::AddAttribute(r) => r.unique_identifier_value(),
            Self::ModifyAttribute(r) => r.unique_identifier_value(),
            Self::DeleteAttribute(r) => r.unique_identifier_value(),
            Self::SetAttribute(r) => r.unique_identifier_value(),
            Self::AdjustAttribute(r) => r.unique_identifier_value(),
            Self::Encrypt(r) => r.unique_identifier(),
            Self::Decrypt(r) => r.unique_identifier(),
            Self::Sign(r) => r.unique_identifier(),
            Self::SignatureVerify(r) => r.unique_identifier(),
            Self::Mac(r) => r.unique_identifier(),
            Self::MacVerify(r) => r.unique_identifier(),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn validate_local_shape(&self) -> Result<(), ProtocolError> {
        if self.validation_report().is_valid() {
            Ok(())
        } else {
            Err(protocol_error(ProtocolErrorKind::InvalidInput))
        }
    }

    /// Validates this typed request for a specific KMIP protocol version.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn validation_report_for_version(
        &self,
        version: ProtocolVersion,
    ) -> ValidationReport {
        self.validation_report_for_version_with_group_compatibility(
            version,
            Kmip30GroupCompatibility::Standard,
        )
    }

    /// Validates this typed request for a specific KMIP protocol version and
    /// explicit KMIP 3.0 legacy `Object Group` compatibility mode.
    #[doc(hidden)]
    #[must_use]
    pub fn validation_report_for_version_with_group_compatibility(
        &self,
        version: ProtocolVersion,
        group_compat: Kmip30GroupCompatibility,
    ) -> ValidationReport {
        let report = self.validation_report();
        if !report.is_valid() {
            return report;
        }
        match self {
            Self::Revoke(request) if version.major() < 3 && !request.has_revocation_reason() => {
                let mut payload = Structure::new();
                if let Some(uid) = request.unique_identifier() {
                    let _ = push(&mut payload, 0x0042_0094, uid.clone().into_value());
                }
                kmipkit_protocol::validate_operation_payload_for_version_with_group_compatibility(
                    self.operation(),
                    &payload.view(),
                    version,
                    group_compat,
                )
            }
            Self::Query(request) if version.major() >= 3 && request.object_groups().is_some() => {
                if let Ok(payload) = request.to_ttlv_payload() {
                    kmipkit_protocol::validate_operation_payload_for_version_with_group_compatibility(
                        self.operation(),
                        &payload.view(),
                        version,
                        group_compat,
                    )
                } else {
                    report
                }
            }
            Self::SetConstraints(request) => request.to_ttlv_payload().map_or(report, |payload| {
                kmipkit_protocol::validate_operation_payload_for_version_with_group_compatibility(
                    self.operation(),
                    &payload.view(),
                    version,
                    group_compat,
                )
            }),
            Self::DelegatedLogin(request) => request.to_ttlv_payload().map_or(report, |payload| {
                kmipkit_protocol::validate_operation_payload_for_version_with_group_compatibility(
                    self.operation(),
                    &payload.view(),
                    version,
                    group_compat,
                )
            }),
            Self::SetDefaults(request) => request.to_ttlv_payload().map_or(report, |payload| {
                kmipkit_protocol::validate_operation_payload_for_version_with_group_compatibility(
                    self.operation(),
                    &payload.view(),
                    version,
                    group_compat,
                )
            }),
            Self::Cancel(request) => request.to_ttlv_payload().map_or(report, |payload| {
                kmipkit_protocol::validate_operation_payload_for_version_with_group_compatibility(
                    self.operation(),
                    &payload.view(),
                    version,
                    group_compat,
                )
            }),
            Self::Poll(request) => request.to_ttlv_payload().map_or(report, |payload| {
                kmipkit_protocol::validate_operation_payload_for_version_with_group_compatibility(
                    self.operation(),
                    &payload.view(),
                    version,
                    group_compat,
                )
            }),
            Self::Process(request) => request.to_ttlv_payload().map_or(report, |payload| {
                kmipkit_protocol::validate_operation_payload_for_version_with_group_compatibility(
                    self.operation(),
                    &payload.view(),
                    version,
                    group_compat,
                )
            }),
            Self::QueryAsynchronousRequests(request) => {
                request.to_ttlv_payload().map_or(report, |payload| {
                    kmipkit_protocol::validate_operation_payload_for_version_with_group_compatibility(
                        self.operation(),
                        &payload.view(),
                        version,
                        group_compat,
                    )
                })
            }
            Self::SetEndpointRole(request) => request.to_ttlv_payload().map_or(report, |payload| {
                kmipkit_protocol::validate_operation_payload_for_version_with_group_compatibility(
                    self.operation(),
                    &payload.view(),
                    version,
                    group_compat,
                )
            }),
            _ => report,
        }
    }

    /// Validates this typed request without consuming or encoding it.
    ///
    /// The report contains only stable codes, field paths, severity, and a
    /// normative or project-policy source. It describes locally decidable
    /// request constraints; it does not establish server capability,
    /// authorization, object state, or policy. [`Client::execute`] runs the
    /// same checks before encoding and reports a rejected request as `NotSent`.
    #[must_use]
    pub fn validation_report(&self) -> ValidationReport {
        match self {
            Self::DiscoverVersions(request) => request.validate(),
            Self::Activate(request) => request.validate(),
            Self::Archive(request) => request.validate(),
            Self::Certify(request) => request.validate(),
            Self::Check(request) => request.validate(),
            Self::DelegatedLogin(request) => request.validate(),
            Self::Login(request) => request.validate(),
            Self::Logout(request) => request.validate(),
            Self::ObtainLease(request) => request.validate(),
            Self::Recertify(request) => request.validate(),
            Self::Rekey(request) => request.validate(),
            Self::RekeyKeyPair(request) => request.validate(),
            Self::ReProvision(request) => request.validate(),
            Self::Register(request) => request.validate(),
            Self::Revoke(request) => request.validate(),
            Self::Destroy(request) => request.validate(),
            Self::Recover(request) => request.validate(),
            Self::Get(request) => request.validate(),
            Self::Locate(request) => request.validate(),
            Self::Create(request) => request.validate(),
            Self::CreateKeyPair(request) => request.validate(),
            Self::CreateSplitKey(request) => request.validate(),
            Self::AddAttribute(request) => request.validate(),
            Self::AdjustAttribute(request) => request.validate(),
            Self::DeleteAttribute(request) => request.validate(),
            Self::ModifyAttribute(request) => request.validate(),
            Self::SetAttribute(request) => request.validate(),
            Self::GetAttributes(request) => request.validate(),
            Self::GetAttributeList(request) => request.validate(),
            Self::Ping(request) => request.validate(),
            Self::Interop(request) => request.validate(),
            Self::Log(request) => request.validate(),
            Self::Validate(request) => request.validate(),
            Self::Pkcs11(request) => request.validate(),
            Self::GetConstraints(request) => request.validate(),
            Self::SetConstraints(request) => request.validate(),
            Self::SetDefaults(request) => request.validate(),
            Self::GetUsageAllocation(request) => request.validate(),
            Self::Query(request) => request.validate(),
            Self::Encrypt(request) => request.validate(),
            Self::Decrypt(request) => request.validate(),
            Self::DeriveKey(request) => request.validate(),
            Self::Export(request) => request.validate(),
            Self::Import(request) => request.validate(),
            Self::JoinSplitKey(request) => request.validate(),
            Self::Hash(request) => request.validate(),
            Self::Mac(request) => request.validate(),
            Self::MacVerify(request) => request.validate(),
            Self::Sign(request) => request.validate(),
            Self::SignatureVerify(request) => request.validate(),
            Self::RngRetrieve(request) => request.validate(),
            Self::RngSeed(request) => request.validate(),
            // KMIP 3.0 draft payloads use their dedicated typed models rather
            // than the KMIP 2.1 Request Payload schema registry. Execution
            // still version-gates the operation and every serialized payload
            // tag before transport, returning NotSent for an older version.
            // Set Endpoint Role is deferred to 1.1. Its typed constructor
            // includes the required Endpoint Role, and the open Enumeration
            // must preserve future and vendor values.
            Self::Cancel(_)
            | Self::Poll(_)
            | Self::Process(_)
            | Self::QueryAsynchronousRequests(_)
            | Self::CreateGroup(_)
            | Self::Obliterate(_)
            | Self::CreateUser(_)
            | Self::CreateCredential(_)
            | Self::Deactivate(_)
            | Self::Encapsulate(_)
            | Self::Decapsulate(_)
            | Self::Kmip30Draft { .. }
            | Self::SetEndpointRole(_) => ValidationReport::default(),
        }
    }

    // Keep consumers aligned with KMIP v2.1 §§6.1.1–6.1.56 operation payload
    // descriptions: some allow omission only when the operation-specific field
    // is absent, while enum-backed fields also allow explicit Enumeration(1).
    fn uses_id_placeholder(&self) -> bool {
        match self {
            Self::Activate(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier())
            }
            Self::AddAttribute(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier_value())
            }
            Self::AdjustAttribute(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier_value())
            }
            Self::Archive(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            // Certify's direct Unique Identifier identifies the public key
            // when the request value is omitted, but an explicit Enumeration(1)
            // with request material selects the prior batch placeholder.
            Self::Certify(request) => matches!(
                request.unique_identifier(),
                Some(UniqueIdentifier::Enumeration(
                    ID_PLACEHOLDER_ENUMERATION_VALUE
                ))
            ),
            Self::Check(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::DeleteAttribute(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier_value())
            }
            Self::Destroy(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::ObtainLease(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier())
            }
            Self::Recertify(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier())
                    || matches!(
                        request.certificate_request_unique_identifier(),
                        Some(UniqueIdentifier::Enumeration(
                            ID_PLACEHOLDER_ENUMERATION_VALUE
                        ))
                    )
            }
            Self::Rekey(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::RekeyKeyPair(request) => {
                Self::id_placeholder_is_selected(request.private_key_unique_identifier())
            }
            Self::Recover(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::Revoke(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::Get(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::GetAttributes(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier_value())
            }
            Self::GetAttributeList(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier_value())
            }
            Self::GetUsageAllocation(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier())
            }
            Self::Import(request) => {
                Self::id_placeholder_is_selected(Some(request.unique_identifier()))
            }
            Self::JoinSplitKey(request) => request.references().iter().any(|reference| {
                Self::id_placeholder_is_selected(Some(reference.unique_identifier()))
            }),
            // Create Split Key uses an omitted identifier to create a new
            // split key. Only an explicit Enumeration(1) selects the prior
            // Batch Item's identifier.
            Self::CreateSplitKey(request) => matches!(
                request.unique_identifier(),
                Some(UniqueIdentifier::Enumeration(
                    ID_PLACEHOLDER_ENUMERATION_VALUE
                ))
            ),
            Self::ModifyAttribute(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier_value())
            }
            Self::Export(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::SetAttribute(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier_value())
            }
            Self::Encrypt(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::Decrypt(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::Mac(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::MacVerify(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier())
            }
            Self::Sign(request) => Self::id_placeholder_is_selected(request.unique_identifier()),
            Self::SignatureVerify(request) => {
                Self::id_placeholder_is_selected(request.unique_identifier())
            }
            _ => false,
        }
    }

    fn id_placeholder_is_selected(identifier: Option<&UniqueIdentifier>) -> bool {
        matches!(
            identifier,
            None | Some(UniqueIdentifier::Enumeration(
                ID_PLACEHOLDER_ENUMERATION_VALUE
            ))
        )
    }

    const fn is_id_placeholder_producer(&self) -> bool {
        // §6.1 lists the general producers; §§6.1.10, 6.1.14, and 6.1.18
        // additionally specify Create Split Key, Derive Key, and Export.
        // Locate's actual placeholder value remains dependent on its response.
        matches!(
            self,
            Self::Create(_)
                | Self::CreateKeyPair(_)
                | Self::CreateSplitKey(_)
                | Self::DeriveKey(_)
                | Self::Export(_)
                | Self::Locate(_)
                | Self::Recover(_)
                | Self::Certify(_)
                | Self::Recertify(_)
                | Self::Rekey(_)
                | Self::RekeyKeyPair(_)
                | Self::Import(_)
                | Self::JoinSplitKey(_)
                | Self::Register(_)
        )
    }

    fn payload(self) -> Result<Structure, ProtocolError> {
        match self {
            Self::DiscoverVersions(request) => request.to_ttlv_payload(),
            Self::Activate(request) => request.to_ttlv_payload(),
            Self::Archive(request) => request.to_ttlv_payload(),
            Self::Certify(request) => request.into_ttlv_payload(),
            Self::Check(request) => request.into_ttlv_payload(),
            Self::DelegatedLogin(request) => request.into_ttlv_payload(),
            Self::Login(request) => request.into_ttlv_payload(),
            Self::Logout(request) => request.into_ttlv_payload(),
            Self::ObtainLease(request) => request.into_ttlv_payload(),
            Self::Recertify(request) => request.into_ttlv_payload(),
            Self::Rekey(request) => request.into_ttlv_payload(),
            Self::RekeyKeyPair(request) => request.into_ttlv_payload(),
            Self::ReProvision(request) => request.into_ttlv_payload(),
            Self::Register(request) => request.into_ttlv_payload(),
            Self::Revoke(request) => request.into_ttlv_payload(),
            Self::Destroy(request) => request.to_ttlv_payload(),
            Self::Recover(request) => request.to_ttlv_payload(),
            Self::Get(request) => request.to_ttlv_payload(),
            Self::Locate(request) => request.to_ttlv_payload(),
            Self::Create(request) => request.into_ttlv_payload(),
            Self::CreateKeyPair(request) => request.into_ttlv_payload(),
            Self::CreateSplitKey(request) => request.into_ttlv_payload(),
            Self::AddAttribute(request) => request.to_ttlv_payload(),
            Self::AdjustAttribute(request) => request.to_ttlv_payload(),
            Self::DeleteAttribute(request) => request.to_ttlv_payload(),
            Self::ModifyAttribute(request) => request.to_ttlv_payload(),
            Self::SetAttribute(request) => request.to_ttlv_payload(),
            Self::GetAttributes(request) => request.to_ttlv_payload(),
            Self::GetAttributeList(request) => request.to_ttlv_payload(),
            Self::Ping(request) => request.to_ttlv_payload(),
            Self::Interop(request) => request.into_ttlv_payload(),
            Self::Log(request) => request.into_ttlv_payload(),
            Self::Validate(request) => request.into_ttlv_payload(),
            Self::Pkcs11(request) => request.into_ttlv_payload(),
            Self::GetConstraints(request) => request.to_ttlv_payload(),
            Self::SetConstraints(request) => request.to_ttlv_payload(),
            Self::SetDefaults(request) => request.to_ttlv_payload(),
            Self::GetUsageAllocation(request) => request.to_ttlv_payload(),
            Self::Query(request) => request.to_ttlv_payload(),
            Self::Encrypt(request) => request.to_ttlv_payload(),
            Self::Decrypt(request) => request.to_ttlv_payload(),
            Self::DeriveKey(request) => request.into_ttlv_payload(),
            Self::Export(request) => request.into_ttlv_payload(),
            Self::Import(request) => request.into_ttlv_payload(),
            Self::JoinSplitKey(request) => request.into_ttlv_payload(),
            Self::Hash(request) => request.to_ttlv_payload(),
            Self::Mac(request) => request.to_ttlv_payload(),
            Self::MacVerify(request) => request.to_ttlv_payload(),
            Self::Sign(request) => request.to_ttlv_payload(),
            Self::SignatureVerify(request) => request.to_ttlv_payload(),
            Self::RngRetrieve(request) => request.to_ttlv_payload(),
            Self::RngSeed(request) => request.to_ttlv_payload(),
            Self::SetEndpointRole(request) => request.to_ttlv_payload(),
            Self::Cancel(request) => request.to_ttlv_payload(),
            Self::Poll(request) => request.to_ttlv_payload(),
            Self::Process(request) => request.to_ttlv_payload(),
            Self::QueryAsynchronousRequests(request) => request.to_ttlv_payload(),
            Self::CreateGroup(request) => request
                .into_ttlv_payload()
                .map_err(|_| protocol_error(ProtocolErrorKind::InvalidValue)),
            Self::Obliterate(request) => request
                .into_ttlv_payload()
                .map_err(|_| protocol_error(ProtocolErrorKind::InvalidValue)),
            Self::CreateUser(request) => request
                .into_ttlv_payload()
                .map_err(|_| protocol_error(ProtocolErrorKind::InvalidValue)),
            Self::CreateCredential(request) => request
                .into_ttlv_payload()
                .map_err(|_| protocol_error(ProtocolErrorKind::InvalidValue)),
            Self::Deactivate(request) => request
                .into_ttlv_payload()
                .map_err(|_| protocol_error(ProtocolErrorKind::InvalidValue)),
            Self::Encapsulate(request) => request
                .into_ttlv_payload()
                .map_err(|_| protocol_error(ProtocolErrorKind::InvalidValue)),
            Self::Decapsulate(request) => request
                .into_ttlv_payload()
                .map_err(|_| protocol_error(ProtocolErrorKind::InvalidValue)),
            Self::Kmip30Draft { payload, .. } => Ok(payload),
        }
    }
}

impl fmt::Debug for ClientRequest {
    // Keep the exhaustive request redaction allowlist together for review.
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DiscoverVersions(_) => formatter.write_str("DiscoverVersions"),
            Self::Activate(_) => formatter.write_str("Activate([REDACTED])"),
            Self::Archive(_) => formatter.write_str("Archive([REDACTED])"),
            Self::Certify(request) => formatter.debug_tuple("Certify").field(request).finish(),
            Self::Check(request) => formatter.debug_tuple("Check").field(request).finish(),
            Self::DelegatedLogin(request) => formatter
                .debug_tuple("DelegatedLogin")
                .field(request)
                .finish(),
            Self::Login(request) => formatter.debug_tuple("Login").field(request).finish(),
            Self::Logout(request) => formatter.debug_tuple("Logout").field(request).finish(),
            Self::ObtainLease(request) => {
                formatter.debug_tuple("ObtainLease").field(request).finish()
            }
            Self::Recertify(request) => formatter.debug_tuple("Recertify").field(request).finish(),
            Self::Rekey(request) => formatter.debug_tuple("Rekey").field(request).finish(),
            Self::RekeyKeyPair(request) => formatter
                .debug_tuple("RekeyKeyPair")
                .field(request)
                .finish(),
            Self::ReProvision(request) => {
                formatter.debug_tuple("ReProvision").field(request).finish()
            }
            Self::Register(request) => formatter.debug_tuple("Register").field(request).finish(),
            Self::Revoke(request) => formatter.debug_tuple("Revoke").field(request).finish(),
            Self::Destroy(_) => formatter.write_str("Destroy([REDACTED])"),
            Self::Recover(_) => formatter.write_str("Recover([REDACTED])"),
            Self::Get(_) => formatter.write_str("Get([REDACTED])"),
            Self::Locate(_) => formatter.write_str("Locate([REDACTED])"),
            Self::Create(_) => formatter.write_str("Create([REDACTED])"),
            Self::CreateKeyPair(_) => formatter.write_str("CreateKeyPair([REDACTED])"),
            Self::CreateSplitKey(_) => formatter.write_str("CreateSplitKey([REDACTED])"),
            Self::AddAttribute(_) => formatter.write_str("AddAttribute([REDACTED])"),
            Self::AdjustAttribute(_) => formatter.write_str("AdjustAttribute([REDACTED])"),
            Self::DeleteAttribute(_) => formatter.write_str("DeleteAttribute([REDACTED])"),
            Self::ModifyAttribute(_) => formatter.write_str("ModifyAttribute([REDACTED])"),
            Self::SetAttribute(_) => formatter.write_str("SetAttribute([REDACTED])"),
            Self::GetAttributes(request) => formatter
                .debug_tuple("GetAttributes")
                .field(request)
                .finish(),
            Self::GetAttributeList(request) => formatter
                .debug_tuple("GetAttributeList")
                .field(request)
                .finish(),
            Self::Ping(_) => formatter.write_str("Ping"),
            Self::Interop(request) => formatter.debug_tuple("Interop").field(request).finish(),
            Self::Log(request) => formatter.debug_tuple("Log").field(request).finish(),
            Self::Validate(request) => formatter.debug_tuple("Validate").field(request).finish(),
            Self::Pkcs11(request) => formatter.debug_tuple("Pkcs11").field(request).finish(),
            Self::GetConstraints(_) => formatter.write_str("GetConstraints"),
            Self::SetConstraints(request) => formatter
                .debug_tuple("SetConstraints")
                .field(request)
                .finish(),
            Self::SetDefaults(request) => {
                formatter.debug_tuple("SetDefaults").field(request).finish()
            }
            Self::GetUsageAllocation(request) => formatter
                .debug_tuple("GetUsageAllocation")
                .field(request)
                .finish(),
            Self::Query(_) => formatter.write_str("Query([REDACTED])"),
            Self::Encrypt(_) => formatter.write_str("Encrypt([REDACTED])"),
            Self::Decrypt(_) => formatter.write_str("Decrypt([REDACTED])"),
            Self::DeriveKey(request) => formatter.debug_tuple("DeriveKey").field(request).finish(),
            Self::Export(_) => formatter.write_str("Export([REDACTED])"),
            Self::Import(request) => formatter.debug_tuple("Import").field(request).finish(),
            Self::JoinSplitKey(request) => formatter
                .debug_tuple("JoinSplitKey")
                .field(request)
                .finish(),
            Self::Hash(request) => formatter.debug_tuple("Hash").field(request).finish(),
            Self::Mac(request) => formatter.debug_tuple("MAC").field(request).finish(),
            Self::MacVerify(request) => formatter.debug_tuple("MAC Verify").field(request).finish(),
            Self::Sign(request) => formatter.debug_tuple("Sign").field(request).finish(),
            Self::SignatureVerify(request) => formatter
                .debug_tuple("Signature Verify")
                .field(request)
                .finish(),
            Self::RngRetrieve(request) => {
                formatter.debug_tuple("RngRetrieve").field(request).finish()
            }
            Self::RngSeed(_) => formatter.write_str("RngSeed([REDACTED])"),
            Self::SetEndpointRole(request) => formatter
                .debug_tuple("SetEndpointRole")
                .field(request)
                .finish(),
            Self::Cancel(_) => formatter.write_str("Cancel([REDACTED])"),
            Self::Poll(_) => formatter.write_str("Poll([REDACTED])"),
            Self::Process(_) => formatter.write_str("Process([REDACTED])"),
            Self::QueryAsynchronousRequests(_) => {
                formatter.write_str("QueryAsynchronousRequests([REDACTED])")
            }
            Self::CreateGroup(request) => debug_kmip30_request(formatter, "CreateGroup", request),
            Self::Obliterate(request) => debug_kmip30_request(formatter, "Obliterate", request),
            Self::CreateUser(request) => debug_kmip30_request(formatter, "CreateUser", request),
            Self::CreateCredential(request) => {
                debug_kmip30_request(formatter, "CreateCredential", request)
            }
            Self::Deactivate(request) => debug_kmip30_request(formatter, "Deactivate", request),
            Self::Encapsulate(request) => debug_kmip30_request(formatter, "Encapsulate", request),
            Self::Decapsulate(request) => debug_kmip30_request(formatter, "Decapsulate", request),
            Self::Kmip30Draft { operation, .. } => formatter
                .debug_struct("Kmip30Draft")
                .field("operation", operation)
                .field("payload", &"[REDACTED]")
                .finish(),
        }
    }
}

fn debug_kmip30_request(
    formatter: &mut fmt::Formatter<'_>,
    operation: &'static str,
    request: &impl fmt::Debug,
) -> fmt::Result {
    formatter.debug_tuple(operation).field(request).finish()
}

const GET_ATTRIBUTES_OPERATION: u32 = 0x0000_000B;
const GET_ATTRIBUTE_LIST_OPERATION: u32 = 0x0000_000C;
const GET_OPERATION: u32 = 0x0000_000A;
const LOCATE_OPERATION: u32 = 0x0000_0008;
const QUERY_REQUEST_STRUCTURE_DEPTH: usize = 3;
const QUERY_REQUEST_WITH_OBJECT_GROUPS_STRUCTURE_DEPTH: usize = 4;

/// One closed typed request and its optional Unique Batch Item ID.
pub struct ClientBatchItem {
    request: ClientRequest,
    unique_batch_item_id: Option<Vec<u8>>,
    message_extensions: Vec<ClientRequestMessageExtension>,
    ephemeral: Option<kmipkit_protocol::EphemeralMode>,
    kmip30_group_compatibility: Kmip30GroupCompatibility,
}

impl ClientBatchItem {
    /// Creates a batch item that issues the KMIP 2.1 Discover Versions operation.
    #[must_use]
    pub const fn discover_versions() -> Self {
        Self::new(ClientRequest::discover_versions())
    }

    /// Creates a batch item for one empty-payload Ping operation.
    #[must_use]
    pub const fn ping() -> Self {
        Self::new(ClientRequest::ping())
    }

    /// Creates an opt-in KMIP 3.0 draft Create Group request from generic TTLV.
    ///
    /// The client version-gates the operation and every payload tag before
    /// writing. This route does not validate operation-specific field order,
    /// cardinality, or types; the caller must supply the Table 280 payload.
    #[must_use]
    pub fn create_group_draft(payload: Structure) -> Self {
        Self::new(ClientRequest::kmip30_draft(
            Kmip30DraftOperation::CreateGroup,
            payload,
        ))
    }

    /// Creates an opt-in KMIP 3.0 draft Obliterate request from generic TTLV.
    ///
    /// The client version-gates the operation and every payload tag before
    /// writing. This route does not validate operation-specific field order,
    /// cardinality, or types; the caller must supply the Table 374 payload.
    #[must_use]
    pub fn obliterate_draft(payload: Structure) -> Self {
        Self::new(ClientRequest::kmip30_draft(
            Kmip30DraftOperation::Obliterate,
            payload,
        ))
    }

    /// Creates an opt-in KMIP 3.0 draft Create User request from generic TTLV.
    ///
    /// The client version-gates the operation and every payload tag before
    /// writing. This route does not validate operation-specific field order,
    /// cardinality, or types; the caller must supply the Table 290 payload.
    #[must_use]
    pub fn create_user_draft(payload: Structure) -> Self {
        Self::new(ClientRequest::kmip30_draft(
            Kmip30DraftOperation::CreateUser,
            payload,
        ))
    }

    /// Creates an opt-in KMIP 3.0 draft Create Credential request from generic TTLV.
    ///
    /// The client version-gates the operation and every payload tag before
    /// writing. This route does not validate operation-specific field order,
    /// cardinality, or types; the caller must supply the Table 277 payload.
    #[must_use]
    pub fn create_credential_draft(payload: Structure) -> Self {
        Self::new(ClientRequest::kmip30_draft(
            Kmip30DraftOperation::CreateCredential,
            payload,
        ))
    }

    /// Creates an opt-in KMIP 3.0 draft Deactivate request from generic TTLV.
    ///
    /// The client version-gates the operation and every payload tag before
    /// writing. This route does not validate operation-specific field order,
    /// cardinality, or types; the caller must supply the Table 293 payload.
    #[must_use]
    pub fn deactivate_draft(payload: Structure) -> Self {
        Self::new(ClientRequest::kmip30_draft(
            Kmip30DraftOperation::Deactivate,
            payload,
        ))
    }

    /// Creates an opt-in KMIP 3.0 draft Encapsulate request from generic TTLV.
    ///
    /// The client version-gates the operation and every payload tag before
    /// writing. This route does not validate operation-specific field order,
    /// cardinality, or types; the caller must supply the Table 317 payload.
    #[must_use]
    pub fn encapsulate_draft(payload: Structure) -> Self {
        Self::new(ClientRequest::kmip30_draft(
            Kmip30DraftOperation::Encapsulate,
            payload,
        ))
    }

    /// Creates an opt-in KMIP 3.0 draft Decapsulate request from generic TTLV.
    ///
    /// The client version-gates the operation and every payload tag before
    /// writing. This route does not validate operation-specific field order,
    /// cardinality, or types; the caller must supply the Table 296 payload.
    #[must_use]
    pub fn decapsulate_draft(payload: Structure) -> Self {
        Self::new(ClientRequest::kmip30_draft(
            Kmip30DraftOperation::Decapsulate,
            payload,
        ))
    }

    /// Creates a batch item for one typed Query request.
    ///
    /// The complete Request Message is checked against the execution codec limits before it is
    /// encoded or sent.
    #[must_use]
    pub fn query(request: QueryRequest) -> Self {
        Self::new(ClientRequest::query(request))
    }

    /// Creates a batch item for one typed Set Endpoint Role request (§6.1.54).
    #[must_use]
    pub fn set_endpoint_role(request: SetEndpointRoleRequest) -> Self {
        Self::new(ClientRequest::set_endpoint_role(request))
    }

    /// Creates a batch item for one typed Cancel request (§6.1.5).
    #[must_use]
    pub fn cancel(request: CancelRequest) -> Self {
        Self::new(ClientRequest::cancel(request))
    }

    /// Creates a batch item for one typed Poll request (§6.1.38).
    #[must_use]
    pub fn poll(request: PollRequest) -> Self {
        Self::new(ClientRequest::poll(request))
    }

    /// Creates a batch item for one typed Process request (§6.1.39).
    #[must_use]
    pub fn process(request: ProcessRequest) -> Self {
        Self::new(ClientRequest::process(request))
    }

    /// Creates a batch item for one typed Query Asynchronous Requests request (§6.1.41).
    #[must_use]
    pub fn query_async_requests(request: QueryAsyncRequestsRequest) -> Self {
        Self::new(ClientRequest::query_async_requests(request))
    }

    /// Creates a batch item for one typed KMIP 3.0 Create Group request.
    #[must_use]
    pub fn create_group(request: CreateGroupRequest) -> Self {
        Self::new(ClientRequest::create_group(request))
    }

    /// Creates a batch item for one typed KMIP 3.0 Obliterate request.
    #[must_use]
    pub fn obliterate(request: ObliterateRequest) -> Self {
        Self::new(ClientRequest::obliterate(request))
    }

    /// Creates a batch item for one typed KMIP 3.0 Create User request.
    #[must_use]
    pub fn create_user(request: CreateUserRequest) -> Self {
        Self::new(ClientRequest::create_user(request))
    }

    /// Creates a batch item for one typed KMIP 3.0 Create Credential request.
    #[must_use]
    pub fn create_credential(request: CreateCredentialRequest) -> Self {
        Self::new(ClientRequest::create_credential(request))
    }

    /// Creates a batch item for one typed KMIP 3.0 Deactivate request.
    #[must_use]
    pub fn deactivate(request: DeactivateRequest) -> Self {
        Self::new(ClientRequest::deactivate(request))
    }

    /// Creates a batch item for one typed KMIP 3.0 Encapsulate request.
    #[must_use]
    pub fn encapsulate(request: EncapsulateRequest) -> Self {
        Self::new(ClientRequest::encapsulate(request))
    }

    /// Creates a batch item for one typed KMIP 3.0 Decapsulate request.
    #[must_use]
    pub fn decapsulate(request: DecapsulateRequest) -> Self {
        Self::new(ClientRequest::decapsulate(request))
    }

    /// Creates a Query batch item only when its payload fits the supplied codec limits.
    ///
    /// The client validates the complete Request Message before encoding or sending it.
    ///
    /// # Errors
    ///
    /// Returns a payload-free resource-limit error when the Query payload exceeds
    /// the configured element or message-byte budget, or its request depth exceeds
    /// the configured structure-depth limit.
    pub fn query_with_limits(
        request: QueryRequest,
        limits: &CodecLimits,
    ) -> Result<Self, ProtocolError> {
        if request.functions().is_empty() {
            return Err(protocol_error(ProtocolErrorKind::InvalidInput));
        }
        let (elements, encoded_bytes) = estimate_query_request_limits(&request)?;
        let required_depth = if request.object_groups().is_some() {
            QUERY_REQUEST_WITH_OBJECT_GROUPS_STRUCTURE_DEPTH
        } else {
            QUERY_REQUEST_STRUCTURE_DEPTH
        };
        if elements > limits.max_elements()
            || encoded_bytes > limits.max_message_bytes()
            || required_depth > limits.max_structure_depth()
        {
            return Err(protocol_error(ProtocolErrorKind::ResourceLimit));
        }
        Ok(Self::query(request))
    }

    /// Creates a batch item for one locally validated KMIP 2.1 Register request.
    ///
    /// # Errors
    ///
    /// Returns the payload-free validation error when the request's object or
    /// selected Opaque Object context does not satisfy the local Register
    /// requirements.
    pub fn register(request: RegisterRequest) -> Result<Self, ProtocolError> {
        request.validate_local_shape()?;
        Ok(Self::new(ClientRequest::Register(request)))
    }

    /// Creates a batch item from an admitted typed request.
    #[must_use]
    pub const fn new(request: ClientRequest) -> Self {
        Self {
            request,
            unique_batch_item_id: None,
            message_extensions: Vec::new(),
            ephemeral: None,
            kmip30_group_compatibility: Kmip30GroupCompatibility::Standard,
        }
    }

    /// Configures KMIP 3.0 group compatibility for legacy `Object Group` fields
    /// in `Object Groups` (`0x0042_0166`) structures.
    #[must_use]
    pub const fn with_kmip30_group_compatibility(
        mut self,
        compatibility: Kmip30GroupCompatibility,
    ) -> Self {
        self.kmip30_group_compatibility = compatibility;
        self
    }

    /// Returns the KMIP 3.0 legacy `Object Group` compatibility mode selected for this item.
    #[must_use]
    pub const fn kmip30_group_compatibility(&self) -> Kmip30GroupCompatibility {
        self.kmip30_group_compatibility
    }

    /// Sets the Request Batch Item Ephemeral field.
    ///
    /// KMIP 3.0 (§8.1.3) encodes it as the Ephemeral Enumeration. KMIP 2.x
    /// (§8.3) only has a Boolean meaning "do not return Data", so only
    /// [`kmipkit_protocol::EphemeralMode::Data`] is accepted there; other
    /// modes are rejected when the batch is encoded.
    #[must_use]
    pub const fn with_ephemeral(mut self, mode: kmipkit_protocol::EphemeralMode) -> Self {
        self.ephemeral = Some(mode);
        self
    }

    /// Returns the Ephemeral mode selected for this item, if any.
    #[must_use]
    pub const fn ephemeral(&self) -> Option<kmipkit_protocol::EphemeralMode> {
        self.ephemeral
    }

    /// Sets this item's Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: Vec<u8>) -> Self {
        self.unique_batch_item_id = Some(id);
        self
    }

    /// Appends one schema-validated Message Extension with explicit criticality.
    ///
    /// Repeated calls preserve the order in which extensions are attached.
    #[must_use]
    pub fn with_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.message_extensions.push(extension);
        self
    }

    /// Returns the number of attached Message Extensions.
    #[must_use]
    pub fn extension_count(&self) -> usize {
        self.message_extensions.len()
    }

    /// Returns a copy of the registered identity at `index`, if present.
    #[must_use]
    pub fn extension_identity_at(&self, index: usize) -> Option<ExtensionIdentity> {
        self.message_extensions
            .get(index)
            .map(ClientRequestMessageExtension::identity)
    }

    /// Returns the explicit Criticality Indicator at `index`, if present.
    #[must_use]
    pub fn extension_criticality_indicator_at(&self, index: usize) -> Option<bool> {
        self.message_extensions
            .get(index)
            .map(ClientRequestMessageExtension::criticality_indicator)
    }

    /// Returns the typed operation request.
    #[must_use]
    pub const fn request(&self) -> &ClientRequest {
        &self.request
    }

    /// Returns the KMIP 2.1 Operation Enumeration for this request.
    #[must_use]
    pub const fn operation(&self) -> u32 {
        self.request.operation()
    }

    /// Lends the optional Unique Batch Item ID.
    #[must_use]
    pub fn unique_batch_item_id(&self) -> Option<&[u8]> {
        self.unique_batch_item_id.as_deref()
    }
}

impl fmt::Debug for ClientBatchItem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientBatchItem")
            .field("request", &self.request)
            .field("unique_batch_item_id", &self.unique_batch_item_id.is_some())
            .field("message_extension_count", &self.message_extensions.len())
            .field("ephemeral", &self.ephemeral)
            .finish()
    }
}

/// A typed ordered request batch with common client-selected message options.
pub struct ClientBatch {
    items: Vec<ClientBatchItem>,
    authentication: Option<Authentication>,
    request_time_stamp: Option<i64>,
    batch_order_option: Option<bool>,
    batch_error_continuation_values: Vec<u32>,
    asynchronous_indicator: Option<u32>,
    client_correlation_value: Option<String>,
    protocol_version: Option<ProtocolVersion>,
    maximum_response_size: Option<i32>,
    server_correlation_value: Option<String>,
    attestation_capable_indicator: Option<bool>,
    attestation_types: Vec<u32>,
}

impl ClientBatch {
    /// Creates an empty typed batch for incremental construction.
    #[must_use]
    pub fn empty() -> Self {
        Self::from_items(std::iter::empty())
    }

    /// Creates a batch with one typed request item.
    #[must_use]
    pub fn new(item: ClientBatchItem) -> Self {
        Self {
            items: vec![item],
            authentication: None,
            request_time_stamp: None,
            batch_order_option: None,
            batch_error_continuation_values: Vec::new(),
            asynchronous_indicator: None,
            client_correlation_value: None,
            protocol_version: None,
            maximum_response_size: None,
            server_correlation_value: None,
            attestation_capable_indicator: None,
            attestation_types: Vec::new(),
        }
    }

    /// Creates a batch from an ordered iterator of typed request items.
    #[must_use]
    pub fn from_items(items: impl IntoIterator<Item = ClientBatchItem>) -> Self {
        Self {
            items: items.into_iter().collect(),
            authentication: None,
            request_time_stamp: None,
            batch_order_option: None,
            batch_error_continuation_values: Vec::new(),
            asynchronous_indicator: None,
            client_correlation_value: None,
            protocol_version: None,
            maximum_response_size: None,
            server_correlation_value: None,
            attestation_capable_indicator: None,
            attestation_types: Vec::new(),
        }
    }

    /// Sets the optional protocol version override for this batch.
    #[must_use]
    pub const fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.protocol_version = Some(version);
        self
    }

    /// Forces the protocol version override for this batch (alias for [`Self::with_protocol_version`]).
    #[must_use]
    pub const fn force_kmip_version(self, version: ProtocolVersion) -> Self {
        self.with_protocol_version(version)
    }

    /// Returns this batch's protocol version override, or `None` to inherit the client default.
    #[must_use]
    pub const fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.protocol_version
    }

    /// Appends a typed request item in execution order.
    pub fn push(&mut self, item: ClientBatchItem) {
        self.items.push(item);
    }

    /// Sets optional Authentication for this Request Message.
    ///
    /// The same owned Authentication applies to every item in the batch. It
    /// is encoded once in Request Header and is never retained in the client
    /// configuration.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.authentication = Some(authentication);
        self
    }

    /// Sets the optional caller-supplied Request Header Time Stamp.
    ///
    /// The exact Date-Time value is emitted when present. No clock or
    /// countdown-derived value is generated by this API.
    #[must_use]
    pub const fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.request_time_stamp = Some(time_stamp);
        self
    }

    /// Sets the optional Batch Order Option.
    #[must_use]
    pub const fn with_batch_order_option(mut self, value: bool) -> Self {
        self.batch_order_option = Some(value);
        self
    }

    /// Adds a Batch Error Continuation Option value.
    ///
    /// Calling this method more than once is rejected by [`Client::execute`]
    /// as a repeated singleton header field.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.batch_error_continuation_values.push(value);
        self
    }

    /// Sets the optional Asynchronous Indicator raw Enumeration value.
    #[must_use]
    pub const fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the optional Client Correlation Value.
    ///
    /// It remains independent of every Unique Batch Item ID and is never used
    /// to associate response items.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.client_correlation_value = Some(value);
        self
    }

    /// Sets the Request Header Maximum Response Size (§8.2 / §8.1.2).
    ///
    /// When absent, the client still declares its decode limit for batches
    /// that contain Create Split Key.
    #[must_use]
    pub const fn with_maximum_response_size(mut self, value: i32) -> Self {
        self.maximum_response_size = Some(value);
        self
    }

    /// Sets the optional Server Correlation Value.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.server_correlation_value = Some(value);
        self
    }

    /// Sets the Attestation Capable Indicator. `None` keeps the default of
    /// sending `true`; use `Some(false)` to declare no attestation support.
    #[must_use]
    pub const fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.attestation_capable_indicator = value;
        self
    }

    /// Appends one raw Attestation Type Enumeration value (may be repeated).
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.attestation_types.push(value);
        self
    }

    /// Returns the typed batch items in caller order.
    #[must_use]
    pub fn items(&self) -> &[ClientBatchItem] {
        &self.items
    }

    /// Returns the optional Request Header Time Stamp exactly as supplied.
    #[must_use]
    pub const fn request_time_stamp(&self) -> Option<i64> {
        self.request_time_stamp
    }
}

impl fmt::Debug for ClientBatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientBatch")
            .field("item_count", &self.items.len())
            .field("authentication", &self.authentication.is_some())
            .field("request_time_stamp", &self.request_time_stamp.is_some())
            .field("batch_order_option", &self.batch_order_option)
            .field(
                "batch_error_continuation_option_count",
                &self.batch_error_continuation_values.len(),
            )
            .field("asynchronous_indicator", &self.asynchronous_indicator)
            .field(
                "client_correlation_value",
                &self.client_correlation_value.is_some(),
            )
            .field("protocol_version", &self.protocol_version)
            .field("maximum_response_size", &self.maximum_response_size)
            .field(
                "server_correlation_value",
                &self.server_correlation_value.is_some(),
            )
            .field(
                "attestation_capable_indicator",
                &self.attestation_capable_indicator,
            )
            .field("attestation_types", &self.attestation_types)
            .finish()
    }
}

impl fmt::Display for ClientBatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ClientBatch ({} items)", self.items.len())
    }
}

/// An opaque preserved Message Extension accepted by the client's recognition
/// and criticality policy.
pub struct ClientMessageExtension {
    structure: Structure,
}

impl ClientMessageExtension {
    /// Lends the preserved extension Structure for explicit inspection.
    pub fn with_ttlv<R>(&self, callback: impl for<'a> FnOnce(StructureView<'a>) -> R) -> R {
        callback(self.structure.view())
    }
}

impl fmt::Debug for ClientMessageExtension {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientMessageExtension([REDACTED])")
    }
}

enum PendingResponse {
    DiscoverVersions(DiscoverVersionsResponse),
    DelegatedLogin(DelegatedLoginResponse),
    Login(LoginResponse),
    Logout(LogoutResponse),
    Certify(CertifyResponse),
    Check(CheckResponse),
    ObtainLease(ObtainLeaseResponse),
    Recertify(RecertifyResponse),
    Rekey(RekeyResponse),
    RekeyKeyPair(RekeyKeyPairResponse),
    ReProvision(ReProvisionResponse),
    Register(RegisterResponse),
    Revoke(RevokeResponse),
    Encrypt(EncryptResponse),
    Decrypt(DecryptResponse),
    DeriveKey(DeriveKeyResponse),
    Export(ExportResponse),
    Import(ImportResponse),
    JoinSplitKey(JoinSplitKeyResponse),
    Hash(HashResponse),
    Mac(MacResponse),
    MacVerify(MacVerifyResponse),
    Sign(SignResponse),
    SignatureVerify(SignatureVerifyResponse),
    Activate(ActivateResponse),
    Archive(ArchiveResponse),
    Destroy(DestroyResponse),
    Recover(RecoverResponse),
    Get(GetResponse),
    Locate(LocateResponse),
    Create(CreateResponse),
    CreateKeyPair(CreateKeyPairResponse),
    CreateSplitKey(CreateSplitKeyResponse),
    AddAttribute(AddAttributeResponse),
    AdjustAttribute(AdjustAttributeResponse),
    DeleteAttribute(DeleteAttributeResponse),
    ModifyAttribute(ModifyAttributeResponse),
    SetAttribute(SetAttributeResponse),
    GetAttributes(GetAttributesResponse),
    GetAttributeList(GetAttributeListResponse),
    Ping(PingResponse),
    Interop(InteropResponse),
    Log(LogResponse),
    Validate(ValidateResponse),
    /// The typed PKCS#11 result.
    Pkcs11(Pkcs11Response),
    GetConstraints(GetConstraintsResponse),
    SetConstraints(SetConstraintsResponse),
    SetDefaults(SetDefaultsResponse),
    GetUsageAllocation(GetUsageAllocationResponse),
    RngRetrieve(RngRetrieveResponse),
    RngSeed(RngSeedResponse),
    Query(QueryResponse),
    SetEndpointRole(SetEndpointRoleResponse),
    Async(KmipOperationResult),
    Kmip30(Kmip30OperationResponse),
}

impl PendingResponse {
    const fn view(&self) -> ClientResponseView<'_> {
        let response = match self {
            Self::DiscoverVersions(response) => ClientResponseRef::DiscoverVersions(response),
            Self::DelegatedLogin(response) => ClientResponseRef::DelegatedLogin(response),
            Self::Login(response) => ClientResponseRef::Login(response),
            Self::Logout(response) => ClientResponseRef::Logout(response),
            Self::Certify(response) => ClientResponseRef::Certify(response),
            Self::Check(response) => ClientResponseRef::Check(response),
            Self::ObtainLease(response) => ClientResponseRef::ObtainLease(response),
            Self::Recertify(response) => ClientResponseRef::Recertify(response),
            Self::Rekey(response) => ClientResponseRef::Rekey(response),
            Self::RekeyKeyPair(response) => ClientResponseRef::RekeyKeyPair(response),
            Self::ReProvision(response) => ClientResponseRef::ReProvision(response),
            Self::Register(response) => ClientResponseRef::Register(response),
            Self::Revoke(response) => ClientResponseRef::Revoke(response),
            Self::Encrypt(response) => ClientResponseRef::Encrypt(response),
            Self::Decrypt(response) => ClientResponseRef::Decrypt(response),
            Self::DeriveKey(response) => ClientResponseRef::DeriveKey(response),
            Self::Export(response) => ClientResponseRef::Export(response),
            Self::Import(response) => ClientResponseRef::Import(response),
            Self::JoinSplitKey(response) => ClientResponseRef::JoinSplitKey(response),
            Self::Hash(response) => ClientResponseRef::Hash(response),
            Self::Mac(response) => ClientResponseRef::Mac(response),
            Self::MacVerify(response) => ClientResponseRef::MacVerify(response),
            Self::Sign(response) => ClientResponseRef::Sign(response),
            Self::SignatureVerify(response) => ClientResponseRef::SignatureVerify(response),
            Self::Activate(response) => ClientResponseRef::Activate(response),
            Self::Archive(response) => ClientResponseRef::Archive(response),
            Self::Destroy(response) => ClientResponseRef::Destroy(response),
            Self::Recover(response) => ClientResponseRef::Recover(response),
            Self::Get(response) => ClientResponseRef::Get(response),
            Self::Locate(response) => ClientResponseRef::Locate(response),
            Self::Create(response) => ClientResponseRef::Create(response),
            Self::CreateKeyPair(response) => ClientResponseRef::CreateKeyPair(response),
            Self::CreateSplitKey(response) => ClientResponseRef::CreateSplitKey(response),
            Self::AddAttribute(response) => ClientResponseRef::AddAttribute(response),
            Self::AdjustAttribute(response) => ClientResponseRef::AdjustAttribute(response),
            Self::DeleteAttribute(response) => ClientResponseRef::DeleteAttribute(response),
            Self::ModifyAttribute(response) => ClientResponseRef::ModifyAttribute(response),
            Self::SetAttribute(response) => ClientResponseRef::SetAttribute(response),
            Self::GetAttributes(response) => ClientResponseRef::GetAttributes(response),
            Self::GetAttributeList(response) => ClientResponseRef::GetAttributeList(response),
            Self::Ping(response) => ClientResponseRef::Ping(response),
            Self::Interop(response) => ClientResponseRef::Interop(response),
            Self::Log(response) => ClientResponseRef::Log(response),
            Self::Validate(response) => ClientResponseRef::Validate(response),
            Self::Pkcs11(response) => ClientResponseRef::Pkcs11(response),
            Self::GetConstraints(response) => ClientResponseRef::GetConstraints(response),
            Self::SetConstraints(response) => ClientResponseRef::SetConstraints(response),
            Self::SetDefaults(response) => ClientResponseRef::SetDefaults(response),
            Self::GetUsageAllocation(response) => ClientResponseRef::GetUsageAllocation(response),
            Self::RngRetrieve(response) => ClientResponseRef::RngRetrieve(response),
            Self::RngSeed(response) => ClientResponseRef::RngSeed(response),
            Self::Query(response) => ClientResponseRef::Query(response),
            Self::SetEndpointRole(response) => ClientResponseRef::SetEndpointRole(response),
            Self::Async(result) => ClientResponseRef::AsyncResult(result),
            Self::Kmip30(response) => ClientResponseRef::Kmip30(response),
        };
        ClientResponseView { response }
    }
}

fn read_response_error<E: Error + 'static>(error: E) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        error,
    )
}

struct ResponseValidationError {
    error: ProtocolError,
    response_ttlv: Option<ClientErrorResponseTtlv>,
}

fn read_operation_outcome<T, E>(
    operation: ClientOperation,
    item: ResponseBatchItemView<'_>,
    convert: impl FnOnce(ResponseBatchItemView<'_>) -> Result<T, E>,
    result_of: impl FnOnce(&T) -> &KmipOperationResult,
    into_pending_response: impl FnOnce(T) -> PendingResponse,
    into_completed_outcome: impl FnOnce(T) -> ClientBatchOutcome,
) -> Result<ClientBatchOutcome, ProtocolError>
where
    E: Error + 'static,
{
    let response = convert(item).map_err(read_response_error)?;
    let result = result_of(&response).clone();
    if result.status().raw() == RESULT_STATUS_PENDING {
        pending_outcome(operation, result, into_pending_response(response), item)
            .map(ClientBatchOutcome::Pending)
    } else {
        Ok(into_completed_outcome(response))
    }
}

fn read_pending_operation_outcome<T, E>(
    operation: ClientOperation,
    item: ResponseBatchItemView<'_>,
    convert_pending: impl FnOnce(ResponseBatchItemView<'_>) -> Result<T, E>,
    result_of: impl FnOnce(&T) -> &KmipOperationResult,
    into_pending_response: impl FnOnce(T) -> PendingResponse,
) -> Result<ClientBatchOutcome, ProtocolError>
where
    E: Error + 'static,
{
    let response = convert_pending(item).map_err(read_response_error)?;
    let result = result_of(&response).clone();
    pending_outcome(operation, result, into_pending_response(response), item)
        .map(ClientBatchOutcome::Pending)
}

fn read_crypto_operation_outcome<T, E>(
    operation: ClientOperation,
    item: ResponseBatchItemView<'_>,
    convert_pending: impl FnOnce(ResponseBatchItemView<'_>) -> Result<T, E>,
    convert_completed: impl FnOnce(ResponseBatchItemView<'_>) -> Result<T, E>,
    result_of: impl FnOnce(&T) -> &KmipOperationResult,
    into_pending_response: impl FnOnce(T) -> PendingResponse,
    into_completed_outcome: impl FnOnce(T) -> ClientBatchOutcome,
) -> Result<ClientBatchOutcome, ProtocolError>
where
    E: Error + 'static,
{
    if item.result_status() == Some(ResultStatus::from_raw(RESULT_STATUS_PENDING)) {
        read_pending_operation_outcome(
            operation,
            item,
            convert_pending,
            result_of,
            into_pending_response,
        )
    } else {
        read_operation_outcome(
            operation,
            item,
            convert_completed,
            result_of,
            into_pending_response,
            into_completed_outcome,
        )
    }
}

impl fmt::Debug for PendingResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("PendingResponse")
            .field(&self.view())
            .finish()
    }
}

/// A Pending result for one typed operation and its opaque correlation capability.
///
/// The correlation bytes are available only through the borrowed accessor and
/// remain in zeroizing-owned storage for this value's lifetime.
///
/// The owner is not directly accessible from downstream crates:
///
/// ```compile_fail
/// use kmipkit_client::PendingOutcome;
///
/// fn copy_owner(pending: &PendingOutcome) -> &[u8] {
///     pending.asynchronous_correlation_value
/// }
/// ```
pub struct PendingOutcome {
    operation: ClientOperation,
    result: KmipOperationResult,
    response: PendingResponse,
    asynchronous_correlation_value: Zeroizing<Vec<u8>>,
}

impl PendingOutcome {
    /// Returns the operation that reported Pending.
    #[must_use]
    pub const fn operation(&self) -> ClientOperation {
        self.operation
    }

    /// Returns the exact KMIP result reported by the server.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        &self.result
    }

    /// Returns a borrowed view of the original operation's typed response.
    #[must_use]
    pub const fn response(&self) -> ClientResponseView<'_> {
        self.response.view()
    }

    /// Lends the exact opaque Asynchronous Correlation Value.
    #[must_use]
    pub fn asynchronous_correlation_value(&self) -> &[u8] {
        self.asynchronous_correlation_value.as_slice()
    }
}

impl fmt::Debug for PendingOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingOutcome")
            .field("operation", &self.operation)
            .field("result", &self.result)
            .field("asynchronous_correlation_value", &"[REDACTED]")
            // The typed response may contain caller-sensitive attribute data.
            .finish_non_exhaustive()
    }
}

/// Identifies a client-initiated asynchronous operation handled by one
/// `Client::execute_*` call.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientOperation {
    /// Discover Versions.
    DiscoverVersions,
    /// Delegated Login.
    DelegatedLogin,
    /// Login.
    Login,
    /// Logout.
    Logout,
    /// Activate.
    Activate,
    /// Certify.
    Certify,
    /// Check.
    Check,
    /// Obtain Lease.
    ObtainLease,
    /// Re-certify.
    Recertify,
    /// Re-key.
    Rekey,
    /// Re-key Key Pair.
    RekeyKeyPair,
    /// Re-Provision.
    ReProvision,
    /// Register.
    Register,
    /// Revoke.
    Revoke,
    /// Archive.
    Archive,
    /// Destroy.
    Destroy,
    /// Recover.
    Recover,
    /// Get.
    Get,
    /// Locate.
    Locate,
    /// Create.
    Create,
    /// Create Key Pair.
    CreateKeyPair,
    /// Create Split Key.
    CreateSplitKey,
    /// Add Attribute.
    AddAttribute,
    /// Adjust Attribute.
    AdjustAttribute,
    /// Delete Attribute.
    DeleteAttribute,
    /// Modify Attribute.
    ModifyAttribute,
    /// Set Attribute.
    SetAttribute,
    /// Get Attributes.
    GetAttributes,
    /// Get Attribute List.
    GetAttributeList,
    /// Ping one server connection and observe its KMIP response.
    Ping,
    /// Interop diagnostic operation.
    Interop,
    /// Log a caller-selected message on the server.
    Log,
    /// Validate one supplied certificate chain on the server.
    Validate,
    /// Forward one caller-selected PKCS#11 function to the server.
    Pkcs11,
    /// Read the server's Constraints Structure.
    GetConstraints,
    /// Configure the server's Constraints Structure.
    SetConstraints,
    /// Configure the server's Object Defaults.
    SetDefaults,
    /// Allocate Usage Limits Units for a managed object.
    GetUsageAllocation,
    /// Query one server for explicitly requested protocol information.
    Query,
    /// Retrieve random data from the KMIP server.
    RngRetrieve,
    /// Seed random data into the KMIP server.
    RngSeed,
    /// Encrypt data with the explicitly selected server-side object.
    Encrypt,
    /// Decrypt data with the explicitly selected server-side object.
    Decrypt,
    /// Derive key material on the KMIP server using caller-selected parameters.
    DeriveKey,
    /// Export an object using caller-selected format and wrapping options.
    Export,
    /// Import caller-provided object material and attributes to the KMIP server.
    Import,
    /// Combine caller-identified Split Keys on the KMIP server.
    JoinSplitKey,
    /// Hash data through the selected server-side operation.
    Hash,
    /// Calculate a MAC through the selected server-side object.
    Mac,
    /// Verify a MAC through the selected server-side object.
    MacVerify,
    /// Sign data through the selected server-side object.
    Sign,
    /// Verify a signature through the selected server-side object.
    SignatureVerify,
    /// Poll one previously Pending operation.
    Poll,
    /// Cancel one previously Pending operation.
    Cancel,
    /// Request processing-mode change for one Pending operation.
    Process,
    /// Query outstanding asynchronous requests with a generic response.
    QueryAsyncRequests,
    /// Set Endpoint Role (§6.1.54).
    SetEndpointRole,
    /// Notify (S2C §6.2.2).
    Notify,
    /// Put (S2C §6.2.3).
    Put,
    /// Create Group (KMIP 3.0 §11.37, Table 584).
    CreateGroup,
    /// Obliterate (KMIP 3.0 §11.37, Table 584).
    Obliterate,
    /// Create User (KMIP 3.0 §11.37, Table 584).
    CreateUser,
    /// Create Credential (KMIP 3.0 §11.37, Table 584).
    CreateCredential,
    /// Deactivate (KMIP 3.0 §11.37, Table 584).
    Deactivate,
    /// Encapsulate (KMIP 3.0 §11.37, Table 584).
    Encapsulate,
    /// Decapsulate (KMIP 3.0 §11.37, Table 584).
    Decapsulate,
}

impl ClientOperation {
    fn from_raw(raw: u32) -> Option<Self> {
        const OPERATIONS: &[ClientOperation] = &[
            ClientOperation::Activate,
            ClientOperation::AddAttribute,
            ClientOperation::AdjustAttribute,
            ClientOperation::Archive,
            ClientOperation::Cancel,
            ClientOperation::Certify,
            ClientOperation::Check,
            ClientOperation::Create,
            ClientOperation::CreateKeyPair,
            ClientOperation::CreateSplitKey,
            ClientOperation::Decrypt,
            ClientOperation::DeleteAttribute,
            ClientOperation::DeriveKey,
            ClientOperation::Destroy,
            ClientOperation::DiscoverVersions,
            ClientOperation::Encrypt,
            ClientOperation::Export,
            ClientOperation::Get,
            ClientOperation::GetAttributeList,
            ClientOperation::GetAttributes,
            ClientOperation::GetConstraints,
            ClientOperation::GetUsageAllocation,
            ClientOperation::Hash,
            ClientOperation::Import,
            ClientOperation::Interop,
            ClientOperation::JoinSplitKey,
            ClientOperation::Log,
            ClientOperation::Login,
            ClientOperation::Logout,
            ClientOperation::Locate,
            ClientOperation::Mac,
            ClientOperation::MacVerify,
            ClientOperation::ModifyAttribute,
            ClientOperation::ObtainLease,
            ClientOperation::Pkcs11,
            ClientOperation::Ping,
            ClientOperation::Poll,
            ClientOperation::Process,
            ClientOperation::Query,
            ClientOperation::QueryAsyncRequests,
            ClientOperation::Recertify,
            ClientOperation::Recover,
            ClientOperation::Register,
            ClientOperation::Rekey,
            ClientOperation::RekeyKeyPair,
            ClientOperation::ReProvision,
            ClientOperation::Revoke,
            ClientOperation::RngRetrieve,
            ClientOperation::RngSeed,
            ClientOperation::SetAttribute,
            ClientOperation::SetConstraints,
            ClientOperation::SetDefaults,
            ClientOperation::Sign,
            ClientOperation::SignatureVerify,
            ClientOperation::Validate,
            ClientOperation::DelegatedLogin,
            ClientOperation::SetEndpointRole,
            ClientOperation::Notify,
            ClientOperation::Put,
            ClientOperation::CreateGroup,
            ClientOperation::Obliterate,
            ClientOperation::CreateUser,
            ClientOperation::CreateCredential,
            ClientOperation::Deactivate,
            ClientOperation::Encapsulate,
            ClientOperation::Decapsulate,
        ];
        OPERATIONS
            .iter()
            .copied()
            .find(|operation| operation.raw() == raw)
    }

    /// Returns the operation enumeration assigned by the selected KMIP version.
    ///
    /// Operations shared by KMIP 2.0 and 2.1 use §11.36, Table 470. The seven
    /// KMIP 3.0 operations use §11.37, Table 584 and are rejected before send
    /// unless the effective protocol version supports them.
    #[must_use]
    pub const fn raw(self) -> u32 {
        match self {
            Self::Activate => 0x12,
            Self::AddAttribute => 0x0d,
            Self::AdjustAttribute => 0x30,
            Self::Archive => 0x15,
            Self::Cancel => 0x19,
            Self::Certify => 0x06,
            Self::Check => 0x09,
            Self::Create => 0x01,
            Self::CreateKeyPair => 0x02,
            Self::CreateSplitKey => 0x28,
            Self::Decrypt => 0x20,
            Self::DeleteAttribute => 0x0f,
            Self::DeriveKey => 0x05,
            Self::Destroy => 0x14,
            Self::DiscoverVersions => 0x1e,
            Self::Encrypt => 0x1f,
            Self::Export => 0x2b,
            Self::Get => 0x0a,
            Self::GetAttributeList => 0x0c,
            Self::GetAttributes => 0x0b,
            Self::GetConstraints => 0x38,
            Self::GetUsageAllocation => 0x11,
            Self::Hash => 0x27,
            Self::Import => 0x2a,
            Self::Interop => 0x34,
            Self::JoinSplitKey => 0x29,
            Self::Log => 0x2c,
            Self::Login => 0x2d,
            Self::Logout => 0x2e,
            Self::Locate => 0x08,
            Self::Mac => 0x23,
            Self::MacVerify => 0x24,
            Self::ModifyAttribute => 0x0e,
            Self::ObtainLease => 0x10,
            Self::Pkcs11 => 0x33,
            Self::Ping => 0x3b,
            Self::Poll => 0x1a,
            Self::Process => 0x3a,
            Self::Query => 0x18,
            Self::QueryAsyncRequests => 0x39,
            Self::Recertify => 0x07,
            Self::Recover => 0x16,
            Self::Register => 0x03,
            Self::Rekey => 0x04,
            Self::RekeyKeyPair => 0x1d,
            Self::ReProvision => 0x35,
            Self::Revoke => 0x13,
            Self::RngRetrieve => 0x25,
            Self::RngSeed => 0x26,
            Self::SetAttribute => 0x31,
            Self::SetConstraints => 0x37,
            Self::SetDefaults => 0x36,
            Self::Sign => 0x21,
            Self::SignatureVerify => 0x22,
            Self::Validate => 0x17,
            Self::DelegatedLogin => 0x2f,
            Self::SetEndpointRole => 0x32,
            Self::Notify => 0x1b,
            Self::Put => 0x1c,
            Self::CreateGroup => CREATE_GROUP_OPERATION,
            Self::Obliterate => OBLITERATE_OPERATION,
            Self::CreateUser => CREATE_USER_OPERATION,
            Self::CreateCredential => CREATE_CREDENTIAL_OPERATION,
            Self::Deactivate => DEACTIVATE_OPERATION,
            Self::Encapsulate => ENCAPSULATE_OPERATION,
            Self::Decapsulate => DECAPSULATE_OPERATION,
        }
    }
}

/// A completed or Pending asynchronous operation response owned by the client.
///
/// Correlation values stay inside the zeroizing generic response tree and are
/// never copied into an ordinary client-owned buffer. Accepted Message
/// Extensions are available as opaque generic values through [`Self::extensions`].
pub struct ClientOperationOutcome {
    operation: ClientOperation,
    result: kmipkit_protocol::KmipOperationResult,
    response: ResponseMessage,
    wire_response: kmipkit_transport::TransportResponse,
    cancellation_result: Option<CancellationResult>,
    extensions: Vec<ClientMessageExtension>,
}

impl ClientOperationOutcome {
    /// Lends the exact response message bytes, including all batch items.
    ///
    /// The bytes are sensitive and stay in zeroizing storage for the lifetime
    /// of the response. The callback owns any copies it makes.
    pub fn with_raw_response_bytes<R>(&self, callback: impl for<'a> FnOnce(&'a [u8]) -> R) -> R {
        callback(self.wire_response.as_bytes())
    }

    /// Returns the operation that produced this outcome.
    #[must_use]
    pub const fn operation(&self) -> ClientOperation {
        self.operation
    }

    /// Returns the exact operation result, including unknown status values.
    #[must_use]
    pub const fn result(&self) -> &kmipkit_protocol::KmipOperationResult {
        &self.result
    }

    /// Returns the accepted Message Extensions preserved from this response.
    ///
    /// Recognized critical extensions and non-critical extensions are
    /// preserved. An unrecognized critical extension causes execution to fail
    /// before an outcome is returned.
    #[must_use]
    pub fn extensions(&self) -> &[ClientMessageExtension] {
        &self.extensions
    }

    /// Returns whether the server reported Operation Pending.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        self.result.status().raw() == RESULT_STATUS_PENDING
    }

    /// Lends a top-level Asynchronous Correlation Value to a callback.
    pub fn with_asynchronous_correlation_value<R>(
        &self,
        callback: impl for<'a> FnOnce(&'a [u8]) -> R,
    ) -> Option<R> {
        self.response
            .batch_items()
            .next()?
            .with_asynchronous_correlation_value(callback)
    }

    /// Lends the Cancel response's echoed Asynchronous Correlation Value to a
    /// callback when the successful response contains it.
    pub fn with_cancel_echo<R>(&self, callback: impl for<'a> FnOnce(&'a [u8]) -> R) -> Option<R> {
        if self.operation != ClientOperation::Cancel || self.cancellation_result.is_none() {
            return None;
        }
        self.response
            .batch_items()
            .next()?
            .with_response_payload(|payload| {
                payload
                    .children()
                    .iter()
                    .find(|field| field.tag().raw() == ASYNCHRONOUS_CORRELATION_VALUE)
                    .and_then(|field| {
                        field.with_value(|value| match value {
                            ValueView::ByteString(bytes) => Some(callback(bytes)),
                            _ => None,
                        })
                    })
            })
            .flatten()
    }

    /// Returns the known or preserved raw Cancellation Result on Cancel success.
    #[must_use]
    pub const fn cancellation_result(&self) -> Option<CancellationResult> {
        self.cancellation_result
    }

    /// Lends the generic Response Payload to a callback.
    pub fn with_response_payload<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Option<R> {
        self.response
            .batch_items()
            .next()?
            .with_response_payload(callback)
    }

    /// Borrows the decoded ordered Response Payload, when one is present.
    ///
    /// The view is tied to this outcome and does not reproduce discarded TTLV
    /// padding or expose raw network bytes.
    #[must_use]
    pub fn raw(&self) -> Option<StructureView<'_>> {
        self.response.batch_items().next()?.raw()
    }

    /// Returns the typed Cancel response when this outcome is Cancel.
    #[must_use]
    pub fn cancel_response(&self) -> Option<CancelResponse<'_>> {
        if self.operation != ClientOperation::Cancel {
            return None;
        }
        CancelResponse::try_from_response_item(self.response.batch_items().next()?).ok()
    }

    /// Returns the typed Poll response when this outcome is Poll.
    #[must_use]
    pub fn poll_response(&self) -> Option<PollResponse<'_>> {
        if self.operation != ClientOperation::Poll {
            return None;
        }
        PollResponse::try_from_polled_operation_item(self.response.batch_items().next()?).ok()
    }

    /// Returns the typed Process response when this outcome is Process.
    #[must_use]
    pub fn process_response(&self) -> Option<ProcessResponse<'_>> {
        if self.operation != ClientOperation::Process {
            return None;
        }
        ProcessResponse::try_from_response_item(self.response.batch_items().next()?).ok()
    }

    /// Returns the typed Query Asynchronous Requests response when this outcome
    /// is Query Asynchronous Requests. Its payload remains generic while the
    /// Table 286 discrepancy is unresolved.
    #[must_use]
    pub fn query_async_requests_response(&self) -> Option<QueryAsyncRequestsResponse<'_>> {
        if self.operation != ClientOperation::QueryAsyncRequests {
            return None;
        }
        QueryAsyncRequestsResponse::try_from_response_item(self.response.batch_items().next()?).ok()
    }
}

impl fmt::Debug for ClientOperationOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientOperationOutcome")
            .field("operation", &self.operation)
            .field("result", &self.result)
            .field("cancellation_result", &self.cancellation_result)
            .field(
                "has_response_payload",
                &self.with_response_payload(|_| ()).is_some(),
            )
            .field("correlation", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum ClientResponseRef<'a> {
    DiscoverVersions(&'a DiscoverVersionsResponse),
    DelegatedLogin(&'a DelegatedLoginResponse),
    Login(&'a LoginResponse),
    Logout(&'a LogoutResponse),
    Certify(&'a CertifyResponse),
    Check(&'a CheckResponse),
    ObtainLease(&'a ObtainLeaseResponse),
    Recertify(&'a RecertifyResponse),
    Rekey(&'a RekeyResponse),
    RekeyKeyPair(&'a RekeyKeyPairResponse),
    ReProvision(&'a ReProvisionResponse),
    Register(&'a RegisterResponse),
    Revoke(&'a RevokeResponse),
    Encrypt(&'a EncryptResponse),
    Decrypt(&'a DecryptResponse),
    DeriveKey(&'a DeriveKeyResponse),
    Export(&'a ExportResponse),
    Import(&'a ImportResponse),
    JoinSplitKey(&'a JoinSplitKeyResponse),
    Hash(&'a HashResponse),
    Mac(&'a MacResponse),
    MacVerify(&'a MacVerifyResponse),
    Sign(&'a SignResponse),
    SignatureVerify(&'a SignatureVerifyResponse),
    Activate(&'a ActivateResponse),
    Archive(&'a ArchiveResponse),
    Destroy(&'a DestroyResponse),
    Recover(&'a RecoverResponse),
    Get(&'a GetResponse),
    Locate(&'a LocateResponse),
    Create(&'a CreateResponse),
    CreateKeyPair(&'a CreateKeyPairResponse),
    CreateSplitKey(&'a CreateSplitKeyResponse),
    AddAttribute(&'a AddAttributeResponse),
    AdjustAttribute(&'a AdjustAttributeResponse),
    DeleteAttribute(&'a DeleteAttributeResponse),
    ModifyAttribute(&'a ModifyAttributeResponse),
    SetAttribute(&'a SetAttributeResponse),
    GetAttributes(&'a GetAttributesResponse),
    GetAttributeList(&'a GetAttributeListResponse),
    Ping(&'a PingResponse),
    Interop(&'a InteropResponse),
    Log(&'a LogResponse),
    Validate(&'a ValidateResponse),
    /// A borrowed PKCS#11 result.
    Pkcs11(&'a Pkcs11Response),
    GetConstraints(&'a GetConstraintsResponse),
    SetConstraints(&'a SetConstraintsResponse),
    SetDefaults(&'a SetDefaultsResponse),
    GetUsageAllocation(&'a GetUsageAllocationResponse),
    RngRetrieve(&'a RngRetrieveResponse),
    RngSeed(&'a RngSeedResponse),
    Query(&'a QueryResponse),
    SetEndpointRole(&'a SetEndpointRoleResponse),
    AsyncResult(&'a KmipOperationResult),
    Kmip30(&'a Kmip30OperationResponse),
}

/// A borrowed view of one typed response in a [`ClientBatchOutcome`].
///
/// The operation result is available uniformly. Operation-specific response
/// data remains accessible through the corresponding typed accessor.
#[derive(Clone, Copy)]
pub struct ClientResponseView<'a> {
    response: ClientResponseRef<'a>,
}

impl<'a> ClientResponseView<'a> {
    const fn new(response: ClientResponseRef<'a>) -> Self {
        Self { response }
    }
}

impl<'a> ClientResponseView<'a> {
    /// Returns the complete KMIP status, reason, and optional Result Message.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        match self.response {
            ClientResponseRef::DiscoverVersions(response) => response.result(),
            ClientResponseRef::DelegatedLogin(response) => response.result(),
            ClientResponseRef::Login(response) => response.result(),
            ClientResponseRef::Logout(response) => response.result(),
            ClientResponseRef::Certify(response) => response.result(),
            ClientResponseRef::Check(response) => response.result(),
            ClientResponseRef::ObtainLease(response) => response.result(),
            ClientResponseRef::Recertify(response) => response.result(),
            ClientResponseRef::Rekey(response) => response.result(),
            ClientResponseRef::RekeyKeyPair(response) => response.result(),
            ClientResponseRef::ReProvision(response) => response.result(),
            ClientResponseRef::Register(response) => response.result(),
            ClientResponseRef::Revoke(response) => response.result(),
            ClientResponseRef::Encrypt(response) => response.result(),
            ClientResponseRef::Decrypt(response) => response.result(),
            ClientResponseRef::DeriveKey(response) => response.result(),
            ClientResponseRef::Export(response) => response.result(),
            ClientResponseRef::Import(response) => response.result(),
            ClientResponseRef::JoinSplitKey(response) => response.result(),
            ClientResponseRef::Hash(response) => response.result(),
            ClientResponseRef::Mac(response) => response.result(),
            ClientResponseRef::MacVerify(response) => response.result(),
            ClientResponseRef::Sign(response) => response.result(),
            ClientResponseRef::SignatureVerify(response) => response.result(),
            ClientResponseRef::Activate(response) => response.result(),
            ClientResponseRef::Archive(response) => response.result(),
            ClientResponseRef::Destroy(response) => response.result(),
            ClientResponseRef::Recover(response) => response.result(),
            ClientResponseRef::Get(response) => response.result(),
            ClientResponseRef::Locate(response) => response.result(),
            ClientResponseRef::Create(response) => response.result(),
            ClientResponseRef::CreateKeyPair(response) => response.result(),
            ClientResponseRef::CreateSplitKey(response) => response.result(),
            ClientResponseRef::AddAttribute(response) => response.result(),
            ClientResponseRef::AdjustAttribute(response) => response.result(),
            ClientResponseRef::DeleteAttribute(response) => response.result(),
            ClientResponseRef::ModifyAttribute(response) => response.result(),
            ClientResponseRef::SetAttribute(response) => response.result(),
            ClientResponseRef::GetAttributes(response) => response.result(),
            ClientResponseRef::GetAttributeList(response) => response.result(),
            ClientResponseRef::Ping(response) => response.result(),
            ClientResponseRef::Interop(response) => response.result(),
            ClientResponseRef::Log(response) => response.result(),
            ClientResponseRef::Validate(response) => response.result(),
            ClientResponseRef::Pkcs11(response) => response.result(),
            ClientResponseRef::GetConstraints(response) => response.result(),
            ClientResponseRef::SetConstraints(response) => response.result(),
            ClientResponseRef::SetDefaults(response) => response.result(),
            ClientResponseRef::GetUsageAllocation(response) => response.result(),
            ClientResponseRef::RngRetrieve(response) => response.result(),
            ClientResponseRef::RngSeed(response) => response.result(),
            ClientResponseRef::Query(response) => response.result(),
            ClientResponseRef::SetEndpointRole(response) => response.result(),
            ClientResponseRef::AsyncResult(result) => result,
            ClientResponseRef::Kmip30(response) => response.result(),
        }
    }

    /// Returns the server-advertised versions for Discover Versions.
    ///
    /// Other operations return `None`.
    #[must_use]
    pub fn supported_versions(&self) -> Option<&[ProtocolVersion]> {
        match self.response {
            ClientResponseRef::DiscoverVersions(response) => response.supported_versions(),
            _ => None,
        }
    }

    /// Returns the Discover Versions response when this view represents it.
    #[must_use]
    pub const fn discover_versions(&self) -> Option<&DiscoverVersionsResponse> {
        match self.response {
            ClientResponseRef::DiscoverVersions(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Delegated Login response when this view represents it.
    #[must_use]
    pub const fn delegated_login(&self) -> Option<&'a DelegatedLoginResponse> {
        match self.response {
            ClientResponseRef::DelegatedLogin(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Login response when this view represents it.
    #[must_use]
    pub const fn login(&self) -> Option<&'a LoginResponse> {
        match self.response {
            ClientResponseRef::Login(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Logout response when this view represents it.
    #[must_use]
    pub const fn logout(&self) -> Option<&'a LogoutResponse> {
        match self.response {
            ClientResponseRef::Logout(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Create response when this view represents it.
    #[must_use]
    pub const fn create(&self) -> Option<&CreateResponse> {
        match self.response {
            ClientResponseRef::Create(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Encrypt response when this view represents it.
    #[must_use]
    pub const fn encrypt(&self) -> Option<&'a EncryptResponse> {
        match self.response {
            ClientResponseRef::Encrypt(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Decrypt response when this view represents it.
    #[must_use]
    pub const fn decrypt(&self) -> Option<&'a DecryptResponse> {
        match self.response {
            ClientResponseRef::Decrypt(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Derive Key response when this view represents one.
    #[must_use]
    pub const fn derive_key(&self) -> Option<&'a DeriveKeyResponse> {
        match self.response {
            ClientResponseRef::DeriveKey(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Export response when this view represents one.
    #[must_use]
    pub const fn export(&self) -> Option<&'a ExportResponse> {
        match self.response {
            ClientResponseRef::Export(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Import response when this view represents one.
    #[must_use]
    pub const fn import(&self) -> Option<&'a ImportResponse> {
        match self.response {
            ClientResponseRef::Import(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Join Split Key response when this view represents one.
    #[must_use]
    pub const fn join_split_key(&self) -> Option<&'a JoinSplitKeyResponse> {
        match self.response {
            ClientResponseRef::JoinSplitKey(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Hash response when this view represents one.
    #[must_use]
    pub const fn hash(&self) -> Option<&'a HashResponse> {
        match self.response {
            ClientResponseRef::Hash(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the MAC response when this view represents one.
    #[must_use]
    pub const fn mac(&self) -> Option<&'a MacResponse> {
        match self.response {
            ClientResponseRef::Mac(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the MAC Verify response when this view represents one.
    #[must_use]
    pub const fn mac_verify(&self) -> Option<&'a MacVerifyResponse> {
        match self.response {
            ClientResponseRef::MacVerify(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Sign response when this view represents one.
    #[must_use]
    pub const fn sign(&self) -> Option<&'a SignResponse> {
        match self.response {
            ClientResponseRef::Sign(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Signature Verify response when this view represents one.
    #[must_use]
    pub const fn signature_verify(&self) -> Option<&'a SignatureVerifyResponse> {
        match self.response {
            ClientResponseRef::SignatureVerify(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Activate response when this view represents it.
    #[must_use]
    pub const fn activate(&self) -> Option<&'a ActivateResponse> {
        match self.response {
            ClientResponseRef::Activate(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Certify response when this view represents it.
    #[must_use]
    pub const fn certify(&self) -> Option<&'a CertifyResponse> {
        match self.response {
            ClientResponseRef::Certify(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Check response when this view represents it.
    #[must_use]
    pub const fn check(&self) -> Option<&'a CheckResponse> {
        match self.response {
            ClientResponseRef::Check(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Obtain Lease response when this view represents it.
    #[must_use]
    pub const fn obtain_lease(&self) -> Option<&'a ObtainLeaseResponse> {
        match self.response {
            ClientResponseRef::ObtainLease(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Re-certify response when this view represents it.
    #[must_use]
    pub const fn recertify(&self) -> Option<&'a RecertifyResponse> {
        match self.response {
            ClientResponseRef::Recertify(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Re-key response when this view represents it.
    #[must_use]
    pub const fn rekey(&self) -> Option<&'a RekeyResponse> {
        match self.response {
            ClientResponseRef::Rekey(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Re-key Key Pair response when this view represents it.
    #[must_use]
    pub const fn rekey_key_pair(&self) -> Option<&'a RekeyKeyPairResponse> {
        match self.response {
            ClientResponseRef::RekeyKeyPair(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Re-Provision response when this view represents it.
    #[must_use]
    pub const fn reprovision(&self) -> Option<&'a ReProvisionResponse> {
        match self.response {
            ClientResponseRef::ReProvision(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Register response when this view represents it.
    #[must_use]
    pub const fn register(&self) -> Option<&'a RegisterResponse> {
        match self.response {
            ClientResponseRef::Register(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Revoke response when this view represents it.
    #[must_use]
    pub const fn revoke(&self) -> Option<&'a RevokeResponse> {
        match self.response {
            ClientResponseRef::Revoke(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Archive response when this view represents it.
    #[must_use]
    pub const fn archive(&self) -> Option<&'a ArchiveResponse> {
        match self.response {
            ClientResponseRef::Archive(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Recover response when this view represents it.
    #[must_use]
    pub const fn recover(&self) -> Option<&'a RecoverResponse> {
        match self.response {
            ClientResponseRef::Recover(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Get response when this view represents it, including a
    /// Pending Get response.
    #[must_use]
    pub const fn get(&self) -> Option<&'a GetResponse> {
        match self.response {
            ClientResponseRef::Get(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Locate response when this view represents it, including a
    /// Pending Locate response.
    #[must_use]
    pub const fn locate(&self) -> Option<&'a LocateResponse> {
        match self.response {
            ClientResponseRef::Locate(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Destroy response when this view represents it.
    #[must_use]
    pub const fn destroy(&self) -> Option<&'a DestroyResponse> {
        match self.response {
            ClientResponseRef::Destroy(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Create Key Pair response when this view represents it.
    #[must_use]
    pub const fn create_key_pair(&self) -> Option<&CreateKeyPairResponse> {
        match self.response {
            ClientResponseRef::CreateKeyPair(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Create Split Key response when this view represents it.
    #[must_use]
    pub const fn create_split_key(&self) -> Option<&CreateSplitKeyResponse> {
        match self.response {
            ClientResponseRef::CreateSplitKey(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Add Attribute response when this view represents it.
    #[must_use]
    pub const fn add_attribute(&self) -> Option<&AddAttributeResponse> {
        match self.response {
            ClientResponseRef::AddAttribute(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Adjust Attribute response when this view represents it.
    #[must_use]
    pub const fn adjust_attribute(&self) -> Option<&AdjustAttributeResponse> {
        match self.response {
            ClientResponseRef::AdjustAttribute(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Delete Attribute response when this view represents it.
    #[must_use]
    pub const fn delete_attribute(&self) -> Option<&DeleteAttributeResponse> {
        match self.response {
            ClientResponseRef::DeleteAttribute(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Modify Attribute response when this view represents it.
    #[must_use]
    pub const fn modify_attribute(&self) -> Option<&ModifyAttributeResponse> {
        match self.response {
            ClientResponseRef::ModifyAttribute(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Set Attribute response when this view represents it.
    #[must_use]
    pub const fn set_attribute(&self) -> Option<&SetAttributeResponse> {
        match self.response {
            ClientResponseRef::SetAttribute(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Get Attributes response when this view represents it.
    #[must_use]
    pub const fn get_attributes(&self) -> Option<&GetAttributesResponse> {
        match self.response {
            ClientResponseRef::GetAttributes(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Get Attribute List response when this view represents it.
    #[must_use]
    pub const fn get_attribute_list(&self) -> Option<&GetAttributeListResponse> {
        match self.response {
            ClientResponseRef::GetAttributeList(response) => Some(response),
            _ => None,
        }
    }

    /// Returns an Interop response, including a Pending result.
    #[must_use]
    pub const fn interop(&self) -> Option<&InteropResponse> {
        match self.response {
            ClientResponseRef::Interop(response) => Some(response),
            _ => None,
        }
    }

    /// Returns a Log response, including a Pending result.
    #[must_use]
    pub const fn log(&self) -> Option<&LogResponse> {
        match self.response {
            ClientResponseRef::Log(response) => Some(response),
            _ => None,
        }
    }

    /// Returns a Validate response, including a Pending result.
    #[must_use]
    pub const fn validate(&self) -> Option<&ValidateResponse> {
        match self.response {
            ClientResponseRef::Validate(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the PKCS#11 response when this view represents it, including Pending.
    #[must_use]
    pub const fn pkcs11(&self) -> Option<&'a Pkcs11Response> {
        match self.response {
            ClientResponseRef::Pkcs11(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Ping response when this view represents it.
    #[must_use]
    pub const fn ping(&self) -> Option<&PingResponse> {
        match self.response {
            ClientResponseRef::Ping(response) => Some(response),
            _ => None,
        }
    }

    /// Returns a Get Constraints response, including a Pending result.
    #[must_use]
    pub const fn get_constraints(&self) -> Option<&GetConstraintsResponse> {
        match self.response {
            ClientResponseRef::GetConstraints(response) => Some(response),
            _ => None,
        }
    }

    /// Returns a Set Constraints response, including a Pending result.
    #[must_use]
    pub const fn set_constraints(&self) -> Option<&SetConstraintsResponse> {
        match self.response {
            ClientResponseRef::SetConstraints(response) => Some(response),
            _ => None,
        }
    }

    /// Returns a Set Defaults response, including a Pending result.
    #[must_use]
    pub const fn set_defaults(&self) -> Option<&SetDefaultsResponse> {
        match self.response {
            ClientResponseRef::SetDefaults(response) => Some(response),
            _ => None,
        }
    }

    /// Returns a Get Usage Allocation response, including a Pending result.
    #[must_use]
    pub const fn get_usage_allocation(&self) -> Option<&GetUsageAllocationResponse> {
        match self.response {
            ClientResponseRef::GetUsageAllocation(response) => Some(response),
            _ => None,
        }
    }

    /// Returns an RNG Retrieve response when this view represents it.
    #[must_use]
    pub const fn rng_retrieve(&self) -> Option<&RngRetrieveResponse> {
        match self.response {
            ClientResponseRef::RngRetrieve(response) => Some(response),
            _ => None,
        }
    }

    /// Returns an RNG Seed response when this view represents it.
    #[must_use]
    pub const fn rng_seed(&self) -> Option<&RngSeedResponse> {
        match self.response {
            ClientResponseRef::RngSeed(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Query response when this view represents it.
    #[must_use]
    pub const fn query(&self) -> Option<&QueryResponse> {
        match self.response {
            ClientResponseRef::Query(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the Set Endpoint Role response when this view represents it.
    #[must_use]
    pub const fn set_endpoint_role(&self) -> Option<&'a SetEndpointRoleResponse> {
        match self.response {
            ClientResponseRef::SetEndpointRole(response) => Some(response),
            _ => None,
        }
    }

    /// Returns a typed response for one of the seven KMIP 3.0 operations.
    #[must_use]
    pub const fn kmip30(&self) -> Option<&'a Kmip30OperationResponse> {
        match self.response {
            ClientResponseRef::Kmip30(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Create Group response when this view represents it.
    #[must_use]
    pub const fn create_group(&self) -> Option<&'a CreateGroupResponse> {
        match self.kmip30() {
            Some(Kmip30OperationResponse::CreateGroup(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Obliterate response when this view represents it.
    #[must_use]
    pub const fn obliterate(&self) -> Option<&'a ObliterateResponse> {
        match self.kmip30() {
            Some(Kmip30OperationResponse::Obliterate(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Create User response when this view represents it.
    #[must_use]
    pub const fn create_user(&self) -> Option<&'a CreateUserResponse> {
        match self.kmip30() {
            Some(Kmip30OperationResponse::CreateUser(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Create Credential response when this view represents it.
    #[must_use]
    pub const fn create_credential(&self) -> Option<&'a CreateCredentialResponse> {
        match self.kmip30() {
            Some(Kmip30OperationResponse::CreateCredential(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Deactivate response when this view represents it.
    #[must_use]
    pub const fn deactivate(&self) -> Option<&'a DeactivateResponse> {
        match self.kmip30() {
            Some(Kmip30OperationResponse::Deactivate(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Encapsulate response when this view represents it.
    #[must_use]
    pub const fn encapsulate(&self) -> Option<&'a EncapsulateResponse> {
        match self.kmip30() {
            Some(Kmip30OperationResponse::Encapsulate(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Decapsulate response when this view represents it.
    #[must_use]
    pub const fn decapsulate(&self) -> Option<&'a DecapsulateResponse> {
        match self.kmip30() {
            Some(Kmip30OperationResponse::Decapsulate(response)) => Some(response),
            _ => None,
        }
    }
}

fn debug_response<T>(formatter: &mut fmt::Formatter<'_>, name: &str, _response: &T) -> fmt::Result {
    formatter.write_str(name)
}

fn debug_ticket_response(
    formatter: &mut fmt::Formatter<'_>,
    response: &DelegatedLoginResponse,
) -> fmt::Result {
    debug_response(formatter, "DelegatedLogin", response)
}

fn debug_login_response(
    formatter: &mut fmt::Formatter<'_>,
    response: &LoginResponse,
) -> fmt::Result {
    debug_response(formatter, "Login", response)
}

impl fmt::Debug for ClientResponseView<'_> {
    // Keep the exhaustive label mapping together so adding an operation cannot
    // silently omit its public response name or redaction behavior.
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.response {
            ClientResponseRef::DiscoverVersions(response) => {
                debug_response(formatter, "DiscoverVersions", response)
            }
            ClientResponseRef::DelegatedLogin(response) => {
                debug_ticket_response(formatter, response)
            }
            ClientResponseRef::Login(response) => debug_login_response(formatter, response),
            ClientResponseRef::Logout(response) => debug_response(formatter, "Logout", response),
            ClientResponseRef::Encrypt(response) => debug_response(formatter, "Encrypt", response),
            ClientResponseRef::Decrypt(response) => debug_response(formatter, "Decrypt", response),
            ClientResponseRef::DeriveKey(response) => {
                debug_response(formatter, "DeriveKey", response)
            }
            ClientResponseRef::Export(response) => debug_response(formatter, "Export", response),
            ClientResponseRef::Import(response) => debug_response(formatter, "Import", response),
            ClientResponseRef::JoinSplitKey(response) => {
                debug_response(formatter, "JoinSplitKey", response)
            }
            ClientResponseRef::Hash(response) => debug_response(formatter, "Hash", response),
            ClientResponseRef::Mac(response) => debug_response(formatter, "MAC", response),
            ClientResponseRef::MacVerify(response) => {
                debug_response(formatter, "MAC Verify", response)
            }
            ClientResponseRef::Sign(response) => debug_response(formatter, "Sign", response),
            ClientResponseRef::SignatureVerify(response) => {
                debug_response(formatter, "Signature Verify", response)
            }
            ClientResponseRef::Create(response) => debug_response(formatter, "Create", response),
            ClientResponseRef::Certify(response) => debug_response(formatter, "Certify", response),
            ClientResponseRef::Check(response) => debug_response(formatter, "Check", response),
            ClientResponseRef::ObtainLease(response) => {
                debug_response(formatter, "ObtainLease", response)
            }
            ClientResponseRef::Recertify(response) => {
                debug_response(formatter, "Recertify", response)
            }
            ClientResponseRef::Rekey(response) => debug_response(formatter, "Rekey", response),
            ClientResponseRef::RekeyKeyPair(response) => {
                debug_response(formatter, "RekeyKeyPair", response)
            }
            ClientResponseRef::ReProvision(response) => {
                debug_response(formatter, "ReProvision", response)
            }
            ClientResponseRef::Register(response) => {
                debug_response(formatter, "Register", response)
            }
            ClientResponseRef::Revoke(response) => debug_response(formatter, "Revoke", response),
            ClientResponseRef::Activate(_) => formatter.write_str("Activate([REDACTED])"),
            ClientResponseRef::Archive(_) => formatter.write_str("Archive([REDACTED])"),
            ClientResponseRef::Destroy(_) => formatter.write_str("Destroy([REDACTED])"),
            ClientResponseRef::Recover(_) => formatter.write_str("Recover([REDACTED])"),
            ClientResponseRef::Get(response) => debug_response(formatter, "Get", response),
            ClientResponseRef::Locate(response) => debug_response(formatter, "Locate", response),
            ClientResponseRef::CreateKeyPair(response) => {
                debug_response(formatter, "CreateKeyPair", response)
            }
            ClientResponseRef::CreateSplitKey(response) => {
                debug_response(formatter, "CreateSplitKey", response)
            }
            ClientResponseRef::AddAttribute(response) => {
                debug_response(formatter, "AddAttribute", response)
            }
            ClientResponseRef::AdjustAttribute(response) => {
                debug_response(formatter, "AdjustAttribute", response)
            }
            ClientResponseRef::DeleteAttribute(response) => {
                debug_response(formatter, "DeleteAttribute", response)
            }
            ClientResponseRef::ModifyAttribute(response) => {
                debug_response(formatter, "ModifyAttribute", response)
            }
            ClientResponseRef::SetAttribute(response) => {
                debug_response(formatter, "SetAttribute", response)
            }
            ClientResponseRef::GetAttributes(response) => {
                debug_response(formatter, "GetAttributes", response)
            }
            ClientResponseRef::GetAttributeList(response) => {
                debug_response(formatter, "GetAttributeList", response)
            }
            ClientResponseRef::Ping(response) => debug_response(formatter, "Ping", response),
            ClientResponseRef::Interop(response) => debug_response(formatter, "Interop", response),
            ClientResponseRef::Log(response) => debug_response(formatter, "Log", response),
            ClientResponseRef::Validate(response) => {
                debug_response(formatter, "Validate", response)
            }
            ClientResponseRef::Pkcs11(response) => debug_response(formatter, "Pkcs11", response),
            ClientResponseRef::GetConstraints(response) => {
                debug_response(formatter, "GetConstraints", response)
            }
            ClientResponseRef::SetConstraints(response) => {
                debug_response(formatter, "SetConstraints", response)
            }
            ClientResponseRef::SetDefaults(response) => {
                debug_response(formatter, "SetDefaults", response)
            }
            ClientResponseRef::GetUsageAllocation(response) => {
                debug_response(formatter, "GetUsageAllocation", response)
            }
            ClientResponseRef::RngRetrieve(response) => {
                debug_response(formatter, "RngRetrieve", response)
            }
            ClientResponseRef::RngSeed(response) => debug_response(formatter, "RngSeed", response),
            ClientResponseRef::Query(response) => debug_response(formatter, "Query", response),
            ClientResponseRef::SetEndpointRole(response) => {
                debug_response(formatter, "SetEndpointRole", response)
            }
            ClientResponseRef::AsyncResult(result) => {
                formatter.debug_tuple("AsyncResult").field(result).finish()
            }
            ClientResponseRef::Kmip30(response) => {
                formatter.debug_tuple("Kmip30").field(response).finish()
            }
        }
    }
}

/// Typed response payloads for the seven KMIP 3.0 client operations added in
/// KMIP 3.0 §11.37, Table 584.
#[non_exhaustive]
pub enum Kmip30OperationResponse {
    /// Create Group response.
    CreateGroup(CreateGroupResponse),
    /// Obliterate response.
    Obliterate(ObliterateResponse),
    /// Create User response.
    CreateUser(CreateUserResponse),
    /// Create Credential response.
    CreateCredential(CreateCredentialResponse),
    /// Deactivate response.
    Deactivate(DeactivateResponse),
    /// Encapsulate response.
    Encapsulate(EncapsulateResponse),
    /// Decapsulate response.
    Decapsulate(DecapsulateResponse),
}

impl Kmip30OperationResponse {
    /// Returns the KMIP result for the typed operation response.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        match self {
            Self::CreateGroup(response) => response.result(),
            Self::Obliterate(response) => response.result(),
            Self::CreateUser(response) => response.result(),
            Self::CreateCredential(response) => response.result(),
            Self::Deactivate(response) => response.result(),
            Self::Encapsulate(response) => response.result(),
            Self::Decapsulate(response) => response.result(),
        }
    }

    /// Returns the KMIP operation represented by this response.
    #[must_use]
    pub const fn operation(&self) -> ClientOperation {
        match self {
            Self::CreateGroup(_) => ClientOperation::CreateGroup,
            Self::Obliterate(_) => ClientOperation::Obliterate,
            Self::CreateUser(_) => ClientOperation::CreateUser,
            Self::CreateCredential(_) => ClientOperation::CreateCredential,
            Self::Deactivate(_) => ClientOperation::Deactivate,
            Self::Encapsulate(_) => ClientOperation::Encapsulate,
            Self::Decapsulate(_) => ClientOperation::Decapsulate,
        }
    }

    /// Returns the typed Create Group response when this item contains one.
    #[must_use]
    pub const fn create_group(&self) -> Option<&CreateGroupResponse> {
        match self {
            Self::CreateGroup(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Obliterate response when this item contains one.
    #[must_use]
    pub const fn obliterate(&self) -> Option<&ObliterateResponse> {
        match self {
            Self::Obliterate(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Create User response when this item contains one.
    #[must_use]
    pub const fn create_user(&self) -> Option<&CreateUserResponse> {
        match self {
            Self::CreateUser(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Create Credential response when this item contains one.
    #[must_use]
    pub const fn create_credential(&self) -> Option<&CreateCredentialResponse> {
        match self {
            Self::CreateCredential(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Deactivate response when this item contains one.
    #[must_use]
    pub const fn deactivate(&self) -> Option<&DeactivateResponse> {
        match self {
            Self::Deactivate(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Encapsulate response when this item contains one.
    #[must_use]
    pub const fn encapsulate(&self) -> Option<&EncapsulateResponse> {
        match self {
            Self::Encapsulate(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Decapsulate response when this item contains one.
    #[must_use]
    pub const fn decapsulate(&self) -> Option<&DecapsulateResponse> {
        match self {
            Self::Decapsulate(response) => Some(response),
            _ => None,
        }
    }
}

impl fmt::Debug for Kmip30OperationResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Kmip30OperationResponse")
            .field("operation", &self.operation())
            .field("result", self.result())
            .finish()
    }
}

/// A typed operation response or an explicitly resumable Pending result.
#[non_exhaustive]
pub enum ClientBatchOutcome {
    /// The server returned a non-Pending KMIP result.
    Completed(DiscoverVersionsResponse),
    /// The server returned a Delegated Login result.
    DelegatedLogin(DelegatedLoginResponse),
    /// The server returned a Login result.
    Login(LoginResponse),
    /// The server returned a Logout result.
    Logout(LogoutResponse),
    /// The server returned a Certify result.
    Certify(CertifyResponse),
    /// The server returned a Check result.
    Check(CheckResponse),
    /// The server returned an Obtain Lease result.
    ObtainLease(ObtainLeaseResponse),
    /// The server returned a Re-certify result.
    Recertify(RecertifyResponse),
    /// The server returned a Re-key result.
    Rekey(RekeyResponse),
    /// The server returned a Re-key Key Pair result.
    RekeyKeyPair(RekeyKeyPairResponse),
    /// The server returned a Re-Provision result.
    ReProvision(ReProvisionResponse),
    /// The server returned a Register result.
    Register(RegisterResponse),
    /// The server returned a Revoke result.
    Revoke(RevokeResponse),
    /// The server returned an Encrypt result.
    Encrypt(EncryptResponse),
    /// The server returned a Decrypt result.
    Decrypt(DecryptResponse),
    /// The server returned a Derive Key result.
    DeriveKey(DeriveKeyResponse),
    /// The server returned an Export result.
    Export(ExportResponse),
    /// The server returned an Import result.
    Import(ImportResponse),
    /// The server returned a Join Split Key result.
    JoinSplitKeyCompleted(JoinSplitKeyResponse),
    /// The server returned a Hash result.
    Hash(HashResponse),
    /// The server returned a MAC result.
    Mac(MacResponse),
    /// The server returned a MAC Verify result.
    MacVerify(MacVerifyResponse),
    /// The server returned a Sign result.
    Sign(SignResponse),
    /// The server returned a Signature Verify result.
    SignatureVerify(SignatureVerifyResponse),
    /// The server returned an Activate result.
    Activate(ActivateResponse),
    /// The server returned an Archive result.
    Archive(ArchiveResponse),
    /// The server returned a Destroy result.
    Destroy(DestroyResponse),
    /// The server returned a Recover result.
    Recover(RecoverResponse),
    /// The server returned a non-Pending Get result.
    GetCompleted(GetResponse),
    /// The server returned a non-Pending Locate result.
    LocateCompleted(LocateResponse),
    /// The server returned a non-Pending Create result.
    CreateCompleted(CreateResponse),
    /// The server returned a non-Pending Create Key Pair result.
    CreateKeyPairCompleted(CreateKeyPairResponse),
    /// The server returned a non-Pending Create Split Key result.
    CreateSplitKeyCompleted(CreateSplitKeyResponse),
    /// The server returned an Add Attribute result.
    AddAttribute(AddAttributeResponse),
    /// The server returned an Adjust Attribute result.
    AdjustAttribute(AdjustAttributeResponse),
    /// The server returned a Delete Attribute result.
    DeleteAttribute(DeleteAttributeResponse),
    /// The server returned a Modify Attribute result.
    ModifyAttribute(ModifyAttributeResponse),
    /// The server returned a Set Attribute result.
    SetAttribute(SetAttributeResponse),
    /// The server returned Pending with its required capability-like value.
    Pending(PendingOutcome),
    /// The server returned a Get Attributes result.
    GetAttributes(GetAttributesResponse),
    /// The server returned a Get Attribute List result.
    GetAttributeList(GetAttributeListResponse),
    /// The server returned a Ping result.
    Ping(PingResponse),
    /// The server returned a typed Interop result.
    Interop(InteropResponse),
    /// The server returned a typed Log result.
    Log(LogResponse),
    /// The server returned a typed Validate result.
    Validate(ValidateResponse),
    /// The typed PKCS#11 result.
    Pkcs11(Pkcs11Response),
    /// The server returned a Get Constraints result.
    GetConstraints(GetConstraintsResponse),
    /// The server returned a Set Constraints result.
    SetConstraints(SetConstraintsResponse),
    /// The server returned a Set Defaults result.
    SetDefaults(SetDefaultsResponse),
    /// The server returned a Get Usage Allocation result.
    GetUsageAllocation(GetUsageAllocationResponse),
    /// The server returned a Query result.
    Query(QueryResponse),
    /// The server returned an RNG Retrieve result.
    RngRetrieve(RngRetrieveResponse),
    /// The server returned an RNG Seed result.
    RngSeed(RngSeedResponse),
    /// The server returned a Set Endpoint Role result (§6.1.54).
    SetEndpointRole(SetEndpointRoleResponse),
    /// The server/client returned a Notify result (§6.2.2).
    Notify(KmipOperationResult),
    /// The server/client returned a Put result (§6.2.3).
    Put(KmipOperationResult),
    /// The server returned a Cancel result (§6.1.5).
    Cancel(KmipOperationResult),
    /// The server returned a Poll result (§6.1.38).
    Poll(KmipOperationResult),
    /// The server returned a Process result (§6.1.39).
    Process(KmipOperationResult),
    /// The server returned a Query Asynchronous Requests result (§6.1.41).
    QueryAsyncRequests(KmipOperationResult),
    /// The server returned a typed KMIP 3.0 operation result.
    Kmip30(Kmip30OperationResponse),
    /// A successful response with fields intentionally omitted by Ephemeral.
    Ephemeral {
        /// Operation whose response was reduced.
        operation: ClientOperation,
        /// Result metadata. The reduced payload remains available through the item view.
        result: KmipOperationResult,
    },
}

impl ClientBatchOutcome {
    /// Lends the Pending Asynchronous Correlation Value when present.
    #[must_use]
    pub fn asynchronous_correlation_value(&self) -> Option<&[u8]> {
        match self {
            Self::Completed(_)
            | Self::DelegatedLogin(_)
            | Self::Login(_)
            | Self::Logout(_)
            | Self::Certify(_)
            | Self::Check(_)
            | Self::ObtainLease(_)
            | Self::Recertify(_)
            | Self::Rekey(_)
            | Self::RekeyKeyPair(_)
            | Self::ReProvision(_)
            | Self::Register(_)
            | Self::Revoke(_)
            | Self::Encrypt(_)
            | Self::Decrypt(_)
            | Self::DeriveKey(_)
            | Self::Export(_)
            | Self::Import(_)
            | Self::JoinSplitKeyCompleted(_)
            | Self::Hash(_)
            | Self::Mac(_)
            | Self::MacVerify(_)
            | Self::Sign(_)
            | Self::SignatureVerify(_)
            | Self::Activate(_)
            | Self::Archive(_)
            | Self::Destroy(_)
            | Self::Recover(_)
            | Self::GetCompleted(_)
            | Self::LocateCompleted(_)
            | Self::CreateCompleted(_)
            | Self::CreateKeyPairCompleted(_)
            | Self::CreateSplitKeyCompleted(_)
            | Self::AddAttribute(_)
            | Self::AdjustAttribute(_)
            | Self::DeleteAttribute(_)
            | Self::ModifyAttribute(_)
            | Self::SetAttribute(_)
            | Self::GetAttributes(_)
            | Self::GetAttributeList(_)
            | Self::Ping(_)
            | Self::Interop(_)
            | Self::Log(_)
            | Self::Validate(_)
            | Self::GetConstraints(_)
            | Self::SetConstraints(_)
            | Self::SetDefaults(_)
            | Self::GetUsageAllocation(_)
            | Self::RngRetrieve(_)
            | Self::RngSeed(_)
            | Self::Query(_)
            | Self::SetEndpointRole(_)
            | Self::Cancel(_)
            | Self::Poll(_)
            | Self::Process(_)
            | Self::QueryAsyncRequests(_)
            | Self::Notify(_)
            | Self::Put(_)
            | Self::Pkcs11(_)
            | Self::Kmip30(_)
            | Self::Ephemeral { .. } => None,
            Self::Pending(pending) => Some(pending.asynchronous_correlation_value()),
        }
    }

    /// Returns the exact KMIP result for every completed or Pending operation.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        match self {
            Self::Completed(response) => response.result(),
            Self::Ephemeral { result, .. }
            | Self::Cancel(result)
            | Self::Poll(result)
            | Self::Process(result)
            | Self::QueryAsyncRequests(result)
            | Self::Notify(result)
            | Self::Put(result) => result,
            Self::DelegatedLogin(response) => response.result(),
            Self::Login(response) => response.result(),
            Self::Logout(response) => response.result(),
            Self::Certify(response) => response.result(),
            Self::Check(response) => response.result(),
            Self::ObtainLease(response) => response.result(),
            Self::Recertify(response) => response.result(),
            Self::Rekey(response) => response.result(),
            Self::RekeyKeyPair(response) => response.result(),
            Self::ReProvision(response) => response.result(),
            Self::Register(response) => response.result(),
            Self::Revoke(response) => response.result(),
            Self::Encrypt(response) => response.result(),
            Self::Decrypt(response) => response.result(),
            Self::DeriveKey(response) => response.result(),
            Self::Export(response) => response.result(),
            Self::Import(response) => response.result(),
            Self::JoinSplitKeyCompleted(response) => response.result(),
            Self::Hash(response) => response.result(),
            Self::Mac(response) => response.result(),
            Self::MacVerify(response) => response.result(),
            Self::Sign(response) => response.result(),
            Self::SignatureVerify(response) => response.result(),
            Self::Activate(response) => response.result(),
            Self::Archive(response) => response.result(),
            Self::Destroy(response) => response.result(),
            Self::Recover(response) => response.result(),
            Self::GetCompleted(response) => response.result(),
            Self::LocateCompleted(response) => response.result(),
            Self::CreateCompleted(response) => response.result(),
            Self::CreateKeyPairCompleted(response) => response.result(),
            Self::CreateSplitKeyCompleted(response) => response.result(),
            Self::AddAttribute(response) => response.result(),
            Self::AdjustAttribute(response) => response.result(),
            Self::DeleteAttribute(response) => response.result(),
            Self::ModifyAttribute(response) => response.result(),
            Self::SetAttribute(response) => response.result(),
            Self::GetAttributes(response) => response.result(),
            Self::GetAttributeList(response) => response.result(),
            Self::Ping(response) => response.result(),
            Self::Interop(response) => response.result(),
            Self::Log(response) => response.result(),
            Self::Validate(response) => response.result(),
            Self::Pkcs11(response) => response.result(),
            Self::GetConstraints(response) => response.result(),
            Self::SetConstraints(response) => response.result(),
            Self::SetDefaults(response) => response.result(),
            Self::GetUsageAllocation(response) => response.result(),
            Self::RngRetrieve(response) => response.result(),
            Self::RngSeed(response) => response.result(),
            Self::Query(response) => response.result(),
            Self::SetEndpointRole(response) => response.result(),
            Self::Kmip30(response) => response.result(),
            Self::Pending(pending) => pending.result(),
        }
    }

    /// Returns the operation that produced this outcome.
    #[must_use]
    pub const fn operation(&self) -> ClientOperation {
        match self {
            Self::Completed(_) => ClientOperation::DiscoverVersions,
            Self::Ephemeral { operation, .. } => *operation,
            Self::DelegatedLogin(_) => ClientOperation::DelegatedLogin,
            Self::Login(_) => ClientOperation::Login,
            Self::Logout(_) => ClientOperation::Logout,
            Self::Certify(_) => ClientOperation::Certify,
            Self::Check(_) => ClientOperation::Check,
            Self::ObtainLease(_) => ClientOperation::ObtainLease,
            Self::Recertify(_) => ClientOperation::Recertify,
            Self::Rekey(_) => ClientOperation::Rekey,
            Self::RekeyKeyPair(_) => ClientOperation::RekeyKeyPair,
            Self::ReProvision(_) => ClientOperation::ReProvision,
            Self::Register(_) => ClientOperation::Register,
            Self::Revoke(_) => ClientOperation::Revoke,
            Self::Encrypt(_) => ClientOperation::Encrypt,
            Self::Decrypt(_) => ClientOperation::Decrypt,
            Self::DeriveKey(_) => ClientOperation::DeriveKey,
            Self::Export(_) => ClientOperation::Export,
            Self::Import(_) => ClientOperation::Import,
            Self::JoinSplitKeyCompleted(_) => ClientOperation::JoinSplitKey,
            Self::Hash(_) => ClientOperation::Hash,
            Self::Mac(_) => ClientOperation::Mac,
            Self::MacVerify(_) => ClientOperation::MacVerify,
            Self::Sign(_) => ClientOperation::Sign,
            Self::SignatureVerify(_) => ClientOperation::SignatureVerify,
            Self::Activate(_) => ClientOperation::Activate,
            Self::Archive(_) => ClientOperation::Archive,
            Self::Destroy(_) => ClientOperation::Destroy,
            Self::Recover(_) => ClientOperation::Recover,
            Self::GetCompleted(_) => ClientOperation::Get,
            Self::LocateCompleted(_) => ClientOperation::Locate,
            Self::CreateCompleted(_) => ClientOperation::Create,
            Self::CreateKeyPairCompleted(_) => ClientOperation::CreateKeyPair,
            Self::CreateSplitKeyCompleted(_) => ClientOperation::CreateSplitKey,
            Self::AddAttribute(_) => ClientOperation::AddAttribute,
            Self::AdjustAttribute(_) => ClientOperation::AdjustAttribute,
            Self::DeleteAttribute(_) => ClientOperation::DeleteAttribute,
            Self::ModifyAttribute(_) => ClientOperation::ModifyAttribute,
            Self::SetAttribute(_) => ClientOperation::SetAttribute,
            Self::GetAttributes(_) => ClientOperation::GetAttributes,
            Self::GetAttributeList(_) => ClientOperation::GetAttributeList,
            Self::Ping(_) => ClientOperation::Ping,
            Self::Interop(_) => ClientOperation::Interop,
            Self::Log(_) => ClientOperation::Log,
            Self::Validate(_) => ClientOperation::Validate,
            Self::Pkcs11(_) => ClientOperation::Pkcs11,
            Self::GetConstraints(_) => ClientOperation::GetConstraints,
            Self::SetConstraints(_) => ClientOperation::SetConstraints,
            Self::SetDefaults(_) => ClientOperation::SetDefaults,
            Self::GetUsageAllocation(_) => ClientOperation::GetUsageAllocation,
            Self::RngRetrieve(_) => ClientOperation::RngRetrieve,
            Self::RngSeed(_) => ClientOperation::RngSeed,
            Self::Query(_) => ClientOperation::Query,
            Self::SetEndpointRole(_) => ClientOperation::SetEndpointRole,
            Self::Notify(_) => ClientOperation::Notify,
            Self::Put(_) => ClientOperation::Put,
            Self::Cancel(_) => ClientOperation::Cancel,
            Self::Poll(_) => ClientOperation::Poll,
            Self::Process(_) => ClientOperation::Process,
            Self::QueryAsyncRequests(_) => ClientOperation::QueryAsyncRequests,
            Self::Kmip30(response) => response.operation(),
            Self::Pending(pending) => pending.operation(),
        }
    }

    /// Returns the typed Discover Versions response, when this is one.
    #[must_use]
    pub const fn discover_versions_response(&self) -> Option<&DiscoverVersionsResponse> {
        match self {
            Self::Completed(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Certify response, including when its result is Pending.
    #[must_use]
    pub const fn certify_response(&self) -> Option<&CertifyResponse> {
        match self {
            Self::Certify(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::Certify(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Check response, including when its result is Pending.
    #[must_use]
    pub const fn check_response(&self) -> Option<&CheckResponse> {
        match self {
            Self::Check(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::Check(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Delegated Login response, including when Pending.
    #[must_use]
    pub const fn delegated_login_response(&self) -> Option<&DelegatedLoginResponse> {
        match self {
            Self::DelegatedLogin(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::DelegatedLogin(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Login response, including when Pending.
    #[must_use]
    pub const fn login_response(&self) -> Option<&LoginResponse> {
        match self {
            Self::Login(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::Login(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Logout response, including when Pending.
    #[must_use]
    pub const fn logout_response(&self) -> Option<&LogoutResponse> {
        match self {
            Self::Logout(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::Logout(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Obtain Lease response, including when its result is Pending.
    #[must_use]
    pub const fn obtain_lease_response(&self) -> Option<&ObtainLeaseResponse> {
        match self {
            Self::ObtainLease(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::ObtainLease(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Re-certify response, including when its result is Pending.
    #[must_use]
    pub const fn recertify_response(&self) -> Option<&RecertifyResponse> {
        match self {
            Self::Recertify(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::Recertify(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Re-key response, including when its result is Pending.
    #[must_use]
    pub const fn rekey_response(&self) -> Option<&RekeyResponse> {
        match self {
            Self::Rekey(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::Rekey(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Re-key Key Pair response, including when its result is Pending.
    #[must_use]
    pub const fn rekey_key_pair_response(&self) -> Option<&RekeyKeyPairResponse> {
        match self {
            Self::RekeyKeyPair(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::RekeyKeyPair(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Re-Provision response, including when its result is Pending.
    #[must_use]
    pub const fn reprovision_response(&self) -> Option<&ReProvisionResponse> {
        match self {
            Self::ReProvision(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::ReProvision(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Register response, including when its result is Pending.
    #[must_use]
    pub const fn register_response(&self) -> Option<&RegisterResponse> {
        match self {
            Self::Register(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::Register(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Revoke response, including when its result is Pending.
    #[must_use]
    pub const fn revoke_response(&self) -> Option<&RevokeResponse> {
        match self {
            Self::Revoke(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::Revoke(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Activate response, when this is one.
    #[must_use]
    pub const fn activate_response(&self) -> Option<&ActivateResponse> {
        match self {
            Self::Activate(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Archive response, when this is one.
    #[must_use]
    pub const fn archive_response(&self) -> Option<&ArchiveResponse> {
        match self {
            Self::Archive(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Recover response, when this is one.
    #[must_use]
    pub const fn recover_response(&self) -> Option<&RecoverResponse> {
        match self {
            Self::Recover(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed completed Get response, when this is one.
    #[must_use]
    pub const fn get_response(&self) -> Option<&GetResponse> {
        match self {
            Self::GetCompleted(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed completed Locate response, when this is one.
    #[must_use]
    pub const fn locate_response(&self) -> Option<&LocateResponse> {
        match self {
            Self::LocateCompleted(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Destroy response, when this is one.
    #[must_use]
    pub const fn destroy_response(&self) -> Option<&DestroyResponse> {
        match self {
            Self::Destroy(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Create response, when this is one.
    #[must_use]
    pub const fn create_response(&self) -> Option<&CreateResponse> {
        match self {
            Self::CreateCompleted(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Create Key Pair response, when this is one.
    #[must_use]
    pub const fn create_key_pair_response(&self) -> Option<&CreateKeyPairResponse> {
        match self {
            Self::CreateKeyPairCompleted(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Create Split Key response, when this is one.
    #[must_use]
    pub const fn create_split_key_response(&self) -> Option<&CreateSplitKeyResponse> {
        match self {
            Self::CreateSplitKeyCompleted(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Encrypt response, when this is one.
    #[must_use]
    pub const fn encrypt_response(&self) -> Option<&EncryptResponse> {
        match self {
            Self::Encrypt(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Decrypt response, when this is one.
    #[must_use]
    pub const fn decrypt_response(&self) -> Option<&DecryptResponse> {
        match self {
            Self::Decrypt(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Derive Key response, including when its result is Pending.
    #[must_use]
    pub const fn derive_key_response(&self) -> Option<&DeriveKeyResponse> {
        match self {
            Self::DeriveKey(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::DeriveKey(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Export response, including when its result is Pending.
    #[must_use]
    pub const fn export_response(&self) -> Option<&ExportResponse> {
        match self {
            Self::Export(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::Export(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Import response, including when its result is Pending.
    #[must_use]
    pub const fn import_response(&self) -> Option<&ImportResponse> {
        match self {
            Self::Import(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::Import(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Join Split Key response, including when its result is Pending.
    #[must_use]
    pub const fn join_split_key_response(&self) -> Option<&JoinSplitKeyResponse> {
        match self {
            Self::JoinSplitKeyCompleted(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::JoinSplitKey(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Hash response, when this is one.
    #[must_use]
    pub const fn hash_response(&self) -> Option<&HashResponse> {
        match self {
            Self::Hash(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed MAC response, when this is one.
    #[must_use]
    pub const fn mac_response(&self) -> Option<&MacResponse> {
        match self {
            Self::Mac(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed MAC Verify response, when this is one.
    #[must_use]
    pub const fn mac_verify_response(&self) -> Option<&MacVerifyResponse> {
        match self {
            Self::MacVerify(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Sign response, when this is one.
    #[must_use]
    pub const fn sign_response(&self) -> Option<&SignResponse> {
        match self {
            Self::Sign(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Signature Verify response, when this is one.
    #[must_use]
    pub const fn signature_verify_response(&self) -> Option<&SignatureVerifyResponse> {
        match self {
            Self::SignatureVerify(response) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed RNG Retrieve response when this is one.
    #[must_use]
    pub const fn rng_retrieve_response(&self) -> Option<&RngRetrieveResponse> {
        match self {
            Self::RngRetrieve(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::RngRetrieve(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed RNG Seed response when this is one.
    #[must_use]
    pub const fn rng_seed_response(&self) -> Option<&RngSeedResponse> {
        match self {
            Self::RngSeed(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::RngSeed(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed Set Endpoint Role response when this is one.
    #[must_use]
    pub const fn set_endpoint_role_response(&self) -> Option<&SetEndpointRoleResponse> {
        match self {
            Self::SetEndpointRole(response) => Some(response),
            Self::Pending(pending) => match pending.response() {
                ClientResponseView {
                    response: ClientResponseRef::SetEndpointRole(response),
                } => Some(response),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the typed KMIP 3.0 response, including for a Pending result.
    #[must_use]
    pub const fn kmip30_response(&self) -> Option<&Kmip30OperationResponse> {
        match self {
            Self::Kmip30(response) => Some(response),
            Self::Pending(pending) => pending.response().kmip30(),
            _ => None,
        }
    }

    /// Returns the typed Create Group response, including for a Pending result.
    #[must_use]
    pub const fn create_group_response(&self) -> Option<&CreateGroupResponse> {
        match self.kmip30_response() {
            Some(Kmip30OperationResponse::CreateGroup(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Obliterate response, including for a Pending result.
    #[must_use]
    pub const fn obliterate_response(&self) -> Option<&ObliterateResponse> {
        match self.kmip30_response() {
            Some(Kmip30OperationResponse::Obliterate(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Create User response, including for a Pending result.
    #[must_use]
    pub const fn create_user_response(&self) -> Option<&CreateUserResponse> {
        match self.kmip30_response() {
            Some(Kmip30OperationResponse::CreateUser(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Create Credential response, including for a Pending result.
    #[must_use]
    pub const fn create_credential_response(&self) -> Option<&CreateCredentialResponse> {
        match self.kmip30_response() {
            Some(Kmip30OperationResponse::CreateCredential(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Deactivate response, including for a Pending result.
    #[must_use]
    pub const fn deactivate_response(&self) -> Option<&DeactivateResponse> {
        match self.kmip30_response() {
            Some(Kmip30OperationResponse::Deactivate(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Encapsulate response, including for a Pending result.
    #[must_use]
    pub const fn encapsulate_response(&self) -> Option<&EncapsulateResponse> {
        match self.kmip30_response() {
            Some(Kmip30OperationResponse::Encapsulate(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns the typed Decapsulate response, including for a Pending result.
    #[must_use]
    pub const fn decapsulate_response(&self) -> Option<&DecapsulateResponse> {
        match self.kmip30_response() {
            Some(Kmip30OperationResponse::Decapsulate(response)) => Some(response),
            _ => None,
        }
    }

    /// Returns a borrowed view of the typed operation response.
    ///
    /// Existing Discover Versions result access remains available through
    /// [`ClientResponseView::result`] and [`ClientResponseView::supported_versions`].
    #[must_use]
    // Keep the exhaustive response-to-view mapping together for API review.
    #[allow(clippy::too_many_lines)]
    pub const fn response(&self) -> ClientResponseView<'_> {
        match self {
            Self::Completed(response) => {
                ClientResponseView::new(ClientResponseRef::DiscoverVersions(response))
            }
            Self::DelegatedLogin(response) => {
                ClientResponseView::new(ClientResponseRef::DelegatedLogin(response))
            }
            Self::Login(response) => ClientResponseView::new(ClientResponseRef::Login(response)),
            Self::Logout(response) => ClientResponseView::new(ClientResponseRef::Logout(response)),
            Self::Certify(response) => {
                ClientResponseView::new(ClientResponseRef::Certify(response))
            }
            Self::Check(response) => ClientResponseView::new(ClientResponseRef::Check(response)),
            Self::ObtainLease(response) => {
                ClientResponseView::new(ClientResponseRef::ObtainLease(response))
            }
            Self::Recertify(response) => {
                ClientResponseView::new(ClientResponseRef::Recertify(response))
            }
            Self::Rekey(response) => ClientResponseView::new(ClientResponseRef::Rekey(response)),
            Self::RekeyKeyPair(response) => {
                ClientResponseView::new(ClientResponseRef::RekeyKeyPair(response))
            }
            Self::ReProvision(response) => {
                ClientResponseView::new(ClientResponseRef::ReProvision(response))
            }
            Self::Register(response) => {
                ClientResponseView::new(ClientResponseRef::Register(response))
            }
            Self::Revoke(response) => ClientResponseView::new(ClientResponseRef::Revoke(response)),
            Self::Encrypt(response) => {
                ClientResponseView::new(ClientResponseRef::Encrypt(response))
            }
            Self::Decrypt(response) => {
                ClientResponseView::new(ClientResponseRef::Decrypt(response))
            }
            Self::DeriveKey(response) => {
                ClientResponseView::new(ClientResponseRef::DeriveKey(response))
            }
            Self::Export(response) => ClientResponseView::new(ClientResponseRef::Export(response)),
            Self::Import(response) => ClientResponseView::new(ClientResponseRef::Import(response)),
            Self::JoinSplitKeyCompleted(response) => {
                ClientResponseView::new(ClientResponseRef::JoinSplitKey(response))
            }
            Self::Hash(response) => ClientResponseView::new(ClientResponseRef::Hash(response)),
            Self::Mac(response) => ClientResponseView::new(ClientResponseRef::Mac(response)),
            Self::MacVerify(response) => {
                ClientResponseView::new(ClientResponseRef::MacVerify(response))
            }
            Self::Sign(response) => ClientResponseView::new(ClientResponseRef::Sign(response)),
            Self::SignatureVerify(response) => {
                ClientResponseView::new(ClientResponseRef::SignatureVerify(response))
            }
            Self::Activate(response) => {
                ClientResponseView::new(ClientResponseRef::Activate(response))
            }
            Self::Archive(response) => {
                ClientResponseView::new(ClientResponseRef::Archive(response))
            }
            Self::Destroy(response) => {
                ClientResponseView::new(ClientResponseRef::Destroy(response))
            }
            Self::Recover(response) => {
                ClientResponseView::new(ClientResponseRef::Recover(response))
            }
            Self::GetCompleted(response) => {
                ClientResponseView::new(ClientResponseRef::Get(response))
            }
            Self::LocateCompleted(response) => {
                ClientResponseView::new(ClientResponseRef::Locate(response))
            }
            Self::CreateCompleted(response) => {
                ClientResponseView::new(ClientResponseRef::Create(response))
            }
            Self::CreateKeyPairCompleted(response) => {
                ClientResponseView::new(ClientResponseRef::CreateKeyPair(response))
            }
            Self::CreateSplitKeyCompleted(response) => {
                ClientResponseView::new(ClientResponseRef::CreateSplitKey(response))
            }
            Self::AddAttribute(response) => {
                ClientResponseView::new(ClientResponseRef::AddAttribute(response))
            }
            Self::AdjustAttribute(response) => {
                ClientResponseView::new(ClientResponseRef::AdjustAttribute(response))
            }
            Self::DeleteAttribute(response) => {
                ClientResponseView::new(ClientResponseRef::DeleteAttribute(response))
            }
            Self::ModifyAttribute(response) => {
                ClientResponseView::new(ClientResponseRef::ModifyAttribute(response))
            }
            Self::SetAttribute(response) => {
                ClientResponseView::new(ClientResponseRef::SetAttribute(response))
            }
            Self::Pending(pending) => pending.response(),
            Self::GetAttributes(response) => {
                ClientResponseView::new(ClientResponseRef::GetAttributes(response))
            }
            Self::GetAttributeList(response) => {
                ClientResponseView::new(ClientResponseRef::GetAttributeList(response))
            }
            Self::Ping(response) => ClientResponseView::new(ClientResponseRef::Ping(response)),
            Self::Interop(response) => {
                ClientResponseView::new(ClientResponseRef::Interop(response))
            }
            Self::Log(response) => ClientResponseView::new(ClientResponseRef::Log(response)),
            Self::Validate(response) => {
                ClientResponseView::new(ClientResponseRef::Validate(response))
            }
            Self::Pkcs11(response) => ClientResponseView::new(ClientResponseRef::Pkcs11(response)),
            Self::GetConstraints(response) => {
                ClientResponseView::new(ClientResponseRef::GetConstraints(response))
            }
            Self::SetConstraints(response) => {
                ClientResponseView::new(ClientResponseRef::SetConstraints(response))
            }
            Self::SetDefaults(response) => {
                ClientResponseView::new(ClientResponseRef::SetDefaults(response))
            }
            Self::GetUsageAllocation(response) => {
                ClientResponseView::new(ClientResponseRef::GetUsageAllocation(response))
            }
            Self::RngRetrieve(response) => {
                ClientResponseView::new(ClientResponseRef::RngRetrieve(response))
            }
            Self::RngSeed(response) => {
                ClientResponseView::new(ClientResponseRef::RngSeed(response))
            }
            Self::Query(response) => ClientResponseView::new(ClientResponseRef::Query(response)),
            Self::SetEndpointRole(response) => {
                ClientResponseView::new(ClientResponseRef::SetEndpointRole(response))
            }
            Self::Cancel(result)
            | Self::Poll(result)
            | Self::Process(result)
            | Self::QueryAsyncRequests(result)
            | Self::Notify(result)
            | Self::Put(result)
            | Self::Ephemeral { result, .. } => {
                ClientResponseView::new(ClientResponseRef::AsyncResult(result))
            }
            Self::Kmip30(response) => ClientResponseView::new(ClientResponseRef::Kmip30(response)),
        }
    }
}

impl fmt::Debug for ClientBatchOutcome {
    // Keep the exhaustive outcome labels together so each new typed response
    // has an explicit, reviewable debug name.
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ephemeral { operation, result } => write!(formatter, "{operation:?}({result})"),
            Self::Completed(response) => {
                formatter.debug_tuple("Completed").field(response).finish()
            }
            Self::DelegatedLogin(response) => formatter
                .debug_tuple("DelegatedLogin")
                .field(response)
                .finish(),
            Self::Login(response) => formatter.debug_tuple("Login").field(response).finish(),
            Self::Logout(response) => formatter.debug_tuple("Logout").field(response).finish(),
            Self::Certify(response) => formatter.debug_tuple("Certify").field(response).finish(),
            Self::Check(response) => formatter.debug_tuple("Check").field(response).finish(),
            Self::ObtainLease(response) => formatter
                .debug_tuple("ObtainLease")
                .field(response)
                .finish(),
            Self::Recertify(response) => {
                formatter.debug_tuple("Recertify").field(response).finish()
            }
            Self::Rekey(response) => formatter.debug_tuple("Rekey").field(response).finish(),
            Self::RekeyKeyPair(response) => formatter
                .debug_tuple("RekeyKeyPair")
                .field(response)
                .finish(),
            Self::ReProvision(response) => formatter
                .debug_tuple("ReProvision")
                .field(response)
                .finish(),
            Self::Register(response) => formatter.debug_tuple("Register").field(response).finish(),
            Self::Revoke(response) => formatter.debug_tuple("Revoke").field(response).finish(),
            Self::GetCompleted(response) => formatter
                .debug_tuple("GetCompleted")
                .field(response)
                .finish(),
            Self::LocateCompleted(response) => formatter
                .debug_tuple("LocateCompleted")
                .field(response)
                .finish(),
            Self::Encrypt(response) => formatter.debug_tuple("Encrypt").field(response).finish(),
            Self::Decrypt(response) => formatter.debug_tuple("Decrypt").field(response).finish(),
            Self::DeriveKey(response) => {
                formatter.debug_tuple("DeriveKey").field(response).finish()
            }
            Self::Export(response) => formatter.debug_tuple("Export").field(response).finish(),
            Self::Import(response) => formatter.debug_tuple("Import").field(response).finish(),
            Self::JoinSplitKeyCompleted(response) => formatter
                .debug_tuple("JoinSplitKeyCompleted")
                .field(response)
                .finish(),
            Self::Hash(response) => formatter.debug_tuple("Hash").field(response).finish(),
            Self::Mac(response) => formatter.debug_tuple("MAC").field(response).finish(),
            Self::MacVerify(response) => {
                formatter.debug_tuple("MAC Verify").field(response).finish()
            }
            Self::Sign(response) => formatter.debug_tuple("Sign").field(response).finish(),
            Self::SignatureVerify(response) => formatter
                .debug_tuple("Signature Verify")
                .field(response)
                .finish(),
            Self::Activate(_) => formatter.write_str("Activate([REDACTED])"),
            Self::Archive(_) => formatter.write_str("Archive([REDACTED])"),
            Self::Destroy(_) => formatter.write_str("Destroy([REDACTED])"),
            Self::Recover(_) => formatter.write_str("Recover([REDACTED])"),
            Self::CreateCompleted(response) => formatter
                .debug_tuple("CreateCompleted")
                .field(response)
                .finish(),
            Self::CreateKeyPairCompleted(response) => formatter
                .debug_tuple("CreateKeyPairCompleted")
                .field(response)
                .finish(),
            Self::CreateSplitKeyCompleted(response) => formatter
                .debug_tuple("CreateSplitKeyCompleted")
                .field(response)
                .finish(),
            Self::AddAttribute(response) => formatter
                .debug_tuple("AddAttribute")
                .field(response)
                .finish(),
            Self::AdjustAttribute(response) => formatter
                .debug_tuple("AdjustAttribute")
                .field(response)
                .finish(),
            Self::DeleteAttribute(response) => formatter
                .debug_tuple("DeleteAttribute")
                .field(response)
                .finish(),
            Self::ModifyAttribute(response) => formatter
                .debug_tuple("ModifyAttribute")
                .field(response)
                .finish(),
            Self::SetAttribute(response) => formatter
                .debug_tuple("SetAttribute")
                .field(response)
                .finish(),
            Self::Pending(pending) => formatter.debug_tuple("Pending").field(pending).finish(),
            Self::GetAttributes(response) => formatter
                .debug_tuple("GetAttributes")
                .field(response)
                .finish(),
            Self::GetAttributeList(response) => formatter
                .debug_tuple("GetAttributeList")
                .field(response)
                .finish(),
            Self::Ping(response) => formatter.debug_tuple("Ping").field(response).finish(),
            Self::Interop(response) => formatter.debug_tuple("Interop").field(response).finish(),
            Self::Log(response) => formatter.debug_tuple("Log").field(response).finish(),
            Self::Validate(response) => formatter.debug_tuple("Validate").field(response).finish(),
            Self::Pkcs11(response) => formatter.debug_tuple("Pkcs11").field(response).finish(),
            Self::GetConstraints(response) => formatter
                .debug_tuple("GetConstraints")
                .field(response)
                .finish(),
            Self::SetConstraints(response) => formatter
                .debug_tuple("SetConstraints")
                .field(response)
                .finish(),
            Self::SetDefaults(response) => formatter
                .debug_tuple("SetDefaults")
                .field(response)
                .finish(),
            Self::GetUsageAllocation(response) => formatter
                .debug_tuple("GetUsageAllocation")
                .field(response)
                .finish(),
            Self::Query(response) => formatter.debug_tuple("Query").field(response).finish(),
            Self::RngRetrieve(response) => formatter
                .debug_tuple("RngRetrieve")
                .field(response)
                .finish(),
            Self::RngSeed(response) => formatter.debug_tuple("RngSeed").field(response).finish(),
            Self::SetEndpointRole(response) => formatter
                .debug_tuple("SetEndpointRole")
                .field(response)
                .finish(),
            Self::Cancel(result) => formatter.debug_tuple("Cancel").field(result).finish(),
            Self::Poll(result) => formatter.debug_tuple("Poll").field(result).finish(),
            Self::Process(result) => formatter.debug_tuple("Process").field(result).finish(),
            Self::QueryAsyncRequests(result) => formatter
                .debug_tuple("QueryAsyncRequests")
                .field(result)
                .finish(),
            Self::Notify(result) => formatter.debug_tuple("Notify").field(result).finish(),
            Self::Put(result) => formatter.debug_tuple("Put").field(result).finish(),
            Self::Kmip30(response) => formatter.debug_tuple("Kmip30").field(response).finish(),
        }
    }
}

impl fmt::Display for ClientBatchOutcome {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ephemeral { operation, result } => write!(formatter, "{operation:?}({result})"),
            Self::Completed(response) => write!(formatter, "Completed({})", response.result()),
            Self::DelegatedLogin(response) => {
                write!(formatter, "DelegatedLogin({})", response.result())
            }
            Self::Login(response) => write!(formatter, "Login({})", response.result()),
            Self::Logout(response) => write!(formatter, "Logout({})", response.result()),
            Self::Encrypt(response) => write!(formatter, "Encrypt({})", response.result()),
            Self::Decrypt(response) => write!(formatter, "Decrypt({})", response.result()),
            Self::DeriveKey(response) => write!(formatter, "Derive Key({})", response.result()),
            Self::Export(response) => write!(formatter, "Export({})", response.result()),
            Self::Import(response) => write!(formatter, "Import({})", response.result()),
            Self::JoinSplitKeyCompleted(response) => {
                write!(formatter, "Join Split Key({})", response.result())
            }
            Self::Hash(response) => write!(formatter, "Hash({})", response.result()),
            Self::Mac(response) => write!(formatter, "MAC({})", response.result()),
            Self::MacVerify(response) => write!(formatter, "MAC Verify({})", response.result()),
            Self::Sign(response) => write!(formatter, "Sign({})", response.result()),
            Self::SignatureVerify(response) => {
                write!(formatter, "Signature Verify({})", response.result())
            }
            Self::Activate(response) => write!(formatter, "Activate({})", response.result()),
            Self::Certify(response) => write!(formatter, "Certify({})", response.result()),
            Self::Check(response) => write!(formatter, "Check({})", response.result()),
            Self::ObtainLease(response) => write!(formatter, "ObtainLease({})", response.result()),
            Self::Recertify(response) => {
                write!(formatter, "Re-certify({})", response.result())
            }
            Self::Rekey(response) => write!(formatter, "Re-key({})", response.result()),
            Self::RekeyKeyPair(response) => {
                write!(formatter, "Re-key Key Pair({})", response.result())
            }
            Self::ReProvision(response) => {
                write!(formatter, "Re-Provision({})", response.result())
            }
            Self::Register(response) => write!(formatter, "Register({})", response.result()),
            Self::Revoke(response) => write!(formatter, "Revoke({})", response.result()),
            Self::Archive(response) => write!(formatter, "Archive({})", response.result()),
            Self::Destroy(response) => write!(formatter, "Destroy({})", response.result()),
            Self::Recover(response) => write!(formatter, "Recover({})", response.result()),
            Self::GetCompleted(response) => {
                write!(formatter, "GetCompleted({})", response.result())
            }
            Self::LocateCompleted(response) => {
                write!(formatter, "LocateCompleted({})", response.result())
            }
            Self::CreateCompleted(response) => {
                write!(formatter, "CreateCompleted({})", response.result())
            }
            Self::CreateKeyPairCompleted(response) => {
                write!(formatter, "CreateKeyPairCompleted({})", response.result())
            }
            Self::CreateSplitKeyCompleted(response) => {
                write!(formatter, "CreateSplitKeyCompleted({})", response.result())
            }
            Self::AddAttribute(response) => {
                write!(formatter, "AddAttribute({})", response.result())
            }
            Self::AdjustAttribute(response) => {
                write!(formatter, "AdjustAttribute({})", response.result())
            }
            Self::DeleteAttribute(response) => {
                write!(formatter, "DeleteAttribute({})", response.result())
            }
            Self::ModifyAttribute(response) => {
                write!(formatter, "ModifyAttribute({})", response.result())
            }
            Self::SetAttribute(response) => {
                write!(formatter, "SetAttribute({})", response.result())
            }
            Self::Pending(pending) => write!(formatter, "Pending({})", pending.response().result()),
            Self::GetAttributes(response) => {
                write!(formatter, "GetAttributes({})", response.result())
            }
            Self::GetAttributeList(response) => {
                write!(formatter, "GetAttributeList({})", response.result())
            }
            Self::Ping(response) => write!(formatter, "Ping({})", response.result()),
            Self::Interop(response) => write!(formatter, "Interop({})", response.result()),
            Self::Log(response) => write!(formatter, "Log({})", response.result()),
            Self::Validate(response) => write!(formatter, "Validate({})", response.result()),
            Self::Pkcs11(response) => write!(formatter, "Pkcs11({})", response.result()),
            Self::GetConstraints(response) => {
                write!(formatter, "GetConstraints({})", response.result())
            }
            Self::SetConstraints(response) => {
                write!(formatter, "SetConstraints({})", response.result())
            }
            Self::SetDefaults(response) => {
                write!(formatter, "SetDefaults({})", response.result())
            }
            Self::GetUsageAllocation(response) => {
                write!(formatter, "GetUsageAllocation({})", response.result())
            }
            Self::Query(response) => write!(formatter, "Query({})", response.result()),
            Self::RngRetrieve(response) => write!(formatter, "RngRetrieve({})", response.result()),
            Self::RngSeed(response) => write!(formatter, "RngSeed({})", response.result()),
            Self::SetEndpointRole(response) => {
                write!(formatter, "SetEndpointRole({})", response.result())
            }
            Self::Cancel(result) => write!(formatter, "Cancel({result})"),
            Self::Poll(result) => write!(formatter, "Poll({result})"),
            Self::Process(result) => write!(formatter, "Process({result})"),
            Self::QueryAsyncRequests(result) => {
                write!(formatter, "QueryAsyncRequests({result})")
            }
            Self::Notify(result) => write!(formatter, "Notify({result})"),
            Self::Put(result) => write!(formatter, "Put({result})"),
            Self::Kmip30(response) => {
                write!(
                    formatter,
                    "{:?}({})",
                    response.operation(),
                    response.result()
                )
            }
        }
    }
}

/// A validated result associated with its originating typed request item.
pub struct ClientBatchItemResponse {
    ephemeral_unique_identifiers: Vec<UniqueIdentifier>,
    unique_batch_item_id: Option<Vec<u8>>,
    outcome: ClientBatchOutcome,
    extensions: Vec<ClientMessageExtension>,
    response: Arc<ResponseMessage>,
    wire_response: Arc<kmipkit_transport::TransportResponse>,
    response_index: usize,
    #[cfg(test)]
    pending_owner_observer: Option<ZeroizationObserver>,
}

/// A payload-free failure while rendering a retained response for inspection.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseEncodingError {
    /// The retained response tree could not be cloned within model limits.
    InvalidResponseTree,
    /// The requested representation exceeds the supplied codec limits.
    LimitExceeded,
    /// Memory could not be reserved for the representation.
    AllocationFailed,
    /// A retained field could not be represented by the selected codec.
    EncodingFailed,
}

impl fmt::Display for ResponseEncodingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidResponseTree => "retained response tree is invalid",
            Self::LimitExceeded => "response representation exceeds configured limits",
            Self::AllocationFailed => "unable to allocate response representation",
            Self::EncodingFailed => "retained response cannot be represented by this encoding",
        })
    }
}

impl Error for ResponseEncodingError {}

fn map_response_encoding_error(error: &private_wire_writer::EncodeError) -> ResponseEncodingError {
    match error {
        private_wire_writer::EncodeError::LimitExceeded => ResponseEncodingError::LimitExceeded,
        private_wire_writer::EncodeError::AllocationFailed(_) => {
            ResponseEncodingError::AllocationFailed
        }
        private_wire_writer::EncodeError::WireCodec(error) => match error.kind() {
            crate::wire_codec_common::WireCodecErrorKind::LimitExceeded => {
                ResponseEncodingError::LimitExceeded
            }
            crate::wire_codec_common::WireCodecErrorKind::AllocationFailed => {
                ResponseEncodingError::AllocationFailed
            }
            crate::wire_codec_common::WireCodecErrorKind::InvalidDocument
            | crate::wire_codec_common::WireCodecErrorKind::InvalidValue => {
                ResponseEncodingError::EncodingFailed
            }
        },
        _ => ResponseEncodingError::EncodingFailed,
    }
}

#[cfg(test)]
#[path = "../tests/unit/response_encoding_error_tests.rs"]
mod response_encoding_error_tests;

struct PendingClientBatchItemResponse {
    ephemeral_unique_identifiers: Vec<UniqueIdentifier>,
    unique_batch_item_id: Option<Vec<u8>>,
    outcome: ClientBatchOutcome,
    completed_encrypt_state: Option<CompletedEncryptState>,
    extensions: Vec<ClientMessageExtension>,
    response_index: usize,
    #[cfg(test)]
    pending_owner_observer: Option<ZeroizationObserver>,
}

#[derive(Clone)]
struct CompletedEncryptState {
    init_gcm: Option<(Zeroizing<Vec<u8>>, MultipartEncryptGcmContext)>,
    finished_correlation: Option<Zeroizing<Vec<u8>>>,
}

#[cfg(test)]
impl Drop for ClientBatchItemResponse {
    fn drop(&mut self) {
        let Some(observer) = &self.pending_owner_observer else {
            return;
        };
        if let ClientBatchOutcome::Pending(pending) = &mut self.outcome {
            let asynchronous_correlation_value = &mut pending.asynchronous_correlation_value;
            asynchronous_correlation_value.as_mut_slice().zeroize();
            observer.observe_before_deallocation(asynchronous_correlation_value.as_slice());
        }
    }
}

impl ClientBatchItemResponse {
    /// Lends the exact response message bytes, including all batch items.
    ///
    /// The bytes are sensitive and stay in zeroizing storage for the lifetime
    /// of the response. The callback owns any copies it makes.
    pub fn with_raw_response_bytes<R>(&self, callback: impl for<'a> FnOnce(&'a [u8]) -> R) -> R {
        callback(self.wire_response.as_bytes())
    }

    /// Lends the associated Unique Batch Item ID, if the request supplied one.
    #[must_use]
    pub fn unique_batch_item_id(&self) -> Option<&[u8]> {
        self.unique_batch_item_id.as_deref()
    }

    /// Borrows the decoded ordered Response Payload, when one is present.
    ///
    /// `None` means the server response contained no Response Payload; an
    /// actual empty Structure returns an empty view. The view is tied to this
    /// result item, and it is not a byte-exact copy of the network message.
    #[must_use]
    pub fn raw(&self) -> Option<StructureView<'_>> {
        self.response.batch_items().nth(self.response_index)?.raw()
    }

    /// Borrows the common ordered Response Header TTLV for this batch result.
    #[must_use]
    pub fn response_header_raw(&self) -> Option<StructureView<'_>> {
        self.response.header().raw()
    }

    fn render_response(
        &self,
        limits: &CodecLimits,
        encoding: WireEncoding,
    ) -> Result<Zeroizing<String>, ResponseEncodingError> {
        render_response_message(&self.response, limits, encoding)
    }

    /// Returns canonical uppercase TTLV hex for the complete retained response.
    ///
    /// The returned zeroizing string contains all response fields, including
    /// any secret values returned by the server. Use only for explicit
    /// inspection; it is never included in diagnostics or Debug output.
    ///
    /// # Errors
    ///
    /// Returns a payload-free error if the retained tree is invalid, the
    /// representation exceeds `limits`, or encoding cannot complete.
    pub fn ttlv_hex(
        &self,
        limits: &CodecLimits,
    ) -> Result<Zeroizing<String>, ResponseEncodingError> {
        self.render_response(limits, WireEncoding::Ttlv)
    }

    /// Returns the complete retained response encoded as OASIS KMIP JSON.
    ///
    /// The returned zeroizing string may contain secrets returned by the
    /// server and is not included in diagnostics or Debug output.
    ///
    /// # Errors
    ///
    /// Returns a payload-free error if the retained tree is invalid, the
    /// representation exceeds `limits`, or encoding cannot complete.
    pub fn json(&self, limits: &CodecLimits) -> Result<Zeroizing<String>, ResponseEncodingError> {
        self.render_response(limits, WireEncoding::Json)
    }

    /// Returns the complete retained response encoded as OASIS KMIP XML.
    ///
    /// The returned zeroizing string may contain secrets returned by the
    /// server and is not included in diagnostics or Debug output.
    ///
    /// # Errors
    ///
    /// Returns a payload-free error if the retained tree is invalid, the
    /// representation exceeds `limits`, or encoding cannot complete.
    pub fn xml(&self, limits: &CodecLimits) -> Result<Zeroizing<String>, ResponseEncodingError> {
        self.render_response(limits, WireEncoding::Xml)
    }

    /// Lends the successful Discover Versions response list, when this item
    /// contains one.
    ///
    /// The returned slice preserves the server's source order and repeated
    /// Protocol Version values. `Some(&[])` is a successful empty response;
    /// Pending results, non-success results, and other operations return
    /// `None`.
    #[must_use]
    pub fn discover_versions_supported_versions(
        &self,
    ) -> Option<&[kmipkit_protocol::ProtocolVersion]> {
        self.outcome
            .discover_versions_response()?
            .supported_versions()
    }

    /// Borrows the identifier returned by a successful Create operation.
    #[must_use]
    pub fn create_identifier(&self) -> Option<&UniqueIdentifier> {
        self.outcome().create_response()?.unique_identifier()
    }

    /// Returns the typed item outcome.
    #[must_use]
    pub const fn outcome(&self) -> &ClientBatchOutcome {
        &self.outcome
    }

    /// Returns the accepted Message Extensions preserved from this response.
    ///
    /// Recognized critical extensions and non-critical extensions are
    /// preserved. An unrecognized critical extension causes execution to fail
    /// before a response is returned.
    #[must_use]
    pub fn extensions(&self) -> &[ClientMessageExtension] {
        &self.extensions
    }

    /// Returns the typed Set Endpoint Role response when this item contains one.
    #[must_use]
    pub const fn set_endpoint_role(&self) -> Option<&SetEndpointRoleResponse> {
        self.outcome.set_endpoint_role_response()
    }

    /// Returns the typed KMIP 3.0 response, including for a Pending result.
    #[must_use]
    pub const fn kmip30_response(&self) -> Option<&Kmip30OperationResponse> {
        self.outcome.kmip30_response()
    }

    /// Returns the typed Create Group response when this item contains one.
    #[must_use]
    pub const fn create_group_response(&self) -> Option<&CreateGroupResponse> {
        self.outcome.create_group_response()
    }

    /// Returns the typed Obliterate response when this item contains one.
    #[must_use]
    pub const fn obliterate_response(&self) -> Option<&ObliterateResponse> {
        self.outcome.obliterate_response()
    }

    /// Returns the typed Create User response when this item contains one.
    #[must_use]
    pub const fn create_user_response(&self) -> Option<&CreateUserResponse> {
        self.outcome.create_user_response()
    }

    /// Returns the typed Create Credential response when this item contains one.
    #[must_use]
    pub const fn create_credential_response(&self) -> Option<&CreateCredentialResponse> {
        self.outcome.create_credential_response()
    }

    /// Returns the typed Deactivate response when this item contains one.
    #[must_use]
    pub const fn deactivate_response(&self) -> Option<&DeactivateResponse> {
        self.outcome.deactivate_response()
    }

    /// Returns the typed Encapsulate response when this item contains one.
    #[must_use]
    pub const fn encapsulate_response(&self) -> Option<&EncapsulateResponse> {
        self.outcome.encapsulate_response()
    }

    /// Returns the typed Decapsulate response when this item contains one.
    #[must_use]
    pub const fn decapsulate_response(&self) -> Option<&DecapsulateResponse> {
        self.outcome.decapsulate_response()
    }

    /// Returns the typed Cancel response when this item is Cancel.
    #[must_use]
    pub fn cancel_response(&self) -> Option<CancelResponse<'_>> {
        if self.outcome.operation() != ClientOperation::Cancel {
            return None;
        }
        CancelResponse::try_from_response_item(
            self.response.batch_items().nth(self.response_index)?,
        )
        .ok()
    }

    /// Returns the validated identifiers retained by an Ephemeral response in wire order.
    #[must_use]
    pub fn ephemeral_unique_identifiers(&self) -> &[UniqueIdentifier] {
        &self.ephemeral_unique_identifiers
    }

    /// Returns the typed Poll response when this item is Poll.
    #[must_use]
    pub fn poll_response(&self) -> Option<PollResponse<'_>> {
        if self.outcome.operation() != ClientOperation::Poll {
            return None;
        }
        PollResponse::try_from_polled_operation_item(
            self.response.batch_items().nth(self.response_index)?,
        )
        .ok()
    }

    /// Returns the typed Process response when this item is Process.
    #[must_use]
    pub fn process_response(&self) -> Option<ProcessResponse<'_>> {
        if self.outcome.operation() != ClientOperation::Process {
            return None;
        }
        ProcessResponse::try_from_response_item(
            self.response.batch_items().nth(self.response_index)?,
        )
        .ok()
    }

    /// Returns the typed Query Asynchronous Requests response when this item is
    /// Query Asynchronous Requests.
    #[must_use]
    pub fn query_async_requests_response(&self) -> Option<QueryAsyncRequestsResponse<'_>> {
        if self.outcome.operation() != ClientOperation::QueryAsyncRequests {
            return None;
        }
        QueryAsyncRequestsResponse::try_from_response_item(
            self.response.batch_items().nth(self.response_index)?,
        )
        .ok()
    }
}

impl fmt::Debug for ClientBatchItemResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientBatchItemResponse")
            .field(
                "has_unique_batch_item_id",
                &self.unique_batch_item_id.is_some(),
            )
            .field("outcome", &self.outcome)
            .field("extension_count", &self.extensions.len())
            .finish_non_exhaustive()
    }
}

/// Results for one explicitly executed typed request batch.
pub struct ClientBatchResponse {
    items: Vec<ClientBatchItemResponse>,
}

impl ClientBatchResponse {
    /// Wraps a single [`ClientBatchOutcome`] for FFI handle projection (e.g. S2C initiator results).
    #[doc(hidden)]
    #[allow(clippy::missing_panics_doc)]
    pub fn from_single_outcome_for_ffi(outcome: ClientBatchOutcome) -> Self {
        let op_raw = outcome.operation().raw();
        let status_raw = outcome.result().status().raw();
        let make_tag = |raw: u32| -> Tag {
            RawTag::new(raw)
                .and_then(|t| t.try_checked())
                .expect("valid synthetic tag")
                .into()
        };
        let mut version_struct = Structure::new();
        let _ = version_struct
            .try_push(Item::new(make_tag(0x0042_006A), Value::integer(2)).expect("valid item"));
        let _ = version_struct
            .try_push(Item::new(make_tag(0x0042_006B), Value::integer(1)).expect("valid item"));
        let mut header_struct = Structure::new();
        let _ = header_struct.try_push(
            Item::new(make_tag(0x0042_0069), Value::structure(version_struct)).expect("valid item"),
        );
        let _ = header_struct
            .try_push(Item::new(make_tag(0x0042_0092), Value::date_time(0)).expect("valid item"));
        let _ = header_struct
            .try_push(Item::new(make_tag(0x0042_000D), Value::integer(1)).expect("valid item"));
        let mut batch_item_struct = Structure::new();
        let _ = batch_item_struct.try_push(
            Item::new(make_tag(0x0042_005C), Value::enumeration(op_raw)).expect("valid item"),
        );
        let _ = batch_item_struct.try_push(
            Item::new(make_tag(0x0042_007F), Value::enumeration(status_raw)).expect("valid item"),
        );
        if status_raw == 0 && !matches!(op_raw, 0x1b | 0x1c) {
            let _ = batch_item_struct.try_push(
                Item::new(make_tag(0x0042_007C), Value::structure(Structure::new()))
                    .expect("valid item"),
            );
        }
        let mut msg_struct = Structure::new();
        let _ = msg_struct.try_push(
            Item::new(make_tag(0x0042_007A), Value::structure(header_struct)).expect("valid item"),
        );
        let _ = msg_struct.try_push(
            Item::new(make_tag(0x0042_000F), Value::structure(batch_item_struct))
                .expect("valid item"),
        );
        let response = Arc::new(
            ResponseMessage::try_from_ttlv(msg_struct)
                .expect("synthetic single-outcome response message is valid"),
        );
        let wire_response = Arc::new(kmipkit_transport::TransportResponse::new(Vec::new()));
        Self {
            items: vec![ClientBatchItemResponse {
                ephemeral_unique_identifiers: Vec::new(),
                unique_batch_item_id: None,
                outcome,
                extensions: Vec::new(),
                response,
                wire_response,
                response_index: 0,
                #[cfg(test)]
                pending_owner_observer: None,
            }],
        }
    }

    /// Lends the original complete response bytes when the batch has a result.
    pub fn with_raw_response_bytes<R>(
        &self,
        callback: impl for<'a> FnOnce(&'a [u8]) -> R,
    ) -> Option<R> {
        Some(self.items.first()?.with_raw_response_bytes(callback))
    }

    /// Returns the number of batch results returned by the server.
    ///
    /// A server may omit results for batch items it did not process after a
    /// failure with the Stop or Undo continuation option. In that case this
    /// count is smaller than the request batch size.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns whether the response contains no batch results.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns a result by its index among returned results.
    ///
    /// When a Stop or Undo batch omits unprocessed items, results for the
    /// returned items remain in request order and can be correlated through
    /// [`ClientBatchItemResponse::unique_batch_item_id`].
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&ClientBatchItemResponse> {
        self.items.get(index)
    }

    /// Iterates over the results in request order, independent of response order.
    #[must_use = "use the iterator or explicitly ignore its results"]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &ClientBatchItemResponse> + '_ {
        self.items.iter()
    }

    /// Borrows the ordered Response Header TTLV when this response has an item.
    #[must_use]
    pub fn response_header_raw(&self) -> Option<StructureView<'_>> {
        self.items.first()?.response_header_raw()
    }
}

fn take_single_item_response(
    mut items: Vec<ClientBatchItemResponse>,
) -> Result<ClientBatchItemResponse, ClientError> {
    items.pop().ok_or_else(|| {
        protocol_failure_at(
            protocol_error(ProtocolErrorKind::MalformedMessage),
            RequestDeliveryState::ResponseStarted,
        )
    })
}

impl fmt::Debug for ClientBatchResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientBatchResponse")
            .field("item_count", &self.items.len())
            .finish()
    }
}

fn take_single_response(
    mut response: ClientBatchResponse,
) -> Result<ClientBatchItemResponse, ClientError> {
    response.items.pop().ok_or_else(|| {
        protocol_failure_at(
            protocol_error(ProtocolErrorKind::MalformedMessage),
            RequestDeliveryState::ResponseStarted,
        )
    })
}

/// Synchronous typed KMIP client execution foundation.
///
/// Admitted operations are explicit variants of the typed [`ClientRequest`]
/// set, including discovery, creation, attribute, and asynchronous operations.
/// Production construction accepts validated transport
/// configuration and retains the immutable client extension configuration;
/// callers cannot inject an arbitrary transport implementation.
///
/// See `docs/user-guide/en/client-execution.md` in the repository for current
/// scope, limits, redaction, and transport boundaries.
const MAX_TRACKED_PENDING_OPERATIONS: usize = 256;

#[derive(Clone)]
struct MultipartEncryptGcmContext {
    tag_bytes: Option<usize>,
    iv_bits: Option<i32>,
    expected_uid: Option<UniqueIdentifier>,
}

pub struct Client {
    transport: ClientTransport,
    configuration: ClientConfiguration,
    pending_operations: Vec<(Zeroizing<Vec<u8>>, BatchIdentity)>,
    multipart_encrypt_contexts: Vec<(Zeroizing<Vec<u8>>, MultipartEncryptGcmContext)>,
    #[cfg(test)]
    request_owner_observer: Option<private_wire_writer::ZeroizationObserver>,
    #[cfg(test)]
    pending_owner_observer: Option<private_wire_writer::ZeroizationObserver>,
    #[cfg(test)]
    limits_identity_observer: Option<LimitsIdentityObserver>,
}

enum ClientTransport {
    RawTls(RawTlsTransport),
    Https(HttpsTransport),
    #[cfg(test)]
    Test(TestTransport),
}

/// Internal profile checks applied at distinct exchange boundaries.
///
/// Keeping this contract inside the client crate lets the fake-transport tests
/// exercise post-response delivery handling without registering synthetic
/// rules in the production profile registry.
pub(super) trait ProfileExchangeValidator {
    fn validate_transport(&self, transport: ProfileTransport)
    -> Result<(), ProfileValidationError>;

    fn validate_request(&self, request: &RequestMessage) -> Result<(), ProfileValidationError>;

    fn validate_request_with_context(
        &self,
        request: &RequestMessage,
        _context: &ProfileValidationContext,
    ) -> Result<(), ProfileValidationError> {
        self.validate_request(request)
    }

    fn includes_original_creation_date_rule(&self) -> bool {
        false
    }

    fn validate_response(
        &self,
        request: &RequestMessage,
        response: &ResponseMessage,
    ) -> Result<(), ProfileValidationError>;

    fn validate_response_with_context(
        &self,
        request: &RequestMessage,
        response: &ResponseMessage,
        _context: &ProfileValidationContext,
    ) -> Result<(), ProfileValidationError> {
        self.validate_response(request, response)
    }
}

impl ProfileExchangeValidator for ProfileValidationResult {
    fn validate_transport(
        &self,
        transport: ProfileTransport,
    ) -> Result<(), ProfileValidationError> {
        Self::validate_transport(self, transport)
    }

    fn validate_request(&self, request: &RequestMessage) -> Result<(), ProfileValidationError> {
        Self::validate_request(self, request)
    }

    fn validate_request_with_context(
        &self,
        request: &RequestMessage,
        context: &ProfileValidationContext,
    ) -> Result<(), ProfileValidationError> {
        Self::validate_request_with_context(self, request, context)
    }

    fn includes_original_creation_date_rule(&self) -> bool {
        self.requirement_ids()
            .iter()
            .any(|id| id == "KMIPKIT-REQ-SPEC-4.38-003")
    }

    fn validate_response(
        &self,
        request: &RequestMessage,
        response: &ResponseMessage,
    ) -> Result<(), ProfileValidationError> {
        Self::validate_response(self, request, response)
    }

    fn validate_response_with_context(
        &self,
        request: &RequestMessage,
        response: &ResponseMessage,
        context: &ProfileValidationContext,
    ) -> Result<(), ProfileValidationError> {
        Self::validate_response_with_context(self, request, response, context)
    }
}

#[cfg(test)]
#[path = "../tests/unit/production_transport_selection_tests.rs"]
mod production_transport_selection_tests;

impl ClientTransport {
    fn profile_transport(&self) -> ProfileTransport {
        match self {
            Self::RawTls(_) => ProfileTransport::RawTtlvTls,
            Self::Https(_) => ProfileTransport::Https,
            #[cfg(test)]
            Self::Test(_) => ProfileTransport::RawTtlvTls,
        }
    }

    fn from_configuration(configuration: TransportConfig) -> Result<Self, ClientError> {
        if configuration.target_uri().is_some() {
            HttpsTransport::new(configuration)
                .map(Self::Https)
                .map_err(transport_configuration_error)
        } else {
            RawTlsTransport::new(configuration)
                .map(Self::RawTls)
                .map_err(transport_configuration_error)
        }
    }

    fn exchange(
        &mut self,
        request: &[u8],
        max_response_bytes: usize,
        options: &RequestOptions,
    ) -> Result<kmipkit_transport::TransportResponse, kmipkit_transport::TransportError> {
        match self {
            Self::RawTls(transport) => {
                transport.exchange_with_options(request, max_response_bytes, options)
            }
            Self::Https(transport) => {
                transport.exchange_with_options(request, max_response_bytes, options)
            }
            #[cfg(test)]
            Self::Test(transport) => {
                transport.exchange_with_options(request, max_response_bytes, options)
            }
        }
    }
}

fn transport_configuration_error(error: TransportConfigError) -> ClientError {
    ClientError::validation(
        ClientCauseCategory::InvalidInput,
        RequestDeliveryState::NotSent,
        error,
    )
}

impl Client {
    pub(crate) const fn configured_protocol_version(&self) -> ProtocolVersion {
        self.configuration.protocol_version()
    }

    /// Executes one Discover Versions request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn discover_versions(
        &mut self,
        request: DiscoverVersionsRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.discover_versions_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Discover Versions request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn discover_versions_with_options(
        &mut self,
        request: DiscoverVersionsRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::DiscoverVersions(request),
            limits,
            request_options,
        )
    }

    /// Executes one Delegated Login request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn delegated_login(
        &mut self,
        request: DelegatedLoginRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.delegated_login_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Delegated Login request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn delegated_login_with_options(
        &mut self,
        request: DelegatedLoginRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::DelegatedLogin(request),
            limits,
            request_options,
        )
    }

    /// Executes one Login request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn login(
        &mut self,
        request: LoginRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.login_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Login request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn login_with_options(
        &mut self,
        request: LoginRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Login(request), limits, request_options)
    }

    /// Executes one Logout request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn logout(
        &mut self,
        request: LogoutRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.logout_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Logout request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn logout_with_options(
        &mut self,
        request: LogoutRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Logout(request), limits, request_options)
    }

    /// Executes one Get request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn get(
        &mut self,
        request: GetRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.get_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Get request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn get_with_options(
        &mut self,
        request: GetRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Get(request), limits, request_options)
    }

    /// Executes one Locate request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn locate(
        &mut self,
        request: LocateRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.locate_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Locate request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn locate_with_options(
        &mut self,
        request: LocateRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Locate(request), limits, request_options)
    }

    /// Executes one Add Attribute request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn add_attribute(
        &mut self,
        request: AddAttributeRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.add_attribute_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Add Attribute request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn add_attribute_with_options(
        &mut self,
        request: AddAttributeRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::AddAttribute(request),
            limits,
            request_options,
        )
    }

    /// Executes one Adjust Attribute request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn adjust_attribute(
        &mut self,
        request: AdjustAttributeRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.adjust_attribute_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Adjust Attribute request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn adjust_attribute_with_options(
        &mut self,
        request: AdjustAttributeRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::AdjustAttribute(request),
            limits,
            request_options,
        )
    }

    /// Executes one Delete Attribute request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn delete_attribute(
        &mut self,
        request: DeleteAttributeRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.delete_attribute_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Delete Attribute request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn delete_attribute_with_options(
        &mut self,
        request: DeleteAttributeRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::DeleteAttribute(request),
            limits,
            request_options,
        )
    }

    /// Executes one Modify Attribute request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn modify_attribute(
        &mut self,
        request: ModifyAttributeRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.modify_attribute_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Modify Attribute request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn modify_attribute_with_options(
        &mut self,
        request: ModifyAttributeRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::ModifyAttribute(request),
            limits,
            request_options,
        )
    }

    /// Executes one Set Attribute request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn set_attribute(
        &mut self,
        request: SetAttributeRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.set_attribute_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Set Attribute request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn set_attribute_with_options(
        &mut self,
        request: SetAttributeRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::SetAttribute(request),
            limits,
            request_options,
        )
    }

    /// Executes one Get Attributes request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn get_attributes(
        &mut self,
        request: GetAttributesRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.get_attributes_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Get Attributes request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn get_attributes_with_options(
        &mut self,
        request: GetAttributesRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::GetAttributes(request),
            limits,
            request_options,
        )
    }

    /// Executes one Encrypt request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn encrypt(
        &mut self,
        request: EncryptRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.encrypt_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Encrypt request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn encrypt_with_options(
        &mut self,
        request: EncryptRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Encrypt(request), limits, request_options)
    }

    /// Executes one Decrypt request in one exchange without polling or retrying.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn decrypt(
        &mut self,
        request: DecryptRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.decrypt_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Decrypt request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn decrypt_with_options(
        &mut self,
        request: DecryptRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Decrypt(request), limits, request_options)
    }

    /// Creates a typed client from its immutable extension configuration and
    /// one validated production transport configuration.
    ///
    /// The endpoint selects raw TLS or HTTPS. Construction completes TLS
    /// policy setup without resolving the endpoint or opening a socket. The
    /// client does not accept caller-implemented transports or raw request
    /// bytes.
    ///
    /// # Errors
    ///
    /// Returns sanitized `InvalidInput`/`NotSent` if the selected adapter
    /// cannot be created from the supplied validated configuration.
    pub fn new(
        configuration: ClientConfiguration,
        transport_configuration: TransportConfig,
    ) -> Result<Self, ClientError> {
        let transport = ClientTransport::from_configuration(transport_configuration)?;
        Ok(Self {
            transport,
            configuration,
            pending_operations: Vec::new(),
            multipart_encrypt_contexts: Vec::new(),
            #[cfg(test)]
            request_owner_observer: None,
            #[cfg(test)]
            pending_owner_observer: None,
            #[cfg(test)]
            limits_identity_observer: None,
        })
    }

    /// Executes one explicitly supplied typed request batch and performs one exchange.
    ///
    /// The same borrowed `limits` value reaches the private request writer and
    /// response decoder. The response byte cap is exactly
    /// [`CodecLimits::max_message_bytes`]. No Poll, Cancel, retry, failover,
    /// implicit Discover Versions call, or background wait is performed.
    ///
    /// Every request advertises `Attestation Capable Indicator = True` because
    /// the public protocol API can construct an Attestation Credential. This
    /// client does not generate or verify attestation evidence. A Request
    /// Message contains Authentication data only when the caller explicitly
    /// attaches it to the `ClientBatch`; when present, it is encoded once in
    /// the Request Header and is never retained in client configuration. The
    /// server remains responsible for accepting or rejecting that data.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    // The approved API takes ownership of the caller's typed batch. It keeps
    // the execution lifetime local and avoids retaining request values after
    // the synchronous exchange completes.
    #[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
    pub fn execute(
        &mut self,
        batch: ClientBatch,
        limits: &CodecLimits,
    ) -> Result<ClientBatchResponse, ClientError> {
        self.execute_with_options(batch, limits, &RequestOptions::default())
    }

    /// Executes one typed request batch with per-exchange timeout overrides.
    ///
    /// Unspecified timeout phases inherit the validated transport
    /// configuration's timeout policy. The same borrowed `limits` value
    /// bounds request encoding and response decoding, and exactly
    /// `limits.max_message_bytes()` is passed as the response byte cap.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    #[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
    pub fn execute_with_options(
        &mut self,
        batch: ClientBatch,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchResponse, ClientError> {
        self.execute_inner(batch, limits, request_options, None)
    }

    /// Executes one typed request batch after explicitly validating a client
    /// profile selection for this exchange.
    ///
    /// The selection is validated before request encoding or transport I/O.
    /// A profile remains unavailable until every applicable requirement has a
    /// complete typed rule and category-appropriate executable test. Request
    /// preflight checks only rules observable from the request and explicitly
    /// supplied context; it does not attest caller-owned obligations. In
    /// particular, the caller remains responsible for IV/Counter/Nonce when
    /// required by the selected wrapping method and for TTLV-encoding wrapped
    /// Key Value plaintext when Encoding Option is absent (KMIP Specification
    /// v2.1 §3.3, Tables 14–15). Success does not by itself establish profile
    /// conformance. Preflight also does not enforce multi-exchange workflows;
    /// for archived Locate results, the caller issues Recover and then Get
    /// after successful preceding results (KMIP Specification v2.1 §6.1.28).
    /// If Recover returns Pending, the caller may explicitly issue Poll with
    /// its correlation value under §6.1.42; this method does not poll
    /// implicitly or establish that the server will complete the operation.
    /// The ordinary [`Self::execute`] method remains unprofiled.
    ///
    /// # Errors
    ///
    /// Returns stable profile error IDs with `NotSent` for selection or
    /// outbound-rule failures, and preserves the exchange delivery state for
    /// response-rule failures.
    #[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
    pub fn execute_with_profiles(
        &mut self,
        batch: ClientBatch,
        selection: &ProfileValidationSelection,
        limits: &CodecLimits,
    ) -> Result<ClientBatchResponse, ClientError> {
        self.execute_with_profiles_and_options(batch, selection, limits, &RequestOptions::default())
    }

    /// Executes one typed request batch with explicit profile selection and
    /// per-exchange timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns the same profile, protocol, and transport failures as
    /// [`Self::execute_with_profiles`], preserving the strongest delivery
    /// evidence.
    #[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
    pub fn execute_with_profiles_and_options(
        &mut self,
        batch: ClientBatch,
        selection: &ProfileValidationSelection,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchResponse, ClientError> {
        let profiles = selection.validate().map_err(|error| {
            ClientError::profile_validation(error, RequestDeliveryState::NotSent)
        })?;
        self.execute_inner_with_context(
            batch,
            limits,
            request_options,
            Some(&profiles),
            &ProfileValidationContext::new(),
        )
    }

    /// Executes one typed request batch with profile selection and explicit
    /// caller-attested object state bound to this exchange's batch items.
    /// `KMIPKit` never infers or caches these facts.
    ///
    /// # Errors
    ///
    /// Returns profile, protocol, or transport errors. Caller-state failures
    /// occur before transport I/O and redact object identifiers and values.
    #[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
    pub fn execute_with_profiles_and_context(
        &mut self,
        batch: ClientBatch,
        selection: &ProfileValidationSelection,
        context: &ProfileValidationContext,
        limits: &CodecLimits,
    ) -> Result<ClientBatchResponse, ClientError> {
        self.execute_with_profiles_and_context_and_options(
            batch,
            selection,
            context,
            limits,
            &RequestOptions::default(),
        )
    }

    /// Executes one typed request batch with explicit profile selection,
    /// caller-attested state, and per-exchange timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns the same failures as
    /// [`Self::execute_with_profiles_and_context`], preserving delivery state.
    #[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
    pub fn execute_with_profiles_and_context_and_options(
        &mut self,
        batch: ClientBatch,
        selection: &ProfileValidationSelection,
        context: &ProfileValidationContext,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchResponse, ClientError> {
        let profiles = selection.validate().map_err(|error| {
            ClientError::profile_validation(error, RequestDeliveryState::NotSent)
        })?;
        self.execute_inner_with_context(batch, limits, request_options, Some(&profiles), context)
    }

    /// Executes the shared exchange path with an already selected profile validator.
    pub(super) fn execute_inner(
        &mut self,
        batch: ClientBatch,
        limits: &CodecLimits,
        request_options: &RequestOptions,
        profiles: Option<&dyn ProfileExchangeValidator>,
    ) -> Result<ClientBatchResponse, ClientError> {
        self.execute_inner_with_context(
            batch,
            limits,
            request_options,
            profiles,
            &ProfileValidationContext::new(),
        )
    }

    fn execute_inner_with_context(
        &mut self,
        batch: ClientBatch,
        limits: &CodecLimits,
        request_options: &RequestOptions,
        profiles: Option<&dyn ProfileExchangeValidator>,
        profile_context: &ProfileValidationContext,
    ) -> Result<ClientBatchResponse, ClientError> {
        if let Some(profiles) = profiles {
            profiles
                .validate_transport(self.transport.profile_transport())
                .map_err(|error| {
                    ClientError::profile_validation(error, RequestDeliveryState::NotSent)
                })?;
        }
        let effective_version =
            resolve_and_gate_version(&self.configuration, request_options, &batch)?;

        let options = validate_batch(&batch, effective_version).map_err(|error| {
            ClientError::validation(
                ClientCauseCategory::InvalidInput,
                RequestDeliveryState::NotSent,
                error,
            )
        })?;
        validate_typed_request_preflight(
            &batch,
            effective_version,
            profiles.is_some_and(ProfileExchangeValidator::includes_original_creation_date_rule),
        )?;
        validate_request_extension_ownership(&batch, &self.configuration).map_err(|error| {
            ClientError::validation(
                ClientCauseCategory::InvalidInput,
                RequestDeliveryState::NotSent,
                error,
            )
        })?;
        let mutation_policy =
            validate_attribute_mutation_preflight(&batch, effective_version, profiles.is_some())?;
        validate_query_batch_limits(&batch, limits)
            .map_err(|error| protocol_failure_at(error, RequestDeliveryState::NotSent))?;

        let mut request_identities = batch
            .items
            .iter()
            .map(BatchIdentity::from_request)
            .collect::<Vec<_>>();
        self.attach_pending_poll_identities(&mut request_identities)?;
        let maximum_response_size = maximum_response_size_for_batch(&batch, limits);
        let request_message =
            build_and_validate_request_message(batch, &options, maximum_response_size)?;
        let profile_request = if profiles.is_some() {
            Some(
                clone_request_message(&request_message, limits)
                    .map_err(|error| protocol_failure_at(error, RequestDeliveryState::NotSent))?,
            )
        } else {
            None
        };
        if let Some(profiles) = profiles {
            profiles
                .validate_request_with_context(&request_message, profile_context)
                .map_err(|error| {
                    ClientError::profile_validation(error, RequestDeliveryState::NotSent)
                })?;
        }
        if let Some(mutation_policy) = mutation_policy {
            mutation_policy?;
        }
        let (response_message, wire_response, response_delivery_state) =
            self.exchange_operation(request_message, limits, request_options)?;
        let profile_response = if profiles.is_some() {
            Some(
                clone_response_message(&response_message)
                    .map_err(|error| protocol_failure_at(error, response_delivery_state))?,
            )
        } else {
            None
        };

        let (validated_response, completed_encrypt_states) = validate_response(
            &request_identities,
            &options,
            response_message,
            wire_response,
            self.configuration.extension_registry(),
            limits,
            #[cfg(test)]
            self.pending_owner_observer.as_ref(),
        )
        .map_err(|failure| match failure.response_ttlv {
            Some(response_ttlv) => ClientError::protocol_response(
                failure.error,
                response_delivery_state,
                response_ttlv,
            ),
            None => ClientError::protocol(failure.error, response_delivery_state),
        })?;

        if let (Some(profiles), Some(profile_request), Some(profile_response)) =
            (profiles, profile_request, profile_response)
        {
            profiles
                .validate_response_with_context(
                    &profile_request,
                    &profile_response,
                    profile_context,
                )
                .map_err(|error| ClientError::profile_validation(error, response_delivery_state))?;
        }

        self.update_pending_operations(
            &request_identities,
            &validated_response,
            &completed_encrypt_states,
        );
        Ok(validated_response)
    }

    /// Executes one Encrypt, MAC, or Sign request through an explicit local
    /// Usage Allocation guard.
    ///
    /// The request must name the exact object identifier returned by the
    /// successful allocation. The caller supplies a positive cost in the
    /// context's caller-known Usage Limits Unit. Cost is not inferred from
    /// operation type or input length. This context accounts only for calls
    /// routed through this method; reservations do not prove server use.
    ///
    /// A complete Success or Failure response keeps the reservation. Only
    /// `NotSent` delivery evidence releases it. No retry or Poll is performed.
    /// Use [`Self::execute_guarded_protection_with_asynchronous_indicator`]
    /// when the caller explicitly permits a Pending response.
    ///
    /// # Errors
    ///
    /// Returns a sanitized `NotSent` validation error for an unsupported
    /// operation, missing or mismatched identifier, invalid cost, or cost
    /// above the locally available allocation. Otherwise returns the standard
    /// execution error with the strongest available delivery evidence.
    #[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
    pub fn execute_guarded_protection(
        &mut self,
        context: &mut UsageAllocationContext,
        request: ClientRequest,
        cost: i64,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_guarded_protection_inner(context, request, cost, None, limits)
    }

    /// Executes one guarded Encrypt, MAC, or Sign request with an explicit
    /// KMIP Asynchronous Indicator.
    ///
    /// This method is the only guarded convenience path that accepts Pending.
    /// Pending retains the local reservation, preserves its correlation value,
    /// and never triggers Poll automatically.
    ///
    /// # Errors
    ///
    /// Returns a sanitized `NotSent` validation error for an unsupported
    /// operation, missing or mismatched identifier, invalid cost, or cost
    /// above the locally available allocation. Otherwise returns the standard
    /// execution error with the strongest available delivery evidence.
    #[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
    pub fn execute_guarded_protection_with_asynchronous_indicator(
        &mut self,
        context: &mut UsageAllocationContext,
        request: ClientRequest,
        cost: i64,
        asynchronous_indicator: u32,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_guarded_protection_inner(
            context,
            request,
            cost,
            Some(asynchronous_indicator),
            limits,
        )
    }

    fn execute_guarded_protection_inner(
        &mut self,
        context: &mut UsageAllocationContext,
        request: ClientRequest,
        cost: i64,
        asynchronous_indicator: Option<u32>,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        reserve_guarded_protection(context, &request, cost)?;

        let mut batch = ClientBatch::new(ClientBatchItem::new(request));
        if let Some(indicator) = asynchronous_indicator {
            batch = batch.with_asynchronous_indicator(indicator);
        }
        match self.execute_one_typed_batch(batch, limits, &RequestOptions::default()) {
            Ok(response) => Ok(response),
            Err(error) => {
                context.settle_after_error(cost, error.delivery_state());
                Err(error)
            }
        }
    }

    /// Executes one typed protection batch item through the local Usage
    /// Allocation guard and returns the standard one-item batch response.
    ///
    /// The original item is consumed intact, so its Unique Batch Item ID and
    /// Message Extensions are preserved. Only typed Encrypt, MAC, and Sign
    /// requests are accepted.
    ///
    /// # Errors
    ///
    /// Returns a sanitized `NotSent` validation error for an unsupported
    /// operation, missing or mismatched identifier, invalid cost, or cost
    /// above the locally available allocation. Otherwise returns the standard
    /// execution error with delivery evidence.
    pub fn execute_guarded_protection_item(
        &mut self,
        context: &mut UsageAllocationContext,
        item: ClientBatchItem,
        cost: i64,
        limits: &CodecLimits,
    ) -> Result<ClientBatchResponse, ClientError> {
        self.execute_guarded_protection_item_inner(context, item, cost, None, limits)
    }

    /// Executes one guarded typed protection batch item with an explicit
    /// Asynchronous Indicator, preserving its item metadata.
    ///
    /// Pending retains the reservation and never triggers Poll automatically.
    ///
    /// # Errors
    ///
    /// Returns a sanitized `NotSent` validation error for an unsupported
    /// operation, missing or mismatched identifier, invalid cost, or cost
    /// above the locally available allocation. Otherwise returns the standard
    /// execution error with delivery evidence.
    pub fn execute_guarded_protection_item_with_asynchronous_indicator(
        &mut self,
        context: &mut UsageAllocationContext,
        item: ClientBatchItem,
        cost: i64,
        asynchronous_indicator: u32,
        limits: &CodecLimits,
    ) -> Result<ClientBatchResponse, ClientError> {
        self.execute_guarded_protection_item_inner(
            context,
            item,
            cost,
            Some(asynchronous_indicator),
            limits,
        )
    }

    fn execute_guarded_protection_item_inner(
        &mut self,
        context: &mut UsageAllocationContext,
        item: ClientBatchItem,
        cost: i64,
        asynchronous_indicator: Option<u32>,
        limits: &CodecLimits,
    ) -> Result<ClientBatchResponse, ClientError> {
        reserve_guarded_protection(context, item.request(), cost)?;

        let mut batch = ClientBatch::new(item);
        if let Some(indicator) = asynchronous_indicator {
            batch = batch.with_asynchronous_indicator(indicator);
        }
        match self.execute_with_options(batch, limits, &RequestOptions::default()) {
            Ok(response) => Ok(response),
            Err(error) => {
                context.settle_after_error(cost, error.delivery_state());
                Err(error)
            }
        }
    }

    /// Executes one typed Certify request through the shared batch writer.
    ///
    /// Use the execute method with a one-item batch and an explicit
    /// Asynchronous Indicator when the caller wants to accept Operation
    /// Pending. This convenience method leaves batch options at their defaults
    /// and never performs an implicit Poll or retry.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn certify(
        &mut self,
        request: CertifyRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.certify_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Certify request with transport timeout overrides.
    ///
    /// The request uses the shared writer and one-exchange lifecycle.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn certify_with_options(
        &mut self,
        request: CertifyRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Certify(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Check request through the shared batch writer.
    ///
    /// Use an explicitly ordered multi-item [`ClientBatch`] when Check should
    /// consume a preceding ID Placeholder. The convenience method does not
    /// select batch policy options, perform an implicit Poll, or retry.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn check(
        &mut self,
        request: CheckRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.check_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Check request with transport timeout overrides.
    ///
    /// The request uses the shared writer, response bounds, and one-exchange
    /// lifecycle. It does not evaluate server policy locally or alter the
    /// caller's batch options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn check_with_options(
        &mut self,
        request: CheckRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Check(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Obtain Lease request through the shared batch writer.
    ///
    /// Use an explicitly ordered multi-item [`ClientBatch`] when the request
    /// should consume a preceding ID Placeholder. This method does not track
    /// lease expiry, perform an implicit Poll, or retry.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn obtain_lease(
        &mut self,
        request: ObtainLeaseRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.obtain_lease_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Obtain Lease request with transport timeout overrides.
    ///
    /// The shared writer performs one exchange and preserves the server's
    /// returned Lease Time and Last Change Date without creating local state.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn obtain_lease_with_options(
        &mut self,
        request: ObtainLeaseRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::ObtainLease(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Re-certify request through the shared batch writer.
    ///
    /// Use an explicitly ordered multi-item [`ClientBatch`] when the request
    /// should consume a preceding ID Placeholder. This method performs one
    /// exchange and never polls or retries implicitly.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn recertify(
        &mut self,
        request: RecertifyRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.recertify_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Re-certify request with transport timeout overrides.
    ///
    /// The server owns certificate creation and Replacement/Replaced links;
    /// this method performs one exchange and preserves the typed result.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn recertify_with_options(
        &mut self,
        request: RecertifyRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Recertify(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Re-key request through the shared batch writer.
    ///
    /// Use an explicitly ordered multi-item [`ClientBatch`] when the request
    /// should consume a preceding ID Placeholder. This method performs one
    /// exchange and never polls or retries implicitly.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn rekey(
        &mut self,
        request: RekeyRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.rekey_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Re-key request with transport timeout overrides.
    ///
    /// The server owns replacement key generation and Replacement/Replaced
    /// links; this method performs one exchange and preserves the typed result.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn rekey_with_options(
        &mut self,
        request: RekeyRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Rekey(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Re-key Key Pair request through the shared batch writer.
    ///
    /// Use an explicitly ordered multi-item [`ClientBatch`] when the request
    /// should consume a preceding ID Placeholder. This method performs one
    /// exchange and never polls or retries implicitly.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn rekey_key_pair(
        &mut self,
        request: RekeyKeyPairRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.rekey_key_pair_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Re-key Key Pair request with timeout overrides.
    ///
    /// The server generates the replacement key pair and maintains its links;
    /// `KMIPKit` performs one exchange and preserves both returned identifiers.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn rekey_key_pair_with_options(
        &mut self,
        request: RekeyKeyPairRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::RekeyKeyPair(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Re-Provision request through the shared batch writer.
    ///
    /// Re-Provision replaces the server-side client credential. The method
    /// sends one exchange, preserves the returned result, and does not retain
    /// or alter local credential state.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn reprovision(
        &mut self,
        request: ReProvisionRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.reprovision_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Re-Provision request with transport timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn reprovision_with_options(
        &mut self,
        request: ReProvisionRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::ReProvision(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Register request through the shared batch writer.
    ///
    /// A successful response exposes the server-assigned Unique Identifier.
    /// The operation performs one exchange and never retries automatically.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn register(
        &mut self,
        request: RegisterRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.register_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Register request with transport timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn register_with_options(
        &mut self,
        request: RegisterRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Register(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Revoke request through the shared batch writer.
    ///
    /// The method reports the server result and does not simulate or track the
    /// server-side lifecycle transition. It sends one exchange and never retries.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn revoke(
        &mut self,
        request: RevokeRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.revoke_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Revoke request with transport timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn revoke_with_options(
        &mut self,
        request: RevokeRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Revoke(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Activate request through the shared batch writer.
    ///
    /// Use the execute method with a one-item batch and an explicit
    /// Asynchronous Indicator when the caller wants to accept Operation
    /// Pending. This convenience method leaves batch options at their defaults.
    /// The client reports the server result and does not mutate local or remote
    /// object state.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn activate(
        &mut self,
        request: ActivateRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.activate_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Activate request with transport timeout overrides.
    ///
    /// The request uses the shared writer, response bounds, and one-exchange
    /// lifecycle. The client reports the server result without simulating the
    /// server-only object-state effect from KMIP v2.1 §6.1.1.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn activate_with_options(
        &mut self,
        request: ActivateRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Activate(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Archive request through the shared batch writer.
    ///
    /// Use the execute method with a one-item batch and an explicit
    /// Asynchronous Indicator when the caller wants to accept Operation
    /// Pending. This convenience method leaves batch options at their defaults.
    /// Archive is a server-directed preference; this method does not claim
    /// archival has completed.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn archive(
        &mut self,
        request: ArchiveRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.archive_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Archive request with transport timeout overrides.
    ///
    /// The request uses the shared writer, response bounds, and one-exchange
    /// lifecycle. It expresses the caller's archival preference and returns
    /// the server's result without claiming that archival has completed.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn archive_with_options(
        &mut self,
        request: ArchiveRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Archive(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Destroy request through the shared batch writer.
    ///
    /// Use the execute method with a one-item batch and an explicit
    /// Asynchronous Indicator when the caller wants to accept Operation
    /// Pending. This convenience method leaves batch options at their defaults.
    /// The client reports the server result and does not mutate local or remote
    /// object state.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn destroy(
        &mut self,
        request: DestroyRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.destroy_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Destroy request with transport timeout overrides.
    ///
    /// The request uses the shared writer, response bounds, and one-exchange
    /// lifecycle. The client reports the server result without simulating the
    /// server-only object-state effect from KMIP v2.1 §6.1.15.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn destroy_with_options(
        &mut self,
        request: DestroyRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Destroy(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one typed Recover request through the shared batch writer.
    ///
    /// Use the execute method with a one-item batch and an explicit
    /// Asynchronous Indicator when the caller wants to accept Operation
    /// Pending. This convenience method leaves batch options at their defaults.
    /// Any later Poll or Get is a separate caller action.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn recover(
        &mut self,
        request: RecoverRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.recover_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Recover request with transport timeout overrides.
    ///
    /// The request uses the shared writer, response bounds, and one-exchange
    /// lifecycle. It returns the server's result; any later Poll or Get remains
    /// a separate caller action.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn recover_with_options(
        &mut self,
        request: RecoverRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Recover(request))),
            limits,
            request_options,
        )?;
        take_single_item_response(response.items)
    }

    /// Executes one Get Constraints request through one transport exchange.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn get_constraints(
        &mut self,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.get_constraints_with_options(limits, &RequestOptions::default())
    }

    /// Executes one Get Constraints request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn get_constraints_with_options(
        &mut self,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::get_constraints(), limits, request_options)
    }

    /// Executes one Get Attribute List request through one transport exchange.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn get_attribute_list(
        &mut self,
        request: GetAttributeListRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.get_attribute_list_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Set Constraints request through one transport exchange.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn set_constraints(
        &mut self,
        request: SetConstraintsRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.set_constraints_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Set Defaults request through one transport exchange.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn set_defaults(
        &mut self,
        request: SetDefaultsRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.set_defaults_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Get Usage Allocation request through one transport exchange.
    ///
    /// Use `execute` with an explicit asynchronous indicator when the caller
    /// wants to accept Operation Pending. This method does not poll or retry.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn get_usage_allocation(
        &mut self,
        request: GetUsageAllocationRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.get_usage_allocation_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one certificate-chain Validate request with one exchange.
    ///
    /// The server selects trust and validation policy. Use an explicit
    /// asynchronous batch to accept Pending; this call does not poll or retry.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error with request-delivery evidence.
    pub fn validate(
        &mut self,
        request: ValidateRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.validate_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one RNG Retrieve request through one transport exchange.
    ///
    /// Pending results remain explicit for the caller to resume. This method
    /// does not poll or retry.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn rng_retrieve(
        &mut self,
        request: RngRetrieveRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.rng_retrieve_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one explicitly selected Log request with one exchange.
    ///
    /// The caller must not send secrets to the server log. Use an explicit
    /// asynchronous batch when Pending is desired; no implicit Poll occurs.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error with request-delivery evidence.
    pub fn log(
        &mut self,
        request: LogRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.log_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one explicitly selected Interop request with one exchange.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error with request-delivery evidence. The caller
    /// can use an asynchronous batch to accept Pending without an implicit Poll.
    pub fn interop(
        &mut self,
        request: InteropRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.interop_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one RNG Seed request through one transport exchange.
    ///
    /// Seed bytes are treated as secret material. Pending results remain
    /// explicit for the caller to resume; this method does not poll or retry.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn rng_seed(
        &mut self,
        request: RngSeedRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.rng_seed_with_options(request, limits, &RequestOptions::default())
    }

    /// Forwards one explicit PKCS#11 request (§6.1.37, Table 273) in one exchange.
    /// The server performs the function. No retry or implicit Poll occurs.
    ///
    /// # Errors
    /// Returns sanitized validation/protocol/transport errors with delivery evidence.
    pub fn pkcs11(
        &mut self,
        request: Pkcs11Request,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.pkcs11_with_options(request, limits, &RequestOptions::default())
    }

    /// Forwards one PKCS#11 request using per-exchange timeout overrides.
    ///
    /// # Errors
    /// Returns sanitized validation/protocol/transport errors with delivery evidence.
    pub fn pkcs11_with_options(
        &mut self,
        request: Pkcs11Request,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::pkcs11(request), limits, options)
    }

    /// Executes one client-to-server Ping request.
    ///
    /// A successful result confirms that the server returned a successful KMIP
    /// Ping response; it is not a general service-health guarantee. This method
    /// uses one exchange and does not retry.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn ping(&mut self, limits: &CodecLimits) -> Result<ClientBatchItemResponse, ClientError> {
        self.ping_with_options(limits, &RequestOptions::default())
    }

    /// Executes one Ping request with per-exchange timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn ping_with_options(
        &mut self,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::ping()),
            limits,
            request_options,
        )?;
        take_single_response(response)
    }

    /// Executes one explicit Query request through the shared exchange path.
    ///
    /// The server response reports the values selected by this Query. It does
    /// not prove that the client independently enforces those capabilities.
    /// The method performs one exchange and does not retry or issue follow-up
    /// operations.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn query(
        &mut self,
        request: QueryRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.query_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Query request with per-exchange timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn query_with_options(
        &mut self,
        request: QueryRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::query(request)),
            limits,
            request_options,
        )?;
        take_single_response(response)
    }

    /// Executes one Set Endpoint Role request (§6.1.54) with one exchange.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn set_endpoint_role(
        &mut self,
        request: SetEndpointRoleRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.set_endpoint_role_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Set Endpoint Role request (§6.1.54) with per-exchange timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn set_endpoint_role_with_options(
        &mut self,
        request: SetEndpointRoleRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::set_endpoint_role(request)),
            limits,
            request_options,
        )?;
        take_single_response(response)
    }

    /// Negotiates role reversal and takes ownership of the same raw TTLV/TLS connection.
    ///
    /// # Errors
    ///
    /// Returns an error if the active transport cannot reverse roles, the peer
    /// fails the operation, or its accepted role differs from the requested role.
    pub fn reverse_endpoint_role(
        mut self,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<crate::RoleReversedSession, ClientError> {
        let encoding = options
            .wire_encoding()
            .unwrap_or(self.configuration.wire_encoding());
        let ClientTransport::RawTls(transport) = &mut self.transport else {
            return Err(protocol_failure_at(
                protocol_error(ProtocolErrorKind::UnsupportedValue),
                RequestDeliveryState::NotSent,
            ));
        };
        if encoding != WireEncoding::Ttlv {
            return Err(protocol_failure_at(
                protocol_error(ProtocolErrorKind::UnsupportedValue),
                RequestDeliveryState::NotSent,
            ));
        }
        transport.prepare_role_reversal();
        let role = kmipkit_protocol::EndpointRole::CLIENT;
        let reply = self.set_endpoint_role_with_options(
            SetEndpointRoleRequest::new(role),
            limits,
            options,
        )?;
        if reply.set_endpoint_role().is_none_or(|reply| {
            reply.endpoint_role() != Some(role) || reply.result().status().raw() != 0
        }) {
            return Err(protocol_failure_at(
                protocol_error(ProtocolErrorKind::InvalidValue),
                RequestDeliveryState::ResponseStarted,
            ));
        }
        let ClientTransport::RawTls(transport) = self.transport else {
            return Err(protocol_failure_at(
                protocol_error(ProtocolErrorKind::UnsupportedValue),
                RequestDeliveryState::ResponseStarted,
            ));
        };
        let stream = transport.into_role_reversed().ok_or_else(|| {
            protocol_failure_at(
                protocol_error(ProtocolErrorKind::InvalidValue),
                RequestDeliveryState::ResponseStarted,
            )
        })?;
        Ok(crate::RoleReversedSession::new(stream).with_client_configuration(self.configuration))
    }

    pub(crate) fn from_resumed_transport(
        transport: RawTlsTransport,
        configuration: ClientConfiguration,
    ) -> Self {
        Self {
            transport: ClientTransport::RawTls(transport),
            configuration,
            pending_operations: Vec::new(),
            multipart_encrypt_contexts: Vec::new(),
            #[cfg(test)]
            request_owner_observer: None,
            #[cfg(test)]
            pending_owner_observer: None,
            #[cfg(test)]
            limits_identity_observer: None,
        }
    }

    /// Executes one Derive Key request with caller-selected derivation inputs.
    ///
    /// The request travels through one server exchange. `KMIPKit` does not
    /// perform local derivation and never retries an operation automatically.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn derive_key(
        &mut self,
        request: DeriveKeyRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.derive_key_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Derive Key request with transport timeout overrides.
    ///
    /// The operation uses the shared request writer and one exchange.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn derive_key_with_options(
        &mut self,
        request: DeriveKeyRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::DeriveKey(request), limits, options)
    }

    /// Executes one typed Export request with caller-selected format and wrapping options.
    ///
    /// This method makes one server exchange. `KMIPKit` does not wrap,
    /// compress, or convert the returned material locally and never retries.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn export(
        &mut self,
        request: ExportRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.export_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Export request with transport timeout overrides.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn export_with_options(
        &mut self,
        request: ExportRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Export(request), limits, options)
    }

    /// Executes one typed Import request without locally importing or unwrapping the object.
    ///
    /// This method makes one server exchange and never retries.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn import(
        &mut self,
        request: ImportRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.import_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Import request with transport timeout overrides.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn import_with_options(
        &mut self,
        request: ImportRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Import(request), limits, options)
    }

    /// Executes one typed Join Split Key request using caller-supplied threshold context.
    ///
    /// The client validates that every transmitted identifier has a known
    /// threshold and that the identifier count meets the maximum threshold.
    /// Thresholds remain local and are not encoded into the KMIP request. The
    /// server performs the join; `KMIPKit` does not combine key material locally
    /// and does not retry.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn join_split_key(
        &mut self,
        request: JoinSplitKeyRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.join_split_key_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Join Split Key request with transport timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn join_split_key_with_options(
        &mut self,
        request: JoinSplitKeyRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::JoinSplitKey(request), limits, options)
    }

    /// Executes one Hash request through the shared writer and performs one
    /// exchange without calculating a hash locally or retrying.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn hash(
        &mut self,
        request: HashRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.hash_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Hash request with transport timeout overrides.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn hash_with_options(
        &mut self,
        request: HashRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Hash(request), limits, options)
    }

    /// Executes one MAC request through the shared writer without local MAC
    /// calculation or automatic retry.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn mac(
        &mut self,
        request: MacRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.mac_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one MAC request with transport timeout overrides.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn mac_with_options(
        &mut self,
        request: MacRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Mac(request), limits, options)
    }

    /// Executes one MAC Verify request through the shared writer without
    /// local verification or automatic retry.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn mac_verify(
        &mut self,
        request: MacVerifyRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.mac_verify_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one MAC Verify request with transport timeout overrides.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn mac_verify_with_options(
        &mut self,
        request: MacVerifyRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::MacVerify(request), limits, options)
    }

    /// Executes one Sign request through the shared writer without local
    /// signing or automatic retry.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn sign(
        &mut self,
        request: SignRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.sign_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Sign request with transport timeout overrides.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn sign_with_options(
        &mut self,
        request: SignRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::Sign(request), limits, options)
    }

    /// Executes one Signature Verify request through the shared writer without
    /// local verification or automatic retry.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn signature_verify(
        &mut self,
        request: SignatureVerifyRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.signature_verify_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Signature Verify request with transport timeout overrides.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn signature_verify_with_options(
        &mut self,
        request: SignatureVerifyRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::SignatureVerify(request), limits, options)
    }

    /// Executes one KMIP 3.0 Create Group request.
    ///
    /// The effective protocol version must support KMIP 3.0; otherwise the
    /// request is rejected locally with delivery state `NotSent`.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_group(
        &mut self,
        request: CreateGroupRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.create_group_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one KMIP 3.0 Create Group request with per-exchange options.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_group_with_options(
        &mut self,
        request: CreateGroupRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::create_group(request), limits, options)
    }

    /// Executes one KMIP 3.0 Obliterate request.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn obliterate(
        &mut self,
        request: ObliterateRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.obliterate_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one KMIP 3.0 Obliterate request with per-exchange options.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn obliterate_with_options(
        &mut self,
        request: ObliterateRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::obliterate(request), limits, options)
    }

    /// Executes one KMIP 3.0 Create User request.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_user(
        &mut self,
        request: CreateUserRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.create_user_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one KMIP 3.0 Create User request with per-exchange options.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_user_with_options(
        &mut self,
        request: CreateUserRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::create_user(request), limits, options)
    }

    /// Executes one KMIP 3.0 Create Credential request.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_credential(
        &mut self,
        request: CreateCredentialRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.create_credential_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one KMIP 3.0 Create Credential request with per-exchange options.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_credential_with_options(
        &mut self,
        request: CreateCredentialRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::create_credential(request), limits, options)
    }

    /// Executes one KMIP 3.0 Deactivate request.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn deactivate(
        &mut self,
        request: DeactivateRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.deactivate_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one KMIP 3.0 Deactivate request with per-exchange options.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn deactivate_with_options(
        &mut self,
        request: DeactivateRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::deactivate(request), limits, options)
    }

    /// Executes one KMIP 3.0 Encapsulate request.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn encapsulate(
        &mut self,
        request: EncapsulateRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.encapsulate_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one KMIP 3.0 Encapsulate request with per-exchange options.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn encapsulate_with_options(
        &mut self,
        request: EncapsulateRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::encapsulate(request), limits, options)
    }

    /// Executes one KMIP 3.0 Decapsulate request.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn decapsulate(
        &mut self,
        request: DecapsulateRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.decapsulate_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one KMIP 3.0 Decapsulate request with per-exchange options.
    ///
    /// # Errors
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn decapsulate_with_options(
        &mut self,
        request: DecapsulateRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::decapsulate(request), limits, options)
    }

    fn execute_one_typed_request(
        &mut self,
        request: ClientRequest,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_batch(
            ClientBatch::new(ClientBatchItem::new(request)),
            limits,
            options,
        )
    }

    pub(crate) fn execute_one_typed_batch(
        &mut self,
        batch: ClientBatch,
        limits: &CodecLimits,
        options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let response = self.execute_with_options(batch, limits, options)?;
        take_single_item_response(response.items)
    }

    /// Executes one Get Attribute List request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn get_attribute_list_with_options(
        &mut self,
        request: GetAttributeListRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::get_attribute_list(request),
            limits,
            request_options,
        )
    }

    /// Executes one Set Constraints request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn set_constraints_with_options(
        &mut self,
        request: SetConstraintsRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::set_constraints(request),
            limits,
            request_options,
        )
    }

    /// Executes one Set Defaults request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn set_defaults_with_options(
        &mut self,
        request: SetDefaultsRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::set_defaults(request),
            limits,
            request_options,
        )
    }

    /// Executes one Get Usage Allocation request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn get_usage_allocation_with_options(
        &mut self,
        request: GetUsageAllocationRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::get_usage_allocation(request),
            limits,
            request_options,
        )
    }

    /// Executes one Validate request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn validate_with_options(
        &mut self,
        request: ValidateRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::validate(request), limits, request_options)
    }

    /// Executes one RNG Retrieve request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn rng_retrieve_with_options(
        &mut self,
        request: RngRetrieveRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(
            ClientRequest::rng_retrieve(request),
            limits,
            request_options,
        )
    }

    /// Executes one Log request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn log_with_options(
        &mut self,
        request: LogRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::log(request), limits, request_options)
    }

    /// Executes one Interop request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn interop_with_options(
        &mut self,
        request: InteropRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::interop(request), limits, request_options)
    }

    /// Executes one RNG Seed request with per-exchange transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with delivery evidence.
    pub fn rng_seed_with_options(
        &mut self,
        request: RngSeedRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.execute_one_typed_request(ClientRequest::rng_seed(request), limits, request_options)
    }

    /// Executes one typed Create request through the shared batch writer.
    ///
    /// Use [`Self::execute`] with a one-item batch and an explicit
    /// Asynchronous Indicator when the caller wants to accept Operation
    /// Pending. This convenience method leaves batch options at their defaults.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create(
        &mut self,
        request: CreateRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.create_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Create request with transport timeout overrides.
    ///
    /// The request uses the same writer, response bounds, and one-exchange
    /// lifecycle as [`Self::execute_with_options`].
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_with_options(
        &mut self,
        request: CreateRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let mut response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::Create(request))),
            limits,
            request_options,
        )?;
        response.items.pop().ok_or_else(|| {
            protocol_failure_at(
                protocol_error(ProtocolErrorKind::MalformedMessage),
                RequestDeliveryState::ResponseStarted,
            )
        })
    }

    /// Executes one typed Create Key Pair request through the shared batch writer.
    ///
    /// Use [`Self::execute`] with a one-item batch and an explicit
    /// Asynchronous Indicator when the caller wants to accept Operation
    /// Pending. This convenience method leaves batch options at their defaults.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_key_pair(
        &mut self,
        request: CreateKeyPairRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.create_key_pair_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Create Key Pair request with transport timeout overrides.
    ///
    /// The request uses the same writer, response bounds, and one-exchange
    /// lifecycle as [`Self::execute_with_options`].
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_key_pair_with_options(
        &mut self,
        request: CreateKeyPairRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let mut response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::CreateKeyPair(request))),
            limits,
            request_options,
        )?;
        response.items.pop().ok_or_else(|| {
            protocol_failure_at(
                protocol_error(ProtocolErrorKind::MalformedMessage),
                RequestDeliveryState::ResponseStarted,
            )
        })
    }

    /// Executes one typed Create Split Key request through the shared batch writer.
    ///
    /// The request advertises the local response byte limit as KMIP
    /// `Maximum Response Size`, clamped to the field's signed 32-bit range.
    /// Use [`Self::execute`] with a one-item batch and an explicit
    /// Asynchronous Indicator when the caller wants to accept Operation
    /// Pending. This convenience method leaves batch options at their defaults.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_split_key(
        &mut self,
        request: CreateSplitKeyRequest,
        limits: &CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        self.create_split_key_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one typed Create Split Key request with transport timeout overrides.
    ///
    /// The request uses the shared writer, response bounds, and one-exchange
    /// lifecycle. Its `Maximum Response Size` is derived from `limits`.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// strongest available request-delivery evidence.
    pub fn create_split_key_with_options(
        &mut self,
        request: CreateSplitKeyRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        let mut response = self.execute_with_options(
            ClientBatch::new(ClientBatchItem::new(ClientRequest::CreateSplitKey(request))),
            limits,
            request_options,
        )?;
        response.items.pop().ok_or_else(|| {
            protocol_failure_at(
                protocol_error(ProtocolErrorKind::MalformedMessage),
                RequestDeliveryState::ResponseStarted,
            )
        })
    }

    #[allow(clippy::too_many_lines)]
    fn exchange_operation(
        &mut self,
        request_message: RequestMessage,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<
        (
            ResponseMessage,
            kmipkit_transport::TransportResponse,
            RequestDeliveryState,
        ),
        ClientError,
    > {
        let strict_endpoint_role = self.configuration.strict_endpoint_role();
        if strict_endpoint_role {
            for item in request_message
                .batch_items()
                .filter(|item| item.operation() == Some(SET_ENDPOINT_ROLE_OPERATION))
            {
                SetEndpointRoleRequest::try_from_request_item_strict(item).map_err(|_| {
                    protocol_failure_at(
                        protocol_error(ProtocolErrorKind::InvalidValue),
                        RequestDeliveryState::NotSent,
                    )
                })?;
            }
        }
        let request_header = request_message.header();
        let hashed_password = request_header
            .with_authentication(|authentication| hashed_password_algorithm(&authentication))
            .flatten();
        let verify_server_proof =
            hashed_password.is_some() && request_header.protocol_version().major() >= 3;
        let proof = if verify_server_proof {
            let digest = hashed_password.and_then(hashed_password_digest);
            let secrets = self.configuration.server_hashed_password_secrets();
            Some(digest.zip(secrets).ok_or_else(|| {
                protocol_failure_at(
                    ProtocolError::new(
                        ProtocolErrorKind::UnsupportedValue,
                        ProtocolCauseCategory::InvalidValue,
                        std::io::Error::other(
                            "KMIP 3.0 Hashed Password requires proof secrets and a supported hash",
                        ),
                    ),
                    RequestDeliveryState::NotSent,
                )
            })?)
        } else {
            None
        };

        let encoding = request_options
            .wire_encoding()
            .unwrap_or(self.configuration.wire_encoding());
        let resolved_options = request_options.with_wire_encoding(encoding);
        let request_item = root_message_item(request_message.into_ttlv())
            .map_err(|error| protocol_failure_at(error, RequestDeliveryState::NotSent))?;
        let permit = OperationEncodingPermit::mint();

        #[cfg(test)]
        let cleanup_observer = self.request_owner_observer.clone();
        #[cfg(test)]
        let encoding_observer = private_wire_writer::EncodingObserver::default();
        let encoded = private_wire_writer::encode_for_execute(
            &request_item,
            limits,
            encoding,
            permit,
            #[cfg(test)]
            self.limits_identity_observer.as_ref(),
            #[cfg(test)]
            &encoding_observer,
            #[cfg(test)]
            cleanup_observer,
        )
        .map_err(|error| {
            let protocol = ProtocolError::new(
                ProtocolErrorKind::InvalidValue,
                ProtocolCauseCategory::InvalidEncoding,
                error,
            );
            protocol_failure_at(protocol, RequestDeliveryState::NotSent)
        })?;

        let transport_result = self.transport.exchange(
            encoded.as_bytes(),
            limits.max_message_bytes(),
            &resolved_options,
        );
        drop(encoded);

        let response = transport_result.map_err(|error| {
            if error.cause_category() == TransportCauseCategory::EncodingMismatch {
                let protocol = ProtocolError::new(
                    ProtocolErrorKind::MalformedMessage,
                    ProtocolCauseCategory::InvalidEncoding,
                    std::io::Error::other("response media type did not match selected encoding"),
                );
                protocol_failure_at(protocol, error.delivery_state())
            } else {
                ClientError::transport(error)
            }
        })?;
        let decoded = decode_transport_response(
            response,
            limits,
            encoding,
            #[cfg(test)]
            self.limits_identity_observer.as_ref(),
        )?;
        if hashed_password.is_some() {
            let header = decoded.0.header();
            let verified = header.with_server_hashed_password(|received| {
                !received.is_empty()
                    && proof.is_none_or(|(digest, secrets)| {
                        verify_server_hashed_password(
                            digest,
                            secrets,
                            header.time_stamp(),
                            received,
                        )
                    })
            });
            if verified != Some(true) {
                return Err(protocol_failure_at(
                    protocol_error(ProtocolErrorKind::InvalidValue),
                    decoded.2,
                ));
            }
        }
        if strict_endpoint_role {
            for item in decoded
                .0
                .batch_items()
                .filter(|item| item.operation() == Some(SET_ENDPOINT_ROLE_OPERATION))
            {
                SetEndpointRoleResponse::try_from_response_item_strict(item).map_err(|_| {
                    protocol_failure_at(protocol_error(ProtocolErrorKind::InvalidValue), decoded.2)
                })?;
            }
        }
        Ok(decoded)
    }

    /// Executes one explicit Poll request and returns the original operation's
    /// state without polling again when it remains Pending.
    ///
    /// The request uses the exact correlation bytes in `request`. Poll itself
    /// is not marked asynchronous; its Pending result describes the original
    /// operation under OASIS KMIP v2.1 §6.1.38.
    ///
    /// The caller decides whether another Poll is appropriate:
    ///
    /// ```
    /// use kmipkit_client::{Client, ClientError};
    /// use kmipkit_protocol::PollRequest;
    /// use kmipkit_ttlv::codec::CodecLimits;
    ///
    /// fn poll_once(
    ///     client: &mut Client,
    ///     correlation: &[u8],
    /// ) -> Result<bool, ClientError> {
    ///     let outcome = client.execute_poll(
    ///         PollRequest::new(correlation),
    ///         &CodecLimits::defaults(),
    ///     )?;
    ///     if outcome.is_pending() {
    ///         let _ = outcome.with_asynchronous_correlation_value(|bytes| bytes.len());
    ///     }
    ///     Ok(outcome.is_pending())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_poll(
        &mut self,
        request: PollRequest,
        limits: &CodecLimits,
    ) -> Result<ClientOperationOutcome, ClientError> {
        self.execute_poll_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Poll request with per-exchange timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_poll_with_options(
        &mut self,
        request: PollRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientOperationOutcome, ClientError> {
        self.execute_poll_with_header(request, AsyncRequestHeader::new(), limits, request_options)
    }

    /// Executes one Poll request with caller-selected Request Header fields
    /// (such as Authentication and Client Correlation Value) and transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_poll_with_header(
        &mut self,
        request: PollRequest,
        header: AsyncRequestHeader,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientOperationOutcome, ClientError> {
        let correlation = Zeroizing::new(request.asynchronous_correlation_value().to_vec());
        let tracked_original = self.find_pending_operation(&correlation).cloned();
        let original_operation = match (
            request.original_operation(),
            tracked_original.as_ref().map(|identity| identity.operation),
        ) {
            (Some(explicit), Some(tracked)) if explicit != tracked => {
                return Err(protocol_failure_at(
                    protocol_error(ProtocolErrorKind::InvalidValue),
                    RequestDeliveryState::NotSent,
                ));
            }
            (Some(explicit), _) => Some(explicit),
            (None, tracked) => tracked,
        };
        let payload = request
            .to_ttlv_payload()
            .map_err(|error| protocol_failure_at(error, RequestDeliveryState::NotSent))?;
        drop(request);
        let outcome = self.execute_async_request_with_poll_context(
            POLL_OPERATION,
            payload,
            ClientOperation::Poll,
            None,
            None,
            original_operation,
            tracked_original.as_ref(),
            header,
            limits,
            request_options,
        )?;
        if outcome.result().status().raw() != RESULT_STATUS_PENDING {
            self.remove_pending_operation(&correlation);
        }
        Ok(outcome)
    }

    /// Executes one explicit Cancel request and verifies the successful response
    /// echoes the exact correlation bytes supplied by the caller.
    ///
    /// Cancel is synchronous under OASIS KMIP v2.1 §6.1.5; a Pending response
    /// is rejected even when the original operation was asynchronous.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_cancel(
        &mut self,
        request: CancelRequest,
        limits: &CodecLimits,
    ) -> Result<ClientOperationOutcome, ClientError> {
        self.execute_cancel_with_options(request, limits, &RequestOptions::default())
    }

    /// Executes one Cancel request with per-exchange timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_cancel_with_options(
        &mut self,
        request: CancelRequest,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientOperationOutcome, ClientError> {
        self.execute_cancel_with_header(request, AsyncRequestHeader::new(), limits, request_options)
    }

    /// Executes one Cancel request with caller-selected Request Header fields
    /// (such as Authentication and Client Correlation Value) and transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_cancel_with_header(
        &mut self,
        request: CancelRequest,
        header: AsyncRequestHeader,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientOperationOutcome, ClientError> {
        let correlation = request.asynchronous_correlation_value();
        let payload = request
            .to_ttlv_payload()
            .map_err(|error| protocol_failure_at(error, RequestDeliveryState::NotSent))?;
        let outcome = self.execute_async_request(
            CANCEL_OPERATION,
            payload,
            ClientOperation::Cancel,
            None,
            Some(correlation),
            header,
            limits,
            request_options,
        )?;
        drop(request);
        Ok(outcome)
    }

    /// Executes one explicit Process request using the caller-selected
    /// Asynchronous Indicator for the Process operation itself.
    ///
    /// A Pending Process outcome is returned directly; `KMIPKit` does not wait,
    /// Poll, or claim that a later Poll will complete.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_process(
        &mut self,
        request: ProcessRequest,
        asynchronous_indicator: Option<u32>,
        limits: &CodecLimits,
    ) -> Result<ClientOperationOutcome, ClientError> {
        self.execute_process_with_options(
            request,
            asynchronous_indicator,
            limits,
            &RequestOptions::default(),
        )
    }

    /// Executes one Process request with per-exchange timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_process_with_options(
        &mut self,
        request: ProcessRequest,
        asynchronous_indicator: Option<u32>,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientOperationOutcome, ClientError> {
        self.execute_process_with_header(
            request,
            asynchronous_indicator,
            AsyncRequestHeader::new(),
            limits,
            request_options,
        )
    }

    /// Executes one Process request with caller-selected Request Header fields
    /// (such as Authentication and Client Correlation Value) and transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_process_with_header(
        &mut self,
        request: ProcessRequest,
        asynchronous_indicator: Option<u32>,
        header: AsyncRequestHeader,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientOperationOutcome, ClientError> {
        validate_follow_up_indicator(asynchronous_indicator)?;
        let payload = request
            .to_ttlv_payload()
            .map_err(|error| protocol_failure_at(error, RequestDeliveryState::NotSent))?;
        drop(request);
        self.execute_async_request(
            PROCESS_OPERATION,
            payload,
            ClientOperation::Process,
            asynchronous_indicator,
            None,
            header,
            limits,
            request_options,
        )
    }

    /// Executes one Query Asynchronous Requests operation and exposes its
    /// response payload generically as a generic TTLV structure.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_query_async_requests(
        &mut self,
        request: QueryAsyncRequestsRequest,
        asynchronous_indicator: Option<u32>,
        limits: &CodecLimits,
    ) -> Result<ClientOperationOutcome, ClientError> {
        self.execute_query_async_requests_with_options(
            request,
            asynchronous_indicator,
            limits,
            &RequestOptions::default(),
        )
    }

    /// Executes one Query Asynchronous Requests operation with per-exchange
    /// timeout overrides.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_query_async_requests_with_options(
        &mut self,
        request: QueryAsyncRequestsRequest,
        asynchronous_indicator: Option<u32>,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientOperationOutcome, ClientError> {
        validate_follow_up_indicator(asynchronous_indicator)?;
        let payload = request
            .to_ttlv_payload()
            .map_err(|error| protocol_failure_at(error, RequestDeliveryState::NotSent))?;
        drop(request);
        self.execute_async_request(
            QUERY_ASYNCHRONOUS_REQUESTS_OPERATION,
            payload,
            ClientOperation::QueryAsyncRequests,
            asynchronous_indicator,
            None,
            AsyncRequestHeader::new(),
            limits,
            request_options,
        )
    }

    /// Executes one Query Asynchronous Requests operation with caller-selected
    /// Request Header fields and transport options.
    ///
    /// # Errors
    ///
    /// Returns a sanitized validation, protocol, or transport error with the
    /// request delivery state when available.
    pub fn execute_query_async_requests_with_header(
        &mut self,
        request: QueryAsyncRequestsRequest,
        asynchronous_indicator: Option<u32>,
        header: AsyncRequestHeader,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientOperationOutcome, ClientError> {
        validate_follow_up_indicator(asynchronous_indicator)?;
        let payload = request
            .to_ttlv_payload()
            .map_err(|error| protocol_failure_at(error, RequestDeliveryState::NotSent))?;
        drop(request);
        self.execute_async_request(
            QUERY_ASYNCHRONOUS_REQUESTS_OPERATION,
            payload,
            ClientOperation::QueryAsyncRequests,
            asynchronous_indicator,
            None,
            header,
            limits,
            request_options,
        )
    }

    #[allow(clippy::too_many_arguments)] // Keeps each validated async-operation field explicit.
    #[allow(clippy::too_many_arguments)]
    fn execute_async_request(
        &mut self,
        operation: u32,
        payload: Structure,
        kind: ClientOperation,
        asynchronous_indicator: Option<u32>,
        expected_cancel_correlation: Option<&[u8]>,
        async_header: AsyncRequestHeader,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientOperationOutcome, ClientError> {
        self.execute_async_request_with_poll_context(
            operation,
            payload,
            kind,
            asynchronous_indicator,
            expected_cancel_correlation,
            None,
            None,
            async_header,
            limits,
            request_options,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_async_request_with_poll_context(
        &mut self,
        operation: u32,
        payload: Structure,
        kind: ClientOperation,
        asynchronous_indicator: Option<u32>,
        expected_cancel_correlation: Option<&[u8]>,
        poll_original_operation: Option<u32>,
        poll_tracked_original: Option<&BatchIdentity>,
        async_header: AsyncRequestHeader,
        limits: &CodecLimits,
        request_options: &RequestOptions,
    ) -> Result<ClientOperationOutcome, ClientError> {
        let effective_version = request_options
            .protocol_version()
            .unwrap_or_else(|| self.configuration.protocol_version());

        kmipkit_protocol::VersionGate::validate_operation(effective_version, operation).map_err(
            |error| {
                ClientError::validation(
                    ClientCauseCategory::InvalidInput,
                    RequestDeliveryState::NotSent,
                    error,
                )
            },
        )?;

        let request_message = build_async_request_message(
            operation,
            payload,
            asynchronous_indicator,
            effective_version,
            async_header,
        )
        .map_err(|error| protocol_failure_at(error, RequestDeliveryState::NotSent))?;
        let (response, wire_response, delivery_state) =
            self.exchange_operation(request_message, limits, request_options)?;
        let (outcome, completed_encrypt_state) = validate_async_response(
            response,
            wire_response,
            operation,
            kind,
            asynchronous_indicator,
            expected_cancel_correlation,
            poll_original_operation,
            poll_tracked_original,
            self.configuration.extension_registry(),
            limits,
            effective_version,
        )
        .map_err(|error| protocol_failure_at(error, delivery_state))?;
        if let Some(state) = completed_encrypt_state {
            self.apply_completed_encrypt_state(&state);
        }
        Ok(outcome)
    }

    fn find_pending_operation(&self, correlation: &[u8]) -> Option<&BatchIdentity> {
        self.pending_operations
            .iter()
            .rev()
            .find(|(stored, _)| stored.as_slice() == correlation)
            .map(|(_, identity)| identity)
    }

    fn record_pending_operation(&mut self, correlation: &[u8], identity: BatchIdentity) {
        self.remove_pending_operation(correlation);
        if self.pending_operations.len() >= MAX_TRACKED_PENDING_OPERATIONS {
            self.pending_operations.remove(0);
        }
        self.pending_operations
            .push((Zeroizing::new(correlation.to_vec()), identity));
    }

    fn remove_pending_operation(&mut self, correlation: &[u8]) {
        self.pending_operations
            .retain(|(stored, _)| stored.as_slice() != correlation);
    }

    fn attach_pending_poll_identities(
        &self,
        request_identities: &mut [BatchIdentity],
    ) -> Result<(), ClientError> {
        for identity in request_identities {
            if identity.operation == POLL_OPERATION {
                let Some(correlation) = identity.poll_correlation.as_deref() else {
                    continue;
                };
                if let Some(tracked) = self.find_pending_operation(correlation) {
                    if identity.poll_original_operation.is_none() {
                        identity.poll_original_operation = Some(tracked.operation);
                    }
                    identity.poll_tracked_original = Some(Box::new(tracked.clone()));
                }
            } else if is_crypto_operation(identity.operation)
                && let Some(correlation) = identity.encrypt_correlation.as_deref()
                && let Some(saved) = self.find_multipart_encrypt_context(correlation)
            {
                if identity.operation == ENCRYPT_OPERATION && identity.encrypt_multipart_final {
                    if let (Some(explicit_tag_bytes), Some(tracked_tag_bytes)) =
                        (identity.gcm_tag_bytes, saved.tag_bytes)
                        && explicit_tag_bytes != tracked_tag_bytes
                    {
                        return Err(protocol_failure_at(
                            protocol_error(ProtocolErrorKind::InvalidValue),
                            RequestDeliveryState::NotSent,
                        ));
                    }
                    identity.gcm_tag_bytes = identity.gcm_tag_bytes.or(saved.tag_bytes);
                    identity.gcm_iv_bits = identity.gcm_iv_bits.or(saved.iv_bits);
                }
                if let Some(tracked_uid) = saved.expected_uid.as_ref() {
                    if let Some(explicit_req_uid) = identity.expected_existing_uid.as_ref() {
                        if !explicit_req_uid.matches_explicit_literal_request(Some(tracked_uid)) {
                            return Err(protocol_failure_at(
                                protocol_error(ProtocolErrorKind::InvalidValue),
                                RequestDeliveryState::NotSent,
                            ));
                        }
                    } else {
                        identity.expected_existing_uid = Some(tracked_uid.clone());
                    }
                }
            }
        }
        Ok(())
    }

    fn record_multipart_encrypt_context(
        &mut self,
        correlation: &[u8],
        context: MultipartEncryptGcmContext,
    ) {
        if correlation.is_empty() {
            return;
        }
        self.remove_multipart_encrypt_context(correlation);
        if self.multipart_encrypt_contexts.len() >= MAX_TRACKED_PENDING_OPERATIONS {
            self.multipart_encrypt_contexts.remove(0);
        }
        self.multipart_encrypt_contexts
            .push((Zeroizing::new(correlation.to_vec()), context));
    }

    fn find_multipart_encrypt_context(
        &self,
        correlation: &[u8],
    ) -> Option<MultipartEncryptGcmContext> {
        self.multipart_encrypt_contexts
            .iter()
            .rev()
            .find(|(stored, _)| stored.as_slice() == correlation)
            .map(|(_, context)| context.clone())
    }

    fn remove_multipart_encrypt_context(&mut self, correlation: &[u8]) {
        self.multipart_encrypt_contexts
            .retain(|(stored, _)| stored.as_slice() != correlation);
    }

    fn apply_completed_encrypt_state(&mut self, state: &CompletedEncryptState) {
        if let Some((correlation, context)) = &state.init_gcm {
            self.record_multipart_encrypt_context(correlation, context.clone());
        }
        if let Some(correlation) = &state.finished_correlation {
            self.remove_multipart_encrypt_context(correlation);
        }
    }

    fn update_pending_operations(
        &mut self,
        request_identities: &[BatchIdentity],
        response: &ClientBatchResponse,
        completed_encrypt_states: &[Option<CompletedEncryptState>],
    ) {
        for ((req_identity, resp_item), poll_encrypt_state) in request_identities
            .iter()
            .zip(response.items.iter())
            .zip(completed_encrypt_states.iter())
        {
            if req_identity.operation == POLL_OPERATION {
                if !matches!(resp_item.outcome, ClientBatchOutcome::Pending(_)) {
                    if let Some(correlation) = req_identity.poll_correlation.as_deref() {
                        self.remove_pending_operation(correlation);
                    }
                    if let Some(state) = poll_encrypt_state {
                        self.apply_completed_encrypt_state(state);
                    }
                }
            } else if let ClientBatchOutcome::Pending(pending) = &resp_item.outcome {
                self.record_pending_operation(
                    pending.asynchronous_correlation_value.as_slice(),
                    req_identity.clone(),
                );
            } else if let Some(state) =
                extract_completed_encrypt_state(req_identity, &resp_item.outcome)
            {
                self.apply_completed_encrypt_state(&state);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn for_test<T: Transport + 'static>(transport: T) -> Self {
        Self::for_test_with_configuration(transport, empty_test_configuration())
    }

    #[cfg(test)]
    pub(super) fn for_test_with_options_observer<T: Transport + 'static>(
        transport: T,
        observed_options: std::rc::Rc<std::cell::RefCell<Vec<RequestOptions>>>,
    ) -> Self {
        Self {
            transport: ClientTransport::Test(TestTransport::with_options_observer(
                transport,
                observed_options,
            )),
            configuration: empty_test_configuration(),
            pending_operations: Vec::new(),
            multipart_encrypt_contexts: Vec::new(),
            request_owner_observer: None,
            pending_owner_observer: None,
            limits_identity_observer: None,
        }
    }

    #[cfg(test)]
    pub(super) fn for_test_with_configuration<T: Transport + 'static>(
        transport: T,
        configuration: ClientConfiguration,
    ) -> Self {
        Self {
            transport: ClientTransport::Test(TestTransport::new(transport)),
            configuration,
            pending_operations: Vec::new(),
            multipart_encrypt_contexts: Vec::new(),
            request_owner_observer: None,
            pending_owner_observer: None,
            limits_identity_observer: None,
        }
    }

    #[cfg(test)]
    pub(super) fn for_test_with_request_observer<T: Transport + 'static>(
        transport: T,
        observer: private_wire_writer::ZeroizationObserver,
    ) -> Self {
        Self {
            transport: ClientTransport::Test(TestTransport::new(transport)),
            configuration: empty_test_configuration(),
            pending_operations: Vec::new(),
            multipart_encrypt_contexts: Vec::new(),
            request_owner_observer: Some(observer),
            pending_owner_observer: None,
            limits_identity_observer: None,
        }
    }

    #[cfg(test)]
    pub(super) fn for_test_with_configuration_and_request_observer<T: Transport + 'static>(
        transport: T,
        configuration: ClientConfiguration,
        observer: private_wire_writer::ZeroizationObserver,
    ) -> Self {
        Self {
            transport: ClientTransport::Test(TestTransport::new(transport)),
            configuration,
            pending_operations: Vec::new(),
            multipart_encrypt_contexts: Vec::new(),
            request_owner_observer: Some(observer),
            pending_owner_observer: None,
            limits_identity_observer: None,
        }
    }

    #[cfg(test)]
    pub(super) fn for_test_with_limits_observer<T: Transport + 'static>(
        transport: T,
        observer: LimitsIdentityObserver,
    ) -> Self {
        Self {
            transport: ClientTransport::Test(TestTransport::new(transport)),
            configuration: empty_test_configuration(),
            pending_operations: Vec::new(),
            multipart_encrypt_contexts: Vec::new(),
            request_owner_observer: None,
            pending_owner_observer: None,
            limits_identity_observer: Some(observer),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test_with_lifecycle_observers<T: Transport + 'static>(
        transport: T,
        request_observer: ZeroizationObserver,
        pending_observer: ZeroizationObserver,
    ) -> Self {
        Self {
            transport: ClientTransport::Test(TestTransport::new(transport)),
            configuration: empty_test_configuration(),
            pending_operations: Vec::new(),
            multipart_encrypt_contexts: Vec::new(),
            request_owner_observer: Some(request_observer),
            pending_owner_observer: Some(pending_observer),
            limits_identity_observer: None,
        }
    }
}

#[cfg(test)]
pub(super) fn empty_test_configuration() -> ClientConfiguration {
    let registry = crate::extension_registry::client_extension_registry(
        Vec::new(),
        kmipkit_protocol::extension::defaults(),
    )
    .expect("an empty extension registry is valid");
    ClientConfiguration::new(registry)
}

struct OperationEncodingPermit {
    _private: (),
}

impl OperationEncodingPermit {
    fn mint() -> Self {
        Self { _private: () }
    }
}

#[cfg(test)]
#[derive(Clone)]
pub(super) struct LimitsIdentityObserver {
    expected: *const CodecLimits,
    encode_same: std::rc::Rc<std::cell::Cell<bool>>,
    decode_same: std::rc::Rc<std::cell::Cell<bool>>,
    decode_calls: std::rc::Rc<std::cell::Cell<usize>>,
}

#[cfg(test)]
impl LimitsIdentityObserver {
    pub(super) fn new(expected: &CodecLimits) -> Self {
        Self {
            expected,
            encode_same: std::rc::Rc::new(std::cell::Cell::new(false)),
            decode_same: std::rc::Rc::new(std::cell::Cell::new(false)),
            decode_calls: std::rc::Rc::new(std::cell::Cell::new(0)),
        }
    }

    fn record_encode(&self, actual: &CodecLimits) {
        self.encode_same.set(std::ptr::eq(self.expected, actual));
    }

    fn record_decode(&self, actual: &CodecLimits) {
        self.decode_calls.set(self.decode_calls.get() + 1);
        self.decode_same.set(std::ptr::eq(self.expected, actual));
    }

    pub(super) fn both_same(&self) -> bool {
        self.encode_same.get() && self.decode_same.get()
    }

    pub(super) fn decode_calls(&self) -> usize {
        self.decode_calls.get()
    }
}

#[cfg(test)]
pub(super) fn encode_message_for_test(
    tree: Structure,
    limits: &CodecLimits,
) -> Result<Vec<u8>, ProtocolError> {
    let item = root_message_item(tree)?;
    let encoded = private_wire_writer::encode_item_for_test(&item, limits).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorKind::InvalidValue,
            ProtocolCauseCategory::InvalidEncoding,
            error,
        )
    })?;
    Ok(encoded.as_bytes().to_vec())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BatchValidationError {
    EmptyBatch,
    MissingBatchItemId,
    DuplicateBatchItemId,
    BatchItemIdReservedInV3,
    QueryFunctionRequiresV3,
    IneligibleIdPlaceholder,
    InvalidAsynchronousIndicator,
    RepeatedBatchErrorContinuation,
    SingleItemBatchErrorContinuation,
    InvalidBatchErrorContinuation,
    ExtensionRegistryMismatch,
}

impl fmt::Display for BatchValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyBatch => "client batch must contain an item",
            Self::MissingBatchItemId => "multi-item request requires every batch item ID",
            Self::DuplicateBatchItemId => "request batch item IDs must be unique",
            Self::BatchItemIdReservedInV3 => "Unique Batch Item ID is reserved in KMIP 3.0",
            Self::QueryFunctionRequiresV3 => "Query Credential Information requires KMIP 3.0",
            Self::IneligibleIdPlaceholder => "ID Placeholder has no eligible preceding batch item",
            Self::InvalidAsynchronousIndicator => "asynchronous indicator is unassigned",
            Self::RepeatedBatchErrorContinuation => "batch error continuation is repeated",
            Self::SingleItemBatchErrorContinuation => {
                "batch error continuation is invalid for a single item"
            }
            Self::InvalidBatchErrorContinuation => "batch error continuation is unassigned",
            Self::ExtensionRegistryMismatch => {
                "request extension was validated for a different client registry"
            }
        };
        formatter.write_str(message)
    }
}

impl Error for BatchValidationError {}

fn resolve_and_gate_version(
    configuration: &ClientConfiguration,
    request_options: &RequestOptions,
    batch: &ClientBatch,
) -> Result<ProtocolVersion, ClientError> {
    let effective_version = request_options
        .protocol_version()
        .or_else(|| batch.protocol_version())
        .unwrap_or_else(|| configuration.protocol_version());

    if !effective_version.is_catalogued() {
        return Err(ClientError::validation(
            ClientCauseCategory::InvalidInput,
            RequestDeliveryState::NotSent,
            kmipkit_protocol::VersionGateError::UnsupportedProtocolVersion(effective_version),
        ));
    }

    for item in &batch.items {
        kmipkit_protocol::VersionGate::validate_operation(
            effective_version,
            item.request.operation(),
        )
        .map_err(|error| {
            ClientError::validation(
                ClientCauseCategory::InvalidInput,
                RequestDeliveryState::NotSent,
                error,
            )
        })?;
    }

    Ok(effective_version)
}

pub(super) fn validate_batch(
    batch: &ClientBatch,
    effective_version: ProtocolVersion,
) -> Result<ValidatedBatchOptions, BatchValidationError> {
    if batch.items.is_empty() {
        return Err(BatchValidationError::EmptyBatch);
    }
    let options = validate_batch_options(batch, effective_version)?;

    let mut identifiers = HashSet::new();
    let is_v3 = effective_version == ProtocolVersion::V3_0;
    for item in &batch.items {
        if !is_v3
            && let ClientRequest::Query(query) = &item.request
            && query
                .functions()
                .contains(&kmipkit_protocol::QueryFunction::CREDENTIAL_INFORMATION)
        {
            return Err(BatchValidationError::QueryFunctionRequiresV3);
        }
        match (&item.unique_batch_item_id, batch.items.len()) {
            (Some(_), _) if is_v3 => return Err(BatchValidationError::BatchItemIdReservedInV3),
            (None, count) if count > 1 && !is_v3 => {
                return Err(BatchValidationError::MissingBatchItemId);
            }
            (Some(id), _) if !identifiers.insert(id.as_slice()) => {
                return Err(BatchValidationError::DuplicateBatchItemId);
            }
            _ => {}
        }
    }
    validate_id_placeholder_eligibility(batch)?;
    Ok(options)
}

fn validate_typed_request_preflight(
    batch: &ClientBatch,
    effective_version: ProtocolVersion,
    profile_validates_original_creation_date: bool,
) -> Result<(), ClientError> {
    for item in &batch.items {
        let report = item
            .request
            .validation_report_for_version_with_group_compatibility(
                effective_version,
                item.kmip30_group_compatibility,
            );
        let only_profile_owned_creation_date_findings = profile_validates_original_creation_date
            && !report.is_valid()
            && report.issues().iter().all(|issue| {
                issue.code().as_str() == "PAYLOAD-RULE-R282"
                    && issue.path().to_string().ends_with("tag(0x4200bc)")
            });
        if !report.is_valid() && !only_profile_owned_creation_date_findings {
            return Err(ClientError::validation(
                ClientCauseCategory::InvalidInput,
                RequestDeliveryState::NotSent,
                protocol_error(ProtocolErrorKind::InvalidInput),
            ));
        }
    }
    Ok(())
}

fn validate_id_placeholder_eligibility(batch: &ClientBatch) -> Result<(), BatchValidationError> {
    let batch_ordered = batch.batch_order_option.unwrap_or(true);
    let mut eligible_producer_seen = false;
    for item in &batch.items {
        // Evaluate consumers against the prefix before recording the current item.
        if item.request.uses_id_placeholder() && !(batch_ordered && eligible_producer_seen) {
            return Err(BatchValidationError::IneligibleIdPlaceholder);
        }
        eligible_producer_seen |= item.request.is_id_placeholder_producer();
    }
    Ok(())
}

fn validate_request_extension_ownership(
    batch: &ClientBatch,
    configuration: &ClientConfiguration,
) -> Result<(), BatchValidationError> {
    if batch.items.iter().any(|item| {
        item.message_extensions
            .iter()
            .any(|extension| !extension.is_owned_by(configuration))
    }) {
        return Err(BatchValidationError::ExtensionRegistryMismatch);
    }
    Ok(())
}

#[derive(Debug)]
struct BatchOrderOptionUnsupported;

impl fmt::Display for BatchOrderOptionUnsupported {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Batch Order Option is not defined by KMIP 3.0")
    }
}

impl Error for BatchOrderOptionUnsupported {}

#[derive(Debug)]
struct SourceBackedMutationProhibited;

impl fmt::Display for SourceBackedMutationProhibited {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("attribute mutation is prohibited by source-backed KMIP policy")
    }
}

impl Error for SourceBackedMutationProhibited {}

fn validate_attribute_mutation_policy(batch: &ClientBatch) -> Result<(), ClientError> {
    if batch
        .items
        .iter()
        .any(|item| request_mutation_is_prohibited(&item.request))
    {
        Err(ClientError::validation(
            ClientCauseCategory::InvalidInput,
            RequestDeliveryState::NotSent,
            SourceBackedMutationProhibited,
        ))
    } else {
        Ok(())
    }
}

fn validate_attribute_mutation_preflight(
    batch: &ClientBatch,
    version: ProtocolVersion,
    defer_source_policy: bool,
) -> Result<Option<Result<(), ClientError>>, ClientError> {
    validate_attribute_mutation_versions(batch, version)?;
    if defer_source_policy {
        Ok(Some(validate_attribute_mutation_policy(batch)))
    } else {
        validate_attribute_mutation_policy(batch)?;
        Ok(None)
    }
}

fn validate_attribute_mutation_versions(
    batch: &ClientBatch,
    version: ProtocolVersion,
) -> Result<(), ClientError> {
    for item in &batch.items {
        let validate = |tag| {
            kmipkit_protocol::VersionGate::validate_attribute_mutation(version, tag).map_err(
                |error| {
                    ClientError::validation(
                        ClientCauseCategory::InvalidInput,
                        RequestDeliveryState::NotSent,
                        error,
                    )
                },
            )
        };
        match &item.request {
            ClientRequest::AddAttribute(request) => {
                validate(request.new_attribute().item().tag().raw())?;
            }
            ClientRequest::AdjustAttribute(request) => {
                if let Some(tag) = request.attribute_reference().tag_value() {
                    validate(tag)?;
                }
            }
            ClientRequest::DeleteAttribute(request) => {
                if let Some(attribute) = request.current_attribute() {
                    validate(attribute.item().tag().raw())?;
                }
                if let Some(tag) = request
                    .attribute_reference()
                    .and_then(AttributeReference::tag_value)
                {
                    validate(tag)?;
                }
            }
            ClientRequest::ModifyAttribute(request) => {
                if let Some(attribute) = request.current_attribute() {
                    validate(attribute.item().tag().raw())?;
                }
                validate(request.new_attribute().item().tag().raw())?;
            }
            ClientRequest::SetAttribute(request) => {
                validate(request.new_attribute().item().tag().raw())?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_request_message_version_tags(
    request: &RequestMessage,
    version: ProtocolVersion,
) -> Result<(), ClientError> {
    for batch_item in request.batch_items() {
        if let Some(Err(error)) = batch_item
            .with_request_payload(|payload| validate_version_tags_in_structure(&payload, version))
        {
            return Err(ClientError::validation(
                ClientCauseCategory::InvalidInput,
                RequestDeliveryState::NotSent,
                error,
            ));
        }
        if let Some(Err(error)) = batch_item.with_request_payload(|payload| {
            validate_outbound_crypto_fields_in_structure(&payload, version)
        }) {
            return Err(ClientError::validation(
                ClientCauseCategory::InvalidInput,
                RequestDeliveryState::NotSent,
                error,
            ));
        }
    }
    Ok(())
}

fn validate_outbound_crypto_fields_in_structure(
    structure: &StructureView<'_>,
    version: ProtocolVersion,
) -> Result<(), ProtocolError> {
    const CRYPTOGRAPHIC_ALGORITHM: u32 = 0x0042_0028;
    const CRYPTOGRAPHIC_LENGTH: u32 = 0x0042_002A;
    const CRYPTOGRAPHIC_PARAMETERS: u32 = 0x0042_002B;
    const ENCRYPTION_KEY_INFORMATION: u32 = 0x0042_0036;
    const KEY_COMPRESSION_TYPE: u32 = 0x0042_0041;
    const KEY_WRAPPING_SPECIFICATION: u32 = 0x0042_0047;
    const MAC_SIGNATURE_KEY_INFORMATION: u32 = 0x0042_004E;
    const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
    const WRAPPING_METHOD: u32 = 0x0042_009E;
    const ENCODING_OPTION: u32 = 0x0042_00A3;

    for item in structure.children() {
        match item.tag().raw() {
            CRYPTOGRAPHIC_PARAMETERS => {
                let valid = item.with_value(|value| match value {
                    ValueView::Structure(nested) => {
                        kmipkit_protocol::validate_cryptographic_parameters_for_version(
                            &nested, version,
                        )
                    }
                    _ => Err(protocol_error(ProtocolErrorKind::InvalidSchema)),
                });
                valid?;
            }
            CRYPTOGRAPHIC_ALGORITHM => {
                let valid = item.with_value(|value| match value {
                    ValueView::Enumeration(raw) => {
                        kmipkit_protocol::is_valid_cryptographic_algorithm_for_version(
                            *raw, version,
                        )
                    }
                    _ => true,
                });
                if !valid {
                    return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                }
            }
            CRYPTOGRAPHIC_LENGTH => {
                let valid = item.with_value(|value| match value {
                    ValueView::Integer(len) => *len > 0,
                    _ => true,
                });
                if !valid {
                    return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                }
            }
            KEY_COMPRESSION_TYPE => {
                let valid = item.with_value(|value| match value {
                    ValueView::Enumeration(raw) => {
                        kmipkit_protocol::is_valid_key_compression_type(*raw)
                    }
                    _ => true,
                });
                if !valid {
                    return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                }
            }
            WRAPPING_METHOD => {
                let valid = item.with_value(|value| match value {
                    ValueView::Enumeration(raw) => kmipkit_protocol::is_valid_wrapping_method(*raw),
                    _ => true,
                });
                if !valid {
                    return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                }
            }
            ENCODING_OPTION => {
                let valid = item.with_value(|value| match value {
                    ValueView::Enumeration(raw) => kmipkit_protocol::is_valid_encoding_option(*raw),
                    _ => true,
                });
                if !valid {
                    return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                }
            }
            KEY_WRAPPING_SPECIFICATION => {
                item.with_value(|value| match value {
                    ValueView::Structure(nested) => {
                        kmipkit_protocol::validate_key_wrapping_specification_structure(&nested)?;
                        validate_outbound_crypto_fields_in_structure(&nested, version)
                    }
                    _ => Err(protocol_error(ProtocolErrorKind::InvalidSchema)),
                })?;
            }
            ENCRYPTION_KEY_INFORMATION | MAC_SIGNATURE_KEY_INFORMATION => {
                item.with_value(|value| match value {
                    ValueView::Structure(nested) => {
                        for child in nested.children() {
                            if child.tag().raw() == UNIQUE_IDENTIFIER
                                && !kmipkit_protocol::is_valid_key_information_identifier_type_for_version(
                                    child.item_type(),
                                    version,
                                )
                            {
                                return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                            }
                        }
                        validate_outbound_crypto_fields_in_structure(&nested, version)
                    }
                    _ => Ok(()),
                })?;
            }
            _ => {
                item.with_value(|value| match value {
                    ValueView::Structure(nested) => {
                        validate_outbound_crypto_fields_in_structure(&nested, version)
                    }
                    _ => Ok(()),
                })?;
            }
        }
    }
    Ok(())
}

fn build_and_validate_request_message(
    batch: ClientBatch,
    options: &ValidatedBatchOptions,
    maximum_response_size: Option<i32>,
) -> Result<RequestMessage, ClientError> {
    let request = build_request_message(batch, options, maximum_response_size)
        .map_err(|error| protocol_failure_at(error, RequestDeliveryState::NotSent))?;
    validate_request_message_version_tags(&request, options.protocol_version)?;
    Ok(request)
}

fn validate_version_tags_in_structure(
    structure: &StructureView<'_>,
    version: ProtocolVersion,
) -> Result<(), kmipkit_protocol::VersionGateError> {
    for item in structure.children() {
        kmipkit_protocol::VersionGate::validate_tag(version, item.tag().raw())?;
        item.with_value(|value| match value {
            ValueView::Structure(nested) => validate_version_tags_in_structure(&nested, version),
            _ => Ok(()),
        })?;
    }
    Ok(())
}

fn request_mutation_is_prohibited(request: &ClientRequest) -> bool {
    match request {
        ClientRequest::AddAttribute(request) => {
            new_attribute_is_prohibited(request.new_attribute(), ClientAttributeMutation::Add)
        }
        ClientRequest::AdjustAttribute(request) => attribute_reference_is_prohibited(
            request.attribute_reference(),
            ClientAttributeMutation::Adjust,
        ),
        ClientRequest::DeleteAttribute(request) => {
            request.current_attribute().is_some_and(|attribute| {
                attribute_item_is_prohibited(attribute.item(), ClientAttributeMutation::Delete)
            }) || request.attribute_reference().is_some_and(|reference| {
                attribute_reference_is_prohibited(reference, ClientAttributeMutation::Delete)
            })
        }
        ClientRequest::ModifyAttribute(request) => {
            request.current_attribute().is_some_and(|attribute| {
                attribute_item_is_prohibited(attribute.item(), ClientAttributeMutation::Modify)
            }) || new_attribute_is_prohibited(
                request.new_attribute(),
                ClientAttributeMutation::Modify,
            )
        }
        ClientRequest::SetAttribute(request) => {
            new_attribute_is_prohibited(request.new_attribute(), ClientAttributeMutation::Set)
        }
        ClientRequest::DiscoverVersions(_)
        | ClientRequest::Activate(_)
        | ClientRequest::Archive(_)
        | ClientRequest::Certify(_)
        | ClientRequest::Check(_)
        | ClientRequest::DelegatedLogin(_)
        | ClientRequest::Login(_)
        | ClientRequest::Logout(_)
        | ClientRequest::ObtainLease(_)
        | ClientRequest::Recertify(_)
        | ClientRequest::Rekey(_)
        | ClientRequest::RekeyKeyPair(_)
        | ClientRequest::ReProvision(_)
        | ClientRequest::Register(_)
        | ClientRequest::Revoke(_)
        | ClientRequest::Destroy(_)
        | ClientRequest::Recover(_)
        | ClientRequest::Get(_)
        | ClientRequest::Locate(_)
        | ClientRequest::Create(_)
        | ClientRequest::CreateKeyPair(_)
        | ClientRequest::CreateSplitKey(_)
        | ClientRequest::GetAttributes(_)
        | ClientRequest::GetAttributeList(_)
        | ClientRequest::Ping(_)
        | ClientRequest::Interop(_)
        | ClientRequest::Log(_)
        | ClientRequest::Validate(_)
        | ClientRequest::GetConstraints(_)
        | ClientRequest::SetConstraints(_)
        | ClientRequest::SetDefaults(_)
        | ClientRequest::GetUsageAllocation(_)
        | ClientRequest::Query(_)
        | ClientRequest::Encrypt(_)
        | ClientRequest::Decrypt(_)
        | ClientRequest::DeriveKey(_)
        | ClientRequest::Export(_)
        | ClientRequest::Import(_)
        | ClientRequest::JoinSplitKey(_)
        | ClientRequest::Hash(_)
        | ClientRequest::Mac(_)
        | ClientRequest::MacVerify(_)
        | ClientRequest::Sign(_)
        | ClientRequest::SignatureVerify(_)
        | ClientRequest::RngRetrieve(_)
        | ClientRequest::RngSeed(_)
        | ClientRequest::SetEndpointRole(_)
        | ClientRequest::Cancel(_)
        | ClientRequest::Poll(_)
        | ClientRequest::Process(_)
        | ClientRequest::QueryAsynchronousRequests(_)
        | ClientRequest::Pkcs11(_)
        | ClientRequest::CreateGroup(_)
        | ClientRequest::Obliterate(_)
        | ClientRequest::CreateUser(_)
        | ClientRequest::CreateCredential(_)
        | ClientRequest::Deactivate(_)
        | ClientRequest::Encapsulate(_)
        | ClientRequest::Decapsulate(_)
        | ClientRequest::Kmip30Draft { .. } => false,
    }
}

fn new_attribute_is_prohibited(
    attribute: &NewAttribute,
    mutation: ClientAttributeMutation,
) -> bool {
    attribute_item_is_prohibited(attribute.item(), mutation)
}

fn attribute_item_is_prohibited(item: &Item, mutation: ClientAttributeMutation) -> bool {
    const ORIGINAL_CREATION_DATE: u32 = 0x0042_00BC;
    const USAGE_LIMITS: u32 = 0x0042_0095;

    let tag = item.tag().raw();
    if (mutation == ClientAttributeMutation::Add && tag == ORIGINAL_CREATION_DATE)
        || (matches!(
            mutation,
            ClientAttributeMutation::Add | ClientAttributeMutation::Modify
        ) && tag == USAGE_LIMITS)
    {
        // §4.38 permits a later Add of Original Creation Date when it was
        // omitted during creation; whether it is already present is remote
        // state. §4.59 reserves only the nested Usage Limits Count member for
        // Add/Modify, which the typed-request validator checks specifically.
        return false;
    }

    client_attribute_mutation_is_prohibited(tag, mutation)
        || vendor_attribute_item_is_prohibited(item, mutation)
}

fn attribute_reference_is_prohibited(
    reference: &AttributeReference,
    mutation: ClientAttributeMutation,
) -> bool {
    if let Some(tag) = reference.tag_value() {
        client_attribute_mutation_is_prohibited(tag, mutation)
    } else if let Some((vendor_identification, _attribute_name)) = reference.name_parts() {
        client_vendor_attribute_mutation_is_prohibited(vendor_identification, mutation)
    } else {
        false
    }
}

fn vendor_attribute_item_is_prohibited(item: &Item, mutation: ClientAttributeMutation) -> bool {
    const VENDOR_ATTRIBUTE_TAG: u32 = 0x0042_0008;
    const VENDOR_IDENTIFICATION_TAG: u32 = 0x0042_009D;

    if item.tag().raw() != VENDOR_ATTRIBUTE_TAG {
        return false;
    }
    item.with_value(|value| {
        let ValueView::Structure(structure) = value else {
            return false;
        };
        structure
            .children()
            .iter()
            .filter(|field| field.tag().raw() == VENDOR_IDENTIFICATION_TAG)
            .any(|identifier| {
                identifier.with_value(|value| match value {
                    ValueView::TextString(value) => {
                        client_vendor_attribute_mutation_is_prohibited(value, mutation)
                    }
                    _ => false,
                })
            })
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ValidatedBatchOptions {
    asynchronous_indicator: Option<u32>,
    batch_error_continuation: BatchErrorContinuation,
    batch_order_option: Option<bool>,
    protocol_version: ProtocolVersion,
}

fn validate_batch_options(
    batch: &ClientBatch,
    effective_version: ProtocolVersion,
) -> Result<ValidatedBatchOptions, BatchValidationError> {
    let asynchronous_indicator = validate_asynchronous_indicator(batch.asynchronous_indicator)
        .map_err(|()| BatchValidationError::InvalidAsynchronousIndicator)?;
    let batch_error_continuation = validate_batch_error_continuation(
        batch.items.len(),
        &batch.batch_error_continuation_values,
    )?;
    Ok(ValidatedBatchOptions {
        asynchronous_indicator,
        batch_error_continuation,
        batch_order_option: batch.batch_order_option,
        protocol_version: effective_version,
    })
}

pub(super) fn validate_asynchronous_indicator(raw: Option<u32>) -> Result<Option<u32>, ()> {
    match raw {
        None
        | Some(
            ASYNCHRONOUS_MANDATORY..=ASYNCHRONOUS_PROHIBITED
            | ENUMERATION_EXTENSION_MIN..=ENUMERATION_EXTENSION_MAX,
        ) => Ok(raw),
        Some(_) => Err(()),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct BatchErrorContinuation {
    pub(super) encoded: Option<u32>,
    pub(super) effective: u32,
}

pub(super) fn validate_batch_error_continuation(
    batch_count: usize,
    values: &[u32],
) -> Result<BatchErrorContinuation, BatchValidationError> {
    if values.len() > 1 {
        return Err(BatchValidationError::RepeatedBatchErrorContinuation);
    }
    if !values.is_empty() && batch_count == 1 {
        return Err(BatchValidationError::SingleItemBatchErrorContinuation);
    }
    let encoded = values.first().copied();
    if let Some(value) = encoded
        && !matches!(value, 1..=3)
    {
        return Err(BatchValidationError::InvalidBatchErrorContinuation);
    }
    Ok(BatchErrorContinuation {
        encoded,
        effective: encoded.unwrap_or(BATCH_ERROR_CONTINUATION_STOP),
    })
}

fn build_request_message(
    mut batch: ClientBatch,
    options: &ValidatedBatchOptions,
    maximum_response_size: Option<i32>,
) -> Result<RequestMessage, ProtocolError> {
    let header = build_request_header(&mut batch, options, maximum_response_size)?;
    let mut tree = Structure::new();
    push(&mut tree, REQUEST_HEADER, Value::structure(header))?;
    for item in batch.items {
        push(
            &mut tree,
            BATCH_ITEM,
            Value::structure(build_request_batch_item(item, options.protocol_version)?),
        )?;
    }

    RequestMessage::try_from_ttlv(tree).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorKind::MalformedMessage,
            ProtocolCauseCategory::InvalidValue,
            error,
        )
    })
}

fn clone_request_message(
    request: &RequestMessage,
    limits: &CodecLimits,
) -> Result<RequestMessage, ProtocolError> {
    request
        .with_ttlv(|message| private_wire_writer::validate_structure_limits(message, limits))
        .map_err(|error| {
            ProtocolError::new(
                ProtocolErrorKind::InvalidValue,
                ProtocolCauseCategory::InvalidEncoding,
                error,
            )
        })?;
    let tree = request
        .with_ttlv(|message| message.try_clone())
        .map_err(model_protocol_error)?;
    RequestMessage::try_from_ttlv(tree).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorKind::MalformedMessage,
            ProtocolCauseCategory::InvalidValue,
            error,
        )
    })
}

fn clone_response_message(response: &ResponseMessage) -> Result<ResponseMessage, ProtocolError> {
    let tree = response
        .with_ttlv(|message| message.try_clone())
        .map_err(model_protocol_error)?;
    ResponseMessage::try_from_ttlv(tree).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorKind::MalformedMessage,
            ProtocolCauseCategory::InvalidValue,
            error,
        )
    })
}

fn build_request_header(
    batch: &mut ClientBatch,
    options: &ValidatedBatchOptions,
    maximum_response_size: Option<i32>,
) -> Result<Structure, ProtocolError> {
    let mut version_fields = Structure::new();
    push(
        &mut version_fields,
        PROTOCOL_VERSION_MAJOR,
        Value::integer(options.protocol_version.major()),
    )?;
    push(
        &mut version_fields,
        PROTOCOL_VERSION_MINOR,
        Value::integer(options.protocol_version.minor()),
    )?;

    let mut header = Structure::new();
    push(
        &mut header,
        PROTOCOL_VERSION,
        Value::structure(version_fields),
    )?;
    if let Some(value) = maximum_response_size {
        push(&mut header, MAXIMUM_RESPONSE_SIZE, Value::integer(value))?;
    }
    if let Some(value) = &batch.client_correlation_value {
        push(
            &mut header,
            CLIENT_CORRELATION_VALUE,
            Value::text_string(value.clone()),
        )?;
    }
    if let Some(value) = &batch.server_correlation_value {
        push(
            &mut header,
            SERVER_CORRELATION_VALUE,
            Value::text_string(value.clone()),
        )?;
    }
    if let Some(indicator) = batch.asynchronous_indicator {
        push(
            &mut header,
            ASYNCHRONOUS_INDICATOR,
            Value::enumeration(indicator),
        )?;
    }
    push(
        &mut header,
        ATTESTATION_CAPABLE_INDICATOR,
        Value::boolean(batch.attestation_capable_indicator.unwrap_or(true)),
    )?;
    for &attestation_type in &batch.attestation_types {
        push(
            &mut header,
            ATTESTATION_TYPE,
            Value::enumeration(attestation_type),
        )?;
    }
    if let Some(authentication) = batch.authentication.take() {
        let tree = authentication.into_ttlv();
        push(&mut header, AUTHENTICATION, Value::structure(tree))?;
    }
    if let Some(value) = options.batch_error_continuation.encoded {
        push(
            &mut header,
            BATCH_ERROR_CONTINUATION_OPTION,
            Value::enumeration(value),
        )?;
    }
    if let Some(value) = batch.batch_order_option {
        // KMIP 3.0 removed Batch Order Option from the Request Header.
        if options.protocol_version.major() >= 3 {
            return Err(ProtocolError::new(
                ProtocolErrorKind::InvalidValue,
                ProtocolCauseCategory::InvalidValue,
                BatchOrderOptionUnsupported,
            ));
        }
        push(&mut header, BATCH_ORDER_OPTION, Value::boolean(value))?;
    }
    if let Some(value) = batch.request_time_stamp {
        push(&mut header, TIME_STAMP, Value::date_time(value))?;
    }
    if options.protocol_version.major() < 3 {
        let count = i32::try_from(batch.items.len()).map_err(|error| {
            ProtocolError::new(
                ProtocolErrorKind::InvalidValue,
                ProtocolCauseCategory::InvalidValue,
                error,
            )
        })?;
        push(&mut header, BATCH_COUNT, Value::integer(count))?;
    }
    Ok(header)
}

fn maximum_response_size_for_batch(batch: &ClientBatch, limits: &CodecLimits) -> Option<i32> {
    if batch.maximum_response_size.is_some() {
        return batch.maximum_response_size;
    }
    // KMIP Specification v2.1 §9.12/Table 417 encodes this field as a signed
    // Integer. Clamp only the peer-visible declaration; transport still gets
    // the full configured local response cap.
    batch
        .items
        .iter()
        .any(|item| item.request.operation() == CREATE_SPLIT_KEY_OPERATION)
        .then(|| i32::try_from(limits.max_message_bytes()).unwrap_or(i32::MAX))
}

fn build_request_batch_item(
    item: ClientBatchItem,
    version: ProtocolVersion,
) -> Result<Structure, ProtocolError> {
    let ClientBatchItem {
        request,
        unique_batch_item_id,
        message_extensions,
        ephemeral,
        kmip30_group_compatibility: _,
    } = item;
    let operation = request.operation();
    let payload = crate::request_version_adapter::adapt_request_payload(
        operation,
        &request.payload()?,
        version,
    )?;
    let mut batch_item = Structure::new();
    push_batch_item_operation(&mut batch_item, operation)?;
    if let Some(mode) = ephemeral {
        let value = if version.major() >= 3 {
            Value::enumeration(mode.as_u32())
        } else if mode == kmipkit_protocol::EphemeralMode::Data {
            Value::boolean(true)
        } else {
            return Err(ProtocolError::new(
                ProtocolErrorKind::UnsupportedValue,
                ProtocolCauseCategory::InvalidValue,
                std::io::Error::other("KMIP 2.x Ephemeral only expresses the Data mode"),
            ));
        };
        push(&mut batch_item, EPHEMERAL, value)?;
    }
    if let Some(id) = unique_batch_item_id {
        push(
            &mut batch_item,
            UNIQUE_BATCH_ITEM_ID,
            Value::byte_string(id),
        )?;
    }
    push(&mut batch_item, REQUEST_PAYLOAD, Value::structure(payload))?;
    for extension in &message_extensions {
        push(
            &mut batch_item,
            MESSAGE_EXTENSION,
            Value::structure(message_extension_structure(extension)?),
        )?;
    }
    Ok(batch_item)
}

fn push_batch_item_operation(
    batch_item: &mut Structure,
    operation: u32,
) -> Result<(), ProtocolError> {
    push(batch_item, OPERATION, Value::enumeration(operation))
}

#[cfg(any(test, feature = "test-support"))]
fn decode_batch_item_operation(bytes: &[u8]) -> Result<u32, ProtocolError> {
    const OPERATION_HEADER: [u8; 8] = [0x42, 0x00, 0x5c, 0x05, 0x00, 0x00, 0x00, 0x04];
    if bytes.get(8..8 + OPERATION_HEADER.len()) != Some(OPERATION_HEADER.as_slice()) {
        return Err(ProtocolError::new(
            ProtocolErrorKind::InvalidValue,
            ProtocolCauseCategory::InvalidEncoding,
            std::io::Error::other("encoded Batch Item does not start with Operation Enumeration"),
        ));
    }
    let raw = bytes.get(16..20).ok_or_else(|| {
        ProtocolError::new(
            ProtocolErrorKind::InvalidValue,
            ProtocolCauseCategory::InvalidEncoding,
            std::io::Error::other("encoded Operation Enumeration is truncated"),
        )
    })?;
    let raw = decode_operation_enumeration(raw)?;
    Ok(u32::from_be_bytes(raw))
}

#[cfg(any(test, feature = "test-support"))]
fn decode_operation_enumeration(bytes: &[u8]) -> Result<[u8; 4], ProtocolError> {
    bytes.try_into().map_err(|_| {
        ProtocolError::new(
            ProtocolErrorKind::InvalidValue,
            ProtocolCauseCategory::InvalidEncoding,
            std::io::Error::other("encoded Operation Enumeration has invalid width"),
        )
    })
}

#[cfg(feature = "test-support")]
pub(crate) fn encoded_batch_item_operation_for_test(
    item: ClientBatchItem,
) -> Result<u32, ProtocolError> {
    // This probe deliberately omits operation-specific payload fields. It
    // verifies the emitted Operation Enumeration for every public factory
    // without copying any request secret into test output or diagnostics.
    let mut structure = Structure::new();
    push_batch_item_operation(&mut structure, item.operation())?;
    push(
        &mut structure,
        REQUEST_PAYLOAD,
        Value::structure(Structure::new()),
    )?;
    drop(item);
    let root = Item::new(checked_tag(BATCH_ITEM)?, Value::structure(structure))
        .map_err(model_protocol_error)?;
    let encoded = private_wire_writer::encode_item_for_test(&root, &CodecLimits::defaults())
        .map_err(|error| {
            ProtocolError::new(
                ProtocolErrorKind::InvalidValue,
                ProtocolCauseCategory::InvalidEncoding,
                error,
            )
        })?;
    decode_batch_item_operation(encoded.as_bytes())
}

fn message_extension_structure(
    extension: &ClientRequestMessageExtension,
) -> Result<Structure, ProtocolError> {
    let validated = extension.value().value();
    let identity = kmipkit_protocol::extension::validated_extension_value_identity(validated);
    let payload = copy_structure(&kmipkit_protocol::extension::generic_value(validated).view())?;
    structure([
        (
            0x0042_009D,
            Value::text_string(identity.vendor_identifier().to_owned()),
        ),
        (
            0x0042_0026,
            Value::boolean(extension.criticality_indicator()),
        ),
        (0x0042_009C, Value::structure(payload)),
    ])
}

/// Optional KMIP Request Header fields for single-operation asynchronous follow-up calls.
#[derive(Default)]
pub struct AsyncRequestHeader {
    authentication: Option<Authentication>,
    client_correlation_value: Option<String>,
    server_correlation_value: Option<String>,
    maximum_response_size: Option<i32>,
    attestation_capable_indicator: Option<bool>,
    attestation_types: Vec<u32>,
    request_time_stamp: Option<i64>,
}

impl std::fmt::Debug for AsyncRequestHeader {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AsyncRequestHeader")
            .field("has_authentication", &self.authentication.is_some())
            .field("client_correlation_value", &self.client_correlation_value)
            .field("server_correlation_value", &self.server_correlation_value)
            .field("maximum_response_size", &self.maximum_response_size)
            .field(
                "attestation_capable_indicator",
                &self.attestation_capable_indicator,
            )
            .field("attestation_types", &self.attestation_types)
            .field("request_time_stamp", &self.request_time_stamp)
            .finish()
    }
}

impl AsyncRequestHeader {
    /// Creates an empty header configuration using KMIP defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches Request Header Authentication (`0x0042000C`).
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.authentication = Some(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value (`0x00420105`).
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.client_correlation_value = Some(value);
        self
    }

    /// Sets the Request Header Server Correlation Value (`0x00420106`).
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.server_correlation_value = Some(value);
        self
    }

    /// Sets the Request Header Maximum Response Size (`0x0042004F`).
    #[must_use]
    pub const fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.maximum_response_size = Some(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator (`0x004200D3`).
    #[must_use]
    pub const fn with_attestation_capable_indicator(mut self, capable: bool) -> Self {
        self.attestation_capable_indicator = Some(capable);
        self
    }

    /// Sets the Request Header Attestation Type values (`0x004200C7`).
    #[must_use]
    pub fn with_attestation_types(mut self, types: Vec<u32>) -> Self {
        self.attestation_types = types;
        self
    }

    /// Sets the Request Header Time Stamp (`0x00420092`).
    #[must_use]
    pub const fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.request_time_stamp = Some(time_stamp);
        self
    }
}

fn build_async_request_message(
    operation: u32,
    payload: Structure,
    asynchronous_indicator: Option<u32>,
    protocol_version: ProtocolVersion,
    async_header: AsyncRequestHeader,
) -> Result<RequestMessage, ProtocolError> {
    let version_fields = structure([
        (
            PROTOCOL_VERSION_MAJOR,
            Value::integer(protocol_version.major()),
        ),
        (
            PROTOCOL_VERSION_MINOR,
            Value::integer(protocol_version.minor()),
        ),
    ])?;
    let mut header = Structure::new();
    push(
        &mut header,
        PROTOCOL_VERSION,
        Value::structure(version_fields),
    )?;
    if let Some(size) = async_header.maximum_response_size {
        if size <= 0 {
            return Err(ProtocolError::new(
                ProtocolErrorKind::InvalidValue,
                ProtocolCauseCategory::InvalidValue,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "maximum response size must be positive",
                ),
            ));
        }
        push(&mut header, MAXIMUM_RESPONSE_SIZE, Value::integer(size))?;
    }
    if let Some(value) = async_header.client_correlation_value {
        push(
            &mut header,
            CLIENT_CORRELATION_VALUE,
            Value::text_string(value),
        )?;
    }
    if let Some(value) = async_header.server_correlation_value {
        push(
            &mut header,
            SERVER_CORRELATION_VALUE,
            Value::text_string(value),
        )?;
    }
    if let Some(indicator) = asynchronous_indicator {
        push(
            &mut header,
            ASYNCHRONOUS_INDICATOR,
            Value::enumeration(indicator),
        )?;
    }
    push(
        &mut header,
        ATTESTATION_CAPABLE_INDICATOR,
        Value::boolean(async_header.attestation_capable_indicator.unwrap_or(true)),
    )?;
    for attestation_type in async_header.attestation_types {
        push(
            &mut header,
            ATTESTATION_TYPE,
            Value::enumeration(attestation_type),
        )?;
    }
    if let Some(authentication) = async_header.authentication {
        push(
            &mut header,
            AUTHENTICATION,
            Value::structure(authentication.into_ttlv()),
        )?;
    }
    if let Some(value) = async_header.request_time_stamp {
        push(&mut header, TIME_STAMP, Value::date_time(value))?;
    }
    if protocol_version.major() < 3 {
        push(&mut header, BATCH_COUNT, Value::integer(1))?;
    }

    let mut batch_item = Structure::new();
    push(&mut batch_item, OPERATION, Value::enumeration(operation))?;
    push(&mut batch_item, REQUEST_PAYLOAD, Value::structure(payload))?;

    let mut tree = Structure::new();
    push(&mut tree, REQUEST_HEADER, Value::structure(header))?;
    push(&mut tree, BATCH_ITEM, Value::structure(batch_item))?;
    RequestMessage::try_from_ttlv(tree).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorKind::MalformedMessage,
            ProtocolCauseCategory::InvalidValue,
            error,
        )
    })
}

fn structure(fields: impl IntoIterator<Item = (u32, Value)>) -> Result<Structure, ProtocolError> {
    let mut structure = Structure::new();
    for (raw_tag, value) in fields {
        push(&mut structure, raw_tag, value)?;
    }
    Ok(structure)
}

fn root_message_item(tree: Structure) -> Result<Item, ProtocolError> {
    Item::new(checked_tag(MESSAGE)?, Value::structure(tree)).map_err(model_protocol_error)
}

fn push(structure: &mut Structure, raw_tag: u32, value: Value) -> Result<(), ProtocolError> {
    let item = Item::new(checked_tag(raw_tag)?, value).map_err(model_protocol_error)?;
    structure.try_push(item).map_err(model_protocol_error)
}

fn checked_tag(raw_tag: u32) -> Result<Tag, ProtocolError> {
    RawTag::new(raw_tag)
        .and_then(|tag| tag.try_checked())
        .map_err(model_protocol_error)
}

fn model_protocol_error(error: ModelError) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        error,
    )
}

pub(super) fn protocol_version_is_supported(version: ProtocolVersion) -> bool {
    version.is_catalogued()
}

#[derive(Clone)]
pub(super) struct BatchIdentity {
    pub(super) operation: u32,
    pub(super) unique_batch_item_id: Option<Vec<u8>>,
    pub(super) query_functions: Vec<kmipkit_protocol::QueryFunction>,
    pub(super) get_attributes_references: Vec<kmipkit_protocol::AttributeReference>,
    pub(super) gcm_iv_bits: Option<i32>,
    pub(super) gcm_random_iv_bits: Option<i32>,
    pub(super) gcm_tag_bytes: Option<usize>,
    pub(super) encrypt_multipart_init: bool,
    pub(super) encrypt_init_gcm_tag_bytes: Option<usize>,
    pub(super) encrypt_multipart_final: bool,
    pub(super) encrypt_correlation: Option<Zeroizing<Vec<u8>>>,
    pub(super) locate_maximum_items: Option<i32>,
    pub(super) rng_retrieve_data_length: Option<i32>,
    pub(super) rng_seed_data_len: Option<usize>,
    pub(super) expected_existing_uid: Option<UniqueIdentifier>,
    pub(super) get_key_format_type: Option<KeyFormatType>,
    pub(super) get_key_wrap_type: Option<kmipkit_protocol::KeyWrapType>,
    pub(super) get_key_compression_type: Option<kmipkit_protocol::KeyCompressionType>,
    pub(super) get_key_wrapping_spec: Option<kmipkit_protocol::RequestedKeyWrappingSpec>,
    pub(super) pkcs11_function: Option<kmipkit_protocol::Pkcs11Function>,
    pub(super) pkcs11_interface: Option<String>,
    pub(super) create_object_type: Option<ObjectType>,
    pub(super) split_key_parts: Option<i32>,
    pub(super) terminal_response: bool,
    pub(super) response_context: Option<CryptographicOperationResponseContext>,
    pub(super) offered_versions: Option<Vec<ProtocolVersion>>,
    pub(super) ephemeral: Option<kmipkit_protocol::EphemeralMode>,
    pub(super) cancel_correlation: Option<Zeroizing<Vec<u8>>>,
    pub(super) poll_correlation: Option<Zeroizing<Vec<u8>>>,
    pub(super) poll_original_operation: Option<u32>,
    pub(super) poll_tracked_original: Option<Box<Self>>,
}

impl BatchIdentity {
    fn from_request(item: &ClientBatchItem) -> Self {
        Self {
            operation: item.request.operation(),
            unique_batch_item_id: item.unique_batch_item_id.clone(),
            query_functions: match &item.request {
                ClientRequest::Query(request) => request.functions().to_vec(),
                _ => Vec::new(),
            },
            get_attributes_references: match &item.request {
                ClientRequest::GetAttributes(request) => request.attribute_references().to_vec(),
                _ => Vec::new(),
            },
            gcm_iv_bits: match &item.request {
                ClientRequest::Encrypt(request) => request.expected_gcm_iv_bits(),
                _ => None,
            },
            gcm_random_iv_bits: match &item.request {
                ClientRequest::Encrypt(request) => request.expected_gcm_random_iv_bits(),
                _ => None,
            },
            gcm_tag_bytes: match &item.request {
                ClientRequest::Encrypt(request) => request.expected_gcm_tag_bytes(),
                _ => None,
            },
            encrypt_multipart_init: item.request.is_multipart_init(),
            encrypt_init_gcm_tag_bytes: match &item.request {
                ClientRequest::Encrypt(request) if request.is_multipart_init() => {
                    request.configured_gcm_tag_bytes()
                }
                _ => None,
            },
            encrypt_multipart_final: match &item.request {
                ClientRequest::Encrypt(request) => request.is_multipart_final(),
                ClientRequest::Decrypt(request) => request.is_multipart_final(),
                ClientRequest::Sign(request) => request.is_multipart_final(),
                ClientRequest::SignatureVerify(request) => request.is_multipart_final(),
                ClientRequest::Mac(request) => request.is_multipart_final(),
                ClientRequest::MacVerify(request) => request.is_multipart_final(),
                _ => false,
            },
            encrypt_correlation: match &item.request {
                ClientRequest::Encrypt(request) => {
                    request.inspect_correlation_value(|bytes| Zeroizing::new(bytes.to_vec()))
                }
                ClientRequest::Decrypt(request) => {
                    request.inspect_correlation_value(|bytes| Zeroizing::new(bytes.to_vec()))
                }
                ClientRequest::Sign(request) => {
                    request.inspect_correlation_value(|bytes| Zeroizing::new(bytes.to_vec()))
                }
                ClientRequest::SignatureVerify(request) => {
                    request.inspect_correlation_value(|bytes| Zeroizing::new(bytes.to_vec()))
                }
                ClientRequest::Mac(request) => {
                    request.inspect_correlation_value(|bytes| Zeroizing::new(bytes.to_vec()))
                }
                ClientRequest::MacVerify(request) => {
                    request.inspect_correlation_value(|bytes| Zeroizing::new(bytes.to_vec()))
                }
                _ => None,
            },
            terminal_response: false,
            response_context: item.request.response_context(),
            ephemeral: item.ephemeral,
            cancel_correlation: match &item.request {
                ClientRequest::Cancel(request) => Some(Zeroizing::new(
                    request.asynchronous_correlation_value().to_vec(),
                )),
                _ => None,
            },
            poll_correlation: match &item.request {
                ClientRequest::Poll(request) => Some(Zeroizing::new(
                    request.asynchronous_correlation_value().to_vec(),
                )),
                _ => None,
            },
            poll_original_operation: match &item.request {
                ClientRequest::Poll(request) => request.original_operation(),
                _ => None,
            },
            poll_tracked_original: None,
            offered_versions: match &item.request {
                ClientRequest::DiscoverVersions(request) => {
                    Some(request.protocol_versions().to_vec())
                }
                _ => None,
            },
            locate_maximum_items: match &item.request {
                ClientRequest::Locate(request) => request.maximum_items(),
                _ => None,
            },
            split_key_parts: match &item.request {
                ClientRequest::CreateSplitKey(request) => Some(request.split_key_parts()),
                _ => None,
            },
            rng_retrieve_data_length: match &item.request {
                ClientRequest::RngRetrieve(request) => Some(request.data_length()),
                _ => None,
            },
            rng_seed_data_len: match &item.request {
                ClientRequest::RngSeed(request) => Some(request.data_len()),
                _ => None,
            },
            expected_existing_uid: item.request.explicit_existing_object_identifier().cloned(),
            get_key_format_type: match &item.request {
                ClientRequest::Get(request) => request.key_format_type(),
                ClientRequest::Export(request) => request.key_format_type(),
                _ => None,
            },
            get_key_wrap_type: match &item.request {
                ClientRequest::Get(request) => request.key_wrap_type(),
                ClientRequest::Export(request) => request.key_wrap_type(),
                _ => None,
            },
            get_key_compression_type: match &item.request {
                ClientRequest::Get(request) => request.key_compression_type(),
                ClientRequest::Export(request) => request.key_compression_type(),
                _ => None,
            },
            get_key_wrapping_spec: match &item.request {
                ClientRequest::Get(request) => request.requested_key_wrapping_spec(),
                ClientRequest::Export(request) => request.requested_key_wrapping_spec(),
                _ => None,
            },
            pkcs11_function: match &item.request {
                ClientRequest::Pkcs11(request) => request.requested_function(),
                _ => None,
            },
            pkcs11_interface: match &item.request {
                ClientRequest::Pkcs11(request) => request.requested_interface_name(),
                _ => None,
            },
            create_object_type: match &item.request {
                ClientRequest::Create(request) => Some(request.object_type()),
                _ => None,
            },
        }
    }

    fn accepts(&self, response: &Self) -> bool {
        self.operation == response.operation
            || (self.operation == POLL_OPERATION
                && response.terminal_response
                && ClientOperation::from_raw(response.operation).is_some())
    }

    fn from_response(item: &ResponseBatchItemView<'_>) -> Self {
        Self {
            operation: item.operation().unwrap_or_default(),
            unique_batch_item_id: item.with_unique_batch_item_id(<[u8]>::to_vec),
            query_functions: Vec::new(),
            get_attributes_references: Vec::new(),
            gcm_iv_bits: None,
            gcm_random_iv_bits: None,
            gcm_tag_bytes: None,
            encrypt_multipart_init: false,
            encrypt_init_gcm_tag_bytes: None,
            encrypt_multipart_final: false,
            encrypt_correlation: None,
            locate_maximum_items: None,
            rng_retrieve_data_length: None,
            rng_seed_data_len: None,
            expected_existing_uid: None,
            get_key_format_type: None,
            get_key_wrap_type: None,
            get_key_compression_type: None,
            get_key_wrapping_spec: None,
            pkcs11_function: None,
            pkcs11_interface: None,
            create_object_type: None,
            split_key_parts: None,
            terminal_response: item
                .result_status()
                .is_some_and(|status| status.raw() != RESULT_STATUS_PENDING),
            response_context: None,
            offered_versions: None,
            ephemeral: None,
            cancel_correlation: None,
            poll_correlation: None,
            poll_original_operation: None,
            poll_tracked_original: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ResponseAssociationError {
    ItemCountMismatch,
    ItemOperationMismatch,
    MissingOrUnexpectedId,
    DuplicateId,
    UnknownId,
}

pub(super) fn associate_batch_items(
    requests: &[BatchIdentity],
    responses: &[BatchIdentity],
) -> Result<Vec<usize>, ResponseAssociationError> {
    associate_batch_items_allow_missing(requests, responses, false)?
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(ResponseAssociationError::ItemCountMismatch)
}

pub(super) fn associate_batch_items_allow_missing(
    requests: &[BatchIdentity],
    responses: &[BatchIdentity],
    allow_missing: bool,
) -> Result<Vec<Option<usize>>, ResponseAssociationError> {
    if responses.len() > requests.len()
        || (!allow_missing && requests.len() != responses.len())
        || (allow_missing && responses.is_empty())
    {
        return Err(ResponseAssociationError::ItemCountMismatch);
    }
    if requests.len() > 1
        && requests
            .iter()
            .any(|item| item.unique_batch_item_id.is_none())
    {
        return Err(ResponseAssociationError::MissingOrUnexpectedId);
    }
    let mut response_ids = HashSet::new();
    for response in responses {
        if let Some(id) = &response.unique_batch_item_id
            && !response_ids.insert(id.as_slice())
        {
            return Err(ResponseAssociationError::DuplicateId);
        }
    }

    let mut request_ids = HashSet::new();
    for request in requests {
        if let Some(id) = &request.unique_batch_item_id
            && !request_ids.insert(id.as_slice())
        {
            return Err(ResponseAssociationError::DuplicateId);
        }
    }

    let mut associated = vec![None; requests.len()];
    for (response_index, response) in responses.iter().enumerate() {
        let request_index = match &response.unique_batch_item_id {
            Some(id) => requests
                .iter()
                .position(|request| request.unique_batch_item_id.as_deref() == Some(id)),
            None => (requests.len() == 1
                && responses.len() == 1
                && requests[0].unique_batch_item_id.is_none())
            .then_some(0),
        }
        .ok_or(ResponseAssociationError::UnknownId)?;
        if associated[request_index].is_some() {
            return Err(ResponseAssociationError::DuplicateId);
        }
        if !requests[request_index].accepts(response) {
            return Err(ResponseAssociationError::ItemOperationMismatch);
        }
        associated[request_index] = Some(response_index);
    }
    if !allow_missing && associated.iter().any(Option::is_none) {
        return Err(ResponseAssociationError::UnknownId);
    }
    Ok(associated)
}

fn associate_v3_batch_items(
    requests: &[BatchIdentity],
    responses: &[BatchIdentity],
    allow_missing: bool,
) -> Result<Vec<Option<usize>>, ResponseAssociationError> {
    if responses.len() > requests.len() || (!allow_missing && responses.len() != requests.len()) {
        return Err(ResponseAssociationError::ItemCountMismatch);
    }
    // KMIP 3.0 executes the batch in wire order and reserves Unique Batch Item ID.
    for (request, response) in requests.iter().zip(responses) {
        if !request.accepts(response) {
            return Err(ResponseAssociationError::ItemOperationMismatch);
        }
    }
    Ok((0..requests.len())
        .map(|index| (index < responses.len()).then_some(index))
        .collect())
}

#[derive(Clone, Copy)]
pub(super) struct PendingState {
    pub(super) pending: bool,
    pub(super) has_correlation_value: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OutcomeValidationError {
    PendingNotPermitted,
    PendingCorrelationMissing,
    UnknownCriticalExtension,
}

impl From<ResponseAssociationError> for ProtocolError {
    fn from(_error: ResponseAssociationError) -> Self {
        protocol_error(ProtocolErrorKind::InvalidValue)
    }
}

impl From<OutcomeValidationError> for ProtocolError {
    fn from(error: OutcomeValidationError) -> Self {
        let kind = match error {
            OutcomeValidationError::PendingNotPermitted
            | OutcomeValidationError::PendingCorrelationMissing => ProtocolErrorKind::InvalidValue,
            OutcomeValidationError::UnknownCriticalExtension => ProtocolErrorKind::UnsupportedValue,
        };
        protocol_error(kind)
    }
}

pub(super) fn validate_pending_states(
    asynchronous_indicator: Option<u32>,
    outcomes: &[PendingState],
) -> Result<(), OutcomeValidationError> {
    let permits_pending = matches!(
        asynchronous_indicator,
        Some(ASYNCHRONOUS_MANDATORY | ASYNCHRONOUS_OPTIONAL)
    );
    for outcome in outcomes {
        if outcome.pending && !permits_pending {
            return Err(OutcomeValidationError::PendingNotPermitted);
        }
        if outcome.pending && !outcome.has_correlation_value {
            return Err(OutcomeValidationError::PendingCorrelationMissing);
        }
    }
    Ok(())
}

pub(super) fn validate_unknown_extension(critical: bool) -> Result<(), OutcomeValidationError> {
    if critical {
        Err(OutcomeValidationError::UnknownCriticalExtension)
    } else {
        Ok(())
    }
}

// Consuming the validated response makes this the single lifetime boundary
// for the owned, decoded response tree on both success and error paths.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
fn validate_response(
    request_identities: &[BatchIdentity],
    options: &ValidatedBatchOptions,
    response: ResponseMessage,
    wire_response: kmipkit_transport::TransportResponse,
    registry: &ClientExtensionRegistry,
    limits: &CodecLimits,
    #[cfg(test)] pending_owner_observer: Option<&ZeroizationObserver>,
) -> Result<(ClientBatchResponse, Vec<Option<CompletedEncryptState>>), ResponseValidationError> {
    let result = validate_response_inner(
        request_identities,
        options,
        &response,
        registry,
        limits,
        #[cfg(test)]
        pending_owner_observer,
    );
    match result {
        Ok(pending_items) => {
            let response = Arc::new(response);
            let wire_response = Arc::new(wire_response);
            let mut items = Vec::with_capacity(pending_items.len());
            let mut completed_encrypt_states = Vec::with_capacity(pending_items.len());
            for item in pending_items {
                completed_encrypt_states.push(item.completed_encrypt_state);
                items.push(ClientBatchItemResponse {
                    ephemeral_unique_identifiers: item.ephemeral_unique_identifiers,
                    unique_batch_item_id: item.unique_batch_item_id,
                    outcome: item.outcome,
                    extensions: item.extensions,
                    response: Arc::clone(&response),
                    wire_response: Arc::clone(&wire_response),
                    response_index: item.response_index,
                    #[cfg(test)]
                    pending_owner_observer: item.pending_owner_observer,
                });
            }
            Ok((ClientBatchResponse { items }, completed_encrypt_states))
        }
        Err(error) => {
            let response_ttlv = error
                .retains_generic_response()
                .then(|| ClientErrorResponseTtlv::new(response));
            Err(ResponseValidationError {
                error,
                response_ttlv,
            })
        }
    }
}

fn validate_batch_continuation_semantics(
    resp_ver: ProtocolVersion,
    options: &ValidatedBatchOptions,
    response_items: &[kmipkit_protocol::ResponseBatchItemView<'_>],
    association: &[Option<usize>],
) -> Result<(), ProtocolError> {
    let ordered_batch =
        resp_ver == ProtocolVersion::V3_0 || options.batch_order_option != Some(false);
    let first_failed_req_idx = association.iter().position(|opt| {
        opt.is_some_and(|resp_idx| {
            response_items[resp_idx].result_status()
                == Some(ResultStatus::from_raw(RESULT_STATUS_OPERATION_FAILED))
        })
    });

    match (ordered_batch, options.batch_error_continuation.effective) {
        (true, BATCH_ERROR_CONTINUATION_UNDO) => {
            if let Some(failed_idx) = first_failed_req_idx {
                for resp_opt in &association[..failed_idx] {
                    let Some(resp_idx) = resp_opt else {
                        return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                    };
                    if response_items[*resp_idx].result_status()
                        != Some(ResultStatus::from_raw(RESULT_STATUS_OPERATION_UNDONE))
                    {
                        return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                    }
                }
                if association[failed_idx + 1..].iter().any(Option::is_some) {
                    return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                }
            }
        }
        (true, BATCH_ERROR_CONTINUATION_STOP) => {
            if let Some(failed_idx) = first_failed_req_idx
                && association[failed_idx + 1..].iter().any(Option::is_some)
            {
                return Err(protocol_error(ProtocolErrorKind::InvalidValue));
            }
        }
        (false, BATCH_ERROR_CONTINUATION_UNDO) => {
            let has_undone = response_items.iter().any(|item| {
                item.result_status() == Some(ResultStatus::from_raw(RESULT_STATUS_OPERATION_UNDONE))
            });
            let has_success = response_items
                .iter()
                .any(|item| item.result_status() == Some(ResultStatus::from_raw(0)));
            if has_undone && has_success {
                return Err(protocol_error(ProtocolErrorKind::InvalidValue));
            }
        }
        _ => {}
    }

    Ok(())
}

fn validate_response_inner(
    request_identities: &[BatchIdentity],
    options: &ValidatedBatchOptions,
    response: &ResponseMessage,
    registry: &ClientExtensionRegistry,
    limits: &CodecLimits,
    #[cfg(test)] pending_owner_observer: Option<&ZeroizationObserver>,
) -> Result<Vec<PendingClientBatchItemResponse>, ProtocolError> {
    let resp_ver = response.header().protocol_version();
    if !protocol_version_is_supported(resp_ver) || resp_ver != options.protocol_version {
        return Err(protocol_error(ProtocolErrorKind::UnsupportedValue));
    }

    let response_items = response.batch_items().collect::<Vec<_>>();
    let response_identities = response_items
        .iter()
        .map(BatchIdentity::from_response)
        .collect::<Vec<_>>();
    let has_operation_failed = response_items.iter().any(|item| {
        item.result_status() == Some(ResultStatus::from_raw(RESULT_STATUS_OPERATION_FAILED))
    });
    let allow_undone = request_identities.len() > 1
        && options.batch_error_continuation.effective == BATCH_ERROR_CONTINUATION_UNDO
        && has_operation_failed;
    if !allow_undone
        && response_items.iter().any(|item| {
            item.result_status() == Some(ResultStatus::from_raw(RESULT_STATUS_OPERATION_UNDONE))
        })
    {
        return Err(protocol_error(ProtocolErrorKind::InvalidValue));
    }
    let partial_response_permitted = response_items.len() < request_identities.len()
        && matches!(
            options.batch_error_continuation.effective,
            BATCH_ERROR_CONTINUATION_STOP | BATCH_ERROR_CONTINUATION_UNDO
        )
        && has_operation_failed;
    let association = if resp_ver == ProtocolVersion::V3_0 {
        associate_v3_batch_items(
            request_identities,
            &response_identities,
            partial_response_permitted,
        )
    } else {
        associate_batch_items_allow_missing(
            request_identities,
            &response_identities,
            partial_response_permitted,
        )
    }
    .map_err(ProtocolError::from)?;

    validate_batch_continuation_semantics(resp_ver, options, &response_items, &association)?;

    let mut ordered = Vec::with_capacity(request_identities.len());
    for (request_index, response_index) in association.into_iter().enumerate() {
        let Some(response_index) = response_index else {
            continue;
        };
        let item = response_items[response_index];
        if request_identities[request_index].operation == POLL_OPERATION
            && item.operation().is_some_and(|code| {
                kmipkit_protocol::VersionGate::validate_operation(resp_ver, code).is_err()
            })
        {
            return Err(protocol_error(ProtocolErrorKind::UnsupportedValue));
        }
        let extensions = preserve_response_extensions(item, registry, limits)?;
        let request_identity = &request_identities[request_index];
        if request_identity.operation != POLL_OPERATION {
            validate_pending_states(
                options.asynchronous_indicator,
                &[PendingState {
                    pending: item
                        .result_status()
                        .is_some_and(|status| status.raw() == RESULT_STATUS_PENDING),
                    has_correlation_value: item
                        .with_asynchronous_correlation_value(|_| ())
                        .is_some(),
                }],
            )
            .map_err(ProtocolError::from)?;
        }
        let (outcome, completed_encrypt_state) =
            response_outcome_with_poll_state(request_identity, item)?;
        #[cfg(test)]
        if let (Some(observer), ClientBatchOutcome::Pending(pending)) =
            (pending_owner_observer, &outcome)
        {
            observer.expect_initialized_len(pending.asynchronous_correlation_value.len());
        }
        let ephemeral_mode = request_identity.ephemeral.or_else(|| {
            if request_identity.operation == POLL_OPERATION {
                request_identity
                    .poll_tracked_original
                    .as_deref()
                    .and_then(|tracked| tracked.ephemeral)
            } else {
                None
            }
        });
        let ephemeral_unique_identifiers = if ephemeral_mode
            == Some(kmipkit_protocol::EphemeralMode::UniqueIdentifier)
            && !matches!(outcome, ClientBatchOutcome::Pending(_))
            && item.result_status().is_some_and(|status| status.raw() == 0)
        {
            item.with_response_payload(|payload| {
                payload
                    .children()
                    .iter()
                    .filter_map(kmipkit_protocol::ephemeral_response_identifier)
                    .collect()
            })
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        ordered.push(PendingClientBatchItemResponse {
            ephemeral_unique_identifiers,
            unique_batch_item_id: request_identities[request_index]
                .unique_batch_item_id
                .clone(),
            outcome,
            completed_encrypt_state,
            extensions,
            response_index,
            #[cfg(test)]
            pending_owner_observer: pending_owner_observer.cloned(),
        });
    }
    Ok(ordered)
}

#[allow(clippy::too_many_lines)]
fn response_outcome(
    request: &BatchIdentity,
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    response_outcome_with_poll_state(request, item).map(|(outcome, _)| outcome)
}

fn extract_completed_encrypt_state(
    req_identity: &BatchIdentity,
    outcome: &ClientBatchOutcome,
) -> Option<CompletedEncryptState> {
    let (status_raw, correlation_value) = match outcome {
        ClientBatchOutcome::Encrypt(r) => (r.result().status().raw(), r.correlation_value()),
        ClientBatchOutcome::Decrypt(r) => (r.result().status().raw(), r.correlation_value()),
        ClientBatchOutcome::Sign(r) => (r.result().status().raw(), r.correlation_value()),
        ClientBatchOutcome::SignatureVerify(r) => {
            (r.result().status().raw(), r.correlation_value())
        }
        ClientBatchOutcome::Mac(r) => (r.result().status().raw(), r.correlation_value()),
        ClientBatchOutcome::MacVerify(r) => (r.result().status().raw(), r.correlation_value()),
        _ => return None,
    };
    if status_raw != 0 {
        return None;
    }
    let has_explicit_uid = req_identity
        .expected_existing_uid
        .as_ref()
        .and_then(UniqueIdentifier::explicit_literal_identifier_text)
        .is_some();
    let has_encrypt_gcm = req_identity.operation == ENCRYPT_OPERATION
        && (req_identity.encrypt_init_gcm_tag_bytes.is_some()
            || req_identity.gcm_iv_bits.is_some());
    let init_gcm = if req_identity.encrypt_multipart_init && (has_explicit_uid || has_encrypt_gcm) {
        correlation_value
            .map(|cv| cv.with_bytes(|bytes| Zeroizing::new(bytes.to_vec())))
            .filter(|bytes| !bytes.is_empty())
            .map(|correlation| {
                (
                    correlation,
                    MultipartEncryptGcmContext {
                        tag_bytes: req_identity.encrypt_init_gcm_tag_bytes,
                        iv_bits: req_identity.gcm_iv_bits,
                        expected_uid: req_identity.expected_existing_uid.clone(),
                    },
                )
            })
    } else {
        None
    };
    let finished_correlation = if req_identity.encrypt_multipart_final {
        req_identity.encrypt_correlation.clone()
    } else {
        None
    };
    (init_gcm.is_some() || finished_correlation.is_some()).then_some(CompletedEncryptState {
        init_gcm,
        finished_correlation,
    })
}

#[allow(clippy::too_many_lines)]
fn response_outcome_with_poll_state(
    request: &BatchIdentity,
    item: ResponseBatchItemView<'_>,
) -> Result<(ClientBatchOutcome, Option<CompletedEncryptState>), ProtocolError> {
    let operation = request.operation;
    if operation == CANCEL_OPERATION {
        let (result, _, _) = parse_async_operation_result(
            item,
            ClientOperation::Cancel,
            request
                .cancel_correlation
                .as_ref()
                .map(|bytes| bytes.as_slice()),
            None,
            None,
            None,
        )?;
        return Ok((ClientBatchOutcome::Cancel(result), None));
    }
    let effective_ephemeral = request.ephemeral.or_else(|| {
        request
            .poll_tracked_original
            .as_ref()
            .and_then(|tracked| tracked.ephemeral)
    });
    if operation != POLL_OPERATION
        && let Some(mode) = effective_ephemeral
        && item.result_status().is_some_and(|status| status.raw() == 0)
    {
        let version = item.protocol_version();
        let shape_valid = item
            .with_response_payload(|payload| {
                kmipkit_protocol::validate_ephemeral_response_payload_for_version(
                    operation, mode, &payload, version,
                )
            })
            .unwrap_or(mode == kmipkit_protocol::EphemeralMode::Empty);
        if !shape_valid {
            return Err(protocol_error(ProtocolErrorKind::MalformedMessage));
        }
        if mode != kmipkit_protocol::EphemeralMode::Data {
            if mode == kmipkit_protocol::EphemeralMode::UniqueIdentifier
                && (!kmipkit_protocol::validate_ephemeral_expected_uid(
                    item,
                    request.expected_existing_uid.as_ref(),
                ) || (operation == CREATE_SPLIT_KEY_OPERATION
                    && request.split_key_parts.is_some_and(|expected| {
                        let actual = item
                            .with_response_payload(|payload| payload.children().len())
                            .unwrap_or(0);
                        usize::try_from(expected) != Ok(actual)
                    })))
            {
                return Err(protocol_error(ProtocolErrorKind::MalformedMessage));
            }
            let operation = ClientOperation::from_raw(operation)
                .ok_or_else(|| protocol_error(ProtocolErrorKind::UnsupportedValue))?;
            let result = KmipOperationResult::new(
                item.result_status()
                    .ok_or_else(|| protocol_error(ProtocolErrorKind::MalformedMessage))?,
                item.result_reason(),
                item.with_result_message(|text| {
                    kmipkit_protocol::ResultMessage::new(text.to_owned())
                }),
            )
            .map_err(|_| protocol_error(ProtocolErrorKind::MalformedMessage))?;
            return Ok((ClientBatchOutcome::Ephemeral { operation, result }, None));
        }
    }
    let omit_data = effective_ephemeral == Some(kmipkit_protocol::EphemeralMode::Data);
    if is_crypto_operation(operation) {
        let context = if omit_data && operation == HASH_OPERATION {
            // Hash uses its response context only to determine whether Data is expected.
            Some(CryptographicOperationResponseContext::MultipartNonFinal)
        } else {
            request.response_context
        };
        let outcome = crypto_response_outcome(
            operation,
            item,
            context,
            request.gcm_random_iv_bits,
            request.gcm_iv_bits,
            request.gcm_tag_bytes,
            request.encrypt_multipart_init,
        )?;
        validate_existing_object_uid(&outcome, request.expected_existing_uid.as_ref())?;
        validate_response_uid_version(&outcome, item.protocol_version())?;
        return Ok((outcome, None));
    }
    let single = match operation {
        ACTIVATE_OPERATION => read_operation_outcome(
            ClientOperation::Activate,
            item,
            ActivateResponse::try_from_response_item,
            ActivateResponse::result,
            PendingResponse::Activate,
            ClientBatchOutcome::Activate,
        ),
        DELEGATED_LOGIN_OPERATION | LOGIN_OPERATION | LOGOUT_OPERATION => {
            credential_session_response_outcome(operation, item)
        }
        operation if is_lifecycle_operation(operation) => {
            lifecycle_response_outcome(operation, item)
        }
        DERIVE_KEY_OPERATION | EXPORT_OPERATION => key_material_response_outcome(
            operation,
            item,
            request.get_key_format_type,
            request.get_key_wrap_type,
            request.get_key_compression_type,
            request.get_key_wrapping_spec.as_ref(),
        ),
        IMPORT_OPERATION => import_response_outcome(item),
        JOIN_SPLIT_KEY_OPERATION => join_split_key_response_outcome(item),
        ARCHIVE_OPERATION => read_operation_outcome(
            ClientOperation::Archive,
            item,
            ArchiveResponse::try_from_response_item,
            ArchiveResponse::result,
            PendingResponse::Archive,
            ClientBatchOutcome::Archive,
        ),
        DESTROY_OPERATION => read_operation_outcome(
            ClientOperation::Destroy,
            item,
            DestroyResponse::try_from_response_item,
            DestroyResponse::result,
            PendingResponse::Destroy,
            ClientBatchOutcome::Destroy,
        ),
        RECOVER_OPERATION => read_operation_outcome(
            ClientOperation::Recover,
            item,
            RecoverResponse::try_from_response_item,
            RecoverResponse::result,
            PendingResponse::Recover,
            ClientBatchOutcome::Recover,
        ),
        QUERY_OPERATION => read_operation_outcome(
            ClientOperation::Query,
            item,
            |item| {
                let response = QueryResponse::try_from_response_item(item)?;
                response.validate_requested_functions(&request.query_functions)?;
                Ok::<_, kmipkit_protocol::QueryError>(response)
            },
            QueryResponse::result,
            PendingResponse::Query,
            ClientBatchOutcome::Query,
        ),
        POLL_OPERATION => {
            let (result, _, completed_encrypt_state) = parse_async_operation_result(
                item,
                ClientOperation::Poll,
                None,
                request.poll_original_operation,
                request.ephemeral,
                request.poll_tracked_original.as_deref(),
            )?;
            let outcome = if result.status().raw() == RESULT_STATUS_PENDING {
                pending_outcome(
                    ClientOperation::Poll,
                    result.clone(),
                    PendingResponse::Async(result),
                    item,
                )
                .map(ClientBatchOutcome::Pending)?
            } else {
                ClientBatchOutcome::Poll(result)
            };
            return Ok((outcome, completed_encrypt_state));
        }
        PROCESS_OPERATION => {
            let typed = ProcessResponse::try_from_response_item(item)
                .map_err(asynchronous_operation_error)?;
            let result = typed.result().clone();
            if result.status().raw() == RESULT_STATUS_PENDING {
                pending_outcome(
                    ClientOperation::Process,
                    result.clone(),
                    PendingResponse::Async(result),
                    item,
                )
                .map(ClientBatchOutcome::Pending)
            } else {
                Ok(ClientBatchOutcome::Process(result))
            }
        }
        QUERY_ASYNCHRONOUS_REQUESTS_OPERATION => {
            let typed = QueryAsyncRequestsResponse::try_from_response_item(item)
                .map_err(asynchronous_operation_error)?;
            let result = typed.result().clone();
            if result.status().raw() == RESULT_STATUS_PENDING {
                pending_outcome(
                    ClientOperation::QueryAsyncRequests,
                    result.clone(),
                    PendingResponse::Async(result),
                    item,
                )
                .map(ClientBatchOutcome::Pending)
            } else {
                Ok(ClientBatchOutcome::QueryAsyncRequests(result))
            }
        }
        SET_ENDPOINT_ROLE_OPERATION => read_operation_outcome(
            ClientOperation::SetEndpointRole,
            item,
            SetEndpointRoleResponse::try_from_response_item,
            SetEndpointRoleResponse::result,
            PendingResponse::SetEndpointRole,
            ClientBatchOutcome::SetEndpointRole,
        ),
        CREATE_GROUP_OPERATION
        | OBLITERATE_OPERATION
        | CREATE_USER_OPERATION
        | CREATE_CREDENTIAL_OPERATION
        | DEACTIVATE_OPERATION
        | ENCAPSULATE_OPERATION
        | DECAPSULATE_OPERATION => kmip30_response_outcome(operation, item, omit_data),
        PKCS11_OPERATION => pkcs11_response_outcome(
            item,
            request.pkcs11_function,
            request.pkcs11_interface.as_deref(),
        ),
        PING_OPERATION | INTEROP_OPERATION | LOG_OPERATION | VALIDATE_OPERATION => {
            diagnostics_response_outcome(operation, item)
        }
        GET_CONSTRAINTS_OPERATION => get_constraints_response_outcome(item),
        SET_CONSTRAINTS_OPERATION => set_constraints_response_outcome(item),
        SET_DEFAULTS_OPERATION => set_defaults_response_outcome(item),
        GET_USAGE_ALLOCATION_OPERATION => get_usage_allocation_response_outcome(item),
        RNG_RETRIEVE_OPERATION | RNG_SEED_OPERATION => rng_response_outcome(
            operation,
            item,
            omit_data,
            request.rng_retrieve_data_length,
            request.rng_seed_data_len,
        ),
        DISCOVER_VERSIONS_OPERATION => {
            let offered = request
                .offered_versions
                .as_deref()
                .ok_or_else(|| protocol_error(ProtocolErrorKind::MalformedMessage))?;
            let response =
                DiscoverVersionsResponse::try_from_response_item_for_offer(item, offered)
                    .map_err(invalid_typed_response)?;
            operation_outcome(
                ClientOperation::DiscoverVersions,
                response,
                item,
                DiscoverVersionsResponse::result,
                PendingResponse::DiscoverVersions,
                ClientBatchOutcome::Completed,
            )
        }
        CREATE_OPERATION | CREATE_KEY_PAIR_OPERATION | CREATE_SPLIT_KEY_OPERATION => {
            creation_response_outcome(
                operation,
                item,
                request.create_object_type,
                request.split_key_parts,
            )
        }
        ADD_ATTRIBUTE_OPERATION
        | ADJUST_ATTRIBUTE_OPERATION
        | DELETE_ATTRIBUTE_OPERATION
        | MODIFY_ATTRIBUTE_OPERATION
        | SET_ATTRIBUTE_OPERATION => attribute_mutation_response_outcome(operation, item),
        GET_ATTRIBUTES_OPERATION => read_operation_outcome(
            ClientOperation::GetAttributes,
            item,
            |item| {
                let response = GetAttributesResponse::try_from_response_item(item)?;
                response.validate_requested_references(&request.get_attributes_references)?;
                Ok::<_, kmipkit_protocol::GetAttributesError>(response)
            },
            GetAttributesResponse::result,
            PendingResponse::GetAttributes,
            ClientBatchOutcome::GetAttributes,
        ),
        GET_OPERATION => get_response_outcome(
            item,
            request.get_key_format_type,
            request.get_key_wrap_type,
            request.get_key_compression_type,
            request.get_key_wrapping_spec.as_ref(),
        ),
        LOCATE_OPERATION => locate_response_outcome(item, request.locate_maximum_items),
        GET_ATTRIBUTE_LIST_OPERATION => get_attribute_list_response_outcome(item),
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    };
    let outcome = single?;
    validate_existing_object_uid(&outcome, request.expected_existing_uid.as_ref())?;
    validate_response_uid_version(&outcome, item.protocol_version())?;
    Ok((outcome, None))
}

fn validate_existing_object_uid(
    outcome: &ClientBatchOutcome,
    expected_uid: Option<&UniqueIdentifier>,
) -> Result<(), ProtocolError> {
    if expected_uid
        .and_then(UniqueIdentifier::explicit_literal_identifier_text)
        .is_none()
    {
        return Ok(());
    }
    let (status_raw, resp_uid) = match outcome {
        ClientBatchOutcome::GetCompleted(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::Export(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::GetAttributes(r) => {
            (r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::GetAttributeList(r) => {
            (r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::Activate(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::Kmip30(Kmip30OperationResponse::Deactivate(r)) => {
            (r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Revoke(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::Destroy(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::Archive(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::Recover(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::ObtainLease(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::GetUsageAllocation(r) => {
            (r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Check(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::AddAttribute(r) => {
            (r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::ModifyAttribute(r) => {
            (r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::DeleteAttribute(r) => {
            (r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::SetAttribute(r) => {
            (r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::AdjustAttribute(r) => {
            (r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::Encrypt(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::Decrypt(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::Sign(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::SignatureVerify(r) => {
            (r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Mac(r) => (r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::MacVerify(r) => (r.result().status().raw(), r.unique_identifier()),
        _ => return Ok(()),
    };
    if status_raw == 0
        && let Some(uid) = resp_uid
        && !uid.matches_explicit_literal_request(expected_uid)
    {
        return Err(protocol_error(ProtocolErrorKind::InvalidValue));
    }
    Ok(())
}

fn validate_response_uid_version(
    outcome: &ClientBatchOutcome,
    version: ProtocolVersion,
) -> Result<(), ProtocolError> {
    let check_uid = |uid: &UniqueIdentifier| {
        if uid.is_valid_response_identifier_for_version(version) {
            Ok(())
        } else {
            Err(protocol_error(ProtocolErrorKind::MalformedMessage))
        }
    };
    let check_opt = |status: u32, uid: Option<&UniqueIdentifier>| -> Result<(), ProtocolError> {
        if status == 0
            && let Some(uid) = uid
        {
            check_uid(uid)?;
        }
        Ok(())
    };
    match outcome {
        ClientBatchOutcome::CreateCompleted(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::CreateKeyPairCompleted(r) => {
            if r.result().status().raw() == 0 {
                if let Some(u) = r.private_key_unique_identifier() {
                    check_uid(u)?;
                }
                if let Some(u) = r.public_key_unique_identifier() {
                    check_uid(u)?;
                }
            }
            Ok(())
        }
        ClientBatchOutcome::CreateSplitKeyCompleted(r) => {
            if r.result().status().raw() == 0 {
                for u in r.unique_identifiers() {
                    check_uid(u)?;
                }
            }
            Ok(())
        }
        ClientBatchOutcome::Register(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Rekey(r) => check_opt(r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::RekeyKeyPair(r) => {
            if r.result().status().raw() == 0 {
                if let Some(u) = r.private_key_unique_identifier() {
                    check_uid(u)?;
                }
                if let Some(u) = r.public_key_unique_identifier() {
                    check_uid(u)?;
                }
            }
            Ok(())
        }
        ClientBatchOutcome::DeriveKey(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Certify(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Recertify(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::ReProvision(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Import(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::JoinSplitKeyCompleted(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::GetCompleted(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Export(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::GetAttributes(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::GetAttributeList(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::LocateCompleted(r) => {
            if r.result().status().raw() == 0 {
                for u in r.unique_identifiers() {
                    check_uid(u)?;
                }
            }
            Ok(())
        }
        ClientBatchOutcome::Activate(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Kmip30(Kmip30OperationResponse::Deactivate(r)) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Kmip30(Kmip30OperationResponse::CreateGroup(r)) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Kmip30(Kmip30OperationResponse::CreateUser(r)) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Kmip30(Kmip30OperationResponse::CreateCredential(r)) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Kmip30(Kmip30OperationResponse::Encapsulate(r)) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Kmip30(Kmip30OperationResponse::Decapsulate(r)) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Revoke(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Destroy(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Archive(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Recover(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::ObtainLease(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::GetUsageAllocation(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Check(r) => check_opt(r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::AddAttribute(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::ModifyAttribute(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::DeleteAttribute(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::SetAttribute(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::AdjustAttribute(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier_value())
        }
        ClientBatchOutcome::Encrypt(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Decrypt(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Sign(r) => check_opt(r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::SignatureVerify(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        ClientBatchOutcome::Mac(r) => check_opt(r.result().status().raw(), r.unique_identifier()),
        ClientBatchOutcome::MacVerify(r) => {
            check_opt(r.result().status().raw(), r.unique_identifier())
        }
        _ => Ok(()),
    }
}

fn kmip30_response_outcome(
    operation: u32,
    item: ResponseBatchItemView<'_>,
    omit_data: bool,
) -> Result<ClientBatchOutcome, ProtocolError> {
    let response = match operation {
        CREATE_GROUP_OPERATION => CreateGroupResponse::try_from_response_item(item)
            .map(Kmip30OperationResponse::CreateGroup),
        OBLITERATE_OPERATION => ObliterateResponse::try_from_response_item(item)
            .map(Kmip30OperationResponse::Obliterate),
        CREATE_USER_OPERATION => CreateUserResponse::try_from_response_item(item)
            .map(Kmip30OperationResponse::CreateUser),
        CREATE_CREDENTIAL_OPERATION => CreateCredentialResponse::try_from_response_item(item)
            .map(Kmip30OperationResponse::CreateCredential),
        DEACTIVATE_OPERATION => DeactivateResponse::try_from_response_item(item)
            .map(Kmip30OperationResponse::Deactivate),
        ENCAPSULATE_OPERATION if omit_data => {
            EncapsulateResponse::try_from_response_item_without_data(item)
                .map(Kmip30OperationResponse::Encapsulate)
        }
        ENCAPSULATE_OPERATION => EncapsulateResponse::try_from_response_item(item)
            .map(Kmip30OperationResponse::Encapsulate),
        DECAPSULATE_OPERATION => DecapsulateResponse::try_from_response_item(item)
            .map(Kmip30OperationResponse::Decapsulate),
        _ => return Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }
    .map_err(read_response_error)?;
    let result = response.result().clone();
    if result.status().raw() == RESULT_STATUS_PENDING {
        pending_outcome(
            response.operation(),
            result,
            PendingResponse::Kmip30(response),
            item,
        )
        .map(ClientBatchOutcome::Pending)
    } else {
        Ok(ClientBatchOutcome::Kmip30(response))
    }
}

fn pkcs11_response_outcome(
    item: ResponseBatchItemView<'_>,
    expected_function: Option<kmipkit_protocol::Pkcs11Function>,
    expected_interface: Option<&str>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::Pkcs11,
        item,
        move |item| {
            let response = Pkcs11Response::try_from_response_item(item)?;
            response.validate_request_function(expected_function)?;
            response.validate_request_interface(expected_interface)?;
            Ok::<_, kmipkit_protocol::Pkcs11Error>(response)
        },
        Pkcs11Response::result,
        PendingResponse::Pkcs11,
        ClientBatchOutcome::Pkcs11,
    )
}

fn get_constraints_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::GetConstraints,
        item,
        GetConstraintsResponse::try_from_response_item,
        GetConstraintsResponse::result,
        PendingResponse::GetConstraints,
        ClientBatchOutcome::GetConstraints,
    )
}

fn set_constraints_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::SetConstraints,
        item,
        SetConstraintsResponse::try_from_response_item,
        SetConstraintsResponse::result,
        PendingResponse::SetConstraints,
        ClientBatchOutcome::SetConstraints,
    )
}

fn set_defaults_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::SetDefaults,
        item,
        SetDefaultsResponse::try_from_response_item,
        SetDefaultsResponse::result,
        PendingResponse::SetDefaults,
        ClientBatchOutcome::SetDefaults,
    )
}

fn get_usage_allocation_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::GetUsageAllocation,
        item,
        GetUsageAllocationResponse::try_from_response_item,
        GetUsageAllocationResponse::result,
        PendingResponse::GetUsageAllocation,
        ClientBatchOutcome::GetUsageAllocation,
    )
}

fn rng_response_outcome(
    operation: u32,
    item: ResponseBatchItemView<'_>,
    omit_data: bool,
    rng_retrieve_data_length: Option<i32>,
    rng_seed_data_len: Option<usize>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    match operation {
        RNG_RETRIEVE_OPERATION => read_crypto_operation_outcome(
            ClientOperation::RngRetrieve,
            item,
            RngRetrieveResponse::try_from_pending_response_item,
            move |item| {
                let response = if omit_data {
                    RngRetrieveResponse::try_from_response_item_without_data(item)?
                } else {
                    RngRetrieveResponse::try_from_response_item(item)?
                };
                response.validate_data_length(rng_retrieve_data_length)?;
                Ok::<_, kmipkit_protocol::RngRetrieveError>(response)
            },
            RngRetrieveResponse::result,
            PendingResponse::RngRetrieve,
            ClientBatchOutcome::RngRetrieve,
        ),
        RNG_SEED_OPERATION => read_crypto_operation_outcome(
            ClientOperation::RngSeed,
            item,
            RngSeedResponse::try_from_pending_response_item,
            move |item| {
                let response = RngSeedResponse::try_from_response_item(item)?;
                response.validate_consumed_length(rng_seed_data_len)?;
                Ok::<_, kmipkit_protocol::RngSeedError>(response)
            },
            RngSeedResponse::result,
            PendingResponse::RngSeed,
            ClientBatchOutcome::RngSeed,
        ),
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }
}

fn credential_session_response_outcome(
    operation: u32,
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    match operation {
        DELEGATED_LOGIN_OPERATION => read_operation_outcome(
            ClientOperation::DelegatedLogin,
            item,
            DelegatedLoginResponse::try_from_response_item,
            DelegatedLoginResponse::result,
            PendingResponse::DelegatedLogin,
            ClientBatchOutcome::DelegatedLogin,
        ),
        LOGIN_OPERATION => read_operation_outcome(
            ClientOperation::Login,
            item,
            LoginResponse::try_from_response_item,
            LoginResponse::result,
            PendingResponse::Login,
            ClientBatchOutcome::Login,
        ),
        LOGOUT_OPERATION => read_operation_outcome(
            ClientOperation::Logout,
            item,
            LogoutResponse::try_from_response_item,
            LogoutResponse::result,
            PendingResponse::Logout,
            ClientBatchOutcome::Logout,
        ),
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }
}

const fn is_crypto_operation(operation: u32) -> bool {
    matches!(
        operation,
        ENCRYPT_OPERATION
            | DECRYPT_OPERATION
            | HASH_OPERATION
            | MAC_OPERATION
            | MAC_VERIFY_OPERATION
            | SIGN_OPERATION
            | SIGNATURE_VERIFY_OPERATION
    )
}

fn key_material_response_outcome(
    operation: u32,
    item: ResponseBatchItemView<'_>,
    key_format_type: Option<KeyFormatType>,
    key_wrap_type: Option<kmipkit_protocol::KeyWrapType>,
    key_compression_type: Option<kmipkit_protocol::KeyCompressionType>,
    key_wrapping_spec: Option<&kmipkit_protocol::RequestedKeyWrappingSpec>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    match operation {
        DERIVE_KEY_OPERATION => derive_key_response_outcome(item),
        EXPORT_OPERATION => export_response_outcome(
            item,
            key_format_type,
            key_wrap_type,
            key_compression_type,
            key_wrapping_spec,
        ),
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }
}

fn diagnostics_response_outcome(
    operation: u32,
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    match operation {
        PING_OPERATION => read_operation_outcome(
            ClientOperation::Ping,
            item,
            PingResponse::try_from_response_item,
            PingResponse::result,
            PendingResponse::Ping,
            ClientBatchOutcome::Ping,
        ),
        INTEROP_OPERATION => read_operation_outcome(
            ClientOperation::Interop,
            item,
            InteropResponse::try_from_response_item,
            InteropResponse::result,
            PendingResponse::Interop,
            ClientBatchOutcome::Interop,
        ),
        LOG_OPERATION => read_operation_outcome(
            ClientOperation::Log,
            item,
            LogResponse::try_from_response_item,
            LogResponse::result,
            PendingResponse::Log,
            ClientBatchOutcome::Log,
        ),
        VALIDATE_OPERATION => read_operation_outcome(
            ClientOperation::Validate,
            item,
            ValidateResponse::try_from_response_item,
            ValidateResponse::result,
            PendingResponse::Validate,
            ClientBatchOutcome::Validate,
        ),
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }
}

fn get_attribute_list_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::GetAttributeList,
        item,
        GetAttributeListResponse::try_from_response_item,
        GetAttributeListResponse::result,
        PendingResponse::GetAttributeList,
        ClientBatchOutcome::GetAttributeList,
    )
}

const fn is_lifecycle_operation(operation: u32) -> bool {
    matches!(
        operation,
        CERTIFY_OPERATION
            | CHECK_OPERATION
            | OBTAIN_LEASE_OPERATION
            | RECERTIFY_OPERATION
            | REKEY_OPERATION
            | REKEY_KEY_PAIR_OPERATION
            | REPROVISION_OPERATION
            | REGISTER_OPERATION
            | REVOKE_OPERATION
    )
}

fn lifecycle_response_outcome(
    operation: u32,
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    match operation {
        CERTIFY_OPERATION => certify_response_outcome(item),
        CHECK_OPERATION => check_response_outcome(item),
        OBTAIN_LEASE_OPERATION => obtain_lease_response_outcome(item),
        RECERTIFY_OPERATION => recertify_response_outcome(item),
        REKEY_OPERATION => rekey_response_outcome(item),
        REKEY_KEY_PAIR_OPERATION => rekey_key_pair_response_outcome(item),
        REPROVISION_OPERATION => reprovision_response_outcome(item),
        REGISTER_OPERATION => register_response_outcome(item),
        REVOKE_OPERATION => revoke_response_outcome(item),
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }
}

fn get_response_outcome(
    item: ResponseBatchItemView<'_>,
    key_format_type: Option<KeyFormatType>,
    key_wrap_type: Option<kmipkit_protocol::KeyWrapType>,
    key_compression_type: Option<kmipkit_protocol::KeyCompressionType>,
    key_wrapping_spec: Option<&kmipkit_protocol::RequestedKeyWrappingSpec>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::Get,
        item,
        move |item| {
            let response = GetResponse::try_from_response_item(item)?;
            response.validate_request_selectors(None, key_format_type)?;
            response.validate_key_wrap_selectors(key_wrap_type, key_wrapping_spec)?;
            response.validate_key_compression_selector(key_compression_type)?;
            Ok::<_, kmipkit_protocol::GetError>(response)
        },
        GetResponse::result,
        PendingResponse::Get,
        ClientBatchOutcome::GetCompleted,
    )
}

fn certify_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::Certify,
        item,
        CertifyResponse::try_from_response_item,
        CertifyResponse::result,
        PendingResponse::Certify,
        ClientBatchOutcome::Certify,
    )
}

fn check_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    // Route denial payloads through Check's typed parser while preserving the
    // shared result and Pending mapping used by the other client operations.
    read_operation_outcome(
        ClientOperation::Check,
        item,
        CheckResponse::try_from_response_item,
        CheckResponse::result,
        PendingResponse::Check,
        ClientBatchOutcome::Check,
    )
}

fn obtain_lease_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    // Keep lease time and change date as server values; this path owns no clock
    // or object-use state and shares normal Pending/result conversion.
    read_operation_outcome(
        ClientOperation::ObtainLease,
        item,
        ObtainLeaseResponse::try_from_response_item,
        ObtainLeaseResponse::result,
        PendingResponse::ObtainLease,
        ClientBatchOutcome::ObtainLease,
    )
}

fn recertify_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    // The response parser requires its identifier on success and leaves
    // server-maintained replacement links untouched.
    read_operation_outcome(
        ClientOperation::Recertify,
        item,
        RecertifyResponse::try_from_response_item,
        RecertifyResponse::result,
        PendingResponse::Recertify,
        ClientBatchOutcome::Recertify,
    )
}

fn rekey_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    // The server generates the replacement key and maintains its links.
    read_operation_outcome(
        ClientOperation::Rekey,
        item,
        RekeyResponse::try_from_response_item,
        RekeyResponse::result,
        PendingResponse::Rekey,
        ClientBatchOutcome::Rekey,
    )
}

fn rekey_key_pair_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::RekeyKeyPair,
        item,
        RekeyKeyPairResponse::try_from_response_item,
        RekeyKeyPairResponse::result,
        PendingResponse::RekeyKeyPair,
        ClientBatchOutcome::RekeyKeyPair,
    )
}

fn reprovision_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::ReProvision,
        item,
        ReProvisionResponse::try_from_response_item,
        ReProvisionResponse::result,
        PendingResponse::ReProvision,
        ClientBatchOutcome::ReProvision,
    )
}

fn register_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::Register,
        item,
        RegisterResponse::try_from_response_item,
        RegisterResponse::result,
        PendingResponse::Register,
        ClientBatchOutcome::Register,
    )
}

fn revoke_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::Revoke,
        item,
        RevokeResponse::try_from_response_item,
        RevokeResponse::result,
        PendingResponse::Revoke,
        ClientBatchOutcome::Revoke,
    )
}

fn derive_key_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::DeriveKey,
        item,
        DeriveKeyResponse::try_from_response_item,
        DeriveKeyResponse::result,
        PendingResponse::DeriveKey,
        ClientBatchOutcome::DeriveKey,
    )
}

fn export_response_outcome(
    item: ResponseBatchItemView<'_>,
    key_format_type: Option<KeyFormatType>,
    key_wrap_type: Option<kmipkit_protocol::KeyWrapType>,
    key_compression_type: Option<kmipkit_protocol::KeyCompressionType>,
    key_wrapping_spec: Option<&kmipkit_protocol::RequestedKeyWrappingSpec>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::Export,
        item,
        move |item| {
            let response = ExportResponse::try_from_response_item(item)?;
            response.validate_request_selectors(None, key_format_type)?;
            response.validate_key_wrap_selectors(key_wrap_type, key_wrapping_spec)?;
            response.validate_key_compression_selector(key_compression_type)?;
            Ok::<_, kmipkit_protocol::ExportError>(response)
        },
        ExportResponse::result,
        PendingResponse::Export,
        ClientBatchOutcome::Export,
    )
}

fn import_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::Import,
        item,
        ImportResponse::try_from_response_item,
        ImportResponse::result,
        PendingResponse::Import,
        ClientBatchOutcome::Import,
    )
}

fn join_split_key_response_outcome(
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::JoinSplitKey,
        item,
        JoinSplitKeyResponse::try_from_response_item,
        JoinSplitKeyResponse::result,
        PendingResponse::JoinSplitKey,
        ClientBatchOutcome::JoinSplitKeyCompleted,
    )
}

fn locate_response_outcome(
    item: ResponseBatchItemView<'_>,
    locate_maximum_items: Option<i32>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    read_operation_outcome(
        ClientOperation::Locate,
        item,
        move |item| {
            let response = LocateResponse::try_from_response_item(item)?;
            response.validate_maximum_items(locate_maximum_items)?;
            Ok::<_, kmipkit_protocol::LocateError>(response)
        },
        LocateResponse::result,
        PendingResponse::Locate,
        ClientBatchOutcome::LocateCompleted,
    )
}

fn crypto_response_outcome(
    operation: u32,
    item: ResponseBatchItemView<'_>,
    response_context: Option<CryptographicOperationResponseContext>,
    gcm_random_iv_bits: Option<i32>,
    gcm_iv_bits: Option<i32>,
    gcm_tag_bytes: Option<usize>,
    multipart_init: bool,
) -> Result<ClientBatchOutcome, ProtocolError> {
    let outcome = match operation {
        ENCRYPT_OPERATION => {
            let context =
                response_context.unwrap_or(CryptographicOperationResponseContext::SinglePart);
            read_crypto_operation_outcome(
                ClientOperation::Encrypt,
                item,
                EncryptResponse::try_from_pending_response_item,
                move |item| {
                    let response = EncryptResponse::try_from_response_item(item)?;
                    response.validate_gcm_response_for_context(
                        context,
                        gcm_random_iv_bits,
                        gcm_iv_bits,
                        gcm_tag_bytes,
                    )?;
                    Ok(response)
                },
                EncryptResponse::result,
                PendingResponse::Encrypt,
                ClientBatchOutcome::Encrypt,
            )
        }
        DECRYPT_OPERATION => read_crypto_operation_outcome(
            ClientOperation::Decrypt,
            item,
            DecryptResponse::try_from_pending_response_item,
            DecryptResponse::try_from_response_item,
            DecryptResponse::result,
            PendingResponse::Decrypt,
            ClientBatchOutcome::Decrypt,
        ),
        HASH_OPERATION => {
            let context =
                response_context.ok_or_else(|| protocol_error(ProtocolErrorKind::InvalidValue))?;
            read_crypto_operation_outcome(
                ClientOperation::Hash,
                item,
                HashResponse::try_from_pending_response_item,
                move |item| HashResponse::try_from_response_item_with_context(item, context),
                HashResponse::result,
                PendingResponse::Hash,
                ClientBatchOutcome::Hash,
            )
        }
        MAC_OPERATION => {
            let context =
                response_context.ok_or_else(|| protocol_error(ProtocolErrorKind::InvalidValue))?;
            read_crypto_operation_outcome(
                ClientOperation::Mac,
                item,
                MacResponse::try_from_pending_response_item,
                move |item| MacResponse::try_from_response_item_with_context(item, context),
                MacResponse::result,
                PendingResponse::Mac,
                ClientBatchOutcome::Mac,
            )
        }
        MAC_VERIFY_OPERATION => read_crypto_operation_outcome(
            ClientOperation::MacVerify,
            item,
            MacVerifyResponse::try_from_pending_response_item,
            {
                let context = response_context
                    .ok_or_else(|| protocol_error(ProtocolErrorKind::InvalidValue))?;
                move |item| MacVerifyResponse::try_from_response_item_with_context(item, context)
            },
            MacVerifyResponse::result,
            PendingResponse::MacVerify,
            ClientBatchOutcome::MacVerify,
        ),
        SIGN_OPERATION => {
            let context =
                response_context.ok_or_else(|| protocol_error(ProtocolErrorKind::InvalidValue))?;
            read_crypto_operation_outcome(
                ClientOperation::Sign,
                item,
                SignResponse::try_from_pending_response_item,
                move |item| SignResponse::try_from_response_item_with_context(item, context),
                SignResponse::result,
                PendingResponse::Sign,
                ClientBatchOutcome::Sign,
            )
        }
        SIGNATURE_VERIFY_OPERATION => read_crypto_operation_outcome(
            ClientOperation::SignatureVerify,
            item,
            SignatureVerifyResponse::try_from_pending_response_item,
            {
                let context = response_context
                    .ok_or_else(|| protocol_error(ProtocolErrorKind::InvalidValue))?;
                move |item| {
                    SignatureVerifyResponse::try_from_response_item_with_context(item, context)
                }
            },
            SignatureVerifyResponse::result,
            PendingResponse::SignatureVerify,
            ClientBatchOutcome::SignatureVerify,
        ),
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }?;
    let (status_raw, correlation_value) = match &outcome {
        ClientBatchOutcome::Encrypt(r) => (r.result().status().raw(), r.correlation_value()),
        ClientBatchOutcome::Decrypt(r) => (r.result().status().raw(), r.correlation_value()),
        ClientBatchOutcome::Hash(r) => (r.result().status().raw(), r.correlation_value()),
        ClientBatchOutcome::Mac(r) => (r.result().status().raw(), r.correlation_value()),
        ClientBatchOutcome::MacVerify(r) => (r.result().status().raw(), r.correlation_value()),
        ClientBatchOutcome::Sign(r) => (r.result().status().raw(), r.correlation_value()),
        ClientBatchOutcome::SignatureVerify(r) => {
            (r.result().status().raw(), r.correlation_value())
        }
        _ => return Ok(outcome),
    };
    kmipkit_protocol::validate_multipart_init_correlation_value(
        status_raw,
        multipart_init,
        correlation_value,
    )
    .map_err(invalid_typed_response)?;
    Ok(outcome)
}

fn creation_response_outcome(
    operation: u32,
    item: ResponseBatchItemView<'_>,
    create_object_type: Option<ObjectType>,
    split_key_parts: Option<i32>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    match operation {
        CREATE_OPERATION => {
            let response =
                CreateResponse::try_from_response_item(item).map_err(invalid_typed_response)?;
            response
                .validate_object_type(create_object_type)
                .map_err(invalid_typed_response)?;
            operation_outcome(
                ClientOperation::Create,
                response,
                item,
                CreateResponse::result,
                PendingResponse::Create,
                ClientBatchOutcome::CreateCompleted,
            )
        }
        CREATE_KEY_PAIR_OPERATION => {
            let response = CreateKeyPairResponse::try_from_response_item(item)
                .map_err(invalid_typed_response)?;
            operation_outcome(
                ClientOperation::CreateKeyPair,
                response,
                item,
                CreateKeyPairResponse::result,
                PendingResponse::CreateKeyPair,
                ClientBatchOutcome::CreateKeyPairCompleted,
            )
        }
        CREATE_SPLIT_KEY_OPERATION => {
            let response = CreateSplitKeyResponse::try_from_response_item(item)
                .map_err(invalid_typed_response)?;
            if let Some(expected_parts) = split_key_parts {
                response
                    .validate_requested_parts(expected_parts)
                    .map_err(invalid_typed_response)?;
            }
            operation_outcome(
                ClientOperation::CreateSplitKey,
                response,
                item,
                CreateSplitKeyResponse::result,
                PendingResponse::CreateSplitKey,
                ClientBatchOutcome::CreateSplitKeyCompleted,
            )
        }
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }
}

fn attribute_mutation_response_outcome(
    operation: u32,
    item: ResponseBatchItemView<'_>,
) -> Result<ClientBatchOutcome, ProtocolError> {
    match operation {
        ADD_ATTRIBUTE_OPERATION => {
            let response = AddAttributeResponse::try_from_response_item(item)
                .map_err(invalid_typed_response)?;
            operation_outcome(
                ClientOperation::AddAttribute,
                response,
                item,
                AddAttributeResponse::result,
                PendingResponse::AddAttribute,
                ClientBatchOutcome::AddAttribute,
            )
        }
        ADJUST_ATTRIBUTE_OPERATION => {
            let response = AdjustAttributeResponse::try_from_response_item(item)
                .map_err(invalid_typed_response)?;
            operation_outcome(
                ClientOperation::AdjustAttribute,
                response,
                item,
                AdjustAttributeResponse::result,
                PendingResponse::AdjustAttribute,
                ClientBatchOutcome::AdjustAttribute,
            )
        }
        DELETE_ATTRIBUTE_OPERATION => {
            let response = DeleteAttributeResponse::try_from_response_item(item)
                .map_err(invalid_typed_response)?;
            operation_outcome(
                ClientOperation::DeleteAttribute,
                response,
                item,
                DeleteAttributeResponse::result,
                PendingResponse::DeleteAttribute,
                ClientBatchOutcome::DeleteAttribute,
            )
        }
        MODIFY_ATTRIBUTE_OPERATION => {
            let response = ModifyAttributeResponse::try_from_response_item(item)
                .map_err(invalid_typed_response)?;
            operation_outcome(
                ClientOperation::ModifyAttribute,
                response,
                item,
                ModifyAttributeResponse::result,
                PendingResponse::ModifyAttribute,
                ClientBatchOutcome::ModifyAttribute,
            )
        }
        SET_ATTRIBUTE_OPERATION => {
            let response = SetAttributeResponse::try_from_response_item(item)
                .map_err(invalid_typed_response)?;
            operation_outcome(
                ClientOperation::SetAttribute,
                response,
                item,
                SetAttributeResponse::result,
                PendingResponse::SetAttribute,
                ClientBatchOutcome::SetAttribute,
            )
        }
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }
}

fn invalid_typed_response<E>(error: E) -> ProtocolError
where
    E: Error + 'static,
{
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        error,
    )
}

fn pending_outcome(
    operation: ClientOperation,
    result: KmipOperationResult,
    response: PendingResponse,
    item: ResponseBatchItemView<'_>,
) -> Result<PendingOutcome, ProtocolError> {
    let asynchronous_correlation_value = item
        .with_asynchronous_correlation_value(|bytes| Zeroizing::new(bytes.to_vec()))
        .ok_or_else(|| protocol_error(ProtocolErrorKind::InvalidValue))?;
    Ok(PendingOutcome {
        operation,
        result,
        response,
        asynchronous_correlation_value,
    })
}

fn operation_outcome<T>(
    operation: ClientOperation,
    response: T,
    item: ResponseBatchItemView<'_>,
    result: impl FnOnce(&T) -> &KmipOperationResult,
    into_pending: impl FnOnce(T) -> PendingResponse,
    into_completed: impl FnOnce(T) -> ClientBatchOutcome,
) -> Result<ClientBatchOutcome, ProtocolError> {
    let result = result(&response).clone();
    if result.status().raw() == RESULT_STATUS_PENDING {
        pending_outcome(operation, result, into_pending(response), item)
            .map(ClientBatchOutcome::Pending)
    } else {
        Ok(into_completed(response))
    }
}

fn validate_follow_up_indicator(raw: Option<u32>) -> Result<(), ClientError> {
    validate_asynchronous_indicator(raw)
        .map(|_| ())
        .map_err(|()| {
            ClientError::validation(
                ClientCauseCategory::InvalidInput,
                RequestDeliveryState::NotSent,
                BatchValidationError::InvalidAsynchronousIndicator,
            )
        })
}

#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
fn validate_async_response(
    response: ResponseMessage,
    wire_response: kmipkit_transport::TransportResponse,
    operation: u32,
    kind: ClientOperation,
    asynchronous_indicator: Option<u32>,
    expected_cancel_correlation: Option<&[u8]>,
    poll_original_operation: Option<u32>,
    poll_tracked_original: Option<&BatchIdentity>,
    registry: &ClientExtensionRegistry,
    limits: &CodecLimits,
    expected_version: ProtocolVersion,
) -> Result<(ClientOperationOutcome, Option<CompletedEncryptState>), ProtocolError> {
    let resp_ver = response.header().protocol_version();
    if !protocol_version_is_supported(resp_ver) || resp_ver != expected_version {
        return Err(protocol_error(ProtocolErrorKind::UnsupportedValue));
    }

    let response_items = response.batch_items().collect::<Vec<_>>();
    let requests = [BatchIdentity {
        query_functions: Vec::new(),
        get_attributes_references: Vec::new(),
        gcm_iv_bits: None,
        gcm_random_iv_bits: None,
        gcm_tag_bytes: None,
        encrypt_multipart_init: false,
        encrypt_init_gcm_tag_bytes: None,
        encrypt_multipart_final: false,
        encrypt_correlation: None,
        locate_maximum_items: None,
        rng_retrieve_data_length: None,
        rng_seed_data_len: None,
        expected_existing_uid: None,
        get_key_format_type: None,
        get_key_wrap_type: None,
        get_key_compression_type: None,
        get_key_wrapping_spec: None,
        pkcs11_function: None,
        pkcs11_interface: None,
        create_object_type: None,
        split_key_parts: None,
        terminal_response: false,
        operation,
        unique_batch_item_id: None,
        response_context: None,
        offered_versions: None,
        ephemeral: None,
        cancel_correlation: None,
        poll_correlation: None,
        poll_original_operation,
        poll_tracked_original: None,
    }];
    let response_identities = response_items
        .iter()
        .map(BatchIdentity::from_response)
        .collect::<Vec<_>>();
    let association = associate_batch_items(&requests, &response_identities)?;
    let response_index = association
        .first()
        .copied()
        .ok_or_else(|| protocol_error(ProtocolErrorKind::MalformedMessage))?;
    let item = response_items
        .get(response_index)
        .copied()
        .ok_or_else(|| protocol_error(ProtocolErrorKind::MalformedMessage))?;

    if kind == ClientOperation::Poll
        && item.operation().is_some_and(|code| {
            kmipkit_protocol::VersionGate::validate_operation(resp_ver, code).is_err()
        })
    {
        return Err(protocol_error(ProtocolErrorKind::UnsupportedValue));
    }
    let extensions = preserve_response_extensions(item, registry, limits)?;

    let (result, cancellation_result, completed_encrypt_state) = parse_async_operation_result(
        item,
        kind,
        expected_cancel_correlation,
        poll_original_operation,
        None,
        poll_tracked_original,
    )?;

    // Poll Pending reports the original operation's state and is explicitly
    // permitted by §6.1.38 without making Poll itself asynchronous. Cancel's
    // typed model rejects Pending. Process and Query use the caller's indicator.
    if matches!(
        kind,
        ClientOperation::Process | ClientOperation::QueryAsyncRequests
    ) {
        validate_pending_states(
            asynchronous_indicator,
            &[PendingState {
                pending: result.status().raw() == RESULT_STATUS_PENDING,
                has_correlation_value: item.with_asynchronous_correlation_value(|_| ()).is_some(),
            }],
        )
        .map_err(ProtocolError::from)?;
    }

    Ok((
        ClientOperationOutcome {
            operation: kind,
            result,
            response,
            wire_response,
            cancellation_result,
            extensions,
        },
        completed_encrypt_state,
    ))
}

fn parse_async_operation_result(
    item: ResponseBatchItemView<'_>,
    kind: ClientOperation,
    expected_cancel_correlation: Option<&[u8]>,
    poll_original_operation: Option<u32>,
    poll_ephemeral: Option<kmipkit_protocol::EphemeralMode>,
    poll_tracked_original: Option<&BatchIdentity>,
) -> Result<
    (
        KmipOperationResult,
        Option<CancellationResult>,
        Option<CompletedEncryptState>,
    ),
    ProtocolError,
> {
    match kind {
        ClientOperation::Poll => {
            if let (Some(explicit), Some(tracked)) = (
                poll_ephemeral,
                poll_tracked_original.and_then(|t| t.ephemeral),
            ) && explicit != tracked
            {
                return Err(protocol_error(ProtocolErrorKind::InvalidValue));
            }
            let effective_ephemeral = poll_tracked_original
                .and_then(|tracked| tracked.ephemeral)
                .or(poll_ephemeral);
            let tracked_context =
                poll_tracked_original.and_then(|tracked| tracked.response_context);
            let typed = PollResponse::try_from_polled_operation_item_for_operation_with_context(
                item,
                poll_original_operation,
                effective_ephemeral,
                tracked_context,
            )
            .map_err(asynchronous_operation_error)?;
            let mut completed_encrypt_state = None;
            if !typed.is_pending()
                && let Some(tracked) = poll_tracked_original
            {
                if let Some(expected) = poll_original_operation
                    && tracked.operation != expected
                {
                    return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                }
                let inner_outcome = item
                    .with_retagged_operation(tracked.operation, |retagged| {
                        response_outcome(tracked, retagged)
                    })??;
                completed_encrypt_state = extract_completed_encrypt_state(tracked, &inner_outcome);
            }
            Ok((typed.result().clone(), None, completed_encrypt_state))
        }
        ClientOperation::Cancel => {
            let typed = CancelResponse::try_from_response_item(item)
                .map_err(asynchronous_operation_error)?;
            if typed.result().status().raw() == 0 {
                let expected = expected_cancel_correlation
                    .ok_or_else(|| protocol_error(ProtocolErrorKind::InvalidValue))?;
                let echoes_request = typed
                    .with_asynchronous_correlation_value(|echo| echo == expected)
                    .unwrap_or(false);
                if !echoes_request {
                    return Err(protocol_error(ProtocolErrorKind::InvalidValue));
                }
            }
            Ok((typed.result().clone(), typed.cancellation_result(), None))
        }
        ClientOperation::Process => {
            let typed = ProcessResponse::try_from_response_item(item)
                .map_err(asynchronous_operation_error)?;
            Ok((typed.result().clone(), None, None))
        }
        ClientOperation::QueryAsyncRequests => {
            let typed = QueryAsyncRequestsResponse::try_from_response_item(item)
                .map_err(asynchronous_operation_error)?;
            Ok((typed.result().clone(), None, None))
        }
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }
}

fn preserve_response_extensions(
    item: ResponseBatchItemView<'_>,
    registry: &ClientExtensionRegistry,
    limits: &CodecLimits,
) -> Result<Vec<ClientMessageExtension>, ProtocolError> {
    let mut extensions = Vec::new();
    for index in 0..item.message_extension_count() {
        let extension = item
            .message_extension(index)
            .ok_or_else(|| protocol_error(ProtocolErrorKind::MalformedMessage))?;
        let critical = extension
            .criticality_indicator()
            .ok_or_else(|| protocol_error(ProtocolErrorKind::MalformedMessage))?;
        let recognized = inspect_response_extension(extension, registry, limits)?;
        validate_unknown_extension(critical && !recognized).map_err(ProtocolError::from)?;
        let structure = extension
            .with_ttlv(|view| copy_structure(&view))
            .ok_or_else(|| protocol_error(ProtocolErrorKind::MalformedMessage))??;
        extensions.push(ClientMessageExtension { structure });
    }
    Ok(extensions)
}

pub(crate) fn inspect_response_extension(
    extension: MessageExtensionView<'_>,
    registry: &ClientExtensionRegistry,
    limits: &CodecLimits,
) -> Result<bool, ProtocolError> {
    let vendor = extension
        .with_vendor_identification(str::to_owned)
        .ok_or_else(|| protocol_error(ProtocolErrorKind::MalformedMessage))?;
    let payload = extension
        .with_vendor_extension(|view| copy_structure(&view))
        .ok_or_else(|| protocol_error(ProtocolErrorKind::MalformedMessage))??;
    let recognition = extension_registry::inspect(registry, &vendor, payload, limits).map_err(
        |error| match error {
            ClientError::Protocol { error, .. } => error,
            _ => protocol_error(ProtocolErrorKind::ResourceLimit),
        },
    )?;
    Ok(extension_registry::is_recognized(&recognition))
}

fn asynchronous_operation_error(error: AsynchronousOperationError) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        error,
    )
}

pub(crate) fn hashed_password_algorithm(authentication: &StructureView<'_>) -> Option<u32> {
    authentication.children().iter().find_map(|credential| {
        let fields = credential.as_structure()?;
        let is_hashed_password = credential.tag().raw() == 0x0042_0023
            && fields.children().iter().any(|field| {
                field.tag().raw() == 0x0042_0024
                    && field.with_value(|value| matches!(value, ValueView::Enumeration(5)))
            });
        if !is_hashed_password {
            return None;
        }
        let algorithm = fields
            .children()
            .iter()
            .find(|field| field.tag().raw() == 0x0042_0025)
            .and_then(Item::as_structure)
            .and_then(|value| {
                value.children().iter().find_map(|field| {
                    if field.tag().raw() != 0x0042_0038 {
                        return None;
                    }
                    field.with_value(|value| match value {
                        ValueView::Enumeration(algorithm) => Some(*algorithm),
                        _ => None,
                    })
                })
            })
            .unwrap_or(6);
        Some(algorithm)
    })
}

pub(crate) fn hashed_password_digest(algorithm: u32) -> Option<openssl::hash::MessageDigest> {
    let name =
        kmipkit_protocol::named_values_generated::values::enumeration::hashing_algorithm::name(
            algorithm,
        )?;
    let openssl_name = match name {
        "SHA-1" => "SHA1",
        "SHA-224" => "SHA224",
        "SHA-256" => "SHA256",
        "SHA-384" => "SHA384",
        "SHA-512" => "SHA512",
        "RIPEMD-160" => "RIPEMD160",
        "SHA-512/224" => "SHA512-224",
        "SHA-512/256" => "SHA512-256",
        _ => name,
    };
    openssl::hash::MessageDigest::from_name(openssl_name)
}

pub(crate) fn server_hashed_password(
    digest: openssl::hash::MessageDigest,
    (s1, s2): &(kmipkit_protocol::SecretBytes, kmipkit_protocol::SecretBytes),
    timestamp: i64,
) -> Result<zeroize::Zeroizing<Vec<u8>>, openssl::error::ErrorStack> {
    use openssl::hash::{Hasher, hash};
    let mut hasher = Hasher::new(digest)?;
    hasher.update(&timestamp.to_be_bytes())?;
    s1.with_bytes(|s1| hasher.update(s1))?;
    let mut s2_hash = s2.with_bytes(|s2| hash(digest, s2))?;
    let result = hasher.update(&s2_hash);
    zeroize::Zeroize::zeroize(&mut *s2_hash);
    result?;
    let mut proof = hasher.finish()?;
    let bytes = Zeroizing::new(proof.to_vec());
    zeroize::Zeroize::zeroize(&mut *proof);
    Ok(bytes)
}

fn verify_server_hashed_password(
    digest: openssl::hash::MessageDigest,
    secrets: &(kmipkit_protocol::SecretBytes, kmipkit_protocol::SecretBytes),
    timestamp: i64,
    received: &[u8],
) -> bool {
    server_hashed_password(digest, secrets, timestamp).is_ok_and(|expected| {
        expected.len() == received.len() && openssl::memcmp::eq(&expected, received)
    })
}

fn protocol_error(kind: ProtocolErrorKind) -> ProtocolError {
    ProtocolError::new(
        kind,
        ProtocolCauseCategory::InvalidValue,
        ResponseValidationFailure,
    )
}

#[derive(Debug)]
struct ResponseValidationFailure;

impl fmt::Display for ResponseValidationFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("response validation failed")
    }
}

impl Error for ResponseValidationFailure {}

#[derive(Debug)]
struct ResponseLimitExceeded;

impl fmt::Display for ResponseLimitExceeded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("response exceeds the configured byte limit")
    }
}

impl Error for ResponseLimitExceeded {}

#[derive(Debug)]
pub(super) enum BoundedResponseError<E> {
    TooLarge,
    Decode(E),
}

pub(super) fn decode_bounded_response<T, E>(
    bytes: &[u8],
    limits: &CodecLimits,
    decoder: impl FnOnce(&[u8], &CodecLimits) -> Result<T, E>,
    #[cfg(test)] observer: Option<&LimitsIdentityObserver>,
) -> Result<T, BoundedResponseError<E>> {
    if bytes.len() > limits.max_message_bytes() {
        return Err(BoundedResponseError::TooLarge);
    }
    #[cfg(test)]
    if let Some(observer) = observer {
        observer.record_decode(limits);
    }
    decoder(bytes, limits).map_err(BoundedResponseError::Decode)
}

fn decode_transport_response(
    response: kmipkit_transport::TransportResponse,
    limits: &CodecLimits,
    encoding: WireEncoding,
    #[cfg(test)] observer: Option<&LimitsIdentityObserver>,
) -> Result<
    (
        ResponseMessage,
        kmipkit_transport::TransportResponse,
        RequestDeliveryState,
    ),
    ClientError,
> {
    let response_delivery_state =
        RequestDeliveryState::PossiblySent.response_bytes_received(response.as_bytes().len());
    let decode_result = decode_bounded_response(
        response.as_bytes(),
        limits,
        |bytes, limits| decode_response_message_with_encoding(bytes, limits, encoding),
        #[cfg(test)]
        observer,
    );
    let response_message = decode_result.map_err(|error| {
        let protocol = match error {
            BoundedResponseError::TooLarge => ProtocolError::new(
                ProtocolErrorKind::MalformedMessage,
                ProtocolCauseCategory::InvalidEncoding,
                ResponseLimitExceeded,
            ),
            BoundedResponseError::Decode(error) => error,
        };
        protocol_failure_at(protocol, response_delivery_state)
    })?;
    Ok((response_message, response, response_delivery_state))
}

fn protocol_failure_at(error: ProtocolError, delivery_state: RequestDeliveryState) -> ClientError {
    ClientError::protocol(error, delivery_state)
}

fn guard_validation_error(error: UsageAllocationContextError) -> ClientError {
    ClientError::validation(
        ClientCauseCategory::InvalidInput,
        RequestDeliveryState::NotSent,
        error,
    )
}

fn reserve_guarded_protection(
    context: &mut UsageAllocationContext,
    request: &ClientRequest,
    cost: i64,
) -> Result<(), ClientError> {
    let identifier = match request {
        ClientRequest::Encrypt(request) => request.unique_identifier(),
        ClientRequest::Mac(request) => request.unique_identifier(),
        ClientRequest::Sign(request) => request.unique_identifier(),
        _ => {
            return Err(guard_validation_error(
                UsageAllocationContextError::UnsupportedOperation,
            ));
        }
    }
    .ok_or_else(|| guard_validation_error(UsageAllocationContextError::MissingUniqueIdentifier))?;
    if crate::usage_allocation::is_id_placeholder(identifier)
        || identifier != context.unique_identifier()
    {
        return Err(guard_validation_error(
            UsageAllocationContextError::MismatchedUniqueIdentifier,
        ));
    }
    context.reserve(cost).map_err(guard_validation_error)
}

#[cfg(test)]
fn decode_response_message(
    bytes: &[u8],
    limits: &CodecLimits,
) -> Result<ResponseMessage, ProtocolError> {
    decode_response_message_with_encoding(bytes, limits, WireEncoding::Ttlv)
}

fn decode_response_message_with_encoding(
    bytes: &[u8],
    limits: &CodecLimits,
    encoding: WireEncoding,
) -> Result<ResponseMessage, ProtocolError> {
    let decoded = match encoding {
        WireEncoding::Ttlv => decode_with_limits(bytes, limits).map_err(|error: DecodeError| {
            ProtocolError::new(
                ProtocolErrorKind::MalformedMessage,
                ProtocolCauseCategory::InvalidEncoding,
                error,
            )
        }),
        WireEncoding::Json => {
            crate::json_encoding::decode(bytes, limits).map_err(wire_decode_error)
        }
        WireEncoding::Xml => crate::xml_codec::decode(bytes, limits).map_err(wire_decode_error),
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }?;
    let tree = decoded
        .with_value(|value| match value {
            ValueView::Structure(structure) => Some(copy_structure(&structure)),
            _ => None,
        })
        .ok_or_else(|| protocol_error(ProtocolErrorKind::MalformedMessage))??;
    ResponseMessage::try_from_ttlv(tree).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorKind::MalformedMessage,
            ProtocolCauseCategory::InvalidValue,
            error,
        )
    })
}

fn wire_decode_error(error: crate::wire_codec_common::WireCodecError) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::MalformedMessage,
        ProtocolCauseCategory::InvalidEncoding,
        error,
    )
}

fn copy_structure(view: &StructureView<'_>) -> Result<Structure, ProtocolError> {
    let mut structure = Structure::new();
    for child in view.children() {
        let value = child.with_value(copy_value)?;
        let item = Item::new(child.tag(), value).map_err(model_protocol_error)?;
        structure.try_push(item).map_err(model_protocol_error)?;
    }
    Ok(structure)
}

fn validate_query_batch_limits(
    batch: &ClientBatch,
    limits: &CodecLimits,
) -> Result<(), ProtocolError> {
    let mut total_elements = 0_usize;
    let mut total_encoded_bytes = 0_usize;
    for item in &batch.items {
        let ClientRequest::Query(request) = &item.request else {
            continue;
        };
        let required_depth = if request.object_groups().is_some() {
            QUERY_REQUEST_WITH_OBJECT_GROUPS_STRUCTURE_DEPTH
        } else {
            QUERY_REQUEST_STRUCTURE_DEPTH
        };
        if required_depth > limits.max_structure_depth() {
            return Err(protocol_error(ProtocolErrorKind::ResourceLimit));
        }
        let (elements, encoded_bytes) = estimate_query_request_limits(request)?;
        total_elements = total_elements
            .checked_add(elements)
            .ok_or_else(|| protocol_error(ProtocolErrorKind::ResourceLimit))?;
        total_encoded_bytes = total_encoded_bytes
            .checked_add(encoded_bytes)
            .ok_or_else(|| protocol_error(ProtocolErrorKind::ResourceLimit))?;
    }

    if total_elements > limits.max_elements() || total_encoded_bytes > limits.max_message_bytes() {
        return Err(protocol_error(ProtocolErrorKind::ResourceLimit));
    }
    Ok(())
}

fn estimate_query_request_limits(request: &QueryRequest) -> Result<(usize, usize), ProtocolError> {
    let mut elements = request
        .functions()
        .len()
        .checked_add(1)
        .ok_or_else(|| protocol_error(ProtocolErrorKind::ResourceLimit))?;
    let function_bytes = request
        .functions()
        .len()
        .checked_mul(16)
        .ok_or_else(|| protocol_error(ProtocolErrorKind::ResourceLimit))?;
    let mut payload_value_bytes = function_bytes;

    if let Some(groups) = request.object_groups() {
        elements = elements
            .checked_add(1)
            .and_then(|value| value.checked_add(groups.len()))
            .ok_or_else(|| protocol_error(ProtocolErrorKind::ResourceLimit))?;
        let mut group_structure_bytes = 0_usize;
        for group in groups {
            ensure_query_text_length_is_ttlv_representable(group.len())?;
            let padded_length = group
                .len()
                .checked_add(7)
                .map(|value| value & !7)
                .ok_or_else(|| protocol_error(ProtocolErrorKind::ResourceLimit))?;
            let group_item_bytes = 8_usize
                .checked_add(padded_length)
                .ok_or_else(|| protocol_error(ProtocolErrorKind::ResourceLimit))?;
            group_structure_bytes = group_structure_bytes
                .checked_add(group_item_bytes)
                .ok_or_else(|| protocol_error(ProtocolErrorKind::ResourceLimit))?;
        }
        ensure_query_ttlv_structure_length_is_representable(group_structure_bytes)?;
        payload_value_bytes = payload_value_bytes
            .checked_add(8)
            .and_then(|value| value.checked_add(group_structure_bytes))
            .ok_or_else(|| protocol_error(ProtocolErrorKind::ResourceLimit))?;
    }
    ensure_query_ttlv_structure_length_is_representable(payload_value_bytes)?;
    let encoded_bytes = payload_value_bytes
        .checked_add(8)
        .ok_or_else(|| protocol_error(ProtocolErrorKind::ResourceLimit))?;
    Ok((elements, encoded_bytes))
}

fn ensure_query_text_length_is_ttlv_representable(length: usize) -> Result<(), ProtocolError> {
    u32::try_from(length)
        .map(|_| ())
        .map_err(|_| protocol_error(ProtocolErrorKind::ResourceLimit))
}

fn ensure_query_ttlv_structure_length_is_representable(length: usize) -> Result<(), ProtocolError> {
    if u32::try_from(length).is_ok() {
        Ok(())
    } else {
        Err(protocol_error(ProtocolErrorKind::ResourceLimit))
    }
}

fn copy_value(view: ValueView<'_>) -> Result<Value, ProtocolError> {
    match view {
        ValueView::Structure(value) => Ok(Value::structure(copy_structure(&value)?)),
        ValueView::Integer(value) => Ok(Value::integer(*value)),
        ValueView::LongInteger(value) => Ok(Value::long_integer(*value)),
        ValueView::BigInteger(value) => Ok(Value::big_integer(value.to_vec())),
        ValueView::Enumeration(value) => Ok(Value::enumeration(*value)),
        ValueView::Boolean(value) => Ok(Value::boolean(*value)),
        ValueView::TextString(value) => Ok(Value::text_string((*value).to_owned())),
        ValueView::ByteString(value) => Ok(Value::byte_string(value.to_vec())),
        ValueView::DateTime(value) => Ok(Value::date_time(*value)),
        ValueView::Interval(value) => Ok(Value::interval(*value)),
        ValueView::DateTimeExtended(value) => Ok(Value::date_time_extended(*value)),
        ValueView::Identifier(value) => Ok(Value::identifier((*value).to_owned())),
        ValueView::Reference(value) => Ok(Value::reference((*value).to_owned())),
        ValueView::NameReference(value) => Ok(Value::name_reference((*value).to_owned())),
        _ => Err(protocol_error(ProtocolErrorKind::UnsupportedValue)),
    }
}

#[cfg(test)]
pub(super) fn decode_request_message_for_test(
    request: ClientBatch,
    limits: &CodecLimits,
) -> Result<RequestMessage, ProtocolError> {
    let effective_version = request.protocol_version().unwrap_or(ProtocolVersion::V2_1);
    let options = validate_batch_options(&request, effective_version).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorKind::InvalidValue,
            ProtocolCauseCategory::InvalidValue,
            error,
        )
    })?;
    let maximum_response_size = maximum_response_size_for_batch(&request, limits);
    build_request_message(request, &options, maximum_response_size)
}

#[cfg(test)]
pub(super) use decode_request_message_for_test as request_message_for_test;

#[cfg(test)]
pub(super) use protocol_version_is_supported as version_is_supported;

#[cfg(test)]
pub(super) use validate_asynchronous_indicator as validate_async_indicator_for_test;

#[cfg(test)]
pub(super) use validate_batch_error_continuation as validate_batch_error_continuation_for_test;

#[cfg(test)]
pub(super) use validate_pending_states as validate_pending_states_for_test;

#[cfg(test)]
pub(super) use validate_unknown_extension as validate_unknown_extension_for_test;

#[cfg(test)]
#[path = "../tests/unit/execute_private_error_tests.rs"]
mod private_error_tests;

#[cfg(test)]
#[path = "../tests/unit/execute_provenance_order_tests.rs"]
mod provenance_order_tests;

#[cfg(test)]
#[path = "../tests/unit/profile_message_clone_tests.rs"]
mod profile_message_clone_tests;

#[cfg(test)]
#[path = "../tests/unit/single_response_tests.rs"]
mod single_response_tests;

#[cfg(test)]
#[path = "../tests/unit/query_payload_limits_tests.rs"]
mod query_payload_limits_tests;

#[cfg(test)]
#[path = "../tests/unit/kmip30_draft_payload_tests.rs"]
mod kmip30_draft_payload_tests;

#[cfg(test)]
#[path = "../tests/unit/hashed_password_proof_tests.rs"]
mod hashed_password_proof_tests;

#[cfg(test)]
#[path = "../tests/unit/conformance_review_tests.rs"]
mod conformance_review_tests;
