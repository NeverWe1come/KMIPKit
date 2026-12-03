//! Typed KMIP 2.0, 2.1, and 3.0 draft Server-to-Client Query payloads (§6.2.4).

use std::{error::Error, fmt};

use kmipkit_ttlv::{
    Item, ItemType, KmipTag, ModelError, Structure, StructureView, Value, ValueView,
};

use crate::asynchronous::item;
use crate::enums::OperationCode;
use crate::extension::{self, ExtensionInformation};
use crate::{
    ProtocolCauseCategory, ProtocolError, ProtocolErrorKind, ProtocolVersion, QueryFunction,
    RequestBatchItemView,
};

/// The KMIP operation code for Query (`0x0000_0018`).
pub const QUERY_OPERATION: u32 = OperationCode::Query.as_u32();
const QUERY_FUNCTION_TAG: u32 = KmipTag::QueryFunction.as_u32();
const OPERATION_TAG: u32 = KmipTag::Operation.as_u32();
const OBJECT_TYPE_TAG: u32 = KmipTag::ObjectType.as_u32();
const VENDOR_IDENTIFICATION_TAG: u32 = KmipTag::VendorIdentification.as_u32();
const SERVER_INFORMATION_TAG: u32 = KmipTag::ServerInformation.as_u32();
const APPLICATION_NAMESPACE_TAG: u32 = KmipTag::ApplicationNamespace.as_u32();
const EXTENSION_INFORMATION_TAG: u32 = KmipTag::ExtensionInformation.as_u32();
const ATTESTATION_TYPE_TAG: u32 = KmipTag::AttestationType.as_u32();
const RNG_PARAMETERS_TAG: u32 = KmipTag::RNGParameters.as_u32();
const PROFILE_INFORMATION_TAG: u32 = KmipTag::ProfileInformation.as_u32();
const VALIDATION_INFORMATION_TAG: u32 = KmipTag::ValidationInformation.as_u32();
const CAPABILITY_INFORMATION_TAG: u32 = KmipTag::CapabilityInformation.as_u32();
const CLIENT_REGISTRATION_METHOD_TAG: u32 = KmipTag::ClientRegistrationMethod.as_u32();
const DEFAULTS_INFORMATION_TAG: u32 = KmipTag::DefaultsInformation.as_u32();
const PROTECTION_STORAGE_MASKS_TAG: u32 = KmipTag::ProtectionStorageMasks.as_u32();
const CREDENTIAL_INFORMATION_TAG: u32 = 0x0042_01B2;

#[derive(Debug)]
struct OwnedCapabilityStructure(Structure);

impl PartialEq for OwnedCapabilityStructure {
    fn eq(&self, other: &Self) -> bool {
        structures_equal(&self.0.view(), &other.0.view())
    }
}

impl Eq for OwnedCapabilityStructure {}

fn structures_equal(left: &StructureView<'_>, right: &StructureView<'_>) -> bool {
    let left_children = left.children();
    let right_children = right.children();
    left_children.len() == right_children.len()
        && left_children
            .iter()
            .zip(right_children.iter())
            .all(|(a, b)| items_equal(a, b))
}

fn items_equal(left: &Item, right: &Item) -> bool {
    left.tag() == right.tag() && left.with_value(|lv| right.with_value(|rv| values_equal(&lv, &rv)))
}

fn values_equal(left: &ValueView<'_>, right: &ValueView<'_>) -> bool {
    match (left, right) {
        (ValueView::Structure(a), ValueView::Structure(b)) => structures_equal(a, b),
        (ValueView::Integer(a), ValueView::Integer(b)) => a == b,
        (ValueView::LongInteger(a), ValueView::LongInteger(b))
        | (ValueView::DateTime(a), ValueView::DateTime(b))
        | (ValueView::DateTimeExtended(a), ValueView::DateTimeExtended(b)) => a == b,
        (ValueView::Enumeration(a), ValueView::Enumeration(b))
        | (ValueView::Interval(a), ValueView::Interval(b)) => a == b,
        (ValueView::Boolean(a), ValueView::Boolean(b)) => a == b,
        (ValueView::TextString(a), ValueView::TextString(b))
        | (ValueView::Identifier(a), ValueView::Identifier(b))
        | (ValueView::Reference(a), ValueView::Reference(b))
        | (ValueView::NameReference(a), ValueView::NameReference(b)) => a == b,
        (ValueView::ByteString(a), ValueView::ByteString(b))
        | (ValueView::BigInteger(a), ValueView::BigInteger(b)) => a == b,
        _ => false,
    }
}

impl Clone for OwnedCapabilityStructure {
    fn clone(&self) -> Self {
        Self(
            self.0
                .view()
                .try_clone()
                .unwrap_or_else(|_| Structure::new()),
        )
    }
}

/// Server/Client capabilities queried via §6.2.4.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerCapabilities {
    operations: Vec<u32>,
    object_types: Vec<u32>,
    vendor_identification: Option<String>,
    server_information: Option<OwnedCapabilityStructure>,
    application_namespaces: Vec<String>,
    extension_information: Vec<ExtensionInformation>,
    legacy_extension_tags: Vec<u32>,
    attestation_types: Vec<u32>,
    rng_parameters: Vec<OwnedCapabilityStructure>,
    profile_information: Vec<OwnedCapabilityStructure>,
    validation_information: Vec<OwnedCapabilityStructure>,
    capability_information: Vec<OwnedCapabilityStructure>,
    client_registration_methods: Vec<u32>,
    defaults_information: Option<OwnedCapabilityStructure>,
    protection_storage_masks: Option<OwnedCapabilityStructure>,
    credential_information: Vec<OwnedCapabilityStructure>,
}

impl ServerCapabilities {
    /// Creates a new empty capabilities set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the vendor identification string (emitted at payload top level per §6.2.4).
    pub fn set_vendor_identification(&mut self, id: impl Into<String>) {
        self.vendor_identification = Some(id.into());
    }

    /// Sets the vendor-specific Server Information structure (`0x00420088`).
    pub fn set_server_information(&mut self, info: Structure) {
        self.server_information = Some(OwnedCapabilityStructure(info));
    }

    /// Sets the supported operations list.
    pub fn set_operations(&mut self, operations: Vec<u32>) {
        self.operations = operations;
    }

    /// Sets the supported object types list.
    pub fn set_object_types(&mut self, object_types: Vec<u32>) {
        self.object_types = object_types;
    }

    /// Sets the advertised Application Namespaces (`0x00420003`).
    pub fn set_application_namespaces(&mut self, namespaces: Vec<String>) {
        self.application_namespaces = namespaces;
    }

    /// Replaces the advertised extension metadata with an ordered list.
    pub fn set_extension_information(&mut self, information: Vec<ExtensionInformation>) {
        self.extension_information = information;
        self.legacy_extension_tags.clear();
    }

    /// Sets the supported Attestation Type values (`0x004200C7`).
    pub fn set_attestation_types(&mut self, attestation_types: Vec<u32>) {
        self.attestation_types = attestation_types;
    }

    /// Sets the advertised RNG Parameters structures (`0x004200D9`).
    pub fn set_rng_parameters(&mut self, rng_parameters: Vec<Structure>) {
        self.rng_parameters = rng_parameters
            .into_iter()
            .map(OwnedCapabilityStructure)
            .collect();
    }

    /// Sets the advertised Profile Information structures (`0x004200EB`).
    pub fn set_profile_information(&mut self, profile_information: Vec<Structure>) {
        self.profile_information = profile_information
            .into_iter()
            .map(OwnedCapabilityStructure)
            .collect();
    }

    /// Sets the advertised Validation Information structures (`0x004200DF`).
    pub fn set_validation_information(&mut self, validation_information: Vec<Structure>) {
        self.validation_information = validation_information
            .into_iter()
            .map(OwnedCapabilityStructure)
            .collect();
    }

    /// Sets the advertised Capability Information structures (`0x004200F7`).
    pub fn set_capability_information(&mut self, capability_information: Vec<Structure>) {
        self.capability_information = capability_information
            .into_iter()
            .map(OwnedCapabilityStructure)
            .collect();
    }

    /// Sets the supported Client Registration Method values (`0x004200F6`).
    pub fn set_client_registration_methods(&mut self, methods: Vec<u32>) {
        self.client_registration_methods = methods;
    }

    /// Sets the optional Defaults Information structure (`0x00420152`).
    pub fn set_defaults_information(&mut self, defaults_information: Structure) {
        self.defaults_information = Some(OwnedCapabilityStructure(defaults_information));
    }

    /// Sets the optional Protection Storage Masks structure (`0x0042015F`).
    pub fn set_protection_storage_masks(&mut self, masks: Structure) {
        self.protection_storage_masks = Some(OwnedCapabilityStructure(masks));
    }

    /// Sets the KMIP 3.0 Credential Information structures (`0x004201B2`).
    pub fn set_credential_information(&mut self, credential_information: Vec<Structure>) {
        self.credential_information = credential_information
            .into_iter()
            .map(OwnedCapabilityStructure)
            .collect();
    }

    /// Legacy setter retained for source compatibility.
    ///
    /// A non-empty list lacks the metadata required to answer either extension query.
    /// Use [`Self::set_extension_information`] to advertise extensions.
    #[deprecated(note = "use set_extension_information with KMIP Extension Information records")]
    pub fn set_extension_tags(&mut self, tags: Vec<u32>) {
        self.extension_information.clear();
        self.legacy_extension_tags = tags;
    }

    /// Returns the vendor identification string, if configured.
    #[must_use]
    pub fn vendor_identification(&self) -> Option<&str> {
        self.vendor_identification.as_deref()
    }

    /// Returns the Server Information structure, if configured.
    #[must_use]
    pub fn server_information(&self) -> Option<&Structure> {
        self.server_information.as_ref().map(|s| &s.0)
    }

    /// Returns the configured Application Namespaces.
    #[must_use]
    pub fn application_namespaces(&self) -> &[String] {
        &self.application_namespaces
    }

    /// Returns the configured Attestation Types.
    #[must_use]
    pub fn attestation_types(&self) -> &[u32] {
        &self.attestation_types
    }

    /// Returns the configured RNG Parameters structures.
    pub fn rng_parameters(&self) -> impl Iterator<Item = &Structure> + '_ {
        self.rng_parameters.iter().map(|s| &s.0)
    }

    /// Returns the configured Profile Information structures.
    pub fn profile_information(&self) -> impl Iterator<Item = &Structure> + '_ {
        self.profile_information.iter().map(|s| &s.0)
    }

    /// Returns the configured Validation Information structures.
    pub fn validation_information(&self) -> impl Iterator<Item = &Structure> + '_ {
        self.validation_information.iter().map(|s| &s.0)
    }

    /// Returns the configured Capability Information structures.
    pub fn capability_information(&self) -> impl Iterator<Item = &Structure> + '_ {
        self.capability_information.iter().map(|s| &s.0)
    }

    /// Returns the configured Client Registration Methods.
    #[must_use]
    pub fn client_registration_methods(&self) -> &[u32] {
        &self.client_registration_methods
    }

    /// Returns the configured Defaults Information structure.
    #[must_use]
    pub fn defaults_information(&self) -> Option<&Structure> {
        self.defaults_information.as_ref().map(|s| &s.0)
    }

    /// Returns the configured Protection Storage Masks structure.
    #[must_use]
    pub fn protection_storage_masks(&self) -> Option<&Structure> {
        self.protection_storage_masks.as_ref().map(|s| &s.0)
    }

    /// Returns the configured KMIP 3.0 Credential Information structures.
    pub fn credential_information(&self) -> impl Iterator<Item = &Structure> + '_ {
        self.credential_information.iter().map(|s| &s.0)
    }
}

/// Returns whether `function` is permitted in Server-to-Client `Query` (§6.2.4):
/// the 11 S2C Query Function values (`0x01..=0x03`, `0x05..=0x0C`) plus
/// vendor extensions (`0x8000_0000..=0x8FFF_FFFF`).
#[must_use]
pub const fn is_valid_s2c_query_function(function: QueryFunction) -> bool {
    matches!(
        function.raw(),
        0x0000_0001..=0x0000_0003
            | 0x0000_0005..=0x0000_000C
            | 0x8000_0000..=0x8FFF_FFFF
    )
}

/// A server-to-client Query request (§6.2.4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerQueryRequest {
    query_functions: Vec<QueryFunction>,
}

impl ServerQueryRequest {
    /// Creates a new Query request with the specified query functions.
    #[must_use]
    pub const fn new(query_functions: Vec<QueryFunction>) -> Self {
        Self { query_functions }
    }

    /// Returns the requested query functions.
    #[must_use]
    pub fn query_functions(&self) -> &[QueryFunction] {
        &self.query_functions
    }

    /// Validates that every requested `Query Function` is permitted in S2C (§6.2.4)
    /// and encodes the request payload.
    ///
    /// # Errors
    ///
    /// Returns `ProtocolError` if any `Query Function` is C2S-only or unassigned.
    pub fn to_ttlv_payload(&self) -> Result<Structure, ProtocolError> {
        if self.query_functions.is_empty() {
            return Err(invalid_extension_information(
                "Server-to-Client Query request requires at least one Query Function",
            ));
        }
        let mut structure = Structure::new();
        for &function in &self.query_functions {
            if !is_valid_s2c_query_function(function) {
                return Err(invalid_extension_information(
                    "Query Function is not permitted in Server-to-Client Query",
                ));
            }
            structure
                .try_push(crate::asynchronous::item(
                    QUERY_FUNCTION_TAG,
                    Value::enumeration(function.raw()),
                )?)
                .map_err(|e| {
                    ProtocolError::new(
                        ProtocolErrorKind::InvalidValue,
                        ProtocolCauseCategory::InvalidValue,
                        e,
                    )
                })?;
        }
        Ok(structure)
    }

    /// Parses a server-to-client Query request from a request batch item.
    ///
    /// # Errors
    ///
    /// Returns `ServerQueryError` if the operation is invalid or payload is malformed.
    pub fn try_from_request_item(item: RequestBatchItemView<'_>) -> Result<Self, ServerQueryError> {
        if item.operation() != Some(QUERY_OPERATION) {
            return Err(ServerQueryError::UnexpectedOperation);
        }

        let query_functions = item
            .with_request_payload(|payload| {
                let mut functions = Vec::new();
                for field in payload.children() {
                    if field.tag().raw() == QUERY_FUNCTION_TAG {
                        let raw = field.with_value(|v| match v {
                            ValueView::Enumeration(e) => Some(*e),
                            _ => None,
                        });
                        if let Some(r) = raw {
                            let func = QueryFunction::from_raw(r);
                            if !is_valid_s2c_query_function(func) {
                                return None;
                            }
                            functions.push(func);
                        }
                    }
                }
                if functions.is_empty() {
                    return None;
                }
                Some(functions)
            })
            .ok_or(ServerQueryError::MissingPayload)?
            .ok_or(ServerQueryError::MalformedPayload)?;

        Ok(Self { query_functions })
    }
}

/// A server-to-client Query response payload (§6.2.4).
#[derive(Debug)]
pub struct ServerQueryResponse {
    requested_functions: Vec<QueryFunction>,
    operations: Vec<u32>,
    object_types: Vec<u32>,
    vendor_identification: Option<String>,
    server_information: Option<OwnedCapabilityStructure>,
    application_namespaces: Vec<String>,
    extensions: Vec<ExtensionInformation>,
    extension_query: Option<ExtensionQuery>,
    has_legacy_extension_tags: bool,
    attestation_types: Vec<u32>,
    rng_parameters: Vec<OwnedCapabilityStructure>,
    profile_information: Vec<OwnedCapabilityStructure>,
    validation_information: Vec<OwnedCapabilityStructure>,
    capability_information: Vec<OwnedCapabilityStructure>,
    client_registration_methods: Vec<u32>,
    defaults_information: Option<OwnedCapabilityStructure>,
    protection_storage_masks: Option<OwnedCapabilityStructure>,
    credential_information: Vec<OwnedCapabilityStructure>,
}

#[derive(Clone, Copy, Debug)]
enum ExtensionQuery {
    List,
    Map,
}

impl ServerQueryResponse {
    /// Generates a Query response based on the request and local capabilities.
    ///
    /// Normative Rule (§6.2.4): "If both Query Extension List and Query Extension
    /// Map are specified in the request, then only the response to Query Extension
    /// Map SHALL be returned and the Query Extension List SHALL be ignored."
    #[must_use]
    pub fn respond(request: &ServerQueryRequest, capabilities: &ServerCapabilities) -> Self {
        let mut operations = Vec::new();
        let mut object_types = Vec::new();
        let mut vendor_identification = None;
        let mut server_information = None;
        let mut application_namespaces = Vec::new();
        let mut has_ext_list = false;
        let mut has_ext_map = false;
        let mut attestation_types = Vec::new();
        let mut rng_parameters = Vec::new();
        let mut profile_information = Vec::new();
        let mut validation_information = Vec::new();
        let mut capability_information = Vec::new();
        let mut client_registration_methods = Vec::new();
        let mut defaults_information = None;
        let mut protection_storage_masks = None;
        let mut credential_information = Vec::new();

        for qf in &request.query_functions {
            match *qf {
                QueryFunction::OPERATIONS => {
                    operations.clone_from(&capabilities.operations);
                }
                QueryFunction::OBJECTS => {
                    object_types.clone_from(&capabilities.object_types);
                }
                QueryFunction::SERVER_INFORMATION => {
                    vendor_identification.clone_from(&capabilities.vendor_identification);
                    server_information.clone_from(&capabilities.server_information);
                }
                QueryFunction::APPLICATION_NAMESPACES => {
                    application_namespaces.clone_from(&capabilities.application_namespaces);
                }
                QueryFunction::EXTENSION_LIST => {
                    has_ext_list = true;
                }
                QueryFunction::EXTENSION_MAP => {
                    has_ext_map = true;
                }
                QueryFunction::ATTESTATION_TYPES => {
                    attestation_types.clone_from(&capabilities.attestation_types);
                }
                QueryFunction::RNGS => {
                    rng_parameters.clone_from(&capabilities.rng_parameters);
                }
                QueryFunction::VALIDATIONS => {
                    validation_information.clone_from(&capabilities.validation_information);
                }
                QueryFunction::PROFILES => {
                    profile_information.clone_from(&capabilities.profile_information);
                }
                QueryFunction::CAPABILITIES => {
                    capability_information.clone_from(&capabilities.capability_information);
                }
                QueryFunction::CLIENT_REGISTRATION_METHODS => {
                    client_registration_methods
                        .clone_from(&capabilities.client_registration_methods);
                }
                QueryFunction::DEFAULTS_INFORMATION => {
                    defaults_information.clone_from(&capabilities.defaults_information);
                }
                QueryFunction::STORAGE_PROTECTION_MASKS => {
                    protection_storage_masks.clone_from(&capabilities.protection_storage_masks);
                }
                QueryFunction::CREDENTIAL_INFORMATION => {
                    credential_information.clone_from(&capabilities.credential_information);
                }
                _ => {}
            }
        }

        let extension_query = if has_ext_map {
            Some(ExtensionQuery::Map)
        } else if has_ext_list {
            Some(ExtensionQuery::List)
        } else {
            None
        };

        Self {
            requested_functions: request.query_functions.clone(),
            operations,
            object_types,
            vendor_identification,
            server_information,
            application_namespaces,
            extensions: extension_query
                .map_or_else(Vec::new, |_| capabilities.extension_information.clone()),
            extension_query,
            has_legacy_extension_tags: !capabilities.legacy_extension_tags.is_empty(),
            attestation_types,
            rng_parameters,
            profile_information,
            validation_information,
            capability_information,
            client_registration_methods,
            defaults_information,
            protection_storage_masks,
            credential_information,
        }
    }

    /// Builds a response from caller capabilities and validates all requested
    /// functions immediately.
    ///
    /// # Errors
    ///
    /// Returns a protocol error if any requested capability field required by
    /// the KMIP specification is missing or incomplete.
    pub fn try_respond(
        request: &ServerQueryRequest,
        capabilities: &ServerCapabilities,
    ) -> Result<Self, ProtocolError> {
        let response = Self::respond(request, capabilities);
        response.validate()?;
        Ok(response)
    }

    /// Encodes the response payload using KMIP 2.1.
    ///
    /// # Errors
    ///
    /// Returns a protocol error if response metadata is invalid or encoding fails.
    pub fn to_ttlv_payload(&self) -> Result<Structure, ProtocolError> {
        self.to_ttlv_payload_for_version(ProtocolVersion::V2_1)
    }

    /// Validates that all requested Query functions have complete, standard-compliant
    /// response fields before encoding.
    ///
    /// # Errors
    ///
    /// Returns a protocol error if `Query Operations` lacks operations,
    /// `Query Objects` lacks object types, `Query Server Information` lacks
    /// top-level `Vendor Identification`, or `RNG Parameters`
    /// lacks `RNG Algorithm`.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self
            .requested_functions
            .contains(&QueryFunction::OPERATIONS)
            && self.operations.is_empty()
        {
            return Err(invalid_extension_information(
                "Query Operations requires at least one Operation",
            ));
        }
        if self.requested_functions.contains(&QueryFunction::OBJECTS)
            && self.object_types.is_empty()
        {
            return Err(invalid_extension_information(
                "Query Objects requires at least one Object Type",
            ));
        }
        if self
            .requested_functions
            .contains(&QueryFunction::SERVER_INFORMATION)
            && self
                .vendor_identification
                .as_deref()
                .is_none_or(str::is_empty)
        {
            return Err(invalid_extension_information(
                "Query Server Information requires top-level Vendor Identification",
            ));
        }
        for rng in &self.rng_parameters {
            if !crate::query::rng_parameters_is_well_formed(&ValueView::Structure(rng.0.view())) {
                return Err(invalid_extension_information(
                    "RNG Parameters requires RNG Algorithm",
                ));
            }
        }
        if let Some(query) = self.extension_query {
            if self.has_legacy_extension_tags {
                return Err(invalid_extension_information(
                    "extension names and types must be supplied as metadata",
                ));
            }
            for info in &self.extensions {
                if info.name().is_empty() {
                    return Err(invalid_extension_information(
                        "Extension Information requires non-empty Extension Name",
                    ));
                }
                if matches!(query, ExtensionQuery::Map) {
                    validate_extension_mapping(info)?;
                }
            }
        }
        Ok(())
    }

    /// Encodes a response for the request's protocol version in §6.2.4 order.
    ///
    /// # Errors
    ///
    /// Returns a protocol error if metadata is missing, a mapped type is unavailable
    /// in the selected version, or structure construction fails.
    #[allow(clippy::too_many_lines)]
    pub fn to_ttlv_payload_for_version(
        &self,
        version: ProtocolVersion,
    ) -> Result<Structure, ProtocolError> {
        self.validate()?;
        let mut structure = Structure::new();

        for op in &self.operations {
            structure
                .try_push(item(OPERATION_TAG, Value::enumeration(*op))?)
                .map_err(protocol_model_error)?;
        }

        for obj in &self.object_types {
            structure
                .try_push(item(OBJECT_TYPE_TAG, Value::enumeration(*obj))?)
                .map_err(protocol_model_error)?;
        }

        if let Some(ref vendor_id) = self.vendor_identification {
            structure
                .try_push(item(
                    VENDOR_IDENTIFICATION_TAG,
                    Value::text_string(vendor_id.clone()),
                )?)
                .map_err(protocol_model_error)?;
        }

        if let Some(ref info) = self.server_information {
            let cloned_info = info.0.view().try_clone().map_err(protocol_model_error)?;
            structure
                .try_push(item(SERVER_INFORMATION_TAG, Value::structure(cloned_info))?)
                .map_err(protocol_model_error)?;
        } else if self
            .requested_functions
            .contains(&QueryFunction::SERVER_INFORMATION)
        {
            structure
                .try_push(item(
                    SERVER_INFORMATION_TAG,
                    Value::structure(Structure::new()),
                )?)
                .map_err(protocol_model_error)?;
        }

        for ns in &self.application_namespaces {
            structure
                .try_push(item(
                    APPLICATION_NAMESPACE_TAG,
                    Value::text_string(ns.clone()),
                )?)
                .map_err(protocol_model_error)?;
        }

        if let Some(query) = self.extension_query {
            if self.has_legacy_extension_tags {
                return Err(invalid_extension_information(
                    "extension names and types must be supplied as metadata",
                ));
            }
            for info in &self.extensions {
                let info = match query {
                    ExtensionQuery::List => extension::extension_information(info.name())?,
                    ExtensionQuery::Map => {
                        validate_extension_mapping_for_version(info, version)?;
                        info.clone()
                    }
                };
                let fields = extension::to_ttlv(info)?;
                if !crate::query::extension_information_is_well_formed_for_version(
                    &ValueView::Structure(fields.view()),
                    matches!(query, ExtensionQuery::Map),
                    version,
                ) {
                    return Err(invalid_extension_information(
                        "Extension Information violates KMIP schema constraints",
                    ));
                }
                structure
                    .try_push(item(EXTENSION_INFORMATION_TAG, Value::structure(fields))?)
                    .map_err(protocol_model_error)?;
            }
        }

        for attestation in &self.attestation_types {
            structure
                .try_push(item(
                    ATTESTATION_TYPE_TAG,
                    Value::enumeration(*attestation),
                )?)
                .map_err(protocol_model_error)?;
        }

        if self.rng_parameters.is_empty() && self.requested_functions.contains(&QueryFunction::RNGS)
        {
            let mut parameters = Structure::new();
            parameters
                .try_push(item(KmipTag::RNGAlgorithm.as_u32(), Value::enumeration(1))?)
                .map_err(protocol_model_error)?;
            structure
                .try_push(item(RNG_PARAMETERS_TAG, Value::structure(parameters))?)
                .map_err(protocol_model_error)?;
        }

        for rng in &self.rng_parameters {
            let cloned = rng.0.view().try_clone().map_err(protocol_model_error)?;
            structure
                .try_push(item(RNG_PARAMETERS_TAG, Value::structure(cloned))?)
                .map_err(protocol_model_error)?;
        }

        for profile in &self.profile_information {
            let cloned = profile.0.view().try_clone().map_err(protocol_model_error)?;
            structure
                .try_push(item(PROFILE_INFORMATION_TAG, Value::structure(cloned))?)
                .map_err(protocol_model_error)?;
        }

        for validation in &self.validation_information {
            let cloned = validation
                .0
                .view()
                .try_clone()
                .map_err(protocol_model_error)?;
            structure
                .try_push(item(VALIDATION_INFORMATION_TAG, Value::structure(cloned))?)
                .map_err(protocol_model_error)?;
        }

        for capability in &self.capability_information {
            let cloned = capability
                .0
                .view()
                .try_clone()
                .map_err(protocol_model_error)?;
            structure
                .try_push(item(CAPABILITY_INFORMATION_TAG, Value::structure(cloned))?)
                .map_err(protocol_model_error)?;
        }

        for method in &self.client_registration_methods {
            structure
                .try_push(item(
                    CLIENT_REGISTRATION_METHOD_TAG,
                    Value::enumeration(*method),
                )?)
                .map_err(protocol_model_error)?;
        }

        if let Some(ref defaults) = self.defaults_information {
            let cloned = defaults
                .0
                .view()
                .try_clone()
                .map_err(protocol_model_error)?;
            structure
                .try_push(item(DEFAULTS_INFORMATION_TAG, Value::structure(cloned))?)
                .map_err(protocol_model_error)?;
        }

        if let Some(ref masks) = self.protection_storage_masks {
            let cloned = masks.0.view().try_clone().map_err(protocol_model_error)?;
            structure
                .try_push(item(
                    PROTECTION_STORAGE_MASKS_TAG,
                    Value::structure(cloned),
                )?)
                .map_err(protocol_model_error)?;
        }

        if version >= ProtocolVersion::V3_0 {
            for cred in &self.credential_information {
                let cloned = cred.0.view().try_clone().map_err(protocol_model_error)?;
                structure
                    .try_push(item(CREDENTIAL_INFORMATION_TAG, Value::structure(cloned))?)
                    .map_err(protocol_model_error)?;
            }
        }

        Ok(structure)
    }
}

fn validate_extension_mapping(information: &ExtensionInformation) -> Result<(), ProtocolError> {
    validate_extension_mapping_range(information, true)
}

fn validate_extension_mapping_for_version(
    information: &ExtensionInformation,
    version: ProtocolVersion,
) -> Result<(), ProtocolError> {
    validate_extension_mapping_range(information, version.major() >= 3)
}

fn validate_extension_mapping_range(
    information: &ExtensionInformation,
    allow_kmip_3_types: bool,
) -> Result<(), ProtocolError> {
    if !information
        .tag()
        .is_some_and(|tag| (0x0054_0000..=0x0054_FFFF).contains(&tag))
    {
        return Err(invalid_extension_information(
            "extension map requires a tag in the extension range",
        ));
    }
    if information.name().is_empty() {
        return Err(invalid_extension_information(
            "Extension Information requires non-empty Extension Name",
        ));
    }
    match information.item_type() {
        None => Err(invalid_extension_information(
            "extension map requires an item type",
        )),
        Some(
            ItemType::Structure
            | ItemType::Integer
            | ItemType::LongInteger
            | ItemType::BigInteger
            | ItemType::Enumeration
            | ItemType::Boolean
            | ItemType::TextString
            | ItemType::ByteString
            | ItemType::DateTime
            | ItemType::Interval
            | ItemType::DateTimeExtended,
        ) => Ok(()),
        Some(ItemType::Identifier | ItemType::Reference | ItemType::NameReference)
            if allow_kmip_3_types =>
        {
            Ok(())
        }
        Some(_) => Err(invalid_extension_information(if allow_kmip_3_types {
            "extension type must be in assigned Item Type range 0x01..=0x0E"
        } else {
            "extension type must be in assigned Item Type range 0x01..=0x0B"
        })),
    }
}

fn invalid_extension_information(message: &'static str) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidSchema,
        ProtocolCauseCategory::InvalidValue,
        std::io::Error::new(std::io::ErrorKind::InvalidInput, message),
    )
}

/// Errors returned while processing Server-to-Client Query requests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerQueryError {
    /// Operation code in item did not match Query.
    UnexpectedOperation,
    /// Request batch item was missing a request payload.
    MissingPayload,
    /// Request payload structure was malformed.
    MalformedPayload,
}

impl fmt::Display for ServerQueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedOperation => write!(f, "item operation was not Query"),
            Self::MissingPayload => write!(f, "request item missing payload"),
            Self::MalformedPayload => write!(f, "malformed Query payload"),
        }
    }
}

impl Error for ServerQueryError {}

pub(crate) fn protocol_model_error(error: ModelError) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        error,
    )
}
