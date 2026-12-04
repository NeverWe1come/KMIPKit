//! C ABI parity layer: typed C builders (`ProtectionStorageMasks`, `AttributeSet`,
//! `KeyWrappingSpecification`), reusable fluent builders for all remaining KMIP
//! operations, and missing response inspection helpers.

use super::*;
use crate::{
    kmipkit_attribute_set_builder_t, kmipkit_defaults_information_builder_t,
    kmipkit_derivation_parameters_builder_t, kmipkit_fluent_builder_t,
    kmipkit_key_wrapping_specification_builder_t, kmipkit_protection_storage_masks_builder_t,
};
use kmipkit_client::ClientBatchOutcome;
use kmipkit_protocol::{
    ActivateRequest, AdjustAttributeRequest, ArchiveRequest, AttributeReference, CancelRequest,
    Certificate, CertificateRequest, CertifyRequest, CheckRequest, CreateSplitKeyRequest,
    CurrentAttribute, DefaultsInformation, DelegatedLoginRequest, DerivationParameters,
    DeriveKeyRequest, DestroyRequest, DiscoverVersionsRequest, EndpointRole, EphemeralMode,
    ExportRequest, GetAttributeListRequest, GetAttributesRequest, GetUsageAllocationRequest,
    ImportRequest, InteropRequest, JoinSplitKeyRequest, KeyCompressionType, KeyFormatType,
    KeyWrapType, LogRequest, LoginRequest, LogoutRequest, ModifyAttributeRequest, NewAttribute,
    ObjectDefaults, ObjectType, ObtainLeaseRequest, Pkcs11Request, PollRequest, ProcessRequest,
    ProtectionStorageMasks, ProtocolVersion, QueryAsyncRequestsRequest, QueryFunction,
    QueryRequest, ReProvisionRequest, RecertifyRequest, RecoverRequest, RegisterRequest,
    RekeyKeyPairRequest, RekeyRequest, RngRetrieveRequest, RngSeedRequest, SecretBytes, SecretText,
    SetConstraintsRequest, SetDefaultsRequest, SetEndpointRoleRequest, SplitKeyMethod,
    SplitKeyReference, Ticket, ValidateRequest,
};
use kmipkit_ttlv::{KmipTag, try_clone_value};

macro_rules! parity_out_slot {
    ($out:expr) => {{
        if !$out.is_aligned() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        out_slot!($out)
    }};
}

fn structure_to_attribute_set(structure: &Structure) -> FfiResult<AttributeSet> {
    let mut items = Vec::new();
    for item in structure.view().children() {
        items.push(item.try_clone().map_err(model_status)?);
    }
    AttributeSet::try_new(items).map_err(|_| ERROR_INVALID_INPUT)
}

fn derivation_params_from_structure(source: &Structure) -> FfiResult<DerivationParameters> {
    super::derivation_params_from_view(&source.view())
}

fn clone_structure(structure: &Structure) -> FfiResult<Structure> {
    structure.view().try_clone().map_err(model_status)
}

const fn managed_object_tag_for_type(object_type: u32) -> Option<u32> {
    match object_type {
        1 => Some(0x0042_0013),  // Certificate
        2 => Some(0x0042_008F),  // SymmetricKey
        3 => Some(0x0042_006D),  // PublicKey
        4 => Some(0x0042_0064),  // PrivateKey
        5 => Some(0x0042_0089),  // SplitKey
        7 => Some(0x0042_0085),  // SecretData
        8 => Some(0x0042_005B),  // OpaqueObject
        9 => Some(0x0042_00BD),  // PGPKey
        10 => Some(0x0042_0018), // CertificateRequest
        13 => Some(0x0042_01A1), // PasswordCredential
        14 => Some(0x0042_01A6), // DeviceCredential
        15 => Some(0x0042_01A7), // OTPCredential
        16 => Some(0x0042_01AF), // HashedPasswordCredential
        _ => None,
    }
}

const fn is_known_managed_object_tag(raw_tag: u32) -> bool {
    matches!(
        raw_tag,
        0x0042_0013
            | 0x0042_008F
            | 0x0042_006D
            | 0x0042_0064
            | 0x0042_0089
            | 0x0042_0085
            | 0x0042_005B
            | 0x0042_00BD
            | 0x0042_0018
            | 0x0042_01A1
            | 0x0042_01A6
            | 0x0042_01A7
            | 0x0042_01AF
    )
}

fn managed_object_item_from_structure(object_type: u32, any_object: &Structure) -> FfiResult<Item> {
    let view = any_object.view();
    let children = view.children();
    if children.len() == 1 && children[0].item_type() == kmipkit_ttlv::ItemType::Structure {
        let child_tag = children[0].tag().raw();
        if is_known_managed_object_tag(child_tag) {
            return match managed_object_tag_for_type(object_type) {
                Some(expected) if expected == child_tag => {
                    children[0].try_clone().map_err(model_status)
                }
                _ => Err(ERROR_INVALID_INPUT),
            };
        }
    }
    let raw_tag = managed_object_tag_for_type(object_type).ok_or(ERROR_INVALID_INPUT)?;
    let checked_tag = RawTag::new(raw_tag)
        .and_then(|tag| tag.try_checked())
        .map_err(|_| ERROR_INVALID_INPUT)?;
    Item::new(
        Tag::from(checked_tag),
        Value::structure(clone_structure(any_object)?),
    )
    .map_err(model_status)
}

pub(super) fn clone_attributes(source: &AttributeSet) -> FfiResult<AttributeSet> {
    let mut items = Vec::new();
    items
        .try_reserve_exact(source.len())
        .map_err(|_| ERROR_RESOURCE_LIMIT)?;
    for item in source.as_items() {
        items.push(item.try_clone().map_err(model_status)?);
    }
    AttributeSet::try_new(items).map_err(|_| ERROR_INVALID_INPUT)
}

fn clone_secret_bytes(bytes: &SecretBytes) -> SecretBytes {
    bytes.with_bytes(|raw| SecretBytes::new(raw.to_vec()))
}

fn clone_secret_text(text: &SecretText) -> SecretText {
    text.with_str(|raw| SecretText::new(raw.to_owned()))
}

fn read_span_bytes(
    span: *const kmipkit_byte_span_v1_t,
    maximum: u64,
) -> FfiResult<Option<Vec<u8>>> {
    if span.is_null() {
        return Ok(None);
    }
    if !span.is_aligned() {
        return Err(ERROR_INVALID_INPUT);
    }
    // SAFETY: `span` is non-null and aligned for `kmipkit_byte_span_v1_t`.
    let span = unsafe { &*span };
    let bytes = input_span(span.data, span.length, maximum)?;
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(bytes.len())
        .map_err(|_| ERROR_RESOURCE_LIMIT)?;
    owned.extend_from_slice(bytes);
    Ok(Some(owned))
}

fn read_required_span_bytes(
    span: *const kmipkit_byte_span_v1_t,
    maximum: u64,
) -> FfiResult<Vec<u8>> {
    read_span_bytes(span, maximum)?.ok_or(ERROR_INVALID_INPUT)
}

fn read_required_span_text(span: *const kmipkit_byte_span_v1_t) -> FfiResult<String> {
    let bytes = read_required_span_bytes(span, MAX_TRANSPORT_MATERIAL_BYTES)?;
    String::from_utf8(bytes).map_err(|_| ERROR_INVALID_INPUT)
}

fn read_required_uid(uid: *const kmipkit_unique_identifier_v1_t) -> FfiResult<UniqueIdentifier> {
    copy_optional_identifier(uid)?.ok_or(ERROR_INVALID_INPUT)
}

fn copy_required_structure(structure: *mut kmipkit_ttlv_structure_t) -> FfiResult<Structure> {
    super::super::copy_structure_handle(structure, false)?.ok_or(ERROR_INVALID_INPUT)
}

fn copy_opt_structure(structure: *mut kmipkit_ttlv_structure_t) -> FfiResult<Option<Structure>> {
    if structure.is_null() {
        return Ok(None);
    }
    copy_required_structure(structure).map(Some)
}

fn copy_required_item(item: *mut kmipkit_ttlv_item_t) -> FfiResult<Item> {
    let handle = reference_handle(item, Kind::Item)?;
    let HandleValue::Item(item) = &handle.value else {
        return Err(ERROR_INVALID_INPUT);
    };
    item.try_clone().map_err(model_status)
}

fn copy_opt_item(item: *mut kmipkit_ttlv_item_t) -> FfiResult<Option<Item>> {
    if item.is_null() {
        return Ok(None);
    }
    copy_required_item(item).map(Some)
}

fn copy_required_attributes(attributes: *mut kmipkit_attribute_set_t) -> FfiResult<AttributeSet> {
    copy_attribute_set_model(attributes)
}

fn copy_opt_attributes(
    attributes: *mut kmipkit_attribute_set_t,
) -> FfiResult<Option<AttributeSet>> {
    if attributes.is_null() {
        return Ok(None);
    }
    copy_required_attributes(attributes).map(Some)
}

fn options_input(options: *const kmipkit_request_options_v1_t) -> FfiResult<RequestOptions> {
    if options.is_null() || !options.is_aligned() {
        return Err(ERROR_INVALID_INPUT);
    }
    // SAFETY: `options` is non-null and aligned for `kmipkit_request_options_v1_t`.
    request_options_from_v1(unsafe { &*options })
}

// ---------------------------------------------------------------------------
// Typed C Builders (F-03, F-06)
// ---------------------------------------------------------------------------

/// Creates an empty Protection Storage Masks builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_protection_storage_masks_builder_create(
    out_builder: *mut *mut kmipkit_protection_storage_masks_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        *out = try_ffi!(try_make_handle(
            Kind::ProtectionStorageMasksBuilder,
            HandleValue::ProtectionStorageMasksBuilder(Mutex::new(ProtectionStorageMasks::new())),
        ));
        SUCCESS
    })
}

/// Appends one Protection Storage Mask integer value to the builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_protection_storage_masks_builder_add_mask(
    builder: *mut kmipkit_protection_storage_masks_builder_t,
    mask: i32,
) -> i32 {
    ffi_entrypoint(|| {
        let handle = read_handle!(builder, ProtectionStorageMasksBuilder);
        let HandleValue::ProtectionStorageMasksBuilder(state) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(mut guard) = state.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        let updated = std::mem::take(&mut *guard).with_mask(mask);
        *guard = updated;
        SUCCESS
    })
}

/// Encodes the Protection Storage Masks builder into a caller-owned TTLV Structure.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_protection_storage_masks_builder_build(
    builder: *mut kmipkit_protection_storage_masks_builder_t,
    out_structure: *mut *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_structure);
        let handle = read_handle!(builder, ProtectionStorageMasksBuilder);
        let HandleValue::ProtectionStorageMasksBuilder(state) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(guard) = state.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        let structure = try_ffi!(guard.clone().into_ttlv().map_err(|_| ERROR_INVALID_INPUT));
        *out = try_ffi!(try_make_handle(
            Kind::Structure,
            HandleValue::Structure(structure),
        ));
        SUCCESS
    })
}

/// Releases a Protection Storage Masks builder; null is accepted.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_protection_storage_masks_builder_release(
    builder: *mut kmipkit_protection_storage_masks_builder_t,
) {
    ffi_entrypoint(|| release(builder, Kind::ProtectionStorageMasksBuilder));
}

/// Creates an empty Attribute Set builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_attribute_set_builder_create(
    out_builder: *mut *mut kmipkit_attribute_set_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        *out = try_ffi!(try_make_handle(
            Kind::AttributeSetBuilder,
            HandleValue::AttributeSetBuilder(Mutex::new(Vec::new())),
        ));
        SUCCESS
    })
}

/// Appends a copied TTLV attribute item to the Attribute Set builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_attribute_set_builder_add_item(
    builder: *mut kmipkit_attribute_set_builder_t,
    item: *mut kmipkit_ttlv_item_t,
) -> i32 {
    ffi_entrypoint(|| {
        let copied = try_ffi!(copy_required_item(item));
        let handle = read_handle!(builder, AttributeSetBuilder);
        let HandleValue::AttributeSetBuilder(items) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(mut guard) = items.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        guard.push(copied);
        SUCCESS
    })
}

/// Validates and builds a caller-owned `kmipkit_attribute_set_t` from the builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_attribute_set_builder_build(
    builder: *mut kmipkit_attribute_set_builder_t,
    out_attributes: *mut *mut kmipkit_attribute_set_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_attributes);
        let handle = read_handle!(builder, AttributeSetBuilder);
        let HandleValue::AttributeSetBuilder(items) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(guard) = items.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        let mut cloned = Vec::with_capacity(guard.len());
        for item in guard.iter() {
            cloned.push(try_ffi!(item.try_clone().map_err(model_status)));
        }
        let set = try_ffi!(AttributeSet::try_new(cloned).map_err(|_| ERROR_INVALID_INPUT));
        *out = try_ffi!(try_make_handle(
            Kind::AttributeSet,
            HandleValue::AttributeSet(Mutex::new(set)),
        ));
        SUCCESS
    })
}

/// Releases an Attribute Set builder; null is accepted.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_attribute_set_builder_release(
    builder: *mut kmipkit_attribute_set_builder_t,
) {
    ffi_entrypoint(|| release(builder, Kind::AttributeSetBuilder));
}

pub(in crate::extension_registry) struct KeyWrappingSpecState {
    wrapping_method: u32,
    encryption_key_information: Option<Structure>,
    mac_signature_key_information: Option<Structure>,
    attribute_names: Vec<String>,
    encoding_option: Option<u32>,
}

/// Sets either encryption or MAC/signature key information from its typed inputs.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_key_wrapping_specification_builder_set_key_information_v1(
    builder: *mut kmipkit_key_wrapping_specification_builder_t,
    mac_signature: u8,
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    parameters: *mut crate::kmipkit_cryptographic_parameters_t,
) -> i32 {
    ffi_entrypoint(|| {
        if mac_signature > 1 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        let identifier = try_ffi!(read_required_uid(unique_identifier));
        let parameters = try_ffi!(copy_optional_cryptographic_parameters_structure(parameters));
        let mut information = Structure::new();
        try_ffi!(push_field(
            &mut information,
            KmipTag::UniqueIdentifier,
            identifier.into_value()
        ));
        if let Some(parameters) = parameters {
            try_ffi!(push_field(
                &mut information,
                KmipTag::CryptographicParameters,
                Value::structure(parameters)
            ));
        }
        let handle = read_handle!(builder, KeyWrappingSpecificationBuilder);
        let HandleValue::KeyWrappingSpecificationBuilder(state) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(mut guard) = state.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        if mac_signature == 0 {
            guard.encryption_key_information = Some(information);
        } else {
            guard.mac_signature_key_information = Some(information);
        }
        SUCCESS
    })
}

/// Creates a Key Wrapping Specification builder with the required Wrapping Method enumeration.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_key_wrapping_specification_builder_create(
    wrapping_method: u32,
    out_builder: *mut *mut kmipkit_key_wrapping_specification_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let state = KeyWrappingSpecState {
            wrapping_method,
            encryption_key_information: None,
            mac_signature_key_information: None,
            attribute_names: Vec::new(),
            encoding_option: None,
        };
        *out = try_ffi!(try_make_handle(
            Kind::KeyWrappingSpecificationBuilder,
            HandleValue::KeyWrappingSpecificationBuilder(Mutex::new(state)),
        ));
        SUCCESS
    })
}

/// Sets Encryption Key Information on the Key Wrapping Specification builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_key_wrapping_specification_builder_set_encryption_key_information(
    builder: *mut kmipkit_key_wrapping_specification_builder_t,
    info: *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        let info = try_ffi!(copy_required_structure(info));
        let handle = read_handle!(builder, KeyWrappingSpecificationBuilder);
        let HandleValue::KeyWrappingSpecificationBuilder(state) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(mut guard) = state.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        guard.encryption_key_information = Some(info);
        SUCCESS
    })
}

/// Sets MAC/Signature Key Information on the Key Wrapping Specification builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_key_wrapping_specification_builder_set_mac_signature_key_information(
    builder: *mut kmipkit_key_wrapping_specification_builder_t,
    info: *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        let info = try_ffi!(copy_required_structure(info));
        let handle = read_handle!(builder, KeyWrappingSpecificationBuilder);
        let HandleValue::KeyWrappingSpecificationBuilder(state) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(mut guard) = state.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        guard.mac_signature_key_information = Some(info);
        SUCCESS
    })
}

/// Appends an Attribute Name UTF-8 string to the Key Wrapping Specification builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_key_wrapping_specification_builder_add_attribute_name(
    builder: *mut kmipkit_key_wrapping_specification_builder_t,
    name: *const kmipkit_byte_span_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        let name = try_ffi!(read_required_span_text(name));
        let handle = read_handle!(builder, KeyWrappingSpecificationBuilder);
        let HandleValue::KeyWrappingSpecificationBuilder(state) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(mut guard) = state.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        guard.attribute_names.push(name);
        SUCCESS
    })
}

/// Sets the optional Encoding Option enumeration on the Key Wrapping Specification builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_key_wrapping_specification_builder_set_encoding_option(
    builder: *mut kmipkit_key_wrapping_specification_builder_t,
    encoding_option: u32,
) -> i32 {
    ffi_entrypoint(|| {
        let handle = read_handle!(builder, KeyWrappingSpecificationBuilder);
        let HandleValue::KeyWrappingSpecificationBuilder(state) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(mut guard) = state.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        guard.encoding_option = Some(encoding_option);
        SUCCESS
    })
}

/// Encodes the Key Wrapping Specification builder into a caller-owned TTLV Structure.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_key_wrapping_specification_builder_build(
    builder: *mut kmipkit_key_wrapping_specification_builder_t,
    out_structure: *mut *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_structure);
        let structure = try_ffi!(wrapping_from_builder(builder));
        *out = try_ffi!(try_make_handle(
            Kind::Structure,
            HandleValue::Structure(structure),
        ));
        SUCCESS
    })
}

fn wrapping_from_builder(
    builder: *mut kmipkit_key_wrapping_specification_builder_t,
) -> FfiResult<Structure> {
    let handle = reference_handle(builder, Kind::KeyWrappingSpecificationBuilder)?;
    let HandleValue::KeyWrappingSpecificationBuilder(state) = &handle.value else {
        return Err(ERROR_INVALID_INPUT);
    };
    let guard = state.lock().map_err(|_| ERROR_INTERNAL)?;
    let mut structure = Structure::new();
    push_field(
        &mut structure,
        KmipTag::WrappingMethod,
        Value::enumeration(guard.wrapping_method),
    )?;
    if let Some(enc) = &guard.encryption_key_information {
        push_field(
            &mut structure,
            KmipTag::EncryptionKeyInformation,
            Value::structure(clone_structure(enc)?),
        )?;
    }
    if let Some(mac) = &guard.mac_signature_key_information {
        push_field(
            &mut structure,
            KmipTag::MACSignatureKeyInformation,
            Value::structure(clone_structure(mac)?),
        )?;
    }
    for name in &guard.attribute_names {
        push_field(
            &mut structure,
            KmipTag::AttributeName,
            Value::text_string(name.clone()),
        )?;
    }
    if let Some(opt) = guard.encoding_option {
        push_field(
            &mut structure,
            KmipTag::EncodingOption,
            Value::enumeration(opt),
        )?;
    }
    Ok(structure)
}

/// Copies the current Key Wrapping Specification into a Get or Export request.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_key_wrapping_specification_v1(
    builder: *mut kmipkit_fluent_builder_t,
    specification: *mut kmipkit_key_wrapping_specification_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let specification = if specification.is_null() {
            None
        } else {
            Some(try_ffi!(wrapping_from_builder(specification)))
        };
        try_ffi!(update_fluent_builder(builder, |state| {
            match &mut state.request {
                FluentSpec::Get { kws, .. } | FluentSpec::Export { kws, .. } => {
                    *kws = specification;
                }
                _ => return Err(ERROR_INVALID_INPUT),
            }
            Ok(())
        }));
        SUCCESS
    })
}

/// Releases a Key Wrapping Specification builder; null is accepted.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_key_wrapping_specification_builder_release(
    builder: *mut kmipkit_key_wrapping_specification_builder_t,
) {
    ffi_entrypoint(|| release(builder, Kind::KeyWrappingSpecificationBuilder));
}

pub(in crate::extension_registry) struct DerivationParametersState(pub DerivationParameters);

fn update_derivation_parameters_builder<R>(
    builder: *mut kmipkit_derivation_parameters_builder_t,
    f: impl FnOnce(&mut DerivationParameters) -> FfiResult<R>,
) -> FfiResult<R> {
    let handle = reference_handle(builder, Kind::DerivationParametersBuilder)?;
    let HandleValue::DerivationParametersBuilder(state) = &handle.value else {
        return Err(ERROR_INVALID_INPUT);
    };
    let mut guard = state.lock().map_err(|_| ERROR_INTERNAL)?;
    f(&mut guard.0)
}

pub(in crate::extension_registry) fn derivation_parameters_from_builder(
    builder: *mut kmipkit_derivation_parameters_builder_t,
) -> FfiResult<Structure> {
    let handle = reference_handle(builder, Kind::DerivationParametersBuilder)?;
    let HandleValue::DerivationParametersBuilder(state) = &handle.value else {
        return Err(ERROR_INVALID_INPUT);
    };
    let guard = state.lock().map_err(|_| ERROR_INTERNAL)?;
    let cloned = guard.0.try_clone().map_err(|_| ERROR_RESOURCE_LIMIT)?;
    cloned.into_ttlv().map_err(|_| ERROR_INVALID_INPUT)
}

/// Creates an empty typed Derivation Parameters builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derivation_parameters_builder_create(
    out_builder: *mut *mut kmipkit_derivation_parameters_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        *out = try_ffi!(try_make_handle(
            Kind::DerivationParametersBuilder,
            HandleValue::DerivationParametersBuilder(Mutex::new(DerivationParametersState(
                DerivationParameters::new()
            ))),
        ));
        SUCCESS
    })
}

/// Sets Cryptographic Parameters on a Derivation Parameters builder (null clears).
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derivation_parameters_builder_set_cryptographic_parameters(
    builder: *mut kmipkit_derivation_parameters_builder_t,
    parameters: *mut crate::kmipkit_cryptographic_parameters_t,
) -> i32 {
    ffi_entrypoint(|| {
        let parameters = try_ffi!(copy_optional_cryptographic_parameters_structure(parameters));
        try_ffi!(update_derivation_parameters_builder(builder, |state| {
            let mut next = std::mem::replace(state, DerivationParameters::new());
            if let Some(p) = parameters {
                next = next.with_cryptographic_parameters(p);
            }
            *state = next;
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets the Initialization Vector bytes on a Derivation Parameters builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derivation_parameters_builder_set_initialization_vector(
    builder: *mut kmipkit_derivation_parameters_builder_t,
    iv: *const kmipkit_byte_span_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        let bytes = try_ffi!(read_required_span_bytes(iv, MAX_TRANSPORT_MATERIAL_BYTES));
        let secret = SecretBytes::new(bytes);
        try_ffi!(update_derivation_parameters_builder(builder, |state| {
            let next = std::mem::replace(state, DerivationParameters::new());
            *state = next.with_initialization_vector(secret);
            Ok(())
        }));
        SUCCESS
    })
}

/// Appends Derivation Data bytes on a Derivation Parameters builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derivation_parameters_builder_set_derivation_data(
    builder: *mut kmipkit_derivation_parameters_builder_t,
    derivation_data: *const kmipkit_byte_span_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        let bytes = try_ffi!(read_required_span_bytes(
            derivation_data,
            MAX_TRANSPORT_MATERIAL_BYTES
        ));
        let secret = SecretBytes::new(bytes);
        try_ffi!(update_derivation_parameters_builder(builder, |state| {
            let next = std::mem::replace(state, DerivationParameters::new());
            *state = next.with_derivation_data(secret);
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets Salt bytes on a Derivation Parameters builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derivation_parameters_builder_set_salt(
    builder: *mut kmipkit_derivation_parameters_builder_t,
    salt: *const kmipkit_byte_span_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        let bytes = try_ffi!(read_required_span_bytes(salt, MAX_TRANSPORT_MATERIAL_BYTES));
        let secret = SecretBytes::new(bytes);
        try_ffi!(update_derivation_parameters_builder(builder, |state| {
            let next = std::mem::replace(state, DerivationParameters::new());
            *state = next.with_salt(secret);
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets the signed Iteration Count on a Derivation Parameters builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derivation_parameters_builder_set_iteration_count(
    builder: *mut kmipkit_derivation_parameters_builder_t,
    iteration_count: i32,
) -> i32 {
    ffi_entrypoint(|| {
        try_ffi!(update_derivation_parameters_builder(builder, |state| {
            let next = std::mem::replace(state, DerivationParameters::new());
            *state = next.with_iteration_count(iteration_count);
            Ok(())
        }));
        SUCCESS
    })
}

/// Appends an extension TTLV Item to a Derivation Parameters builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derivation_parameters_builder_add_extension_item(
    builder: *mut kmipkit_derivation_parameters_builder_t,
    item: *mut kmipkit_ttlv_item_t,
) -> i32 {
    ffi_entrypoint(|| {
        let item = try_ffi!(copy_required_item(item));
        try_ffi!(update_derivation_parameters_builder(builder, |state| {
            let next = std::mem::replace(state, DerivationParameters::new());
            *state = next.with_extension(item).map_err(|_| ERROR_INVALID_INPUT)?;
            Ok(())
        }));
        SUCCESS
    })
}

/// Encodes the Derivation Parameters builder into a caller-owned TTLV Structure.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derivation_parameters_builder_build(
    builder: *mut kmipkit_derivation_parameters_builder_t,
    out_structure: *mut *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_structure);
        let structure = try_ffi!(derivation_parameters_from_builder(builder));
        *out = try_ffi!(try_make_handle(
            Kind::Structure,
            HandleValue::Structure(structure),
        ));
        SUCCESS
    })
}

/// Releases a Derivation Parameters builder; null is accepted.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derivation_parameters_builder_release(
    builder: *mut kmipkit_derivation_parameters_builder_t,
) {
    ffi_entrypoint(|| release(builder, Kind::DerivationParametersBuilder));
}

struct ObjectDefaultsEntry {
    object_types: Vec<u32>,
    single_object_type: bool,
    attributes: Structure,
    group_links: Vec<UniqueIdentifier>,
}

pub(in crate::extension_registry) struct DefaultsInformationState {
    entries: Vec<ObjectDefaultsEntry>,
}

pub(in crate::extension_registry) fn defaults_information_from_builder(
    builder: *mut kmipkit_defaults_information_builder_t,
) -> FfiResult<Structure> {
    let handle = reference_handle(builder, Kind::DefaultsInformationBuilder)?;
    let HandleValue::DefaultsInformationBuilder(state) = &handle.value else {
        return Err(ERROR_INVALID_INPUT);
    };
    let guard = state.lock().map_err(|_| ERROR_INTERNAL)?;
    let mut info = DefaultsInformation::new();
    for entry in &guard.entries {
        let attrs = structure_to_attribute_set(&entry.attributes)?;
        let mut object_defaults = if entry.single_object_type && entry.object_types.len() == 1 {
            ObjectDefaults::for_object_type(entry.object_types[0], attrs)
        } else {
            ObjectDefaults::for_object_types(entry.object_types.clone(), attrs)
        };
        for link in &entry.group_links {
            object_defaults = object_defaults.with_group_link(link.clone());
        }
        info = info.with_object_defaults(object_defaults);
    }
    info.into_ttlv().map_err(|_| ERROR_INVALID_INPUT)
}

/// Creates an empty typed Defaults Information builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_defaults_information_builder_create(
    out_builder: *mut *mut kmipkit_defaults_information_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        *out = try_ffi!(try_make_handle(
            Kind::DefaultsInformationBuilder,
            HandleValue::DefaultsInformationBuilder(Mutex::new(DefaultsInformationState {
                entries: Vec::new(),
            })),
        ));
        SUCCESS
    })
}

/// Appends one Object Defaults entry to a Defaults Information builder.
///
/// # Safety
///
/// When `object_type_count > 0`, `object_types` must point to an aligned array of `u32` values.
/// When `group_link_count > 0`, `group_links` must point to an aligned array of
/// `kmipkit_unique_identifier_v1_t` values. All pointers must remain valid during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmipkit_defaults_information_builder_add_object_defaults_v1(
    builder: *mut kmipkit_defaults_information_builder_t,
    object_types: *const u32,
    object_type_count: u64,
    single_object_type: u8,
    attributes: *mut kmipkit_attribute_set_t,
    group_links: *const kmipkit_unique_identifier_v1_t,
    group_link_count: u64,
) -> i32 {
    ffi_entrypoint(|| {
        if single_object_type > 1 || object_type_count == 0 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        if object_types.is_null() || !object_types.is_aligned() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        let type_count =
            try_ffi!(usize::try_from(object_type_count).map_err(|_| ERROR_RESOURCE_LIMIT));
        if type_count > CodecLimits::DEFAULT_MAX_ELEMENTS {
            return record_ffi_error(ERROR_RESOURCE_LIMIT);
        }
        // SAFETY: caller guarantees `type_count` aligned `u32` elements for this call.
        let types = unsafe { std::slice::from_raw_parts(object_types, type_count) }.to_vec();
        let mut links = Vec::new();
        if group_link_count > 0 {
            if group_links.is_null() || !group_links.is_aligned() {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let link_count =
                try_ffi!(usize::try_from(group_link_count).map_err(|_| ERROR_RESOURCE_LIMIT));
            if link_count > CodecLimits::DEFAULT_MAX_ELEMENTS {
                return record_ffi_error(ERROR_RESOURCE_LIMIT);
            }
            // SAFETY: caller guarantees `link_count` aligned identifier entries for this call.
            let slice = unsafe { std::slice::from_raw_parts(group_links, link_count) };
            for entry in slice {
                links.push(try_ffi!(read_required_uid(entry)));
            }
        }
        let attrs = try_ffi!(attributes_structure(try_ffi!(copy_required_attributes(
            attributes
        ))));
        let handle = read_handle!(builder, DefaultsInformationBuilder);
        let HandleValue::DefaultsInformationBuilder(state) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(mut guard) = state.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        if guard.entries.len() >= CodecLimits::DEFAULT_MAX_ELEMENTS {
            return record_ffi_error(ERROR_RESOURCE_LIMIT);
        }
        guard.entries.push(ObjectDefaultsEntry {
            object_types: types,
            single_object_type: single_object_type != 0,
            attributes: attrs,
            group_links: links,
        });
        SUCCESS
    })
}

/// Encodes the Defaults Information builder into a caller-owned TTLV Structure.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_defaults_information_builder_build(
    builder: *mut kmipkit_defaults_information_builder_t,
    out_structure: *mut *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_structure);
        let structure = try_ffi!(defaults_information_from_builder(builder));
        *out = try_ffi!(try_make_handle(
            Kind::Structure,
            HandleValue::Structure(structure),
        ));
        SUCCESS
    })
}

/// Releases a Defaults Information builder; null is accepted.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_defaults_information_builder_release(
    builder: *mut kmipkit_defaults_information_builder_t,
) {
    ffi_entrypoint(|| release(builder, Kind::DefaultsInformationBuilder));
}

// ---------------------------------------------------------------------------
// Fluent Builder Parity for all remaining operations (F-01, F-02)
// ---------------------------------------------------------------------------

pub(in crate::extension_registry) struct FluentEnvelopeState {
    pub(super) ephemeral: Option<EphemeralMode>,
    pub(super) unique_batch_item_id: Option<Vec<u8>>,
    pub(super) message_extensions: Vec<client_extension::ClientRequestMessageExtension>,
    pub(super) kmip30_group_compatibility: kmipkit_protocol::Kmip30GroupCompatibility,
    pub(super) asynchronous_indicator: Option<u32>,
    pub(super) protocol_version: Option<ProtocolVersion>,
    pub(super) authentication: Option<Authentication>,
    pub(super) request_time_stamp: Option<i64>,
    pub(super) batch_order_option: Option<bool>,
    pub(super) batch_error_continuation_values: Vec<u32>,
    pub(super) client_correlation_value: Option<String>,
    pub(super) server_correlation_value: Option<String>,
    pub(super) maximum_response_size: Option<i32>,
    pub(super) attestation_capable_indicator: Option<bool>,
    pub(super) attestation_types: Vec<u32>,
}

impl Drop for FluentEnvelopeState {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(id) = &mut self.unique_batch_item_id {
            id.zeroize();
        }
        if let Some(corr) = &mut self.client_correlation_value {
            corr.zeroize();
        }
        if let Some(corr) = &mut self.server_correlation_value {
            corr.zeroize();
        }
    }
}

impl FluentEnvelopeState {
    pub(super) const fn new() -> Self {
        Self {
            ephemeral: None,
            unique_batch_item_id: None,
            message_extensions: Vec::new(),
            kmip30_group_compatibility: kmipkit_protocol::Kmip30GroupCompatibility::Standard,
            asynchronous_indicator: None,
            protocol_version: None,
            authentication: None,
            request_time_stamp: None,
            batch_order_option: None,
            batch_error_continuation_values: Vec::new(),
            client_correlation_value: None,
            server_correlation_value: None,
            maximum_response_size: None,
            attestation_capable_indicator: None,
            attestation_types: Vec::new(),
        }
    }

    pub(super) fn set_unique_batch_item_id(&mut self, bytes: Option<Vec<u8>>) {
        use zeroize::Zeroize;
        if let Some(old) = &mut self.unique_batch_item_id {
            old.zeroize();
        }
        self.unique_batch_item_id = bytes;
    }

    pub(super) fn set_client_correlation_value(&mut self, value: Option<String>) {
        use zeroize::Zeroize;
        if let Some(old) = &mut self.client_correlation_value {
            old.zeroize();
        }
        self.client_correlation_value = value;
    }

    pub(super) fn set_server_correlation_value(&mut self, value: Option<String>) {
        use zeroize::Zeroize;
        if let Some(old) = &mut self.server_correlation_value {
            old.zeroize();
        }
        self.server_correlation_value = value;
    }

    pub(super) fn apply_to_batch_item(&self, request: ClientRequest) -> FfiResult<ClientBatchItem> {
        let mut item = ClientBatchItem::new(request);
        item = item.with_kmip30_group_compatibility(self.kmip30_group_compatibility);
        if let Some(mode) = self.ephemeral {
            item = item.with_ephemeral(mode);
        }
        if let Some(id) = &self.unique_batch_item_id {
            item = item.with_unique_batch_item_id(id.clone());
        }
        for ext in &self.message_extensions {
            let cloned = ext.try_clone().map_err(|_| ERROR_RESOURCE_LIMIT)?;
            item = item.with_extension(cloned);
        }
        Ok(item)
    }

    pub(super) fn into_batch(&self, request: ClientRequest) -> FfiResult<ClientBatch> {
        let item = self.apply_to_batch_item(request)?;
        let mut batch = ClientBatch::new(item);
        if let Some(version) = self.protocol_version {
            batch = batch.with_protocol_version(version);
        }
        if let Some(auth) = &self.authentication {
            let cloned_tree = auth.with_ttlv(|view| clone_structure_view(&view))?;
            let cloned_auth =
                Authentication::try_from_ttlv(cloned_tree).map_err(|_| ERROR_INVALID_INPUT)?;
            batch = batch.with_authentication(cloned_auth);
        }
        if let Some(time_stamp) = self.request_time_stamp {
            batch = batch.with_request_time_stamp(time_stamp);
        }
        if let Some(order) = self.batch_order_option {
            batch = batch.with_batch_order_option(order);
        }
        for value in &self.batch_error_continuation_values {
            batch = batch.with_batch_error_continuation_option(*value);
        }
        if let Some(indicator) = self.asynchronous_indicator {
            batch = batch.with_asynchronous_indicator(indicator);
        }
        if let Some(corr) = &self.client_correlation_value {
            batch = batch.with_client_correlation_value(corr.clone());
        }
        if let Some(max_size) = self.maximum_response_size {
            batch = batch.with_maximum_response_size(max_size);
        }
        if let Some(corr) = &self.server_correlation_value {
            batch = batch.with_server_correlation_value(corr.clone());
        }
        if self.attestation_capable_indicator.is_some() {
            batch = batch.with_attestation_capable_indicator(self.attestation_capable_indicator);
        }
        for value in &self.attestation_types {
            batch = batch.with_attestation_type(*value);
        }
        Ok(batch)
    }

    pub(super) fn to_client_batch_builder(
        &self,
        request: ClientRequest,
    ) -> FfiResult<super::super::ClientBatchBuilder> {
        let item = self.apply_to_batch_item(request)?;
        let auth = match &self.authentication {
            Some(auth) => {
                let cloned_tree = auth.with_ttlv(|view| clone_structure_view(&view))?;
                Some(Authentication::try_from_ttlv(cloned_tree).map_err(|_| ERROR_INVALID_INPUT)?)
            }
            None => None,
        };
        let mut builder = super::super::ClientBatchBuilder::new();
        builder.items.push(item);
        builder.protocol_version = self.protocol_version;
        builder.authentication = auth;
        builder.request_time_stamp = self.request_time_stamp;
        builder.batch_order_option = self.batch_order_option;
        builder.batch_error_continuation_values = self.batch_error_continuation_values.clone();
        builder.asynchronous_indicator = self.asynchronous_indicator;
        builder.client_correlation_value = self.client_correlation_value.clone();
        builder.maximum_response_size = self.maximum_response_size;
        builder.server_correlation_value = self.server_correlation_value.clone();
        builder.attestation_capable_indicator = self.attestation_capable_indicator;
        builder.attestation_types = self.attestation_types.clone();
        Ok(builder)
    }
}

pub(in crate::extension_registry) struct FluentBuilderState {
    request: FluentSpec,
    envelope: FluentEnvelopeState,
}

enum FluentSpec {
    Activate(ActivateRequest),
    Archive(ArchiveRequest),
    Destroy(DestroyRequest),
    Recover(RecoverRequest),
    GetAttributes(GetAttributesRequest),
    GetAttributeList(GetAttributeListRequest),
    AdjustAttribute {
        uid: Option<UniqueIdentifier>,
        attr_ref: AttributeReference,
        adjustment_type: u32,
        adjustment_value: Option<Value>,
    },
    Cancel(Vec<u8>),
    Certify {
        uid: Option<UniqueIdentifier>,
        cert_req_type: Option<u32>,
        cert_req_value: Option<SecretBytes>,
        attributes: Option<Structure>,
        psm: Option<Structure>,
    },
    Check {
        uid: Option<UniqueIdentifier>,
        usage_count: Option<i64>,
        crypto_mask: Option<i32>,
        lease_time: Option<u32>,
    },
    CreateSplitKey {
        object_type: u32,
        uid: Option<UniqueIdentifier>,
        parts: i32,
        threshold: i32,
        method: u32,
        prime_field_size: Option<Vec<u8>>,
        attributes: AttributeSet,
        psm: Option<Structure>,
    },
    DelegatedLogin {
        rights: Structure,
        lease_interval: Option<u32>,
        lease_date_time: Option<i64>,
        request_count: Option<i32>,
        usage_limits: Option<Structure>,
    },
    DeriveKey {
        object_type: u32,
        uids: Vec<UniqueIdentifier>,
        id_placeholder: bool,
        method: u32,
        params: Structure,
        attributes: AttributeSet,
    },
    DiscoverVersions(Option<Vec<ProtocolVersion>>),
    Export {
        uid: Option<UniqueIdentifier>,
        key_format_type: Option<u32>,
        key_wrap_type: Option<u32>,
        key_compression_type: Option<u32>,
        kws: Option<Structure>,
    },
    Get {
        uid: Option<UniqueIdentifier>,
        key_format_type: Option<u32>,
        key_wrap_type: Option<u32>,
        key_compression_type: Option<u32>,
        kws: Option<Structure>,
    },
    GetConstraints,
    GetUsageAllocation {
        uid: Option<UniqueIdentifier>,
        usage_count: i64,
    },
    Import {
        uid: UniqueIdentifier,
        object_type: u32,
        replace_existing: Option<bool>,
        key_wrap_type: Option<u32>,
        attributes: AttributeSet,
        any_object: Structure,
    },
    Interop {
        interop_function: u32,
        interop_identifier: SecretText,
        extensions: Vec<Item>,
    },
    JoinSplitKey {
        object_type: u32,
        references: Vec<(UniqueIdentifier, Option<u32>)>,
        secret_data_type: Option<u32>,
        attributes: Option<AttributeSet>,
        psm: Option<Structure>,
    },
    Log {
        message: SecretText,
        extensions: Vec<Item>,
    },
    Login {
        lease_interval: Option<u32>,
        lease_date_time: Option<i64>,
        request_count: Option<i32>,
        usage_limits: Option<Structure>,
    },
    Logout(Structure),
    ModifyAttribute {
        uid: Option<UniqueIdentifier>,
        current_attr: Option<Item>,
        new_attr: Item,
    },
    ObtainLease(Option<UniqueIdentifier>),
    Pkcs11 {
        function: Structure,
        interface: Option<Structure>,
        correlation: Option<SecretBytes>,
        input_params: Option<Structure>,
        extensions: Vec<Item>,
    },
    Poll {
        correlation: Vec<u8>,
        original_operation: Option<u32>,
    },
    Process(Vec<u8>),
    Query {
        functions: Vec<u32>,
        object_groups: Vec<String>,
    },
    QueryAsyncRequests {
        correlation_values: Option<Vec<Vec<u8>>>,
        operations: Option<Vec<u32>>,
    },
    Recertify {
        uid: Option<UniqueIdentifier>,
        cert_req_uid: Option<UniqueIdentifier>,
        cert_req_type: Option<u32>,
        cert_req_value: Option<SecretBytes>,
        offset: Option<u32>,
        attributes: Option<Structure>,
        psm: Option<Structure>,
    },
    Register {
        object_type: u32,
        attributes: AttributeSet,
        any_object: Structure,
        psm: Option<Structure>,
        opaque_object_context: Option<OpaqueObjectContext>,
    },
    Rekey {
        uid: Option<UniqueIdentifier>,
        offset: Option<u32>,
        attributes: Option<Structure>,
        psm: Option<Structure>,
    },
    RekeyKeyPair {
        private_uid: Option<UniqueIdentifier>,
        offset: Option<u32>,
        common_attrs: Option<Structure>,
        private_attrs: Option<Structure>,
        public_attrs: Option<Structure>,
        common_psm: Option<Structure>,
        private_psm: Option<Structure>,
        public_psm: Option<Structure>,
    },
    ReProvision {
        cert_req: Option<Structure>,
        cert: Option<Structure>,
    },
    RngRetrieve(i32),
    RngSeed(SecretBytes),
    SetConstraints(Structure),
    SetDefaults(Option<Structure>),
    SetEndpointRole {
        endpoint_role: u32,
    },
    Validate {
        certs: Vec<Structure>,
        uids: Vec<UniqueIdentifier>,
        validity_date: Option<i64>,
        extensions: Vec<Item>,
    },
}

impl FluentBuilderState {
    fn new(request: FluentSpec) -> Self {
        Self {
            request,
            envelope: FluentEnvelopeState::new(),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn build_client_request(&self) -> FfiResult<ClientRequest> {
        let req = match &self.request {
            FluentSpec::Activate(request) => ClientRequest::Activate(request.clone()),
            FluentSpec::Archive(request) => ClientRequest::Archive(request.clone()),
            FluentSpec::Destroy(request) => ClientRequest::Destroy(request.clone()),
            FluentSpec::Recover(request) => ClientRequest::Recover(request.clone()),
            FluentSpec::GetAttributes(request) => ClientRequest::GetAttributes(request.clone()),
            FluentSpec::GetAttributeList(request) => {
                ClientRequest::GetAttributeList(request.clone())
            }
            FluentSpec::AdjustAttribute {
                uid,
                attr_ref,
                adjustment_type,
                adjustment_value,
            } => {
                let adj_type = kmipkit_protocol::AdjustmentType::from_raw(*adjustment_type);
                let cloned_val = adjustment_value
                    .as_ref()
                    .map(try_clone_value)
                    .transpose()
                    .map_err(model_status)?;
                let mut r =
                    AdjustAttributeRequest::new(None, attr_ref.clone(), adj_type, cloned_val);
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                ClientRequest::AdjustAttribute(r)
            }
            FluentSpec::Cancel(corr) => ClientRequest::cancel(CancelRequest::new(corr)),
            FluentSpec::Certify {
                uid,
                cert_req_type,
                cert_req_value,
                attributes,
                psm,
            } => {
                let mut r = CertifyRequest::new();
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                if let Some(t) = cert_req_type {
                    r = r.with_certificate_request_type(*t);
                }
                if let Some(v) = cert_req_value {
                    r = r.with_certificate_request_value(clone_secret_bytes(v));
                }
                if let Some(a) = attributes {
                    r = r.with_attributes(clone_structure(a)?);
                }
                if let Some(p) = psm {
                    r = r.with_protection_storage_masks(clone_structure(p)?);
                }
                ClientRequest::certify(r)
            }
            FluentSpec::Check {
                uid,
                usage_count,
                crypto_mask,
                lease_time,
            } => {
                let mut r = CheckRequest::new();
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                if let Some(c) = usage_count {
                    r = r.with_usage_limits_count(*c);
                }
                if let Some(m) = crypto_mask {
                    r = r.with_cryptographic_usage_mask(*m);
                }
                if let Some(l) = lease_time {
                    r = r.with_lease_time(*l);
                }
                ClientRequest::check(r)
            }
            FluentSpec::CreateSplitKey {
                object_type,
                uid,
                parts,
                threshold,
                method,
                prime_field_size,
                attributes,
                psm,
            } => {
                let mut r = CreateSplitKeyRequest::new(
                    ObjectType::from_raw(*object_type),
                    *parts,
                    *threshold,
                    SplitKeyMethod::from_raw(*method),
                    clone_attributes(attributes)?,
                );
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                if let Some(p) = prime_field_size {
                    r = r.with_prime_field_size(p.clone());
                }
                if let Some(p) = psm {
                    r = r.with_protection_storage_masks(clone_structure(p)?);
                }
                ClientRequest::CreateSplitKey(r)
            }
            FluentSpec::DelegatedLogin {
                rights,
                lease_interval,
                lease_date_time,
                request_count,
                usage_limits,
            } => {
                let mut r = DelegatedLoginRequest::new(clone_structure(rights)?);
                if let Some(i) = lease_interval {
                    r = r.with_lease_time_interval(*i);
                }
                if let Some(d) = lease_date_time {
                    r = r.with_lease_time_date_time(*d);
                }
                if let Some(c) = request_count {
                    r = r.with_request_count(*c);
                }
                if let Some(u) = usage_limits {
                    r = r.with_usage_limits(clone_structure(u)?);
                }
                ClientRequest::delegated_login(r)
            }
            FluentSpec::DeriveKey {
                object_type,
                uids,
                id_placeholder,
                method,
                params,
                attributes,
            } => {
                let dm = kmipkit_protocol::DerivationMethod::from_raw(*method);
                let parsed_params = derivation_params_from_structure(params)?;
                let r = if *id_placeholder {
                    DeriveKeyRequest::with_id_placeholder(
                        ObjectType::from_raw(*object_type),
                        dm,
                        parsed_params,
                        clone_attributes(attributes)?,
                    )
                } else {
                    DeriveKeyRequest::new(
                        ObjectType::from_raw(*object_type),
                        uids.clone(),
                        dm,
                        parsed_params,
                        clone_attributes(attributes)?,
                    )
                };
                ClientRequest::derive_key(r)
            }
            FluentSpec::DiscoverVersions(versions) => {
                let r = match versions {
                    None => DiscoverVersionsRequest::empty(),
                    Some(v) => DiscoverVersionsRequest::with_versions(v.clone())
                        .map_err(|_| ERROR_INVALID_INPUT)?,
                };
                ClientRequest::DiscoverVersions(r)
            }
            FluentSpec::Export {
                uid,
                key_format_type,
                key_wrap_type,
                key_compression_type,
                kws,
            } => {
                let mut r = ExportRequest::new();
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                if let Some(k) = key_format_type {
                    r = r.with_key_format_type(KeyFormatType::from_raw(*k));
                }
                if let Some(k) = key_wrap_type {
                    r = r.with_key_wrap_type(KeyWrapType::from_raw(*k));
                }
                if let Some(k) = key_compression_type {
                    r = r.with_key_compression_type(KeyCompressionType::from_raw(*k));
                }
                if let Some(k) = kws {
                    r = r.with_key_wrapping_specification(clone_structure(k)?);
                }
                ClientRequest::export(r)
            }
            FluentSpec::Get {
                uid,
                key_format_type,
                key_wrap_type,
                key_compression_type,
                kws,
            } => {
                let mut r = kmipkit_protocol::GetRequest::new();
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                if let Some(k) = key_format_type {
                    r = r.with_key_format_type(KeyFormatType::from_raw(*k));
                }
                if let Some(k) = key_wrap_type {
                    r = r.with_key_wrap_type(KeyWrapType::from_raw(*k));
                }
                if let Some(k) = key_compression_type {
                    r = r.with_key_compression_type(KeyCompressionType::from_raw(*k));
                }
                if let Some(k) = kws {
                    r = r.with_key_wrapping_specification(clone_structure(k)?);
                }
                ClientRequest::Get(r)
            }
            FluentSpec::GetConstraints => ClientRequest::get_constraints(),
            FluentSpec::GetUsageAllocation { uid, usage_count } => {
                let mut r = GetUsageAllocationRequest::new(*usage_count);
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                ClientRequest::get_usage_allocation(r)
            }
            FluentSpec::Import {
                uid,
                object_type,
                replace_existing,
                key_wrap_type,
                attributes,
                any_object,
            } => {
                let obj_item = managed_object_item_from_structure(*object_type, any_object)?;
                let mut r = ImportRequest::new(
                    uid.clone(),
                    ObjectType::from_raw(*object_type),
                    clone_attributes(attributes)?,
                    obj_item,
                );
                if let Some(v) = replace_existing {
                    r = r.with_replace_existing(*v);
                }
                if let Some(v) = key_wrap_type {
                    r = r.with_key_wrap_type(KeyWrapType::from_raw(*v));
                }
                ClientRequest::import(r)
            }
            FluentSpec::Interop {
                interop_function,
                interop_identifier,
                extensions,
            } => {
                let mut r =
                    InteropRequest::new(*interop_function, clone_secret_text(interop_identifier));
                for ext in extensions {
                    r = r.with_extension(ext.try_clone().map_err(model_status)?);
                }
                ClientRequest::interop(r)
            }
            FluentSpec::JoinSplitKey {
                object_type,
                references,
                secret_data_type,
                attributes,
                psm,
            } => {
                let refs = references
                    .iter()
                    .map(|(uid, thr)| {
                        let mut sr = SplitKeyReference::new(uid.clone());
                        if let Some(t) = thr {
                            sr = sr.with_split_key_threshold(*t);
                        }
                        sr
                    })
                    .collect();
                let mut r = JoinSplitKeyRequest::new(ObjectType::from_raw(*object_type), refs);
                if let Some(t) = secret_data_type {
                    r = r.with_secret_data_type(*t);
                }
                if let Some(a) = attributes {
                    r = r.with_attributes(clone_attributes(a)?);
                }
                if let Some(p) = psm {
                    r = r.with_protection_storage_masks(clone_structure(p)?);
                }
                ClientRequest::join_split_key(r)
            }
            FluentSpec::Log {
                message,
                extensions,
            } => {
                let mut r = LogRequest::new(clone_secret_text(message));
                for ext in extensions {
                    r = r.with_extension(ext.try_clone().map_err(model_status)?);
                }
                ClientRequest::log(r)
            }
            FluentSpec::Login {
                lease_interval,
                lease_date_time,
                request_count,
                usage_limits,
            } => {
                let mut r = LoginRequest::new();
                if let Some(i) = lease_interval {
                    r = r.with_lease_time_interval(*i);
                }
                if let Some(d) = lease_date_time {
                    r = r.with_lease_time_date_time(*d);
                }
                if let Some(c) = request_count {
                    r = r.with_request_count(*c);
                }
                if let Some(u) = usage_limits {
                    r = r.with_usage_limits(clone_structure(u)?);
                }
                ClientRequest::login(r)
            }
            FluentSpec::Logout(ticket_struct) => {
                let ticket = Ticket::try_from_ttlv(clone_structure(ticket_struct)?)
                    .map_err(|_| ERROR_INVALID_INPUT)?;
                ClientRequest::logout(LogoutRequest::new(ticket))
            }
            FluentSpec::ModifyAttribute {
                uid,
                current_attr,
                new_attr,
            } => {
                let cloned_current = current_attr
                    .as_ref()
                    .map(|c| c.try_clone().map(CurrentAttribute::new))
                    .transpose()
                    .map_err(model_status)?;
                let cloned_new = NewAttribute::new(new_attr.try_clone().map_err(model_status)?);
                let mut r = ModifyAttributeRequest::new(None, cloned_current, cloned_new);
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                ClientRequest::ModifyAttribute(r)
            }
            FluentSpec::ObtainLease(uid) => {
                let mut r = ObtainLeaseRequest::new();
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                ClientRequest::obtain_lease(r)
            }
            FluentSpec::Pkcs11 {
                function,
                interface,
                correlation,
                input_params,
                extensions,
            } => {
                let mut r = Pkcs11Request::new(clone_structure(function)?);
                if let Some(i) = interface {
                    r = r.with_interface(clone_structure(i)?);
                }
                if let Some(c) = correlation {
                    r = r.with_correlation_value(clone_secret_bytes(c));
                }
                if let Some(p) = input_params {
                    r = r.with_input_parameters(clone_structure(p)?);
                }
                for ext in extensions {
                    r = r.with_extension(ext.try_clone().map_err(model_status)?);
                }
                ClientRequest::pkcs11(r)
            }
            FluentSpec::Poll {
                correlation,
                original_operation,
            } => {
                let mut request = PollRequest::new(correlation);
                if let Some(op) = original_operation {
                    request = request.with_original_operation(*op);
                }
                ClientRequest::poll(request)
            }
            FluentSpec::Process(corr) => ClientRequest::process(ProcessRequest::new(corr)),
            FluentSpec::Query {
                functions,
                object_groups,
            } => {
                let fns: Vec<QueryFunction> = functions
                    .iter()
                    .map(|raw| QueryFunction::from_raw(*raw))
                    .collect();
                let mut r = QueryRequest::new(fns);
                if !object_groups.is_empty() {
                    r = r.with_object_groups(object_groups.iter().map(String::as_str));
                }
                ClientRequest::query(r)
            }
            FluentSpec::QueryAsyncRequests {
                correlation_values,
                operations,
            } => {
                let mut r = QueryAsyncRequestsRequest::new();
                if let Some(vals) = correlation_values {
                    r = r.with_correlation_values(vals.clone());
                }
                if let Some(ops) = operations {
                    r = r.with_operations(ops.clone());
                }
                ClientRequest::query_async_requests(r)
            }
            FluentSpec::Recertify {
                uid,
                cert_req_uid,
                cert_req_type,
                cert_req_value,
                offset,
                attributes,
                psm,
            } => {
                let mut r = RecertifyRequest::new();
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                if let Some(u) = cert_req_uid {
                    r = r.with_certificate_request_unique_identifier(u.clone());
                }
                if let Some(t) = cert_req_type {
                    r = r.with_certificate_request_type(*t);
                }
                if let Some(v) = cert_req_value {
                    r = r.with_certificate_request_value(clone_secret_bytes(v));
                }
                if let Some(o) = offset {
                    r = r.with_offset(*o);
                }
                if let Some(a) = attributes {
                    r = r.with_attributes(clone_structure(a)?);
                }
                if let Some(p) = psm {
                    r = r.with_protection_storage_masks(clone_structure(p)?);
                }
                ClientRequest::recertify(r)
            }
            FluentSpec::Register {
                object_type,
                attributes,
                any_object,
                psm,
                opaque_object_context,
            } => {
                let obj_item = managed_object_item_from_structure(*object_type, any_object)?;
                let mut r = RegisterRequest::new(
                    ObjectType::from_raw(*object_type),
                    clone_attributes(attributes)?,
                    obj_item,
                );
                if let Some(p) = psm {
                    r = r.with_protection_storage_masks(clone_structure(p)?);
                }
                if let Some(ctx) = opaque_object_context {
                    r = r.with_opaque_object_context(*ctx);
                }
                ClientRequest::register(r)
            }
            FluentSpec::Rekey {
                uid,
                offset,
                attributes,
                psm,
            } => {
                let mut r = RekeyRequest::new();
                if let Some(u) = uid {
                    r = r.with_unique_identifier(u.clone());
                }
                if let Some(o) = offset {
                    r = r.with_offset(*o);
                }
                if let Some(a) = attributes {
                    r = r.with_attributes(clone_structure(a)?);
                }
                if let Some(p) = psm {
                    r = r.with_protection_storage_masks(clone_structure(p)?);
                }
                ClientRequest::rekey(r)
            }
            FluentSpec::RekeyKeyPair {
                private_uid,
                offset,
                common_attrs,
                private_attrs,
                public_attrs,
                common_psm,
                private_psm,
                public_psm,
            } => {
                let mut r = RekeyKeyPairRequest::new();
                if let Some(u) = private_uid {
                    r = r.with_private_key_unique_identifier(u.clone());
                }
                if let Some(o) = offset {
                    r = r.with_offset(*o);
                }
                if let Some(a) = common_attrs {
                    r = r.with_common_attributes(structure_to_attribute_set(a)?);
                }
                if let Some(a) = private_attrs {
                    r = r.with_private_key_attributes(structure_to_attribute_set(a)?);
                }
                if let Some(a) = public_attrs {
                    r = r.with_public_key_attributes(structure_to_attribute_set(a)?);
                }
                if let Some(p) = common_psm {
                    r = r.with_common_protection_storage_masks(clone_structure(p)?);
                }
                if let Some(p) = private_psm {
                    r = r.with_private_protection_storage_masks(clone_structure(p)?);
                }
                if let Some(p) = public_psm {
                    r = r.with_public_protection_storage_masks(clone_structure(p)?);
                }
                ClientRequest::rekey_key_pair(r)
            }
            FluentSpec::ReProvision { cert_req, cert } => {
                let mut r = ReProvisionRequest::new();
                if let Some(c) = cert_req {
                    r = r.with_certificate_request(clone_structure(c)?);
                }
                if let Some(c) = cert {
                    r = r.with_certificate(clone_structure(c)?);
                }
                ClientRequest::ReProvision(r)
            }
            FluentSpec::RngRetrieve(len) => {
                ClientRequest::rng_retrieve(RngRetrieveRequest::new(*len))
            }
            FluentSpec::RngSeed(data) => {
                ClientRequest::rng_seed(RngSeedRequest::new(clone_secret_bytes(data)))
            }
            FluentSpec::SetConstraints(constraints) => ClientRequest::set_constraints(
                SetConstraintsRequest::new(clone_structure(constraints)?),
            ),
            FluentSpec::SetDefaults(info) => {
                let mut r = SetDefaultsRequest::new();
                if let Some(i) = info {
                    r = r.with_defaults_information(clone_structure(i)?);
                }
                ClientRequest::set_defaults(r)
            }
            FluentSpec::SetEndpointRole { endpoint_role } => ClientRequest::set_endpoint_role(
                SetEndpointRoleRequest::new(EndpointRole::from_raw(*endpoint_role)),
            ),
            FluentSpec::Validate {
                certs,
                uids,
                validity_date,
                extensions,
            } => {
                let mut r = ValidateRequest::new();
                for c in certs {
                    r = r.with_certificate(clone_structure(c)?);
                }
                for u in uids {
                    r = r.with_unique_identifier(u.clone());
                }
                if let Some(d) = validity_date {
                    r = r.with_validity_date(*d);
                }
                for ext in extensions {
                    r = r.with_extension(ext.try_clone().map_err(model_status)?);
                }
                ClientRequest::validate(r)
            }
        };
        if !req.validation_report().is_valid() {
            return Err(ERROR_INVALID_INPUT);
        }
        if let Some(version) = self.envelope.protocol_version
            && version.major() >= 3
            && !req
                .validation_report_for_version_with_group_compatibility(
                    version,
                    self.envelope.kmip30_group_compatibility,
                )
                .is_valid()
        {
            return Err(ERROR_INVALID_INPUT);
        }
        Ok(req)
    }
}

fn make_fluent_builder(spec: FluentSpec) -> FfiResult<*mut kmipkit_fluent_builder_t> {
    try_make_handle(
        Kind::FluentBuilder,
        HandleValue::FluentBuilder(Mutex::new(Some(FluentBuilderState::new(spec)))),
    )
}

fn update_fluent_builder<R>(
    builder: *mut kmipkit_fluent_builder_t,
    f: impl FnOnce(&mut FluentBuilderState) -> FfiResult<R>,
) -> FfiResult<R> {
    let handle = reference_handle(builder, Kind::FluentBuilder)?;
    let HandleValue::FluentBuilder(state) = &handle.value else {
        return Err(ERROR_INVALID_INPUT);
    };
    let Ok(mut guard) = state.lock() else {
        return Err(ERROR_INTERNAL);
    };
    let Some(inner) = guard.as_mut() else {
        return Err(ERROR_INVALID_INPUT);
    };
    f(inner)
}

pub(super) fn envelope_set_authentication(
    envelope: &mut FluentEnvelopeState,
    authentication: *mut kmipkit_authentication_t,
) -> FfiResult<()> {
    if authentication.is_null() {
        envelope.authentication = None;
        return Ok(());
    }
    let handle = reference_handle(authentication, Kind::Authentication)?;
    let HandleValue::Authentication(auth) = &handle.value else {
        return Err(ERROR_INVALID_INPUT);
    };
    let cloned_tree = auth.with_ttlv(|view| clone_structure_view(&view))?;
    let cloned_auth =
        Authentication::try_from_ttlv(cloned_tree).map_err(|_| ERROR_INVALID_INPUT)?;
    envelope.authentication = Some(cloned_auth);
    Ok(())
}

pub(super) fn envelope_add_message_extension(
    envelope: &mut FluentEnvelopeState,
    extension: *mut kmipkit_client_request_message_extension_t,
) -> FfiResult<()> {
    let handle = reference_handle(extension, Kind::MessageExtension)?;
    let HandleValue::MessageExtension(ext) = &handle.value else {
        return Err(ERROR_INVALID_INPUT);
    };
    if envelope.message_extensions.len() >= CodecLimits::DEFAULT_MAX_ELEMENTS {
        return Err(ERROR_RESOURCE_LIMIT);
    }
    let cloned = ext.try_clone().map_err(|_| ERROR_RESOURCE_LIMIT)?;
    envelope.message_extensions.push(cloned);
    Ok(())
}

/// Sets the Request Header Asynchronous Indicator on a fluent parity builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_asynchronous_indicator(
    builder: *mut kmipkit_fluent_builder_t,
    indicator: u32,
) -> i32 {
    ffi_entrypoint(|| {
        let indicator = try_ffi!(validate_asynchronous_indicator(indicator));
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.asynchronous_indicator = Some(indicator);
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets the Batch Item Ephemeral enumeration on a fluent parity builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_ephemeral_v1(
    builder: *mut kmipkit_fluent_builder_t,
    mode: u32,
) -> i32 {
    ffi_entrypoint(|| {
        let Some(mode) = EphemeralMode::from_u32(mode) else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.ephemeral = Some(mode);
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets or clears (with null) the Batch Item Unique Batch Item ID bytes.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_unique_batch_item_id_v1(
    builder: *mut kmipkit_fluent_builder_t,
    id: *const kmipkit_byte_span_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        let bytes = try_ffi!(read_span_bytes(id, MAX_FFI_INPUT_BYTES));
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.set_unique_batch_item_id(bytes);
            Ok(())
        }));
        SUCCESS
    })
}

/// Appends one Batch Item Message Extension to a fluent parity builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_add_message_extension_v1(
    builder: *mut kmipkit_fluent_builder_t,
    extension: *mut kmipkit_client_request_message_extension_t,
) -> i32 {
    ffi_entrypoint(|| {
        try_ffi!(update_fluent_builder(builder, |state| {
            envelope_add_message_extension(&mut state.envelope, extension)
        }));
        SUCCESS
    })
}

/// Sets the Request Header Protocol Version on a fluent parity builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_protocol_version_v1(
    builder: *mut kmipkit_fluent_builder_t,
    major: i32,
    minor: i32,
) -> i32 {
    ffi_entrypoint(|| {
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.protocol_version = Some(ProtocolVersion::from_raw(major, minor));
            Ok(())
        }));
        SUCCESS
    })
}

/// Explicitly enables or disables legacy KMIP 2.x `Object Group` compatibility
/// when validating/building KMIP 3.0 group structures on a fluent parity builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_allow_legacy_object_groups_v1(
    builder: *mut kmipkit_fluent_builder_t,
    allow: u8,
) -> i32 {
    ffi_entrypoint(|| {
        if allow > 1 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        let compatibility = if allow == 1 {
            kmipkit_protocol::Kmip30GroupCompatibility::AllowLegacyObjectGroup
        } else {
            kmipkit_protocol::Kmip30GroupCompatibility::Standard
        };
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.kmip30_group_compatibility = compatibility;
            Ok(())
        }));
        SUCCESS
    })
}

/// Returns a replacement batch item with explicit KMIP 3.0 legacy `Object Group`
/// compatibility settings, consuming `item` only on success.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_client_batch_item_with_kmip30_group_compatibility_v1(
    item: *mut kmipkit_client_batch_item_t,
    allow_legacy_object_groups: u8,
    out_item: *mut *mut kmipkit_client_batch_item_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = out_slot!(out_item);
        if allow_legacy_object_groups > 1 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        let compatibility = if allow_legacy_object_groups == 1 {
            kmipkit_protocol::Kmip30GroupCompatibility::AllowLegacyObjectGroup
        } else {
            kmipkit_protocol::Kmip30GroupCompatibility::Standard
        };
        let item_handle = read_handle!(item, BatchItem);
        if !matches!(&item_handle.value, HandleValue::BatchItem(_)) {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        drop(item_handle);
        let item = try_ffi!(consume_owner(item, Kind::BatchItem));
        let item = try_ffi!(unwrap_payload(item));
        let HandleValue::BatchItem(item) = item else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        *out = try_ffi!(try_make_handle(
            Kind::BatchItem,
            HandleValue::BatchItem(Box::new(
                item.with_kmip30_group_compatibility(compatibility)
            )),
        ));
        SUCCESS
    })
}

/// Validates a batch item for the specified KMIP protocol version using its
/// configured KMIP 3.0 group compatibility mode.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_client_batch_item_validation_report_for_version_v1(
    item: *mut kmipkit_client_batch_item_t,
    major: i32,
    minor: i32,
    out_report: *mut *mut kmipkit_validation_report_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = out_slot!(out_report);
        let item_handle = read_handle!(item, BatchItem);
        let HandleValue::BatchItem(item) = &item_handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let version = ProtocolVersion::from_raw(major, minor);
        let report = item
            .request()
            .validation_report_for_version_with_group_compatibility(
                version,
                item.kmip30_group_compatibility(),
            );
        *out = try_ffi!(try_make_handle(
            Kind::ValidationReport,
            HandleValue::ValidationReport(ValidationReportSnapshot::from_report(&report)),
        ));
        SUCCESS
    })
}

/// Copies or clears (with null) the Request Header Authentication on a fluent parity builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_authentication_v1(
    builder: *mut kmipkit_fluent_builder_t,
    authentication: *mut kmipkit_authentication_t,
) -> i32 {
    ffi_entrypoint(|| {
        try_ffi!(update_fluent_builder(builder, |state| {
            envelope_set_authentication(&mut state.envelope, authentication)
        }));
        SUCCESS
    })
}

/// Sets the Request Header Time Stamp in microseconds since the Unix epoch.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_request_time_stamp_v1(
    builder: *mut kmipkit_fluent_builder_t,
    time_stamp: i64,
) -> i32 {
    ffi_entrypoint(|| {
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.request_time_stamp = Some(time_stamp);
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets the Request Header Batch Order Option Boolean (`0` or `1`).
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_batch_order_option_v1(
    builder: *mut kmipkit_fluent_builder_t,
    enabled: u8,
) -> i32 {
    ffi_entrypoint(|| {
        if enabled > 1 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.batch_order_option = Some(enabled != 0);
            Ok(())
        }));
        SUCCESS
    })
}

/// Appends one Request Header Batch Error Continuation Option enumeration.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_add_batch_error_continuation_option_v1(
    builder: *mut kmipkit_fluent_builder_t,
    value: u32,
) -> i32 {
    ffi_entrypoint(|| {
        try_ffi!(update_fluent_builder(builder, |state| {
            if state.envelope.batch_error_continuation_values.len()
                >= CodecLimits::DEFAULT_MAX_ELEMENTS
            {
                return Err(ERROR_RESOURCE_LIMIT);
            }
            state.envelope.batch_error_continuation_values.push(value);
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets or clears (with null) the Request Header Client Correlation Value (UTF-8).
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_client_correlation_value_v1(
    builder: *mut kmipkit_fluent_builder_t,
    value: *const kmipkit_byte_span_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        let value = if value.is_null() {
            None
        } else {
            Some(try_ffi!(read_required_span_text(value)))
        };
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.set_client_correlation_value(value);
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets or clears (with null) the Request Header Server Correlation Value (UTF-8).
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_server_correlation_value_v1(
    builder: *mut kmipkit_fluent_builder_t,
    value: *const kmipkit_byte_span_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        let value = if value.is_null() {
            None
        } else {
            Some(try_ffi!(read_required_span_text(value)))
        };
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.set_server_correlation_value(value);
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets the Request Header Maximum Response Size.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_maximum_response_size_v1(
    builder: *mut kmipkit_fluent_builder_t,
    value: i32,
) -> i32 {
    ffi_entrypoint(|| {
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.maximum_response_size = Some(value);
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets the Request Header Attestation Capable Indicator Boolean (`0` or `1`).
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_attestation_capable_indicator_v1(
    builder: *mut kmipkit_fluent_builder_t,
    enabled: u8,
) -> i32 {
    ffi_entrypoint(|| {
        if enabled > 1 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        try_ffi!(update_fluent_builder(builder, |state| {
            state.envelope.attestation_capable_indicator = Some(enabled != 0);
            Ok(())
        }));
        SUCCESS
    })
}

/// Appends one Request Header Attestation Type enumeration.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_add_attestation_type_v1(
    builder: *mut kmipkit_fluent_builder_t,
    value: u32,
) -> i32 {
    ffi_entrypoint(|| {
        try_ffi!(update_fluent_builder(builder, |state| {
            if state.envelope.attestation_types.len() >= CodecLimits::DEFAULT_MAX_ELEMENTS {
                return Err(ERROR_RESOURCE_LIMIT);
            }
            state.envelope.attestation_types.push(value);
            Ok(())
        }));
        SUCCESS
    })
}

/// Appends one extension item to a fluent `Pkcs11`, `Validate`, `Interop`, or `Log` builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_add_extension_v1(
    builder: *mut kmipkit_fluent_builder_t,
    extension: *mut kmipkit_ttlv_item_t,
) -> i32 {
    ffi_entrypoint(|| {
        let ext = try_ffi!(copy_required_item(extension));
        try_ffi!(update_fluent_builder(builder, |state| {
            match &mut state.request {
                FluentSpec::Interop { extensions, .. }
                | FluentSpec::Log { extensions, .. }
                | FluentSpec::Pkcs11 { extensions, .. }
                | FluentSpec::Validate { extensions, .. } => {
                    extensions.push(ext);
                    Ok(())
                }
                _ => Err(ERROR_INVALID_INPUT),
            }
        }));
        SUCCESS
    })
}

struct FluentFieldBudget {
    remaining_fields: usize,
    remaining_bytes: u64,
}

impl FluentFieldBudget {
    fn new() -> Self {
        Self {
            remaining_fields: CodecLimits::DEFAULT_MAX_ELEMENTS,
            remaining_bytes: MAX_FFI_INPUT_BYTES,
        }
    }

    fn bytes(&mut self, span: kmipkit_byte_span_v1_t) -> FfiResult<&[u8]> {
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(span.length)
            .ok_or(ERROR_RESOURCE_LIMIT)?;
        input_span(span.data, span.length, span.length)
    }

    fn text(&mut self, span: kmipkit_byte_span_v1_t) -> FfiResult<String> {
        std::str::from_utf8(self.bytes(span)?)
            .map(str::to_owned)
            .map_err(|_| ERROR_INVALID_INPUT)
    }
}

fn build_fluent_fields(
    fields: *const crate::kmipkit_fluent_field_v1_t,
    count: u64,
    depth: usize,
    budget: &mut FluentFieldBudget,
) -> FfiResult<Structure> {
    let mut result = Structure::new();
    if count == 0 {
        return Ok(result);
    }
    if depth >= CodecLimits::DEFAULT_MAX_STRUCTURE_DEPTH {
        return Err(ERROR_RESOURCE_LIMIT);
    }
    let count = usize::try_from(count).map_err(|_| ERROR_RESOURCE_LIMIT)?;
    budget.remaining_fields = budget
        .remaining_fields
        .checked_sub(count)
        .ok_or(ERROR_RESOURCE_LIMIT)?;
    if fields.is_null() || !fields.is_aligned() {
        return Err(ERROR_INVALID_INPUT);
    }
    // SAFETY: a nonempty array supplied to the C API is readable for the call.
    for field in unsafe { std::slice::from_raw_parts(fields, count) } {
        result
            .try_push(fluent_field_item(field, depth, budget)?)
            .map_err(model_status)?;
    }
    Ok(result)
}

fn fluent_field_value(
    field: &crate::kmipkit_fluent_field_v1_t,
    depth: usize,
    budget: &mut FluentFieldBudget,
) -> FfiResult<Value> {
    Ok(match field.item_type {
        0x01 => Value::structure(build_fluent_fields(
            field.children,
            field.child_count,
            depth + 1,
            budget,
        )?),
        0x02 => Value::integer(i32::try_from(field.number).map_err(|_| ERROR_INVALID_INPUT)?),
        0x03 => Value::long_integer(field.number),
        0x04 => Value::big_integer(budget.bytes(field.bytes)?.to_vec()),
        0x05 => Value::enumeration(u32::try_from(field.number).map_err(|_| ERROR_INVALID_INPUT)?),
        0x06 => Value::boolean(match field.number {
            0 => false,
            1 => true,
            _ => return Err(ERROR_INVALID_INPUT),
        }),
        0x07 => Value::text_string(budget.text(field.bytes)?),
        0x08 => Value::byte_string(budget.bytes(field.bytes)?.to_vec()),
        0x09 => Value::date_time(field.number),
        0x0A => Value::interval(u32::try_from(field.number).map_err(|_| ERROR_INVALID_INPUT)?),
        0x0B => Value::date_time_extended(field.number),
        0x0C => Value::identifier(budget.text(field.bytes)?),
        0x0D => Value::reference(budget.text(field.bytes)?),
        0x0E => Value::name_reference(budget.text(field.bytes)?),
        _ => return Err(ERROR_INVALID_INPUT),
    })
}

fn fluent_field_item(
    field: &crate::kmipkit_fluent_field_v1_t,
    depth: usize,
    budget: &mut FluentFieldBudget,
) -> FfiResult<Item> {
    let tag = RawTag::new(field.tag)
        .and_then(|raw| raw.try_checked())
        .map_err(model_status)?;
    Item::new(tag, fluent_field_value(field, depth, budget)?).map_err(model_status)
}

/// Copies an ordered list of native fields into a Structure accepted by a request builder.
///
/// # Safety
///
/// The field records, child arrays and spans must remain aligned and readable
/// during the call. The output must be a valid writable handle slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmipkit_fluent_structure_from_fields_v1(
    fields: *const crate::kmipkit_fluent_field_v1_t,
    count: u64,
    out_structure: *mut *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_structure);
        let structure = try_ffi!(build_fluent_fields(
            fields,
            count,
            0,
            &mut FluentFieldBudget::new()
        ));
        *out = try_ffi!(try_make_handle(
            Kind::Structure,
            HandleValue::Structure(structure)
        ));
        SUCCESS
    })
}

/// Creates a named field for an attribute or managed object from a native field record.
///
/// # Safety
///
/// The field records, child arrays and spans must remain aligned and readable
/// during the call. The output must be a valid writable handle slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmipkit_fluent_item_from_field_v1(
    field: *const crate::kmipkit_fluent_field_v1_t,
    out_item: *mut *mut kmipkit_ttlv_item_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_item);
        if field.is_null() || !field.is_aligned() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        // SAFETY: the caller keeps the field and its inputs readable during this call.
        let field = unsafe { &*field };
        let item = try_ffi!(fluent_field_item(field, 0, &mut FluentFieldBudget::new()));
        *out = try_ffi!(try_make_handle(Kind::Item, HandleValue::Item(item)));
        SUCCESS
    })
}

/// Copies a native scalar or list of child fields to a value for an attribute builder.
///
/// # Safety
///
/// The field records, child arrays and spans must remain aligned and readable
/// during the call. The output must be a valid writable handle slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmipkit_fluent_value_from_field_v1(
    field: *const crate::kmipkit_fluent_field_v1_t,
    out_value: *mut *mut kmipkit_ttlv_value_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_value);
        if field.is_null() || !field.is_aligned() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        // SAFETY: the caller keeps the field and its inputs readable during this call.
        let field = unsafe { &*field };
        let value = try_ffi!(fluent_field_value(field, 0, &mut FluentFieldBudget::new()));
        *out = try_ffi!(try_make_handle(Kind::Value, HandleValue::Value(value)));
        SUCCESS
    })
}

/// Adds one standard attribute from native fields without an intermediate TTLV handle.
///
/// # Safety
///
/// The field records, child arrays and spans must remain aligned and readable
/// during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmipkit_attribute_set_builder_add_field_v1(
    builder: *mut kmipkit_attribute_set_builder_t,
    field: *const crate::kmipkit_fluent_field_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        if field.is_null() || !field.is_aligned() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        // SAFETY: the caller keeps the field and its inputs readable during this call.
        let item = try_ffi!(fluent_field_item(
            unsafe { &*field },
            0,
            &mut FluentFieldBudget::new()
        ));
        let handle = read_handle!(builder, AttributeSetBuilder);
        let HandleValue::AttributeSetBuilder(items) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let Ok(mut items) = items.lock() else {
            return record_ffi_error(ERROR_INTERNAL);
        };
        if items.len() >= CodecLimits::DEFAULT_MAX_ELEMENTS {
            return record_ffi_error(ERROR_RESOURCE_LIMIT);
        }
        try_ffi!(items.try_reserve(1).map_err(|_| ERROR_RESOURCE_LIMIT));
        items.push(item);
        SUCCESS
    })
}

fn push_field(target: &mut Structure, tag: KmipTag, value: Value) -> FfiResult<()> {
    let item = Item::new(Tag::from(tag), value).map_err(model_status)?;
    target.try_push(item).map_err(model_status)
}

fn attributes_structure(attributes: AttributeSet) -> FfiResult<Structure> {
    let mut result = Structure::new();
    for item in attributes.into_items() {
        result.try_push(item).map_err(model_status)?;
    }
    Ok(result)
}

/// Sets a whole attribute set. Scope 0 is the operation's Attributes, and scopes
/// 1, 2 and 3 are the common, private and public attributes of Re-key Key Pair.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_attribute_set_v1(
    builder: *mut kmipkit_fluent_builder_t,
    scope: u32,
    attributes: *mut kmipkit_attribute_set_t,
) -> i32 {
    ffi_entrypoint(|| {
        let attributes = try_ffi!(copy_opt_attributes(attributes));
        try_ffi!(update_fluent_builder(builder, |state| {
            match (scope, &mut state.request) {
                (
                    0,
                    FluentSpec::CreateSplitKey {
                        attributes: target, ..
                    }
                    | FluentSpec::DeriveKey {
                        attributes: target, ..
                    }
                    | FluentSpec::Import {
                        attributes: target, ..
                    }
                    | FluentSpec::Register {
                        attributes: target, ..
                    },
                ) => {
                    *target = attributes.ok_or(ERROR_INVALID_INPUT)?;
                }
                (
                    0,
                    FluentSpec::JoinSplitKey {
                        attributes: target, ..
                    },
                ) => *target = attributes,
                (
                    0,
                    FluentSpec::Certify {
                        attributes: target, ..
                    }
                    | FluentSpec::Recertify {
                        attributes: target, ..
                    }
                    | FluentSpec::Rekey {
                        attributes: target, ..
                    },
                )
                | (
                    1,
                    FluentSpec::RekeyKeyPair {
                        common_attrs: target,
                        ..
                    },
                )
                | (
                    2,
                    FluentSpec::RekeyKeyPair {
                        private_attrs: target,
                        ..
                    },
                )
                | (
                    3,
                    FluentSpec::RekeyKeyPair {
                        public_attrs: target,
                        ..
                    },
                ) => {
                    *target = attributes.map(attributes_structure).transpose()?;
                }
                _ => return Err(ERROR_INVALID_INPUT),
            }
            Ok(())
        }));
        SUCCESS
    })
}

pub(super) fn masks_from_builder(
    builder: *mut kmipkit_protection_storage_masks_builder_t,
) -> FfiResult<Structure> {
    let handle = reference_handle(builder, Kind::ProtectionStorageMasksBuilder)?;
    let HandleValue::ProtectionStorageMasksBuilder(state) = &handle.value else {
        return Err(ERROR_INVALID_INPUT);
    };
    let guard = state.lock().map_err(|_| ERROR_INTERNAL)?;
    guard.clone().into_ttlv().map_err(|_| ERROR_INVALID_INPUT)
}

/// Sets protection storage masks on an operation or on one scope of Re-key Key Pair.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_protection_storage_masks_v1(
    builder: *mut kmipkit_fluent_builder_t,
    scope: u32,
    masks: *mut kmipkit_protection_storage_masks_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let masks = if masks.is_null() {
            None
        } else {
            Some(try_ffi!(masks_from_builder(masks)))
        };
        try_ffi!(update_fluent_builder(builder, |state| {
            let target = match (scope, &mut state.request) {
                (
                    0,
                    FluentSpec::Certify { psm, .. }
                    | FluentSpec::CreateSplitKey { psm, .. }
                    | FluentSpec::JoinSplitKey { psm, .. }
                    | FluentSpec::Recertify { psm, .. }
                    | FluentSpec::Register { psm, .. }
                    | FluentSpec::Rekey { psm, .. },
                ) => psm,
                (1, FluentSpec::RekeyKeyPair { common_psm, .. }) => common_psm,
                (2, FluentSpec::RekeyKeyPair { private_psm, .. }) => private_psm,
                (3, FluentSpec::RekeyKeyPair { public_psm, .. }) => public_psm,
                _ => return Err(ERROR_INVALID_INPUT),
            };
            *target = masks;
            Ok(())
        }));
        SUCCESS
    })
}

/// Creates Logout directly from the two fields of a KMIP Ticket.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_logout_builder_create_with_ticket_v1(
    ticket_type: u32,
    ticket_value: *const kmipkit_byte_span_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let value = try_ffi!(read_required_span_bytes(
            ticket_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ));
        let ticket = try_ffi!(
            Ticket::new(
                kmipkit_protocol::TicketType::from_raw(ticket_type),
                SecretBytes::new(value),
            )
            .map_err(|_| ERROR_INVALID_INPUT)
        );
        *out = try_ffi!(make_fluent_builder(FluentSpec::Logout(ticket.into_ttlv())));
        SUCCESS
    })
}

/// Sets both counters and the unit for the optional Usage Limits of Login or Delegated Login.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_set_usage_limits_v1(
    builder: *mut kmipkit_fluent_builder_t,
    total: i64,
    count: i64,
    unit: u32,
) -> i32 {
    ffi_entrypoint(|| {
        let mut structure = Structure::new();
        try_ffi!(push_field(
            &mut structure,
            KmipTag::UsageLimitsTotal,
            Value::long_integer(total)
        ));
        try_ffi!(push_field(
            &mut structure,
            KmipTag::UsageLimitsCount,
            Value::long_integer(count)
        ));
        try_ffi!(push_field(
            &mut structure,
            KmipTag::UsageLimitsUnit,
            Value::enumeration(unit)
        ));
        try_ffi!(update_fluent_builder(builder, |state| {
            match &mut state.request {
                FluentSpec::Login { usage_limits, .. }
                | FluentSpec::DelegatedLogin { usage_limits, .. } => {
                    *usage_limits = Some(structure);
                    Ok(())
                }
                _ => Err(ERROR_INVALID_INPUT),
            }
        }));
        SUCCESS
    })
}

/// Adds a certificate to a Validate request using its type and encoded value.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_validate_builder_add_certificate_v1(
    builder: *mut kmipkit_fluent_builder_t,
    certificate_type: u32,
    certificate_value: *const kmipkit_byte_span_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        let mut certificate = Structure::new();
        let bytes = try_ffi!(read_required_span_bytes(
            certificate_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ));
        try_ffi!(push_field(
            &mut certificate,
            KmipTag::CertificateType,
            Value::enumeration(certificate_type)
        ));
        try_ffi!(push_field(
            &mut certificate,
            KmipTag::CertificateValue,
            Value::byte_string(bytes)
        ));
        try_ffi!(update_fluent_builder(builder, |state| {
            let FluentSpec::Validate { certs, .. } = &mut state.request else {
                return Err(ERROR_INVALID_INPUT);
            };
            if certs.len() >= CodecLimits::DEFAULT_MAX_ELEMENTS {
                return Err(ERROR_RESOURCE_LIMIT);
            }
            certs.try_reserve(1).map_err(|_| ERROR_RESOURCE_LIMIT)?;
            certs.push(certificate);
            Ok(())
        }));
        SUCCESS
    })
}

/// Validates a fluent parity builder locally without transport.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_validate(builder: *mut kmipkit_fluent_builder_t) -> i32 {
    ffi_entrypoint(|| {
        try_ffi!(update_fluent_builder(builder, |state| {
            state.build_client_request().map(|_| ())
        }));
        SUCCESS
    })
}

/// Converts a fluent parity builder into a caller-owned `kmipkit_client_batch_item_t`.
/// Request header options stay out of the batch item and apply in `build_batch_v1` / `execute_*`.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_build_batch_item(
    builder: *mut kmipkit_fluent_builder_t,
    out_item: *mut *mut kmipkit_client_batch_item_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_item);
        let item = try_ffi!(update_fluent_builder(builder, |state| {
            let request = state.build_client_request()?;
            state.envelope.apply_to_batch_item(request)
        }));
        *out = try_ffi!(try_make_handle(
            Kind::BatchItem,
            HandleValue::BatchItem(Box::new(item)),
        ));
        SUCCESS
    })
}

/// Converts a fluent parity builder into a caller-owned `kmipkit_client_batch_t`
/// carrying both batch-item and request-header options.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_build_batch_v1(
    builder: *mut kmipkit_fluent_builder_t,
    out_batch: *mut *mut kmipkit_client_batch_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_batch);
        let batch_builder = try_ffi!(update_fluent_builder(builder, |state| {
            let request = state.build_client_request()?;
            state.envelope.to_client_batch_builder(request)
        }));
        *out = try_ffi!(try_make_handle(
            Kind::ClientBatch,
            HandleValue::ClientBatch(Arc::new(Mutex::new(Some(batch_builder)))),
        ));
        SUCCESS
    })
}

/// Executes one fluent parity builder through the client synchronously.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_execute_v1(
    builder: *mut kmipkit_fluent_builder_t,
    client: *mut kmipkit_client_t,
    limits: *mut kmipkit_codec_limits_t,
    out_response: *mut *mut kmipkit_client_batch_response_t,
) -> i32 {
    ffi_entrypoint(|| {
        let _out = parity_out_slot!(out_response);
        let batch = try_ffi!(update_fluent_builder(builder, |state| {
            let request = state.build_client_request()?;
            state.envelope.into_batch(request)
        }));
        fluent::execute_fluent_batch(
            client,
            batch,
            limits,
            &RequestOptions::default(),
            out_response,
        )
    })
}

/// Executes one fluent parity builder with caller-selected request options.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_execute_with_options_v1(
    builder: *mut kmipkit_fluent_builder_t,
    client: *mut kmipkit_client_t,
    limits: *mut kmipkit_codec_limits_t,
    options: *const kmipkit_request_options_v1_t,
    out_response: *mut *mut kmipkit_client_batch_response_t,
) -> i32 {
    ffi_entrypoint(|| {
        let _out = parity_out_slot!(out_response);
        let options = try_ffi!(options_input(options));
        let batch = try_ffi!(update_fluent_builder(builder, |state| {
            let request = state.build_client_request()?;
            state.envelope.into_batch(request)
        }));
        fluent::execute_fluent_batch(client, batch, limits, &options, out_response)
    })
}

/// Releases a fluent parity builder; null is accepted.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_fluent_builder_release(builder: *mut kmipkit_fluent_builder_t) {
    ffi_entrypoint(|| release(builder, Kind::FluentBuilder));
}

#[unsafe(no_mangle)]
///
/// # Safety
/// Every non-null pointer must be aligned and valid for the reads or writes
/// performed by this function for the duration of the call.
pub unsafe extern "C" fn kmipkit_adjust_attribute_builder_create(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    attribute_reference: *const kmipkit_attribute_reference_v1_t,
    adjustment_type: u32,
    adjustment_value: *mut kmipkit_ttlv_value_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        if attribute_reference.is_null() || !attribute_reference.is_aligned() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        // SAFETY: aligned non-null v1 attribute reference record.
        let attr_ref_in = unsafe { &*attribute_reference };
        let attr_ref = if attr_ref_in.kind == crate::KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG {
            AttributeReference::tag(attr_ref_in.tag_value)
        } else if attr_ref_in.kind == crate::KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME {
            let vendor = try_ffi!(input_span(
                attr_ref_in.vendor_identification_data,
                attr_ref_in.vendor_identification_length,
                MAX_TRANSPORT_MATERIAL_BYTES
            ));
            let name = try_ffi!(input_span(
                attr_ref_in.attribute_name_data,
                attr_ref_in.attribute_name_length,
                MAX_TRANSPORT_MATERIAL_BYTES
            ));
            let v_str = try_ffi!(std::str::from_utf8(vendor).map_err(|_| ERROR_INVALID_INPUT));
            let n_str = try_ffi!(std::str::from_utf8(name).map_err(|_| ERROR_INVALID_INPUT));
            AttributeReference::name(v_str, n_str)
        } else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let adj_val = if adjustment_value.is_null() {
            None
        } else {
            let h = read_handle!(adjustment_value, Value);
            let HandleValue::Value(v) = &h.value else {
                return record_ffi_error(ERROR_INVALID_INPUT);
            };
            Some(try_ffi!(try_clone_value(v).map_err(model_status)))
        };
        *out = try_ffi!(make_fluent_builder(FluentSpec::AdjustAttribute {
            uid,
            attr_ref,
            adjustment_type,
            adjustment_value: adj_val,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_cancel_builder_create(
    correlation_value: *const kmipkit_byte_span_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let bytes = try_ffi!(read_required_span_bytes(
            correlation_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Cancel(bytes)));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_certify_builder_create(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    has_certificate_request_type: u8,
    certificate_request_type: u32,
    certificate_request_value: *const kmipkit_byte_span_v1_t,
    attributes: *mut kmipkit_ttlv_structure_t,
    protection_storage_masks: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        let cert_req_value = try_ffi!(read_span_bytes(
            certificate_request_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ))
        .map(SecretBytes::new);
        let attributes = try_ffi!(copy_opt_structure(attributes));
        let psm = try_ffi!(copy_opt_structure(protection_storage_masks));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Certify {
            uid,
            cert_req_type: (has_certificate_request_type != 0).then_some(certificate_request_type),
            cert_req_value,
            attributes,
            psm,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_check_builder_create(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    has_usage_limits_count: u8,
    usage_limits_count: i64,
    has_cryptographic_usage_mask: u8,
    cryptographic_usage_mask: i32,
    has_lease_time: u8,
    lease_time: u32,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Check {
            uid,
            usage_count: (has_usage_limits_count != 0).then_some(usage_limits_count),
            crypto_mask: (has_cryptographic_usage_mask != 0).then_some(cryptographic_usage_mask),
            lease_time: (has_lease_time != 0).then_some(lease_time),
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_create_split_key_builder_create(
    object_type: u32,
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    split_key_parts: i32,
    split_key_threshold: i32,
    split_key_method: u32,
    prime_field_size: *const kmipkit_byte_span_v1_t,
    attributes: *mut kmipkit_attribute_set_t,
    protection_storage_masks: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        let prime = try_ffi!(read_span_bytes(
            prime_field_size,
            MAX_TRANSPORT_MATERIAL_BYTES
        ));
        let attrs = try_ffi!(copy_required_attributes(attributes));
        let psm = try_ffi!(copy_opt_structure(protection_storage_masks));
        *out = try_ffi!(make_fluent_builder(FluentSpec::CreateSplitKey {
            object_type,
            uid,
            parts: split_key_parts,
            threshold: split_key_threshold,
            method: split_key_method,
            prime_field_size: prime,
            attributes: attrs,
            psm,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_delegated_login_builder_create(
    rights: *mut kmipkit_ttlv_structure_t,
    has_lease_time_interval: u8,
    lease_time_interval: u32,
    has_lease_time_date_time: u8,
    lease_time_date_time: i64,
    has_request_count: u8,
    request_count: i32,
    usage_limits: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let rights = try_ffi!(copy_opt_structure(rights)).unwrap_or_default();
        let usage_limits = try_ffi!(copy_opt_structure(usage_limits));
        *out = try_ffi!(make_fluent_builder(FluentSpec::DelegatedLogin {
            rights,
            lease_interval: (has_lease_time_interval != 0).then_some(lease_time_interval),
            lease_date_time: (has_lease_time_date_time != 0).then_some(lease_time_date_time),
            request_count: (has_request_count != 0).then_some(request_count),
            usage_limits,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
///
/// # Safety
/// Every non-null pointer must be aligned and valid for the reads or writes
/// performed by this function for the duration of the call.
pub unsafe extern "C" fn kmipkit_derive_key_builder_create(
    object_type: u32,
    unique_identifiers: *const kmipkit_unique_identifier_v1_t,
    unique_identifier_count: u64,
    derivation_method: u32,
    derivation_parameters: *mut kmipkit_ttlv_structure_t,
    attributes: *mut kmipkit_attribute_set_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let mut uids = Vec::new();
        if unique_identifier_count > 0 {
            if unique_identifiers.is_null() || !unique_identifiers.is_aligned() {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let count = try_ffi!(
                usize::try_from(unique_identifier_count).map_err(|_| ERROR_RESOURCE_LIMIT)
            );
            // SAFETY: caller provides `count` aligned `kmipkit_unique_identifier_v1_t` entries.
            let slice = unsafe { std::slice::from_raw_parts(unique_identifiers, count) };
            for entry in slice {
                uids.push(try_ffi!(read_required_uid(entry)));
            }
        }
        let params = try_ffi!(copy_required_structure(derivation_parameters));
        let attributes = try_ffi!(copy_required_attributes(attributes));
        *out = try_ffi!(make_fluent_builder(FluentSpec::DeriveKey {
            object_type,
            uids,
            id_placeholder: false,
            method: derivation_method,
            params,
            attributes,
        }));
        SUCCESS
    })
}

/// Creates a KMIP 3.0 Derive Key builder targeting the batch ID Placeholder (§6.1.19).
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derive_key_builder_with_id_placeholder_v1(
    object_type: u32,
    derivation_method: u32,
    derivation_parameters: *mut kmipkit_ttlv_structure_t,
    attributes: *mut kmipkit_attribute_set_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let params = try_ffi!(copy_required_structure(derivation_parameters));
        let attributes = try_ffi!(copy_required_attributes(attributes));
        *out = try_ffi!(make_fluent_builder(FluentSpec::DeriveKey {
            object_type,
            uids: vec![UniqueIdentifier::id_placeholder()],
            id_placeholder: true,
            method: derivation_method,
            params,
            attributes,
        }));
        SUCCESS
    })
}

/// Switches a Derive Key builder to target the KMIP 3.0 batch ID Placeholder (§6.1.19).
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derive_key_builder_set_id_placeholder_v1(
    builder: *mut kmipkit_fluent_builder_t,
    enabled: u8,
) -> i32 {
    ffi_entrypoint(|| {
        if enabled > 1 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        try_ffi!(update_fluent_builder(builder, |state| {
            let FluentSpec::DeriveKey {
                uids,
                id_placeholder,
                ..
            } = &mut state.request
            else {
                return Err(ERROR_INVALID_INPUT);
            };
            if enabled == 1 {
                uids.clear();
                uids.push(UniqueIdentifier::id_placeholder());
                *id_placeholder = true;
            } else {
                *id_placeholder = false;
            }
            Ok(())
        }));
        SUCCESS
    })
}

/// Replaces Derivation Parameters on a Derive Key builder from a typed builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_derive_key_builder_set_derivation_parameters_builder_v1(
    builder: *mut kmipkit_fluent_builder_t,
    parameters: *mut kmipkit_derivation_parameters_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let encoded = try_ffi!(derivation_parameters_from_builder(parameters));
        try_ffi!(update_fluent_builder(builder, |state| {
            let FluentSpec::DeriveKey { params, .. } = &mut state.request else {
                return Err(ERROR_INVALID_INPUT);
            };
            *params = encoded;
            Ok(())
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
///
/// # Safety
/// Every non-null pointer must be aligned and valid for the reads or writes
/// performed by this function for the duration of the call.
pub unsafe extern "C" fn kmipkit_discover_versions_builder_create(
    versions: *const kmipkit_protocol_version_v1_t,
    version_count: u64,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let parsed = if version_count == 0 {
            None
        } else {
            if versions.is_null() || !versions.is_aligned() {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let count = try_ffi!(usize::try_from(version_count).map_err(|_| ERROR_RESOURCE_LIMIT));
            // SAFETY: caller provides `count` aligned `kmipkit_protocol_version_v1_t` entries.
            let slice = unsafe { std::slice::from_raw_parts(versions, count) };
            let mut list = Vec::with_capacity(count);
            for v in slice {
                list.push(ProtocolVersion::from_raw(v.major, v.minor));
            }
            Some(list)
        };
        *out = try_ffi!(make_fluent_builder(FluentSpec::DiscoverVersions(parsed)));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_export_builder_create(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    has_key_format_type: u8,
    key_format_type: u32,
    has_key_wrap_type: u8,
    key_wrap_type: u32,
    has_key_compression_type: u8,
    key_compression_type: u32,
    key_wrapping_specification: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        let kws = try_ffi!(copy_opt_structure(key_wrapping_specification));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Export {
            uid,
            key_format_type: (has_key_format_type != 0).then_some(key_format_type),
            key_wrap_type: (has_key_wrap_type != 0).then_some(key_wrap_type),
            key_compression_type: (has_key_compression_type != 0).then_some(key_compression_type),
            kws,
        }));
        SUCCESS
    })
}

/// Creates a reusable Activate builder. A null identifier omits the field.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_activate_builder_create_v1(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let identifier = try_ffi!(copy_optional_identifier(unique_identifier));
        let request = ActivateRequest::new(identifier);
        *out = try_ffi!(make_fluent_builder(FluentSpec::Activate(request)));
        SUCCESS
    })
}

/// Creates a reusable Archive builder. A null identifier omits the field.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_archive_builder_create_v1(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let identifier = try_ffi!(copy_optional_identifier(unique_identifier));
        let request = ArchiveRequest::new(identifier);
        *out = try_ffi!(make_fluent_builder(FluentSpec::Archive(request)));
        SUCCESS
    })
}

/// Creates a reusable Destroy builder. A null identifier omits the field.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_destroy_builder_create_v1(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let identifier = try_ffi!(copy_optional_identifier(unique_identifier));
        let request = DestroyRequest::new(identifier);
        *out = try_ffi!(make_fluent_builder(FluentSpec::Destroy(request)));
        SUCCESS
    })
}

/// Creates a reusable Recover builder. A null identifier omits the field.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_recover_builder_create_v1(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let identifier = try_ffi!(copy_optional_identifier(unique_identifier));
        let request = RecoverRequest::new(identifier);
        *out = try_ffi!(make_fluent_builder(FluentSpec::Recover(request)));
        SUCCESS
    })
}

/// Creates a reusable Get Attributes builder. A null identifier omits the field.
/// Pass zero references to request all attributes. The references are copied.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_get_attributes_builder_create_v1(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    attribute_references: *const crate::kmipkit_attribute_reference_v1_t,
    attribute_reference_count: u64,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let identifier = try_ffi!(copy_optional_identifier(unique_identifier));
        let request = try_ffi!(copy_get_attributes_request(
            identifier,
            attribute_references,
            attribute_reference_count,
        ));
        *out = try_ffi!(make_fluent_builder(FluentSpec::GetAttributes(request)));
        SUCCESS
    })
}

/// Creates a reusable Get Attribute List builder. A null identifier omits the field.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_get_attribute_list_builder_create_v1(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let identifier = try_ffi!(copy_optional_identifier(unique_identifier));
        let request = with_optional_identifier(
            GetAttributeListRequest::new(None),
            identifier,
            GetAttributeListRequest::with_unique_identifier,
        );
        *out = try_ffi!(make_fluent_builder(FluentSpec::GetAttributeList(request)));
        SUCCESS
    })
}

/// Creates a Get builder with its standard optional format and wrapping selectors.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_get_builder_create_v1(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    has_key_format_type: u8,
    key_format_type: u32,
    has_key_wrap_type: u8,
    key_wrap_type: u32,
    has_key_compression_type: u8,
    key_compression_type: u32,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        if [
            has_key_format_type,
            has_key_wrap_type,
            has_key_compression_type,
        ]
        .into_iter()
        .any(|flag| flag > 1)
        {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Get {
            uid,
            key_format_type: (has_key_format_type == 1).then_some(key_format_type),
            key_wrap_type: (has_key_wrap_type == 1).then_some(key_wrap_type),
            key_compression_type: (has_key_compression_type == 1).then_some(key_compression_type),
            kws: None,
        }));
        SUCCESS
    })
}

/// Sets the optional threshold on a particular Join Split Key reference.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_join_split_key_builder_set_reference_threshold_v1(
    builder: *mut kmipkit_fluent_builder_t,
    index: u64,
    threshold: u32,
) -> i32 {
    ffi_entrypoint(|| {
        let index = try_ffi!(usize::try_from(index).map_err(|_| ERROR_INVALID_INPUT));
        try_ffi!(update_fluent_builder(builder, |state| {
            let FluentSpec::JoinSplitKey { references, .. } = &mut state.request else {
                return Err(ERROR_INVALID_INPUT);
            };
            references.get_mut(index).ok_or(ERROR_INVALID_INPUT)?.1 = Some(threshold);
            Ok(())
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_get_constraints_builder_create(
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        *out = try_ffi!(make_fluent_builder(FluentSpec::GetConstraints));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_get_usage_allocation_builder_create(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    usage_limits_count: i64,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        *out = try_ffi!(make_fluent_builder(FluentSpec::GetUsageAllocation {
            uid,
            usage_count: usage_limits_count,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_import_builder_create(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    object_type: u32,
    has_replace_existing: u8,
    replace_existing: u8,
    has_key_wrap_type: u8,
    key_wrap_type: u32,
    attributes: *mut kmipkit_attribute_set_t,
    any_object: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(read_required_uid(unique_identifier));
        let attributes = try_ffi!(copy_required_attributes(attributes));
        let any_object = try_ffi!(copy_required_structure(any_object));
        let _ = try_ffi!(managed_object_item_from_structure(object_type, &any_object));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Import {
            uid,
            object_type,
            replace_existing: (has_replace_existing != 0).then_some(replace_existing != 0),
            key_wrap_type: (has_key_wrap_type != 0).then_some(key_wrap_type),
            attributes,
            any_object,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_interop_builder_create(
    interop_function: u32,
    interop_identifier: *const kmipkit_byte_span_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let id_str = try_ffi!(read_required_span_text(interop_identifier));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Interop {
            interop_function,
            interop_identifier: SecretText::new(id_str),
            extensions: Vec::new(),
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
///
/// # Safety
/// Every non-null pointer must be aligned and valid for the reads or writes
/// performed by this function for the duration of the call.
pub unsafe extern "C" fn kmipkit_join_split_key_builder_create(
    object_type: u32,
    unique_identifiers: *const kmipkit_unique_identifier_v1_t,
    identifier_count: u64,
    has_secret_data_type: u8,
    secret_data_type: u32,
    attributes: *mut kmipkit_attribute_set_t,
    protection_storage_masks: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let mut refs = Vec::new();
        if identifier_count > 0 {
            if unique_identifiers.is_null() || !unique_identifiers.is_aligned() {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let count =
                try_ffi!(usize::try_from(identifier_count).map_err(|_| ERROR_RESOURCE_LIMIT));
            // SAFETY: caller provides `count` aligned `kmipkit_unique_identifier_v1_t` entries.
            let slice = unsafe { std::slice::from_raw_parts(unique_identifiers, count) };
            for entry in slice {
                refs.push((try_ffi!(read_required_uid(entry)), None));
            }
        }
        let attributes = try_ffi!(copy_opt_attributes(attributes));
        let psm = try_ffi!(copy_opt_structure(protection_storage_masks));
        *out = try_ffi!(make_fluent_builder(FluentSpec::JoinSplitKey {
            object_type,
            references: refs,
            secret_data_type: (has_secret_data_type != 0).then_some(secret_data_type),
            attributes,
            psm,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_log_builder_create(
    log_message: *const kmipkit_byte_span_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let msg = try_ffi!(read_required_span_text(log_message));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Log {
            message: SecretText::new(msg),
            extensions: Vec::new(),
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_login_builder_create(
    has_lease_time_interval: u8,
    lease_time_interval: u32,
    has_lease_time_date_time: u8,
    lease_time_date_time: i64,
    has_request_count: u8,
    request_count: i32,
    usage_limits: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let usage_limits = try_ffi!(copy_opt_structure(usage_limits));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Login {
            lease_interval: (has_lease_time_interval != 0).then_some(lease_time_interval),
            lease_date_time: (has_lease_time_date_time != 0).then_some(lease_time_date_time),
            request_count: (has_request_count != 0).then_some(request_count),
            usage_limits,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_logout_builder_create(
    ticket: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let ticket = try_ffi!(copy_required_structure(ticket));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Logout(ticket)));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_modify_attribute_builder_create(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    current_attribute: *mut kmipkit_ttlv_item_t,
    new_attribute: *mut kmipkit_ttlv_item_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        let current_attr = try_ffi!(copy_opt_item(current_attribute));
        let new_attr = try_ffi!(copy_required_item(new_attribute));
        *out = try_ffi!(make_fluent_builder(FluentSpec::ModifyAttribute {
            uid,
            current_attr,
            new_attr,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_obtain_lease_builder_create(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        *out = try_ffi!(make_fluent_builder(FluentSpec::ObtainLease(uid)));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_pkcs11_builder_create(
    function: *mut kmipkit_ttlv_structure_t,
    interface: *mut kmipkit_ttlv_structure_t,
    correlation_value: *const kmipkit_byte_span_v1_t,
    input_parameters: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let function = try_ffi!(copy_required_structure(function));
        let interface = try_ffi!(copy_opt_structure(interface));
        let correlation = try_ffi!(read_span_bytes(
            correlation_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ))
        .map(SecretBytes::new);
        let input_params = try_ffi!(copy_opt_structure(input_parameters));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Pkcs11 {
            function,
            interface,
            correlation,
            input_params,
            extensions: Vec::new(),
        }));
        SUCCESS
    })
}

/// Creates a PKCS#11 builder from an Enumeration or vendor Integer.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_pkcs11_builder_create_function_v1(
    function_type: u32,
    function: u32,
    interface: *mut kmipkit_ttlv_structure_t,
    correlation_value: *const kmipkit_byte_span_v1_t,
    input_parameters: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let value = match function_type {
            5 => Value::enumeration(function),
            2 => Value::integer(function.cast_signed()),
            _ => return record_ffi_error(ERROR_INVALID_INPUT),
        };
        let mut function = Structure::new();
        try_ffi!(push_field(&mut function, KmipTag::PKCS11Function, value));
        let interface = try_ffi!(copy_opt_structure(interface));
        let correlation = try_ffi!(read_span_bytes(
            correlation_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ))
        .map(SecretBytes::new);
        let input_params = try_ffi!(copy_opt_structure(input_parameters));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Pkcs11 {
            function,
            interface,
            correlation,
            input_params,
            extensions: Vec::new(),
        }));
        SUCCESS
    })
}

/// Creates a PKCS#11 builder from a function selector, optional interface name,
/// optional correlation bytes, and optional opaque `ByteString` input parameters
/// without requiring caller-built TTLV wrappers.
///
/// # Safety
///
/// Every non-null input pointer must refer to readable, properly aligned memory
/// for its declared length. `out_builder` must point to a writable output slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmipkit_pkcs11_builder_create_bytes_v1(
    function_type: u32,
    function: u32,
    interface_name: *const u8,
    interface_name_length: u64,
    correlation_value: *const kmipkit_byte_span_v1_t,
    input_parameters: *const kmipkit_byte_span_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let value = match function_type {
            5 => Value::enumeration(function),
            2 => Value::integer(function.cast_signed()),
            _ => return record_ffi_error(ERROR_INVALID_INPUT),
        };
        let mut function_struct = Structure::new();
        try_ffi!(push_field(
            &mut function_struct,
            KmipTag::PKCS11Function,
            value
        ));
        let interface = if interface_name.is_null() {
            if interface_name_length != 0 {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            None
        } else {
            if interface_name_length > MAX_TRANSPORT_MATERIAL_BYTES {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let len =
                try_ffi!(usize::try_from(interface_name_length).map_err(|_| ERROR_INVALID_INPUT));
            // SAFETY: `interface_name` is non-null and `len` is validated within bounds.
            let raw = unsafe { std::slice::from_raw_parts(interface_name, len) };
            let text = try_ffi!(std::str::from_utf8(raw).map_err(|_| ERROR_INVALID_INPUT));
            let mut iface_struct = Structure::new();
            try_ffi!(push_field(
                &mut iface_struct,
                KmipTag::PKCS11Interface,
                Value::text_string(text.to_owned())
            ));
            Some(iface_struct)
        };
        let correlation = try_ffi!(read_span_bytes(
            correlation_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ))
        .map(SecretBytes::new);
        let input_params = match try_ffi!(read_span_bytes(
            input_parameters,
            MAX_TRANSPORT_MATERIAL_BYTES
        )) {
            Some(bytes) => {
                let mut input_struct = Structure::new();
                try_ffi!(push_field(
                    &mut input_struct,
                    KmipTag::PKCS11InputParameters,
                    Value::byte_string(bytes)
                ));
                Some(input_struct)
            }
            None => None,
        };
        *out = try_ffi!(make_fluent_builder(FluentSpec::Pkcs11 {
            function: function_struct,
            interface,
            correlation,
            input_params,
            extensions: Vec::new(),
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_poll_builder_create(
    correlation_value: *const kmipkit_byte_span_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let bytes = try_ffi!(read_required_span_bytes(
            correlation_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Poll {
            correlation: bytes,
            original_operation: None,
        }));
        SUCCESS
    })
}

/// Sets the expected original KMIP Operation code on a fluent Poll builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_poll_builder_set_original_operation_v1(
    builder: *mut kmipkit_fluent_builder_t,
    original_operation: u32,
) -> i32 {
    ffi_entrypoint(|| {
        try_ffi!(update_fluent_builder(builder, |state| {
            let FluentSpec::Poll {
                original_operation: target,
                ..
            } = &mut state.request
            else {
                return Err(ERROR_INVALID_INPUT);
            };
            *target = Some(original_operation);
            Ok(())
        }));
        SUCCESS
    })
}

/// Creates a Poll request handle with an optional expected original KMIP Operation code.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_poll_request_create_with_original_operation_v1(
    correlation_value: *const u8,
    correlation_value_length: u64,
    has_original_operation: u8,
    original_operation: u32,
    out_request: *mut *mut kmipkit_poll_request_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = out_slot!(out_request);
        if has_original_operation > 1 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        let correlation = try_ffi!(input_span(
            correlation_value,
            correlation_value_length,
            MAX_FFI_INPUT_BYTES
        ));
        let mut request = PollRequest::new(correlation);
        if has_original_operation == 1 {
            request = request.with_original_operation(original_operation);
        }
        *out = try_ffi!(try_make_handle(
            Kind::PollRequest,
            HandleValue::PollRequest(Box::new(request)),
        ));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_process_builder_create(
    correlation_value: *const kmipkit_byte_span_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let bytes = try_ffi!(read_required_span_bytes(
            correlation_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Process(bytes)));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
///
/// # Safety
/// Every non-null pointer must be aligned and valid for the reads or writes
/// performed by this function for the duration of the call.
pub unsafe extern "C" fn kmipkit_query_builder_create(
    functions: *const u32,
    function_count: u64,
    object_groups: *const kmipkit_byte_span_v1_t,
    object_group_count: u64,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let mut fns = Vec::new();
        if function_count > 0 {
            if functions.is_null() || !functions.is_aligned() {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let count = try_ffi!(usize::try_from(function_count).map_err(|_| ERROR_RESOURCE_LIMIT));
            // SAFETY: caller provides `count` aligned u32 function codes.
            fns.extend_from_slice(unsafe { std::slice::from_raw_parts(functions, count) });
        }
        let mut groups = Vec::new();
        if object_group_count > 0 {
            if object_groups.is_null() || !object_groups.is_aligned() {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let count =
                try_ffi!(usize::try_from(object_group_count).map_err(|_| ERROR_RESOURCE_LIMIT));
            // SAFETY: caller provides `count` aligned byte spans.
            let slice = unsafe { std::slice::from_raw_parts(object_groups, count) };
            for span in slice {
                groups.push(try_ffi!(read_required_span_text(span)));
            }
        }
        *out = try_ffi!(make_fluent_builder(FluentSpec::Query {
            functions: fns,
            object_groups: groups,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
///
/// # Safety
/// Every non-null pointer must be aligned and valid for the reads or writes
/// performed by this function for the duration of the call.
pub unsafe extern "C" fn kmipkit_query_async_requests_builder_create(
    correlation_values: *const kmipkit_byte_span_v1_t,
    correlation_count: u64,
    operations: *const u32,
    operation_count: u64,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let corr = if correlation_count == 0 {
            None
        } else {
            if correlation_values.is_null() || !correlation_values.is_aligned() {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let count =
                try_ffi!(usize::try_from(correlation_count).map_err(|_| ERROR_RESOURCE_LIMIT));
            // SAFETY: caller provides `count` aligned byte spans.
            let slice = unsafe { std::slice::from_raw_parts(correlation_values, count) };
            let mut list = Vec::with_capacity(count);
            for span in slice {
                list.push(try_ffi!(read_required_span_bytes(
                    span,
                    MAX_TRANSPORT_MATERIAL_BYTES
                )));
            }
            Some(list)
        };
        let ops = if operation_count == 0 {
            None
        } else {
            if operations.is_null() || !operations.is_aligned() {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let count =
                try_ffi!(usize::try_from(operation_count).map_err(|_| ERROR_RESOURCE_LIMIT));
            // SAFETY: caller provides `count` aligned u32 operation codes.
            Some(unsafe { std::slice::from_raw_parts(operations, count) }.to_vec())
        };
        *out = try_ffi!(make_fluent_builder(FluentSpec::QueryAsyncRequests {
            correlation_values: corr,
            operations: ops,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_recertify_builder_create(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    certificate_request_unique_identifier: *const kmipkit_unique_identifier_v1_t,
    has_certificate_request_type: u8,
    certificate_request_type: u32,
    certificate_request_value: *const kmipkit_byte_span_v1_t,
    has_offset: u8,
    offset: u32,
    attributes: *mut kmipkit_ttlv_structure_t,
    protection_storage_masks: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        let cert_req_uid = try_ffi!(copy_optional_identifier(
            certificate_request_unique_identifier
        ));
        let cert_req_value = try_ffi!(read_span_bytes(
            certificate_request_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ))
        .map(SecretBytes::new);
        let attributes = try_ffi!(copy_opt_structure(attributes));
        let psm = try_ffi!(copy_opt_structure(protection_storage_masks));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Recertify {
            uid,
            cert_req_uid,
            cert_req_type: (has_certificate_request_type != 0).then_some(certificate_request_type),
            cert_req_value,
            offset: (has_offset != 0).then_some(offset),
            attributes,
            psm,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_register_builder_create(
    object_type: u32,
    attributes: *mut kmipkit_attribute_set_t,
    any_object: *mut kmipkit_ttlv_structure_t,
    protection_storage_masks: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let attributes = try_ffi!(copy_required_attributes(attributes));
        let any_object = try_ffi!(copy_required_structure(any_object));
        let _ = try_ffi!(managed_object_item_from_structure(object_type, &any_object));
        let psm = try_ffi!(copy_opt_structure(protection_storage_masks));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Register {
            object_type,
            attributes,
            any_object,
            psm,
            opaque_object_context: None,
        }));
        SUCCESS
    })
}

/// Sets or clears the KMIP 3.0 `OpaqueObjectContext` on a Register fluent builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_register_builder_set_opaque_object_context_v1(
    builder: *mut kmipkit_fluent_builder_t,
    has_context: u8,
    context: u32,
) -> i32 {
    ffi_entrypoint(|| {
        let parsed = match (has_context, context) {
            (0, 0) => None,
            (1, 1) => Some(OpaqueObjectContext::Generic),
            (1, 2) => Some(OpaqueObjectContext::ManagedCryptographicObject),
            _ => return record_ffi_error(ERROR_INVALID_INPUT),
        };
        try_ffi!(update_fluent_builder(builder, |state| {
            let FluentSpec::Register {
                opaque_object_context,
                ..
            } = &mut state.request
            else {
                return Err(ERROR_INVALID_INPUT);
            };
            *opaque_object_context = parsed;
            Ok(())
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_rekey_builder_create(
    unique_identifier: *const kmipkit_unique_identifier_v1_t,
    has_offset: u8,
    offset: u32,
    attributes: *mut kmipkit_ttlv_structure_t,
    protection_storage_masks: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let uid = try_ffi!(copy_optional_identifier(unique_identifier));
        let attributes = try_ffi!(copy_opt_structure(attributes));
        let psm = try_ffi!(copy_opt_structure(protection_storage_masks));
        *out = try_ffi!(make_fluent_builder(FluentSpec::Rekey {
            uid,
            offset: (has_offset != 0).then_some(offset),
            attributes,
            psm,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_rekey_key_pair_builder_create(
    private_key_unique_identifier: *const kmipkit_unique_identifier_v1_t,
    has_offset: u8,
    offset: u32,
    common_attributes: *mut kmipkit_ttlv_structure_t,
    private_key_attributes: *mut kmipkit_ttlv_structure_t,
    public_key_attributes: *mut kmipkit_ttlv_structure_t,
    common_protection_storage_masks: *mut kmipkit_ttlv_structure_t,
    private_protection_storage_masks: *mut kmipkit_ttlv_structure_t,
    public_protection_storage_masks: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let private_uid = try_ffi!(copy_optional_identifier(private_key_unique_identifier));
        let common_attrs = try_ffi!(copy_opt_structure(common_attributes));
        let private_attrs = try_ffi!(copy_opt_structure(private_key_attributes));
        let public_attrs = try_ffi!(copy_opt_structure(public_key_attributes));
        let common_psm = try_ffi!(copy_opt_structure(common_protection_storage_masks));
        let private_psm = try_ffi!(copy_opt_structure(private_protection_storage_masks));
        let public_psm = try_ffi!(copy_opt_structure(public_protection_storage_masks));
        *out = try_ffi!(make_fluent_builder(FluentSpec::RekeyKeyPair {
            private_uid,
            offset: (has_offset != 0).then_some(offset),
            common_attrs,
            private_attrs,
            public_attrs,
            common_psm,
            private_psm,
            public_psm,
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_reprovision_builder_create(
    certificate_request: *mut kmipkit_ttlv_structure_t,
    certificate: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let cert_req = try_ffi!(copy_opt_structure(certificate_request));
        let cert = try_ffi!(copy_opt_structure(certificate));
        *out = try_ffi!(make_fluent_builder(FluentSpec::ReProvision {
            cert_req,
            cert
        }));
        SUCCESS
    })
}

/// Sets or clears (with null `certificate_value`) Certificate on a Re-provision builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_reprovision_builder_set_certificate_v1(
    builder: *mut kmipkit_fluent_builder_t,
    certificate_type: u32,
    certificate_value: *const kmipkit_byte_span_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        let bytes = try_ffi!(read_span_bytes(
            certificate_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ));
        let structure = match bytes {
            Some(bytes) => Some(try_ffi!(
                Certificate::try_new(certificate_type, bytes)
                    .and_then(|c| c.to_structure())
                    .map_err(|_| ERROR_INVALID_INPUT)
            )),
            None => None,
        };
        try_ffi!(update_fluent_builder(builder, |state| {
            let FluentSpec::ReProvision { cert, .. } = &mut state.request else {
                return Err(ERROR_INVALID_INPUT);
            };
            *cert = structure;
            Ok(())
        }));
        SUCCESS
    })
}

/// Sets or clears (with null `certificate_request_value`) Certificate Request on a Re-provision builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_reprovision_builder_set_certificate_request_v1(
    builder: *mut kmipkit_fluent_builder_t,
    certificate_request_type: u32,
    certificate_request_value: *const kmipkit_byte_span_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        let bytes = try_ffi!(read_span_bytes(
            certificate_request_value,
            MAX_TRANSPORT_MATERIAL_BYTES
        ));
        let structure = match bytes {
            Some(bytes) => Some(try_ffi!(
                CertificateRequest::try_new(certificate_request_type, bytes)
                    .and_then(|c| c.to_structure())
                    .map_err(|_| ERROR_INVALID_INPUT)
            )),
            None => None,
        };
        try_ffi!(update_fluent_builder(builder, |state| {
            let FluentSpec::ReProvision { cert_req, .. } = &mut state.request else {
                return Err(ERROR_INVALID_INPUT);
            };
            *cert_req = structure;
            Ok(())
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_rng_retrieve_builder_create(
    data_length: i32,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        *out = try_ffi!(make_fluent_builder(FluentSpec::RngRetrieve(data_length)));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_rng_seed_builder_create(
    data: *const kmipkit_byte_span_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let bytes = try_ffi!(read_required_span_bytes(data, MAX_TRANSPORT_MATERIAL_BYTES));
        *out = try_ffi!(make_fluent_builder(FluentSpec::RngSeed(SecretBytes::new(
            bytes
        ))));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_set_constraints_builder_create(
    constraints: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let constraints = try_ffi!(copy_opt_structure(constraints)).unwrap_or_default();
        *out = try_ffi!(make_fluent_builder(FluentSpec::SetConstraints(constraints)));
        SUCCESS
    })
}

fn add_constraint_to_builder(builder: *mut kmipkit_fluent_builder_t, entry: Item) -> FfiResult<()> {
    update_fluent_builder(builder, |builder| match &mut builder.request {
        FluentSpec::SetConstraints(constraints) => {
            constraints.try_push(entry).map_err(model_status)
        }
        _ => Err(ERROR_INVALID_INPUT),
    })
}

fn add_right_to_builder(builder: *mut kmipkit_fluent_builder_t, entry: Item) -> FfiResult<()> {
    update_fluent_builder(builder, |builder| match &mut builder.request {
        FluentSpec::DelegatedLogin { rights, .. } => rights.try_push(entry).map_err(model_status),
        _ => Err(ERROR_INVALID_INPUT),
    })
}

/// Adds an Object Type constraint without a caller-built TTLV structure.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_set_constraints_builder_add_object_type_v1(
    builder: *mut kmipkit_fluent_builder_t,
    object_type: u32,
) -> i32 {
    ffi_entrypoint(|| {
        let entry = try_ffi!(
            kmipkit_protocol::constraint_entry(&[object_type], &[], None)
                .map_err(|_| ERROR_INVALID_INPUT)
        );
        try_ffi!(add_constraint_to_builder(builder, entry));
        SUCCESS
    })
}

/// Adds an operation Right without a caller-built TTLV structure.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_delegated_login_builder_add_operation_v1(
    builder: *mut kmipkit_fluent_builder_t,
    operation: u32,
) -> i32 {
    ffi_entrypoint(|| {
        let entry = try_ffi!(
            kmipkit_protocol::right_entry(&[operation], &[], &[], None)
                .map_err(|_| ERROR_INVALID_INPUT)
        );
        try_ffi!(add_right_to_builder(builder, entry));
        SUCCESS
    })
}

fn group_names(group_spans: *const kmipkit_byte_span_v1_t, count: u64) -> FfiResult<Vec<String>> {
    if !group_spans.is_aligned() {
        return Err(ERROR_INVALID_INPUT);
    }
    let mut available = MAX_FFI_INPUT_BYTES;
    input_array(group_spans, count, 100_000)?
        .iter()
        .map(|span| {
            let bytes = input_span(span.data, span.length, available)?;
            available -= span.length;
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| ERROR_INVALID_INPUT)
        })
        .collect()
}

fn decode_identifiers(
    items: *const kmipkit_unique_identifier_v1_t,
    count: u64,
    group_links_only: bool,
) -> FfiResult<Vec<kmipkit_protocol::UniqueIdentifier>> {
    if !items.is_aligned() {
        return Err(ERROR_INVALID_INPUT);
    }
    let slice = input_array(items, count, 100_000)?;
    let mut available = MAX_FFI_INPUT_BYTES;
    slice
        .iter()
        .map(|object| {
            available = available
                .checked_sub(object.text_length)
                .ok_or(ERROR_INVALID_INPUT)?;
            let id =
                copy_optional_identifier(object).and_then(|id| id.ok_or(ERROR_INVALID_INPUT))?;
            if group_links_only
                && !matches!(
                    id,
                    kmipkit_protocol::UniqueIdentifier::Reference(_)
                        | kmipkit_protocol::UniqueIdentifier::NameReference(_)
                )
            {
                return Err(ERROR_INVALID_INPUT);
            }
            Ok(id)
        })
        .collect()
}

fn set_constraints_add_constraint_impl(
    builder: *mut kmipkit_fluent_builder_t,
    object_types: *const u32,
    object_type_count: u64,
    object_groups: *const kmipkit_byte_span_v1_t,
    object_group_count: u64,
    group_links: *const kmipkit_unique_identifier_v1_t,
    group_link_count: u64,
    attributes: *mut kmipkit_attribute_set_t,
) -> i32 {
    if !object_types.is_aligned() {
        return record_ffi_error(ERROR_INVALID_INPUT);
    }
    let object_types = try_ffi!(input_array(object_types, object_type_count, 100_000));
    let groups = try_ffi!(group_names(object_groups, object_group_count));
    let groups = groups.iter().map(String::as_str).collect::<Vec<_>>();
    let group_links = try_ffi!(decode_identifiers(group_links, group_link_count, true));
    let attributes = try_ffi!(copy_opt_attributes(attributes));
    let entry = try_ffi!(
        kmipkit_protocol::constraint_entry_with_group_links(
            object_types,
            &groups,
            &group_links,
            attributes,
        )
        .map_err(|_| ERROR_INVALID_INPUT)
    );
    try_ffi!(add_constraint_to_builder(builder, entry));
    SUCCESS
}

/// Copies Object Type codes, UTF-8 group spans and optional attributes into one Constraint.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_set_constraints_builder_add_constraint_v1(
    builder: *mut kmipkit_fluent_builder_t,
    object_types: *const u32,
    object_type_count: u64,
    object_groups: *const kmipkit_byte_span_v1_t,
    object_group_count: u64,
    attributes: *mut kmipkit_attribute_set_t,
) -> i32 {
    ffi_entrypoint(|| {
        set_constraints_add_constraint_impl(
            builder,
            object_types,
            object_type_count,
            object_groups,
            object_group_count,
            std::ptr::null(),
            0,
            attributes,
        )
    })
}

/// Copies Object Type codes, UTF-8 group spans, KMIP 3.0 `Group Link`
/// references (`Reference`/`NameReference`), and optional attributes into one Constraint.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_set_constraints_builder_add_constraint_v2(
    builder: *mut kmipkit_fluent_builder_t,
    object_types: *const u32,
    object_type_count: u64,
    object_groups: *const kmipkit_byte_span_v1_t,
    object_group_count: u64,
    group_links: *const kmipkit_unique_identifier_v1_t,
    group_link_count: u64,
    attributes: *mut kmipkit_attribute_set_t,
) -> i32 {
    ffi_entrypoint(|| {
        set_constraints_add_constraint_impl(
            builder,
            object_types,
            object_type_count,
            object_groups,
            object_group_count,
            group_links,
            group_link_count,
            attributes,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn delegated_login_add_right_impl(
    builder: *mut kmipkit_fluent_builder_t,
    operations: *const u32,
    operation_count: u64,
    objects: *const kmipkit_unique_identifier_v1_t,
    object_count: u64,
    object_groups: *const kmipkit_byte_span_v1_t,
    object_group_count: u64,
    group_links: *const kmipkit_unique_identifier_v1_t,
    group_link_count: u64,
    has_usage_limits: u8,
    total: i64,
    count: i64,
    unit: u32,
) -> i32 {
    if !operations.is_aligned() || has_usage_limits > 1 {
        return record_ffi_error(ERROR_INVALID_INPUT);
    }
    let operations = try_ffi!(input_array(operations, operation_count, 100_000));
    let objects = try_ffi!(decode_identifiers(objects, object_count, false));
    let groups = try_ffi!(group_names(object_groups, object_group_count));
    let groups = groups.iter().map(String::as_str).collect::<Vec<_>>();
    let group_links = try_ffi!(decode_identifiers(group_links, group_link_count, true));
    let usage = (has_usage_limits == 1).then_some(kmipkit_protocol::RightUsageLimits {
        total,
        count,
        unit,
    });
    let entry = try_ffi!(
        kmipkit_protocol::right_entry_with_group_links(
            operations,
            &objects,
            &groups,
            &group_links,
            usage,
        )
        .map_err(|_| ERROR_INVALID_INPUT)
    );
    try_ffi!(add_right_to_builder(builder, entry));
    SUCCESS
}

/// Copies operations, identifiers, groups and optional usage limits into one Right.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_delegated_login_builder_add_right_v1(
    builder: *mut kmipkit_fluent_builder_t,
    operations: *const u32,
    operation_count: u64,
    objects: *const kmipkit_unique_identifier_v1_t,
    object_count: u64,
    object_groups: *const kmipkit_byte_span_v1_t,
    object_group_count: u64,
    has_usage_limits: u8,
    total: i64,
    count: i64,
    unit: u32,
) -> i32 {
    ffi_entrypoint(|| {
        delegated_login_add_right_impl(
            builder,
            operations,
            operation_count,
            objects,
            object_count,
            object_groups,
            object_group_count,
            std::ptr::null(),
            0,
            has_usage_limits,
            total,
            count,
            unit,
        )
    })
}

/// Copies operations, identifiers, groups, KMIP 3.0 `Group Link` references
/// (`Reference`/`NameReference`), and optional usage limits into one Right.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_delegated_login_builder_add_right_v2(
    builder: *mut kmipkit_fluent_builder_t,
    operations: *const u32,
    operation_count: u64,
    objects: *const kmipkit_unique_identifier_v1_t,
    object_count: u64,
    object_groups: *const kmipkit_byte_span_v1_t,
    object_group_count: u64,
    group_links: *const kmipkit_unique_identifier_v1_t,
    group_link_count: u64,
    has_usage_limits: u8,
    total: i64,
    count: i64,
    unit: u32,
) -> i32 {
    ffi_entrypoint(|| {
        delegated_login_add_right_impl(
            builder,
            operations,
            operation_count,
            objects,
            object_count,
            object_groups,
            object_group_count,
            group_links,
            group_link_count,
            has_usage_limits,
            total,
            count,
            unit,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_set_defaults_builder_create(
    defaults_information: *mut kmipkit_ttlv_structure_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let info = try_ffi!(copy_opt_structure(defaults_information));
        *out = try_ffi!(make_fluent_builder(FluentSpec::SetDefaults(info)));
        SUCCESS
    })
}

/// Sets or clears (with null) Defaults Information on a Set Defaults builder from a typed builder.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_set_defaults_builder_set_defaults_information_builder_v1(
    builder: *mut kmipkit_fluent_builder_t,
    defaults_information: *mut kmipkit_defaults_information_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let info = if defaults_information.is_null() {
            None
        } else {
            Some(try_ffi!(defaults_information_from_builder(
                defaults_information
            )))
        };
        try_ffi!(update_fluent_builder(builder, |state| {
            let FluentSpec::SetDefaults(target) = &mut state.request else {
                return Err(ERROR_INVALID_INPUT);
            };
            *target = info;
            Ok(())
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_set_endpoint_role_builder_create(
    endpoint_role: u32,
    vendor_identification: *const kmipkit_byte_span_v1_t,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        if !vendor_identification.is_null() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        *out = try_ffi!(make_fluent_builder(FluentSpec::SetEndpointRole {
            endpoint_role
        }));
        SUCCESS
    })
}

#[unsafe(no_mangle)]
///
/// # Safety
/// Every non-null pointer must be aligned and valid for the reads or writes
/// performed by this function for the duration of the call.
pub unsafe extern "C" fn kmipkit_validate_builder_create(
    certificates: *const *mut kmipkit_ttlv_structure_t,
    certificate_count: u64,
    unique_identifiers: *const kmipkit_unique_identifier_v1_t,
    unique_identifier_count: u64,
    has_validity_date: u8,
    validity_date: i64,
    out_builder: *mut *mut kmipkit_fluent_builder_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = parity_out_slot!(out_builder);
        let mut certs = Vec::new();
        if certificate_count > 0 {
            if certificates.is_null() || !certificates.is_aligned() {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let count =
                try_ffi!(usize::try_from(certificate_count).map_err(|_| ERROR_RESOURCE_LIMIT));
            // SAFETY: caller provides `count` aligned `kmipkit_ttlv_structure_t *` handles.
            let slice = unsafe { std::slice::from_raw_parts(certificates, count) };
            for ptr in slice {
                certs.push(try_ffi!(copy_required_structure(*ptr)));
            }
        }
        let mut uids = Vec::new();
        if unique_identifier_count > 0 {
            if unique_identifiers.is_null() || !unique_identifiers.is_aligned() {
                return record_ffi_error(ERROR_INVALID_INPUT);
            }
            let count = try_ffi!(
                usize::try_from(unique_identifier_count).map_err(|_| ERROR_RESOURCE_LIMIT)
            );
            // SAFETY: caller provides `count` aligned `kmipkit_unique_identifier_v1_t` entries.
            let slice = unsafe { std::slice::from_raw_parts(unique_identifiers, count) };
            for entry in slice {
                uids.push(try_ffi!(read_required_uid(entry)));
            }
        }
        *out = try_ffi!(make_fluent_builder(FluentSpec::Validate {
            certs,
            uids,
            validity_date: (has_validity_date != 0).then_some(validity_date),
            extensions: Vec::new(),
        }));
        SUCCESS
    })
}

// ---------------------------------------------------------------------------
// Response Parity Helpers (F-08)
// ---------------------------------------------------------------------------

/// Copies the inner `Constraints` Structure from a successful Get Constraints response.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_client_batch_item_response_get_constraints_structure(
    item: *mut kmipkit_client_batch_item_response_t,
    out_present: *mut u8,
    out_constraints: *mut *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        if out_present.is_null()
            || out_constraints.is_null()
            || ffi_output_ranges_overlap(out_present, out_constraints)
        {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        let present = scalar_out!(out_present);
        let slot = out_slot!(out_constraints);
        *present = 0;
        let response_handle = read_handle!(item, ClientBatchItemResponse);
        let item = try_ffi!(batch_response_item_from_handle(&response_handle));
        if item.outcome().result().status().raw() != 0 {
            return SUCCESS;
        }
        if let ClientBatchOutcome::GetConstraints(gc) = item.outcome()
            && let Some(constraints) = gc.constraints()
        {
            let cloned = try_ffi!(clone_structure(constraints));
            *slot = try_ffi!(try_make_handle(
                Kind::Structure,
                HandleValue::Structure(cloned),
            ));
            *present = 1;
        }
        SUCCESS
    })
}

fn check_empty_success_outcome(
    item: *mut kmipkit_client_batch_item_response_t,
    out_present: *mut u8,
    predicate: impl FnOnce(&ClientBatchOutcome) -> bool,
) -> i32 {
    let present = scalar_out!(out_present);
    *present = 0;
    let response_handle = read_handle!(item, ClientBatchItemResponse);
    let item = try_ffi!(batch_response_item_from_handle(&response_handle));
    if item.outcome().result().status().raw() == 0 && predicate(item.outcome()) {
        *present = 1;
    }
    SUCCESS
}

/// Checks whether this response item is a successful Interop result.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_client_batch_item_response_interop_present(
    item: *mut kmipkit_client_batch_item_response_t,
    out_present: *mut u8,
) -> i32 {
    ffi_entrypoint(|| {
        check_empty_success_outcome(item, out_present, |o| {
            matches!(o, ClientBatchOutcome::Interop(_))
        })
    })
}

/// Checks whether this response item is a successful Log result.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_client_batch_item_response_log_present(
    item: *mut kmipkit_client_batch_item_response_t,
    out_present: *mut u8,
) -> i32 {
    ffi_entrypoint(|| {
        check_empty_success_outcome(item, out_present, |o| {
            matches!(o, ClientBatchOutcome::Log(_))
        })
    })
}

/// Checks whether this response item is a successful Set Constraints result.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_client_batch_item_response_set_constraints_present(
    item: *mut kmipkit_client_batch_item_response_t,
    out_present: *mut u8,
) -> i32 {
    ffi_entrypoint(|| {
        check_empty_success_outcome(item, out_present, |o| {
            matches!(o, ClientBatchOutcome::SetConstraints(_))
        })
    })
}

/// Checks whether this response item is a successful Set Defaults result.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_client_batch_item_response_set_defaults_present(
    item: *mut kmipkit_client_batch_item_response_t,
    out_present: *mut u8,
) -> i32 {
    ffi_entrypoint(|| {
        check_empty_success_outcome(item, out_present, |o| {
            matches!(o, ClientBatchOutcome::SetDefaults(_))
        })
    })
}

/// Copies the complete ordered generic TTLV response for a batched Poll item.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_client_batch_item_response_poll_ttlv(
    item: *mut kmipkit_client_batch_item_response_t,
    out_present: *mut u8,
    out_response_ttlv: *mut *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        super::copy_response_payload_ttlv(item, out_present, out_response_ttlv, |item| {
            item.poll_response().and_then(|poll| {
                poll.with_response_payload(|view| super::clone_structure_view(&view))
            })
        })
    })
}

/// Copies the complete ordered generic TTLV response for a batched Query Asynchronous Requests item.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_client_batch_item_response_query_async_requests_ttlv(
    item: *mut kmipkit_client_batch_item_response_t,
    out_present: *mut u8,
    out_response_ttlv: *mut *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        super::copy_response_payload_ttlv(item, out_present, out_response_ttlv, |item| {
            item.query_async_requests_response().and_then(|response| {
                response.with_response_payload(|view| super::clone_structure_view(&view))
            })
        })
    })
}
