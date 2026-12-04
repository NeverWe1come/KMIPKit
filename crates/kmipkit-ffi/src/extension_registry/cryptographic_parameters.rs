//! C ABI bridge to the Rust Cryptographic Parameters model.
use super::{
    CryptographicParameters, CryptographicParametersBuilder, ERROR_INVALID_INPUT,
    ERROR_RESOURCE_LIMIT, HandleValue, Kind, MAX_TRANSPORT_MATERIAL_BYTES, SUCCESS,
    copy_required_structure_handle, ffi_entrypoint, input_span,
    kmipkit_cryptographic_parameters_fields_v1_t, kmipkit_cryptographic_parameters_fields_v2_t,
    kmipkit_cryptographic_parameters_t, kmipkit_ttlv_structure_t, owned_payload, protocol_status,
    record_ffi_error, reference_handle, release, size_of, try_make_handle,
};
use std::ptr;

fn valid_presence_flags(fields: &kmipkit_cryptographic_parameters_fields_v1_t) -> bool {
    [
        fields.block_cipher_mode_present,
        fields.padding_method_present,
        fields.hashing_algorithm_present,
        fields.key_role_type_present,
        fields.digital_signature_algorithm_present,
        fields.cryptographic_algorithm_present,
        fields.random_iv_present,
        fields.iv_length_present,
        fields.tag_length_present,
        fields.fixed_field_length_present,
        fields.invocation_field_length_present,
        fields.counter_length_present,
        fields.initial_counter_value_present,
        fields.salt_length_present,
        fields.mask_generator_present,
        fields.mask_generator_hashing_algorithm_present,
        fields.p_source_present,
        fields.trailer_field_present,
    ]
    .into_iter()
    .all(|value| value <= 1)
        && fields.random_iv <= 1
}

fn build_parameters(
    fields: &kmipkit_cryptographic_parameters_fields_v1_t,
) -> Result<CryptographicParameters, i32> {
    let mut builder = CryptographicParametersBuilder::new();
    if fields.block_cipher_mode_present != 0 {
        builder = builder.with_block_cipher_mode(fields.block_cipher_mode);
    }
    if fields.padding_method_present != 0 {
        builder = builder.with_padding_method(fields.padding_method);
    }
    if fields.hashing_algorithm_present != 0 {
        builder = builder.with_hashing_algorithm(fields.hashing_algorithm);
    }
    if fields.key_role_type_present != 0 {
        builder = builder.with_key_role_type(fields.key_role_type);
    }
    if fields.digital_signature_algorithm_present != 0 {
        builder = builder.with_digital_signature_algorithm(fields.digital_signature_algorithm);
    }
    if fields.cryptographic_algorithm_present != 0 {
        builder = builder.with_cryptographic_algorithm(fields.cryptographic_algorithm);
    }
    if fields.random_iv_present != 0 {
        builder = builder.with_random_iv(fields.random_iv != 0);
    }
    if fields.iv_length_present != 0 {
        builder = builder.with_iv_length(fields.iv_length);
    }
    if fields.tag_length_present != 0 {
        builder = builder.with_tag_length(fields.tag_length);
    }
    if fields.fixed_field_length_present != 0 {
        builder = builder.with_fixed_field_length(fields.fixed_field_length);
    }
    if fields.invocation_field_length_present != 0 {
        builder = builder.with_invocation_field_length(fields.invocation_field_length);
    }
    if fields.counter_length_present != 0 {
        builder = builder.with_counter_length(fields.counter_length);
    }
    if fields.initial_counter_value_present != 0 {
        builder = builder.with_initial_counter_value(fields.initial_counter_value);
    }
    if fields.salt_length_present != 0 {
        builder = builder.with_salt_length(fields.salt_length);
    }
    if fields.mask_generator_present != 0 {
        builder = builder.with_mask_generator(fields.mask_generator);
    }
    if fields.mask_generator_hashing_algorithm_present != 0 {
        builder =
            builder.with_mask_generator_hashing_algorithm(fields.mask_generator_hashing_algorithm);
    }
    if fields.p_source_present != 0 {
        let source = input_span(
            fields.p_source,
            fields.p_source_length,
            MAX_TRANSPORT_MATERIAL_BYTES,
        )?;
        let mut copy = Vec::new();
        copy.try_reserve_exact(source.len())
            .map_err(|_| ERROR_RESOURCE_LIMIT)?;
        copy.extend_from_slice(source);
        builder = builder.with_p_source(copy);
    }
    if fields.trailer_field_present != 0 {
        builder = builder.with_trailer_field(fields.trailer_field);
    }
    builder.build().map_err(|error| protocol_status(&error))
}

fn valid_presence_flags_v2(fields: &kmipkit_cryptographic_parameters_fields_v2_t) -> bool {
    [
        fields.block_cipher_mode_present,
        fields.padding_method_present,
        fields.hashing_algorithm_present,
        fields.key_role_type_present,
        fields.digital_signature_algorithm_present,
        fields.cryptographic_algorithm_present,
        fields.random_iv_present,
        fields.iv_length_present,
        fields.tag_length_present,
        fields.fixed_field_length_present,
        fields.invocation_field_length_present,
        fields.counter_length_present,
        fields.initial_counter_value_present,
        fields.salt_length_present,
        fields.mask_generator_present,
        fields.mask_generator_hashing_algorithm_present,
        fields.p_source_present,
        fields.trailer_field_present,
        fields.kem_algorithm_present,
        fields.deterministic_present,
        fields.context_string_present,
        fields.seed_present,
        fields.input_key_material_present,
    ]
    .into_iter()
    .all(|value| value <= 1)
        && fields.random_iv <= 1
        && fields.deterministic <= 1
}

fn populate_builder_v2(
    fields: &kmipkit_cryptographic_parameters_fields_v2_t,
) -> Result<CryptographicParametersBuilder, i32> {
    let mut builder = CryptographicParametersBuilder::new();
    if fields.block_cipher_mode_present != 0 {
        builder = builder.with_block_cipher_mode(fields.block_cipher_mode);
    }
    if fields.padding_method_present != 0 {
        builder = builder.with_padding_method(fields.padding_method);
    }
    if fields.hashing_algorithm_present != 0 {
        builder = builder.with_hashing_algorithm(fields.hashing_algorithm);
    }
    if fields.key_role_type_present != 0 {
        builder = builder.with_key_role_type(fields.key_role_type);
    }
    if fields.digital_signature_algorithm_present != 0 {
        builder = builder.with_digital_signature_algorithm(fields.digital_signature_algorithm);
    }
    if fields.cryptographic_algorithm_present != 0 {
        builder = builder.with_cryptographic_algorithm(fields.cryptographic_algorithm);
    }
    if fields.random_iv_present != 0 {
        builder = builder.with_random_iv(fields.random_iv != 0);
    }
    if fields.iv_length_present != 0 {
        builder = builder.with_iv_length(fields.iv_length);
    }
    if fields.tag_length_present != 0 {
        builder = builder.with_tag_length(fields.tag_length);
    }
    if fields.fixed_field_length_present != 0 {
        builder = builder.with_fixed_field_length(fields.fixed_field_length);
    }
    if fields.invocation_field_length_present != 0 {
        builder = builder.with_invocation_field_length(fields.invocation_field_length);
    }
    if fields.counter_length_present != 0 {
        builder = builder.with_counter_length(fields.counter_length);
    }
    if fields.initial_counter_value_present != 0 {
        builder = builder.with_initial_counter_value(fields.initial_counter_value);
    }
    if fields.salt_length_present != 0 {
        builder = builder.with_salt_length(fields.salt_length);
    }
    if fields.mask_generator_present != 0 {
        builder = builder.with_mask_generator(fields.mask_generator);
    }
    if fields.mask_generator_hashing_algorithm_present != 0 {
        builder =
            builder.with_mask_generator_hashing_algorithm(fields.mask_generator_hashing_algorithm);
    }
    if fields.p_source_present != 0 {
        let source = input_span(
            fields.p_source,
            fields.p_source_length,
            MAX_TRANSPORT_MATERIAL_BYTES,
        )?;
        let mut copy = Vec::new();
        copy.try_reserve_exact(source.len())
            .map_err(|_| ERROR_RESOURCE_LIMIT)?;
        copy.extend_from_slice(source);
        builder = builder.with_p_source(copy);
    }
    if fields.trailer_field_present != 0 {
        builder = builder.with_trailer_field(fields.trailer_field);
    }
    if fields.kem_algorithm_present != 0 {
        builder = builder.with_kem_algorithm(fields.kem_algorithm);
    }
    if fields.deterministic_present != 0 {
        builder = builder.with_deterministic(fields.deterministic != 0);
    }
    if fields.context_string_present != 0 {
        let source = input_span(
            fields.context_string,
            fields.context_string_length,
            MAX_TRANSPORT_MATERIAL_BYTES,
        )?;
        builder = builder.with_context_string(source.to_vec());
    }
    if fields.seed_present != 0 {
        let source = input_span(
            fields.seed,
            fields.seed_length,
            MAX_TRANSPORT_MATERIAL_BYTES,
        )?;
        // Kept for v2 ABI compatibility; Seed is not a KMIP 3.0 member.
        #[allow(deprecated)]
        {
            builder = builder.with_seed(source.to_vec());
        }
    }
    if fields.input_key_material_present != 0 {
        let source = input_span(
            fields.input_key_material,
            fields.input_key_material_length,
            MAX_TRANSPORT_MATERIAL_BYTES,
        )?;
        builder = builder.with_input_key_material(source.to_vec());
    }
    Ok(builder)
}

fn build_parameters_v2(
    fields: &kmipkit_cryptographic_parameters_fields_v2_t,
) -> Result<CryptographicParameters, i32> {
    populate_builder_v2(fields)?
        .build()
        .map_err(|error| protocol_status(&error))
}

/// Builds a KMIP 2.1 Cryptographic Parameters value from a versioned field record.
///
/// Raw Enumeration values remain open to future and vendor assignments. Rust constructs and
/// validates the canonical Table 59 order. The caller retains ownership of the input record and
/// its P Source bytes.
///
/// # Safety
///
/// `fields` must point to an aligned, readable version 1 record for the duration of the call.
/// When P Source is present, its pointer must reference `p_source_length` readable bytes. The
/// output must point to a writable, aligned handle slot that does not overlap the input record or
/// P Source bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmipkit_cryptographic_parameters_from_fields_v1(
    fields: *const kmipkit_cryptographic_parameters_fields_v1_t,
    out_parameters: *mut *mut kmipkit_cryptographic_parameters_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = out_slot!(out_parameters);
        if fields.is_null() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        // SAFETY: the caller promises an aligned, readable v1 fields record for this call.
        let fields = unsafe { &*fields };
        if fields.struct_size as usize != size_of::<kmipkit_cryptographic_parameters_fields_v1_t>()
            || fields.abi_version != 1
            || !valid_presence_flags(fields)
            || (fields.p_source_present == 0
                && (!fields.p_source.is_null() || fields.p_source_length != 0))
        {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        if fields.p_source_present != 0 && fields.p_source_length > MAX_TRANSPORT_MATERIAL_BYTES {
            return record_ffi_error(ERROR_RESOURCE_LIMIT);
        }
        let parameters = match build_parameters(fields) {
            Ok(parameters) => parameters,
            Err(status) => return record_ffi_error(status),
        };
        *out = try_ffi!(try_make_handle(
            Kind::CryptographicParameters,
            HandleValue::CryptographicParameters(parameters),
        ));
        SUCCESS
    })
}

/// Copies every present Cryptographic Parameters field into a versioned output record.
///
/// P Source is returned as a borrowed read-only span backed by the live typed handle. It remains
/// valid until that handle is released. Foreign runtimes that copy the span must document that
/// their copies are outside `KMIPKit`'s zeroization guarantee.
///
/// # Safety
///
/// `parameters` must be a live handle. `out_fields` must point to an aligned, initialized,
/// exclusively writable version 1 record for the duration of the call.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_lines)] // Populate one versioned C record atomically from the typed model.
pub unsafe extern "C" fn kmipkit_cryptographic_parameters_read_fields_v1(
    parameters: *mut kmipkit_cryptographic_parameters_t,
    out_fields: *mut kmipkit_cryptographic_parameters_fields_v1_t,
) -> i32 {
    ffi_entrypoint(|| {
        if out_fields.is_null() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        // SAFETY: the caller promises an initialized, exclusively writable v1 record.
        let output = unsafe { &mut *out_fields };
        let Ok(expected_size) =
            u32::try_from(size_of::<kmipkit_cryptographic_parameters_fields_v1_t>())
        else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        if output.struct_size != expected_size || output.abi_version != 1 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        let handle = read_handle!(parameters, CryptographicParameters);
        let HandleValue::CryptographicParameters(parameters) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };

        let mut fields = kmipkit_cryptographic_parameters_fields_v1_t {
            struct_size: expected_size,
            abi_version: 1,
            block_cipher_mode_present: 0,
            block_cipher_mode: 0,
            padding_method_present: 0,
            padding_method: 0,
            hashing_algorithm_present: 0,
            hashing_algorithm: 0,
            key_role_type_present: 0,
            key_role_type: 0,
            digital_signature_algorithm_present: 0,
            digital_signature_algorithm: 0,
            cryptographic_algorithm_present: 0,
            cryptographic_algorithm: 0,
            random_iv_present: 0,
            random_iv: 0,
            iv_length_present: 0,
            iv_length: 0,
            tag_length_present: 0,
            tag_length: 0,
            fixed_field_length_present: 0,
            fixed_field_length: 0,
            invocation_field_length_present: 0,
            invocation_field_length: 0,
            counter_length_present: 0,
            counter_length: 0,
            initial_counter_value_present: 0,
            initial_counter_value: 0,
            salt_length_present: 0,
            salt_length: 0,
            mask_generator_present: 0,
            mask_generator: 0,
            mask_generator_hashing_algorithm_present: 0,
            mask_generator_hashing_algorithm: 0,
            p_source_present: 0,
            p_source: ptr::null(),
            p_source_length: 0,
            trailer_field_present: 0,
            trailer_field: 0,
        };
        if let Some(value) = parameters.block_cipher_mode() {
            fields.block_cipher_mode_present = 1;
            fields.block_cipher_mode = value;
        }
        if let Some(value) = parameters.padding_method() {
            fields.padding_method_present = 1;
            fields.padding_method = value;
        }
        if let Some(value) = parameters.hashing_algorithm() {
            fields.hashing_algorithm_present = 1;
            fields.hashing_algorithm = value;
        }
        if let Some(value) = parameters.key_role_type() {
            fields.key_role_type_present = 1;
            fields.key_role_type = value;
        }
        if let Some(value) = parameters.digital_signature_algorithm() {
            fields.digital_signature_algorithm_present = 1;
            fields.digital_signature_algorithm = value;
        }
        if let Some(value) = parameters.cryptographic_algorithm() {
            fields.cryptographic_algorithm_present = 1;
            fields.cryptographic_algorithm = value;
        }
        if let Some(value) = parameters.random_iv() {
            fields.random_iv_present = 1;
            fields.random_iv = u8::from(value);
        }
        if let Some(value) = parameters.iv_length() {
            fields.iv_length_present = 1;
            fields.iv_length = value;
        }
        if let Some(value) = parameters.tag_length() {
            fields.tag_length_present = 1;
            fields.tag_length = value;
        }
        if let Some(value) = parameters.fixed_field_length() {
            fields.fixed_field_length_present = 1;
            fields.fixed_field_length = value;
        }
        if let Some(value) = parameters.invocation_field_length() {
            fields.invocation_field_length_present = 1;
            fields.invocation_field_length = value;
        }
        if let Some(value) = parameters.counter_length() {
            fields.counter_length_present = 1;
            fields.counter_length = value;
        }
        if let Some(value) = parameters.initial_counter_value() {
            fields.initial_counter_value_present = 1;
            fields.initial_counter_value = value;
        }
        if let Some(value) = parameters.salt_length() {
            fields.salt_length_present = 1;
            fields.salt_length = value;
        }
        if let Some(value) = parameters.mask_generator() {
            fields.mask_generator_present = 1;
            fields.mask_generator = value;
        }
        if let Some(value) = parameters.mask_generator_hashing_algorithm() {
            fields.mask_generator_hashing_algorithm_present = 1;
            fields.mask_generator_hashing_algorithm = value;
        }
        if let Some(value) = parameters.with_p_source(|bytes| (bytes.as_ptr(), bytes.len())) {
            fields.p_source_present = 1;
            fields.p_source = value.0;
            fields.p_source_length = match u64::try_from(value.1) {
                Ok(length) => length,
                Err(_) => return record_ffi_error(ERROR_RESOURCE_LIMIT),
            };
        }
        if let Some(value) = parameters.trailer_field() {
            fields.trailer_field_present = 1;
            fields.trailer_field = value;
        }
        *output = fields;
        SUCCESS
    })
}

/// Builds a KMIP 2.1 / 3.0 Cryptographic Parameters value from a versioned field record.
///
/// Supports KMIP 3.0 PQC / KEM parameters. Raw Enumeration values remain open to future and vendor assignments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmipkit_cryptographic_parameters_from_fields_v2(
    fields: *const kmipkit_cryptographic_parameters_fields_v2_t,
    out_parameters: *mut *mut kmipkit_cryptographic_parameters_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = out_slot!(out_parameters);
        if fields.is_null() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        // SAFETY: the caller promises an aligned, readable v2 fields record for this call.
        let fields = unsafe { &*fields };
        if fields.struct_size as usize != size_of::<kmipkit_cryptographic_parameters_fields_v2_t>()
            || fields.abi_version != 2
            || !valid_presence_flags_v2(fields)
            || (fields.p_source_present == 0
                && (!fields.p_source.is_null() || fields.p_source_length != 0))
            || (fields.context_string_present == 0
                && (!fields.context_string.is_null() || fields.context_string_length != 0))
            || (fields.seed_present == 0 && (!fields.seed.is_null() || fields.seed_length != 0))
            || (fields.input_key_material_present == 0
                && (!fields.input_key_material.is_null() || fields.input_key_material_length != 0))
        {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        if (fields.p_source_present != 0 && fields.p_source_length > MAX_TRANSPORT_MATERIAL_BYTES)
            || (fields.context_string_present != 0
                && fields.context_string_length > MAX_TRANSPORT_MATERIAL_BYTES)
            || (fields.seed_present != 0 && fields.seed_length > MAX_TRANSPORT_MATERIAL_BYTES)
            || (fields.input_key_material_present != 0
                && fields.input_key_material_length > MAX_TRANSPORT_MATERIAL_BYTES)
        {
            return record_ffi_error(ERROR_RESOURCE_LIMIT);
        }
        let parameters = match build_parameters_v2(fields) {
            Ok(parameters) => parameters,
            Err(status) => return record_ffi_error(status),
        };
        *out = try_ffi!(try_make_handle(
            Kind::CryptographicParameters,
            HandleValue::CryptographicParameters(parameters),
        ));
        SUCCESS
    })
}

/// Copies every present Cryptographic Parameters field into a version 2 output record.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_lines)] // Copies the complete versioned C record atomically from one validated model.
pub unsafe extern "C" fn kmipkit_cryptographic_parameters_read_fields_v2(
    parameters: *mut kmipkit_cryptographic_parameters_t,
    out_fields: *mut kmipkit_cryptographic_parameters_fields_v2_t,
) -> i32 {
    ffi_entrypoint(|| {
        if out_fields.is_null() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        // SAFETY: the caller promises an initialized, exclusively writable v2 record.
        let output = unsafe { &mut *out_fields };
        let Ok(expected_size) =
            u32::try_from(size_of::<kmipkit_cryptographic_parameters_fields_v2_t>())
        else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        if output.struct_size != expected_size || output.abi_version != 2 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        let handle = read_handle!(parameters, CryptographicParameters);
        let HandleValue::CryptographicParameters(parameters) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };

        let mut fields = kmipkit_cryptographic_parameters_fields_v2_t {
            struct_size: expected_size,
            abi_version: 2,
            block_cipher_mode_present: 0,
            block_cipher_mode: 0,
            padding_method_present: 0,
            padding_method: 0,
            hashing_algorithm_present: 0,
            hashing_algorithm: 0,
            key_role_type_present: 0,
            key_role_type: 0,
            digital_signature_algorithm_present: 0,
            digital_signature_algorithm: 0,
            cryptographic_algorithm_present: 0,
            cryptographic_algorithm: 0,
            random_iv_present: 0,
            random_iv: 0,
            iv_length_present: 0,
            iv_length: 0,
            tag_length_present: 0,
            tag_length: 0,
            fixed_field_length_present: 0,
            fixed_field_length: 0,
            invocation_field_length_present: 0,
            invocation_field_length: 0,
            counter_length_present: 0,
            counter_length: 0,
            initial_counter_value_present: 0,
            initial_counter_value: 0,
            salt_length_present: 0,
            salt_length: 0,
            mask_generator_present: 0,
            mask_generator: 0,
            mask_generator_hashing_algorithm_present: 0,
            mask_generator_hashing_algorithm: 0,
            p_source_present: 0,
            p_source: ptr::null(),
            p_source_length: 0,
            trailer_field_present: 0,
            trailer_field: 0,
            kem_algorithm_present: 0,
            kem_algorithm: 0,
            deterministic_present: 0,
            deterministic: 0,
            context_string_present: 0,
            context_string: ptr::null(),
            context_string_length: 0,
            seed_present: 0,
            seed: ptr::null(),
            seed_length: 0,
            input_key_material_present: 0,
            input_key_material: ptr::null(),
            input_key_material_length: 0,
        };
        if let Some(value) = parameters.block_cipher_mode() {
            fields.block_cipher_mode_present = 1;
            fields.block_cipher_mode = value;
        }
        if let Some(value) = parameters.padding_method() {
            fields.padding_method_present = 1;
            fields.padding_method = value;
        }
        if let Some(value) = parameters.hashing_algorithm() {
            fields.hashing_algorithm_present = 1;
            fields.hashing_algorithm = value;
        }
        if let Some(value) = parameters.key_role_type() {
            fields.key_role_type_present = 1;
            fields.key_role_type = value;
        }
        if let Some(value) = parameters.digital_signature_algorithm() {
            fields.digital_signature_algorithm_present = 1;
            fields.digital_signature_algorithm = value;
        }
        if let Some(value) = parameters.cryptographic_algorithm() {
            fields.cryptographic_algorithm_present = 1;
            fields.cryptographic_algorithm = value;
        }
        if let Some(value) = parameters.random_iv() {
            fields.random_iv_present = 1;
            fields.random_iv = u8::from(value);
        }
        if let Some(value) = parameters.iv_length() {
            fields.iv_length_present = 1;
            fields.iv_length = value;
        }
        if let Some(value) = parameters.tag_length() {
            fields.tag_length_present = 1;
            fields.tag_length = value;
        }
        if let Some(value) = parameters.fixed_field_length() {
            fields.fixed_field_length_present = 1;
            fields.fixed_field_length = value;
        }
        if let Some(value) = parameters.invocation_field_length() {
            fields.invocation_field_length_present = 1;
            fields.invocation_field_length = value;
        }
        if let Some(value) = parameters.counter_length() {
            fields.counter_length_present = 1;
            fields.counter_length = value;
        }
        if let Some(value) = parameters.initial_counter_value() {
            fields.initial_counter_value_present = 1;
            fields.initial_counter_value = value;
        }
        if let Some(value) = parameters.salt_length() {
            fields.salt_length_present = 1;
            fields.salt_length = value;
        }
        if let Some(value) = parameters.mask_generator() {
            fields.mask_generator_present = 1;
            fields.mask_generator = value;
        }
        if let Some(value) = parameters.mask_generator_hashing_algorithm() {
            fields.mask_generator_hashing_algorithm_present = 1;
            fields.mask_generator_hashing_algorithm = value;
        }
        if let Some(value) = parameters.with_p_source(|bytes| (bytes.as_ptr(), bytes.len())) {
            fields.p_source_present = 1;
            fields.p_source = value.0;
            fields.p_source_length = match u64::try_from(value.1) {
                Ok(length) => length,
                Err(_) => return record_ffi_error(ERROR_RESOURCE_LIMIT),
            };
        }
        if let Some(value) = parameters.trailer_field() {
            fields.trailer_field_present = 1;
            fields.trailer_field = value;
        }
        if let Some(value) = parameters.kem_algorithm() {
            fields.kem_algorithm_present = 1;
            fields.kem_algorithm = value;
        }
        if let Some(value) = parameters.deterministic() {
            fields.deterministic_present = 1;
            fields.deterministic = u8::from(value);
        }
        if let Some(value) = parameters.with_context_string(|bytes| (bytes.as_ptr(), bytes.len())) {
            fields.context_string_present = 1;
            fields.context_string = value.0;
            fields.context_string_length = match u64::try_from(value.1) {
                Ok(length) => length,
                Err(_) => return record_ffi_error(ERROR_RESOURCE_LIMIT),
            };
        }
        if let Some(value) = parameters.with_seed(|bytes| (bytes.as_ptr(), bytes.len())) {
            fields.seed_present = 1;
            fields.seed = value.0;
            fields.seed_length = match u64::try_from(value.1) {
                Ok(length) => length,
                Err(_) => return record_ffi_error(ERROR_RESOURCE_LIMIT),
            };
        }
        if let Some(value) =
            parameters.with_input_key_material(|bytes| (bytes.as_ptr(), bytes.len()))
        {
            fields.input_key_material_present = 1;
            fields.input_key_material = value.0;
            fields.input_key_material_length = match u64::try_from(value.1) {
                Ok(length) => length,
                Err(_) => return record_ffi_error(ERROR_RESOURCE_LIMIT),
            };
        }
        *output = fields;
        SUCCESS
    })
}

fn valid_presence_flags_v3(fields: &super::kmipkit_cryptographic_parameters_fields_v3_t) -> bool {
    [
        fields.block_cipher_mode_present,
        fields.padding_method_present,
        fields.hashing_algorithm_present,
        fields.key_role_type_present,
        fields.digital_signature_algorithm_present,
        fields.cryptographic_algorithm_present,
        fields.random_iv_present,
        fields.iv_length_present,
        fields.tag_length_present,
        fields.fixed_field_length_present,
        fields.invocation_field_length_present,
        fields.counter_length_present,
        fields.initial_counter_value_present,
        fields.salt_length_present,
        fields.mask_generator_present,
        fields.mask_generator_hashing_algorithm_present,
        fields.p_source_present,
        fields.trailer_field_present,
        fields.kem_algorithm_present,
        fields.deterministic_present,
        fields.context_string_present,
        fields.seed_present,
        fields.input_key_material_present,
        fields.internal_present,
        fields.external_mu_present,
        fields.random_present,
    ]
    .into_iter()
    .all(|value| value <= 1)
        && fields.random_iv <= 1
        && fields.deterministic <= 1
        && fields.internal <= 1
        && fields.external_mu <= 1
}

#[allow(clippy::too_many_lines)]
fn build_parameters_v3(
    fields: &super::kmipkit_cryptographic_parameters_fields_v3_t,
) -> Result<CryptographicParameters, i32> {
    let v2 = kmipkit_cryptographic_parameters_fields_v2_t {
        struct_size: u32::try_from(size_of::<kmipkit_cryptographic_parameters_fields_v2_t>())
            .unwrap_or(0),
        abi_version: 2,
        block_cipher_mode_present: fields.block_cipher_mode_present,
        block_cipher_mode: fields.block_cipher_mode,
        padding_method_present: fields.padding_method_present,
        padding_method: fields.padding_method,
        hashing_algorithm_present: fields.hashing_algorithm_present,
        hashing_algorithm: fields.hashing_algorithm,
        key_role_type_present: fields.key_role_type_present,
        key_role_type: fields.key_role_type,
        digital_signature_algorithm_present: fields.digital_signature_algorithm_present,
        digital_signature_algorithm: fields.digital_signature_algorithm,
        cryptographic_algorithm_present: fields.cryptographic_algorithm_present,
        cryptographic_algorithm: fields.cryptographic_algorithm,
        random_iv_present: fields.random_iv_present,
        random_iv: fields.random_iv,
        iv_length_present: fields.iv_length_present,
        iv_length: fields.iv_length,
        tag_length_present: fields.tag_length_present,
        tag_length: fields.tag_length,
        fixed_field_length_present: fields.fixed_field_length_present,
        fixed_field_length: fields.fixed_field_length,
        invocation_field_length_present: fields.invocation_field_length_present,
        invocation_field_length: fields.invocation_field_length,
        counter_length_present: fields.counter_length_present,
        counter_length: fields.counter_length,
        initial_counter_value_present: fields.initial_counter_value_present,
        initial_counter_value: fields.initial_counter_value,
        salt_length_present: fields.salt_length_present,
        salt_length: fields.salt_length,
        mask_generator_present: fields.mask_generator_present,
        mask_generator: fields.mask_generator,
        mask_generator_hashing_algorithm_present: fields.mask_generator_hashing_algorithm_present,
        mask_generator_hashing_algorithm: fields.mask_generator_hashing_algorithm,
        p_source_present: fields.p_source_present,
        p_source: fields.p_source,
        p_source_length: fields.p_source_length,
        trailer_field_present: fields.trailer_field_present,
        trailer_field: fields.trailer_field,
        kem_algorithm_present: fields.kem_algorithm_present,
        kem_algorithm: fields.kem_algorithm,
        deterministic_present: fields.deterministic_present,
        deterministic: fields.deterministic,
        context_string_present: fields.context_string_present,
        context_string: fields.context_string,
        context_string_length: fields.context_string_length,
        seed_present: fields.seed_present,
        seed: fields.seed,
        seed_length: fields.seed_length,
        input_key_material_present: fields.input_key_material_present,
        input_key_material: fields.input_key_material,
        input_key_material_length: fields.input_key_material_length,
    };
    let mut builder = populate_builder_v2(&v2)?;
    if fields.internal_present != 0 {
        builder = builder.with_internal(fields.internal != 0);
    }
    if fields.external_mu_present != 0 {
        builder = builder.with_external_mu(fields.external_mu != 0);
    }
    if fields.random_present != 0 {
        let source = input_span(
            fields.random,
            fields.random_length,
            MAX_TRANSPORT_MATERIAL_BYTES,
        )?;
        builder = builder.with_random(source.to_vec());
    }
    builder.build().map_err(|error| protocol_status(&error))
}

/// Builds a KMIP 3.0 Cryptographic Parameters value from a version 3 field record.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmipkit_cryptographic_parameters_from_fields_v3(
    fields: *const super::kmipkit_cryptographic_parameters_fields_v3_t,
    out_parameters: *mut *mut kmipkit_cryptographic_parameters_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = out_slot!(out_parameters);
        if fields.is_null() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        // SAFETY: the caller promises an aligned, readable v3 fields record for this call.
        let fields = unsafe { &*fields };
        if fields.struct_size as usize
            != size_of::<super::kmipkit_cryptographic_parameters_fields_v3_t>()
            || fields.abi_version != 3
            || !valid_presence_flags_v3(fields)
            || (fields.p_source_present == 0
                && (!fields.p_source.is_null() || fields.p_source_length != 0))
            || (fields.context_string_present == 0
                && (!fields.context_string.is_null() || fields.context_string_length != 0))
            || (fields.seed_present == 0 && (!fields.seed.is_null() || fields.seed_length != 0))
            || (fields.input_key_material_present == 0
                && (!fields.input_key_material.is_null() || fields.input_key_material_length != 0))
            || (fields.random_present == 0
                && (!fields.random.is_null() || fields.random_length != 0))
        {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        if (fields.p_source_present != 0 && fields.p_source_length > MAX_TRANSPORT_MATERIAL_BYTES)
            || (fields.context_string_present != 0
                && fields.context_string_length > MAX_TRANSPORT_MATERIAL_BYTES)
            || (fields.seed_present != 0 && fields.seed_length > MAX_TRANSPORT_MATERIAL_BYTES)
            || (fields.input_key_material_present != 0
                && fields.input_key_material_length > MAX_TRANSPORT_MATERIAL_BYTES)
            || (fields.random_present != 0 && fields.random_length > MAX_TRANSPORT_MATERIAL_BYTES)
        {
            return record_ffi_error(ERROR_RESOURCE_LIMIT);
        }
        let parameters = match build_parameters_v3(fields) {
            Ok(parameters) => parameters,
            Err(status) => return record_ffi_error(status),
        };
        *out = try_ffi!(try_make_handle(
            Kind::CryptographicParameters,
            HandleValue::CryptographicParameters(parameters),
        ));
        SUCCESS
    })
}

/// Copies every present Cryptographic Parameters field into a version 3 output record.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_lines)]
pub unsafe extern "C" fn kmipkit_cryptographic_parameters_read_fields_v3(
    parameters: *mut kmipkit_cryptographic_parameters_t,
    out_fields: *mut super::kmipkit_cryptographic_parameters_fields_v3_t,
) -> i32 {
    ffi_entrypoint(|| {
        if out_fields.is_null() {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        // SAFETY: the caller promises an initialized, exclusively writable v3 record.
        let output = unsafe { &mut *out_fields };
        let Ok(expected_size) =
            u32::try_from(size_of::<super::kmipkit_cryptographic_parameters_fields_v3_t>())
        else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        if output.struct_size != expected_size || output.abi_version != 3 {
            return record_ffi_error(ERROR_INVALID_INPUT);
        }
        let Ok(v2_size) = u32::try_from(size_of::<kmipkit_cryptographic_parameters_fields_v2_t>())
        else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let mut v2 = kmipkit_cryptographic_parameters_fields_v2_t {
            struct_size: v2_size,
            abi_version: 2,
            block_cipher_mode_present: 0,
            block_cipher_mode: 0,
            padding_method_present: 0,
            padding_method: 0,
            hashing_algorithm_present: 0,
            hashing_algorithm: 0,
            key_role_type_present: 0,
            key_role_type: 0,
            digital_signature_algorithm_present: 0,
            digital_signature_algorithm: 0,
            cryptographic_algorithm_present: 0,
            cryptographic_algorithm: 0,
            random_iv_present: 0,
            random_iv: 0,
            iv_length_present: 0,
            iv_length: 0,
            tag_length_present: 0,
            tag_length: 0,
            fixed_field_length_present: 0,
            fixed_field_length: 0,
            invocation_field_length_present: 0,
            invocation_field_length: 0,
            counter_length_present: 0,
            counter_length: 0,
            initial_counter_value_present: 0,
            initial_counter_value: 0,
            salt_length_present: 0,
            salt_length: 0,
            mask_generator_present: 0,
            mask_generator: 0,
            mask_generator_hashing_algorithm_present: 0,
            mask_generator_hashing_algorithm: 0,
            p_source_present: 0,
            p_source: ptr::null(),
            p_source_length: 0,
            trailer_field_present: 0,
            trailer_field: 0,
            kem_algorithm_present: 0,
            kem_algorithm: 0,
            deterministic_present: 0,
            deterministic: 0,
            context_string_present: 0,
            context_string: ptr::null(),
            context_string_length: 0,
            seed_present: 0,
            seed: ptr::null(),
            seed_length: 0,
            input_key_material_present: 0,
            input_key_material: ptr::null(),
            input_key_material_length: 0,
        };
        // SAFETY: `v2` is valid, initialized, and exclusively borrowed for this call.
        let status =
            unsafe { kmipkit_cryptographic_parameters_read_fields_v2(parameters, &raw mut v2) };
        if status != SUCCESS {
            return status;
        }
        let handle = read_handle!(parameters, CryptographicParameters);
        let HandleValue::CryptographicParameters(parameters) = &handle.value else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        let mut fields = super::kmipkit_cryptographic_parameters_fields_v3_t {
            struct_size: expected_size,
            abi_version: 3,
            block_cipher_mode_present: v2.block_cipher_mode_present,
            block_cipher_mode: v2.block_cipher_mode,
            padding_method_present: v2.padding_method_present,
            padding_method: v2.padding_method,
            hashing_algorithm_present: v2.hashing_algorithm_present,
            hashing_algorithm: v2.hashing_algorithm,
            key_role_type_present: v2.key_role_type_present,
            key_role_type: v2.key_role_type,
            digital_signature_algorithm_present: v2.digital_signature_algorithm_present,
            digital_signature_algorithm: v2.digital_signature_algorithm,
            cryptographic_algorithm_present: v2.cryptographic_algorithm_present,
            cryptographic_algorithm: v2.cryptographic_algorithm,
            random_iv_present: v2.random_iv_present,
            random_iv: v2.random_iv,
            iv_length_present: v2.iv_length_present,
            iv_length: v2.iv_length,
            tag_length_present: v2.tag_length_present,
            tag_length: v2.tag_length,
            fixed_field_length_present: v2.fixed_field_length_present,
            fixed_field_length: v2.fixed_field_length,
            invocation_field_length_present: v2.invocation_field_length_present,
            invocation_field_length: v2.invocation_field_length,
            counter_length_present: v2.counter_length_present,
            counter_length: v2.counter_length,
            initial_counter_value_present: v2.initial_counter_value_present,
            initial_counter_value: v2.initial_counter_value,
            salt_length_present: v2.salt_length_present,
            salt_length: v2.salt_length,
            mask_generator_present: v2.mask_generator_present,
            mask_generator: v2.mask_generator,
            mask_generator_hashing_algorithm_present: v2.mask_generator_hashing_algorithm_present,
            mask_generator_hashing_algorithm: v2.mask_generator_hashing_algorithm,
            p_source_present: v2.p_source_present,
            p_source: v2.p_source,
            p_source_length: v2.p_source_length,
            trailer_field_present: v2.trailer_field_present,
            trailer_field: v2.trailer_field,
            kem_algorithm_present: v2.kem_algorithm_present,
            kem_algorithm: v2.kem_algorithm,
            deterministic_present: v2.deterministic_present,
            deterministic: v2.deterministic,
            context_string_present: v2.context_string_present,
            context_string: v2.context_string,
            context_string_length: v2.context_string_length,
            seed_present: v2.seed_present,
            seed: v2.seed,
            seed_length: v2.seed_length,
            input_key_material_present: v2.input_key_material_present,
            input_key_material: v2.input_key_material,
            input_key_material_length: v2.input_key_material_length,
            internal_present: 0,
            internal: 0,
            external_mu_present: 0,
            external_mu: 0,
            random_present: 0,
            random: ptr::null(),
            random_length: 0,
        };
        if let Some(value) = parameters.internal() {
            fields.internal_present = 1;
            fields.internal = u8::from(value);
        }
        if let Some(value) = parameters.external_mu() {
            fields.external_mu_present = 1;
            fields.external_mu = u8::from(value);
        }
        if let Some(value) = parameters.with_random(|bytes| (bytes.as_ptr(), bytes.len())) {
            fields.random_present = 1;
            fields.random = value.0;
            fields.random_length = match u64::try_from(value.1) {
                Ok(length) => length,
                Err(_) => return record_ffi_error(ERROR_RESOURCE_LIMIT),
            };
        }
        *output = fields;
        SUCCESS
    })
}

/// Copies and validates a generic TTLV Structure as Cryptographic Parameters.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_cryptographic_parameters_from_ttlv(
    structure: *mut kmipkit_ttlv_structure_t,
    out_parameters: *mut *mut kmipkit_cryptographic_parameters_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = out_slot!(out_parameters);
        let structure = try_ffi!(copy_required_structure_handle(structure));
        let parameters = match CryptographicParameters::try_from_ttlv(structure) {
            Ok(parameters) => parameters,
            Err(error) => return record_ffi_error(protocol_status(&error)),
        };
        *out = try_ffi!(try_make_handle(
            Kind::CryptographicParameters,
            HandleValue::CryptographicParameters(parameters),
        ));
        SUCCESS
    })
}

/// Consumes a typed Cryptographic Parameters value into its generic TTLV Structure.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_cryptographic_parameters_into_ttlv(
    parameters: *mut kmipkit_cryptographic_parameters_t,
    out_structure: *mut *mut kmipkit_ttlv_structure_t,
) -> i32 {
    ffi_entrypoint(|| {
        let out = out_slot!(out_structure);
        let payload = try_ffi!(owned_payload(parameters, Kind::CryptographicParameters));
        let HandleValue::CryptographicParameters(parameters) = payload else {
            return record_ffi_error(ERROR_INVALID_INPUT);
        };
        *out = try_ffi!(try_make_handle(
            Kind::Structure,
            HandleValue::Structure(parameters.into_ttlv()),
        ));
        SUCCESS
    })
}

/// Releases a typed Cryptographic Parameters value and zeroizes KMIPKit-owned P Source storage.
#[unsafe(no_mangle)]
pub extern "C" fn kmipkit_cryptographic_parameters_release(
    parameters: *mut kmipkit_cryptographic_parameters_t,
) {
    ffi_entrypoint(|| release(parameters, Kind::CryptographicParameters));
}
