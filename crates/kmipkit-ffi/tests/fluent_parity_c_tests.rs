#![allow(unsafe_code)]

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use kmipkit_ffi::{
    kmipkit_attribute_reference_v1_t, kmipkit_byte_span_v1_t,
    kmipkit_extension_registry_limits_v1_t, kmipkit_fluent_field_v1_t,
    kmipkit_protocol_version_v1_t, kmipkit_request_options_v1_t, kmipkit_unique_identifier_v1_t,
};

unsafe extern "C" {
    fn kmipkit_protection_storage_masks_builder_create(out_builder: *mut *mut c_void) -> i32;
    fn kmipkit_protection_storage_masks_builder_add_mask(builder: *mut c_void, mask: i32) -> i32;
    fn kmipkit_protection_storage_masks_builder_build(
        builder: *mut c_void,
        out_structure: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_protection_storage_masks_builder_release(builder: *mut c_void);

    fn kmipkit_attribute_set_builder_create(out_builder: *mut *mut c_void) -> i32;
    fn kmipkit_attribute_set_builder_add_item(builder: *mut c_void, item: *mut c_void) -> i32;
    fn kmipkit_attribute_set_builder_add_field_v1(
        builder: *mut c_void,
        field: *const kmipkit_fluent_field_v1_t,
    ) -> i32;
    fn kmipkit_attribute_set_builder_build(
        builder: *mut c_void,
        out_attributes: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_attribute_set_builder_release(builder: *mut c_void);
    fn kmipkit_attribute_set_release(attributes: *mut c_void);

    fn kmipkit_key_wrapping_specification_builder_create(
        wrapping_method: u32,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_key_wrapping_specification_builder_add_attribute_name(
        builder: *mut c_void,
        name: *const kmipkit_byte_span_v1_t,
    ) -> i32;
    fn kmipkit_key_wrapping_specification_builder_set_encoding_option(
        builder: *mut c_void,
        encoding_option: u32,
    ) -> i32;
    fn kmipkit_key_wrapping_specification_builder_build(
        builder: *mut c_void,
        out_structure: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_key_wrapping_specification_builder_release(builder: *mut c_void);

    fn kmipkit_cancel_builder_create(
        correlation_value: *const kmipkit_byte_span_v1_t,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_poll_builder_create(
        correlation_value: *const kmipkit_byte_span_v1_t,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_log_builder_create(
        log_message: *const kmipkit_byte_span_v1_t,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_interop_builder_create(
        interop_function: u32,
        interop_identifier: *const kmipkit_byte_span_v1_t,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_fluent_builder_set_asynchronous_indicator(
        builder: *mut c_void,
        indicator: u32,
    ) -> i32;
    fn kmipkit_fluent_builder_validate(builder: *mut c_void) -> i32;
    fn kmipkit_fluent_builder_build_batch_item(
        builder: *mut c_void,
        out_item: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_fluent_builder_execute_with_options_v1(
        builder: *mut c_void,
        client: *mut c_void,
        limits: *mut c_void,
        options: *const kmipkit_request_options_v1_t,
        out_response: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_fluent_builder_release(builder: *mut c_void);

    fn kmipkit_client_batch_create(out_batch: *mut *mut c_void) -> i32;
    fn kmipkit_client_batch_set_protocol_version(batch: *mut c_void, major: u32, minor: u32)
    -> i32;
    fn kmipkit_client_batch_release(batch: *mut c_void);
    fn kmipkit_client_batch_set_maximum_response_size(batch: *mut c_void, value: i32) -> i32;
    fn kmipkit_client_batch_set_server_correlation_value(
        batch: *mut c_void,
        value: *const u8,
        value_length: u64,
    ) -> i32;
    fn kmipkit_client_batch_set_attestation_capable_indicator(batch: *mut c_void, value: u8)
    -> i32;
    fn kmipkit_client_batch_add_attestation_type(batch: *mut c_void, value: u32) -> i32;
    fn kmipkit_client_batch_item_release(item: *mut c_void);
    fn kmipkit_client_configuration_create(
        extension_registry: *mut c_void,
        out_configuration: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_extension_registry_limits_v1_default_values(
        out_limits: *mut kmipkit_extension_registry_limits_v1_t,
    ) -> i32;
    fn kmipkit_client_extension_registry_create_v1(
        definitions: *mut *mut c_void,
        definition_count: u64,
        limits: *const kmipkit_extension_registry_limits_v1_t,
        out_registry: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_client_extension_registry_release(registry: *mut c_void);
    fn kmipkit_client_configuration_with_server_hashed_password_secrets_v1(
        configuration: *mut c_void,
        s1: *const u8,
        s1_len: u64,
        s2: *const u8,
        s2_len: u64,
        out_configuration: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_client_configuration_with_strict_endpoint_role_v1(
        configuration: *mut c_void,
        out_configuration: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_client_configuration_release(configuration: *mut c_void);
    fn kmipkit_server_request_dispatcher_create_strict_endpoint_role_v1(
        out_dispatcher: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_server_request_dispatcher_set_hashed_password_v1(
        dispatcher: *mut c_void,
        username: *const u8,
        username_len: u64,
        algorithm: u32,
        s1: *const u8,
        s1_len: u64,
        s2: *const u8,
        s2_len: u64,
        required: u8,
    ) -> i32;
    fn kmipkit_server_request_dispatcher_release(dispatcher: *mut c_void);
    fn kmipkit_client_listener_set_extension_registry_v1(
        listener: *mut c_void,
        registry: *mut c_void,
    ) -> i32;
    fn kmipkit_server_request_dispatcher_dispatch_v4(
        dispatcher: *mut c_void,
        batch: *mut c_void,
        handler: *const c_void,
        out_response: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_server_request_dispatcher_dispatch_v5(
        dispatcher: *mut c_void,
        batch: *mut c_void,
        handler: *const c_void,
        out_response: *mut *mut c_void,
    ) -> i32;

    fn kmipkit_revocation_reason_create(
        raw_code: u32,
        has_message: u8,
        message_data: *const u8,
        message_length: u64,
        out_reason: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_revoke_request_create(
        unique_identifier: *const kmipkit_unique_identifier_v1_t,
        reason: *mut c_void,
        has_compromise_occurrence_date: u8,
        compromise_occurrence_date: i64,
        out_request: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_client_batch_item_revoke(request: *mut c_void, out_item: *mut *mut c_void) -> i32;
    fn kmipkit_revoke_request_release(request: *mut c_void);

    fn kmipkit_codec_limits_defaults(out_limits: *mut *mut c_void) -> i32;
    fn kmipkit_codec_limits_release(limits: *mut c_void);
    fn kmipkit_ttlv_raw_tag_create(raw: u32, out_raw_tag: *mut *mut c_void) -> i32;
    fn kmipkit_raw_tag_release(raw_tag: *mut c_void);
    fn kmipkit_ttlv_raw_tag_try_checked(raw_tag: *mut c_void, out_tag: *mut *mut c_void) -> i32;
    fn kmipkit_tag_release(tag: *mut c_void);
    fn kmipkit_ttlv_value_text_string(
        limits: *mut c_void,
        value: *const u8,
        value_length: u64,
        out_value: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_ttlv_value_integer(value: i32, out_value: *mut *mut c_void) -> i32;
    fn kmipkit_ttlv_value_release(value: *mut c_void);
    fn kmipkit_ttlv_item_create(
        tag: *mut c_void,
        value: *mut c_void,
        limits: *mut c_void,
        out_item: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_ttlv_item_release(item: *mut c_void);
    fn kmipkit_ttlv_structure_release(structure: *mut c_void);
    fn kmipkit_ttlv_structure_create(out_structure: *mut *mut c_void) -> i32;
    fn kmipkit_fluent_structure_from_fields_v1(
        fields: *const kmipkit_fluent_field_v1_t,
        count: u64,
        out_structure: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_fluent_item_from_field_v1(
        field: *const kmipkit_fluent_field_v1_t,
        out_item: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_fluent_value_from_field_v1(
        field: *const kmipkit_fluent_field_v1_t,
        out_value: *mut *mut c_void,
    ) -> i32;

    fn kmipkit_get_builder_create_v1(
        unique_identifier: *const kmipkit_unique_identifier_v1_t,
        has_key_format_type: u8,
        key_format_type: u32,
        has_key_wrap_type: u8,
        key_wrap_type: u32,
        has_key_compression_type: u8,
        key_compression_type: u32,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_export_builder_create(
        unique_identifier: *const kmipkit_unique_identifier_v1_t,
        has_key_format_type: u8,
        key_format_type: u32,
        has_key_wrap_type: u8,
        key_wrap_type: u32,
        has_key_compression_type: u8,
        key_compression_type: u32,
        key_wrapping_specification: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_key_wrapping_specification_builder_set_key_information_v1(
        builder: *mut c_void,
        mac_signature: u8,
        unique_identifier: *const kmipkit_unique_identifier_v1_t,
        parameters: *mut c_void,
    ) -> i32;
    fn kmipkit_key_wrapping_specification_builder_set_encryption_key_information(
        builder: *mut c_void,
        info: *mut c_void,
    ) -> i32;
    fn kmipkit_key_wrapping_specification_builder_set_mac_signature_key_information(
        builder: *mut c_void,
        info: *mut c_void,
    ) -> i32;
    fn kmipkit_fluent_builder_set_key_wrapping_specification_v1(
        builder: *mut c_void,
        specification: *mut c_void,
    ) -> i32;
    fn kmipkit_login_builder_create(
        has_lease_time_interval: u8,
        lease_time_interval: u32,
        has_lease_time_date_time: u8,
        lease_time_date_time: i64,
        has_request_count: u8,
        request_count: i32,
        usage_limits: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_fluent_builder_set_usage_limits_v1(
        builder: *mut c_void,
        total: i64,
        count: i64,
        unit: u32,
    ) -> i32;
    fn kmipkit_validate_builder_create(
        certificates: *const *mut c_void,
        certificate_count: u64,
        unique_identifiers: *const kmipkit_unique_identifier_v1_t,
        unique_identifier_count: u64,
        has_validity_date: u8,
        validity_date: i64,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_adjust_attribute_builder_create(
        unique_identifier: *const kmipkit_unique_identifier_v1_t,
        attribute_reference: *const kmipkit_attribute_reference_v1_t,
        adjustment_type: u32,
        adjustment_value: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_derive_key_builder_create(
        object_type: u32,
        unique_identifiers: *const kmipkit_unique_identifier_v1_t,
        unique_identifier_count: u64,
        derivation_method: u32,
        derivation_parameters: *mut c_void,
        attributes: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_create_split_key_builder_create(
        object_type: u32,
        unique_identifier: *const kmipkit_unique_identifier_v1_t,
        split_key_parts: i32,
        split_key_threshold: i32,
        split_key_method: u32,
        prime_field_size: *const kmipkit_byte_span_v1_t,
        attributes: *mut c_void,
        protection_storage_masks: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_register_builder_create(
        object_type: u32,
        attributes: *mut c_void,
        any_object: *mut c_void,
        protection_storage_masks: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_import_builder_create(
        unique_identifier: *const kmipkit_unique_identifier_v1_t,
        object_type: u32,
        has_replace_existing: u8,
        replace_existing: u8,
        has_key_wrap_type: u8,
        key_wrap_type: u32,
        attributes: *mut c_void,
        any_object: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_rekey_key_pair_builder_create(
        private_key_unique_identifier: *const kmipkit_unique_identifier_v1_t,
        has_offset: u8,
        offset: u32,
        common_attributes: *mut c_void,
        private_key_attributes: *mut c_void,
        public_key_attributes: *mut c_void,
        common_protection_storage_masks: *mut c_void,
        private_protection_storage_masks: *mut c_void,
        public_protection_storage_masks: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_modify_attribute_builder_create(
        unique_identifier: *const kmipkit_unique_identifier_v1_t,
        current_attribute: *mut c_void,
        new_attribute: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_discover_versions_builder_create(
        versions: *const kmipkit_protocol_version_v1_t,
        version_count: u64,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_query_builder_create(
        functions: *const u32,
        function_count: u64,
        object_groups: *const kmipkit_byte_span_v1_t,
        object_group_count: u64,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_query_async_requests_builder_create(
        correlation_values: *const kmipkit_byte_span_v1_t,
        correlation_count: u64,
        operations: *const u32,
        operation_count: u64,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_delegated_login_builder_create(
        rights: *mut c_void,
        has_lease_time_interval: u8,
        lease_time_interval: u32,
        has_lease_time_date_time: u8,
        lease_time_date_time: i64,
        has_request_count: u8,
        request_count: i32,
        usage_limits: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_delegated_login_builder_add_operation_v1(
        builder: *mut c_void,
        operation: u32,
    ) -> i32;
    fn kmipkit_delegated_login_builder_add_right_v1(
        builder: *mut c_void,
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
    ) -> i32;
    fn kmipkit_validate_builder_add_certificate_v1(
        builder: *mut c_void,
        certificate_type: u32,
        certificate_value: *const kmipkit_byte_span_v1_t,
    ) -> i32;
    fn kmipkit_certify_builder_create(
        unique_identifier: *const kmipkit_unique_identifier_v1_t,
        has_certificate_request_type: u8,
        certificate_request_type: u32,
        certificate_request_value: *const kmipkit_byte_span_v1_t,
        attributes: *mut c_void,
        protection_storage_masks: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_join_split_key_builder_create(
        object_type: u32,
        unique_identifiers: *const kmipkit_unique_identifier_v1_t,
        identifier_count: u64,
        has_secret_data_type: u8,
        secret_data_type: u32,
        attributes: *mut c_void,
        protection_storage_masks: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_join_split_key_builder_set_reference_threshold_v1(
        builder: *mut c_void,
        index: u64,
        threshold: u32,
    ) -> i32;
    fn kmipkit_fluent_builder_set_attribute_set_v1(
        builder: *mut c_void,
        scope: u32,
        attributes: *mut c_void,
    ) -> i32;
    fn kmipkit_fluent_builder_set_protection_storage_masks_v1(
        builder: *mut c_void,
        scope: u32,
        masks: *mut c_void,
    ) -> i32;
    fn kmipkit_set_constraints_builder_create(
        constraints: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_set_constraints_builder_add_object_type_v1(
        builder: *mut c_void,
        object_type: u32,
    ) -> i32;
    fn kmipkit_get_constraints_builder_create(out_builder: *mut *mut c_void) -> i32;
    fn kmipkit_get_usage_allocation_builder_create(
        unique_identifier: *const kmipkit_unique_identifier_v1_t,
        usage_limits_count: i64,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_set_defaults_builder_create(
        defaults_information: *mut c_void,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_set_endpoint_role_builder_create(
        endpoint_role: u32,
        vendor_identification: *const kmipkit_byte_span_v1_t,
        out_builder: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_rng_retrieve_builder_create(data_length: i32, out_builder: *mut *mut c_void) -> i32;

    fn kmipkit_client_batch_item_response_get_constraints_structure(
        item: *mut c_void,
        out_present: *mut u8,
        out_constraints: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_client_batch_item_response_interop_present(
        item: *mut c_void,
        out_present: *mut u8,
    ) -> i32;
    fn kmipkit_client_batch_item_response_log_present(
        item: *mut c_void,
        out_present: *mut u8,
    ) -> i32;
    fn kmipkit_client_batch_item_response_set_constraints_present(
        item: *mut c_void,
        out_present: *mut u8,
    ) -> i32;
    fn kmipkit_client_batch_item_response_set_defaults_present(
        item: *mut c_void,
        out_present: *mut u8,
    ) -> i32;
    fn kmipkit_client_batch_item_response_poll_ttlv(
        item: *mut c_void,
        out_present: *mut u8,
        out_response_ttlv: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_client_batch_item_response_query_async_requests_ttlv(
        item: *mut c_void,
        out_present: *mut u8,
        out_response_ttlv: *mut *mut c_void,
    ) -> i32;
}

fn text_identifier(bytes: &[u8]) -> kmipkit_unique_identifier_v1_t {
    kmipkit_unique_identifier_v1_t {
        struct_size: u32::try_from(size_of::<kmipkit_unique_identifier_v1_t>())
            .expect("fits in u32"),
        abi_version: 1,
        kind: 1,
        text_data: bytes.as_ptr(),
        text_length: bytes.len() as u64,
        ..unsafe { std::mem::zeroed() }
    }
}

#[test]
fn typed_c_builders_succeed() {
    unsafe {
        let mut psm = ptr::null_mut();
        assert_eq!(
            kmipkit_protection_storage_masks_builder_create(&raw mut psm),
            0
        );
        assert_eq!(kmipkit_protection_storage_masks_builder_add_mask(psm, 1), 0);
        assert_eq!(kmipkit_protection_storage_masks_builder_add_mask(psm, 2), 0);
        let mut psm_struct = ptr::null_mut();
        assert_eq!(
            kmipkit_protection_storage_masks_builder_build(psm, &raw mut psm_struct),
            0
        );
        assert!(!psm_struct.is_null());
        kmipkit_ttlv_structure_release(psm_struct);
        kmipkit_protection_storage_masks_builder_release(psm);

        let mut limits = ptr::null_mut();
        assert_eq!(kmipkit_codec_limits_defaults(&raw mut limits), 0);
        let mut raw_tag = ptr::null_mut();
        assert_eq!(
            kmipkit_ttlv_raw_tag_create(0x0042_00E8, &raw mut raw_tag),
            0
        );
        let mut tag = ptr::null_mut();
        assert_eq!(kmipkit_ttlv_raw_tag_try_checked(raw_tag, &raw mut tag), 0);

        let mut attr_builder = ptr::null_mut();
        assert_eq!(
            kmipkit_attribute_set_builder_create(&raw mut attr_builder),
            0
        );
        let mut val = ptr::null_mut();
        let desc = b"parity-test";
        assert_eq!(
            kmipkit_ttlv_value_text_string(limits, desc.as_ptr(), desc.len() as u64, &raw mut val),
            0
        );
        let mut item = ptr::null_mut();
        assert_eq!(kmipkit_ttlv_item_create(tag, val, limits, &raw mut item), 0);
        assert_eq!(
            kmipkit_attribute_set_builder_add_item(attr_builder, item),
            0
        );
        let mut attrs = ptr::null_mut();
        assert_eq!(
            kmipkit_attribute_set_builder_build(attr_builder, &raw mut attrs),
            0
        );
        assert!(!attrs.is_null());
        kmipkit_attribute_set_release(attrs);
        kmipkit_ttlv_item_release(item);
        kmipkit_ttlv_value_release(val);
        kmipkit_tag_release(tag);
        kmipkit_raw_tag_release(raw_tag);
        kmipkit_codec_limits_release(limits);
        kmipkit_attribute_set_builder_release(attr_builder);

        let mut kws = ptr::null_mut();
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_create(1, &raw mut kws),
            0
        );
        let attr_name = b"Name";
        let name_span = kmipkit_byte_span_v1_t {
            data: attr_name.as_ptr(),
            length: attr_name.len() as u64,
        };
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_add_attribute_name(
                kws,
                &raw const name_span
            ),
            0
        );
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_set_encoding_option(kws, 1),
            0
        );
        let mut kws_struct = ptr::null_mut();
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_build(kws, &raw mut kws_struct),
            0
        );
        assert!(!kws_struct.is_null());
        kmipkit_ttlv_structure_release(kws_struct);
        kmipkit_key_wrapping_specification_builder_release(kws);
    }
}

#[test]
fn fluent_parity_builders_and_batch_version_succeed() {
    unsafe {
        let corr = b"corr-1";
        let corr_span = kmipkit_byte_span_v1_t {
            data: corr.as_ptr(),
            length: corr.len() as u64,
        };
        for ctor in [kmipkit_cancel_builder_create, kmipkit_poll_builder_create] {
            let mut builder = ptr::null_mut();
            assert_eq!(ctor(&raw const corr_span, &raw mut builder), 0);
            assert_eq!(
                kmipkit_fluent_builder_set_asynchronous_indicator(builder, 1),
                0
            );
            assert_eq!(kmipkit_fluent_builder_validate(builder), 0);
            let mut batch_item = ptr::null_mut();
            assert_eq!(
                kmipkit_fluent_builder_build_batch_item(builder, &raw mut batch_item),
                0
            );
            kmipkit_client_batch_item_release(batch_item);
            kmipkit_fluent_builder_release(builder);
        }

        let mut log_builder = ptr::null_mut();
        assert_eq!(
            kmipkit_log_builder_create(&raw const corr_span, &raw mut log_builder),
            0
        );
        assert_eq!(kmipkit_fluent_builder_validate(log_builder), 0);
        kmipkit_fluent_builder_release(log_builder);

        let mut interop_builder = ptr::null_mut();
        assert_eq!(
            kmipkit_interop_builder_create(1, &raw const corr_span, &raw mut interop_builder),
            0
        );
        assert_eq!(kmipkit_fluent_builder_validate(interop_builder), 0);
        kmipkit_fluent_builder_release(interop_builder);

        let mut batch = ptr::null_mut();
        assert_eq!(kmipkit_client_batch_create(&raw mut batch), 0);
        assert_eq!(kmipkit_client_batch_set_protocol_version(batch, 3, 0), 0);
        kmipkit_client_batch_release(batch);
    }
}

#[test]
fn revoke_validation_failure_preserves_request_handle_for_release() {
    unsafe {
        let uid_bytes = b"key-1";
        let mut uid: kmipkit_unique_identifier_v1_t = std::mem::zeroed();
        uid.struct_size =
            u32::try_from(size_of::<kmipkit_unique_identifier_v1_t>()).expect("fits in u32");
        uid.abi_version = 1;
        uid.kind = 1;
        uid.text_data = uid_bytes.as_ptr();
        uid.text_length = uid_bytes.len() as u64;
        let mut reason = ptr::null_mut();
        assert_eq!(
            kmipkit_revocation_reason_create(1, 0, ptr::null(), 0, &raw mut reason),
            0
        );
        let mut req = ptr::null_mut();
        assert_eq!(
            kmipkit_revoke_request_create(&raw const uid, reason, 1, 1_700_000_000, &raw mut req),
            0
        );
        let mut item = ptr::null_mut();
        assert_ne!(kmipkit_client_batch_item_revoke(req, &raw mut item), 0);
        assert!(item.is_null());
        kmipkit_revoke_request_release(req);
    }
}

#[test]
fn extended_fluent_setters_cover_typed_builder_paths() {
    unsafe {
        let uid_bytes = b"fluent-id";
        let uid = text_identifier(uid_bytes);
        let value = b"certificate";
        let value_span = kmipkit_byte_span_v1_t {
            data: value.as_ptr(),
            length: value.len() as u64,
        };

        let mut wrapping = ptr::null_mut();
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_create(1, &raw mut wrapping),
            0
        );
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_set_key_information_v1(
                wrapping,
                0,
                &raw const uid,
                ptr::null_mut()
            ),
            0
        );
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_set_key_information_v1(
                wrapping,
                1,
                &raw const uid,
                ptr::null_mut()
            ),
            0
        );
        assert_ne!(
            kmipkit_key_wrapping_specification_builder_set_key_information_v1(
                wrapping,
                2,
                &raw const uid,
                ptr::null_mut()
            ),
            0
        );
        let mut information = ptr::null_mut();
        assert_eq!(kmipkit_ttlv_structure_create(&raw mut information), 0);
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_set_encryption_key_information(
                wrapping,
                information
            ),
            0
        );
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_set_mac_signature_key_information(
                wrapping,
                information
            ),
            0
        );
        let mut get_builder = ptr::null_mut();
        assert_eq!(
            kmipkit_get_builder_create_v1(&raw const uid, 1, 1, 1, 1, 1, 1, &raw mut get_builder),
            0
        );
        assert_eq!(kmipkit_fluent_builder_validate(get_builder), 0);
        assert_eq!(
            kmipkit_fluent_builder_set_key_wrapping_specification_v1(get_builder, wrapping),
            0
        );
        kmipkit_fluent_builder_release(get_builder);
        kmipkit_key_wrapping_specification_builder_release(wrapping);
        kmipkit_ttlv_structure_release(information);

        let mut login = ptr::null_mut();
        assert_eq!(
            kmipkit_login_builder_create(0, 0, 0, 0, 0, 0, ptr::null_mut(), &raw mut login),
            0
        );
        assert_eq!(
            kmipkit_fluent_builder_set_usage_limits_v1(login, 10, 2, 1),
            0
        );
        kmipkit_fluent_builder_release(login);

        let mut validate = ptr::null_mut();
        assert_eq!(
            kmipkit_validate_builder_create(
                ptr::null(),
                0,
                ptr::null(),
                0,
                0,
                0,
                &raw mut validate
            ),
            0
        );
        assert_eq!(
            kmipkit_validate_builder_add_certificate_v1(validate, 1, &raw const value_span),
            0
        );
        kmipkit_fluent_builder_release(validate);
    }
}

#[test]
fn remaining_fluent_builders_convert_optional_request_fields() {
    unsafe {
        let uid = text_identifier(b"builder-parity-id");
        let mut empty = ptr::null_mut();
        assert_eq!(kmipkit_ttlv_structure_create(&raw mut empty), 0);

        macro_rules! validate_and_release {
            ($builder:expr) => {{
                assert_eq!(kmipkit_fluent_builder_validate($builder), 0);
                let mut item = ptr::null_mut();
                assert_eq!(
                    kmipkit_fluent_builder_build_batch_item($builder, &raw mut item),
                    0
                );
                kmipkit_client_batch_item_release(item);
                kmipkit_fluent_builder_release($builder);
            }};
        }

        let mut discover_empty = ptr::null_mut();
        assert_eq!(
            kmipkit_discover_versions_builder_create(ptr::null(), 0, &raw mut discover_empty),
            0
        );
        validate_and_release!(discover_empty);

        let mut get_constraints = ptr::null_mut();
        assert_eq!(
            kmipkit_get_constraints_builder_create(&raw mut get_constraints),
            0
        );
        validate_and_release!(get_constraints);

        let mut get_usage = ptr::null_mut();
        assert_eq!(
            kmipkit_get_usage_allocation_builder_create(&raw const uid, 1, &raw mut get_usage),
            0
        );
        validate_and_release!(get_usage);

        let mut export = ptr::null_mut();
        assert_eq!(
            kmipkit_export_builder_create(
                &raw const uid,
                1,
                1,
                1,
                1,
                1,
                1,
                ptr::null_mut(),
                &raw mut export,
            ),
            0
        );
        validate_and_release!(export);

        let mut defaults = ptr::null_mut();
        assert_eq!(
            kmipkit_set_defaults_builder_create(empty, &raw mut defaults),
            0
        );
        validate_and_release!(defaults);

        let vendor = b"KMIPKit";
        let vendor_span = kmipkit_byte_span_v1_t {
            data: vendor.as_ptr(),
            length: vendor.len() as u64,
        };
        let mut role = ptr::null_mut();
        assert_eq!(
            kmipkit_set_endpoint_role_builder_create(1, &raw const vendor_span, &raw mut role),
            0
        );
        validate_and_release!(role);

        let mut constraints = ptr::null_mut();
        assert_eq!(
            kmipkit_set_constraints_builder_create(empty, &raw mut constraints),
            0
        );
        assert_eq!(
            kmipkit_set_constraints_builder_add_object_type_v1(constraints, 2),
            0
        );
        validate_and_release!(constraints);

        let mut rng = ptr::null_mut();
        assert_eq!(kmipkit_rng_retrieve_builder_create(16, &raw mut rng), 0);
        validate_and_release!(rng);
        kmipkit_ttlv_structure_release(empty);
    }
}

#[test]
fn optional_fluent_fields_cover_scoped_builder_paths() {
    unsafe {
        let uid_bytes = b"fluent-id";
        let uid = text_identifier(uid_bytes);
        let mut certify = ptr::null_mut();
        assert_eq!(
            kmipkit_certify_builder_create(
                &raw const uid,
                0,
                0,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut certify
            ),
            0
        );
        let mut masks = ptr::null_mut();
        assert_eq!(
            kmipkit_protection_storage_masks_builder_create(&raw mut masks),
            0
        );
        assert_eq!(
            kmipkit_protection_storage_masks_builder_add_mask(masks, 1),
            0
        );
        // The certifier accepts both an optional attribute set and typed masks.
        assert_eq!(
            kmipkit_fluent_builder_set_attribute_set_v1(certify, 0, ptr::null_mut()),
            0
        );
        assert_eq!(
            kmipkit_fluent_builder_set_protection_storage_masks_v1(certify, 0, masks),
            0
        );
        kmipkit_protection_storage_masks_builder_release(masks);
        kmipkit_fluent_builder_release(certify);

        let mut join = ptr::null_mut();
        assert_eq!(
            kmipkit_join_split_key_builder_create(
                2,
                &raw const uid,
                1,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut join
            ),
            0
        );
        assert_eq!(
            kmipkit_join_split_key_builder_set_reference_threshold_v1(join, 0, 2),
            0
        );
        assert_eq!(
            kmipkit_fluent_builder_set_attribute_set_v1(join, 0, ptr::null_mut()),
            0
        );
        kmipkit_fluent_builder_release(join);

        let mut constraints = ptr::null_mut();
        assert_eq!(
            kmipkit_set_constraints_builder_create(ptr::null_mut(), &raw mut constraints),
            0
        );
        assert_eq!(
            kmipkit_set_constraints_builder_add_object_type_v1(constraints, 2),
            0
        );
        kmipkit_fluent_builder_release(constraints);
    }
}

#[test]
fn optional_response_ttlv_helpers_reject_missing_items() {
    unsafe {
        let mut present = 0;
        let mut structure = ptr::null_mut();
        assert_ne!(
            kmipkit_client_batch_item_response_get_constraints_structure(
                ptr::null_mut(),
                &raw mut present,
                &raw mut structure
            ),
            0
        );
        for probe in [
            kmipkit_client_batch_item_response_interop_present,
            kmipkit_client_batch_item_response_log_present,
            kmipkit_client_batch_item_response_set_constraints_present,
            kmipkit_client_batch_item_response_set_defaults_present,
        ] {
            assert_ne!(probe(ptr::null_mut(), &raw mut present), 0);
        }
        assert_ne!(
            kmipkit_client_batch_item_response_poll_ttlv(
                ptr::null_mut(),
                &raw mut present,
                &raw mut structure
            ),
            0
        );
        assert_ne!(
            kmipkit_client_batch_item_response_query_async_requests_ttlv(
                ptr::null_mut(),
                &raw mut present,
                &raw mut structure
            ),
            0
        );
    }
}

#[test]
fn client_batch_and_server_configuration_options_succeed() {
    unsafe {
        let mut batch = ptr::null_mut();
        assert_eq!(kmipkit_client_batch_create(&raw mut batch), 0);
        let correlation = b"server-correlation";
        assert_eq!(
            kmipkit_client_batch_set_server_correlation_value(
                batch,
                correlation.as_ptr(),
                correlation.len() as u64
            ),
            0
        );
        assert_eq!(
            kmipkit_client_batch_set_maximum_response_size(batch, 1024),
            0
        );
        assert_eq!(
            kmipkit_client_batch_set_attestation_capable_indicator(batch, 1),
            0
        );
        assert_eq!(kmipkit_client_batch_add_attestation_type(batch, 1), 0);
        assert_ne!(
            kmipkit_client_batch_set_server_correlation_value(batch, [0xFF].as_ptr(), 1),
            0
        );
        assert_ne!(
            kmipkit_client_batch_set_attestation_capable_indicator(batch, 2),
            0
        );
        assert_ne!(kmipkit_client_batch_set_protocol_version(batch, 1, 0), 0);
        assert_eq!(kmipkit_client_batch_set_protocol_version(batch, 2, 1), 0);
        kmipkit_client_batch_release(batch);

        let mut registry_limits = kmipkit_extension_registry_limits_v1_t {
            struct_size: u32::try_from(size_of::<kmipkit_extension_registry_limits_v1_t>())
                .expect("registry limits size fits ABI field"),
            abi_version: 1,
            max_definitions: 0,
            max_schema_nodes: 0,
            max_child_rules_per_structure: 0,
            max_text_bytes_per_field: 0,
            max_registry_text_bytes: 0,
            max_discriminator_scalar_bytes: 0,
            max_total_discriminator_scalar_bytes: 0,
            max_constraint_members_per_rule: 0,
            max_total_constraint_members: 0,
            max_payload_index_records: 0,
            max_lookup_comparisons: 0,
            max_depth: 0,
        };
        assert_eq!(
            kmipkit_extension_registry_limits_v1_default_values(&raw mut registry_limits),
            0
        );
        let mut registry = ptr::null_mut();
        assert_eq!(
            kmipkit_client_extension_registry_create_v1(
                ptr::null_mut(),
                0,
                &raw const registry_limits,
                &raw mut registry
            ),
            0
        );

        let mut configuration = ptr::null_mut();
        assert_eq!(
            kmipkit_client_configuration_create(registry, &raw mut configuration),
            0
        );
        let s1 = [1u8; 32];
        let s2 = [2u8; 32];
        let mut password_configuration = ptr::null_mut();
        assert_eq!(
            kmipkit_client_configuration_with_server_hashed_password_secrets_v1(
                configuration,
                s1.as_ptr(),
                s1.len() as u64,
                s2.as_ptr(),
                s2.len() as u64,
                &raw mut password_configuration
            ),
            0
        );
        let mut strict_configuration = ptr::null_mut();
        assert_eq!(
            kmipkit_client_configuration_with_strict_endpoint_role_v1(
                password_configuration,
                &raw mut strict_configuration
            ),
            0
        );
        kmipkit_client_configuration_release(strict_configuration);
        kmipkit_client_configuration_release(password_configuration);
        kmipkit_client_configuration_release(configuration);
        kmipkit_client_extension_registry_release(registry);
    }
}

#[test]
fn dispatcher_password_and_legacy_version_paths_are_checked() {
    unsafe {
        let s1 = [1u8; 32];
        let s2 = [2u8; 32];
        let mut dispatcher = ptr::null_mut();
        assert_eq!(
            kmipkit_server_request_dispatcher_create_strict_endpoint_role_v1(&raw mut dispatcher),
            0
        );
        let username = b"service-user";
        assert_eq!(
            kmipkit_server_request_dispatcher_set_hashed_password_v1(
                dispatcher,
                username.as_ptr(),
                username.len() as u64,
                6,
                s1.as_ptr(),
                s1.len() as u64,
                s2.as_ptr(),
                s2.len() as u64,
                1
            ),
            0
        );
        let mut response = ptr::null_mut();
        assert_ne!(
            kmipkit_server_request_dispatcher_dispatch_v4(
                dispatcher,
                ptr::null_mut(),
                ptr::null(),
                &raw mut response
            ),
            0
        );
        assert_ne!(
            kmipkit_server_request_dispatcher_dispatch_v5(
                dispatcher,
                ptr::null_mut(),
                ptr::null(),
                &raw mut response
            ),
            0
        );
        assert_ne!(
            kmipkit_client_listener_set_extension_registry_v1(ptr::null_mut(), ptr::null_mut()),
            0
        );
        kmipkit_server_request_dispatcher_release(dispatcher);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn native_field_inputs_copy_nested_values_and_reject_invalid_types() {
    unsafe {
        let text = b"typed-field";
        let text_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_0094,
            item_type: 0x07,
            number: 0,
            bytes: kmipkit_byte_span_v1_t {
                data: text.as_ptr(),
                length: text.len() as u64,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let nested = kmipkit_fluent_field_v1_t {
            tag: 0x0042_0077,
            item_type: 0x01,
            number: 0,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: &raw const text_field,
            child_count: 1,
        };

        let mut structure = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_structure_from_fields_v1(&raw const nested, 1, &raw mut structure),
            0
        );
        kmipkit_ttlv_structure_release(structure);

        let mut item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_item_from_field_v1(&raw const text_field, &raw mut item),
            0
        );
        kmipkit_ttlv_item_release(item);
        let mut value = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_value_from_field_v1(&raw const text_field, &raw mut value),
            0
        );
        kmipkit_ttlv_value_release(value);

        let native_bytes = b"typed-native-value";
        for item_type in 0x02..=0x0E {
            let typed = kmipkit_fluent_field_v1_t {
                tag: 0x0042_0094,
                item_type,
                number: 1,
                bytes: kmipkit_byte_span_v1_t {
                    data: native_bytes.as_ptr(),
                    length: native_bytes.len() as u64,
                },
                children: ptr::null(),
                child_count: 0,
            };
            assert_eq!(
                kmipkit_fluent_value_from_field_v1(&raw const typed, &raw mut value),
                0,
                "native TTLV item type {item_type:#x} should be accepted"
            );
            kmipkit_ttlv_value_release(value);
        }

        let invalid_boolean = kmipkit_fluent_field_v1_t {
            item_type: 0x06,
            number: 2,
            ..text_field
        };
        assert_ne!(
            kmipkit_fluent_value_from_field_v1(&raw const invalid_boolean, &raw mut value),
            0
        );

        let invalid = kmipkit_fluent_field_v1_t {
            item_type: u32::MAX,
            ..text_field
        };
        assert_ne!(
            kmipkit_fluent_value_from_field_v1(&raw const invalid, &raw mut value),
            0
        );
        assert_ne!(
            kmipkit_fluent_structure_from_fields_v1(&raw const invalid, 1, &raw mut structure),
            0
        );

        let attribute = kmipkit_fluent_field_v1_t {
            tag: 0x0042_002A,
            item_type: 0x02,
            number: 1,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let mut attributes_builder = ptr::null_mut();
        assert_eq!(
            kmipkit_attribute_set_builder_create(&raw mut attributes_builder),
            0
        );
        assert_eq!(
            kmipkit_attribute_set_builder_add_field_v1(attributes_builder, &raw const attribute),
            0
        );
        let mut attributes = ptr::null_mut();
        assert_eq!(
            kmipkit_attribute_set_builder_build(attributes_builder, &raw mut attributes),
            0
        );
        kmipkit_attribute_set_release(attributes);
        kmipkit_attribute_set_builder_release(attributes_builder);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn remaining_typed_c_builders_copy_complete_request_inputs() {
    unsafe {
        let identifier_bytes = b"typed-request-id";
        let identifier = text_identifier(identifier_bytes);
        let mut empty = ptr::null_mut();
        assert_eq!(kmipkit_ttlv_structure_create(&raw mut empty), 0);

        let functions = [1, 2];
        let group = b"SymmetricKey";
        let group_span = kmipkit_byte_span_v1_t {
            data: group.as_ptr(),
            length: group.len() as u64,
        };
        let mut query = ptr::null_mut();
        assert_eq!(
            kmipkit_query_builder_create(
                functions.as_ptr(),
                functions.len() as u64,
                &raw const group_span,
                1,
                &raw mut query,
            ),
            0
        );
        assert_eq!(kmipkit_fluent_builder_validate(query), 0);
        let mut query_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(query, &raw mut query_item),
            0
        );
        kmipkit_client_batch_item_release(query_item);
        kmipkit_fluent_builder_release(query);

        let correlation = b"async-id";
        let correlation_span = kmipkit_byte_span_v1_t {
            data: correlation.as_ptr(),
            length: correlation.len() as u64,
        };
        let async_operations = [0x18];
        let mut async_query = ptr::null_mut();
        assert_eq!(
            kmipkit_query_async_requests_builder_create(
                &raw const correlation_span,
                1,
                async_operations.as_ptr(),
                1,
                &raw mut async_query,
            ),
            0
        );
        assert_eq!(kmipkit_fluent_builder_validate(async_query), 0);
        let mut async_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(async_query, &raw mut async_item),
            0
        );
        kmipkit_client_batch_item_release(async_item);
        kmipkit_fluent_builder_release(async_query);

        let versions = [
            kmipkit_protocol_version_v1_t { major: 2, minor: 1 },
            kmipkit_protocol_version_v1_t { major: 3, minor: 0 },
        ];
        let mut discover = ptr::null_mut();
        assert_eq!(
            kmipkit_discover_versions_builder_create(
                versions.as_ptr(),
                versions.len() as u64,
                &raw mut discover,
            ),
            0
        );
        assert_eq!(kmipkit_fluent_builder_validate(discover), 0);
        let mut discover_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(discover, &raw mut discover_item),
            0
        );
        kmipkit_client_batch_item_release(discover_item);
        kmipkit_fluent_builder_release(discover);

        let certificate_bytes = b"certificate-der";
        let certificate_type = kmipkit_fluent_field_v1_t {
            tag: 0x0042_001D,
            item_type: 0x05,
            number: 1,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let certificate_value = kmipkit_fluent_field_v1_t {
            tag: 0x0042_001E,
            item_type: 0x08,
            number: 0,
            bytes: kmipkit_byte_span_v1_t {
                data: certificate_bytes.as_ptr(),
                length: certificate_bytes.len() as u64,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let certificate_fields = [certificate_type, certificate_value];
        let mut certificate = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_structure_from_fields_v1(
                certificate_fields.as_ptr(),
                certificate_fields.len() as u64,
                &raw mut certificate,
            ),
            0
        );
        let mut validate = ptr::null_mut();
        assert_eq!(
            kmipkit_validate_builder_create(
                &raw const certificate,
                1,
                &raw const identifier,
                1,
                1,
                1_700_000_000,
                &raw mut validate,
            ),
            0
        );
        assert_eq!(kmipkit_fluent_builder_validate(validate), 0);
        let mut validate_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(validate, &raw mut validate_item),
            0
        );
        kmipkit_client_batch_item_release(validate_item);
        kmipkit_fluent_builder_release(validate);
        kmipkit_ttlv_structure_release(certificate);

        let mut number = ptr::null_mut();
        assert_eq!(kmipkit_ttlv_value_integer(1, &raw mut number), 0);
        let attribute_reference = kmipkit_attribute_reference_v1_t {
            struct_size: u32::try_from(size_of::<kmipkit_attribute_reference_v1_t>())
                .expect("attribute reference size fits ABI field"),
            abi_version: 1,
            kind: 1,
            reserved: 0,
            tag_value: 0x0042_0095,
            reserved2: 0,
            vendor_identification_data: ptr::null(),
            vendor_identification_length: 0,
            attribute_name_data: ptr::null(),
            attribute_name_length: 0,
        };
        let mut adjust = ptr::null_mut();
        assert_eq!(
            kmipkit_adjust_attribute_builder_create(
                &raw const identifier,
                &raw const attribute_reference,
                1,
                number,
                &raw mut adjust,
            ),
            0
        );
        assert_eq!(kmipkit_fluent_builder_validate(adjust), 0);
        let mut adjust_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(adjust, &raw mut adjust_item),
            0
        );
        kmipkit_client_batch_item_release(adjust_item);
        kmipkit_fluent_builder_release(adjust);
        kmipkit_ttlv_value_release(number);

        let mut attributes_builder = ptr::null_mut();
        assert_eq!(
            kmipkit_attribute_set_builder_create(&raw mut attributes_builder),
            0
        );
        let output_algorithm = kmipkit_fluent_field_v1_t {
            tag: 0x0042_0028,
            item_type: 0x05,
            number: 3,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let output_length = kmipkit_fluent_field_v1_t {
            tag: 0x0042_002A,
            item_type: 0x02,
            number: 256,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: ptr::null(),
            child_count: 0,
        };
        assert_eq!(
            kmipkit_attribute_set_builder_add_field_v1(
                attributes_builder,
                &raw const output_algorithm,
            ),
            0
        );
        assert_eq!(
            kmipkit_attribute_set_builder_add_field_v1(
                attributes_builder,
                &raw const output_length,
            ),
            0
        );
        let mut attributes = ptr::null_mut();
        assert_eq!(
            kmipkit_attribute_set_builder_build(attributes_builder, &raw mut attributes),
            0
        );
        kmipkit_attribute_set_builder_release(attributes_builder);
        let derivation_salt = b"salt";
        let salt_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_0084,
            item_type: 0x08,
            number: 0,
            bytes: kmipkit_byte_span_v1_t {
                data: derivation_salt.as_ptr(),
                length: derivation_salt.len() as u64,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let iteration_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_003C,
            item_type: 0x02,
            number: 100,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let parameter_fields = [salt_field, iteration_field];
        let mut parameters = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_structure_from_fields_v1(
                parameter_fields.as_ptr(),
                parameter_fields.len() as u64,
                &raw mut parameters,
            ),
            0
        );
        let mut derive = ptr::null_mut();
        assert_eq!(
            kmipkit_derive_key_builder_create(
                2,
                &raw const identifier,
                1,
                1,
                parameters,
                attributes,
                &raw mut derive,
            ),
            0
        );
        assert_eq!(kmipkit_fluent_builder_validate(derive), 0);
        let mut derive_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(derive, &raw mut derive_item),
            0
        );
        kmipkit_client_batch_item_release(derive_item);
        kmipkit_fluent_builder_release(derive);
        kmipkit_attribute_set_release(attributes);
        kmipkit_ttlv_structure_release(parameters);

        let mut delegated = ptr::null_mut();
        assert_eq!(
            kmipkit_delegated_login_builder_create(
                empty,
                1,
                60,
                0,
                0,
                1,
                2,
                ptr::null_mut(),
                &raw mut delegated,
            ),
            0
        );
        assert_eq!(
            kmipkit_delegated_login_builder_add_operation_v1(delegated, 0x18),
            0
        );
        let right_operations = [0x18];
        assert_eq!(
            kmipkit_delegated_login_builder_add_right_v1(
                delegated,
                right_operations.as_ptr(),
                1,
                &raw const identifier,
                1,
                &raw const group_span,
                1,
                1,
                100,
                10,
                1,
            ),
            0
        );
        assert_eq!(kmipkit_fluent_builder_validate(delegated), 0);
        let mut delegated_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(delegated, &raw mut delegated_item),
            0
        );
        kmipkit_client_batch_item_release(delegated_item);
        kmipkit_fluent_builder_release(delegated);
        kmipkit_ttlv_structure_release(empty);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn fluent_parity_conformance_review_variants_build_complete_requests() {
    unsafe {
        let identifier = text_identifier(b"coverage-key");
        let second_identifier = text_identifier(b"coverage-split-key");
        let name = b"Name";
        let name_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_0007,
            item_type: 0x07,
            number: 0,
            bytes: kmipkit_byte_span_v1_t {
                data: name.as_ptr(),
                length: name.len() as u64,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let mut attribute_structure = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_structure_from_fields_v1(
                &raw const name_field,
                1,
                &raw mut attribute_structure,
            ),
            0
        );
        let key_material = [0xA5_u8; 32];
        let key_material_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_0043,
            item_type: 0x08,
            number: 0,
            bytes: kmipkit_byte_span_v1_t {
                data: key_material.as_ptr(),
                length: key_material.len() as u64,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let key_value_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_0045,
            item_type: 0x01,
            number: 0,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: &raw const key_material_field,
            child_count: 1,
        };
        let key_block_fields = [
            kmipkit_fluent_field_v1_t {
                tag: 0x0042_0042,
                item_type: 0x05,
                number: 1,
                bytes: kmipkit_byte_span_v1_t {
                    data: ptr::null(),
                    length: 0,
                },
                children: ptr::null(),
                child_count: 0,
            },
            key_value_field,
            kmipkit_fluent_field_v1_t {
                tag: 0x0042_0028,
                item_type: 0x05,
                number: 3,
                bytes: kmipkit_byte_span_v1_t {
                    data: ptr::null(),
                    length: 0,
                },
                children: ptr::null(),
                child_count: 0,
            },
            kmipkit_fluent_field_v1_t {
                tag: 0x0042_002A,
                item_type: 0x02,
                number: 256,
                bytes: kmipkit_byte_span_v1_t {
                    data: ptr::null(),
                    length: 0,
                },
                children: ptr::null(),
                child_count: 0,
            },
        ];
        let key_block_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_0040,
            item_type: 0x01,
            number: 0,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: key_block_fields.as_ptr(),
            child_count: key_block_fields.len() as u64,
        };
        let symmetric_key_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_008F,
            item_type: 0x01,
            number: 0,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: &raw const key_block_field,
            child_count: 1,
        };
        let mut register_object = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_structure_from_fields_v1(
                &raw const symmetric_key_field,
                1,
                &raw mut register_object,
            ),
            0
        );
        let mut attribute_builder = ptr::null_mut();
        assert_eq!(
            kmipkit_attribute_set_builder_create(&raw mut attribute_builder),
            0
        );
        let algorithm_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_0028,
            item_type: 0x05,
            number: 3,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let length_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_002A,
            item_type: 0x02,
            number: 256,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: ptr::null(),
            child_count: 0,
        };
        let usage_mask_field = kmipkit_fluent_field_v1_t {
            tag: 0x0042_002C,
            item_type: 0x02,
            number: 3,
            bytes: kmipkit_byte_span_v1_t {
                data: ptr::null(),
                length: 0,
            },
            children: ptr::null(),
            child_count: 0,
        };
        assert_eq!(
            kmipkit_attribute_set_builder_add_field_v1(
                attribute_builder,
                &raw const algorithm_field,
            ),
            0
        );
        assert_eq!(
            kmipkit_attribute_set_builder_add_field_v1(attribute_builder, &raw const length_field,),
            0
        );
        assert_eq!(
            kmipkit_attribute_set_builder_add_field_v1(
                attribute_builder,
                &raw const usage_mask_field,
            ),
            0
        );
        let mut attributes = ptr::null_mut();
        assert_eq!(
            kmipkit_attribute_set_builder_build(attribute_builder, &raw mut attributes),
            0
        );
        kmipkit_attribute_set_builder_release(attribute_builder);
        let mut wrong_item_builder = ptr::null_mut();
        assert_eq!(
            kmipkit_attribute_set_builder_create(&raw mut wrong_item_builder),
            0
        );
        assert_ne!(
            kmipkit_attribute_set_builder_add_item(wrong_item_builder, attribute_structure),
            0
        );
        kmipkit_attribute_set_builder_release(wrong_item_builder);

        let mut masks = ptr::null_mut();
        assert_eq!(
            kmipkit_protection_storage_masks_builder_create(&raw mut masks),
            0
        );
        assert_eq!(
            kmipkit_protection_storage_masks_builder_add_mask(masks, 1),
            0
        );
        let mut masks_structure = ptr::null_mut();
        assert_eq!(
            kmipkit_protection_storage_masks_builder_build(masks, &raw mut masks_structure),
            0
        );

        let prime_field_size = [1_u8, 2, 3, 4];
        let prime_span = kmipkit_byte_span_v1_t {
            data: prime_field_size.as_ptr(),
            length: prime_field_size.len() as u64,
        };
        let mut split = ptr::null_mut();
        assert_eq!(
            kmipkit_create_split_key_builder_create(
                2,
                &raw const identifier,
                2,
                2,
                1,
                &raw const prime_span,
                attributes,
                masks_structure,
                &raw mut split,
            ),
            0
        );
        let mut split_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(split, &raw mut split_item),
            0
        );
        kmipkit_client_batch_item_release(split_item);
        kmipkit_fluent_builder_release(split);

        let split_identifiers = [identifier, second_identifier];
        let mut join = ptr::null_mut();
        assert_eq!(
            kmipkit_join_split_key_builder_create(
                2,
                split_identifiers.as_ptr(),
                split_identifiers.len() as u64,
                1,
                1,
                attributes,
                masks_structure,
                &raw mut join,
            ),
            0
        );
        assert_eq!(
            kmipkit_join_split_key_builder_set_reference_threshold_v1(join, 0, 2),
            0
        );
        assert_eq!(
            kmipkit_join_split_key_builder_set_reference_threshold_v1(join, 1, 2),
            0
        );
        let mut join_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(join, &raw mut join_item),
            0
        );
        kmipkit_client_batch_item_release(join_item);
        kmipkit_fluent_builder_release(join);

        let mut register = ptr::null_mut();
        assert_eq!(
            kmipkit_register_builder_create(
                2,
                attributes,
                register_object,
                masks_structure,
                &raw mut register,
            ),
            0
        );
        let mut register_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(register, &raw mut register_item),
            0
        );
        kmipkit_client_batch_item_release(register_item);
        kmipkit_fluent_builder_release(register);

        let mut import = ptr::null_mut();
        assert_eq!(
            kmipkit_import_builder_create(
                &raw const identifier,
                2,
                1,
                1,
                1,
                1,
                attributes,
                register_object,
                &raw mut import,
            ),
            0
        );
        let mut import_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(import, &raw mut import_item),
            0
        );
        kmipkit_client_batch_item_release(import_item);
        kmipkit_fluent_builder_release(import);

        let attribute_reference = kmipkit_attribute_reference_v1_t {
            struct_size: u32::try_from(size_of::<kmipkit_attribute_reference_v1_t>())
                .expect("attribute reference size fits ABI field"),
            abi_version: 1,
            kind: 2,
            reserved: 0,
            tag_value: 0,
            reserved2: 0,
            vendor_identification_data: b"ExampleVendor".as_ptr(),
            vendor_identification_length: 13,
            attribute_name_data: name.as_ptr(),
            attribute_name_length: name.len() as u64,
        };
        let mut adjust = ptr::null_mut();
        assert_eq!(
            kmipkit_adjust_attribute_builder_create(
                &raw const identifier,
                &raw const attribute_reference,
                1,
                ptr::null_mut(),
                &raw mut adjust,
            ),
            0
        );
        let mut adjust_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(adjust, &raw mut adjust_item),
            0
        );
        kmipkit_client_batch_item_release(adjust_item);
        kmipkit_fluent_builder_release(adjust);

        let invalid_reference = kmipkit_attribute_reference_v1_t {
            kind: 0,
            ..attribute_reference
        };
        let mut invalid_adjust = ptr::null_mut();
        assert_ne!(
            kmipkit_adjust_attribute_builder_create(
                &raw const identifier,
                &raw const invalid_reference,
                1,
                ptr::null_mut(),
                &raw mut invalid_adjust,
            ),
            0
        );
        assert!(invalid_adjust.is_null());

        let mut modify_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_item_from_field_v1(&raw const name_field, &raw mut modify_item),
            0
        );
        let mut modify = ptr::null_mut();
        assert_eq!(
            kmipkit_modify_attribute_builder_create(
                &raw const identifier,
                ptr::null_mut(),
                modify_item,
                &raw mut modify,
            ),
            0
        );
        let mut modify_batch_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(modify, &raw mut modify_batch_item),
            0
        );
        kmipkit_client_batch_item_release(modify_batch_item);
        kmipkit_fluent_builder_release(modify);
        kmipkit_ttlv_item_release(modify_item);

        let mut wrapping = ptr::null_mut();
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_create(1, &raw mut wrapping),
            0
        );
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_set_key_information_v1(
                wrapping,
                0,
                &raw const identifier,
                ptr::null_mut(),
            ),
            0
        );
        let mut unaligned_storage = [0_u8; size_of::<kmipkit_byte_span_v1_t>() + 1];
        let unaligned_span = unaligned_storage.as_mut_ptr().add(1).cast();
        assert_ne!(
            kmipkit_key_wrapping_specification_builder_add_attribute_name(wrapping, unaligned_span),
            0
        );
        let wrapping_name_span = kmipkit_byte_span_v1_t {
            data: name.as_ptr(),
            length: name.len() as u64,
        };
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_add_attribute_name(
                wrapping,
                &raw const wrapping_name_span,
            ),
            0
        );
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_set_encoding_option(wrapping, 1),
            0
        );
        let mut wrapping_structure = ptr::null_mut();
        assert_eq!(
            kmipkit_key_wrapping_specification_builder_build(wrapping, &raw mut wrapping_structure,),
            0
        );
        let mut export = ptr::null_mut();
        assert_eq!(
            kmipkit_export_builder_create(
                &raw const identifier,
                1,
                1,
                1,
                1,
                0,
                0,
                wrapping_structure,
                &raw mut export,
            ),
            0
        );
        let mut export_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(export, &raw mut export_item),
            0
        );
        kmipkit_client_batch_item_release(export_item);
        kmipkit_fluent_builder_release(export);
        kmipkit_key_wrapping_specification_builder_release(wrapping);
        kmipkit_ttlv_structure_release(wrapping_structure);

        let mut invalid_query = ptr::null_mut();
        assert_ne!(
            kmipkit_query_builder_create(ptr::null(), 1, ptr::null(), 0, &raw mut invalid_query,),
            0
        );
        assert!(invalid_query.is_null());

        let mut rekey_pair = ptr::null_mut();
        assert_eq!(
            kmipkit_rekey_key_pair_builder_create(
                &raw const identifier,
                1,
                1,
                attribute_structure,
                attribute_structure,
                attribute_structure,
                masks_structure,
                masks_structure,
                masks_structure,
                &raw mut rekey_pair,
            ),
            0
        );
        for scope in 1..=3 {
            assert_eq!(
                kmipkit_fluent_builder_set_attribute_set_v1(rekey_pair, scope, attributes),
                0
            );
            assert_eq!(
                kmipkit_fluent_builder_set_protection_storage_masks_v1(rekey_pair, scope, masks),
                0
            );
        }
        let mut rekey_item = ptr::null_mut();
        assert_eq!(
            kmipkit_fluent_builder_build_batch_item(rekey_pair, &raw mut rekey_item),
            0
        );
        kmipkit_client_batch_item_release(rekey_item);
        kmipkit_fluent_builder_release(rekey_pair);

        let mut request_builder = ptr::null_mut();
        let correlation = b"coverage-correlation";
        let correlation_span = kmipkit_byte_span_v1_t {
            data: correlation.as_ptr(),
            length: correlation.len() as u64,
        };
        assert_eq!(
            kmipkit_cancel_builder_create(&raw const correlation_span, &raw mut request_builder),
            0
        );
        let mut response = ptr::null_mut();
        assert_ne!(
            kmipkit_fluent_builder_execute_with_options_v1(
                request_builder,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
                &raw mut response,
            ),
            0
        );
        let mut options: kmipkit_request_options_v1_t = std::mem::zeroed();
        options.struct_size = u32::try_from(size_of::<kmipkit_request_options_v1_t>())
            .expect("request options size fits ABI field");
        options.abi_version = 1;
        assert_ne!(
            kmipkit_fluent_builder_execute_with_options_v1(
                request_builder,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw const options,
                &raw mut response,
            ),
            0
        );
        kmipkit_fluent_builder_release(request_builder);

        kmipkit_attribute_set_release(attributes);
        kmipkit_ttlv_structure_release(attribute_structure);
        kmipkit_ttlv_structure_release(register_object);
        kmipkit_ttlv_structure_release(masks_structure);
        kmipkit_protection_storage_masks_builder_release(masks);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn fluent_c_abi_rejects_null_outputs_and_required_handles() {
    unsafe {
        let payload = b"c-abi-validation";
        let span = kmipkit_byte_span_v1_t {
            data: payload.as_ptr(),
            length: payload.len() as u64,
        };
        let uid = text_identifier(payload);
        let mut output = ptr::null_mut();

        // Every constructor must reject a missing output slot before creating
        // an owned handle.
        assert_ne!(
            kmipkit_protection_storage_masks_builder_create(ptr::null_mut()),
            0
        );
        assert_ne!(kmipkit_attribute_set_builder_create(ptr::null_mut()), 0);
        assert_ne!(
            kmipkit_key_wrapping_specification_builder_create(1, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_cancel_builder_create(&raw const span, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_poll_builder_create(&raw const span, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_log_builder_create(&raw const span, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_interop_builder_create(1, &raw const span, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_login_builder_create(0, 0, 0, 0, 0, 0, ptr::null_mut(), ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_validate_builder_create(ptr::null(), 0, ptr::null(), 0, 0, 0, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_adjust_attribute_builder_create(
                ptr::null(),
                ptr::null(),
                1,
                ptr::null_mut(),
                ptr::null_mut()
            ),
            0
        );
        assert_ne!(
            kmipkit_derive_key_builder_create(
                2,
                ptr::null(),
                0,
                1,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut()
            ),
            0
        );
        assert_ne!(
            kmipkit_discover_versions_builder_create(ptr::null(), 0, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_query_builder_create(ptr::null(), 0, ptr::null(), 0, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_query_async_requests_builder_create(
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null_mut()
            ),
            0
        );
        assert_ne!(
            kmipkit_delegated_login_builder_create(
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut()
            ),
            0
        );
        assert_ne!(
            kmipkit_certify_builder_create(
                ptr::null(),
                0,
                0,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut()
            ),
            0
        );
        assert_ne!(
            kmipkit_join_split_key_builder_create(
                2,
                ptr::null(),
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut()
            ),
            0
        );
        assert_ne!(kmipkit_get_constraints_builder_create(ptr::null_mut()), 0);
        assert_ne!(
            kmipkit_get_usage_allocation_builder_create(&raw const uid, 1, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_set_constraints_builder_create(ptr::null_mut(), ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_set_defaults_builder_create(ptr::null_mut(), ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_set_endpoint_role_builder_create(1, &raw const span, ptr::null_mut()),
            0
        );
        assert_ne!(kmipkit_rng_retrieve_builder_create(16, ptr::null_mut()), 0);

        // Null handles are rejected consistently by mutators and consumers.
        assert_ne!(
            kmipkit_protection_storage_masks_builder_add_mask(ptr::null_mut(), 1),
            0
        );
        assert_ne!(
            kmipkit_protection_storage_masks_builder_build(ptr::null_mut(), &raw mut output),
            0
        );
        assert_ne!(
            kmipkit_attribute_set_builder_add_item(ptr::null_mut(), ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_attribute_set_builder_build(ptr::null_mut(), &raw mut output),
            0
        );
        assert_ne!(
            kmipkit_key_wrapping_specification_builder_set_key_information_v1(
                ptr::null_mut(),
                0,
                &raw const uid,
                ptr::null_mut()
            ),
            0
        );
        assert_ne!(
            kmipkit_key_wrapping_specification_builder_set_encryption_key_information(
                ptr::null_mut(),
                ptr::null_mut()
            ),
            0
        );
        assert_ne!(
            kmipkit_key_wrapping_specification_builder_set_mac_signature_key_information(
                ptr::null_mut(),
                ptr::null_mut()
            ),
            0
        );
        assert_ne!(
            kmipkit_key_wrapping_specification_builder_add_attribute_name(
                ptr::null_mut(),
                &raw const span
            ),
            0
        );
        assert_ne!(
            kmipkit_key_wrapping_specification_builder_set_encoding_option(ptr::null_mut(), 1),
            0
        );
        assert_ne!(
            kmipkit_key_wrapping_specification_builder_build(ptr::null_mut(), &raw mut output),
            0
        );
        assert_ne!(
            kmipkit_fluent_builder_set_asynchronous_indicator(ptr::null_mut(), 1),
            0
        );
        assert_ne!(kmipkit_fluent_builder_validate(ptr::null_mut()), 0);
        assert_ne!(
            kmipkit_fluent_builder_build_batch_item(ptr::null_mut(), &raw mut output),
            0
        );
        assert!(output.is_null());

        let mut cancel = ptr::null_mut();
        assert_eq!(
            kmipkit_cancel_builder_create(&raw const span, &raw mut cancel),
            0
        );
        assert_ne!(
            kmipkit_fluent_builder_set_key_wrapping_specification_v1(cancel, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_fluent_builder_set_attribute_set_v1(cancel, u32::MAX, ptr::null_mut()),
            0
        );
        assert_ne!(
            kmipkit_fluent_builder_set_protection_storage_masks_v1(
                cancel,
                u32::MAX,
                ptr::null_mut()
            ),
            0
        );
        kmipkit_fluent_builder_release(cancel);
    }
}
