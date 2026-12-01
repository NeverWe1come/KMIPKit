#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr;

use kmipkit_ffi::{kmipkit_byte_span_v1_t, kmipkit_unique_identifier_v1_t};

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
    fn kmipkit_fluent_builder_release(builder: *mut c_void);

    fn kmipkit_client_batch_create(out_batch: *mut *mut c_void) -> i32;
    fn kmipkit_client_batch_set_protocol_version(batch: *mut c_void, major: u32, minor: u32)
    -> i32;
    fn kmipkit_client_batch_release(batch: *mut c_void);
    fn kmipkit_client_batch_item_release(item: *mut c_void);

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
    fn kmipkit_ttlv_value_release(value: *mut c_void);
    fn kmipkit_ttlv_item_create(
        tag: *mut c_void,
        value: *mut c_void,
        limits: *mut c_void,
        out_item: *mut *mut c_void,
    ) -> i32;
    fn kmipkit_ttlv_item_release(item: *mut c_void);
    fn kmipkit_ttlv_structure_release(structure: *mut c_void);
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
