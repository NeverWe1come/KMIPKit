"""Private CFFI declarations for the Rust-backed client and fluent adapters.

The public API manifest and generated C header remain canonical. This module
declares the C ABI symbols needed by the Python CFFI wrappers.
"""

from __future__ import annotations

import os

if os.environ.get("SPHINX_BUILD"):
    from unittest.mock import MagicMock

    ffi = MagicMock()
    lib = MagicMock()
else:
    from cffi import FFI

    from ._ffi import _bundled_path

    ffi = FFI()
    ffi.cdef(
    """
    typedef unsigned char uint8_t;
    typedef unsigned int uint32_t;
    typedef int int32_t;
    typedef unsigned long long uint64_t;
    typedef long long int64_t;
    typedef unsigned short uint16_t;
    typedef unsigned long long uintptr_t;

    int32_t kmipkit_credential_type_from_raw(uint32_t raw, uint32_t *out_raw);
    typedef struct kmipkit_client_configuration_t kmipkit_client_configuration_t;
    typedef struct kmipkit_client_extension_registry_t kmipkit_client_extension_registry_t;
    typedef struct kmipkit_transport_config_t kmipkit_transport_config_t;
    typedef struct kmipkit_client_t kmipkit_client_t;
    typedef struct kmipkit_validation_report_t kmipkit_validation_report_t;
    typedef struct kmipkit_symmetric_key_builder_t kmipkit_symmetric_key_builder_t;
    typedef struct kmipkit_create_builder_t kmipkit_create_builder_t;
    typedef struct kmipkit_kmip30_operation_builder_t kmipkit_kmip30_operation_builder_t;
    typedef struct kmipkit_create_credential_object_t kmipkit_create_credential_object_t;
    typedef struct kmipkit_create_key_pair_builder_t kmipkit_create_key_pair_builder_t;
    typedef struct kmipkit_set_attribute_builder_t kmipkit_set_attribute_builder_t;
    typedef struct kmipkit_add_attribute_builder_t kmipkit_add_attribute_builder_t;
    typedef struct kmipkit_delete_attribute_builder_t kmipkit_delete_attribute_builder_t;
    typedef struct kmipkit_crypto_operation_builder_t kmipkit_crypto_operation_builder_t;
    typedef struct kmipkit_client_batch_t kmipkit_client_batch_t;
    typedef struct kmipkit_client_batch_response_t kmipkit_client_batch_response_t;
    typedef struct kmipkit_client_batch_item_response_t kmipkit_client_batch_item_response_t;
    typedef struct kmipkit_secret_bytes_t kmipkit_secret_bytes_t;
    void kmipkit_secret_bytes_release(kmipkit_secret_bytes_t *);
    int32_t kmipkit_client_batch_item_response_ttlv_hex(kmipkit_client_batch_item_response_t *, struct kmipkit_codec_limits_t *, kmipkit_secret_bytes_t **);
    int32_t kmipkit_client_batch_item_response_json(kmipkit_client_batch_item_response_t *, struct kmipkit_codec_limits_t *, kmipkit_secret_bytes_t **);
    int32_t kmipkit_client_batch_item_response_xml(kmipkit_client_batch_item_response_t *, struct kmipkit_codec_limits_t *, kmipkit_secret_bytes_t **);
    typedef struct kmipkit_client_batch_item_t kmipkit_client_batch_item_t;
    typedef struct kmipkit_client_async_operation_outcome_t kmipkit_client_async_operation_outcome_t;
    typedef struct kmipkit_cancel_request_t kmipkit_cancel_request_t;
    typedef struct kmipkit_poll_request_t kmipkit_poll_request_t;
    typedef struct kmipkit_process_request_t kmipkit_process_request_t;
    typedef struct kmipkit_query_async_requests_request_t kmipkit_query_async_requests_request_t;
    typedef struct kmipkit_add_attribute_request_t kmipkit_add_attribute_request_t;
    typedef struct kmipkit_adjust_attribute_request_t kmipkit_adjust_attribute_request_t;
    typedef struct kmipkit_delete_attribute_request_t kmipkit_delete_attribute_request_t;
    typedef struct kmipkit_modify_attribute_request_t kmipkit_modify_attribute_request_t;
    typedef struct kmipkit_set_attribute_request_t kmipkit_set_attribute_request_t;
    int32_t kmipkit_set_attribute_builder_build_request(
        kmipkit_set_attribute_builder_t *, kmipkit_set_attribute_request_t **);
    int32_t kmipkit_add_attribute_builder_build_request(
        kmipkit_add_attribute_builder_t *, kmipkit_add_attribute_request_t **);
    int32_t kmipkit_delete_attribute_builder_build_request(
        kmipkit_delete_attribute_builder_t *, kmipkit_delete_attribute_request_t **);
    typedef struct kmipkit_get_attributes_request_t kmipkit_get_attributes_request_t;
    typedef struct kmipkit_get_attribute_list_request_t kmipkit_get_attribute_list_request_t;
    typedef struct kmipkit_usage_allocation_context_t kmipkit_usage_allocation_context_t;
    typedef struct kmipkit_split_key_reference_t kmipkit_split_key_reference_t;
    typedef struct kmipkit_register_request_t kmipkit_register_request_t;
    typedef struct kmipkit_attribute_set_t kmipkit_attribute_set_t;
    typedef struct kmipkit_ttlv_structure_t kmipkit_ttlv_structure_t;
    typedef struct kmipkit_ttlv_item_t kmipkit_ttlv_item_t;
    typedef struct kmipkit_ttlv_item_view_t kmipkit_ttlv_item_view_t;
    typedef struct kmipkit_ttlv_value_t kmipkit_ttlv_value_t;
    typedef struct kmipkit_ttlv_value_view_t kmipkit_ttlv_value_view_t;
    typedef struct kmipkit_extension_information_t kmipkit_extension_information_t;
    int32_t kmipkit_ttlv_value_view_copy_bytes(
        kmipkit_ttlv_value_view_t *view, uint8_t *buffer, uint64_t capacity);
    typedef struct kmipkit_authentication_t kmipkit_authentication_t;
    typedef struct kmipkit_cryptographic_parameters_t kmipkit_cryptographic_parameters_t;
    typedef struct kmipkit_cryptographic_parameters_fields_v1_t {
        uint32_t struct_size;
        uint32_t abi_version;
        uint8_t block_cipher_mode_present;
        uint32_t block_cipher_mode;
        uint8_t padding_method_present;
        uint32_t padding_method;
        uint8_t hashing_algorithm_present;
        uint32_t hashing_algorithm;
        uint8_t key_role_type_present;
        uint32_t key_role_type;
        uint8_t digital_signature_algorithm_present;
        uint32_t digital_signature_algorithm;
        uint8_t cryptographic_algorithm_present;
        uint32_t cryptographic_algorithm;
        uint8_t random_iv_present;
        uint8_t random_iv;
        uint8_t iv_length_present;
        int32_t iv_length;
        uint8_t tag_length_present;
        int32_t tag_length;
        uint8_t fixed_field_length_present;
        int32_t fixed_field_length;
        uint8_t invocation_field_length_present;
        int32_t invocation_field_length;
        uint8_t counter_length_present;
        int32_t counter_length;
        uint8_t initial_counter_value_present;
        int32_t initial_counter_value;
        uint8_t salt_length_present;
        int32_t salt_length;
        uint8_t mask_generator_present;
        uint32_t mask_generator;
        uint8_t mask_generator_hashing_algorithm_present;
        uint32_t mask_generator_hashing_algorithm;
        uint8_t p_source_present;
        const uint8_t *p_source;
        uint64_t p_source_length;
        uint8_t trailer_field_present;
        int32_t trailer_field;
    } kmipkit_cryptographic_parameters_fields_v1_t;
    int32_t kmipkit_cryptographic_parameters_from_fields_v1(
        const kmipkit_cryptographic_parameters_fields_v1_t *fields,
        kmipkit_cryptographic_parameters_t **out_parameters);
    int32_t kmipkit_cryptographic_parameters_from_ttlv(
        kmipkit_ttlv_structure_t *structure,
        kmipkit_cryptographic_parameters_t **out_parameters);
    int32_t kmipkit_cryptographic_parameters_into_ttlv(
        kmipkit_cryptographic_parameters_t *parameters,
        kmipkit_ttlv_structure_t **out_structure);
    int32_t kmipkit_cryptographic_parameters_read_fields_v1(
        kmipkit_cryptographic_parameters_t *parameters,
        kmipkit_cryptographic_parameters_fields_v1_t *out_fields);
    void kmipkit_cryptographic_parameters_release(
        kmipkit_cryptographic_parameters_t *parameters);
    int32_t kmipkit_client_batch_set_authentication(
        kmipkit_client_batch_t *batch, kmipkit_authentication_t *authentication);
    int32_t kmipkit_attribute_set_create(
        kmipkit_ttlv_structure_t *items, kmipkit_attribute_set_t **out_attribute_set);
    int32_t kmipkit_typed_attribute_from_item(
        uint32_t expected_tag, kmipkit_ttlv_item_t *item, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_typed_attribute_from_value(
        uint32_t expected_tag, kmipkit_ttlv_value_t *value, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_typed_attribute_value(
        uint32_t expected_tag, kmipkit_ttlv_item_t *item, kmipkit_ttlv_value_t **out_value);
    int32_t kmipkit_managed_object_from_item(
        uint32_t object_type, kmipkit_ttlv_item_t *item, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_managed_object_from_fields(
        uint32_t object_type, kmipkit_ttlv_item_t **fields, uint64_t field_count,
        kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_key_block_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_key_value_from_fields(
        uint32_t format_raw, kmipkit_ttlv_item_t **fields, uint64_t field_count,
        kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_key_material_from_fields(
        uint32_t format_raw, kmipkit_ttlv_item_t **fields, uint64_t field_count,
        kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_key_wrapping_data_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_certificate_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_symmetric_key_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_public_key_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_private_key_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_split_key_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_secret_data_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_opaque_object_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_pgp_key_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_certificate_request_from_fields(
        kmipkit_ttlv_item_t **fields, uint64_t field_count, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_key_block_from_item(
        kmipkit_ttlv_item_t *item, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_key_value_from_item(
        uint32_t format_raw, kmipkit_ttlv_item_t *item, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_key_material_from_item(
        uint32_t format_raw, kmipkit_ttlv_item_t *item, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_managed_value_field_read(
        uint32_t owner_kind, uint32_t context_raw, kmipkit_ttlv_item_t *item,
        uint32_t field_tag, uint32_t read_kind, uint8_t *out_present,
        uint8_t *out_item_type, uint32_t *out_enumeration, int32_t *out_integer,
        uint8_t *out_bytes, uint64_t byte_capacity, uint64_t *out_byte_length);
    int32_t kmipkit_managed_value_field_item_read(
        uint32_t owner_kind, uint32_t context_raw, kmipkit_ttlv_item_t *item,
        uint32_t field_tag, uint8_t *out_present, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_key_wrapping_data_from_item(
        kmipkit_ttlv_item_t *item, kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_attribute_set_try_push(
        kmipkit_attribute_set_t *attributes, kmipkit_ttlv_item_t *item);
    int32_t kmipkit_attribute_set_try_push_typed(
        kmipkit_attribute_set_t *attributes, uint32_t expected_tag,
        kmipkit_ttlv_item_t *item);
    int32_t kmipkit_attribute_set_typed_count(
        kmipkit_attribute_set_t *attributes, uint32_t expected_tag, uint64_t *out_count);
    int32_t kmipkit_attribute_set_typed_at(
        kmipkit_attribute_set_t *attributes, uint32_t expected_tag, uint64_t occurrence,
        kmipkit_ttlv_item_t **out_item);
    int32_t kmipkit_attribute_set_as_items(
        kmipkit_attribute_set_t *attributes, kmipkit_ttlv_structure_t **out_items);
    int32_t kmipkit_attribute_set_len(kmipkit_attribute_set_t *attributes, uint64_t *out_count);
    int32_t kmipkit_attribute_set_is_empty(
        kmipkit_attribute_set_t *attributes, uint8_t *out_is_empty);
    int32_t kmipkit_attribute_set_into_items(
        kmipkit_attribute_set_t *attributes, kmipkit_ttlv_structure_t **out_items);
    typedef struct kmipkit_codec_limits_t kmipkit_codec_limits_t;
    typedef struct kmipkit_request_message_t kmipkit_request_message_t;
    typedef struct kmipkit_request_header_view_t kmipkit_request_header_view_t;
    typedef struct kmipkit_request_batch_item_view_t kmipkit_request_batch_item_view_t;
    typedef struct kmipkit_response_message_t kmipkit_response_message_t;
    typedef struct kmipkit_response_header_view_t kmipkit_response_header_view_t;
    typedef struct kmipkit_response_batch_item_view_t kmipkit_response_batch_item_view_t;
    typedef struct kmipkit_message_extension_view_t kmipkit_message_extension_view_t;
    typedef struct kmipkit_message_validation_error_t kmipkit_message_validation_error_t;
    typedef struct kmipkit_profile_validation_error_t kmipkit_profile_validation_error_t;
    typedef struct kmipkit_profile_validation_result_t kmipkit_profile_validation_result_t;
    typedef struct kmipkit_profile_readiness_t kmipkit_profile_readiness_t;

    typedef struct {
        const uint8_t *data;
        uint64_t length;
    } kmipkit_byte_span_v1_t;
    typedef struct {
        uint32_t kind;
        uint32_t reserved;
        uint64_t seconds;
        uint32_t nanoseconds;
        uint32_t reserved2;
    } kmipkit_timeout_limit_v1_t;
    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        kmipkit_timeout_limit_v1_t connect_timeout;
        kmipkit_timeout_limit_v1_t write_timeout;
        kmipkit_timeout_limit_v1_t read_timeout;
        kmipkit_timeout_limit_v1_t total_timeout;
    } kmipkit_request_options_v1_t;
    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t kind;
        uint32_t reserved;
        const uint8_t *text_data;
        uint64_t text_length;
        uint32_t enumeration_value;
        int32_t integer_value;
    } kmipkit_unique_identifier_v1_t;

    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t cryptographic_algorithm;
        int32_t cryptographic_length;
        int32_t cryptographic_usage_mask;
        uint8_t name_present;
        uint8_t reserved_0;
        uint8_t reserved_1;
        uint8_t reserved_2;
        kmipkit_byte_span_v1_t name;
    } kmipkit_symmetric_key_request_v1_t;

    int32_t kmipkit_client_create_symmetric_key_v1(
        kmipkit_client_t *, const kmipkit_symmetric_key_request_v1_t *,
        kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_client_create_symmetric_key_with_options_v1(
        kmipkit_client_t *, const kmipkit_symmetric_key_request_v1_t *,
        kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *,
        kmipkit_client_batch_response_t **);
    int32_t kmipkit_client_get_by_id_v1(
        kmipkit_client_t *, const kmipkit_unique_identifier_v1_t *,
        kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_client_get_by_id_with_options_v1(
        kmipkit_client_t *, const kmipkit_unique_identifier_v1_t *,
        kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *,
        kmipkit_client_batch_response_t **);
    int32_t kmipkit_client_destroy_by_id_v1(
        kmipkit_client_t *, const kmipkit_unique_identifier_v1_t *,
        kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_client_destroy_by_id_with_options_v1(
        kmipkit_client_t *, const kmipkit_unique_identifier_v1_t *,
        kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *,
        kmipkit_client_batch_response_t **);
    int32_t kmipkit_symmetric_key_builder_create(kmipkit_symmetric_key_builder_t **);
    int32_t kmipkit_symmetric_key_builder_set_algorithm(kmipkit_symmetric_key_builder_t *, uint32_t);
    int32_t kmipkit_symmetric_key_builder_set_length(kmipkit_symmetric_key_builder_t *, int32_t);
    int32_t kmipkit_symmetric_key_builder_set_usage_mask(kmipkit_symmetric_key_builder_t *, int32_t);
    int32_t kmipkit_symmetric_key_builder_set_name(kmipkit_symmetric_key_builder_t *, const uint8_t *, uint64_t);
    int32_t kmipkit_symmetric_key_builder_add_catalogued_attribute(kmipkit_symmetric_key_builder_t *, uint32_t, kmipkit_ttlv_value_t *);
    int32_t kmipkit_symmetric_key_builder_add_attribute_item(kmipkit_symmetric_key_builder_t *, kmipkit_ttlv_item_t *);
    int32_t kmipkit_symmetric_key_builder_insert_attribute_item(kmipkit_symmetric_key_builder_t *, uint64_t, kmipkit_ttlv_item_t *);
    int32_t kmipkit_symmetric_key_builder_add_vendor_attribute(kmipkit_symmetric_key_builder_t *, const uint8_t *, uint64_t, const uint8_t *, uint64_t, kmipkit_ttlv_item_t *);
    int32_t kmipkit_symmetric_key_builder_build_batch_item(kmipkit_symmetric_key_builder_t *, kmipkit_client_batch_item_t **);
    int32_t kmipkit_symmetric_key_builder_execute_v1(kmipkit_symmetric_key_builder_t *, kmipkit_client_t *, kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_symmetric_key_builder_execute_with_options_v1(kmipkit_symmetric_key_builder_t *, kmipkit_client_t *, kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *, kmipkit_client_batch_response_t **);
    void kmipkit_symmetric_key_builder_release(kmipkit_symmetric_key_builder_t *);
    int32_t kmipkit_create_builder_create(kmipkit_create_builder_t **);
    int32_t kmipkit_create_builder_set_object_type(kmipkit_create_builder_t *, uint32_t);
    int32_t kmipkit_create_builder_set_attributes(kmipkit_create_builder_t *, kmipkit_ttlv_structure_t *);
    int32_t kmipkit_create_builder_set_protection_storage_masks(kmipkit_create_builder_t *, kmipkit_ttlv_structure_t *);
    int32_t kmipkit_create_builder_set_asynchronous_indicator(kmipkit_create_builder_t *, uint32_t);
    int32_t kmipkit_create_builder_validate(kmipkit_create_builder_t *);
    int32_t kmipkit_create_builder_build_batch_item(kmipkit_create_builder_t *, kmipkit_client_batch_item_t **);
    int32_t kmipkit_create_builder_execute_v1(kmipkit_create_builder_t *, kmipkit_client_t *, kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_create_builder_execute_with_options_v1(kmipkit_create_builder_t *, kmipkit_client_t *, kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *, kmipkit_client_batch_response_t **);
    void kmipkit_create_builder_release(kmipkit_create_builder_t *);
    int32_t kmipkit_create_key_pair_builder_create(kmipkit_create_key_pair_builder_t **);
    int32_t kmipkit_create_key_pair_builder_set_algorithm(kmipkit_create_key_pair_builder_t *, uint32_t);
    int32_t kmipkit_create_key_pair_builder_set_seed_v1(
        kmipkit_create_key_pair_builder_t *builder, const uint8_t *seed, uint64_t seed_len);
    int32_t kmipkit_create_key_pair_builder_set_length(kmipkit_create_key_pair_builder_t *, int32_t);
    int32_t kmipkit_create_key_pair_builder_set_private_usage_mask(kmipkit_create_key_pair_builder_t *, int32_t);
    int32_t kmipkit_create_key_pair_builder_set_public_usage_mask(kmipkit_create_key_pair_builder_t *, int32_t);
    int32_t kmipkit_create_key_pair_builder_set_private_name(kmipkit_create_key_pair_builder_t *, const uint8_t *, uint64_t);
    int32_t kmipkit_create_key_pair_builder_set_public_name(kmipkit_create_key_pair_builder_t *, const uint8_t *, uint64_t);
    int32_t kmipkit_create_key_pair_builder_add_common_attribute_item(kmipkit_create_key_pair_builder_t *, kmipkit_ttlv_item_t *);
    int32_t kmipkit_create_key_pair_builder_add_private_attribute_item(kmipkit_create_key_pair_builder_t *, kmipkit_ttlv_item_t *);
    int32_t kmipkit_create_key_pair_builder_add_public_attribute_item(kmipkit_create_key_pair_builder_t *, kmipkit_ttlv_item_t *);
    int32_t kmipkit_create_key_pair_builder_add_common_catalogued_attribute(kmipkit_create_key_pair_builder_t *, uint32_t, kmipkit_ttlv_value_t *);
    int32_t kmipkit_create_key_pair_builder_add_private_catalogued_attribute(kmipkit_create_key_pair_builder_t *, uint32_t, kmipkit_ttlv_value_t *);
    int32_t kmipkit_create_key_pair_builder_add_public_catalogued_attribute(kmipkit_create_key_pair_builder_t *, uint32_t, kmipkit_ttlv_value_t *);
    int32_t kmipkit_create_key_pair_builder_add_common_vendor_attribute(kmipkit_create_key_pair_builder_t *, const uint8_t *, uint64_t, const uint8_t *, uint64_t, kmipkit_ttlv_item_t *);
    int32_t kmipkit_create_key_pair_builder_add_private_vendor_attribute(kmipkit_create_key_pair_builder_t *, const uint8_t *, uint64_t, const uint8_t *, uint64_t, kmipkit_ttlv_item_t *);
    int32_t kmipkit_create_key_pair_builder_add_public_vendor_attribute(kmipkit_create_key_pair_builder_t *, const uint8_t *, uint64_t, const uint8_t *, uint64_t, kmipkit_ttlv_item_t *);
    int32_t kmipkit_create_key_pair_builder_set_common_protection_storage_masks(kmipkit_create_key_pair_builder_t *, kmipkit_ttlv_structure_t *);
    int32_t kmipkit_create_key_pair_builder_set_private_protection_storage_masks(kmipkit_create_key_pair_builder_t *, kmipkit_ttlv_structure_t *);
    int32_t kmipkit_create_key_pair_builder_set_public_protection_storage_masks(kmipkit_create_key_pair_builder_t *, kmipkit_ttlv_structure_t *);
    int32_t kmipkit_create_key_pair_builder_validate(kmipkit_create_key_pair_builder_t *);
    int32_t kmipkit_create_key_pair_builder_build_batch_item(kmipkit_create_key_pair_builder_t *, kmipkit_client_batch_item_t **);
    int32_t kmipkit_create_key_pair_builder_set_asynchronous_indicator(kmipkit_create_key_pair_builder_t *, uint32_t);
    void kmipkit_create_key_pair_builder_release(kmipkit_create_key_pair_builder_t *);
    int32_t kmipkit_set_attribute_builder_create(kmipkit_set_attribute_builder_t **);
    int32_t kmipkit_set_attribute_builder_set_unique_identifier(kmipkit_set_attribute_builder_t *, const uint8_t *, uint64_t);
    int32_t kmipkit_set_attribute_builder_set_unique_identifier_v1(kmipkit_set_attribute_builder_t *, const kmipkit_unique_identifier_v1_t *);
    int32_t kmipkit_set_attribute_builder_add_attribute_item(kmipkit_set_attribute_builder_t *, kmipkit_ttlv_item_t *);
    int32_t kmipkit_set_attribute_builder_add_catalogued_attribute(kmipkit_set_attribute_builder_t *, uint32_t, kmipkit_ttlv_value_t *);
    int32_t kmipkit_set_attribute_builder_add_vendor_attribute(kmipkit_set_attribute_builder_t *, const uint8_t *, uint64_t, const uint8_t *, uint64_t, kmipkit_ttlv_item_t *);
    int32_t kmipkit_set_attribute_builder_set_asynchronous_indicator(kmipkit_set_attribute_builder_t *, uint32_t);
    int32_t kmipkit_set_attribute_builder_validate(kmipkit_set_attribute_builder_t *);
    int32_t kmipkit_set_attribute_builder_build_batch_item(kmipkit_set_attribute_builder_t *, kmipkit_client_batch_item_t **);
    int32_t kmipkit_set_attribute_builder_execute_v1(kmipkit_set_attribute_builder_t *, kmipkit_client_t *, kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_set_attribute_builder_execute_with_options_v1(kmipkit_set_attribute_builder_t *, kmipkit_client_t *, kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *, kmipkit_client_batch_response_t **);
    void kmipkit_set_attribute_builder_release(kmipkit_set_attribute_builder_t *);
    int32_t kmipkit_add_attribute_builder_create(kmipkit_add_attribute_builder_t **);
    int32_t kmipkit_add_attribute_builder_set_unique_identifier(kmipkit_add_attribute_builder_t *, const uint8_t *, uint64_t);
    int32_t kmipkit_add_attribute_builder_set_unique_identifier_v1(kmipkit_add_attribute_builder_t *, const kmipkit_unique_identifier_v1_t *);
    int32_t kmipkit_add_attribute_builder_add_attribute_item(kmipkit_add_attribute_builder_t *, kmipkit_ttlv_item_t *);
    int32_t kmipkit_add_attribute_builder_add_catalogued_attribute(kmipkit_add_attribute_builder_t *, uint32_t, kmipkit_ttlv_value_t *);
    int32_t kmipkit_add_attribute_builder_add_vendor_attribute(kmipkit_add_attribute_builder_t *, const uint8_t *, uint64_t, const uint8_t *, uint64_t, kmipkit_ttlv_item_t *);
    int32_t kmipkit_add_attribute_builder_set_asynchronous_indicator(kmipkit_add_attribute_builder_t *, uint32_t);
    int32_t kmipkit_add_attribute_builder_validate(kmipkit_add_attribute_builder_t *);
    int32_t kmipkit_add_attribute_builder_build_batch_item(kmipkit_add_attribute_builder_t *, kmipkit_client_batch_item_t **);
    int32_t kmipkit_add_attribute_builder_execute_v1(kmipkit_add_attribute_builder_t *, kmipkit_client_t *, kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_add_attribute_builder_execute_with_options_v1(kmipkit_add_attribute_builder_t *, kmipkit_client_t *, kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *, kmipkit_client_batch_response_t **);
    void kmipkit_add_attribute_builder_release(kmipkit_add_attribute_builder_t *);
    int32_t kmipkit_delete_attribute_builder_create(kmipkit_delete_attribute_builder_t **);
    int32_t kmipkit_delete_attribute_builder_set_unique_identifier(kmipkit_delete_attribute_builder_t *, const uint8_t *, uint64_t);
    int32_t kmipkit_delete_attribute_builder_set_unique_identifier_v1(kmipkit_delete_attribute_builder_t *, const kmipkit_unique_identifier_v1_t *);
    int32_t kmipkit_delete_attribute_builder_set_current_attribute_item(kmipkit_delete_attribute_builder_t *, kmipkit_ttlv_item_t *);
    int32_t kmipkit_delete_attribute_builder_set_catalogued_attribute(kmipkit_delete_attribute_builder_t *, uint32_t, kmipkit_ttlv_value_t *);
    int32_t kmipkit_delete_attribute_builder_set_vendor_attribute(kmipkit_delete_attribute_builder_t *, const uint8_t *, uint64_t, const uint8_t *, uint64_t, kmipkit_ttlv_item_t *);
    int32_t kmipkit_delete_attribute_builder_set_asynchronous_indicator(kmipkit_delete_attribute_builder_t *, uint32_t);
    int32_t kmipkit_delete_attribute_builder_validate(kmipkit_delete_attribute_builder_t *);
    int32_t kmipkit_delete_attribute_builder_build_batch_item(kmipkit_delete_attribute_builder_t *, kmipkit_client_batch_item_t **);
    int32_t kmipkit_delete_attribute_builder_execute_v1(kmipkit_delete_attribute_builder_t *, kmipkit_client_t *, kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_delete_attribute_builder_execute_with_options_v1(kmipkit_delete_attribute_builder_t *, kmipkit_client_t *, kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *, kmipkit_client_batch_response_t **);
    void kmipkit_delete_attribute_builder_release(kmipkit_delete_attribute_builder_t *);

    int32_t kmipkit_encrypt_builder_create(kmipkit_crypto_operation_builder_t **);
    int32_t kmipkit_decrypt_builder_create(kmipkit_crypto_operation_builder_t **);
    int32_t kmipkit_sign_builder_create(kmipkit_crypto_operation_builder_t **);
    int32_t kmipkit_signature_verify_builder_create(kmipkit_crypto_operation_builder_t **);
    int32_t kmipkit_mac_builder_create(kmipkit_crypto_operation_builder_t **);
    int32_t kmipkit_mac_verify_builder_create(kmipkit_crypto_operation_builder_t **);
    int32_t kmipkit_hash_builder_create(kmipkit_crypto_operation_builder_t **);
    int32_t kmipkit_crypto_operation_builder_set_unique_identifier(
        kmipkit_crypto_operation_builder_t *, const kmipkit_unique_identifier_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_data(
        kmipkit_crypto_operation_builder_t *, const kmipkit_byte_span_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_data_value(
        kmipkit_crypto_operation_builder_t *, kmipkit_ttlv_value_t *);
    int32_t kmipkit_crypto_operation_builder_set_cryptographic_parameters(
        kmipkit_crypto_operation_builder_t *, kmipkit_cryptographic_parameters_t *);
    int32_t kmipkit_crypto_operation_builder_set_cryptographic_parameters_structure(
        kmipkit_crypto_operation_builder_t *, kmipkit_ttlv_structure_t *);
    int32_t kmipkit_crypto_operation_builder_set_iv_counter_nonce(
        kmipkit_crypto_operation_builder_t *, const kmipkit_byte_span_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_authenticated_encryption_additional_data(
        kmipkit_crypto_operation_builder_t *, const kmipkit_byte_span_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_authenticated_encryption_tag(
        kmipkit_crypto_operation_builder_t *, const kmipkit_byte_span_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_digested_data(
        kmipkit_crypto_operation_builder_t *, const kmipkit_byte_span_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_signature_data(
        kmipkit_crypto_operation_builder_t *, const kmipkit_byte_span_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_mac_data(
        kmipkit_crypto_operation_builder_t *, const kmipkit_byte_span_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_correlation_value(
        kmipkit_crypto_operation_builder_t *, const kmipkit_byte_span_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_init_indicator(
        kmipkit_crypto_operation_builder_t *, uint8_t);
    int32_t kmipkit_crypto_operation_builder_set_final_indicator(
        kmipkit_crypto_operation_builder_t *, uint8_t);
    int32_t kmipkit_crypto_operation_builder_set_deterministic(
        kmipkit_crypto_operation_builder_t *, uint8_t);
    int32_t kmipkit_crypto_operation_builder_set_context_string(
        kmipkit_crypto_operation_builder_t *, const kmipkit_byte_span_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_external_mu(
        kmipkit_crypto_operation_builder_t *, uint8_t);
    int32_t kmipkit_crypto_operation_builder_set_random(
        kmipkit_crypto_operation_builder_t *, const kmipkit_byte_span_v1_t *);
    int32_t kmipkit_crypto_operation_builder_set_asynchronous_indicator(
        kmipkit_crypto_operation_builder_t *, uint32_t);
    int32_t kmipkit_crypto_operation_builder_build_batch_item(
        kmipkit_crypto_operation_builder_t *, kmipkit_client_batch_item_t **);
    int32_t kmipkit_crypto_operation_builder_execute_v1(
        kmipkit_crypto_operation_builder_t *, kmipkit_client_t *,
        kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_crypto_operation_builder_execute_with_options_v1(
        kmipkit_crypto_operation_builder_t *, kmipkit_client_t *,
        kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *,
        kmipkit_client_batch_response_t **);
    void kmipkit_crypto_operation_builder_release(kmipkit_crypto_operation_builder_t *);

    typedef struct {
        uint32_t source_kind;
        uint32_t encoding;
        kmipkit_byte_span_v1_t data;
    } kmipkit_transport_input_v1_t;

    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        const uint8_t *profile_id_data;
        uint64_t profile_id_data_length;
        const uint64_t *profile_id_offsets;
        const uint64_t *profile_id_lengths;
        uint64_t profile_id_count;
    } kmipkit_profile_validation_selection_v1_t;

    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint64_t batch_item_index;
        const uint8_t *unique_identifier_data;
        uint64_t unique_identifier_length;
        uint32_t known_fields;
        uint32_t boolean_values;
        int64_t usage_limits_total;
        int64_t usage_limits_count;
    } kmipkit_profile_object_state_v1_t;
    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t source_kind;
        uint32_t batch_item_index_present;
        uint64_t batch_item_index;
        const uint8_t *error_code_data;
        uint64_t error_code_length;
        const uint8_t *profile_id_data;
        uint64_t profile_id_length;
        const uint8_t *requirement_id_data;
        uint64_t requirement_id_length;
        const uint8_t *source_id_data;
        uint64_t source_id_length;
        const uint8_t *source_locator_data;
        uint64_t source_locator_length;
    } kmipkit_profile_validation_error_view_v1_t;

    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        const kmipkit_profile_object_state_v1_t *object_states;
        uint64_t object_state_count;
    } kmipkit_profile_validation_context_v1_t;

    int32_t kmipkit_profile_validation_selection_validate_v1(
        const kmipkit_profile_validation_selection_v1_t *selection,
        kmipkit_profile_validation_result_t **out_result);
    void kmipkit_profile_validation_result_release(
        kmipkit_profile_validation_result_t *result);
    int32_t kmipkit_profile_validation_result_profile_id_count_v1(
        kmipkit_profile_validation_result_t *result, uint64_t *out_count);
    int32_t kmipkit_profile_validation_result_profile_id_at_v1(
        kmipkit_profile_validation_result_t *result, uint64_t index,
        kmipkit_byte_span_v1_t *out_span);
    int32_t kmipkit_profile_validation_result_requirement_id_count_v1(
        kmipkit_profile_validation_result_t *result, uint64_t *out_count);
    int32_t kmipkit_profile_validation_result_requirement_id_at_v1(
        kmipkit_profile_validation_result_t *result, uint64_t index,
        kmipkit_byte_span_v1_t *out_span);
    int32_t kmipkit_profile_validation_result_validate_transport_v1(
        kmipkit_profile_validation_result_t *result, uint32_t transport);
    int32_t kmipkit_profile_validation_result_validate_request_v1(
        kmipkit_profile_validation_result_t *result,
        kmipkit_ttlv_structure_t *request);
    int32_t kmipkit_profile_validation_result_validate_request_with_context_v1(
        kmipkit_profile_validation_result_t *result,
        kmipkit_ttlv_structure_t *request,
        const kmipkit_profile_validation_context_v1_t *context);
    int32_t kmipkit_profile_validation_result_validate_response_v1(
        kmipkit_profile_validation_result_t *result,
        kmipkit_ttlv_structure_t *request,
        kmipkit_ttlv_structure_t *response);
    int32_t kmipkit_profile_validation_result_validate_response_with_context_v1(
        kmipkit_profile_validation_result_t *result,
        kmipkit_ttlv_structure_t *request,
        kmipkit_ttlv_structure_t *response,
        const kmipkit_profile_validation_context_v1_t *context);

    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t endpoint_kind;
        uint32_t trust_kind;
        uint32_t flags;
        uint32_t reserved;
        kmipkit_byte_span_v1_t endpoint;
        uint16_t endpoint_port;
        uint16_t reserved2;
        const kmipkit_transport_input_v1_t *client_certificates;
        uint64_t client_certificate_count;
        kmipkit_transport_input_v1_t client_private_key;
        const kmipkit_transport_input_v1_t *trust_certificates;
        uint64_t trust_certificate_count;
        const kmipkit_transport_input_v1_t *revocation_lists;
        uint64_t revocation_list_count;
        kmipkit_byte_span_v1_t tls_server_name;
        kmipkit_byte_span_v1_t target_uri;
        kmipkit_timeout_limit_v1_t connect_timeout;
        kmipkit_timeout_limit_v1_t write_timeout;
        kmipkit_timeout_limit_v1_t read_timeout;
        kmipkit_timeout_limit_v1_t total_timeout;
        uint64_t max_request_bytes;
    } kmipkit_transport_config_v1_t;

    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t outcome_kind;
        uint32_t result_status;
        uint32_t has_result_reason;
        uint32_t result_reason;
    } kmipkit_client_batch_item_metadata_v1_t;

    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t operation;
        uint32_t outcome_kind;
        uint32_t result_status;
        uint32_t has_result_reason;
        uint32_t result_reason;
        uint32_t has_cancellation_result;
        uint32_t cancellation_result;
        uint32_t has_result_message;
        uint32_t reserved;
        const uint8_t *result_message_data;
        uint64_t result_message_length;
    } kmipkit_client_async_operation_metadata_v1_t;

    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t operation;
        uint32_t result_status;
        uint32_t is_pending;
        uint32_t has_cancellation_result;
        uint32_t cancellation_result;
        uint32_t has_asynchronous_correlation_value;
        kmipkit_byte_span_v1_t asynchronous_correlation_value;
        uint32_t has_response_payload;
        uint32_t reserved;
        uint64_t response_payload_member_count;
    } kmipkit_client_async_operation_response_v1_t;

    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t operation;
        uint32_t outcome_kind;
        uint32_t result_status;
        uint32_t has_result_reason;
        uint32_t result_reason;
        uint32_t has_result_message;
        uint32_t reserved;
        const uint8_t *result_message_data;
        uint64_t result_message_length;
    } kmipkit_client_batch_item_metadata_v2_t;

    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t kind;
        uint32_t reserved;
        uint32_t tag_value;
        uint32_t reserved2;
        const uint8_t *vendor_identification_data;
        uint64_t vendor_identification_length;
        const uint8_t *attribute_name_data;
        uint64_t attribute_name_length;
    } kmipkit_attribute_reference_v1_t;

    int32_t kmipkit_delete_attribute_builder_set_attribute_reference(
        kmipkit_delete_attribute_builder_t *, const kmipkit_attribute_reference_v1_t *);

    int32_t kmipkit_client_get_attribute_list_v1(
        kmipkit_client_t *, const kmipkit_unique_identifier_v1_t *,
        kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_client_get_attribute_list_with_options_v1(
        kmipkit_client_t *, const kmipkit_unique_identifier_v1_t *,
        kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *,
        kmipkit_client_batch_response_t **);
    int32_t kmipkit_client_get_attributes_v1(
        kmipkit_client_t *, const kmipkit_unique_identifier_v1_t *,
        const kmipkit_attribute_reference_v1_t *, uint64_t,
        kmipkit_codec_limits_t *, kmipkit_client_batch_response_t **);
    int32_t kmipkit_client_get_attributes_with_options_v1(
        kmipkit_client_t *, const kmipkit_unique_identifier_v1_t *,
        const kmipkit_attribute_reference_v1_t *, uint64_t,
        kmipkit_codec_limits_t *, const kmipkit_request_options_v1_t *,
        kmipkit_client_batch_response_t **);

    typedef struct {
        int32_t major;
        int32_t minor;
    } kmipkit_protocol_version_v1_t;

    int32_t kmipkit_transport_config_create_v1(
        const kmipkit_transport_config_v1_t *configuration,
        kmipkit_transport_config_t **out_configuration);
    void kmipkit_transport_config_release(kmipkit_transport_config_t *handle);
    int32_t kmipkit_client_create(
        kmipkit_client_configuration_t *configuration,
        kmipkit_transport_config_t **transport_configuration,
        kmipkit_client_t **out_client);
    void kmipkit_client_release(kmipkit_client_t *handle);

    int32_t kmipkit_client_batch_create(kmipkit_client_batch_t **out_batch);
    void kmipkit_client_batch_release(kmipkit_client_batch_t *handle);
    int32_t kmipkit_client_batch_add_item(
        kmipkit_client_batch_t *batch,
        kmipkit_client_batch_item_t **inout_item);
    int32_t kmipkit_client_batch_item_count(
        kmipkit_client_batch_t *batch,
        uint64_t *out_count);
    int32_t kmipkit_client_batch_item_operation(
        kmipkit_client_batch_item_t *item,
        uint32_t *out_operation);
    int32_t kmipkit_client_batch_item_at(
        kmipkit_client_batch_t *batch,
        uint64_t index,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_set_request_time_stamp(
        kmipkit_client_batch_t *batch, int64_t time_stamp);
    int32_t kmipkit_client_batch_request_time_stamp(
        kmipkit_client_batch_t *batch, uint8_t *out_present, int64_t *out_time_stamp);
    int32_t kmipkit_client_batch_set_order_option(
        kmipkit_client_batch_t *batch, uint8_t enabled);
    int32_t kmipkit_client_batch_set_protocol_version(
        kmipkit_client_batch_t *batch, uint16_t major, uint16_t minor);
    int32_t kmipkit_client_batch_add_error_continuation_value(
        kmipkit_client_batch_t *batch, uint32_t value);
    int32_t kmipkit_client_batch_set_asynchronous_indicator(
        kmipkit_client_batch_t *batch, uint32_t indicator);
    int32_t kmipkit_client_batch_set_client_correlation_value(
        kmipkit_client_batch_t *batch, const uint8_t *value, uint64_t value_length);
    int32_t kmipkit_client_batch_set_maximum_response_size(
        kmipkit_client_batch_t *batch, int32_t value);
    int32_t kmipkit_client_batch_set_server_correlation_value(
        kmipkit_client_batch_t *batch, const uint8_t *value, uint64_t value_length);
    int32_t kmipkit_client_batch_set_attestation_capable_indicator(
        kmipkit_client_batch_t *batch, uint8_t value);
    int32_t kmipkit_client_batch_add_attestation_type(
        kmipkit_client_batch_t *batch, uint32_t value);
    int32_t kmipkit_client_execute(
        kmipkit_client_t *client,
        kmipkit_client_batch_t **batch,
        kmipkit_codec_limits_t *limits,
        kmipkit_client_batch_response_t **out_response);
    int32_t kmipkit_client_execute_with_options(
        kmipkit_client_t *client,
        kmipkit_client_batch_t **batch,
        kmipkit_codec_limits_t *limits,
        int32_t encoding_override,
        kmipkit_client_batch_response_t **out_response);
    int32_t kmipkit_client_execute_with_options_v1(
        kmipkit_client_t *client,
        kmipkit_client_batch_t **batch,
        kmipkit_codec_limits_t *limits,
        const kmipkit_request_options_v1_t *options,
        kmipkit_client_batch_response_t **out_response);
    int32_t kmipkit_client_execute_with_profiles(
        kmipkit_client_t *client, kmipkit_client_batch_t **batch,
        kmipkit_codec_limits_t *limits,
        const kmipkit_profile_validation_selection_v1_t *selection,
        kmipkit_client_batch_response_t **out_response);
    int32_t kmipkit_client_execute_with_profiles_and_options_v1(
        kmipkit_client_t *client, kmipkit_client_batch_t **batch,
        kmipkit_codec_limits_t *limits,
        const kmipkit_profile_validation_selection_v1_t *selection,
        const kmipkit_request_options_v1_t *options,
        kmipkit_client_batch_response_t **out_response);
    int32_t kmipkit_client_execute_with_profiles_and_context(
        kmipkit_client_t *client, kmipkit_client_batch_t **batch,
        kmipkit_codec_limits_t *limits,
        const kmipkit_profile_validation_selection_v1_t *selection,
        const kmipkit_profile_validation_context_v1_t *context,
        kmipkit_client_batch_response_t **out_response);
    int32_t kmipkit_client_execute_with_profiles_and_context_and_options_v1(
        kmipkit_client_t *client, kmipkit_client_batch_t **batch,
        kmipkit_codec_limits_t *limits,
        const kmipkit_profile_validation_selection_v1_t *selection,
        const kmipkit_profile_validation_context_v1_t *context,
        const kmipkit_request_options_v1_t *options,
        kmipkit_client_batch_response_t **out_response);
    int32_t kmipkit_client_execute_with_error_ttlv_v1(
        kmipkit_client_t *client,
        kmipkit_client_batch_t **batch,
        kmipkit_codec_limits_t *limits,
        kmipkit_client_batch_response_t **out_response,
        kmipkit_ttlv_structure_t **out_error_response_ttlv);
    int32_t kmipkit_client_execute_with_options_and_error_ttlv_v1(
        kmipkit_client_t *client,
        kmipkit_client_batch_t **batch,
        kmipkit_codec_limits_t *limits,
        const kmipkit_request_options_v1_t *options,
        kmipkit_client_batch_response_t **out_response,
        kmipkit_ttlv_structure_t **out_error_response_ttlv);
    int32_t kmipkit_client_execute_poll(
        kmipkit_client_t *client,
        const uint8_t *correlation_value,
        uint64_t correlation_value_length,
        kmipkit_codec_limits_t *limits,
        kmipkit_client_async_operation_outcome_t **out_outcome);
    int32_t kmipkit_client_execute_poll_with_options_v1(
        kmipkit_client_t *client,
        const uint8_t *correlation_value,
        uint64_t correlation_value_length,
        kmipkit_codec_limits_t *limits,
        const kmipkit_request_options_v1_t *options,
        kmipkit_client_async_operation_outcome_t **out_outcome);
    int32_t kmipkit_client_execute_cancel(
        kmipkit_client_t *client,
        const uint8_t *correlation_value,
        uint64_t correlation_value_length,
        kmipkit_codec_limits_t *limits,
        kmipkit_client_async_operation_outcome_t **out_outcome);
    int32_t kmipkit_client_execute_cancel_with_options_v1(
        kmipkit_client_t *client,
        const uint8_t *correlation_value,
        uint64_t correlation_value_length,
        kmipkit_codec_limits_t *limits,
        const kmipkit_request_options_v1_t *options,
        kmipkit_client_async_operation_outcome_t **out_outcome);
    int32_t kmipkit_client_execute_process(
        kmipkit_client_t *client,
        const uint8_t *correlation_value,
        uint64_t correlation_value_length,
        uint8_t has_asynchronous_indicator,
        uint32_t asynchronous_indicator,
        kmipkit_codec_limits_t *limits,
        kmipkit_client_async_operation_outcome_t **out_outcome);
    int32_t kmipkit_client_execute_process_with_options_v1(
        kmipkit_client_t *client,
        const uint8_t *correlation_value,
        uint64_t correlation_value_length,
        uint8_t has_asynchronous_indicator,
        uint32_t asynchronous_indicator,
        kmipkit_codec_limits_t *limits,
        const kmipkit_request_options_v1_t *options,
        kmipkit_client_async_operation_outcome_t **out_outcome);
    int32_t kmipkit_client_execute_query_async_requests(
        kmipkit_client_t *client,
        uint8_t has_correlation_values,
        const kmipkit_byte_span_v1_t *correlation_values,
        uint64_t correlation_value_count,
        uint8_t has_operations,
        const uint32_t *operations,
        uint64_t operation_count,
        uint8_t has_asynchronous_indicator,
        uint32_t asynchronous_indicator,
        kmipkit_codec_limits_t *limits,
        kmipkit_client_async_operation_outcome_t **out_outcome);
    int32_t kmipkit_client_execute_query_async_requests_with_options_v1(
        kmipkit_client_t *client,
        uint8_t has_correlation_values,
        const kmipkit_byte_span_v1_t *correlation_values,
        uint64_t correlation_value_count,
        uint8_t has_operations,
        const uint32_t *operations,
        uint64_t operation_count,
        uint8_t has_asynchronous_indicator,
        uint32_t asynchronous_indicator,
        kmipkit_codec_limits_t *limits,
        const kmipkit_request_options_v1_t *options,
        kmipkit_client_async_operation_outcome_t **out_outcome);
    void kmipkit_client_async_operation_outcome_release(
        kmipkit_client_async_operation_outcome_t *outcome);
    int32_t kmipkit_client_async_operation_outcome_metadata_v1(
        kmipkit_client_async_operation_outcome_t *outcome,
        kmipkit_client_async_operation_metadata_v1_t *out_metadata);
    int32_t kmipkit_client_async_operation_outcome_cancel_response_v1(
        kmipkit_client_async_operation_outcome_t *outcome,
        uint8_t *out_present,
        kmipkit_client_async_operation_response_v1_t *out_response);
    int32_t kmipkit_client_async_operation_outcome_poll_response_v1(
        kmipkit_client_async_operation_outcome_t *outcome,
        uint8_t *out_present,
        kmipkit_client_async_operation_response_v1_t *out_response);
    int32_t kmipkit_client_async_operation_outcome_process_response_v1(
        kmipkit_client_async_operation_outcome_t *outcome,
        uint8_t *out_present,
        kmipkit_client_async_operation_response_v1_t *out_response);
    int32_t kmipkit_client_async_operation_outcome_query_async_requests_response_v1(
        kmipkit_client_async_operation_outcome_t *outcome,
        uint8_t *out_present,
        kmipkit_client_async_operation_response_v1_t *out_response);
    int32_t kmipkit_client_async_operation_outcome_correlation_value(
        kmipkit_client_async_operation_outcome_t *outcome,
        uint8_t *out_present,
        kmipkit_byte_span_v1_t *out_value);
    int32_t kmipkit_client_async_operation_outcome_response_payload_ttlv(
        kmipkit_client_async_operation_outcome_t *outcome,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_payload);
    int32_t kmipkit_client_async_operation_outcome_extension_count(
        kmipkit_client_async_operation_outcome_t *outcome,
        uint64_t *out_count);
    int32_t kmipkit_client_async_operation_outcome_extension_ttlv_at(
        kmipkit_client_async_operation_outcome_t *outcome,
        uint64_t index,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_extension);

    int32_t kmipkit_usage_allocation_context_create(
        kmipkit_client_batch_item_response_t *item,
        int64_t requested_units,
        uint32_t usage_limits_unit,
        kmipkit_usage_allocation_context_t **out_context);
    void kmipkit_usage_allocation_context_release(
        kmipkit_usage_allocation_context_t *handle);
    int32_t kmipkit_usage_allocation_context_usage_limits_unit(
        kmipkit_usage_allocation_context_t *context, uint32_t *out_unit);
    int32_t kmipkit_usage_allocation_context_allocated_units(
        kmipkit_usage_allocation_context_t *context, int64_t *out_units);
    int32_t kmipkit_usage_allocation_context_available_units(
        kmipkit_usage_allocation_context_t *context, int64_t *out_units);
    int32_t kmipkit_usage_allocation_context_reserved_units(
        kmipkit_usage_allocation_context_t *context, int64_t *out_units);
    int32_t kmipkit_usage_allocation_context_unique_identifier(
        kmipkit_usage_allocation_context_t *context,
        kmipkit_unique_identifier_v1_t *out_identifier);
    int32_t kmipkit_client_execute_guarded_protection_item(
        kmipkit_client_t *client,
        kmipkit_usage_allocation_context_t *context,
        kmipkit_client_batch_item_t **item,
        int64_t cost,
        kmipkit_codec_limits_t *limits,
        kmipkit_client_batch_response_t **out_response);
    int32_t kmipkit_client_execute_guarded_protection_item_with_asynchronous_indicator(
        kmipkit_client_t *client,
        kmipkit_usage_allocation_context_t *context,
        kmipkit_client_batch_item_t **item,
        int64_t cost,
        uint32_t asynchronous_indicator,
        kmipkit_codec_limits_t *limits,
        kmipkit_client_batch_response_t **out_response);
    void kmipkit_ttlv_structure_release(kmipkit_ttlv_structure_t *handle);
    void kmipkit_client_batch_response_release(kmipkit_client_batch_response_t *handle);
    int32_t kmipkit_client_batch_response_item_count(
        kmipkit_client_batch_response_t *response, uint64_t *out_count);
    int32_t kmipkit_client_batch_response_item_at(
        kmipkit_client_batch_response_t *response, uint64_t index,
        kmipkit_client_batch_item_response_t **out_item);
    void kmipkit_client_batch_item_response_release(
        kmipkit_client_batch_item_response_t *handle);
    int32_t kmipkit_client_batch_item_response_metadata_v1(
        kmipkit_client_batch_item_response_t *item,
        kmipkit_client_batch_item_metadata_v1_t *out_metadata);
    int32_t kmipkit_client_batch_item_response_metadata_v2(
        kmipkit_client_batch_item_response_t *item,
        kmipkit_client_batch_item_metadata_v2_t *out_metadata);
    int32_t kmipkit_client_batch_item_response_unique_batch_item_id(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_byte_span_v1_t *out_value);
    int32_t kmipkit_client_batch_item_response_extension_count(
        kmipkit_client_batch_item_response_t *item,
        uint64_t *out_count);
    int32_t kmipkit_client_batch_item_response_extension_ttlv_at(
        kmipkit_client_batch_item_response_t *item,
        uint64_t index,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_extension);
    int32_t kmipkit_client_batch_item_unique_batch_item_id(
        kmipkit_client_batch_item_t *item,
        uint8_t *out_present,
        kmipkit_byte_span_v1_t *out_value);
    int32_t kmipkit_client_batch_item_response_pending_correlation_value(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_byte_span_v1_t *out_value);
    int32_t kmipkit_client_batch_item_response_kmip30_identifier(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_identifier);
    int32_t kmipkit_client_batch_item_response_encapsulate_data(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_byte_span_v1_t *out_data);
    int32_t kmipkit_client_batch_item_response_discover_versions_supported_versions(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_protocol_version_v1_t *out_versions,
        uint64_t capacity,
        uint64_t *out_count);
    int32_t kmipkit_client_batch_item_response_create(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint32_t *out_object_type,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_certify(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_recertify(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_recertify_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_reprovision(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint8_t *out_identifier_present,
        kmipkit_unique_identifier_v1_t *out_identifier);
    int32_t kmipkit_client_batch_item_response_reprovision_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_register(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_register_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_rng_retrieve(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint8_t *out_data_present,
        kmipkit_byte_span_v1_t *out_data);
    int32_t kmipkit_client_batch_item_response_rng_retrieve_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_rng_seed(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint8_t *out_data_length_present,
        int32_t *out_data_length);
    int32_t kmipkit_client_batch_item_response_rng_seed_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_rekey(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_rekey_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_rekey_key_pair(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_private_key_unique_identifier,
        kmipkit_unique_identifier_v1_t *out_public_key_unique_identifier);
    int32_t kmipkit_client_batch_item_response_rekey_key_pair_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_check(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint8_t *out_unique_identifier_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        uint8_t *out_usage_limits_count_present,
        int64_t *out_usage_limits_count,
        uint8_t *out_cryptographic_usage_mask_present,
        int32_t *out_cryptographic_usage_mask,
        uint8_t *out_lease_time_present,
        uint32_t *out_lease_time);
    int32_t kmipkit_client_batch_item_response_check_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_delegated_login(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint8_t *out_ticket_present,
        uint32_t *out_ticket_type,
        kmipkit_byte_span_v1_t *out_ticket_value);
    int32_t kmipkit_client_batch_item_response_delegated_login_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_ticket_ttlv);
    int32_t kmipkit_client_batch_item_response_login(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint8_t *out_ticket_present,
        uint32_t *out_ticket_type,
        kmipkit_byte_span_v1_t *out_ticket_value);
    int32_t kmipkit_client_batch_item_response_login_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_ticket_ttlv);
    int32_t kmipkit_client_batch_item_response_get_usage_allocation(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_get_usage_allocation_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_activate(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_archive(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_destroy(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_recover(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_create_group(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_create_user(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_create_credential(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_obliterate(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present);
    int32_t kmipkit_client_batch_item_response_deactivate(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_encapsulate(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        uint8_t *out_data_present,
        kmipkit_byte_span_v1_t *out_data);
    int32_t kmipkit_client_batch_item_response_decapsulate(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_obtain_lease(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        uint32_t *out_lease_time,
        int64_t *out_last_change_date);
    int32_t kmipkit_client_batch_item_response_obtain_lease_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_import(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_import_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_join_split_key(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_join_split_key_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_derive_key(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_derive_key_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_export(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint8_t *out_payload_present,
        uint32_t *out_object_type,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        kmipkit_ttlv_structure_t **out_attributes,
        kmipkit_ttlv_structure_t **out_any_object);
    int32_t kmipkit_client_batch_item_response_export_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_get(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint8_t *out_payload_present,
        uint32_t *out_object_type,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        kmipkit_ttlv_structure_t **out_any_object);
    int32_t kmipkit_client_batch_item_response_locate(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint8_t *out_payload_present,
        uint8_t *out_located_items_present,
        int32_t *out_located_items,
        uint64_t *out_unique_identifier_count);
    int32_t kmipkit_client_batch_item_response_ephemeral_identifier_count_v1(kmipkit_client_batch_item_response_t *item, uint64_t *out_count);
    int32_t kmipkit_client_batch_item_response_ephemeral_identifier_at_v1(kmipkit_client_batch_item_response_t *item, uint64_t index, kmipkit_unique_identifier_v1_t *out);
    int32_t kmipkit_client_batch_item_response_locate_unique_identifier_at(
        kmipkit_client_batch_item_response_t *item,
        uint64_t index,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_create_key_pair(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_private_identifier,
        kmipkit_unique_identifier_v1_t *out_public_identifier);
    int32_t kmipkit_client_batch_item_response_create_split_key_count(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint64_t *out_count);
    int32_t kmipkit_client_batch_item_response_create_split_key_unique_identifier_at(
        kmipkit_client_batch_item_response_t *item,
        uint64_t index,
        kmipkit_unique_identifier_v1_t *out_identifier);
    int32_t kmipkit_client_batch_item_response_hash(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint8_t *out_data_present,
        kmipkit_byte_span_v1_t *out_data,
        uint8_t *out_correlation_present,
        kmipkit_byte_span_v1_t *out_correlation_value);
    int32_t kmipkit_client_batch_item_response_encrypt(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        uint8_t *out_data_present,
        kmipkit_byte_span_v1_t *out_data,
        uint8_t *out_iv_counter_nonce_present,
        kmipkit_byte_span_v1_t *out_iv_counter_nonce,
        uint8_t *out_correlation_present,
        kmipkit_byte_span_v1_t *out_correlation_value,
        uint8_t *out_authenticated_encryption_tag_present,
        kmipkit_byte_span_v1_t *out_authenticated_encryption_tag);
    int32_t kmipkit_client_batch_item_response_decrypt(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        uint8_t *out_data_present,
        kmipkit_byte_span_v1_t *out_data,
        uint8_t *out_correlation_present,
        kmipkit_byte_span_v1_t *out_correlation_value);
    int32_t kmipkit_client_batch_item_response_mac(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        uint8_t *out_mac_data_present,
        kmipkit_byte_span_v1_t *out_mac_data,
        uint8_t *out_correlation_present,
        kmipkit_byte_span_v1_t *out_correlation_value);
    int32_t kmipkit_client_batch_item_response_mac_verify(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        uint8_t *out_validity_present,
        uint32_t *out_validity_indicator,
        uint8_t *out_correlation_present,
        kmipkit_byte_span_v1_t *out_correlation_value);
    int32_t kmipkit_client_batch_item_response_sign(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        uint8_t *out_signature_data_present,
        kmipkit_byte_span_v1_t *out_signature_data,
        uint8_t *out_correlation_present,
        kmipkit_byte_span_v1_t *out_correlation_value);
    int32_t kmipkit_client_batch_item_response_signature_verify(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        uint8_t *out_validity_present,
        uint32_t *out_validity_indicator,
        uint8_t *out_recovered_data_present,
        kmipkit_byte_span_v1_t *out_recovered_data,
        uint8_t *out_correlation_present,
        kmipkit_byte_span_v1_t *out_correlation_value);
    int32_t kmipkit_client_batch_item_response_hash_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_mac_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_mac_verify_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_sign_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_signature_verify_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_create(
        uint32_t object_type,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_ttlv_structure_t *protection_storage_masks,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_create_key_pair(
        kmipkit_ttlv_structure_t *common_attributes,
        kmipkit_ttlv_structure_t *private_key_attributes,
        kmipkit_ttlv_structure_t *public_key_attributes,
        kmipkit_ttlv_structure_t *common_protection_storage_masks,
        kmipkit_ttlv_structure_t *private_protection_storage_masks,
        kmipkit_ttlv_structure_t *public_protection_storage_masks,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_create_split_key(
        uint32_t object_type,
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        int32_t split_key_parts,
        int32_t split_key_threshold,
        uint32_t split_key_method,
        uint8_t has_prime_field_size,
        const uint8_t *prime_field_size_data,
        uint64_t prime_field_size_length,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_ttlv_structure_t *protection_storage_masks,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_hash(
        kmipkit_ttlv_structure_t *parameters,
        kmipkit_ttlv_value_t *data,
        const kmipkit_byte_span_v1_t *correlation_value,
        uint8_t init_indicator,
        uint8_t final_indicator,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_encrypt(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_structure_t *parameters,
        kmipkit_ttlv_value_t *data,
        const kmipkit_byte_span_v1_t *iv_counter_nonce,
        const kmipkit_byte_span_v1_t *correlation_value,
        uint8_t init_indicator,
        uint8_t final_indicator,
        const kmipkit_byte_span_v1_t *authenticated_encryption_additional_data,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_decrypt(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_structure_t *parameters,
        kmipkit_ttlv_value_t *data,
        const kmipkit_byte_span_v1_t *iv_counter_nonce,
        const kmipkit_byte_span_v1_t *authenticated_encryption_tag,
        const kmipkit_byte_span_v1_t *correlation_value,
        uint8_t init_indicator,
        uint8_t final_indicator,
        const kmipkit_byte_span_v1_t *authenticated_encryption_additional_data,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_certify(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        uint8_t has_certificate_request_type,
        uint32_t certificate_request_type,
        const kmipkit_byte_span_v1_t *certificate_request_value,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_ttlv_structure_t *protection_storage_masks,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_recertify(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        const kmipkit_unique_identifier_v1_t *certificate_request_unique_identifier,
        uint8_t has_certificate_request_type,
        uint32_t certificate_request_type,
        const kmipkit_byte_span_v1_t *certificate_request_value,
        uint8_t has_offset,
        uint32_t offset,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_ttlv_structure_t *protection_storage_masks,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_reprovision(
        kmipkit_ttlv_structure_t *certificate_request,
        kmipkit_ttlv_structure_t *certificate,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_rng_retrieve(
        int32_t data_length,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_rng_seed(
        const kmipkit_byte_span_v1_t *data,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_rekey(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        uint8_t has_offset,
        uint32_t offset,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_ttlv_structure_t *protection_storage_masks,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_rekey_key_pair(
        const kmipkit_unique_identifier_v1_t *private_key_unique_identifier,
        uint8_t has_offset,
        uint32_t offset,
        kmipkit_ttlv_structure_t *common_attributes,
        kmipkit_ttlv_structure_t *private_key_attributes,
        kmipkit_ttlv_structure_t *public_key_attributes,
        kmipkit_ttlv_structure_t *common_protection_storage_masks,
        kmipkit_ttlv_structure_t *private_protection_storage_masks,
        kmipkit_ttlv_structure_t *public_protection_storage_masks,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_check(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        uint8_t has_usage_limits_count,
        int64_t usage_limits_count,
        uint8_t has_cryptographic_usage_mask,
        int32_t cryptographic_usage_mask,
        uint8_t has_lease_time,
        uint32_t lease_time,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_delegated_login(
        kmipkit_ttlv_structure_t *rights,
        uint32_t lease_time_kind,
        int64_t lease_time_value,
        uint8_t has_request_count,
        int32_t request_count,
        kmipkit_ttlv_structure_t *usage_limits,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_login(
        uint32_t lease_time_kind,
        int64_t lease_time_value,
        uint8_t has_request_count,
        int32_t request_count,
        kmipkit_ttlv_structure_t *usage_limits,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_derive_key(
        uint32_t object_type,
        const kmipkit_unique_identifier_v1_t *unique_identifiers,
        uint64_t unique_identifier_count,
        uint32_t derivation_method,
        kmipkit_ttlv_structure_t *derivation_parameters,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_derive_key_with_id_placeholder_v1(
        uint32_t object_type,
        uint32_t derivation_method,
        kmipkit_ttlv_structure_t *derivation_parameters,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_export(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        uint8_t has_key_format_type,
        uint32_t key_format_type,
        uint8_t has_key_wrap_type,
        uint32_t key_wrap_type,
        uint8_t has_key_compression_type,
        uint32_t key_compression_type,
        kmipkit_ttlv_structure_t *key_wrapping_specification,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_get(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        uint8_t has_key_format_type,
        uint32_t key_format_type,
        uint8_t has_key_wrap_type,
        uint32_t key_wrap_type,
        uint8_t has_key_compression_type,
        uint32_t key_compression_type,
        kmipkit_ttlv_structure_t *key_wrapping_specification,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_get_attribute_list(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_get_attributes(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        const kmipkit_attribute_reference_v1_t *attribute_references,
        uint64_t attribute_reference_count,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_add_attribute(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_item_t *new_attribute,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_modify_attribute(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_item_t *current_attribute,
        kmipkit_ttlv_item_t *new_attribute,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_set_attribute(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_item_t *new_attribute,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_adjust_attribute(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        const kmipkit_attribute_reference_v1_t *attribute_reference,
        uint32_t adjustment_type,
        kmipkit_ttlv_value_t *adjustment_value,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_delete_attribute(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_item_t *current_attribute,
        const kmipkit_attribute_reference_v1_t *attribute_reference,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_set_constraints(
        kmipkit_ttlv_structure_t *constraints,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_set_defaults(
        kmipkit_ttlv_structure_t *defaults_information,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_validate(
        kmipkit_ttlv_structure_t **certificates,
        uint64_t certificate_count,
        const kmipkit_unique_identifier_v1_t *identifiers,
        uint64_t identifier_count,
        kmipkit_ttlv_item_t **payload_extensions,
        uint64_t payload_extension_count,
        uint8_t has_validity_date,
        int64_t validity_date,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_response_set_constraints_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_set_defaults_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_get_attribute_list_payload_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_get_attribute_list(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        kmipkit_attribute_reference_v1_t *out_references,
        uint64_t capacity,
        uint64_t *out_count);
    int32_t kmipkit_client_batch_item_response_get_attributes(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier,
        kmipkit_ttlv_structure_t **out_attributes);
    int32_t kmipkit_client_batch_item_response_add_attribute(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_modify_attribute(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_set_attribute(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_adjust_attribute(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_delete_attribute(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_validate(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint32_t *out_validity_indicator);
    int32_t kmipkit_client_batch_item_response_validate_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_locate(
        uint8_t has_maximum_items,
        int32_t maximum_items,
        uint8_t has_offset_items,
        int32_t offset_items,
        uint8_t has_storage_status_mask,
        uint32_t storage_status_mask,
        uint8_t has_object_group_member,
        uint32_t object_group_member,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_get_usage_allocation(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        int64_t usage_limits_count,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_activate(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_archive(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_destroy(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_recover(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_obtain_lease(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_import(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        uint32_t object_type,
        uint8_t has_replace_existing,
        uint8_t replace_existing,
        uint8_t has_key_wrap_type,
        uint32_t key_wrap_type,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_ttlv_structure_t *any_object,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_split_key_reference_create(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        uint32_t split_key_threshold,
        kmipkit_split_key_reference_t **out_reference);
    void kmipkit_split_key_reference_release(kmipkit_split_key_reference_t *handle);
    int32_t kmipkit_client_batch_item_join_split_key(
        uint32_t object_type,
        kmipkit_split_key_reference_t **references,
        uint64_t reference_count,
        uint8_t has_secret_data_type,
        uint32_t secret_data_type,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_ttlv_structure_t *protection_storage_masks,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_mac(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_structure_t *parameters,
        kmipkit_ttlv_value_t *data,
        const kmipkit_byte_span_v1_t *correlation_value,
        uint8_t init_indicator,
        uint8_t final_indicator,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_mac_verify(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_structure_t *parameters,
        kmipkit_ttlv_value_t *data,
        const kmipkit_byte_span_v1_t *mac_data,
        const kmipkit_byte_span_v1_t *correlation_value,
        uint8_t init_indicator,
        uint8_t final_indicator,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_sign(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_structure_t *parameters,
        kmipkit_ttlv_value_t *data,
        const kmipkit_byte_span_v1_t *digested_data,
        const kmipkit_byte_span_v1_t *correlation_value,
        uint8_t init_indicator,
        uint8_t final_indicator,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_sign_v2(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_structure_t *parameters,
        kmipkit_ttlv_value_t *data,
        const kmipkit_byte_span_v1_t *digested_data,
        const kmipkit_byte_span_v1_t *correlation_value,
        uint8_t init_indicator,
        uint8_t final_indicator,
        uint8_t deterministic,
        const kmipkit_byte_span_v1_t *context_string,
        uint8_t external_mu,
        const kmipkit_byte_span_v1_t *random,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_signature_verify(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_structure_t *parameters,
        kmipkit_ttlv_value_t *data,
        const kmipkit_byte_span_v1_t *digested_data,
        const kmipkit_byte_span_v1_t *signature_data,
        const kmipkit_byte_span_v1_t *correlation_value,
        uint8_t init_indicator,
        uint8_t final_indicator,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_signature_verify_v2(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_structure_t *parameters,
        kmipkit_ttlv_value_t *data,
        const kmipkit_byte_span_v1_t *digested_data,
        const kmipkit_byte_span_v1_t *signature_data,
        const kmipkit_byte_span_v1_t *correlation_value,
        uint8_t init_indicator,
        uint8_t final_indicator,
        uint8_t deterministic,
        const kmipkit_byte_span_v1_t *context_string,
        uint8_t external_mu,
        const kmipkit_byte_span_v1_t *random,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_discover_versions(
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_ping(
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_create_group(
        kmipkit_ttlv_structure_t *payload,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_obliterate(
        kmipkit_ttlv_structure_t *payload,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_create_user(
        kmipkit_ttlv_structure_t *payload,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_create_credential(
        kmipkit_ttlv_structure_t *payload,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_deactivate(
        kmipkit_ttlv_structure_t *payload,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_encapsulate(
        kmipkit_ttlv_structure_t *payload,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_decapsulate(
        kmipkit_ttlv_structure_t *payload,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_create_group_from_attributes(
        kmipkit_attribute_set_t *attributes,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_create_user_from_attributes(
        kmipkit_attribute_set_t *attributes,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_obliterate_from_identifier(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_deactivate_from_fields(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_structure_t *deactivation_reason,
        uint8_t has_deactivation_date,
        int64_t deactivation_date,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_create_credential_from_fields(
        uint32_t credential_type_raw,
        uint32_t object_type_raw,
        kmipkit_attribute_set_t *attributes,
        kmipkit_ttlv_item_t *object,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_encapsulate_from_fields(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_cryptographic_parameters_t *cryptographic_parameters,
        kmipkit_attribute_set_t *attributes,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_decapsulate_from_fields(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        const uint8_t *ciphertext,
        uint64_t ciphertext_length,
        kmipkit_cryptographic_parameters_t *cryptographic_parameters,
        kmipkit_attribute_set_t *attributes,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_query(
        const uint32_t *functions,
        uint64_t function_count,
        uint8_t has_object_groups,
        const kmipkit_byte_span_v1_t *object_groups,
        uint64_t object_group_count,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_query_with_limits(
        kmipkit_codec_limits_t *limits,
        const uint32_t *functions,
        uint64_t function_count,
        uint8_t has_object_groups,
        const kmipkit_byte_span_v1_t *object_groups,
        uint64_t object_group_count,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_interop(
        uint32_t interop_function,
        const uint8_t *interop_identifier_data,
        uint64_t interop_identifier_length,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_pkcs11(
        kmipkit_ttlv_structure_t *function,
        kmipkit_ttlv_structure_t *interface_structure,
        const kmipkit_byte_span_v1_t *correlation_value,
        kmipkit_ttlv_structure_t *input_parameters,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_pkcs11_with_extensions_v1(
        kmipkit_ttlv_structure_t *function,
        kmipkit_ttlv_structure_t *interface_structure,
        const kmipkit_byte_span_v1_t *correlation_value,
        kmipkit_ttlv_structure_t *input_parameters,
        kmipkit_ttlv_item_t **payload_extensions,
        uint64_t payload_extension_count,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_log(
        const uint8_t *log_message_data,
        uint64_t log_message_length,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_response_interop_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_pkcs11_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_pkcs11_interface_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_interface);
    int32_t kmipkit_client_batch_item_response_pkcs11_function_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_function);
    int32_t kmipkit_client_batch_item_response_pkcs11_correlation_value(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_byte_span_v1_t *out_value);
    int32_t kmipkit_client_batch_item_response_pkcs11_output_parameters_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_output_parameters);
    int32_t kmipkit_client_batch_item_response_pkcs11_output_parameters_bytes(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_byte_span_v1_t *out_value);
    int32_t kmipkit_client_batch_item_response_pkcs11_function(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint32_t *out_function_type,
        uint32_t *out_function_value);
    int32_t kmipkit_client_batch_item_response_pkcs11_return_code(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        uint32_t *out_return_code);
    int32_t kmipkit_client_batch_item_response_pkcs11_return_code_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_return_code);
    int32_t kmipkit_client_batch_item_response_log_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_ping(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present);
    int32_t kmipkit_client_batch_item_response_logout(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present);
    int32_t kmipkit_client_batch_item_response_query_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_client_batch_item_response_query_field_count(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present, uint64_t *out_count);
    int32_t kmipkit_client_batch_item_response_query_field_at(
        kmipkit_client_batch_item_response_t *item, uint64_t index,
        uint8_t *out_present, uint32_t *out_tag, uint8_t *out_kind,
        uint32_t *out_enumeration, kmipkit_ttlv_item_t **out_item);
    void kmipkit_ttlv_item_release(kmipkit_ttlv_item_t *handle);
    int32_t kmipkit_client_batch_item_response_wire_bytes_v1(
        kmipkit_client_batch_item_response_t *item, kmipkit_byte_span_v1_t *out_bytes);
    int32_t kmipkit_client_batch_item_response_raw_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_payload);
    int32_t kmipkit_client_batch_item_response_header_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_header);
    int32_t kmipkit_client_batch_item_response_revoke(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_client_batch_item_response_revoke_ttlv(
        kmipkit_client_batch_item_response_t *item,
        uint8_t *out_present,
        kmipkit_ttlv_structure_t **out_response_ttlv);
    int32_t kmipkit_register_request_create(
        uint32_t object_type,
        kmipkit_ttlv_structure_t *attributes,
        kmipkit_ttlv_item_t *object,
        kmipkit_register_request_t **out_request);
    int32_t kmipkit_register_request_with_opaque_object_context(
        kmipkit_register_request_t *request,
        uint32_t context,
        kmipkit_register_request_t **out_request);
    int32_t kmipkit_register_request_with_protection_storage_masks(
        kmipkit_register_request_t *request,
        kmipkit_ttlv_structure_t *masks,
        kmipkit_register_request_t **out_request);
    int32_t kmipkit_client_batch_item_register(
        kmipkit_register_request_t *request,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_cancel_from_request(
        kmipkit_cancel_request_t *request,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_poll_from_request(
        kmipkit_poll_request_t *request,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_process_from_request(
        kmipkit_process_request_t *request,
        kmipkit_client_batch_item_t **out_item);
    int32_t kmipkit_client_batch_item_query_async_requests_from_request(
        kmipkit_query_async_requests_request_t *request,
        kmipkit_client_batch_item_t **out_item);
    void kmipkit_register_request_release(kmipkit_register_request_t *handle);
    int32_t kmipkit_client_batch_item_with_unique_batch_item_id(
        kmipkit_client_batch_item_t *item, const uint8_t *id_data,
        uint64_t id_length, kmipkit_client_batch_item_t **out_item);
    void kmipkit_client_batch_item_release(kmipkit_client_batch_item_t *handle);
    int32_t kmipkit_request_message_from_ttlv(
        kmipkit_ttlv_structure_t *structure,
        kmipkit_request_message_t **out_message,
        kmipkit_message_validation_error_t **out_validation_error);
    void kmipkit_request_message_release(kmipkit_request_message_t *handle);
    int32_t kmipkit_request_message_ttlv(
        kmipkit_request_message_t *message,
        kmipkit_ttlv_structure_t **out_structure);
    int32_t kmipkit_request_message_header(
        kmipkit_request_message_t *message,
        kmipkit_request_header_view_t **out_header);
    int32_t kmipkit_request_message_batch_item_count(
        kmipkit_request_message_t *message,
        uint64_t *out_count);
    int32_t kmipkit_request_message_batch_item_at(
        kmipkit_request_message_t *message,
        uint64_t index,
        kmipkit_request_batch_item_view_t **out_item);
    void kmipkit_request_header_view_release(kmipkit_request_header_view_t *handle);
    int32_t kmipkit_request_header_view_ttlv(
        kmipkit_request_header_view_t *header,
        kmipkit_ttlv_structure_t **out_structure);
    int32_t kmipkit_request_header_view_protocol_version(
        kmipkit_request_header_view_t *header,
        kmipkit_protocol_version_v1_t *out_version);
    int32_t kmipkit_request_header_view_batch_count(
        kmipkit_request_header_view_t *header,
        int32_t *out_count);
    void kmipkit_request_batch_item_release(kmipkit_request_batch_item_view_t *handle);
    int32_t kmipkit_request_batch_item_view_ttlv(
        kmipkit_request_batch_item_view_t *item,
        kmipkit_ttlv_structure_t **out_structure);
    int32_t kmipkit_request_batch_item_view_operation(
        kmipkit_request_batch_item_view_t *item,
        uint8_t *out_present,
        uint32_t *out_operation);
    int32_t kmipkit_request_batch_item_extension_count(
        kmipkit_request_batch_item_view_t *item,
        uint64_t *out_count);
    int32_t kmipkit_request_batch_item_extension_at(
        kmipkit_request_batch_item_view_t *item,
        uint64_t extension_index,
        kmipkit_message_extension_view_t **out_extension);
    int32_t kmipkit_response_message_from_ttlv(
        kmipkit_ttlv_structure_t *structure,
        kmipkit_response_message_t **out_message,
        kmipkit_message_validation_error_t **out_validation_error);
    void kmipkit_response_message_release(kmipkit_response_message_t *handle);
    int32_t kmipkit_response_message_ttlv(
        kmipkit_response_message_t *message,
        kmipkit_ttlv_structure_t **out_structure);
    int32_t kmipkit_response_message_header(
        kmipkit_response_message_t *message,
        kmipkit_response_header_view_t **out_header);
    int32_t kmipkit_response_message_batch_item_count(
        kmipkit_response_message_t *message,
        uint64_t *out_count);
    int32_t kmipkit_response_message_batch_item_at(
        kmipkit_response_message_t *message,
        uint64_t index,
        kmipkit_response_batch_item_view_t **out_item);
    void kmipkit_response_header_view_release(kmipkit_response_header_view_t *handle);
    int32_t kmipkit_response_header_view_ttlv(
        kmipkit_response_header_view_t *header,
        kmipkit_ttlv_structure_t **out_structure);
    int32_t kmipkit_response_header_view_protocol_version(
        kmipkit_response_header_view_t *header,
        kmipkit_protocol_version_v1_t *out_version);
    int32_t kmipkit_response_header_view_time_stamp(
        kmipkit_response_header_view_t *header,
        int64_t *out_time_stamp);
    int32_t kmipkit_response_header_view_batch_count(
        kmipkit_response_header_view_t *header,
        int32_t *out_count);
    void kmipkit_response_batch_item_release(kmipkit_response_batch_item_view_t *handle);
    int32_t kmipkit_response_batch_item_view_ttlv(
        kmipkit_response_batch_item_view_t *item,
        kmipkit_ttlv_structure_t **out_structure);
    int32_t kmipkit_response_batch_item_view_operation(
        kmipkit_response_batch_item_view_t *item,
        uint8_t *out_present,
        uint32_t *out_operation);
    int32_t kmipkit_response_batch_item_view_result_status(
        kmipkit_response_batch_item_view_t *item,
        uint8_t *out_present,
        uint32_t *out_status);
    int32_t kmipkit_response_batch_item_extension_count(
        kmipkit_response_batch_item_view_t *item,
        uint64_t *out_count);
    int32_t kmipkit_response_batch_item_extension_at(
        kmipkit_response_batch_item_view_t *item,
        uint64_t extension_index,
        kmipkit_message_extension_view_t **out_extension);
    void kmipkit_message_extension_view_release(kmipkit_message_extension_view_t *handle);
    int32_t kmipkit_message_extension_view_ttlv(
        kmipkit_message_extension_view_t *extension,
        kmipkit_ttlv_structure_t **out_structure);
    void kmipkit_message_validation_error_release(kmipkit_message_validation_error_t *handle);
    int32_t kmipkit_message_validation_error_kind(
        kmipkit_message_validation_error_t *error,
        uint32_t *out_kind);
    int32_t kmipkit_message_validation_error_structure_index(
        kmipkit_message_validation_error_t *error,
        uint8_t *out_present,
        uint64_t *out_index);
    int32_t kmipkit_message_validation_error_field_index(
        kmipkit_message_validation_error_t *error,
        uint8_t *out_present,
        uint64_t *out_index);
    int32_t kmipkit_last_error_get(
        int32_t *out_status,
        uint32_t *out_category,
        uint32_t *out_cause,
        uint32_t *out_delivery);
    int32_t kmipkit_last_error_profile_validation_error_get_v1(
        kmipkit_profile_validation_error_t **out_error);
    int32_t kmipkit_profile_validation_error_view_get_v1(
        kmipkit_profile_validation_error_t *error,
        kmipkit_profile_validation_error_view_v1_t *out_view);
    void kmipkit_profile_validation_error_release(kmipkit_profile_validation_error_t *error);
    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        kmipkit_byte_span_v1_t requirement_id;
        uint8_t passed;
        uint8_t reserved_0; uint8_t reserved_1; uint8_t reserved_2; uint8_t reserved_3;
        uint8_t reserved_4; uint8_t reserved_5; uint8_t reserved_6;
    } kmipkit_profile_evidence_record_v1_t;
    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        kmipkit_byte_span_v1_t profile_id;
        kmipkit_byte_span_v1_t effective_state;
        uint8_t target_selected;
        uint8_t runtime_validation_available;
        uint8_t requirement_records_complete;
        uint8_t published_claim;
        uint8_t reserved_0; uint8_t reserved_1; uint8_t reserved_2; uint8_t reserved_3;
        uint64_t blocker_count;
    } kmipkit_profile_readiness_view_v1_t;
    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        kmipkit_byte_span_v1_t kind;
        kmipkit_byte_span_v1_t message;
        uint8_t requirement_id_present;
        uint8_t profile_id_present;
        uint8_t test_id_present;
        uint8_t source_clause_id_present;
        uint8_t reserved_0; uint8_t reserved_1; uint8_t reserved_2; uint8_t reserved_3;
        kmipkit_byte_span_v1_t requirement_id;
        kmipkit_byte_span_v1_t profile_id;
        kmipkit_byte_span_v1_t test_id;
        kmipkit_byte_span_v1_t source_clause_id;
    } kmipkit_profile_readiness_blocker_view_v1_t;
    typedef struct {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t row_kind;
        uint32_t reserved;
        kmipkit_byte_span_v1_t profile_id;
        kmipkit_byte_span_v1_t name;
        kmipkit_byte_span_v1_t applicability;
        kmipkit_byte_span_v1_t claim_state;
        uint8_t selected_target;
        uint8_t has_accepted_deviation;
        uint8_t source_keyword_present;
        uint8_t source_force_present;
        uint8_t source_gap_id_present;
        uint8_t source_locator_present;
        uint8_t reserved_flag_0; uint8_t reserved_flag_1;
        kmipkit_byte_span_v1_t requirement_id;
        kmipkit_byte_span_v1_t source_clause_id;
        kmipkit_byte_span_v1_t source_keyword;
        kmipkit_byte_span_v1_t source_force;
        kmipkit_byte_span_v1_t source_gap_id;
        kmipkit_byte_span_v1_t source_locator;
        kmipkit_byte_span_v1_t verification_category;
        kmipkit_byte_span_v1_t scope_state;
        kmipkit_byte_span_v1_t test_id;
        kmipkit_byte_span_v1_t official_case_id;
        kmipkit_byte_span_v1_t mandatory_status;
        kmipkit_byte_span_v1_t fixture_availability;
        kmipkit_byte_span_v1_t text_value;
    } kmipkit_profile_catalog_row_view_v1_t;
    int32_t kmipkit_profile_readiness_evaluate_v1(
        const kmipkit_byte_span_v1_t *profile_id,
        const kmipkit_profile_evidence_record_v1_t *records,
        uint64_t record_count,
        kmipkit_profile_readiness_t **out_readiness);
    int32_t kmipkit_profile_readiness_view_get_v1(
        kmipkit_profile_readiness_t *readiness,
        kmipkit_profile_readiness_view_v1_t *out_view);
    int32_t kmipkit_profile_readiness_blocker_at_v1(
        kmipkit_profile_readiness_t *readiness,
        uint64_t index,
        kmipkit_profile_readiness_blocker_view_v1_t *out_view);
    void kmipkit_profile_readiness_release(kmipkit_profile_readiness_t *readiness);
    int32_t kmipkit_profile_catalog_table_count_v1(uint32_t table, uint64_t *out_count);
    int32_t kmipkit_profile_catalog_row_at_v1(
        uint32_t table, uint64_t index, kmipkit_profile_catalog_row_view_v1_t *out_row);
    int32_t kmipkit_profile_catalog_relation_count_v1(
        uint32_t table, uint64_t row_index, uint32_t relation, uint64_t *out_count);
    int32_t kmipkit_profile_catalog_relation_at_v1(
        uint32_t table, uint64_t row_index, uint32_t relation, uint64_t relation_index,
        kmipkit_profile_catalog_row_view_v1_t *out_row);
    int32_t kmipkit_last_error_clear(void);

    int32_t kmipkit_cancel_request_create(
        const uint8_t *correlation_value,
        uint64_t correlation_value_length,
        kmipkit_cancel_request_t **out_request);
    int32_t kmipkit_cancel_request_asynchronous_correlation_value(
        kmipkit_cancel_request_t *request,
        kmipkit_byte_span_v1_t *out_value);
    int32_t kmipkit_cancel_request_to_ttlv_payload(
        kmipkit_cancel_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_cancel_request_release(kmipkit_cancel_request_t *handle);

    int32_t kmipkit_poll_request_create(
        const uint8_t *correlation_value,
        uint64_t correlation_value_length,
        kmipkit_poll_request_t **out_request);
    int32_t kmipkit_poll_request_create_with_original_operation_v1(
        const uint8_t *correlation_value,
        uint64_t correlation_value_length,
        uint8_t has_original_operation,
        uint32_t original_operation,
        kmipkit_poll_request_t **out_request);
    int32_t kmipkit_poll_request_asynchronous_correlation_value(
        kmipkit_poll_request_t *request,
        kmipkit_byte_span_v1_t *out_value);
    int32_t kmipkit_poll_request_to_ttlv_payload(
        kmipkit_poll_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_poll_request_release(kmipkit_poll_request_t *handle);

    int32_t kmipkit_process_request_create(
        const uint8_t *correlation_value,
        uint64_t correlation_value_length,
        kmipkit_process_request_t **out_request);
    int32_t kmipkit_process_request_to_ttlv_payload(
        kmipkit_process_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_process_request_release(kmipkit_process_request_t *handle);

    int32_t kmipkit_add_attribute_request_create(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_item_t *new_attribute,
        kmipkit_add_attribute_request_t **out_request);
    int32_t kmipkit_add_attribute_request_unique_identifier(
        kmipkit_add_attribute_request_t *request,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_add_attribute_request_new_attribute(
        kmipkit_add_attribute_request_t *request,
        kmipkit_ttlv_item_t **out_new_attribute);
    int32_t kmipkit_add_attribute_request_to_ttlv_payload(
        kmipkit_add_attribute_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_add_attribute_request_release(kmipkit_add_attribute_request_t *handle);
    int32_t kmipkit_client_batch_item_add_attribute_from_request(
        kmipkit_add_attribute_request_t *request,
        kmipkit_client_batch_item_t **out_item);

    int32_t kmipkit_adjust_attribute_request_create(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        const kmipkit_attribute_reference_v1_t *attribute_reference,
        uint32_t adjustment_type,
        kmipkit_ttlv_value_t *adjustment_value,
        kmipkit_adjust_attribute_request_t **out_request);
    int32_t kmipkit_adjust_attribute_request_unique_identifier(
        kmipkit_adjust_attribute_request_t *request,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_adjust_attribute_request_attribute_reference(
        kmipkit_adjust_attribute_request_t *request,
        kmipkit_attribute_reference_v1_t *out_attribute_reference);
    int32_t kmipkit_adjust_attribute_request_adjustment_type(
        kmipkit_adjust_attribute_request_t *request,
        uint32_t *out_adjustment_type);
    int32_t kmipkit_adjust_attribute_request_adjustment_value(
        kmipkit_adjust_attribute_request_t *request,
        uint8_t *out_present,
        kmipkit_ttlv_value_t **out_adjustment_value);
    int32_t kmipkit_adjust_attribute_request_to_ttlv_payload(
        kmipkit_adjust_attribute_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_adjust_attribute_request_release(kmipkit_adjust_attribute_request_t *handle);
    int32_t kmipkit_client_batch_item_adjust_attribute_from_request(
        kmipkit_adjust_attribute_request_t *request,
        kmipkit_client_batch_item_t **out_item);

    int32_t kmipkit_delete_attribute_request_create(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_item_t *current_attribute,
        const kmipkit_attribute_reference_v1_t *attribute_reference,
        kmipkit_delete_attribute_request_t **out_request);
    int32_t kmipkit_delete_attribute_request_unique_identifier(
        kmipkit_delete_attribute_request_t *request,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_delete_attribute_request_current_attribute(
        kmipkit_delete_attribute_request_t *request,
        uint8_t *out_present,
        kmipkit_ttlv_item_t **out_current_attribute);
    int32_t kmipkit_delete_attribute_request_attribute_reference(
        kmipkit_delete_attribute_request_t *request,
        uint8_t *out_present,
        kmipkit_attribute_reference_v1_t *out_attribute_reference);
    int32_t kmipkit_delete_attribute_request_to_ttlv_payload(
        kmipkit_delete_attribute_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_delete_attribute_request_release(kmipkit_delete_attribute_request_t *handle);
    int32_t kmipkit_client_batch_item_delete_attribute_from_request(
        kmipkit_delete_attribute_request_t *request,
        kmipkit_client_batch_item_t **out_item);

    int32_t kmipkit_modify_attribute_request_create(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_item_t *current_attribute,
        kmipkit_ttlv_item_t *new_attribute,
        kmipkit_modify_attribute_request_t **out_request);
    int32_t kmipkit_modify_attribute_request_unique_identifier(
        kmipkit_modify_attribute_request_t *request,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_modify_attribute_request_current_attribute(
        kmipkit_modify_attribute_request_t *request,
        uint8_t *out_present,
        kmipkit_ttlv_item_t **out_current_attribute);
    int32_t kmipkit_modify_attribute_request_new_attribute(
        kmipkit_modify_attribute_request_t *request,
        kmipkit_ttlv_item_t **out_new_attribute);
    int32_t kmipkit_modify_attribute_request_to_ttlv_payload(
        kmipkit_modify_attribute_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_modify_attribute_request_release(kmipkit_modify_attribute_request_t *handle);
    int32_t kmipkit_client_batch_item_modify_attribute_from_request(
        kmipkit_modify_attribute_request_t *request,
        kmipkit_client_batch_item_t **out_item);

    int32_t kmipkit_set_attribute_request_create(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_ttlv_item_t *new_attribute,
        kmipkit_set_attribute_request_t **out_request);
    int32_t kmipkit_set_attribute_request_unique_identifier(
        kmipkit_set_attribute_request_t *request,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_set_attribute_request_new_attribute(
        kmipkit_set_attribute_request_t *request,
        kmipkit_ttlv_item_t **out_new_attribute);
    int32_t kmipkit_set_attribute_request_to_ttlv_payload(
        kmipkit_set_attribute_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_set_attribute_request_release(kmipkit_set_attribute_request_t *handle);
    int32_t kmipkit_client_batch_item_set_attribute_from_request(
        kmipkit_set_attribute_request_t *request,
        kmipkit_client_batch_item_t **out_item);

    int32_t kmipkit_get_attributes_request_create(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        const kmipkit_attribute_reference_v1_t *attribute_references,
        uint64_t attribute_reference_count,
        kmipkit_get_attributes_request_t **out_request);
    int32_t kmipkit_get_attributes_request_unique_identifier(
        kmipkit_get_attributes_request_t *request,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_get_attributes_request_attribute_reference_count(
        kmipkit_get_attributes_request_t *request,
        uint64_t *out_count);
    int32_t kmipkit_get_attributes_request_attribute_reference_at(
        kmipkit_get_attributes_request_t *request,
        uint64_t index,
        kmipkit_attribute_reference_v1_t *out_reference);
    int32_t kmipkit_get_attributes_request_to_ttlv_payload(
        kmipkit_get_attributes_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_get_attributes_request_release(kmipkit_get_attributes_request_t *handle);
    int32_t kmipkit_client_batch_item_get_attributes_from_request(
        kmipkit_get_attributes_request_t *request,
        kmipkit_client_batch_item_t **out_item);

    int32_t kmipkit_get_attribute_list_request_create(
        const kmipkit_unique_identifier_v1_t *unique_identifier,
        kmipkit_get_attribute_list_request_t **out_request);
    int32_t kmipkit_get_attribute_list_request_unique_identifier(
        kmipkit_get_attribute_list_request_t *request,
        kmipkit_unique_identifier_v1_t *out_unique_identifier);
    int32_t kmipkit_get_attribute_list_request_to_ttlv_payload(
        kmipkit_get_attribute_list_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_get_attribute_list_request_release(
        kmipkit_get_attribute_list_request_t *handle);
    int32_t kmipkit_client_batch_item_get_attribute_list_from_request(
        kmipkit_get_attribute_list_request_t *request,
        kmipkit_client_batch_item_t **out_item);

    int32_t kmipkit_query_async_requests_request_create(
        kmipkit_query_async_requests_request_t **out_request);
    int32_t kmipkit_query_async_requests_request_with_correlation_values(
        kmipkit_query_async_requests_request_t *request,
        const kmipkit_byte_span_v1_t *values,
        uint64_t value_count,
        kmipkit_query_async_requests_request_t **out_request);
    int32_t kmipkit_query_async_requests_request_with_operations(
        kmipkit_query_async_requests_request_t *request,
        const uint32_t *operations,
        uint64_t operation_count,
        kmipkit_query_async_requests_request_t **out_request);
    int32_t kmipkit_query_async_requests_request_to_ttlv_payload(
        kmipkit_query_async_requests_request_t *request,
        kmipkit_ttlv_structure_t **out_payload);
    void kmipkit_query_async_requests_request_release(
        kmipkit_query_async_requests_request_t *handle);

    /* TTLV KMIP 3.0 primitive constructors and copiers */
    int32_t kmipkit_ttlv_value_identifier(
        kmipkit_codec_limits_t * limits,
        const uint8_t * value,
        uint64_t len,
        kmipkit_ttlv_value_t ** out_value);
    int32_t kmipkit_ttlv_value_reference(
        kmipkit_codec_limits_t * limits,
        const uint8_t * value,
        uint64_t len,
        kmipkit_ttlv_value_t ** out_value);
    int32_t kmipkit_ttlv_value_name_reference(
        kmipkit_codec_limits_t * limits,
        const uint8_t * value,
        uint64_t len,
        kmipkit_ttlv_value_t ** out_value);
    int32_t kmipkit_ttlv_item_copy(
        const kmipkit_ttlv_item_t * item,
        kmipkit_ttlv_item_t ** out_item);
    int32_t kmipkit_ttlv_item_value_copy(
        const kmipkit_ttlv_item_t * item,
        kmipkit_ttlv_value_t ** out_value);
    int32_t kmipkit_ttlv_item_view_copy(
        const kmipkit_ttlv_item_view_t * view,
        kmipkit_ttlv_item_t ** out_item);
    int32_t kmipkit_ttlv_structure_copy(
        const kmipkit_ttlv_structure_t * structure,
        kmipkit_ttlv_structure_t ** out_structure);

    /* Wire batch count and ephemeral mode */
    int32_t kmipkit_request_header_view_wire_batch_count(
        kmipkit_request_header_view_t * view,
        uint8_t * out_has_count,
        int32_t * out_wire_batch_count);
    int32_t kmipkit_response_header_view_wire_batch_count(
        kmipkit_response_header_view_t * view,
        uint8_t * out_has_count,
        int32_t * out_wire_batch_count);
    int32_t kmipkit_request_batch_item_view_ephemeral(
        kmipkit_request_batch_item_view_t * view,
        uint8_t * out_present,
        uint8_t * out_ephemeral);
    int32_t kmipkit_request_batch_item_view_ephemeral_mode(
        kmipkit_request_batch_item_view_t * view,
        uint8_t * out_present,
        uint32_t * out_ephemeral_mode);
    int32_t kmipkit_request_batch_item_view_is_ephemeral(
        kmipkit_request_batch_item_view_t * view,
        uint8_t * out_is_ephemeral);

    /* Cryptographic parameters v2 */
    typedef struct kmipkit_cryptographic_parameters_fields_v2_t {
        uint32_t struct_size;
        uint32_t abi_version;
        uint8_t block_cipher_mode_present;
        uint32_t block_cipher_mode;
        uint8_t padding_method_present;
        uint32_t padding_method;
        uint8_t hashing_algorithm_present;
        uint32_t hashing_algorithm;
        uint8_t key_role_type_present;
        uint32_t key_role_type;
        uint8_t digital_signature_algorithm_present;
        uint32_t digital_signature_algorithm;
        uint8_t cryptographic_algorithm_present;
        uint32_t cryptographic_algorithm;
        uint8_t random_iv_present;
        uint8_t random_iv;
        uint8_t iv_length_present;
        int32_t iv_length;
        uint8_t tag_length_present;
        int32_t tag_length;
        uint8_t fixed_field_length_present;
        int32_t fixed_field_length;
        uint8_t invocation_field_length_present;
        int32_t invocation_field_length;
        uint8_t counter_length_present;
        int32_t counter_length;
        uint8_t initial_counter_value_present;
        int32_t initial_counter_value;
        uint8_t salt_length_present;
        int32_t salt_length;
        uint8_t mask_generator_present;
        uint32_t mask_generator;
        uint8_t mask_generator_hashing_algorithm_present;
        uint32_t mask_generator_hashing_algorithm;
        uint8_t p_source_present;
        const uint8_t * p_source;
        uint64_t p_source_length;
        uint8_t trailer_field_present;
        int32_t trailer_field;
        uint8_t kem_algorithm_present;
        uint32_t kem_algorithm;
        uint8_t deterministic_present;
        uint8_t deterministic;
        uint8_t context_string_present;
        const uint8_t * context_string;
        uint64_t context_string_length;
        uint8_t seed_present;
        const uint8_t * seed;
        uint64_t seed_length;
        uint8_t input_key_material_present;
        const uint8_t * input_key_material;
        uint64_t input_key_material_length;
    } kmipkit_cryptographic_parameters_fields_v2_t;

    int32_t kmipkit_cryptographic_parameters_from_fields_v2(
        const kmipkit_cryptographic_parameters_fields_v2_t * fields,
        kmipkit_cryptographic_parameters_t ** out_parameters);
    int32_t kmipkit_cryptographic_parameters_read_fields_v2(
        kmipkit_cryptographic_parameters_t * parameters,
        kmipkit_cryptographic_parameters_fields_v2_t * out_fields);

    /* Cryptographic parameters v3 */
    typedef struct kmipkit_cryptographic_parameters_fields_v3_t {
        uint32_t struct_size;
        uint32_t abi_version;
        uint8_t block_cipher_mode_present;
        uint32_t block_cipher_mode;
        uint8_t padding_method_present;
        uint32_t padding_method;
        uint8_t hashing_algorithm_present;
        uint32_t hashing_algorithm;
        uint8_t key_role_type_present;
        uint32_t key_role_type;
        uint8_t digital_signature_algorithm_present;
        uint32_t digital_signature_algorithm;
        uint8_t cryptographic_algorithm_present;
        uint32_t cryptographic_algorithm;
        uint8_t random_iv_present;
        uint8_t random_iv;
        uint8_t iv_length_present;
        int32_t iv_length;
        uint8_t tag_length_present;
        int32_t tag_length;
        uint8_t fixed_field_length_present;
        int32_t fixed_field_length;
        uint8_t invocation_field_length_present;
        int32_t invocation_field_length;
        uint8_t counter_length_present;
        int32_t counter_length;
        uint8_t initial_counter_value_present;
        int32_t initial_counter_value;
        uint8_t salt_length_present;
        int32_t salt_length;
        uint8_t mask_generator_present;
        uint32_t mask_generator;
        uint8_t mask_generator_hashing_algorithm_present;
        uint32_t mask_generator_hashing_algorithm;
        uint8_t p_source_present;
        const uint8_t * p_source;
        uint64_t p_source_length;
        uint8_t trailer_field_present;
        int32_t trailer_field;
        uint8_t kem_algorithm_present;
        uint32_t kem_algorithm;
        uint8_t deterministic_present;
        uint8_t deterministic;
        uint8_t context_string_present;
        const uint8_t * context_string;
        uint64_t context_string_length;
        uint8_t seed_present;
        const uint8_t * seed;
        uint64_t seed_length;
        uint8_t input_key_material_present;
        const uint8_t * input_key_material;
        uint64_t input_key_material_length;
        uint8_t internal_present;
        uint8_t internal;
        uint8_t external_mu_present;
        uint8_t external_mu;
        uint8_t random_present;
        const uint8_t * random;
        uint64_t random_length;
    } kmipkit_cryptographic_parameters_fields_v3_t;

    int32_t kmipkit_cryptographic_parameters_from_fields_v3(
        const kmipkit_cryptographic_parameters_fields_v3_t * fields,
        kmipkit_cryptographic_parameters_t ** out_parameters);
    int32_t kmipkit_cryptographic_parameters_read_fields_v3(
        kmipkit_cryptographic_parameters_t * parameters,
        kmipkit_cryptographic_parameters_fields_v3_t * out_fields);

    /* Protocol utilities */
    int32_t kmipkit_link_normalizer_v2_to_v3(
        kmipkit_ttlv_item_t * item,
        kmipkit_ttlv_item_t ** out_item);
    int32_t kmipkit_link_normalizer_v3_to_v2(
        kmipkit_ttlv_item_t * item,
        kmipkit_ttlv_item_t ** out_item);
    int32_t kmipkit_version_gate_validate_operation(
        int32_t protocol_version_major,
        int32_t protocol_version_minor,
        uint32_t operation);
    int32_t kmipkit_version_gate_validate_tag(
        int32_t protocol_version_major,
        int32_t protocol_version_minor,
        uint32_t tag);
    int32_t kmipkit_version_gate_operation_span(
        uint32_t operation,
        uint32_t * out_introduced_major,
        uint32_t * out_introduced_minor,
        uint32_t * out_deprecated_major,
        uint32_t * out_deprecated_minor,
        uint32_t * out_removed_major,
        uint32_t * out_removed_minor);
    int32_t kmipkit_version_gate_tag_span(
        uint32_t tag,
        uint32_t * out_introduced_major,
        uint32_t * out_introduced_minor,
        uint32_t * out_deprecated_major,
        uint32_t * out_deprecated_minor,
        uint32_t * out_removed_major,
        uint32_t * out_removed_minor);
    int32_t kmipkit_version_gate_validate_attribute_mutation(
        uint32_t protocol_version_major,
        uint32_t protocol_version_minor,
        uint32_t attribute_tag);

    typedef struct kmipkit_lease_context_t kmipkit_lease_context_t;
    int32_t kmipkit_lease_context_create(
        const kmipkit_unique_identifier_v1_t * unique_identifier,
        int64_t obtained_at_unix_secs,
        int64_t lease_time_secs,
        kmipkit_lease_context_t ** out_context);
    void kmipkit_lease_context_release(kmipkit_lease_context_t * context);
    int32_t kmipkit_lease_context_unique_identifier(
        kmipkit_lease_context_t * context,
        kmipkit_unique_identifier_v1_t * out_unique_identifier);
    int32_t kmipkit_lease_context_expires_at(
        kmipkit_lease_context_t * context,
        int64_t * out_expires_at);
    int32_t kmipkit_lease_context_is_expired(
        kmipkit_lease_context_t * context,
        int64_t current_time_unix_secs,
        uint8_t * out_is_expired);
    int32_t kmipkit_lease_context_check_valid(
        kmipkit_lease_context_t * context,
        int64_t current_time_unix_secs);

    int32_t kmipkit_nist_key_lifecycle_can_originate(
        uint32_t state_enum,
        uint8_t * out_can_originate);
    int32_t kmipkit_nist_key_lifecycle_can_process(
        uint32_t state_enum,
        uint8_t * out_can_process);

    /* Client configuration, MTLS, and SetEndpointRole */
    int32_t kmipkit_client_configuration_protocol_version(
        kmipkit_client_configuration_t * configuration,
        int32_t * out_major,
        int32_t * out_minor);
    typedef struct kmipkit_mtls_client_config_v1_t {
        uint32_t struct_size;
        uint32_t abi_version;
        kmipkit_byte_span_v1_t endpoint_host;
        uint16_t endpoint_port;
        uint16_t reserved;
        kmipkit_byte_span_v1_t tls_server_name;
        const kmipkit_byte_span_v1_t * client_certificates;
        uint64_t client_certificate_count;
        kmipkit_byte_span_v1_t client_private_key;
        const kmipkit_byte_span_v1_t * trust_certificates;
        uint64_t trust_certificate_count;
        uint64_t max_request_bytes;
    } kmipkit_mtls_client_config_v1_t;

    int32_t kmipkit_client_create_mtls_v1(
        kmipkit_client_configuration_t * configuration,
        const kmipkit_mtls_client_config_v1_t * input,
        kmipkit_client_t ** out_client);
    int32_t kmipkit_client_batch_item_set_endpoint_role(
        uint32_t endpoint_role,
        const uint8_t * vendor_identification,
        uint64_t vendor_identification_length,
        kmipkit_client_batch_item_t ** out_item);
    int32_t kmipkit_client_batch_item_response_set_endpoint_role(
        kmipkit_client_batch_item_response_t * item,
        uint8_t * out_present,
        uint32_t * out_role,
        kmipkit_byte_span_v1_t * out_vendor_identification);
    int32_t kmipkit_client_set_endpoint_role(
        kmipkit_client_t * client,
        uint32_t endpoint_role,
        const uint8_t * vendor_identification,
        uint64_t vendor_identification_length,
        kmipkit_codec_limits_t * limits,
        kmipkit_client_batch_item_response_t ** out_response);
    int32_t kmipkit_client_set_endpoint_role_with_options_v1(
        kmipkit_client_t * client,
        uint32_t endpoint_role,
        const uint8_t * vendor_identification,
        uint64_t vendor_identification_length,
        kmipkit_codec_limits_t * limits,
        const kmipkit_request_options_v1_t * options,
        kmipkit_client_batch_item_response_t ** out_response);

    /* Client Listener, Connection, Session, Server Batch */
    typedef struct kmipkit_listener_transport_config_v1_t {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t flags;
        uint16_t bind_port;
        uint16_t reserved;
        kmipkit_byte_span_v1_t bind_host;
        const kmipkit_transport_input_v1_t * server_certificates;
        uint64_t server_certificate_count;
        kmipkit_transport_input_v1_t server_private_key;
        const kmipkit_transport_input_v1_t * trust_certificates;
        uint64_t trust_certificate_count;
        kmipkit_timeout_limit_v1_t read_timeout;
        kmipkit_timeout_limit_v1_t write_timeout;
        uint64_t max_request_bytes;
    } kmipkit_listener_transport_config_v1_t;

    typedef struct kmipkit_listener_options_v1_t {
        uint32_t struct_size;
        uint32_t abi_version;
        kmipkit_byte_span_v1_t target_path;
        const kmipkit_transport_input_v1_t * revocation_lists;
        uint64_t revocation_list_count;
        uint32_t wire_encoding;
        uint32_t reserved;
    } kmipkit_listener_options_v1_t;

    typedef struct kmipkit_client_listener_t kmipkit_client_listener_t;
    typedef struct kmipkit_client_listener_connection_t kmipkit_client_listener_connection_t;
    typedef struct kmipkit_role_reversed_session_t kmipkit_role_reversed_session_t;
    typedef struct kmipkit_incoming_server_batch_t kmipkit_incoming_server_batch_t;

    int32_t kmipkit_client_listener_bind_raw_tls(
        const kmipkit_listener_transport_config_v1_t * config,
        kmipkit_client_listener_t ** out_listener);
    int32_t kmipkit_client_listener_bind_raw_tls_with_options_v1(
        const kmipkit_listener_transport_config_v1_t * config,
        const kmipkit_listener_options_v1_t * options,
        kmipkit_client_listener_t ** out_listener);
    int32_t kmipkit_client_listener_bind_https(
        const kmipkit_listener_transport_config_v1_t * config,
        kmipkit_client_listener_t ** out_listener);
    int32_t kmipkit_client_listener_bind_https_with_options_v1(
        const kmipkit_listener_transport_config_v1_t * config,
        const kmipkit_listener_options_v1_t * options,
        kmipkit_client_listener_t ** out_listener);
    int32_t kmipkit_client_listener_set_extension_registry_v1(
        kmipkit_client_listener_t * listener,
        kmipkit_client_extension_registry_t * registry);
    int32_t kmipkit_client_listener_get_port(
        kmipkit_client_listener_t * listener,
        uint16_t * out_port);
    int32_t kmipkit_client_listener_accept(
        kmipkit_client_listener_t * listener,
        uint64_t timeout_ms,
        kmipkit_client_listener_connection_t ** out_connection);
    void kmipkit_client_listener_release(kmipkit_client_listener_t * listener);

    int32_t kmipkit_client_listener_connection_recv_batch(
        kmipkit_client_listener_connection_t * connection,
        kmipkit_codec_limits_t * limits,
        uint64_t timeout_ms,
        kmipkit_incoming_server_batch_t ** out_batch);
    int32_t kmipkit_client_listener_connection_send_response(
        kmipkit_client_listener_connection_t * connection,
        kmipkit_response_message_t * response,
        uint64_t timeout_ms);
    int32_t kmipkit_client_reverse_endpoint_role_v1(kmipkit_client_t ** client, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_role_reversed_session_t ** out_session);
    int32_t kmipkit_client_listener_connection_into_role_reversed(
        kmipkit_client_listener_connection_t * connection,
        kmipkit_role_reversed_session_t ** out_session);
    int32_t kmipkit_client_listener_connection_close(
        kmipkit_client_listener_connection_t * connection);
    void kmipkit_client_listener_connection_release(
        kmipkit_client_listener_connection_t * connection);

    int32_t kmipkit_server_put_item_view_uids_v1(const void *view, kmipkit_unique_identifier_v1_t *out_uid, uint8_t *out_replaced_present, kmipkit_unique_identifier_v1_t *out_replaced_uid);
    int32_t kmipkit_incoming_server_batch_item_put_uids_v1(kmipkit_incoming_server_batch_t *batch, uint32_t index, kmipkit_unique_identifier_v1_t *out_uid, uint8_t *out_replaced_present, kmipkit_unique_identifier_v1_t *out_replaced_uid);
    int32_t kmipkit_server_put_item_view_identifier_type_v1(const void *view);
    int32_t kmipkit_incoming_server_batch_item_put_identifier_type_v1(kmipkit_incoming_server_batch_t *batch, uint32_t index, uint32_t *out_type);
    int32_t kmipkit_server_put_item_view_replaced_identifier_type_v1(const void *view);
    int32_t kmipkit_incoming_server_batch_item_put_replaced_identifier_type_v1(kmipkit_incoming_server_batch_t *batch, uint32_t index, uint32_t *out_type);
    int32_t kmipkit_role_reversed_session_set_hashed_password_v1(kmipkit_role_reversed_session_t *session, const uint8_t *username, uint64_t username_len, uint32_t algorithm, const uint8_t *s1, uint64_t s1_len, const uint8_t *s2, uint64_t s2_len, uint8_t required);
    int32_t kmipkit_role_reversed_session_resume_client_v1(kmipkit_role_reversed_session_t *session, kmipkit_codec_limits_t *limits, uint64_t timeout_ms, kmipkit_client_t **out_client);
    int32_t kmipkit_role_reversed_session_recv_batch(
        kmipkit_role_reversed_session_t * session,
        kmipkit_codec_limits_t * limits,
        uint64_t timeout_ms,
        kmipkit_incoming_server_batch_t ** out_batch);
    int32_t kmipkit_role_reversed_session_send_response(
        kmipkit_role_reversed_session_t * session,
        kmipkit_response_message_t * response,
        uint64_t timeout_ms);
    int32_t kmipkit_role_reversed_session_set_extension_registry_v1(
        kmipkit_role_reversed_session_t * session,
        kmipkit_client_extension_registry_t * registry);
    int32_t kmipkit_role_reversed_session_send_discover_versions_v1(
        kmipkit_role_reversed_session_t * session,
        kmipkit_protocol_version_v1_t version,
        const kmipkit_protocol_version_v1_t * protocol_versions,
        uint64_t protocol_version_count,
        kmipkit_codec_limits_t * limits,
        uint64_t timeout_ms,
        kmipkit_client_batch_item_response_t ** out_response);
    int32_t kmipkit_role_reversed_session_send_notify_v1(
        kmipkit_role_reversed_session_t * session,
        kmipkit_protocol_version_v1_t version,
        const kmipkit_unique_identifier_v1_t * unique_identifier,
        kmipkit_attribute_set_t * attributes,
        const kmipkit_attribute_reference_v1_t * attribute_references,
        uint64_t attribute_reference_count,
        kmipkit_codec_limits_t * limits,
        uint64_t timeout_ms,
        kmipkit_client_batch_item_response_t ** out_response);
    int32_t kmipkit_role_reversed_session_send_put_v1(
        kmipkit_role_reversed_session_t * session,
        kmipkit_protocol_version_v1_t version,
        uint32_t put_function,
        const kmipkit_unique_identifier_v1_t * unique_identifier,
        const kmipkit_unique_identifier_v1_t * replaced_unique_identifier,
        kmipkit_ttlv_item_t * object_item,
        kmipkit_attribute_set_t * attributes,
        kmipkit_codec_limits_t * limits,
        uint64_t timeout_ms,
        kmipkit_client_batch_item_response_t ** out_response);
    int32_t kmipkit_role_reversed_session_send_query_v1(
        kmipkit_role_reversed_session_t * session,
        kmipkit_protocol_version_v1_t version,
        const uint32_t * query_functions,
        uint64_t query_function_count,
        kmipkit_codec_limits_t * limits,
        uint64_t timeout_ms,
        kmipkit_client_batch_item_response_t ** out_response);
    int32_t kmipkit_role_reversed_session_send_set_endpoint_role_v1(
        kmipkit_role_reversed_session_t * session,
        kmipkit_protocol_version_v1_t version,
        uint32_t endpoint_role,
        kmipkit_codec_limits_t * limits,
        uint64_t timeout_ms,
        kmipkit_client_batch_item_response_t ** out_response);
    int32_t kmipkit_role_reversed_session_close(
        kmipkit_role_reversed_session_t * session);
    void kmipkit_role_reversed_session_release(
        kmipkit_role_reversed_session_t * session);

    int32_t kmipkit_incoming_server_batch_decode(
        const uint8_t * data,
        uint64_t length,
        uint32_t encoding,
        kmipkit_codec_limits_t * limits,
        kmipkit_incoming_server_batch_t ** out_batch);
    int32_t kmipkit_incoming_server_batch_decode_with_registry_v1(
        const uint8_t * data,
        uint64_t length,
        uint32_t encoding,
        kmipkit_codec_limits_t * limits,
        kmipkit_client_extension_registry_t * registry,
        kmipkit_incoming_server_batch_t ** out_batch);
    int32_t kmipkit_incoming_server_batch_decode_ttlv(
        const uint8_t * data,
        uint64_t length,
        kmipkit_codec_limits_t * limits,
        kmipkit_incoming_server_batch_t ** out_batch);
    int32_t kmipkit_incoming_server_batch_protocol_version(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t * out_major,
        uint32_t * out_minor);
    int32_t kmipkit_incoming_server_batch_item_count(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t * out_count);
    int32_t kmipkit_incoming_server_batch_item_operation(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t item_index,
        uint32_t * out_operation);
    int32_t kmipkit_incoming_server_batch_item_unique_batch_item_id(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t item_index,
        uint8_t * out_buffer,
        uint64_t buffer_capacity,
        uint64_t * out_written_len);
    int32_t kmipkit_incoming_server_batch_item_discover_versions(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t item_index,
        uint32_t * out_versions,
        uint32_t versions_capacity,
        uint32_t * out_versions_count);
    int32_t kmipkit_incoming_server_batch_item_notify(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t item_index,
        uint8_t * out_uid_buffer,
        uint64_t uid_capacity,
        uint64_t * out_uid_len);
    int32_t kmipkit_incoming_server_batch_item_notify_v2(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t item_index,
        kmipkit_unique_identifier_v1_t * out_unique_identifier,
        kmipkit_ttlv_structure_t ** out_attributes,
        kmipkit_ttlv_structure_t ** out_deleted_references);
    int32_t kmipkit_incoming_server_batch_item_put(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t item_index,
        uint8_t * out_uid_buffer,
        uint64_t uid_capacity,
        uint64_t * out_uid_len,
        uint32_t * out_put_function);
    int32_t kmipkit_incoming_server_batch_item_put_v2(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t item_index,
        uint32_t * out_put_function,
        uint8_t * out_uid_buffer,
        uint64_t uid_capacity,
        uint64_t * out_uid_len,
        uint8_t * out_replaced_uid_buffer,
        uint64_t replaced_uid_capacity,
        uint64_t * out_replaced_uid_len,
        kmipkit_ttlv_item_t ** out_object_item,
        kmipkit_ttlv_structure_t ** out_attributes);
    int32_t kmipkit_incoming_server_batch_item_query(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t item_index,
        uint32_t * out_query_function_flags);
    int32_t kmipkit_incoming_server_batch_item_query_functions_v1(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t item_index,
        uint32_t * out_query_functions,
        uint64_t capacity,
        uint64_t * out_count);
    int32_t kmipkit_incoming_server_batch_item_set_endpoint_role(
        kmipkit_incoming_server_batch_t * batch,
        uint32_t item_index,
        uint32_t * out_endpoint_role);
    void kmipkit_incoming_server_batch_release(
        kmipkit_incoming_server_batch_t * batch);

    /* S2C utilities and validation */
    int32_t kmipkit_s2c_notify_request_validate(
        kmipkit_request_batch_item_view_t * item);
    int32_t kmipkit_s2c_put_request_validate(
        kmipkit_request_batch_item_view_t * item);
    int32_t kmipkit_s2c_query_request_validate(
        kmipkit_request_batch_item_view_t * item);
    int32_t kmipkit_s2c_discover_versions_request_validate(
        kmipkit_request_batch_item_view_t * item);
    int32_t kmipkit_s2c_build_response_ttlv(
        int32_t major,
        int32_t minor,
        kmipkit_ttlv_structure_t * const * items,
        uint64_t item_count,
        kmipkit_ttlv_structure_t ** out_structure);
    int32_t kmipkit_s2c_discover_versions_negotiate(
        uint32_t requested_major,
        uint32_t requested_minor,
        const uint32_t * supported_versions,
        uint32_t supported_count,
        uint32_t * out_negotiated_major,
        uint32_t * out_negotiated_minor);
    int32_t kmipkit_s2c_discover_versions_negotiate_v2(
        const kmipkit_protocol_version_v1_t * requested,
        uint32_t requested_count,
        const kmipkit_protocol_version_v1_t * supported,
        uint32_t supported_count,
        kmipkit_protocol_version_v1_t * output,
        uint32_t output_capacity,
        uint32_t * out_count);
    int32_t kmipkit_s2c_put_effective_function(
        uint32_t requested_put_function,
        uint8_t replaced_object_exists_locally,
        uint32_t * out_effective_put_function);
    int32_t kmipkit_s2c_query_respond_ttlv(
        uint32_t query_function_flags,
        const uint8_t * vendor_id_data,
        uint64_t vendor_id_len,
        kmipkit_ttlv_structure_t ** out_structure);
    typedef struct kmipkit_s2c_capabilities_v1_t {
        uint32_t struct_size;
        uint32_t abi_version;
        const uint32_t * operations;
        uint32_t operations_count;
        const uint32_t * object_types;
        uint32_t object_types_count;
        const uint8_t * vendor_identification_data;
        uint64_t vendor_identification_length;
        const uint32_t * extension_tags;
        uint32_t extension_tags_count;
        uint32_t reserved;
    } kmipkit_s2c_capabilities_v1_t;

    typedef struct kmipkit_s2c_capabilities_v2_t {
        uint32_t struct_size;
        uint32_t abi_version;
        kmipkit_s2c_capabilities_v1_t base;
        kmipkit_extension_information_t * const * extension_information;
        uint32_t extension_information_count;
        uint32_t reserved;
    } kmipkit_s2c_capabilities_v2_t;

    typedef struct kmipkit_s2c_capabilities_v3_t {
        uint32_t struct_size;
        uint32_t abi_version;
        kmipkit_s2c_capabilities_v2_t base;
        kmipkit_ttlv_structure_t * server_information;
        const kmipkit_byte_span_v1_t * application_namespaces;
        uint32_t application_namespaces_count;
        uint32_t attestation_types_count;
        const uint32_t * attestation_types;
        kmipkit_ttlv_structure_t * const * rng_parameters;
        uint32_t rng_parameters_count;
        uint32_t profile_information_count;
        kmipkit_ttlv_structure_t * const * profile_information;
        kmipkit_ttlv_structure_t * const * validation_information;
        uint32_t validation_information_count;
        uint32_t capability_information_count;
        kmipkit_ttlv_structure_t * const * capability_information;
        const uint32_t * client_registration_methods;
        uint32_t client_registration_methods_count;
        uint32_t reserved;
        kmipkit_ttlv_structure_t * defaults_information;
        kmipkit_ttlv_structure_t * protection_storage_masks;
        kmipkit_ttlv_structure_t * const * credential_information;
        uint32_t credential_information_count;
        uint32_t reserved2;
    } kmipkit_s2c_capabilities_v3_t;

    int32_t kmipkit_s2c_query_respond_with_capabilities_v1(
        uint32_t query_function_flags,
        const kmipkit_s2c_capabilities_v1_t * capabilities,
        kmipkit_ttlv_structure_t ** out_structure);
    int32_t kmipkit_s2c_query_respond_with_capabilities_v2(
        uint32_t query_function_flags,
        kmipkit_protocol_version_v1_t version,
        const kmipkit_s2c_capabilities_v2_t * capabilities,
        kmipkit_ttlv_structure_t ** out_structure);
    int32_t kmipkit_s2c_query_respond_with_capabilities_v3(
        uint32_t query_function_flags,
        kmipkit_protocol_version_v1_t version,
        const kmipkit_s2c_capabilities_v3_t * capabilities,
        kmipkit_ttlv_structure_t ** out_structure);
    int32_t kmipkit_s2c_query_respond_with_capabilities_v4(
        const uint32_t * query_functions,
        uint64_t query_function_count,
        kmipkit_protocol_version_v1_t version,
        const kmipkit_s2c_capabilities_v3_t * capabilities,
        kmipkit_ttlv_structure_t ** out_structure);

    /* ServerRequestDispatcher */
    typedef struct kmipkit_server_request_dispatcher_t kmipkit_server_request_dispatcher_t;
    int32_t kmipkit_server_request_dispatcher_set_hashed_password_v1(kmipkit_server_request_dispatcher_t *dispatcher, const uint8_t *username, uint64_t username_len, uint32_t algorithm, const uint8_t *s1, uint64_t s1_len, const uint8_t *s2, uint64_t s2_len, uint8_t required);
    int32_t kmipkit_server_request_dispatcher_create_strict_endpoint_role_v1(
        kmipkit_server_request_dispatcher_t ** out_dispatcher);
    int32_t kmipkit_server_request_dispatcher_create(
        kmipkit_server_request_dispatcher_t ** out_dispatcher);
    void kmipkit_server_request_dispatcher_release(
        kmipkit_server_request_dispatcher_t * dispatcher);

    /* LocateBuilder, RevokeBuilder, CreateKeyPairBuilder execute */
    typedef struct kmipkit_locate_builder_t kmipkit_locate_builder_t;
    int32_t kmipkit_locate_builder_create(
        kmipkit_ttlv_structure_t * attributes,
        kmipkit_locate_builder_t ** out_builder);
    void kmipkit_locate_builder_release(kmipkit_locate_builder_t * builder);
    int32_t kmipkit_locate_builder_execute_v1(
        kmipkit_locate_builder_t * builder,
        kmipkit_client_t * client,
        kmipkit_codec_limits_t * limits,
        kmipkit_client_batch_response_t ** out_response);
    int32_t kmipkit_locate_builder_execute_with_options_v1(
        kmipkit_locate_builder_t * builder,
        kmipkit_client_t * client,
        kmipkit_codec_limits_t * limits,
        const kmipkit_request_options_v1_t * options,
        kmipkit_client_batch_response_t ** out_response);
    int32_t kmipkit_locate_builder_build_batch_item(
        kmipkit_locate_builder_t * builder,
        kmipkit_client_batch_item_t ** out_item);
    int32_t kmipkit_locate_builder_validate(kmipkit_locate_builder_t * builder);
    int32_t kmipkit_locate_builder_set_maximum_items(
        kmipkit_locate_builder_t * builder,
        int32_t maximum_items);
    int32_t kmipkit_locate_builder_set_offset_items(
        kmipkit_locate_builder_t * builder,
        int32_t offset_items);
    int32_t kmipkit_locate_builder_set_storage_status_mask(
        kmipkit_locate_builder_t * builder,
        uint32_t mask);
    int32_t kmipkit_locate_builder_set_object_group_member(
        kmipkit_locate_builder_t * builder,
        uint32_t member);
    int32_t kmipkit_locate_builder_set_asynchronous_indicator(
        kmipkit_locate_builder_t * builder,
        uint32_t value);

    typedef struct kmipkit_revoke_builder_t kmipkit_revoke_builder_t;
    int32_t kmipkit_revoke_builder_create_without_reason_v1(kmipkit_revoke_builder_t **out_builder);
    int32_t kmipkit_revoke_builder_create(
        uint32_t reason,
        kmipkit_revoke_builder_t ** out_builder);
    void kmipkit_revoke_builder_release(kmipkit_revoke_builder_t * builder);
    int32_t kmipkit_revoke_builder_execute_v1(
        kmipkit_revoke_builder_t * builder,
        kmipkit_client_t * client,
        kmipkit_codec_limits_t * limits,
        kmipkit_client_batch_response_t ** out_response);
    int32_t kmipkit_revoke_builder_execute_with_options_v1(
        kmipkit_revoke_builder_t * builder,
        kmipkit_client_t * client,
        kmipkit_codec_limits_t * limits,
        const kmipkit_request_options_v1_t * options,
        kmipkit_client_batch_response_t ** out_response);
    int32_t kmipkit_revoke_builder_build_batch_item(
        kmipkit_revoke_builder_t * builder,
        kmipkit_client_batch_item_t ** out_item);
    int32_t kmipkit_revoke_builder_validate(kmipkit_revoke_builder_t * builder);
    int32_t kmipkit_revoke_builder_set_unique_identifier(
        kmipkit_revoke_builder_t * builder,
        const kmipkit_unique_identifier_v1_t * id);
    int32_t kmipkit_revoke_builder_set_revocation_message(
        kmipkit_revoke_builder_t * builder,
        const uint8_t * message_data,
        uint64_t message_length);
    int32_t kmipkit_revoke_builder_set_compromise_occurrence_date(
        kmipkit_revoke_builder_t * builder,
        int64_t timestamp);
    int32_t kmipkit_revoke_builder_set_asynchronous_indicator(
        kmipkit_revoke_builder_t * builder,
        uint32_t value);

    int32_t kmipkit_create_key_pair_builder_execute_v1(
        kmipkit_create_key_pair_builder_t * builder,
        kmipkit_client_t * client,
        kmipkit_codec_limits_t * limits,
        kmipkit_client_batch_response_t ** out_response);
    int32_t kmipkit_create_key_pair_builder_execute_with_options_v1(
        kmipkit_create_key_pair_builder_t * builder,
        kmipkit_client_t * client,
        kmipkit_codec_limits_t * limits,
        const kmipkit_request_options_v1_t * options,
        kmipkit_client_batch_response_t ** out_response);

    int32_t kmipkit_create_credential_object_certificate(
        kmipkit_ttlv_item_t *certificate, kmipkit_create_credential_object_t **out_object);
    int32_t kmipkit_create_credential_object_password(
        const kmipkit_byte_span_v1_t *password, const kmipkit_byte_span_v1_t *password_salt,
        uint8_t has_salt_algorithm, uint32_t salt_algorithm,
        const kmipkit_byte_span_v1_t *salted_password,
        uint8_t has_iteration_count, int32_t iteration_count,
        kmipkit_create_credential_object_t **out_object);
    int32_t kmipkit_create_credential_object_device(
        const kmipkit_byte_span_v1_t *serial, const kmipkit_byte_span_v1_t *identifier,
        const kmipkit_byte_span_v1_t *network, const kmipkit_byte_span_v1_t *machine,
        const kmipkit_byte_span_v1_t *media, kmipkit_create_credential_object_t **out_object);
    int32_t kmipkit_create_credential_object_hashed_password(
        uint8_t has_hashing_algorithm, uint32_t hashing_algorithm,
        const kmipkit_byte_span_v1_t *hashed_username_password,
        const kmipkit_byte_span_v1_t *hashed_password_username,
        kmipkit_create_credential_object_t **out_object);
    int32_t kmipkit_create_credential_object_one_time_password(
        uint32_t algorithm, uint8_t has_digest, uint32_t digest,
        const kmipkit_byte_span_v1_t *serial, const kmipkit_byte_span_v1_t *seed,
        uint8_t has_interval, uint32_t interval, uint8_t has_digits, int32_t digits,
        kmipkit_create_credential_object_t **out_object);
    void kmipkit_create_credential_object_release(kmipkit_create_credential_object_t *object);
    int32_t kmipkit_create_credential_builder_create(
        kmipkit_attribute_set_t *attributes, kmipkit_create_credential_object_t *object,
        kmipkit_kmip30_operation_builder_t **out_builder);
    int32_t kmipkit_create_group_builder_create(
        kmipkit_attribute_set_t *attributes, kmipkit_kmip30_operation_builder_t **out_builder);
    int32_t kmipkit_create_user_builder_create(
        kmipkit_attribute_set_t *attributes, kmipkit_kmip30_operation_builder_t **out_builder);
    int32_t kmipkit_deactivate_builder_create(
        const kmipkit_unique_identifier_v1_t *identifier,
        kmipkit_kmip30_operation_builder_t **out_builder);
    int32_t kmipkit_decapsulate_builder_create(
        const kmipkit_unique_identifier_v1_t *identifier,
        const kmipkit_byte_span_v1_t *ciphertext,
        kmipkit_kmip30_operation_builder_t **out_builder);
    int32_t kmipkit_encapsulate_builder_create(
        const kmipkit_unique_identifier_v1_t *identifier,
        kmipkit_kmip30_operation_builder_t **out_builder);
    int32_t kmipkit_obliterate_builder_create(
        const kmipkit_unique_identifier_v1_t *identifier,
        kmipkit_kmip30_operation_builder_t **out_builder);
    int32_t kmipkit_kmip30_operation_builder_set_attributes(
        kmipkit_kmip30_operation_builder_t *builder, kmipkit_attribute_set_t *attributes);
    int32_t kmipkit_kmip30_operation_builder_set_cryptographic_parameters(
        kmipkit_kmip30_operation_builder_t *builder,
        kmipkit_cryptographic_parameters_t *parameters);
    int32_t kmipkit_kmip30_operation_builder_set_deactivation_reason(
        kmipkit_kmip30_operation_builder_t *builder, kmipkit_ttlv_structure_t *reason);
    int32_t kmipkit_kmip30_operation_builder_set_deactivation_date(
        kmipkit_kmip30_operation_builder_t *builder, int64_t unix_seconds);
    int32_t kmipkit_kmip30_operation_builder_set_asynchronous_indicator(
        kmipkit_kmip30_operation_builder_t *builder, uint32_t indicator);
    int32_t kmipkit_kmip30_operation_builder_validate(
        kmipkit_kmip30_operation_builder_t *builder);
    int32_t kmipkit_kmip30_operation_builder_build_batch_item(
        kmipkit_kmip30_operation_builder_t *builder, kmipkit_client_batch_item_t **out_item);
    void kmipkit_kmip30_operation_builder_release(
        kmipkit_kmip30_operation_builder_t *builder);

    typedef struct kmipkit_ttlv_structure_view_t kmipkit_ttlv_structure_view_t;
    typedef struct kmipkit_fluent_builder_t kmipkit_fluent_builder_t;
    typedef struct kmipkit_derivation_parameters_builder_t kmipkit_derivation_parameters_builder_t;
    typedef struct kmipkit_defaults_information_builder_t kmipkit_defaults_information_builder_t;
    typedef struct kmipkit_protection_storage_masks_builder_t kmipkit_protection_storage_masks_builder_t;
    typedef struct kmipkit_client_request_message_extension_t kmipkit_client_request_message_extension_t;
    typedef struct kmipkit_one_time_password_credential_t kmipkit_one_time_password_credential_t;
    typedef struct kmipkit_async_request_entry_t kmipkit_async_request_entry_t;
    typedef struct kmipkit_async_request_entry_v1_t {
        uint32_t struct_size;
        uint32_t abi_version;
        uint32_t operation;
        uint32_t processing_stage;
        int64_t submission_date;
        uint32_t has_result_status;
        uint32_t result_status;
        uint32_t has_result_reason;
        uint32_t result_reason;
        uint32_t has_batch_item;
        uint32_t has_result_message;
        kmipkit_byte_span_v1_t asynchronous_correlation_value;
        kmipkit_byte_span_v1_t result_message;
    } kmipkit_async_request_entry_v1_t;

    int32_t kmipkit_one_time_password_credential_from_ttlv(
        kmipkit_ttlv_structure_t * structure,
        kmipkit_one_time_password_credential_t ** out_credential);
    int32_t kmipkit_one_time_password_credential_ttlv_view(
        kmipkit_one_time_password_credential_t * credential,
        kmipkit_ttlv_structure_view_t ** out_view);
    int32_t kmipkit_one_time_password_credential_into_ttlv(
        kmipkit_one_time_password_credential_t * credential,
        kmipkit_ttlv_structure_t ** out_structure);
    void kmipkit_one_time_password_credential_release(
        kmipkit_one_time_password_credential_t * handle);

    int32_t kmipkit_password_credential_from_fields(
        kmipkit_ttlv_item_t ** fields, uint64_t field_count, kmipkit_ttlv_item_t ** out_item);
    int32_t kmipkit_device_credential_from_fields(
        kmipkit_ttlv_item_t ** fields, uint64_t field_count, kmipkit_ttlv_item_t ** out_item);
    int32_t kmipkit_one_time_password_credential_from_fields(
        kmipkit_ttlv_item_t ** fields, uint64_t field_count, kmipkit_ttlv_item_t ** out_item);
    int32_t kmipkit_hashed_password_credential_from_fields(
        kmipkit_ttlv_item_t ** fields, uint64_t field_count, kmipkit_ttlv_item_t ** out_item);

    int32_t kmipkit_client_batch_item_response_cancel_v1(
        kmipkit_client_batch_item_response_t * item, uint8_t * out_present,
        kmipkit_client_async_operation_response_v1_t * out_response);
    int32_t kmipkit_client_batch_item_response_poll_v1(
        kmipkit_client_batch_item_response_t * item, uint8_t * out_present,
        kmipkit_client_async_operation_response_v1_t * out_response);
    int32_t kmipkit_client_batch_item_response_process_v1(
        kmipkit_client_batch_item_response_t * item, uint8_t * out_present,
        kmipkit_client_async_operation_response_v1_t * out_response);
    int32_t kmipkit_client_batch_item_response_query_async_requests_v1(
        kmipkit_client_batch_item_response_t * item, uint8_t * out_present,
        kmipkit_client_async_operation_response_v1_t * out_response);
    int32_t kmipkit_client_batch_item_response_query_async_requests_entry_count_v1(
        kmipkit_client_batch_item_response_t * item, uint8_t * out_present, uint64_t * out_count);
    int32_t kmipkit_client_batch_item_response_query_async_requests_entry_at_v1(
        kmipkit_client_batch_item_response_t * item, uint64_t index, uint8_t * out_present,
        kmipkit_async_request_entry_t ** out_entry);
    int32_t kmipkit_async_request_entry_metadata_v1(
        kmipkit_async_request_entry_t * entry, kmipkit_async_request_entry_v1_t * out_entry);
    int32_t kmipkit_async_request_entry_batch_item_ttlv_v1(
        kmipkit_async_request_entry_t * entry, uint8_t * out_present,
        kmipkit_ttlv_structure_t ** out_batch_item);
    void kmipkit_async_request_entry_release(kmipkit_async_request_entry_t * entry);

    int32_t kmipkit_derivation_parameters_builder_create(
        kmipkit_derivation_parameters_builder_t ** out_builder);
    int32_t kmipkit_derivation_parameters_builder_set_cryptographic_parameters(
        kmipkit_derivation_parameters_builder_t * builder,
        kmipkit_cryptographic_parameters_t * parameters);
    int32_t kmipkit_derivation_parameters_builder_set_initialization_vector(
        kmipkit_derivation_parameters_builder_t * builder, const kmipkit_byte_span_v1_t * iv);
    int32_t kmipkit_derivation_parameters_builder_set_derivation_data(
        kmipkit_derivation_parameters_builder_t * builder,
        const kmipkit_byte_span_v1_t * derivation_data);
    int32_t kmipkit_derivation_parameters_builder_set_salt(
        kmipkit_derivation_parameters_builder_t * builder, const kmipkit_byte_span_v1_t * salt);
    int32_t kmipkit_derivation_parameters_builder_set_iteration_count(
        kmipkit_derivation_parameters_builder_t * builder, int32_t iteration_count);
    int32_t kmipkit_derivation_parameters_builder_add_extension_item(
        kmipkit_derivation_parameters_builder_t * builder, kmipkit_ttlv_item_t * item);
    int32_t kmipkit_derivation_parameters_builder_build(
        kmipkit_derivation_parameters_builder_t * builder,
        kmipkit_ttlv_structure_t ** out_structure);
    void kmipkit_derivation_parameters_builder_release(
        kmipkit_derivation_parameters_builder_t * builder);
    int32_t kmipkit_derive_key_builder_set_derivation_parameters_builder_v1(
        kmipkit_fluent_builder_t * builder, kmipkit_derivation_parameters_builder_t * parameters);

    int32_t kmipkit_defaults_information_builder_create(
        kmipkit_defaults_information_builder_t ** out_builder);
    int32_t kmipkit_defaults_information_builder_add_object_defaults_v1(
        kmipkit_defaults_information_builder_t * builder, const uint32_t * object_types,
        uint64_t object_type_count, uint8_t single_object_type,
        kmipkit_attribute_set_t * attributes,
        const kmipkit_unique_identifier_v1_t * group_links, uint64_t group_link_count);
    int32_t kmipkit_defaults_information_builder_build(
        kmipkit_defaults_information_builder_t * builder,
        kmipkit_ttlv_structure_t ** out_structure);
    void kmipkit_defaults_information_builder_release(
        kmipkit_defaults_information_builder_t * builder);
    int32_t kmipkit_set_defaults_builder_set_defaults_information_builder_v1(
        kmipkit_fluent_builder_t * builder,
        kmipkit_defaults_information_builder_t * defaults_information);

    int32_t kmipkit_reprovision_builder_set_certificate_v1(
        kmipkit_fluent_builder_t * builder, uint32_t certificate_type,
        const kmipkit_byte_span_v1_t * certificate_value);
    int32_t kmipkit_reprovision_builder_set_certificate_request_v1(
        kmipkit_fluent_builder_t * builder, uint32_t certificate_request_type,
        const kmipkit_byte_span_v1_t * certificate_request_value);
    int32_t kmipkit_kmip30_operation_builder_set_deactivation_reason_typed_v1(
        kmipkit_kmip30_operation_builder_t * builder, uint32_t code,
        const kmipkit_byte_span_v1_t * message);

    int32_t kmipkit_symmetric_key_builder_set_protection_storage_masks(
        kmipkit_symmetric_key_builder_t * builder, kmipkit_ttlv_structure_t * masks);
    int32_t kmipkit_symmetric_key_builder_set_protection_storage_masks_builder_v1(
        kmipkit_symmetric_key_builder_t * builder,
        kmipkit_protection_storage_masks_builder_t * masks);
    int32_t kmipkit_create_key_pair_builder_set_common_protection_storage_masks_builder_v1(
        kmipkit_create_key_pair_builder_t * builder,
        kmipkit_protection_storage_masks_builder_t * masks);
    int32_t kmipkit_create_key_pair_builder_set_private_protection_storage_masks_builder_v1(
        kmipkit_create_key_pair_builder_t * builder,
        kmipkit_protection_storage_masks_builder_t * masks);
    int32_t kmipkit_create_key_pair_builder_set_public_protection_storage_masks_builder_v1(
        kmipkit_create_key_pair_builder_t * builder,
        kmipkit_protection_storage_masks_builder_t * masks);

    int32_t kmipkit_fluent_builder_set_ephemeral_v1(
        kmipkit_fluent_builder_t * builder, uint32_t mode);
    int32_t kmipkit_fluent_builder_set_unique_batch_item_id_v1(
        kmipkit_fluent_builder_t * builder, const kmipkit_byte_span_v1_t * id);
    int32_t kmipkit_fluent_builder_add_message_extension_v1(
        kmipkit_fluent_builder_t * builder,
        kmipkit_client_request_message_extension_t * extension);
    int32_t kmipkit_fluent_builder_set_protocol_version_v1(
        kmipkit_fluent_builder_t * builder, int32_t major, int32_t minor);
    int32_t kmipkit_poll_builder_set_original_operation_v1(
        kmipkit_fluent_builder_t * builder, uint32_t original_operation);
    int32_t kmipkit_fluent_builder_allow_legacy_object_groups_v1(
        kmipkit_fluent_builder_t * builder, uint8_t allow);
    int32_t kmipkit_client_batch_item_with_kmip30_group_compatibility_v1(
        kmipkit_client_batch_item_t * item, uint8_t allow_legacy_object_groups,
        kmipkit_client_batch_item_t ** out_item);
    int32_t kmipkit_client_batch_item_validation_report_for_version_v1(
        kmipkit_client_batch_item_t * item, int32_t major, int32_t minor,
        kmipkit_validation_report_t ** out_report);
    int32_t kmipkit_fluent_builder_set_authentication_v1(
        kmipkit_fluent_builder_t * builder, kmipkit_authentication_t * authentication);
    int32_t kmipkit_fluent_builder_set_request_time_stamp_v1(
        kmipkit_fluent_builder_t * builder, int64_t time_stamp);
    int32_t kmipkit_fluent_builder_set_batch_order_option_v1(
        kmipkit_fluent_builder_t * builder, uint8_t enabled);
    int32_t kmipkit_fluent_builder_add_batch_error_continuation_option_v1(
        kmipkit_fluent_builder_t * builder, uint32_t value);
    int32_t kmipkit_fluent_builder_set_client_correlation_value_v1(
        kmipkit_fluent_builder_t * builder, const kmipkit_byte_span_v1_t * value);
    int32_t kmipkit_fluent_builder_set_server_correlation_value_v1(
        kmipkit_fluent_builder_t * builder, const kmipkit_byte_span_v1_t * value);
    int32_t kmipkit_fluent_builder_set_maximum_response_size_v1(
        kmipkit_fluent_builder_t * builder, int32_t value);
    int32_t kmipkit_fluent_builder_set_attestation_capable_indicator_v1(
        kmipkit_fluent_builder_t * builder, uint8_t enabled);
    int32_t kmipkit_fluent_builder_add_attestation_type_v1(
        kmipkit_fluent_builder_t * builder, uint32_t value);
    int32_t kmipkit_fluent_builder_build_batch_v1(
        kmipkit_fluent_builder_t * builder, kmipkit_client_batch_t ** out_batch);

    int32_t kmipkit_kmip30_operation_builder_set_ephemeral_v1(
        kmipkit_kmip30_operation_builder_t * builder, uint32_t mode);
    int32_t kmipkit_kmip30_operation_builder_set_unique_batch_item_id_v1(
        kmipkit_kmip30_operation_builder_t * builder, const kmipkit_byte_span_v1_t * id);
    int32_t kmipkit_kmip30_operation_builder_add_message_extension_v1(
        kmipkit_kmip30_operation_builder_t * builder,
        kmipkit_client_request_message_extension_t * extension);
    int32_t kmipkit_kmip30_operation_builder_set_protocol_version_v1(
        kmipkit_kmip30_operation_builder_t * builder, int32_t major, int32_t minor);
    int32_t kmipkit_kmip30_operation_builder_set_authentication_v1(
        kmipkit_kmip30_operation_builder_t * builder, kmipkit_authentication_t * authentication);
    int32_t kmipkit_kmip30_operation_builder_set_request_time_stamp_v1(
        kmipkit_kmip30_operation_builder_t * builder, int64_t time_stamp);
    int32_t kmipkit_kmip30_operation_builder_set_batch_order_option_v1(
        kmipkit_kmip30_operation_builder_t * builder, uint8_t enabled);
    int32_t kmipkit_kmip30_operation_builder_add_batch_error_continuation_option_v1(
        kmipkit_kmip30_operation_builder_t * builder, uint32_t value);
    int32_t kmipkit_kmip30_operation_builder_set_client_correlation_value_v1(
        kmipkit_kmip30_operation_builder_t * builder, const kmipkit_byte_span_v1_t * value);
    int32_t kmipkit_kmip30_operation_builder_set_server_correlation_value_v1(
        kmipkit_kmip30_operation_builder_t * builder, const kmipkit_byte_span_v1_t * value);
    int32_t kmipkit_kmip30_operation_builder_set_maximum_response_size_v1(
        kmipkit_kmip30_operation_builder_t * builder, int32_t value);
    int32_t kmipkit_kmip30_operation_builder_set_attestation_capable_indicator_v1(
        kmipkit_kmip30_operation_builder_t * builder, uint8_t enabled);
    int32_t kmipkit_kmip30_operation_builder_add_attestation_type_v1(
        kmipkit_kmip30_operation_builder_t * builder, uint32_t value);
    int32_t kmipkit_kmip30_operation_builder_build_batch_v1(
        kmipkit_kmip30_operation_builder_t * builder, kmipkit_client_batch_t ** out_batch);
    """
    )

    _native_path = str(_bundled_path)
    try:
        lib = ffi.dlopen(_native_path)
    except (ImportError, OSError):
        raise ImportError("KMIPKit native client ABI is unavailable") from None


__all__ = ["ffi", "lib"]
