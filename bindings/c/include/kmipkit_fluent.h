/* kmipkit_fluent.h - Fluent API declarations for KMIPKit C bindings. */
#ifndef KMIPKIT_FLUENT_H
#define KMIPKIT_FLUENT_H

#if !defined(KMIPKIT_H) && !defined(KMIPKIT_INTERNAL_H)
#include "kmipkit.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct kmipkit_ping_builder_t kmipkit_ping_builder_t;
typedef struct kmipkit_create_builder_t kmipkit_create_builder_t;
typedef struct kmipkit_create_credential_object_t kmipkit_create_credential_object_t;
typedef struct kmipkit_kmip30_operation_builder_t kmipkit_kmip30_operation_builder_t;
typedef struct kmipkit_create_key_pair_request_v1_t kmipkit_create_key_pair_request_v1_t;
struct kmipkit_create_key_pair_request_v1_t {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t cryptographic_algorithm;
    int32_t cryptographic_length;
    uint8_t private_usage_mask_present;
    uint8_t public_usage_mask_present;
    uint8_t reserved_0;
    uint8_t reserved_1;
    int32_t private_usage_mask;
    int32_t public_usage_mask;
};

void kmipkit_ping_builder_release(kmipkit_ping_builder_t *handle);
void kmipkit_create_builder_release(kmipkit_create_builder_t *handle);
void kmipkit_create_credential_object_release(kmipkit_create_credential_object_t *handle);
void kmipkit_kmip30_operation_builder_release(kmipkit_kmip30_operation_builder_t *handle);
int32_t kmipkit_create_credential_object_certificate(kmipkit_ttlv_item_t * certificate, kmipkit_create_credential_object_t ** out_object);
int32_t kmipkit_create_credential_object_device(const kmipkit_byte_span_v1_t * serial, const kmipkit_byte_span_v1_t * identifier, const kmipkit_byte_span_v1_t * network, const kmipkit_byte_span_v1_t * machine, const kmipkit_byte_span_v1_t * media, kmipkit_create_credential_object_t ** out_object);
int32_t kmipkit_create_credential_object_hashed_password(uint8_t has_hashing_algorithm, uint32_t hashing_algorithm, const kmipkit_byte_span_v1_t * hashed_username_password, const kmipkit_byte_span_v1_t * hashed_password_username, kmipkit_create_credential_object_t ** out_object);
int32_t kmipkit_create_credential_object_one_time_password(uint32_t algorithm, uint8_t has_digest, uint32_t digest, const kmipkit_byte_span_v1_t * serial, const kmipkit_byte_span_v1_t * seed, uint8_t has_interval, uint32_t interval, uint8_t has_digits, int32_t digits, kmipkit_create_credential_object_t ** out_object);
int32_t kmipkit_create_credential_object_password(const kmipkit_byte_span_v1_t * password, const kmipkit_byte_span_v1_t * password_salt, uint8_t has_salt_algorithm, uint32_t salt_algorithm, const kmipkit_byte_span_v1_t * salted_password, uint8_t has_iteration_count, int32_t iteration_count, kmipkit_create_credential_object_t ** out_object);
int32_t kmipkit_create_credential_builder_create(kmipkit_attribute_set_t * attributes, kmipkit_create_credential_object_t * object, kmipkit_kmip30_operation_builder_t ** out_builder);
int32_t kmipkit_create_group_builder_create(kmipkit_attribute_set_t * attributes, kmipkit_kmip30_operation_builder_t ** out_builder);
int32_t kmipkit_create_user_builder_create(kmipkit_attribute_set_t * attributes, kmipkit_kmip30_operation_builder_t ** out_builder);
int32_t kmipkit_deactivate_builder_create(const kmipkit_unique_identifier_v1_t * identifier, kmipkit_kmip30_operation_builder_t ** out_builder);
int32_t kmipkit_decapsulate_builder_create(const kmipkit_unique_identifier_v1_t * identifier, const kmipkit_byte_span_v1_t * ciphertext, kmipkit_kmip30_operation_builder_t ** out_builder);
int32_t kmipkit_encapsulate_builder_create(const kmipkit_unique_identifier_v1_t * identifier, kmipkit_kmip30_operation_builder_t ** out_builder);
int32_t kmipkit_obliterate_builder_create(const kmipkit_unique_identifier_v1_t * identifier, kmipkit_kmip30_operation_builder_t ** out_builder);
int32_t kmipkit_kmip30_operation_builder_set_asynchronous_indicator(kmipkit_kmip30_operation_builder_t * builder, uint32_t indicator);
int32_t kmipkit_kmip30_operation_builder_set_attributes(kmipkit_kmip30_operation_builder_t * builder, kmipkit_attribute_set_t * attributes);
int32_t kmipkit_kmip30_operation_builder_set_cryptographic_parameters(kmipkit_kmip30_operation_builder_t * builder, kmipkit_cryptographic_parameters_t * parameters);
int32_t kmipkit_kmip30_operation_builder_set_deactivation_date(kmipkit_kmip30_operation_builder_t * builder, int64_t unix_seconds);
int32_t kmipkit_kmip30_operation_builder_set_deactivation_reason(kmipkit_kmip30_operation_builder_t * builder, kmipkit_ttlv_structure_t * reason);
int32_t kmipkit_kmip30_operation_builder_validate(kmipkit_kmip30_operation_builder_t * builder);
int32_t kmipkit_kmip30_operation_builder_build_batch_item(kmipkit_kmip30_operation_builder_t * builder, kmipkit_client_batch_item_t ** out_item);
int32_t kmipkit_kmip30_operation_builder_execute_v1(kmipkit_kmip30_operation_builder_t * builder, kmipkit_client_t * client, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_kmip30_operation_builder_execute_with_options_v1(kmipkit_kmip30_operation_builder_t * builder, kmipkit_client_t * client, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_create_credential_v1(kmipkit_client_t * client, kmipkit_attribute_set_t * attributes, kmipkit_create_credential_object_t * object, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_create_credential_with_options_v1(kmipkit_client_t * client, kmipkit_attribute_set_t * attributes, kmipkit_create_credential_object_t * object, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_create_group_v1(kmipkit_client_t * client, kmipkit_attribute_set_t * attributes, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_create_group_with_options_v1(kmipkit_client_t * client, kmipkit_attribute_set_t * attributes, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_create_user_v1(kmipkit_client_t * client, kmipkit_attribute_set_t * attributes, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_create_user_with_options_v1(kmipkit_client_t * client, kmipkit_attribute_set_t * attributes, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_deactivate_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * identifier, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_deactivate_with_options_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * identifier, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_decapsulate_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * identifier, const kmipkit_byte_span_v1_t * ciphertext, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_decapsulate_with_options_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * identifier, const kmipkit_byte_span_v1_t * ciphertext, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_encapsulate_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * identifier, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_encapsulate_with_options_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * identifier, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_obliterate_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * identifier, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_obliterate_with_options_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * identifier, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_batch_item_response_encapsulate_data(kmipkit_client_batch_item_response_t * item, uint8_t * out_present, kmipkit_byte_span_v1_t * out_data);
int32_t kmipkit_client_batch_item_response_kmip30_identifier(kmipkit_client_batch_item_response_t * item, uint8_t * out_present, kmipkit_unique_identifier_v1_t * out_identifier);
int32_t kmipkit_client_create_key_pair_v1(kmipkit_client_t * client, const kmipkit_create_key_pair_request_v1_t * request, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_create_key_pair_with_options_v1(kmipkit_client_t * client, const kmipkit_create_key_pair_request_v1_t * request, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_create_key_pair_with_common_attributes_v1(kmipkit_client_t * client, const kmipkit_create_key_pair_request_v1_t * request, kmipkit_attribute_set_t * attributes, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_activate_by_id_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * unique_identifier, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_activate_by_id_with_options_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * unique_identifier, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_archive_by_id_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * unique_identifier, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_archive_by_id_with_options_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * unique_identifier, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_locate_v1(kmipkit_client_t * client, kmipkit_attribute_set_t * attributes, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_locate_with_options_v1(kmipkit_client_t * client, kmipkit_attribute_set_t * attributes, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_recover_by_id_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * unique_identifier, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_recover_by_id_with_options_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * unique_identifier, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_revoke_by_id_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * unique_identifier, kmipkit_revocation_reason_t * revocation_reason, uint8_t has_compromise_occurrence_date, int64_t compromise_occurrence_date, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_revoke_by_id_with_options_v1(kmipkit_client_t * client, const kmipkit_unique_identifier_v1_t * unique_identifier, kmipkit_revocation_reason_t * revocation_reason, uint8_t has_compromise_occurrence_date, int64_t compromise_occurrence_date, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_create_builder_create(kmipkit_create_builder_t ** out_builder);
int32_t kmipkit_create_builder_set_object_type(kmipkit_create_builder_t * builder, uint32_t object_type);
int32_t kmipkit_create_builder_set_attributes(kmipkit_create_builder_t * builder, kmipkit_ttlv_structure_t * attributes);
int32_t kmipkit_create_builder_set_protection_storage_masks(kmipkit_create_builder_t * builder, kmipkit_ttlv_structure_t * protection_storage_masks);
int32_t kmipkit_create_builder_set_asynchronous_indicator(kmipkit_create_builder_t * builder, uint32_t value);
int32_t kmipkit_create_builder_validate(kmipkit_create_builder_t * builder);
int32_t kmipkit_create_builder_build_batch_item(kmipkit_create_builder_t * builder, kmipkit_client_batch_item_t ** out_item);
/* Execute one Create. NULL options use client defaults. The returned item carries
 * success, rejection, or Pending and is released with kmipkit_client_batch_item_response_release. */
int32_t kmipkit_create_builder_execute_one_v1(
    kmipkit_create_builder_t *builder, kmipkit_client_t *client, kmipkit_codec_limits_t *limits,
    const kmipkit_request_options_v1_t *options, kmipkit_client_batch_item_response_t **out_result);
int32_t kmipkit_symmetric_key_builder_execute_one_v1(
    kmipkit_symmetric_key_builder_t *builder, kmipkit_client_t *client, kmipkit_codec_limits_t *limits,
    const kmipkit_request_options_v1_t *options, kmipkit_client_batch_item_response_t **out_result);
/* Borrow the complete received message, including framing fields and all items.
 * Keep the item alive throughout use of this span, and keep the bytes out of logs. */
int32_t kmipkit_client_batch_item_response_wire_bytes_v1(
    kmipkit_client_batch_item_response_t *item, kmipkit_byte_span_v1_t *out_bytes);
int32_t kmipkit_create_builder_execute_v1(kmipkit_create_builder_t * builder, kmipkit_client_t * client, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_create_builder_execute_with_options_v1(kmipkit_create_builder_t * builder, kmipkit_client_t * client, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_ping_builder_create(kmipkit_ping_builder_t ** out_builder);
int32_t kmipkit_ping_builder_set_asynchronous_indicator(kmipkit_ping_builder_t * builder, uint32_t value);
int32_t kmipkit_ping_builder_validate(kmipkit_ping_builder_t * builder);
int32_t kmipkit_ping_builder_build_batch_item(kmipkit_ping_builder_t * builder, kmipkit_client_batch_item_t ** out_item);
int32_t kmipkit_ping_builder_execute_v1(kmipkit_ping_builder_t * builder, kmipkit_client_t * client, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_ping_builder_execute_with_options_v1(kmipkit_ping_builder_t * builder, kmipkit_client_t * client, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_client_ping_v1(kmipkit_client_t * client, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);

/* Typed C builders (Protection Storage Masks, Attribute Set, Key Wrapping Specification) */
typedef struct kmipkit_protection_storage_masks_builder_t kmipkit_protection_storage_masks_builder_t;
typedef struct kmipkit_attribute_set_builder_t kmipkit_attribute_set_builder_t;
typedef struct kmipkit_key_wrapping_specification_builder_t kmipkit_key_wrapping_specification_builder_t;
typedef struct kmipkit_fluent_builder_t kmipkit_fluent_builder_t;

int32_t kmipkit_protection_storage_masks_builder_create(kmipkit_protection_storage_masks_builder_t ** out_builder);
int32_t kmipkit_protection_storage_masks_builder_add_mask(kmipkit_protection_storage_masks_builder_t * builder, int32_t mask);
int32_t kmipkit_protection_storage_masks_builder_build(kmipkit_protection_storage_masks_builder_t * builder, kmipkit_ttlv_structure_t ** out_structure);
void kmipkit_protection_storage_masks_builder_release(kmipkit_protection_storage_masks_builder_t * builder);

int32_t kmipkit_attribute_set_builder_create(kmipkit_attribute_set_builder_t ** out_builder);
int32_t kmipkit_attribute_set_builder_add_item(kmipkit_attribute_set_builder_t * builder, kmipkit_ttlv_item_t * item);
int32_t kmipkit_attribute_set_builder_build(kmipkit_attribute_set_builder_t * builder, kmipkit_attribute_set_t ** out_attributes);
void kmipkit_attribute_set_builder_release(kmipkit_attribute_set_builder_t * builder);

int32_t kmipkit_key_wrapping_specification_builder_create(uint32_t wrapping_method, kmipkit_key_wrapping_specification_builder_t ** out_builder);
int32_t kmipkit_key_wrapping_specification_builder_set_encryption_key_information(kmipkit_key_wrapping_specification_builder_t * builder, kmipkit_ttlv_structure_t * info);
int32_t kmipkit_key_wrapping_specification_builder_set_mac_signature_key_information(kmipkit_key_wrapping_specification_builder_t * builder, kmipkit_ttlv_structure_t * info);
int32_t kmipkit_key_wrapping_specification_builder_add_attribute_name(kmipkit_key_wrapping_specification_builder_t * builder, const kmipkit_byte_span_v1_t * name);
int32_t kmipkit_key_wrapping_specification_builder_set_encoding_option(kmipkit_key_wrapping_specification_builder_t * builder, uint32_t encoding_option);
int32_t kmipkit_key_wrapping_specification_builder_build(kmipkit_key_wrapping_specification_builder_t * builder, kmipkit_ttlv_structure_t ** out_structure);
void kmipkit_key_wrapping_specification_builder_release(kmipkit_key_wrapping_specification_builder_t * builder);

/* Fluent builder lifecycle and operation constructors (64/64 parity) */
/* Selectors for attributes and protection storage masks. */
#define KMIPKIT_FLUENT_SCOPE_OBJECT UINT32_C(0)
#define KMIPKIT_FLUENT_SCOPE_COMMON UINT32_C(1)
#define KMIPKIT_FLUENT_SCOPE_PRIVATE UINT32_C(2)
#define KMIPKIT_FLUENT_SCOPE_PUBLIC UINT32_C(3)

/* Native inputs for nested request fields. Use KMIPKIT_TTLV_ITEM_TYPE_* for item_type.
 * Set number for numeric values and booleans (0 or 1), bytes for UTF-8, Byte String
 * or Big Integer, and children/child_count for Structure. Inputs are borrowed and
 * copied during the call. Tag is ignored by kmipkit_fluent_value_from_field_v1. */
#ifndef KMIPKIT_FLUENT_FIELD_V1_DEFINED
#define KMIPKIT_FLUENT_FIELD_V1_DEFINED
typedef struct kmipkit_fluent_field_v1_t {
    uint32_t tag;
    uint32_t item_type;
    int64_t number;
    kmipkit_byte_span_v1_t bytes;
    const struct kmipkit_fluent_field_v1_t *children;
    uint64_t child_count;
} kmipkit_fluent_field_v1_t;
#endif

int32_t kmipkit_fluent_structure_from_fields_v1(const kmipkit_fluent_field_v1_t *fields, uint64_t count, kmipkit_ttlv_structure_t **out_structure);
int32_t kmipkit_fluent_item_from_field_v1(const kmipkit_fluent_field_v1_t *field, kmipkit_ttlv_item_t **out_item);
int32_t kmipkit_fluent_value_from_field_v1(const kmipkit_fluent_field_v1_t *field, kmipkit_ttlv_value_t **out_value);
/* Both setters copy their input. NULL clears an optional field. */
int32_t kmipkit_fluent_builder_set_attribute_set_v1(kmipkit_fluent_builder_t *builder, uint32_t scope, kmipkit_attribute_set_t *attributes);
int32_t kmipkit_fluent_builder_set_protection_storage_masks_v1(kmipkit_fluent_builder_t *builder, uint32_t scope, kmipkit_protection_storage_masks_builder_t *masks);
int32_t kmipkit_fluent_builder_set_usage_limits_v1(kmipkit_fluent_builder_t *builder, int64_t total, int64_t count, uint32_t unit);
int32_t kmipkit_logout_builder_create_with_ticket_v1(uint32_t ticket_type, const kmipkit_byte_span_v1_t *ticket_value, kmipkit_fluent_builder_t **out_builder);
int32_t kmipkit_validate_builder_add_certificate_v1(kmipkit_fluent_builder_t *builder, uint32_t certificate_type, const kmipkit_byte_span_v1_t *certificate_value);
int32_t kmipkit_attribute_set_builder_add_field_v1(kmipkit_attribute_set_builder_t *builder, const kmipkit_fluent_field_v1_t *field);
int32_t kmipkit_key_wrapping_specification_builder_set_key_information_v1(kmipkit_key_wrapping_specification_builder_t *builder, uint8_t mac_signature, const kmipkit_unique_identifier_v1_t *unique_identifier, kmipkit_cryptographic_parameters_t *parameters);
int32_t kmipkit_fluent_builder_set_key_wrapping_specification_v1(kmipkit_fluent_builder_t *builder, kmipkit_key_wrapping_specification_builder_t *specification);
int32_t kmipkit_create_builder_set_attribute_set_v1(kmipkit_create_builder_t *builder, kmipkit_attribute_set_t *attributes);
int32_t kmipkit_create_builder_set_protection_storage_masks_builder_v1(kmipkit_create_builder_t *builder, kmipkit_protection_storage_masks_builder_t *masks);
/* The builders copy the optional identifier. NULL omits the field. */
int32_t kmipkit_activate_builder_create_v1(
    const kmipkit_unique_identifier_v1_t *unique_identifier,
    kmipkit_fluent_builder_t **out_builder);
int32_t kmipkit_archive_builder_create_v1(
    const kmipkit_unique_identifier_v1_t *unique_identifier,
    kmipkit_fluent_builder_t **out_builder);
int32_t kmipkit_destroy_builder_create_v1(
    const kmipkit_unique_identifier_v1_t *unique_identifier,
    kmipkit_fluent_builder_t **out_builder);
int32_t kmipkit_recover_builder_create_v1(
    const kmipkit_unique_identifier_v1_t *unique_identifier,
    kmipkit_fluent_builder_t **out_builder);
/* Pass zero references to request all attributes. References are copied. */
int32_t kmipkit_get_attributes_builder_create_v1(
    const kmipkit_unique_identifier_v1_t *unique_identifier,
    const kmipkit_attribute_reference_v1_t *attribute_references,
    uint64_t attribute_reference_count,
    kmipkit_fluent_builder_t **out_builder);
int32_t kmipkit_get_attribute_list_builder_create_v1(
    const kmipkit_unique_identifier_v1_t *unique_identifier,
    kmipkit_fluent_builder_t **out_builder);
int32_t kmipkit_get_builder_create_v1(const kmipkit_unique_identifier_v1_t *unique_identifier, uint8_t has_key_format_type, uint32_t key_format_type, uint8_t has_key_wrap_type, uint32_t key_wrap_type, uint8_t has_key_compression_type, uint32_t key_compression_type, kmipkit_fluent_builder_t **out_builder);
int32_t kmipkit_join_split_key_builder_set_reference_threshold_v1(kmipkit_fluent_builder_t *builder, uint64_t index, uint32_t threshold);
int32_t kmipkit_create_key_pair_builder_set_seed_v1(kmipkit_create_key_pair_builder_t *builder, const uint8_t *seed, uint64_t seed_len);
int32_t kmipkit_locate_builder_create_with_attribute_set_v1(kmipkit_attribute_set_t *attributes, kmipkit_locate_builder_t **out_builder);
int32_t kmipkit_locate_builder_set_object_class_mask_v1(kmipkit_locate_builder_t *builder, uint32_t mask);

int32_t kmipkit_fluent_builder_set_asynchronous_indicator(kmipkit_fluent_builder_t * builder, uint32_t indicator);
int32_t kmipkit_fluent_builder_validate(kmipkit_fluent_builder_t * builder);
int32_t kmipkit_fluent_builder_build_batch_item(kmipkit_fluent_builder_t * builder, kmipkit_client_batch_item_t ** out_item);
int32_t kmipkit_fluent_builder_execute_v1(kmipkit_fluent_builder_t * builder, kmipkit_client_t * client, kmipkit_codec_limits_t * limits, kmipkit_client_batch_response_t ** out_response);
int32_t kmipkit_fluent_builder_execute_with_options_v1(kmipkit_fluent_builder_t * builder, kmipkit_client_t * client, kmipkit_codec_limits_t * limits, const kmipkit_request_options_v1_t * options, kmipkit_client_batch_response_t ** out_response);
void kmipkit_fluent_builder_release(kmipkit_fluent_builder_t * builder);

int32_t kmipkit_adjust_attribute_builder_create(const kmipkit_unique_identifier_v1_t * unique_identifier, const kmipkit_attribute_reference_v1_t * attribute_reference, uint32_t adjustment_type, kmipkit_ttlv_value_t * adjustment_value, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_cancel_builder_create(const kmipkit_byte_span_v1_t * correlation_value, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_certify_builder_create(const kmipkit_unique_identifier_v1_t * unique_identifier, uint8_t has_certificate_request_type, uint32_t certificate_request_type, const kmipkit_byte_span_v1_t * certificate_request_value, kmipkit_ttlv_structure_t * attributes, kmipkit_ttlv_structure_t * protection_storage_masks, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_check_builder_create(const kmipkit_unique_identifier_v1_t * unique_identifier, uint8_t has_usage_limits_count, int64_t usage_limits_count, uint8_t has_cryptographic_usage_mask, int32_t cryptographic_usage_mask, uint8_t has_lease_time, uint32_t lease_time, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_create_split_key_builder_create(uint32_t object_type, const kmipkit_unique_identifier_v1_t * unique_identifier, int32_t split_key_parts, int32_t split_key_threshold, uint32_t split_key_method, const kmipkit_byte_span_v1_t * prime_field_size, kmipkit_attribute_set_t * attributes, kmipkit_ttlv_structure_t * protection_storage_masks, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_delegated_login_builder_create(kmipkit_ttlv_structure_t * rights, uint8_t has_lease_time_interval, uint32_t lease_time_interval, uint8_t has_lease_time_date_time, int64_t lease_time_date_time, uint8_t has_request_count, int32_t request_count, kmipkit_ttlv_structure_t * usage_limits, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_derive_key_builder_create(uint32_t object_type, const kmipkit_unique_identifier_v1_t * unique_identifiers, uint64_t unique_identifier_count, uint32_t derivation_method, kmipkit_ttlv_structure_t * derivation_parameters, kmipkit_attribute_set_t * attributes, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_derive_key_builder_with_id_placeholder_v1(uint32_t object_type, uint32_t derivation_method, kmipkit_ttlv_structure_t * derivation_parameters, kmipkit_attribute_set_t * attributes, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_derive_key_builder_set_id_placeholder_v1(kmipkit_fluent_builder_t * builder, uint8_t enabled);
int32_t kmipkit_discover_versions_builder_create(const kmipkit_protocol_version_v1_t * versions, uint64_t version_count, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_export_builder_create(const kmipkit_unique_identifier_v1_t * unique_identifier, uint8_t has_key_format_type, uint32_t key_format_type, uint8_t has_key_wrap_type, uint32_t key_wrap_type, uint8_t has_key_compression_type, uint32_t key_compression_type, kmipkit_ttlv_structure_t * key_wrapping_specification, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_get_constraints_builder_create(kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_get_usage_allocation_builder_create(const kmipkit_unique_identifier_v1_t * unique_identifier, int64_t usage_limits_count, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_import_builder_create(const kmipkit_unique_identifier_v1_t * unique_identifier, uint32_t object_type, uint8_t has_replace_existing, uint8_t replace_existing, uint8_t has_key_wrap_type, uint32_t key_wrap_type, kmipkit_attribute_set_t * attributes, kmipkit_ttlv_structure_t * any_object, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_interop_builder_create(uint32_t interop_function, const kmipkit_byte_span_v1_t * interop_identifier, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_join_split_key_builder_create(uint32_t object_type, const kmipkit_unique_identifier_v1_t * unique_identifiers, uint64_t identifier_count, uint8_t has_secret_data_type, uint32_t secret_data_type, kmipkit_attribute_set_t * attributes, kmipkit_ttlv_structure_t * protection_storage_masks, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_log_builder_create(const kmipkit_byte_span_v1_t * log_message, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_login_builder_create(uint8_t has_lease_time_interval, uint32_t lease_time_interval, uint8_t has_lease_time_date_time, int64_t lease_time_date_time, uint8_t has_request_count, int32_t request_count, kmipkit_ttlv_structure_t * usage_limits, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_logout_builder_create(kmipkit_ttlv_structure_t * ticket, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_modify_attribute_builder_create(const kmipkit_unique_identifier_v1_t * unique_identifier, kmipkit_ttlv_item_t * current_attribute, kmipkit_ttlv_item_t * new_attribute, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_obtain_lease_builder_create(const kmipkit_unique_identifier_v1_t * unique_identifier, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_pkcs11_builder_create_function_v1(uint32_t function_type, uint32_t function, kmipkit_ttlv_structure_t *interface, const kmipkit_byte_span_v1_t *correlation_value, kmipkit_ttlv_structure_t *input_parameters, kmipkit_fluent_builder_t **out_builder);
int32_t kmipkit_pkcs11_builder_create_bytes_v1(uint32_t function_type, uint32_t function, const uint8_t *interface_name, uint64_t interface_name_length, const kmipkit_byte_span_v1_t *correlation_value, const kmipkit_byte_span_v1_t *input_parameters, kmipkit_fluent_builder_t **out_builder);
int32_t kmipkit_set_constraints_builder_add_object_type_v1(kmipkit_fluent_builder_t *builder, uint32_t object_type);
int32_t kmipkit_delegated_login_builder_add_operation_v1(kmipkit_fluent_builder_t *builder, uint32_t operation);

int32_t kmipkit_set_constraints_builder_add_constraint_v1(kmipkit_fluent_builder_t *builder, const uint32_t *object_types, uint64_t object_type_count, const kmipkit_byte_span_v1_t *object_groups, uint64_t object_group_count, kmipkit_attribute_set_t *attributes);
int32_t kmipkit_set_constraints_builder_add_constraint_v2(kmipkit_fluent_builder_t *builder, const uint32_t *object_types, uint64_t object_type_count, const kmipkit_byte_span_v1_t *object_groups, uint64_t object_group_count, const kmipkit_unique_identifier_v1_t *group_links, uint64_t group_link_count, kmipkit_attribute_set_t *attributes);
int32_t kmipkit_delegated_login_builder_add_right_v1(kmipkit_fluent_builder_t *builder, const uint32_t *operations, uint64_t operation_count, const kmipkit_unique_identifier_v1_t *objects, uint64_t object_count, const kmipkit_byte_span_v1_t *object_groups, uint64_t object_group_count, uint8_t has_usage_limits, int64_t total, int64_t count, uint32_t unit);
int32_t kmipkit_delegated_login_builder_add_right_v2(kmipkit_fluent_builder_t *builder, const uint32_t *operations, uint64_t operation_count, const kmipkit_unique_identifier_v1_t *objects, uint64_t object_count, const kmipkit_byte_span_v1_t *object_groups, uint64_t object_group_count, const kmipkit_unique_identifier_v1_t *group_links, uint64_t group_link_count, uint8_t has_usage_limits, int64_t total, int64_t count, uint32_t unit);

int32_t kmipkit_pkcs11_builder_create(kmipkit_ttlv_structure_t * function, kmipkit_ttlv_structure_t * interface_structure, const kmipkit_byte_span_v1_t * correlation_value, kmipkit_ttlv_structure_t * input_parameters, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_poll_builder_create(const kmipkit_byte_span_v1_t * correlation_value, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_poll_builder_set_original_operation_v1(kmipkit_fluent_builder_t * builder, uint32_t original_operation);
int32_t kmipkit_poll_request_create_with_original_operation_v1(const uint8_t * correlation_value, uint64_t correlation_value_length, uint8_t has_original_operation, uint32_t original_operation, kmipkit_poll_request_t ** out_request);
int32_t kmipkit_process_builder_create(const kmipkit_byte_span_v1_t * correlation_value, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_query_builder_create(const uint32_t * functions, uint64_t function_count, const kmipkit_byte_span_v1_t * object_groups, uint64_t object_group_count, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_query_async_requests_builder_create(const kmipkit_byte_span_v1_t * correlation_values, uint64_t correlation_count, const uint32_t * operations, uint64_t operation_count, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_recertify_builder_create(const kmipkit_unique_identifier_v1_t * unique_identifier, const kmipkit_unique_identifier_v1_t * certificate_request_unique_identifier, uint8_t has_certificate_request_type, uint32_t certificate_request_type, const kmipkit_byte_span_v1_t * certificate_request_value, uint8_t has_offset, uint32_t offset, kmipkit_ttlv_structure_t * attributes, kmipkit_ttlv_structure_t * protection_storage_masks, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_register_builder_create(uint32_t object_type, kmipkit_attribute_set_t * attributes, kmipkit_ttlv_structure_t * any_object, kmipkit_ttlv_structure_t * protection_storage_masks, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_register_builder_set_opaque_object_context_v1(kmipkit_fluent_builder_t * builder, uint8_t has_context, uint32_t context);
int32_t kmipkit_fluent_builder_add_extension_v1(kmipkit_fluent_builder_t * builder, kmipkit_ttlv_item_t * extension);
int32_t kmipkit_rekey_builder_create(const kmipkit_unique_identifier_v1_t * unique_identifier, uint8_t has_offset, uint32_t offset, kmipkit_ttlv_structure_t * attributes, kmipkit_ttlv_structure_t * protection_storage_masks, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_rekey_key_pair_builder_create(const kmipkit_unique_identifier_v1_t * private_key_unique_identifier, uint8_t has_offset, uint32_t offset, kmipkit_ttlv_structure_t * common_attributes, kmipkit_ttlv_structure_t * private_key_attributes, kmipkit_ttlv_structure_t * public_key_attributes, kmipkit_ttlv_structure_t * common_protection_storage_masks, kmipkit_ttlv_structure_t * private_protection_storage_masks, kmipkit_ttlv_structure_t * public_protection_storage_masks, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_reprovision_builder_create(kmipkit_ttlv_structure_t * certificate_request, kmipkit_ttlv_structure_t * certificate, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_rng_retrieve_builder_create(int32_t data_length, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_rng_seed_builder_create(const kmipkit_byte_span_v1_t * data, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_set_constraints_builder_create(kmipkit_ttlv_structure_t * constraints, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_set_defaults_builder_create(kmipkit_ttlv_structure_t * defaults_information, kmipkit_fluent_builder_t ** out_builder);
/* Exchanges the message only. Use kmipkit_client_reverse_endpoint_role_v1
 * to change the transport role on the existing raw TLS connection. */
int32_t kmipkit_set_endpoint_role_builder_create(uint32_t endpoint_role, const kmipkit_byte_span_v1_t * vendor_identification, kmipkit_fluent_builder_t ** out_builder);
int32_t kmipkit_validate_builder_create(kmipkit_ttlv_structure_t * const * certificates, uint64_t certificate_count, const kmipkit_unique_identifier_v1_t * unique_identifiers, uint64_t unique_identifier_count, uint8_t has_validity_date, int64_t validity_date, kmipkit_fluent_builder_t ** out_builder);

/* Response parity helpers (F-08) */
int32_t kmipkit_client_batch_item_response_get_constraints_structure(kmipkit_client_batch_item_response_t * item, uint8_t * out_present, kmipkit_ttlv_structure_t ** out_constraints);
int32_t kmipkit_client_batch_item_response_interop_present(kmipkit_client_batch_item_response_t * item, uint8_t * out_present);
int32_t kmipkit_client_batch_item_response_log_present(kmipkit_client_batch_item_response_t * item, uint8_t * out_present);
int32_t kmipkit_client_batch_item_response_set_constraints_present(kmipkit_client_batch_item_response_t * item, uint8_t * out_present);
int32_t kmipkit_client_batch_item_response_set_defaults_present(kmipkit_client_batch_item_response_t * item, uint8_t * out_present);
int32_t kmipkit_client_batch_item_response_poll_ttlv(kmipkit_client_batch_item_response_t * item, uint8_t * out_present, kmipkit_ttlv_structure_t ** out_response_ttlv);
int32_t kmipkit_client_batch_item_response_query_async_requests_ttlv(kmipkit_client_batch_item_response_t * item, uint8_t * out_present, kmipkit_ttlv_structure_t ** out_response_ttlv);

typedef struct kmipkit_derivation_parameters_builder_t kmipkit_derivation_parameters_builder_t;
typedef struct kmipkit_defaults_information_builder_t kmipkit_defaults_information_builder_t;

int32_t kmipkit_derivation_parameters_builder_create(kmipkit_derivation_parameters_builder_t ** out_builder);
int32_t kmipkit_derivation_parameters_builder_set_cryptographic_parameters(kmipkit_derivation_parameters_builder_t * builder, kmipkit_cryptographic_parameters_t * parameters);
int32_t kmipkit_derivation_parameters_builder_set_initialization_vector(kmipkit_derivation_parameters_builder_t * builder, const kmipkit_byte_span_v1_t * iv);
int32_t kmipkit_derivation_parameters_builder_set_derivation_data(kmipkit_derivation_parameters_builder_t * builder, const kmipkit_byte_span_v1_t * derivation_data);
int32_t kmipkit_derivation_parameters_builder_set_salt(kmipkit_derivation_parameters_builder_t * builder, const kmipkit_byte_span_v1_t * salt);
int32_t kmipkit_derivation_parameters_builder_set_iteration_count(kmipkit_derivation_parameters_builder_t * builder, int32_t iteration_count);
int32_t kmipkit_derivation_parameters_builder_add_extension_item(kmipkit_derivation_parameters_builder_t * builder, kmipkit_ttlv_item_t * item);
int32_t kmipkit_derivation_parameters_builder_build(kmipkit_derivation_parameters_builder_t * builder, kmipkit_ttlv_structure_t ** out_structure);
void kmipkit_derivation_parameters_builder_release(kmipkit_derivation_parameters_builder_t * builder);
int32_t kmipkit_derive_key_builder_set_derivation_parameters_builder_v1(kmipkit_fluent_builder_t * builder, kmipkit_derivation_parameters_builder_t * parameters);

int32_t kmipkit_defaults_information_builder_create(kmipkit_defaults_information_builder_t ** out_builder);
int32_t kmipkit_defaults_information_builder_add_object_defaults_v1(kmipkit_defaults_information_builder_t * builder, const uint32_t * object_types, uint64_t object_type_count, uint8_t single_object_type, kmipkit_attribute_set_t * attributes, const kmipkit_unique_identifier_v1_t * group_links, uint64_t group_link_count);
int32_t kmipkit_defaults_information_builder_build(kmipkit_defaults_information_builder_t * builder, kmipkit_ttlv_structure_t ** out_structure);
void kmipkit_defaults_information_builder_release(kmipkit_defaults_information_builder_t * builder);
int32_t kmipkit_set_defaults_builder_set_defaults_information_builder_v1(kmipkit_fluent_builder_t * builder, kmipkit_defaults_information_builder_t * defaults_information);

int32_t kmipkit_reprovision_builder_set_certificate_v1(kmipkit_fluent_builder_t * builder, uint32_t certificate_type, const kmipkit_byte_span_v1_t * certificate_value);
int32_t kmipkit_reprovision_builder_set_certificate_request_v1(kmipkit_fluent_builder_t * builder, uint32_t certificate_request_type, const kmipkit_byte_span_v1_t * certificate_request_value);
int32_t kmipkit_kmip30_operation_builder_set_deactivation_reason_typed_v1(kmipkit_kmip30_operation_builder_t * builder, uint32_t code, const kmipkit_byte_span_v1_t * message);

int32_t kmipkit_symmetric_key_builder_set_protection_storage_masks(kmipkit_symmetric_key_builder_t * builder, kmipkit_ttlv_structure_t * masks);
int32_t kmipkit_symmetric_key_builder_set_protection_storage_masks_builder_v1(kmipkit_symmetric_key_builder_t * builder, kmipkit_protection_storage_masks_builder_t * masks);
int32_t kmipkit_create_key_pair_builder_set_common_protection_storage_masks_builder_v1(kmipkit_create_key_pair_builder_t * builder, kmipkit_protection_storage_masks_builder_t * masks);
int32_t kmipkit_create_key_pair_builder_set_private_protection_storage_masks_builder_v1(kmipkit_create_key_pair_builder_t * builder, kmipkit_protection_storage_masks_builder_t * masks);
int32_t kmipkit_create_key_pair_builder_set_public_protection_storage_masks_builder_v1(kmipkit_create_key_pair_builder_t * builder, kmipkit_protection_storage_masks_builder_t * masks);

int32_t kmipkit_fluent_builder_set_ephemeral_v1(kmipkit_fluent_builder_t * builder, uint32_t mode);
int32_t kmipkit_fluent_builder_set_unique_batch_item_id_v1(kmipkit_fluent_builder_t * builder, const kmipkit_byte_span_v1_t * id);
int32_t kmipkit_fluent_builder_add_message_extension_v1(kmipkit_fluent_builder_t * builder, kmipkit_client_request_message_extension_t * extension);
int32_t kmipkit_fluent_builder_set_protocol_version_v1(kmipkit_fluent_builder_t * builder, int32_t major, int32_t minor);
int32_t kmipkit_fluent_builder_allow_legacy_object_groups_v1(kmipkit_fluent_builder_t * builder, uint8_t allow);
int32_t kmipkit_client_batch_item_with_kmip30_group_compatibility_v1(kmipkit_client_batch_item_t * item, uint8_t allow_legacy_object_groups, kmipkit_client_batch_item_t ** out_item);
int32_t kmipkit_client_batch_item_validation_report_for_version_v1(kmipkit_client_batch_item_t * item, int32_t major, int32_t minor, kmipkit_validation_report_t ** out_report);
int32_t kmipkit_fluent_builder_set_authentication_v1(kmipkit_fluent_builder_t * builder, kmipkit_authentication_t * authentication);
int32_t kmipkit_fluent_builder_set_request_time_stamp_v1(kmipkit_fluent_builder_t * builder, int64_t time_stamp);
int32_t kmipkit_fluent_builder_set_batch_order_option_v1(kmipkit_fluent_builder_t * builder, uint8_t enabled);
int32_t kmipkit_fluent_builder_add_batch_error_continuation_option_v1(kmipkit_fluent_builder_t * builder, uint32_t value);
int32_t kmipkit_fluent_builder_set_client_correlation_value_v1(kmipkit_fluent_builder_t * builder, const kmipkit_byte_span_v1_t * value);
int32_t kmipkit_fluent_builder_set_server_correlation_value_v1(kmipkit_fluent_builder_t * builder, const kmipkit_byte_span_v1_t * value);
int32_t kmipkit_fluent_builder_set_maximum_response_size_v1(kmipkit_fluent_builder_t * builder, int32_t value);
int32_t kmipkit_fluent_builder_set_attestation_capable_indicator_v1(kmipkit_fluent_builder_t * builder, uint8_t enabled);
int32_t kmipkit_fluent_builder_add_attestation_type_v1(kmipkit_fluent_builder_t * builder, uint32_t value);
int32_t kmipkit_fluent_builder_build_batch_v1(kmipkit_fluent_builder_t * builder, kmipkit_client_batch_t ** out_batch);

int32_t kmipkit_kmip30_operation_builder_set_ephemeral_v1(kmipkit_kmip30_operation_builder_t * builder, uint32_t mode);
int32_t kmipkit_kmip30_operation_builder_set_unique_batch_item_id_v1(kmipkit_kmip30_operation_builder_t * builder, const kmipkit_byte_span_v1_t * id);
int32_t kmipkit_kmip30_operation_builder_add_message_extension_v1(kmipkit_kmip30_operation_builder_t * builder, kmipkit_client_request_message_extension_t * extension);
int32_t kmipkit_kmip30_operation_builder_set_protocol_version_v1(kmipkit_kmip30_operation_builder_t * builder, int32_t major, int32_t minor);
int32_t kmipkit_kmip30_operation_builder_set_authentication_v1(kmipkit_kmip30_operation_builder_t * builder, kmipkit_authentication_t * authentication);
int32_t kmipkit_kmip30_operation_builder_set_request_time_stamp_v1(kmipkit_kmip30_operation_builder_t * builder, int64_t time_stamp);
int32_t kmipkit_kmip30_operation_builder_set_batch_order_option_v1(kmipkit_kmip30_operation_builder_t * builder, uint8_t enabled);
int32_t kmipkit_kmip30_operation_builder_add_batch_error_continuation_option_v1(kmipkit_kmip30_operation_builder_t * builder, uint32_t value);
int32_t kmipkit_kmip30_operation_builder_set_client_correlation_value_v1(kmipkit_kmip30_operation_builder_t * builder, const kmipkit_byte_span_v1_t * value);
int32_t kmipkit_kmip30_operation_builder_set_server_correlation_value_v1(kmipkit_kmip30_operation_builder_t * builder, const kmipkit_byte_span_v1_t * value);
int32_t kmipkit_kmip30_operation_builder_set_maximum_response_size_v1(kmipkit_kmip30_operation_builder_t * builder, int32_t value);
int32_t kmipkit_kmip30_operation_builder_set_attestation_capable_indicator_v1(kmipkit_kmip30_operation_builder_t * builder, uint8_t enabled);
int32_t kmipkit_kmip30_operation_builder_add_attestation_type_v1(kmipkit_kmip30_operation_builder_t * builder, uint32_t value);
int32_t kmipkit_kmip30_operation_builder_build_batch_v1(kmipkit_kmip30_operation_builder_t * builder, kmipkit_client_batch_t ** out_batch);


#ifdef __cplusplus
}
#endif

#endif /* KMIPKIT_FLUENT_H */
