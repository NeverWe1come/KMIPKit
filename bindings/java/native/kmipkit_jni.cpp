#include <jni.h>
#include "kmipkit_internal.h"
#include "kmipkit_fluent.h"
#include "native_handle_transfer_guard.hpp"
#include "unique_batch_item_id_validation.hpp"
#include "response_identifier_validation.hpp"
#include "response_byte_span_validation.hpp"
#include "response_array_conversion.hpp"
#include "response_secret_array_scope.hpp"
#include "response_bridge.hpp"
#include "secure_bytes.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <memory>
#include <new>
#include <string>
#include <utility>
#include <vector>

extern "C" int32_t kmipkit_ttlv_value_view_copy_bytes(
        kmipkit_ttlv_value_view_t* view, uint8_t* buffer, uint64_t capacity);
extern "C" int32_t kmipkit_set_attribute_builder_set_unique_identifier_v1(
        kmipkit_set_attribute_builder_t* builder, const kmipkit_unique_identifier_v1_t* uid);
extern "C" int32_t kmipkit_add_attribute_builder_set_unique_identifier_v1(
        kmipkit_add_attribute_builder_t* builder, const kmipkit_unique_identifier_v1_t* uid);
extern "C" int32_t kmipkit_delete_attribute_builder_set_unique_identifier_v1(
        kmipkit_delete_attribute_builder_t* builder, const kmipkit_unique_identifier_v1_t* uid);

// Shared client ABI layouts and declarations come from the generated internal
// header; this bridge retains ABI assertions and Java-specific adapters.
typedef struct kmipkit_transport_config_t kmipkit_transport_config_t;
typedef struct kmipkit_client_t kmipkit_client_t;
typedef struct kmipkit_client_batch_t kmipkit_client_batch_t;
typedef struct kmipkit_client_batch_response_t kmipkit_client_batch_response_t;
typedef struct kmipkit_client_batch_item_response_t kmipkit_client_batch_item_response_t;
typedef struct kmipkit_usage_allocation_context_t kmipkit_usage_allocation_context_t;
typedef struct kmipkit_revocation_reason_t kmipkit_revocation_reason_t;
typedef struct kmipkit_revoke_request_t kmipkit_revoke_request_t;
typedef struct kmipkit_add_attribute_request_t kmipkit_add_attribute_request_t;
typedef struct kmipkit_adjust_attribute_request_t kmipkit_adjust_attribute_request_t;
typedef struct kmipkit_delete_attribute_request_t kmipkit_delete_attribute_request_t;
typedef struct kmipkit_modify_attribute_request_t kmipkit_modify_attribute_request_t;
typedef struct kmipkit_set_attribute_request_t kmipkit_set_attribute_request_t;
typedef struct kmipkit_request_message_t kmipkit_request_message_t;
typedef struct kmipkit_request_header_view_t kmipkit_request_header_view_t;
typedef struct kmipkit_request_batch_item_view_t kmipkit_request_batch_item_view_t;
typedef struct kmipkit_message_extension_view_t kmipkit_message_extension_view_t;
typedef struct kmipkit_response_message_t kmipkit_response_message_t;
typedef struct kmipkit_response_header_view_t kmipkit_response_header_view_t;
typedef struct kmipkit_response_batch_item_view_t kmipkit_response_batch_item_view_t;
typedef struct kmipkit_message_validation_error_t kmipkit_message_validation_error_t;
typedef struct kmipkit_profile_validation_result_t kmipkit_profile_validation_result_t;
typedef struct kmipkit_validation_report_t kmipkit_validation_report_t;
extern "C" int32_t kmipkit_client_batch_set_request_time_stamp(
        kmipkit_client_batch_t* batch, int64_t timestamp);
extern "C" int32_t kmipkit_client_batch_request_time_stamp(
        kmipkit_client_batch_t* batch, uint8_t* out_present, int64_t* out_timestamp);
extern "C" int32_t kmipkit_client_batch_set_order_option(
        kmipkit_client_batch_t* batch, uint8_t enabled);
extern "C" int32_t kmipkit_client_batch_add_error_continuation_value(
        kmipkit_client_batch_t* batch, uint32_t value);
extern "C" int32_t kmipkit_client_batch_set_client_correlation_value(
        kmipkit_client_batch_t* batch, const uint8_t* value, uint64_t value_length);
extern "C" int32_t kmipkit_client_batch_item_with_unique_batch_item_id(
        kmipkit_client_batch_item_t* item, const uint8_t* id_data, uint64_t id_length,
        kmipkit_client_batch_item_t** out_item);
extern "C" int32_t kmipkit_client_batch_item_ping(kmipkit_client_batch_item_t** out_item);
extern "C" int32_t kmipkit_client_batch_item_query(
        const uint32_t* functions, uint64_t function_count, uint8_t has_object_groups,
        const kmipkit_byte_span_v1_t* object_groups, uint64_t object_group_count,
        kmipkit_client_batch_item_t** out_item);
extern "C" int32_t kmipkit_client_batch_item_query_with_limits(
        kmipkit_codec_limits_t* limits, const uint32_t* functions, uint64_t function_count,
        uint8_t has_object_groups, const kmipkit_byte_span_v1_t* object_groups,
        uint64_t object_group_count, kmipkit_client_batch_item_t** out_item);
extern "C" int32_t kmipkit_client_batch_item_pkcs11(
        kmipkit_ttlv_structure_t* function, kmipkit_ttlv_structure_t* interface_structure,
        const kmipkit_byte_span_v1_t* correlation_value,
        kmipkit_ttlv_structure_t* input_parameters, kmipkit_client_batch_item_t** out_item);
extern "C" int32_t kmipkit_client_batch_item_response_ping(
        kmipkit_client_batch_item_response_t* item, uint8_t* out_present);
extern "C" int32_t kmipkit_client_batch_item_response_query_ttlv(
        kmipkit_client_batch_item_response_t* item, uint8_t* out_present,
        kmipkit_ttlv_structure_t** out_response_ttlv);
extern "C" int32_t kmipkit_client_batch_item_response_pkcs11_ttlv(
        kmipkit_client_batch_item_response_t* item, uint8_t* out_present,
        kmipkit_ttlv_structure_t** out_response_ttlv);

// Layouts come from the generated internal header. Keep compile-time checks
// here so the JNI bridge consumes the same ABI definition as the C harness.
static_assert(sizeof(kmipkit_byte_span_v1_t) == 16);
static_assert(offsetof(kmipkit_byte_span_v1_t, length) == 8);
static_assert(sizeof(kmipkit_transport_input_v1_t) == 24);
static_assert(offsetof(kmipkit_transport_input_v1_t, data) == 8);
static_assert(sizeof(kmipkit_timeout_limit_v1_t) == 24);
static_assert(offsetof(kmipkit_timeout_limit_v1_t, seconds) == 8);
static_assert(offsetof(kmipkit_timeout_limit_v1_t, nanoseconds) == 16);
static_assert(sizeof(kmipkit_request_options_v1_t) == 104);
static_assert(offsetof(kmipkit_request_options_v1_t, connect_timeout) == 8);
static_assert(sizeof(kmipkit_transport_config_v1_t) == 256);
static_assert(offsetof(kmipkit_transport_config_v1_t, client_certificates) == 48);
static_assert(offsetof(kmipkit_transport_config_v1_t, connect_timeout) == 152);
static_assert(offsetof(kmipkit_transport_config_v1_t, max_request_bytes) == 248);
static_assert(sizeof(kmipkit_client_batch_item_metadata_v1_t) == 24);
static_assert(offsetof(kmipkit_client_batch_item_metadata_v1_t, outcome_kind) == 8);
static_assert(sizeof(kmipkit_client_async_operation_metadata_v1_t) == 64);
static_assert(offsetof(kmipkit_client_async_operation_metadata_v1_t, result_message_data) == 48);
static_assert(sizeof(kmipkit_profile_validation_error_view_v1_t) == 104);
static_assert(offsetof(kmipkit_profile_validation_error_view_v1_t, batch_item_index) == 16);
static_assert(offsetof(kmipkit_profile_validation_error_view_v1_t, error_code_data) == 24);

extern "C" {
int32_t kmipkit_request_message_from_ttlv(
        kmipkit_ttlv_structure_t*, kmipkit_request_message_t**,
        kmipkit_message_validation_error_t**);
int32_t kmipkit_request_message_ttlv(kmipkit_request_message_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_request_message_header(kmipkit_request_message_t*, kmipkit_request_header_view_t**);
int32_t kmipkit_request_header_view_ttlv(kmipkit_request_header_view_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_request_header_view_protocol_version(
        kmipkit_request_header_view_t*, kmipkit_protocol_version_v1_t*);
int32_t kmipkit_request_header_view_batch_count(kmipkit_request_header_view_t*, int32_t*);
int32_t kmipkit_request_message_batch_item_count(kmipkit_request_message_t*, uint64_t*);
int32_t kmipkit_request_message_batch_item_at(
        kmipkit_request_message_t*, uint64_t, kmipkit_request_batch_item_view_t**);
int32_t kmipkit_request_batch_item_view_ttlv(
        kmipkit_request_batch_item_view_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_request_batch_item_view_operation(
        kmipkit_request_batch_item_view_t*, uint8_t*, uint32_t*);
int32_t kmipkit_request_batch_item_extension_count(kmipkit_request_batch_item_view_t*, uint64_t*);
int32_t kmipkit_request_batch_item_extension_at(
        kmipkit_request_batch_item_view_t*, uint64_t, kmipkit_message_extension_view_t**);
int32_t kmipkit_response_message_from_ttlv(
        kmipkit_ttlv_structure_t*, kmipkit_response_message_t**,
        kmipkit_message_validation_error_t**);
int32_t kmipkit_response_message_ttlv(kmipkit_response_message_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_response_message_header(kmipkit_response_message_t*, kmipkit_response_header_view_t**);
int32_t kmipkit_response_header_view_ttlv(
        kmipkit_response_header_view_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_response_header_view_protocol_version(
        kmipkit_response_header_view_t*, kmipkit_protocol_version_v1_t*);
int32_t kmipkit_response_header_view_time_stamp(kmipkit_response_header_view_t*, int64_t*);
int32_t kmipkit_response_header_view_batch_count(kmipkit_response_header_view_t*, int32_t*);
int32_t kmipkit_response_message_batch_item_count(kmipkit_response_message_t*, uint64_t*);
int32_t kmipkit_response_message_batch_item_at(
        kmipkit_response_message_t*, uint64_t, kmipkit_response_batch_item_view_t**);
int32_t kmipkit_response_batch_item_view_ttlv(
        kmipkit_response_batch_item_view_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_response_batch_item_view_operation(
        kmipkit_response_batch_item_view_t*, uint8_t*, uint32_t*);
int32_t kmipkit_response_batch_item_view_result_status(
        kmipkit_response_batch_item_view_t*, uint8_t*, uint32_t*);
int32_t kmipkit_response_batch_item_extension_count(kmipkit_response_batch_item_view_t*, uint64_t*);
int32_t kmipkit_response_batch_item_extension_at(
        kmipkit_response_batch_item_view_t*, uint64_t, kmipkit_message_extension_view_t**);
int32_t kmipkit_message_extension_view_ttlv(
        kmipkit_message_extension_view_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_message_validation_error_kind(
        kmipkit_message_validation_error_t*, uint32_t*);
int32_t kmipkit_message_validation_error_structure_index(
        kmipkit_message_validation_error_t*, uint8_t*, uint64_t*);
int32_t kmipkit_message_validation_error_field_index(
        kmipkit_message_validation_error_t*, uint8_t*, uint64_t*);
void kmipkit_request_message_release(kmipkit_request_message_t*);
void kmipkit_request_header_view_release(kmipkit_request_header_view_t*);
void kmipkit_request_batch_item_release(kmipkit_request_batch_item_view_t*);
void kmipkit_message_extension_view_release(kmipkit_message_extension_view_t*);
void kmipkit_response_message_release(kmipkit_response_message_t*);
void kmipkit_response_header_view_release(kmipkit_response_header_view_t*);
void kmipkit_response_batch_item_release(kmipkit_response_batch_item_view_t*);
void kmipkit_message_validation_error_release(kmipkit_message_validation_error_t*);
int32_t kmipkit_transport_config_create_v1(const kmipkit_transport_config_v1_t*, kmipkit_transport_config_t**);
void kmipkit_transport_config_release(kmipkit_transport_config_t*);
int32_t kmipkit_client_create(kmipkit_client_configuration_t*, kmipkit_transport_config_t**, kmipkit_client_t**);
void kmipkit_client_release(kmipkit_client_t*);
int32_t kmipkit_client_batch_create(kmipkit_client_batch_t**);
int32_t kmipkit_client_batch_add_item(kmipkit_client_batch_t*, kmipkit_client_batch_item_t**);
int32_t kmipkit_client_batch_set_asynchronous_indicator(kmipkit_client_batch_t*, uint32_t);
int32_t kmipkit_client_batch_set_protocol_version(kmipkit_client_batch_t*, uint16_t, uint16_t);
int32_t kmipkit_client_batch_item_hash(
        kmipkit_ttlv_structure_t*, kmipkit_ttlv_value_t*, const kmipkit_byte_span_v1_t*,
        uint8_t, uint8_t, kmipkit_client_batch_item_t**);
int32_t kmipkit_client_batch_item_mac(
        const kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_structure_t*, kmipkit_ttlv_value_t*,
        const kmipkit_byte_span_v1_t*, uint8_t, uint8_t, kmipkit_client_batch_item_t**);
int32_t kmipkit_client_batch_item_mac_verify(
        const kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_structure_t*, kmipkit_ttlv_value_t*,
        const kmipkit_byte_span_v1_t*, const kmipkit_byte_span_v1_t*, uint8_t, uint8_t,
        kmipkit_client_batch_item_t**);
int32_t kmipkit_client_batch_item_sign(
        const kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_structure_t*, kmipkit_ttlv_value_t*,
        const kmipkit_byte_span_v1_t*, const kmipkit_byte_span_v1_t*, uint8_t, uint8_t,
        kmipkit_client_batch_item_t**);
int32_t kmipkit_client_batch_item_signature_verify(
        const kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_structure_t*, kmipkit_ttlv_value_t*,
        const kmipkit_byte_span_v1_t*, const kmipkit_byte_span_v1_t*,
        const kmipkit_byte_span_v1_t*, uint8_t, uint8_t, kmipkit_client_batch_item_t**);
int32_t kmipkit_client_batch_item_export(
        const kmipkit_unique_identifier_v1_t*, uint8_t, uint32_t, uint8_t, uint32_t,
        uint8_t, uint32_t, kmipkit_ttlv_structure_t*, kmipkit_client_batch_item_t**);
int32_t kmipkit_client_batch_item_get(
        const kmipkit_unique_identifier_v1_t*, uint8_t, uint32_t, uint8_t, uint32_t,
        uint8_t, uint32_t, kmipkit_ttlv_structure_t*, kmipkit_client_batch_item_t**);
int32_t kmipkit_client_batch_item_locate(
        uint8_t, int32_t, uint8_t, int32_t, uint8_t, uint32_t, uint8_t, uint32_t,
        kmipkit_ttlv_structure_t*, kmipkit_client_batch_item_t**);
int32_t kmipkit_client_batch_item_modify_attribute(
        const kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_item_t*,
        kmipkit_ttlv_item_t*, kmipkit_client_batch_item_t**);
int32_t kmipkit_client_batch_item_set_attribute(
        const kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_item_t*,
        kmipkit_client_batch_item_t**);
int32_t kmipkit_add_attribute_request_create(
        const kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_item_t*,
        kmipkit_add_attribute_request_t**);
int32_t kmipkit_add_attribute_request_new_attribute(
        kmipkit_add_attribute_request_t*, kmipkit_ttlv_item_t**);
int32_t kmipkit_add_attribute_request_to_ttlv_payload(
        kmipkit_add_attribute_request_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_add_attribute_from_request(
        kmipkit_add_attribute_request_t*, kmipkit_client_batch_item_t**);
void kmipkit_add_attribute_request_release(kmipkit_add_attribute_request_t*);
int32_t kmipkit_adjust_attribute_request_create(
        const kmipkit_unique_identifier_v1_t*, const kmipkit_attribute_reference_v1_t*,
        uint32_t, kmipkit_ttlv_value_t*, kmipkit_adjust_attribute_request_t**);
int32_t kmipkit_adjust_attribute_request_adjustment_value(
        kmipkit_adjust_attribute_request_t*, uint8_t*, kmipkit_ttlv_value_t**);
int32_t kmipkit_adjust_attribute_request_to_ttlv_payload(
        kmipkit_adjust_attribute_request_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_adjust_attribute_from_request(
        kmipkit_adjust_attribute_request_t*, kmipkit_client_batch_item_t**);
void kmipkit_adjust_attribute_request_release(kmipkit_adjust_attribute_request_t*);
int32_t kmipkit_delete_attribute_request_create(
        const kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_item_t*,
        const kmipkit_attribute_reference_v1_t*, kmipkit_delete_attribute_request_t**);
int32_t kmipkit_delete_attribute_request_current_attribute(
        kmipkit_delete_attribute_request_t*, uint8_t*, kmipkit_ttlv_item_t**);
int32_t kmipkit_delete_attribute_request_to_ttlv_payload(
        kmipkit_delete_attribute_request_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_delete_attribute_from_request(
        kmipkit_delete_attribute_request_t*, kmipkit_client_batch_item_t**);
void kmipkit_delete_attribute_request_release(kmipkit_delete_attribute_request_t*);
int32_t kmipkit_modify_attribute_request_create(
        const kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_item_t*, kmipkit_ttlv_item_t*,
        kmipkit_modify_attribute_request_t**);
int32_t kmipkit_modify_attribute_request_current_attribute(
        kmipkit_modify_attribute_request_t*, uint8_t*, kmipkit_ttlv_item_t**);
int32_t kmipkit_modify_attribute_request_new_attribute(
        kmipkit_modify_attribute_request_t*, kmipkit_ttlv_item_t**);
int32_t kmipkit_modify_attribute_request_to_ttlv_payload(
        kmipkit_modify_attribute_request_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_modify_attribute_from_request(
        kmipkit_modify_attribute_request_t*, kmipkit_client_batch_item_t**);
void kmipkit_modify_attribute_request_release(kmipkit_modify_attribute_request_t*);
int32_t kmipkit_set_attribute_request_create(
        const kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_item_t*,
        kmipkit_set_attribute_request_t**);
int32_t kmipkit_set_attribute_request_new_attribute(
        kmipkit_set_attribute_request_t*, kmipkit_ttlv_item_t**);
int32_t kmipkit_set_attribute_request_to_ttlv_payload(
        kmipkit_set_attribute_request_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_set_attribute_from_request(
        kmipkit_set_attribute_request_t*, kmipkit_client_batch_item_t**);
void kmipkit_set_attribute_request_release(kmipkit_set_attribute_request_t*);
int32_t kmipkit_client_batch_item_response_modify_attribute(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_unique_identifier_v1_t*);
int32_t kmipkit_client_batch_item_response_set_attribute(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_unique_identifier_v1_t*);
void kmipkit_client_batch_item_release(kmipkit_client_batch_item_t*);
void kmipkit_client_batch_release(kmipkit_client_batch_t*);
int32_t kmipkit_client_execute(kmipkit_client_t*, kmipkit_client_batch_t**, kmipkit_codec_limits_t*, kmipkit_client_batch_response_t**);
int32_t kmipkit_client_execute_with_options(kmipkit_client_t*, kmipkit_client_batch_t**,
        kmipkit_codec_limits_t*, int32_t, kmipkit_client_batch_response_t**);
int32_t kmipkit_client_execute_with_options_v1(kmipkit_client_t*, kmipkit_client_batch_t**, kmipkit_codec_limits_t*, const kmipkit_request_options_v1_t*, kmipkit_client_batch_response_t**);
int32_t kmipkit_client_execute_with_profiles_and_context_and_options_v1(
        kmipkit_client_t*, kmipkit_client_batch_t**, kmipkit_codec_limits_t*,
        const kmipkit_profile_validation_selection_v1_t*,
        const kmipkit_profile_validation_context_v1_t*,
        const kmipkit_request_options_v1_t*, kmipkit_client_batch_response_t**);
int32_t kmipkit_profile_validation_selection_validate_v1(
        const kmipkit_profile_validation_selection_v1_t*,
        kmipkit_profile_validation_result_t**);
int32_t kmipkit_profile_validation_result_profile_id_count_v1(
        kmipkit_profile_validation_result_t*, uint64_t*);
int32_t kmipkit_profile_validation_result_profile_id_at_v1(
        kmipkit_profile_validation_result_t*, uint64_t, kmipkit_byte_span_v1_t*);
int32_t kmipkit_profile_validation_result_requirement_id_count_v1(
        kmipkit_profile_validation_result_t*, uint64_t*);
int32_t kmipkit_profile_validation_result_requirement_id_at_v1(
        kmipkit_profile_validation_result_t*, uint64_t, kmipkit_byte_span_v1_t*);
int32_t kmipkit_profile_validation_result_validate_transport_v1(
        kmipkit_profile_validation_result_t*, uint32_t);
int32_t kmipkit_profile_validation_result_validate_request_v1(
        kmipkit_profile_validation_result_t*, kmipkit_ttlv_structure_t*);
int32_t kmipkit_profile_validation_result_validate_request_with_context_v1(
        kmipkit_profile_validation_result_t*, kmipkit_ttlv_structure_t*,
        const kmipkit_profile_validation_context_v1_t*);
int32_t kmipkit_profile_validation_result_validate_response_v1(
        kmipkit_profile_validation_result_t*, kmipkit_ttlv_structure_t*,
        kmipkit_ttlv_structure_t*);
int32_t kmipkit_profile_validation_result_validate_response_with_context_v1(
        kmipkit_profile_validation_result_t*, kmipkit_ttlv_structure_t*,
        kmipkit_ttlv_structure_t*, const kmipkit_profile_validation_context_v1_t*);
void kmipkit_profile_validation_result_release(kmipkit_profile_validation_result_t*);
int32_t kmipkit_client_execute_with_error_ttlv_v1(
        kmipkit_client_t*, kmipkit_client_batch_t**, kmipkit_codec_limits_t*,
        kmipkit_client_batch_response_t**, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_execute_with_options_and_error_ttlv_v1(
        kmipkit_client_t*, kmipkit_client_batch_t**, kmipkit_codec_limits_t*,
        const kmipkit_request_options_v1_t*, kmipkit_client_batch_response_t**,
        kmipkit_ttlv_structure_t**);
int32_t kmipkit_usage_allocation_context_create(
        kmipkit_client_batch_item_response_t*, int64_t, uint32_t,
        kmipkit_usage_allocation_context_t**);
void kmipkit_usage_allocation_context_release(kmipkit_usage_allocation_context_t*);
int32_t kmipkit_usage_allocation_context_usage_limits_unit(
        kmipkit_usage_allocation_context_t*, uint32_t*);
int32_t kmipkit_usage_allocation_context_allocated_units(
        kmipkit_usage_allocation_context_t*, int64_t*);
int32_t kmipkit_usage_allocation_context_available_units(
        kmipkit_usage_allocation_context_t*, int64_t*);
int32_t kmipkit_usage_allocation_context_reserved_units(
        kmipkit_usage_allocation_context_t*, int64_t*);
int32_t kmipkit_usage_allocation_context_unique_identifier(
        kmipkit_usage_allocation_context_t*, kmipkit_unique_identifier_v1_t*);
int32_t kmipkit_client_execute_guarded_protection_item(
        kmipkit_client_t*, kmipkit_usage_allocation_context_t*,
        kmipkit_client_batch_item_t**, int64_t, kmipkit_codec_limits_t*,
        kmipkit_client_batch_response_t**);
int32_t kmipkit_client_execute_guarded_protection_item_with_asynchronous_indicator(
        kmipkit_client_t*, kmipkit_usage_allocation_context_t*,
        kmipkit_client_batch_item_t**, int64_t, uint32_t, kmipkit_codec_limits_t*,
        kmipkit_client_batch_response_t**);
void kmipkit_client_batch_response_release(kmipkit_client_batch_response_t*);
void kmipkit_client_batch_item_response_release(kmipkit_client_batch_item_response_t*);
int32_t kmipkit_client_batch_response_item_count(kmipkit_client_batch_response_t*, uint64_t*);
int32_t kmipkit_client_batch_response_item_at(kmipkit_client_batch_response_t*, uint64_t, kmipkit_client_batch_item_response_t**);
int32_t kmipkit_client_batch_item_response_metadata_v1(kmipkit_client_batch_item_response_t*, kmipkit_client_batch_item_metadata_v1_t*);
int32_t kmipkit_client_batch_item_response_export(
        kmipkit_client_batch_item_response_t*, uint8_t*, uint8_t*, uint32_t*,
        kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_structure_t**, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_response_export_ttlv(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_response_get(
        kmipkit_client_batch_item_response_t*, uint8_t*, uint8_t*, uint32_t*,
        kmipkit_unique_identifier_v1_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_response_locate(
        kmipkit_client_batch_item_response_t*, uint8_t*, uint8_t*, uint8_t*, int32_t*, uint64_t*);
int32_t kmipkit_client_batch_item_response_locate_unique_identifier_at(
        kmipkit_client_batch_item_response_t*, uint64_t, kmipkit_unique_identifier_v1_t*);
int32_t kmipkit_client_batch_item_response_hash(
        kmipkit_client_batch_item_response_t*, uint8_t*, uint8_t*, kmipkit_byte_span_v1_t*,
        uint8_t*, kmipkit_byte_span_v1_t*);
int32_t kmipkit_client_batch_item_response_hash_ttlv(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_response_mac(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_unique_identifier_v1_t*,
        uint8_t*, kmipkit_byte_span_v1_t*, uint8_t*, kmipkit_byte_span_v1_t*);
int32_t kmipkit_client_batch_item_response_mac_ttlv(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_response_mac_verify(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_unique_identifier_v1_t*,
        uint8_t*, uint32_t*, uint8_t*, kmipkit_byte_span_v1_t*);
int32_t kmipkit_client_batch_item_response_mac_verify_ttlv(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_response_sign(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_unique_identifier_v1_t*,
        uint8_t*, kmipkit_byte_span_v1_t*, uint8_t*, kmipkit_byte_span_v1_t*);
int32_t kmipkit_client_batch_item_response_sign_ttlv(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_response_signature_verify(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_unique_identifier_v1_t*,
        uint8_t*, uint32_t*, uint8_t*, kmipkit_byte_span_v1_t*, uint8_t*, kmipkit_byte_span_v1_t*);
int32_t kmipkit_client_batch_item_response_signature_verify_ttlv(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_response_unique_batch_item_id(kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_byte_span_v1_t*);
int32_t kmipkit_client_batch_item_response_extension_count(kmipkit_client_batch_item_response_t*, uint64_t*);
int32_t kmipkit_client_batch_item_response_extension_ttlv_at(kmipkit_client_batch_item_response_t*, uint64_t, uint8_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_async_operation_outcome_extension_count(
        kmipkit_client_async_operation_outcome_t*, uint64_t*);
int32_t kmipkit_client_async_operation_outcome_extension_ttlv_at(
        kmipkit_client_async_operation_outcome_t*, uint64_t, uint8_t*, kmipkit_ttlv_structure_t**);
int32_t kmipkit_client_batch_item_response_pending_correlation_value(kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_byte_span_v1_t*);
int32_t kmipkit_client_batch_item_response_discover_versions_supported_versions(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_protocol_version_v1_t*, uint64_t, uint64_t*);
int32_t kmipkit_last_error_get(int32_t*, uint32_t*, uint32_t*, uint32_t*);
int32_t kmipkit_last_error_clear(void);
}

namespace {

constexpr int32_t kErrorProtocol = 8;
constexpr int32_t kErrorTransport = 9;
constexpr int32_t kErrorServerResult = 10;
constexpr uint32_t kErrorCategoryValidation = 1;
constexpr uint32_t kErrorCategoryProtocol = 2;
constexpr uint32_t kErrorCategoryTransport = 3;
constexpr uint32_t kErrorCategoryServerResult = 4;
constexpr uint32_t kTransportEndpointRawTls = 1;
constexpr uint32_t kTransportEndpointHttps = 2;
constexpr uint32_t kTransportTrustPlatform = 1;
constexpr uint32_t kTransportTrustCertificates = 2;
constexpr uint32_t kTransportSourceMemory = 1;
constexpr uint32_t kTransportSourceFile = 2;
constexpr uint32_t kTransportEncodingPem = 1;
constexpr uint32_t kTransportEncodingDer = 2;
constexpr uint32_t kTransportTimeoutBounded = 1;
constexpr uint32_t kTransportTimeoutUnbounded = 2;
constexpr uint32_t kTransportTimeoutDefault = 0;
constexpr uint32_t kTransportFlagTlsServerName = 1;
constexpr uint32_t kTransportFlagTargetUri = 2;
constexpr uint64_t kMaximumTransportInputBytes = 16 * 1024 * 1024;
constexpr uint64_t kMaximumTransportInputCount = 4096;

constexpr uint64_t kMaximumTextBytes = 4096;
constexpr uint64_t kMaximumProfileReadinessEvidenceBytes = 16 * 1024 * 1024;
constexpr uint64_t kMaximumNativeInputArrayElements = 100000;
constexpr uint64_t kMaximumTtlvItemLength = std::numeric_limits<uint32_t>::max();

void throw_java(JNIEnv* env, const char* class_name, const char* message) noexcept {
    if (env->ExceptionCheck()) {
        return;
    }
    jclass exception_class = env->FindClass(class_name);
    if (exception_class != nullptr) {
        env->ThrowNew(exception_class, message);
        env->DeleteLocalRef(exception_class);
    }
}

void throw_invalid_input(JNIEnv* env) noexcept {
    throw_java(env, "org/kmipkit/InvalidInputException", "native input is invalid");
}

bool profile_error_text(JNIEnv* env, const uint8_t* data, uint64_t length,
        bool required, jstring* out) noexcept {
    *out = nullptr;
    if (length == 0) return !required && data == nullptr;
    if (data == nullptr || length > kMaximumTextBytes) return false;
    const auto* bytes = reinterpret_cast<const unsigned char*>(data);
    for (uint64_t index = 0; index < length; ++index) {
        // All surfaced values are catalogued ASCII identifiers and locators. Reject any
        // unexpected non-ASCII or embedded NUL byte instead of passing unvalidated text to JNI.
        if (bytes[index] == 0 || bytes[index] > 0x7f) return false;
    }
    try {
        std::string text(reinterpret_cast<const char*>(data), static_cast<size_t>(length));
        *out = env->NewStringUTF(text.c_str());
        return *out != nullptr && !env->ExceptionCheck();
    } catch (const std::bad_alloc&) {
        throw_java(env, "org/kmipkit/ResourceLimitException", "profile detail allocation failed");
        return false;
    } catch (...) {
        throw_java(env, "org/kmipkit/KmipException", "profile detail conversion failed");
        return false;
    }
}

jobject read_profile_validation_details(JNIEnv* env) noexcept {
    kmipkit_profile_validation_error_t* error = nullptr;
    if (kmipkit_last_error_profile_validation_error_get_v1(&error) != 0 || error == nullptr) {
        return nullptr;
    }
    kmipkit_profile_validation_error_view_v1_t view{};
    view.struct_size = static_cast<uint32_t>(sizeof(view));
    view.abi_version = 1;
    if (kmipkit_profile_validation_error_view_get_v1(error, &view) != 0) {
        kmipkit_profile_validation_error_release(error);
        return nullptr;
    }
    if (view.batch_item_index_present > 1
            || (view.batch_item_index_present == 0 && view.batch_item_index != 0)) {
        kmipkit_profile_validation_error_release(error);
        return nullptr;
    }

    jstring error_code = nullptr;
    jstring profile_id = nullptr;
    jstring requirement_id = nullptr;
    jstring source_id = nullptr;
    jstring source_locator = nullptr;
    if (!profile_error_text(env, view.error_code_data, view.error_code_length, true, &error_code)
            || !profile_error_text(env, view.profile_id_data, view.profile_id_length,
                    false, &profile_id)
            || !profile_error_text(env, view.requirement_id_data, view.requirement_id_length,
                    false, &requirement_id)
            || !profile_error_text(env, view.source_id_data, view.source_id_length,
                    view.source_kind != 0, &source_id)
            || !profile_error_text(env, view.source_locator_data, view.source_locator_length,
                    view.source_kind == 2, &source_locator)) {
        if (error_code != nullptr) env->DeleteLocalRef(error_code);
        if (profile_id != nullptr) env->DeleteLocalRef(profile_id);
        if (requirement_id != nullptr) env->DeleteLocalRef(requirement_id);
        if (source_id != nullptr) env->DeleteLocalRef(source_id);
        if (source_locator != nullptr) env->DeleteLocalRef(source_locator);
        kmipkit_profile_validation_error_release(error);
        return nullptr;
    }
    if ((view.source_kind == 0 && (source_id != nullptr || source_locator != nullptr))
            || (view.source_kind == 1 && source_locator != nullptr)
            || (view.source_kind == 2 && source_id == nullptr)
            || view.source_kind > 2) {
        if (error_code != nullptr) env->DeleteLocalRef(error_code);
        if (profile_id != nullptr) env->DeleteLocalRef(profile_id);
        if (requirement_id != nullptr) env->DeleteLocalRef(requirement_id);
        if (source_id != nullptr) env->DeleteLocalRef(source_id);
        if (source_locator != nullptr) env->DeleteLocalRef(source_locator);
        kmipkit_profile_validation_error_release(error);
        return nullptr;
    }
    kmipkit_profile_validation_error_release(error);

    jclass details_class = env->FindClass("org/kmipkit/ProfileValidationDetails");
    if (details_class == nullptr) return nullptr;
    jmethodID constructor = env->GetMethodID(details_class, "<init>",
            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
            "Ljava/lang/String;Ljava/lang/String;ZJ)V");
    jobject details = constructor == nullptr ? nullptr : env->NewObject(details_class, constructor,
            error_code, profile_id, requirement_id,
            view.source_kind == 1 ? source_id : nullptr,
            view.source_kind == 2 ? source_id : nullptr, source_locator,
            static_cast<jboolean>(view.batch_item_index_present != 0),
            static_cast<jlong>(view.batch_item_index));
    if (error_code != nullptr) env->DeleteLocalRef(error_code);
    if (profile_id != nullptr) env->DeleteLocalRef(profile_id);
    if (requirement_id != nullptr) env->DeleteLocalRef(requirement_id);
    if (source_id != nullptr) env->DeleteLocalRef(source_id);
    if (source_locator != nullptr) env->DeleteLocalRef(source_locator);
    env->DeleteLocalRef(details_class);
    return details;
}

// Bounds Java byte-array payloads copied through JNI; file contents are loaded later by Rust.
struct TransportBridgeByteBudget {
    uint64_t total_bytes = 0;

    bool account(JNIEnv* env, jsize length) {
        if (length <= 0) {
            throw_invalid_input(env);
            return false;
        }
        const uint64_t bytes = static_cast<uint64_t>(length);
        if (bytes > kMaximumTransportInputBytes
                || total_bytes > kMaximumTransportInputBytes - bytes) {
            throw_java(env, "org/kmipkit/ResourceLimitException",
                    "transport material exceeds the bridge limit");
            return false;
        }
        total_bytes += bytes;
        return true;
    }
};

void throw_client_operation_status(
        JNIEnv* env, int32_t status,
        kmipkit_ttlv_structure_t* response_ttlv = nullptr) noexcept {
    int32_t native_status = status;
    uint32_t category = 0;
    uint32_t cause = 0;
    uint32_t delivery = 0;
    if (kmipkit_last_error_get(&native_status, &category, &cause, &delivery) != 0) {
        if (response_ttlv != nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        throw_java(env, "org/kmipkit/KmipException", "native operation failed");
        return;
    }
    jobject profile_validation = category == kErrorCategoryValidation
            ? read_profile_validation_details(env) : nullptr;
    const char* class_name = category == kErrorCategoryProtocol ? "org/kmipkit/ProtocolException"
            : category == kErrorCategoryTransport ? "org/kmipkit/TransportException"
            : category == kErrorCategoryServerResult ? "org/kmipkit/ServerResultException"
            : "org/kmipkit/ClientOperationException";
    jclass exception_class = env->FindClass(class_name);
    if (exception_class == nullptr) {
        if (response_ttlv != nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        if (profile_validation != nullptr) env->DeleteLocalRef(profile_validation);
        return;
    }
    const bool protocol_error = category == kErrorCategoryProtocol;
    const char* constructor_signature = protocol_error ? "(IIIIJ)V"
            : profile_validation != nullptr
                    ? "(IIIILorg/kmipkit/ProfileValidationDetails;)V" : "(IIII)V";
    jmethodID constructor = env->GetMethodID(
            exception_class, "<init>", constructor_signature);
    if (constructor == nullptr) {
        if (response_ttlv != nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        if (profile_validation != nullptr) env->DeleteLocalRef(profile_validation);
        env->DeleteLocalRef(exception_class);
        return;
    }
    jobject exception = protocol_error
            ? env->NewObject(exception_class, constructor,
                    static_cast<jint>(native_status), static_cast<jint>(category),
                    static_cast<jint>(cause), static_cast<jint>(delivery),
                    static_cast<jlong>(reinterpret_cast<uintptr_t>(response_ttlv)))
            : profile_validation != nullptr
                    ? env->NewObject(exception_class, constructor,
                            static_cast<jint>(native_status), static_cast<jint>(category),
                            static_cast<jint>(cause), static_cast<jint>(delivery),
                            profile_validation)
                    : env->NewObject(exception_class, constructor,
                    static_cast<jint>(native_status), static_cast<jint>(category),
                    static_cast<jint>(cause), static_cast<jint>(delivery));
    if (exception != nullptr) {
        if (protocol_error) response_ttlv = nullptr;
        env->Throw(static_cast<jthrowable>(exception));
        env->DeleteLocalRef(exception);
    }
    if (response_ttlv != nullptr) kmipkit_ttlv_structure_release(response_ttlv);
    if (profile_validation != nullptr) env->DeleteLocalRef(profile_validation);
    env->DeleteLocalRef(exception_class);
}

void throw_status(
        JNIEnv* env, int32_t status,
        kmipkit_ttlv_structure_t* response_ttlv = nullptr) noexcept {
    if (status == kErrorProtocol || status == kErrorTransport || status == kErrorServerResult) {
        throw_client_operation_status(env, status, response_ttlv);
        return;
    }
    if (response_ttlv != nullptr) kmipkit_ttlv_structure_release(response_ttlv);
    switch (status) {
    case KMIPKIT_ERROR_COMPATIBILITY_MISMATCH:
        throw_java(env, "org/kmipkit/extensions/ExtensionCompatibilityException",
                   "extension compatibility is invalid");
        break;
    case KMIPKIT_ERROR_DUPLICATE_KEY:
        throw_java(env, "org/kmipkit/extensions/DuplicateExtensionKeyException",
                   "extension identity is duplicated");
        break;
    case KMIPKIT_ERROR_INVALID_IDENTITY:
        throw_java(env, "org/kmipkit/extensions/InvalidExtensionIdentityException",
                   "extension identity is invalid");
        break;
    case KMIPKIT_ERROR_INVALID_INPUT:
        throw_invalid_input(env);
        break;
    case KMIPKIT_ERROR_TYPED_ATTRIBUTE_TAG_MISMATCH:
        throw_java(env, "org/kmipkit/ttlv/TypedAttributeTagMismatchException",
                   "typed attribute tag does not match the selected standard attribute");
        break;
    case KMIPKIT_ERROR_TYPED_ATTRIBUTE_VALUE_TYPE_MISMATCH:
        throw_java(env, "org/kmipkit/ttlv/TypedAttributeValueTypeMismatchException",
                   "typed attribute value type is not permitted for the selected standard attribute");
        break;
    case KMIPKIT_ERROR_SHARED_OWNER:
        throw_invalid_input(env);
        break;
    case KMIPKIT_ERROR_INVALID_SCHEMA:
        throw_java(env, "org/kmipkit/extensions/InvalidExtensionSchemaException",
                   "extension schema is invalid");
        break;
    case KMIPKIT_ERROR_RESOURCE_LIMIT:
        throw_java(env, "org/kmipkit/ResourceLimitException",
                   "configured resource limit was exceeded");
        break;
    case KMIPKIT_ERROR_INTERNAL:
        throw_java(env, "org/kmipkit/KmipException", "native operation failed");
        break;
    default:
        throw_java(env, "org/kmipkit/KmipException", "native operation failed");
        break;
    }
}

void throw_client_execution_status(
        JNIEnv* env, int32_t status,
        kmipkit_ttlv_structure_t* response_ttlv = nullptr) noexcept {
    if (status == KMIPKIT_ERROR_INVALID_INPUT) {
        int32_t native_status = status;
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        if (kmipkit_last_error_get(&native_status, &category, &cause, &delivery) == 0
                && native_status == status && category == kErrorCategoryValidation) {
            throw_client_operation_status(env, status, response_ttlv);
            return;
        }
    }
    throw_status(env, status, response_ttlv);
}

template <typename Result, typename Function>
Result guarded(JNIEnv* env, Result fallback, Function&& function) noexcept {
    try {
        return function();
    } catch (const std::bad_alloc&) {
        throw_java(env, "org/kmipkit/ResourceLimitException", "native bridge allocation failed");
    } catch (...) {
        throw_java(env, "org/kmipkit/KmipException", "native bridge operation failed");
    }
    return fallback;
}

template <typename Handle>
Handle* from_java_handle(jlong value) noexcept {
    static_assert(sizeof(uintptr_t) <= sizeof(jlong), "JNI handle does not fit in jlong");
    return reinterpret_cast<Handle*>(static_cast<uintptr_t>(value));
}

template <typename Handle>
jlong to_java_handle(Handle* value) noexcept {
    static_assert(sizeof(uintptr_t) <= sizeof(jlong), "JNI handle does not fit in jlong");
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(value));
}

template <typename Handle, typename Function>
jlong return_handle(JNIEnv* env, Function&& function, bool nullable = false) noexcept {
    Handle* output = nullptr;
    const int32_t status = function(&output);
    if (status != 0) {
        throw_status(env, status);
        return 0;
    }
    if (output == nullptr && !nullable) {
        throw_invalid_input(env);
        return 0;
    }
    return to_java_handle(output);
}

jobject wrap_owned_ttlv_handle(JNIEnv* env, jlong handle, const char* class_name) noexcept {
    if (handle == 0) return nullptr;
    jclass type = env->FindClass(class_name);
    if (type == nullptr) return nullptr;
    jmethodID constructor = env->GetMethodID(type, "<init>", "(J)V");
    if (constructor == nullptr) {
        env->DeleteLocalRef(type);
        return nullptr;
    }
    jobject result = env->NewObject(type, constructor, handle);
    env->DeleteLocalRef(type);
    return result;
}

template <typename Function>
bool check_status(JNIEnv* env, Function&& function) noexcept {
    const int32_t status = function();
    if (status == 0) {
        return true;
    }
    throw_status(env, status);
    return false;
}

bool append_utf8(std::vector<uint8_t>& output, uint32_t code_point) {
    if (code_point <= 0x7f) {
        output.push_back(static_cast<uint8_t>(code_point));
    } else if (code_point <= 0x7ff) {
        output.push_back(static_cast<uint8_t>(0xc0 | (code_point >> 6)));
        output.push_back(static_cast<uint8_t>(0x80 | (code_point & 0x3f)));
    } else if (code_point <= 0xffff) {
        output.push_back(static_cast<uint8_t>(0xe0 | (code_point >> 12)));
        output.push_back(static_cast<uint8_t>(0x80 | ((code_point >> 6) & 0x3f)));
        output.push_back(static_cast<uint8_t>(0x80 | (code_point & 0x3f)));
    } else if (code_point <= 0x10ffff) {
        output.push_back(static_cast<uint8_t>(0xf0 | (code_point >> 18)));
        output.push_back(static_cast<uint8_t>(0x80 | ((code_point >> 12) & 0x3f)));
        output.push_back(static_cast<uint8_t>(0x80 | ((code_point >> 6) & 0x3f)));
        output.push_back(static_cast<uint8_t>(0x80 | (code_point & 0x3f)));
    } else {
        return false;
    }
    return output.size() <= kMaximumTextBytes;
}

bool java_string_to_utf8(JNIEnv* env, jstring input, std::vector<uint8_t>& output) {
    if (input == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    const jsize length = env->GetStringLength(input);
    if (length < 0 || static_cast<uint64_t>(length) > kMaximumTextBytes) {
        throw_java(env, "org/kmipkit/ResourceLimitException", "text input exceeds the bridge limit");
        return false;
    }
    const jchar* characters = env->GetStringChars(input, nullptr);
    if (characters == nullptr) {
        return false;
    }
    bool valid = true;
    for (jsize index = 0; index < length && valid; ++index) {
        uint32_t code_point = characters[index];
        if (code_point >= 0xd800 && code_point <= 0xdbff) {
            if (index + 1 >= length || characters[index + 1] < 0xdc00 || characters[index + 1] > 0xdfff) {
                valid = false;
                break;
            }
            const uint32_t low = characters[++index];
            code_point = 0x10000 + ((code_point - 0xd800) << 10) + (low - 0xdc00);
        } else if (code_point >= 0xdc00 && code_point <= 0xdfff) {
            valid = false;
            break;
        }
        valid = append_utf8(output, code_point);
    }
    env->ReleaseStringChars(input, characters);
    if (!valid) {
        output.clear();
        throw_invalid_input(env);
    }
    return valid;
}

bool utf8_to_java_string(JNIEnv* env, const uint8_t* bytes, uint64_t length, jstring* output) {
    if (output == nullptr || (bytes == nullptr && length != 0) || length > kMaximumTextBytes) {
        throw_invalid_input(env);
        return false;
    }
    std::vector<jchar> characters;
    characters.reserve(static_cast<size_t>(length));
    for (uint64_t index = 0; index < length;) {
        const uint8_t first = bytes[index++];
        uint32_t code_point = 0;
        uint32_t continuation_count = 0;
        if (first <= 0x7f) {
            code_point = first;
        } else if (first >= 0xc2 && first <= 0xdf) {
            code_point = first & 0x1f;
            continuation_count = 1;
        } else if (first >= 0xe0 && first <= 0xef) {
            code_point = first & 0x0f;
            continuation_count = 2;
        } else if (first >= 0xf0 && first <= 0xf4) {
            code_point = first & 0x07;
            continuation_count = 3;
        } else {
            throw_invalid_input(env);
            return false;
        }
        if (continuation_count > length - index) {
            throw_invalid_input(env);
            return false;
        }
        for (uint32_t offset = 0; offset < continuation_count; ++offset) {
            const uint8_t continuation = bytes[index++];
            if ((continuation & 0xc0) != 0x80) {
                throw_invalid_input(env);
                return false;
            }
            code_point = (code_point << 6) | (continuation & 0x3f);
        }
        const bool overlong = (continuation_count == 1 && code_point < 0x80)
                || (continuation_count == 2 && code_point < 0x800)
                || (continuation_count == 3 && code_point < 0x10000);
        if (overlong || code_point > 0x10ffff || (code_point >= 0xd800 && code_point <= 0xdfff)) {
            throw_invalid_input(env);
            return false;
        }
        if (code_point <= 0xffff) {
            characters.push_back(static_cast<jchar>(code_point));
        } else {
            code_point -= 0x10000;
            characters.push_back(static_cast<jchar>(0xd800 + (code_point >> 10)));
            characters.push_back(static_cast<jchar>(0xdc00 + (code_point & 0x3ff)));
        }
    }
    *output = env->NewString(characters.data(), static_cast<jsize>(characters.size()));
    return *output != nullptr;
}

bool read_long_array(JNIEnv* env, jlongArray input, jsize expected_length,
                     std::vector<uint64_t>& output,
                     uint64_t max_elements = kMaximumNativeInputArrayElements) {
    if (input == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    const jsize length = env->GetArrayLength(input);
    if (length != expected_length || static_cast<uint64_t>(length) > max_elements) {
        throw_invalid_input(env);
        return false;
    }
    std::vector<jlong> values(static_cast<size_t>(length));
    if (length != 0) {
        env->GetLongArrayRegion(input, 0, length, values.data());
        if (env->ExceptionCheck()) {
            return false;
        }
    }
    output.clear();
    output.reserve(values.size());
    for (jlong value : values) {
        if (value < 0) {
            throw_invalid_input(env);
            output.clear();
            return false;
        }
        output.push_back(static_cast<uint64_t>(value));
    }
    return true;
}

bool read_uint32_array(JNIEnv* env, jlongArray input, jsize expected_length,
                       std::vector<uint32_t>& output,
                       uint64_t max_elements = kMaximumNativeInputArrayElements) {
    std::vector<uint64_t> wide;
    if (!read_long_array(env, input, expected_length, wide, max_elements)) {
        return false;
    }
    output.clear();
    output.reserve(wide.size());
    for (uint64_t value : wide) {
        if (value > std::numeric_limits<uint32_t>::max()) {
            throw_invalid_input(env);
            output.clear();
            return false;
        }
        output.push_back(static_cast<uint32_t>(value));
    }
    return true;
}

bool read_request_options(JNIEnv* env, jlongArray input,
                          kmipkit_request_options_v1_t& options) {
    std::vector<uint64_t> values;
    if (!read_long_array(env, input, 12, values, 12)) return false;
    options = {};
    options.struct_size = static_cast<uint32_t>(sizeof(options));
    options.abi_version = 1;
    kmipkit_timeout_limit_v1_t* outputs[] = {
            &options.connect_timeout, &options.write_timeout,
            &options.read_timeout, &options.total_timeout};
    for (size_t index = 0; index < 4; ++index) {
        const uint64_t kind = values[index * 3];
        const uint64_t seconds = values[index * 3 + 1];
        const uint64_t nanos = values[index * 3 + 2];
        if (kind > kTransportTimeoutUnbounded || nanos >= 1'000'000'000
                || ((kind == kTransportTimeoutDefault
                        || kind == kTransportTimeoutUnbounded)
                    && (seconds != 0 || nanos != 0))) {
            throw_invalid_input(env);
            return false;
        }
        outputs[index]->kind = static_cast<uint32_t>(kind);
        outputs[index]->seconds = seconds;
        outputs[index]->nanoseconds = static_cast<uint32_t>(nanos);
    }
    return true;
}

template <typename Handle>
bool read_handle_array(JNIEnv* env, jlongArray input, std::vector<Handle*>& output) {
    if (input == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    const jsize length = env->GetArrayLength(input);
    if (length < 0 || static_cast<uint64_t>(length) > kMaximumNativeInputArrayElements) {
        throw_java(env, "org/kmipkit/ResourceLimitException", "handle array exceeds the bridge limit");
        return false;
    }
    std::vector<jlong> values(static_cast<size_t>(length));
    if (length != 0) {
        env->GetLongArrayRegion(input, 0, length, values.data());
        if (env->ExceptionCheck()) {
            return false;
        }
    }
    output.clear();
    output.reserve(values.size());
    for (jlong value : values) {
        Handle* handle = from_java_handle<Handle>(value);
        if (handle == nullptr) {
            throw_invalid_input(env);
            output.clear();
            return false;
        }
        output.push_back(handle);
    }
    return true;
}

class CodecLimits {
public:
    CodecLimits() = default;
    CodecLimits(const CodecLimits&) = delete;
    CodecLimits& operator=(const CodecLimits&) = delete;
    ~CodecLimits() {
        if (value_ != nullptr) {
            kmipkit_codec_limits_release(value_);
        }
    }

    bool initialize(JNIEnv* env, jlongArray values) {
        std::vector<uint64_t> limits;
        if (!read_long_array(env, values, 3, limits)) {
            return false;
        }
        const int32_t status = kmipkit_codec_limits_create(
                limits[0], limits[1], limits[2], &value_);
        if (status != 0) {
            throw_status(env, status);
            return false;
        }
        max_message_bytes_ = limits[0];
        max_structure_depth_ = limits[1];
        max_elements_ = limits[2];
        return value_ != nullptr;
    }

    kmipkit_codec_limits_t* get() const noexcept { return value_; }
    uint64_t max_message_bytes() const noexcept { return max_message_bytes_; }
    uint64_t max_structure_depth() const noexcept { return max_structure_depth_; }
    uint64_t max_elements() const noexcept { return max_elements_; }

private:
    kmipkit_codec_limits_t* value_ = nullptr;
    uint64_t max_message_bytes_ = 0;
    uint64_t max_structure_depth_ = 0;
    uint64_t max_elements_ = 0;
};

bool preflight_query_inputs(JNIEnv* env, jintArray raw_functions, jobjectArray raw_object_groups,
        uint64_t max_message_bytes, uint64_t max_structure_depth, uint64_t max_elements) {
    if (raw_functions == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    const jsize function_count = env->GetArrayLength(raw_functions);
    if (function_count <= 0) {
        throw_invalid_input(env);
        return false;
    }
    const jsize group_count = raw_object_groups == nullptr
            ? 0 : env->GetArrayLength(raw_object_groups);
    const uint64_t required_depth = raw_object_groups == nullptr ? 3 : 4;
    if (required_depth > max_structure_depth) {
        throw_status(env, 6);
        return false;
    }

    uint64_t estimated_elements = static_cast<uint64_t>(function_count) + 1;
    uint64_t estimated_bytes = 8 + static_cast<uint64_t>(function_count) * 16;
    uint64_t object_groups_value_length = 0;
    if (raw_object_groups != nullptr) {
        if (estimated_elements > std::numeric_limits<uint64_t>::max() -
                static_cast<uint64_t>(group_count) - 1) {
            throw_status(env, 6);
            return false;
        }
        estimated_elements += static_cast<uint64_t>(group_count) + 1;
        if (estimated_bytes > std::numeric_limits<uint64_t>::max() - 8) {
            throw_status(env, 6);
            return false;
        }
        estimated_bytes += 8;
    }
    if (estimated_elements > max_elements || estimated_bytes > max_message_bytes) {
        throw_status(env, 6);
        return false;
    }

    for (jsize index = 0; index < group_count; ++index) {
        jobject raw_group = env->GetObjectArrayElement(raw_object_groups, index);
        if (raw_group == nullptr) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return false;
        }
        const jsize length = env->GetArrayLength(reinterpret_cast<jbyteArray>(raw_group));
        env->DeleteLocalRef(raw_group);
        const uint64_t raw_length = static_cast<uint64_t>(length);
        if (raw_length > kMaximumTtlvItemLength ||
                raw_length > std::numeric_limits<uint64_t>::max() - 7) {
            throw_status(env, 6);
            return false;
        }
        const uint64_t padded_length = (raw_length + 7) & ~UINT64_C(7);
        if (estimated_bytes > std::numeric_limits<uint64_t>::max() - 8 - padded_length) {
            throw_status(env, 6);
            return false;
        }
        estimated_bytes += 8 + padded_length;
        if (padded_length > kMaximumTtlvItemLength - 8 ||
                object_groups_value_length > kMaximumTtlvItemLength - 8 - padded_length) {
            throw_status(env, 6);
            return false;
        }
        object_groups_value_length += 8 + padded_length;
        if (estimated_bytes > max_message_bytes) {
            throw_status(env, 6);
            return false;
        }
    }
    if (estimated_bytes < 8 || estimated_bytes - 8 > kMaximumTtlvItemLength) {
        throw_status(env, 6);
        return false;
    }
    return true;
}

template <typename Value, typename Function>
Value return_scalar(JNIEnv* env, Value fallback, Function&& function) noexcept {
    Value output{};
    const int32_t status = function(&output);
    if (status != 0) {
        throw_status(env, status);
        return fallback;
    }
    return output;
}

bool read_tag(JNIEnv* env, jlong raw_tag, uint32_t* output) {
    auto* tag = from_java_handle<kmipkit_tag_t>(raw_tag);
    if (tag == nullptr || output == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    return check_status(env, [&] { return kmipkit_ttlv_tag_value(tag, output); });
}

bool read_bytes(JNIEnv* env, jbyteArray input, uint64_t maximum, std::vector<uint8_t>& output) {
    if (input == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    const jsize length = env->GetArrayLength(input);
    if (length < 0 || static_cast<uint64_t>(length) > maximum) {
        throw_java(env, "org/kmipkit/ResourceLimitException", "byte input exceeds configured limits");
        return false;
    }
    output.resize(static_cast<size_t>(length));
    if (length != 0) {
        env->GetByteArrayRegion(input, 0, length, reinterpret_cast<jbyte*>(output.data()));
    }
    return !env->ExceptionCheck();
}

bool registry_limit_values(JNIEnv* env, jlongArray input, std::array<uint64_t, 12>* output) {
    std::vector<uint64_t> values;
    if (output == nullptr || !read_long_array(env, input, 12, values)) {
        return false;
    }
    std::copy(values.begin(), values.end(), output->begin());
    return true;
}

bool read_value_text(JNIEnv* env, kmipkit_ttlv_value_t* value, jstring* output) {
    kmipkit_ttlv_value_view_t* view = nullptr;
    if (!check_status(env, [&] { return kmipkit_ttlv_value_view(value, &view); })) {
        return false;
    }
    uint8_t item_type = 0;
    uint64_t length = 0;
    bool success = check_status(env, [&] { return kmipkit_ttlv_value_view_type(view, &item_type); })
            && item_type == KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING
            && check_status(env, [&] { return kmipkit_ttlv_value_view_byte_length(view, &length); });
    if (!success) {
        kmipkit_ttlv_value_view_release(view);
        if (!env->ExceptionCheck()) {
            throw_invalid_input(env);
        }
        return false;
    }
    if (length > kMaximumTextBytes) {
        kmipkit_ttlv_value_view_release(view);
        throw_java(env, "org/kmipkit/ResourceLimitException", "identity text exceeds the bridge limit");
        return false;
    }
    std::vector<uint8_t> bytes(static_cast<size_t>(length));
    for (uint64_t index = 0; index < length; ++index) {
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_byte_at(view, index, &bytes[static_cast<size_t>(index)]);
            })) {
            kmipkit_ttlv_value_view_release(view);
            return false;
        }
    }
    kmipkit_ttlv_value_view_release(view);
    return utf8_to_java_string(env, bytes.data(), length, output);
}

jstring identity_text(JNIEnv* env, jlong raw_identity,
                      int32_t (*get_text)(kmipkit_extension_identity_t*, kmipkit_ttlv_value_t**)) {
    return guarded<jstring>(env, nullptr, [&]() -> jstring {
        auto* identity = from_java_handle<kmipkit_extension_identity_t>(raw_identity);
        if (identity == nullptr) {
            throw_invalid_input(env);
            return nullptr;
        }
        kmipkit_ttlv_value_t* value = nullptr;
        const int32_t status = get_text(identity, &value);
        if (status != 0) {
            throw_status(env, status);
            return nullptr;
        }
        if (value == nullptr) {
            throw_invalid_input(env);
            return nullptr;
        }
        jstring result = nullptr;
        const bool success = read_value_text(env, value, &result);
        kmipkit_ttlv_value_release(value);
        return success ? result : nullptr;
    });
}

template <int Kind>
jlong make_bytes_value(JNIEnv* env, jbyteArray raw_value, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        std::vector<uint8_t> bytes;
        kmipkit::secure::VectorWiper bytes_wiper(bytes);
        if (!read_bytes(env, raw_value, limits.max_message_bytes(), bytes)) return static_cast<jlong>(0);
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            if constexpr (Kind == 0) {
                return kmipkit_ttlv_value_big_integer(limits.get(), bytes.data(), bytes.size(), output);
            } else if constexpr (Kind == 1) {
                return kmipkit_ttlv_value_text_string(limits.get(), bytes.data(), bytes.size(), output);
            } else if constexpr (Kind == 2) {
                return kmipkit_ttlv_value_byte_string(limits.get(), bytes.data(), bytes.size(), output);
            } else if constexpr (Kind == 3) {
                return kmipkit_ttlv_value_identifier(limits.get(), bytes.data(), bytes.size(), output);
            } else if constexpr (Kind == 4) {
                return kmipkit_ttlv_value_reference(limits.get(), bytes.data(), bytes.size(), output);
            } else {
                return kmipkit_ttlv_value_name_reference(limits.get(), bytes.data(), bytes.size(), output);
            }
        });
    });
}

jobject four_integer_record(
        JNIEnv* env,
        const char* class_name,
        jint first,
        jint second,
        jint third,
        jint fourth) {
    jclass record_class = env->FindClass(class_name);
    if (record_class == nullptr) {
        return nullptr;
    }
    const jmethodID constructor = env->GetMethodID(record_class, "<init>", "(IIII)V");
    if (constructor == nullptr) {
        env->DeleteLocalRef(record_class);
        return nullptr;
    }
    jobject record = env->NewObject(record_class, constructor, first, second, third, fourth);
    env->DeleteLocalRef(record_class);
    return record;
}

struct OwnedTransportInput {
    uint32_t source;
    uint32_t encoding;
    std::vector<uint8_t> bytes;
};

class ByteVectorListWiper final {
public:
    explicit ByteVectorListWiper(std::vector<std::vector<uint8_t>>& values) noexcept
            : values_(values) {}

    ByteVectorListWiper(const ByteVectorListWiper&) = delete;
    ByteVectorListWiper& operator=(const ByteVectorListWiper&) = delete;

    ~ByteVectorListWiper() noexcept {
        for (auto& value : values_) {
            kmipkit::secure::VectorWiper wiper(value);
        }
    }

private:
    std::vector<std::vector<uint8_t>>& values_;
};

bool preflight_java_bytes(JNIEnv* env, jbyteArray input, TransportBridgeByteBudget& budget) {
    if (input == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    const jsize length = env->GetArrayLength(input);
    if (env->ExceptionCheck()) return false;
    return budget.account(env, length);
}

bool preflight_bounded_java_bytes(JNIEnv* env, jbyteArray input, uint64_t& total_bytes) {
    if (input == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    const jsize length = env->GetArrayLength(input);
    if (env->ExceptionCheck()) return false;
    if (length < 0) {
        throw_invalid_input(env);
        return false;
    }
    const uint64_t bytes = static_cast<uint64_t>(length);
    if (bytes > kMaximumTransportInputBytes
            || total_bytes > kMaximumTransportInputBytes - bytes) {
        throw_java(env, "org/kmipkit/ResourceLimitException",
                "attribute reference text exceeds the bridge limit");
        return false;
    }
    total_bytes += bytes;
    return true;
}

bool read_java_bytes(JNIEnv* env, jbyteArray input, std::vector<uint8_t>& output,
                     bool require_non_empty = true) {
    if (input == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    const jsize length = env->GetArrayLength(input);
    if (length < 0 || (require_non_empty && length == 0)) {
        throw_invalid_input(env);
        return false;
    }
    if (static_cast<uint64_t>(length) > kMaximumTransportInputBytes) {
        throw_java(env, "org/kmipkit/ResourceLimitException", "transport material exceeds the bridge limit");
        return false;
    }
    output.resize(static_cast<size_t>(length));
    if (length != 0) {
        env->GetByteArrayRegion(input, 0, length, reinterpret_cast<jbyte*>(output.data()));
    }
    return !env->ExceptionCheck();
}

bool read_transport_material_bytes(JNIEnv* env, jbyteArray input,
        TransportBridgeByteBudget& budget, std::vector<uint8_t>& output) {
    if (input == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    const jsize length = env->GetArrayLength(input);
    if (env->ExceptionCheck() || !budget.account(env, length)) return false;
    output.resize(static_cast<size_t>(length));
    env->GetByteArrayRegion(input, 0, length, reinterpret_cast<jbyte*>(output.data()));
    return !env->ExceptionCheck();
}
bool read_optional_java_bytes(JNIEnv* env, jbyteArray input,
        std::vector<uint8_t>& output, bool* present) {
    if (present == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    if (input == nullptr) {
        output.clear();
        *present = false;
        return true;
    }
    *present = true;
    return read_bytes(env, input, kMaximumTransportInputBytes, output);
}

kmipkit_byte_span_v1_t byte_span(const std::vector<uint8_t>& bytes) {
    return {bytes.empty() ? nullptr : bytes.data(), static_cast<uint64_t>(bytes.size())};
}

bool read_optional_identifier(JNIEnv* env, jint raw_kind, jbyteArray raw_text,
        jlong raw_number, kmipkit_unique_identifier_v1_t* output,
        std::vector<uint8_t>& text, bool* present) {
    if (output == nullptr || present == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    *output = {};
    *present = false;
    if (raw_kind == 0) {
        if (raw_text != nullptr || raw_number != 0) {
            throw_invalid_input(env);
            return false;
        }
        return true;
    }

    output->struct_size = static_cast<uint32_t>(sizeof(kmipkit_unique_identifier_v1_t));
    output->abi_version = 1;
    output->kind = static_cast<kmipkit_unique_identifier_kind_t>(raw_kind);
    if (kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(raw_kind))) {
        bool text_present = false;
        if (raw_number != 0
                || !read_optional_java_bytes(env, raw_text, text, &text_present)
                || !text_present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return false;
        }
        output->text_data = text.empty() ? nullptr : text.data();
        output->text_length = static_cast<uint64_t>(text.size());
    } else if (raw_kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION) {
        if (raw_text != nullptr || raw_number < 0
                || static_cast<uint64_t>(raw_number) > std::numeric_limits<uint32_t>::max()) {
            throw_invalid_input(env);
            return false;
        }
        output->enumeration_value = static_cast<uint32_t>(raw_number);
    } else if (raw_kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_INTEGER) {
        if (raw_text != nullptr || raw_number < std::numeric_limits<int32_t>::min()
                || raw_number > std::numeric_limits<int32_t>::max()) {
            throw_invalid_input(env);
            return false;
        }
        output->integer_value = static_cast<int32_t>(raw_number);
    } else {
        throw_invalid_input(env);
        return false;
    }
    *present = true;
    return true;
}

bool read_optional_indicators(JNIEnv* env, jint raw_init, jint raw_final,
        uint8_t* init, uint8_t* final_value) {
    if (init == nullptr || final_value == nullptr
            || raw_init < 0 || raw_init > 2 || raw_final < 0 || raw_final > 2) {
        throw_invalid_input(env);
        return false;
    }
    *init = static_cast<uint8_t>(raw_init);
    *final_value = static_cast<uint8_t>(raw_final);
    return true;
}

bool read_transport_input_metadata(JNIEnv* env, jintArray raw_sources,
        jintArray raw_encodings, jobjectArray raw_bytes, bool allow_files,
        std::vector<jint>& sources, std::vector<jint>& encodings) {
    if (raw_sources == nullptr || raw_encodings == nullptr || raw_bytes == nullptr) {
        throw_invalid_input(env);
        return false;
    }
    const jsize count = env->GetArrayLength(raw_sources);
    if (env->ExceptionCheck()) return false;
    const jsize encoding_count = env->GetArrayLength(raw_encodings);
    if (env->ExceptionCheck()) return false;
    const jsize byte_count = env->GetArrayLength(raw_bytes);
    if (env->ExceptionCheck()) return false;
    if (count < 0 || count > static_cast<jsize>(kMaximumTransportInputCount)
            || encoding_count != count || byte_count != count) {
        throw_invalid_input(env);
        return false;
    }
    sources.resize(static_cast<size_t>(count));
    encodings.resize(static_cast<size_t>(count));
    if (count != 0) {
        env->GetIntArrayRegion(raw_sources, 0, count, sources.data());
        env->GetIntArrayRegion(raw_encodings, 0, count, encodings.data());
        if (env->ExceptionCheck()) return false;
    }
    for (jsize index = 0; index < count; ++index) {
        if ((sources[static_cast<size_t>(index)] != static_cast<jint>(kTransportSourceMemory)
                && (!allow_files || sources[static_cast<size_t>(index)]
                    != static_cast<jint>(kTransportSourceFile)))
                || (encodings[static_cast<size_t>(index)] != static_cast<jint>(kTransportEncodingPem)
                    && encodings[static_cast<size_t>(index)] != static_cast<jint>(kTransportEncodingDer))) {
            throw_invalid_input(env);
            return false;
        }
    }
    return true;
}

bool preflight_transport_inputs(JNIEnv* env, jintArray raw_sources, jintArray raw_encodings,
        jobjectArray raw_bytes, bool allow_files, TransportBridgeByteBudget& budget) {
    std::vector<jint> sources;
    std::vector<jint> encodings;
    if (!read_transport_input_metadata(
            env, raw_sources, raw_encodings, raw_bytes, allow_files, sources, encodings)) {
        return false;
    }
    for (size_t index = 0; index < sources.size(); ++index) {
        auto raw = static_cast<jbyteArray>(
                env->GetObjectArrayElement(raw_bytes, static_cast<jsize>(index)));
        if (raw == nullptr) {
            throw_invalid_input(env);
            return false;
        }
        const bool within_budget = preflight_java_bytes(env, raw, budget);
        env->DeleteLocalRef(raw);
        if (!within_budget) return false;
    }
    return true;
}

bool read_transport_inputs(JNIEnv* env, jintArray raw_sources, jintArray raw_encodings,
        jobjectArray raw_bytes, bool allow_files, TransportBridgeByteBudget& budget,
        std::vector<OwnedTransportInput>& output) {
    std::vector<jint> sources;
    std::vector<jint> encodings;
    if (!read_transport_input_metadata(
            env, raw_sources, raw_encodings, raw_bytes, allow_files, sources, encodings)) {
        return false;
    }
    output.clear();
    output.reserve(sources.size());
    for (size_t index = 0; index < sources.size(); ++index) {
        auto raw = static_cast<jbyteArray>(
                env->GetObjectArrayElement(raw_bytes, static_cast<jsize>(index)));
        if (raw == nullptr) {
            throw_invalid_input(env);
            return false;
        }
        OwnedTransportInput item {
                static_cast<uint32_t>(sources[index]), static_cast<uint32_t>(encodings[index]), {}};
        const bool copied = read_transport_material_bytes(env, raw, budget, item.bytes);
        env->DeleteLocalRef(raw);
        if (!copied) return false;
        output.push_back(std::move(item));
    }
    return true;
}
std::vector<kmipkit_transport_input_v1_t> transport_input_views(
        const std::vector<OwnedTransportInput>& inputs) {
    std::vector<kmipkit_transport_input_v1_t> views;
    views.reserve(inputs.size());
    for (const OwnedTransportInput& input : inputs) {
        views.push_back({input.source, input.encoding,
                {input.bytes.empty() ? nullptr : input.bytes.data(),
                 static_cast<uint64_t>(input.bytes.size())}});
    }
    return views;
}

bool optional_java_string(JNIEnv* env, jstring input, std::vector<uint8_t>& output) {
    if (input == nullptr) {
        output.clear();
        return true;
    }
    return java_string_to_utf8(env, input, output);
}

void wipe_java_byte_array(JNIEnv* env, jbyteArray value) noexcept {
    if (value == nullptr) return;

    jthrowable original_exception = env->ExceptionOccurred();
    if (original_exception != nullptr) env->ExceptionClear();

    const jsize length = env->GetArrayLength(value);
    if (!env->ExceptionCheck()) {
        constexpr jsize kZeroChunkLength = 256;
        constexpr std::array<jbyte, kZeroChunkLength> zeros{};
        for (jsize offset = 0; offset < length;) {
            const jsize count = std::min(kZeroChunkLength, length - offset);
            env->SetByteArrayRegion(value, offset, count, zeros.data());
            if (env->ExceptionCheck()) break;
            offset += count;
        }
    }

    if (original_exception != nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->Throw(original_exception);
        env->DeleteLocalRef(original_exception);
    }
}

struct WipeAndDeleteLocalByteArray final {
    JNIEnv* env;

    void operator()(jbyteArray value, bool wipe) const noexcept {
        if (wipe) wipe_java_byte_array(env, value);
        env->DeleteLocalRef(value);
    }
};

class DelegatedLoginResponseCleanup final {
public:
    explicit DelegatedLoginResponseCleanup(JNIEnv* env) : env_(env) {}

    DelegatedLoginResponseCleanup(const DelegatedLoginResponseCleanup&) = delete;
    DelegatedLoginResponseCleanup& operator=(const DelegatedLoginResponseCleanup&) = delete;

    ~DelegatedLoginResponseCleanup() {
        if (secret_value_ != nullptr) {
            wipe_java_byte_array(env_, secret_value_);
            env_->DeleteLocalRef(secret_value_);
        }
        kmipkit_ttlv_structure_release(ticket_ttlv_);
    }

    void set_secret_value(jbyteArray value) noexcept { secret_value_ = value; }
    void set_ticket_ttlv(kmipkit_ttlv_structure_t* value) noexcept { ticket_ttlv_ = value; }

    void transfer_to_java() noexcept {
        secret_value_ = nullptr;
        ticket_ttlv_ = nullptr;
    }

private:
    JNIEnv* env_;
    jbyteArray secret_value_ = nullptr;
    kmipkit_ttlv_structure_t* ticket_ttlv_ = nullptr;
};

class LoginResponseCleanup final {
public:
    explicit LoginResponseCleanup(JNIEnv* env) : env_(env) {}

    LoginResponseCleanup(const LoginResponseCleanup&) = delete;
    LoginResponseCleanup& operator=(const LoginResponseCleanup&) = delete;

    ~LoginResponseCleanup() {
        if (secret_value_ != nullptr) {
            wipe_java_byte_array(env_, secret_value_);
            env_->DeleteLocalRef(secret_value_);
        }
        kmipkit_ttlv_structure_release(ticket_ttlv_);
    }

    void set_secret_value(jbyteArray value) noexcept { secret_value_ = value; }
    void set_ticket_ttlv(kmipkit_ttlv_structure_t* value) noexcept { ticket_ttlv_ = value; }

    void transfer_to_java() noexcept {
        secret_value_ = nullptr;
        ticket_ttlv_ = nullptr;
    }

private:
    JNIEnv* env_;
    jbyteArray secret_value_ = nullptr;
    kmipkit_ttlv_structure_t* ticket_ttlv_ = nullptr;
};

class Pkcs11ResponseCleanup final {
public:
    using CorrelationArrayScope = kmipkit::jni::ResponseSecretArrayScope<
            jbyteArray, 1, WipeAndDeleteLocalByteArray>;

    explicit Pkcs11ResponseCleanup(JNIEnv* env)
            : correlation_scope_(WipeAndDeleteLocalByteArray{env}) {}

    Pkcs11ResponseCleanup(const Pkcs11ResponseCleanup&) = delete;
    Pkcs11ResponseCleanup& operator=(const Pkcs11ResponseCleanup&) = delete;

    ~Pkcs11ResponseCleanup() {
        for (kmipkit_ttlv_structure_t* structure : structures_) {
            kmipkit_ttlv_structure_release(structure);
        }
    }

    void set_structure(size_t index, kmipkit_ttlv_structure_t* structure) noexcept {
        structures_[index] = structure;
    }

    void set_correlation(jbyteArray correlation) noexcept {
        static_cast<void>(correlation_scope_.add(correlation));
    }

    kmipkit_ttlv_structure_t* structure(size_t index) const noexcept {
        return structures_[index];
    }

    void transfer_structures_to_java() noexcept { structures_.fill(nullptr); }

    void transfer_correlation_to_java() noexcept { correlation_scope_.transfer_to_java(); }

private:
    std::array<kmipkit_ttlv_structure_t*, 5> structures_{};
    CorrelationArrayScope correlation_scope_;
};

jbyteArray span_to_java_bytes(JNIEnv* env, uint8_t present, kmipkit_byte_span_v1_t span) {
    if (!kmipkit::jni::is_valid_response_byte_span(present, span)) {
        throw_invalid_input(env);
        return nullptr;
    }
    if (present == 0) return nullptr;
    if (span.length > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
        throw_java(env, "org/kmipkit/ResourceLimitException",
                "native response exceeds Java array limits");
        return nullptr;
    }
    const jsize length = static_cast<jsize>(span.length);
    jbyteArray result = env->NewByteArray(length);
    if (result != nullptr && length != 0) {
        env->SetByteArrayRegion(result, 0, length, reinterpret_cast<const jbyte*>(span.data));
    }
    return kmipkit::jni::discard_response_array_after_copy_failure(
            result,
            [&] { return env->ExceptionCheck(); },
            [&](jbyteArray failed_copy) noexcept {
                wipe_java_byte_array(env, failed_copy);
                env->DeleteLocalRef(failed_copy);
            });
}

jlongArray make_long_array(JNIEnv* env, const std::vector<jlong>& values) {
    if (values.size() > static_cast<size_t>(std::numeric_limits<jsize>::max())) {
        throw_java(env, "org/kmipkit/ResourceLimitException", "native result exceeds Java array limits");
        return nullptr;
    }
    const jsize count = static_cast<jsize>(values.size());
    jlongArray result = env->NewLongArray(count);
    if (result != nullptr && count != 0) {
        env->SetLongArrayRegion(result, 0, count, values.data());
    }
    return result;
}

jobjectArray make_object_pair(JNIEnv* env, jobject first, jobject second) {
    jclass object_class = env->FindClass("java/lang/Object");
    if (object_class == nullptr) return nullptr;
    jobjectArray result = env->NewObjectArray(2, object_class, nullptr);
    env->DeleteLocalRef(object_class);
    if (result == nullptr) return nullptr;
    env->SetObjectArrayElement(result, 0, first);
    env->SetObjectArrayElement(result, 1, second);
    return env->ExceptionCheck() ? nullptr : result;
}

jobjectArray make_object_array(JNIEnv* env, std::initializer_list<jobject> values) {
    if (values.size() > static_cast<size_t>(std::numeric_limits<jsize>::max())) {
        throw_java(env, "org/kmipkit/ResourceLimitException", "native result exceeds Java array limits");
        return nullptr;
    }
    jclass object_class = env->FindClass("java/lang/Object");
    if (object_class == nullptr) return nullptr;
    jobjectArray result = env->NewObjectArray(static_cast<jsize>(values.size()), object_class, nullptr);
    env->DeleteLocalRef(object_class);
    if (result == nullptr) return nullptr;
    jsize index = 0;
    for (jobject value : values) {
        env->SetObjectArrayElement(result, index++, value);
        if (env->ExceptionCheck()) return nullptr;
    }
    return result;
}

jobjectArray identifier_to_java(JNIEnv* env, const kmipkit_unique_identifier_v1_t& value,
        uint8_t present) {
    const std::vector<jlong> fields {static_cast<jlong>(present),
            static_cast<jlong>(value.kind), static_cast<jlong>(value.enumeration_value),
            static_cast<jlong>(value.integer_value)};
    jlongArray scalar_fields = make_long_array(env, fields);
    if (scalar_fields == nullptr) return nullptr;
    jbyteArray text = kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(value.kind))
            ? span_to_java_bytes(env, 1,
                    {value.text_data, value.text_length}) : nullptr;
    if (env->ExceptionCheck()) {
        env->DeleteLocalRef(scalar_fields);
        return nullptr;
    }
    jobjectArray result = make_object_pair(env, scalar_fields, text);
    env->DeleteLocalRef(scalar_fields);
    if (text != nullptr) env->DeleteLocalRef(text);
    return result;
}

bool response_identifier_to_java(JNIEnv* env, uint8_t response_present,
        const kmipkit_unique_identifier_v1_t& value, jlong* fields, jbyteArray* text) {
    if (fields == nullptr || text == nullptr || response_present > 1) {
        throw_invalid_input(env);
        return false;
    }
    *text = nullptr;
    fields[0] = 0;
    fields[1] = 0;
    fields[2] = 0;
    fields[3] = 0;
    kmipkit::jni::ResponseIdentifierFields normalized{};
    if (!kmipkit::jni::normalize_response_identifier(response_present, value, &normalized)) {
        throw_invalid_input(env);
        return false;
    }
    if (normalized.present == 0) {
        return true;
    }
    if (kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(normalized.kind))) {
        *text = span_to_java_bytes(env, 1, {normalized.text_data, normalized.text_length});
        if (*text == nullptr) return false;
    }
    fields[0] = static_cast<jlong>(normalized.present);
    fields[1] = static_cast<jlong>(normalized.kind);
    fields[2] = static_cast<jlong>(normalized.enumeration_value);
    fields[3] = static_cast<jlong>(normalized.integer_value);
    return !env->ExceptionCheck();
}

struct JniClientBatchResponseContext {
    JNIEnv* env;
    jlong raw_item;
};

int32_t get_usage_allocation_response(
        void* raw_context, uint8_t* present,
        kmipkit_unique_identifier_v1_t* identifier,
        int64_t*, size_t, size_t* field_count) {
    auto& context = *static_cast<JniClientBatchResponseContext*>(raw_context);
    *field_count = 0;
    return kmipkit_client_batch_item_response_get_usage_allocation(
            from_java_handle<kmipkit_client_batch_item_response_t>(context.raw_item),
            present, identifier);
}

int32_t get_usage_allocation_response_ttlv(void* raw_context, uint8_t* present, void** ttlv) {
    auto& context = *static_cast<JniClientBatchResponseContext*>(raw_context);
    kmipkit_ttlv_structure_t* response_ttlv = nullptr;
    const int32_t status = kmipkit_client_batch_item_response_get_usage_allocation_ttlv(
            from_java_handle<kmipkit_client_batch_item_response_t>(context.raw_item),
            present, &response_ttlv);
    *ttlv = response_ttlv;
    return status;
}

bool validate_usage_allocation_response(
        void*, uint8_t, const kmipkit_unique_identifier_v1_t*, const int64_t*, size_t) {
    return true;
}

int32_t get_obtain_lease_response(
        void* raw_context, uint8_t* present,
        kmipkit_unique_identifier_v1_t* identifier,
        int64_t* fields, size_t, size_t* field_count) {
    auto& context = *static_cast<JniClientBatchResponseContext*>(raw_context);
    uint32_t lease_time = 0;
    int64_t last_change_date = 0;
    const int32_t status = kmipkit_client_batch_item_response_obtain_lease(
            from_java_handle<kmipkit_client_batch_item_response_t>(context.raw_item),
            present, identifier, &lease_time, &last_change_date);
    fields[0] = static_cast<int64_t>(lease_time);
    fields[1] = last_change_date;
    *field_count = 2;
    return status;
}

int32_t get_obtain_lease_response_ttlv(void* raw_context, uint8_t* present, void** ttlv) {
    auto& context = *static_cast<JniClientBatchResponseContext*>(raw_context);
    kmipkit_ttlv_structure_t* response_ttlv = nullptr;
    const int32_t status = kmipkit_client_batch_item_response_obtain_lease_ttlv(
            from_java_handle<kmipkit_client_batch_item_response_t>(context.raw_item),
            present, &response_ttlv);
    *ttlv = response_ttlv;
    return status;
}

bool validate_obtain_lease_response(
        void*, uint8_t present, const kmipkit_unique_identifier_v1_t* identifier,
        const int64_t* fields, size_t field_count) {
    if (identifier == nullptr || fields == nullptr || field_count != 2) return false;
    if (present == 1) return identifier->kind != 0;
    return identifier->kind == 0 && fields[0] == 0 && fields[1] == 0;
}

void response_bridge_throw_status(void* raw_context, int32_t status) {
    auto& context = *static_cast<JniClientBatchResponseContext*>(raw_context);
    throw_status(context.env, status);
}

void response_bridge_release_ttlv(void*, void* raw_ttlv) {
    kmipkit_ttlv_structure_release(static_cast<kmipkit_ttlv_structure_t*>(raw_ttlv));
}

void* response_bridge_make_fields(
        void* raw_context, uint8_t present, const int64_t* values, size_t value_count) {
    auto& context = *static_cast<JniClientBatchResponseContext*>(raw_context);
    std::vector<jlong> fields;
    fields.reserve(value_count + 1);
    fields.push_back(static_cast<jlong>(present));
    for (size_t index = 0; index < value_count; ++index) {
        fields.push_back(static_cast<jlong>(values[index]));
    }
    return make_long_array(context.env, fields);
}

void* response_bridge_make_identifier(
        void* raw_context, const kmipkit_unique_identifier_v1_t* identifier) {
    auto& context = *static_cast<JniClientBatchResponseContext*>(raw_context);
    return identifier_to_java(context.env, *identifier, 1);
}

void* response_bridge_make_ttlv_handle(void* raw_context, void* raw_ttlv) {
    auto& context = *static_cast<JniClientBatchResponseContext*>(raw_context);
    auto* response_ttlv = static_cast<kmipkit_ttlv_structure_t*>(raw_ttlv);
    return make_long_array(context.env, {to_java_handle(response_ttlv)});
}

void* response_bridge_make_result(
        void* raw_context, void* fields, void* identifier, void* ttlv_handle) {
    auto& context = *static_cast<JniClientBatchResponseContext*>(raw_context);
    return make_object_array(context.env, {
            static_cast<jobject>(fields), static_cast<jobject>(identifier),
            static_cast<jobject>(ttlv_handle)});
}

void response_bridge_delete_local(void* raw_context, void* local_reference) {
    auto& context = *static_cast<JniClientBatchResponseContext*>(raw_context);
    if (local_reference != nullptr) {
        context.env->DeleteLocalRef(static_cast<jobject>(local_reference));
    }
}

kmipkit::jni::ResponseBridgeOperations response_bridge_operations(
        JniClientBatchResponseContext& context,
        int32_t (*get_response)(
                void*, uint8_t*, kmipkit_unique_identifier_v1_t*, int64_t*, size_t, size_t*),
        int32_t (*get_response_ttlv)(void*, uint8_t*, void**),
        bool (*validate_response)(
                void*, uint8_t, const kmipkit_unique_identifier_v1_t*, const int64_t*, size_t)) {
    return {
            &context,
            get_response,
            get_response_ttlv,
            validate_response,
            &response_bridge_throw_status,
            &response_bridge_release_ttlv,
            &response_bridge_make_fields,
            &response_bridge_make_identifier,
            &response_bridge_make_ttlv_handle,
            &response_bridge_make_result,
            &response_bridge_delete_local};
}

struct JavaSecretCallbackContext {
    JNIEnv* env;
    jobject callback;
    jmethodID apply;
    jobject result = nullptr;
};

void clear_java_byte_array(JNIEnv* env, jbyteArray array) noexcept {
    if (array == nullptr) return;
    const jsize length = env->GetArrayLength(array);
    if (env->ExceptionCheck()) return;
    jbyte* bytes = env->GetByteArrayElements(array, nullptr);
    if (bytes == nullptr) return;
    volatile jbyte* wipe = bytes;
    for (jsize index = 0; index < length; ++index) wipe[index] = 0;
    env->ReleaseByteArrayElements(array, bytes, 0);
}

void java_secret_callback(const uint8_t* data, uint64_t length, void* raw_context) noexcept {
    auto* context = static_cast<JavaSecretCallbackContext*>(raw_context);
    if (context == nullptr || context->env == nullptr || context->callback == nullptr
            || context->apply == nullptr || (length != 0 && data == nullptr)) return;
    if (length > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
        throw_java(context->env, "org/kmipkit/ResourceLimitException",
                   "secret copy exceeds Java array limits");
        return;
    }
    auto copy = context->env->NewByteArray(static_cast<jsize>(length));
    if (copy == nullptr) return;
    if (length != 0) {
        context->env->SetByteArrayRegion(copy, 0, static_cast<jsize>(length),
                reinterpret_cast<const jbyte*>(data));
    }
    if (!context->env->ExceptionCheck()) {
        context->result = context->env->CallObjectMethod(context->callback, context->apply, copy);
    }
    jthrowable callback_exception = nullptr;
    if (context->env->ExceptionCheck()) {
        callback_exception = context->env->ExceptionOccurred();
        context->env->ExceptionClear();
    }
    clear_java_byte_array(context->env, copy);
    if (callback_exception != nullptr) {
        if (context->env->ExceptionCheck()) context->env->ExceptionClear();
        context->env->Throw(callback_exception);
        context->env->DeleteLocalRef(callback_exception);
    }
    context->env->DeleteLocalRef(copy);
}

template <typename Handle, typename CreateFunction>
jint create_java_secret(JNIEnv* env, jbyteArray input, jlongArray output,
        CreateFunction&& create, void (*release_secret)(Handle*)) {
    if (output == nullptr || env->GetArrayLength(output) != 1 || env->ExceptionCheck()) {
        if (!env->ExceptionCheck()) throw_invalid_input(env);
        return KMIPKIT_ERROR_INVALID_INPUT;
    }
    std::vector<uint8_t> bytes;
    if (!read_bytes(env, input, std::numeric_limits<uint64_t>::max(), bytes)) {
        return KMIPKIT_ERROR_INVALID_INPUT;
    }
    kmipkit::secure::VectorWiper wipe(bytes);
    Handle* secret = nullptr;
    const int32_t status = create(bytes.empty() ? nullptr : bytes.data(),
            static_cast<uint64_t>(bytes.size()), &secret);
    if (status != 0) return status;
    if (secret == nullptr) {
        throw_invalid_input(env);
        return KMIPKIT_ERROR_INTERNAL;
    }
    const jlong raw_secret = to_java_handle(secret);
    env->SetLongArrayRegion(output, 0, 1, &raw_secret);
    if (env->ExceptionCheck()) {
        release_secret(secret);
        return KMIPKIT_ERROR_RESOURCE_LIMIT;
    }
    return 0;
}

template <typename SecretHandle, typename ValueHandle, typename ConvertFunction>
jobject secret_to_java_ttlv_value(JNIEnv* env, jlong raw_secret,
        ConvertFunction&& convert, void (*release_value)(ValueHandle*)) {
    ValueHandle* value = nullptr;
    const int32_t status = convert(from_java_handle<SecretHandle>(raw_secret), &value);
    if (status != 0) {
        throw_status(env, status);
        return nullptr;
    }
    if (value == nullptr) {
        throw_java(env, "org/kmipkit/KmipException", "native secret conversion returned no value");
        return nullptr;
    }
    jclass value_class = env->FindClass("org/kmipkit/ttlv/TtlvValue");
    if (value_class == nullptr) {
        release_value(value);
        return nullptr;
    }
    const jmethodID constructor = env->GetMethodID(value_class, "<init>", "(J)V");
    jobject result = constructor == nullptr ? nullptr
            : env->NewObject(value_class, constructor, to_java_handle(value));
    env->DeleteLocalRef(value_class);
    if (result == nullptr || env->ExceptionCheck()) {
        release_value(value);
        return nullptr;
    }
    return result;
}

bool cryptographic_parameter_presence(JNIEnv* env, const jboolean* present,
        size_t index, uint8_t* output) {
    if (present[index] != JNI_FALSE && present[index] != JNI_TRUE) {
        throw_invalid_input(env);
        return false;
    }
    *output = static_cast<uint8_t>(present[index]);
    return true;
}

bool cryptographic_parameter_enumeration(JNIEnv* env, const jboolean* present,
        const jlong* values, size_t index, uint8_t* flag, uint32_t* output) {
    if (!cryptographic_parameter_presence(env, present, index, flag)) return false;
    if (present[index] == JNI_FALSE) return values[index] == 0;
    if (values[index] < 0 || static_cast<uint64_t>(values[index]) > UINT32_MAX) {
        throw_invalid_input(env);
        return false;
    }
    *output = static_cast<uint32_t>(values[index]);
    return true;
}

bool cryptographic_parameter_integer(JNIEnv* env, const jboolean* present,
        const jlong* values, size_t index, uint8_t* flag, int32_t* output) {
    if (!cryptographic_parameter_presence(env, present, index, flag)) return false;
    if (present[index] == JNI_FALSE) return values[index] == 0;
    if (values[index] < INT32_MIN || values[index] > INT32_MAX) {
        throw_invalid_input(env);
        return false;
    }
    *output = static_cast<int32_t>(values[index]);
    return true;
}

using ResponseViewRenderer = int32_t (*)(kmipkit_client_batch_item_response_t*,
        kmipkit_codec_limits_t*, kmipkit_secret_bytes_t**);

jobject render_response_view(JNIEnv* env, jlong item, jlongArray raw_limits,
        ResponseViewRenderer render) {
    CodecLimits limits;
    if (!limits.initialize(env, raw_limits)) return nullptr;
    kmipkit_secret_bytes_t* output = nullptr;
    const int32_t status = render(
            from_java_handle<kmipkit_client_batch_item_response_t>(item), limits.get(), &output);
    if (status != 0) {
        throw_status(env, status);
        return nullptr;
    }
    jobject owner = wrap_owned_ttlv_handle(env, to_java_handle(output),
            "org/kmipkit/credentials/SecretBytes");
    if (owner == nullptr) kmipkit_secret_bytes_release(output);
    return owner;
}

} // namespace

extern "C" {

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialTypeFromRaw(
        JNIEnv* env, jclass, jlong raw) {
    return guarded<jlong>(env, 0, [&] {
        if (raw < 0 || static_cast<uint64_t>(raw) > UINT32_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        uint32_t out_raw = 0;
        const int32_t status = kmipkit_credential_type_from_raw(
                static_cast<uint32_t>(raw), &out_raw);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(out_raw);
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseTtlvHex(
        JNIEnv* env, jclass, jlong item, jlongArray raw_limits) {
    return guarded<jobject>(env, nullptr, [&] {
        return render_response_view(env, item, raw_limits, kmipkit_client_batch_item_response_ttlv_hex);
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseJson(
        JNIEnv* env, jclass, jlong item, jlongArray raw_limits) {
    return guarded<jobject>(env, nullptr, [&] {
        return render_response_view(env, item, raw_limits, kmipkit_client_batch_item_response_json);
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseXml(
        JNIEnv* env, jclass, jlong item, jlongArray raw_limits) {
    return guarded<jobject>(env, nullptr, [&] {
        return render_response_view(env, item, raw_limits, kmipkit_client_batch_item_response_xml);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_secretBytesCreate(
        JNIEnv* env, jclass, jbyteArray data, jlongArray out_secret) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        return create_java_secret<kmipkit_secret_bytes_t>(env, data, out_secret,
                kmipkit_secret_bytes_create, kmipkit_secret_bytes_release);
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_secretBytesWithBytes(
        JNIEnv* env, jclass, jlong raw_secret, jobject callback) {
    return guarded<jobject>(env, nullptr, [&]() -> jobject {
        if (raw_secret == 0 || callback == nullptr) {
            throw_invalid_input(env);
            return nullptr;
        }
        jclass function_class = env->FindClass("java/util/function/Function");
        if (function_class == nullptr) return nullptr;
        const jmethodID apply = env->GetMethodID(function_class, "apply",
                "(Ljava/lang/Object;)Ljava/lang/Object;");
        env->DeleteLocalRef(function_class);
        if (apply == nullptr) return nullptr;
        JavaSecretCallbackContext context{env, callback, apply};
        const int32_t status = kmipkit_secret_bytes_with_bytes(
                from_java_handle<kmipkit_secret_bytes_t>(raw_secret),
                java_secret_callback, &context);
        if (status != 0) {
            if (context.result != nullptr) env->DeleteLocalRef(context.result);
            throw_status(env, status);
            return nullptr;
        }
        return context.result;
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_secretBytesIntoTtlvValue(
        JNIEnv* env, jclass, jlong raw_secret) {
    return guarded<jobject>(env, nullptr, [&] {
        return secret_to_java_ttlv_value<kmipkit_secret_bytes_t, kmipkit_ttlv_value_t>(
                env, raw_secret, kmipkit_secret_bytes_into_ttlv_value,
                kmipkit_ttlv_value_release);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_secretTextCreate(
        JNIEnv* env, jclass, jbyteArray utf8, jlongArray out_secret) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        return create_java_secret<kmipkit_secret_text_t>(env, utf8, out_secret,
                kmipkit_secret_text_create, kmipkit_secret_text_release);
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_secretTextWithStr(
        JNIEnv* env, jclass, jlong raw_secret, jobject callback) {
    return guarded<jobject>(env, nullptr, [&]() -> jobject {
        if (raw_secret == 0 || callback == nullptr) {
            throw_invalid_input(env);
            return nullptr;
        }
        jclass function_class = env->FindClass("java/util/function/Function");
        if (function_class == nullptr) return nullptr;
        const jmethodID apply = env->GetMethodID(function_class, "apply",
                "(Ljava/lang/Object;)Ljava/lang/Object;");
        env->DeleteLocalRef(function_class);
        if (apply == nullptr) return nullptr;
        JavaSecretCallbackContext context{env, callback, apply};
        const int32_t status = kmipkit_secret_text_with_str(
                from_java_handle<kmipkit_secret_text_t>(raw_secret),
                java_secret_callback, &context);
        if (status != 0) {
            if (context.result != nullptr) env->DeleteLocalRef(context.result);
            throw_status(env, status);
            return nullptr;
        }
        return context.result;
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_secretTextIntoTtlvValue(
        JNIEnv* env, jclass, jlong raw_secret) {
    return guarded<jobject>(env, nullptr, [&] {
        return secret_to_java_ttlv_value<kmipkit_secret_text_t, kmipkit_ttlv_value_t>(
                env, raw_secret, kmipkit_secret_text_into_ttlv_value,
                kmipkit_ttlv_value_release);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_nonceFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure, jlongArray out_nonce) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_nonce == nullptr || env->GetArrayLength(out_nonce) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_nonce_t* nonce = nullptr;
        const int32_t status = kmipkit_nonce_from_ttlv(
                from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), &nonce);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_nonce = reinterpret_cast<jlong>(nonce);
        env->SetLongArrayRegion(out_nonce, 0, 1, &raw_nonce);
        if (env->ExceptionCheck()) {
            kmipkit_nonce_release(nonce);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_nonceTtlvView(
        JNIEnv* env, jclass, jlong raw_nonce) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_nonce_ttlv_view(
                    from_java_handle<kmipkit_nonce_t>(raw_nonce), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_nonceIntoTtlv(
        JNIEnv* env, jclass, jlong raw_nonce) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_nonce_into_ttlv(
                    from_java_handle<kmipkit_nonce_t>(raw_nonce), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure, jlongArray out_credential) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_credential == nullptr || env->GetArrayLength(out_credential) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_credential_t* credential = nullptr;
        const int32_t status = kmipkit_credential_from_ttlv(
                from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), &credential);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_credential = reinterpret_cast<jlong>(credential);
        env->SetLongArrayRegion(out_credential, 0, 1, &raw_credential);
        if (env->ExceptionCheck()) {
            kmipkit_credential_release(credential);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialType(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t raw = 0;
        const int32_t status = kmipkit_credential_type(
                from_java_handle<kmipkit_credential_t>(raw_credential), &raw);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(raw);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialTypeRaw(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t raw = 0;
        const int32_t status = kmipkit_credential_type_raw(
                from_java_handle<kmipkit_credential_t>(raw_credential), &raw);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(raw);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialTtlvView(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_credential_ttlv_view(
                    from_java_handle<kmipkit_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialIntoTtlv(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_credential_into_ttlv(
                    from_java_handle<kmipkit_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialValueFromTtlv(
        JNIEnv* env, jclass, jlong raw_credential_type, jlong raw_structure,
        jlongArray out_credential_value) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (raw_credential_type < 0
                || static_cast<uint64_t>(raw_credential_type) > UINT32_MAX
                || out_credential_value == nullptr
                || env->GetArrayLength(out_credential_value) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_credential_value_t* credential_value = nullptr;
        const int32_t status = kmipkit_credential_value_from_ttlv(
                static_cast<uint32_t>(raw_credential_type),
                from_java_handle<kmipkit_ttlv_structure_t>(raw_structure),
                &credential_value);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_credential_value = reinterpret_cast<jlong>(credential_value);
        env->SetLongArrayRegion(out_credential_value, 0, 1, &raw_credential_value);
        if (env->ExceptionCheck()) {
            kmipkit_credential_value_release(credential_value);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialValueTypeRaw(
        JNIEnv* env, jclass, jlong raw_credential_value) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t raw = 0;
        const int32_t status = kmipkit_credential_value_type_raw(
                from_java_handle<kmipkit_credential_value_t>(raw_credential_value), &raw);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(raw);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialValueTtlvView(
        JNIEnv* env, jclass, jlong raw_credential_value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_credential_value_ttlv_view(
                    from_java_handle<kmipkit_credential_value_t>(raw_credential_value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialValueIntoTtlv(
        JNIEnv* env, jclass, jlong raw_credential_value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_credential_value_into_ttlv(
                    from_java_handle<kmipkit_credential_value_t>(raw_credential_value), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_authenticationCreate(
        JNIEnv* env, jclass, jlongArray raw_credentials, jlongArray out_authentication) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (raw_credentials == nullptr || out_authentication == nullptr
                || env->GetArrayLength(out_authentication) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        const jsize count = env->GetArrayLength(raw_credentials);
        if (count > 100000) {
            return static_cast<jint>(KMIPKIT_ERROR_RESOURCE_LIMIT);
        }
        std::vector<jlong> raw_values(static_cast<size_t>(count));
        env->GetLongArrayRegion(raw_credentials, 0, count, raw_values.data());
        if (env->ExceptionCheck()) {
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        std::vector<kmipkit_credential_t*> credentials;
        credentials.reserve(raw_values.size());
        for (jlong raw : raw_values) {
            credentials.push_back(from_java_handle<kmipkit_credential_t>(raw));
        }
        kmipkit_authentication_t* authentication = nullptr;
        const int32_t status = kmipkit_authentication_create(
                credentials.data(), static_cast<uint64_t>(credentials.size()), &authentication);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_authentication = reinterpret_cast<jlong>(authentication);
        env->SetLongArrayRegion(out_authentication, 0, 1, &raw_authentication);
        if (env->ExceptionCheck()) {
            kmipkit_authentication_release(authentication);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_authenticationFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure, jlongArray out_authentication) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_authentication == nullptr || env->GetArrayLength(out_authentication) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_authentication_t* authentication = nullptr;
        const int32_t status = kmipkit_authentication_from_ttlv(
                from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), &authentication);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_authentication = reinterpret_cast<jlong>(authentication);
        env->SetLongArrayRegion(out_authentication, 0, 1, &raw_authentication);
        if (env->ExceptionCheck()) {
            kmipkit_authentication_release(authentication);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_cryptographicParametersFromFields(
        JNIEnv* env, jclass, jbooleanArray raw_present, jlongArray raw_values,
        jbyteArray raw_p_source) {
    return guarded<jlong>(env, 0, [&] {
        constexpr jsize kFieldCount = 18;
        if (raw_present == nullptr || raw_values == nullptr
                || env->GetArrayLength(raw_present) != kFieldCount
                || env->GetArrayLength(raw_values) != kFieldCount) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::array<jboolean, kFieldCount> present{};
        std::array<jlong, kFieldCount> values{};
        env->GetBooleanArrayRegion(raw_present, 0, kFieldCount, present.data());
        env->GetLongArrayRegion(raw_values, 0, kFieldCount, values.data());
        if (env->ExceptionCheck()) return static_cast<jlong>(0);

        kmipkit_cryptographic_parameters_fields_v1_t fields{};
        fields.struct_size = static_cast<uint32_t>(sizeof(fields));
        fields.abi_version = 1;
        if (!cryptographic_parameter_enumeration(env, present.data(), values.data(), 0,
                    &fields.block_cipher_mode_present, &fields.block_cipher_mode)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 1,
                    &fields.padding_method_present, &fields.padding_method)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 2,
                    &fields.hashing_algorithm_present, &fields.hashing_algorithm)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 3,
                    &fields.key_role_type_present, &fields.key_role_type)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 4,
                    &fields.digital_signature_algorithm_present,
                        &fields.digital_signature_algorithm)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 5,
                    &fields.cryptographic_algorithm_present,
                        &fields.cryptographic_algorithm)
                || !cryptographic_parameter_presence(env, present.data(), 6,
                    &fields.random_iv_present)
                || values[6] < 0 || values[6] > 1
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 7,
                    &fields.iv_length_present, &fields.iv_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 8,
                    &fields.tag_length_present, &fields.tag_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 9,
                    &fields.fixed_field_length_present, &fields.fixed_field_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 10,
                    &fields.invocation_field_length_present,
                        &fields.invocation_field_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 11,
                    &fields.counter_length_present, &fields.counter_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 12,
                    &fields.initial_counter_value_present,
                        &fields.initial_counter_value)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 13,
                    &fields.salt_length_present, &fields.salt_length)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 14,
                    &fields.mask_generator_present, &fields.mask_generator)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 15,
                    &fields.mask_generator_hashing_algorithm_present,
                        &fields.mask_generator_hashing_algorithm)
                || !cryptographic_parameter_presence(env, present.data(), 16,
                    &fields.p_source_present)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 17,
                    &fields.trailer_field_present, &fields.trailer_field)) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        fields.random_iv = static_cast<uint8_t>(values[6]);

        std::vector<uint8_t> p_source;
        kmipkit::secure::VectorWiper p_source_wiper(p_source);
        fields.p_source_present = static_cast<uint8_t>(present[16]);
        if (raw_p_source != nullptr) {
            const jsize length = env->GetArrayLength(raw_p_source);
            if (length < 0 || static_cast<uint64_t>(length) > kMaximumTransportInputBytes
                    || present[16] != JNI_TRUE) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            p_source.resize(static_cast<size_t>(length));
            if (length > 0) {
                env->GetByteArrayRegion(raw_p_source, 0, length,
                        reinterpret_cast<jbyte*>(p_source.data()));
                if (env->ExceptionCheck()) return static_cast<jlong>(0);
            }
        }
        fields.p_source = p_source.empty() ? nullptr : p_source.data();
        fields.p_source_length = static_cast<uint64_t>(p_source.size());
        return return_handle<kmipkit_cryptographic_parameters_t>(env, [&](auto output) {
            return kmipkit_cryptographic_parameters_from_fields_v1(&fields, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_cryptographicParametersFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_structure == 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_cryptographic_parameters_t>(env, [&](auto output) {
            return kmipkit_cryptographic_parameters_from_ttlv(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_cryptographicParametersIntoTtlv(
        JNIEnv* env, jclass, jlong raw_parameters) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_parameters == 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_cryptographic_parameters_into_ttlv(
                    from_java_handle<kmipkit_cryptographic_parameters_t>(raw_parameters), output);
        });
    });
}

JNIEXPORT jbyteArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_cryptographicParametersReadFields(
        JNIEnv* env, jclass, jlong raw_parameters, jbooleanArray out_present,
        jlongArray out_values) {
    return guarded<jbyteArray>(env, nullptr, [&] {
        constexpr jsize kFieldCount = 18;
        if (raw_parameters == 0 || out_present == nullptr || out_values == nullptr
                || env->GetArrayLength(out_present) != kFieldCount
                || env->GetArrayLength(out_values) != kFieldCount) {
            throw_invalid_input(env);
            return static_cast<jbyteArray>(nullptr);
        }
        kmipkit_cryptographic_parameters_fields_v1_t fields{};
        fields.struct_size = static_cast<uint32_t>(sizeof(fields));
        fields.abi_version = UINT32_C(1);
        const int32_t status = kmipkit_cryptographic_parameters_read_fields_v1(
                from_java_handle<kmipkit_cryptographic_parameters_t>(raw_parameters), &fields);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jbyteArray>(nullptr);
        }

        const std::array<jboolean, kFieldCount> present = {
            static_cast<jboolean>(fields.block_cipher_mode_present),
            static_cast<jboolean>(fields.padding_method_present),
            static_cast<jboolean>(fields.hashing_algorithm_present),
            static_cast<jboolean>(fields.key_role_type_present),
            static_cast<jboolean>(fields.digital_signature_algorithm_present),
            static_cast<jboolean>(fields.cryptographic_algorithm_present),
            static_cast<jboolean>(fields.random_iv_present),
            static_cast<jboolean>(fields.iv_length_present),
            static_cast<jboolean>(fields.tag_length_present),
            static_cast<jboolean>(fields.fixed_field_length_present),
            static_cast<jboolean>(fields.invocation_field_length_present),
            static_cast<jboolean>(fields.counter_length_present),
            static_cast<jboolean>(fields.initial_counter_value_present),
            static_cast<jboolean>(fields.salt_length_present),
            static_cast<jboolean>(fields.mask_generator_present),
            static_cast<jboolean>(fields.mask_generator_hashing_algorithm_present),
            static_cast<jboolean>(fields.p_source_present),
            static_cast<jboolean>(fields.trailer_field_present),
        };
        const std::array<jlong, kFieldCount> values = {
            static_cast<jlong>(fields.block_cipher_mode),
            static_cast<jlong>(fields.padding_method),
            static_cast<jlong>(fields.hashing_algorithm),
            static_cast<jlong>(fields.key_role_type),
            static_cast<jlong>(fields.digital_signature_algorithm),
            static_cast<jlong>(fields.cryptographic_algorithm),
            static_cast<jlong>(fields.random_iv),
            static_cast<jlong>(fields.iv_length),
            static_cast<jlong>(fields.tag_length),
            static_cast<jlong>(fields.fixed_field_length),
            static_cast<jlong>(fields.invocation_field_length),
            static_cast<jlong>(fields.counter_length),
            static_cast<jlong>(fields.initial_counter_value),
            static_cast<jlong>(fields.salt_length),
            static_cast<jlong>(fields.mask_generator),
            static_cast<jlong>(fields.mask_generator_hashing_algorithm),
            static_cast<jlong>(fields.p_source_length),
            static_cast<jlong>(fields.trailer_field),
        };
        env->SetBooleanArrayRegion(out_present, 0, kFieldCount, present.data());
        env->SetLongArrayRegion(out_values, 0, kFieldCount, values.data());
        if (env->ExceptionCheck()) return static_cast<jbyteArray>(nullptr);
        if (fields.p_source_present == 0) return static_cast<jbyteArray>(nullptr);
        if (fields.p_source_length > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jbyteArray>(nullptr);
        }
        const jsize source_length = static_cast<jsize>(fields.p_source_length);
        jbyteArray source = env->NewByteArray(source_length);
        if (source == nullptr || env->ExceptionCheck()) return static_cast<jbyteArray>(nullptr);
        if (source_length > 0) {
            env->SetByteArrayRegion(source, 0, source_length,
                    reinterpret_cast<const jbyte*>(fields.p_source));
            if (env->ExceptionCheck()) return static_cast<jbyteArray>(nullptr);
        }
        return source;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_authenticationCredentialCount(
        JNIEnv* env, jclass, jlong raw_authentication) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        const int32_t status = kmipkit_authentication_credential_count(
                from_java_handle<kmipkit_authentication_t>(raw_authentication), &count);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_authenticationCredentialAt(
        JNIEnv* env, jclass, jlong raw_authentication, jlong index) {
    return guarded<jlong>(env, 0, [&] {
        if (index < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_credential_view_t>(env, [&](auto output) {
            return kmipkit_authentication_credential_at(
                    from_java_handle<kmipkit_authentication_t>(raw_authentication),
                    static_cast<uint64_t>(index), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_authenticationTtlvView(
        JNIEnv* env, jclass, jlong raw_authentication) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_authentication_ttlv_view(
                    from_java_handle<kmipkit_authentication_t>(raw_authentication), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_authenticationIntoTtlv(
        JNIEnv* env, jclass, jlong raw_authentication, jlongArray out_structure) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_structure == nullptr || env->GetArrayLength(out_structure) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_ttlv_structure_t* structure = nullptr;
        const int32_t status = kmipkit_authentication_into_ttlv(
                from_java_handle<kmipkit_authentication_t>(raw_authentication), &structure);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_structure = reinterpret_cast<jlong>(structure);
        env->SetLongArrayRegion(out_structure, 0, 1, &raw_structure);
        if (env->ExceptionCheck()) {
            kmipkit_ttlv_structure_release(structure);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialViewType(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t raw = 0;
        const int32_t status = kmipkit_credential_view_type(
                from_java_handle<kmipkit_credential_view_t>(raw_credential), &raw);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(raw);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialViewTypeRaw(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t raw = 0;
        const int32_t status = kmipkit_credential_view_type_raw(
                from_java_handle<kmipkit_credential_view_t>(raw_credential), &raw);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(raw);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_credentialViewTtlvView(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_credential_view_ttlv_view(
                    from_java_handle<kmipkit_credential_view_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_attestationCredentialFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure, jlongArray out_credential) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_credential == nullptr || env->GetArrayLength(out_credential) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_attestation_credential_t* credential = nullptr;
        const int32_t status = kmipkit_attestation_credential_from_ttlv(
                from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), &credential);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_credential = reinterpret_cast<jlong>(credential);
        env->SetLongArrayRegion(out_credential, 0, 1, &raw_credential);
        if (env->ExceptionCheck()) {
            kmipkit_attestation_credential_release(credential);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_attestationCredentialTtlvView(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_attestation_credential_ttlv_view(
                    from_java_handle<kmipkit_attestation_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_attestationCredentialIntoTtlv(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_attestation_credential_into_ttlv(
                    from_java_handle<kmipkit_attestation_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_deviceCredentialFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure, jlongArray out_credential) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_credential == nullptr || env->GetArrayLength(out_credential) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_device_credential_t* credential = nullptr;
        const int32_t status = kmipkit_device_credential_from_ttlv(
                from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), &credential);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_credential = reinterpret_cast<jlong>(credential);
        env->SetLongArrayRegion(out_credential, 0, 1, &raw_credential);
        if (env->ExceptionCheck()) {
            kmipkit_device_credential_release(credential);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_deviceCredentialTtlvView(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_device_credential_ttlv_view(
                    from_java_handle<kmipkit_device_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_deviceCredentialIntoTtlv(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_device_credential_into_ttlv(
                    from_java_handle<kmipkit_device_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_oneTimePasswordCredentialFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure, jlongArray out_credential) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_credential == nullptr || env->GetArrayLength(out_credential) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_one_time_password_credential_t* credential = nullptr;
        const int32_t status = kmipkit_one_time_password_credential_from_ttlv(
                from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), &credential);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_credential = reinterpret_cast<jlong>(credential);
        env->SetLongArrayRegion(out_credential, 0, 1, &raw_credential);
        if (env->ExceptionCheck()) {
            kmipkit_one_time_password_credential_release(credential);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_oneTimePasswordCredentialTtlvView(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_one_time_password_credential_ttlv_view(
                    from_java_handle<kmipkit_one_time_password_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_oneTimePasswordCredentialIntoTtlv(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_one_time_password_credential_into_ttlv(
                    from_java_handle<kmipkit_one_time_password_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_usernameAndPasswordCredentialFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure, jlongArray out_credential) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_credential == nullptr || env->GetArrayLength(out_credential) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_username_and_password_credential_t* credential = nullptr;
        const int32_t status = kmipkit_username_and_password_credential_from_ttlv(
                from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), &credential);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_credential = reinterpret_cast<jlong>(credential);
        env->SetLongArrayRegion(out_credential, 0, 1, &raw_credential);
        if (env->ExceptionCheck()) {
            kmipkit_username_and_password_credential_release(credential);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_usernameAndPasswordCredentialTtlvView(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_username_and_password_credential_ttlv_view(
                    from_java_handle<kmipkit_username_and_password_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_usernameAndPasswordCredentialIntoTtlv(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_username_and_password_credential_into_ttlv(
                    from_java_handle<kmipkit_username_and_password_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_hashedPasswordCredentialFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure, jlongArray out_credential) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_credential == nullptr || env->GetArrayLength(out_credential) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_hashed_password_credential_t* credential = nullptr;
        const int32_t status = kmipkit_hashed_password_credential_from_ttlv(
                from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), &credential);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_credential = reinterpret_cast<jlong>(credential);
        env->SetLongArrayRegion(out_credential, 0, 1, &raw_credential);
        if (env->ExceptionCheck()) {
            kmipkit_hashed_password_credential_release(credential);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_hashedPasswordCredentialHashingAlgorithmRaw(
        JNIEnv* env, jclass, jlong raw_credential, jlongArray out_present_and_raw) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_present_and_raw == nullptr || env->GetArrayLength(out_present_and_raw) != 2) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        uint8_t present = 0;
        uint32_t algorithm = 0;
        const int32_t status = kmipkit_hashed_password_credential_hashing_algorithm_raw(
                from_java_handle<kmipkit_hashed_password_credential_t>(raw_credential),
                &present, &algorithm);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong result[] = {present, static_cast<jlong>(algorithm)};
        env->SetLongArrayRegion(out_present_and_raw, 0, 2, result);
        if (env->ExceptionCheck()) {
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_hashedPasswordCredentialEffectiveHashingAlgorithmRaw(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t algorithm = 0;
        const int32_t status = kmipkit_hashed_password_credential_effective_hashing_algorithm_raw(
                from_java_handle<kmipkit_hashed_password_credential_t>(raw_credential), &algorithm);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(algorithm);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_hashedPasswordCredentialTtlvView(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_hashed_password_credential_ttlv_view(
                    from_java_handle<kmipkit_hashed_password_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_hashedPasswordCredentialIntoTtlv(
        JNIEnv* env, jclass, jlong raw_credential) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_hashed_password_credential_into_ttlv(
                    from_java_handle<kmipkit_hashed_password_credential_t>(raw_credential), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_hashedPasswordTimestampSequenceNew(
        JNIEnv* env, jclass, jboolean has_last_timestamp, jlong last_timestamp,
        jlongArray out_sequence) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_sequence == nullptr || env->GetArrayLength(out_sequence) != 1) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        kmipkit_hashed_password_timestamp_sequence_t* sequence = nullptr;
        const int32_t status = kmipkit_hashed_password_timestamp_sequence_new(
                has_last_timestamp == JNI_TRUE ? 1 : 0,
                static_cast<int64_t>(last_timestamp), &sequence);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong raw_sequence = reinterpret_cast<jlong>(sequence);
        env->SetLongArrayRegion(out_sequence, 0, 1, &raw_sequence);
        if (env->ExceptionCheck()) {
            kmipkit_hashed_password_timestamp_sequence_release(sequence);
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_hashedPasswordTimestampSequenceRecord(
        JNIEnv* env, jclass, jlong raw_sequence, jlong timestamp) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        return static_cast<jint>(kmipkit_hashed_password_timestamp_sequence_record(
                from_java_handle<kmipkit_hashed_password_timestamp_sequence_t>(raw_sequence),
                static_cast<int64_t>(timestamp)));
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_hashedPasswordTimestampSequenceLastTimestamp(
        JNIEnv* env, jclass, jlong raw_sequence, jlongArray out_present_and_timestamp) {
    return guarded<jint>(env, KMIPKIT_ERROR_INTERNAL, [&] {
        if (out_present_and_timestamp == nullptr
                || env->GetArrayLength(out_present_and_timestamp) != 2) {
            throw_invalid_input(env);
            return static_cast<jint>(KMIPKIT_ERROR_INVALID_INPUT);
        }
        uint8_t present = 0;
        int64_t timestamp = 0;
        const int32_t status = kmipkit_hashed_password_timestamp_sequence_last_timestamp(
                from_java_handle<kmipkit_hashed_password_timestamp_sequence_t>(raw_sequence),
                &present, &timestamp);
        if (status != 0) {
            return static_cast<jint>(status);
        }
        const jlong result[] = {static_cast<jlong>(present), static_cast<jlong>(timestamp)};
        env->SetLongArrayRegion(out_present_and_timestamp, 0, 2, result);
        if (env->ExceptionCheck()) {
            return static_cast<jint>(KMIPKIT_ERROR_INTERNAL);
        }
        return static_cast<jint>(0);
    });
}

JNIEXPORT jstring JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionIdentityVendorIdentifier(
        JNIEnv* env, jclass, jlong identity) {
    return identity_text(env, identity, kmipkit_extension_identity_vendor_identifier);
}

JNIEXPORT jstring JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionIdentityName(
        JNIEnv* env, jclass, jlong identity) {
    return identity_text(env, identity, kmipkit_extension_identity_name);
}

JNIEXPORT jstring JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionIdentityVersion(
        JNIEnv* env, jclass, jlong identity) {
    return identity_text(env, identity, kmipkit_extension_identity_version);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemDiscoverVersions(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [](auto output) {
            return kmipkit_client_batch_item_discover_versions(output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemDiscoverVersionsWithVersions(
        JNIEnv* env, jclass, jintArray raw_majors, jintArray raw_minors) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_majors == nullptr || raw_minors == nullptr
                || env->GetArrayLength(raw_majors) != env->GetArrayLength(raw_minors)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_majors);
        std::vector<int32_t> majors(static_cast<size_t>(count));
        std::vector<int32_t> minors(static_cast<size_t>(count));
        if (count > 0) {
            env->GetIntArrayRegion(raw_majors, 0, count, reinterpret_cast<jint*>(majors.data()));
            env->GetIntArrayRegion(raw_minors, 0, count, reinterpret_cast<jint*>(minors.data()));
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_discover_versions_with_versions(
                    majors.empty() ? nullptr : majors.data(),
                    minors.empty() ? nullptr : minors.data(),
                    static_cast<uint64_t>(count), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemOperation(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t operation = 0;
        const int32_t status = kmipkit_client_batch_item_operation(
                from_java_handle<kmipkit_client_batch_item_t>(raw_item), &operation);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(operation);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemPing(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_client_batch_item_ping(&output);
        if (status != 0) {
            kmipkit_client_batch_item_release(output);
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_symmetricKeyBuilderCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_symmetric_key_builder_t>(env, [](auto out) {
            return kmipkit_symmetric_key_builder_create(out);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_symmetricKeyBuilderSetAlgorithm(
        JNIEnv* env, jclass, jlong raw_builder, jlong algorithm) {
    guarded<int>(env, 0, [&] {
        if (algorithm < 0 || static_cast<uint64_t>(algorithm) > UINT32_MAX) {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_symmetric_key_builder_set_algorithm(
                from_java_handle<kmipkit_symmetric_key_builder_t>(raw_builder),
                static_cast<uint32_t>(algorithm)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_symmetricKeyBuilderSetLength(
        JNIEnv* env, jclass, jlong raw_builder, jint length) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_symmetric_key_builder_set_length(
                from_java_handle<kmipkit_symmetric_key_builder_t>(raw_builder), length); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_symmetricKeyBuilderSetUsageMask(
        JNIEnv* env, jclass, jlong raw_builder, jint usage_mask) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_symmetric_key_builder_set_usage_mask(
                from_java_handle<kmipkit_symmetric_key_builder_t>(raw_builder), usage_mask); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_symmetricKeyBuilderSetName(
        JNIEnv* env, jclass, jlong raw_builder, jstring raw_name) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> name;
        if (!java_string_to_utf8(env, raw_name, name)) return 0;
        check_status(env, [&] { return kmipkit_symmetric_key_builder_set_name(
                from_java_handle<kmipkit_symmetric_key_builder_t>(raw_builder),
                name.data(), static_cast<uint64_t>(name.size())); });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_symmetricKeyBuilderBuildBatchItem(
        JNIEnv* env, jclass, jlong raw_builder) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_symmetric_key_builder_build_batch_item(
                from_java_handle<kmipkit_symmetric_key_builder_t>(raw_builder), &output);
        if (status != 0) {
            throw_client_operation_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env); // COVERAGE-EXCLUDE: Rust FFI success guarantees a non-null output.
            return static_cast<jlong>(0); // COVERAGE-EXCLUDE: Stops after the unreachable null-output guard above.
        }
        return to_java_handle(output);
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_symmetricKeyBuilderAddAttributeItem(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_item) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_symmetric_key_builder_add_attribute_item(
                from_java_handle<kmipkit_symmetric_key_builder_t>(raw_builder),
                from_java_handle<kmipkit_ttlv_item_t>(raw_item)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_symmetricKeyBuilderAddCataloguedAttribute(
        JNIEnv* env, jclass, jlong raw_builder, jint tag, jlong raw_value) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_symmetric_key_builder_add_catalogued_attribute(
                from_java_handle<kmipkit_symmetric_key_builder_t>(raw_builder),
                static_cast<uint32_t>(tag), from_java_handle<kmipkit_ttlv_value_t>(raw_value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_symmetricKeyBuilderAddVendorAttribute(
        JNIEnv* env, jclass, jlong raw_builder, jstring raw_vendor, jstring raw_name,
        jlong raw_value) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> vendor;
        std::vector<uint8_t> name;
        if (!java_string_to_utf8(env, raw_vendor, vendor)
                || !java_string_to_utf8(env, raw_name, name)) return 0;
        check_status(env, [&] { return kmipkit_symmetric_key_builder_add_vendor_attribute(
                from_java_handle<kmipkit_symmetric_key_builder_t>(raw_builder),
                vendor.data(), static_cast<uint64_t>(vendor.size()),
                name.data(), static_cast<uint64_t>(name.size()),
                from_java_handle<kmipkit_ttlv_item_t>(raw_value)); });
        return 0;
    });
}

using KeyPairBuilderItemSetter = int32_t (*)(
        kmipkit_create_key_pair_builder_t*, kmipkit_ttlv_item_t*);
using KeyPairBuilderCataloguedSetter = int32_t (*)(
        kmipkit_create_key_pair_builder_t*, uint32_t, kmipkit_ttlv_value_t*);
using KeyPairBuilderVendorSetter = int32_t (*)(
        kmipkit_create_key_pair_builder_t*, const uint8_t*, uint64_t,
        const uint8_t*, uint64_t, kmipkit_ttlv_item_t*);
using KeyPairBuilderNameSetter = int32_t (*)(
        kmipkit_create_key_pair_builder_t*, const uint8_t*, uint64_t);

static void add_key_pair_attribute_item(
        JNIEnv* env, jlong raw_builder, jlong raw_item, KeyPairBuilderItemSetter setter) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return setter(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder),
                from_java_handle<kmipkit_ttlv_item_t>(raw_item)); });
        return 0;
    });
}

static void add_key_pair_catalogued_attribute(
        JNIEnv* env, jlong raw_builder, jint tag, jlong raw_value,
        KeyPairBuilderCataloguedSetter setter) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return setter(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder),
                static_cast<uint32_t>(tag),
                from_java_handle<kmipkit_ttlv_value_t>(raw_value)); });
        return 0;
    });
}

static void add_key_pair_vendor_attribute(
        JNIEnv* env, jlong raw_builder, jstring raw_vendor, jstring raw_name,
        jlong raw_value, KeyPairBuilderVendorSetter setter) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> vendor;
        std::vector<uint8_t> name;
        if (!java_string_to_utf8(env, raw_vendor, vendor)
                || !java_string_to_utf8(env, raw_name, name)) return 0;
        check_status(env, [&] { return setter(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder),
                vendor.data(), static_cast<uint64_t>(vendor.size()),
                name.data(), static_cast<uint64_t>(name.size()),
                from_java_handle<kmipkit_ttlv_item_t>(raw_value)); });
        return 0;
    });
}

static void set_key_pair_name(
        JNIEnv* env, jlong raw_builder, jstring raw_name, KeyPairBuilderNameSetter setter) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> name;
        if (!java_string_to_utf8(env, raw_name, name)) return 0;
        check_status(env, [&] { return setter(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder),
                name.data(), static_cast<uint64_t>(name.size())); });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_kmip30OperationBuilderCreate(
        JNIEnv* env, jclass, jint operation, jlong raw_attributes, jint raw_identifier_kind,
        jbyteArray raw_identifier_text, jlong raw_identifier_number, jbyteArray raw_ciphertext) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> ciphertext;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper ciphertext_wiper(ciphertext);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        const bool needs_identifier = operation >= 2 && operation <= 5;
        if (needs_identifier
                && (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                        raw_identifier_number, &identifier, identifier_text, &identifier_present)
                    || !identifier_present)) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        if (!needs_identifier && (raw_identifier_kind != 0 || raw_identifier_text != nullptr
                || raw_identifier_number != 0 || raw_ciphertext != nullptr)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        bool ciphertext_present = false;
        if (operation == 3) {
            if (!read_optional_java_bytes(env, raw_ciphertext, ciphertext, &ciphertext_present)
                    || !ciphertext_present) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
        } else if (raw_ciphertext != nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const auto attributes = from_java_handle<kmipkit_attribute_set_t>(raw_attributes);
        const auto identifier_pointer = identifier_present ? &identifier : nullptr;
        const auto span = byte_span(ciphertext);
        const kmipkit_byte_span_v1_t* span_pointer = operation == 3 ? &span : nullptr;
        return return_handle<kmipkit_kmip30_operation_builder_t>(env, [&](auto output) {
            switch (operation) {
            case 0: return kmipkit_create_group_builder_create(attributes, output);
            case 1: return kmipkit_create_user_builder_create(attributes, output);
            case 2: return kmipkit_deactivate_builder_create(identifier_pointer, output);
            case 3: return kmipkit_decapsulate_builder_create(identifier_pointer, span_pointer, output);
            case 4: return kmipkit_encapsulate_builder_create(identifier_pointer, output);
            case 5: return kmipkit_obliterate_builder_create(identifier_pointer, output);
            default: return static_cast<int32_t>(KMIPKIT_ERROR_INVALID_INPUT);
            }
        });
    });
}


JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_kmip30CreateCredentialBuilderCreate(
        JNIEnv* env, jclass, jlong raw_attributes, jlong raw_object) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_kmip30_operation_builder_t>(env, [&](auto output) {
            return kmipkit_create_credential_builder_create(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes),
                    from_java_handle<kmipkit_create_credential_object_t>(raw_object), output);
        });
    });
}


JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_kmip30OperationBuilderSetAttributes(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_attributes) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_kmip30_operation_builder_set_attributes(
                from_java_handle<kmipkit_kmip30_operation_builder_t>(raw_builder),
                from_java_handle<kmipkit_attribute_set_t>(raw_attributes)); });
        return 0;
    });
}


JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_kmip30OperationBuilderSetCryptographicParameters(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_parameters) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_kmip30_operation_builder_set_cryptographic_parameters(
                from_java_handle<kmipkit_kmip30_operation_builder_t>(raw_builder),
                from_java_handle<kmipkit_cryptographic_parameters_t>(raw_parameters)); });
        return 0;
    });
}


JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_kmip30OperationBuilderSetDeactivationReason(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_reason) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_kmip30_operation_builder_set_deactivation_reason(
                from_java_handle<kmipkit_kmip30_operation_builder_t>(raw_builder),
                from_java_handle<kmipkit_ttlv_structure_t>(raw_reason)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_kmip30OperationBuilderSetDeactivationReasonTyped(
        JNIEnv* env, jclass, jlong raw_builder, jlong code, jbyteArray raw_message) {
    guarded<int>(env, 0, [&] {
        if (code < 0 || static_cast<uint64_t>(code) > std::numeric_limits<uint32_t>::max()) {
            throw_invalid_input(env);
            return 0;
        }
        std::vector<uint8_t> message;
        kmipkit::secure::VectorWiper message_wiper(message);
        bool has_message = false;
        if (raw_message != nullptr) {
            if (!read_bytes(env, raw_message, kMaximumTransportInputBytes, message)) {
                return 0;
            }
            has_message = true;
        }
        kmipkit_byte_span_v1_t span = byte_span(message);
        check_status(env, [&] {
            return kmipkit_kmip30_operation_builder_set_deactivation_reason_typed_v1(
                    from_java_handle<kmipkit_kmip30_operation_builder_t>(raw_builder),
                    static_cast<uint32_t>(code),
                    has_message ? &span : nullptr);
        });
        return 0;
    });
}


JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_kmip30OperationBuilderSetDeactivationDate(
        JNIEnv* env, jclass, jlong raw_builder, jlong unix_seconds) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_kmip30_operation_builder_set_deactivation_date(
                from_java_handle<kmipkit_kmip30_operation_builder_t>(raw_builder), unix_seconds); });
        return 0;
    });
}


JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_kmip30OperationBuilderSetAsynchronousIndicator(
        JNIEnv* env, jclass, jlong raw_builder, jlong value) {
    guarded<int>(env, 0, [&] {
        if (value < 0 || static_cast<uint64_t>(value) > std::numeric_limits<uint32_t>::max()) {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_kmip30_operation_builder_set_asynchronous_indicator(
                from_java_handle<kmipkit_kmip30_operation_builder_t>(raw_builder),
                static_cast<uint32_t>(value)); });
        return 0;
    });
}


JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_kmip30OperationBuilderValidate(
        JNIEnv* env, jclass, jlong raw_builder) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_kmip30_operation_builder_validate(
                from_java_handle<kmipkit_kmip30_operation_builder_t>(raw_builder)); });
        return 0;
    });
}


JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_kmip30OperationBuilderBuildBatchItem(
        JNIEnv* env, jclass, jlong raw_builder) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_kmip30_operation_builder_build_batch_item(
                from_java_handle<kmipkit_kmip30_operation_builder_t>(raw_builder), &output);
        if (status != 0) {
            throw_client_operation_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}


JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_createCredentialObjectCertificate(
        JNIEnv* env, jclass, jlong raw_certificate) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_create_credential_object_t>(env, [&](auto output) {
            return kmipkit_create_credential_object_certificate(
                    from_java_handle<kmipkit_ttlv_item_t>(raw_certificate), output);
        });
    });
}


JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_createCredentialObjectPassword(
        JNIEnv* env, jclass, jbyteArray raw_password, jbyteArray raw_salt, jboolean has_algorithm,
        jlong algorithm, jbyteArray raw_salted, jboolean has_iterations, jint iterations) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> password, salt, salted;
        kmipkit::secure::VectorWiper password_wiper(password);
        kmipkit::secure::VectorWiper salt_wiper(salt);
        kmipkit::secure::VectorWiper salted_wiper(salted);
        bool password_present = false, salt_present = false, salted_present = false;
        if (!read_optional_java_bytes(env, raw_password, password, &password_present)
                || !read_optional_java_bytes(env, raw_salt, salt, &salt_present)
                || !read_optional_java_bytes(env, raw_salted, salted, &salted_present)) {
            return static_cast<jlong>(0);
        }
        if (algorithm < 0 || static_cast<uint64_t>(algorithm) > UINT32_MAX
                || (has_algorithm != JNI_TRUE && has_algorithm != JNI_FALSE)
                || (has_iterations != JNI_TRUE && has_iterations != JNI_FALSE)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        auto password_span = byte_span(password);
        auto salt_span = byte_span(salt);
        auto salted_span = byte_span(salted);
        return return_handle<kmipkit_create_credential_object_t>(env, [&](auto output) {
            return kmipkit_create_credential_object_password(
                    password_present ? &password_span : nullptr,
                    salt_present ? &salt_span : nullptr, has_algorithm,
                    static_cast<uint32_t>(algorithm), salted_present ? &salted_span : nullptr,
                    has_iterations, iterations, output);
        });
    });
}


JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_createCredentialObjectDevice(
        JNIEnv* env, jclass, jbyteArray raw_serial, jbyteArray raw_identifier,
        jbyteArray raw_network, jbyteArray raw_machine, jbyteArray raw_media) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> values[5];
        kmipkit::secure::VectorWiper<std::allocator<uint8_t>> wipe_serial(values[0]);
        kmipkit::secure::VectorWiper<std::allocator<uint8_t>> wipe_identifier(values[1]);
        kmipkit::secure::VectorWiper<std::allocator<uint8_t>> wipe_network(values[2]);
        kmipkit::secure::VectorWiper<std::allocator<uint8_t>> wipe_machine(values[3]);
        kmipkit::secure::VectorWiper<std::allocator<uint8_t>> wipe_media(values[4]);
        jbyteArray inputs[5] = {raw_serial, raw_identifier, raw_network, raw_machine, raw_media};
        bool present[5]{};
        for (size_t index = 0; index < 5; ++index) {
            if (!read_optional_java_bytes(env, inputs[index], values[index], &present[index])) {
                return static_cast<jlong>(0);
            }
        }
        kmipkit_byte_span_v1_t spans[5]{};
        for (size_t index = 0; index < 5; ++index) spans[index] = byte_span(values[index]);
        return return_handle<kmipkit_create_credential_object_t>(env, [&](auto output) {
            return kmipkit_create_credential_object_device(
                    present[0] ? &spans[0] : nullptr, present[1] ? &spans[1] : nullptr,
                    present[2] ? &spans[2] : nullptr, present[3] ? &spans[3] : nullptr,
                    present[4] ? &spans[4] : nullptr, output);
        });
    });
}


JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_createCredentialObjectHashedPassword(
        JNIEnv* env, jclass, jboolean has_algorithm, jlong algorithm,
        jbyteArray raw_username_password, jbyteArray raw_password_username) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> username_password, password_username;
        kmipkit::secure::VectorWiper username_wiper(username_password);
        kmipkit::secure::VectorWiper password_wiper(password_username);
        bool username_present = false, password_present = false;
        if (!read_optional_java_bytes(env, raw_username_password, username_password, &username_present)
                || !read_optional_java_bytes(env, raw_password_username, password_username, &password_present)
                || !username_present || !password_present || algorithm < 0
                || static_cast<uint64_t>(algorithm) > UINT32_MAX) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        auto first = byte_span(username_password);
        auto second = byte_span(password_username);
        return return_handle<kmipkit_create_credential_object_t>(env, [&](auto output) {
            return kmipkit_create_credential_object_hashed_password(
                    has_algorithm, static_cast<uint32_t>(algorithm), &first, &second, output);
        });
    });
}


JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_createCredentialObjectOneTimePassword(
        JNIEnv* env, jclass, jlong algorithm, jboolean has_digest, jlong digest,
        jbyteArray raw_serial, jbyteArray raw_seed, jboolean has_interval, jlong interval,
        jboolean has_digits, jint digits) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> serial, seed;
        kmipkit::secure::VectorWiper serial_wiper(serial);
        kmipkit::secure::VectorWiper seed_wiper(seed);
        bool serial_present = false, seed_present = false;
        if (!read_optional_java_bytes(env, raw_serial, serial, &serial_present)
                || !read_optional_java_bytes(env, raw_seed, seed, &seed_present)
                || algorithm < 0 || static_cast<uint64_t>(algorithm) > UINT32_MAX
                || digest < 0 || static_cast<uint64_t>(digest) > UINT32_MAX
                || interval < 0 || static_cast<uint64_t>(interval) > UINT32_MAX) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        auto serial_span = byte_span(serial);
        auto seed_span = byte_span(seed);
        return return_handle<kmipkit_create_credential_object_t>(env, [&](auto output) {
            return kmipkit_create_credential_object_one_time_password(
                    static_cast<uint32_t>(algorithm), has_digest, static_cast<uint32_t>(digest),
                    serial_present ? &serial_span : nullptr, seed_present ? &seed_span : nullptr,
                    has_interval, static_cast<uint32_t>(interval), has_digits, digits, output);
        });
    });
}


JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseKmip30Identifier(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_kmip30_identifier(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) return static_cast<jobjectArray>(nullptr);
        jobjectArray value = present == 1 ? identifier_to_java(env, identifier, 1) : nullptr;
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(fields);
            if (value != nullptr) env->DeleteLocalRef(value);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, value});
        env->DeleteLocalRef(fields);
        if (value != nullptr) env->DeleteLocalRef(value);
        return result;
    });
}


JNIEXPORT jbyteArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseEncapsulateData(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jbyteArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_byte_span_v1_t data{};
        const int32_t status = kmipkit_client_batch_item_response_encapsulate_data(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), &present, &data);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jbyteArray>(nullptr);
        }
        return span_to_java_bytes(env, present, data);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createBuilderCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_create_builder_t>(env, [](auto out) {
            return kmipkit_create_builder_create(out);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createBuilderSetObjectType(
        JNIEnv* env, jclass, jlong raw_builder, jlong object_type) {
    guarded<int>(env, 0, [&] {
        if (object_type < 0 || static_cast<uint64_t>(object_type) > UINT32_MAX) {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_create_builder_set_object_type(
                from_java_handle<kmipkit_create_builder_t>(raw_builder),
                static_cast<uint32_t>(object_type)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createBuilderSetAttributes(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_attributes) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_create_builder_set_attributes(
                from_java_handle<kmipkit_create_builder_t>(raw_builder),
                from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createBuilderSetProtectionStorageMasks(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_masks) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_create_builder_set_protection_storage_masks(
                from_java_handle<kmipkit_create_builder_t>(raw_builder),
                from_java_handle<kmipkit_ttlv_structure_t>(raw_masks)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createBuilderSetAsynchronousIndicator(
        JNIEnv* env, jclass, jlong raw_builder, jlong value) {
    guarded<int>(env, 0, [&] {
        if (value < 0 || static_cast<uint64_t>(value) > UINT32_MAX) {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_create_builder_set_asynchronous_indicator(
                from_java_handle<kmipkit_create_builder_t>(raw_builder),
                static_cast<uint32_t>(value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createBuilderValidate(
        JNIEnv* env, jclass, jlong raw_builder) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_create_builder_validate(
                from_java_handle<kmipkit_create_builder_t>(raw_builder)); });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createBuilderBuildBatchItem(
        JNIEnv* env, jclass, jlong raw_builder) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_create_builder_build_batch_item(
                from_java_handle<kmipkit_create_builder_t>(raw_builder), &output);
        if (status != 0) {
            kmipkit_client_batch_item_release(output);
            throw_client_operation_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}


JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_create_key_pair_builder_t>(env, [](auto out) {
            return kmipkit_create_key_pair_builder_create(out);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderSetAlgorithm(
        JNIEnv* env, jclass, jlong raw_builder, jlong algorithm) {
    guarded<int>(env, 0, [&] {
        if (algorithm < 0 || static_cast<uint64_t>(algorithm) > UINT32_MAX) {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_create_key_pair_builder_set_algorithm(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder),
                static_cast<uint32_t>(algorithm)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderSetSeed(
        JNIEnv* env, jclass, jlong raw_builder, jbyteArray raw_seed) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> seed;
        kmipkit::secure::VectorWiper wipe(seed);
        if (!read_java_bytes(env, raw_seed, seed, false)) return 0;
        check_status(env, [&] { return kmipkit_create_key_pair_builder_set_seed_v1(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder), seed.data(), seed.size()); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderSetLength(
        JNIEnv* env, jclass, jlong raw_builder, jint length) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_create_key_pair_builder_set_length(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder), length); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderSetPrivateUsageMask(
        JNIEnv* env, jclass, jlong raw_builder, jint usage_mask) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_create_key_pair_builder_set_private_usage_mask(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder), usage_mask); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderSetPublicUsageMask(
        JNIEnv* env, jclass, jlong raw_builder, jint usage_mask) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_create_key_pair_builder_set_public_usage_mask(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder), usage_mask); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderSetPrivateName(
        JNIEnv* env, jclass, jlong raw_builder, jstring name) {
    set_key_pair_name(env, raw_builder, name, kmipkit_create_key_pair_builder_set_private_name);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderSetPublicName(
        JNIEnv* env, jclass, jlong raw_builder, jstring name) {
    set_key_pair_name(env, raw_builder, name, kmipkit_create_key_pair_builder_set_public_name);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderAddCommonAttributeItem(
        JNIEnv* env, jclass, jlong builder, jlong item) {
    add_key_pair_attribute_item(env, builder, item,
            kmipkit_create_key_pair_builder_add_common_attribute_item);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderAddPrivateAttributeItem(
        JNIEnv* env, jclass, jlong builder, jlong item) {
    add_key_pair_attribute_item(env, builder, item,
            kmipkit_create_key_pair_builder_add_private_attribute_item);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderAddPublicAttributeItem(
        JNIEnv* env, jclass, jlong builder, jlong item) {
    add_key_pair_attribute_item(env, builder, item,
            kmipkit_create_key_pair_builder_add_public_attribute_item);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderAddCommonCataloguedAttribute(
        JNIEnv* env, jclass, jlong builder, jint tag, jlong value) {
    add_key_pair_catalogued_attribute(env, builder, tag, value,
            kmipkit_create_key_pair_builder_add_common_catalogued_attribute);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderAddPrivateCataloguedAttribute(
        JNIEnv* env, jclass, jlong builder, jint tag, jlong value) {
    add_key_pair_catalogued_attribute(env, builder, tag, value,
            kmipkit_create_key_pair_builder_add_private_catalogued_attribute);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderAddPublicCataloguedAttribute(
        JNIEnv* env, jclass, jlong builder, jint tag, jlong value) {
    add_key_pair_catalogued_attribute(env, builder, tag, value,
            kmipkit_create_key_pair_builder_add_public_catalogued_attribute);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderAddCommonVendorAttribute(
        JNIEnv* env, jclass, jlong builder, jstring vendor, jstring name, jlong value) {
    add_key_pair_vendor_attribute(env, builder, vendor, name, value,
            kmipkit_create_key_pair_builder_add_common_vendor_attribute);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderAddPrivateVendorAttribute(
        JNIEnv* env, jclass, jlong builder, jstring vendor, jstring name, jlong value) {
    add_key_pair_vendor_attribute(env, builder, vendor, name, value,
            kmipkit_create_key_pair_builder_add_private_vendor_attribute);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderAddPublicVendorAttribute(
        JNIEnv* env, jclass, jlong builder, jstring vendor, jstring name, jlong value) {
    add_key_pair_vendor_attribute(env, builder, vendor, name, value,
            kmipkit_create_key_pair_builder_add_public_vendor_attribute);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderSetCommonProtectionStorageMasks(
        JNIEnv* env, jclass, jlong builder, jlong masks) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_create_key_pair_builder_set_common_protection_storage_masks(
                from_java_handle<kmipkit_create_key_pair_builder_t>(builder),
                from_java_handle<kmipkit_ttlv_structure_t>(masks)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderSetPrivateProtectionStorageMasks(
        JNIEnv* env, jclass, jlong builder, jlong masks) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_create_key_pair_builder_set_private_protection_storage_masks(
                from_java_handle<kmipkit_create_key_pair_builder_t>(builder),
                from_java_handle<kmipkit_ttlv_structure_t>(masks)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderSetPublicProtectionStorageMasks(
        JNIEnv* env, jclass, jlong builder, jlong masks) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_create_key_pair_builder_set_public_protection_storage_masks(
                from_java_handle<kmipkit_create_key_pair_builder_t>(builder),
                from_java_handle<kmipkit_ttlv_structure_t>(masks)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderValidate(
        JNIEnv* env, jclass, jlong raw_builder) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_create_key_pair_builder_validate(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder)); });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_createKeyPairBuilderBuildBatchItem(
        JNIEnv* env, jclass, jlong raw_builder) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_create_key_pair_builder_build_batch_item(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_builder), &output);
        if (status != 0) {
            kmipkit_client_batch_item_release(output);
            throw_client_operation_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_setAttributeBuilderCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_set_attribute_builder_t>(env, [](auto out) {
            return kmipkit_set_attribute_builder_create(out);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_setAttributeBuilderSetUniqueIdentifier(
        JNIEnv* env, jclass, jlong raw_builder, jstring raw_identifier) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> identifier;
        if (!java_string_to_utf8(env, raw_identifier, identifier)) return 0;
        check_status(env, [&] { return kmipkit_set_attribute_builder_set_unique_identifier(
                from_java_handle<kmipkit_set_attribute_builder_t>(raw_builder),
                identifier.data(), static_cast<uint64_t>(identifier.size())); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_setAttributeBuilderSetUniqueIdentifierV1(
        JNIEnv* env, jclass, jlong raw_builder, jint raw_kind, jbyteArray raw_text, jlong raw_number) {
    guarded<int>(env, 0, [&] {
        kmipkit_unique_identifier_v1_t uid{};
        std::vector<uint8_t> text;
        bool present = false;
        if (!read_optional_identifier(env, raw_kind, raw_text, raw_number, &uid, text, &present)
                || !present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_set_attribute_builder_set_unique_identifier_v1(
                from_java_handle<kmipkit_set_attribute_builder_t>(raw_builder), &uid); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_setAttributeBuilderAddAttributeItem(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_item) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_set_attribute_builder_add_attribute_item(
                from_java_handle<kmipkit_set_attribute_builder_t>(raw_builder),
                from_java_handle<kmipkit_ttlv_item_t>(raw_item)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_setAttributeBuilderAddCataloguedAttribute(
        JNIEnv* env, jclass, jlong raw_builder, jint tag, jlong raw_value) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_set_attribute_builder_add_catalogued_attribute(
                from_java_handle<kmipkit_set_attribute_builder_t>(raw_builder),
                static_cast<uint32_t>(tag), from_java_handle<kmipkit_ttlv_value_t>(raw_value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_setAttributeBuilderAddVendorAttribute(
        JNIEnv* env, jclass, jlong raw_builder, jstring raw_vendor, jstring raw_name, jlong raw_value) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> vendor;
        std::vector<uint8_t> name;
        if (!java_string_to_utf8(env, raw_vendor, vendor)
                || !java_string_to_utf8(env, raw_name, name)) return 0;
        check_status(env, [&] { return kmipkit_set_attribute_builder_add_vendor_attribute(
                from_java_handle<kmipkit_set_attribute_builder_t>(raw_builder),
                vendor.data(), static_cast<uint64_t>(vendor.size()),
                name.data(), static_cast<uint64_t>(name.size()),
                from_java_handle<kmipkit_ttlv_item_t>(raw_value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_setAttributeBuilderSetAsynchronousIndicator(
        JNIEnv* env, jclass, jlong raw_builder, jlong value) {
    guarded<int>(env, 0, [&] {
        if (value < 0 || static_cast<uint64_t>(value) > UINT32_MAX) {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_set_attribute_builder_set_asynchronous_indicator(
                from_java_handle<kmipkit_set_attribute_builder_t>(raw_builder),
                static_cast<uint32_t>(value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_setAttributeBuilderValidate(
        JNIEnv* env, jclass, jlong raw_builder) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_set_attribute_builder_validate(
                from_java_handle<kmipkit_set_attribute_builder_t>(raw_builder)); });
        return 0;
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_setAttributeBuilderBuildRequest(
        JNIEnv* env, jclass, jlong raw_builder, jobject identifier) {
    return guarded<jobject>(env, nullptr, [&] {
        kmipkit_set_attribute_request_t* output = nullptr;
        const int32_t status = kmipkit_set_attribute_builder_build_request(
                from_java_handle<kmipkit_set_attribute_builder_t>(raw_builder), &output);
        if (status != 0) {
            kmipkit_set_attribute_request_release(output);
            throw_client_operation_status(env, status);
            return static_cast<jobject>(nullptr);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jobject>(nullptr);
        }
        jclass request_class = env->FindClass("org/kmipkit/extensions/SetAttributeRequest");
        if (request_class == nullptr) {
            kmipkit_set_attribute_request_release(output);
            return static_cast<jobject>(nullptr);
        }
        jmethodID constructor = env->GetMethodID(
                request_class, "<init>",
                "(JLorg/kmipkit/extensions/UniqueIdentifier;)V");
        if (constructor == nullptr) {
            kmipkit_set_attribute_request_release(output);
            env->DeleteLocalRef(request_class);
            return static_cast<jobject>(nullptr);
        }
        jobject request = env->NewObject(
                request_class, constructor, to_java_handle(output), identifier);
        env->DeleteLocalRef(request_class);
        if (request == nullptr || env->ExceptionCheck()) {
            kmipkit_set_attribute_request_release(output);
            return static_cast<jobject>(nullptr);
        }
        return request;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_setAttributeBuilderBuildBatchItem(
        JNIEnv* env, jclass, jlong raw_builder) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_set_attribute_builder_build_batch_item(
                from_java_handle<kmipkit_set_attribute_builder_t>(raw_builder), &output);
        if (status != 0) {
            kmipkit_client_batch_item_release(output);
            throw_client_operation_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_addAttributeBuilderCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_add_attribute_builder_t>(env, [](auto out) {
            return kmipkit_add_attribute_builder_create(out);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_addAttributeBuilderSetUniqueIdentifier(
        JNIEnv* env, jclass, jlong raw_builder, jstring raw_identifier) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> identifier;
        if (!java_string_to_utf8(env, raw_identifier, identifier)) return 0;
        check_status(env, [&] { return kmipkit_add_attribute_builder_set_unique_identifier(
                from_java_handle<kmipkit_add_attribute_builder_t>(raw_builder),
                identifier.data(), static_cast<uint64_t>(identifier.size())); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_addAttributeBuilderSetUniqueIdentifierV1(
        JNIEnv* env, jclass, jlong raw_builder, jint raw_kind, jbyteArray raw_text, jlong raw_number) {
    guarded<int>(env, 0, [&] {
        kmipkit_unique_identifier_v1_t uid{};
        std::vector<uint8_t> text;
        bool present = false;
        if (!read_optional_identifier(env, raw_kind, raw_text, raw_number, &uid, text, &present)
                || !present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_add_attribute_builder_set_unique_identifier_v1(
                from_java_handle<kmipkit_add_attribute_builder_t>(raw_builder), &uid); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_addAttributeBuilderAddAttributeItem(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_item) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_add_attribute_builder_add_attribute_item(
                from_java_handle<kmipkit_add_attribute_builder_t>(raw_builder),
                from_java_handle<kmipkit_ttlv_item_t>(raw_item)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_addAttributeBuilderAddCataloguedAttribute(
        JNIEnv* env, jclass, jlong raw_builder, jint tag, jlong raw_value) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_add_attribute_builder_add_catalogued_attribute(
                from_java_handle<kmipkit_add_attribute_builder_t>(raw_builder),
                static_cast<uint32_t>(tag), from_java_handle<kmipkit_ttlv_value_t>(raw_value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_addAttributeBuilderAddVendorAttribute(
        JNIEnv* env, jclass, jlong raw_builder, jstring raw_vendor, jstring raw_name, jlong raw_value) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> vendor;
        std::vector<uint8_t> name;
        if (!java_string_to_utf8(env, raw_vendor, vendor)
                || !java_string_to_utf8(env, raw_name, name)) return 0;
        check_status(env, [&] { return kmipkit_add_attribute_builder_add_vendor_attribute(
                from_java_handle<kmipkit_add_attribute_builder_t>(raw_builder),
                vendor.data(), static_cast<uint64_t>(vendor.size()),
                name.data(), static_cast<uint64_t>(name.size()),
                from_java_handle<kmipkit_ttlv_item_t>(raw_value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_addAttributeBuilderSetAsynchronousIndicator(
        JNIEnv* env, jclass, jlong raw_builder, jlong value) {
    guarded<int>(env, 0, [&] {
        if (value < 0 || static_cast<uint64_t>(value) > UINT32_MAX) {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_add_attribute_builder_set_asynchronous_indicator(
                from_java_handle<kmipkit_add_attribute_builder_t>(raw_builder),
                static_cast<uint32_t>(value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_addAttributeBuilderValidate(
        JNIEnv* env, jclass, jlong raw_builder) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_add_attribute_builder_validate(
                from_java_handle<kmipkit_add_attribute_builder_t>(raw_builder)); });
        return 0;
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_addAttributeBuilderBuildRequest(
        JNIEnv* env, jclass, jlong raw_builder, jobject identifier) {
    return guarded<jobject>(env, nullptr, [&] {
        kmipkit_add_attribute_request_t* output = nullptr;
        const int32_t status = kmipkit_add_attribute_builder_build_request(
                from_java_handle<kmipkit_add_attribute_builder_t>(raw_builder), &output);
        if (status != 0) {
            kmipkit_add_attribute_request_release(output);
            throw_client_operation_status(env, status);
            return static_cast<jobject>(nullptr);
        }
        if (output == nullptr) {
            throw_invalid_input(env); // COVERAGE-EXCLUDE: The FFI forbids success with a null request handle.
            return static_cast<jobject>(nullptr); // COVERAGE-EXCLUDE: Stops after the unreachable null-output guard above.
        }
        jclass request_class = env->FindClass("org/kmipkit/extensions/AddAttributeRequest");
        if (request_class == nullptr) {
            kmipkit_add_attribute_request_release(output); // COVERAGE-EXCLUDE: The installed package guarantees this class and JNI lookup has no deterministic test hook.
            return static_cast<jobject>(nullptr); // COVERAGE-EXCLUDE: Class lookup failure has no deterministic test hook.
        }
        jmethodID constructor = env->GetMethodID(
                request_class, "<init>",
                "(JLorg/kmipkit/extensions/UniqueIdentifier;)V");
        if (constructor == nullptr) {
            kmipkit_add_attribute_request_release(output); // COVERAGE-EXCLUDE: The installed API guarantees this constructor and JNI lookup has no deterministic test hook.
            env->DeleteLocalRef(request_class); // COVERAGE-EXCLUDE: Constructor lookup failure has no deterministic test hook.
            return static_cast<jobject>(nullptr); // COVERAGE-EXCLUDE: Constructor lookup failure has no deterministic test hook.
        }
        jobject request = env->NewObject(
                request_class, constructor, to_java_handle(output), identifier);
        env->DeleteLocalRef(request_class);
        if (request == nullptr || env->ExceptionCheck()) {
            kmipkit_add_attribute_request_release(output); // COVERAGE-EXCLUDE: NewObject failure is controlled by VM allocation or class initialization and has no safe injection hook.
            return static_cast<jobject>(nullptr); // COVERAGE-EXCLUDE: NewObject failure has no safe deterministic injection hook.
        }
        return request;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_addAttributeBuilderBuildBatchItem(
        JNIEnv* env, jclass, jlong raw_builder) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_add_attribute_builder_build_batch_item(
                from_java_handle<kmipkit_add_attribute_builder_t>(raw_builder), &output);
        if (status != 0) {
            kmipkit_client_batch_item_release(output);
            throw_client_operation_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env); // COVERAGE-EXCLUDE: The FFI forbids success with a null batch-item handle.
            return static_cast<jlong>(0); // COVERAGE-EXCLUDE: Stops after the unreachable null-output guard above.
        }
        return to_java_handle(output);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_delete_attribute_builder_t>(env, [](auto out) {
            return kmipkit_delete_attribute_builder_create(out);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderSetUniqueIdentifier(
        JNIEnv* env, jclass, jlong raw_builder, jstring raw_identifier) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> identifier;
        if (!java_string_to_utf8(env, raw_identifier, identifier)) return 0;
        check_status(env, [&] { return kmipkit_delete_attribute_builder_set_unique_identifier(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_builder),
                identifier.data(), static_cast<uint64_t>(identifier.size())); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderSetUniqueIdentifierV1(
        JNIEnv* env, jclass, jlong raw_builder, jint raw_kind, jbyteArray raw_text, jlong raw_number) {
    guarded<int>(env, 0, [&] {
        kmipkit_unique_identifier_v1_t uid{};
        std::vector<uint8_t> text;
        bool present = false;
        if (!read_optional_identifier(env, raw_kind, raw_text, raw_number, &uid, text, &present)
                || !present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_delete_attribute_builder_set_unique_identifier_v1(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_builder), &uid); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderSetCurrentAttributeItem(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_item) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_delete_attribute_builder_set_current_attribute_item(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_builder),
                from_java_handle<kmipkit_ttlv_item_t>(raw_item)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderSetCataloguedAttribute(
        JNIEnv* env, jclass, jlong raw_builder, jint tag, jlong raw_value) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_delete_attribute_builder_set_catalogued_attribute(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_builder),
                static_cast<uint32_t>(tag), from_java_handle<kmipkit_ttlv_value_t>(raw_value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderSetVendorAttribute(
        JNIEnv* env, jclass, jlong raw_builder, jstring raw_vendor, jstring raw_name, jlong raw_value) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> vendor;
        std::vector<uint8_t> name;
        if (!java_string_to_utf8(env, raw_vendor, vendor)
                || !java_string_to_utf8(env, raw_name, name)) return 0;
        check_status(env, [&] { return kmipkit_delete_attribute_builder_set_vendor_attribute(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_builder),
                vendor.data(), static_cast<uint64_t>(vendor.size()),
                name.data(), static_cast<uint64_t>(name.size()),
                from_java_handle<kmipkit_ttlv_item_t>(raw_value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderSetAttributeReference(
        JNIEnv* env, jclass, jlong raw_builder, jint raw_kind, jlong raw_tag,
        jbyteArray raw_vendor, jbyteArray raw_name) {
    guarded<int>(env, 0, [&] {
        if (raw_tag < 0 || static_cast<uint64_t>(raw_tag) > UINT32_MAX) {
            throw_invalid_input(env);
            return 0;
        }
        std::vector<uint8_t> vendor;
        std::vector<uint8_t> name;
        kmipkit_attribute_reference_v1_t reference{};
        reference.struct_size = static_cast<uint32_t>(sizeof(reference));
        reference.abi_version = 1;
        if (raw_kind == static_cast<jint>(KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG)) {
            if (raw_vendor != nullptr || raw_name != nullptr) {
                throw_invalid_input(env);
                return 0;
            }
            reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG;
            reference.tag_value = static_cast<uint32_t>(raw_tag);
        } else if (raw_kind == static_cast<jint>(KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME)) {
            if (raw_tag != 0 || raw_vendor == nullptr || raw_name == nullptr
                    || !read_java_bytes(env, raw_vendor, vendor, false)
                    || !read_java_bytes(env, raw_name, name, false)) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return 0;
            }
            reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME;
            reference.vendor_identification_data = vendor.empty() ? nullptr : vendor.data();
            reference.vendor_identification_length = static_cast<uint64_t>(vendor.size());
            reference.attribute_name_data = name.empty() ? nullptr : name.data();
            reference.attribute_name_length = static_cast<uint64_t>(name.size());
        } else {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_delete_attribute_builder_set_attribute_reference(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_builder), &reference); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderSetAsynchronousIndicator(
        JNIEnv* env, jclass, jlong raw_builder, jlong value) {
    guarded<int>(env, 0, [&] {
        if (value < 0 || static_cast<uint64_t>(value) > UINT32_MAX) {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_delete_attribute_builder_set_asynchronous_indicator(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_builder),
                static_cast<uint32_t>(value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderValidate(
        JNIEnv* env, jclass, jlong raw_builder) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_delete_attribute_builder_validate(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_builder)); });
        return 0;
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderBuildRequest(
        JNIEnv* env, jclass, jlong raw_builder, jobject identifier, jobject reference) {
    return guarded<jobject>(env, nullptr, [&] {
        kmipkit_delete_attribute_request_t* output = nullptr;
        const int32_t status = kmipkit_delete_attribute_builder_build_request(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_builder), &output);
        if (status != 0) {
            kmipkit_delete_attribute_request_release(output);
            throw_client_operation_status(env, status);
            return static_cast<jobject>(nullptr);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jobject>(nullptr);
        }
        jclass request_class = env->FindClass("org/kmipkit/extensions/DeleteAttributeRequest");
        if (request_class == nullptr) {
            kmipkit_delete_attribute_request_release(output);
            return static_cast<jobject>(nullptr);
        }
        jmethodID constructor = env->GetMethodID(
                request_class, "<init>",
                "(JLorg/kmipkit/extensions/UniqueIdentifier;Lorg/kmipkit/extensions/AttributeReference;)V");
        if (constructor == nullptr) {
            kmipkit_delete_attribute_request_release(output);
            env->DeleteLocalRef(request_class);
            return static_cast<jobject>(nullptr);
        }
        jobject request = env->NewObject(
                request_class, constructor, to_java_handle(output), identifier, reference);
        env->DeleteLocalRef(request_class);
        if (request == nullptr || env->ExceptionCheck()) {
            kmipkit_delete_attribute_request_release(output);
            return static_cast<jobject>(nullptr);
        }
        return request;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_deleteAttributeBuilderBuildBatchItem(
        JNIEnv* env, jclass, jlong raw_builder) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_delete_attribute_builder_build_batch_item(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_builder), &output);
        if (status != 0) {
            kmipkit_client_batch_item_release(output);
            throw_client_operation_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_symmetricKeyBuilderInsertAttributeItem(
        JNIEnv* env, jclass, jlong raw_builder, jint index, jlong raw_item) {
    guarded<int>(env, 0, [&] {
        if (index < 0) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_symmetric_key_builder_insert_attribute_item(
                from_java_handle<kmipkit_symmetric_key_builder_t>(raw_builder),
                static_cast<uint64_t>(index),
                from_java_handle<kmipkit_ttlv_item_t>(raw_item));
        if (status != 0) throw_client_operation_status(env, status);
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_cryptoOperationBuilderCreate(
        JNIEnv* env, jclass, jint operation) {
    return guarded<jlong>(env, 0, [&] {
        if (operation < 0 || operation > 6) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_crypto_operation_builder_t>(env, [&](auto output) {
            switch (operation) {
                case 0: return kmipkit_encrypt_builder_create(output);
                case 1: return kmipkit_decrypt_builder_create(output);
                case 2: return kmipkit_sign_builder_create(output);
                case 3: return kmipkit_signature_verify_builder_create(output);
                case 4: return kmipkit_mac_builder_create(output);
                case 5: return kmipkit_mac_verify_builder_create(output);
                case 6: return kmipkit_hash_builder_create(output);
                default: return static_cast<int32_t>(KMIPKIT_ERROR_INVALID_INPUT);
            }
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_cryptoOperationBuilderSetUniqueIdentifier(
        JNIEnv* env, jclass, jlong raw_builder, jint kind, jbyteArray raw_text, jlong number) {
    guarded<int>(env, 0, [&] {
        kmipkit_unique_identifier_v1_t identifier{};
        std::vector<uint8_t> text;
        kmipkit::secure::VectorWiper text_wiper(text);
        bool present = false;
        if (!read_optional_identifier(env, kind, raw_text, number,
                    &identifier, text, &present) || !present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] { return kmipkit_crypto_operation_builder_set_unique_identifier(
                from_java_handle<kmipkit_crypto_operation_builder_t>(raw_builder), &identifier); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_cryptoOperationBuilderSetBytes(
        JNIEnv* env, jclass, jlong raw_builder, jint field, jbyteArray raw_value) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> value;
        kmipkit::secure::VectorWiper value_wiper(value);
        bool present = false;
        if (!read_optional_java_bytes(env, raw_value, value, &present) || !present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return 0;
        }
        const auto builder = from_java_handle<kmipkit_crypto_operation_builder_t>(raw_builder);
        const kmipkit_byte_span_v1_t span = byte_span(value);
        check_status(env, [&] {
            switch (field) {
                case 0: return kmipkit_crypto_operation_builder_set_data(builder, &span);
                case 1: return kmipkit_crypto_operation_builder_set_iv_counter_nonce(builder, &span);
                case 2: return kmipkit_crypto_operation_builder_set_authenticated_encryption_additional_data(builder, &span);
                case 3: return kmipkit_crypto_operation_builder_set_authenticated_encryption_tag(builder, &span);
                case 4: return kmipkit_crypto_operation_builder_set_digested_data(builder, &span);
                case 5: return kmipkit_crypto_operation_builder_set_signature_data(builder, &span);
                case 6: return kmipkit_crypto_operation_builder_set_mac_data(builder, &span);
                case 7: return kmipkit_crypto_operation_builder_set_correlation_value(builder, &span);
                case 8: return kmipkit_crypto_operation_builder_set_context_string(builder, &span);
                case 9: return kmipkit_crypto_operation_builder_set_random(builder, &span);
                default:
                    throw_invalid_input(env);
                    return static_cast<int32_t>(KMIPKIT_ERROR_INVALID_INPUT);
            }
        });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_cryptoOperationBuilderSetDataValue(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_value) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_crypto_operation_builder_set_data_value(
                from_java_handle<kmipkit_crypto_operation_builder_t>(raw_builder),
                from_java_handle<kmipkit_ttlv_value_t>(raw_value)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_cryptoOperationBuilderSetCryptographicParameters(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_parameters) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_crypto_operation_builder_set_cryptographic_parameters(
                from_java_handle<kmipkit_crypto_operation_builder_t>(raw_builder),
                from_java_handle<kmipkit_cryptographic_parameters_t>(raw_parameters)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_cryptoOperationBuilderSetCryptographicParametersStructure(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_parameters) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] { return kmipkit_crypto_operation_builder_set_cryptographic_parameters_structure(
                from_java_handle<kmipkit_crypto_operation_builder_t>(raw_builder),
                from_java_handle<kmipkit_ttlv_structure_t>(raw_parameters)); });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_cryptoOperationBuilderSetIndicator(
        JNIEnv* env, jclass, jlong raw_builder, jint indicator, jboolean value) {
    guarded<int>(env, 0, [&] {
        const uint8_t encoded = value == JNI_TRUE ? 2 : 1;
        check_status(env, [&] {
            if (indicator == 0) {
                return kmipkit_crypto_operation_builder_set_init_indicator(
                        from_java_handle<kmipkit_crypto_operation_builder_t>(raw_builder), encoded);
            }
            if (indicator == 1) {
                return kmipkit_crypto_operation_builder_set_final_indicator(
                        from_java_handle<kmipkit_crypto_operation_builder_t>(raw_builder), encoded);
            }
            if (indicator == 2) {
                return kmipkit_crypto_operation_builder_set_deterministic(
                        from_java_handle<kmipkit_crypto_operation_builder_t>(raw_builder), encoded);
            }
            if (indicator == 3) {
                return kmipkit_crypto_operation_builder_set_external_mu(
                        from_java_handle<kmipkit_crypto_operation_builder_t>(raw_builder), encoded);
            }
            throw_invalid_input(env);
            return static_cast<int32_t>(KMIPKIT_ERROR_INVALID_INPUT);
        });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_cryptoOperationBuilderBuildBatchItem(
        JNIEnv* env, jclass, jlong raw_builder) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_crypto_operation_builder_build_batch_item(
                    from_java_handle<kmipkit_crypto_operation_builder_t>(raw_builder), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemLogout(
        JNIEnv* env, jclass, jlong raw_ticket) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_logout(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_ticket), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemPkcs11(
        JNIEnv* env, jclass, jlong raw_function, jlong raw_interface,
        jbyteArray raw_correlation_value, jlong raw_input_parameters) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> correlation_value;
        kmipkit::secure::VectorWiper correlation_value_wiper(correlation_value);
        bool correlation_present = false;
        if (!read_optional_java_bytes(
                    env, raw_correlation_value, correlation_value, &correlation_present)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation_value);
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_client_batch_item_pkcs11(
                from_java_handle<kmipkit_ttlv_structure_t>(raw_function),
                from_java_handle<kmipkit_ttlv_structure_t>(raw_interface),
                correlation_pointer,
                from_java_handle<kmipkit_ttlv_structure_t>(raw_input_parameters), &output);
        if (status != 0) {
            kmipkit_client_batch_item_release(output);
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemPkcs11WithExtensions(
        JNIEnv* env, jclass, jlong raw_function, jlong raw_interface,
        jbyteArray raw_correlation_value, jlong raw_input_parameters,
        jlongArray raw_payload_extensions) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_payload_extensions == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> correlation_value;
        kmipkit::secure::VectorWiper correlation_value_wiper(correlation_value);
        bool correlation_present = false;
        if (!read_optional_java_bytes(
                    env, raw_correlation_value, correlation_value, &correlation_present)) {
            return static_cast<jlong>(0);
        }
        std::vector<kmipkit_ttlv_item_t*> payload_extensions;
        if (!read_handle_array(env, raw_payload_extensions, payload_extensions)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation_value);
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_pkcs11_with_extensions_v1(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_function),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_interface),
                    correlation_pointer,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_input_parameters),
                    payload_extensions.empty() ? nullptr : payload_extensions.data(),
                    static_cast<uint64_t>(payload_extensions.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemQuery(
        JNIEnv* env, jclass, jintArray raw_functions, jobjectArray raw_object_groups) {
    return guarded<jlong>(env, 0, [&] {
        if (!preflight_query_inputs(env, raw_functions, raw_object_groups,
                16 * 1024 * 1024, 64, 100000)) return static_cast<jlong>(0);
        const jsize function_count = env->GetArrayLength(raw_functions);
        std::vector<jint> raw_function_values(static_cast<size_t>(function_count));
        env->GetIntArrayRegion(raw_functions, 0, function_count, raw_function_values.data());
        if (env->ExceptionCheck()) return static_cast<jlong>(0);
        std::vector<uint32_t> functions;
        functions.reserve(raw_function_values.size());
        for (jint value : raw_function_values) {
            functions.push_back(static_cast<uint32_t>(value));
        }

        const uint8_t has_object_groups = raw_object_groups == nullptr ? 0 : 1;
        std::vector<std::vector<uint8_t>> group_bytes;
        std::vector<kmipkit_byte_span_v1_t> group_spans;
        if (raw_object_groups != nullptr) {
            const jsize group_count = env->GetArrayLength(raw_object_groups);
            group_bytes.reserve(static_cast<size_t>(group_count));
            group_spans.reserve(static_cast<size_t>(group_count));
            for (jsize index = 0; index < group_count; ++index) {
                jobject raw_group = env->GetObjectArrayElement(raw_object_groups, index);
                std::vector<uint8_t> bytes;
                const bool copied = read_bytes(
                        env, reinterpret_cast<jbyteArray>(raw_group),
                        static_cast<uint64_t>(std::numeric_limits<jsize>::max()), bytes);
                env->DeleteLocalRef(raw_group);
                if (!copied) return static_cast<jlong>(0);
                group_bytes.push_back(std::move(bytes));
            }
            for (const auto& bytes : group_bytes) group_spans.push_back(byte_span(bytes));
        }

        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_client_batch_item_query(
                functions.data(), static_cast<uint64_t>(functions.size()), has_object_groups,
                group_spans.empty() ? nullptr : group_spans.data(),
                static_cast<uint64_t>(group_spans.size()), &output);
        if (status != 0) {
            kmipkit_client_batch_item_release(output);
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemQueryWithLimits(
        JNIEnv* env, jclass, jintArray raw_functions, jobjectArray raw_object_groups,
        jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        if (!preflight_query_inputs(env, raw_functions, raw_object_groups,
                limits.max_message_bytes(), limits.max_structure_depth(), limits.max_elements())) {
            return static_cast<jlong>(0);
        }
        const jsize function_count = env->GetArrayLength(raw_functions);
        const jsize group_count = raw_object_groups == nullptr
                ? 0 : env->GetArrayLength(raw_object_groups);

        std::vector<jint> raw_function_values(static_cast<size_t>(function_count));
        env->GetIntArrayRegion(raw_functions, 0, function_count, raw_function_values.data());
        if (env->ExceptionCheck()) return static_cast<jlong>(0);
        std::vector<uint32_t> functions;
        functions.reserve(raw_function_values.size());
        for (jint value : raw_function_values) {
            functions.push_back(static_cast<uint32_t>(value));
        }

        std::vector<std::vector<uint8_t>> group_bytes;
        std::vector<kmipkit_byte_span_v1_t> group_spans;
        if (raw_object_groups != nullptr) {
            group_bytes.reserve(static_cast<size_t>(group_count));
            group_spans.reserve(static_cast<size_t>(group_count));
            for (jsize index = 0; index < group_count; ++index) {
                jobject raw_group = env->GetObjectArrayElement(raw_object_groups, index);
                std::vector<uint8_t> bytes;
                const bool copied = read_bytes(
                        env, reinterpret_cast<jbyteArray>(raw_group),
                        static_cast<uint64_t>(std::numeric_limits<jsize>::max()), bytes);
                env->DeleteLocalRef(raw_group);
                if (!copied) return static_cast<jlong>(0);
                group_bytes.push_back(std::move(bytes));
            }
            for (const auto& bytes : group_bytes) group_spans.push_back(byte_span(bytes));
        }

        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_client_batch_item_query_with_limits(
                limits.get(), functions.data(), static_cast<uint64_t>(functions.size()),
                raw_object_groups == nullptr ? 0 : 1,
                group_spans.empty() ? nullptr : group_spans.data(),
                static_cast<uint64_t>(group_spans.size()), &output);
        if (status != 0) {
            kmipkit_client_batch_item_release(output);
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (output == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCreate(
        JNIEnv* env, jclass, jlong object_type, jlong raw_attributes, jlong raw_masks) {
    return guarded<jlong>(env, 0, [&] {
        if (object_type < 0 || static_cast<uint64_t>(object_type) > UINT32_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_create(static_cast<uint32_t>(object_type),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_masks), output);
        });
    });
}

#define KMIP30_DRAFT_BATCH_ITEM_CONSTRUCTOR(java_name, c_function) \
    JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_##java_name( \
            JNIEnv* env, jclass, jlong raw_payload) { \
        return guarded<jlong>(env, 0, [&] { \
            return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) { \
                return c_function( \
                        from_java_handle<kmipkit_ttlv_structure_t>(raw_payload), output); \
            }); \
        }); \
    }

KMIP30_DRAFT_BATCH_ITEM_CONSTRUCTOR(clientBatchItemCreateGroup,
        kmipkit_client_batch_item_create_group)
KMIP30_DRAFT_BATCH_ITEM_CONSTRUCTOR(clientBatchItemObliterate,
        kmipkit_client_batch_item_obliterate)
KMIP30_DRAFT_BATCH_ITEM_CONSTRUCTOR(clientBatchItemCreateUser,
        kmipkit_client_batch_item_create_user)
KMIP30_DRAFT_BATCH_ITEM_CONSTRUCTOR(clientBatchItemCreateCredential,
        kmipkit_client_batch_item_create_credential)
KMIP30_DRAFT_BATCH_ITEM_CONSTRUCTOR(clientBatchItemDeactivate,
        kmipkit_client_batch_item_deactivate)
KMIP30_DRAFT_BATCH_ITEM_CONSTRUCTOR(clientBatchItemEncapsulate,
        kmipkit_client_batch_item_encapsulate)
KMIP30_DRAFT_BATCH_ITEM_CONSTRUCTOR(clientBatchItemDecapsulate,
        kmipkit_client_batch_item_decapsulate)

#undef KMIP30_DRAFT_BATCH_ITEM_CONSTRUCTOR

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCertify(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jboolean raw_has_certificate_request_type,
        jlong raw_certificate_request_type, jbyteArray raw_certificate_request_value,
        jlong raw_attributes, jlong raw_masks) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> request_value;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper request_value_wiper(request_value);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        bool request_value_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || !read_optional_java_bytes(env, raw_certificate_request_value,
                    request_value, &request_value_present)) {
            return static_cast<jlong>(0);
        }
        if ((raw_has_certificate_request_type != JNI_TRUE
                    && raw_has_certificate_request_type != JNI_FALSE)
                || raw_certificate_request_type < 0
                || static_cast<uint64_t>(raw_certificate_request_type) > UINT32_MAX
                || (raw_has_certificate_request_type == JNI_FALSE
                    && raw_certificate_request_type != 0)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t request_span = byte_span(request_value);
        const kmipkit_byte_span_v1_t* request_pointer =
                request_value_present ? &request_span : nullptr;
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_certify(identifier_pointer,
                    raw_has_certificate_request_type == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_certificate_request_type), request_pointer,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_masks), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemRecertify(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jint raw_request_identifier_kind,
        jbyteArray raw_request_identifier_text, jlong raw_request_identifier_number,
        jboolean raw_has_certificate_request_type, jlong raw_certificate_request_type,
        jbyteArray raw_certificate_request_value, jboolean raw_has_offset, jlong raw_offset,
        jlong raw_attributes, jlong raw_masks) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> request_identifier_text;
        std::vector<uint8_t> request_value;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper request_identifier_text_wiper(request_identifier_text);
        kmipkit::secure::VectorWiper request_value_wiper(request_value);
        kmipkit_unique_identifier_v1_t identifier{};
        kmipkit_unique_identifier_v1_t request_identifier{};
        bool identifier_present = false;
        bool request_identifier_present = false;
        bool request_value_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || !read_optional_identifier(env, raw_request_identifier_kind,
                    raw_request_identifier_text, raw_request_identifier_number,
                    &request_identifier, request_identifier_text, &request_identifier_present)
                || !read_optional_java_bytes(env, raw_certificate_request_value,
                    request_value, &request_value_present)) {
            return static_cast<jlong>(0);
        }
        if ((raw_has_certificate_request_type != JNI_TRUE
                    && raw_has_certificate_request_type != JNI_FALSE)
                || raw_certificate_request_type < 0
                || static_cast<uint64_t>(raw_certificate_request_type) > UINT32_MAX
                || (raw_has_certificate_request_type == JNI_FALSE
                    && raw_certificate_request_type != 0)
                || (raw_has_offset != JNI_TRUE && raw_has_offset != JNI_FALSE)
                || raw_offset < 0
                || static_cast<uint64_t>(raw_offset) > UINT32_MAX
                || (raw_has_offset == JNI_FALSE && raw_offset != 0)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t request_span = byte_span(request_value);
        const kmipkit_byte_span_v1_t* request_pointer =
                request_value_present ? &request_span : nullptr;
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        const kmipkit_unique_identifier_v1_t* request_identifier_pointer =
                request_identifier_present ? &request_identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_recertify(identifier_pointer,
                    request_identifier_pointer,
                    raw_has_certificate_request_type == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_certificate_request_type), request_pointer,
                    raw_has_offset == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_offset),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_masks), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemRekey(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jboolean raw_has_offset, jlong raw_offset,
        jlong raw_attributes, jlong raw_masks) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        if ((raw_has_offset != JNI_TRUE && raw_has_offset != JNI_FALSE)
                || raw_offset < 0
                || static_cast<uint64_t>(raw_offset) > UINT32_MAX
                || (raw_has_offset == JNI_FALSE && raw_offset != 0)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_rekey(identifier_pointer,
                    raw_has_offset == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_offset),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_masks), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemRekeyKeyPair(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jboolean raw_has_offset, jlong raw_offset,
        jlong common_attributes, jlong private_key_attributes, jlong public_key_attributes,
        jlong common_masks, jlong private_masks, jlong public_masks) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        if ((raw_has_offset != JNI_TRUE && raw_has_offset != JNI_FALSE) || raw_offset < 0
                || static_cast<uint64_t>(raw_offset) > UINT32_MAX
                || (raw_has_offset == JNI_FALSE && raw_offset != 0)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const auto* identifier_pointer = identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_rekey_key_pair(identifier_pointer,
                    raw_has_offset == JNI_TRUE ? 1 : 0, static_cast<uint32_t>(raw_offset),
                    from_java_handle<kmipkit_ttlv_structure_t>(common_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(private_key_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(public_key_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(common_masks),
                    from_java_handle<kmipkit_ttlv_structure_t>(private_masks),
                    from_java_handle<kmipkit_ttlv_structure_t>(public_masks), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemReprovision(
        JNIEnv* env, jclass, jlong raw_certificate_request, jlong raw_certificate) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_reprovision(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_certificate_request),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_certificate), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemRngRetrieve(
        JNIEnv* env, jclass, jint data_length) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_rng_retrieve(
                    static_cast<int32_t>(data_length), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemRngSeed(
        JNIEnv* env, jclass, jbyteArray raw_data) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> data;
        kmipkit::secure::VectorWiper data_wiper(data);
        if (!read_java_bytes(env, raw_data, data, false)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t data_span = byte_span(data);
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_rng_seed(&data_span, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCheck(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jboolean raw_has_usage_limits_count,
        jlong raw_usage_limits_count, jboolean raw_has_cryptographic_usage_mask,
        jint raw_cryptographic_usage_mask, jboolean raw_has_lease_time, jlong raw_lease_time) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        if ((raw_has_usage_limits_count != JNI_TRUE
                    && raw_has_usage_limits_count != JNI_FALSE)
                || (raw_has_cryptographic_usage_mask != JNI_TRUE
                    && raw_has_cryptographic_usage_mask != JNI_FALSE)
                || (raw_has_lease_time != JNI_TRUE && raw_has_lease_time != JNI_FALSE)
                || raw_lease_time < 0
                || static_cast<uint64_t>(raw_lease_time) > UINT32_MAX
                || (raw_has_lease_time == JNI_FALSE && raw_lease_time != 0)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_check(identifier_pointer,
                    raw_has_usage_limits_count == JNI_TRUE ? 1 : 0,
                    static_cast<int64_t>(raw_usage_limits_count),
                    raw_has_cryptographic_usage_mask == JNI_TRUE ? 1 : 0,
                    static_cast<int32_t>(raw_cryptographic_usage_mask),
                    raw_has_lease_time == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_lease_time), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemDelegatedLogin(
        JNIEnv* env, jclass, jlong raw_rights, jint raw_lease_time_kind,
        jlong raw_lease_time_value, jboolean raw_has_request_count,
        jint raw_request_count, jlong raw_usage_limits) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_has_request_count != JNI_TRUE && raw_has_request_count != JNI_FALSE) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_delegated_login(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_rights),
                    static_cast<uint32_t>(raw_lease_time_kind),
                    static_cast<int64_t>(raw_lease_time_value),
                    raw_has_request_count == JNI_TRUE ? 1 : 0,
                    static_cast<int32_t>(raw_request_count),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_usage_limits), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemLogin(
        JNIEnv* env, jclass, jint raw_lease_time_kind, jlong raw_lease_time_value,
        jboolean raw_has_request_count, jint raw_request_count, jlong raw_usage_limits) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_has_request_count != JNI_TRUE && raw_has_request_count != JNI_FALSE) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_login(
                    static_cast<uint32_t>(raw_lease_time_kind),
                    static_cast<int64_t>(raw_lease_time_value),
                    raw_has_request_count == JNI_TRUE ? 1 : 0,
                    static_cast<int32_t>(raw_request_count),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_usage_limits), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemGetUsageAllocation(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_usage_limits_count) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_get_usage_allocation(identifier_pointer,
                    static_cast<int64_t>(raw_usage_limits_count), output);
        });
    });
}

using LifecycleItemConstructor = int32_t (*) (
        const kmipkit_unique_identifier_v1_t*, kmipkit_client_batch_item_t**);

jlong lifecycle_batch_item(
        JNIEnv* env, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, LifecycleItemConstructor constructor) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return constructor(identifier_pointer, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemActivate(
        JNIEnv* env, jclass, jint kind, jbyteArray text, jlong number) {
    return lifecycle_batch_item(env, kind, text, number, kmipkit_client_batch_item_activate);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemArchive(
        JNIEnv* env, jclass, jint kind, jbyteArray text, jlong number) {
    return lifecycle_batch_item(env, kind, text, number, kmipkit_client_batch_item_archive);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemDestroy(
        JNIEnv* env, jclass, jint kind, jbyteArray text, jlong number) {
    return lifecycle_batch_item(env, kind, text, number, kmipkit_client_batch_item_destroy);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemRecover(
        JNIEnv* env, jclass, jint kind, jbyteArray text, jlong number) {
    return lifecycle_batch_item(env, kind, text, number, kmipkit_client_batch_item_recover);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemObtainLease(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_obtain_lease(identifier_pointer, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemImport(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_object_type,
        jboolean raw_has_replace_existing, jboolean raw_replace_existing,
        jboolean raw_has_key_wrap_type, jlong raw_key_wrap_type,
        jlong raw_attributes, jlong raw_any_object) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const auto valid_optional_u32 = [](jboolean present, jlong value) {
            return (present == JNI_TRUE || present == JNI_FALSE)
                    && value >= 0 && static_cast<uint64_t>(value) <= UINT32_MAX
                    && (present == JNI_TRUE || value == 0);
        };
        if (!identifier_present || raw_object_type < 0
                || static_cast<uint64_t>(raw_object_type) > UINT32_MAX
                || (raw_has_replace_existing != JNI_TRUE && raw_has_replace_existing != JNI_FALSE)
                || (raw_replace_existing != JNI_TRUE && raw_replace_existing != JNI_FALSE)
                || (raw_has_replace_existing == JNI_FALSE && raw_replace_existing == JNI_TRUE)
                || !valid_optional_u32(raw_has_key_wrap_type, raw_key_wrap_type)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_import(&identifier,
                    static_cast<uint32_t>(raw_object_type),
                    raw_has_replace_existing == JNI_TRUE ? 1 : 0,
                    raw_replace_existing == JNI_TRUE ? 1 : 0,
                    raw_has_key_wrap_type == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_key_wrap_type),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_any_object), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_splitKeyReferenceCreate(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_split_key_threshold) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        if (!identifier_present || raw_split_key_threshold < 0
                || static_cast<uint64_t>(raw_split_key_threshold) > UINT32_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_split_key_reference_t>(env, [&](auto output) {
            return kmipkit_split_key_reference_create(&identifier,
                    static_cast<uint32_t>(raw_split_key_threshold), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemJoinSplitKey(
        JNIEnv* env, jclass, jlong raw_object_type, jlongArray raw_references,
        jboolean raw_has_secret_data_type, jlong raw_secret_data_type,
        jlong raw_attributes, jlong raw_protection_storage_masks) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_references == nullptr || raw_object_type < 0
                || static_cast<uint64_t>(raw_object_type) > UINT32_MAX
                || (raw_has_secret_data_type != JNI_TRUE
                    && raw_has_secret_data_type != JNI_FALSE)
                || raw_secret_data_type < 0
                || static_cast<uint64_t>(raw_secret_data_type) > UINT32_MAX
                || (raw_has_secret_data_type == JNI_FALSE && raw_secret_data_type != 0)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_references);
        if (env->ExceptionCheck()) return static_cast<jlong>(0);
        if (count <= 0 || static_cast<uint64_t>(count) > 100'000) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<jlong> raw_handles(static_cast<size_t>(count));
        env->GetLongArrayRegion(raw_references, 0, count, raw_handles.data());
        if (env->ExceptionCheck()) return static_cast<jlong>(0);
        std::vector<kmipkit_split_key_reference_t*> references;
        references.reserve(raw_handles.size());
        for (jlong raw_handle : raw_handles) {
            if (raw_handle == 0) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            references.push_back(from_java_handle<kmipkit_split_key_reference_t>(raw_handle));
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_join_split_key(
                    static_cast<uint32_t>(raw_object_type), references.data(), references.size(),
                    raw_has_secret_data_type == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_secret_data_type),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_protection_storage_masks),
                    output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemGet(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jboolean raw_has_key_format_type, jlong raw_key_format_type,
        jboolean raw_has_key_wrap_type, jlong raw_key_wrap_type,
        jboolean raw_has_key_compression_type, jlong raw_key_compression_type,
        jlong raw_key_wrapping_specification) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const auto valid_optional_u32 = [](jboolean present, jlong value) {
            return (present == JNI_TRUE || present == JNI_FALSE)
                    && value >= 0 && static_cast<uint64_t>(value) <= UINT32_MAX
                    && (present == JNI_TRUE || value == 0);
        };
        if (!valid_optional_u32(raw_has_key_format_type, raw_key_format_type)
                || !valid_optional_u32(raw_has_key_wrap_type, raw_key_wrap_type)
                || !valid_optional_u32(raw_has_key_compression_type, raw_key_compression_type)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_get(identifier_pointer,
                    raw_has_key_format_type == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_key_format_type),
                    raw_has_key_wrap_type == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_key_wrap_type),
                    raw_has_key_compression_type == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_key_compression_type),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_key_wrapping_specification), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemLocateV2(
        JNIEnv* env, jclass, jboolean, jint, jboolean, jint, jboolean, jlong, jboolean, jlong,
        jboolean, jlong, jlong);

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemLocate(
        JNIEnv* env, jclass clazz, jboolean raw_has_maximum_items, jint raw_maximum_items,
        jboolean raw_has_offset_items, jint raw_offset_items,
        jboolean raw_has_storage_status_mask, jlong raw_storage_status_mask,
        jboolean raw_has_object_group_member, jlong raw_object_group_member,
        jlong raw_attributes) {
    return Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemLocateV2(env, clazz,
            raw_has_maximum_items, raw_maximum_items, raw_has_offset_items, raw_offset_items,
            raw_has_storage_status_mask, raw_storage_status_mask,
            raw_has_object_group_member, raw_object_group_member, JNI_FALSE, 0, raw_attributes);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemLocateV2(
        JNIEnv* env, jclass, jboolean raw_has_maximum_items, jint raw_maximum_items,
        jboolean raw_has_offset_items, jint raw_offset_items,
        jboolean raw_has_storage_status_mask, jlong raw_storage_status_mask,
        jboolean raw_has_object_group_member, jlong raw_object_group_member,
        jboolean raw_has_object_class_mask, jlong raw_object_class_mask,
        jlong raw_attributes) {
    return guarded<jlong>(env, 0, [&] {
        const auto valid_optional_u32 = [](jboolean present, jlong value) {
            return (present == JNI_TRUE || present == JNI_FALSE)
                    && value >= 0 && static_cast<uint64_t>(value) <= UINT32_MAX
                    && (present == JNI_TRUE || value == 0);
        };
        if ((raw_has_maximum_items != JNI_TRUE && raw_has_maximum_items != JNI_FALSE)
                || (raw_has_offset_items != JNI_TRUE && raw_has_offset_items != JNI_FALSE)
                || (!raw_has_maximum_items && raw_maximum_items != 0)
                || (!raw_has_offset_items && raw_offset_items != 0)
                || !valid_optional_u32(raw_has_storage_status_mask, raw_storage_status_mask)
                || !valid_optional_u32(raw_has_object_group_member, raw_object_group_member)
                || !valid_optional_u32(raw_has_object_class_mask, raw_object_class_mask)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_locate_v2(
                    raw_has_maximum_items == JNI_TRUE ? 1 : 0,
                    static_cast<int32_t>(raw_maximum_items),
                    raw_has_offset_items == JNI_TRUE ? 1 : 0,
                    static_cast<int32_t>(raw_offset_items),
                    raw_has_storage_status_mask == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_storage_status_mask),
                    raw_has_object_group_member == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_object_group_member),
                    raw_has_object_class_mask == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_object_class_mask),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemGetConstraints(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_get_constraints(output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemGetAttributeList(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_get_attribute_list(identifier_pointer, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemGetAttributes(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jintArray raw_reference_kinds,
        jlongArray raw_reference_tags, jobjectArray raw_vendor_identifications,
        jobjectArray raw_attribute_names) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_reference_kinds == nullptr || raw_reference_tags == nullptr
                || raw_vendor_identifications == nullptr || raw_attribute_names == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_reference_kinds);
        if (env->ExceptionCheck() || count < 0
                || env->GetArrayLength(raw_reference_tags) != count
                || env->GetArrayLength(raw_vendor_identifications) != count
                || env->GetArrayLength(raw_attribute_names) != count) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        if (static_cast<uint64_t>(count) > UINT64_C(100000)) {
            throw_java(env, "org/kmipkit/ResourceLimitException",
                    "Get Attributes reference count exceeds the bridge limit");
            return static_cast<jlong>(0);
        }

        std::vector<jint> reference_kinds(static_cast<size_t>(count));
        std::vector<jlong> reference_tags(static_cast<size_t>(count));
        if (count != 0) {
            env->GetIntArrayRegion(raw_reference_kinds, 0, count, reference_kinds.data());
            env->GetLongArrayRegion(raw_reference_tags, 0, count, reference_tags.data());
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
        }

        uint64_t reference_text_bytes = 0;
        std::vector<std::vector<uint8_t>> vendor_bytes(static_cast<size_t>(count));
        std::vector<std::vector<uint8_t>> attribute_name_bytes(static_cast<size_t>(count));
        std::vector<kmipkit_attribute_reference_v1_t> references(static_cast<size_t>(count));
        for (jsize index = 0; index < count; ++index) {
            jobject raw_vendor = env->GetObjectArrayElement(raw_vendor_identifications, index);
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
            jobject raw_name = env->GetObjectArrayElement(raw_attribute_names, index);
            if (env->ExceptionCheck()) {
                if (raw_vendor != nullptr) env->DeleteLocalRef(raw_vendor);
                return static_cast<jlong>(0);
            }

            auto& reference = references[static_cast<size_t>(index)];
            reference.struct_size = static_cast<uint32_t>(sizeof(reference));
            reference.abi_version = 1;
            const jint raw_kind = reference_kinds[static_cast<size_t>(index)];
            const jlong raw_tag = reference_tags[static_cast<size_t>(index)];
            if (raw_kind == static_cast<jint>(KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG)) {
                if (raw_tag < 0 || static_cast<uint64_t>(raw_tag) > UINT32_MAX
                        || raw_vendor != nullptr || raw_name != nullptr) {
                    if (raw_vendor != nullptr) env->DeleteLocalRef(raw_vendor);
                    if (raw_name != nullptr) env->DeleteLocalRef(raw_name);
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG;
                reference.tag_value = static_cast<uint32_t>(raw_tag);
            } else if (raw_kind == static_cast<jint>(KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME)) {
                if (raw_tag != 0 || raw_vendor == nullptr || raw_name == nullptr
                        || !preflight_bounded_java_bytes(env,
                                static_cast<jbyteArray>(raw_vendor), reference_text_bytes)
                        || !preflight_bounded_java_bytes(env,
                                static_cast<jbyteArray>(raw_name), reference_text_bytes)
                        || !read_java_bytes(env, static_cast<jbyteArray>(raw_vendor),
                                vendor_bytes[static_cast<size_t>(index)], false)
                        || !read_java_bytes(env, static_cast<jbyteArray>(raw_name),
                                attribute_name_bytes[static_cast<size_t>(index)], false)) {
                    if (raw_vendor != nullptr) env->DeleteLocalRef(raw_vendor);
                    if (raw_name != nullptr) env->DeleteLocalRef(raw_name);
                    if (!env->ExceptionCheck()) throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME;
                reference.vendor_identification_data = vendor_bytes[static_cast<size_t>(index)].empty()
                        ? nullptr : vendor_bytes[static_cast<size_t>(index)].data();
                reference.vendor_identification_length = static_cast<uint64_t>(
                        vendor_bytes[static_cast<size_t>(index)].size());
                reference.attribute_name_data = attribute_name_bytes[static_cast<size_t>(index)].empty()
                        ? nullptr : attribute_name_bytes[static_cast<size_t>(index)].data();
                reference.attribute_name_length = static_cast<uint64_t>(
                        attribute_name_bytes[static_cast<size_t>(index)].size());
            } else {
                if (raw_vendor != nullptr) env->DeleteLocalRef(raw_vendor);
                if (raw_name != nullptr) env->DeleteLocalRef(raw_name);
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            if (raw_vendor != nullptr) env->DeleteLocalRef(raw_vendor);
            if (raw_name != nullptr) env->DeleteLocalRef(raw_name);
        }

        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_get_attributes(
                    identifier_present ? &identifier : nullptr,
                    references.empty() ? nullptr : references.data(),
                    static_cast<uint64_t>(references.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemAddAttribute(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_new_attribute) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_add_attribute(
                    identifier_pointer,
                    from_java_handle<kmipkit_ttlv_item_t>(raw_new_attribute), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemAdjustAttribute(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jint raw_reference_kind, jlong raw_reference_tag,
        jbyteArray raw_vendor_identification, jbyteArray raw_attribute_name,
        jlong raw_adjustment_type, jlong raw_adjustment_value) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_reference_tag < 0 || static_cast<uint64_t>(raw_reference_tag) > UINT32_MAX
                || raw_adjustment_type < 0
                || static_cast<uint64_t>(raw_adjustment_type) > UINT32_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> vendor_identification;
        std::vector<uint8_t> attribute_name;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper vendor_identification_wiper(vendor_identification);
        kmipkit::secure::VectorWiper attribute_name_wiper(attribute_name);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        kmipkit_attribute_reference_v1_t reference{};
        reference.struct_size = static_cast<uint32_t>(sizeof(reference));
        reference.abi_version = 1;
        if (raw_reference_kind == static_cast<jint>(KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG)) {
            if (raw_vendor_identification != nullptr || raw_attribute_name != nullptr) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG;
            reference.tag_value = static_cast<uint32_t>(raw_reference_tag);
        } else if (raw_reference_kind
                == static_cast<jint>(KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME)) {
            if (raw_reference_tag != 0 || raw_vendor_identification == nullptr
                    || raw_attribute_name == nullptr
                    || !read_java_bytes(env, raw_vendor_identification,
                            vendor_identification, false)
                    || !read_java_bytes(env, raw_attribute_name, attribute_name, false)) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME;
            reference.vendor_identification_data = vendor_identification.empty()
                    ? nullptr : vendor_identification.data();
            reference.vendor_identification_length =
                    static_cast<uint64_t>(vendor_identification.size());
            reference.attribute_name_data = attribute_name.empty()
                    ? nullptr : attribute_name.data();
            reference.attribute_name_length = static_cast<uint64_t>(attribute_name.size());
        } else {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_adjust_attribute(
                    identifier_pointer, &reference,
                    static_cast<uint32_t>(raw_adjustment_type),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_adjustment_value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemDeleteAttribute(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_current_attribute, jint raw_reference_kind,
        jlong raw_reference_tag, jbyteArray raw_vendor_identification,
        jbyteArray raw_attribute_name) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_reference_tag < 0
                || static_cast<uint64_t>(raw_reference_tag) > UINT32_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> vendor_identification;
        std::vector<uint8_t> attribute_name;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper vendor_identification_wiper(vendor_identification);
        kmipkit::secure::VectorWiper attribute_name_wiper(attribute_name);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        kmipkit_attribute_reference_v1_t reference{};
        const kmipkit_attribute_reference_v1_t* reference_pointer = nullptr;
        if (raw_reference_kind == static_cast<jint>(KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG)) {
            if (raw_vendor_identification != nullptr || raw_attribute_name != nullptr) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            reference.struct_size = static_cast<uint32_t>(sizeof(reference));
            reference.abi_version = 1;
            reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG;
            reference.tag_value = static_cast<uint32_t>(raw_reference_tag);
            reference_pointer = &reference;
        } else if (raw_reference_kind
                == static_cast<jint>(KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME)) {
            if (raw_reference_tag != 0 || raw_vendor_identification == nullptr
                    || raw_attribute_name == nullptr
                    || !read_java_bytes(env, raw_vendor_identification,
                            vendor_identification, false)
                    || !read_java_bytes(env, raw_attribute_name, attribute_name, false)) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            reference.struct_size = static_cast<uint32_t>(sizeof(reference));
            reference.abi_version = 1;
            reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME;
            reference.vendor_identification_data = vendor_identification.empty()
                    ? nullptr : vendor_identification.data();
            reference.vendor_identification_length =
                    static_cast<uint64_t>(vendor_identification.size());
            reference.attribute_name_data = attribute_name.empty()
                    ? nullptr : attribute_name.data();
            reference.attribute_name_length = static_cast<uint64_t>(attribute_name.size());
            reference_pointer = &reference;
        } else if (raw_reference_kind != 0 || raw_reference_tag != 0
                || raw_vendor_identification != nullptr || raw_attribute_name != nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        kmipkit_ttlv_item_t* current_attribute = raw_current_attribute == 0
                ? nullptr : from_java_handle<kmipkit_ttlv_item_t>(raw_current_attribute);
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_delete_attribute(
                    identifier_pointer, current_attribute, reference_pointer, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemModifyAttribute(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_current_attribute, jlong raw_new_attribute) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_new_attribute == 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        kmipkit_ttlv_item_t* current_attribute = raw_current_attribute == 0
                ? nullptr : from_java_handle<kmipkit_ttlv_item_t>(raw_current_attribute);
        kmipkit_ttlv_item_t* new_attribute =
                from_java_handle<kmipkit_ttlv_item_t>(raw_new_attribute);
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_modify_attribute(
                    identifier_pointer, current_attribute, new_attribute, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemSetAttribute(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_new_attribute) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_new_attribute == 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_set_attribute(
                    identifier_pointer,
                    from_java_handle<kmipkit_ttlv_item_t>(raw_new_attribute), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemSetConstraints(
        JNIEnv* env, jclass, jlong raw_constraints) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_set_constraints(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_constraints), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemSetDefaults(
        JNIEnv* env, jclass, jlong raw_defaults_information) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_set_defaults(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_defaults_information), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemInterop(
        JNIEnv* env, jclass, jlong raw_interop_function, jbyteArray raw_interop_identifier) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_interop_function < 0
                || static_cast<uint64_t>(raw_interop_function) > UINT32_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> identifier;
        kmipkit::secure::VectorWiper identifier_wiper(identifier);
        if (!read_java_bytes(env, raw_interop_identifier, identifier, false)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_interop(
                    static_cast<uint32_t>(raw_interop_function),
                    identifier.empty() ? nullptr : identifier.data(),
                    static_cast<uint64_t>(identifier.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemLog(
        JNIEnv* env, jclass, jbyteArray raw_log_message) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> message;
        kmipkit::secure::VectorWiper message_wiper(message);
        if (!read_java_bytes(env, raw_log_message, message, false)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_log(
                    message.empty() ? nullptr : message.data(),
                    static_cast<uint64_t>(message.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemValidate(
        JNIEnv* env, jclass, jlongArray raw_certificates, jintArray raw_identifier_kinds,
        jobjectArray raw_identifier_texts, jlongArray raw_identifier_numbers,
        jlongArray raw_payload_extensions,
        jboolean raw_has_validity_date, jlong raw_validity_date) {
    return guarded<jlong>(env, 0, [&] {
        if ((raw_has_validity_date != JNI_TRUE && raw_has_validity_date != JNI_FALSE)
                || (raw_has_validity_date == JNI_FALSE && raw_validity_date != 0)
                || raw_identifier_kinds == nullptr || raw_identifier_texts == nullptr
                || raw_identifier_numbers == nullptr || raw_payload_extensions == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize certificate_count = raw_certificates == nullptr
                ? 0 : env->GetArrayLength(raw_certificates);
        const jsize identifier_count = env->GetArrayLength(raw_identifier_kinds);
        const jsize payload_extension_count = env->GetArrayLength(raw_payload_extensions);
        if (env->ExceptionCheck()) return static_cast<jlong>(0);
        if (identifier_count < 0 || certificate_count < 0 || payload_extension_count < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        if (static_cast<uint64_t>(certificate_count)
                        + static_cast<uint64_t>(identifier_count)
                        + static_cast<uint64_t>(payload_extension_count)
                > kMaximumNativeInputArrayElements) {
            throw_java(env, "org/kmipkit/ResourceLimitException",
                    "Validate input count exceeds the bridge limit");
            return static_cast<jlong>(0);
        }
        if (env->GetArrayLength(raw_identifier_texts) != identifier_count
                || env->GetArrayLength(raw_identifier_numbers) != identifier_count) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }

        std::vector<jlong> raw_certificate_handles(static_cast<size_t>(certificate_count));
        if (certificate_count != 0) {
            env->GetLongArrayRegion(raw_certificates, 0, certificate_count,
                    raw_certificate_handles.data());
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
        }
        std::vector<kmipkit_ttlv_structure_t*> certificate_handles;
        certificate_handles.reserve(static_cast<size_t>(certificate_count));
        for (jlong handle : raw_certificate_handles) {
            certificate_handles.push_back(from_java_handle<kmipkit_ttlv_structure_t>(handle));
        }
        std::vector<kmipkit_ttlv_item_t*> payload_extension_handles;
        if (!read_handle_array(env, raw_payload_extensions, payload_extension_handles)) {
            return static_cast<jlong>(0);
        }

        std::vector<jint> kinds(static_cast<size_t>(identifier_count));
        std::vector<jlong> numbers(static_cast<size_t>(identifier_count));
        if (identifier_count != 0) {
            env->GetIntArrayRegion(raw_identifier_kinds, 0, identifier_count, kinds.data());
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
            env->GetLongArrayRegion(raw_identifier_numbers, 0, identifier_count, numbers.data());
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
        }
        std::vector<std::vector<uint8_t>> identifier_texts(
                static_cast<size_t>(identifier_count));
        ByteVectorListWiper text_wiper(identifier_texts);
        uint64_t total_text_bytes = 0;
        for (jsize index = 0; index < identifier_count; ++index) {
            auto text = static_cast<jbyteArray>(
                    env->GetObjectArrayElement(raw_identifier_texts, index));
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
            const jint kind = kinds[static_cast<size_t>(index)];
            const jlong number = numbers[static_cast<size_t>(index)];
            if (kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(kind))) {
                if (text == nullptr || number != 0) {
                    if (text != nullptr) env->DeleteLocalRef(text);
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                const jsize length = env->GetArrayLength(text);
                if (length < 0 || static_cast<uint64_t>(length) > kMaximumTransportInputBytes
                        || total_text_bytes > kMaximumTransportInputBytes
                                - static_cast<uint64_t>(length)) {
                    env->DeleteLocalRef(text);
                    throw_java(env, "org/kmipkit/ResourceLimitException",
                            "Validate identifier bytes exceed the configured limit");
                    return static_cast<jlong>(0);
                }
                total_text_bytes += static_cast<uint64_t>(length);
                if (!read_bytes(env, text, kMaximumTransportInputBytes,
                        identifier_texts[static_cast<size_t>(index)])) {
                    env->DeleteLocalRef(text);
                    return static_cast<jlong>(0);
                }
            } else if (kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION) {
                if (text != nullptr || number < 0 || static_cast<uint64_t>(number) > UINT32_MAX) {
                    if (text != nullptr) env->DeleteLocalRef(text);
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
            } else if (kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_INTEGER) {
                if (text != nullptr || number < INT32_MIN || number > INT32_MAX) {
                    if (text != nullptr) env->DeleteLocalRef(text);
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
            } else {
                if (text != nullptr) env->DeleteLocalRef(text);
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            if (text != nullptr) env->DeleteLocalRef(text);
        }

        std::vector<kmipkit_unique_identifier_v1_t> identifiers;
        identifiers.reserve(static_cast<size_t>(identifier_count));
        for (jsize index = 0; index < identifier_count; ++index) {
            const size_t position = static_cast<size_t>(index);
            kmipkit_unique_identifier_v1_t identifier{};
            identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
            identifier.abi_version = 1;
            identifier.kind = static_cast<kmipkit_unique_identifier_kind_t>(kinds[position]);
            if (kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(kinds[position]))) {
                const auto& text = identifier_texts[position];
                identifier.text_data = text.empty() ? nullptr : text.data();
                identifier.text_length = static_cast<uint64_t>(text.size());
            } else if (kinds[position] == KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION) {
                identifier.enumeration_value = static_cast<uint32_t>(numbers[position]);
            } else {
                identifier.integer_value = static_cast<int32_t>(numbers[position]);
            }
            identifiers.push_back(identifier);
        }

        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_validate(
                    certificate_handles.empty() ? nullptr : certificate_handles.data(),
                    static_cast<uint64_t>(certificate_handles.size()),
                    identifiers.empty() ? nullptr : identifiers.data(),
                    static_cast<uint64_t>(identifiers.size()),
                    payload_extension_handles.empty() ? nullptr : payload_extension_handles.data(),
                    static_cast<uint64_t>(payload_extension_handles.size()),
                    raw_has_validity_date == JNI_TRUE ? 1 : 0,
                    static_cast<int64_t>(raw_validity_date), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemExport(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jboolean raw_has_key_format_type, jlong raw_key_format_type,
        jboolean raw_has_key_wrap_type, jlong raw_key_wrap_type,
        jboolean raw_has_key_compression_type, jlong raw_key_compression_type,
        jlong raw_key_wrapping_specification) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const auto valid_optional_u32 = [](jboolean present, jlong value) {
            return (present == JNI_TRUE || present == JNI_FALSE)
                    && value >= 0 && static_cast<uint64_t>(value) <= UINT32_MAX
                    && (present == JNI_TRUE || value == 0);
        };
        if (!valid_optional_u32(raw_has_key_format_type, raw_key_format_type)
                || !valid_optional_u32(raw_has_key_wrap_type, raw_key_wrap_type)
                || !valid_optional_u32(raw_has_key_compression_type, raw_key_compression_type)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_export(identifier_pointer,
                    raw_has_key_format_type == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_key_format_type),
                    raw_has_key_wrap_type == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_key_wrap_type),
                    raw_has_key_compression_type == JNI_TRUE ? 1 : 0,
                    static_cast<uint32_t>(raw_key_compression_type),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_key_wrapping_specification), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemDeriveKey(
        JNIEnv* env, jclass, jlong raw_object_type, jintArray raw_identifier_kinds,
        jobjectArray raw_identifier_texts, jlongArray raw_identifier_numbers,
        jlong raw_derivation_method, jlong raw_derivation_parameters, jlong raw_attributes) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_object_type < 0 || static_cast<uint64_t>(raw_object_type) > UINT32_MAX
                || raw_derivation_method < 0
                || static_cast<uint64_t>(raw_derivation_method) > UINT32_MAX
                || raw_identifier_kinds == nullptr || raw_identifier_texts == nullptr
                || raw_identifier_numbers == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_identifier_kinds);
        if (count <= 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        if (count > static_cast<jsize>(kMaximumNativeInputArrayElements)) {
            throw_java(env, "org/kmipkit/ResourceLimitException",
                    "Derive Key source identifier count exceeds the configured limit");
            return static_cast<jlong>(0);
        }
        if (env->GetArrayLength(raw_identifier_texts) != count
                || env->GetArrayLength(raw_identifier_numbers) != count) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }

        std::vector<jint> kinds(static_cast<size_t>(count));
        std::vector<jlong> numbers(static_cast<size_t>(count));
        env->GetIntArrayRegion(raw_identifier_kinds, 0, count, kinds.data());
        if (env->ExceptionCheck()) return static_cast<jlong>(0);
        env->GetLongArrayRegion(raw_identifier_numbers, 0, count, numbers.data());
        if (env->ExceptionCheck()) return static_cast<jlong>(0);

        uint64_t total_text_bytes = 0;
        for (jsize index = 0; index < count; ++index) {
            auto text = static_cast<jbyteArray>(env->GetObjectArrayElement(raw_identifier_texts, index));
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
            const jint kind = kinds[static_cast<size_t>(index)];
            const jlong number = numbers[static_cast<size_t>(index)];
            if (kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(kind))) {
                if (text == nullptr || number != 0) {
                    if (text != nullptr) env->DeleteLocalRef(text);
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                const jsize length = env->GetArrayLength(text);
                if (length < 0 || static_cast<uint64_t>(length) > kMaximumTransportInputBytes
                        || total_text_bytes > kMaximumTransportInputBytes - static_cast<uint64_t>(length)) {
                    env->DeleteLocalRef(text);
                    throw_java(env, "org/kmipkit/ResourceLimitException",
                            "Derive Key source identifier bytes exceed the configured limit");
                    return static_cast<jlong>(0);
                }
                total_text_bytes += static_cast<uint64_t>(length);
            } else if (kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION) {
                if (text != nullptr || number < 0 || static_cast<uint64_t>(number) > UINT32_MAX) {
                    if (text != nullptr) env->DeleteLocalRef(text);
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
            } else if (kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_INTEGER) {
                if (text != nullptr || number < INT32_MIN || number > INT32_MAX) {
                    if (text != nullptr) env->DeleteLocalRef(text);
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
            } else {
                if (text != nullptr) env->DeleteLocalRef(text);
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            if (text != nullptr) env->DeleteLocalRef(text);
        }

        std::vector<std::vector<uint8_t>> identifier_texts;
        ByteVectorListWiper text_wiper(identifier_texts);
        std::vector<kmipkit_unique_identifier_v1_t> identifiers;
        identifier_texts.reserve(static_cast<size_t>(count));
        identifiers.reserve(static_cast<size_t>(count));
        for (jsize index = 0; index < count; ++index) {
            const size_t position = static_cast<size_t>(index);
            kmipkit_unique_identifier_v1_t identifier{};
            identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
            identifier.abi_version = 1;
            identifier.kind = static_cast<kmipkit_unique_identifier_kind_t>(kinds[position]);
            if (kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(kinds[position]))) {
                auto text = static_cast<jbyteArray>(env->GetObjectArrayElement(raw_identifier_texts, index));
                if (env->ExceptionCheck()) return static_cast<jlong>(0);
                identifier_texts.emplace_back();
                const bool copied = read_bytes(env, text, kMaximumTransportInputBytes,
                        identifier_texts.back());
                env->DeleteLocalRef(text);
                if (!copied) return static_cast<jlong>(0);
                identifier.text_data = identifier_texts.back().empty()
                        ? nullptr : identifier_texts.back().data();
                identifier.text_length = static_cast<uint64_t>(identifier_texts.back().size());
            } else if (kinds[position] == KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION) {
                identifier.enumeration_value = static_cast<uint32_t>(numbers[position]);
            } else {
                identifier.integer_value = static_cast<int32_t>(numbers[position]);
            }
            identifiers.push_back(identifier);
        }

        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_derive_key(
                    static_cast<uint32_t>(raw_object_type), identifiers.data(),
                    static_cast<uint64_t>(identifiers.size()),
                    static_cast<uint32_t>(raw_derivation_method),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_derivation_parameters),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemDeriveKeyWithIdPlaceholder(
        JNIEnv* env, jclass, jlong raw_object_type, jlong raw_derivation_method,
        jlong raw_derivation_parameters, jlong raw_attributes) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_object_type < 0 || static_cast<uint64_t>(raw_object_type) > UINT32_MAX
                || raw_derivation_method < 0
                || static_cast<uint64_t>(raw_derivation_method) > UINT32_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_derive_key_with_id_placeholder_v1(
                    static_cast<uint32_t>(raw_object_type),
                    static_cast<uint32_t>(raw_derivation_method),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_derivation_parameters),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCreateKeyPairV2(
        JNIEnv* env, jclass, jlong, jlong, jlong, jlong, jlong, jlong, jbyteArray);

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCreateKeyPair(
        JNIEnv* env, jclass clazz, jlong common_attributes, jlong private_attributes,
        jlong public_attributes, jlong common_masks, jlong private_masks, jlong public_masks) {
    return Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCreateKeyPairV2(env, clazz,
            common_attributes, private_attributes, public_attributes, common_masks,
            private_masks, public_masks, nullptr);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCreateKeyPairV2(
        JNIEnv* env, jclass, jlong common_attributes, jlong private_attributes,
        jlong public_attributes, jlong common_masks, jlong private_masks, jlong public_masks,
        jbyteArray raw_seed) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> seed;
        kmipkit::secure::VectorWiper seed_wiper(seed);
        bool seed_present = false;
        if (!read_optional_java_bytes(env, raw_seed, seed, &seed_present)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t seed_span = byte_span(seed);
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_create_key_pair_v2(
                    from_java_handle<kmipkit_ttlv_structure_t>(common_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(private_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(public_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(common_masks),
                    from_java_handle<kmipkit_ttlv_structure_t>(private_masks),
                    from_java_handle<kmipkit_ttlv_structure_t>(public_masks),
                    seed_present ? &seed_span : nullptr, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCreateSplitKey(
        JNIEnv* env, jclass, jlong object_type, jint parts, jint threshold, jlong method,
        jint identifier_kind, jbyteArray identifier_text, jlong identifier_number,
        jbyteArray prime_field_size, jlong raw_attributes, jlong raw_masks) {
    return guarded<jlong>(env, 0, [&] {
        if (object_type < 0 || static_cast<uint64_t>(object_type) > UINT32_MAX
                || method < 0 || static_cast<uint64_t>(method) > UINT32_MAX
                || identifier_kind < 0 || identifier_kind > 6) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> identifier_bytes;
        if (kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier_kind))
                && !read_java_bytes(env, identifier_text, identifier_bytes, false)) {
            return static_cast<jlong>(0);
        }
        if (!kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier_kind)) && identifier_text != nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> prime_bytes;
        const uint8_t* prime_data = nullptr;
        if (prime_field_size != nullptr) {
            if (!read_java_bytes(env, prime_field_size, prime_bytes, false)) return static_cast<jlong>(0);
            prime_data = prime_bytes.empty() ? nullptr : prime_bytes.data();
        }
        kmipkit_unique_identifier_v1_t identifier{};
        const kmipkit_unique_identifier_v1_t* identifier_pointer = nullptr;
        if (identifier_kind != 0) {
            identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
            identifier.abi_version = 1;
            identifier.kind = static_cast<uint32_t>(identifier_kind);
            identifier.text_data = identifier_bytes.empty() ? nullptr : identifier_bytes.data();
            identifier.text_length = static_cast<uint64_t>(identifier_bytes.size());
            if (identifier_kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION) {
                if (identifier_number < 0 || static_cast<uint64_t>(identifier_number) > UINT32_MAX) {
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                identifier.enumeration_value = static_cast<uint32_t>(identifier_number);
            } else if (identifier_kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_INTEGER) {
                if (identifier_number < INT32_MIN || identifier_number > INT32_MAX) {
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                identifier.integer_value = static_cast<int32_t>(identifier_number);
            } else if (!kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier_kind))) {
                throw_invalid_input(env); // COVERAGE-EXCLUDE: The guard admits only zero or handled nonzero kinds.
                return static_cast<jlong>(0); // COVERAGE-EXCLUDE: Kind 0 skips this block; kinds 1-3 match the handled cases.
            }
            identifier_pointer = &identifier;
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_create_split_key(
                    static_cast<uint32_t>(object_type), identifier_pointer, parts, threshold,
                    static_cast<uint32_t>(method), static_cast<uint8_t>(prime_field_size != nullptr),
                    prime_data, static_cast<uint64_t>(prime_bytes.size()),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_masks), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_registerRequestCreate(
        JNIEnv* env, jclass, jint object_type, jlong raw_attributes, jlong raw_object) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_register_request_t>(env, [&](auto output) {
            return kmipkit_register_request_create(
                    static_cast<uint32_t>(object_type),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_attributes),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_object), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_registerRequestWithOpaqueObjectContext(
        JNIEnv* env, jclass, jlong raw_request, jint context) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_register_request_t>(env, [&](auto output) {
            return kmipkit_register_request_with_opaque_object_context(
                    from_java_handle<kmipkit_register_request_t>(raw_request),
                    static_cast<uint32_t>(context), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_registerRequestWithProtectionStorageMasks(
        JNIEnv* env, jclass, jlong raw_request, jlong raw_masks) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_register_request_t>(env, [&](auto output) {
            return kmipkit_register_request_with_protection_storage_masks(
                    from_java_handle<kmipkit_register_request_t>(raw_request),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_masks), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemRegister(
        JNIEnv* env, jclass, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_register(
                    from_java_handle<kmipkit_register_request_t>(raw_request), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCancelFromRequest(
        JNIEnv* env, jclass, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_cancel_from_request(
                    from_java_handle<kmipkit_cancel_request_t>(raw_request), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemPollFromRequest(
        JNIEnv* env, jclass, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_poll_from_request(
                    from_java_handle<kmipkit_poll_request_t>(raw_request), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemProcessFromRequest(
        JNIEnv* env, jclass, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_process_from_request(
                    from_java_handle<kmipkit_process_request_t>(raw_request), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemQueryAsyncRequestsFromRequest(
        JNIEnv* env, jclass, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_query_async_requests_from_request(
                    from_java_handle<kmipkit_query_async_requests_request_t>(raw_request), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCreateGroupFromAttributes(
        JNIEnv* env, jclass, jlong raw_attributes) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_create_group_from_attributes(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCreateUserFromAttributes(
        JNIEnv* env, jclass, jlong raw_attributes) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_create_user_from_attributes(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemObliterateFromIdentifier(
        JNIEnv* env, jclass, jint raw_kind, jbyteArray raw_text, jlong raw_number) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_unique_identifier_v1_t identifier{};
        std::vector<uint8_t> identifier_text;
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_kind, raw_text, raw_number,
                &identifier, identifier_text, &identifier_present) || !identifier_present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_obliterate_from_identifier(&identifier, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemDeactivateFromFields(
        JNIEnv* env, jclass, jint raw_kind, jbyteArray raw_text, jlong raw_number,
        jlong raw_reason, jboolean has_deactivation_date, jlong deactivation_date) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_unique_identifier_v1_t identifier{};
        std::vector<uint8_t> identifier_text;
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_kind, raw_text, raw_number,
                &identifier, identifier_text, &identifier_present) || !identifier_present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        if (has_deactivation_date != JNI_TRUE && has_deactivation_date != JNI_FALSE) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_deactivate_from_fields(
                    &identifier,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_reason),
                    static_cast<uint8_t>(has_deactivation_date == JNI_TRUE ? 1 : 0),
                    static_cast<int64_t>(deactivation_date), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemCreateCredentialFromFields(
        JNIEnv* env, jclass, jint raw_credential_type, jlong raw_object_type,
        jlong raw_attributes, jlong raw_object) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_object_type < 0
                || static_cast<uint64_t>(raw_object_type) > std::numeric_limits<uint32_t>::max()) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_create_credential_from_fields(
                    static_cast<uint32_t>(raw_credential_type),
                    static_cast<uint32_t>(raw_object_type),
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_object), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemEncapsulateFromFields(
        JNIEnv* env, jclass, jint raw_kind, jbyteArray raw_text, jlong raw_number,
        jlong raw_parameters, jlong raw_attributes) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_unique_identifier_v1_t identifier{};
        std::vector<uint8_t> identifier_text;
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_kind, raw_text, raw_number,
                &identifier, identifier_text, &identifier_present) || !identifier_present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_encapsulate_from_fields(
                    &identifier,
                    from_java_handle<kmipkit_cryptographic_parameters_t>(raw_parameters),
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemDecapsulateFromFields(
        JNIEnv* env, jclass, jint raw_kind, jbyteArray raw_text, jlong raw_number,
        jbyteArray raw_ciphertext, jlong raw_parameters, jlong raw_attributes) {
    return guarded<jlong>(env, 0, [&] {
        kmipkit_unique_identifier_v1_t identifier{};
        std::vector<uint8_t> identifier_text;
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_kind, raw_text, raw_number,
                &identifier, identifier_text, &identifier_present) || !identifier_present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        if (raw_ciphertext == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> ciphertext;
        if (!read_bytes(env, raw_ciphertext, kMaximumTransportInputBytes, ciphertext)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_decapsulate_from_fields(
                    &identifier,
                    ciphertext.empty() ? nullptr : ciphertext.data(),
                    static_cast<uint64_t>(ciphertext.size()),
                    from_java_handle<kmipkit_cryptographic_parameters_t>(raw_parameters),
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_revocationReasonCreate(
        JNIEnv* env, jclass, jlong raw_code, jbyteArray raw_message) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_code < 0
                || static_cast<uint64_t>(raw_code) > std::numeric_limits<uint32_t>::max()) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> message;
        bool message_present = false;
        if (!read_optional_java_bytes(env, raw_message, message, &message_present)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_revocation_reason_t>(env, [&](auto output) {
            return kmipkit_revocation_reason_create(
                    static_cast<uint32_t>(raw_code), static_cast<uint8_t>(message_present),
                    message.empty() ? nullptr : message.data(),
                    static_cast<uint64_t>(message.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_revokeRequestCreate(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_reason, jboolean has_compromise_date,
        jlong compromise_date) {
    return guarded<jlong>(env, 0, [&] {
        auto* reason = from_java_handle<kmipkit_revocation_reason_t>(raw_reason);
        kmipkit::jni::NativeHandleTransferGuard<
                kmipkit_revocation_reason_t*, decltype(&kmipkit_revocation_reason_release)>
                reason_transfer(reason, kmipkit_revocation_reason_release);
        kmipkit_unique_identifier_v1_t identifier{};
        std::vector<uint8_t> identifier_text;
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || (has_compromise_date != JNI_FALSE && has_compromise_date != JNI_TRUE)) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_revoke_request_t>(env, [&](auto output) {
            return kmipkit_revoke_request_create(
                    identifier_pointer, reason_transfer.transfer_to_consumer(),
                    static_cast<uint8_t>(has_compromise_date == JNI_TRUE),
                    static_cast<int64_t>(compromise_date), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_revokeRequestCreateV2(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_reason, jboolean has_compromise_date,
        jlong compromise_date) {
    return guarded<jlong>(env, 0, [&] {
        auto* reason = raw_reason == 0 ? nullptr : from_java_handle<kmipkit_revocation_reason_t>(raw_reason);
        kmipkit::jni::NativeHandleTransferGuard<
                kmipkit_revocation_reason_t*, decltype(&kmipkit_revocation_reason_release)>
                reason_transfer(reason, kmipkit_revocation_reason_release);
        kmipkit_unique_identifier_v1_t identifier{};
        std::vector<uint8_t> identifier_text;
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || (has_compromise_date != JNI_FALSE && has_compromise_date != JNI_TRUE)) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_revoke_request_t>(env, [&](auto output) {
            return kmipkit_revoke_request_create_v2(
                    identifier_pointer, reason_transfer.transfer_to_consumer(),
                    static_cast<uint8_t>(has_compromise_date == JNI_TRUE),
                    static_cast<int64_t>(compromise_date), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemRevoke(
        JNIEnv* env, jclass, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_revoke(
                    from_java_handle<kmipkit_revoke_request_t>(raw_request), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemEncrypt(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_parameters, jlong raw_data,
        jbyteArray raw_iv, jbyteArray raw_correlation, jint raw_init, jint raw_final,
        jbyteArray raw_additional_data) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> iv;
        std::vector<uint8_t> correlation;
        std::vector<uint8_t> additional_data;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper iv_wiper(iv);
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        kmipkit::secure::VectorWiper additional_data_wiper(additional_data);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        bool iv_present = false;
        bool correlation_present = false;
        bool additional_data_present = false;
        uint8_t init = 0;
        uint8_t final_value = 0;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || !read_optional_java_bytes(env, raw_iv, iv, &iv_present)
                || !read_optional_java_bytes(env, raw_correlation, correlation, &correlation_present)
                || !read_optional_java_bytes(env, raw_additional_data, additional_data,
                        &additional_data_present)
                || !read_optional_indicators(env, raw_init, raw_final, &init, &final_value)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t iv_span = byte_span(iv);
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation);
        const kmipkit_byte_span_v1_t additional_data_span = byte_span(additional_data);
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        const kmipkit_byte_span_v1_t* iv_pointer = iv_present ? &iv_span : nullptr;
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        const kmipkit_byte_span_v1_t* additional_data_pointer =
                additional_data_present ? &additional_data_span : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_encrypt(identifier_pointer,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_parameters),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_data), iv_pointer,
                    correlation_pointer, init, final_value, additional_data_pointer, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemDecrypt(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_parameters, jlong raw_data,
        jbyteArray raw_iv, jbyteArray raw_tag, jbyteArray raw_correlation,
        jint raw_init, jint raw_final, jbyteArray raw_additional_data) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> iv;
        std::vector<uint8_t> tag;
        std::vector<uint8_t> correlation;
        std::vector<uint8_t> additional_data;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper iv_wiper(iv);
        kmipkit::secure::VectorWiper tag_wiper(tag);
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        kmipkit::secure::VectorWiper additional_data_wiper(additional_data);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        bool iv_present = false;
        bool tag_present = false;
        bool correlation_present = false;
        bool additional_data_present = false;
        uint8_t init = 0;
        uint8_t final_value = 0;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || !read_optional_java_bytes(env, raw_iv, iv, &iv_present)
                || !read_optional_java_bytes(env, raw_tag, tag, &tag_present)
                || !read_optional_java_bytes(env, raw_correlation, correlation, &correlation_present)
                || !read_optional_java_bytes(env, raw_additional_data, additional_data,
                        &additional_data_present)
                || !read_optional_indicators(env, raw_init, raw_final, &init, &final_value)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t iv_span = byte_span(iv);
        const kmipkit_byte_span_v1_t tag_span = byte_span(tag);
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation);
        const kmipkit_byte_span_v1_t additional_data_span = byte_span(additional_data);
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        const kmipkit_byte_span_v1_t* iv_pointer = iv_present ? &iv_span : nullptr;
        const kmipkit_byte_span_v1_t* tag_pointer = tag_present ? &tag_span : nullptr;
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        const kmipkit_byte_span_v1_t* additional_data_pointer =
                additional_data_present ? &additional_data_span : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_decrypt(identifier_pointer,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_parameters),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_data), iv_pointer, tag_pointer,
                    correlation_pointer, init, final_value, additional_data_pointer, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemHash(
        JNIEnv* env, jclass, jlong raw_parameters, jlong raw_data,
        jbyteArray raw_correlation, jint raw_init, jint raw_final) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        bool correlation_present = false;
        uint8_t init = 0;
        uint8_t final_value = 0;
        if (!read_optional_java_bytes(env, raw_correlation, correlation, &correlation_present)
                || !read_optional_indicators(env, raw_init, raw_final, &init, &final_value)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation);
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_hash(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_parameters),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_data),
                    correlation_pointer, init, final_value, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemMac(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_parameters, jlong raw_data,
        jbyteArray raw_correlation, jint raw_init, jint raw_final) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        bool correlation_present = false;
        uint8_t init = 0;
        uint8_t final_value = 0;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || !read_optional_java_bytes(env, raw_correlation, correlation, &correlation_present)
                || !read_optional_indicators(env, raw_init, raw_final, &init, &final_value)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation);
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_mac(identifier_pointer,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_parameters),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_data),
                    correlation_pointer, init, final_value, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemMacVerify(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_parameters, jlong raw_data,
        jbyteArray raw_mac_data, jbyteArray raw_correlation, jint raw_init, jint raw_final) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> mac_data;
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper mac_data_wiper(mac_data);
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        bool mac_present = false;
        bool correlation_present = false;
        uint8_t init = 0;
        uint8_t final_value = 0;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || !read_optional_java_bytes(env, raw_mac_data, mac_data, &mac_present)
                || !read_optional_java_bytes(env, raw_correlation, correlation, &correlation_present)
                || !read_optional_indicators(env, raw_init, raw_final, &init, &final_value)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t mac_span = byte_span(mac_data);
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation);
        const kmipkit_byte_span_v1_t* mac_pointer = mac_present ? &mac_span : nullptr;
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_mac_verify(identifier_pointer,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_parameters),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_data), mac_pointer,
                    correlation_pointer, init, final_value, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemSign(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_parameters, jlong raw_data,
        jbyteArray raw_digested_data, jbyteArray raw_correlation, jint raw_init, jint raw_final) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> digested_data;
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper digested_data_wiper(digested_data);
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        bool digested_present = false;
        bool correlation_present = false;
        uint8_t init = 0;
        uint8_t final_value = 0;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || !read_optional_java_bytes(env, raw_digested_data, digested_data, &digested_present)
                || !read_optional_java_bytes(env, raw_correlation, correlation, &correlation_present)
                || !read_optional_indicators(env, raw_init, raw_final, &init, &final_value)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t digested_span = byte_span(digested_data);
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation);
        const kmipkit_byte_span_v1_t* digested_pointer = digested_present ? &digested_span : nullptr;
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_sign(identifier_pointer,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_parameters),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_data), digested_pointer,
                    correlation_pointer, init, final_value, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemSignV2(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_parameters, jlong raw_data,
        jbyteArray raw_digested_data, jbyteArray raw_correlation, jint raw_init, jint raw_final,
        jint raw_deterministic, jbyteArray raw_context_string, jint raw_external_mu,
        jbyteArray raw_random) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> digested_data;
        std::vector<uint8_t> correlation;
        std::vector<uint8_t> context_string;
        std::vector<uint8_t> random_bytes;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper digested_data_wiper(digested_data);
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        kmipkit::secure::VectorWiper context_string_wiper(context_string);
        kmipkit::secure::VectorWiper random_wiper(random_bytes);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        bool digested_present = false;
        bool correlation_present = false;
        bool context_present = false;
        bool random_present = false;
        uint8_t init = 0;
        uint8_t final_value = 0;
        uint8_t deterministic = 0;
        uint8_t external_mu = 0;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || !read_optional_java_bytes(env, raw_digested_data, digested_data, &digested_present)
                || !read_optional_java_bytes(env, raw_correlation, correlation, &correlation_present)
                || !read_optional_java_bytes(env, raw_context_string, context_string, &context_present)
                || !read_optional_java_bytes(env, raw_random, random_bytes, &random_present)
                || !read_optional_indicators(env, raw_init, raw_final, &init, &final_value)
                || !read_optional_indicators(
                        env, raw_deterministic, raw_external_mu, &deterministic, &external_mu)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t digested_span = byte_span(digested_data);
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation);
        const kmipkit_byte_span_v1_t context_span = byte_span(context_string);
        const kmipkit_byte_span_v1_t random_span = byte_span(random_bytes);
        const kmipkit_byte_span_v1_t* digested_pointer = digested_present ? &digested_span : nullptr;
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        const kmipkit_byte_span_v1_t* context_pointer = context_present ? &context_span : nullptr;
        const kmipkit_byte_span_v1_t* random_pointer = random_present ? &random_span : nullptr;
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_sign_v2(identifier_pointer,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_parameters),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_data), digested_pointer,
                    correlation_pointer, init, final_value, deterministic, context_pointer,
                    external_mu, random_pointer, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemSignatureVerify(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_parameters, jlong raw_data,
        jbyteArray raw_digested_data, jbyteArray raw_signature_data, jbyteArray raw_correlation,
        jint raw_init, jint raw_final) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> digested_data;
        std::vector<uint8_t> signature_data;
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper digested_data_wiper(digested_data);
        kmipkit::secure::VectorWiper signature_data_wiper(signature_data);
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        bool digested_present = false;
        bool signature_present = false;
        bool correlation_present = false;
        uint8_t init = 0;
        uint8_t final_value = 0;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || !read_optional_java_bytes(env, raw_digested_data, digested_data, &digested_present)
                || !read_optional_java_bytes(env, raw_signature_data, signature_data, &signature_present)
                || !read_optional_java_bytes(env, raw_correlation, correlation, &correlation_present)
                || !read_optional_indicators(env, raw_init, raw_final, &init, &final_value)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t digested_span = byte_span(digested_data);
        const kmipkit_byte_span_v1_t signature_span = byte_span(signature_data);
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation);
        const kmipkit_byte_span_v1_t* digested_pointer = digested_present ? &digested_span : nullptr;
        const kmipkit_byte_span_v1_t* signature_pointer = signature_present ? &signature_span : nullptr;
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_signature_verify(identifier_pointer,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_parameters),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_data), digested_pointer,
                    signature_pointer, correlation_pointer, init, final_value, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemSignatureVerifyV2(
        JNIEnv* env, jclass, jint raw_identifier_kind, jbyteArray raw_identifier_text,
        jlong raw_identifier_number, jlong raw_parameters, jlong raw_data,
        jbyteArray raw_digested_data, jbyteArray raw_signature_data, jbyteArray raw_correlation,
        jint raw_init, jint raw_final, jint raw_deterministic, jbyteArray raw_context_string,
        jint raw_external_mu, jbyteArray raw_random) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> digested_data;
        std::vector<uint8_t> signature_data;
        std::vector<uint8_t> correlation;
        std::vector<uint8_t> context_string;
        std::vector<uint8_t> random_bytes;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper digested_data_wiper(digested_data);
        kmipkit::secure::VectorWiper signature_data_wiper(signature_data);
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        kmipkit::secure::VectorWiper context_string_wiper(context_string);
        kmipkit::secure::VectorWiper random_wiper(random_bytes);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        bool digested_present = false;
        bool signature_present = false;
        bool correlation_present = false;
        bool context_present = false;
        bool random_present = false;
        uint8_t init = 0;
        uint8_t final_value = 0;
        uint8_t deterministic = 0;
        uint8_t external_mu = 0;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)
                || !read_optional_java_bytes(env, raw_digested_data, digested_data, &digested_present)
                || !read_optional_java_bytes(env, raw_signature_data, signature_data, &signature_present)
                || !read_optional_java_bytes(env, raw_correlation, correlation, &correlation_present)
                || !read_optional_java_bytes(env, raw_context_string, context_string, &context_present)
                || !read_optional_java_bytes(env, raw_random, random_bytes, &random_present)
                || !read_optional_indicators(env, raw_init, raw_final, &init, &final_value)
                || !read_optional_indicators(
                        env, raw_deterministic, raw_external_mu, &deterministic, &external_mu)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_byte_span_v1_t digested_span = byte_span(digested_data);
        const kmipkit_byte_span_v1_t signature_span = byte_span(signature_data);
        const kmipkit_byte_span_v1_t correlation_span = byte_span(correlation);
        const kmipkit_byte_span_v1_t context_span = byte_span(context_string);
        const kmipkit_byte_span_v1_t random_span = byte_span(random_bytes);
        const kmipkit_byte_span_v1_t* digested_pointer = digested_present ? &digested_span : nullptr;
        const kmipkit_byte_span_v1_t* signature_pointer = signature_present ? &signature_span : nullptr;
        const kmipkit_byte_span_v1_t* correlation_pointer =
                correlation_present ? &correlation_span : nullptr;
        const kmipkit_byte_span_v1_t* context_pointer = context_present ? &context_span : nullptr;
        const kmipkit_byte_span_v1_t* random_pointer = random_present ? &random_span : nullptr;
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_signature_verify_v2(identifier_pointer,
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_parameters),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_data), digested_pointer,
                    signature_pointer, correlation_pointer, init, final_value, deterministic,
                    context_pointer, external_mu, random_pointer, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemExtensionCount(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        if (!check_status(env, [&] {
                return kmipkit_client_batch_item_extension_count(
                        from_java_handle<kmipkit_client_batch_item_t>(raw_item), &count);
            })) {
            return static_cast<jlong>(0);
        }
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "extension count exceeds Java range");
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemExtensionIdentityAt(
        JNIEnv* env, jclass, jlong raw_item, jlong index) {
    return guarded<jlong>(env, 0, [&] {
        if (index < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_extension_identity_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_extension_identity_at(
                    from_java_handle<kmipkit_client_batch_item_t>(raw_item),
                    static_cast<uint64_t>(index), output);
        });
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemExtensionCriticalityIndicatorAt(
        JNIEnv* env, jclass, jlong raw_item, jlong index) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        if (index < 0) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        uint8_t criticality = 0;
        if (!check_status(env, [&] {
                return kmipkit_client_batch_item_extension_criticality_indicator_at(
                        from_java_handle<kmipkit_client_batch_item_t>(raw_item),
                        static_cast<uint64_t>(index), &criticality);
            })) {
            return static_cast<jboolean>(JNI_FALSE);
        }
        if (criticality > 1) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE); // COVERAGE-EXCLUDE: The FFI converts this bool to 0 or 1.
        }
        return static_cast<jboolean>(criticality == 1 ? JNI_TRUE : JNI_FALSE);
    });
}

} // extern "C"

namespace {

class ScopedJavaChars final {
public:
    ScopedJavaChars(JNIEnv* env, jstring value) noexcept
            : env_(env), value_(value), chars_(env->GetStringChars(value, nullptr)) {}

    ~ScopedJavaChars() {
        if (chars_ != nullptr) env_->ReleaseStringChars(value_, chars_);
    }

    ScopedJavaChars(const ScopedJavaChars&) = delete;
    ScopedJavaChars& operator=(const ScopedJavaChars&) = delete;

    const jchar* get() const noexcept { return chars_; }

private:
    JNIEnv* env_;
    jstring value_;
    const jchar* chars_;
};

enum class ReadinessUtf8LengthStatus { valid, invalid, too_long };

ReadinessUtf8LengthStatus readiness_utf8_length(
        JNIEnv* env, jstring value, uint64_t maximum, uint64_t* output) noexcept {
    if (value == nullptr || output == nullptr) return ReadinessUtf8LengthStatus::invalid;
    const jsize length = env->GetStringLength(value);
    if (length < 0) return ReadinessUtf8LengthStatus::invalid;
    if (static_cast<uint64_t>(length) > maximum) return ReadinessUtf8LengthStatus::too_long;
    ScopedJavaChars chars(env, value);
    if (chars.get() == nullptr) return ReadinessUtf8LengthStatus::invalid;

    uint64_t total = 0;
    for (jsize index = 0; index < length; ++index) {
        const uint32_t first = chars.get()[index];
        uint64_t width = 0;
        if (first <= 0x7f) {
            width = 1;
        } else if (first <= 0x7ff) {
            width = 2;
        } else if (first >= 0xd800 && first <= 0xdbff) {
            if (index + 1 >= length) return ReadinessUtf8LengthStatus::invalid;
            const uint32_t second = chars.get()[index + 1];
            if (second < 0xdc00 || second > 0xdfff) return ReadinessUtf8LengthStatus::invalid;
            width = 4;
            ++index;
        } else if (first >= 0xdc00 && first <= 0xdfff) {
            return ReadinessUtf8LengthStatus::invalid;
        } else {
            width = 3;
        }
        if (width > maximum - total) return ReadinessUtf8LengthStatus::too_long;
        total += width;
    }
    *output = total;
    return ReadinessUtf8LengthStatus::valid;
}

bool readiness_java_utf8(JNIEnv* env, jstring value, std::string* output,
        uint64_t remaining_bytes) {
    if (value == nullptr || output == nullptr) return false;
    uint64_t byte_length = 0;
    if (readiness_utf8_length(env, value,
            std::min(remaining_bytes, kMaximumProfileReadinessEvidenceBytes), &byte_length)
            != ReadinessUtf8LengthStatus::valid) return false;
    const jsize length = env->GetStringLength(value);
    if (length < 0) return false;
    ScopedJavaChars chars(env, value);
    if (chars.get() == nullptr) return false;

    std::string copy;
    copy.reserve(static_cast<size_t>(byte_length));
    for (jsize index = 0; index < length; ++index) {
        uint32_t codepoint = chars.get()[index];
        if (codepoint >= 0xd800 && codepoint <= 0xdbff) {
            const uint32_t second = chars.get()[++index];
            codepoint = 0x10000 + ((codepoint - 0xd800) << 10) + (second - 0xdc00);
        }
        if (codepoint <= 0x7f) {
            copy.push_back(static_cast<char>(codepoint));
        } else if (codepoint <= 0x7ff) {
            copy.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
            copy.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        } else if (codepoint <= 0xffff) {
            copy.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
            copy.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
            copy.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        } else {
            copy.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
            copy.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3f)));
            copy.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
            copy.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
        }
    }
    *output = std::move(copy);
    return true;
}

jstring readiness_string(JNIEnv* env, kmipkit_byte_span_v1_t span,
        bool present, bool required) noexcept {
    if (!present && !required) return nullptr;
    if (span.length == 0) return env->NewStringUTF("");
    jstring result = nullptr;
    if (!profile_error_text(env, span.data, span.length, required, &result)) return nullptr;
    return result;
}

jobjectArray readiness_string_array(JNIEnv* env, jsize length) noexcept {
    jclass string_class = env->FindClass("java/lang/String");
    if (string_class == nullptr) return nullptr;
    jobjectArray result = env->NewObjectArray(length, string_class, nullptr);
    env->DeleteLocalRef(string_class);
    return result;
}

bool readiness_set_string(JNIEnv* env, jobjectArray array, jsize index,
        kmipkit_byte_span_v1_t span, bool present, bool required) noexcept {
    jstring value = readiness_string(env, span, present, required);
    if (env->ExceptionCheck() || (required && value == nullptr)) return false;
    env->SetObjectArrayElement(array, index, value);
    if (value != nullptr) env->DeleteLocalRef(value);
    return !env->ExceptionCheck();
}

bool readiness_set_text(JNIEnv* env, jobjectArray array, jsize index,
        const char* value) noexcept {
    jstring text = env->NewStringUTF(value);
    if (text == nullptr || env->ExceptionCheck()) return false;
    env->SetObjectArrayElement(array, index, text);
    env->DeleteLocalRef(text);
    return !env->ExceptionCheck();
}

void throw_profile_validation_status(JNIEnv* env, int32_t status) noexcept {
    jobject details = read_profile_validation_details(env);
    if (env->ExceptionCheck()) return;
    if (details == nullptr) {
        throw_status(env, status);
        return;
    }
    jclass exception_class = env->FindClass("org/kmipkit/ProfileValidationException");
    if (exception_class == nullptr) {
        env->DeleteLocalRef(details);
        return;
    }
    jmethodID constructor = env->GetMethodID(exception_class, "<init>",
            "(Lorg/kmipkit/ProfileValidationDetails;)V");
    if (constructor != nullptr) {
        jobject exception = env->NewObject(exception_class, constructor, details);
        if (exception != nullptr) {
            env->Throw(static_cast<jthrowable>(exception));
            env->DeleteLocalRef(exception);
        }
    }
    env->DeleteLocalRef(details);
    env->DeleteLocalRef(exception_class);
}

struct ProfileValidationContextInput {
    std::vector<uint64_t> indexes;
    std::vector<jint> known_fields;
    std::vector<jint> boolean_values;
    std::vector<jlong> usage_limits_totals;
    std::vector<jlong> usage_limits_counts;
    std::vector<std::vector<uint8_t>> identifiers;
    std::vector<kmipkit_profile_object_state_v1_t> object_states;
    kmipkit_profile_validation_context_v1_t context{};

    bool initialize(JNIEnv* env, jlongArray raw_indexes, jobjectArray raw_identifiers,
            jintArray raw_known_fields, jintArray raw_boolean_values,
            jlongArray raw_usage_limits_totals, jlongArray raw_usage_limits_counts) {
        if (raw_indexes == nullptr || raw_identifiers == nullptr || raw_known_fields == nullptr
                || raw_boolean_values == nullptr || raw_usage_limits_totals == nullptr
                || raw_usage_limits_counts == nullptr) {
            throw_invalid_input(env);
            return false;
        }
        const jsize count = env->GetArrayLength(raw_identifiers);
        if (count < 0 || count > 100000 || env->GetArrayLength(raw_indexes) != count
                || env->GetArrayLength(raw_known_fields) != count
                || env->GetArrayLength(raw_boolean_values) != count
                || env->GetArrayLength(raw_usage_limits_totals) != count
                || env->GetArrayLength(raw_usage_limits_counts) != count
                || !read_long_array(env, raw_indexes, count, indexes, 100000)) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return false;
        }
        known_fields.resize(static_cast<size_t>(count));
        boolean_values.resize(static_cast<size_t>(count));
        usage_limits_totals.resize(static_cast<size_t>(count));
        usage_limits_counts.resize(static_cast<size_t>(count));
        if (count != 0) {
            env->GetIntArrayRegion(raw_known_fields, 0, count, known_fields.data());
            env->GetIntArrayRegion(raw_boolean_values, 0, count, boolean_values.data());
            env->GetLongArrayRegion(raw_usage_limits_totals, 0, count, usage_limits_totals.data());
            env->GetLongArrayRegion(raw_usage_limits_counts, 0, count, usage_limits_counts.data());
            if (env->ExceptionCheck()) return false;
        }
        identifiers.reserve(static_cast<size_t>(count));
        size_t aggregate_bytes = 0;
        for (jsize index = 0; index < count; ++index) {
            auto identifier = static_cast<jstring>(env->GetObjectArrayElement(raw_identifiers, index));
            if (identifier == nullptr || env->ExceptionCheck()) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return false;
            }
            if (env->GetStringLength(identifier) > 4096) {
                env->DeleteLocalRef(identifier);
                throw_invalid_input(env);
                return false;
            }
            identifiers.emplace_back();
            const bool valid = java_string_to_utf8(env, identifier, identifiers.back());
            env->DeleteLocalRef(identifier);
            if (!valid || identifiers.back().size() > 4096
                    || aggregate_bytes > 16 * 1024 * 1024 - identifiers.back().size()) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return false;
            }
            aggregate_bytes += identifiers.back().size();
        }
        object_states.resize(static_cast<size_t>(count)); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        for (jsize index = 0; index < count; ++index) { // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            auto& state = object_states[static_cast<size_t>(index)]; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            state.struct_size = static_cast<uint32_t>(sizeof(state)); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            state.abi_version = 1; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            state.batch_item_index = indexes[static_cast<size_t>(index)]; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            const auto& identifier = identifiers[static_cast<size_t>(index)]; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            state.unique_identifier_data = identifier.empty() ? nullptr : identifier.data(); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            state.unique_identifier_length = static_cast<uint64_t>(identifier.size()); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            state.known_fields = static_cast<uint32_t>(known_fields[static_cast<size_t>(index)]); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            state.boolean_values = static_cast<uint32_t>(boolean_values[static_cast<size_t>(index)]); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            state.usage_limits_total = usage_limits_totals[static_cast<size_t>(index)]; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            state.usage_limits_count = usage_limits_counts[static_cast<size_t>(index)]; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        }
        context.struct_size = static_cast<uint32_t>(sizeof(context)); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        context.abi_version = 1; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        context.object_states = object_states.empty() ? nullptr : object_states.data(); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        context.object_state_count = static_cast<uint64_t>(object_states.size()); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        return true;
    }
};

} // namespace

extern "C" {

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileReadinessCreate(
        JNIEnv* env, jclass, jstring profile_id, jobjectArray raw_requirement_ids,
        jbooleanArray raw_passed) {
    return guarded<jlong>(env, 0, [&] {
        if (profile_id == nullptr || raw_requirement_ids == nullptr || raw_passed == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_requirement_ids);
        if (count < 0 || static_cast<uint64_t>(count) > kMaximumNativeInputArrayElements
                || env->GetArrayLength(raw_passed) != count) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "profile evidence exceeds the configured limit");
            return static_cast<jlong>(0);
        }
        uint64_t total_bytes = 0;
        const auto profile_length_status = readiness_utf8_length(
                env, profile_id, kMaximumTextBytes, &total_bytes);
        if (profile_length_status == ReadinessUtf8LengthStatus::too_long) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "profile evidence exceeds the configured limit");
            return static_cast<jlong>(0);
        }
        if (profile_length_status != ReadinessUtf8LengthStatus::valid) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        for (jsize index = 0; index < count; ++index) {
            jstring item = static_cast<jstring>(env->GetObjectArrayElement(raw_requirement_ids, index));
            if (env->ExceptionCheck() || item == nullptr) {
                if (item != nullptr) env->DeleteLocalRef(item);
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            uint64_t length = 0;
            const auto length_status = readiness_utf8_length(
                    env, item, kMaximumProfileReadinessEvidenceBytes - total_bytes, &length);
            env->DeleteLocalRef(item);
            if (length_status == ReadinessUtf8LengthStatus::too_long) {
                throw_java(env, "org/kmipkit/ResourceLimitException", "profile evidence exceeds the configured limit");
                return static_cast<jlong>(0);
            }
            if (length_status != ReadinessUtf8LengthStatus::valid) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            total_bytes += length;
        }
        std::string profile;
        if (!readiness_java_utf8(env, profile_id, &profile, total_bytes)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<jboolean> passed(static_cast<size_t>(count));
        if (count != 0) {
            env->GetBooleanArrayRegion(raw_passed, 0, count, passed.data());
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
        }
        std::vector<std::string> identifiers;
        std::vector<kmipkit_profile_evidence_record_v1_t> records(static_cast<size_t>(count));
        identifiers.reserve(static_cast<size_t>(count));
        for (jsize index = 0; index < count; ++index) {
            jstring item = static_cast<jstring>(env->GetObjectArrayElement(raw_requirement_ids, index));
            std::string identifier;
            if (!readiness_java_utf8(env, item, &identifier, total_bytes)) {
                if (item != nullptr) env->DeleteLocalRef(item);
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            env->DeleteLocalRef(item);
            total_bytes -= static_cast<uint64_t>(identifier.size());
            identifiers.push_back(std::move(identifier));
            auto& record = records[static_cast<size_t>(index)];
            record.struct_size = static_cast<uint32_t>(sizeof(record));
            record.abi_version = 1;
            const auto& text = identifiers.back();
            record.requirement_id.data = reinterpret_cast<const uint8_t*>(text.data());
            record.requirement_id.length = static_cast<uint64_t>(text.size());
            record.passed = passed[static_cast<size_t>(index)] == JNI_TRUE ? 1 : 0;
        }
        kmipkit_byte_span_v1_t profile_span{};
        profile_span.data = reinterpret_cast<const uint8_t*>(profile.data());
        profile_span.length = static_cast<uint64_t>(profile.size());
        kmipkit_profile_readiness_t* handle = nullptr;
        if (!check_status(env, [&] {
            return kmipkit_profile_readiness_evaluate_v1(
                    &profile_span, records.data(), static_cast<uint64_t>(records.size()), &handle);
        })) return static_cast<jlong>(0);
        return to_java_handle(handle);
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileReadinessView(
        JNIEnv* env, jclass, jlong raw_handle) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        auto* handle = from_java_handle<kmipkit_profile_readiness_t>(raw_handle);
        kmipkit_profile_readiness_view_v1_t view{};
        view.struct_size = static_cast<uint32_t>(sizeof(view));
        view.abi_version = 1;
        if (!check_status(env, [&] { return kmipkit_profile_readiness_view_get_v1(handle, &view); })) {
            return static_cast<jobjectArray>(nullptr);
        }
        if (view.target_selected > 1 || view.runtime_validation_available > 1
                || view.requirement_records_complete > 1 || view.published_claim > 1
                || view.blocker_count > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = readiness_string_array(env, 7);
        if (result == nullptr) return static_cast<jobjectArray>(nullptr);
        const bool ok = readiness_set_string(env, result, 0, view.profile_id, true, true)
                && readiness_set_string(env, result, 1, view.effective_state, true, true)
                && readiness_set_text(env, result, 2, view.target_selected ? "true" : "false")
                && readiness_set_text(env, result, 3, view.runtime_validation_available ? "true" : "false")
                && readiness_set_text(env, result, 4, view.requirement_records_complete ? "true" : "false")
                && readiness_set_text(env, result, 5, view.published_claim ? "true" : "false");
        if (!ok) return static_cast<jobjectArray>(nullptr);
        const std::string count = std::to_string(view.blocker_count);
        readiness_set_text(env, result, 6, count.c_str());
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileReadinessBlockerAt(
        JNIEnv* env, jclass, jlong raw_handle, jlong raw_index) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        if (raw_index < 0) { throw_invalid_input(env); return static_cast<jobjectArray>(nullptr); }
        auto* handle = from_java_handle<kmipkit_profile_readiness_t>(raw_handle);
        kmipkit_profile_readiness_blocker_view_v1_t view{};
        view.struct_size = static_cast<uint32_t>(sizeof(view)); view.abi_version = 1;
        if (!check_status(env, [&] { return kmipkit_profile_readiness_blocker_at_v1(handle, static_cast<uint64_t>(raw_index), &view); })) return static_cast<jobjectArray>(nullptr);
        jobjectArray result = readiness_string_array(env, 6);
        if (result == nullptr) return static_cast<jobjectArray>(nullptr);
        if (!readiness_set_string(env,result,0,view.kind,true,true) || !readiness_set_string(env,result,1,view.message,true,true)
                || !readiness_set_string(env,result,2,view.requirement_id,view.requirement_id_present==1,false)
                || !readiness_set_string(env,result,3,view.profile_id,view.profile_id_present==1,false)
                || !readiness_set_string(env,result,4,view.test_id,view.test_id_present==1,false)
                || !readiness_set_string(env,result,5,view.source_clause_id,view.source_clause_id_present==1,false)) return static_cast<jobjectArray>(nullptr);
        if (view.requirement_id_present>1 || view.profile_id_present>1 || view.test_id_present>1 || view.source_clause_id_present>1) {
            throw_invalid_input(env); return static_cast<jobjectArray>(nullptr);
        }
        return result;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileReadinessRelease(
        JNIEnv*, jclass, jlong raw_handle) {
    kmipkit_profile_readiness_release(from_java_handle<kmipkit_profile_readiness_t>(raw_handle));
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileCatalogTableCount(
        JNIEnv* env, jclass, jint table) {
    return guarded<jlong>(env, 0, [&] {
        if (table < 1 || table > 3) { throw_invalid_input(env); return static_cast<jlong>(0); }
        uint64_t count = 0;
        if (!check_status(env, [&] { return kmipkit_profile_catalog_table_count_v1(static_cast<uint32_t>(table), &count); })) return static_cast<jlong>(0);
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) { throw_invalid_input(env); return static_cast<jlong>(0); }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileCatalogRow(
        JNIEnv* env, jclass, jint table, jlong raw_index) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        if (table < 1 || table > 3 || raw_index < 0) { throw_invalid_input(env); return static_cast<jobjectArray>(nullptr); }
        kmipkit_profile_catalog_row_view_v1_t row{}; row.struct_size=static_cast<uint32_t>(sizeof(row)); row.abi_version=1;
        if (!check_status(env,[&]{return kmipkit_profile_catalog_row_at_v1(static_cast<uint32_t>(table),static_cast<uint64_t>(raw_index),&row);})) return static_cast<jobjectArray>(nullptr);
        const jsize length=table==1?5:(table==2?8:4); jobjectArray result=readiness_string_array(env,length); if(result==nullptr)return static_cast<jobjectArray>(nullptr);
        bool ok=false;
        if(table==1) ok=readiness_set_string(env,result,0,row.profile_id,true,true)&&readiness_set_string(env,result,1,row.name,true,true)&&readiness_set_string(env,result,2,row.applicability,true,true)&&readiness_set_string(env,result,3,row.claim_state,true,true)&&readiness_set_text(env,result,4,row.selected_target?"true":"false");
        else if(table==2) ok=readiness_set_string(env,result,0,row.requirement_id,true,true)&&readiness_set_string(env,result,1,row.source_keyword,row.source_keyword_present==1,false)&&readiness_set_string(env,result,2,row.source_force,row.source_force_present==1,false)&&readiness_set_string(env,result,3,row.source_gap_id,row.source_gap_id_present==1,false)&&readiness_set_string(env,result,4,row.source_locator,row.source_locator_present==1,false)&&readiness_set_string(env,result,5,row.verification_category,true,true)&&readiness_set_string(env,result,6,row.scope_state,true,true)&&readiness_set_text(env,result,7,row.has_accepted_deviation?"true":"false");
        else ok=readiness_set_string(env,result,0,row.test_id,true,true)&&readiness_set_string(env,result,1,row.official_case_id,true,true)&&readiness_set_string(env,result,2,row.mandatory_status,true,true)&&readiness_set_string(env,result,3,row.fixture_availability,true,true);
        if(!ok)return static_cast<jobjectArray>(nullptr); return result;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileCatalogRelationCount(
        JNIEnv* env,jclass,jint table,jlong row,jint relation) {
    return guarded<jlong>(env,0,[&]{if(table<1||table>3||row<0||relation<1||relation>10){throw_invalid_input(env);return static_cast<jlong>(0);}uint64_t count=0;if(!check_status(env,[&]{return kmipkit_profile_catalog_relation_count_v1(static_cast<uint32_t>(table),static_cast<uint64_t>(row),static_cast<uint32_t>(relation),&count);}))return static_cast<jlong>(0);if(count>static_cast<uint64_t>(std::numeric_limits<jlong>::max())){throw_invalid_input(env);return static_cast<jlong>(0);}return static_cast<jlong>(count);});
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileCatalogRelationRow(
        JNIEnv* env,jclass,jint table,jlong row,jint relation,jlong index) {
    return guarded<jobjectArray>(env,nullptr,[&]{if(table<1||table>3||row<0||relation<1||relation>10||index<0){throw_invalid_input(env);return static_cast<jobjectArray>(nullptr);}kmipkit_profile_catalog_row_view_v1_t item{};item.struct_size=static_cast<uint32_t>(sizeof(item));item.abi_version=1;if(!check_status(env,[&]{return kmipkit_profile_catalog_relation_at_v1(static_cast<uint32_t>(table),static_cast<uint64_t>(row),static_cast<uint32_t>(relation),static_cast<uint64_t>(index),&item);}))return static_cast<jobjectArray>(nullptr);jsize length=item.row_kind==5?1:(item.row_kind==4?3:4);jobjectArray result=readiness_string_array(env,length);if(result==nullptr)return static_cast<jobjectArray>(nullptr);bool ok=false;if(item.row_kind==5)ok=readiness_set_string(env,result,0,item.text_value,true,true);else if(item.row_kind==4)ok=readiness_set_string(env,result,0,item.requirement_id,true,true)&&readiness_set_string(env,result,1,item.source_clause_id,true,true)&&readiness_set_string(env,result,2,item.scope_state,true,true);else if(item.row_kind==3)ok=readiness_set_string(env,result,0,item.test_id,true,true)&&readiness_set_string(env,result,1,item.official_case_id,true,true)&&readiness_set_string(env,result,2,item.mandatory_status,true,true)&&readiness_set_string(env,result,3,item.fixture_availability,true,true);if(!ok){throw_invalid_input(env);return static_cast<jobjectArray>(nullptr);}return result;});
}

} // extern "C"

namespace {

using OwnedSuccessResponseTtlv = std::unique_ptr<
        kmipkit_ttlv_structure_t, decltype(&kmipkit_ttlv_structure_release)>;
using SuccessResponseTtlvGetter = int32_t (*)(
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_ttlv_structure_t**);

OwnedSuccessResponseTtlv successful_response_ttlv_or_throw(
        JNIEnv* env, kmipkit_client_batch_item_response_t* item, uint8_t expected_present,
        SuccessResponseTtlvGetter getter) {
    uint8_t present = 0;
    kmipkit_ttlv_structure_t* response_ttlv = nullptr;
    const int32_t status = getter(item, &present, &response_ttlv);
    OwnedSuccessResponseTtlv owner(response_ttlv, &kmipkit_ttlv_structure_release);
    if (status != 0) {
        throw_status(env, status);
        return owner;
    }
    if (present != expected_present || present > 1
            || (present == 1 && response_ttlv == nullptr)
            || (present == 0 && response_ttlv != nullptr)) {
        throw_invalid_input(env);
        return owner;
    }
    return owner;
}

} // namespace

extern "C" {

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_release(
        JNIEnv* env, jclass, jint kind, jlong raw_handle) {
    guarded<int>(env, 0, [&] {
        if (raw_handle == 0) {
            return 0;
        }
        switch (kind) {
        case 1: kmipkit_extension_identity_release(from_java_handle<kmipkit_extension_identity_t>(raw_handle)); break;
        case 2: kmipkit_extension_compatibility_release(from_java_handle<kmipkit_extension_compatibility_t>(raw_handle)); break;
        case 3:
        case 20: kmipkit_ttlv_path_release(from_java_handle<kmipkit_ttlv_path_t>(raw_handle)); break;
        case 4: kmipkit_extension_discriminator_release(from_java_handle<kmipkit_extension_discriminator_t>(raw_handle)); break;
        case 5: kmipkit_extension_schema_release(from_java_handle<kmipkit_extension_schema_t>(raw_handle)); break;
        case 6: kmipkit_extension_information_release(from_java_handle<kmipkit_extension_information_t>(raw_handle)); break;
        case 7: kmipkit_extension_definition_release(from_java_handle<kmipkit_extension_definition_t>(raw_handle)); break;
        case 8: kmipkit_client_extension_registry_release(from_java_handle<kmipkit_client_extension_registry_t>(raw_handle)); break;
        case 9: kmipkit_client_configuration_release(from_java_handle<kmipkit_client_configuration_t>(raw_handle)); break;
        case 10: kmipkit_validated_extension_value_release(from_java_handle<kmipkit_validated_extension_value_t>(raw_handle)); break;
        case 11: kmipkit_registered_extension_value_release(from_java_handle<kmipkit_registered_extension_value_t>(raw_handle)); break;
        case 12: kmipkit_client_request_message_extension_release(from_java_handle<kmipkit_client_request_message_extension_t>(raw_handle)); break;
        case 13: kmipkit_client_batch_item_release(from_java_handle<kmipkit_client_batch_item_t>(raw_handle)); break;
        case 14: kmipkit_ttlv_value_release(from_java_handle<kmipkit_ttlv_value_t>(raw_handle)); break;
        case 15: kmipkit_ttlv_structure_release(from_java_handle<kmipkit_ttlv_structure_t>(raw_handle)); break;
        case 16: kmipkit_ttlv_item_release(from_java_handle<kmipkit_ttlv_item_t>(raw_handle)); break;
        case 17: kmipkit_ttlv_structure_view_release(from_java_handle<kmipkit_ttlv_structure_view_t>(raw_handle)); break;
        case 18: kmipkit_ttlv_item_view_release(from_java_handle<kmipkit_ttlv_item_view_t>(raw_handle)); break;
        case 19: kmipkit_ttlv_value_view_release(from_java_handle<kmipkit_ttlv_value_view_t>(raw_handle)); break;
        case 21: kmipkit_raw_tag_release(from_java_handle<kmipkit_raw_tag_t>(raw_handle)); break;
        case 22: kmipkit_tag_release(from_java_handle<kmipkit_tag_t>(raw_handle)); break;
        case 23: kmipkit_extension_child_rule_release(from_java_handle<kmipkit_extension_child_rule_t>(raw_handle)); break;
        case 24: kmipkit_extension_order_constraint_release(from_java_handle<kmipkit_extension_order_constraint_t>(raw_handle)); break;
        case 25: kmipkit_extension_recognition_release(from_java_handle<kmipkit_extension_recognition_t>(raw_handle)); break;
        case 26: kmipkit_codec_limits_release(from_java_handle<kmipkit_codec_limits_t>(raw_handle)); break;
        case 27: kmipkit_transport_config_release(from_java_handle<kmipkit_transport_config_t>(raw_handle)); break;
        case 28: kmipkit_client_release(from_java_handle<kmipkit_client_t>(raw_handle)); break;
        case 29: kmipkit_client_batch_release(from_java_handle<kmipkit_client_batch_t>(raw_handle)); break;
        case 30: kmipkit_client_batch_response_release(from_java_handle<kmipkit_client_batch_response_t>(raw_handle)); break;
        case 31: kmipkit_client_batch_item_response_release(from_java_handle<kmipkit_client_batch_item_response_t>(raw_handle)); break;
        case 32: kmipkit_register_request_release(from_java_handle<kmipkit_register_request_t>(raw_handle)); break;
        case 33: kmipkit_split_key_reference_release(from_java_handle<kmipkit_split_key_reference_t>(raw_handle)); break;
        case 34: kmipkit_usage_allocation_context_release(from_java_handle<kmipkit_usage_allocation_context_t>(raw_handle)); break;
        case 35: kmipkit_revocation_reason_release(from_java_handle<kmipkit_revocation_reason_t>(raw_handle)); break;
        case 36: kmipkit_revoke_request_release(from_java_handle<kmipkit_revoke_request_t>(raw_handle)); break;
        case 37: kmipkit_client_async_operation_outcome_release(
                from_java_handle<kmipkit_client_async_operation_outcome_t>(raw_handle)); break;
        case 38: kmipkit_request_message_release(from_java_handle<kmipkit_request_message_t>(raw_handle)); break;
        case 39: kmipkit_request_header_view_release(from_java_handle<kmipkit_request_header_view_t>(raw_handle)); break;
        case 40: kmipkit_request_batch_item_release(from_java_handle<kmipkit_request_batch_item_view_t>(raw_handle)); break;
        case 41: kmipkit_message_extension_view_release(from_java_handle<kmipkit_message_extension_view_t>(raw_handle)); break;
        case 42: kmipkit_response_message_release(from_java_handle<kmipkit_response_message_t>(raw_handle)); break;
        case 43: kmipkit_response_header_view_release(from_java_handle<kmipkit_response_header_view_t>(raw_handle)); break;
        case 44: kmipkit_response_batch_item_release(from_java_handle<kmipkit_response_batch_item_view_t>(raw_handle)); break;
        case 45: kmipkit_nonce_release(from_java_handle<kmipkit_nonce_t>(raw_handle)); break;
        case 46: kmipkit_credential_release(from_java_handle<kmipkit_credential_t>(raw_handle)); break;
        case 47: kmipkit_attestation_credential_release(
                from_java_handle<kmipkit_attestation_credential_t>(raw_handle)); break;
        case 48: kmipkit_authentication_release(
                from_java_handle<kmipkit_authentication_t>(raw_handle)); break;
        case 49: kmipkit_credential_view_release(
                from_java_handle<kmipkit_credential_view_t>(raw_handle)); break;
        case 50: kmipkit_device_credential_release(
                from_java_handle<kmipkit_device_credential_t>(raw_handle)); break;
        case 51: kmipkit_username_and_password_credential_release(
                from_java_handle<kmipkit_username_and_password_credential_t>(raw_handle)); break;
        case 52: kmipkit_secret_bytes_release(
                from_java_handle<kmipkit_secret_bytes_t>(raw_handle)); break;
        case 53: kmipkit_secret_text_release(
                from_java_handle<kmipkit_secret_text_t>(raw_handle)); break;
        case 54: kmipkit_hashed_password_credential_release(
                from_java_handle<kmipkit_hashed_password_credential_t>(raw_handle)); break;
        case 55: kmipkit_credential_value_release(
                from_java_handle<kmipkit_credential_value_t>(raw_handle)); break;
        case 56: kmipkit_cancel_request_release(
                from_java_handle<kmipkit_cancel_request_t>(raw_handle)); break;
        case 57: kmipkit_poll_request_release(
                from_java_handle<kmipkit_poll_request_t>(raw_handle)); break;
        case 58: kmipkit_process_request_release(
                from_java_handle<kmipkit_process_request_t>(raw_handle)); break;
        case 59: kmipkit_query_async_requests_request_release(
                from_java_handle<kmipkit_query_async_requests_request_t>(raw_handle)); break;
        case 60: kmipkit_add_attribute_request_release(
                from_java_handle<kmipkit_add_attribute_request_t>(raw_handle)); break;
        case 61: kmipkit_adjust_attribute_request_release(
                from_java_handle<kmipkit_adjust_attribute_request_t>(raw_handle)); break;
        case 62: kmipkit_delete_attribute_request_release(
                from_java_handle<kmipkit_delete_attribute_request_t>(raw_handle)); break;
        case 63: kmipkit_modify_attribute_request_release(
                from_java_handle<kmipkit_modify_attribute_request_t>(raw_handle)); break;
        case 64: kmipkit_set_attribute_request_release(
                from_java_handle<kmipkit_set_attribute_request_t>(raw_handle)); break;
        case 65: kmipkit_get_attributes_request_release(
                from_java_handle<kmipkit_get_attributes_request_t>(raw_handle)); break;
        case 66: kmipkit_get_attribute_list_request_release(
                from_java_handle<kmipkit_get_attribute_list_request_t>(raw_handle)); break;
        case 67: kmipkit_attribute_set_release(
                from_java_handle<kmipkit_attribute_set_t>(raw_handle)); break;
        case 68: kmipkit_hashed_password_timestamp_sequence_release(
                from_java_handle<kmipkit_hashed_password_timestamp_sequence_t>(raw_handle)); break;
        case 69: kmipkit_cryptographic_parameters_release(
                from_java_handle<kmipkit_cryptographic_parameters_t>(raw_handle)); break;
        case 70: kmipkit_validation_report_release(
                from_java_handle<kmipkit_validation_report_t>(raw_handle)); break;
        case 71: kmipkit_symmetric_key_builder_release(
                from_java_handle<kmipkit_symmetric_key_builder_t>(raw_handle)); break;
        case 72: kmipkit_crypto_operation_builder_release(
                from_java_handle<kmipkit_crypto_operation_builder_t>(raw_handle)); break;
        case 73: kmipkit_create_key_pair_builder_release(
                from_java_handle<kmipkit_create_key_pair_builder_t>(raw_handle)); break;
        case 74: kmipkit_set_attribute_builder_release(
                from_java_handle<kmipkit_set_attribute_builder_t>(raw_handle)); break;
        case 75: kmipkit_add_attribute_builder_release(
                from_java_handle<kmipkit_add_attribute_builder_t>(raw_handle)); break;
        case 76: kmipkit_delete_attribute_builder_release(
                from_java_handle<kmipkit_delete_attribute_builder_t>(raw_handle)); break;
        case 77: kmipkit_lease_context_release(from_java_handle<kmipkit_lease_context_t>(raw_handle)); break;
        case 78: kmipkit_client_listener_release(from_java_handle<kmipkit_client_listener_t>(raw_handle)); break;
        case 79: kmipkit_client_listener_connection_release(from_java_handle<kmipkit_client_listener_connection_t>(raw_handle)); break;
        case 80: kmipkit_role_reversed_session_release(from_java_handle<kmipkit_role_reversed_session_t>(raw_handle)); break;
        case 81: kmipkit_incoming_server_batch_release(from_java_handle<kmipkit_incoming_server_batch_t>(raw_handle)); break;
        case 82: kmipkit_server_request_dispatcher_release(from_java_handle<kmipkit_server_request_dispatcher_t>(raw_handle)); break;
        case 83: kmipkit_create_builder_release(
                from_java_handle<kmipkit_create_builder_t>(raw_handle)); break;
        case 84: kmipkit_kmip30_operation_builder_release(
                from_java_handle<kmipkit_kmip30_operation_builder_t>(raw_handle)); break;
        case 85: kmipkit_create_credential_object_release(
                from_java_handle<kmipkit_create_credential_object_t>(raw_handle)); break;
        case 86: kmipkit_one_time_password_credential_release(
                from_java_handle<kmipkit_one_time_password_credential_t>(raw_handle)); break;
        case 87: kmipkit_async_request_entry_release(
                from_java_handle<kmipkit_async_request_entry_t>(raw_handle)); break;
        case 88: kmipkit_derivation_parameters_builder_release(
                from_java_handle<kmipkit_derivation_parameters_builder_t>(raw_handle)); break;
        case 89: kmipkit_defaults_information_builder_release(
                from_java_handle<kmipkit_defaults_information_builder_t>(raw_handle)); break;
        default: throw_invalid_input(env); break;
        }
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionIdentityCreate(
        JNIEnv* env, jclass, jstring vendor, jstring name, jstring version) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> vendor_bytes, name_bytes, version_bytes;
        if (!java_string_to_utf8(env, vendor, vendor_bytes)
                || !java_string_to_utf8(env, name, name_bytes)
                || !java_string_to_utf8(env, version, version_bytes)) return static_cast<jlong>(0);
        return return_handle<kmipkit_extension_identity_t>(env, [&](auto output) {
            return kmipkit_extension_identity_create(
                    vendor_bytes.data(), vendor_bytes.size(), name_bytes.data(), name_bytes.size(),
                    version_bytes.data(), version_bytes.size(), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_compatibilityCreate(
        JNIEnv* env, jclass, jint min_major, jint min_minor, jint max_major, jint max_minor,
        jstring minimum, jstring maximum) {
    return guarded<jlong>(env, 0, [&] {
        if (min_major < 0 || min_major > UINT8_MAX || min_minor < 0 || min_minor > UINT8_MAX
                || max_major < 0 || max_major > UINT8_MAX || max_minor < 0 || max_minor > UINT8_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> minimum_bytes, maximum_bytes;
        if (!java_string_to_utf8(env, minimum, minimum_bytes)
                || !java_string_to_utf8(env, maximum, maximum_bytes)) return static_cast<jlong>(0);
        return return_handle<kmipkit_extension_compatibility_t>(env, [&](auto output) {
            return kmipkit_extension_compatibility_create(
                    static_cast<uint8_t>(min_major), static_cast<uint8_t>(min_minor),
                    static_cast<uint8_t>(max_major), static_cast<uint8_t>(max_minor),
                    minimum_bytes.data(), minimum_bytes.size(), maximum_bytes.data(), maximum_bytes.size(), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvPathCreate(
        JNIEnv* env, jclass, jlong first_tag_handle) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t tag = 0;
        if (!read_tag(env, first_tag_handle, &tag)) return static_cast<jlong>(0);
        return return_handle<kmipkit_ttlv_path_t>(env, [&](auto output) {
            return kmipkit_ttlv_path_create(tag, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvPathWithChildTag(
        JNIEnv* env, jclass, jlong raw_path, jlong raw_tag) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t tag = 0;
        if (!read_tag(env, raw_tag, &tag)) return static_cast<jlong>(0);
        return return_handle<kmipkit_ttlv_path_t>(env, [&](auto output) {
            return kmipkit_ttlv_path_with_child_tag(
                    from_java_handle<kmipkit_ttlv_path_t>(raw_path), tag, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_discriminatorCreate(
        JNIEnv* env, jclass, jlong raw_path, jlong raw_scalar) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_discriminator_t>(env, [&](auto output) {
            return kmipkit_extension_discriminator_create(
                    from_java_handle<kmipkit_ttlv_path_t>(raw_path),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_scalar), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionSchemaScalar(
        JNIEnv* env, jclass, jint item_type) {
    return guarded<jlong>(env, 0, [&] {
        if (item_type < 0 || item_type > UINT32_MAX) { throw_invalid_input(env); return static_cast<jlong>(0); }
        return return_handle<kmipkit_extension_schema_t>(env, [&](auto output) {
            return kmipkit_extension_schema_scalar(static_cast<uint32_t>(item_type), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionSchemaStructure(
        JNIEnv* env, jclass, jlongArray child_handles, jlongArray constraint_handles,
        jboolean preserve_children) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<kmipkit_extension_child_rule_t*> children;
        std::vector<kmipkit_extension_order_constraint_t*> constraints;
        if (!read_handle_array(env, child_handles, children)
                || !read_handle_array(env, constraint_handles, constraints)) return static_cast<jlong>(0);
        return return_handle<kmipkit_extension_schema_t>(env, [&](auto output) {
            return kmipkit_extension_schema_structure(
                    children.data(), children.size(), constraints.data(), constraints.size(),
                    preserve_children == JNI_TRUE ? 1 : 0, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionChildRuleRequired(
        JNIEnv* env, jclass, jlong raw_tag, jlong raw_schema) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t tag = 0;
        if (!read_tag(env, raw_tag, &tag)) return static_cast<jlong>(0);
        return return_handle<kmipkit_extension_child_rule_t>(env, [&](auto output) {
            return kmipkit_extension_child_rule_required(
                    tag, from_java_handle<kmipkit_extension_schema_t>(raw_schema), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionChildRuleOptional(
        JNIEnv* env, jclass, jlong raw_tag, jlong raw_schema) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t tag = 0;
        if (!read_tag(env, raw_tag, &tag)) return static_cast<jlong>(0);
        return return_handle<kmipkit_extension_child_rule_t>(env, [&](auto output) {
            return kmipkit_extension_child_rule_optional(
                    tag, from_java_handle<kmipkit_extension_schema_t>(raw_schema), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionChildRuleRepeated(
        JNIEnv* env, jclass, jlong raw_tag, jlong raw_schema) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t tag = 0;
        if (!read_tag(env, raw_tag, &tag)) return static_cast<jlong>(0);
        return return_handle<kmipkit_extension_child_rule_t>(env, [&](auto output) {
            return kmipkit_extension_child_rule_repeated(
                    tag, from_java_handle<kmipkit_extension_schema_t>(raw_schema), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionOrderConstraintCreate(
        JNIEnv* env, jclass, jlong raw_before, jlong raw_after) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t before = 0, after = 0;
        if (!read_tag(env, raw_before, &before) || !read_tag(env, raw_after, &after)) return static_cast<jlong>(0);
        return return_handle<kmipkit_extension_order_constraint_t>(env, [&](auto output) {
            return kmipkit_extension_order_constraint_create(before, after, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionSchemaMinimumLength(
        JNIEnv* env, jclass, jlong raw_schema, jlong value) {
    return guarded<jlong>(env, 0, [&] {
        if (value < 0) { throw_invalid_input(env); return static_cast<jlong>(0); }
        return return_handle<kmipkit_extension_schema_t>(env, [&](auto output) {
            return kmipkit_extension_schema_minimum_length(
                    from_java_handle<kmipkit_extension_schema_t>(raw_schema),
                    static_cast<uint64_t>(value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionSchemaMaximumLength(
        JNIEnv* env, jclass, jlong raw_schema, jlong value) {
    return guarded<jlong>(env, 0, [&] {
        if (value < 0) { throw_invalid_input(env); return static_cast<jlong>(0); }
        return return_handle<kmipkit_extension_schema_t>(env, [&](auto output) {
            return kmipkit_extension_schema_maximum_length(
                    from_java_handle<kmipkit_extension_schema_t>(raw_schema),
                    static_cast<uint64_t>(value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionSchemaSignedRange(
        JNIEnv* env, jclass, jlong raw_schema, jlong minimum, jlong maximum) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_schema_t>(env, [&](auto output) {
            return kmipkit_extension_schema_signed_numeric_range(
                    from_java_handle<kmipkit_extension_schema_t>(raw_schema), minimum, maximum, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionSchemaUnsignedRange(
        JNIEnv* env, jclass, jlong raw_schema, jlong minimum, jlong maximum) {
    return guarded<jlong>(env, 0, [&] {
        if (minimum < 0 || maximum < 0) { throw_invalid_input(env); return static_cast<jlong>(0); }
        return return_handle<kmipkit_extension_schema_t>(env, [&](auto output) {
            return kmipkit_extension_schema_unsigned_numeric_range(
                    from_java_handle<kmipkit_extension_schema_t>(raw_schema),
                    static_cast<uint64_t>(minimum), static_cast<uint64_t>(maximum), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionSchemaAllowedEnumeration(
        JNIEnv* env, jclass, jlong raw_schema, jint value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_schema_t>(env, [&](auto output) {
            return kmipkit_extension_schema_allowed_enumeration(
                    from_java_handle<kmipkit_extension_schema_t>(raw_schema),
                    static_cast<uint32_t>(value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionSchemaAllowedBitMask(
        JNIEnv* env, jclass, jlong raw_schema, jint value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_schema_t>(env, [&](auto output) {
            return kmipkit_extension_schema_allowed_bit_mask(
                    from_java_handle<kmipkit_extension_schema_t>(raw_schema),
                    static_cast<uint32_t>(value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionSchemaRequiredBitMask(
        JNIEnv* env, jclass, jlong raw_schema, jint value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_schema_t>(env, [&](auto output) {
            return kmipkit_extension_schema_required_bit_mask(
                    from_java_handle<kmipkit_extension_schema_t>(raw_schema),
                    static_cast<uint32_t>(value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionDefinitionCreate(
        JNIEnv* env, jclass, jlong raw_identity, jlong raw_compatibility,
        jlong raw_discriminator, jlong raw_schema) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_definition_t>(env, [&](auto output) {
            return kmipkit_extension_definition_create(
                    from_java_handle<kmipkit_extension_identity_t>(raw_identity),
                    from_java_handle<kmipkit_extension_compatibility_t>(raw_compatibility),
                    from_java_handle<kmipkit_extension_discriminator_t>(raw_discriminator),
                    from_java_handle<kmipkit_extension_schema_t>(raw_schema), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionDefinitionValidate(
        JNIEnv* env, jclass, jlong raw_definition, jlong raw_value, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        return return_handle<kmipkit_validated_extension_value_t>(env, [&](auto output) {
            return kmipkit_extension_definition_validate(
                    from_java_handle<kmipkit_extension_definition_t>(raw_definition),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_value), output, limits.get());
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientConfigurationCreate(
        JNIEnv* env, jclass, jlong raw_registry) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_configuration_t>(env, [&](auto output) {
            return kmipkit_client_configuration_create(
                    from_java_handle<kmipkit_client_extension_registry_t>(raw_registry), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientConfigurationWithWireEncoding(
        JNIEnv* env, jclass, jlong raw_configuration, jint encoding) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_configuration_t>(env, [&](auto output) {
            return kmipkit_client_configuration_with_wire_encoding(
                    from_java_handle<kmipkit_client_configuration_t>(raw_configuration),
                    static_cast<kmipkit_wire_encoding_t>(encoding), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientConfigurationWithProtocolVersion(
        JNIEnv* env, jclass, jlong raw_configuration, jint major, jint minor) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_configuration_t>(env, [&](auto output) {
            return kmipkit_client_configuration_with_protocol_version(
                    from_java_handle<kmipkit_client_configuration_t>(raw_configuration),
                    static_cast<int32_t>(major), static_cast<int32_t>(minor), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientConfigurationWithStrictEndpointRole(
        JNIEnv* env, jclass, jlong configuration) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_configuration_t>(env, [&](auto output) {
            return kmipkit_client_configuration_with_strict_endpoint_role_v1(
                    from_java_handle<kmipkit_client_configuration_t>(configuration), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientConfigurationWithServerHashedPasswordSecrets(
        JNIEnv* env, jclass, jlong raw_configuration, jbyteArray raw_s1, jbyteArray raw_s2) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_s1 == nullptr || raw_s2 == nullptr
                || env->GetArrayLength(raw_s1) > 64 || env->GetArrayLength(raw_s2) > 64) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> s1, s2;
        kmipkit::secure::VectorWiper wipe_s1(s1);
        kmipkit::secure::VectorWiper wipe_s2(s2);
        bool first = false, second = false;
        if (!read_optional_java_bytes(env, raw_s1, s1, &first)
                || !read_optional_java_bytes(env, raw_s2, s2, &second)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_configuration_t>(env, [&](auto output) {
            return kmipkit_client_configuration_with_server_hashed_password_secrets_v1(
                    from_java_handle<kmipkit_client_configuration_t>(raw_configuration),
                    s1.data(), s1.size(), s2.data(), s2.size(), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientConfigurationWireEncoding(
        JNIEnv* env, jclass, jlong raw_configuration) {
    return guarded<jint>(env, 0, [&] {
        uint32_t encoding = 0;
        const int32_t status = kmipkit_client_configuration_wire_encoding(
                from_java_handle<kmipkit_client_configuration_t>(raw_configuration), &encoding);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jint>(0);
        }
        if (encoding > 2) {
            throw_invalid_input(env);
            return static_cast<jint>(0);
        }
        return static_cast<jint>(encoding);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientConfigurationExtensionRegistry(
        JNIEnv* env, jclass, jlong raw_configuration) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_extension_registry_t>(env, [&](auto output) {
            return kmipkit_client_configuration_extension_registry(
                    from_java_handle<kmipkit_client_configuration_t>(raw_configuration), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExtensionRegistryCreate(
        JNIEnv* env, jclass, jlongArray raw_definitions, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<kmipkit_extension_definition_t*> definitions;
        std::array<uint64_t, 12> limits{};
        if (!read_handle_array(env, raw_definitions, definitions)
                || !registry_limit_values(env, raw_limits, &limits)) return static_cast<jlong>(0);
        kmipkit_extension_registry_limits_v1_t versioned_limits{};
        versioned_limits.struct_size = static_cast<uint32_t>(sizeof(versioned_limits));
        versioned_limits.abi_version = UINT32_C(1);
        versioned_limits.max_definitions = limits[0];
        versioned_limits.max_schema_nodes = limits[1];
        versioned_limits.max_child_rules_per_structure = limits[2];
        versioned_limits.max_text_bytes_per_field = limits[3];
        versioned_limits.max_registry_text_bytes = limits[4];
        versioned_limits.max_discriminator_scalar_bytes = limits[5];
        versioned_limits.max_total_discriminator_scalar_bytes = limits[6];
        versioned_limits.max_constraint_members_per_rule = limits[7];
        versioned_limits.max_total_constraint_members = limits[8];
        versioned_limits.max_payload_index_records = limits[9];
        versioned_limits.max_lookup_comparisons = limits[10];
        versioned_limits.max_depth = limits[11];
        return return_handle<kmipkit_client_extension_registry_t>(env, [&](auto output) {
            return kmipkit_client_extension_registry_create_v1(
                    definitions.data(), definitions.size(), &versioned_limits, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExtensionRegistryInspect(
        JNIEnv* env, jclass, jlong raw_registry, jstring raw_vendor, jlong raw_value,
        jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> vendor;
        if (!java_string_to_utf8(env, raw_vendor, vendor)) return static_cast<jlong>(0);
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        return return_handle<kmipkit_extension_recognition_t>(env, [&](auto output) {
            return kmipkit_client_extension_registry_inspect(
                    from_java_handle<kmipkit_client_extension_registry_t>(raw_registry),
                    vendor.data(), vendor.size(), from_java_handle<kmipkit_ttlv_structure_t>(raw_value),
                    output, limits.get());
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExtensionRegistryDefinitionCount(
        JNIEnv* env, jclass, jlong raw_registry) {
    return guarded<jlong>(env, 0, [&] {
        return return_scalar<jlong>(env, 0, [&](auto output) {
            uint64_t count = 0;
            const int32_t status = kmipkit_client_extension_registry_definition_count(
                    from_java_handle<kmipkit_client_extension_registry_t>(raw_registry), &count);
            if (status == 0 && count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
                return KMIPKIT_ERROR_RESOURCE_LIMIT;
            }
            *output = static_cast<jlong>(count);
            return status;
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExtensionRegistryDefinitionAt(
        JNIEnv* env, jclass, jlong raw_registry, jlong index) {
    return guarded<jlong>(env, 0, [&] {
        if (index < 0) { throw_invalid_input(env); return static_cast<jlong>(0); }
        return return_handle<kmipkit_extension_definition_t>(env, [&](auto output) {
            return kmipkit_client_extension_registry_definition_at(
                    from_java_handle<kmipkit_client_extension_registry_t>(raw_registry),
                    static_cast<uint64_t>(index), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExtensionRegistryValidate(
        JNIEnv* env, jclass, jlong raw_registry, jlong raw_identity,
        jlong raw_value, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        return return_handle<kmipkit_registered_extension_value_t>(env, [&](auto output) {
            return kmipkit_client_extension_registry_validate(
                    from_java_handle<kmipkit_client_extension_registry_t>(raw_registry),
                    from_java_handle<kmipkit_extension_identity_t>(raw_identity),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_value), limits.get(), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientRequestMessageExtensionCreate(
        JNIEnv* env, jclass, jlong raw_registered, jboolean criticality) {
    return guarded<jlong>(env, 0, [&] {
        if (criticality != JNI_TRUE && criticality != JNI_FALSE) { throw_invalid_input(env); return static_cast<jlong>(0); }
        return return_handle<kmipkit_client_request_message_extension_t>(env, [&](auto output) {
            return kmipkit_client_request_message_extension_create(
                    from_java_handle<kmipkit_registered_extension_value_t>(raw_registered),
                    criticality == JNI_TRUE ? 1 : 0, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemWithExtension(
        JNIEnv* env, jclass, jlong raw_item, jlong raw_extension) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_with_extension(
                    from_java_handle<kmipkit_client_batch_item_t>(raw_item),
                    from_java_handle<kmipkit_client_request_message_extension_t>(raw_extension), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemWithUniqueBatchItemId(
        JNIEnv* env, jclass, jlong raw_item, jbyteArray raw_id) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_item == 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        kmipkit::jni::NativeHandleTransferGuard<
                kmipkit_client_batch_item_t*,
                decltype(&kmipkit_client_batch_item_release)> item_transfer(
                        from_java_handle<kmipkit_client_batch_item_t>(raw_item),
                        kmipkit_client_batch_item_release);
        if (raw_id == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize length = env->GetArrayLength(raw_id);
        if (env->ExceptionCheck()) return static_cast<jlong>(0);
        if (!kmipkit::jni::valid_unique_batch_item_id_length(length)) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "unique batch item ID exceeds the configured limit");
            return static_cast<jlong>(0);
        }
        std::vector<jbyte> bytes(static_cast<size_t>(length));
        if (length > 0) {
            env->GetByteArrayRegion(raw_id, 0, length, bytes.data());
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
        }
        kmipkit_client_batch_item_t* consumed_item = item_transfer.transfer_to_consumer();
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_with_unique_batch_item_id(
                    consumed_item,
                    reinterpret_cast<const uint8_t*>(bytes.data()),
                    static_cast<uint64_t>(bytes.size()), output);
        });
    });
}

JNIEXPORT jbyteArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemUniqueBatchItemId(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jbyteArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_byte_span_v1_t value{};
        const int32_t status = kmipkit_client_batch_item_unique_batch_item_id(
                from_java_handle<kmipkit_client_batch_item_t>(raw_item), &present, &value);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jbyteArray>(nullptr);
        }
        return span_to_java_bytes(env, present, value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionInformationCreate(
        JNIEnv* env, jclass, jstring raw_name) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> name;
        if (!java_string_to_utf8(env, raw_name, name)) return static_cast<jlong>(0);
        return return_handle<kmipkit_extension_information_t>(env, [&](auto output) {
            return kmipkit_extension_information_create(name.data(), name.size(), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionInformationWithTag(
        JNIEnv* env, jclass, jlong raw_info, jint tag) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_information_t>(env, [&](auto output) {
            return kmipkit_extension_information_tag(
                    from_java_handle<kmipkit_extension_information_t>(raw_info),
                    static_cast<uint32_t>(tag), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionInformationWithType(
        JNIEnv* env, jclass, jlong raw_info, jint type) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_information_t>(env, [&](auto output) {
            return kmipkit_extension_information_type(
                    from_java_handle<kmipkit_extension_information_t>(raw_info),
                    static_cast<uint32_t>(type), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionInformationWithEnumeration(
        JNIEnv* env, jclass, jlong raw_info, jint enumeration) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_information_t>(env, [&](auto output) {
            return kmipkit_extension_information_enumeration(
                    from_java_handle<kmipkit_extension_information_t>(raw_info),
                    static_cast<uint32_t>(enumeration), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionInformationWithAttribute(
        JNIEnv* env, jclass, jlong raw_info, jboolean attribute) {
    return guarded<jlong>(env, 0, [&] {
        if (attribute != JNI_TRUE && attribute != JNI_FALSE) { throw_invalid_input(env); return static_cast<jlong>(0); }
        return return_handle<kmipkit_extension_information_t>(env, [&](auto output) {
            return kmipkit_extension_information_attribute(
                    from_java_handle<kmipkit_extension_information_t>(raw_info),
                    attribute == JNI_TRUE ? 1 : 0, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionInformationWithParentStructureTag(
        JNIEnv* env, jclass, jlong raw_info, jint tag) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_information_t>(env, [&](auto output) {
            return kmipkit_extension_information_parent_structure_tag(
                    from_java_handle<kmipkit_extension_information_t>(raw_info),
                    static_cast<uint32_t>(tag), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionInformationWithDescription(
        JNIEnv* env, jclass, jlong raw_info, jstring raw_description) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> description;
        if (!java_string_to_utf8(env, raw_description, description)) return static_cast<jlong>(0);
        return return_handle<kmipkit_extension_information_t>(env, [&](auto output) {
            return kmipkit_extension_information_description(
                    from_java_handle<kmipkit_extension_information_t>(raw_info),
                    description.data(), description.size(), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionInformationToTtlv(
        JNIEnv* env, jclass, jlong raw_info) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_extension_information_to_ttlv(
                    from_java_handle<kmipkit_extension_information_t>(raw_info), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionDefinitionWithInformation(
        JNIEnv* env, jclass, jlong raw_definition, jlong raw_info) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_definition_t>(env, [&](auto output) {
            return kmipkit_extension_definition_with_information(
                    from_java_handle<kmipkit_extension_definition_t>(raw_definition),
                    from_java_handle<kmipkit_extension_information_t>(raw_info), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionDefinitionInformation(
        JNIEnv* env, jclass, jlong raw_definition) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_information_t>(env, [&](auto output) {
            return kmipkit_extension_definition_information(
                    from_java_handle<kmipkit_extension_definition_t>(raw_definition), output);
        }, true);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExtensionRegistryDefinitionForIdentity(
        JNIEnv* env, jclass, jlong raw_registry, jlong raw_identity) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_definition_t>(env, [&](auto output) {
            return kmipkit_client_extension_registry_definition_for_identity(
                    from_java_handle<kmipkit_client_extension_registry_t>(raw_registry),
                    from_java_handle<kmipkit_extension_identity_t>(raw_identity), output);
        }, true);
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionRecognitionIsRecognized(
        JNIEnv* env, jclass, jlong raw_recognition) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        uint32_t recognized = 0;
        if (!check_status(env, [&] {
                return kmipkit_extension_recognition_is_recognized(
                        from_java_handle<kmipkit_extension_recognition_t>(raw_recognition), &recognized);
            })) return static_cast<jboolean>(JNI_FALSE);
        if (recognized > 1) { throw_invalid_input(env); return static_cast<jboolean>(JNI_FALSE); }
        return static_cast<jboolean>(recognized == 1 ? JNI_TRUE : JNI_FALSE);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionRecognitionValidatedValue(
        JNIEnv* env, jclass, jlong raw_recognition) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_validated_extension_value_t>(env, [&](auto output) {
            return kmipkit_extension_recognition_validated_value(
                    from_java_handle<kmipkit_extension_recognition_t>(raw_recognition), output);
        }, true);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_extensionRecognitionGenericValue(
        JNIEnv* env, jclass, jlong raw_recognition) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_extension_recognition_generic_value(
                    from_java_handle<kmipkit_extension_recognition_t>(raw_recognition), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_validatedExtensionValueIdentity(
        JNIEnv* env, jclass, jlong raw_value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_extension_identity_t>(env, [&](auto output) {
            return kmipkit_validated_extension_value_identity(
                    from_java_handle<kmipkit_validated_extension_value_t>(raw_value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_validatedExtensionValueGenericValue(
        JNIEnv* env, jclass, jlong raw_value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_validated_extension_value_generic_value(
                    from_java_handle<kmipkit_validated_extension_value_t>(raw_value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_validatedExtensionValueValueAt(
        JNIEnv* env, jclass, jlong raw_value, jlong raw_path) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_value_view_t>(env, [&](auto output) {
            return kmipkit_validated_extension_value_value_at(
                    from_java_handle<kmipkit_validated_extension_value_t>(raw_value),
                    from_java_handle<kmipkit_ttlv_path_t>(raw_path), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_rawTagCreate(
        JNIEnv* env, jclass, jint raw) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_raw_tag_t>(env, [&](auto output) {
            return kmipkit_ttlv_raw_tag_create(static_cast<uint32_t>(raw), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_rawTagValue(
        JNIEnv* env, jclass, jlong raw_tag) {
    return guarded<jint>(env, 0, [&] {
        uint32_t value = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_raw_tag_value(
                        from_java_handle<kmipkit_raw_tag_t>(raw_tag), &value);
            })) return static_cast<jint>(0);
        return static_cast<jint>(value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_rawTagChecked(
        JNIEnv* env, jclass, jlong raw_tag) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_tag_t>(env, [&](auto output) {
            return kmipkit_ttlv_raw_tag_try_checked(
                    from_java_handle<kmipkit_raw_tag_t>(raw_tag), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_tagValue(
        JNIEnv* env, jclass, jlong raw_tag) {
    return guarded<jint>(env, 0, [&] {
        uint32_t value = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_tag_value(from_java_handle<kmipkit_tag_t>(raw_tag), &value);
            })) return static_cast<jint>(0);
        return static_cast<jint>(value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueInteger(
        JNIEnv* env, jclass, jint value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            return kmipkit_ttlv_value_integer(value, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueLongInteger(
        JNIEnv* env, jclass, jlong value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            return kmipkit_ttlv_value_long_integer(value, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueEnumeration(
        JNIEnv* env, jclass, jlong value) {
    return guarded<jlong>(env, 0, [&] {
        if (value < 0 || static_cast<uint64_t>(value) > UINT32_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            return kmipkit_ttlv_value_enumeration(static_cast<uint32_t>(value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueBoolean(
        JNIEnv* env, jclass, jboolean value) {
    return guarded<jlong>(env, 0, [&] {
        if (value != JNI_TRUE && value != JNI_FALSE) { throw_invalid_input(env); return static_cast<jlong>(0); }
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            return kmipkit_ttlv_value_boolean(value == JNI_TRUE ? 1 : 0, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueDateTime(
        JNIEnv* env, jclass, jlong value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            return kmipkit_ttlv_value_date_time(value, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueInterval(
        JNIEnv* env, jclass, jlong value) {
    return guarded<jlong>(env, 0, [&] {
        if (value < 0 || static_cast<uint64_t>(value) > UINT32_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            return kmipkit_ttlv_value_interval(static_cast<uint32_t>(value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueDateTimeExtended(
        JNIEnv* env, jclass, jlong value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            return kmipkit_ttlv_value_date_time_extended(value, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueBigInteger(
        JNIEnv* env, jclass, jbyteArray value, jlongArray limits) {
    return make_bytes_value<0>(env, value, limits);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueTextString(
        JNIEnv* env, jclass, jbyteArray value, jlongArray limits) {
    return make_bytes_value<1>(env, value, limits);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueByteString(
        JNIEnv* env, jclass, jbyteArray value, jlongArray limits) {
    return make_bytes_value<2>(env, value, limits);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueIdentifier(
        JNIEnv* env, jclass, jbyteArray value, jlongArray limits) {
    return make_bytes_value<3>(env, value, limits);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueReference(
        JNIEnv* env, jclass, jbyteArray value, jlongArray limits) {
    return make_bytes_value<4>(env, value, limits);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueNameReference(
        JNIEnv* env, jclass, jbyteArray value, jlongArray limits) {
    return make_bytes_value<5>(env, value, limits);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueStructure(
        JNIEnv* env, jclass, jlong raw_structure, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            return kmipkit_ttlv_value_structure(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), limits.get(), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvItemValueCopy(JNIEnv* env, jclass, jlong source) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            return kmipkit_ttlv_item_value_copy(from_java_handle<kmipkit_ttlv_item_t>(source), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvStructureCopy(JNIEnv* env, jclass, jlong source) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_ttlv_structure_copy(from_java_handle<kmipkit_ttlv_structure_t>(source), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvItemCopy(JNIEnv* env, jclass, jlong source) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_ttlv_item_copy(from_java_handle<kmipkit_ttlv_item_t>(source), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvItemViewCopy(JNIEnv* env, jclass, jlong source) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_ttlv_item_view_copy(from_java_handle<kmipkit_ttlv_item_view_t>(source), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvStructureCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [](auto output) {
            return kmipkit_ttlv_structure_create(output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvItemCreate(
        JNIEnv* env, jclass, jlong raw_tag, jlong raw_value, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_ttlv_item_create(from_java_handle<kmipkit_tag_t>(raw_tag),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_value), limits.get(), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvStructureWithItem(
        JNIEnv* env, jclass, jlong raw_structure, jlong raw_item, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_ttlv_structure_with_item(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_structure),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item), limits.get(), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvStructureView(
        JNIEnv* env, jclass, jlong raw_structure) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_ttlv_structure_view(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_structure), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvStructureViewItemAt(
        JNIEnv* env, jclass, jlong raw_view, jlong index) {
    return guarded<jlong>(env, 0, [&] {
        if (index < 0) { throw_invalid_input(env); return static_cast<jlong>(0); }
        return return_handle<kmipkit_ttlv_item_view_t>(env, [&](auto output) {
            return kmipkit_ttlv_structure_view_item_at(
                    from_java_handle<kmipkit_ttlv_structure_view_t>(raw_view),
                    static_cast<uint64_t>(index), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvItemViewValue(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_value_view_t>(env, [&](auto output) {
            return kmipkit_ttlv_item_view_value(
                    from_java_handle<kmipkit_ttlv_item_view_t>(raw_view), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueView(
        JNIEnv* env, jclass, jlong raw_value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_value_view_t>(env, [&](auto output) {
            return kmipkit_ttlv_value_view(
                    from_java_handle<kmipkit_ttlv_value_t>(raw_value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewStructure(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_view_t>(env, [&](auto output) {
            return kmipkit_ttlv_value_view_structure(
                    from_java_handle<kmipkit_ttlv_value_view_t>(raw_view), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvItemViewTag(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jint>(env, 0, [&] {
        kmipkit_tag_t* tag = nullptr;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_item_view_tag(
                        from_java_handle<kmipkit_ttlv_item_view_t>(raw_view), &tag);
            })) return static_cast<jint>(0);
        uint32_t raw = 0;
        const bool success = check_status(env, [&] { return kmipkit_ttlv_tag_value(tag, &raw); });
        kmipkit_tag_release(tag);
        return success ? static_cast<jint>(raw) : static_cast<jint>(0);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvItemViewType(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jint>(env, 0, [&] {
        uint8_t type = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_item_view_type(
                        from_java_handle<kmipkit_ttlv_item_view_t>(raw_view), &type);
            })) return static_cast<jint>(0);
        return static_cast<jint>(type);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewType(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jint>(env, 0, [&] {
        uint8_t type = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_type(
                        from_java_handle<kmipkit_ttlv_value_view_t>(raw_view), &type);
            })) return static_cast<jint>(0);
        return static_cast<jint>(type);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewInteger(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jint>(env, 0, [&] {
        int32_t value = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_integer(
                        from_java_handle<kmipkit_ttlv_value_view_t>(raw_view), &value);
            })) return static_cast<jint>(0);
        return static_cast<jint>(value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewLongInteger(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jlong>(env, 0, [&] {
        int64_t value = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_long_integer(
                        from_java_handle<kmipkit_ttlv_value_view_t>(raw_view), &value);
            })) return static_cast<jlong>(0);
        return static_cast<jlong>(value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewEnumeration(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t value = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_enumeration(
                        from_java_handle<kmipkit_ttlv_value_view_t>(raw_view), &value);
            })) return static_cast<jlong>(0);
        return static_cast<jlong>(value);
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewBoolean(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        uint8_t value = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_boolean(
                        from_java_handle<kmipkit_ttlv_value_view_t>(raw_view), &value);
            })) return static_cast<jboolean>(JNI_FALSE);
        if (value > 1) { throw_invalid_input(env); return static_cast<jboolean>(JNI_FALSE); }
        return static_cast<jboolean>(value == 1 ? JNI_TRUE : JNI_FALSE);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewDateTime(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jlong>(env, 0, [&] {
        int64_t value = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_date_time(
                        from_java_handle<kmipkit_ttlv_value_view_t>(raw_view), &value);
            })) return static_cast<jlong>(0);
        return static_cast<jlong>(value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewInterval(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t value = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_interval(
                        from_java_handle<kmipkit_ttlv_value_view_t>(raw_view), &value);
            })) return static_cast<jlong>(0);
        return static_cast<jlong>(value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewDateTimeExtended(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jlong>(env, 0, [&] {
        int64_t value = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_date_time_extended(
                        from_java_handle<kmipkit_ttlv_value_view_t>(raw_view), &value);
            })) return static_cast<jlong>(0);
        return static_cast<jlong>(value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewByteLength(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t length = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_byte_length(
                        from_java_handle<kmipkit_ttlv_value_view_t>(raw_view), &length);
            })) return static_cast<jlong>(0);
        if (length > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "byte length exceeds Java range");
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(length);
    });
}

JNIEXPORT jshort JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewByteAt(
        JNIEnv* env, jclass, jlong raw_view, jlong index) {
    return guarded<jshort>(env, 0, [&] {
        if (index < 0) { throw_invalid_input(env); return static_cast<jshort>(0); }
        uint8_t value = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_byte_at(
                        from_java_handle<kmipkit_ttlv_value_view_t>(raw_view),
                        static_cast<uint64_t>(index), &value);
            })) return static_cast<jshort>(0);
        return static_cast<jshort>(value);
    });
}

JNIEXPORT jbyteArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvValueViewBytes(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jbyteArray>(env, nullptr, [&] {
        auto* view = from_java_handle<kmipkit_ttlv_value_view_t>(raw_view);
        uint64_t length = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_byte_length(view, &length);
            })) return static_cast<jbyteArray>(nullptr);
        if (length > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "byte length exceeds Java array limits");
            return static_cast<jbyteArray>(nullptr);
        }

        std::vector<uint8_t> copied(static_cast<size_t>(length));
        kmipkit::secure::VectorWiper<std::allocator<uint8_t>> copied_wiper(copied);
        if (!check_status(env, [&] {
                return kmipkit_ttlv_value_view_copy_bytes(view, copied.data(), length);
            })) return static_cast<jbyteArray>(nullptr);

        jbyteArray result = env->NewByteArray(static_cast<jsize>(length));
        if (result == nullptr) return static_cast<jbyteArray>(nullptr);
        if (length != 0) {
            env->SetByteArrayRegion(
                    result, 0, static_cast<jsize>(length),
                    reinterpret_cast<const jbyte*>(copied.data()));
            if (env->ExceptionCheck()) {
                env->DeleteLocalRef(result);
                return static_cast<jbyteArray>(nullptr);
            }
        }
        return result;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_ttlvStructureViewItemCount(
        JNIEnv* env, jclass, jlong raw_view) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        if (!check_status(env, [&] {
                return kmipkit_ttlv_structure_view_item_count(
                        from_java_handle<kmipkit_ttlv_structure_view_t>(raw_view), &count);
            })) return static_cast<jlong>(0);
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "item count exceeds Java range");
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_codecLimitsCreate(
        JNIEnv* env, jclass, jlong message_bytes, jlong structure_depth, jlong elements) {
    return guarded<jlong>(env, 0, [&] {
        if (message_bytes < 0 || structure_depth < 0 || elements < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_codec_limits_t>(env, [&](auto output) {
            return kmipkit_codec_limits_create(
                    static_cast<uint64_t>(message_bytes),
                    static_cast<uint64_t>(structure_depth),
                    static_cast<uint64_t>(elements), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_transportConfigCreate(
        JNIEnv* env, jclass, jint endpoint_kind, jstring endpoint, jint endpoint_port, jint trust_kind,
        jintArray cert_sources, jintArray cert_encodings, jobjectArray cert_bytes,
        jint key_source, jint key_encoding, jbyteArray key_bytes,
        jintArray trust_sources, jintArray trust_encodings, jobjectArray trust_bytes,
        jintArray crl_sources, jintArray crl_encodings, jobjectArray crl_bytes,
        jstring tls_server_name, jstring target_uri, jlongArray raw_timeouts, jlong max_request_bytes) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> endpoint_data, tls_server_name_data, target_uri_data;
        if (!java_string_to_utf8(env, endpoint, endpoint_data)
                || !optional_java_string(env, tls_server_name, tls_server_name_data)
                || !optional_java_string(env, target_uri, target_uri_data)) {
            return static_cast<jlong>(0);
        }
        if (endpoint_kind < static_cast<jint>(kTransportEndpointRawTls)
                || endpoint_kind > static_cast<jint>(kTransportEndpointHttps)
                || endpoint_port < 0 || endpoint_port > 65'535
                || trust_kind < static_cast<jint>(kTransportTrustPlatform)
                || trust_kind > static_cast<jint>(kTransportTrustCertificates)
                || max_request_bytes <= 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }

        if ((key_source != static_cast<jint>(kTransportSourceMemory)
                && key_source != static_cast<jint>(kTransportSourceFile))
                || (key_encoding != static_cast<jint>(kTransportEncodingPem)
                    && key_encoding != static_cast<jint>(kTransportEncodingDer))) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        TransportBridgeByteBudget preflight_budget;
        if (!preflight_transport_inputs(env, cert_sources, cert_encodings, cert_bytes, true,
                    preflight_budget)
                || !preflight_transport_inputs(env, trust_sources, trust_encodings, trust_bytes, true,
                    preflight_budget)
                || !preflight_transport_inputs(env, crl_sources, crl_encodings, crl_bytes, false,
                    preflight_budget)
                || !preflight_java_bytes(env, key_bytes, preflight_budget)) {
            return static_cast<jlong>(0);
        }

        std::vector<OwnedTransportInput> certificates, trust_certificates, revocation_lists;
        TransportBridgeByteBudget copy_budget;
        if (!read_transport_inputs(env, cert_sources, cert_encodings, cert_bytes, true,
                    copy_budget, certificates)
                || !read_transport_inputs(env, trust_sources, trust_encodings, trust_bytes, true,
                    copy_budget, trust_certificates)
                || !read_transport_inputs(env, crl_sources, crl_encodings, crl_bytes, false,
                    copy_budget, revocation_lists)) {
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> private_key;
        kmipkit::secure::VectorWiper private_key_wiper(private_key);
        if (!read_transport_material_bytes(env, key_bytes, copy_budget, private_key)) {
            return static_cast<jlong>(0);
        }
        std::vector<uint64_t> timeout_values;
        if (!read_long_array(env, raw_timeouts, 12, timeout_values, 12)) return static_cast<jlong>(0);
        auto cert_views = transport_input_views(certificates);
        auto trust_views = transport_input_views(trust_certificates);
        auto crl_views = transport_input_views(revocation_lists);
        const uint32_t key_source_value = static_cast<uint32_t>(key_source);
        const uint32_t key_encoding_value = static_cast<uint32_t>(key_encoding);
        kmipkit_transport_config_v1_t configuration{};
        configuration.struct_size = static_cast<uint32_t>(sizeof(configuration));
        configuration.abi_version = 1;
        configuration.endpoint_kind = static_cast<uint32_t>(endpoint_kind);
        configuration.trust_kind = static_cast<uint32_t>(trust_kind);
        configuration.flags = (tls_server_name == nullptr ? 0U : kTransportFlagTlsServerName)
                | (target_uri == nullptr ? 0U : kTransportFlagTargetUri);
        configuration.endpoint = {endpoint_data.data(), static_cast<uint64_t>(endpoint_data.size())};
        configuration.endpoint_port = static_cast<uint16_t>(endpoint_port);
        configuration.client_certificates = cert_views.empty() ? nullptr : cert_views.data();
        configuration.client_certificate_count = static_cast<uint64_t>(cert_views.size());
        configuration.client_private_key = {key_source_value, key_encoding_value,
                {private_key.data(), static_cast<uint64_t>(private_key.size())}};
        configuration.trust_certificates = trust_views.empty() ? nullptr : trust_views.data();
        configuration.trust_certificate_count = static_cast<uint64_t>(trust_views.size());
        configuration.revocation_lists = crl_views.empty() ? nullptr : crl_views.data();
        configuration.revocation_list_count = static_cast<uint64_t>(crl_views.size());
        configuration.tls_server_name = {tls_server_name_data.empty() ? nullptr : tls_server_name_data.data(),
                static_cast<uint64_t>(tls_server_name_data.size())};
        configuration.target_uri = {target_uri_data.empty() ? nullptr : target_uri_data.data(),
                static_cast<uint64_t>(target_uri_data.size())};
        kmipkit_timeout_limit_v1_t* timeout_outputs[] = {
                &configuration.connect_timeout, &configuration.write_timeout,
                &configuration.read_timeout, &configuration.total_timeout};
        for (size_t index = 0; index < 4; ++index) {
            const uint64_t kind = timeout_values[index * 3];
            const uint64_t seconds = timeout_values[index * 3 + 1];
            const uint64_t nanos = timeout_values[index * 3 + 2];
            if (kind > kTransportTimeoutUnbounded || nanos >= 1'000'000'000) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            timeout_outputs[index]->kind = static_cast<uint32_t>(kind);
            timeout_outputs[index]->seconds = seconds;
            timeout_outputs[index]->nanoseconds = static_cast<uint32_t>(nanos);
        }
        configuration.max_request_bytes = static_cast<uint64_t>(max_request_bytes);
        return return_handle<kmipkit_transport_config_t>(env, [&](auto output) {
            return kmipkit_transport_config_create_v1(&configuration, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientCreate(
        JNIEnv* env, jclass, jlong raw_configuration, jlong raw_transport) {
    return guarded<jlong>(env, 0, [&] {
        auto* configuration = from_java_handle<kmipkit_client_configuration_t>(raw_configuration);
        auto* transport = from_java_handle<kmipkit_transport_config_t>(raw_transport);
        if (configuration == nullptr || transport == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        kmipkit_client_t* client = nullptr;
        const int32_t status = kmipkit_client_create(configuration, &transport, &client);
        if (status != 0) throw_status(env, status);
        if (transport != nullptr) kmipkit_transport_config_release(transport);
        if (status != 0) return static_cast<jlong>(0);
        if (client == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(client);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_client_batch_t>(env, kmipkit_client_batch_create);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemAt(
        JNIEnv* env, jclass, jlong raw_batch, jlong index) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_batch == 0 || index < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_at(
                    from_java_handle<kmipkit_client_batch_t>(raw_batch),
                    static_cast<uint64_t>(index), output);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchAddItem(
        JNIEnv* env, jclass, jlong raw_batch, jlong raw_item) {
    guarded<int>(env, 0, [&] {
        auto* batch = from_java_handle<kmipkit_client_batch_t>(raw_batch);
        auto* item = from_java_handle<kmipkit_client_batch_item_t>(raw_item);
        if (batch == nullptr || item == nullptr) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_add_item(batch, &item);
        if (status != 0) throw_status(env, status);
        if (item != nullptr) kmipkit_client_batch_item_release(item);
        if (status == 0 && item != nullptr) throw_invalid_input(env);
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchSetAsynchronousIndicator(
        JNIEnv* env, jclass, jlong raw_batch, jlong raw_indicator) {
    guarded<int>(env, 0, [&] {
        if (raw_batch == 0 || raw_indicator < 0 || raw_indicator > 0xffff'ffffLL) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_set_asynchronous_indicator(
                from_java_handle<kmipkit_client_batch_t>(raw_batch),
                static_cast<uint32_t>(raw_indicator));
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchSetAuthentication(
        JNIEnv* env, jclass, jlong raw_batch, jlong raw_authentication) {
    guarded<int>(env, 0, [&] {
        auto* batch = from_java_handle<kmipkit_client_batch_t>(raw_batch);
        auto* authentication = from_java_handle<kmipkit_authentication_t>(raw_authentication);
        if (batch == nullptr || authentication == nullptr) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_set_authentication(batch, authentication);
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchSetRequestTimestamp(
        JNIEnv* env, jclass, jlong raw_batch, jlong timestamp) {
    guarded<int>(env, 0, [&] {
        if (raw_batch == 0) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_set_request_time_stamp(
                from_java_handle<kmipkit_client_batch_t>(raw_batch),
                static_cast<int64_t>(timestamp));
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchRequestTimestamp(
        JNIEnv* env, jclass, jlong raw_batch) {
    return guarded<jobject>(env, nullptr, [&] {
        if (raw_batch == 0) {
            throw_invalid_input(env);
            return static_cast<jobject>(nullptr);
        }
        uint8_t present = 0;
        int64_t timestamp = 0;
        const int32_t status = kmipkit_client_batch_request_time_stamp(
                from_java_handle<kmipkit_client_batch_t>(raw_batch), &present, &timestamp);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobject>(nullptr);
        }
        if (present > 1) {
            throw_invalid_input(env);
            return static_cast<jobject>(nullptr);
        }
        jclass optional_long_class = env->FindClass("java/util/OptionalLong");
        if (optional_long_class == nullptr) return static_cast<jobject>(nullptr);
        const char* method_name = present == 0 ? "empty" : "of";
        const char* method_signature = present == 0
                ? "()Ljava/util/OptionalLong;"
                : "(J)Ljava/util/OptionalLong;";
        jmethodID factory = env->GetStaticMethodID(
                optional_long_class, method_name, method_signature);
        if (factory == nullptr) {
            env->DeleteLocalRef(optional_long_class);
            return static_cast<jobject>(nullptr);
        }
        jobject result = present == 0
                ? env->CallStaticObjectMethod(optional_long_class, factory)
                : env->CallStaticObjectMethod(
                        optional_long_class, factory, static_cast<jlong>(timestamp));
        env->DeleteLocalRef(optional_long_class);
        return env->ExceptionCheck() ? static_cast<jobject>(nullptr) : result;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchSetOrderOption(
        JNIEnv* env, jclass, jlong raw_batch, jboolean enabled) {
    guarded<int>(env, 0, [&] {
        if (raw_batch == 0) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_set_order_option(
                from_java_handle<kmipkit_client_batch_t>(raw_batch),
                enabled == JNI_TRUE ? UINT8_C(1) : UINT8_C(0));
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchSetProtocolVersion(
        JNIEnv* env, jclass, jlong raw_batch, jint major, jint minor) {
    guarded<int>(env, 0, [&] {
        if (raw_batch == 0 || major < 0 || major > 0xffff || minor < 0 || minor > 0xffff) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_set_protocol_version(
                from_java_handle<kmipkit_client_batch_t>(raw_batch),
                static_cast<uint16_t>(major),
                static_cast<uint16_t>(minor));
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchAddErrorContinuationValue(
        JNIEnv* env, jclass, jlong raw_batch, jlong raw_value) {
    guarded<int>(env, 0, [&] {
        if (raw_batch == 0 || raw_value < 0 || raw_value > 0xffff'ffffLL) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_add_error_continuation_value(
                from_java_handle<kmipkit_client_batch_t>(raw_batch),
                static_cast<uint32_t>(raw_value));
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchSetMaximumResponseSize(
        JNIEnv* env, jclass, jlong raw_batch, jint value) {
    guarded<int>(env, 0, [&] {
        if (raw_batch == 0) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_set_maximum_response_size(
                from_java_handle<kmipkit_client_batch_t>(raw_batch), static_cast<int32_t>(value));
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchSetServerCorrelationValue(
        JNIEnv* env, jclass, jlong raw_batch, jbyteArray raw_value) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> value;
        bool present = false;
        if (raw_batch == 0 || !read_optional_java_bytes(env, raw_value, value, &present) || !present) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_set_server_correlation_value(
                from_java_handle<kmipkit_client_batch_t>(raw_batch),
                value.empty() ? nullptr : value.data(), static_cast<uint64_t>(value.size()));
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchSetAttestationCapableIndicator(
        JNIEnv* env, jclass, jlong raw_batch, jboolean value) {
    guarded<int>(env, 0, [&] {
        if (raw_batch == 0) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_set_attestation_capable_indicator(
                from_java_handle<kmipkit_client_batch_t>(raw_batch), value == JNI_TRUE ? 1 : 0);
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchAddAttestationType(
        JNIEnv* env, jclass, jlong raw_batch, jlong value) {
    guarded<int>(env, 0, [&] {
        if (raw_batch == 0 || value < 0 || value > 0xffff'ffffLL) {
            throw_invalid_input(env);
            return 0;
        }
        const int32_t status = kmipkit_client_batch_add_attestation_type(
                from_java_handle<kmipkit_client_batch_t>(raw_batch), static_cast<uint32_t>(value));
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemWithEphemeral(
        JNIEnv* env, jclass, jlong raw_item, jlong mode) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_item == 0 || mode < 0 || mode > 0xffff'ffffLL) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_client_batch_item_with_ephemeral(
                from_java_handle<kmipkit_client_batch_item_t>(raw_item),
                static_cast<uint32_t>(mode), &output);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemWithKmip30GroupCompatibility(
        JNIEnv* env, jclass, jlong raw_item, jboolean allow_legacy_object_groups) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_item == 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        kmipkit_client_batch_item_t* output = nullptr;
        const int32_t status = kmipkit_client_batch_item_with_kmip30_group_compatibility_v1(
                from_java_handle<kmipkit_client_batch_item_t>(raw_item),
                allow_legacy_object_groups == JNI_TRUE ? 1 : 0, &output);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return to_java_handle(output);
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchSetClientCorrelationValue(
        JNIEnv* env, jclass, jlong raw_batch, jbyteArray raw_value) {
    guarded<int>(env, 0, [&] {
        if (raw_batch == 0 || raw_value == nullptr) {
            throw_invalid_input(env);
            return 0;
        }
        const jsize length = env->GetArrayLength(raw_value);
        if (env->ExceptionCheck()) return 0;
        if (length < 0 || length > 16 * 1024 * 1024) {
            throw_invalid_input(env);
            return 0;
        }
        std::vector<jbyte> bytes(static_cast<size_t>(length));
        if (length > 0) {
            env->GetByteArrayRegion(raw_value, 0, length, bytes.data());
            if (env->ExceptionCheck()) return 0;
        }
        const int32_t status = kmipkit_client_batch_set_client_correlation_value(
                from_java_handle<kmipkit_client_batch_t>(raw_batch),
                reinterpret_cast<const uint8_t*>(bytes.data()),
                static_cast<uint64_t>(bytes.size()));
        if (status != 0) throw_status(env, status);
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecute(
        JNIEnv* env, jclass, jlong raw_client, jlong raw_batch, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        auto* batch = from_java_handle<kmipkit_client_batch_t>(raw_batch);
        if (client == nullptr || batch == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_client_batch_response_t* response = nullptr;
        kmipkit_ttlv_structure_t* error_response_ttlv = nullptr;
        const int32_t status = kmipkit_client_execute_with_error_ttlv_v1(
                client, &batch, limits.get(), &response, &error_response_ttlv);
        if (status != 0) throw_client_execution_status(env, status, error_response_ttlv);
        else if (error_response_ttlv != nullptr) {
            kmipkit_ttlv_structure_release(error_response_ttlv); // COVERAGE-EXCLUDE: the FFI sets this only on failure.
            throw_invalid_input(env); // COVERAGE-EXCLUDE: success carries no error TTLV.
        }
        if (batch != nullptr) kmipkit_client_batch_release(batch);
        if (status != 0) return static_cast<jlong>(0);
        if (response == nullptr) {
            throw_invalid_input(env); // COVERAGE-EXCLUDE: success always returns a response handle.
            return static_cast<jlong>(0); // COVERAGE-EXCLUDE: null success is forbidden by the FFI contract.
        }
        return to_java_handle(response);
    });
}

struct ClientBatchReleaseGuard {
    kmipkit_client_batch_t*& handle;
    ~ClientBatchReleaseGuard() {
        if (handle != nullptr) {
            kmipkit_client_batch_release(handle);
            handle = nullptr;
        }
    }
};

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteWithOptions(
        JNIEnv* env, jclass, jlong raw_client, jlong raw_batch,
        jlongArray raw_limits, jlongArray raw_timeouts) {
    return guarded<jlong>(env, 0, [&] {
        auto* batch = from_java_handle<kmipkit_client_batch_t>(raw_batch);
        ClientBatchReleaseGuard batch_guard{batch};
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        if (client == nullptr || batch == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        std::vector<uint64_t> timeout_values;
        if (!read_long_array(env, raw_timeouts, 12, timeout_values, 12)) {
            return static_cast<jlong>(0);
        }

        kmipkit_request_options_v1_t options{};
        options.struct_size = static_cast<uint32_t>(sizeof(options));
        options.abi_version = 1;
        kmipkit_timeout_limit_v1_t* outputs[] = {
                &options.connect_timeout, &options.write_timeout,
                &options.read_timeout, &options.total_timeout};
        for (size_t index = 0; index < 4; ++index) {
            const uint64_t kind = timeout_values[index * 3];
            const uint64_t seconds = timeout_values[index * 3 + 1];
            const uint64_t nanos = timeout_values[index * 3 + 2];
            if (kind > kTransportTimeoutUnbounded || nanos >= 1'000'000'000
                    || ((kind == kTransportTimeoutDefault
                            || kind == kTransportTimeoutUnbounded)
                        && (seconds != 0 || nanos != 0))) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            outputs[index]->kind = static_cast<uint32_t>(kind);
            outputs[index]->seconds = seconds;
            outputs[index]->nanoseconds = static_cast<uint32_t>(nanos);
        }

        kmipkit_client_batch_response_t* response = nullptr;
        kmipkit_ttlv_structure_t* error_response_ttlv = nullptr;
        const int32_t status = kmipkit_client_execute_with_options_and_error_ttlv_v1(
                client, &batch, limits.get(), &options, &response, &error_response_ttlv);
        if (status != 0) throw_client_execution_status(env, status, error_response_ttlv);
        else if (error_response_ttlv != nullptr) {
            kmipkit_ttlv_structure_release(error_response_ttlv); // COVERAGE-EXCLUDE: the FFI sets this only on failure.
            throw_invalid_input(env); // COVERAGE-EXCLUDE: success carries no error TTLV.
        }
        if (status != 0) return static_cast<jlong>(0);
        if (response == nullptr) {
            throw_invalid_input(env); // COVERAGE-EXCLUDE: success always returns a response handle.
            return static_cast<jlong>(0); // COVERAGE-EXCLUDE: null success is forbidden by the FFI contract.
        }
        return to_java_handle(response);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteWithProfiles(
        JNIEnv* env, jclass, jlong raw_client, jlong raw_batch, jlongArray raw_limits,
        jobjectArray raw_profile_ids, jlongArray raw_item_indexes,
        jobjectArray raw_unique_identifiers, jintArray raw_known_fields,
        jintArray raw_boolean_values, jlongArray raw_usage_limits_totals,
        jlongArray raw_usage_limits_counts, jlongArray raw_timeouts) {
    return guarded<jlong>(env, 0, [&] {
        auto* batch = from_java_handle<kmipkit_client_batch_t>(raw_batch);
        ClientBatchReleaseGuard batch_guard{batch};
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        if (client == nullptr || batch == nullptr || raw_profile_ids == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize profile_count = env->GetArrayLength(raw_profile_ids);
        if (profile_count < 0 || profile_count > 4096) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> profile_data;
        std::vector<uint64_t> profile_offsets;
        std::vector<uint64_t> profile_lengths;
        profile_offsets.reserve(static_cast<size_t>(profile_count));
        profile_lengths.reserve(static_cast<size_t>(profile_count));
        for (jsize index = 0; index < profile_count; ++index) {
            auto profile_id = static_cast<jstring>(env->GetObjectArrayElement(raw_profile_ids, index));
            if (profile_id == nullptr || env->ExceptionCheck()) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            if (env->GetStringLength(profile_id) > 4096) {
                env->DeleteLocalRef(profile_id);
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            std::vector<uint8_t> encoded;
            const bool valid = java_string_to_utf8(env, profile_id, encoded);
            env->DeleteLocalRef(profile_id);
            if (!valid || encoded.size() > 4096
                    || profile_data.size() > 16 * 1024 * 1024 - encoded.size()) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            profile_offsets.push_back(static_cast<uint64_t>(profile_data.size()));
            profile_lengths.push_back(static_cast<uint64_t>(encoded.size()));
            profile_data.insert(profile_data.end(), encoded.begin(), encoded.end());
        }

        kmipkit_profile_validation_selection_v1_t selection{};
        selection.struct_size = static_cast<uint32_t>(sizeof(selection));
        selection.abi_version = 1;
        selection.profile_id_data = profile_data.empty() ? nullptr : profile_data.data();
        selection.profile_id_data_length = static_cast<uint64_t>(profile_data.size());
        selection.profile_id_offsets = profile_offsets.empty() ? nullptr : profile_offsets.data();
        selection.profile_id_lengths = profile_lengths.empty() ? nullptr : profile_lengths.data();
        selection.profile_id_count = static_cast<uint64_t>(profile_count);

        const bool has_context = raw_item_indexes != nullptr || raw_unique_identifiers != nullptr
                || raw_known_fields != nullptr || raw_boolean_values != nullptr
                || raw_usage_limits_totals != nullptr || raw_usage_limits_counts != nullptr;
        std::vector<uint64_t> item_indexes;
        std::vector<jint> known_fields;
        std::vector<jint> boolean_values;
        std::vector<jlong> usage_totals;
        std::vector<jlong> usage_counts;
        std::vector<std::vector<uint8_t>> object_identifiers;
        std::vector<kmipkit_profile_object_state_v1_t> object_states;
        kmipkit_profile_validation_context_v1_t context{};
        const kmipkit_profile_validation_context_v1_t* context_pointer = nullptr;
        if (has_context) {
            if (raw_item_indexes == nullptr || raw_unique_identifiers == nullptr
                    || raw_known_fields == nullptr || raw_boolean_values == nullptr
                    || raw_usage_limits_totals == nullptr || raw_usage_limits_counts == nullptr) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            const jsize count = env->GetArrayLength(raw_unique_identifiers);
            if (count < 0 || count > 100000 || env->GetArrayLength(raw_item_indexes) != count
                    || env->GetArrayLength(raw_known_fields) != count
                    || env->GetArrayLength(raw_boolean_values) != count
                    || env->GetArrayLength(raw_usage_limits_totals) != count
                    || env->GetArrayLength(raw_usage_limits_counts) != count
                    || !read_long_array(env, raw_item_indexes, count, item_indexes, 100000)) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            known_fields.resize(static_cast<size_t>(count));
            boolean_values.resize(static_cast<size_t>(count));
            usage_totals.resize(static_cast<size_t>(count));
            usage_counts.resize(static_cast<size_t>(count));
            if (count != 0) {
                env->GetIntArrayRegion(raw_known_fields, 0, count, known_fields.data());
                env->GetIntArrayRegion(raw_boolean_values, 0, count, boolean_values.data());
                env->GetLongArrayRegion(raw_usage_limits_totals, 0, count, usage_totals.data());
                env->GetLongArrayRegion(raw_usage_limits_counts, 0, count, usage_counts.data());
                if (env->ExceptionCheck()) return static_cast<jlong>(0);
            }
            object_identifiers.reserve(static_cast<size_t>(count));
            size_t context_text_bytes = 0;
            for (jsize index = 0; index < count; ++index) {
                auto identifier = static_cast<jstring>(env->GetObjectArrayElement(raw_unique_identifiers, index));
                if (identifier == nullptr || env->ExceptionCheck()) {
                    if (!env->ExceptionCheck()) throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                if (env->GetStringLength(identifier) > 4096) {
                    env->DeleteLocalRef(identifier);
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                object_identifiers.emplace_back();
                const bool valid = java_string_to_utf8(env, identifier, object_identifiers.back());
                env->DeleteLocalRef(identifier);
                if (!valid || object_identifiers.back().size() > 4096) {
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                if (context_text_bytes > 16 * 1024 * 1024 - object_identifiers.back().size()) {
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                context_text_bytes += object_identifiers.back().size();
            }
            object_states.resize(static_cast<size_t>(count));
            for (jsize index = 0; index < count; ++index) {
                auto& state = object_states[static_cast<size_t>(index)];
                state.struct_size = static_cast<uint32_t>(sizeof(state));
                state.abi_version = 1;
                state.batch_item_index = item_indexes[static_cast<size_t>(index)];
                const auto& identifier = object_identifiers[static_cast<size_t>(index)];
                state.unique_identifier_data = identifier.empty() ? nullptr : identifier.data();
                state.unique_identifier_length = static_cast<uint64_t>(identifier.size());
                state.known_fields = static_cast<uint32_t>(known_fields[static_cast<size_t>(index)]);
                state.boolean_values = static_cast<uint32_t>(boolean_values[static_cast<size_t>(index)]);
                state.usage_limits_total = usage_totals[static_cast<size_t>(index)];
                state.usage_limits_count = usage_counts[static_cast<size_t>(index)];
            }
            context.struct_size = static_cast<uint32_t>(sizeof(context));
            context.abi_version = 1;
            context.object_states = object_states.empty() ? nullptr : object_states.data();
            context.object_state_count = static_cast<uint64_t>(object_states.size());
            context_pointer = &context;
        }

        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        std::vector<uint64_t> timeout_values;
        if (!read_long_array(env, raw_timeouts, 12, timeout_values, 12)) {
            return static_cast<jlong>(0);
        }
        kmipkit_request_options_v1_t options{};
        options.struct_size = static_cast<uint32_t>(sizeof(options));
        options.abi_version = 1;
        kmipkit_timeout_limit_v1_t* outputs[] = {
                &options.connect_timeout, &options.write_timeout,
                &options.read_timeout, &options.total_timeout};
        for (size_t index = 0; index < 4; ++index) {
            const uint64_t kind = timeout_values[index * 3];
            const uint64_t seconds = timeout_values[index * 3 + 1];
            const uint64_t nanos = timeout_values[index * 3 + 2];
            if (kind > kTransportTimeoutUnbounded || nanos >= 1'000'000'000
                    || ((kind == kTransportTimeoutDefault || kind == kTransportTimeoutUnbounded)
                        && (seconds != 0 || nanos != 0))) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            outputs[index]->kind = static_cast<uint32_t>(kind);
            outputs[index]->seconds = seconds;
            outputs[index]->nanoseconds = static_cast<uint32_t>(nanos);
        }
        kmipkit_client_batch_response_t* response = nullptr;
        if (kmipkit_last_error_clear() != 0) {
            throw_java(env, "org/kmipkit/KmipException", "native operation failed");
            return static_cast<jlong>(0);
        }
        const int32_t status = kmipkit_client_execute_with_profiles_and_context_and_options_v1(
                client, &batch, limits.get(), &selection, context_pointer, &options, &response);
        if (status != 0) throw_client_operation_status(env, status);
        if (status != 0) return static_cast<jlong>(0);
        if (response == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(response);
    });
}

jlong execute_guarded_protection_item(JNIEnv* env, jlong raw_client, jlong raw_context,
        jlong raw_item, jlong raw_cost, jlong raw_asynchronous_indicator,
        bool has_asynchronous_indicator, jlongArray raw_limits) {
    auto* client = from_java_handle<kmipkit_client_t>(raw_client);
    auto* context = from_java_handle<kmipkit_usage_allocation_context_t>(raw_context);
    auto* item = from_java_handle<kmipkit_client_batch_item_t>(raw_item);
    if (client == nullptr || context == nullptr || item == nullptr || raw_cost <= 0
            || (has_asynchronous_indicator
                && (raw_asynchronous_indicator < 0
                    || static_cast<uint64_t>(raw_asynchronous_indicator) > 0xffff'ffffULL))) {
        throw_invalid_input(env);
        return 0;
    }

    kmipkit::jni::NativeHandleTransferGuard<
            kmipkit_client_batch_item_t*,
            decltype(&kmipkit_client_batch_item_release)> item_guard(
                    item, kmipkit_client_batch_item_release);
    CodecLimits limits;
    if (!limits.initialize(env, raw_limits)) return 0;

    kmipkit_client_batch_response_t* response = nullptr;
    const int32_t status = has_asynchronous_indicator
            ? kmipkit_client_execute_guarded_protection_item_with_asynchronous_indicator(
                    client, context, &item, raw_cost,
                    static_cast<uint32_t>(raw_asynchronous_indicator), limits.get(), &response)
            : kmipkit_client_execute_guarded_protection_item(
                    client, context, &item, raw_cost, limits.get(), &response);
    if (item == nullptr) (void)item_guard.transfer_to_consumer();
    if (status != 0) {
        if (response != nullptr) kmipkit_client_batch_response_release(response);
        throw_status(env, status);
        return 0;
    }
    if (item != nullptr || response == nullptr) {
        if (response != nullptr) kmipkit_client_batch_response_release(response);
        throw_invalid_input(env);
        return 0;
    }
    return to_java_handle(response);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteGuardedProtectionItem(
        JNIEnv* env, jclass, jlong raw_client, jlong raw_context, jlong raw_item,
        jlong raw_cost, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        return execute_guarded_protection_item(
                env, raw_client, raw_context, raw_item, raw_cost, 0, false, raw_limits);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteGuardedProtectionItemWithAsynchronousIndicator(
        JNIEnv* env, jclass, jlong raw_client, jlong raw_context, jlong raw_item,
        jlong raw_cost, jlong raw_asynchronous_indicator, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        return execute_guarded_protection_item(env, raw_client, raw_context, raw_item,
                raw_cost, raw_asynchronous_indicator, true, raw_limits);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteWithEncoding(
        JNIEnv* env, jclass, jlong raw_client, jlong raw_batch, jlongArray raw_limits,
        jint encoding_override) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        auto* batch = from_java_handle<kmipkit_client_batch_t>(raw_batch);
        if (client == nullptr || batch == nullptr
                || encoding_override < -1 || encoding_override > 2) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_client_batch_response_t* response = nullptr;
        const int32_t status = kmipkit_client_execute_with_options(
                client, &batch, limits.get(), encoding_override, &response);
        if (status != 0) throw_status(env, status);
        if (batch != nullptr) kmipkit_client_batch_release(batch);
        if (status != 0) return static_cast<jlong>(0);
        if (response == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(response);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchResponseItemCount(
        JNIEnv* env, jclass, jlong raw_response) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        const int32_t status = kmipkit_client_batch_response_item_count(
                from_java_handle<kmipkit_client_batch_response_t>(raw_response), &count);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "response count exceeds Java range");
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchResponseItemAt(
        JNIEnv* env, jclass, jlong raw_response, jlong raw_index) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_index < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_response_t>(env, [&](auto output) {
            return kmipkit_client_batch_response_item_at(
                    from_java_handle<kmipkit_client_batch_response_t>(raw_response),
                    static_cast<uint64_t>(raw_index), output);
        });
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseMetadata(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlongArray>(env, nullptr, [&] {
        kmipkit_client_batch_item_metadata_v1_t metadata{};
        metadata.struct_size = static_cast<uint32_t>(sizeof(metadata));
        metadata.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_metadata_v1(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), &metadata);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlongArray>(nullptr);
        }
        const jlong values[] = {static_cast<jlong>(metadata.outcome_kind),
                static_cast<jlong>(metadata.result_status), static_cast<jlong>(metadata.has_result_reason),
                static_cast<jlong>(metadata.result_reason)};
        jlongArray result = env->NewLongArray(4);
        if (result != nullptr) env->SetLongArrayRegion(result, 0, 4, values);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseMetadataV2(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        kmipkit_client_batch_item_metadata_v2_t metadata{};
        metadata.struct_size = static_cast<uint32_t>(sizeof(metadata));
        metadata.abi_version = 2;
        const int32_t status = kmipkit_client_batch_item_response_metadata_v2(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), &metadata);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (metadata.abi_version != 2 || metadata.struct_size != sizeof(metadata)
                || metadata.reserved != 0 || metadata.has_result_message > 1) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: successful v2 getter normalizes this record.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: successful v2 getter normalizes this record.
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(metadata.operation), static_cast<jlong>(metadata.outcome_kind),
                static_cast<jlong>(metadata.result_status), static_cast<jlong>(metadata.has_result_reason),
                static_cast<jlong>(metadata.result_reason), static_cast<jlong>(metadata.has_result_message)});
        if (fields == nullptr) return static_cast<jobjectArray>(nullptr);
        const kmipkit_byte_span_v1_t message_span {
                metadata.result_message_data, metadata.result_message_length};
        jbyteArray message = span_to_java_bytes(env,
                static_cast<uint8_t>(metadata.has_result_message), message_span);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(fields);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_pair(env, fields, message);
        env->DeleteLocalRef(fields);
        if (message != nullptr) env->DeleteLocalRef(message);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseCreate(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint32_t object_type = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_create(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &object_type, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: FFI normalizes presence to 0/1.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: FFI normalizes presence to 0/1.
        }
        const std::vector<jlong> fields {static_cast<jlong>(present),
                static_cast<jlong>(object_type), static_cast<jlong>(identifier.kind),
                static_cast<jlong>(identifier.enumeration_value),
                static_cast<jlong>(identifier.integer_value)};
        jlongArray scalar_fields = make_long_array(env, fields);
        if (scalar_fields == nullptr) return static_cast<jobjectArray>(nullptr);
        jbyteArray text = present == 1 && kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier.kind))
                ? span_to_java_bytes(env, 1,
                        {identifier.text_data, identifier.text_length}) : nullptr;
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(scalar_fields);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_pair(env, scalar_fields, text);
        env->DeleteLocalRef(scalar_fields);
        if (text != nullptr) env->DeleteLocalRef(text);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseCertify(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_certify(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: FFI normalizes presence to 0/1.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: FFI normalizes presence to 0/1.
        }
        uint8_t response_ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_certify_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &response_ttlv_present, &response_ttlv);
        if (ttlv_status != 0) {
            throw_status(env, ttlv_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (response_ttlv_present > 1 || response_ttlv_present != present ||
                (response_ttlv_present == 1 && response_ttlv == nullptr) ||
                (response_ttlv_present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: paired getters share one immutable result.
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: paired getters share one immutable result.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: paired getters share one immutable result.
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray identifier_record = present == 1 ? identifier_to_java(env, identifier, 1) : nullptr;
        if (present == 1 && identifier_record == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(
                env, {fields, identifier_record, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseRecertify(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_recertify(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && identifier.kind == 0)
                || (present == 0 && identifier.kind != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        uint8_t response_ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_recertify_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &response_ttlv_present, &response_ttlv);
        if (ttlv_status != 0) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, ttlv_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (response_ttlv_present > 1 || response_ttlv_present != present
                || (response_ttlv_present == 1 && response_ttlv == nullptr)
                || (response_ttlv_present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobject identifier_record = present == 1 ? identifier_to_java(env, identifier, 1) : nullptr;
        if (present == 1 && identifier_record == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(
                env, {fields, identifier_record, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseRekey(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_rekey(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && identifier.kind == 0)
                || (present == 0 && identifier.kind != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        uint8_t response_ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_rekey_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &response_ttlv_present, &response_ttlv);
        if (ttlv_status != 0) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, ttlv_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (response_ttlv_present > 1 || response_ttlv_present != present
                || (response_ttlv_present == 1 && response_ttlv == nullptr)
                || (response_ttlv_present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobject identifier_record = present == 1 ? identifier_to_java(env, identifier, 1) : nullptr;
        if (present == 1 && identifier_record == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(
                env, {fields, identifier_record, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseRekeyKeyPair(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t private_identifier{};
        private_identifier.struct_size = static_cast<uint32_t>(sizeof(private_identifier));
        private_identifier.abi_version = 1;
        kmipkit_unique_identifier_v1_t public_identifier{};
        public_identifier.struct_size = static_cast<uint32_t>(sizeof(public_identifier));
        public_identifier.abi_version = 1;
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_rekey_key_pair(
                item, &present, &private_identifier, &public_identifier);
        if (status != 0) { throw_status(env, status); return static_cast<jobjectArray>(nullptr); }
        if (present > 1 || (present == 1 && (private_identifier.kind == 0 || public_identifier.kind == 0))
                || (present == 0 && (private_identifier.kind != 0 || public_identifier.kind != 0))) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); return static_cast<jobjectArray>(nullptr);
        }
        uint8_t ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_rekey_key_pair_ttlv(
                item, &ttlv_present, &response_ttlv);
        if (ttlv_status != 0 || ttlv_present != present
                || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, ttlv_status != 0 ? ttlv_status : KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        jobject private_record = present == 1 ? identifier_to_java(env, private_identifier, 1) : nullptr;
        jobject public_record = present == 1 ? identifier_to_java(env, public_identifier, 1) : nullptr;
        jlongArray ttlv_handle = make_long_array(env, {to_java_handle(response_ttlv)});
        if (fields == nullptr || ttlv_handle == nullptr || (present == 1 && (private_record == nullptr || public_record == nullptr))) {
            kmipkit_ttlv_structure_release(response_ttlv);
            if (fields != nullptr) env->DeleteLocalRef(fields);
            if (private_record != nullptr) env->DeleteLocalRef(private_record);
            if (public_record != nullptr) env->DeleteLocalRef(public_record);
            if (ttlv_handle != nullptr) env->DeleteLocalRef(ttlv_handle);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, private_record, public_record, ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        if (private_record != nullptr) env->DeleteLocalRef(private_record);
        if (public_record != nullptr) env->DeleteLocalRef(public_record);
        env->DeleteLocalRef(ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseReprovision(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t identifier_present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_reprovision(
                item, &present, &identifier_present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || identifier_present > 1
                || (present == 0 && identifier_present != 0)
                || (identifier_present == 1 && identifier.kind == 0)
                || (identifier_present == 0 && identifier.kind != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }

        uint8_t ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_reprovision_ttlv(
                item, &ttlv_present, &response_ttlv);
        if (ttlv_status != 0 || ttlv_present != present
                || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, ttlv_status != 0 ? ttlv_status : KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }

        jlongArray response_fields = make_long_array(env, {static_cast<jlong>(present)});
        jlongArray identifier_fields = make_long_array(
                env, {static_cast<jlong>(identifier_present)});
        jobject identifier_record = identifier_present == 1
                ? identifier_to_java(env, identifier, 1) : nullptr;
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_fields == nullptr || identifier_fields == nullptr
                || response_ttlv_handle == nullptr
                || (identifier_present == 1 && identifier_record == nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            if (response_fields != nullptr) env->DeleteLocalRef(response_fields);
            if (identifier_fields != nullptr) env->DeleteLocalRef(identifier_fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            if (response_ttlv_handle != nullptr) env->DeleteLocalRef(response_ttlv_handle);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(
                env, {response_fields, identifier_fields, identifier_record, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(response_fields);
        env->DeleteLocalRef(identifier_fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseReprovisionTtlv(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_reprovision_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &response_ttlv);
        if (status != 0) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: the Rust ABI writes the presence flag and handle as one validated result; no FFI hook can produce a mismatched pair.
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: the Rust ABI writes the presence flag and handle as one validated result; no FFI hook can produce a mismatched pair.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: the Rust ABI writes the presence flag and handle as one validated result; no FFI hook can produce a mismatched pair.
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: JNI array allocation failure is controlled by the VM and has no deterministic test hook.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: JNI array allocation failure is controlled by the VM and has no deterministic test hook.
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields); // COVERAGE-EXCLUDE: JNI array allocation failure is controlled by the VM and has no deterministic test hook.
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: JNI array allocation failure is controlled by the VM and has no deterministic test hook.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: JNI array allocation failure is controlled by the VM and has no deterministic test hook.
        }
        jobjectArray result = make_object_array(env, {fields, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

using LifecycleResponseGetter = int32_t (*) (
        kmipkit_client_batch_item_response_t*, uint8_t*, kmipkit_unique_identifier_v1_t*);

jobjectArray lifecycle_response_identifier(
        JNIEnv* env, jlong raw_item, LifecycleResponseGetter getter, const char* operation) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = getter(item, &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && identifier.kind == 0)
                || (present == 0 && identifier.kind != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        jobject identifier_record = present == 1
                ? identifier_to_java(env, identifier, 1) : nullptr;
        if (fields == nullptr || (present == 1 && identifier_record == nullptr)) {
            if (fields != nullptr) env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, identifier_record});
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        if (result == nullptr && !env->ExceptionCheck()) {
            throw_invalid_input(env);
        }
        (void) operation;
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseActivate(
        JNIEnv* env, jclass, jlong raw_item) {
    return lifecycle_response_identifier(
            env, raw_item, kmipkit_client_batch_item_response_activate, "Activate");
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseArchive(
        JNIEnv* env, jclass, jlong raw_item) {
    return lifecycle_response_identifier(
            env, raw_item, kmipkit_client_batch_item_response_archive, "Archive");
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseDestroy(
        JNIEnv* env, jclass, jlong raw_item) {
    return lifecycle_response_identifier(
            env, raw_item, kmipkit_client_batch_item_response_destroy, "Destroy");
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseRecover(
        JNIEnv* env, jclass, jlong raw_item) {
    return lifecycle_response_identifier(
            env, raw_item, kmipkit_client_batch_item_response_recover, "Recover");
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseRegister(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_register(
                item, &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && identifier.kind == 0)
                || (present == 0 && identifier.kind != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }

        uint8_t ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_register_ttlv(
                item, &ttlv_present, &response_ttlv);
        if (ttlv_status != 0 || ttlv_present != present
                || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, ttlv_status != 0 ? ttlv_status : KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }

        jlongArray response_fields = make_long_array(env, {static_cast<jlong>(present)});
        jobject identifier_record = present == 1
                ? identifier_to_java(env, identifier, 1) : nullptr;
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_fields == nullptr || response_ttlv_handle == nullptr
                || (present == 1 && identifier_record == nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            if (response_fields != nullptr) env->DeleteLocalRef(response_fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            if (response_ttlv_handle != nullptr) env->DeleteLocalRef(response_ttlv_handle);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(
                env, {response_fields, identifier_record, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(response_fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseRevoke(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_revoke(
                item, &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && identifier.kind == 0)
                || (present == 0 && identifier.kind != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }

        uint8_t ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_revoke_ttlv(
                item, &ttlv_present, &response_ttlv);
        if (ttlv_status != 0 || ttlv_present != present
                || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, ttlv_status != 0 ? ttlv_status : KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }

        jlongArray response_fields = make_long_array(env, {static_cast<jlong>(present)});
        jobject identifier_record = present == 1
                ? identifier_to_java(env, identifier, 1) : nullptr;
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_fields == nullptr || response_ttlv_handle == nullptr
                || (present == 1 && identifier_record == nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            if (response_fields != nullptr) env->DeleteLocalRef(response_fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            if (response_ttlv_handle != nullptr) env->DeleteLocalRef(response_ttlv_handle);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(
                env, {response_fields, identifier_record, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(response_fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseRngRetrieve(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t data_present = 0;
        kmipkit_byte_span_v1_t data{};
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_rng_retrieve(
                item, &present, &data_present, &data);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || data_present > 1
                || (present == 0 && data_present != 0)
                || (data_present == 0 && (data.data != nullptr || data.length != 0))) { // COVERAGE-EXCLUDE: the C ABI initializes these paired flags and span atomically from one parsed result.
            throw_invalid_input(env); // COVERAGE-EXCLUDE: malformed paired outputs require violating the C ABI contract.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: malformed paired outputs require violating the C ABI contract.
        }

        uint8_t ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_rng_retrieve_ttlv(
                item, &ttlv_present, &response_ttlv);
        if (ttlv_status != 0 || ttlv_present != present
                || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) { // COVERAGE-EXCLUDE: both C getters read the same immutable parsed item; no deterministic allocator failure hook exists.
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: inconsistent getter outputs require an ABI invariant violation.
            throw_status(env, ttlv_status != 0 ? ttlv_status : KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: inconsistent getter outputs require an ABI invariant violation.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: inconsistent getter outputs require an ABI invariant violation.
        }

        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), static_cast<jlong>(data_present)});
        jbyteArray data_value = span_to_java_bytes(env, data_present, data);
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (fields == nullptr || env->ExceptionCheck() || response_ttlv_handle == nullptr) { // COVERAGE-EXCLUDE: requires JNI array allocation failure or pending OOM, which cannot be injected safely.
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: cleanup after JNI allocation failure has no deterministic injection hook.
            if (fields != nullptr) env->DeleteLocalRef(fields); // COVERAGE-EXCLUDE: cleanup after JNI allocation failure has no deterministic injection hook.
            if (data_value != nullptr) env->DeleteLocalRef(data_value); // COVERAGE-EXCLUDE: cleanup after JNI allocation failure has no deterministic injection hook.
            if (response_ttlv_handle != nullptr) env->DeleteLocalRef(response_ttlv_handle); // COVERAGE-EXCLUDE: cleanup after JNI allocation failure has no deterministic injection hook.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: cleanup after JNI allocation failure has no deterministic injection hook.
        }
        jobjectArray result = make_object_array(env, {fields, data_value, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        if (data_value != nullptr) env->DeleteLocalRef(data_value);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseRngSeed(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t data_length_present = 0;
        int32_t data_length = 0;
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_rng_seed(
                item, &present, &data_length_present, &data_length);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || data_length_present > 1
                || (present == 0 && data_length_present != 0)
                || (data_length_present == 0 && data_length != 0)) { // COVERAGE-EXCLUDE: the C ABI initializes these paired fields atomically from one parsed result.
            throw_invalid_input(env); // COVERAGE-EXCLUDE: malformed paired outputs require violating the C ABI contract.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: malformed paired outputs require violating the C ABI contract.
        }

        uint8_t ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_rng_seed_ttlv(
                item, &ttlv_present, &response_ttlv);
        if (ttlv_status != 0 || ttlv_present != present
                || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) { // COVERAGE-EXCLUDE: both C getters read the same immutable parsed item; no deterministic allocator failure hook exists.
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: inconsistent getter outputs require an ABI invariant violation.
            throw_status(env, ttlv_status != 0 ? ttlv_status : KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: inconsistent getter outputs require an ABI invariant violation.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: inconsistent getter outputs require an ABI invariant violation.
        }

        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), static_cast<jlong>(data_length_present),
                static_cast<jlong>(data_length)});
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (fields == nullptr || response_ttlv_handle == nullptr) { // COVERAGE-EXCLUDE: requires JNI array allocation failure, which cannot be injected safely.
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: cleanup after JNI allocation failure has no deterministic injection hook.
            if (fields != nullptr) env->DeleteLocalRef(fields); // COVERAGE-EXCLUDE: cleanup after JNI allocation failure has no deterministic injection hook.
            if (response_ttlv_handle != nullptr) env->DeleteLocalRef(response_ttlv_handle); // COVERAGE-EXCLUDE: cleanup after JNI allocation failure has no deterministic injection hook.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: cleanup after JNI allocation failure has no deterministic injection hook.
        }
        jobjectArray result = make_object_array(env, {fields, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseCheck(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t identifier_present = 0;
        uint8_t count_present = 0;
        uint8_t mask_present = 0;
        uint8_t lease_present = 0;
        int64_t count = 0;
        int32_t usage_mask = 0;
        uint32_t lease = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_check(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier_present, &identifier,
                &count_present, &count, &mask_present, &usage_mask,
                &lease_present, &lease);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || identifier_present > 1 || count_present > 1
                || mask_present > 1 || lease_present > 1
                || (present == 0 && (identifier_present != 0 || count_present != 0
                    || count != 0 || mask_present != 0 || usage_mask != 0
                    || lease_present != 0 || lease != 0))) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        uint8_t response_ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_check_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &response_ttlv_present, &response_ttlv);
        if (ttlv_status != 0) {
            throw_status(env, ttlv_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (response_ttlv_present > 1 || response_ttlv_present != present
                || (response_ttlv_present == 1 && response_ttlv == nullptr)
                || (response_ttlv_present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), static_cast<jlong>(identifier_present),
                static_cast<jlong>(count_present), static_cast<jlong>(count),
                static_cast<jlong>(mask_present), static_cast<jlong>(usage_mask),
                static_cast<jlong>(lease_present), static_cast<jlong>(lease)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray identifier_record = identifier_present == 1
                ? identifier_to_java(env, identifier, 1) : nullptr;
        if (identifier_present == 1 && identifier_record == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(
                env, {fields, identifier_record, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseDelegatedLogin(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        DelegatedLoginResponseCleanup cleanup(env);
        uint8_t present = 0;
        uint8_t ticket_present = 0;
        uint32_t ticket_type = 0;
        kmipkit_byte_span_v1_t ticket_value{nullptr, 0};
        kmipkit_client_batch_item_response_t* item =
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_delegated_login(
                item, &present, &ticket_present, &ticket_type, &ticket_value);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || ticket_present > 1
                || (ticket_present == 0 && (ticket_type != 0
                    || ticket_value.data != nullptr || ticket_value.length != 0))
                || (present == 0 && ticket_present != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        uint8_t ticket_ttlv_present = 0;
        kmipkit_ttlv_structure_t* ticket_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_delegated_login_ttlv(
                item, &ticket_ttlv_present, &ticket_ttlv);
        cleanup.set_ticket_ttlv(ticket_ttlv);
        if (ttlv_status != 0) {
            throw_status(env, ttlv_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (ticket_ttlv_present > 1 || ticket_ttlv_present != ticket_present
                || (ticket_ttlv_present == 1 && ticket_ttlv == nullptr)
                || (ticket_ttlv_present == 0 && ticket_ttlv != nullptr)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jbyteArray secret_value = span_to_java_bytes(env, ticket_present, ticket_value);
        cleanup.set_secret_value(secret_value);
        if (env->ExceptionCheck() || (ticket_present == 1 && secret_value == nullptr)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), static_cast<jlong>(ticket_present),
                static_cast<jlong>(ticket_type)});
        if (fields == nullptr) return static_cast<jobjectArray>(nullptr);
        jlongArray ticket_ttlv_handle = make_long_array(
                env, {to_java_handle(ticket_ttlv)});
        if (ticket_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, secret_value, ticket_ttlv_handle});
        if (result != nullptr) cleanup.transfer_to_java();
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(ticket_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseLogin(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        LoginResponseCleanup cleanup(env);
        uint8_t present = 0;
        uint8_t ticket_present = 0;
        uint32_t ticket_type = 0;
        kmipkit_byte_span_v1_t ticket_value{nullptr, 0};
        kmipkit_client_batch_item_response_t* item =
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_login(
                item, &present, &ticket_present, &ticket_type, &ticket_value);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || ticket_present > 1
                || (ticket_present == 0 && (ticket_type != 0
                    || ticket_value.data != nullptr || ticket_value.length != 0))
                || (present == 0 && ticket_present != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        uint8_t ticket_ttlv_present = 0;
        kmipkit_ttlv_structure_t* ticket_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_login_ttlv(
                item, &ticket_ttlv_present, &ticket_ttlv);
        cleanup.set_ticket_ttlv(ticket_ttlv);
        if (ttlv_status != 0) {
            throw_status(env, ttlv_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (ticket_ttlv_present > 1 || ticket_ttlv_present != ticket_present
                || (ticket_ttlv_present == 1 && ticket_ttlv == nullptr)
                || (ticket_ttlv_present == 0 && ticket_ttlv != nullptr)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jbyteArray secret_value = span_to_java_bytes(env, ticket_present, ticket_value);
        cleanup.set_secret_value(secret_value);
        if (env->ExceptionCheck() || (ticket_present == 1 && secret_value == nullptr)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), static_cast<jlong>(ticket_present),
                static_cast<jlong>(ticket_type)});
        if (fields == nullptr) return static_cast<jobjectArray>(nullptr);
        jlongArray ticket_ttlv_handle = make_long_array(
                env, {to_java_handle(ticket_ttlv)});
        if (ticket_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, secret_value, ticket_ttlv_handle});
        if (result != nullptr) cleanup.transfer_to_java();
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(ticket_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseGetUsageAllocation(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        JniClientBatchResponseContext context{env, raw_item};
        const auto operations = response_bridge_operations(
                context, &get_usage_allocation_response,
                &get_usage_allocation_response_ttlv,
                &validate_usage_allocation_response);
        return static_cast<jobjectArray>(
                kmipkit::jni::marshal_client_batch_item_response(operations));
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_usageAllocationContextCreate(
        JNIEnv* env, jclass, jlong raw_item, jlong raw_requested_units,
        jlong raw_usage_limits_unit) {
    return guarded<jlong>(env, 0, [&] {
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        if (item == nullptr || raw_requested_units <= 0 || raw_usage_limits_unit < 0
                || static_cast<uint64_t>(raw_usage_limits_unit) > 0xffff'ffffULL) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_usage_allocation_context_t>(env, [&](auto output) {
            return kmipkit_usage_allocation_context_create(item, raw_requested_units,
                    static_cast<uint32_t>(raw_usage_limits_unit), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_usageAllocationContextUsageLimitsUnit(
        JNIEnv* env, jclass, jlong raw_context) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t value = 0;
        const int32_t status = kmipkit_usage_allocation_context_usage_limits_unit(
                from_java_handle<kmipkit_usage_allocation_context_t>(raw_context), &value);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_usageAllocationContextAllocatedUnits(
        JNIEnv* env, jclass, jlong raw_context) {
    return guarded<jlong>(env, 0, [&] {
        int64_t value = 0;
        const int32_t status = kmipkit_usage_allocation_context_allocated_units(
                from_java_handle<kmipkit_usage_allocation_context_t>(raw_context), &value);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_usageAllocationContextAvailableUnits(
        JNIEnv* env, jclass, jlong raw_context) {
    return guarded<jlong>(env, 0, [&] {
        int64_t value = 0;
        const int32_t status = kmipkit_usage_allocation_context_available_units(
                from_java_handle<kmipkit_usage_allocation_context_t>(raw_context), &value);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_usageAllocationContextReservedUnits(
        JNIEnv* env, jclass, jlong raw_context) {
    return guarded<jlong>(env, 0, [&] {
        int64_t value = 0;
        const int32_t status = kmipkit_usage_allocation_context_reserved_units(
                from_java_handle<kmipkit_usage_allocation_context_t>(raw_context), &value);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(value);
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_usageAllocationContextUniqueIdentifier(
        JNIEnv* env, jclass, jlong raw_context) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_usage_allocation_context_unique_identifier(
                from_java_handle<kmipkit_usage_allocation_context_t>(raw_context), &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        return identifier_to_java(env, identifier, 1);
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseObtainLease(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        JniClientBatchResponseContext context{env, raw_item};
        const auto operations = response_bridge_operations(
                context, &get_obtain_lease_response,
                &get_obtain_lease_response_ttlv,
                &validate_obtain_lease_response);
        return static_cast<jobjectArray>(
                kmipkit::jni::marshal_client_batch_item_response(operations));
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseImport(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_import(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        uint8_t response_ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_import_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &response_ttlv_present, &response_ttlv);
        if (ttlv_status != 0) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, ttlv_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (response_ttlv_present > 1 || response_ttlv_present != present ||
                (response_ttlv_present == 1 && response_ttlv == nullptr) ||
                (response_ttlv_present == 0 && response_ttlv != nullptr) ||
                (present == 1 && identifier.kind == 0) ||
                (present == 0 && identifier.kind != 0)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobject identifier_record = present == 1 ? identifier_to_java(env, identifier, 1) : nullptr;
        if (present == 1 && identifier_record == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(
                env, {fields, identifier_record, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseJoinSplitKey(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_join_split_key(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && identifier.kind == 0)
                || (present == 0 && identifier.kind != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        uint8_t response_ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_join_split_key_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &response_ttlv_present, &response_ttlv);
        if (ttlv_status != 0) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, ttlv_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (response_ttlv_present > 1 || response_ttlv_present != present
                || (response_ttlv_present == 1 && response_ttlv == nullptr)
                || (response_ttlv_present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobject identifier_record = present == 1 ? identifier_to_java(env, identifier, 1) : nullptr;
        if (present == 1 && identifier_record == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, identifier_record, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseGet(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t payload_present = 0;
        uint32_t object_type = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        kmipkit_ttlv_structure_t* any_object = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_get(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &payload_present, &object_type, &identifier, &any_object);
        if (status != 0) {
            kmipkit_ttlv_structure_release(any_object);
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || payload_present > 1
                || (present == 0 && payload_present != 0)
                || (payload_present == 0 && (object_type != 0 || identifier.kind != 0
                        || any_object != nullptr))
                || (payload_present == 1 && (present != 1 || any_object == nullptr))) {
            kmipkit_ttlv_structure_release(any_object);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), static_cast<jlong>(payload_present),
                static_cast<jlong>(object_type)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(any_object);
            return static_cast<jobjectArray>(nullptr);
        }
        jobject identifier_record = payload_present == 1
                ? identifier_to_java(env, identifier, 1) : nullptr;
        if (payload_present == 1 && identifier_record == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(any_object);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray handles = make_long_array(env, {to_java_handle(any_object)});
        if (handles == nullptr) {
            env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            kmipkit_ttlv_structure_release(any_object);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, identifier_record, handles});
        if (result == nullptr) kmipkit_ttlv_structure_release(any_object);
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(handles);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseEphemeralIdentifiers(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        uint64_t count = 0;
        if (!check_status(env, [&] { return kmipkit_client_batch_item_response_ephemeral_identifier_count_v1(item, &count); })) {
            return static_cast<jobjectArray>(nullptr);
        }
        if (count > kMaximumNativeInputArrayElements) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "Ephemeral identifier count exceeds the configured limit");
            return static_cast<jobjectArray>(nullptr);
        }
        jclass object_class = env->FindClass("java/lang/Object");
        if (object_class == nullptr) return static_cast<jobjectArray>(nullptr);
        jobjectArray entries = env->NewObjectArray(static_cast<jsize>(count), object_class, nullptr);
        env->DeleteLocalRef(object_class);
        if (entries == nullptr) return entries;
        for (uint64_t index = 0; index < count; ++index) {
            kmipkit_unique_identifier_v1_t identifier{};
            identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
            identifier.abi_version = 1;
            if (!check_status(env, [&] { return kmipkit_client_batch_item_response_ephemeral_identifier_at_v1(
                    item, index, &identifier); })) return static_cast<jobjectArray>(nullptr);
            jobject entry = identifier_to_java(env, identifier, 1);
            if (entry == nullptr) return static_cast<jobjectArray>(nullptr);
            env->SetObjectArrayElement(entries, static_cast<jsize>(index), entry);
            env->DeleteLocalRef(entry);
            if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        }
        return entries;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseLocate(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t payload_present = 0;
        uint8_t located_items_present = 0;
        int32_t located_items = 0;
        uint64_t identifier_count = 0;
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_locate(
                const_cast<kmipkit_client_batch_item_response_t*>(item), &present,
                &payload_present, &located_items_present, &located_items, &identifier_count);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || payload_present > 1 || located_items_present > 1
                || (present == 0 && payload_present != 0)
                || (payload_present == 0 && (located_items_present != 0 || located_items != 0
                        || identifier_count != 0))
                || (located_items_present == 0 && located_items != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: The FFI derives outputs from one typed response.
            return static_cast<jobjectArray>(nullptr);
        }
        if (identifier_count > kMaximumNativeInputArrayElements
                || identifier_count > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
            throw_java(env, "org/kmipkit/ResourceLimitException",
                    "Locate response identifier count exceeds the configured limit");
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), static_cast<jlong>(payload_present),
                static_cast<jlong>(located_items_present), static_cast<jlong>(located_items),
                static_cast<jlong>(identifier_count)});
        if (fields == nullptr) return static_cast<jobjectArray>(nullptr);
        jclass object_class = env->FindClass("java/lang/Object");
        if (object_class == nullptr) {
            env->DeleteLocalRef(fields);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray identifiers = env->NewObjectArray(
                static_cast<jsize>(identifier_count), object_class, nullptr);
        env->DeleteLocalRef(object_class);
        if (identifiers == nullptr) {
            env->DeleteLocalRef(fields);
            return static_cast<jobjectArray>(nullptr);
        }
        for (uint64_t index = 0; index < identifier_count; ++index) {
            kmipkit_unique_identifier_v1_t identifier{};
            identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
            identifier.abi_version = 1;
            const int32_t identifier_status =
                    kmipkit_client_batch_item_response_locate_unique_identifier_at(
                            const_cast<kmipkit_client_batch_item_response_t*>(item), index,
                            &identifier);
            if (identifier_status != 0) {
                env->DeleteLocalRef(fields);
                env->DeleteLocalRef(identifiers);
                throw_status(env, identifier_status);
                return static_cast<jobjectArray>(nullptr);
            }
            jobject record = identifier_to_java(env, identifier, 1);
            if (record == nullptr) {
                env->DeleteLocalRef(fields);
                env->DeleteLocalRef(identifiers);
                return static_cast<jobjectArray>(nullptr);
            }
            env->SetObjectArrayElement(identifiers, static_cast<jsize>(index), record);
            env->DeleteLocalRef(record);
            if (env->ExceptionCheck()) {
                env->DeleteLocalRef(fields);
                env->DeleteLocalRef(identifiers);
                return static_cast<jobjectArray>(nullptr);
            }
        }
        jobjectArray result = make_object_array(env, {fields, identifiers});
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(identifiers);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseGetConstraints(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_get_constraints_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &response_ttlv);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: FFI returns presence and handle from one typed outcome.
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseSetConstraints(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_set_constraints_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &response_ttlv);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: FFI returns presence and handle from one typed outcome.
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: JNI allocation failure has no deterministic safe injection hook; bridge cleanup is tested separately.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: JNI allocation failure has no deterministic safe injection hook; bridge cleanup is tested separately.
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields); // COVERAGE-EXCLUDE: JNI allocation failure has no deterministic safe injection hook; bridge cleanup is tested separately.
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: JNI allocation failure has no deterministic safe injection hook; bridge cleanup is tested separately.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: JNI allocation failure has no deterministic safe injection hook; bridge cleanup is tested separately.
        }
        jobjectArray result = make_object_array(env, {fields, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseSetDefaults(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_set_defaults_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &response_ttlv);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: the FFI returns presence and handle from one typed result, so this mismatch is unreachable.
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: FFI returns presence and handle from one typed outcome.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: the FFI returns presence and handle from one typed result, so this mismatch is unreachable.
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: JNI allocation failure has no deterministic safe injection hook; bridge cleanup is tested separately.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: JNI allocation failure has no deterministic safe injection hook; bridge cleanup is tested separately.
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseGetAttributeList(
        JNIEnv* env, jclass, jlong raw_item, jlong max_elements, jlong max_message_bytes) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        if (max_elements < 0 || max_message_bytes < 0) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        const uint64_t maximum_reference_count = std::min({
                static_cast<uint64_t>(max_elements),
                static_cast<uint64_t>(max_message_bytes) / UINT64_C(16),
                static_cast<uint64_t>(INT32_MAX)});
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        uint64_t count = 0;
        const int32_t typed_status = kmipkit_client_batch_item_response_get_attribute_list(
                item, &present, &identifier, nullptr, 0, &count);
        if (typed_status != 0) {
            throw_status(env, typed_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 0 && (identifier.kind != 0 || count != 0))) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        if (count > maximum_reference_count) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jobjectArray>(nullptr);
        }

        std::vector<kmipkit_attribute_reference_v1_t> references(static_cast<size_t>(count));
        for (auto& reference : references) {
            reference.struct_size = static_cast<uint32_t>(sizeof(reference));
            reference.abi_version = 1;
        }
        if (present == 1 && count != 0) {
            const int32_t fill_status = kmipkit_client_batch_item_response_get_attribute_list(
                    item, &present, &identifier, references.data(), count, &count);
            if (fill_status != 0) {
                throw_status(env, fill_status);
                return static_cast<jobjectArray>(nullptr);
            }
        }

        kmipkit_ttlv_structure_t* response_payload_ttlv = nullptr;
        uint8_t payload_present = 0;
        const int32_t payload_status =
                kmipkit_client_batch_item_response_get_attribute_list_payload_ttlv(
                        item, &payload_present, &response_payload_ttlv);
        if (payload_status != 0) {
            throw_status(env, payload_status);
            return static_cast<jobjectArray>(nullptr);
        }
        std::unique_ptr<kmipkit_ttlv_structure_t, decltype(&kmipkit_ttlv_structure_release)>
                payload_owner(response_payload_ttlv, &kmipkit_ttlv_structure_release);
        if (payload_present != present ||
                (present == 1 && response_payload_ttlv == nullptr) ||
                (present == 0 && response_payload_ttlv != nullptr)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }

        jobject unique_identifier = nullptr;
        std::vector<jlong> reference_kinds;
        std::vector<jlong> reference_tags;
        std::vector<jstring> vendors;
        std::vector<jstring> names;
        if (present == 1) {
            if (!kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier.kind))
                    || identifier.text_length > static_cast<uint64_t>(INT32_MAX)
                    || (identifier.text_length != 0 && identifier.text_data == nullptr)) {
                throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
                return static_cast<jobjectArray>(nullptr);
            }
            jstring identifier_text = nullptr;
            if (!utf8_to_java_string(env, identifier.text_data, identifier.text_length,
                    &identifier_text)) {
                return static_cast<jobjectArray>(nullptr);
            }
            jclass identifier_class = env->FindClass("org/kmipkit/extensions/UniqueIdentifier");
            if (identifier_class == nullptr) {
                env->DeleteLocalRef(identifier_text);
                return static_cast<jobjectArray>(nullptr);
            }
            jmethodID text_factory = env->GetStaticMethodID(identifier_class, "textString",
                    "(Ljava/lang/String;)Lorg/kmipkit/extensions/UniqueIdentifier;");
            if (text_factory == nullptr) {
                env->DeleteLocalRef(identifier_class);
                env->DeleteLocalRef(identifier_text);
                return static_cast<jobjectArray>(nullptr);
            }
            unique_identifier = env->CallStaticObjectMethod(
                    identifier_class, text_factory, identifier_text);
            env->DeleteLocalRef(identifier_class);
            env->DeleteLocalRef(identifier_text);
            if (unique_identifier == nullptr || env->ExceptionCheck()) {
                return static_cast<jobjectArray>(nullptr);
            }

            reference_kinds.reserve(references.size());
            reference_tags.reserve(references.size());
            vendors.reserve(references.size());
            names.reserve(references.size());
            for (const auto& reference : references) {
                reference_kinds.push_back(static_cast<jlong>(reference.kind));
                reference_tags.push_back(static_cast<jlong>(reference.tag_value));
                if (reference.kind == KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG
                        && reference.vendor_identification_length == 0
                        && reference.attribute_name_length == 0) {
                    vendors.push_back(nullptr);
                    names.push_back(nullptr);
                } else if (reference.kind == KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME
                        && reference.tag_value == 0
                        && reference.vendor_identification_length <= static_cast<uint64_t>(INT32_MAX)
                        && reference.attribute_name_length <= static_cast<uint64_t>(INT32_MAX)
                        && (reference.vendor_identification_length == 0
                                || reference.vendor_identification_data != nullptr)
                        && (reference.attribute_name_length == 0
                                || reference.attribute_name_data != nullptr)) {
                    jstring vendor = nullptr;
                    jstring name = nullptr;
                    if (!utf8_to_java_string(env, reference.vendor_identification_data,
                                reference.vendor_identification_length, &vendor)
                            || !utf8_to_java_string(env, reference.attribute_name_data,
                                reference.attribute_name_length, &name)) {
                        if (vendor != nullptr) env->DeleteLocalRef(vendor);
                        if (name != nullptr) env->DeleteLocalRef(name);
                        if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
                        for (jstring value : vendors) if (value != nullptr) env->DeleteLocalRef(value);
                        for (jstring value : names) if (value != nullptr) env->DeleteLocalRef(value);
                        return static_cast<jobjectArray>(nullptr);
                    }
                    vendors.push_back(vendor);
                    names.push_back(name);
                } else {
                    if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
                    for (jstring value : vendors) if (value != nullptr) env->DeleteLocalRef(value);
                    for (jstring value : names) if (value != nullptr) env->DeleteLocalRef(value);
                    throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
                    return static_cast<jobjectArray>(nullptr);
                }
            }
        }

        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        jlongArray kinds = make_long_array(env, reference_kinds);
        jlongArray tags = make_long_array(env, reference_tags);
        jclass string_class = env->FindClass("java/lang/String");
        if (fields == nullptr || kinds == nullptr || tags == nullptr || string_class == nullptr) {
            if (fields != nullptr) env->DeleteLocalRef(fields);
            if (kinds != nullptr) env->DeleteLocalRef(kinds);
            if (tags != nullptr) env->DeleteLocalRef(tags);
            if (string_class != nullptr) env->DeleteLocalRef(string_class);
            if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
            for (jstring value : vendors) if (value != nullptr) env->DeleteLocalRef(value);
            for (jstring value : names) if (value != nullptr) env->DeleteLocalRef(value);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray vendor_array = env->NewObjectArray(static_cast<jsize>(vendors.size()),
                string_class, nullptr);
        jobjectArray name_array = env->NewObjectArray(static_cast<jsize>(names.size()),
                string_class, nullptr);
        env->DeleteLocalRef(string_class);
        if (vendor_array == nullptr || name_array == nullptr) {
            env->DeleteLocalRef(fields);
            env->DeleteLocalRef(kinds);
            env->DeleteLocalRef(tags);
            if (vendor_array != nullptr) env->DeleteLocalRef(vendor_array);
            if (name_array != nullptr) env->DeleteLocalRef(name_array);
            if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
            for (jstring value : vendors) if (value != nullptr) env->DeleteLocalRef(value);
            for (jstring value : names) if (value != nullptr) env->DeleteLocalRef(value);
            return static_cast<jobjectArray>(nullptr);
        }
        for (jsize index = 0; index < static_cast<jsize>(vendors.size()); ++index) {
            env->SetObjectArrayElement(vendor_array, index, vendors[static_cast<size_t>(index)]);
            env->SetObjectArrayElement(name_array, index, names[static_cast<size_t>(index)]);
            if (env->ExceptionCheck()) break;
        }
        jlongArray response_payload_handle = make_long_array(env,
                {to_java_handle(response_payload_ttlv)});
        jobjectArray result = nullptr;
        if (!env->ExceptionCheck() && response_payload_handle != nullptr) {
            result = make_object_array(env, {fields, unique_identifier, kinds, tags,
                    vendor_array, name_array, response_payload_handle});
        }
        if (result != nullptr) payload_owner.release();
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(kinds);
        env->DeleteLocalRef(tags);
        env->DeleteLocalRef(vendor_array);
        env->DeleteLocalRef(name_array);
        if (response_payload_handle != nullptr) env->DeleteLocalRef(response_payload_handle);
        if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
        for (jstring value : vendors) if (value != nullptr) env->DeleteLocalRef(value);
        for (jstring value : names) if (value != nullptr) env->DeleteLocalRef(value);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseGetAttributes(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        kmipkit_ttlv_structure_t* raw_attributes = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_get_attributes(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier, &raw_attributes);
        std::unique_ptr<kmipkit_ttlv_structure_t, decltype(&kmipkit_ttlv_structure_release)>
                attributes_owner(raw_attributes, &kmipkit_ttlv_structure_release);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        const bool empty_identifier = identifier.kind == 0 && identifier.reserved == 0
                && identifier.text_data == nullptr && identifier.text_length == 0
                && identifier.enumeration_value == 0 && identifier.integer_value == 0;
        if (present > 1 || (present == 0
                    && (!empty_identifier || raw_attributes != nullptr))
                || (present == 1 && (!kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier.kind))
                    || identifier.reserved != 0 || identifier.enumeration_value != 0
                    || identifier.integer_value != 0
                    || identifier.text_length > static_cast<uint64_t>(INT32_MAX)
                    || (identifier.text_length != 0 && identifier.text_data == nullptr)))) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }

        jstring unique_identifier = nullptr;
        if (present == 1 && !utf8_to_java_string(env, identifier.text_data,
                    identifier.text_length, &unique_identifier)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        jlongArray attributes_handle = make_long_array(env,
                {to_java_handle(raw_attributes)});
        jobjectArray result = nullptr;
        if (fields != nullptr && attributes_handle != nullptr && !env->ExceptionCheck()) {
            result = make_object_array(env, {fields, unique_identifier, attributes_handle});
        }
        if (result != nullptr) attributes_owner.release();
        if (fields != nullptr) env->DeleteLocalRef(fields);
        if (attributes_handle != nullptr) env->DeleteLocalRef(attributes_handle);
        if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseAddAttribute(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_add_attribute(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || identifier.reserved != 0
                || (present == 0 && (identifier.kind != 0
                    || identifier.text_data != nullptr || identifier.text_length != 0))) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jstring unique_identifier = nullptr;
        if (present == 1) {
            if (!kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier.kind))
                    || identifier.text_length > static_cast<uint64_t>(INT32_MAX)
                    || (identifier.text_length != 0 && identifier.text_data == nullptr)) {
                throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
                return static_cast<jobjectArray>(nullptr);
            }
            if (!utf8_to_java_string(env, identifier.text_data, identifier.text_length,
                    &unique_identifier)) {
                return static_cast<jobjectArray>(nullptr);
            }
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, unique_identifier});
        env->DeleteLocalRef(fields);
        if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseAdjustAttribute(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_adjust_attribute(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || identifier.reserved != 0
                || (present == 0 && (identifier.kind != 0
                    || identifier.text_data != nullptr || identifier.text_length != 0))) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jstring unique_identifier = nullptr;
        if (present == 1) {
            if (!kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier.kind))
                    || identifier.text_length > static_cast<uint64_t>(INT32_MAX)
                    || (identifier.text_length != 0 && identifier.text_data == nullptr)) {
                throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
                return static_cast<jobjectArray>(nullptr);
            }
            if (!utf8_to_java_string(env, identifier.text_data, identifier.text_length,
                    &unique_identifier)) {
                return static_cast<jobjectArray>(nullptr);
            }
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, unique_identifier});
        env->DeleteLocalRef(fields);
        if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseDeleteAttribute(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_delete_attribute(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || identifier.reserved != 0
                || (present == 0 && (identifier.kind != 0
                    || identifier.text_data != nullptr || identifier.text_length != 0))) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jstring unique_identifier = nullptr;
        if (present == 1) {
            if (!kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier.kind))
                    || identifier.text_length > static_cast<uint64_t>(INT32_MAX)
                    || (identifier.text_length != 0 && identifier.text_data == nullptr)) {
                throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
                return static_cast<jobjectArray>(nullptr);
            }
            if (!utf8_to_java_string(env, identifier.text_data, identifier.text_length,
                    &unique_identifier)) {
                return static_cast<jobjectArray>(nullptr);
            }
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, unique_identifier});
        env->DeleteLocalRef(fields);
        if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseModifyAttribute(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_modify_attribute(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        const bool empty_identifier = identifier.kind == 0 && identifier.reserved == 0
                && identifier.text_data == nullptr && identifier.text_length == 0
                && identifier.enumeration_value == 0 && identifier.integer_value == 0;
        if (present > 1 || (present == 0 && !empty_identifier)
                || (present == 1
                    && (!kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier.kind))
                        || identifier.reserved != 0 || identifier.enumeration_value != 0
                        || identifier.integer_value != 0
                        || identifier.text_length > static_cast<uint64_t>(INT32_MAX)
                        || (identifier.text_length != 0 && identifier.text_data == nullptr)))) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }

        jstring unique_identifier = nullptr;
        if (present == 1 && !utf8_to_java_string(env, identifier.text_data,
                    identifier.text_length, &unique_identifier)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, unique_identifier});
        env->DeleteLocalRef(fields);
        if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseSetAttribute(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_set_attribute(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        const bool empty_identifier = identifier.kind == 0 && identifier.reserved == 0
                && identifier.text_data == nullptr && identifier.text_length == 0
                && identifier.enumeration_value == 0 && identifier.integer_value == 0;
        if (present > 1 || (present == 0 && !empty_identifier)
                || (present == 1
                    && (!kmipkit::jni::unique_identifier_kind_has_text(static_cast<uint32_t>(identifier.kind))
                        || identifier.reserved != 0 || identifier.enumeration_value != 0
                        || identifier.integer_value != 0
                        || identifier.text_length > static_cast<uint64_t>(INT32_MAX)
                        || (identifier.text_length != 0 && identifier.text_data == nullptr)))) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }

        jstring unique_identifier = nullptr;
        if (present == 1 && !utf8_to_java_string(env, identifier.text_data,
                    identifier.text_length, &unique_identifier)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, unique_identifier});
        env->DeleteLocalRef(fields);
        if (unique_identifier != nullptr) env->DeleteLocalRef(unique_identifier);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseValidate(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint32_t validity_indicator = 0;
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_validate(
                item, &present, &validity_indicator);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 0 && validity_indicator != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        uint8_t ttlv_present = 0;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_validate_ttlv(
                item, &ttlv_present, &response_ttlv);
        if (ttlv_status != 0 || ttlv_present != present
                || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, ttlv_status != 0 ? ttlv_status : KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), static_cast<jlong>(validity_indicator)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray handles = make_long_array(env, {to_java_handle(response_ttlv)});
        if (handles == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, handles});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(handles);
        return result;
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponsePing(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlongArray>(env, nullptr, [&] {
        uint8_t present = 0;
        const int32_t status = kmipkit_client_batch_item_response_ping(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), &present);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlongArray>(nullptr);
        }
        if (present > 1) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: FFI converts this Ping option to 0 or 1.
            return static_cast<jlongArray>(nullptr);
        }
        return make_long_array(env, {static_cast<jlong>(present)});
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseLogout(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlongArray>(env, nullptr, [&] {
        uint8_t present = 0;
        const int32_t status = kmipkit_client_batch_item_response_logout(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), &present);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlongArray>(nullptr);
        }
        if (present > 1) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: FFI converts this Logout option to 0 or 1.
            return static_cast<jlongArray>(nullptr);
        }
        return make_long_array(env, {static_cast<jlong>(present)});
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseQueryTtlv(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_query_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &response_ttlv);
        if (status != 0) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseQueryFieldCount(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlongArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint64_t count = 0;
        const int32_t status = kmipkit_client_batch_item_response_query_field_count(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &count);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlongArray>(nullptr);
        }
        if (present > 1 || (present == 0 && count != 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jlongArray>(nullptr);
        }
        return make_long_array(env, {static_cast<jlong>(present), static_cast<jlong>(count)});
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseQueryFieldAt(
        JNIEnv* env, jclass, jlong raw_item, jlong raw_index) {
    return guarded<jlongArray>(env, nullptr, [&] {
        if (raw_index < 0) {
            throw_invalid_input(env);
            return static_cast<jlongArray>(nullptr);
        }
        uint8_t present = 0;
        uint32_t tag = 0;
        uint8_t kind = 0;
        uint32_t enumeration = 0;
        kmipkit_ttlv_item_t* item = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_query_field_at(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                static_cast<uint64_t>(raw_index), &present, &tag, &kind, &enumeration, &item);
        if (status != 0) {
            kmipkit_ttlv_item_release(item);
            throw_status(env, status);
            return static_cast<jlongArray>(nullptr);
        }
        const bool enum_kind = kind == KMIPKIT_QUERY_RESPONSE_FIELD_KIND_ENUMERATION;
        if (present > 1 || (present == 0 && (tag != 0 || kind != 0 || enumeration != 0 || item != nullptr))
                || (present == 1 && (kind < KMIPKIT_QUERY_RESPONSE_FIELD_KIND_ENUMERATION
                    || kind > KMIPKIT_QUERY_RESPONSE_FIELD_KIND_UNKNOWN))
                || (present == 1 && enum_kind && item != nullptr)
                || (present == 1 && !enum_kind && item == nullptr)) {
            kmipkit_ttlv_item_release(item);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jlongArray>(nullptr);
        }
        kmipkit_ttlv_item_view_t* item_view = nullptr;
        if (item != nullptr) {
            const int32_t view_status = kmipkit_ttlv_item_view_from_item(item, &item_view);
            kmipkit_ttlv_item_release(item);
            if (view_status != 0 || item_view == nullptr) {
                kmipkit_ttlv_item_view_release(item_view);
                throw_status(env, view_status == 0 ? KMIPKIT_ERROR_INTERNAL : view_status);
                return static_cast<jlongArray>(nullptr);
            }
        }
        jlongArray result = make_long_array(env, {
            static_cast<jlong>(present), static_cast<jlong>(tag), static_cast<jlong>(kind),
            static_cast<jlong>(enumeration), to_java_handle(item_view)});
        if (result == nullptr) kmipkit_ttlv_item_view_release(item_view);
        return result;
    });
}

JNIEXPORT jbyteArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseWireBytes(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jbyteArray>(env, nullptr, [&] {
        kmipkit_byte_span_v1_t span{};
        const int32_t status = kmipkit_client_batch_item_response_wire_bytes_v1(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), &span);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jbyteArray>(nullptr);
        }
        return span_to_java_bytes(env, 1, span);
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseRawTtlv(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_raw_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &response_ttlv);
        if (status != 0) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseHeaderTtlv(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* header = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_header_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &header);
        if (status != 0) {
            kmipkit_ttlv_structure_release(header);
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (present != 1 || header == nullptr) {
            kmipkit_ttlv_structure_release(header); // COVERAGE-EXCLUDE: Response Header is required by the typed Rust response ABI and is validated before handle creation.
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: Response Header is required by the typed Rust response ABI and is validated before handle creation.
            return static_cast<jlong>(0); // COVERAGE-EXCLUDE: Response Header is required by the typed Rust response ABI and is validated before handle creation.
        }
        return to_java_handle(header);
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseInterop(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_interop_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &response_ttlv);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponsePkcs11(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        auto* item = const_cast<kmipkit_client_batch_item_response_t*>(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item));
        Pkcs11ResponseCleanup cleanup(env);
        std::array<uint8_t, 5> present{};
        const auto get_structure = [&](size_t index, auto getter) -> bool {
            kmipkit_ttlv_structure_t* structure = nullptr;
            const int32_t status = getter(item, &present[index], &structure);
            cleanup.set_structure(index, structure);
            if (status != 0) {
                throw_status(env, status);
                return false;
            }
            if (present[index] > 1
                    || (present[index] == 1 && structure == nullptr)
                    || (present[index] == 0 && structure != nullptr)) {
                throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: FFI derives presence and handle from one optional TTLV.
                return false;
            }
            return true;
        };
        if (!get_structure(0, kmipkit_client_batch_item_response_pkcs11_ttlv)
                || !get_structure(1,
                        kmipkit_client_batch_item_response_pkcs11_interface_ttlv)
                || !get_structure(2,
                        kmipkit_client_batch_item_response_pkcs11_function_ttlv)
                || !get_structure(3,
                        kmipkit_client_batch_item_response_pkcs11_output_parameters_ttlv)
                || !get_structure(4,
                        kmipkit_client_batch_item_response_pkcs11_return_code_ttlv)) {
            return static_cast<jobjectArray>(nullptr);
        }

        uint8_t correlation_present = 0;
        kmipkit_byte_span_v1_t correlation_span{};
        const int32_t correlation_status =
                kmipkit_client_batch_item_response_pkcs11_correlation_value(
                        item, &correlation_present, &correlation_span);
        if (correlation_status != 0) {
            throw_status(env, correlation_status);
            return static_cast<jobjectArray>(nullptr);
        }
        jbyteArray correlation = span_to_java_bytes(env, correlation_present, correlation_span);
        if (env->ExceptionCheck() || (correlation_present == 1 && correlation == nullptr)) {
            return static_cast<jobjectArray>(nullptr);
        }
        cleanup.set_correlation(correlation);

        std::vector<jlong> field_values {
                static_cast<jlong>(present[0]), static_cast<jlong>(present[1]),
                static_cast<jlong>(correlation_present), static_cast<jlong>(present[2]),
                static_cast<jlong>(present[3]), static_cast<jlong>(present[4])};
        const auto handle_value = [&](size_t index) -> jlong {
            return to_java_handle(cleanup.structure(index));
        };
        jlongArray fields = make_long_array(env, field_values);
        if (fields == nullptr) return static_cast<jobjectArray>(nullptr);
        jlongArray handles = make_long_array(env, {
                handle_value(0), handle_value(1), handle_value(2),
                handle_value(3), handle_value(4)});
        if (handles == nullptr) {
            env->DeleteLocalRef(fields);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, correlation, handles});
        if (result != nullptr) {
            cleanup.transfer_structures_to_java();
            cleanup.transfer_correlation_to_java();
        }
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(handles);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseLog(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_log_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &response_ttlv);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 1 && response_ttlv == nullptr)
                || (present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseExport(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t payload_present = 0;
        uint32_t object_type = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        kmipkit_ttlv_structure_t* attributes = nullptr;
        kmipkit_ttlv_structure_t* any_object = nullptr;
        const auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        const int32_t status = kmipkit_client_batch_item_response_export(
                const_cast<kmipkit_client_batch_item_response_t*>(item), &present,
                &payload_present, &object_type, &identifier, &attributes, &any_object);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        uint8_t response_ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_export_ttlv(
                const_cast<kmipkit_client_batch_item_response_t*>(item),
                &response_ttlv_present, &response_ttlv);
        if (ttlv_status != 0) {
            kmipkit_ttlv_structure_release(attributes);
            kmipkit_ttlv_structure_release(any_object);
            throw_status(env, ttlv_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || payload_present > 1 || response_ttlv_present > 1
                || (present == 0 && (payload_present != 0 || response_ttlv_present != 0
                    || attributes != nullptr || any_object != nullptr))
                || (present == 1 && (response_ttlv_present != 1 || response_ttlv == nullptr))
                || (payload_present == 0 && (attributes != nullptr || any_object != nullptr))
                || (payload_present == 1 && any_object == nullptr)) { // COVERAGE-EXCLUDE: paired getters share one immutable result.
            kmipkit_ttlv_structure_release(attributes); // COVERAGE-EXCLUDE: paired getters share one immutable result.
            kmipkit_ttlv_structure_release(any_object); // COVERAGE-EXCLUDE: paired getters share one immutable result.
            kmipkit_ttlv_structure_release(response_ttlv); // COVERAGE-EXCLUDE: paired getters share one immutable result.
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT); // COVERAGE-EXCLUDE: paired getters share one immutable result.
            return static_cast<jobjectArray>(nullptr); // COVERAGE-EXCLUDE: paired getters share one immutable result.
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), static_cast<jlong>(payload_present),
                static_cast<jlong>(object_type)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(attributes);
            kmipkit_ttlv_structure_release(any_object);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray identifier_record = payload_present == 1
                ? identifier_to_java(env, identifier, 1) : nullptr;
        if (payload_present == 1 && identifier_record == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(attributes);
            kmipkit_ttlv_structure_release(any_object);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray handle_values = make_long_array(env, {
                to_java_handle(attributes), to_java_handle(any_object), to_java_handle(response_ttlv)});
        if (handle_values == nullptr) {
            env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            kmipkit_ttlv_structure_release(attributes);
            kmipkit_ttlv_structure_release(any_object);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, identifier_record, handle_values});
        if (result != nullptr) {
            attributes = nullptr;
            any_object = nullptr;
            response_ttlv = nullptr;
        }
        kmipkit_ttlv_structure_release(attributes);
        kmipkit_ttlv_structure_release(any_object);
        kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(handle_values);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseDeriveKey(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_derive_key(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        uint8_t response_ttlv_present = 0;
        kmipkit_ttlv_structure_t* response_ttlv = nullptr;
        const int32_t ttlv_status = kmipkit_client_batch_item_response_derive_key_ttlv(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &response_ttlv_present, &response_ttlv);
        if (ttlv_status != 0) {
            throw_status(env, ttlv_status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (response_ttlv_present > 1 || response_ttlv_present != present ||
                (response_ttlv_present == 1 && response_ttlv == nullptr) ||
                (response_ttlv_present == 0 && response_ttlv != nullptr)) {
            kmipkit_ttlv_structure_release(response_ttlv);
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present)});
        if (fields == nullptr) {
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray identifier_record = present == 1 ? identifier_to_java(env, identifier, 1) : nullptr;
        if (present == 1 && identifier_record == nullptr) {
            env->DeleteLocalRef(fields);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray response_ttlv_handle = make_long_array(
                env, {to_java_handle(response_ttlv)});
        if (response_ttlv_handle == nullptr) {
            env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            kmipkit_ttlv_structure_release(response_ttlv);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(
                env, {fields, identifier_record, response_ttlv_handle});
        if (result == nullptr) kmipkit_ttlv_structure_release(response_ttlv);
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        env->DeleteLocalRef(response_ttlv_handle);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseCreateKeyPair(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t private_identifier{};
        kmipkit_unique_identifier_v1_t public_identifier{};
        private_identifier.struct_size = public_identifier.struct_size =
                static_cast<uint32_t>(sizeof(kmipkit_unique_identifier_v1_t));
        private_identifier.abi_version = public_identifier.abi_version = 1;
        const int32_t status = kmipkit_client_batch_item_response_create_key_pair(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), &present,
                &private_identifier, &public_identifier);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray private_value = identifier_to_java(env, private_identifier, present);
        jobjectArray public_value = identifier_to_java(env, public_identifier, present);
        if (private_value == nullptr || public_value == nullptr) {
            if (private_value != nullptr) env->DeleteLocalRef(private_value);
            if (public_value != nullptr) env->DeleteLocalRef(public_value);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray present_value = make_long_array(env, {static_cast<jlong>(present)});
        if (present_value == nullptr) {
            env->DeleteLocalRef(private_value);
            env->DeleteLocalRef(public_value);
            return static_cast<jobjectArray>(nullptr);
        }
        jclass object_class = env->FindClass("java/lang/Object");
        if (object_class == nullptr) return static_cast<jobjectArray>(nullptr);
        jobjectArray result = env->NewObjectArray(3, object_class, nullptr);
        env->DeleteLocalRef(object_class);
        if (result != nullptr) {
            env->SetObjectArrayElement(result, 0, present_value);
            env->SetObjectArrayElement(result, 1, private_value);
            env->SetObjectArrayElement(result, 2, public_value);
        }
        env->DeleteLocalRef(present_value);
        env->DeleteLocalRef(private_value);
        env->DeleteLocalRef(public_value);
        return env->ExceptionCheck() ? nullptr : result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseCreateSplitKey(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        uint8_t present = 0;
        uint64_t count = 0;
        int32_t status = kmipkit_client_batch_item_response_create_split_key_count(item, &present, &count);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || (present == 0 && count != 0) || (present == 1 && count == 0)) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jobjectArray>(nullptr);
        }
        if (count > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {static_cast<jlong>(present), static_cast<jlong>(count)});
        if (fields == nullptr) return static_cast<jobjectArray>(nullptr);
        jclass object_class = env->FindClass("java/lang/Object");
        if (object_class == nullptr) {
            env->DeleteLocalRef(fields);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray identifiers = env->NewObjectArray(static_cast<jsize>(count), object_class, nullptr);
        env->DeleteLocalRef(object_class);
        if (identifiers == nullptr) {
            env->DeleteLocalRef(fields);
            return static_cast<jobjectArray>(nullptr);
        }
        for (uint64_t index = 0; index < count; ++index) {
            kmipkit_unique_identifier_v1_t identifier{};
            identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
            identifier.abi_version = 1;
            status = kmipkit_client_batch_item_response_create_split_key_unique_identifier_at(
                    item, index, &identifier);
            if (status != 0) {
                throw_status(env, status);
                env->DeleteLocalRef(fields);
                env->DeleteLocalRef(identifiers);
                return static_cast<jobjectArray>(nullptr);
            }
            jobjectArray value = identifier_to_java(env, identifier, 1);
            if (value == nullptr) {
                env->DeleteLocalRef(fields);
                env->DeleteLocalRef(identifiers);
                return static_cast<jobjectArray>(nullptr);
            }
            env->SetObjectArrayElement(identifiers, static_cast<jsize>(index), value);
            env->DeleteLocalRef(value);
            if (env->ExceptionCheck()) {
                env->DeleteLocalRef(fields);
                env->DeleteLocalRef(identifiers);
                return static_cast<jobjectArray>(nullptr);
            }
        }
        jobjectArray result = make_object_pair(env, fields, identifiers);
        env->DeleteLocalRef(fields);
        env->DeleteLocalRef(identifiers);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseEncrypt(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        auto cleanup_sensitive_array = [env](jbyteArray value, bool wipe) noexcept {
            if (wipe) wipe_java_byte_array(env, value);
            env->DeleteLocalRef(value);
        };
        kmipkit::jni::ResponseSecretArrayScope<
                jbyteArray, 4, decltype(cleanup_sensitive_array)> sensitive_arrays(
                        cleanup_sensitive_array);
        uint8_t present = 0;
        uint8_t data_present = 0;
        uint8_t iv_present = 0;
        uint8_t correlation_present = 0;
        uint8_t tag_present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        kmipkit_byte_span_v1_t data{};
        kmipkit_byte_span_v1_t iv{};
        kmipkit_byte_span_v1_t correlation{};
        kmipkit_byte_span_v1_t tag{};
        const int32_t status = kmipkit_client_batch_item_response_encrypt(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier, &data_present, &data, &iv_present, &iv,
                &correlation_present, &correlation, &tag_present, &tag);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || data_present > 1 || iv_present > 1
                || correlation_present > 1 || tag_present > 1) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        jlong identifier_fields[4]{};
        jbyteArray identifier_text = nullptr;
        if (!response_identifier_to_java(env, present, identifier, identifier_fields, &identifier_text)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), identifier_fields[0], identifier_fields[1],
                identifier_fields[2], identifier_fields[3], static_cast<jlong>(data_present),
                static_cast<jlong>(iv_present), static_cast<jlong>(correlation_present),
                static_cast<jlong>(tag_present)});
        if (fields == nullptr) {
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            return static_cast<jobjectArray>(nullptr);
        }
        std::array<jbyteArray, 4> secret_values{};
        const bool converted = kmipkit::jni::convert_response_arrays(
                secret_values,
                [&](std::size_t index) {
                    switch (index) {
                    case 0: return span_to_java_bytes(env, data_present, data);
                    case 1: return span_to_java_bytes(env, iv_present, iv);
                    case 2: return span_to_java_bytes(env, correlation_present, correlation);
                    default: return span_to_java_bytes(env, tag_present, tag);
                    }
                },
                [&] { return env->ExceptionCheck() == JNI_TRUE; },
                sensitive_arrays);
        if (!converted) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            env->DeleteLocalRef(fields);
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env,
                {fields, identifier_text, secret_values[0], secret_values[1],
                 secret_values[2], secret_values[3]});
        env->DeleteLocalRef(fields);
        if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
        if (result != nullptr && !env->ExceptionCheck()) sensitive_arrays.transfer_to_java();
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseDecrypt(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        auto cleanup_sensitive_array = [env](jbyteArray value, bool wipe) noexcept {
            if (wipe) wipe_java_byte_array(env, value);
            env->DeleteLocalRef(value);
        };
        kmipkit::jni::ResponseSecretArrayScope<
                jbyteArray, 2, decltype(cleanup_sensitive_array)> sensitive_arrays(
                        cleanup_sensitive_array);
        uint8_t present = 0;
        uint8_t data_present = 0;
        uint8_t correlation_present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        kmipkit_byte_span_v1_t data{};
        kmipkit_byte_span_v1_t correlation{};
        const int32_t status = kmipkit_client_batch_item_response_decrypt(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier, &data_present, &data,
                &correlation_present, &correlation);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || data_present > 1 || correlation_present > 1) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        jlong identifier_fields[4]{};
        jbyteArray identifier_text = nullptr;
        if (!response_identifier_to_java(env, present, identifier, identifier_fields, &identifier_text)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), identifier_fields[0], identifier_fields[1],
                identifier_fields[2], identifier_fields[3], static_cast<jlong>(data_present),
                static_cast<jlong>(correlation_present)});
        if (fields == nullptr) {
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            return static_cast<jobjectArray>(nullptr);
        }
        std::array<jbyteArray, 2> secret_values{};
        const bool converted = kmipkit::jni::convert_response_arrays(
                secret_values,
                [&](std::size_t index) {
                    return index == 0
                            ? span_to_java_bytes(env, data_present, data)
                            : span_to_java_bytes(env, correlation_present, correlation);
                },
                [&] { return env->ExceptionCheck() == JNI_TRUE; },
                sensitive_arrays);
        if (!converted) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            env->DeleteLocalRef(fields);
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env,
                {fields, identifier_text, secret_values[0], secret_values[1]});
        env->DeleteLocalRef(fields);
        if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
        if (result != nullptr && !env->ExceptionCheck()) sensitive_arrays.transfer_to_java();
        return result;
    });
}

extern "C" {
int32_t kmipkit_client_batch_item_response_create_group(
        kmipkit_client_batch_item_response_t* item,
        uint8_t* out_present,
        kmipkit_unique_identifier_v1_t* out_unique_identifier);
int32_t kmipkit_client_batch_item_response_create_user(
        kmipkit_client_batch_item_response_t* item,
        uint8_t* out_present,
        kmipkit_unique_identifier_v1_t* out_unique_identifier);
int32_t kmipkit_client_batch_item_response_create_credential(
        kmipkit_client_batch_item_response_t* item,
        uint8_t* out_present,
        kmipkit_unique_identifier_v1_t* out_unique_identifier);
int32_t kmipkit_client_batch_item_response_obliterate(
        kmipkit_client_batch_item_response_t* item,
        uint8_t* out_present);
int32_t kmipkit_client_batch_item_response_deactivate(
        kmipkit_client_batch_item_response_t* item,
        uint8_t* out_present,
        kmipkit_unique_identifier_v1_t* out_unique_identifier);
int32_t kmipkit_client_batch_item_response_encapsulate(
        kmipkit_client_batch_item_response_t* item,
        uint8_t* out_present,
        kmipkit_unique_identifier_v1_t* out_unique_identifier,
        uint8_t* out_data_present,
        kmipkit_byte_span_v1_t* out_data);
int32_t kmipkit_client_batch_item_response_decapsulate(
        kmipkit_client_batch_item_response_t* item,
        uint8_t* out_present,
        kmipkit_unique_identifier_v1_t* out_unique_identifier);
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseCreateGroup(
        JNIEnv* env, jclass, jlong raw_item) {
    return lifecycle_response_identifier(
            env, raw_item, kmipkit_client_batch_item_response_create_group, "Create Group");
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseCreateUser(
        JNIEnv* env, jclass, jlong raw_item) {
    return lifecycle_response_identifier(
            env, raw_item, kmipkit_client_batch_item_response_create_user, "Create User");
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseCreateCredential(
        JNIEnv* env, jclass, jlong raw_item) {
    return lifecycle_response_identifier(
            env, raw_item, kmipkit_client_batch_item_response_create_credential, "Create Credential");
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseObliterate(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlongArray>(env, nullptr, [&] {
        uint8_t present = 0;
        const int32_t status = kmipkit_client_batch_item_response_obliterate(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlongArray>(nullptr);
        }
        if (present > 1) {
            throw_invalid_input(env);
            return static_cast<jlongArray>(nullptr);
        }
        return make_long_array(env, {static_cast<jlong>(present)});
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseDeactivate(
        JNIEnv* env, jclass, jlong raw_item) {
    return lifecycle_response_identifier(
            env, raw_item, kmipkit_client_batch_item_response_deactivate, "Deactivate");
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseEncapsulate(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t data_present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        kmipkit_byte_span_v1_t data{};
        const int32_t status = kmipkit_client_batch_item_response_encapsulate(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier, &data_present, &data);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || data_present > 1) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present),
                static_cast<jlong>(data_present)});
        if (fields == nullptr) {
            return static_cast<jobjectArray>(nullptr);
        }
        jobject identifier_record = present == 1
                ? identifier_to_java(env, identifier, 1) : nullptr;
        jbyteArray data_bytes = span_to_java_bytes(env, data_present, data);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(fields);
            if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, identifier_record, data_bytes});
        env->DeleteLocalRef(fields);
        if (identifier_record != nullptr) env->DeleteLocalRef(identifier_record);
        if (data_bytes != nullptr) env->DeleteLocalRef(data_bytes);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseDecapsulate(
        JNIEnv* env, jclass, jlong raw_item) {
    return lifecycle_response_identifier(
            env, raw_item, kmipkit_client_batch_item_response_decapsulate, "Decapsulate");
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseHash(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t data_present = 0;
        uint8_t correlation_present = 0;
        kmipkit_byte_span_v1_t data{};
        kmipkit_byte_span_v1_t correlation{};
        const int32_t status = kmipkit_client_batch_item_response_hash(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &data_present, &data, &correlation_present, &correlation);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || data_present > 1 || correlation_present > 1) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        auto response_ttlv = successful_response_ttlv_or_throw(
                env, from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), present,
                kmipkit_client_batch_item_response_hash_ttlv);
        if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), static_cast<jlong>(data_present),
                static_cast<jlong>(correlation_present), to_java_handle(response_ttlv.get())});
        if (fields == nullptr) return static_cast<jobjectArray>(nullptr);
        jbyteArray data_value = span_to_java_bytes(env, data_present, data);
        jbyteArray correlation_value = span_to_java_bytes(env, correlation_present, correlation);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(fields);
            if (data_value != nullptr) env->DeleteLocalRef(data_value);
            if (correlation_value != nullptr) env->DeleteLocalRef(correlation_value);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, data_value, correlation_value});
        if (result != nullptr) response_ttlv.release();
        env->DeleteLocalRef(fields);
        if (data_value != nullptr) env->DeleteLocalRef(data_value);
        if (correlation_value != nullptr) env->DeleteLocalRef(correlation_value);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseMac(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t mac_present = 0;
        uint8_t correlation_present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        kmipkit_byte_span_v1_t mac_data{};
        kmipkit_byte_span_v1_t correlation{};
        const int32_t status = kmipkit_client_batch_item_response_mac(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier, &mac_present, &mac_data,
                &correlation_present, &correlation);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || mac_present > 1 || correlation_present > 1) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        auto response_ttlv = successful_response_ttlv_or_throw(
                env, from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), present,
                kmipkit_client_batch_item_response_mac_ttlv);
        if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        jlong identifier_fields[4]{};
        jbyteArray identifier_text = nullptr;
        if (!response_identifier_to_java(env, present, identifier, identifier_fields, &identifier_text)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), identifier_fields[0], identifier_fields[1],
                identifier_fields[2], identifier_fields[3], static_cast<jlong>(mac_present),
                static_cast<jlong>(correlation_present), to_java_handle(response_ttlv.get())});
        if (fields == nullptr) {
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            return static_cast<jobjectArray>(nullptr);
        }
        jbyteArray mac_value = span_to_java_bytes(env, mac_present, mac_data);
        jbyteArray correlation_value = span_to_java_bytes(env, correlation_present, correlation);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(fields);
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            if (mac_value != nullptr) env->DeleteLocalRef(mac_value);
            if (correlation_value != nullptr) env->DeleteLocalRef(correlation_value);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, identifier_text, mac_value, correlation_value});
        if (result != nullptr) response_ttlv.release();
        env->DeleteLocalRef(fields);
        if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
        if (mac_value != nullptr) env->DeleteLocalRef(mac_value);
        if (correlation_value != nullptr) env->DeleteLocalRef(correlation_value);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseMacVerify(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t validity_present = 0;
        uint32_t validity = 0;
        uint8_t correlation_present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        kmipkit_byte_span_v1_t correlation{};
        const int32_t status = kmipkit_client_batch_item_response_mac_verify(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier, &validity_present, &validity,
                &correlation_present, &correlation);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || validity_present > 1 || correlation_present > 1) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        auto response_ttlv = successful_response_ttlv_or_throw(
                env, from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), present,
                kmipkit_client_batch_item_response_mac_verify_ttlv);
        if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        jlong identifier_fields[4]{};
        jbyteArray identifier_text = nullptr;
        if (!response_identifier_to_java(env, present, identifier, identifier_fields, &identifier_text)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), identifier_fields[0], identifier_fields[1],
                identifier_fields[2], identifier_fields[3], static_cast<jlong>(validity_present),
                static_cast<jlong>(validity), static_cast<jlong>(correlation_present),
                to_java_handle(response_ttlv.get())});
        if (fields == nullptr) {
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            return static_cast<jobjectArray>(nullptr);
        }
        jbyteArray correlation_value = span_to_java_bytes(env, correlation_present, correlation);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(fields);
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            if (correlation_value != nullptr) env->DeleteLocalRef(correlation_value);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env, {fields, identifier_text, correlation_value});
        if (result != nullptr) response_ttlv.release();
        env->DeleteLocalRef(fields);
        if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
        if (correlation_value != nullptr) env->DeleteLocalRef(correlation_value);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseSign(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t signature_present = 0;
        uint8_t correlation_present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        kmipkit_byte_span_v1_t signature_data{};
        kmipkit_byte_span_v1_t correlation{};
        const int32_t status = kmipkit_client_batch_item_response_sign(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier, &signature_present, &signature_data,
                &correlation_present, &correlation);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || signature_present > 1 || correlation_present > 1) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        auto response_ttlv = successful_response_ttlv_or_throw(
                env, from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), present,
                kmipkit_client_batch_item_response_sign_ttlv);
        if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        jlong identifier_fields[4]{};
        jbyteArray identifier_text = nullptr;
        if (!response_identifier_to_java(env, present, identifier, identifier_fields, &identifier_text)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), identifier_fields[0], identifier_fields[1],
                identifier_fields[2], identifier_fields[3], static_cast<jlong>(signature_present),
                static_cast<jlong>(correlation_present), to_java_handle(response_ttlv.get())});
        if (fields == nullptr) {
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            return static_cast<jobjectArray>(nullptr);
        }
        jbyteArray signature_value = span_to_java_bytes(env, signature_present, signature_data);
        jbyteArray correlation_value = span_to_java_bytes(env, correlation_present, correlation);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(fields);
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            if (signature_value != nullptr) env->DeleteLocalRef(signature_value);
            if (correlation_value != nullptr) env->DeleteLocalRef(correlation_value);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env,
                {fields, identifier_text, signature_value, correlation_value});
        if (result != nullptr) response_ttlv.release();
        env->DeleteLocalRef(fields);
        if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
        if (signature_value != nullptr) env->DeleteLocalRef(signature_value);
        if (correlation_value != nullptr) env->DeleteLocalRef(correlation_value);
        return result;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseSignatureVerify(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint8_t validity_present = 0;
        uint32_t validity = 0;
        uint8_t recovered_present = 0;
        uint8_t correlation_present = 0;
        kmipkit_unique_identifier_v1_t identifier{};
        identifier.struct_size = static_cast<uint32_t>(sizeof(identifier));
        identifier.abi_version = 1;
        kmipkit_byte_span_v1_t recovered_data{};
        kmipkit_byte_span_v1_t correlation{};
        const int32_t status = kmipkit_client_batch_item_response_signature_verify(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                &present, &identifier, &validity_present, &validity,
                &recovered_present, &recovered_data, &correlation_present, &correlation);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }
        if (present > 1 || validity_present > 1 || recovered_present > 1 || correlation_present > 1) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        auto response_ttlv = successful_response_ttlv_or_throw(
                env, from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), present,
                kmipkit_client_batch_item_response_signature_verify_ttlv);
        if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        jlong identifier_fields[4]{};
        jbyteArray identifier_text = nullptr;
        if (!response_identifier_to_java(env, present, identifier, identifier_fields, &identifier_text)) {
            return static_cast<jobjectArray>(nullptr);
        }
        jlongArray fields = make_long_array(env, {
                static_cast<jlong>(present), identifier_fields[0], identifier_fields[1],
                identifier_fields[2], identifier_fields[3], static_cast<jlong>(validity_present),
                static_cast<jlong>(validity), static_cast<jlong>(recovered_present),
                static_cast<jlong>(correlation_present), to_java_handle(response_ttlv.get())});
        if (fields == nullptr) {
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            return static_cast<jobjectArray>(nullptr);
        }
        jbyteArray recovered_value = span_to_java_bytes(env, recovered_present, recovered_data);
        jbyteArray correlation_value = span_to_java_bytes(env, correlation_present, correlation);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(fields);
            if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
            if (recovered_value != nullptr) env->DeleteLocalRef(recovered_value);
            if (correlation_value != nullptr) env->DeleteLocalRef(correlation_value);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = make_object_array(env,
                {fields, identifier_text, recovered_value, correlation_value});
        if (result != nullptr) response_ttlv.release();
        env->DeleteLocalRef(fields);
        if (identifier_text != nullptr) env->DeleteLocalRef(identifier_text);
        if (recovered_value != nullptr) env->DeleteLocalRef(recovered_value);
        if (correlation_value != nullptr) env->DeleteLocalRef(correlation_value);
        return result;
    });
}

JNIEXPORT jbyteArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseUniqueBatchItemId(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jbyteArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_byte_span_v1_t value{};
        const int32_t status = kmipkit_client_batch_item_response_unique_batch_item_id(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), &present, &value);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jbyteArray>(nullptr);
        }
        return span_to_java_bytes(env, present, value);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseExtensionCount(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        const int32_t status = kmipkit_client_batch_item_response_extension_count(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), &count);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseExtensionTtlvAt(
        JNIEnv* env, jclass, jlong raw_item, jlong raw_index) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_index < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* extension = nullptr;
        const int32_t status = kmipkit_client_batch_item_response_extension_ttlv_at(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                static_cast<uint64_t>(raw_index), &present, &extension);
        if (status != 0) {
            if (extension != nullptr) kmipkit_ttlv_structure_release(extension);
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (present == 0 && extension == nullptr) return static_cast<jlong>(0);
        if (present != 1 || extension == nullptr) {
            if (extension != nullptr) kmipkit_ttlv_structure_release(extension);
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(extension);
    });
}

JNIEXPORT jbyteArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponsePendingCorrelationValue(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jbyteArray>(env, nullptr, [&] {
        uint8_t present = 0;
        kmipkit_byte_span_v1_t value{};
        const int32_t status = kmipkit_client_batch_item_response_pending_correlation_value(
                from_java_handle<kmipkit_client_batch_item_response_t>(raw_item), &present, &value);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jbyteArray>(nullptr);
        }
        return span_to_java_bytes(env, present, value);
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseDiscoverVersionsSupportedVersions(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlongArray>(env, nullptr, [&] {
        auto* item = from_java_handle<kmipkit_client_batch_item_response_t>(raw_item);
        uint8_t present = 0;
        uint64_t count = 0;
        int32_t status = kmipkit_client_batch_item_response_discover_versions_supported_versions(
                item, &present, nullptr, 0, &count);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlongArray>(nullptr);
        }
        if (present == 0) {
            if (count != 0) {
                throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            }
            return static_cast<jlongArray>(nullptr);
        }
        if (present != 1) {
            throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
            return static_cast<jlongArray>(nullptr);
        }
        const uint64_t maximum_supported_versions =
                static_cast<uint64_t>(std::numeric_limits<jsize>::max() / 2);
        if (count > maximum_supported_versions) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jlongArray>(nullptr);
        }

        std::vector<kmipkit_protocol_version_v1_t> versions(static_cast<size_t>(count));
        if (count != 0) {
            uint8_t copied_present = 0;
            uint64_t copied_count = 0;
            status = kmipkit_client_batch_item_response_discover_versions_supported_versions(
                    item, &copied_present, versions.data(), count, &copied_count);
            if (status != 0) {
                throw_status(env, status);
                return static_cast<jlongArray>(nullptr);
            }
            if (copied_present != 1 || copied_count != count) {
                throw_status(env, KMIPKIT_ERROR_INTERNAL);
                return static_cast<jlongArray>(nullptr);
            }
        }

        const jsize value_count = static_cast<jsize>(count * 2);
        jlongArray result = env->NewLongArray(value_count);
        if (result == nullptr) {
            return static_cast<jlongArray>(nullptr);
        }
        std::vector<jlong> values(static_cast<size_t>(value_count));
        for (size_t index = 0; index < versions.size(); ++index) {
            values[index * 2] = static_cast<jlong>(versions[index].major);
            values[(index * 2) + 1] = static_cast<jlong>(versions[index].minor);
        }
        if (value_count != 0) {
            env->SetLongArrayRegion(result, 0, value_count, values.data());
        }
        return result;
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_RuntimeMetadata_version(JNIEnv* env, jclass) {
    return guarded<jobject>(env, nullptr, [&] {
        uint32_t major = 0;
        uint32_t minor = 0;
        uint32_t patch = 0;
        uint32_t abi_version = 0;
        const int32_t status = kmipkit_version_get(&major, &minor, &patch, &abi_version);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobject>(nullptr);
        }

        return four_integer_record(
                env,
                "org/kmipkit/RuntimeMetadata$Version",
                static_cast<jint>(major),
                static_cast<jint>(minor),
                static_cast<jint>(patch),
                static_cast<jint>(abi_version));
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_RuntimeMetadata_capabilityIsAvailable(
        JNIEnv* env, jclass, jstring capability_id) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        std::vector<uint8_t> capability_id_bytes;
        if (!java_string_to_utf8(env, capability_id, capability_id_bytes)) return JNI_FALSE;
        uint8_t available = 0;
        const int32_t status = kmipkit_capability_is_available(
                capability_id_bytes.empty() ? nullptr : capability_id_bytes.data(),
                static_cast<uint64_t>(capability_id_bytes.size()),
                &available);
        if (status != 0) {
            throw_status(env, status);
            return JNI_FALSE;
        }
        return available == 0 ? JNI_FALSE : JNI_TRUE;
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_RuntimeMetadata_apiLevelsNative(
        JNIEnv* env, jclass) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        kmipkit_byte_span_v1_t high_level{};
        kmipkit_byte_span_v1_t typed_protocol{};
        kmipkit_byte_span_v1_t generic_ttlv{};
        const int32_t status = kmipkit_api_levels_get_v1(
                &high_level, &typed_protocol, &generic_ttlv);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }

        const std::array<kmipkit_byte_span_v1_t, 3> spans = {
                high_level, typed_protocol, generic_ttlv};
        jclass string_class = env->FindClass("java/lang/String");
        if (string_class == nullptr) {
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray result = env->NewObjectArray(3, string_class, nullptr);
        env->DeleteLocalRef(string_class);
        if (result == nullptr) {
            return static_cast<jobjectArray>(nullptr);
        }

        for (jsize index = 0; index < static_cast<jsize>(spans.size()); ++index) {
            const auto& span = spans[static_cast<size_t>(index)];
            if (span.data == nullptr || span.length > static_cast<uint64_t>(INT32_MAX)) {
                throw_status(env, KMIPKIT_ERROR_INVALID_INPUT);
                return static_cast<jobjectArray>(nullptr);
            }
            const std::string value(
                    reinterpret_cast<const char*>(span.data),
                    static_cast<size_t>(span.length));
            jstring item = env->NewStringUTF(value.c_str());
            if (item == nullptr) {
                return static_cast<jobjectArray>(nullptr);
            }
            env->SetObjectArrayElement(result, index, item);
            env->DeleteLocalRef(item);
            if (env->ExceptionCheck()) {
                return static_cast<jobjectArray>(nullptr);
            }
        }
        return result;
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_RuntimeMetadata_lastErrorSnapshot(
        JNIEnv* env, jclass) {
    return guarded<jobject>(env, nullptr, [&] {
        int32_t status_value = 0;
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        const int32_t status = kmipkit_last_error_get(
                &status_value, &category, &cause, &delivery);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobject>(nullptr);
        }

        return four_integer_record(
                env,
                "org/kmipkit/RuntimeMetadata$ErrorSnapshot",
                static_cast<jint>(status_value),
                static_cast<jint>(category),
                static_cast<jint>(cause),
                static_cast<jint>(delivery));
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_RuntimeMetadata_clearLastError(JNIEnv* env, jclass) {
    const int32_t status = kmipkit_last_error_clear();
    if (status != 0) {
        throw_status(env, status);
    }
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_nativeAbiVersion(
        JNIEnv*, jclass) {
    uint32_t major = 0;
    uint32_t minor = 0;
    uint32_t patch = 0;
    uint32_t abi_version = 0;
    const int32_t status = kmipkit_version_get(&major, &minor, &patch, &abi_version);
    return status == 0 ? static_cast<jint>(abi_version) : static_cast<jint>(-1);
}

} // extern "C"

namespace {

class AsyncCorrelationValuesWiper final {
public:
    explicit AsyncCorrelationValuesWiper(std::vector<std::vector<uint8_t>>& values) noexcept
            : values_(values) {}
    AsyncCorrelationValuesWiper(const AsyncCorrelationValuesWiper&) = delete;
    AsyncCorrelationValuesWiper& operator=(const AsyncCorrelationValuesWiper&) = delete;
    ~AsyncCorrelationValuesWiper() noexcept {
        for (auto& value : values_) {
            volatile uint8_t* data = value.data();
            for (size_t index = 0; index < value.size(); ++index) data[index] = 0;
        }
    }

private:
    std::vector<std::vector<uint8_t>>& values_;
};

class DirectBufferWiper final {
public:
    DirectBufferWiper(uint8_t* data, size_t length) noexcept : data_(data), length_(length) {}
    DirectBufferWiper(const DirectBufferWiper&) = delete;
    DirectBufferWiper& operator=(const DirectBufferWiper&) = delete;
    ~DirectBufferWiper() noexcept {
        volatile uint8_t* data = data_;
        for (size_t index = 0; index < length_; ++index) data[index] = 0;
    }

private:
    uint8_t* data_;
    size_t length_;
};

jboolean call_with_correlation_value(
        JNIEnv* env, const kmipkit_byte_span_v1_t& value, jobject callback) {
    if (callback == nullptr || value.length > 16 * 1024 * 1024
            || (value.length > 0 && value.data == nullptr)) {
        throw_invalid_input(env);
        return JNI_FALSE;
    }
    if (value.length == 0 && value.data != nullptr) {
        throw_invalid_input(env);
        return JNI_FALSE;
    }
    jclass byte_buffer_class = env->FindClass("java/nio/ByteBuffer");
    if (byte_buffer_class == nullptr) return JNI_FALSE;
    jmethodID allocate_direct = env->GetStaticMethodID(
            byte_buffer_class, "allocateDirect", "(I)Ljava/nio/ByteBuffer;");
    jmethodID as_read_only = env->GetMethodID(
            byte_buffer_class, "asReadOnlyBuffer", "()Ljava/nio/ByteBuffer;");
    if (allocate_direct == nullptr || as_read_only == nullptr) {
        env->DeleteLocalRef(byte_buffer_class);
        return JNI_FALSE;
    }
    jobject temporary = env->CallStaticObjectMethod(
            byte_buffer_class, allocate_direct, static_cast<jint>(value.length));
    if (env->ExceptionCheck() || temporary == nullptr) {
        env->DeleteLocalRef(byte_buffer_class);
        return JNI_FALSE;
    }
    auto* temporary_data = static_cast<uint8_t*>(env->GetDirectBufferAddress(temporary));
    const jlong capacity = env->GetDirectBufferCapacity(temporary);
    if (capacity != static_cast<jlong>(value.length)
            || (value.length > 0 && temporary_data == nullptr)) {
        env->DeleteLocalRef(temporary);
        env->DeleteLocalRef(byte_buffer_class);
        throw_invalid_input(env);
        return JNI_FALSE;
    }
    DirectBufferWiper temporary_wiper(temporary_data, static_cast<size_t>(value.length));
    for (size_t index = 0; index < static_cast<size_t>(value.length); ++index) {
        temporary_data[index] = value.data[index];
    }

    jobject borrowed = env->CallObjectMethod(temporary, as_read_only);
    if (env->ExceptionCheck() || borrowed == nullptr) return JNI_FALSE;
    jclass consumer_class = env->FindClass("java/util/function/Consumer");
    if (consumer_class == nullptr) return JNI_FALSE;
    jmethodID accept = env->GetMethodID(consumer_class, "accept", "(Ljava/lang/Object;)V");
    if (accept == nullptr) return JNI_FALSE;
    env->CallVoidMethod(callback, accept, borrowed);
    return env->ExceptionCheck() ? JNI_FALSE : JNI_TRUE;
}

bool read_async_correlation_values(JNIEnv* env, jobjectArray input,
        std::vector<std::vector<uint8_t>>& values,
        std::vector<kmipkit_byte_span_v1_t>& spans) {
    if (input == nullptr) return true;
    const jsize count = env->GetArrayLength(input);
    if (env->ExceptionCheck()) return false;
    if (count < 0 || static_cast<uint64_t>(count) > 100'000) {
        throw_java(env, "org/kmipkit/ResourceLimitException", "asynchronous filter count exceeds the configured limit");
        return false;
    }
    jclass byte_array_class = env->FindClass("[B");
    if (byte_array_class == nullptr) return false;
    values.reserve(static_cast<size_t>(count));
    uint64_t total_bytes = 0;
    for (jsize index = 0; index < count; ++index) {
        jobject value = env->GetObjectArrayElement(input, index);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(byte_array_class);
            return false;
        }
        if (value == nullptr || !env->IsInstanceOf(value, byte_array_class)) {
            if (value != nullptr) env->DeleteLocalRef(value);
            env->DeleteLocalRef(byte_array_class);
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return false;
        }
        std::vector<uint8_t> bytes;
        kmipkit::secure::VectorWiper bytes_wiper(bytes);
        const bool read = read_bytes(env, reinterpret_cast<jbyteArray>(value),
                16 * 1024 * 1024, bytes);
        env->DeleteLocalRef(value);
        if (!read) {
            env->DeleteLocalRef(byte_array_class);
            return false;
        }
        if (bytes.size() > 16 * 1024 * 1024 - total_bytes) {
            env->DeleteLocalRef(byte_array_class);
            throw_java(env, "org/kmipkit/ResourceLimitException", "asynchronous filters exceed the configured limit");
            return false;
        }
        total_bytes += static_cast<uint64_t>(bytes.size());
        values.push_back(std::move(bytes));
    }
    env->DeleteLocalRef(byte_array_class);
    spans.reserve(values.size());
    for (const auto& value : values) {
        spans.push_back(kmipkit_byte_span_v1_t{
                value.empty() ? nullptr : value.data(), static_cast<uint64_t>(value.size())});
    }
    return !env->ExceptionCheck();
}

bool read_async_operations(JNIEnv* env, jlongArray input, std::vector<uint32_t>& output) {
    if (input == nullptr) return true;
    std::vector<uint64_t> values;
    const jsize count = env->GetArrayLength(input);
    if (env->ExceptionCheck()) return false;
    if (count < 0 || static_cast<uint64_t>(count) > 100'000) {
        throw_java(env, "org/kmipkit/ResourceLimitException", "asynchronous filter count exceeds the configured limit");
        return false;
    }
    if (!read_long_array(env, input, count, values, 100'000)) return false;
    output.reserve(values.size());
    for (uint64_t value : values) {
        if (value > 0xffff'ffffULL) {
            throw_invalid_input(env);
            return false;
        }
        output.push_back(static_cast<uint32_t>(value));
    }
    return true;
}

jlong execute_async_client_operation(JNIEnv* env, int32_t status,
        kmipkit_client_async_operation_outcome_t* outcome) {
    if (status != 0) {
        if (outcome != nullptr) kmipkit_client_async_operation_outcome_release(outcome);
        throw_status(env, status);
        return 0;
    }
    if (outcome == nullptr) {
        throw_invalid_input(env);
        return 0;
    }
    return to_java_handle(outcome);
}

template <typename Message, typename Parse, typename ReleaseMessage>
jlongArray parse_message_result(
        JNIEnv* env, jlong raw_structure, Parse&& parse, ReleaseMessage&& release_message) {
    auto* structure = from_java_handle<kmipkit_ttlv_structure_t>(raw_structure);
    Message* message = nullptr;
    kmipkit_message_validation_error_t* error = nullptr;
    const int32_t status = parse(structure, &message, &error);
    jlong values[5] = {0, 0, -1, -1, status};

    if (status == 0 && message != nullptr) {
        values[0] = to_java_handle(message);
        jlongArray result = env->NewLongArray(5);
        if (result == nullptr) {
            release_message(message);
            return nullptr;
        }
        env->SetLongArrayRegion(result, 0, 5, values);
        if (env->ExceptionCheck()) {
            release_message(message);
            return nullptr;
        }
        return result;
    }

    if (status == KMIPKIT_ERROR_PROTOCOL && error != nullptr) {
        uint32_t kind = 0;
        uint8_t has_structure_index = 0;
        uint8_t has_field_index = 0;
        uint64_t structure_index = 0;
        uint64_t field_index = 0;
        const bool success = check_status(env, [&] {
            return kmipkit_message_validation_error_kind(error, &kind);
        }) && check_status(env, [&] {
            return kmipkit_message_validation_error_structure_index(
                    error, &has_structure_index, &structure_index);
        }) && check_status(env, [&] {
            return kmipkit_message_validation_error_field_index(
                    error, &has_field_index, &field_index);
        });
        kmipkit_message_validation_error_release(error);
        if (!success) return nullptr;
        if (message != nullptr) release_message(message);
        values[1] = static_cast<jlong>(kind);
        values[2] = has_structure_index ? static_cast<jlong>(structure_index) : -1;
        values[3] = has_field_index ? static_cast<jlong>(field_index) : -1;
        jlongArray result = env->NewLongArray(5);
        if (result == nullptr) return nullptr;
        env->SetLongArrayRegion(result, 0, 5, values);
        return env->ExceptionCheck() ? nullptr : result;
    }

    if (message != nullptr) release_message(message);
    if (error != nullptr) kmipkit_message_validation_error_release(error);
    throw_status(env, status == 0 ? KMIPKIT_ERROR_INTERNAL : status);
    return nullptr;
}

jintArray protocol_version_result(JNIEnv* env, const kmipkit_protocol_version_v1_t& value) {
    const jint values[2] = {static_cast<jint>(value.major), static_cast<jint>(value.minor)};
    jintArray result = env->NewIntArray(2);
    if (result == nullptr) return nullptr;
    env->SetIntArrayRegion(result, 0, 2, values);
    return env->ExceptionCheck() ? nullptr : result;
}

jlongArray optional_u32_result(JNIEnv* env, uint8_t present, uint32_t value) {
    const jlong values[2] = {static_cast<jlong>(present), static_cast<jlong>(value)};
    jlongArray result = env->NewLongArray(2);
    if (result == nullptr) return nullptr;
    env->SetLongArrayRegion(result, 0, 2, values);
    return env->ExceptionCheck() ? nullptr : result;
}

template <typename HandleT, typename ReaderFn>
jlongArray read_async_response_v1_for(JNIEnv* env, jlong raw_handle, ReaderFn reader) {
    return guarded<jlongArray>(env, nullptr, [&] {
        auto* handle = from_java_handle<HandleT>(raw_handle);
        if (handle == nullptr || reader == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlongArray>(nullptr);
        }
        kmipkit_client_async_operation_response_v1_t response{};
        uint8_t present = 0;
        const int32_t status = reader(handle, &present, &response);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlongArray>(nullptr);
        }
        if (present == 0) {
            if (response.struct_size != 0 || response.abi_version != 0) throw_invalid_input(env);
            return static_cast<jlongArray>(nullptr);
        }
        if (present != 1 || response.struct_size != sizeof(response)
                || response.abi_version != 1 || response.reserved != 0
                || response.is_pending > 1 || response.has_cancellation_result > 1
                || response.has_asynchronous_correlation_value > 1
                || response.has_response_payload > 1
                || (response.has_cancellation_result == 0 && response.cancellation_result != 0)
                || (response.has_asynchronous_correlation_value == 0
                        && (response.asynchronous_correlation_value.data != nullptr
                                || response.asynchronous_correlation_value.length != 0))
                || (response.has_asynchronous_correlation_value == 1
                        && (response.asynchronous_correlation_value.length > 16 * 1024 * 1024
                                || (response.asynchronous_correlation_value.length != 0
                                        && response.asynchronous_correlation_value.data == nullptr)))
                || (response.has_response_payload == 0
                        && response.response_payload_member_count != 0)) {
            throw_invalid_input(env); // COVERAGE-EXCLUDE: each typed Rust response reader initializes this ABI record from validated model state; no reader injection seam exists.
            return static_cast<jlongArray>(nullptr); // COVERAGE-EXCLUDE: each typed Rust response reader initializes this ABI record from validated model state; no reader injection seam exists.
        }
        const std::vector<jlong> values = {
            response.abi_version, response.operation, response.result_status,
            response.is_pending, response.has_cancellation_result,
            response.cancellation_result, response.has_response_payload,
            static_cast<jlong>(response.response_payload_member_count)};
        jlongArray numbers = make_long_array(env, values);
        if (numbers == nullptr || env->ExceptionCheck()) return static_cast<jlongArray>(nullptr);
        return numbers;
    });
}

template <typename HandleT, typename ReaderFn>
jboolean with_async_correlation_v1_for(
        JNIEnv* env, jlong raw_handle, jobject callback, ReaderFn reader) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        auto* handle = from_java_handle<HandleT>(raw_handle);
        if (handle == nullptr || callback == nullptr || reader == nullptr) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        kmipkit_client_async_operation_response_v1_t response{};
        uint8_t present = 0;
        const int32_t status = reader(handle, &present, &response);
        if (!check_status(env, [&] { return status; })) return static_cast<jboolean>(JNI_FALSE);
        if (present == 0) {
            if (response.struct_size != 0 || response.abi_version != 0) throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        if (present != 1 || response.struct_size != sizeof(response)
                || response.abi_version != 1 || response.has_asynchronous_correlation_value > 1) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        if (response.has_asynchronous_correlation_value == 0) {
            if (response.asynchronous_correlation_value.data != nullptr
                    || response.asynchronous_correlation_value.length != 0) throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        return call_with_correlation_value(env, response.asynchronous_correlation_value, callback);
    });
}

} // namespace

extern "C" {

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecutePoll(
        JNIEnv* env, jclass, jlong raw_client, jbyteArray raw_correlation, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        if (client == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        if (!read_bytes(env, raw_correlation, 16 * 1024 * 1024, correlation)) return static_cast<jlong>(0);
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_client_async_operation_outcome_t* outcome = nullptr;
        const int32_t status = kmipkit_client_execute_poll(client,
                correlation.empty() ? nullptr : correlation.data(), correlation.size(), limits.get(), &outcome);
        return execute_async_client_operation(env, status, outcome);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecutePollWithOptions(
        JNIEnv* env, jclass, jlong raw_client, jbyteArray raw_correlation,
        jlongArray raw_limits, jlongArray raw_timeouts) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        if (client == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        if (!read_bytes(env, raw_correlation, 16 * 1024 * 1024, correlation)) return static_cast<jlong>(0);
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_request_options_v1_t options{};
        if (!read_request_options(env, raw_timeouts, options)) return static_cast<jlong>(0);
        kmipkit_client_async_operation_outcome_t* outcome = nullptr;
        const int32_t status = kmipkit_client_execute_poll_with_options_v1(
                client, correlation.empty() ? nullptr : correlation.data(), correlation.size(),
                limits.get(), &options, &outcome);
        return execute_async_client_operation(env, status, outcome);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteCancel(
        JNIEnv* env, jclass, jlong raw_client, jbyteArray raw_correlation, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        if (client == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        if (!read_bytes(env, raw_correlation, 16 * 1024 * 1024, correlation)) return static_cast<jlong>(0);
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_client_async_operation_outcome_t* outcome = nullptr;
        const int32_t status = kmipkit_client_execute_cancel(client,
                correlation.empty() ? nullptr : correlation.data(), correlation.size(), limits.get(), &outcome);
        return execute_async_client_operation(env, status, outcome);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteCancelWithOptions(
        JNIEnv* env, jclass, jlong raw_client, jbyteArray raw_correlation,
        jlongArray raw_limits, jlongArray raw_timeouts) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        if (client == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        if (!read_bytes(env, raw_correlation, 16 * 1024 * 1024, correlation)) return static_cast<jlong>(0);
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_request_options_v1_t options{};
        if (!read_request_options(env, raw_timeouts, options)) return static_cast<jlong>(0);
        kmipkit_client_async_operation_outcome_t* outcome = nullptr;
        const int32_t status = kmipkit_client_execute_cancel_with_options_v1(
                client, correlation.empty() ? nullptr : correlation.data(), correlation.size(),
                limits.get(), &options, &outcome);
        return execute_async_client_operation(env, status, outcome);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteProcess(
        JNIEnv* env, jclass, jlong raw_client, jbyteArray raw_correlation,
        jboolean has_indicator, jlong raw_indicator, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        if (client == nullptr || (has_indicator != JNI_FALSE && has_indicator != JNI_TRUE)
                || raw_indicator < 0 || static_cast<uint64_t>(raw_indicator) > 0xffff'ffffULL) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        if (!read_bytes(env, raw_correlation, 16 * 1024 * 1024, correlation)) return static_cast<jlong>(0);
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_client_async_operation_outcome_t* outcome = nullptr;
        const int32_t status = kmipkit_client_execute_process(client,
                correlation.empty() ? nullptr : correlation.data(), correlation.size(),
                static_cast<uint8_t>(has_indicator == JNI_TRUE), static_cast<uint32_t>(raw_indicator),
                limits.get(), &outcome);
        return execute_async_client_operation(env, status, outcome);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteProcessWithOptions(
        JNIEnv* env, jclass, jlong raw_client, jbyteArray raw_correlation,
        jboolean has_indicator, jlong raw_indicator, jlongArray raw_limits,
        jlongArray raw_timeouts) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        if (client == nullptr || (has_indicator != JNI_FALSE && has_indicator != JNI_TRUE)
                || raw_indicator < 0 || static_cast<uint64_t>(raw_indicator) > 0xffff'ffffULL) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        if (!read_bytes(env, raw_correlation, 16 * 1024 * 1024, correlation)) return static_cast<jlong>(0);
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_request_options_v1_t options{};
        if (!read_request_options(env, raw_timeouts, options)) return static_cast<jlong>(0);
        kmipkit_client_async_operation_outcome_t* outcome = nullptr;
        const int32_t status = kmipkit_client_execute_process_with_options_v1(
                client, correlation.empty() ? nullptr : correlation.data(), correlation.size(),
                static_cast<uint8_t>(has_indicator == JNI_TRUE), static_cast<uint32_t>(raw_indicator),
                limits.get(), &options, &outcome);
        return execute_async_client_operation(env, status, outcome);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteQueryAsyncRequests(
        JNIEnv* env, jclass, jlong raw_client, jobjectArray raw_correlations, jlongArray raw_operations,
        jboolean has_indicator, jlong raw_indicator, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        if (client == nullptr || (has_indicator != JNI_FALSE && has_indicator != JNI_TRUE)
                || raw_indicator < 0 || static_cast<uint64_t>(raw_indicator) > 0xffff'ffffULL) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<std::vector<uint8_t>> correlations;
        AsyncCorrelationValuesWiper correlation_wiper(correlations);
        std::vector<kmipkit_byte_span_v1_t> correlation_spans;
        if (!read_async_correlation_values(env, raw_correlations, correlations, correlation_spans)) {
            return static_cast<jlong>(0);
        }
        std::vector<uint32_t> operations;
        if (!read_async_operations(env, raw_operations, operations)) return static_cast<jlong>(0);
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_client_async_operation_outcome_t* outcome = nullptr;
        const int32_t status = kmipkit_client_execute_query_async_requests(client,
                static_cast<uint8_t>(raw_correlations != nullptr),
                correlation_spans.empty() ? nullptr : correlation_spans.data(), correlation_spans.size(),
                static_cast<uint8_t>(raw_operations != nullptr),
                operations.empty() ? nullptr : operations.data(), operations.size(),
                static_cast<uint8_t>(has_indicator == JNI_TRUE), static_cast<uint32_t>(raw_indicator),
                limits.get(), &outcome);
        return execute_async_client_operation(env, status, outcome);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientExecuteQueryAsyncRequestsWithOptions(
        JNIEnv* env, jclass, jlong raw_client, jobjectArray raw_correlations,
        jlongArray raw_operations, jboolean has_indicator, jlong raw_indicator,
        jlongArray raw_limits, jlongArray raw_timeouts) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        if (client == nullptr || (has_indicator != JNI_FALSE && has_indicator != JNI_TRUE)
                || raw_indicator < 0 || static_cast<uint64_t>(raw_indicator) > 0xffff'ffffULL) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<std::vector<uint8_t>> correlations;
        AsyncCorrelationValuesWiper correlation_wiper(correlations);
        std::vector<kmipkit_byte_span_v1_t> correlation_spans;
        if (!read_async_correlation_values(env, raw_correlations, correlations, correlation_spans)) {
            return static_cast<jlong>(0);
        }
        std::vector<uint32_t> operations;
        if (!read_async_operations(env, raw_operations, operations)) return static_cast<jlong>(0);
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_request_options_v1_t options{};
        if (!read_request_options(env, raw_timeouts, options)) return static_cast<jlong>(0);
        kmipkit_client_async_operation_outcome_t* outcome = nullptr;
        const int32_t status = kmipkit_client_execute_query_async_requests_with_options_v1(
                client,
                static_cast<uint8_t>(raw_correlations != nullptr),
                correlation_spans.empty() ? nullptr : correlation_spans.data(), correlation_spans.size(),
                static_cast<uint8_t>(raw_operations != nullptr),
                operations.empty() ? nullptr : operations.data(), operations.size(),
                static_cast<uint8_t>(has_indicator == JNI_TRUE), static_cast<uint32_t>(raw_indicator),
                limits.get(), &options, &outcome);
        return execute_async_client_operation(env, status, outcome);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_cancelRequestCreate(
        JNIEnv* env, jclass, jbyteArray raw_correlation) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        if (!read_bytes(env, raw_correlation, 16 * 1024 * 1024, correlation)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_cancel_request_t>(env, [&](auto output) {
            return kmipkit_cancel_request_create(
                    correlation.empty() ? nullptr : correlation.data(),
                    static_cast<uint64_t>(correlation.size()), output);
        });
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_withCancelRequestCorrelationValue(
        JNIEnv* env, jclass, jlong raw_request, jobject callback) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        auto* request = from_java_handle<kmipkit_cancel_request_t>(raw_request);
        if (request == nullptr || callback == nullptr) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        kmipkit_byte_span_v1_t value{};
        if (!check_status(env, [&] {
                return kmipkit_cancel_request_asynchronous_correlation_value(request, &value);
            })) return static_cast<jboolean>(JNI_FALSE);
        return static_cast<jboolean>(call_with_correlation_value(env, value, callback));
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_cancelRequestToTtlvPayload(
        JNIEnv* env, jclass, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_cancel_request_to_ttlv_payload(
                    from_java_handle<kmipkit_cancel_request_t>(raw_request), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_pollRequestCreate(
        JNIEnv* env, jclass, jbyteArray raw_correlation) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        if (!read_bytes(env, raw_correlation, 16 * 1024 * 1024, correlation)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_poll_request_t>(env, [&](auto output) {
            return kmipkit_poll_request_create(
                    correlation.empty() ? nullptr : correlation.data(),
                    static_cast<uint64_t>(correlation.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL
Java_org_kmipkit_NativeExtensionRegistry_pollRequestCreateWithOriginalOperation(
        JNIEnv* env, jclass, jbyteArray raw_correlation, jlong original_operation) {
    return guarded<jlong>(env, 0, [&] {
        if (original_operation < 0 || original_operation > UINT32_MAX) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        if (!read_bytes(env, raw_correlation, 16 * 1024 * 1024, correlation)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_poll_request_t>(env, [&](auto output) {
            return kmipkit_poll_request_create_with_original_operation_v1(
                    correlation.empty() ? nullptr : correlation.data(),
                    static_cast<uint64_t>(correlation.size()),
                    1,
                    static_cast<uint32_t>(original_operation),
                    output);
        });
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_withPollRequestCorrelationValue(
        JNIEnv* env, jclass, jlong raw_request, jobject callback) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        auto* request = from_java_handle<kmipkit_poll_request_t>(raw_request);
        if (request == nullptr || callback == nullptr) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        kmipkit_byte_span_v1_t value{};
        if (!check_status(env, [&] {
                return kmipkit_poll_request_asynchronous_correlation_value(request, &value);
            })) return static_cast<jboolean>(JNI_FALSE);
        return static_cast<jboolean>(call_with_correlation_value(env, value, callback));
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_pollRequestToTtlvPayload(
        JNIEnv* env, jclass, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_poll_request_to_ttlv_payload(
                    from_java_handle<kmipkit_poll_request_t>(raw_request), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_processRequestCreate(
        JNIEnv* env, jclass, jbyteArray raw_correlation) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> correlation;
        kmipkit::secure::VectorWiper correlation_wiper(correlation);
        if (!read_bytes(env, raw_correlation, 16 * 1024 * 1024, correlation)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_process_request_t>(env, [&](auto output) {
            return kmipkit_process_request_create(
                    correlation.empty() ? nullptr : correlation.data(),
                    static_cast<uint64_t>(correlation.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_processRequestToTtlvPayload(
        JNIEnv* env, jclass, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_process_request_to_ttlv_payload(
                    from_java_handle<kmipkit_process_request_t>(raw_request), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeRequestCreate(
        JNIEnv* env, jclass, jint operation, jint raw_identifier_kind,
        jbyteArray raw_identifier_text, jlong raw_identifier_number,
        jlong raw_current_attribute, jlong raw_new_attribute, jint raw_reference_kind,
        jlong raw_reference_tag, jbyteArray raw_vendor_identification,
        jbyteArray raw_attribute_name, jlong raw_adjustment_type,
        jlong raw_adjustment_value) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> identifier_text;
        std::vector<uint8_t> vendor_identification;
        std::vector<uint8_t> attribute_name;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit::secure::VectorWiper vendor_identification_wiper(vendor_identification);
        kmipkit::secure::VectorWiper attribute_name_wiper(attribute_name);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const kmipkit_unique_identifier_v1_t* identifier_pointer =
                identifier_present ? &identifier : nullptr;

        kmipkit_attribute_reference_v1_t reference{};
        const kmipkit_attribute_reference_v1_t* reference_pointer = nullptr;
        if (raw_reference_kind == KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG) {
            if (raw_reference_tag < 0
                    || static_cast<uint64_t>(raw_reference_tag) > UINT32_MAX
                    || raw_vendor_identification != nullptr || raw_attribute_name != nullptr) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            reference.struct_size = static_cast<uint32_t>(sizeof(reference));
            reference.abi_version = 1;
            reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG;
            reference.tag_value = static_cast<uint32_t>(raw_reference_tag);
            reference_pointer = &reference;
        } else if (raw_reference_kind == KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME) {
            if (raw_reference_tag != 0 || raw_vendor_identification == nullptr
                    || raw_attribute_name == nullptr
                    || !read_java_bytes(env, raw_vendor_identification,
                            vendor_identification, false)
                    || !read_java_bytes(env, raw_attribute_name, attribute_name, false)) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            reference.struct_size = static_cast<uint32_t>(sizeof(reference));
            reference.abi_version = 1;
            reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME;
            reference.vendor_identification_data = vendor_identification.empty()
                    ? nullptr : vendor_identification.data();
            reference.vendor_identification_length =
                    static_cast<uint64_t>(vendor_identification.size());
            reference.attribute_name_data = attribute_name.empty()
                    ? nullptr : attribute_name.data();
            reference.attribute_name_length = static_cast<uint64_t>(attribute_name.size());
            reference_pointer = &reference;
        } else if (raw_reference_kind != 0 || raw_reference_tag != 0
                || raw_vendor_identification != nullptr || raw_attribute_name != nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }

        if (operation == 1
                && (raw_adjustment_type < 0
                    || static_cast<uint64_t>(raw_adjustment_type) > UINT32_MAX)) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const bool unused_adjustment = operation != 1
                && (raw_adjustment_type != 0 || raw_adjustment_value != 0);
        if (unused_adjustment) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        switch (operation) {
        case 0:
            if (raw_current_attribute != 0 || reference_pointer != nullptr
                    || raw_new_attribute == 0) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            return return_handle<kmipkit_add_attribute_request_t>(env, [&](auto output) {
                return kmipkit_add_attribute_request_create(
                        identifier_pointer,
                        from_java_handle<kmipkit_ttlv_item_t>(raw_new_attribute), output);
            });
        case 1:
            if (raw_current_attribute != 0 || raw_new_attribute != 0
                    || reference_pointer == nullptr) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            return return_handle<kmipkit_adjust_attribute_request_t>(env, [&](auto output) {
                return kmipkit_adjust_attribute_request_create(
                        identifier_pointer, reference_pointer,
                        static_cast<uint32_t>(raw_adjustment_type),
                        raw_adjustment_value == 0 ? nullptr
                                : from_java_handle<kmipkit_ttlv_value_t>(raw_adjustment_value),
                        output);
            });
        case 2:
            if (raw_new_attribute != 0 || raw_adjustment_value != 0) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            return return_handle<kmipkit_delete_attribute_request_t>(env, [&](auto output) {
                return kmipkit_delete_attribute_request_create(
                        identifier_pointer,
                        raw_current_attribute == 0 ? nullptr
                                : from_java_handle<kmipkit_ttlv_item_t>(raw_current_attribute),
                        reference_pointer, output);
            });
        case 3:
            if (reference_pointer != nullptr || raw_new_attribute == 0
                    || raw_adjustment_value != 0) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            return return_handle<kmipkit_modify_attribute_request_t>(env, [&](auto output) {
                return kmipkit_modify_attribute_request_create(
                        identifier_pointer,
                        raw_current_attribute == 0 ? nullptr
                                : from_java_handle<kmipkit_ttlv_item_t>(raw_current_attribute),
                        from_java_handle<kmipkit_ttlv_item_t>(raw_new_attribute), output);
            });
        case 4:
            if (raw_current_attribute != 0 || reference_pointer != nullptr
                    || raw_new_attribute == 0 || raw_adjustment_value != 0) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            return return_handle<kmipkit_set_attribute_request_t>(env, [&](auto output) {
                return kmipkit_set_attribute_request_create(
                        identifier_pointer,
                        from_java_handle<kmipkit_ttlv_item_t>(raw_new_attribute), output);
            });
        default:
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeRequestTtlvItem(
        JNIEnv* env, jclass, jint operation, jlong raw_request, jint field) {
    return guarded<jobject>(env, nullptr, [&] {
        jlong raw_item = 0;
        bool optional_item = false;
        switch (operation) {
        case 0:
            if (field != 1) break;
            raw_item = return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
                return kmipkit_add_attribute_request_new_attribute(
                        from_java_handle<kmipkit_add_attribute_request_t>(raw_request), output);
            });
            break;
        case 2:
            if (field != 0) break;
            optional_item = true;
            raw_item = return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
                uint8_t present = 0;
                const int32_t status = kmipkit_delete_attribute_request_current_attribute(
                        from_java_handle<kmipkit_delete_attribute_request_t>(raw_request),
                        &present, output);
                return present == 0 && status == 0 ? 0 : status;
            }, true);
            break;
        case 3:
            if (field == 0) {
                optional_item = true;
                raw_item = return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
                    uint8_t present = 0;
                    const int32_t status = kmipkit_modify_attribute_request_current_attribute(
                            from_java_handle<kmipkit_modify_attribute_request_t>(raw_request),
                            &present, output);
                    return present == 0 && status == 0 ? 0 : status;
                }, true);
            } else if (field == 1) {
                raw_item = return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
                    return kmipkit_modify_attribute_request_new_attribute(
                            from_java_handle<kmipkit_modify_attribute_request_t>(raw_request),
                            output);
                });
            } else {
                break;
            }
            break;
        case 4:
            if (field != 1) break;
            raw_item = return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
                return kmipkit_set_attribute_request_new_attribute(
                        from_java_handle<kmipkit_set_attribute_request_t>(raw_request), output);
            });
            break;
        default:
            break;
        }
        if (raw_item == 0) {
            if (!env->ExceptionCheck() && !optional_item) throw_invalid_input(env);
            return static_cast<jobject>(nullptr);
        }
        return wrap_owned_ttlv_handle(env, raw_item, "org/kmipkit/ttlv/TtlvItem");
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeRequestTtlvValue(
        JNIEnv* env, jclass, jint operation, jlong raw_request) {
    return guarded<jobject>(env, nullptr, [&] {
        if (operation != 1) {
            throw_invalid_input(env);
            return static_cast<jobject>(nullptr);
        }
        uint8_t present = 0;
        const jlong raw_value = return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            const int32_t status = kmipkit_adjust_attribute_request_adjustment_value(
                    from_java_handle<kmipkit_adjust_attribute_request_t>(raw_request),
                    &present, output);
            return present == 0 && status == 0 ? 0 : status;
        }, true);
        if (raw_value == 0) return static_cast<jobject>(nullptr);
        return wrap_owned_ttlv_handle(env, raw_value, "org/kmipkit/ttlv/TtlvValue");
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_extensions_NativeAttributeRequests_create(
        JNIEnv* env, jclass, jint operation, jint raw_identifier_kind,
        jbyteArray raw_identifier_text, jlong raw_identifier_number,
        jintArray raw_reference_kinds, jlongArray raw_reference_tags,
        jobjectArray raw_vendor_identifications, jobjectArray raw_attribute_names) {
    return guarded<jlong>(env, 0, [&] {
        if (operation != 5 && operation != 6) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        if (raw_reference_kinds == nullptr || raw_reference_tags == nullptr
                || raw_vendor_identifications == nullptr || raw_attribute_names == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_reference_kinds);
        if (env->ExceptionCheck() || count < 0
                || env->GetArrayLength(raw_reference_tags) != count
                || env->GetArrayLength(raw_vendor_identifications) != count
                || env->GetArrayLength(raw_attribute_names) != count) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        if (operation == 6 && count != 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        if (static_cast<uint64_t>(count) > UINT64_C(100000)) {
            throw_java(env, "org/kmipkit/ResourceLimitException",
                    "Get Attributes reference count exceeds the bridge limit");
            return static_cast<jlong>(0);
        }

        std::vector<jint> reference_kinds(static_cast<size_t>(count));
        std::vector<jlong> reference_tags(static_cast<size_t>(count));
        if (count != 0) {
            env->GetIntArrayRegion(raw_reference_kinds, 0, count, reference_kinds.data());
            env->GetLongArrayRegion(raw_reference_tags, 0, count, reference_tags.data());
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
        }

        uint64_t reference_text_bytes = 0;
        std::vector<std::vector<uint8_t>> vendor_bytes(static_cast<size_t>(count));
        std::vector<std::vector<uint8_t>> attribute_name_bytes(static_cast<size_t>(count));
        std::vector<kmipkit_attribute_reference_v1_t> references(static_cast<size_t>(count));
        for (jsize index = 0; index < count; ++index) {
            jobject raw_vendor = env->GetObjectArrayElement(raw_vendor_identifications, index);
            if (env->ExceptionCheck()) return static_cast<jlong>(0);
            jobject raw_name = env->GetObjectArrayElement(raw_attribute_names, index);
            if (env->ExceptionCheck()) {
                if (raw_vendor != nullptr) env->DeleteLocalRef(raw_vendor);
                return static_cast<jlong>(0);
            }

            auto& reference = references[static_cast<size_t>(index)];
            reference.struct_size = static_cast<uint32_t>(sizeof(reference));
            reference.abi_version = 1;
            const jint raw_kind = reference_kinds[static_cast<size_t>(index)];
            const jlong raw_tag = reference_tags[static_cast<size_t>(index)];
            if (raw_kind == static_cast<jint>(KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG)) {
                if (raw_tag < 0 || static_cast<uint64_t>(raw_tag) > UINT32_MAX
                        || raw_vendor != nullptr || raw_name != nullptr) {
                    if (raw_vendor != nullptr) env->DeleteLocalRef(raw_vendor);
                    if (raw_name != nullptr) env->DeleteLocalRef(raw_name);
                    throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG;
                reference.tag_value = static_cast<uint32_t>(raw_tag);
            } else if (raw_kind == static_cast<jint>(KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME)) {
                if (raw_tag != 0 || raw_vendor == nullptr || raw_name == nullptr
                        || !preflight_bounded_java_bytes(env,
                                static_cast<jbyteArray>(raw_vendor), reference_text_bytes)
                        || !preflight_bounded_java_bytes(env,
                                static_cast<jbyteArray>(raw_name), reference_text_bytes)
                        || !read_java_bytes(env, static_cast<jbyteArray>(raw_vendor),
                                vendor_bytes[static_cast<size_t>(index)], false)
                        || !read_java_bytes(env, static_cast<jbyteArray>(raw_name),
                                attribute_name_bytes[static_cast<size_t>(index)], false)) {
                    if (raw_vendor != nullptr) env->DeleteLocalRef(raw_vendor);
                    if (raw_name != nullptr) env->DeleteLocalRef(raw_name);
                    if (!env->ExceptionCheck()) throw_invalid_input(env);
                    return static_cast<jlong>(0);
                }
                reference.kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME;
                reference.vendor_identification_data = vendor_bytes[static_cast<size_t>(index)].empty()
                        ? nullptr : vendor_bytes[static_cast<size_t>(index)].data();
                reference.vendor_identification_length = static_cast<uint64_t>(
                        vendor_bytes[static_cast<size_t>(index)].size());
                reference.attribute_name_data = attribute_name_bytes[static_cast<size_t>(index)].empty()
                        ? nullptr : attribute_name_bytes[static_cast<size_t>(index)].data();
                reference.attribute_name_length = static_cast<uint64_t>(
                        attribute_name_bytes[static_cast<size_t>(index)].size());
            } else {
                if (raw_vendor != nullptr) env->DeleteLocalRef(raw_vendor);
                if (raw_name != nullptr) env->DeleteLocalRef(raw_name);
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            if (raw_vendor != nullptr) env->DeleteLocalRef(raw_vendor);
            if (raw_name != nullptr) env->DeleteLocalRef(raw_name);
        }

        std::vector<uint8_t> identifier_text;
        kmipkit::secure::VectorWiper identifier_text_wiper(identifier_text);
        kmipkit_unique_identifier_v1_t identifier{};
        bool identifier_present = false;
        if (!read_optional_identifier(env, raw_identifier_kind, raw_identifier_text,
                    raw_identifier_number, &identifier, identifier_text, &identifier_present)) {
            return static_cast<jlong>(0);
        }
        const auto* identifier_pointer = identifier_present ? &identifier : nullptr;
        if (operation == 5) {
            return return_handle<kmipkit_get_attributes_request_t>(env, [&](auto output) {
                return kmipkit_get_attributes_request_create(identifier_pointer,
                        references.empty() ? nullptr : references.data(),
                        static_cast<uint64_t>(references.size()), output);
            });
        }
        return return_handle<kmipkit_get_attribute_list_request_t>(env, [&](auto output) {
            return kmipkit_get_attribute_list_request_create(identifier_pointer, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeRequestToTtlvPayload(
        JNIEnv* env, jclass, jint operation, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        switch (operation) {
        case 0: return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_add_attribute_request_to_ttlv_payload(
                    from_java_handle<kmipkit_add_attribute_request_t>(raw_request), output);
        });
        case 1: return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_adjust_attribute_request_to_ttlv_payload(
                    from_java_handle<kmipkit_adjust_attribute_request_t>(raw_request), output);
        });
        case 2: return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_delete_attribute_request_to_ttlv_payload(
                    from_java_handle<kmipkit_delete_attribute_request_t>(raw_request), output);
        });
        case 3: return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_modify_attribute_request_to_ttlv_payload(
                    from_java_handle<kmipkit_modify_attribute_request_t>(raw_request), output);
        });
        case 4: return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_set_attribute_request_to_ttlv_payload(
                    from_java_handle<kmipkit_set_attribute_request_t>(raw_request), output);
        });
        case 5: return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_get_attributes_request_to_ttlv_payload(
                    from_java_handle<kmipkit_get_attributes_request_t>(raw_request), output);
        });
        case 6: return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_get_attribute_list_request_to_ttlv_payload(
                    from_java_handle<kmipkit_get_attribute_list_request_t>(raw_request), output);
        });
        default:
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemFromAttributeRequest(
        JNIEnv* env, jclass, jint operation, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        switch (operation) {
        case 0: return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_add_attribute_from_request(
                    from_java_handle<kmipkit_add_attribute_request_t>(raw_request), output);
        });
        case 1: return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_adjust_attribute_from_request(
                    from_java_handle<kmipkit_adjust_attribute_request_t>(raw_request), output);
        });
        case 2: return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_delete_attribute_from_request(
                    from_java_handle<kmipkit_delete_attribute_request_t>(raw_request), output);
        });
        case 3: return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_modify_attribute_from_request(
                    from_java_handle<kmipkit_modify_attribute_request_t>(raw_request), output);
        });
        case 4: return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_set_attribute_from_request(
                    from_java_handle<kmipkit_set_attribute_request_t>(raw_request), output);
        });
        case 5: return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_get_attributes_from_request(
                    from_java_handle<kmipkit_get_attributes_request_t>(raw_request), output);
        });
        case 6: return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_get_attribute_list_from_request(
                    from_java_handle<kmipkit_get_attribute_list_request_t>(raw_request), output);
        });
        default:
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_queryAsyncRequestsRequestCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_query_async_requests_request_t>(env, [&](auto output) {
            return kmipkit_query_async_requests_request_create(output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_queryAsyncRequestsRequestWithCorrelationValues(
        JNIEnv* env, jclass, jlong raw_request, jobjectArray raw_values) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<std::vector<uint8_t>> values;
        AsyncCorrelationValuesWiper value_wiper(values);
        std::vector<kmipkit_byte_span_v1_t> spans;
        if (!read_async_correlation_values(env, raw_values, values, spans)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_query_async_requests_request_t>(env, [&](auto output) {
            return kmipkit_query_async_requests_request_with_correlation_values(
                    from_java_handle<kmipkit_query_async_requests_request_t>(raw_request),
                    spans.empty() ? nullptr : spans.data(),
                    static_cast<uint64_t>(spans.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_queryAsyncRequestsRequestWithOperations(
        JNIEnv* env, jclass, jlong raw_request, jlongArray raw_operations) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint32_t> operations;
        if (!read_async_operations(env, raw_operations, operations)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_query_async_requests_request_t>(env, [&](auto output) {
            return kmipkit_query_async_requests_request_with_operations(
                    from_java_handle<kmipkit_query_async_requests_request_t>(raw_request),
                    operations.empty() ? nullptr : operations.data(),
                    static_cast<uint64_t>(operations.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_queryAsyncRequestsRequestToTtlvPayload(
        JNIEnv* env, jclass, jlong raw_request) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_query_async_requests_request_to_ttlv_payload(
                    from_java_handle<kmipkit_query_async_requests_request_t>(raw_request), output);
        });
    });
}

using AsyncResponseReader = int32_t (*)(
        kmipkit_client_async_operation_outcome_t*, uint8_t*,
        kmipkit_client_async_operation_response_v1_t*);

jlongArray read_async_response_v1(
        JNIEnv* env, jlong raw_outcome, AsyncResponseReader reader) {
    return read_async_response_v1_for<kmipkit_client_async_operation_outcome_t>(
            env, raw_outcome, reader);
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_extensions_AsyncOperationOutcome_readCancelResponseV1(
        JNIEnv* env, jclass, jlong raw_outcome) {
    return read_async_response_v1(env, raw_outcome,
            kmipkit_client_async_operation_outcome_cancel_response_v1);
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_extensions_AsyncOperationOutcome_readPollResponseV1(
        JNIEnv* env, jclass, jlong raw_outcome) {
    return read_async_response_v1(env, raw_outcome,
            kmipkit_client_async_operation_outcome_poll_response_v1);
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_extensions_AsyncOperationOutcome_readProcessResponseV1(
        JNIEnv* env, jclass, jlong raw_outcome) {
    return read_async_response_v1(env, raw_outcome,
            kmipkit_client_async_operation_outcome_process_response_v1);
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_extensions_AsyncOperationOutcome_readQueryAsyncRequestsResponseV1(
        JNIEnv* env, jclass, jlong raw_outcome) {
    return read_async_response_v1(env, raw_outcome,
            kmipkit_client_async_operation_outcome_query_async_requests_response_v1);
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_extensions_AsyncOperationOutcome_withCancelResponseCorrelationValueV1(
        JNIEnv* env, jclass, jlong raw_outcome, jobject callback) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        auto* outcome = from_java_handle<kmipkit_client_async_operation_outcome_t>(raw_outcome);
        if (outcome == nullptr || callback == nullptr) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        kmipkit_client_async_operation_response_v1_t response{};
        uint8_t present = 0;
        const int32_t status = kmipkit_client_async_operation_outcome_cancel_response_v1(
                outcome, &present, &response);
        if (!check_status(env, [&] { return status; })) return static_cast<jboolean>(JNI_FALSE);
        if (present == 0) {
            if (response.struct_size != 0 || response.abi_version != 0) throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        if (present != 1 || response.struct_size != sizeof(response)
                || response.abi_version != 1 || response.has_asynchronous_correlation_value > 1) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        if (response.has_asynchronous_correlation_value == 0) {
            if (response.asynchronous_correlation_value.data != nullptr
                    || response.asynchronous_correlation_value.length != 0) throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        return call_with_correlation_value(env, response.asynchronous_correlation_value, callback);
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientAsyncOperationOutcomeMetadataV1(
        JNIEnv* env, jclass, jlong raw_outcome) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        auto* outcome = from_java_handle<kmipkit_client_async_operation_outcome_t>(raw_outcome);
        if (outcome == nullptr) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        kmipkit_client_async_operation_metadata_v1_t metadata{};
        metadata.struct_size = static_cast<uint32_t>(sizeof(metadata));
        metadata.abi_version = 1;
        if (!check_status(env, [&] {
                return kmipkit_client_async_operation_outcome_metadata_v1(outcome, &metadata);
            })) return static_cast<jobjectArray>(nullptr);
        if (metadata.struct_size != sizeof(metadata) || metadata.abi_version != 1
                || metadata.reserved != 0 || metadata.has_result_reason > 1
                || metadata.has_cancellation_result > 1 || metadata.has_result_message > 1
                || metadata.result_message_length > 16 * 1024 * 1024
                || (metadata.result_message_length != 0 && metadata.result_message_data == nullptr)
                || (metadata.has_result_message == 0
                        && (metadata.result_message_data != nullptr || metadata.result_message_length != 0))) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        const std::vector<jlong> values = {
            metadata.operation, metadata.outcome_kind, metadata.result_status,
            metadata.has_result_reason, metadata.result_reason,
            metadata.has_cancellation_result, metadata.cancellation_result,
            metadata.has_result_message};
        jlongArray numbers = make_long_array(env, values);
        if (numbers == nullptr || env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        const kmipkit_byte_span_v1_t message_span{
                metadata.result_message_data, metadata.result_message_length};
        jbyteArray message = span_to_java_bytes(env,
                static_cast<uint8_t>(metadata.has_result_message), message_span);
        if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        jobjectArray result = make_object_pair(env, numbers, message);
        env->DeleteLocalRef(numbers);
        if (message != nullptr) env->DeleteLocalRef(message);
        return result;
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_withClientAsyncOperationOutcomeCorrelationValue(
        JNIEnv* env, jclass, jlong raw_outcome, jobject callback) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        auto* outcome = from_java_handle<kmipkit_client_async_operation_outcome_t>(raw_outcome);
        if (outcome == nullptr || callback == nullptr) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        uint8_t present = 0;
        kmipkit_byte_span_v1_t value{};
        if (!check_status(env, [&] {
                return kmipkit_client_async_operation_outcome_correlation_value(outcome, &present, &value);
            })) return static_cast<jboolean>(JNI_FALSE);
        if (present == 0) {
            if (value.data != nullptr || value.length != 0) throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        if (present != 1 || (value.length > 0 && value.data == nullptr)) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        if (value.length > 16 * 1024 * 1024) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "native correlation value exceeds the bridge limit");
            return static_cast<jboolean>(JNI_FALSE);
        }

        jclass byte_buffer_class = env->FindClass("java/nio/ByteBuffer");
        if (byte_buffer_class == nullptr) return static_cast<jboolean>(JNI_FALSE);
        jmethodID allocate_direct = env->GetStaticMethodID(
                byte_buffer_class, "allocateDirect", "(I)Ljava/nio/ByteBuffer;");
        jmethodID as_read_only = env->GetMethodID(
                byte_buffer_class, "asReadOnlyBuffer", "()Ljava/nio/ByteBuffer;");
        if (allocate_direct == nullptr || as_read_only == nullptr) {
            env->DeleteLocalRef(byte_buffer_class);
            return static_cast<jboolean>(JNI_FALSE);
        }
        jobject temporary = env->CallStaticObjectMethod(
                byte_buffer_class, allocate_direct, static_cast<jint>(value.length));
        if (env->ExceptionCheck() || temporary == nullptr) {
            env->DeleteLocalRef(byte_buffer_class);
            return static_cast<jboolean>(JNI_FALSE);
        }
        auto* temporary_data = static_cast<uint8_t*>(env->GetDirectBufferAddress(temporary));
        const jlong capacity = env->GetDirectBufferCapacity(temporary);
        if (capacity != static_cast<jlong>(value.length)
                || (value.length > 0 && temporary_data == nullptr)) {
            env->DeleteLocalRef(temporary);
            env->DeleteLocalRef(byte_buffer_class);
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        DirectBufferWiper temporary_wiper(temporary_data, static_cast<size_t>(value.length));
        for (size_t index = 0; index < static_cast<size_t>(value.length); ++index) {
            temporary_data[index] = value.data[index];
        }

        jobject borrowed = env->CallObjectMethod(temporary, as_read_only);
        if (env->ExceptionCheck() || borrowed == nullptr) {
            return static_cast<jboolean>(JNI_FALSE);
        }
        jclass consumer_class = env->FindClass("java/util/function/Consumer");
        if (consumer_class == nullptr) return static_cast<jboolean>(JNI_FALSE);
        jmethodID accept = env->GetMethodID(consumer_class, "accept", "(Ljava/lang/Object;)V");
        if (accept == nullptr) return static_cast<jboolean>(JNI_FALSE);
        env->CallVoidMethod(callback, accept, borrowed);
        const bool callback_succeeded = !env->ExceptionCheck();
        return callback_succeeded ? static_cast<jboolean>(JNI_TRUE) : static_cast<jboolean>(JNI_FALSE);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientAsyncOperationOutcomeResponsePayloadTtlv(
        JNIEnv* env, jclass, jlong raw_outcome) {
    return guarded<jlong>(env, 0, [&] {
        auto* outcome = from_java_handle<kmipkit_client_async_operation_outcome_t>(raw_outcome);
        if (outcome == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* payload = nullptr;
        const int32_t status = kmipkit_client_async_operation_outcome_response_payload_ttlv(
                outcome, &present, &payload);
        if (status != 0) {
            if (payload != nullptr) kmipkit_ttlv_structure_release(payload);
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (present == 0 && payload == nullptr) return static_cast<jlong>(0);
        if (present != 1 || payload == nullptr) {
            if (payload != nullptr) kmipkit_ttlv_structure_release(payload);
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(payload);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientAsyncOperationOutcomeExtensionCount(
        JNIEnv* env, jclass, jlong raw_outcome) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        const int32_t status = kmipkit_client_async_operation_outcome_extension_count(
                from_java_handle<kmipkit_client_async_operation_outcome_t>(raw_outcome), &count);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "extension count exceeds Java range");
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientAsyncOperationOutcomeExtensionTtlvAt(
        JNIEnv* env, jclass, jlong raw_outcome, jlong raw_index) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_index < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* extension = nullptr;
        const int32_t status = kmipkit_client_async_operation_outcome_extension_ttlv_at(
                from_java_handle<kmipkit_client_async_operation_outcome_t>(raw_outcome),
                static_cast<uint64_t>(raw_index), &present, &extension);
        if (status != 0) {
            if (extension != nullptr) kmipkit_ttlv_structure_release(extension);
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (present == 0 && extension == nullptr) return static_cast<jlong>(0);
        if (present != 1 || extension == nullptr) {
            if (extension != nullptr) kmipkit_ttlv_structure_release(extension);
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(extension);
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_ttlv_NativeTtlvCodec_decode(
        JNIEnv* env, jclass, jbyteArray wire, jlongArray raw_limits) {
    return guarded<jlongArray>(env, nullptr, [&] {
        if (wire == nullptr || raw_limits == nullptr || env->GetArrayLength(raw_limits) != 3) {
            throw_invalid_input(env);
            return static_cast<jlongArray>(nullptr);
        }

        jlong configured[3] = {};
        env->GetLongArrayRegion(raw_limits, 0, 3, configured);
        if (env->ExceptionCheck()) return static_cast<jlongArray>(nullptr);
        if (configured[0] < 0 || configured[1] < 0 || configured[2] < 0) {
            throw_invalid_input(env);
            return static_cast<jlongArray>(nullptr);
        }

        kmipkit_codec_limits_t* raw_codec_limits = nullptr;
        const int32_t limits_status = kmipkit_codec_limits_create(
                static_cast<uint64_t>(configured[0]),
                static_cast<uint64_t>(configured[1]),
                static_cast<uint64_t>(configured[2]),
                &raw_codec_limits);
        if (limits_status != 0) {
            throw_status(env, limits_status);
            return static_cast<jlongArray>(nullptr);
        }
        std::unique_ptr<kmipkit_codec_limits_t, decltype(&kmipkit_codec_limits_release)>
                codec_limits(raw_codec_limits, &kmipkit_codec_limits_release);

        kmipkit_ttlv_decode_error_v1_t error{};
        error.struct_size = static_cast<uint32_t>(sizeof(error));
        error.abi_version = 1;
        const jsize wire_length = env->GetArrayLength(wire);
        kmipkit_ttlv_item_t* raw_item = nullptr;
        std::unique_ptr<kmipkit_ttlv_item_t, decltype(&kmipkit_ttlv_item_release)>
                item(raw_item, &kmipkit_ttlv_item_release);
        int32_t status = 0;

        if (static_cast<uint64_t>(wire_length) > static_cast<uint64_t>(configured[0])) {
            error.kind = KMIPKIT_TTLV_DECODE_ERROR_KIND_MESSAGE_TOO_LARGE;
            status = KMIPKIT_ERROR_RESOURCE_LIMIT;
        } else {
            std::vector<uint8_t> bytes;
            kmipkit::secure::VectorWiper wipe_bytes(bytes);
            try {
                bytes.resize(static_cast<std::size_t>(wire_length));
            } catch (const std::bad_alloc&) {
                error.kind = KMIPKIT_TTLV_DECODE_ERROR_KIND_ALLOCATION_FAILED;
                status = KMIPKIT_ERROR_RESOURCE_LIMIT;
            }
            if (status == 0) {
                if (wire_length > 0) {
                    env->GetByteArrayRegion(wire, 0, wire_length,
                            reinterpret_cast<jbyte*>(bytes.data()));
                    if (env->ExceptionCheck()) return static_cast<jlongArray>(nullptr);
                }
                status = kmipkit_ttlv_decode_with_limits(
                        bytes.empty() ? nullptr : bytes.data(),
                        static_cast<uint64_t>(wire_length), codec_limits.get(),
                        &error, &raw_item);
                item.reset(raw_item);
            }
        }

        const jlong values[4] = {
            item == nullptr ? 0 : to_java_handle(item.get()),
            static_cast<jlong>(error.kind),
            static_cast<jlong>(error.byte_offset),
            static_cast<jlong>(status),
        };
        jlongArray result = env->NewLongArray(4);
        if (result == nullptr) return static_cast<jlongArray>(nullptr);
        env->SetLongArrayRegion(result, 0, 4, values);
        if (env->ExceptionCheck()) return static_cast<jlongArray>(nullptr);
        if (item != nullptr) item.release();
        return result;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_ttlv_NativeTtlvCodec_itemViewFromItem(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        auto* item = from_java_handle<kmipkit_ttlv_item_t>(raw_item);
        if (item == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_ttlv_item_view_t>(env, [&](auto output) {
            return kmipkit_ttlv_item_view_from_item(item, output);
        });
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestMessageFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure) {
    return guarded<jlongArray>(env, nullptr, [&] {
        return parse_message_result<kmipkit_request_message_t>(env, raw_structure,
                [](auto* structure, auto* message, auto* error) {
                    return kmipkit_request_message_from_ttlv(structure, message, error);
                }, kmipkit_request_message_release);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestMessageTtlv(
        JNIEnv* env, jclass, jlong raw_message) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_request_message_ttlv(
                    from_java_handle<kmipkit_request_message_t>(raw_message), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestMessageHeader(
        JNIEnv* env, jclass, jlong raw_message) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_request_header_view_t>(env, [&](auto output) {
            return kmipkit_request_message_header(
                    from_java_handle<kmipkit_request_message_t>(raw_message), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestHeaderViewTtlv(
        JNIEnv* env, jclass, jlong raw_header) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_request_header_view_ttlv(
                    from_java_handle<kmipkit_request_header_view_t>(raw_header), output);
        });
    });
}

JNIEXPORT jintArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestHeaderViewProtocolVersion(
        JNIEnv* env, jclass, jlong raw_header) {
    return guarded<jintArray>(env, nullptr, [&] {
        kmipkit_protocol_version_v1_t version{};
        if (!check_status(env, [&] {
            return kmipkit_request_header_view_protocol_version(
                    from_java_handle<kmipkit_request_header_view_t>(raw_header), &version);
        })) return static_cast<jintArray>(nullptr);
        return protocol_version_result(env, version);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestHeaderViewBatchCount(
        JNIEnv* env, jclass, jlong raw_header) {
    return guarded<jint>(env, 0, [&] {
        int32_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_request_header_view_batch_count(
                    from_java_handle<kmipkit_request_header_view_t>(raw_header), &count);
        })) return static_cast<jint>(0);
        return static_cast<jint>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestMessageBatchItemCount(
        JNIEnv* env, jclass, jlong raw_message) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_request_message_batch_item_count(
                    from_java_handle<kmipkit_request_message_t>(raw_message), &count);
        })) return static_cast<jlong>(0);
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestMessageBatchItemAt(
        JNIEnv* env, jclass, jlong raw_message, jlong index) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_request_batch_item_view_t>(env, [&](auto output) {
            return kmipkit_request_message_batch_item_at(
                    from_java_handle<kmipkit_request_message_t>(raw_message),
                    static_cast<uint64_t>(index), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestBatchItemViewTtlv(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_request_batch_item_view_ttlv(
                    from_java_handle<kmipkit_request_batch_item_view_t>(raw_item), output);
        });
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestBatchItemViewOperation(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlongArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint32_t operation = 0;
        if (!check_status(env, [&] {
            return kmipkit_request_batch_item_view_operation(
                    from_java_handle<kmipkit_request_batch_item_view_t>(raw_item),
                    &present, &operation);
        })) return static_cast<jlongArray>(nullptr);
        return optional_u32_result(env, present, operation);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestBatchItemExtensionCount(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_request_batch_item_extension_count(
                    from_java_handle<kmipkit_request_batch_item_view_t>(raw_item), &count);
        })) return static_cast<jlong>(0);
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestBatchItemExtensionAt(
        JNIEnv* env, jclass, jlong raw_item, jlong extension_index) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_message_extension_view_t>(env, [&](auto output) {
            return kmipkit_request_batch_item_extension_at(
                    from_java_handle<kmipkit_request_batch_item_view_t>(raw_item),
                    static_cast<uint64_t>(extension_index), output);
        });
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseMessageFromTtlv(
        JNIEnv* env, jclass, jlong raw_structure) {
    return guarded<jlongArray>(env, nullptr, [&] {
        return parse_message_result<kmipkit_response_message_t>(env, raw_structure,
                [](auto* structure, auto* message, auto* error) {
                    return kmipkit_response_message_from_ttlv(structure, message, error);
                }, kmipkit_response_message_release);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseMessageTtlv(
        JNIEnv* env, jclass, jlong raw_message) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_response_message_ttlv(
                    from_java_handle<kmipkit_response_message_t>(raw_message), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseMessageHeader(
        JNIEnv* env, jclass, jlong raw_message) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_response_header_view_t>(env, [&](auto output) {
            return kmipkit_response_message_header(
                    from_java_handle<kmipkit_response_message_t>(raw_message), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseHeaderViewTtlv(
        JNIEnv* env, jclass, jlong raw_header) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_response_header_view_ttlv(
                    from_java_handle<kmipkit_response_header_view_t>(raw_header), output);
        });
    });
}

JNIEXPORT jintArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseHeaderViewProtocolVersion(
        JNIEnv* env, jclass, jlong raw_header) {
    return guarded<jintArray>(env, nullptr, [&] {
        kmipkit_protocol_version_v1_t version{};
        if (!check_status(env, [&] {
            return kmipkit_response_header_view_protocol_version(
                    from_java_handle<kmipkit_response_header_view_t>(raw_header), &version);
        })) return static_cast<jintArray>(nullptr);
        return protocol_version_result(env, version);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseHeaderViewTimeStamp(
        JNIEnv* env, jclass, jlong raw_header) {
    return guarded<jlong>(env, 0, [&] {
        int64_t time_stamp = 0;
        if (!check_status(env, [&] {
            return kmipkit_response_header_view_time_stamp(
                    from_java_handle<kmipkit_response_header_view_t>(raw_header), &time_stamp);
        })) return static_cast<jlong>(0);
        return static_cast<jlong>(time_stamp);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseHeaderViewBatchCount(
        JNIEnv* env, jclass, jlong raw_header) {
    return guarded<jint>(env, 0, [&] {
        int32_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_response_header_view_batch_count(
                    from_java_handle<kmipkit_response_header_view_t>(raw_header), &count);
        })) return static_cast<jint>(0);
        return static_cast<jint>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseMessageBatchItemCount(
        JNIEnv* env, jclass, jlong raw_message) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_response_message_batch_item_count(
                    from_java_handle<kmipkit_response_message_t>(raw_message), &count);
        })) return static_cast<jlong>(0);
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseMessageBatchItemAt(
        JNIEnv* env, jclass, jlong raw_message, jlong index) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_response_batch_item_view_t>(env, [&](auto output) {
            return kmipkit_response_message_batch_item_at(
                    from_java_handle<kmipkit_response_message_t>(raw_message),
                    static_cast<uint64_t>(index), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseBatchItemViewTtlv(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_response_batch_item_view_ttlv(
                    from_java_handle<kmipkit_response_batch_item_view_t>(raw_item), output);
        });
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseBatchItemViewOperation(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlongArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint32_t operation = 0;
        if (!check_status(env, [&] {
            return kmipkit_response_batch_item_view_operation(
                    from_java_handle<kmipkit_response_batch_item_view_t>(raw_item),
                    &present, &operation);
        })) return static_cast<jlongArray>(nullptr);
        return optional_u32_result(env, present, operation);
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseBatchItemViewResultStatus(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlongArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint32_t status = 0;
        if (!check_status(env, [&] {
            return kmipkit_response_batch_item_view_result_status(
                    from_java_handle<kmipkit_response_batch_item_view_t>(raw_item),
                    &present, &status);
        })) return static_cast<jlongArray>(nullptr);
        return optional_u32_result(env, present, status);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseBatchItemExtensionCount(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_response_batch_item_extension_count(
                    from_java_handle<kmipkit_response_batch_item_view_t>(raw_item), &count);
        })) return static_cast<jlong>(0);
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseBatchItemExtensionAt(
        JNIEnv* env, jclass, jlong raw_item, jlong extension_index) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_message_extension_view_t>(env, [&](auto output) {
            return kmipkit_response_batch_item_extension_at(
                    from_java_handle<kmipkit_response_batch_item_view_t>(raw_item),
                    static_cast<uint64_t>(extension_index), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_messageExtensionViewTtlv(
        JNIEnv* env, jclass, jlong raw_extension) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_message_extension_view_ttlv(
                    from_java_handle<kmipkit_message_extension_view_t>(raw_extension), output);
        });
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_credentials_CredentialValidationException_nativeLastKind(
        JNIEnv*, jclass) {
    kmipkit_credential_validation_error_v1_t error = {
            static_cast<uint32_t>(sizeof(kmipkit_credential_validation_error_v1_t)), 1, 0};
    if (kmipkit_last_credential_validation_error_get_v1(&error) != 0) {
        return 0;
    }
    return static_cast<jint>(error.kind);
}



JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeSetTryNew(
        JNIEnv* env, jclass, jlong raw_items) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_attribute_set_t>(env, [&](auto output) {
            return kmipkit_attribute_set_create(
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_items), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_typedAttributeFromItem(
        JNIEnv* env, jclass, jint expected_tag, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_typed_attribute_from_item(
                    static_cast<uint32_t>(expected_tag),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_typedAttributeFromValue(
        JNIEnv* env, jclass, jint expected_tag, jlong raw_value) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_typed_attribute_from_value(
                    static_cast<uint32_t>(expected_tag),
                    from_java_handle<kmipkit_ttlv_value_t>(raw_value), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_typedAttributeValue(
        JNIEnv* env, jclass, jint expected_tag, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_value_t>(env, [&](auto output) {
            return kmipkit_typed_attribute_value(
                    static_cast<uint32_t>(expected_tag),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_managedObjectFromItem(
        JNIEnv* env, jclass, jint object_type, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_managed_object_from_item(
                    static_cast<uint32_t>(object_type),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_managedObjectFromFields(
        JNIEnv* env, jclass, jint object_type, jlongArray raw_fields) {
    return guarded<jlong>(env, 0, [&] {
        const jsize count = raw_fields == nullptr ? 0 : env->GetArrayLength(raw_fields);
        if (raw_fields == nullptr || count < 0 || count > 100'000) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint64_t> raw_values;
        if (!read_long_array(env, raw_fields, count, raw_values, 100'000)) {
            return static_cast<jlong>(0);
        }
        std::vector<kmipkit_ttlv_item_t*> fields;
        fields.reserve(raw_values.size());
        for (uint64_t raw : raw_values) {
            fields.push_back(from_java_handle<kmipkit_ttlv_item_t>(static_cast<jlong>(raw)));
        }
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_managed_object_from_fields(
                    static_cast<uint32_t>(object_type), fields.empty() ? nullptr : fields.data(),
                    static_cast<uint64_t>(fields.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_keyBlockFromItem(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_key_block_from_item(
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_keyBlockFromFields(
        JNIEnv* env, jclass, jlongArray raw_fields) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_fields == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_fields);
        if (count < 0 || count > 100'000) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint64_t> raw_values;
        if (!read_long_array(env, raw_fields, count, raw_values, 100'000)) {
            return static_cast<jlong>(0);
        }
        std::vector<kmipkit_ttlv_item_t*> fields;
        fields.reserve(raw_values.size());
        for (uint64_t raw : raw_values) {
            fields.push_back(from_java_handle<kmipkit_ttlv_item_t>(static_cast<jlong>(raw)));
        }
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_key_block_from_fields(
                    fields.empty() ? nullptr : fields.data(),
                    static_cast<uint64_t>(fields.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_keyValueFromItem(
        JNIEnv* env, jclass, jint format_raw, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_key_value_from_item(
                    static_cast<uint32_t>(format_raw),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_keyValueFromFields(
        JNIEnv* env, jclass, jint format_raw, jlongArray raw_fields) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_fields == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_fields);
        if (count < 0 || count > 100'000) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint64_t> raw_values;
        if (!read_long_array(env, raw_fields, count, raw_values, 100'000)) {
            return static_cast<jlong>(0);
        }
        std::vector<kmipkit_ttlv_item_t*> fields;
        fields.reserve(raw_values.size());
        for (uint64_t raw : raw_values) {
            fields.push_back(from_java_handle<kmipkit_ttlv_item_t>(static_cast<jlong>(raw)));
        }
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_key_value_from_fields(
                    static_cast<uint32_t>(format_raw), fields.empty() ? nullptr : fields.data(),
                    static_cast<uint64_t>(fields.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_keyMaterialFromItem(
        JNIEnv* env, jclass, jint format_raw, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_key_material_from_item(
                    static_cast<uint32_t>(format_raw),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_keyMaterialFromFields(
        JNIEnv* env, jclass, jint format_raw, jlongArray raw_fields) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_fields == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_fields);
        if (count < 0 || count > 100'000) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint64_t> raw_values;
        if (!read_long_array(env, raw_fields, count, raw_values, 100'000)) {
            return static_cast<jlong>(0);
        }
        std::vector<kmipkit_ttlv_item_t*> fields;
        fields.reserve(raw_values.size());
        for (uint64_t raw : raw_values) {
            fields.push_back(from_java_handle<kmipkit_ttlv_item_t>(static_cast<jlong>(raw)));
        }
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_key_material_from_fields(
                    static_cast<uint32_t>(format_raw), fields.empty() ? nullptr : fields.data(),
                    static_cast<uint64_t>(fields.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_keyWrappingDataFromItem(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_key_wrapping_data_from_item(
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_keyWrappingDataFromFields(
        JNIEnv* env, jclass, jlongArray raw_fields) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_fields == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_fields);
        if (count < 0 || count > 100'000) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint64_t> raw_values;
        if (!read_long_array(env, raw_fields, count, raw_values, 100'000)) {
            return static_cast<jlong>(0);
        }
        std::vector<kmipkit_ttlv_item_t*> fields;
        fields.reserve(raw_values.size());
        for (uint64_t raw : raw_values) {
            fields.push_back(from_java_handle<kmipkit_ttlv_item_t>(static_cast<jlong>(raw)));
        }
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_key_wrapping_data_from_fields(
                    fields.empty() ? nullptr : fields.data(),
                    static_cast<uint64_t>(fields.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_managedValueFieldRead(
        JNIEnv* env, jclass, jint owner_kind, jint context_raw, jlong raw_item,
        jint field_tag, jint read_kind, jbyteArray output_bytes, jlongArray output_length) {
    return guarded<jlong>(env, 0, [&] {
        const bool byte_read = read_kind == 5;
        auto* item = from_java_handle<kmipkit_ttlv_item_t>(raw_item);
        if (item == nullptr || owner_kind < 1 || owner_kind > 5
                || read_kind < 1 || read_kind > 5
                || (byte_read && (output_length == nullptr
                        || env->GetArrayLength(output_length) != 1))
                || (!byte_read && (output_bytes != nullptr || output_length != nullptr))) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }

        jbyte* bytes = nullptr;
        jsize capacity = 0;
        if (output_bytes != nullptr) {
            capacity = env->GetArrayLength(output_bytes);
            if (capacity < 0) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            bytes = env->GetByteArrayElements(output_bytes, nullptr);
            if (bytes == nullptr) return static_cast<jlong>(0);
        }

        uint8_t present = 0;
        uint8_t item_type = 0;
        uint32_t enumeration = 0;
        int32_t integer = 0;
        uint64_t byte_length = 0;
        const int32_t status = kmipkit_managed_value_field_read(
                static_cast<uint32_t>(owner_kind), static_cast<uint32_t>(context_raw), item,
                static_cast<uint32_t>(field_tag), static_cast<uint32_t>(read_kind),
                &present, &item_type, &enumeration, &integer,
                reinterpret_cast<uint8_t*>(bytes), static_cast<uint64_t>(capacity),
                byte_read ? &byte_length : nullptr);
        if (bytes != nullptr) {
            env->ReleaseByteArrayElements(output_bytes, bytes, status == 0 ? 0 : JNI_ABORT);
        }
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (byte_read) {
            const jlong result_length = static_cast<jlong>(byte_length);
            env->SetLongArrayRegion(output_length, 0, 1, &result_length);
            return result_length;
        }
        if (read_kind == 1) return static_cast<jlong>(present);
        if (read_kind == 2) return static_cast<jlong>(item_type);
        if (read_kind == 3) return static_cast<jlong>(enumeration);
        return static_cast<jlong>(integer);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_managedValueFieldItemRead(
        JNIEnv* env, jclass, jint owner_kind, jint context_raw, jlong raw_item,
        jint field_tag) {
    return guarded<jlong>(env, 0, [&] {
        auto* item = from_java_handle<kmipkit_ttlv_item_t>(raw_item);
        if (item == nullptr || owner_kind < 1 || owner_kind > 5) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }

        uint8_t present = 0;
        kmipkit_ttlv_item_t* nested = nullptr;
        const int32_t status = kmipkit_managed_value_field_item_read(
                static_cast<uint32_t>(owner_kind), static_cast<uint32_t>(context_raw), item,
                static_cast<uint32_t>(field_tag), &present, &nested);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        if (present == 0) return static_cast<jlong>(0);
        if (nested == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return to_java_handle(nested);
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeSetTryPush(
        JNIEnv* env, jclass, jlong raw_attributes, jlong raw_item) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] {
            return kmipkit_attribute_set_try_push(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item));
        });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeSetTryPushTyped(
        JNIEnv* env, jclass, jlong raw_attributes, jint expected_tag, jlong raw_item) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] {
            return kmipkit_attribute_set_try_push_typed(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes),
                    static_cast<uint32_t>(expected_tag),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item));
        });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeSetTypedCount(
        JNIEnv* env, jclass, jlong raw_attributes, jint expected_tag) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_attribute_set_typed_count(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes),
                    static_cast<uint32_t>(expected_tag), &count);
        })) return static_cast<jlong>(0);
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeSetTypedAt(
        JNIEnv* env, jclass, jlong raw_attributes, jobject attribute, jlong occurrence) {
    return guarded<jobject>(env, nullptr, [&] {
        if (attribute == nullptr || occurrence < 0) {
            throw_invalid_input(env);
            return static_cast<jobject>(nullptr);
        }
        jclass attribute_class = env->FindClass("org/kmipkit/ttlv/StandardAttribute");
        if (attribute_class == nullptr) return static_cast<jobject>(nullptr);
        jmethodID tag_method = env->GetMethodID(attribute_class, "tag", "()I");
        if (tag_method == nullptr) return static_cast<jobject>(nullptr);
        jint expected_tag = env->CallIntMethod(attribute, tag_method);
        if (env->ExceptionCheck()) return static_cast<jobject>(nullptr);

        kmipkit_ttlv_item_t* item = nullptr;
        if (!check_status(env, [&] {
            return kmipkit_attribute_set_typed_at(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes),
                    static_cast<uint32_t>(expected_tag), static_cast<uint64_t>(occurrence), &item);
        })) return static_cast<jobject>(nullptr);

        jclass typed_class = env->FindClass("org/kmipkit/ttlv/TypedAttribute");
        if (typed_class == nullptr) {
            kmipkit_ttlv_item_release(item);
            return static_cast<jobject>(nullptr);
        }
        jmethodID constructor = env->GetMethodID(
                typed_class, "<init>", "(JLorg/kmipkit/ttlv/StandardAttribute;)V");
        if (constructor == nullptr) {
            kmipkit_ttlv_item_release(item);
            return static_cast<jobject>(nullptr);
        }
        jobject result = env->NewObject(
                typed_class, constructor, reinterpret_cast<jlong>(item), attribute);
        if (result == nullptr) kmipkit_ttlv_item_release(item);
        return result;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeSetAsItems(
        JNIEnv* env, jclass, jlong raw_attributes) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_attribute_set_as_items(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeSetLen(
        JNIEnv* env, jclass, jlong raw_attributes) {
    return guarded<jlong>(env, 0, [&] {
        uint64_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_attribute_set_len(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes), &count);
        })) return static_cast<jlong>(0);
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeSetIsEmpty(
        JNIEnv* env, jclass, jlong raw_attributes) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        uint8_t is_empty = 0;
        if (!check_status(env, [&] {
            return kmipkit_attribute_set_is_empty(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes), &is_empty);
        })) return static_cast<jboolean>(JNI_FALSE);
        if (is_empty > 1) {
            throw_invalid_input(env);
            return static_cast<jboolean>(JNI_FALSE);
        }
        return static_cast<jboolean>(is_empty == 1 ? JNI_TRUE : JNI_FALSE);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_attributeSetIntoItems(
        JNIEnv* env, jclass, jlong raw_attributes) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_attribute_set_into_items(
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationSelectionValidate(
        JNIEnv* env, jclass, jobjectArray raw_profile_ids) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_profile_ids == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        const jsize count = env->GetArrayLength(raw_profile_ids);
        if (count < 0 || count > 4096) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> data;
        std::vector<uint64_t> offsets;
        std::vector<uint64_t> lengths;
        offsets.reserve(static_cast<size_t>(count));
        lengths.reserve(static_cast<size_t>(count));
        for (jsize index = 0; index < count; ++index) {
            auto profile_id = static_cast<jstring>(env->GetObjectArrayElement(raw_profile_ids, index));
            if (profile_id == nullptr || env->ExceptionCheck()) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            if (env->GetStringLength(profile_id) > 4096) {
                env->DeleteLocalRef(profile_id);
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            std::vector<uint8_t> encoded;
            const bool valid = java_string_to_utf8(env, profile_id, encoded);
            env->DeleteLocalRef(profile_id);
            if (!valid || encoded.size() > 4096 || data.size() > 16 * 1024 * 1024 - encoded.size()) {
                if (!env->ExceptionCheck()) throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            offsets.push_back(static_cast<uint64_t>(data.size()));
            lengths.push_back(static_cast<uint64_t>(encoded.size()));
            data.insert(data.end(), encoded.begin(), encoded.end());
        }
        kmipkit_profile_validation_selection_v1_t selection{};
        selection.struct_size = static_cast<uint32_t>(sizeof(selection));
        selection.abi_version = 1;
        selection.profile_id_data = data.empty() ? nullptr : data.data();
        selection.profile_id_data_length = static_cast<uint64_t>(data.size());
        selection.profile_id_offsets = offsets.empty() ? nullptr : offsets.data();
        selection.profile_id_lengths = lengths.empty() ? nullptr : lengths.data();
        selection.profile_id_count = static_cast<uint64_t>(count);

        if (kmipkit_last_error_clear() != 0) {
            throw_java(env, "org/kmipkit/KmipException", "native operation failed");
            return static_cast<jlong>(0);
        }
        kmipkit_profile_validation_result_t* result = nullptr;
        const int32_t status = kmipkit_profile_validation_selection_validate_v1(&selection, &result);
        if (status != 0) {
            throw_profile_validation_status(env, status);
            return static_cast<jlong>(0);
        }
        if (result == nullptr) { // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            throw_invalid_input(env); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            return static_cast<jlong>(0); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        }
        return to_java_handle(result); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationResultProfileIdCount(
        JNIEnv* env, jclass, jlong raw_result) {
    return guarded<jlong>(env, 0, [&] {
        auto* result = from_java_handle<kmipkit_profile_validation_result_t>(raw_result);
        if (result == nullptr) { throw_invalid_input(env); return static_cast<jlong>(0); }
        uint64_t count = 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        const int32_t status = kmipkit_profile_validation_result_profile_id_count_v1(result, &count); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (status != 0) { throw_status(env, status); return static_cast<jlong>(0); } // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) { // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            throw_invalid_input(env); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            return static_cast<jlong>(0); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        }
        return static_cast<jlong>(count); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
    });
}

JNIEXPORT jstring JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationResultProfileIdAt(
        JNIEnv* env, jclass, jlong raw_result, jlong raw_index) {
    return guarded<jstring>(env, nullptr, [&] {
        auto* result = from_java_handle<kmipkit_profile_validation_result_t>(raw_result);
        if (result == nullptr || raw_index < 0) { throw_invalid_input(env); return static_cast<jstring>(nullptr); }
        kmipkit_byte_span_v1_t span{}; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        const int32_t status = kmipkit_profile_validation_result_profile_id_at_v1( // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
                result, static_cast<uint64_t>(raw_index), &span); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (status != 0) { throw_status(env, status); return static_cast<jstring>(nullptr); } // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        jstring value = nullptr; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (!profile_error_text(env, span.data, span.length, true, &value)) return static_cast<jstring>(nullptr); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        return value; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationResultRequirementIdCount(
        JNIEnv* env, jclass, jlong raw_result) {
    return guarded<jlong>(env, 0, [&] {
        auto* result = from_java_handle<kmipkit_profile_validation_result_t>(raw_result);
        if (result == nullptr) { throw_invalid_input(env); return static_cast<jlong>(0); }
        uint64_t count = 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        const int32_t status = kmipkit_profile_validation_result_requirement_id_count_v1(result, &count); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (status != 0) { throw_status(env, status); return static_cast<jlong>(0); } // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) { // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            throw_invalid_input(env); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            return static_cast<jlong>(0); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        }
        return static_cast<jlong>(count); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
    });
}

JNIEXPORT jstring JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationResultRequirementIdAt(
        JNIEnv* env, jclass, jlong raw_result, jlong raw_index) {
    return guarded<jstring>(env, nullptr, [&] {
        auto* result = from_java_handle<kmipkit_profile_validation_result_t>(raw_result);
        if (result == nullptr || raw_index < 0) { throw_invalid_input(env); return static_cast<jstring>(nullptr); }
        kmipkit_byte_span_v1_t span{}; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        const int32_t status = kmipkit_profile_validation_result_requirement_id_at_v1( // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
                result, static_cast<uint64_t>(raw_index), &span); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (status != 0) { throw_status(env, status); return static_cast<jstring>(nullptr); } // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        jstring value = nullptr; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (!profile_error_text(env, span.data, span.length, true, &value)) return static_cast<jstring>(nullptr); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        return value; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationResultValidateTransport(
        JNIEnv* env, jclass, jlong raw_result, jint raw_transport) {
    guarded<int>(env, 0, [&] {
        auto* result = from_java_handle<kmipkit_profile_validation_result_t>(raw_result);
        if (result == nullptr || (raw_transport != 1 && raw_transport != 2)) {
            throw_invalid_input(env);
            return 0;
        }
        if (kmipkit_last_error_clear() != 0) { // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            throw_java(env, "org/kmipkit/KmipException", "native operation failed"); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        }
        const int32_t status = kmipkit_profile_validation_result_validate_transport_v1( // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
                result, static_cast<uint32_t>(raw_transport)); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (status != 0) throw_profile_validation_status(env, status); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationResultValidateRequest(
        JNIEnv* env, jclass, jlong raw_result, jlong raw_request) {
    guarded<int>(env, 0, [&] {
        auto* result = from_java_handle<kmipkit_profile_validation_result_t>(raw_result);
        auto* request = from_java_handle<kmipkit_ttlv_structure_t>(raw_request);
        if (result == nullptr || request == nullptr) { throw_invalid_input(env); return 0; }
        if (kmipkit_last_error_clear() != 0) { // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            throw_java(env, "org/kmipkit/KmipException", "native operation failed"); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        }
        const int32_t status = kmipkit_profile_validation_result_validate_request_v1(result, request); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (status != 0) throw_profile_validation_status(env, status); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationResultValidateRequestWithContext(
        JNIEnv* env, jclass, jlong raw_result, jlong raw_request, jlongArray raw_indexes,
        jobjectArray raw_identifiers, jintArray raw_known_fields, jintArray raw_boolean_values,
        jlongArray raw_totals, jlongArray raw_counts) {
    guarded<int>(env, 0, [&] {
        auto* result = from_java_handle<kmipkit_profile_validation_result_t>(raw_result);
        auto* request = from_java_handle<kmipkit_ttlv_structure_t>(raw_request);
        if (result == nullptr || request == nullptr) { throw_invalid_input(env); return 0; }
        ProfileValidationContextInput input;
        if (!input.initialize(env, raw_indexes, raw_identifiers, raw_known_fields,
                    raw_boolean_values, raw_totals, raw_counts)) return 0;
        if (kmipkit_last_error_clear() != 0) { // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            throw_java(env, "org/kmipkit/KmipException", "native operation failed"); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        }
        const int32_t status = kmipkit_profile_validation_result_validate_request_with_context_v1( // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
                result, request, &input.context); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (status != 0) throw_profile_validation_status(env, status); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationResultValidateResponse(
        JNIEnv* env, jclass, jlong raw_result, jlong raw_request, jlong raw_response) {
    guarded<int>(env, 0, [&] {
        auto* result = from_java_handle<kmipkit_profile_validation_result_t>(raw_result);
        auto* request = from_java_handle<kmipkit_ttlv_structure_t>(raw_request);
        auto* response = from_java_handle<kmipkit_ttlv_structure_t>(raw_response);
        if (result == nullptr || request == nullptr || response == nullptr) {
            throw_invalid_input(env);
            return 0;
        }
        if (kmipkit_last_error_clear() != 0) { // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            throw_java(env, "org/kmipkit/KmipException", "native operation failed"); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        }
        const int32_t status = kmipkit_profile_validation_result_validate_response_v1( // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
                result, request, response); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (status != 0) throw_profile_validation_status(env, status); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationResultValidateResponseWithContext(
        JNIEnv* env, jclass, jlong raw_result, jlong raw_request, jlong raw_response,
        jlongArray raw_indexes, jobjectArray raw_identifiers, jintArray raw_known_fields,
        jintArray raw_boolean_values, jlongArray raw_totals, jlongArray raw_counts) {
    guarded<int>(env, 0, [&] {
        auto* result = from_java_handle<kmipkit_profile_validation_result_t>(raw_result);
        auto* request = from_java_handle<kmipkit_ttlv_structure_t>(raw_request);
        auto* response = from_java_handle<kmipkit_ttlv_structure_t>(raw_response);
        if (result == nullptr || request == nullptr || response == nullptr) {
            throw_invalid_input(env);
            return 0;
        }
        ProfileValidationContextInput input; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (!input.initialize(env, raw_indexes, raw_identifiers, raw_known_fields, // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
                    raw_boolean_values, raw_totals, raw_counts)) return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (kmipkit_last_error_clear() != 0) { // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            throw_java(env, "org/kmipkit/KmipException", "native operation failed"); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
            return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        }
        const int32_t status = kmipkit_profile_validation_result_validate_response_with_context_v1( // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
                result, request, response, &input.context); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        if (status != 0) throw_profile_validation_status(env, status); // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
        return 0; // COVERAGE-EXCLUDE: no accepted profile yields a validation result yet.
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_profileValidationResultRelease(
        JNIEnv* env, jclass, jlong raw_result) {
    guarded<int>(env, 0, [&] {
        if (raw_result != 0) {
            kmipkit_profile_validation_result_release(
                    from_java_handle<kmipkit_profile_validation_result_t>(raw_result));
        }
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_validationStructure(
        JNIEnv* env, jclass, jlong raw_structure, jstring raw_schema) {
    return guarded<jlong>(env, 0, [&] {
        auto* structure = from_java_handle<kmipkit_ttlv_structure_t>(raw_structure);
        if (structure == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> schema;
        if (raw_schema != nullptr && !java_string_to_utf8(env, raw_schema, schema)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_validation_report_t>(env, [&](auto output) {
            return kmipkit_ttlv_structure_validation_report_v1(
                    structure, schema.empty() ? nullptr : schema.data(),
                    static_cast<uint64_t>(schema.size()), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_validationRequest(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        auto* item = from_java_handle<kmipkit_client_batch_item_t>(raw_item);
        if (item == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_validation_report_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_validation_report(item, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_validationRequestForVersion(
        JNIEnv* env, jclass, jlong raw_item, jint major, jint minor) {
    return guarded<jlong>(env, 0, [&] {
        auto* item = from_java_handle<kmipkit_client_batch_item_t>(raw_item);
        if (item == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_validation_report_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_validation_report_for_version_v1(
                    item, static_cast<int32_t>(major), static_cast<int32_t>(minor), output);
        });
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_validationReportIsValid(
        JNIEnv* env, jclass, jlong raw_report) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        auto* report = from_java_handle<kmipkit_validation_report_t>(raw_report);
        uint8_t is_valid = 0;
        if (report == nullptr || !check_status(env, [&] {
                return kmipkit_validation_report_is_valid(report, &is_valid);
            })) {
            return JNI_FALSE;
        }
        return is_valid == 0 ? JNI_FALSE : JNI_TRUE;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_validationReportIssueCount(
        JNIEnv* env, jclass, jlong raw_report) {
    return guarded<jlong>(env, 0, [&] {
        auto* report = from_java_handle<kmipkit_validation_report_t>(raw_report);
        uint64_t count = 0;
        if (report == nullptr || !check_status(env, [&] {
                return kmipkit_validation_report_issue_count(report, &count);
            }) || count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            if (report != nullptr && !env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_validationReportIssueAt(
        JNIEnv* env, jclass, jlong raw_report, jlong raw_index) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        auto* report = from_java_handle<kmipkit_validation_report_t>(raw_report);
        if (report == nullptr || raw_index < 0) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        kmipkit_validation_issue_view_v1_t issue{};
        issue.struct_size = static_cast<uint32_t>(sizeof(issue));
        issue.abi_version = 1;
        if (!check_status(env, [&] {
                return kmipkit_validation_report_issue_at_v1(
                        report, static_cast<uint64_t>(raw_index), &issue);
            })) {
            return static_cast<jobjectArray>(nullptr);
        }
        const char* severity = issue.severity == 1 ? "ERROR"
                : issue.severity == 2 ? "WARNING"
                : issue.severity == 3 ? "INFO" : "UNKNOWN";
        jclass string_class = env->FindClass("java/lang/String");
        if (string_class == nullptr) return static_cast<jobjectArray>(nullptr);
        jobjectArray result = env->NewObjectArray(5, string_class, nullptr);
        env->DeleteLocalRef(string_class);
        if (result == nullptr) return static_cast<jobjectArray>(nullptr);
        auto set_text = [&](jsize index, const uint8_t* data, uint64_t length) {
            jstring value = nullptr;
            if (!utf8_to_java_string(env, data, length, &value)) return false;
            env->SetObjectArrayElement(result, index, value);
            env->DeleteLocalRef(value);
            return !env->ExceptionCheck();
        };
        const auto* code = reinterpret_cast<const uint8_t*>(issue.code.data);
        const auto* path = reinterpret_cast<const uint8_t*>(issue.path.data);
        const auto* source = reinterpret_cast<const uint8_t*>(issue.source_identifier.data);
        const auto* reference = reinterpret_cast<const uint8_t*>(issue.source_reference.data);
        jstring severity_value = env->NewStringUTF(severity);
        const bool ok = severity_value != nullptr
                && set_text(0, code, issue.code.length)
                && set_text(1, path, issue.path.length);
        if (ok) {
            env->SetObjectArrayElement(result, 2, severity_value);
        }
        if (severity_value != nullptr) env->DeleteLocalRef(severity_value);
        if (!ok || env->ExceptionCheck()
                || !set_text(3, source, issue.source_identifier.length)
                || !set_text(4, reference, issue.source_reference.length)) {
            return static_cast<jobjectArray>(nullptr);
        }
        return result;
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestHeaderViewWireBatchCount(
        JNIEnv* env, jclass, jlong raw_header) {
    return guarded<jint>(env, 0, [&] {
        uint8_t has_count = 0;
        int32_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_request_header_view_wire_batch_count(
                    from_java_handle<kmipkit_request_header_view_t>(raw_header), &has_count, &count);
        })) return static_cast<jint>(0);
        return has_count != 0 ? static_cast<jint>(count) : static_cast<jint>(0);
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_responseHeaderViewWireBatchCount(
        JNIEnv* env, jclass, jlong raw_header) {
    return guarded<jint>(env, 0, [&] {
        uint8_t has_count = 0;
        int32_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_response_header_view_wire_batch_count(
                    from_java_handle<kmipkit_response_header_view_t>(raw_header), &has_count, &count);
        })) return static_cast<jint>(0);
        return has_count != 0 ? static_cast<jint>(count) : static_cast<jint>(0);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestBatchItemViewEphemeralMode(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, -1, [&] {
        uint8_t present = 0;
        uint32_t mode = 0;
        if (!check_status(env, [&] {
            return kmipkit_request_batch_item_view_ephemeral_mode(
                    from_java_handle<kmipkit_request_batch_item_view_t>(raw_item), &present, &mode);
        })) return static_cast<jlong>(-1);
        return present != 0 ? static_cast<jlong>(mode) : static_cast<jlong>(-1);
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_requestBatchItemViewIsEphemeral(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        uint8_t is_ephemeral = 0;
        if (!check_status(env, [&] {
            return kmipkit_request_batch_item_view_is_ephemeral(
                    from_java_handle<kmipkit_request_batch_item_view_t>(raw_item), &is_ephemeral);
        })) return static_cast<jboolean>(JNI_FALSE);
        return static_cast<jboolean>(is_ephemeral != 0 ? JNI_TRUE : JNI_FALSE);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_cryptographicParametersFromFieldsV2(
        JNIEnv* env, jclass, jbooleanArray raw_present, jlongArray raw_values,
        jbyteArray raw_p_source, jbyteArray raw_context_string,
        jbyteArray raw_seed, jbyteArray raw_input_key_material) {
    return guarded<jlong>(env, 0, [&] {
        constexpr jsize kFieldCount = 23;
        if (raw_present == nullptr || raw_values == nullptr
                || env->GetArrayLength(raw_present) != kFieldCount
                || env->GetArrayLength(raw_values) != kFieldCount) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::array<jboolean, kFieldCount> present{};
        std::array<jlong, kFieldCount> values{};
        env->GetBooleanArrayRegion(raw_present, 0, kFieldCount, present.data());
        env->GetLongArrayRegion(raw_values, 0, kFieldCount, values.data());
        if (env->ExceptionCheck()) return static_cast<jlong>(0);

        kmipkit_cryptographic_parameters_fields_v2_t fields{};
        fields.struct_size = static_cast<uint32_t>(sizeof(fields));
        fields.abi_version = 2;
        if (!cryptographic_parameter_enumeration(env, present.data(), values.data(), 0,
                    &fields.block_cipher_mode_present, &fields.block_cipher_mode)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 1,
                    &fields.padding_method_present, &fields.padding_method)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 2,
                    &fields.hashing_algorithm_present, &fields.hashing_algorithm)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 3,
                    &fields.key_role_type_present, &fields.key_role_type)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 4,
                    &fields.digital_signature_algorithm_present,
                    &fields.digital_signature_algorithm)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 5,
                    &fields.cryptographic_algorithm_present,
                    &fields.cryptographic_algorithm)
                || !cryptographic_parameter_presence(env, present.data(), 6,
                    &fields.random_iv_present)
                || values[6] < 0 || values[6] > 1
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 7,
                    &fields.iv_length_present, &fields.iv_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 8,
                    &fields.tag_length_present, &fields.tag_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 9,
                    &fields.fixed_field_length_present, &fields.fixed_field_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 10,
                    &fields.invocation_field_length_present,
                    &fields.invocation_field_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 11,
                    &fields.counter_length_present, &fields.counter_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 12,
                    &fields.initial_counter_value_present,
                    &fields.initial_counter_value)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 13,
                    &fields.salt_length_present, &fields.salt_length)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 14,
                    &fields.mask_generator_present, &fields.mask_generator)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 15,
                    &fields.mask_generator_hashing_algorithm_present,
                    &fields.mask_generator_hashing_algorithm)
                || !cryptographic_parameter_presence(env, present.data(), 16,
                    &fields.p_source_present)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 17,
                    &fields.trailer_field_present, &fields.trailer_field)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 18,
                    &fields.kem_algorithm_present, &fields.kem_algorithm)
                || !cryptographic_parameter_presence(env, present.data(), 19,
                    &fields.deterministic_present)
                || values[19] < 0 || values[19] > 1
                || !cryptographic_parameter_presence(env, present.data(), 20,
                    &fields.context_string_present)
                || !cryptographic_parameter_presence(env, present.data(), 21,
                    &fields.seed_present)
                || !cryptographic_parameter_presence(env, present.data(), 22,
                    &fields.input_key_material_present)) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        fields.random_iv = static_cast<uint8_t>(values[6]);
        fields.deterministic = static_cast<uint8_t>(values[19]);

        auto copy_byte_array = [&](jbyteArray arr, uint8_t flag, std::vector<uint8_t>& buf,
                                   const uint8_t*& out_ptr, uint64_t& out_len) -> bool {
            if (flag) {
                if (arr == nullptr) {
                    out_ptr = nullptr;
                    out_len = 0;
                    return true;
                }
                const jsize len = env->GetArrayLength(arr);
                if (len < 0 || static_cast<uint64_t>(len) > kMaximumTransportInputBytes) {
                    throw_invalid_input(env);
                    return false;
                }
                buf.resize(static_cast<size_t>(len));
                if (len > 0) {
                    env->GetByteArrayRegion(arr, 0, len, reinterpret_cast<jbyte*>(buf.data()));
                    if (env->ExceptionCheck()) return false;
                }
                out_ptr = buf.empty() ? nullptr : buf.data();
                out_len = static_cast<uint64_t>(buf.size());
            } else {
                out_ptr = nullptr;
                out_len = 0;
            }
            return true;
        };

        std::vector<uint8_t> p_source, context_string, seed, input_key_material;
        kmipkit::secure::VectorWiper w1(p_source), w2(context_string), w3(seed), w4(input_key_material);

        if (!copy_byte_array(raw_p_source, fields.p_source_present, p_source, fields.p_source, fields.p_source_length)
                || !copy_byte_array(raw_context_string, fields.context_string_present, context_string, fields.context_string, fields.context_string_length)
                || !copy_byte_array(raw_seed, fields.seed_present, seed, fields.seed, fields.seed_length)
                || !copy_byte_array(raw_input_key_material, fields.input_key_material_present, input_key_material, fields.input_key_material, fields.input_key_material_length)) {
            return static_cast<jlong>(0);
        }

        return return_handle<kmipkit_cryptographic_parameters_t>(env, [&](auto output) {
            return kmipkit_cryptographic_parameters_from_fields_v2(&fields, output);
        });
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_cryptographicParametersReadFieldsV2(
        JNIEnv* env, jclass, jlong raw_parameters, jbooleanArray out_present, jlongArray out_values) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        constexpr jsize kFieldCount = 23;
        if (raw_parameters == 0 || out_present == nullptr || out_values == nullptr
                || env->GetArrayLength(out_present) != kFieldCount
                || env->GetArrayLength(out_values) != kFieldCount) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        kmipkit_cryptographic_parameters_fields_v2_t fields{};
        fields.struct_size = static_cast<uint32_t>(sizeof(fields));
        fields.abi_version = UINT32_C(2);
        const int32_t status = kmipkit_cryptographic_parameters_read_fields_v2(
                from_java_handle<kmipkit_cryptographic_parameters_t>(raw_parameters), &fields);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }

        const std::array<jboolean, kFieldCount> present = {
            static_cast<jboolean>(fields.block_cipher_mode_present),
            static_cast<jboolean>(fields.padding_method_present),
            static_cast<jboolean>(fields.hashing_algorithm_present),
            static_cast<jboolean>(fields.key_role_type_present),
            static_cast<jboolean>(fields.digital_signature_algorithm_present),
            static_cast<jboolean>(fields.cryptographic_algorithm_present),
            static_cast<jboolean>(fields.random_iv_present),
            static_cast<jboolean>(fields.iv_length_present),
            static_cast<jboolean>(fields.tag_length_present),
            static_cast<jboolean>(fields.fixed_field_length_present),
            static_cast<jboolean>(fields.invocation_field_length_present),
            static_cast<jboolean>(fields.counter_length_present),
            static_cast<jboolean>(fields.initial_counter_value_present),
            static_cast<jboolean>(fields.salt_length_present),
            static_cast<jboolean>(fields.mask_generator_present),
            static_cast<jboolean>(fields.mask_generator_hashing_algorithm_present),
            static_cast<jboolean>(fields.p_source_present),
            static_cast<jboolean>(fields.trailer_field_present),
            static_cast<jboolean>(fields.kem_algorithm_present),
            static_cast<jboolean>(fields.deterministic_present),
            static_cast<jboolean>(fields.context_string_present),
            static_cast<jboolean>(fields.seed_present),
            static_cast<jboolean>(fields.input_key_material_present),
        };
        const std::array<jlong, kFieldCount> values = {
            static_cast<jlong>(fields.block_cipher_mode),
            static_cast<jlong>(fields.padding_method),
            static_cast<jlong>(fields.hashing_algorithm),
            static_cast<jlong>(fields.key_role_type),
            static_cast<jlong>(fields.digital_signature_algorithm),
            static_cast<jlong>(fields.cryptographic_algorithm),
            static_cast<jlong>(fields.random_iv),
            static_cast<jlong>(fields.iv_length),
            static_cast<jlong>(fields.tag_length),
            static_cast<jlong>(fields.fixed_field_length),
            static_cast<jlong>(fields.invocation_field_length),
            static_cast<jlong>(fields.counter_length),
            static_cast<jlong>(fields.initial_counter_value),
            static_cast<jlong>(fields.salt_length),
            static_cast<jlong>(fields.mask_generator),
            static_cast<jlong>(fields.mask_generator_hashing_algorithm),
            static_cast<jlong>(0),
            static_cast<jlong>(fields.trailer_field),
            static_cast<jlong>(fields.kem_algorithm),
            static_cast<jlong>(fields.deterministic),
            static_cast<jlong>(0),
            static_cast<jlong>(0),
            static_cast<jlong>(0),
        };

        env->SetBooleanArrayRegion(out_present, 0, kFieldCount, present.data());
        env->SetLongArrayRegion(out_values, 0, kFieldCount, values.data());
        if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);

        jclass byte_array_class = env->FindClass("[B");
        if (byte_array_class == nullptr) return static_cast<jobjectArray>(nullptr);
        jobjectArray result = env->NewObjectArray(4, byte_array_class, nullptr);
        env->DeleteLocalRef(byte_array_class);
        if (result == nullptr) return static_cast<jobjectArray>(nullptr);

        auto set_elem = [&](jsize idx, uint8_t flag, const uint8_t* ptr, uint64_t len) {
            if (flag && ptr != nullptr) {
                jbyteArray arr = env->NewByteArray(static_cast<jsize>(len));
                if (arr != nullptr && len > 0) {
                    env->SetByteArrayRegion(arr, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(ptr));
                }
                env->SetObjectArrayElement(result, idx, arr);
                if (arr != nullptr) env->DeleteLocalRef(arr);
            }
        };
        set_elem(0, fields.p_source_present, fields.p_source, fields.p_source_length);
        set_elem(1, fields.context_string_present, fields.context_string, fields.context_string_length);
        set_elem(2, fields.seed_present, fields.seed, fields.seed_length);
        set_elem(3, fields.input_key_material_present, fields.input_key_material, fields.input_key_material_length);

        return result;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_cryptographicParametersFromFieldsV3(
        JNIEnv* env, jclass, jbooleanArray raw_present, jlongArray raw_values,
        jbyteArray raw_p_source, jbyteArray raw_context_string,
        jbyteArray raw_seed, jbyteArray raw_input_key_material, jbyteArray raw_random) {
    return guarded<jlong>(env, 0, [&] {
        constexpr jsize kFieldCount = 26;
        if (raw_present == nullptr || raw_values == nullptr
                || env->GetArrayLength(raw_present) != kFieldCount
                || env->GetArrayLength(raw_values) != kFieldCount) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::array<jboolean, kFieldCount> present{};
        std::array<jlong, kFieldCount> values{};
        env->GetBooleanArrayRegion(raw_present, 0, kFieldCount, present.data());
        env->GetLongArrayRegion(raw_values, 0, kFieldCount, values.data());
        if (env->ExceptionCheck()) return static_cast<jlong>(0);

        kmipkit_cryptographic_parameters_fields_v3_t fields{};
        fields.struct_size = static_cast<uint32_t>(sizeof(fields));
        fields.abi_version = 3;
        if (!cryptographic_parameter_enumeration(env, present.data(), values.data(), 0,
                    &fields.block_cipher_mode_present, &fields.block_cipher_mode)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 1,
                    &fields.padding_method_present, &fields.padding_method)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 2,
                    &fields.hashing_algorithm_present, &fields.hashing_algorithm)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 3,
                    &fields.key_role_type_present, &fields.key_role_type)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 4,
                    &fields.digital_signature_algorithm_present,
                    &fields.digital_signature_algorithm)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 5,
                    &fields.cryptographic_algorithm_present,
                    &fields.cryptographic_algorithm)
                || !cryptographic_parameter_presence(env, present.data(), 6,
                    &fields.random_iv_present)
                || values[6] < 0 || values[6] > 1
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 7,
                    &fields.iv_length_present, &fields.iv_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 8,
                    &fields.tag_length_present, &fields.tag_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 9,
                    &fields.fixed_field_length_present, &fields.fixed_field_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 10,
                    &fields.invocation_field_length_present,
                    &fields.invocation_field_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 11,
                    &fields.counter_length_present, &fields.counter_length)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 12,
                    &fields.initial_counter_value_present,
                    &fields.initial_counter_value)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 13,
                    &fields.salt_length_present, &fields.salt_length)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 14,
                    &fields.mask_generator_present, &fields.mask_generator)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 15,
                    &fields.mask_generator_hashing_algorithm_present,
                    &fields.mask_generator_hashing_algorithm)
                || !cryptographic_parameter_presence(env, present.data(), 16,
                    &fields.p_source_present)
                || !cryptographic_parameter_integer(env, present.data(), values.data(), 17,
                    &fields.trailer_field_present, &fields.trailer_field)
                || !cryptographic_parameter_enumeration(env, present.data(), values.data(), 18,
                    &fields.kem_algorithm_present, &fields.kem_algorithm)
                || !cryptographic_parameter_presence(env, present.data(), 19,
                    &fields.deterministic_present)
                || values[19] < 0 || values[19] > 1
                || !cryptographic_parameter_presence(env, present.data(), 20,
                    &fields.context_string_present)
                || !cryptographic_parameter_presence(env, present.data(), 21,
                    &fields.seed_present)
                || !cryptographic_parameter_presence(env, present.data(), 22,
                    &fields.input_key_material_present)
                || !cryptographic_parameter_presence(env, present.data(), 23,
                    &fields.internal_present)
                || values[23] < 0 || values[23] > 1
                || !cryptographic_parameter_presence(env, present.data(), 24,
                    &fields.external_mu_present)
                || values[24] < 0 || values[24] > 1
                || !cryptographic_parameter_presence(env, present.data(), 25,
                    &fields.random_present)) {
            if (!env->ExceptionCheck()) throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        fields.random_iv = static_cast<uint8_t>(values[6]);
        fields.deterministic = static_cast<uint8_t>(values[19]);
        fields.internal = static_cast<uint8_t>(values[23]);
        fields.external_mu = static_cast<uint8_t>(values[24]);

        auto copy_byte_array = [&](jbyteArray arr, uint8_t flag, std::vector<uint8_t>& buf,
                                   const uint8_t*& out_ptr, uint64_t& out_len) -> bool {
            if (flag) {
                if (arr == nullptr) {
                    out_ptr = nullptr;
                    out_len = 0;
                    return true;
                }
                const jsize len = env->GetArrayLength(arr);
                if (len < 0 || static_cast<uint64_t>(len) > kMaximumTransportInputBytes) {
                    throw_invalid_input(env);
                    return false;
                }
                buf.resize(static_cast<size_t>(len));
                if (len > 0) {
                    env->GetByteArrayRegion(arr, 0, len, reinterpret_cast<jbyte*>(buf.data()));
                    if (env->ExceptionCheck()) return false;
                }
                out_ptr = buf.empty() ? nullptr : buf.data();
                out_len = static_cast<uint64_t>(buf.size());
            } else {
                out_ptr = nullptr;
                out_len = 0;
            }
            return true;
        };

        std::vector<uint8_t> p_source, context_string, seed, input_key_material, random_bytes;
        kmipkit::secure::VectorWiper w1(p_source), w2(context_string), w3(seed),
                w4(input_key_material), w5(random_bytes);

        if (!copy_byte_array(raw_p_source, fields.p_source_present, p_source, fields.p_source, fields.p_source_length)
                || !copy_byte_array(raw_context_string, fields.context_string_present, context_string, fields.context_string, fields.context_string_length)
                || !copy_byte_array(raw_seed, fields.seed_present, seed, fields.seed, fields.seed_length)
                || !copy_byte_array(raw_input_key_material, fields.input_key_material_present, input_key_material, fields.input_key_material, fields.input_key_material_length)
                || !copy_byte_array(raw_random, fields.random_present, random_bytes, fields.random, fields.random_length)) {
            return static_cast<jlong>(0);
        }

        return return_handle<kmipkit_cryptographic_parameters_t>(env, [&](auto output) {
            return kmipkit_cryptographic_parameters_from_fields_v3(&fields, output);
        });
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_cryptographicParametersReadFieldsV3(
        JNIEnv* env, jclass, jlong raw_parameters, jbooleanArray out_present, jlongArray out_values) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        constexpr jsize kFieldCount = 26;
        if (raw_parameters == 0 || out_present == nullptr || out_values == nullptr
                || env->GetArrayLength(out_present) != kFieldCount
                || env->GetArrayLength(out_values) != kFieldCount) {
            throw_invalid_input(env);
            return static_cast<jobjectArray>(nullptr);
        }
        kmipkit_cryptographic_parameters_fields_v3_t fields{};
        fields.struct_size = static_cast<uint32_t>(sizeof(fields));
        fields.abi_version = UINT32_C(3);
        const int32_t status = kmipkit_cryptographic_parameters_read_fields_v3(
                from_java_handle<kmipkit_cryptographic_parameters_t>(raw_parameters), &fields);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jobjectArray>(nullptr);
        }

        const std::array<jboolean, kFieldCount> present = {
            static_cast<jboolean>(fields.block_cipher_mode_present),
            static_cast<jboolean>(fields.padding_method_present),
            static_cast<jboolean>(fields.hashing_algorithm_present),
            static_cast<jboolean>(fields.key_role_type_present),
            static_cast<jboolean>(fields.digital_signature_algorithm_present),
            static_cast<jboolean>(fields.cryptographic_algorithm_present),
            static_cast<jboolean>(fields.random_iv_present),
            static_cast<jboolean>(fields.iv_length_present),
            static_cast<jboolean>(fields.tag_length_present),
            static_cast<jboolean>(fields.fixed_field_length_present),
            static_cast<jboolean>(fields.invocation_field_length_present),
            static_cast<jboolean>(fields.counter_length_present),
            static_cast<jboolean>(fields.initial_counter_value_present),
            static_cast<jboolean>(fields.salt_length_present),
            static_cast<jboolean>(fields.mask_generator_present),
            static_cast<jboolean>(fields.mask_generator_hashing_algorithm_present),
            static_cast<jboolean>(fields.p_source_present),
            static_cast<jboolean>(fields.trailer_field_present),
            static_cast<jboolean>(fields.kem_algorithm_present),
            static_cast<jboolean>(fields.deterministic_present),
            static_cast<jboolean>(fields.context_string_present),
            static_cast<jboolean>(fields.seed_present),
            static_cast<jboolean>(fields.input_key_material_present),
            static_cast<jboolean>(fields.internal_present),
            static_cast<jboolean>(fields.external_mu_present),
            static_cast<jboolean>(fields.random_present),
        };
        const std::array<jlong, kFieldCount> values = {
            static_cast<jlong>(fields.block_cipher_mode),
            static_cast<jlong>(fields.padding_method),
            static_cast<jlong>(fields.hashing_algorithm),
            static_cast<jlong>(fields.key_role_type),
            static_cast<jlong>(fields.digital_signature_algorithm),
            static_cast<jlong>(fields.cryptographic_algorithm),
            static_cast<jlong>(fields.random_iv),
            static_cast<jlong>(fields.iv_length),
            static_cast<jlong>(fields.tag_length),
            static_cast<jlong>(fields.fixed_field_length),
            static_cast<jlong>(fields.invocation_field_length),
            static_cast<jlong>(fields.counter_length),
            static_cast<jlong>(fields.initial_counter_value),
            static_cast<jlong>(fields.salt_length),
            static_cast<jlong>(fields.mask_generator),
            static_cast<jlong>(fields.mask_generator_hashing_algorithm),
            static_cast<jlong>(0),
            static_cast<jlong>(fields.trailer_field),
            static_cast<jlong>(fields.kem_algorithm),
            static_cast<jlong>(fields.deterministic),
            static_cast<jlong>(0),
            static_cast<jlong>(0),
            static_cast<jlong>(0),
            static_cast<jlong>(fields.internal),
            static_cast<jlong>(fields.external_mu),
            static_cast<jlong>(0),
        };

        env->SetBooleanArrayRegion(out_present, 0, kFieldCount, present.data());
        env->SetLongArrayRegion(out_values, 0, kFieldCount, values.data());
        if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);

        jclass byte_array_class = env->FindClass("[B");
        if (byte_array_class == nullptr) return static_cast<jobjectArray>(nullptr);
        jobjectArray result = env->NewObjectArray(5, byte_array_class, nullptr);
        env->DeleteLocalRef(byte_array_class);
        if (result == nullptr) return static_cast<jobjectArray>(nullptr);

        auto set_elem = [&](jsize idx, uint8_t flag, const uint8_t* ptr, uint64_t len) {
            if (flag && ptr != nullptr) {
                jbyteArray arr = env->NewByteArray(static_cast<jsize>(len));
                if (arr != nullptr && len > 0) {
                    env->SetByteArrayRegion(arr, 0, static_cast<jsize>(len), reinterpret_cast<const jbyte*>(ptr));
                }
                env->SetObjectArrayElement(result, idx, arr);
                if (arr != nullptr) env->DeleteLocalRef(arr);
            }
        };
        set_elem(0, fields.p_source_present, fields.p_source, fields.p_source_length);
        set_elem(1, fields.context_string_present, fields.context_string, fields.context_string_length);
        set_elem(2, fields.seed_present, fields.seed, fields.seed_length);
        set_elem(3, fields.input_key_material_present, fields.input_key_material, fields.input_key_material_length);
        set_elem(4, fields.random_present, fields.random, fields.random_length);

        return result;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_linkNormalizerV2ToV3(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_link_normalizer_v2_to_v3(
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_linkNormalizerV3ToV2(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_item_t>(env, [&](auto output) {
            return kmipkit_link_normalizer_v3_to_v2(
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item), output);
        });
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_versionGateValidateOperation(
        JNIEnv* env, jclass, jint major, jint minor, jlong operation) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        if (operation < 0 || operation > 0xFFFF'FFFFLL) return static_cast<jboolean>(JNI_FALSE);
        const int32_t status = kmipkit_version_gate_validate_operation(
                static_cast<int32_t>(major), static_cast<int32_t>(minor), static_cast<uint32_t>(operation));
        return static_cast<jboolean>(status == 0 ? JNI_TRUE : JNI_FALSE);
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_versionGateValidateTag(
        JNIEnv* env, jclass, jint major, jint minor, jlong tag) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        if (tag < 0 || tag > 0xFFFF'FFFFLL) return static_cast<jboolean>(JNI_FALSE);
        const int32_t status = kmipkit_version_gate_validate_tag(
                static_cast<int32_t>(major), static_cast<int32_t>(minor), static_cast<uint32_t>(tag));
        return static_cast<jboolean>(status == 0 ? JNI_TRUE : JNI_FALSE);
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_versionGateValidateAttributeMutation(
        JNIEnv* env, jclass, jint major, jint minor, jlong attribute_tag) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        if (attribute_tag < 0 || attribute_tag > 0xFFFF'FFFFLL) return static_cast<jboolean>(JNI_FALSE);
        const int32_t status = kmipkit_version_gate_validate_attribute_mutation(
                static_cast<uint32_t>(major), static_cast<uint32_t>(minor), static_cast<uint32_t>(attribute_tag));
        return static_cast<jboolean>(status == 0 ? JNI_TRUE : JNI_FALSE);
    });
}

JNIEXPORT jintArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_versionGateOperationSpan(
        JNIEnv* env, jclass, jlong operation) {
    return guarded<jintArray>(env, nullptr, [&] {
        if (operation < 0 || operation > 0xFFFF'FFFFLL) return static_cast<jintArray>(nullptr);
        uint32_t intro_maj = 0, intro_min = 0, depr_maj = 0, depr_min = 0, rem_maj = 0, rem_min = 0;
        const int32_t status = kmipkit_version_gate_operation_span(
                static_cast<uint32_t>(operation), &intro_maj, &intro_min, &depr_maj, &depr_min, &rem_maj, &rem_min);
        if (status != 0) return static_cast<jintArray>(nullptr);
        jintArray res = env->NewIntArray(6);
        if (res == nullptr) return static_cast<jintArray>(nullptr);
        const jint elements[] = {
            static_cast<jint>(intro_maj), static_cast<jint>(intro_min),
            static_cast<jint>(depr_maj), static_cast<jint>(depr_min),
            static_cast<jint>(rem_maj), static_cast<jint>(rem_min)
        };
        env->SetIntArrayRegion(res, 0, 6, elements);
        return res;
    });
}

JNIEXPORT jintArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_versionGateTagSpan(
        JNIEnv* env, jclass, jlong tag) {
    return guarded<jintArray>(env, nullptr, [&] {
        if (tag < 0 || tag > 0xFFFF'FFFFLL) return static_cast<jintArray>(nullptr);
        uint32_t intro_maj = 0, intro_min = 0, depr_maj = 0, depr_min = 0, rem_maj = 0, rem_min = 0;
        const int32_t status = kmipkit_version_gate_tag_span(
                static_cast<uint32_t>(tag), &intro_maj, &intro_min, &depr_maj, &depr_min, &rem_maj, &rem_min);
        if (status != 0) return static_cast<jintArray>(nullptr);
        jintArray res = env->NewIntArray(6);
        if (res == nullptr) return static_cast<jintArray>(nullptr);
        const jint elements[] = {
            static_cast<jint>(intro_maj), static_cast<jint>(intro_min),
            static_cast<jint>(depr_maj), static_cast<jint>(depr_min),
            static_cast<jint>(rem_maj), static_cast<jint>(rem_min)
        };
        env->SetIntArrayRegion(res, 0, 6, elements);
        return res;
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_nistKeyLifecycleCanOriginate(
        JNIEnv* env, jclass, jlong state_enum) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        uint8_t can_originate = 0;
        if (!check_status(env, [&] {
            return kmipkit_nist_key_lifecycle_can_originate(static_cast<uint32_t>(state_enum), &can_originate);
        })) return static_cast<jboolean>(JNI_FALSE);
        return static_cast<jboolean>(can_originate != 0 ? JNI_TRUE : JNI_FALSE);
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_nistKeyLifecycleCanProcess(
        JNIEnv* env, jclass, jlong state_enum) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        uint8_t can_process = 0;
        if (!check_status(env, [&] {
            return kmipkit_nist_key_lifecycle_can_process(static_cast<uint32_t>(state_enum), &can_process);
        })) return static_cast<jboolean>(JNI_FALSE);
        return static_cast<jboolean>(can_process != 0 ? JNI_TRUE : JNI_FALSE);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_leaseContextCreate(
        JNIEnv* env, jclass, jint uid_kind, jbyteArray uid_text, jlong uid_number,
        jlong obtained_at_unix_secs, jlong lease_time_secs) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> text_buf;
        kmipkit_unique_identifier_v1_t uid{};
        uid.struct_size = static_cast<uint32_t>(sizeof(uid));
        uid.abi_version = 1;
        uid.kind = static_cast<uint32_t>(uid_kind);
        if (kmipkit::jni::unique_identifier_kind_has_text(uid.kind)) {
            if (uid_text == nullptr || !read_bytes(env, uid_text, kMaximumTransportInputBytes, text_buf)) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            uid.text_data = text_buf.data();
            uid.text_length = static_cast<uint64_t>(text_buf.size());
        } else if (uid.kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION) {
            uid.enumeration_value = static_cast<uint32_t>(uid_number);
        } else if (uid.kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_INTEGER) {
            uid.integer_value = static_cast<int32_t>(uid_number);
        }
        return return_handle<kmipkit_lease_context_t>(env, [&](auto output) {
            return kmipkit_lease_context_create(&uid, obtained_at_unix_secs, lease_time_secs, output);
        });
    });
}

JNIEXPORT jobject JNICALL Java_org_kmipkit_NativeExtensionRegistry_leaseContextUniqueIdentifier(
        JNIEnv* env, jclass, jlong raw_context) {
    return guarded<jobject>(env, nullptr, [&] {
        kmipkit_unique_identifier_v1_t uid{};
        uid.struct_size = static_cast<uint32_t>(sizeof(uid));
        uid.abi_version = 1;
        if (!check_status(env, [&] {
            return kmipkit_lease_context_unique_identifier(
                    from_java_handle<kmipkit_lease_context_t>(raw_context), &uid);
        })) return static_cast<jobject>(nullptr);

        jclass uid_class = env->FindClass("org/kmipkit/extensions/UniqueIdentifier");
        if (uid_class == nullptr) return static_cast<jobject>(nullptr);
        jmethodID from_native = env->GetStaticMethodID(
                uid_class, "fromNative", "(J[BJJ)Lorg/kmipkit/extensions/UniqueIdentifier;");
        if (from_native == nullptr) return static_cast<jobject>(nullptr);

        jbyteArray text_arr = nullptr;
        if (uid.text_data != nullptr) {
            text_arr = env->NewByteArray(static_cast<jsize>(uid.text_length));
            if (text_arr != nullptr && uid.text_length > 0) {
                env->SetByteArrayRegion(text_arr, 0, static_cast<jsize>(uid.text_length),
                                        reinterpret_cast<const jbyte*>(uid.text_data));
            }
        }
        jobject res = env->CallStaticObjectMethod(
                uid_class, from_native, static_cast<jlong>(uid.kind), text_arr,
                static_cast<jlong>(uid.enumeration_value), static_cast<jlong>(uid.integer_value));
        if (text_arr != nullptr) env->DeleteLocalRef(text_arr);
        env->DeleteLocalRef(uid_class);
        return res;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_leaseContextExpiresAt(
        JNIEnv* env, jclass, jlong raw_context) {
    return guarded<jlong>(env, 0, [&] {
        int64_t expires_at = 0;
        if (!check_status(env, [&] {
            return kmipkit_lease_context_expires_at(
                    from_java_handle<kmipkit_lease_context_t>(raw_context), &expires_at);
        })) return static_cast<jlong>(0);
        return static_cast<jlong>(expires_at);
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_leaseContextIsExpired(
        JNIEnv* env, jclass, jlong raw_context, jlong current_time_unix_secs) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        uint8_t is_expired = 0;
        if (!check_status(env, [&] {
            return kmipkit_lease_context_is_expired(
                    from_java_handle<kmipkit_lease_context_t>(raw_context), current_time_unix_secs, &is_expired);
        })) return static_cast<jboolean>(JNI_FALSE);
        return static_cast<jboolean>(is_expired != 0 ? JNI_TRUE : JNI_FALSE);
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_leaseContextCheckValid(
        JNIEnv* env, jclass, jlong raw_context, jlong current_time_unix_secs) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] {
            return kmipkit_lease_context_check_valid(
                    from_java_handle<kmipkit_lease_context_t>(raw_context), current_time_unix_secs);
        });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemSetEndpointRole(
        JNIEnv* env, jclass, jlong endpoint_role, jbyteArray vendor_id) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> vendor_buf;
        if (vendor_id != nullptr && !read_bytes(env, vendor_id, kMaximumTransportInputBytes, vendor_buf)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_t>(env, [&](auto output) {
            return kmipkit_client_batch_item_set_endpoint_role(
                    static_cast<uint32_t>(endpoint_role),
                    vendor_buf.empty() ? nullptr : vendor_buf.data(),
                    static_cast<uint64_t>(vendor_buf.size()), output);
        });
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseSetEndpointRole(
        JNIEnv* env, jclass, jlong raw_response) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint8_t present = 0;
        uint32_t role = 0;
        kmipkit_byte_span_v1_t vendor_id{};
        if (!check_status(env, [&] {
            return kmipkit_client_batch_item_response_set_endpoint_role(
                    from_java_handle<kmipkit_client_batch_item_response_t>(raw_response),
                    &present, &role, &vendor_id);
        })) return static_cast<jobjectArray>(nullptr);
        if (present == 0) return static_cast<jobjectArray>(nullptr);

        jclass obj_class = env->FindClass("java/lang/Object");
        if (obj_class == nullptr) return static_cast<jobjectArray>(nullptr);
        jobjectArray res = env->NewObjectArray(2, obj_class, nullptr);
        env->DeleteLocalRef(obj_class);
        if (res == nullptr) return static_cast<jobjectArray>(nullptr);

        jclass long_class = env->FindClass("java/lang/Long");
        jmethodID long_init = env->GetMethodID(long_class, "<init>", "(J)V");
        jobject role_obj = env->NewObject(long_class, long_init, static_cast<jlong>(role));
        env->DeleteLocalRef(long_class);
        env->SetObjectArrayElement(res, 0, role_obj);
        env->DeleteLocalRef(role_obj);

        if (vendor_id.data != nullptr) {
            jbyteArray bytes = env->NewByteArray(static_cast<jsize>(vendor_id.length));
            if (bytes != nullptr && vendor_id.length > 0) {
                env->SetByteArrayRegion(bytes, 0, static_cast<jsize>(vendor_id.length),
                                        reinterpret_cast<const jbyte*>(vendor_id.data));
            }
            env->SetObjectArrayElement(res, 1, bytes);
            if (bytes != nullptr) env->DeleteLocalRef(bytes);
        }
        return res;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientSetEndpointRole(
        JNIEnv* env, jclass, jlong raw_client, jlong endpoint_role, jbyteArray vendor_id, jlongArray raw_limits) {
    return guarded<jlong>(env, 0, [&] {
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        std::vector<uint8_t> vendor_buf;
        if (vendor_id != nullptr && !read_bytes(env, vendor_id, kMaximumTransportInputBytes, vendor_buf)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_response_t>(env, [&](auto output) {
            return kmipkit_client_set_endpoint_role(
                    from_java_handle<kmipkit_client_t>(raw_client),
                    static_cast<uint32_t>(endpoint_role),
                    vendor_buf.empty() ? nullptr : vendor_buf.data(),
                    static_cast<uint64_t>(vendor_buf.size()),
                    limits.get(), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientSetEndpointRoleWithOptions(
        JNIEnv* env, jclass, jlong raw_client, jlong endpoint_role, jbyteArray vendor_id,
        jlongArray raw_limits, jlongArray raw_timeouts) {
    return guarded<jlong>(env, 0, [&] {
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_request_options_v1_t options{};
        if (!read_request_options(env, raw_timeouts, options)) return static_cast<jlong>(0);
        std::vector<uint8_t> vendor_buf;
        if (vendor_id != nullptr && !read_bytes(env, vendor_id, kMaximumTransportInputBytes, vendor_buf)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_batch_item_response_t>(env, [&](auto output) {
            return kmipkit_client_set_endpoint_role_with_options_v1(
                    from_java_handle<kmipkit_client_t>(raw_client),
                    static_cast<uint32_t>(endpoint_role),
                    vendor_buf.empty() ? nullptr : vendor_buf.data(),
                    static_cast<uint64_t>(vendor_buf.size()),
                    limits.get(), &options, output);
        });
    });
}

static bool populate_listener_config(
        JNIEnv* env,
        jstring bind_host, jint bind_port, jint flags,
        jobjectArray server_certs, jint server_certs_encoding,
        jbyteArray server_private_key, jint server_private_key_encoding,
        jobjectArray trust_certs, jint trust_certs_encoding,
        jlong read_timeout_ms, jlong write_timeout_ms, jlong max_request_bytes,
        std::vector<uint8_t>& host_buf,
        std::vector<OwnedTransportInput>& cert_inputs,
        OwnedTransportInput& key_input,
        std::vector<OwnedTransportInput>& trust_inputs,
        std::vector<kmipkit_transport_input_v1_t>& cert_views,
        std::vector<kmipkit_transport_input_v1_t>& trust_views,
        kmipkit_listener_transport_config_v1_t& config) {

    if (read_timeout_ms < 0 || write_timeout_ms < 0 || max_request_bytes <= 0) {
        throw_invalid_input(env);
        return false;
    }

    if (!optional_java_string(env, bind_host, host_buf)) return false;

    TransportBridgeByteBudget budget;

    if (server_certs != nullptr) {
        jsize count = env->GetArrayLength(server_certs);
        for (jsize i = 0; i < count; ++i) {
            auto arr = static_cast<jbyteArray>(env->GetObjectArrayElement(server_certs, i));
            if (arr == nullptr) continue;
            OwnedTransportInput item{1, static_cast<uint32_t>(server_certs_encoding), {}};
            const bool ok = read_transport_material_bytes(env, arr, budget, item.bytes);
            env->DeleteLocalRef(arr);
            if (!ok) return false;
            cert_inputs.push_back(std::move(item));
        }
    }
    cert_views = transport_input_views(cert_inputs);

    key_input.source = 1;
    key_input.encoding = static_cast<uint32_t>(server_private_key_encoding);
    if (server_private_key != nullptr) {
        if (!read_transport_material_bytes(env, server_private_key, budget, key_input.bytes)) return false;
    }

    if (trust_certs != nullptr) {
        jsize count = env->GetArrayLength(trust_certs);
        for (jsize i = 0; i < count; ++i) {
            auto arr = static_cast<jbyteArray>(env->GetObjectArrayElement(trust_certs, i));
            if (arr == nullptr) continue;
            OwnedTransportInput item{1, static_cast<uint32_t>(trust_certs_encoding), {}};
            const bool ok = read_transport_material_bytes(env, arr, budget, item.bytes);
            env->DeleteLocalRef(arr);
            if (!ok) return false;
            trust_inputs.push_back(std::move(item));
        }
    }
    trust_views = transport_input_views(trust_inputs);

    config.struct_size = static_cast<uint32_t>(sizeof(config));
    config.abi_version = 1;
    config.flags = static_cast<uint32_t>(flags);
    config.bind_port = static_cast<uint16_t>(bind_port);
    config.reserved = 0;
    config.bind_host = {host_buf.empty() ? nullptr : host_buf.data(), static_cast<uint64_t>(host_buf.size())};
    config.server_certificates = cert_views.empty() ? nullptr : cert_views.data();
    config.server_certificate_count = static_cast<uint64_t>(cert_views.size());
    config.server_private_key = {key_input.source, key_input.encoding,
                                {key_input.bytes.empty() ? nullptr : key_input.bytes.data(),
                                 static_cast<uint64_t>(key_input.bytes.size())}};
    config.trust_certificates = trust_views.empty() ? nullptr : trust_views.data();
    config.trust_certificate_count = static_cast<uint64_t>(trust_views.size());
    config.read_timeout = {1, 0, static_cast<uint64_t>(read_timeout_ms / 1000), static_cast<uint32_t>((read_timeout_ms % 1000) * 1000000), 0};
    config.write_timeout = {1, 0, static_cast<uint64_t>(write_timeout_ms / 1000), static_cast<uint32_t>((write_timeout_ms % 1000) * 1000000), 0};
    config.max_request_bytes = static_cast<uint64_t>(max_request_bytes);

    return true;
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientListenerBindRawTls(
        JNIEnv* env, jclass,
        jstring bind_host, jint bind_port, jint flags,
        jobjectArray server_certs, jint server_certs_encoding,
        jbyteArray server_private_key, jint server_private_key_encoding,
        jobjectArray trust_certs, jint trust_certs_encoding,
        jlong read_timeout_ms, jlong write_timeout_ms, jlong max_request_bytes) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> host_buf;
        std::vector<OwnedTransportInput> cert_inputs, trust_inputs;
        OwnedTransportInput key_input{1, 1, {}};
        kmipkit::secure::VectorWiper private_key_wiper(key_input.bytes);
        std::vector<kmipkit_transport_input_v1_t> cert_views, trust_views;
        kmipkit_listener_transport_config_v1_t config{};

        if (!populate_listener_config(env, bind_host, bind_port, flags,
                server_certs, server_certs_encoding,
                server_private_key, server_private_key_encoding,
                trust_certs, trust_certs_encoding,
                read_timeout_ms, write_timeout_ms, max_request_bytes,
                host_buf, cert_inputs, key_input, trust_inputs,
                cert_views, trust_views, config)) {
            return static_cast<jlong>(0);
        }

        return return_handle<kmipkit_client_listener_t>(env, [&](auto output) {
            return kmipkit_client_listener_bind_raw_tls(&config, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientListenerBindHttps(
        JNIEnv* env, jclass,
        jstring bind_host, jint bind_port, jint flags,
        jobjectArray server_certs, jint server_certs_encoding,
        jbyteArray server_private_key, jint server_private_key_encoding,
        jobjectArray trust_certs, jint trust_certs_encoding,
        jlong read_timeout_ms, jlong write_timeout_ms, jlong max_request_bytes) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> host_buf;
        std::vector<OwnedTransportInput> cert_inputs, trust_inputs;
        OwnedTransportInput key_input{1, 1, {}};
        kmipkit::secure::VectorWiper private_key_wiper(key_input.bytes);
        std::vector<kmipkit_transport_input_v1_t> cert_views, trust_views;
        kmipkit_listener_transport_config_v1_t config{};

        if (!populate_listener_config(env, bind_host, bind_port, flags,
                server_certs, server_certs_encoding,
                server_private_key, server_private_key_encoding,
                trust_certs, trust_certs_encoding,
                read_timeout_ms, write_timeout_ms, max_request_bytes,
                host_buf, cert_inputs, key_input, trust_inputs,
                cert_views, trust_views, config)) {
            return static_cast<jlong>(0);
        }

        return return_handle<kmipkit_client_listener_t>(env, [&](auto output) {
            return kmipkit_client_listener_bind_https(&config, output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientListenerBindWithOptions(
        JNIEnv* env, jclass, jboolean https,
        jstring bind_host, jint bind_port, jint flags,
        jobjectArray server_certs, jint server_certs_encoding,
        jbyteArray server_private_key, jint server_private_key_encoding,
        jobjectArray trust_certs, jint trust_certs_encoding,
        jlong read_timeout_ms, jlong write_timeout_ms, jlong max_request_bytes,
        jstring target_path, jobjectArray revocation_lists, jint revocation_lists_encoding,
        jint wire_encoding) {
    return guarded<jlong>(env, 0, [&] {
        std::vector<uint8_t> host_buf, path;
        std::vector<OwnedTransportInput> cert_inputs, trust_inputs, revocation_inputs;
        OwnedTransportInput key_input{1, 1, {}};
        kmipkit::secure::VectorWiper private_key_wiper(key_input.bytes);
        std::vector<kmipkit_transport_input_v1_t> cert_views, trust_views;
        kmipkit_listener_transport_config_v1_t config{};
        if (!populate_listener_config(env, bind_host, bind_port, flags,
                server_certs, server_certs_encoding, server_private_key, server_private_key_encoding,
                trust_certs, trust_certs_encoding, read_timeout_ms, write_timeout_ms, max_request_bytes,
                host_buf, cert_inputs, key_input, trust_inputs, cert_views, trust_views, config)
                || !optional_java_string(env, target_path, path)) {
            return static_cast<jlong>(0);
        }

        TransportBridgeByteBudget budget;
        if (revocation_lists != nullptr) {
            const jsize count = env->GetArrayLength(revocation_lists);
            for (jsize i = 0; i < count; ++i) {
                auto arr = static_cast<jbyteArray>(env->GetObjectArrayElement(revocation_lists, i));
                OwnedTransportInput item{1, static_cast<uint32_t>(revocation_lists_encoding), {}};
                const bool ok = read_transport_material_bytes(env, arr, budget, item.bytes);
                env->DeleteLocalRef(arr);
                if (!ok) return static_cast<jlong>(0);
                revocation_inputs.push_back(std::move(item));
            }
        }
        const auto views = transport_input_views(revocation_inputs);
        kmipkit_listener_options_v1_t options{};
        options.struct_size = sizeof(options);
        options.abi_version = 1;
        options.target_path = {path.empty() ? nullptr : path.data(), static_cast<uint64_t>(path.size())};
        options.revocation_lists = views.empty() ? nullptr : views.data();
        options.revocation_list_count = views.size();
        options.wire_encoding = static_cast<uint32_t>(wire_encoding);
        return return_handle<kmipkit_client_listener_t>(env, [&](auto output) {
            return https == JNI_TRUE
                ? kmipkit_client_listener_bind_https_with_options_v1(&config, &options, output)
                : kmipkit_client_listener_bind_raw_tls_with_options_v1(&config, &options, output);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientListenerSetExtensionRegistry(
        JNIEnv* env, jclass, jlong listener, jlong registry) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] {
            return kmipkit_client_listener_set_extension_registry_v1(
                    from_java_handle<kmipkit_client_listener_t>(listener),
                    from_java_handle<kmipkit_client_extension_registry_t>(registry));
        });
        return 0;
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientListenerGetPort(
        JNIEnv* env, jclass, jlong raw_listener) {
    return guarded<jint>(env, 0, [&] {
        uint16_t port = 0;
        if (!check_status(env, [&] {
            return kmipkit_client_listener_get_port(
                    from_java_handle<kmipkit_client_listener_t>(raw_listener), &port);
        })) return static_cast<jint>(0);
        return static_cast<jint>(port);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientListenerAccept(
        JNIEnv* env, jclass, jlong raw_listener, jlong timeout_ms) {
    return guarded<jlong>(env, 0, [&] {
        if (timeout_ms < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_client_listener_connection_t>(env, [&](auto output) {
            return kmipkit_client_listener_accept(
                    from_java_handle<kmipkit_client_listener_t>(raw_listener),
                    static_cast<uint64_t>(timeout_ms), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientListenerConnectionRecvBatch(
        JNIEnv* env, jclass, jlong raw_conn, jlongArray raw_limits, jlong timeout_ms) {
    return guarded<jlong>(env, 0, [&] {
        if (timeout_ms < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        return return_handle<kmipkit_incoming_server_batch_t>(env, [&](auto output) {
            return kmipkit_client_listener_connection_recv_batch(
                    from_java_handle<kmipkit_client_listener_connection_t>(raw_conn),
                    limits.get(), static_cast<uint64_t>(timeout_ms), output);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientListenerConnectionSendResponse(
        JNIEnv* env, jclass, jlong raw_conn, jlong raw_response, jlong timeout_ms) {
    guarded<int>(env, 0, [&] {
        if (timeout_ms < 0) {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] {
            return kmipkit_client_listener_connection_send_response(
                    from_java_handle<kmipkit_client_listener_connection_t>(raw_conn),
                    from_java_handle<kmipkit_response_message_t>(raw_response),
                    static_cast<uint64_t>(timeout_ms));
        });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientListenerConnectionIntoRoleReversed(
        JNIEnv* env, jclass, jlong raw_conn) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_role_reversed_session_t>(env, [&](auto output) {
            return kmipkit_client_listener_connection_into_role_reversed(
                    from_java_handle<kmipkit_client_listener_connection_t>(raw_conn), output);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientListenerConnectionClose(
        JNIEnv* env, jclass, jlong raw_conn) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] {
            return kmipkit_client_listener_connection_close(
                    from_java_handle<kmipkit_client_listener_connection_t>(raw_conn));
        });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientReverseEndpointRole(
        JNIEnv* env, jclass, jlong raw_client, jlongArray raw_limits, jlongArray raw_timeouts) {
    return guarded<jlong>(env, 0, [&] {
        auto* client = from_java_handle<kmipkit_client_t>(raw_client);
        struct ReleaseClient {
            kmipkit_client_t*& client;
            ~ReleaseClient() { if (client != nullptr) kmipkit_client_release(client); }
        } release_client{client};
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        kmipkit_request_options_v1_t options{};
        if (raw_timeouts != nullptr && !read_request_options(env, raw_timeouts, options)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_role_reversed_session_t>(env, [&](auto output) {
            return kmipkit_client_reverse_endpoint_role_v1(&client, limits.get(),
                    raw_timeouts == nullptr ? nullptr : &options, output);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_roleReversedSessionSetHashedPassword(
        JNIEnv* env, jclass, jlong raw_session, jbyteArray raw_username, jlong algorithm,
        jbyteArray raw_s1, jbyteArray raw_s2, jboolean required) {
    guarded<int>(env, 0, [&] {
        if (algorithm < 0 || algorithm > UINT32_MAX) {
            throw_invalid_input(env);
            return 0;
        }
        std::vector<uint8_t> username, s1, s2;
        kmipkit::secure::VectorWiper wipe_username(username), wipe_s1(s1), wipe_s2(s2);
        if (!read_bytes(env, raw_username, 4096, username) ||
                !read_bytes(env, raw_s1, 64, s1) || !read_bytes(env, raw_s2, 64, s2)) return 0;
        check_status(env, [&] { return kmipkit_role_reversed_session_set_hashed_password_v1(
                from_java_handle<kmipkit_role_reversed_session_t>(raw_session),
                username.data(), username.size(), static_cast<uint32_t>(algorithm),
                s1.data(), s1.size(), s2.data(), s2.size(), required != JNI_FALSE); });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_roleReversedSessionResumeClient(
        JNIEnv* env, jclass, jlong raw_session, jlongArray raw_limits, jlong timeout_ms) {
    return guarded<jlong>(env, 0, [&] {
        if (timeout_ms < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        return return_handle<kmipkit_client_t>(env, [&](auto output) {
            return kmipkit_role_reversed_session_resume_client_v1(
                    from_java_handle<kmipkit_role_reversed_session_t>(raw_session),
                    limits.get(), static_cast<uint64_t>(timeout_ms), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_roleReversedSessionRecvBatch(
        JNIEnv* env, jclass, jlong raw_session, jlongArray raw_limits, jlong timeout_ms) {
    return guarded<jlong>(env, 0, [&] {
        if (timeout_ms < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        return return_handle<kmipkit_incoming_server_batch_t>(env, [&](auto output) {
            return kmipkit_role_reversed_session_recv_batch(
                    from_java_handle<kmipkit_role_reversed_session_t>(raw_session),
                    limits.get(), static_cast<uint64_t>(timeout_ms), output);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_roleReversedSessionSendResponse(
        JNIEnv* env, jclass, jlong raw_session, jlong raw_response, jlong timeout_ms) {
    guarded<int>(env, 0, [&] {
        if (timeout_ms < 0) {
            throw_invalid_input(env);
            return 0;
        }
        check_status(env, [&] {
            return kmipkit_role_reversed_session_send_response(
                    from_java_handle<kmipkit_role_reversed_session_t>(raw_session),
                    from_java_handle<kmipkit_response_message_t>(raw_response),
                    static_cast<uint64_t>(timeout_ms));
        });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_roleReversedSessionClose(
        JNIEnv* env, jclass, jlong raw_session) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] {
            return kmipkit_role_reversed_session_close(
                    from_java_handle<kmipkit_role_reversed_session_t>(raw_session));
        });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchDecodeWithRegistry(
        JNIEnv* env, jclass, jbyteArray data, jint encoding, jlongArray raw_limits, jlong registry) {
    return guarded<jlong>(env, 0, [&] {
        CodecLimits limits;
        if (!limits.initialize(env, raw_limits)) return static_cast<jlong>(0);
        std::vector<uint8_t> bytes;
        if (!read_bytes(env, data, limits.max_message_bytes(), bytes)) return static_cast<jlong>(0);
        return return_handle<kmipkit_incoming_server_batch_t>(env, [&](auto output) {
            return kmipkit_incoming_server_batch_decode_with_registry_v1(
                    bytes.data(), static_cast<uint64_t>(bytes.size()),
                    static_cast<uint32_t>(encoding), limits.get(),
                    from_java_handle<kmipkit_client_extension_registry_t>(registry), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchDecode(
        JNIEnv* env, jclass type, jbyteArray data, jint encoding, jlongArray raw_limits) {
    return Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchDecodeWithRegistry(
            env, type, data, encoding, raw_limits, 0);
}

JNIEXPORT jintArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchProtocolVersion(
        JNIEnv* env, jclass, jlong raw_batch) {
    return guarded<jintArray>(env, nullptr, [&] {
        uint32_t major = 0, minor = 0;
        if (!check_status(env, [&] {
            return kmipkit_incoming_server_batch_protocol_version(
                    from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch), &major, &minor);
        })) return static_cast<jintArray>(nullptr);
        jintArray res = env->NewIntArray(2);
        if (res == nullptr) return static_cast<jintArray>(nullptr);
        const jint elements[] = {static_cast<jint>(major), static_cast<jint>(minor)};
        env->SetIntArrayRegion(res, 0, 2, elements);
        return res;
    });
}

JNIEXPORT jint JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchItemCount(
        JNIEnv* env, jclass, jlong raw_batch) {
    return guarded<jint>(env, 0, [&] {
        uint32_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_incoming_server_batch_item_count(
                    from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch), &count);
        })) return static_cast<jint>(0);
        return static_cast<jint>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchItemOperation(
        JNIEnv* env, jclass, jlong raw_batch, jint index) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t op = 0;
        if (!check_status(env, [&] {
            return kmipkit_incoming_server_batch_item_operation(
                    from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch),
                    static_cast<uint32_t>(index), &op);
        })) return static_cast<jlong>(0);
        return static_cast<jlong>(op);
    });
}

extern "C++" {
template <typename Read>
static jbyteArray read_s2c_bytes(JNIEnv* env, Read read) {
    uint64_t length = 0;
    if (!check_status(env, [&] { return read(nullptr, 0, &length); })) return nullptr;
    if (length > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
        throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
        return nullptr;
    }
    std::vector<uint8_t> buffer(static_cast<size_t>(length));
    if (length != 0 && !check_status(env, [&] {
        return read(buffer.data(), buffer.size(), &length);
    })) return nullptr;
    jbyteArray result = env->NewByteArray(static_cast<jsize>(length));
    if (result != nullptr && length != 0) {
        env->SetByteArrayRegion(result, 0, static_cast<jsize>(length),
                                reinterpret_cast<const jbyte*>(buffer.data()));
    }
    return result;
}

}

JNIEXPORT jbyteArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchItemUniqueBatchItemId(
        JNIEnv* env, jclass, jlong raw_batch, jint index) {
    return guarded<jbyteArray>(env, nullptr, [&] {
        return read_s2c_bytes(env, [&](uint8_t* out, uint64_t capacity, uint64_t* length) {
            return kmipkit_incoming_server_batch_item_unique_batch_item_id(
                    from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch),
                    static_cast<uint32_t>(index), out, capacity, length);
        });
    });
}

JNIEXPORT jintArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchItemDiscoverVersions(
        JNIEnv* env, jclass, jlong raw_batch, jint index) {
    return guarded<jintArray>(env, nullptr, [&] {
        auto* batch = from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch);
        uint32_t count = 0;
        auto read = [&](uint32_t* output, uint32_t capacity) {
            return kmipkit_incoming_server_batch_item_discover_versions(
                    batch, static_cast<uint32_t>(index), output, capacity, &count);
        };
        if (!check_status(env, [&] { return read(nullptr, 0); })) return static_cast<jintArray>(nullptr);
        if (count > static_cast<uint32_t>(std::numeric_limits<jsize>::max() / 2)) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jintArray>(nullptr);
        }
        std::vector<uint32_t> versions(count);
        if (count != 0 && !check_status(env, [&] { return read(versions.data(), count); })) {
            return static_cast<jintArray>(nullptr);
        }
        jintArray res = env->NewIntArray(static_cast<jsize>(count * 2));
        if (res == nullptr) return static_cast<jintArray>(nullptr);
        std::vector<jint> elements(count * 2);
        for (uint32_t i = 0; i < count; ++i) {
            elements[i * 2] = static_cast<jint>(versions[i] >> 16);
            elements[i * 2 + 1] = static_cast<jint>(versions[i] & 0xffff);
        }
        env->SetIntArrayRegion(res, 0, static_cast<jsize>(count * 2), elements.data());
        return res;
    });
}

JNIEXPORT jbyteArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchItemNotify(
        JNIEnv* env, jclass, jlong raw_batch, jint index) {
    return guarded<jbyteArray>(env, nullptr, [&] {
        return read_s2c_bytes(env, [&](uint8_t* out, uint64_t capacity, uint64_t* length) {
            return kmipkit_incoming_server_batch_item_notify(
                    from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch),
                    static_cast<uint32_t>(index), out, capacity, length);
        });
    });
}

static jbyteArray safe_new_byte_array(JNIEnv* env, const uint8_t* data, uint64_t length, bool* ok) {
    *ok = false;
    if (length > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
        return nullptr;
    }
    jbyteArray arr = env->NewByteArray(static_cast<jsize>(length));
    if (arr == nullptr) {
        return nullptr;
    }
    if (length > 0 && data != nullptr) {
        env->SetByteArrayRegion(
                arr, 0, static_cast<jsize>(length), reinterpret_cast<const jbyte*>(data));
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(arr);
            return nullptr;
        }
    }
    *ok = true;
    return arr;
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchItemNotifyV2(
        JNIEnv* env, jclass, jlong raw_batch, jint index) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        auto* batch = from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch);
        kmipkit_unique_identifier_v1_t uid{};
        uid.struct_size = static_cast<uint32_t>(sizeof(uid));
        uid.abi_version = 1;
        kmipkit_ttlv_structure_t* attrs = nullptr;
        kmipkit_ttlv_structure_t* deleted = nullptr;
        const int32_t status = kmipkit_incoming_server_batch_item_notify_v2(
                batch, static_cast<uint32_t>(index), &uid, &attrs, &deleted);
        std::unique_ptr<kmipkit_ttlv_structure_t, decltype(&kmipkit_ttlv_structure_release)>
                attrs_guard(attrs, &kmipkit_ttlv_structure_release);
        std::unique_ptr<kmipkit_ttlv_structure_t, decltype(&kmipkit_ttlv_structure_release)>
                deleted_guard(deleted, &kmipkit_ttlv_structure_release);
        if (!check_status(env, [&] { return status; })) return static_cast<jobjectArray>(nullptr);

        jclass obj_class = env->FindClass("java/lang/Object");
        if (obj_class == nullptr) return static_cast<jobjectArray>(nullptr);
        jobjectArray res = env->NewObjectArray(5, obj_class, nullptr);
        env->DeleteLocalRef(obj_class);
        if (res == nullptr) return static_cast<jobjectArray>(nullptr);

        jclass int_class = env->FindClass("java/lang/Integer");
        jmethodID int_init = env->GetMethodID(int_class, "<init>", "(I)V");
        jobject kind_obj = env->NewObject(int_class, int_init, static_cast<jint>(uid.kind));
        env->SetObjectArrayElement(res, 0, kind_obj);
        env->DeleteLocalRef(kind_obj);
        env->DeleteLocalRef(int_class);

        if (uid.text_data != nullptr && uid.text_length > 0) {
            bool ok = false;
            jbyteArray text_arr = safe_new_byte_array(
                    env, reinterpret_cast<const uint8_t*>(uid.text_data), uid.text_length, &ok);
            if (!ok) {
                env->DeleteLocalRef(res);
                return static_cast<jobjectArray>(nullptr);
            }
            env->SetObjectArrayElement(res, 1, text_arr);
            env->DeleteLocalRef(text_arr);
        } else {
            bool ok = false;
            jbyteArray empty_arr = safe_new_byte_array(env, nullptr, 0, &ok);
            if (!ok) {
                env->DeleteLocalRef(res);
                return static_cast<jobjectArray>(nullptr);
            }
            env->SetObjectArrayElement(res, 1, empty_arr);
            env->DeleteLocalRef(empty_arr);
        }

        jlong num_val = uid.kind == 2
                ? static_cast<jlong>(uid.enumeration_value)
                : static_cast<jlong>(uid.integer_value);
        jclass long_class = env->FindClass("java/lang/Long");
        jmethodID long_init = env->GetMethodID(long_class, "<init>", "(J)V");
        jobject num_obj = env->NewObject(long_class, long_init, num_val);
        env->SetObjectArrayElement(res, 2, num_obj);
        env->DeleteLocalRef(num_obj);

        jobject attr_handle = env->NewObject(long_class, long_init, to_java_handle(attrs));
        env->SetObjectArrayElement(res, 3, attr_handle);
        env->DeleteLocalRef(attr_handle);

        jobject deleted_handle = env->NewObject(long_class, long_init, to_java_handle(deleted));
        env->SetObjectArrayElement(res, 4, deleted_handle);
        env->DeleteLocalRef(deleted_handle);
        env->DeleteLocalRef(long_class);

        if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        attrs_guard.release();
        deleted_guard.release();
        return res;
    });
}

static jobject build_java_unique_identifier(
        JNIEnv* env, const kmipkit_unique_identifier_v1_t* uid, bool* ok) {
    *ok = true;
    if (uid == nullptr || uid->kind == 0) {
        return nullptr;
    }
    jclass uid_class = env->FindClass("org/kmipkit/extensions/UniqueIdentifier");
    if (uid_class == nullptr) {
        *ok = false;
        return nullptr;
    }
    jmethodID from_native = env->GetStaticMethodID(
            uid_class, "fromNative", "(J[BJJ)Lorg/kmipkit/extensions/UniqueIdentifier;");
    if (from_native == nullptr) {
        env->DeleteLocalRef(uid_class);
        *ok = false;
        return nullptr;
    }
    jbyteArray text_arr = nullptr;
    if (uid->text_data != nullptr) {
        bool arr_ok = false;
        text_arr = safe_new_byte_array(
                env, reinterpret_cast<const uint8_t*>(uid->text_data),
                uid->text_length, &arr_ok);
        if (!arr_ok) {
            env->DeleteLocalRef(uid_class);
            *ok = false;
            return nullptr;
        }
    }
    jobject uid_obj = env->CallStaticObjectMethod(
            uid_class, from_native,
            static_cast<jlong>(uid->kind),
            text_arr,
            static_cast<jlong>(uid->enumeration_value),
            static_cast<jlong>(uid->integer_value));
    if (text_arr != nullptr) env->DeleteLocalRef(text_arr);
    env->DeleteLocalRef(uid_class);
    if (env->ExceptionCheck()) {
        *ok = false;
        return nullptr;
    }
    return uid_obj;
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchItemPutV2(
        JNIEnv* env, jclass, jlong raw_batch, jint index) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        uint32_t put_fn = 0;
        auto* batch = from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch);
        uint64_t uid_len = 0, rep_uid_len = 0;
        if (!check_status(env, [&] {
            return kmipkit_incoming_server_batch_item_put_v2(
                    batch, static_cast<uint32_t>(index), nullptr,
                    nullptr, 0, &uid_len, nullptr, 0, &rep_uid_len, nullptr, nullptr);
        })) return static_cast<jobjectArray>(nullptr);
        if (std::max(uid_len, rep_uid_len) > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jobjectArray>(nullptr);
        }
        std::vector<uint8_t> uid(static_cast<size_t>(uid_len)), rep_uid(static_cast<size_t>(rep_uid_len));
        kmipkit::secure::VectorWiper uid_wiper(uid);
        kmipkit::secure::VectorWiper rep_uid_wiper(rep_uid);
        kmipkit_ttlv_item_t* obj_item = nullptr;
        kmipkit_ttlv_structure_t* attrs = nullptr;
        uint32_t rep_uid_type = 0;
        uint32_t uid_type = 0;

        const int32_t status = kmipkit_incoming_server_batch_item_put_v2(
                batch, static_cast<uint32_t>(index), &put_fn,
                uid.data(), uid.size(), &uid_len,
                rep_uid.data(), rep_uid.size(), &rep_uid_len, &obj_item, &attrs);
        std::unique_ptr<kmipkit_ttlv_item_t, decltype(&kmipkit_ttlv_item_release)>
                item_guard(obj_item, &kmipkit_ttlv_item_release);
        std::unique_ptr<kmipkit_ttlv_structure_t, decltype(&kmipkit_ttlv_structure_release)>
                attrs_guard(attrs, &kmipkit_ttlv_structure_release);
        if (!check_status(env, [&] { return status; })) return static_cast<jobjectArray>(nullptr);
        if (!check_status(env, [&] {
            return kmipkit_incoming_server_batch_item_put_replaced_identifier_type_v1(
                    batch, static_cast<uint32_t>(index), &rep_uid_type);
        })) return static_cast<jobjectArray>(nullptr);
        if (!check_status(env, [&] {
            return kmipkit_incoming_server_batch_item_put_identifier_type_v1(
                    batch, static_cast<uint32_t>(index), &uid_type);
        })) return static_cast<jobjectArray>(nullptr);

        kmipkit_unique_identifier_v1_t uid_v1{};
        kmipkit_unique_identifier_v1_t rep_uid_v1{};
        uid_v1.struct_size = static_cast<uint32_t>(sizeof(uid_v1));
        uid_v1.abi_version = 1;
        rep_uid_v1.struct_size = static_cast<uint32_t>(sizeof(rep_uid_v1));
        rep_uid_v1.abi_version = 1;
        uint8_t rep_present = 0;
        if (!check_status(env, [&] {
            return kmipkit_incoming_server_batch_item_put_uids_v1(
                    batch, static_cast<uint32_t>(index),
                    &uid_v1, &rep_present, &rep_uid_v1);
        })) return static_cast<jobjectArray>(nullptr);

        jclass obj_class = env->FindClass("java/lang/Object");
        if (obj_class == nullptr) return static_cast<jobjectArray>(nullptr);
        jobjectArray res = env->NewObjectArray(9, obj_class, nullptr);
        env->DeleteLocalRef(obj_class);
        if (res == nullptr) return static_cast<jobjectArray>(nullptr);

        jclass long_class = env->FindClass("java/lang/Long");
        jmethodID long_init = env->GetMethodID(long_class, "<init>", "(J)V");
        jobject fn_obj = env->NewObject(long_class, long_init, static_cast<jlong>(put_fn));
        env->SetObjectArrayElement(res, 0, fn_obj);
        env->DeleteLocalRef(fn_obj);

        if (uid_len > 0) {
            bool ok = false;
            jbyteArray uid_arr = safe_new_byte_array(env, uid.data(), uid_len, &ok);
            if (!ok) {
                env->DeleteLocalRef(long_class);
                env->DeleteLocalRef(res);
                return static_cast<jobjectArray>(nullptr);
            }
            env->SetObjectArrayElement(res, 1, uid_arr);
            env->DeleteLocalRef(uid_arr);
        }
        if (rep_uid_len > 0) {
            bool ok = false;
            jbyteArray rep_arr = safe_new_byte_array(env, rep_uid.data(), rep_uid_len, &ok);
            if (!ok) {
                env->DeleteLocalRef(long_class);
                env->DeleteLocalRef(res);
                return static_cast<jobjectArray>(nullptr);
            }
            env->SetObjectArrayElement(res, 2, rep_arr);
            env->DeleteLocalRef(rep_arr);
        }
        jobject item_handle = env->NewObject(long_class, long_init, to_java_handle(obj_item));
        env->SetObjectArrayElement(res, 3, item_handle);
        env->DeleteLocalRef(item_handle);

        jobject struct_handle = env->NewObject(long_class, long_init, to_java_handle(attrs));
        env->SetObjectArrayElement(res, 4, struct_handle);
        env->DeleteLocalRef(struct_handle);

        jobject type_obj = env->NewObject(long_class, long_init, static_cast<jlong>(rep_uid_type));
        env->SetObjectArrayElement(res, 5, type_obj);
        env->DeleteLocalRef(type_obj);

        jobject uid_type_obj = env->NewObject(long_class, long_init, static_cast<jlong>(uid_type));
        env->SetObjectArrayElement(res, 6, uid_type_obj);
        env->DeleteLocalRef(uid_type_obj);
        env->DeleteLocalRef(long_class);

        bool uid_obj_ok = false;
        jobject uid_value_obj = build_java_unique_identifier(env, &uid_v1, &uid_obj_ok);
        if (!uid_obj_ok) {
            env->DeleteLocalRef(res);
            return static_cast<jobjectArray>(nullptr);
        }
        if (uid_value_obj != nullptr) {
            env->SetObjectArrayElement(res, 7, uid_value_obj);
            env->DeleteLocalRef(uid_value_obj);
        }

        bool rep_uid_obj_ok = true;
        jobject rep_uid_value_obj = rep_present != 0
                ? build_java_unique_identifier(env, &rep_uid_v1, &rep_uid_obj_ok)
                : nullptr;
        if (!rep_uid_obj_ok) {
            env->DeleteLocalRef(res);
            return static_cast<jobjectArray>(nullptr);
        }
        if (rep_uid_value_obj != nullptr) {
            env->SetObjectArrayElement(res, 8, rep_uid_value_obj);
            env->DeleteLocalRef(rep_uid_value_obj);
        }

        if (env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        item_guard.release();
        attrs_guard.release();
        return res;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchItemQuery(
        JNIEnv* env, jclass, jlong raw_batch, jint index) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t flags = 0;
        if (!check_status(env, [&] {
            return kmipkit_incoming_server_batch_item_query(
                    from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch),
                    static_cast<uint32_t>(index), &flags);
        })) return static_cast<jlong>(0);
        return static_cast<jlong>(flags);
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchItemQueryFunctions(
        JNIEnv* env, jclass, jlong raw_batch, jint index) {
    return guarded<jlongArray>(env, nullptr, [&] {
        auto* batch = from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch);
        uint64_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_incoming_server_batch_item_query_functions_v1(
                    batch, static_cast<uint32_t>(index), nullptr, 0, &count);
        })) return static_cast<jlongArray>(nullptr);
        if (count > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jlongArray>(nullptr);
        }
        std::vector<uint32_t> functions(static_cast<size_t>(count));
        if (count > 0 && !check_status(env, [&] {
            return kmipkit_incoming_server_batch_item_query_functions_v1(
                    batch, static_cast<uint32_t>(index), functions.data(), count, &count);
        })) return static_cast<jlongArray>(nullptr);
        jlongArray out = env->NewLongArray(static_cast<jsize>(count));
        if (out == nullptr) return static_cast<jlongArray>(nullptr);
        if (count > 0) {
            std::vector<jlong> wide(functions.begin(), functions.end());
            env->SetLongArrayRegion(out, 0, static_cast<jsize>(count), wide.data());
        }
        return out;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_incomingServerBatchItemSetEndpointRole(
        JNIEnv* env, jclass, jlong raw_batch, jint index) {
    return guarded<jlong>(env, 0, [&] {
        uint32_t role = 0;
        if (!check_status(env, [&] {
            return kmipkit_incoming_server_batch_item_set_endpoint_role(
                    from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch),
                    static_cast<uint32_t>(index), &role);
        })) return static_cast<jlong>(0);
        return static_cast<jlong>(role);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_serverRequestDispatcherCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_server_request_dispatcher_t>(env, [&](auto output) {
            return kmipkit_server_request_dispatcher_create(output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_serverRequestDispatcherCreateStrictEndpointRole(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_server_request_dispatcher_t>(env, [&](auto output) {
            return kmipkit_server_request_dispatcher_create_strict_endpoint_role_v1(output);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_NativeExtensionRegistry_serverRequestDispatcherSetHashedPassword(
        JNIEnv* env, jclass, jlong dispatcher, jbyteArray raw_username, jlong algorithm,
        jbyteArray raw_s1, jbyteArray raw_s2, jboolean required) {
    guarded<int>(env, 0, [&] {
        if (algorithm < 0 || algorithm > UINT32_MAX) {
            throw_invalid_input(env);
            return 0;
        }
        std::vector<uint8_t> username, s1, s2;
        kmipkit::secure::VectorWiper wipe_s1(s1), wipe_s2(s2);
        if (!read_bytes(env, raw_username, 4096, username) ||
                !read_bytes(env, raw_s1, 64, s1) || !read_bytes(env, raw_s2, 64, s2)) return 0;
        check_status(env, [&] { return kmipkit_server_request_dispatcher_set_hashed_password_v1(
                from_java_handle<kmipkit_server_request_dispatcher_t>(dispatcher),
                username.data(), username.size(), static_cast<uint32_t>(algorithm),
                s1.data(), s1.size(), s2.data(), s2.size(), required != JNI_FALSE); });
        return 0;
    });
}

struct S2cCallbackContext {
    JNIEnv* env;
    jobject handler;
    jthrowable transaction_error = nullptr;
    std::vector<uint32_t> custom_ops;
    std::vector<uint32_t> custom_ots;
    std::vector<uint32_t> custom_exts;
    std::vector<uint8_t> custom_vendor;
    std::vector<uint8_t> result_message_buf;
    std::vector<uint32_t> supported_versions;
    std::vector<uint8_t> response_vendor;
    std::vector<kmipkit_extension_information_t*> extension_information;
    std::vector<std::vector<uint8_t>> namespace_bytes;
    std::vector<kmipkit_byte_span_v1_t> namespace_spans;
    std::vector<uint32_t> attestation_types;
    std::vector<uint32_t> client_registration_methods;
    std::vector<kmipkit_ttlv_structure_t*> rng_parameters;
    std::vector<kmipkit_ttlv_structure_t*> profile_information;
    std::vector<kmipkit_ttlv_structure_t*> validation_information;
    std::vector<kmipkit_ttlv_structure_t*> capability_information;
    std::vector<kmipkit_ttlv_structure_t*> credential_information;
};

static uint32_t populate_s2c_operation_result(
        JNIEnv* env,
        S2cCallbackContext* ctx,
        jobject jResult,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    ctx->result_message_buf.clear();
    if (out_result != nullptr) {
        out_result->struct_size = static_cast<uint32_t>(sizeof(kmipkit_s2c_operation_result_v1_t));
        out_result->abi_version = 1;
        out_result->reserved = 0;
        out_result->result_message_data = nullptr;
        out_result->result_message_length = 0;
    }

    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        if (out_result != nullptr) {
            out_result->result_status = 1U;
            out_result->has_result_reason = 1U;
            out_result->result_reason = 0x100U; // GeneralFailure
            static const char kExceptionMsg[] = "Handler exception";
            ctx->result_message_buf.assign(kExceptionMsg, kExceptionMsg + sizeof(kExceptionMsg) - 1);
            out_result->result_message_data = ctx->result_message_buf.data();
            out_result->result_message_length = static_cast<uint64_t>(ctx->result_message_buf.size());
        }
        return 1U;
    }

    if (jResult == nullptr) {
        if (out_result != nullptr) {
            out_result->result_status = 1U;
            out_result->has_result_reason = 1U;
            out_result->result_reason = 0x100U; // GeneralFailure
            static const char kNullMsg[] = "Handler returned null";
            ctx->result_message_buf.assign(kNullMsg, kNullMsg + sizeof(kNullMsg) - 1);
            out_result->result_message_data = ctx->result_message_buf.data();
            out_result->result_message_length = static_cast<uint64_t>(ctx->result_message_buf.size());
        }
        return 1U;
    }

    jclass result_class = env->GetObjectClass(jResult);
    jmethodID status_mid = env->GetMethodID(result_class, "status", "()J");
    jmethodID reason_mid = env->GetMethodID(result_class, "reason", "()Ljava/util/Optional;");
    jmethodID msg_mid = env->GetMethodID(result_class, "message", "()Ljava/util/Optional;");

    jlong raw_status = env->CallLongMethod(jResult, status_mid);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(result_class);
        if (out_result != nullptr) {
            out_result->result_status = 1U;
            out_result->has_result_reason = 1U;
            out_result->result_reason = 0x100U;
        }
        return 1U;
    }

    uint32_t status = 0;
    if (raw_status < 0 || raw_status > 0xFFFF'FFFFLL) {
        status = 1U;
    } else {
        status = static_cast<uint32_t>(raw_status);
    }
    if (out_result != nullptr) {
        out_result->result_status = status;
    }

    jobject jReasonOpt = env->CallObjectMethod(jResult, reason_mid);
    jobject jMsgOpt = env->CallObjectMethod(jResult, msg_mid);

    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        if (jReasonOpt != nullptr) env->DeleteLocalRef(jReasonOpt);
        if (jMsgOpt != nullptr) env->DeleteLocalRef(jMsgOpt);
        env->DeleteLocalRef(result_class);
        if (out_result != nullptr) {
            out_result->result_status = 1U;
            out_result->has_result_reason = 1U;
            out_result->result_reason = 0x100U;
        }
        return 1U;
    }

    jclass opt_class = env->FindClass("java/util/Optional");
    jmethodID is_present_mid = env->GetMethodID(opt_class, "isPresent", "()Z");
    jmethodID get_mid = env->GetMethodID(opt_class, "get", "()Ljava/lang/Object;");

    if (out_result != nullptr) {
        if (jReasonOpt != nullptr && env->CallBooleanMethod(jReasonOpt, is_present_mid)) {
            jobject jReasonLong = env->CallObjectMethod(jReasonOpt, get_mid);
            if (jReasonLong != nullptr) {
                jclass long_class = env->GetObjectClass(jReasonLong);
                jmethodID long_val_mid = env->GetMethodID(long_class, "longValue", "()J");
                jlong r_val = env->CallLongMethod(jReasonLong, long_val_mid);
                env->DeleteLocalRef(long_class);
                env->DeleteLocalRef(jReasonLong);
                out_result->has_result_reason = 1U;
                out_result->result_reason = (r_val >= 0 && r_val <= 0xFFFF'FFFFLL) ? static_cast<uint32_t>(r_val) : 0x100U;
            } else {
                out_result->has_result_reason = 0U;
                out_result->result_reason = 0U;
            }
        } else {
            out_result->has_result_reason = 0U;
            out_result->result_reason = 0U;
        }

        if (out_result->result_status == 1U && out_result->has_result_reason == 0U) {
            out_result->has_result_reason = 1U;
            out_result->result_reason = 0x100U;
        }

        if (jMsgOpt != nullptr && env->CallBooleanMethod(jMsgOpt, is_present_mid)) {
            jstring jMsg = static_cast<jstring>(env->CallObjectMethod(jMsgOpt, get_mid));
            if (jMsg != nullptr) {
                if (java_string_to_utf8(env, jMsg, ctx->result_message_buf)) {
                    static const uint8_t empty_message = 0;
                    out_result->result_message_data = ctx->result_message_buf.empty()
                            ? &empty_message : ctx->result_message_buf.data();
                    out_result->result_message_length = static_cast<uint64_t>(ctx->result_message_buf.size());
                } else if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                    out_result->result_status = 1U;
                    out_result->has_result_reason = 1U;
                    out_result->result_reason = 0x100U;
                    status = 1U;
                }
                env->DeleteLocalRef(jMsg);
            }
        }
    }

    if (jReasonOpt != nullptr) env->DeleteLocalRef(jReasonOpt);
    if (jMsgOpt != nullptr) env->DeleteLocalRef(jMsgOpt);
    env->DeleteLocalRef(opt_class);
    env->DeleteLocalRef(result_class);

    return status == 0U ? 0U : 1U;
}

static uint32_t s2c_handle_discover_versions_v4(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        const uint32_t* requested_versions_packed, uint32_t requested_versions_count,
        const uint32_t** supported_versions_out,
        uint32_t* supported_versions_count_out,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    auto* ctx = static_cast<S2cCallbackContext*>(user_data);
    JNIEnv* env = ctx->env;
    jclass handler_class = env->GetObjectClass(ctx->handler);
    if (handler_class == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }

    jclass item_view_class = env->FindClass("org/kmipkit/extensions/ServerRequestHandler$ItemView");
    jmethodID item_view_init = env->GetMethodID(item_view_class, "<init>", "(J[B)V");
    jbyteArray item_id_arr = nullptr;
    if (item_view != nullptr && item_view->unique_batch_item_id_data != nullptr) {
        bool ok = false;
        item_id_arr = safe_new_byte_array(
                env, item_view->unique_batch_item_id_data,
                item_view->unique_batch_item_id_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }
    jobject item_obj = env->NewObject(item_view_class, item_view_init,
            item_view ? static_cast<jlong>(item_view->operation) : 0, item_id_arr);
    if (item_id_arr != nullptr) env->DeleteLocalRef(item_id_arr);

    if ((requested_versions_count != 0 && requested_versions_packed == nullptr)
            || requested_versions_count > static_cast<uint32_t>(std::numeric_limits<jsize>::max())) {
        env->DeleteLocalRef(item_obj);
        env->DeleteLocalRef(item_view_class);
        env->DeleteLocalRef(handler_class);
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }
    jclass pv_class = env->FindClass("org/kmipkit/protocol/VersionGate$ProtocolVersion");
    jmethodID pv_init = env->GetMethodID(pv_class, "<init>", "(II)V");
    jclass list_class = env->FindClass("java/util/ArrayList");
    jmethodID list_init = env->GetMethodID(list_class, "<init>", "()V");
    jmethodID list_add = env->GetMethodID(list_class, "add", "(Ljava/lang/Object;)Z");
    jobject client_versions = env->NewObject(list_class, list_init);
    for (uint32_t i = 0; i < requested_versions_count; ++i) {
        const uint32_t packed = requested_versions_packed[i];
        jobject pv = env->NewObject(pv_class, pv_init,
                static_cast<jint>(packed >> 16), static_cast<jint>(packed & 0xFFFFU));
        env->CallBooleanMethod(client_versions, list_add, pv);
        env->DeleteLocalRef(pv);
    }
    jobject list_obj = env->NewObject(list_class, list_init);

    jmethodID handle_method = env->GetMethodID(handler_class, "handleDiscoverVersions",
            "(Lorg/kmipkit/extensions/ServerRequestHandler$ItemView;Ljava/util/List;Ljava/util/List;)Lorg/kmipkit/extensions/S2cOperationResult;");
    jobject jResult = env->CallObjectMethod(ctx->handler, handle_method, item_obj, client_versions, list_obj);
    uint32_t status = populate_s2c_operation_result(env, ctx, jResult, out_result);
    if (jResult != nullptr) env->DeleteLocalRef(jResult);

    if (status == 0) {
        jmethodID list_size = env->GetMethodID(list_class, "size", "()I");
        jmethodID list_get = env->GetMethodID(list_class, "get", "(I)Ljava/lang/Object;");
        jmethodID pv_maj = env->GetMethodID(pv_class, "major", "()I");
        jmethodID pv_min = env->GetMethodID(pv_class, "minor", "()I");

        jint size = env->CallIntMethod(list_obj, list_size);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            status = 1U;
        } else {
            ctx->supported_versions.clear();
            for (jint i = 0; i < size; ++i) {
                jobject elem = env->CallObjectMethod(list_obj, list_get, i);
                if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                    status = 1U;
                    break;
                }
                if (elem != nullptr) {
                    jint maj = env->CallIntMethod(elem, pv_maj);
                    jint min = env->CallIntMethod(elem, pv_min);
                    if (env->ExceptionCheck()) {
                        env->ExceptionClear();
                        env->DeleteLocalRef(elem);
                        status = 1U;
                        break;
                    }
                    if (maj < 0 || maj > 0xFFFF || min < 0 || min > 0xFFFF) {
                        env->DeleteLocalRef(elem);
                        status = 1U;
                        break;
                    }
                    ctx->supported_versions.push_back((static_cast<uint32_t>(maj) << 16) | static_cast<uint32_t>(min));
                    env->DeleteLocalRef(elem);
                }
            }
            if (status == 0) {
                *supported_versions_out = ctx->supported_versions.data();
                *supported_versions_count_out = static_cast<uint32_t>(ctx->supported_versions.size());
            }
        }
    }

    env->DeleteLocalRef(list_obj);
    env->DeleteLocalRef(client_versions);
    env->DeleteLocalRef(list_class);
    env->DeleteLocalRef(pv_class);
    env->DeleteLocalRef(item_obj);
    env->DeleteLocalRef(item_view_class);
    env->DeleteLocalRef(handler_class);

    return status;
}

static uint32_t s2c_handle_discover_versions(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        uint32_t protocol_version_major, uint32_t protocol_version_minor,
        uint32_t* supported_versions_out, uint32_t supported_versions_capacity,
        uint32_t* supported_versions_count_out) {
    const uint32_t packed_version = (protocol_version_major << 16) | (protocol_version_minor & 0xFFFFU);
    const uint32_t* borrowed = nullptr;
    uint32_t count = 0;
    uint32_t status = s2c_handle_discover_versions_v4(user_data, item_view, &packed_version, 1,
            &borrowed, &count, nullptr);
    if (status != 0 || count > supported_versions_capacity) return 1U;
    if (count != 0) std::copy(borrowed, borrowed + count, supported_versions_out);
    *supported_versions_count_out = count;
    return 0U;
}

static uint32_t s2c_handle_notify_v3(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        const uint8_t* unique_identifier_data, uint64_t unique_identifier_length,
        const uint8_t* attributes_ttlv_data, uint64_t attributes_ttlv_length,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    auto* ctx = static_cast<S2cCallbackContext*>(user_data);
    JNIEnv* env = ctx->env;
    jclass handler_class = env->GetObjectClass(ctx->handler);
    if (handler_class == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }

    jclass item_view_class = env->FindClass("org/kmipkit/extensions/ServerRequestHandler$ItemView");
    jmethodID item_view_init = env->GetMethodID(item_view_class, "<init>", "(J[B)V");
    jbyteArray item_id_arr = nullptr;
    if (item_view != nullptr && item_view->unique_batch_item_id_data != nullptr) {
        bool ok = false;
        item_id_arr = safe_new_byte_array(
                env, item_view->unique_batch_item_id_data,
                item_view->unique_batch_item_id_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }
    jobject item_obj = env->NewObject(item_view_class, item_view_init,
            item_view ? static_cast<jlong>(item_view->operation) : 0, item_id_arr);
    if (item_id_arr != nullptr) env->DeleteLocalRef(item_id_arr);

    jbyteArray uid_arr = nullptr;
    if (unique_identifier_data != nullptr) {
        bool ok = false;
        uid_arr = safe_new_byte_array(
                env, unique_identifier_data, unique_identifier_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(item_obj);
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }
    jbyteArray attr_arr = nullptr;
    if (attributes_ttlv_data != nullptr) {
        bool ok = false;
        attr_arr = safe_new_byte_array(
                env, attributes_ttlv_data, attributes_ttlv_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (uid_arr != nullptr) env->DeleteLocalRef(uid_arr);
            env->DeleteLocalRef(item_obj);
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }

    jmethodID handle_method = env->GetMethodID(handler_class, "handleNotify",
            "(Lorg/kmipkit/extensions/ServerRequestHandler$ItemView;[B[B)Lorg/kmipkit/extensions/S2cOperationResult;");
    jobject jResult = env->CallObjectMethod(ctx->handler, handle_method, item_obj, uid_arr, attr_arr);
    uint32_t status = populate_s2c_operation_result(env, ctx, jResult, out_result);
    if (jResult != nullptr) env->DeleteLocalRef(jResult);

    if (uid_arr != nullptr) env->DeleteLocalRef(uid_arr);
    if (attr_arr != nullptr) env->DeleteLocalRef(attr_arr);
    env->DeleteLocalRef(item_obj);
    env->DeleteLocalRef(item_view_class);
    env->DeleteLocalRef(handler_class);

    return status;
}

static uint32_t s2c_handle_notify_v5(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        const uint8_t* unique_identifier_data, uint64_t unique_identifier_length,
        const uint8_t* attributes_ttlv_data, uint64_t attributes_ttlv_length,
        const uint8_t* deleted_references_ttlv_data, uint64_t deleted_references_ttlv_length,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    auto* ctx = static_cast<S2cCallbackContext*>(user_data);
    JNIEnv* env = ctx->env;
    jclass handler_class = env->GetObjectClass(ctx->handler);
    if (handler_class == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }

    jclass item_view_class = env->FindClass("org/kmipkit/extensions/ServerRequestHandler$ItemView");
    jmethodID item_view_init = env->GetMethodID(item_view_class, "<init>", "(J[B)V");
    jbyteArray item_id_arr = nullptr;
    if (item_view != nullptr && item_view->unique_batch_item_id_data != nullptr) {
        bool ok = false;
        item_id_arr = safe_new_byte_array(
                env, item_view->unique_batch_item_id_data,
                item_view->unique_batch_item_id_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }
    jobject item_obj = env->NewObject(item_view_class, item_view_init,
            item_view ? static_cast<jlong>(item_view->operation) : 0, item_id_arr);
    if (item_id_arr != nullptr) env->DeleteLocalRef(item_id_arr);

    jbyteArray uid_arr = nullptr;
    if (unique_identifier_data != nullptr) {
        bool ok = false;
        uid_arr = safe_new_byte_array(
                env, unique_identifier_data, unique_identifier_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(item_obj);
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }
    jbyteArray attr_arr = nullptr;
    if (attributes_ttlv_data != nullptr) {
        bool ok = false;
        attr_arr = safe_new_byte_array(
                env, attributes_ttlv_data, attributes_ttlv_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (uid_arr != nullptr) env->DeleteLocalRef(uid_arr);
            env->DeleteLocalRef(item_obj);
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }

    bool del_ok = false;
    jbyteArray deleted_arr = safe_new_byte_array(
            env, deleted_references_ttlv_data, deleted_references_ttlv_length, &del_ok);
    if (!del_ok) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (uid_arr != nullptr) env->DeleteLocalRef(uid_arr);
        if (attr_arr != nullptr) env->DeleteLocalRef(attr_arr);
        env->DeleteLocalRef(item_obj);
        env->DeleteLocalRef(item_view_class);
        env->DeleteLocalRef(handler_class);
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }
    jmethodID handle_method = env->GetMethodID(handler_class, "handleNotify",
            "(Lorg/kmipkit/extensions/ServerRequestHandler$ItemView;[B[B[B)Lorg/kmipkit/extensions/S2cOperationResult;");
    jobject jResult = env->CallObjectMethod(ctx->handler, handle_method, item_obj, uid_arr, attr_arr, deleted_arr);
    env->DeleteLocalRef(deleted_arr);
    uint32_t status = populate_s2c_operation_result(env, ctx, jResult, out_result);
    if (jResult != nullptr) env->DeleteLocalRef(jResult);

    if (uid_arr != nullptr) env->DeleteLocalRef(uid_arr);
    if (attr_arr != nullptr) env->DeleteLocalRef(attr_arr);
    env->DeleteLocalRef(item_obj);
    env->DeleteLocalRef(item_view_class);
    env->DeleteLocalRef(handler_class);

    return status;
}

static uint32_t s2c_handle_notify_v2(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        const kmipkit_unique_identifier_v1_t* unique_identifier,
        const uint8_t* attributes_ttlv_data, uint64_t attributes_ttlv_length,
        const uint8_t* deleted_references_ttlv_data, uint64_t deleted_references_ttlv_length,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    auto* ctx = static_cast<S2cCallbackContext*>(user_data);
    JNIEnv* env = ctx->env;
    jclass handler_class = env->GetObjectClass(ctx->handler);
    if (handler_class == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }

    jclass item_view_class = env->FindClass("org/kmipkit/extensions/ServerRequestHandler$ItemView");
    jmethodID item_view_init = env->GetMethodID(item_view_class, "<init>", "(J[B)V");
    jbyteArray item_id_arr = nullptr;
    if (item_view != nullptr && item_view->unique_batch_item_id_data != nullptr) {
        bool ok = false;
        item_id_arr = safe_new_byte_array(
                env, item_view->unique_batch_item_id_data,
                item_view->unique_batch_item_id_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }
    jobject item_obj = env->NewObject(item_view_class, item_view_init,
            item_view ? static_cast<jlong>(item_view->operation) : 0, item_id_arr);
    if (item_id_arr != nullptr) env->DeleteLocalRef(item_id_arr);

    jobject uid_obj = nullptr;
    if (unique_identifier != nullptr) {
        jclass uid_class = env->FindClass("org/kmipkit/extensions/UniqueIdentifier");
        jmethodID from_native = env->GetStaticMethodID(
                uid_class, "fromNative", "(J[BJJ)Lorg/kmipkit/extensions/UniqueIdentifier;");
        jbyteArray text_arr = nullptr;
        if (unique_identifier->text_data != nullptr) {
            bool ok = false;
            text_arr = safe_new_byte_array(
                    env, reinterpret_cast<const uint8_t*>(unique_identifier->text_data),
                    unique_identifier->text_length, &ok);
            if (!ok) {
                if (env->ExceptionCheck()) env->ExceptionClear();
                env->DeleteLocalRef(uid_class);
                env->DeleteLocalRef(item_obj);
                env->DeleteLocalRef(item_view_class);
                env->DeleteLocalRef(handler_class);
                return populate_s2c_operation_result(env, ctx, nullptr, out_result);
            }
        }
        uid_obj = env->CallStaticObjectMethod(
                uid_class, from_native,
                static_cast<jlong>(unique_identifier->kind),
                text_arr,
                static_cast<jlong>(unique_identifier->enumeration_value),
                static_cast<jlong>(unique_identifier->integer_value));
        if (text_arr != nullptr) env->DeleteLocalRef(text_arr);
        env->DeleteLocalRef(uid_class);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            env->DeleteLocalRef(item_obj);
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }

    jbyteArray attr_arr = nullptr;
    if (attributes_ttlv_data != nullptr) {
        bool ok = false;
        attr_arr = safe_new_byte_array(
                env, attributes_ttlv_data, attributes_ttlv_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (uid_obj != nullptr) env->DeleteLocalRef(uid_obj);
            env->DeleteLocalRef(item_obj);
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }

    bool del_ok = false;
    jbyteArray deleted_arr = safe_new_byte_array(
            env, deleted_references_ttlv_data, deleted_references_ttlv_length, &del_ok);
    if (!del_ok) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (uid_obj != nullptr) env->DeleteLocalRef(uid_obj);
        if (attr_arr != nullptr) env->DeleteLocalRef(attr_arr);
        env->DeleteLocalRef(item_obj);
        env->DeleteLocalRef(item_view_class);
        env->DeleteLocalRef(handler_class);
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }
    jmethodID handle_method = env->GetMethodID(handler_class, "handleNotify",
            "(Lorg/kmipkit/extensions/ServerRequestHandler$ItemView;Lorg/kmipkit/extensions/UniqueIdentifier;[B[B)Lorg/kmipkit/extensions/S2cOperationResult;");
    jobject jResult = env->CallObjectMethod(ctx->handler, handle_method, item_obj, uid_obj, attr_arr, deleted_arr);
    env->DeleteLocalRef(deleted_arr);
    uint32_t status = populate_s2c_operation_result(env, ctx, jResult, out_result);
    if (jResult != nullptr) env->DeleteLocalRef(jResult);

    if (uid_obj != nullptr) env->DeleteLocalRef(uid_obj);
    if (attr_arr != nullptr) env->DeleteLocalRef(attr_arr);
    env->DeleteLocalRef(item_obj);
    env->DeleteLocalRef(item_view_class);
    env->DeleteLocalRef(handler_class);

    return status;
}

static uint32_t s2c_handle_notify(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        const uint8_t* unique_identifier_data, uint64_t unique_identifier_length,
        const uint8_t* attributes_ttlv_data, uint64_t attributes_ttlv_length) {
    return s2c_handle_notify_v3(user_data, item_view, unique_identifier_data, unique_identifier_length,
            attributes_ttlv_data, attributes_ttlv_length, nullptr);
}

static uint32_t s2c_handle_put_v3(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        uint32_t put_function,
        const uint8_t* unique_identifier_data, uint64_t unique_identifier_length,
        const uint8_t* replaced_unique_identifier_data, uint64_t replaced_unique_identifier_length,
        const uint8_t* object_ttlv_data, uint64_t object_ttlv_length,
        const uint8_t* attributes_ttlv_data, uint64_t attributes_ttlv_length,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    auto* ctx = static_cast<S2cCallbackContext*>(user_data);
    JNIEnv* env = ctx->env;
    jclass handler_class = env->GetObjectClass(ctx->handler);
    if (handler_class == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }

    jclass item_view_class = env->FindClass("org/kmipkit/extensions/ServerRequestHandler$ItemView");
    jbyteArray item_id_arr = nullptr;
    if (item_view != nullptr && item_view->unique_batch_item_id_data != nullptr) {
        bool ok = false;
        item_id_arr = safe_new_byte_array(
                env, item_view->unique_batch_item_id_data,
                item_view->unique_batch_item_id_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }
    kmipkit_unique_identifier_v1_t uid_v1{};
    kmipkit_unique_identifier_v1_t rep_uid_v1{};
    uid_v1.struct_size = static_cast<uint32_t>(sizeof(uid_v1));
    uid_v1.abi_version = 1;
    rep_uid_v1.struct_size = static_cast<uint32_t>(sizeof(rep_uid_v1));
    rep_uid_v1.abi_version = 1;
    uint8_t rep_present = 0;
    jobject uid_value_obj = nullptr;
    jobject rep_uid_value_obj = nullptr;
    if (item_view != nullptr && kmipkit_server_put_item_view_uids_v1(
            item_view, &uid_v1, &rep_present, &rep_uid_v1) == 0) {
        bool uid_ok = false;
        uid_value_obj = build_java_unique_identifier(env, &uid_v1, &uid_ok);
        if (!uid_ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            if (item_id_arr != nullptr) env->DeleteLocalRef(item_id_arr);
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
        if (rep_present != 0) {
            bool rep_ok = false;
            rep_uid_value_obj = build_java_unique_identifier(env, &rep_uid_v1, &rep_ok);
            if (!rep_ok) {
                if (env->ExceptionCheck()) env->ExceptionClear();
                if (uid_value_obj != nullptr) env->DeleteLocalRef(uid_value_obj);
                if (item_id_arr != nullptr) env->DeleteLocalRef(item_id_arr);
                env->DeleteLocalRef(item_view_class);
                env->DeleteLocalRef(handler_class);
                return populate_s2c_operation_result(env, ctx, nullptr, out_result);
            }
        }
    }

    jmethodID item_view_init = env->GetMethodID(
            item_view_class,
            "<init>",
            "(J[BIILorg/kmipkit/extensions/UniqueIdentifier;Lorg/kmipkit/extensions/UniqueIdentifier;)V");
    jobject item_obj = env->NewObject(item_view_class, item_view_init,
            item_view ? static_cast<jlong>(item_view->operation) : 0, item_id_arr,
            static_cast<jint>(kmipkit_server_put_item_view_replaced_identifier_type_v1(item_view)),
            static_cast<jint>(kmipkit_server_put_item_view_identifier_type_v1(item_view)),
            uid_value_obj,
            rep_uid_value_obj);
    if (uid_value_obj != nullptr) env->DeleteLocalRef(uid_value_obj);
    if (rep_uid_value_obj != nullptr) env->DeleteLocalRef(rep_uid_value_obj);
    if (item_id_arr != nullptr) env->DeleteLocalRef(item_id_arr);

    bool arr_ok = true;
    auto make_arr = [&](const uint8_t* p, uint64_t len) -> jbyteArray {
        if (!arr_ok || p == nullptr) return nullptr;
        bool ok = false;
        jbyteArray a = safe_new_byte_array(env, p, len, &ok);
        if (!ok) {
            arr_ok = false;
            return nullptr;
        }
        return a;
    };
    jbyteArray uid_arr = make_arr(unique_identifier_data, unique_identifier_length);
    jbyteArray rep_arr = make_arr(replaced_unique_identifier_data, replaced_unique_identifier_length);
    jbyteArray obj_arr = make_arr(object_ttlv_data, object_ttlv_length);
    jbyteArray attr_arr = make_arr(attributes_ttlv_data, attributes_ttlv_length);
    if (!arr_ok) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (uid_arr != nullptr) env->DeleteLocalRef(uid_arr);
        if (rep_arr != nullptr) env->DeleteLocalRef(rep_arr);
        if (obj_arr != nullptr) env->DeleteLocalRef(obj_arr);
        if (attr_arr != nullptr) env->DeleteLocalRef(attr_arr);
        env->DeleteLocalRef(item_obj);
        env->DeleteLocalRef(item_view_class);
        env->DeleteLocalRef(handler_class);
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }

    jmethodID handle_method = env->GetMethodID(handler_class, "handlePut",
            "(Lorg/kmipkit/extensions/ServerRequestHandler$ItemView;J[B[B[B[B)Lorg/kmipkit/extensions/S2cOperationResult;");
    jobject jResult = env->CallObjectMethod(ctx->handler, handle_method, item_obj,
            static_cast<jlong>(put_function), uid_arr, rep_arr, obj_arr, attr_arr);
    uint32_t status = populate_s2c_operation_result(env, ctx, jResult, out_result);
    if (jResult != nullptr) env->DeleteLocalRef(jResult);

    if (uid_arr != nullptr) env->DeleteLocalRef(uid_arr);
    if (rep_arr != nullptr) env->DeleteLocalRef(rep_arr);
    if (obj_arr != nullptr) env->DeleteLocalRef(obj_arr);
    if (attr_arr != nullptr) env->DeleteLocalRef(attr_arr);
    env->DeleteLocalRef(item_obj);
    env->DeleteLocalRef(item_view_class);
    env->DeleteLocalRef(handler_class);

    return status;
}

static uint32_t s2c_handle_put(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        uint32_t put_function,
        const uint8_t* unique_identifier_data, uint64_t unique_identifier_length,
        const uint8_t* replaced_unique_identifier_data, uint64_t replaced_unique_identifier_length,
        const uint8_t* object_ttlv_data, uint64_t object_ttlv_length,
        const uint8_t* attributes_ttlv_data, uint64_t attributes_ttlv_length) {
    return s2c_handle_put_v3(user_data, item_view, put_function,
            unique_identifier_data, unique_identifier_length,
            replaced_unique_identifier_data, replaced_unique_identifier_length,
            object_ttlv_data, object_ttlv_length,
            attributes_ttlv_data, attributes_ttlv_length, nullptr);
}

static bool read_s2c_extension_information(
        JNIEnv* env, jlongArray array, std::vector<kmipkit_extension_information_t*>& handles) {
    handles.clear();
    if (array == nullptr) return true;
    const jsize count = env->GetArrayLength(array);
    if (count > 1024) {
        throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
        return false;
    }
    if (count == 0) return true;
    std::vector<jlong> values(count);
    env->GetLongArrayRegion(array, 0, count, values.data());
    if (env->ExceptionCheck()) return false;
    handles.reserve(count);
    for (jlong value : values) {
        if (value == 0) {
            throw_invalid_input(env);
            return false;
        }
        handles.push_back(from_java_handle<kmipkit_extension_information_t>(value));
    }
    return true;
}

static bool read_s2c_structure_handles(
        JNIEnv* env, jlongArray arr, std::vector<kmipkit_ttlv_structure_t*>& out) {
    out.clear();
    if (arr == nullptr) return true;
    jsize len = env->GetArrayLength(arr);
    if (len < 0 || len > 1024) {
        throw_invalid_input(env);
        return false;
    }
    if (len == 0) return true;
    std::vector<jlong> handles(static_cast<size_t>(len));
    env->GetLongArrayRegion(arr, 0, len, handles.data());
    if (env->ExceptionCheck()) return false;
    out.reserve(static_cast<size_t>(len));
    for (jlong h : handles) {
        if (h == 0) {
            throw_invalid_input(env);
            return false;
        }
        out.push_back(from_java_handle<kmipkit_ttlv_structure_t>(h));
    }
    return true;
}

static uint32_t s2c_handle_query_impl(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        uint32_t query_function_flags,
        const uint32_t* query_functions,
        uint64_t query_function_count,
        bool use_function_array,
        kmipkit_s2c_capabilities_v1_t* out_capabilities,
        kmipkit_s2c_capabilities_v2_t* out_capabilities_v2,
        kmipkit_s2c_capabilities_v3_t* out_capabilities_v3,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    auto* ctx = static_cast<S2cCallbackContext*>(user_data);
    JNIEnv* env = ctx->env;
    jclass handler_class = env->GetObjectClass(ctx->handler);
    if (handler_class == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }

    jclass item_view_class = env->FindClass("org/kmipkit/extensions/ServerRequestHandler$ItemView");
    jmethodID item_view_init = env->GetMethodID(item_view_class, "<init>", "(J[B)V");
    jbyteArray item_id_arr = nullptr;
    if (item_view != nullptr && item_view->unique_batch_item_id_data != nullptr) {
        bool ok = false;
        item_id_arr = safe_new_byte_array(
                env, item_view->unique_batch_item_id_data,
                item_view->unique_batch_item_id_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }
    jobject item_obj = env->NewObject(item_view_class, item_view_init,
            item_view ? static_cast<jlong>(item_view->operation) : 0, item_id_arr);
    if (item_id_arr != nullptr) env->DeleteLocalRef(item_id_arr);

    jclass caps_class = env->FindClass("org/kmipkit/extensions/S2cCapabilities");
    jmethodID caps_init = env->GetMethodID(caps_class, "<init>", "()V");
    jobject caps_obj = env->NewObject(caps_class, caps_init);

    jobject jResult = nullptr;
    if (use_function_array) {
        if (query_function_count > static_cast<uint64_t>(std::numeric_limits<jsize>::max())) {
            env->DeleteLocalRef(caps_obj);
            env->DeleteLocalRef(caps_class);
            env->DeleteLocalRef(item_obj);
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
        jlongArray fn_arr = env->NewLongArray(static_cast<jsize>(query_function_count));
        if (fn_arr == nullptr) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(caps_obj);
            env->DeleteLocalRef(caps_class);
            env->DeleteLocalRef(item_obj);
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
        if (query_function_count > 0 && query_functions != nullptr) {
            std::vector<jlong> wide(
                    query_functions, query_functions + static_cast<size_t>(query_function_count));
            env->SetLongArrayRegion(
                    fn_arr, 0, static_cast<jsize>(query_function_count), wide.data());
        }
        jmethodID handle_method = env->GetMethodID(handler_class, "handleQuery",
                "(Lorg/kmipkit/extensions/ServerRequestHandler$ItemView;[JLorg/kmipkit/extensions/S2cCapabilities;)Lorg/kmipkit/extensions/S2cOperationResult;");
        jResult = env->CallObjectMethod(ctx->handler, handle_method, item_obj, fn_arr, caps_obj);
        env->DeleteLocalRef(fn_arr);
    } else {
        jmethodID handle_method = env->GetMethodID(handler_class, "handleQuery",
                "(Lorg/kmipkit/extensions/ServerRequestHandler$ItemView;JLorg/kmipkit/extensions/S2cCapabilities;)Lorg/kmipkit/extensions/S2cOperationResult;");
        jResult = env->CallObjectMethod(ctx->handler, handle_method, item_obj,
                static_cast<jlong>(query_function_flags), caps_obj);
    }
    uint32_t status = populate_s2c_operation_result(env, ctx, jResult, out_result);
    if (jResult != nullptr) env->DeleteLocalRef(jResult);

    if (status == 0) {
        jclass list_class = env->FindClass("java/util/List");
        jmethodID list_size = env->GetMethodID(list_class, "size", "()I");
        jmethodID list_get = env->GetMethodID(list_class, "get", "(I)Ljava/lang/Object;");
        jclass num_class = env->FindClass("java/lang/Number");
        jmethodID num_long = env->GetMethodID(num_class, "longValue", "()J");

        auto extract_list = [&](const char* method_name, std::vector<uint32_t>& out_vec) -> bool {
            jmethodID m = env->GetMethodID(caps_class, method_name, "()Ljava/util/List;");
            if (m == nullptr || env->ExceptionCheck()) {
                env->ExceptionClear();
                return false;
            }
            jobject l = env->CallObjectMethod(caps_obj, m);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                return false;
            }
            out_vec.clear();
            if (l != nullptr) {
                jint s = env->CallIntMethod(l, list_size);
                if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                    env->DeleteLocalRef(l);
                    return false;
                }
                if (s > 1024) s = 1024;
                out_vec.reserve(s);
                for (jint i = 0; i < s; ++i) {
                    jobject val = env->CallObjectMethod(l, list_get, i);
                    if (env->ExceptionCheck()) {
                        env->ExceptionClear();
                        break;
                    }
                    if (val != nullptr) {
                        jlong raw_val = env->CallLongMethod(val, num_long);
                        if (env->ExceptionCheck()) {
                            env->ExceptionClear();
                            env->DeleteLocalRef(val);
                            break;
                        }
                        if (raw_val >= 0 && raw_val <= 0xFFFF'FFFFLL) {
                            out_vec.push_back(static_cast<uint32_t>(raw_val));
                        }
                        env->DeleteLocalRef(val);
                    }
                }
                env->DeleteLocalRef(l);
            }
            return true;
        };

        extract_list("operations", ctx->custom_ops);
        extract_list("objectTypes", ctx->custom_ots);
        extract_list("extensionTags", ctx->custom_exts);

        jmethodID get_vendor = env->GetMethodID(caps_class, "vendorIdentification", "()Ljava/lang/String;");
        auto vendor_str = static_cast<jstring>(env->CallObjectMethod(caps_obj, get_vendor));
        ctx->custom_vendor.clear();
        if (vendor_str != nullptr) {
            optional_java_string(env, vendor_str, ctx->custom_vendor);
            env->DeleteLocalRef(vendor_str);
        }

        if (out_capabilities != nullptr) {
            out_capabilities->operations = ctx->custom_ops.empty() ? nullptr : ctx->custom_ops.data();
            out_capabilities->operations_count = static_cast<uint32_t>(ctx->custom_ops.size());
            out_capabilities->object_types = ctx->custom_ots.empty() ? nullptr : ctx->custom_ots.data();
            out_capabilities->object_types_count = static_cast<uint32_t>(ctx->custom_ots.size());
            out_capabilities->extension_tags = ctx->custom_exts.empty() ? nullptr : ctx->custom_exts.data();
            out_capabilities->extension_tags_count = static_cast<uint32_t>(ctx->custom_exts.size());
            out_capabilities->vendor_identification_data = ctx->custom_vendor.empty() ? nullptr : ctx->custom_vendor.data();
            out_capabilities->vendor_identification_length = static_cast<uint64_t>(ctx->custom_vendor.size());
        }

        if (out_capabilities_v2 != nullptr) {
            jmethodID get_information = env->GetMethodID(caps_class, "extensionInformationHandles", "()[J");
            auto handles = get_information == nullptr ? nullptr : static_cast<jlongArray>(
                    env->CallObjectMethod(caps_obj, get_information));
            if (env->ExceptionCheck() || !read_s2c_extension_information(env, handles, ctx->extension_information)) {
                status = populate_s2c_operation_result(env, ctx, nullptr, out_result);
            } else {
                out_capabilities_v2->extension_information = ctx->extension_information.empty()
                        ? nullptr : ctx->extension_information.data();
                out_capabilities_v2->extension_information_count =
                        static_cast<uint32_t>(ctx->extension_information.size());
            }
            if (handles != nullptr) env->DeleteLocalRef(handles);
        }

        if (status == 0 && out_capabilities_v3 != nullptr) {
            jmethodID m_server_info = env->GetMethodID(caps_class, "serverInformationHandle", "()J");
            jlong h_server_info = env->CallLongMethod(caps_obj, m_server_info);
            out_capabilities_v3->server_information = h_server_info == 0
                    ? nullptr : from_java_handle<kmipkit_ttlv_structure_t>(h_server_info);

            jmethodID m_defaults_info = env->GetMethodID(caps_class, "defaultsInformationHandle", "()J");
            jlong h_defaults_info = env->CallLongMethod(caps_obj, m_defaults_info);
            out_capabilities_v3->defaults_information = h_defaults_info == 0
                    ? nullptr : from_java_handle<kmipkit_ttlv_structure_t>(h_defaults_info);

            jmethodID m_prot_masks = env->GetMethodID(caps_class, "protectionStorageMasksHandle", "()J");
            jlong h_prot_masks = env->CallLongMethod(caps_obj, m_prot_masks);
            out_capabilities_v3->protection_storage_masks = h_prot_masks == 0
                    ? nullptr : from_java_handle<kmipkit_ttlv_structure_t>(h_prot_masks);

            extract_list("attestationTypes", ctx->attestation_types);
            out_capabilities_v3->attestation_types = ctx->attestation_types.empty()
                    ? nullptr : ctx->attestation_types.data();
            out_capabilities_v3->attestation_types_count =
                    static_cast<uint32_t>(ctx->attestation_types.size());

            extract_list("clientRegistrationMethods", ctx->client_registration_methods);
            out_capabilities_v3->client_registration_methods = ctx->client_registration_methods.empty()
                    ? nullptr : ctx->client_registration_methods.data();
            out_capabilities_v3->client_registration_methods_count =
                    static_cast<uint32_t>(ctx->client_registration_methods.size());

            jmethodID m_ns = env->GetMethodID(caps_class, "applicationNamespaces", "()Ljava/util/List;");
            jobject ns_list = env->CallObjectMethod(caps_obj, m_ns);
            ctx->namespace_bytes.clear();
            ctx->namespace_spans.clear();
            if (ns_list != nullptr) {
                jint ns_len = env->CallIntMethod(ns_list, list_size);
                if (ns_len > 1024) ns_len = 1024;
                ctx->namespace_bytes.resize(static_cast<size_t>(ns_len));
                ctx->namespace_spans.resize(static_cast<size_t>(ns_len));
                for (jint i = 0; i < ns_len; ++i) {
                    jstring s = static_cast<jstring>(env->CallObjectMethod(ns_list, list_get, i));
                    if (s != nullptr) {
                        java_string_to_utf8(env, s, ctx->namespace_bytes[static_cast<size_t>(i)]);
                        env->DeleteLocalRef(s);
                    }
                    static const uint8_t kEmptyNs = 0;
                    const auto& buf = ctx->namespace_bytes[static_cast<size_t>(i)];
                    ctx->namespace_spans[static_cast<size_t>(i)] = kmipkit_byte_span_v1_t{
                        buf.empty() ? &kEmptyNs : buf.data(),
                        static_cast<uint64_t>(buf.size()),
                    };
                }
                env->DeleteLocalRef(ns_list);
            }
            out_capabilities_v3->application_namespaces = ctx->namespace_spans.empty()
                    ? nullptr : ctx->namespace_spans.data();
            out_capabilities_v3->application_namespaces_count =
                    static_cast<uint32_t>(ctx->namespace_spans.size());

            auto read_struct_list = [&](const char* method_name,
                                        std::vector<kmipkit_ttlv_structure_t*>& target,
                                        kmipkit_ttlv_structure_t* const*& out_ptr,
                                        uint32_t& out_count) {
                jmethodID m_list = env->GetMethodID(caps_class, method_name, "()Ljava/util/List;");
                jobject obj_list = env->CallObjectMethod(caps_obj, m_list);
                target.clear();
                if (obj_list != nullptr) {
                    jint n = env->CallIntMethod(obj_list, list_size);
                    if (n > 1024) n = 1024;
                    jclass struct_cls = env->FindClass("org/kmipkit/ttlv/TtlvStructure");
                    jmethodID m_handle = env->GetMethodID(struct_cls, "handle", "()J");
                    for (jint i = 0; i < n; ++i) {
                        jobject st = env->CallObjectMethod(obj_list, list_get, i);
                        if (st != nullptr) {
                            jlong h = env->CallLongMethod(st, m_handle);
                            if (h != 0) target.push_back(from_java_handle<kmipkit_ttlv_structure_t>(h));
                            env->DeleteLocalRef(st);
                        }
                    }
                    env->DeleteLocalRef(struct_cls);
                    env->DeleteLocalRef(obj_list);
                }
                out_ptr = target.empty() ? nullptr : target.data();
                out_count = static_cast<uint32_t>(target.size());
            };

            read_struct_list("rngParameters", ctx->rng_parameters,
                    out_capabilities_v3->rng_parameters, out_capabilities_v3->rng_parameters_count);
            read_struct_list("profileInformation", ctx->profile_information,
                    out_capabilities_v3->profile_information, out_capabilities_v3->profile_information_count);
            read_struct_list("validationInformation", ctx->validation_information,
                    out_capabilities_v3->validation_information, out_capabilities_v3->validation_information_count);
            read_struct_list("capabilityInformation", ctx->capability_information,
                    out_capabilities_v3->capability_information, out_capabilities_v3->capability_information_count);
            read_struct_list("credentialInformation", ctx->credential_information,
                    out_capabilities_v3->credential_information, out_capabilities_v3->credential_information_count);
            if (env->ExceptionCheck()) {
                status = populate_s2c_operation_result(env, ctx, nullptr, out_result);
            }
        }

        env->DeleteLocalRef(num_class);
        env->DeleteLocalRef(list_class);
    }

    env->DeleteLocalRef(caps_obj);
    env->DeleteLocalRef(caps_class);
    env->DeleteLocalRef(item_obj);
    env->DeleteLocalRef(item_view_class);
    env->DeleteLocalRef(handler_class);

    return status;
}

static uint32_t s2c_handle_query_v9(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        const uint32_t* query_functions,
        uint64_t query_function_count,
        kmipkit_s2c_capabilities_v3_t* out_capabilities,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    try {
        return s2c_handle_query_impl(user_data, item_view, 0, query_functions, query_function_count,
                true, &out_capabilities->base.base, &out_capabilities->base, out_capabilities,
                out_result);
    } catch (...) {
        return 1U;
    }
}

static uint32_t s2c_handle_query_v7(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        uint32_t query_function_flags,
        kmipkit_s2c_capabilities_v3_t* out_capabilities,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    try {
        return s2c_handle_query_impl(user_data, item_view, query_function_flags, nullptr, 0, false,
                &out_capabilities->base.base, &out_capabilities->base, out_capabilities, out_result);
    } catch (...) {
        return 1U;
    }
}

static uint32_t s2c_handle_query_v6(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        uint32_t query_function_flags,
        kmipkit_s2c_capabilities_v2_t* out_capabilities,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    try {
        return s2c_handle_query_impl(user_data, item_view, query_function_flags, nullptr, 0, false,
                &out_capabilities->base, out_capabilities, nullptr, out_result);
    } catch (...) {
        // Never unwind through the Rust dispatcher.
        return 1U;
    }
}

static uint32_t s2c_handle_query(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        uint32_t query_function_flags,
        kmipkit_s2c_capabilities_v1_t* out_capabilities) {
    return s2c_handle_query_impl(
            user_data, item_view, query_function_flags, nullptr, 0, false,
            out_capabilities, nullptr, nullptr, nullptr);
}

static uint32_t s2c_handle_set_endpoint_role_v3(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        uint32_t target_role,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    auto* ctx = static_cast<S2cCallbackContext*>(user_data);
    JNIEnv* env = ctx->env;
    jclass handler_class = env->GetObjectClass(ctx->handler);
    if (handler_class == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }

    jclass item_view_class = env->FindClass("org/kmipkit/extensions/ServerRequestHandler$ItemView");
    jmethodID item_view_init = env->GetMethodID(item_view_class, "<init>", "(J[B)V");
    jbyteArray item_id_arr = nullptr;
    if (item_view != nullptr && item_view->unique_batch_item_id_data != nullptr) {
        bool ok = false;
        item_id_arr = safe_new_byte_array(
                env, item_view->unique_batch_item_id_data,
                item_view->unique_batch_item_id_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }
    jobject item_obj = env->NewObject(item_view_class, item_view_init,
            item_view ? static_cast<jlong>(item_view->operation) : 0, item_id_arr);
    if (item_id_arr != nullptr) env->DeleteLocalRef(item_id_arr);

    jmethodID handle_method = env->GetMethodID(handler_class, "handleSetEndpointRole",
            "(Lorg/kmipkit/extensions/ServerRequestHandler$ItemView;J)Lorg/kmipkit/extensions/S2cOperationResult;");
    jobject jResult = env->CallObjectMethod(ctx->handler, handle_method, item_obj,
            static_cast<jlong>(target_role));
    uint32_t status = populate_s2c_operation_result(env, ctx, jResult, out_result);
    if (jResult != nullptr) env->DeleteLocalRef(jResult);

    env->DeleteLocalRef(item_obj);
    env->DeleteLocalRef(item_view_class);
    env->DeleteLocalRef(handler_class);

    return status;
}

static uint32_t s2c_handle_set_endpoint_role_v5(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        uint32_t target_role,
        const uint8_t* vendor_identification_data, uint64_t vendor_identification_length,
        uint32_t* out_role, kmipkit_byte_span_v1_t* out_vendor,
        kmipkit_s2c_operation_result_v1_t* out_result) {
    auto* ctx = static_cast<S2cCallbackContext*>(user_data);
    JNIEnv* env = ctx->env;
    jclass handler_class = env->GetObjectClass(ctx->handler);
    if (handler_class == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }

    jclass item_view_class = env->FindClass("org/kmipkit/extensions/ServerRequestHandler$ItemView");
    jmethodID item_view_init = env->GetMethodID(item_view_class, "<init>", "(J[B)V");
    jbyteArray item_id_arr = nullptr;
    if (item_view != nullptr && item_view->unique_batch_item_id_data != nullptr) {
        bool ok = false;
        item_id_arr = safe_new_byte_array(
                env, item_view->unique_batch_item_id_data,
                item_view->unique_batch_item_id_length, &ok);
        if (!ok) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(item_view_class);
            env->DeleteLocalRef(handler_class);
            return populate_s2c_operation_result(env, ctx, nullptr, out_result);
        }
    }
    jobject item_obj = env->NewObject(item_view_class, item_view_init,
            item_view ? static_cast<jlong>(item_view->operation) : 0, item_id_arr);
    if (item_id_arr != nullptr) env->DeleteLocalRef(item_id_arr);

    jstring request_vendor = nullptr;
    if (vendor_identification_data != nullptr && !utf8_to_java_string(
            env, vendor_identification_data, vendor_identification_length, &request_vendor)) {
        env->DeleteLocalRef(item_obj);
        env->DeleteLocalRef(item_view_class);
        env->DeleteLocalRef(handler_class);
        return populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }
    jclass response_class = env->FindClass("org/kmipkit/extensions/S2cEndpointRoleResponse");
    jmethodID response_init = env->GetMethodID(response_class, "<init>", "(J)V");
    jobject response = env->NewObject(response_class, response_init, static_cast<jlong>(target_role));
    jmethodID handle_method = env->GetMethodID(handler_class, "handleSetEndpointRole",
            "(Lorg/kmipkit/extensions/ServerRequestHandler$ItemView;JLjava/lang/String;Lorg/kmipkit/extensions/S2cEndpointRoleResponse;)Lorg/kmipkit/extensions/S2cOperationResult;");
    jobject jResult = env->CallObjectMethod(ctx->handler, handle_method, item_obj,
            static_cast<jlong>(target_role), request_vendor, response);
    uint32_t status = populate_s2c_operation_result(env, ctx, jResult, out_result);
    if (jResult != nullptr) env->DeleteLocalRef(jResult);
    if (status == 0) {
        jmethodID role_get = env->GetMethodID(response_class, "endpointRole", "()J");
        jmethodID vendor_get = env->GetMethodID(response_class, "vendorIdentification", "()Ljava/lang/String;");
        *out_role = static_cast<uint32_t>(env->CallLongMethod(response, role_get));
        jstring vendor = static_cast<jstring>(env->CallObjectMethod(response, vendor_get));
        ctx->response_vendor.clear();
        out_vendor->data = nullptr;
        out_vendor->length = 0;
        if (vendor != nullptr) {
            if (java_string_to_utf8(env, vendor, ctx->response_vendor)) {
                static const uint8_t empty = 0;
                out_vendor->data = ctx->response_vendor.empty() ? &empty : ctx->response_vendor.data();
                out_vendor->length = static_cast<uint64_t>(ctx->response_vendor.size());
            }
            env->DeleteLocalRef(vendor);
        }
        if (env->ExceptionCheck()) status = populate_s2c_operation_result(env, ctx, nullptr, out_result);
    }
    if (request_vendor != nullptr) env->DeleteLocalRef(request_vendor);
    env->DeleteLocalRef(response);
    env->DeleteLocalRef(response_class);


    env->DeleteLocalRef(item_obj);
    env->DeleteLocalRef(item_view_class);
    env->DeleteLocalRef(handler_class);

    return status;
}

static uint32_t s2c_handle_set_endpoint_role(
        void* user_data,
        const kmipkit_server_request_item_view_v1_t* item_view,
        uint32_t target_role) {
    return s2c_handle_set_endpoint_role_v3(user_data, item_view, target_role, nullptr);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_serverRequestDispatcherDispatchV2(
        JNIEnv* env, jclass, jlong raw_dispatcher, jlong raw_batch, jobject handler) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_dispatcher == 0 || raw_batch == 0 || handler == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        S2cCallbackContext ctx{};
        ctx.env = env;
        ctx.handler = handler;
        kmipkit_server_request_handler_v2_t handler_v2{};
        handler_v2.struct_size = static_cast<uint32_t>(sizeof(handler_v2));
        handler_v2.abi_version = 2;
        handler_v2.user_data = &ctx;
        handler_v2.handle_discover_versions = s2c_handle_discover_versions;
        handler_v2.handle_notify = s2c_handle_notify;
        handler_v2.handle_put = s2c_handle_put;
        handler_v2.handle_query = s2c_handle_query;
        handler_v2.handle_set_endpoint_role = s2c_handle_set_endpoint_role;

        return return_handle<kmipkit_response_message_t>(env, [&](auto output) {
            return kmipkit_server_request_dispatcher_dispatch_v2(
                    from_java_handle<kmipkit_server_request_dispatcher_t>(raw_dispatcher),
                    from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch),
                    &handler_v2, output);
        });
    });
}

static bool capture_undo_exception(S2cCallbackContext& ctx) {
    if (!ctx.env->ExceptionCheck()) return false;
    jthrowable error = ctx.env->ExceptionOccurred();
    ctx.env->ExceptionClear();
    if (ctx.transaction_error == nullptr) {
        ctx.transaction_error = error;
    } else {
        ctx.env->DeleteLocalRef(error);
    }
    return true;
}

static jmethodID undo_method(S2cCallbackContext& ctx, const char* name, const char* signature) {
    jclass type = ctx.env->GetObjectClass(ctx.handler);
    if (type == nullptr) return nullptr;
    jmethodID method = ctx.env->GetMethodID(type, name, signature);
    ctx.env->DeleteLocalRef(type);
    return method;
}

static uint8_t s2c_begin_undo_batch(void* user_data) {
    auto& ctx = *static_cast<S2cCallbackContext*>(user_data);
    jmethodID method = undo_method(ctx, "beginUndoBatch", "()Z");
    jboolean started = method == nullptr ? JNI_FALSE : ctx.env->CallBooleanMethod(ctx.handler, method);
    return !capture_undo_exception(ctx) && started == JNI_TRUE ? 1 : 0;
}

static void s2c_rollback_undo_batch(void* user_data) {
    auto& ctx = *static_cast<S2cCallbackContext*>(user_data);
    jmethodID method = undo_method(ctx, "rollbackUndoBatch", "()V");
    if (method != nullptr) ctx.env->CallVoidMethod(ctx.handler, method);
    capture_undo_exception(ctx);
}

static void s2c_commit_undo_batch(void* user_data) {
    auto& ctx = *static_cast<S2cCallbackContext*>(user_data);
    jmethodID method = undo_method(ctx, "commitUndoBatch", "()V");
    if (method != nullptr) ctx.env->CallVoidMethod(ctx.handler, method);
    if (capture_undo_exception(ctx)) s2c_rollback_undo_batch(user_data);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_serverRequestDispatcherDispatchV3(
        JNIEnv* env, jclass, jlong raw_dispatcher, jlong raw_batch, jobject handler) {
    return guarded<jlong>(env, 0, [&] {
        if (raw_dispatcher == 0 || raw_batch == 0 || handler == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        S2cCallbackContext ctx{};
        ctx.env = env;
        ctx.handler = handler;
        kmipkit_server_request_handler_v9_t handler_v9{};
        handler_v9.struct_size = static_cast<uint32_t>(sizeof(handler_v9));
        handler_v9.abi_version = 9;
        handler_v9.handle_query_v4 = s2c_handle_query_v9;
        auto& handler_v8 = handler_v9.base;
        handler_v8.struct_size = static_cast<uint32_t>(sizeof(handler_v8));
        handler_v8.abi_version = 8;
        handler_v8.begin_undo_batch = s2c_begin_undo_batch;
        handler_v8.commit_undo_batch = s2c_commit_undo_batch;
        handler_v8.rollback_undo_batch = s2c_rollback_undo_batch;
        auto& handler_v7 = handler_v8.base;
        handler_v7.struct_size = static_cast<uint32_t>(sizeof(handler_v7));
        handler_v7.abi_version = 7;
        handler_v7.handle_query_v3 = s2c_handle_query_v7;
        handler_v7.handle_notify_v2 = s2c_handle_notify_v2;
        auto& handler_v6 = handler_v7.base;
        handler_v6.struct_size = static_cast<uint32_t>(sizeof(handler_v6));
        handler_v6.abi_version = 6;
        handler_v6.handle_query = s2c_handle_query_v6;
        auto& handler_v5 = handler_v6.base;
        handler_v5.struct_size = static_cast<uint32_t>(sizeof(handler_v5));
        handler_v5.abi_version = 5;
        handler_v5.user_data = &ctx;
        handler_v5.handle_discover_versions = s2c_handle_discover_versions_v4;
        handler_v5.handle_notify = s2c_handle_notify_v5;
        handler_v5.handle_put = s2c_handle_put_v3;
        handler_v5.handle_set_endpoint_role = s2c_handle_set_endpoint_role_v5;

        kmipkit_response_message_t* output = nullptr;
        const int32_t status = kmipkit_server_request_dispatcher_dispatch_v9(
                from_java_handle<kmipkit_server_request_dispatcher_t>(raw_dispatcher),
                from_java_handle<kmipkit_incoming_server_batch_t>(raw_batch),
                &handler_v9, &output);
        if (ctx.transaction_error != nullptr) {
            if (output != nullptr) kmipkit_response_message_release(output);
            env->Throw(ctx.transaction_error);
            env->DeleteLocalRef(ctx.transaction_error);
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_response_message_t>(env, [&](auto slot) {
            *slot = output;
            return status;
        });
    });
}

JNIEXPORT jintArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cDiscoverVersionsNegotiate(
        JNIEnv* env, jclass, jint req_maj, jint req_min, jintArray packed_arr) {
    return guarded<jintArray>(env, nullptr, [&] {
        if (req_maj < 0 || req_maj > 0xFFFF || req_min < 0 || req_min > 0xFFFF || packed_arr == nullptr) {
            throw_invalid_input(env);
            return static_cast<jintArray>(nullptr);
        }
        jsize len = env->GetArrayLength(packed_arr);
        std::vector<uint32_t> supported(len);
        if (len > 0) {
            env->GetIntArrayRegion(packed_arr, 0, len, reinterpret_cast<jint*>(supported.data()));
        }
        uint32_t neg_maj = 0;
        uint32_t neg_min = 0;
        int32_t status = kmipkit_s2c_discover_versions_negotiate(
                static_cast<uint32_t>(req_maj), static_cast<uint32_t>(req_min),
                supported.empty() ? nullptr : supported.data(),
                static_cast<uint32_t>(supported.size()),
                &neg_maj, &neg_min);
        if (status == KMIPKIT_ERROR_COMPATIBILITY_MISMATCH) {
            return static_cast<jintArray>(nullptr);
        }
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jintArray>(nullptr);
        }
        jintArray res = env->NewIntArray(2);
        if (res == nullptr) return static_cast<jintArray>(nullptr);
        jint vals[2] = {static_cast<jint>(neg_maj), static_cast<jint>(neg_min)};
        env->SetIntArrayRegion(res, 0, 2, vals);
        return res;
    });
}

JNIEXPORT jintArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cDiscoverVersionsNegotiateList(
        JNIEnv* env, jclass, jintArray requested, jintArray supported) {
    return guarded<jintArray>(env, nullptr, [&] {
        auto read = [&](jintArray input, std::vector<kmipkit_protocol_version_v1_t>& output) {
            if (input == nullptr || env->GetArrayLength(input) % 2 != 0) {
                throw_invalid_input(env);
                return false;
            }
            const jsize len = env->GetArrayLength(input);
            std::vector<jint> flat(len);
            if (len > 0) env->GetIntArrayRegion(input, 0, len, flat.data());
            if (env->ExceptionCheck()) return false;
            output.reserve(len / 2);
            for (jsize i = 0; i < len; i += 2) output.push_back({flat[i], flat[i + 1]});
            return true;
        };
        std::vector<kmipkit_protocol_version_v1_t> request, local;
        if (!read(requested, request) || !read(supported, local)) return static_cast<jintArray>(nullptr);
        std::vector<kmipkit_protocol_version_v1_t> output(local.size());
        uint32_t count = 0;
        if (!check_status(env, [&] {
            return kmipkit_s2c_discover_versions_negotiate_v2(
                    request.data(), request.size(), local.data(), local.size(),
                    output.data(), output.size(), &count);
        })) return static_cast<jintArray>(nullptr);
        std::vector<jint> flat;
        flat.reserve(count * 2);
        for (uint32_t i = 0; i < count; ++i) {
            flat.push_back(output[i].major);
            flat.push_back(output[i].minor);
        }
        jintArray result = env->NewIntArray(static_cast<jsize>(flat.size()));
        if (result != nullptr && !flat.empty()) {
            env->SetIntArrayRegion(result, 0, static_cast<jsize>(flat.size()), flat.data());
        }
        return result;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cPutEffectiveFunction(
        JNIEnv* env, jclass, jlong req_put_fn, jboolean exists) {
    return guarded<jlong>(env, 0, [&] {
        if (req_put_fn < 0 || static_cast<uint64_t>(req_put_fn) > 0xFFFF'FFFFULL) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        uint32_t eff = 0;
        int32_t status = kmipkit_s2c_put_effective_function(
                static_cast<uint32_t>(req_put_fn),
                static_cast<uint8_t>(exists == JNI_TRUE),
                &eff);
        if (status != 0) {
            throw_status(env, status);
            return static_cast<jlong>(0);
        }
        return static_cast<jlong>(eff);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cQueryRespondTtlv(
        JNIEnv* env, jclass, jlong query_flags, jbyteArray vendor_id) {
    return guarded<jlong>(env, 0, [&] {
        if (query_flags < 0 || static_cast<uint64_t>(query_flags) > 0xFFFF'FFFFULL) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        std::vector<uint8_t> vendor_buf;
        if (vendor_id != nullptr && !read_bytes(env, vendor_id, 16 * 1024 * 1024, vendor_buf)) {
            return static_cast<jlong>(0);
        }
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_s2c_query_respond_ttlv(
                    static_cast<uint32_t>(query_flags),
                    vendor_buf.empty() ? nullptr : vendor_buf.data(),
                    static_cast<uint64_t>(vendor_buf.size()),
                    output);
        });
    });
}

static jlong build_s2c_query_response(
        JNIEnv* env, kmipkit_protocol_version_v1_t version, jlong query_flags,
        jlongArray ops_arr, jlongArray ots_arr, jbyteArray vendor_id,
        jlongArray exts_arr, jlongArray information_arr) {
    if (query_flags < 0 || static_cast<uint64_t>(query_flags) > 0xFFFF'FFFFULL) {
        throw_invalid_input(env);
        return static_cast<jlong>(0);
    }
    auto extract_u32_vec = [&](jlongArray arr, std::vector<uint32_t>& out) -> bool {
        if (arr == nullptr) return true;
        jsize len = env->GetArrayLength(arr);
        if (len > 1024) {
            throw_java(env, "org/kmipkit/InvalidInputException", "capabilities count exceeds limit");
            return false;
        }
        std::vector<jlong> buf(len);
        if (len != 0) env->GetLongArrayRegion(arr, 0, len, buf.data());
        if (env->ExceptionCheck()) return false;
        out.resize(len);
        for (jsize i = 0; i < len; ++i) {
            if (buf[i] < 0 || static_cast<uint64_t>(buf[i]) > 0xFFFF'FFFFULL) {
                throw_invalid_input(env);
                return false;
            }
            out[i] = static_cast<uint32_t>(buf[i]);
        }
        return true;
    };
    std::vector<uint32_t> ops_vec;
    std::vector<uint32_t> ots_vec;
    std::vector<uint32_t> exts_vec;
    if (!extract_u32_vec(ops_arr, ops_vec)) return static_cast<jlong>(0);
    if (!extract_u32_vec(ots_arr, ots_vec)) return static_cast<jlong>(0);
    if (!extract_u32_vec(exts_arr, exts_vec)) return static_cast<jlong>(0);

    std::vector<uint8_t> vendor_buf;
    if (vendor_id != nullptr && !read_bytes(env, vendor_id, 16 * 1024 * 1024, vendor_buf)) {
        return static_cast<jlong>(0);
    }

    std::vector<kmipkit_extension_information_t*> handles;
    if (!read_s2c_extension_information(env, information_arr, handles)) return 0;

    kmipkit_s2c_capabilities_v2_t capabilities{};
    capabilities.struct_size = static_cast<uint32_t>(sizeof(capabilities));
    capabilities.abi_version = 2;
    capabilities.extension_information = handles.empty() ? nullptr : handles.data();
    capabilities.extension_information_count = static_cast<uint32_t>(handles.size());
    auto& caps = capabilities.base;
    caps.struct_size = static_cast<uint32_t>(sizeof(caps));
    caps.abi_version = 1;
    caps.operations = ops_vec.empty() ? nullptr : ops_vec.data();
    caps.operations_count = static_cast<uint32_t>(ops_vec.size());
    caps.object_types = ots_vec.empty() ? nullptr : ots_vec.data();
    caps.object_types_count = static_cast<uint32_t>(ots_vec.size());
    caps.vendor_identification_data = vendor_buf.empty() ? nullptr : vendor_buf.data();
    caps.vendor_identification_length = static_cast<uint64_t>(vendor_buf.size());
    caps.extension_tags = exts_vec.empty() ? nullptr : exts_vec.data();
    caps.extension_tags_count = static_cast<uint32_t>(exts_vec.size());
    caps.reserved = 0;

    return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
        return kmipkit_s2c_query_respond_with_capabilities_v2(
                static_cast<uint32_t>(query_flags), version, &capabilities, output);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cQueryRespondWithCapabilities(
        JNIEnv* env, jclass, jlong query_flags, jlongArray ops_arr, jlongArray ots_arr,
        jbyteArray vendor_id, jlongArray exts_arr) {
    return guarded<jlong>(env, 0, [&] {
        return build_s2c_query_response(env, {2, 1}, query_flags,
                ops_arr, ots_arr, vendor_id, exts_arr, nullptr);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cQueryRespondWithCapabilitiesV2(
        JNIEnv* env, jclass, jint major, jint minor, jlong query_flags,
        jlongArray ops_arr, jlongArray ots_arr, jbyteArray vendor_id,
        jlongArray exts_arr, jlongArray information_arr) {
    return guarded<jlong>(env, 0, [&] {
        return build_s2c_query_response(env, {major, minor}, query_flags,
                ops_arr, ots_arr, vendor_id, exts_arr, information_arr);
    });
}

static jlong s2c_query_respond_caps_v3_impl(
        JNIEnv* env, jint major, jint minor, bool use_function_array,
        jlong query_flags, jlongArray query_functions_arr,
        jlongArray ops_arr, jlongArray ots_arr, jbyteArray vendor_id,
        jlongArray exts_arr, jlongArray information_arr, jlong raw_server_info,
        jobjectArray app_namespaces_arr, jlongArray attestation_types_arr,
        jlongArray rng_params_arr, jlongArray profile_info_arr,
        jlongArray validation_info_arr, jlongArray capability_info_arr,
        jlongArray client_reg_methods_arr, jlong raw_defaults_info,
        jlong raw_protection_masks, jlongArray credential_info_arr) {
    if (!use_function_array && (query_flags < 0 || static_cast<uint64_t>(query_flags) > 0xFFFF'FFFFULL)) {
        throw_invalid_input(env);
        return static_cast<jlong>(0);
    }
    if (use_function_array && query_functions_arr == nullptr) {
        throw_invalid_input(env);
        return static_cast<jlong>(0);
    }
    auto extract_u32_vec = [&](jlongArray arr, std::vector<uint32_t>& out, size_t max_len) -> bool {
        if (arr == nullptr) return true;
        jsize len = env->GetArrayLength(arr);
        if (static_cast<size_t>(len) > max_len) {
            throw_java(env, "org/kmipkit/InvalidInputException", "capabilities count exceeds limit");
            return false;
        }
        std::vector<jlong> buf(len);
        if (len != 0) env->GetLongArrayRegion(arr, 0, len, buf.data());
        if (env->ExceptionCheck()) return false;
        out.resize(len);
        for (jsize i = 0; i < len; ++i) {
            if (buf[i] < 0 || static_cast<uint64_t>(buf[i]) > 0xFFFF'FFFFULL) {
                throw_invalid_input(env);
                return false;
            }
            out[i] = static_cast<uint32_t>(buf[i]);
        }
        return true;
    };
    std::vector<uint32_t> qfns_vec, ops_vec, ots_vec, exts_vec, att_vec, reg_vec;
    if ((use_function_array && !extract_u32_vec(query_functions_arr, qfns_vec, 100000))
            || !extract_u32_vec(ops_arr, ops_vec, 1024)
            || !extract_u32_vec(ots_arr, ots_vec, 1024)
            || !extract_u32_vec(exts_arr, exts_vec, 1024)
            || !extract_u32_vec(attestation_types_arr, att_vec, 1024)
            || !extract_u32_vec(client_reg_methods_arr, reg_vec, 1024)) {
        return static_cast<jlong>(0);
    }
    std::vector<uint8_t> vendor_buf;
    if (vendor_id != nullptr && !read_bytes(env, vendor_id, 16 * 1024 * 1024, vendor_buf)) {
        return static_cast<jlong>(0);
    }
    std::vector<kmipkit_extension_information_t*> ext_handles;
    if (!read_s2c_extension_information(env, information_arr, ext_handles)) return static_cast<jlong>(0);

    std::vector<kmipkit_ttlv_structure_t*> rng_handles, prof_handles, val_handles, cap_handles, cred_handles;
    if (!read_s2c_structure_handles(env, rng_params_arr, rng_handles)
            || !read_s2c_structure_handles(env, profile_info_arr, prof_handles)
            || !read_s2c_structure_handles(env, validation_info_arr, val_handles)
            || !read_s2c_structure_handles(env, capability_info_arr, cap_handles)
            || !read_s2c_structure_handles(env, credential_info_arr, cred_handles)) {
        return static_cast<jlong>(0);
    }

    std::vector<std::vector<uint8_t>> ns_bytes;
    std::vector<kmipkit_byte_span_v1_t> ns_spans;
    if (app_namespaces_arr != nullptr) {
        jsize ns_len = env->GetArrayLength(app_namespaces_arr);
        if (ns_len > 1024) {
            throw_status(env, KMIPKIT_ERROR_RESOURCE_LIMIT);
            return static_cast<jlong>(0);
        }
        ns_bytes.resize(static_cast<size_t>(ns_len));
        ns_spans.resize(static_cast<size_t>(ns_len));
        for (jsize i = 0; i < ns_len; ++i) {
            auto s = static_cast<jstring>(env->GetObjectArrayElement(app_namespaces_arr, i));
            if (s == nullptr) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
            bool ok = java_string_to_utf8(env, s, ns_bytes[static_cast<size_t>(i)]);
            env->DeleteLocalRef(s);
            if (!ok) return static_cast<jlong>(0);
            static const uint8_t kEmptyNs = 0;
            const auto& buf = ns_bytes[static_cast<size_t>(i)];
            ns_spans[static_cast<size_t>(i)] = kmipkit_byte_span_v1_t{
                buf.empty() ? &kEmptyNs : buf.data(),
                static_cast<uint64_t>(buf.size()),
            };
        }
    }

    kmipkit_s2c_capabilities_v3_t caps_v3{};
    caps_v3.struct_size = static_cast<uint32_t>(sizeof(caps_v3));
    caps_v3.abi_version = 3;
    auto& caps_v2 = caps_v3.base;
    caps_v2.struct_size = static_cast<uint32_t>(sizeof(caps_v2));
    caps_v2.abi_version = 2;
    caps_v2.extension_information = ext_handles.empty() ? nullptr : ext_handles.data();
    caps_v2.extension_information_count = static_cast<uint32_t>(ext_handles.size());
    auto& caps = caps_v2.base;
    caps.struct_size = static_cast<uint32_t>(sizeof(caps));
    caps.abi_version = 1;
    caps.operations = ops_vec.empty() ? nullptr : ops_vec.data();
    caps.operations_count = static_cast<uint32_t>(ops_vec.size());
    caps.object_types = ots_vec.empty() ? nullptr : ots_vec.data();
    caps.object_types_count = static_cast<uint32_t>(ots_vec.size());
    caps.vendor_identification_data = vendor_buf.empty() ? nullptr : vendor_buf.data();
    caps.vendor_identification_length = static_cast<uint64_t>(vendor_buf.size());
    caps.extension_tags = exts_vec.empty() ? nullptr : exts_vec.data();
    caps.extension_tags_count = static_cast<uint32_t>(exts_vec.size());

    caps_v3.server_information = raw_server_info == 0 ? nullptr : from_java_handle<kmipkit_ttlv_structure_t>(raw_server_info);
    caps_v3.application_namespaces = ns_spans.empty() ? nullptr : ns_spans.data();
    caps_v3.application_namespaces_count = static_cast<uint32_t>(ns_spans.size());
    caps_v3.attestation_types = att_vec.empty() ? nullptr : att_vec.data();
    caps_v3.attestation_types_count = static_cast<uint32_t>(att_vec.size());
    caps_v3.rng_parameters = rng_handles.empty() ? nullptr : rng_handles.data();
    caps_v3.rng_parameters_count = static_cast<uint32_t>(rng_handles.size());
    caps_v3.profile_information = prof_handles.empty() ? nullptr : prof_handles.data();
    caps_v3.profile_information_count = static_cast<uint32_t>(prof_handles.size());
    caps_v3.validation_information = val_handles.empty() ? nullptr : val_handles.data();
    caps_v3.validation_information_count = static_cast<uint32_t>(val_handles.size());
    caps_v3.capability_information = cap_handles.empty() ? nullptr : cap_handles.data();
    caps_v3.capability_information_count = static_cast<uint32_t>(cap_handles.size());
    caps_v3.client_registration_methods = reg_vec.empty() ? nullptr : reg_vec.data();
    caps_v3.client_registration_methods_count = static_cast<uint32_t>(reg_vec.size());
    caps_v3.defaults_information = raw_defaults_info == 0 ? nullptr : from_java_handle<kmipkit_ttlv_structure_t>(raw_defaults_info);
    caps_v3.protection_storage_masks = raw_protection_masks == 0 ? nullptr : from_java_handle<kmipkit_ttlv_structure_t>(raw_protection_masks);
    caps_v3.credential_information = cred_handles.empty() ? nullptr : cred_handles.data();
    caps_v3.credential_information_count = static_cast<uint32_t>(cred_handles.size());

    kmipkit_protocol_version_v1_t ver{static_cast<int32_t>(major), static_cast<int32_t>(minor)};
    return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
        if (use_function_array) {
            return kmipkit_s2c_query_respond_with_capabilities_v4(
                    qfns_vec.empty() ? nullptr : qfns_vec.data(),
                    static_cast<uint64_t>(qfns_vec.size()), ver, &caps_v3, output);
        }
        return kmipkit_s2c_query_respond_with_capabilities_v3(
                static_cast<uint32_t>(query_flags), ver, &caps_v3, output);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cQueryRespondWithCapabilitiesV3(
        JNIEnv* env, jclass, jint major, jint minor, jlong query_flags,
        jlongArray ops_arr, jlongArray ots_arr, jbyteArray vendor_id,
        jlongArray exts_arr, jlongArray information_arr, jlong raw_server_info,
        jobjectArray app_namespaces_arr, jlongArray attestation_types_arr,
        jlongArray rng_params_arr, jlongArray profile_info_arr,
        jlongArray validation_info_arr, jlongArray capability_info_arr,
        jlongArray client_reg_methods_arr, jlong raw_defaults_info,
        jlong raw_protection_masks, jlongArray credential_info_arr) {
    return guarded<jlong>(env, 0, [&] {
        return s2c_query_respond_caps_v3_impl(
                env, major, minor, false, query_flags, nullptr,
                ops_arr, ots_arr, vendor_id, exts_arr, information_arr, raw_server_info,
                app_namespaces_arr, attestation_types_arr, rng_params_arr, profile_info_arr,
                validation_info_arr, capability_info_arr, client_reg_methods_arr,
                raw_defaults_info, raw_protection_masks, credential_info_arr);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cQueryRespondWithCapabilitiesV4(
        JNIEnv* env, jclass, jint major, jint minor, jlongArray query_functions_arr,
        jlongArray ops_arr, jlongArray ots_arr, jbyteArray vendor_id,
        jlongArray exts_arr, jlongArray information_arr, jlong raw_server_info,
        jobjectArray app_namespaces_arr, jlongArray attestation_types_arr,
        jlongArray rng_params_arr, jlongArray profile_info_arr,
        jlongArray validation_info_arr, jlongArray capability_info_arr,
        jlongArray client_reg_methods_arr, jlong raw_defaults_info,
        jlong raw_protection_masks, jlongArray credential_info_arr) {
    return guarded<jlong>(env, 0, [&] {
        return s2c_query_respond_caps_v3_impl(
                env, major, minor, true, 0, query_functions_arr,
                ops_arr, ots_arr, vendor_id, exts_arr, information_arr, raw_server_info,
                app_namespaces_arr, attestation_types_arr, rng_params_arr, profile_info_arr,
                validation_info_arr, capability_info_arr, client_reg_methods_arr,
                raw_defaults_info, raw_protection_masks, credential_info_arr);
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cNotifyRequestValidate(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        auto* item = from_java_handle<kmipkit_request_batch_item_view_t>(raw_item);
        if (item == nullptr) {
            throw_invalid_input(env);
            return JNI_FALSE;
        }
        int32_t status = kmipkit_s2c_notify_request_validate(item);
        return status == 0 ? JNI_TRUE : JNI_FALSE;
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cPutRequestValidate(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        auto* item = from_java_handle<kmipkit_request_batch_item_view_t>(raw_item);
        if (item == nullptr) {
            throw_invalid_input(env);
            return JNI_FALSE;
        }
        int32_t status = kmipkit_s2c_put_request_validate(item);
        return status == 0 ? JNI_TRUE : JNI_FALSE;
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cQueryRequestValidate(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        auto* item = from_java_handle<kmipkit_request_batch_item_view_t>(raw_item);
        if (item == nullptr) {
            throw_invalid_input(env);
            return JNI_FALSE;
        }
        int32_t status = kmipkit_s2c_query_request_validate(item);
        return status == 0 ? JNI_TRUE : JNI_FALSE;
    });
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cDiscoverVersionsRequestValidate(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jboolean>(env, JNI_FALSE, [&] {
        auto* item = from_java_handle<kmipkit_request_batch_item_view_t>(raw_item);
        if (item == nullptr) {
            throw_invalid_input(env);
            return JNI_FALSE;
        }
        int32_t status = kmipkit_s2c_discover_versions_request_validate(item);
        return status == 0 ? JNI_TRUE : JNI_FALSE;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_s2cBuildResponseTtlv(
        JNIEnv* env, jclass, jint major, jint minor, jlongArray raw_items) {
    return guarded<jlong>(env, 0, [&] {
        if (major < 0 || major > 0xFFFF || minor < 0 || minor > 0xFFFF || raw_items == nullptr) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        jsize count = env->GetArrayLength(raw_items);
        std::vector<jlong> handles(count);
        env->GetLongArrayRegion(raw_items, 0, count, handles.data());
        std::vector<kmipkit_ttlv_structure_t*> item_ptrs(count);
        for (jsize i = 0; i < count; ++i) {
            item_ptrs[i] = from_java_handle<kmipkit_ttlv_structure_t>(handles[i]);
            if (item_ptrs[i] == nullptr) {
                throw_invalid_input(env);
                return static_cast<jlong>(0);
            }
        }
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_s2c_build_response_ttlv(
                    major, minor,
                    item_ptrs.empty() ? nullptr : item_ptrs.data(),
                    static_cast<uint64_t>(item_ptrs.size()),
                    output);
        });
    });
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseCancelV1(
        JNIEnv* env, jclass, jlong raw_item) {
    return read_async_response_v1_for<kmipkit_client_batch_item_response_t>(
            env, raw_item, kmipkit_client_batch_item_response_cancel_v1);
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponsePollV1(
        JNIEnv* env, jclass, jlong raw_item) {
    return read_async_response_v1_for<kmipkit_client_batch_item_response_t>(
            env, raw_item, kmipkit_client_batch_item_response_poll_v1);
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseProcessV1(
        JNIEnv* env, jclass, jlong raw_item) {
    return read_async_response_v1_for<kmipkit_client_batch_item_response_t>(
            env, raw_item, kmipkit_client_batch_item_response_process_v1);
}

JNIEXPORT jlongArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseQueryAsyncRequestsV1(
        JNIEnv* env, jclass, jlong raw_item) {
    return read_async_response_v1_for<kmipkit_client_batch_item_response_t>(
            env, raw_item, kmipkit_client_batch_item_response_query_async_requests_v1);
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_withClientBatchItemResponseCancelCorrelationValueV1(
        JNIEnv* env, jclass, jlong raw_item, jobject callback) {
    return with_async_correlation_v1_for<kmipkit_client_batch_item_response_t>(
            env, raw_item, callback, kmipkit_client_batch_item_response_cancel_v1);
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_withClientBatchItemResponsePollCorrelationValueV1(
        JNIEnv* env, jclass, jlong raw_item, jobject callback) {
    return with_async_correlation_v1_for<kmipkit_client_batch_item_response_t>(
            env, raw_item, callback, kmipkit_client_batch_item_response_poll_v1);
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_withClientBatchItemResponseProcessCorrelationValueV1(
        JNIEnv* env, jclass, jlong raw_item, jobject callback) {
    return with_async_correlation_v1_for<kmipkit_client_batch_item_response_t>(
            env, raw_item, callback, kmipkit_client_batch_item_response_process_v1);
}

JNIEXPORT jboolean JNICALL Java_org_kmipkit_NativeExtensionRegistry_withClientBatchItemResponseQueryAsyncRequestsCorrelationValueV1(
        JNIEnv* env, jclass, jlong raw_item, jobject callback) {
    return with_async_correlation_v1_for<kmipkit_client_batch_item_response_t>(
            env, raw_item, callback, kmipkit_client_batch_item_response_query_async_requests_v1);
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseQueryAsyncRequestsEntryCountV1(
        JNIEnv* env, jclass, jlong raw_item) {
    return guarded<jlong>(env, -1, [&] {
        uint8_t present = 0;
        uint64_t count = 0;
        if (!check_status(env, [&] {
                return kmipkit_client_batch_item_response_query_async_requests_entry_count_v1(
                        from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                        &present, &count);
            })) {
            return static_cast<jlong>(-1);
        }
        if (present == 0) {
            return static_cast<jlong>(-1);
        }
        if (count > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
            throw_java(env, "org/kmipkit/ResourceLimitException", "entry count exceeds Java limits");
            return static_cast<jlong>(-1);
        }
        return static_cast<jlong>(count);
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_clientBatchItemResponseQueryAsyncRequestsEntryAtV1(
        JNIEnv* env, jclass, jlong raw_item, jlong index) {
    return guarded<jlong>(env, 0, [&] {
        if (index < 0) {
            throw_invalid_input(env);
            return static_cast<jlong>(0);
        }
        uint8_t present = 0;
        kmipkit_async_request_entry_t* entry = nullptr;
        if (!check_status(env, [&] {
                return kmipkit_client_batch_item_response_query_async_requests_entry_at_v1(
                        from_java_handle<kmipkit_client_batch_item_response_t>(raw_item),
                        static_cast<uint64_t>(index), &present, &entry);
            })) {
            return static_cast<jlong>(0);
        }
        return present == 0 ? static_cast<jlong>(0) : to_java_handle(entry);
    });
}

JNIEXPORT jobjectArray JNICALL Java_org_kmipkit_NativeExtensionRegistry_asyncRequestEntryMetadataV1(
        JNIEnv* env, jclass, jlong raw_entry) {
    return guarded<jobjectArray>(env, nullptr, [&] {
        kmipkit_async_request_entry_v1_t metadata{};
        if (!check_status(env, [&] {
                return kmipkit_async_request_entry_metadata_v1(
                        from_java_handle<kmipkit_async_request_entry_t>(raw_entry), &metadata);
            })) {
            return static_cast<jobjectArray>(nullptr);
        }
        const std::vector<jlong> values = {
            static_cast<jlong>(metadata.operation),
            static_cast<jlong>(metadata.processing_stage),
            static_cast<jlong>(metadata.submission_date),
            static_cast<jlong>(metadata.has_result_status),
            static_cast<jlong>(metadata.result_status),
            static_cast<jlong>(metadata.has_result_reason),
            static_cast<jlong>(metadata.result_reason),
            static_cast<jlong>(metadata.has_batch_item),
            static_cast<jlong>(metadata.has_result_message)};
        jlongArray numbers = make_long_array(env, values);
        if (numbers == nullptr || env->ExceptionCheck()) return static_cast<jobjectArray>(nullptr);
        jbyteArray correlation = span_to_java_bytes(env, 1, metadata.asynchronous_correlation_value);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(numbers);
            return static_cast<jobjectArray>(nullptr);
        }
        jbyteArray message = span_to_java_bytes(
                env, static_cast<uint8_t>(metadata.has_result_message), metadata.result_message);
        if (env->ExceptionCheck()) {
            env->DeleteLocalRef(numbers);
            if (correlation != nullptr) env->DeleteLocalRef(correlation);
            return static_cast<jobjectArray>(nullptr);
        }
        jclass obj_class = env->FindClass("java/lang/Object");
        if (obj_class == nullptr) {
            env->DeleteLocalRef(numbers);
            if (correlation != nullptr) env->DeleteLocalRef(correlation);
            if (message != nullptr) env->DeleteLocalRef(message);
            return static_cast<jobjectArray>(nullptr);
        }
        jobjectArray out = env->NewObjectArray(3, obj_class, nullptr);
        env->DeleteLocalRef(obj_class);
        if (out == nullptr) {
            env->DeleteLocalRef(numbers);
            if (correlation != nullptr) env->DeleteLocalRef(correlation);
            if (message != nullptr) env->DeleteLocalRef(message);
            return static_cast<jobjectArray>(nullptr);
        }
        env->SetObjectArrayElement(out, 0, numbers);
        env->SetObjectArrayElement(out, 1, correlation);
        env->SetObjectArrayElement(out, 2, message);
        env->DeleteLocalRef(numbers);
        if (correlation != nullptr) env->DeleteLocalRef(correlation);
        if (message != nullptr) env->DeleteLocalRef(message);
        return out;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_NativeExtensionRegistry_asyncRequestEntryBatchItemTtlvV1(
        JNIEnv* env, jclass, jlong raw_entry) {
    return guarded<jlong>(env, 0, [&] {
        uint8_t present = 0;
        kmipkit_ttlv_structure_t* batch_item = nullptr;
        if (!check_status(env, [&] {
                return kmipkit_async_request_entry_batch_item_ttlv_v1(
                        from_java_handle<kmipkit_async_request_entry_t>(raw_entry),
                        &present, &batch_item);
            })) {
            return static_cast<jlong>(0);
        }
        return present == 0 ? static_cast<jlong>(0) : to_java_handle(batch_item);
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_symmetricKeyBuilderSetProtectionStorageMasks(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_masks) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] {
            return kmipkit_symmetric_key_builder_set_protection_storage_masks(
                    from_java_handle<kmipkit_symmetric_key_builder_t>(raw_builder),
                    from_java_handle<kmipkit_ttlv_structure_t>(raw_masks));
        });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_derivationParametersBuilderCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_derivation_parameters_builder_t>(env, [&](auto output) {
            return kmipkit_derivation_parameters_builder_create(output);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_derivationParametersBuilderSetCryptographicParameters(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_parameters) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] {
            return kmipkit_derivation_parameters_builder_set_cryptographic_parameters(
                    from_java_handle<kmipkit_derivation_parameters_builder_t>(raw_builder),
                    from_java_handle<kmipkit_cryptographic_parameters_t>(raw_parameters));
        });
        return 0;
    });
}

namespace {
void derivation_set_bytes(
        JNIEnv* env, jlong raw_builder, jbyteArray raw_bytes,
        int32_t (*setter)(kmipkit_derivation_parameters_builder_t*, const kmipkit_byte_span_v1_t*)) {
    guarded<int>(env, 0, [&] {
        std::vector<uint8_t> bytes;
        kmipkit::secure::VectorWiper wiper(bytes);
        if (!read_bytes(env, raw_bytes, kMaximumTransportInputBytes, bytes)) {
            return 0;
        }
        const kmipkit_byte_span_v1_t span = byte_span(bytes);
        check_status(env, [&] {
            return setter(
                    from_java_handle<kmipkit_derivation_parameters_builder_t>(raw_builder), &span);
        });
        return 0;
    });
}
} // namespace

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_derivationParametersBuilderSetInitializationVector(
        JNIEnv* env, jclass, jlong raw_builder, jbyteArray raw_bytes) {
    derivation_set_bytes(env, raw_builder, raw_bytes,
            kmipkit_derivation_parameters_builder_set_initialization_vector);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_derivationParametersBuilderSetDerivationData(
        JNIEnv* env, jclass, jlong raw_builder, jbyteArray raw_bytes) {
    derivation_set_bytes(env, raw_builder, raw_bytes,
            kmipkit_derivation_parameters_builder_set_derivation_data);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_derivationParametersBuilderSetSalt(
        JNIEnv* env, jclass, jlong raw_builder, jbyteArray raw_bytes) {
    derivation_set_bytes(env, raw_builder, raw_bytes,
            kmipkit_derivation_parameters_builder_set_salt);
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_derivationParametersBuilderSetIterationCount(
        JNIEnv* env, jclass, jlong raw_builder, jint iteration_count) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] {
            return kmipkit_derivation_parameters_builder_set_iteration_count(
                    from_java_handle<kmipkit_derivation_parameters_builder_t>(raw_builder),
                    iteration_count);
        });
        return 0;
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_derivationParametersBuilderAddExtensionItem(
        JNIEnv* env, jclass, jlong raw_builder, jlong raw_item) {
    guarded<int>(env, 0, [&] {
        check_status(env, [&] {
            return kmipkit_derivation_parameters_builder_add_extension_item(
                    from_java_handle<kmipkit_derivation_parameters_builder_t>(raw_builder),
                    from_java_handle<kmipkit_ttlv_item_t>(raw_item));
        });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_derivationParametersBuilderBuild(
        JNIEnv* env, jclass, jlong raw_builder) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_derivation_parameters_builder_build(
                    from_java_handle<kmipkit_derivation_parameters_builder_t>(raw_builder), output);
        });
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_defaultsInformationBuilderCreate(
        JNIEnv* env, jclass) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_defaults_information_builder_t>(env, [&](auto output) {
            return kmipkit_defaults_information_builder_create(output);
        });
    });
}

JNIEXPORT void JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_defaultsInformationBuilderAddObjectDefaults(
        JNIEnv* env, jclass, jlong raw_builder, jlongArray raw_object_types,
        jboolean single_object_type, jlong raw_attributes, jintArray raw_link_kinds,
        jobjectArray raw_link_texts, jlongArray raw_link_numbers) {
    guarded<int>(env, 0, [&] {
        if (raw_object_types == nullptr) {
            throw_invalid_input(env);
            return 0;
        }
        const jsize type_count = env->GetArrayLength(raw_object_types);
        std::vector<uint32_t> object_types;
        if (!read_uint32_array(env, raw_object_types, type_count, object_types)) {
            return 0;
        }
        std::vector<kmipkit_unique_identifier_v1_t> group_links;
        std::vector<std::vector<uint8_t>> link_text_storage;
        if (raw_link_kinds != nullptr) {
            const jsize link_count = env->GetArrayLength(raw_link_kinds);
            if (link_count < 0 || link_count > 100'000
                    || (raw_link_texts == nullptr || env->GetArrayLength(raw_link_texts) != link_count)
                    || (raw_link_numbers == nullptr || env->GetArrayLength(raw_link_numbers) != link_count)) {
                throw_invalid_input(env);
                return 0;
            }
            std::vector<jint> kinds(static_cast<size_t>(link_count));
            std::vector<jlong> numbers(static_cast<size_t>(link_count));
            if (link_count > 0) {
                env->GetIntArrayRegion(raw_link_kinds, 0, link_count, kinds.data());
                env->GetLongArrayRegion(raw_link_numbers, 0, link_count, numbers.data());
                if (env->ExceptionCheck()) return 0;
            }
            link_text_storage.resize(static_cast<size_t>(link_count));
            struct LinkMatrixWiper {
                std::vector<std::vector<uint8_t>>& items;
                ~LinkMatrixWiper() {
                    for (auto& item : items) {
                        kmipkit::secure::VectorWiper wiper(item);
                    }
                }
            } link_wiper{link_text_storage};
            group_links.resize(static_cast<size_t>(link_count));
            for (jsize i = 0; i < link_count; ++i) {
                auto raw_text = static_cast<jbyteArray>(env->GetObjectArrayElement(raw_link_texts, i));
                if (env->ExceptionCheck()) return 0;
                bool present = false;
                const bool ok = read_optional_identifier(
                        env, kinds[static_cast<size_t>(i)], raw_text, numbers[static_cast<size_t>(i)],
                        &group_links[static_cast<size_t>(i)],
                        link_text_storage[static_cast<size_t>(i)], &present);
                if (raw_text != nullptr) env->DeleteLocalRef(raw_text);
                if (!ok || !present) {
                    if (!env->ExceptionCheck()) throw_invalid_input(env);
                    return 0;
                }
            }
        }
        check_status(env, [&] {
            return kmipkit_defaults_information_builder_add_object_defaults_v1(
                    from_java_handle<kmipkit_defaults_information_builder_t>(raw_builder),
                    object_types.empty() ? nullptr : object_types.data(),
                    static_cast<uint64_t>(object_types.size()),
                    single_object_type == JNI_TRUE ? 1U : 0U,
                    from_java_handle<kmipkit_attribute_set_t>(raw_attributes),
                    group_links.empty() ? nullptr : group_links.data(),
                    static_cast<uint64_t>(group_links.size()));
        });
        return 0;
    });
}

JNIEXPORT jlong JNICALL Java_org_kmipkit_fluent_NativeFluentRegistry_defaultsInformationBuilderBuild(
        JNIEnv* env, jclass, jlong raw_builder) {
    return guarded<jlong>(env, 0, [&] {
        return return_handle<kmipkit_ttlv_structure_t>(env, [&](auto output) {
            return kmipkit_defaults_information_builder_build(
                    from_java_handle<kmipkit_defaults_information_builder_t>(raw_builder), output);
        });
    });
}

} // extern "C"
