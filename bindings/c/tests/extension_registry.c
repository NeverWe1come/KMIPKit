/*
 * Internal FFI harness coverage for vendor extension registry.
 *
 * This test checks that the shared corpus names and values remain present, then
 * constructs the C TTLV equivalent of `valid-recognized` from those values.
 * Its assertions exercise existing native exports through the private build
 * header. This harness is not evidence of public C facade parity.
 * KMIP Specification v2.1 §11.56 permits the 0x54 extension Tag range; the
 * catalog policy accepts those unknown Tags for generic preservation.
 *
 * The public C header exposes the mapped shared-client batch surface and the
 * generic error-TTLV fallback. The C ABI exposes only stable int32_t error
 * categories, not diagnostic strings, so payload redaction is constrained to
 * stable category-only results.
 * Use-after-release, dangling, and foreign pointers are caller-precondition
 * violations and are deliberately not probed here.
 */

#include "kmipkit_internal.h"
#include "extension_fixtures.generated.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int32_t kmipkit_ttlv_value_view_copy_bytes(
    kmipkit_ttlv_value_view_t *view, uint8_t *buffer, uint64_t capacity);

/* These assertions verify that generated internal-header consumers observe
 * the exact client ABI metadata carrier layout. */
_Static_assert(sizeof(struct kmipkit_client_batch_item_metadata_v1_t) == 24,
               "client ABI metadata is six fixed-width fields");
_Static_assert(offsetof(struct kmipkit_client_batch_item_metadata_v1_t, struct_size) == 0,
               "client ABI metadata begins with struct_size");
_Static_assert(offsetof(struct kmipkit_client_batch_item_metadata_v1_t, abi_version) == 4,
               "client ABI metadata keeps the ABI version at offset four");
_Static_assert(offsetof(struct kmipkit_client_batch_item_metadata_v1_t, outcome_kind) == 8,
               "client ABI metadata keeps the outcome kind at offset eight");
_Static_assert(offsetof(struct kmipkit_client_batch_item_metadata_v1_t, result_status) == 12,
               "client ABI metadata keeps result status at offset twelve");
_Static_assert(offsetof(struct kmipkit_client_batch_item_metadata_v1_t, has_result_reason) == 16,
               "client ABI metadata keeps the reason presence flag at offset sixteen");
_Static_assert(offsetof(struct kmipkit_client_batch_item_metadata_v1_t, result_reason) == 20,
               "client ABI metadata keeps the result reason at offset twenty");
/* client ABI declarations for still-unmapped ABI helpers remain test-local. */
struct kmipkit_transport_config_t;
struct kmipkit_client_t;
struct kmipkit_client_batch_t;
struct kmipkit_client_batch_response_t;
struct kmipkit_client_batch_item_response_t;
struct kmipkit_ttlv_structure_t;
struct kmipkit_ttlv_structure_view_t;
extern int32_t kmipkit_extension_registry_limits_v1_default_values(
    kmipkit_extension_registry_limits_v1_t *limits);
extern int32_t kmipkit_client_extension_registry_create_v1(
    struct kmipkit_extension_definition_t **definitions,
    uint64_t definition_count,
    const kmipkit_extension_registry_limits_v1_t *limits,
    struct kmipkit_client_extension_registry_t **out_registry);
extern int32_t kmipkit_client_configuration_create(
    struct kmipkit_client_extension_registry_t *registry,
    struct kmipkit_client_configuration_t **out_configuration);
extern void kmipkit_transport_config_release(struct kmipkit_transport_config_t *handle);
extern int32_t kmipkit_client_create(
    struct kmipkit_client_configuration_t *configuration,
    struct kmipkit_transport_config_t **transport_configuration,
    struct kmipkit_client_t **out_client);
extern void kmipkit_client_release(struct kmipkit_client_t *handle);
extern int32_t kmipkit_client_batch_create(struct kmipkit_client_batch_t **out_batch);
extern int32_t kmipkit_client_batch_add_item(
    struct kmipkit_client_batch_t *batch,
    struct kmipkit_client_batch_item_t **inout_item);
extern int32_t kmipkit_client_batch_item_with_unique_batch_item_id(
    struct kmipkit_client_batch_item_t *item,
    const uint8_t *id_data,
    uint64_t id_length,
    struct kmipkit_client_batch_item_t **out_item);
extern int32_t kmipkit_client_batch_set_request_time_stamp(
    struct kmipkit_client_batch_t *batch,
    int64_t time_stamp);
extern int32_t kmipkit_client_batch_set_order_option(
    struct kmipkit_client_batch_t *batch,
    uint8_t enabled);
extern int32_t kmipkit_client_batch_add_error_continuation_value(
    struct kmipkit_client_batch_t *batch,
    uint32_t value);
extern int32_t kmipkit_client_batch_set_asynchronous_indicator(
    struct kmipkit_client_batch_t *batch,
    uint32_t indicator);
extern int32_t kmipkit_client_batch_set_client_correlation_value(
    struct kmipkit_client_batch_t *batch,
    const uint8_t *value,
    uint64_t value_length);
extern int32_t kmipkit_client_execute(
    struct kmipkit_client_t *client,
    struct kmipkit_client_batch_t **batch,
    struct kmipkit_codec_limits_t *limits,
    struct kmipkit_client_batch_response_t **out_response);
extern int32_t kmipkit_client_execute_with_error_ttlv_v1(
    struct kmipkit_client_t *client,
    struct kmipkit_client_batch_t **batch,
    struct kmipkit_codec_limits_t *limits,
    struct kmipkit_client_batch_response_t **out_response,
    struct kmipkit_ttlv_structure_t **out_error_response_ttlv);
extern int32_t kmipkit_ttlv_structure_view(
    struct kmipkit_ttlv_structure_t *structure,
    struct kmipkit_ttlv_structure_view_t **out_view);
extern int32_t kmipkit_ttlv_structure_view_item_count(
    struct kmipkit_ttlv_structure_view_t *view,
    uint64_t *out_count);
extern void kmipkit_ttlv_structure_view_release(struct kmipkit_ttlv_structure_view_t *handle);
extern void kmipkit_ttlv_structure_release(struct kmipkit_ttlv_structure_t *handle);
extern void kmipkit_client_batch_release(struct kmipkit_client_batch_t *handle);
extern void kmipkit_client_batch_response_release(
    struct kmipkit_client_batch_response_t *handle);
extern int32_t kmipkit_client_batch_response_item_count(
    struct kmipkit_client_batch_response_t *response,
    uint64_t *out_count);
extern int32_t kmipkit_client_batch_response_item_at(
    struct kmipkit_client_batch_response_t *response,
    uint64_t index,
    struct kmipkit_client_batch_item_response_t **out_item);
extern int32_t kmipkit_client_batch_item_response_unique_batch_item_id(
    struct kmipkit_client_batch_item_response_t *item,
    uint8_t *out_present,
    kmipkit_byte_span_v1_t *out_value);
extern int32_t kmipkit_client_batch_item_response_pending_correlation_value(
    struct kmipkit_client_batch_item_response_t *item,
    uint8_t *out_present,
    kmipkit_byte_span_v1_t *out_value);
extern void kmipkit_client_batch_item_response_release(
    struct kmipkit_client_batch_item_response_t *handle);

/* Keep invalid-input coverage for the versioned production transport
 * configuration converter represented by the generated internal header. */

#define KMIPKIT_SUCCESS ((int32_t)0)
#define KMIPKIT_EXTENSION_TAG UINT32_C(0x540001)
#define KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR UINT32_C(0x420001)
#define KMIPKIT_PAYLOAD_TAG_ENUMERATION UINT32_C(0x420002)
#define KMIPKIT_PAYLOAD_TAG_VALUE UINT32_C(0x420004)
#define KMIPKIT_PAYLOAD_TAG_ORDER_MARKER UINT32_C(0x420006)
#define INVALID_INPUT_PTR ((const uint8_t *)(uintptr_t)1)

_Static_assert(sizeof(uint64_t) == 8, "the C ABI requires 64-bit byte lengths");
_Static_assert(KMIPKIT_ERROR_INTERNAL == INT32_C(7), "internal errors keep their stable status");

#define REQUIRE(condition)                                                        \
    do {                                                                          \
        if (!(condition)) {                                                       \
            fprintf(stderr, "FAIL %s: %s\n", __func__, #condition);             \
            return false;                                                         \
        }                                                                         \
    } while (0)

#define REQUIRE_STATUS(expression, expected_status)                               \
    do {                                                                          \
        const int32_t actual_status = (expression);                              \
        if (actual_status != (expected_status)) {                                \
            fprintf(stderr, "FAIL %s: %s returned %ld, expected %ld\n",         \
                    __func__, #expression, (long)actual_status,                  \
                    (long)(expected_status));                                    \
            return false;                                                         \
        }                                                                         \
    } while (0)

#define REQUIRE_CLEANUP(condition)                                                \
    do {                                                                          \
        if (!(condition)) {                                                       \
            fprintf(stderr, "FAIL %s: %s\n", __func__, #condition);             \
            goto cleanup;                                                         \
        }                                                                         \
    } while (0)

#define REQUIRE_STATUS_CLEANUP(expression, expected_status)                      \
    do {                                                                          \
        const int32_t actual_status = (expression);                               \
        if (actual_status != (expected_status)) {                                \
            fprintf(stderr, "FAIL %s: %s returned %ld, expected %ld\n",         \
                    __func__, #expression, (long)actual_status,                  \
                    (long)(expected_status));                                    \
            goto cleanup;                                                         \
        }                                                                         \
    } while (0)

static bool load_default_limits(kmipkit_extension_registry_limits_v1_t *limits)
{
    limits->struct_size = (uint32_t)sizeof(*limits);
    limits->abi_version = UINT32_C(1);
    return kmipkit_extension_registry_limits_v1_default_values(limits) == KMIPKIT_SUCCESS;
}

static int32_t validate_limits(const kmipkit_extension_registry_limits_v1_t *limits)
{
    return kmipkit_extension_registry_limits_v1_validate(limits);
}

static void copy_limit_fields(const kmipkit_extension_registry_limits_v1_t *limits,
                              uint64_t fields[12])
{
    fields[0] = limits->max_definitions;
    fields[1] = limits->max_schema_nodes;
    fields[2] = limits->max_child_rules_per_structure;
    fields[3] = limits->max_text_bytes_per_field;
    fields[4] = limits->max_registry_text_bytes;
    fields[5] = limits->max_discriminator_scalar_bytes;
    fields[6] = limits->max_total_discriminator_scalar_bytes;
    fields[7] = limits->max_constraint_members_per_rule;
    fields[8] = limits->max_total_constraint_members;
    fields[9] = limits->max_payload_index_records;
    fields[10] = limits->max_lookup_comparisons;
    fields[11] = limits->max_depth;
}

static void set_limit_field(kmipkit_extension_registry_limits_v1_t *limits,
                            size_t index,
                            uint64_t value)
{
    switch (index) {
    case 0U: limits->max_definitions = value; break;
    case 1U: limits->max_schema_nodes = value; break;
    case 2U: limits->max_child_rules_per_structure = value; break;
    case 3U: limits->max_text_bytes_per_field = value; break;
    case 4U: limits->max_registry_text_bytes = value; break;
    case 5U: limits->max_discriminator_scalar_bytes = value; break;
    case 6U: limits->max_total_discriminator_scalar_bytes = value; break;
    case 7U: limits->max_constraint_members_per_rule = value; break;
    case 8U: limits->max_total_constraint_members = value; break;
    case 9U: limits->max_payload_index_records = value; break;
    case 10U: limits->max_lookup_comparisons = value; break;
    case 11U: limits->max_depth = value; break;
    default: break;
    }
}

static bool test_extension_registry_limits(void)
{
    static const uint64_t defaults[12] = {
        UINT64_C(256), UINT64_C(16384), UINT64_C(256), UINT64_C(4096),
        UINT64_C(1048576), UINT64_C(4096), UINT64_C(1048576), UINT64_C(256),
        UINT64_C(16384), UINT64_C(200000), UINT64_C(1048576), UINT64_C(64)
    };
    static const uint64_t hard_maxima[12] = {
        UINT64_C(1024), UINT64_C(100000), UINT64_C(4096), UINT64_C(4096),
        UINT64_C(16777216), UINT64_C(4096), UINT64_C(16777216), UINT64_C(4096),
        UINT64_C(100000), UINT64_C(200000), UINT64_C(4194304), UINT64_C(64)
    };
    kmipkit_extension_registry_limits_v1_t limits;
    uint64_t observed_defaults[12];
    size_t index;

    REQUIRE_STATUS(kmipkit_extension_registry_limits_v1_validate(NULL),
                   KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_extension_registry_limits_v1_default_values(NULL),
                   KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(load_default_limits(&limits));
    REQUIRE_STATUS(validate_limits(&limits), KMIPKIT_SUCCESS);
    copy_limit_fields(&limits, observed_defaults);
    REQUIRE(memcmp(observed_defaults, defaults, sizeof(defaults)) == 0);

    for (index = 0; index < 12U; ++index) {
        uint64_t value;
        kmipkit_extension_registry_limits_v1_t candidate;

        candidate = limits;
        value = defaults[index] - 1U;
        set_limit_field(&candidate, index, value);
        REQUIRE_STATUS(validate_limits(&candidate), KMIPKIT_SUCCESS);

        candidate = limits;
        set_limit_field(&candidate, index, hard_maxima[index]);
        REQUIRE_STATUS(validate_limits(&candidate), KMIPKIT_SUCCESS);

        candidate = limits;
        if (defaults[index] < hard_maxima[index]) {
            set_limit_field(&candidate, index, defaults[index] + 1U);
            REQUIRE_STATUS(validate_limits(&candidate), KMIPKIT_SUCCESS);
        } else {
            set_limit_field(&candidate, index, hard_maxima[index] + 1U);
            REQUIRE_STATUS(validate_limits(&candidate), KMIPKIT_ERROR_RESOURCE_LIMIT);
        }

        candidate = limits;
        set_limit_field(&candidate, index, hard_maxima[index] + 1U);
        REQUIRE_STATUS(validate_limits(&candidate), KMIPKIT_ERROR_RESOURCE_LIMIT);
    }
    {
        kmipkit_extension_registry_limits_v1_t invalid = limits;
        invalid.struct_size = (uint32_t)sizeof(invalid) - UINT32_C(1);
        REQUIRE_STATUS(validate_limits(&invalid), KMIPKIT_ERROR_INVALID_INPUT);
        REQUIRE_STATUS(kmipkit_extension_registry_limits_v1_default_values(&invalid),
                       KMIPKIT_ERROR_INVALID_INPUT);

        invalid = limits;
        invalid.struct_size = (uint32_t)sizeof(invalid) + UINT32_C(1);
        REQUIRE_STATUS(validate_limits(&invalid), KMIPKIT_ERROR_INVALID_INPUT);
        REQUIRE_STATUS(kmipkit_extension_registry_limits_v1_default_values(&invalid),
                       KMIPKIT_ERROR_INVALID_INPUT);

        invalid = limits;
        invalid.abi_version = UINT32_C(2);
        REQUIRE_STATUS(validate_limits(&invalid), KMIPKIT_ERROR_INVALID_INPUT);
        REQUIRE_STATUS(kmipkit_extension_registry_limits_v1_default_values(&invalid),
                       KMIPKIT_ERROR_INVALID_INPUT);
    }
    return true;
}

static bool test_legacy_extension_registry_limits_abi(void)
{
    uint64_t values[12] = {UINT64_C(0)};
    kmipkit_client_extension_registry_t *registry = NULL;

    REQUIRE_STATUS(kmipkit_extension_registry_limits_default_values(
                       &values[0], &values[1], &values[2], &values[3],
                       &values[4], &values[5], &values[6], &values[7],
                       &values[8], &values[9], &values[10], &values[11]),
                   KMIPKIT_SUCCESS);
    REQUIRE(values[0] > UINT64_C(0));
    REQUIRE_STATUS(kmipkit_extension_registry_limits_validate(
                       values[0], values[1], values[2], values[3], values[4],
                       values[5], values[6], values[7], values[8], values[9],
                       values[10], values[11]),
                   KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_extension_registry_create(
                       NULL, UINT64_C(0), values[0], values[1], values[2],
                       values[3], values[4], values[5], values[6], values[7],
                       values[8], values[9], values[10], values[11], &registry),
                   KMIPKIT_SUCCESS);
    REQUIRE(registry != NULL);
    kmipkit_client_extension_registry_release(registry);
    return true;
}

static bool test_runtime_metadata_and_error_snapshot(void)
{
    uint32_t major = UINT32_C(0);
    uint32_t minor = UINT32_C(0);
    uint32_t patch = UINT32_C(0);
    uint32_t abi = UINT32_C(0);
    uint8_t available = UINT8_C(0);
    int32_t status = INT32_C(0);
    uint32_t category = UINT32_C(0);
    uint32_t cause = UINT32_C(0);
    uint32_t delivery = UINT32_C(0);
    static const uint8_t generic_ttlv[] = "generic_ttlv_model";
    static const uint8_t unknown_capability[] = "not_a_capability";

    REQUIRE_STATUS(kmipkit_version_get(NULL, &minor, &patch, &abi),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
        KMIPKIT_SUCCESS);
    REQUIRE(status == KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(category == UINT32_C(1)); /* Validation */
    REQUIRE(cause == UINT32_C(1)); /* InvalidInput */
    REQUIRE(delivery == UINT32_C(0)); /* No request delivery */
    REQUIRE_STATUS(kmipkit_last_error_clear(), KMIPKIT_SUCCESS);

    REQUIRE_STATUS(kmipkit_version_get(&major, &minor, &patch, &abi), KMIPKIT_SUCCESS);
    REQUIRE(major == UINT32_C(1));
    REQUIRE(minor == UINT32_C(0));
    REQUIRE(patch == UINT32_C(0));
    REQUIRE(abi == UINT32_C(1));

    REQUIRE_STATUS(kmipkit_capability_is_available(generic_ttlv,
        (uint64_t)(sizeof(generic_ttlv) - 1U), &available), KMIPKIT_SUCCESS);
    REQUIRE(available == UINT8_C(1));
    REQUIRE_STATUS(kmipkit_capability_is_available(unknown_capability,
        (uint64_t)(sizeof(unknown_capability) - 1U), &available), KMIPKIT_SUCCESS);
    REQUIRE(available == UINT8_C(0));

    REQUIRE_STATUS(kmipkit_capability_is_available(NULL, UINT64_C(1), &available),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
        KMIPKIT_SUCCESS);
    REQUIRE(status == KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(category == UINT32_C(1));
    REQUIRE(cause == UINT32_C(1));
    REQUIRE(delivery == UINT32_C(0));

    REQUIRE_STATUS(kmipkit_last_error_get(NULL, &category, &cause, &delivery),
        KMIPKIT_ERROR_INVALID_INPUT);
    status = INT32_C(0);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
        KMIPKIT_SUCCESS);
    REQUIRE(status == KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(category == UINT32_C(1));
    REQUIRE(cause == UINT32_C(1));

    REQUIRE_STATUS(kmipkit_last_error_clear(), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
        KMIPKIT_SUCCESS);
    REQUIRE(status == KMIPKIT_SUCCESS);
    REQUIRE(category == UINT32_C(0));
    REQUIRE(cause == UINT32_C(0));
    REQUIRE(delivery == UINT32_C(0));
    return true;
}

static bool test_t076_transport_config_null_input_contract(void)
{
    struct kmipkit_transport_config_t *configuration =
        (struct kmipkit_transport_config_t *)(uintptr_t)1;

    REQUIRE_STATUS(kmipkit_transport_config_create_v1(NULL, &configuration),
                   KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(configuration == NULL);
    return true;
}

static bool test_t076_transport_config_rejects_unknown_abi_version(void)
{
    kmipkit_transport_config_v1_t input = {0};
    struct kmipkit_transport_config_t *configuration = NULL;
    int32_t status = INT32_C(0);
    uint32_t category = UINT32_C(0);
    uint32_t cause = UINT32_C(0);
    uint32_t delivery = UINT32_C(0);

    input.struct_size = (uint32_t)sizeof(input);
    input.abi_version = UINT32_C(2);
    REQUIRE_STATUS(kmipkit_transport_config_create_v1(&input, &configuration),
                   KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(configuration == NULL);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
                   KMIPKIT_SUCCESS);
    REQUIRE(status == KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(category == UINT32_C(1));
    REQUIRE(cause == UINT32_C(1));
    REQUIRE(delivery == UINT32_C(0));
    return true;
}

static bool test_t076_validated_client_reports_delivery_state(
    int argc,
    char **argv)
{
    kmipkit_transport_input_v1_t client_certificates[2] = {{0}};
    kmipkit_transport_input_v1_t trust_certificates[1] = {{0}};
    kmipkit_transport_config_v1_t transport_input = {0};
    kmipkit_extension_registry_limits_v1_t registry_limits = {0};
    struct kmipkit_extension_definition_t **definitions = NULL;
    struct kmipkit_client_extension_registry_t *registry = NULL;
    struct kmipkit_client_configuration_t *configuration = NULL;
    struct kmipkit_transport_config_t *transport_configuration = NULL;
    struct kmipkit_client_t *client = NULL;
    struct kmipkit_client_batch_t *batch = NULL;
    struct kmipkit_client_batch_item_t *item = NULL;
    struct kmipkit_codec_limits_t *limits = NULL;
    struct kmipkit_client_batch_response_t *response = NULL;
    struct kmipkit_client_batch_item_response_t *response_item = NULL;
    struct kmipkit_client_batch_item_response_t *response_item_2 = NULL;
    struct kmipkit_ttlv_structure_t *error_response_ttlv = NULL;
    kmipkit_request_options_v1_t request_options = {0};
    struct kmipkit_client_batch_item_metadata_v1_t metadata = {0};
    struct kmipkit_byte_span_v1_t value = {0};
    uint64_t response_count = UINT64_C(0);
    uint8_t value_present = UINT8_C(0);
    const char *host = "127.0.0.1";
    const char *server_name = "server.kmipkit.test";
    static const uint8_t client_correlation[] = {UINT8_C('c'), UINT8_C('0'), UINT8_C('1')};
    const char *port_text;
    char *end = NULL;
    unsigned long port;
    int32_t status = INT32_C(0);
    uint32_t category = UINT32_C(0);
    uint32_t cause = UINT32_C(0);
    uint32_t delivery = UINT32_C(0);

    REQUIRE(argc == 7);
    client_certificates[0].source_kind = UINT32_C(2); /* file */
    client_certificates[0].encoding = UINT32_C(2); /* DER */
    client_certificates[0].data.data = (const uint8_t *)argv[2];
    client_certificates[0].data.length = (uint64_t)strlen(argv[2]);
    client_certificates[1] = client_certificates[0];
    client_certificates[1].data.data = (const uint8_t *)argv[3];
    client_certificates[1].data.length = (uint64_t)strlen(argv[3]);
    trust_certificates[0].source_kind = UINT32_C(2);
    trust_certificates[0].encoding = UINT32_C(2);
    trust_certificates[0].data.data = (const uint8_t *)argv[5];
    trust_certificates[0].data.length = (uint64_t)strlen(argv[5]);
    port_text = argv[6];
    port = strtoul(port_text, &end, 10);
    REQUIRE(end != port_text && *end == '\0' && port > 0UL && port <= 65535UL);

    transport_input.struct_size = (uint32_t)sizeof(transport_input);
    transport_input.abi_version = UINT32_C(1);
    transport_input.endpoint_kind = UINT32_C(1); /* raw TLS */
    transport_input.trust_kind = UINT32_C(2); /* explicit CA list */
    transport_input.endpoint.data = (const uint8_t *)host;
    transport_input.endpoint.length = (uint64_t)strlen(host);
    transport_input.endpoint_port = (uint16_t)port;
    transport_input.flags = UINT32_C(1); /* explicit TLS server name */
    transport_input.tls_server_name.data = (const uint8_t *)server_name;
    transport_input.tls_server_name.length = (uint64_t)strlen(server_name);
    transport_input.client_certificates = client_certificates;
    transport_input.client_certificate_count = UINT64_C(2);
    transport_input.client_private_key.source_kind = UINT32_C(2);
    transport_input.client_private_key.encoding = UINT32_C(2);
    transport_input.client_private_key.data.data = (const uint8_t *)argv[4];
    transport_input.client_private_key.data.length = (uint64_t)strlen(argv[4]);
    transport_input.trust_certificates = trust_certificates;
    transport_input.trust_certificate_count = UINT64_C(1);
    transport_input.max_request_bytes = UINT64_C(1048576);

    registry_limits.struct_size = (uint32_t)sizeof(registry_limits);
    registry_limits.abi_version = UINT32_C(1);
    REQUIRE_STATUS(kmipkit_extension_registry_limits_v1_default_values(&registry_limits),
                   KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_extension_registry_create_v1(
                       definitions, UINT64_C(0), &registry_limits, &registry),
                   KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_configuration_create(registry, &configuration),
                   KMIPKIT_SUCCESS);
    registry = NULL; /* consumed by client configuration */
    REQUIRE_STATUS(kmipkit_transport_config_create_v1(
                       &transport_input, &transport_configuration),
                   KMIPKIT_SUCCESS);
    REQUIRE(transport_configuration != NULL);
    REQUIRE_STATUS(kmipkit_client_create(configuration, &transport_configuration, &client),
                   KMIPKIT_SUCCESS);
    REQUIRE(transport_configuration == NULL);
    REQUIRE(client != NULL);

    /* Invalid spans fail before dereferencing/copying and preserve the item owner.
     * INVALID_INPUT_PTR is deliberately used only with an over-cap length, so the
     * boundary must reject its length before any pointer dereference. */
    REQUIRE_STATUS(kmipkit_client_batch_item_discover_versions(&item), KMIPKIT_SUCCESS);
    {
        struct kmipkit_client_batch_item_t *identified_item = NULL;
        REQUIRE_STATUS(kmipkit_client_batch_item_with_unique_batch_item_id(
                           item, NULL, UINT64_C(1), &identified_item),
                       (int32_t)4);
        REQUIRE(item != NULL && identified_item == NULL);
        REQUIRE_STATUS(kmipkit_client_batch_item_with_unique_batch_item_id(
                           item, INVALID_INPUT_PTR, UINT64_C(16777217), &identified_item),
                       (int32_t)6);
        REQUIRE(item != NULL && identified_item == NULL);
    }
    kmipkit_client_batch_item_release(item);
    item = NULL;

    REQUIRE_STATUS(kmipkit_client_batch_create(&batch), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_set_client_correlation_value(
                       batch, NULL, UINT64_C(16777217)),
                   KMIPKIT_ERROR_RESOURCE_LIMIT);
    kmipkit_client_batch_release(batch);
    batch = NULL;

    REQUIRE_STATUS(kmipkit_client_batch_create(&batch), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_item_discover_versions(&item), KMIPKIT_SUCCESS);
    {
        static const uint8_t first_id[] = {0x00, 0x81, 0xff, 0x01};
        struct kmipkit_client_batch_item_t *identified_item = NULL;
        REQUIRE_STATUS(kmipkit_client_batch_item_with_unique_batch_item_id(
                           item, first_id, (uint64_t)sizeof(first_id), &identified_item),
                       KMIPKIT_SUCCESS);
        item = identified_item;
    }
    REQUIRE_STATUS(kmipkit_client_batch_add_item(batch, &item), KMIPKIT_SUCCESS);
    REQUIRE(item == NULL);
    REQUIRE_STATUS(kmipkit_client_batch_item_discover_versions(&item), KMIPKIT_SUCCESS);
    {
        static const uint8_t second_id[] = {0x00, 0x82, 0xfe, 0x02};
        struct kmipkit_client_batch_item_t *identified_item = NULL;
        REQUIRE_STATUS(kmipkit_client_batch_item_with_unique_batch_item_id(
                           item, second_id, (uint64_t)sizeof(second_id), &identified_item),
                       KMIPKIT_SUCCESS);
        item = identified_item;
    }
    REQUIRE_STATUS(kmipkit_client_batch_add_item(batch, &item), KMIPKIT_SUCCESS);
    REQUIRE(item == NULL);
    REQUIRE_STATUS(kmipkit_client_batch_set_order_option(batch, UINT8_C(0)),
                   KMIPKIT_SUCCESS);
    {
        uint8_t has_time_stamp = UINT8_C(1);
        int64_t time_stamp = INT64_C(9);
        REQUIRE_STATUS(kmipkit_client_batch_request_time_stamp(
                           batch, &has_time_stamp, &time_stamp),
                       KMIPKIT_SUCCESS);
        REQUIRE(has_time_stamp == UINT8_C(0));
        REQUIRE(time_stamp == INT64_C(0));

        REQUIRE_STATUS(kmipkit_client_batch_set_request_time_stamp(batch, INT64_C(0)),
                       KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_client_batch_request_time_stamp(
                           batch, &has_time_stamp, &time_stamp),
                       KMIPKIT_SUCCESS);
        REQUIRE(has_time_stamp == UINT8_C(1));
        REQUIRE(time_stamp == INT64_C(0));

        REQUIRE_STATUS(kmipkit_client_batch_set_request_time_stamp(batch, INT64_MIN),
                       KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_client_batch_request_time_stamp(
                           batch, &has_time_stamp, &time_stamp),
                       KMIPKIT_SUCCESS);
        REQUIRE(has_time_stamp == UINT8_C(1));
        REQUIRE(time_stamp == INT64_MIN);

        REQUIRE_STATUS(kmipkit_client_batch_set_request_time_stamp(batch, INT64_MAX),
                       KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_client_batch_request_time_stamp(
                           batch, &has_time_stamp, &time_stamp),
                       KMIPKIT_SUCCESS);
        REQUIRE(has_time_stamp == UINT8_C(1));
        REQUIRE(time_stamp == INT64_MAX);
        REQUIRE_STATUS(kmipkit_client_batch_request_time_stamp(
                           batch, NULL, &time_stamp),
                       KMIPKIT_ERROR_INVALID_INPUT);
        REQUIRE_STATUS(kmipkit_client_batch_request_time_stamp(
                           batch, &has_time_stamp, NULL),
                       KMIPKIT_ERROR_INVALID_INPUT);
        {
            union {
                uint8_t present;
                int64_t time_stamp;
            } overlapping_output;
            REQUIRE_STATUS(kmipkit_client_batch_request_time_stamp(
                               batch,
                               &overlapping_output.present,
                               &overlapping_output.time_stamp),
                           KMIPKIT_ERROR_INVALID_INPUT);
        }
    }
    REQUIRE_STATUS(kmipkit_client_batch_add_error_continuation_value(batch, UINT32_C(2)),
                   KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_set_asynchronous_indicator(batch, UINT32_C(2)),
                   KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_set_client_correlation_value(
                       batch, client_correlation, (uint64_t)sizeof(client_correlation)),
                   KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_codec_limits_defaults(&limits), KMIPKIT_SUCCESS);
    status = kmipkit_client_execute(client, &batch, limits, &response);
    if (status != KMIPKIT_SUCCESS) {
        const int32_t execution_status = status;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        fprintf(stderr, "client ABI execute error snapshot: result=%ld category=%lu cause=%lu delivery=%lu\n",
                (long)execution_status, (unsigned long)category, (unsigned long)cause,
                (unsigned long)delivery);
        return false;
    }
    REQUIRE(batch == NULL);
    REQUIRE(response != NULL);
    REQUIRE_STATUS(kmipkit_client_batch_response_item_count(response, &response_count),
                   KMIPKIT_SUCCESS);
    REQUIRE(response_count == UINT64_C(2));
    REQUIRE_STATUS(kmipkit_client_batch_response_item_at(response, UINT64_C(0), &response_item),
                   KMIPKIT_SUCCESS);
    REQUIRE(response_item != NULL);
    metadata.struct_size = (uint32_t)sizeof(metadata);
    metadata.abi_version = UINT32_C(1);
    REQUIRE_STATUS(kmipkit_client_batch_item_response_metadata_v1(response_item, &metadata),
                   KMIPKIT_SUCCESS);
    REQUIRE(metadata.struct_size == (uint32_t)sizeof(metadata));
    REQUIRE(metadata.abi_version == UINT32_C(1));
    REQUIRE(metadata.outcome_kind == UINT32_C(1)); /* completed */
    REQUIRE(metadata.result_status == UINT32_C(0)); /* KMIP Success */
    REQUIRE(metadata.has_result_reason == UINT32_C(0));
    REQUIRE_STATUS(kmipkit_client_batch_item_response_unique_batch_item_id(
                       response_item, &value_present, &value),
                   KMIPKIT_SUCCESS);
    REQUIRE(value_present == UINT8_C(1) && value.length == UINT64_C(4));
    REQUIRE(value.data[0] == 0x00 && value.data[1] == 0x81 &&
            value.data[2] == 0xff && value.data[3] == 0x01);
    REQUIRE_STATUS(kmipkit_client_batch_item_response_pending_correlation_value(
                       response_item, &value_present, &value),
                   KMIPKIT_SUCCESS);
    REQUIRE(value_present == UINT8_C(0) && value.data == NULL && value.length == UINT64_C(0));
    REQUIRE_STATUS(kmipkit_client_batch_response_item_at(response, UINT64_C(1), &response_item_2),
                   KMIPKIT_SUCCESS);
    metadata.struct_size = (uint32_t)sizeof(metadata);
    metadata.abi_version = UINT32_C(1);
    REQUIRE_STATUS(kmipkit_client_batch_item_response_metadata_v1(response_item_2, &metadata),
                   KMIPKIT_SUCCESS);
    REQUIRE(metadata.outcome_kind == UINT32_C(1)); /* completed */
    REQUIRE(metadata.result_status == UINT32_C(1)); /* Operation Failed */
    REQUIRE(metadata.has_result_reason == UINT32_C(1));
    REQUIRE(metadata.result_reason == UINT32_C(5)); /* Operation Not Supported */
    REQUIRE_STATUS(kmipkit_client_batch_item_response_unique_batch_item_id(
                       response_item_2, &value_present, &value),
                   KMIPKIT_SUCCESS);
    REQUIRE(value_present == UINT8_C(1) && value.length == UINT64_C(4));
    REQUIRE(value.data[0] == 0x00 && value.data[1] == 0x82 &&
            value.data[2] == 0xfe && value.data[3] == 0x02);

    kmipkit_client_batch_response_release(response);
    response = NULL;
    {
        uint8_t copied_unique_id[4] = {0};
        value = (struct kmipkit_byte_span_v1_t){0};
        value_present = UINT8_C(0);
        REQUIRE_STATUS(kmipkit_client_batch_item_response_unique_batch_item_id(
                           response_item, &value_present, &value),
                       KMIPKIT_SUCCESS);
        REQUIRE(value_present == UINT8_C(1) && value.length == sizeof(copied_unique_id));
        memcpy(copied_unique_id, value.data, sizeof(copied_unique_id));
        value.data = NULL;
        value.length = UINT64_C(0);
        kmipkit_client_batch_item_response_release(response_item);
        response_item = NULL;
        REQUIRE(copied_unique_id[0] == 0x00 && copied_unique_id[1] == 0x81 &&
                copied_unique_id[2] == 0xff && copied_unique_id[3] == 0x01);
    }
    kmipkit_client_batch_item_response_release(response_item_2);
    response_item_2 = NULL;

    /* A Discover Versions validation failure must not retain arbitrary response data. */
    REQUIRE_STATUS(kmipkit_client_batch_create(&batch), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_item_discover_versions(&item), KMIPKIT_SUCCESS);
    {
        static const uint8_t request_id[] = {0xaa};
        struct kmipkit_client_batch_item_t *identified_item = NULL;
        REQUIRE_STATUS(kmipkit_client_batch_item_with_unique_batch_item_id(
                           item, request_id, (uint64_t)sizeof(request_id), &identified_item),
                       KMIPKIT_SUCCESS);
        item = identified_item;
    }
    REQUIRE_STATUS(kmipkit_client_batch_add_item(batch, &item), KMIPKIT_SUCCESS);
    request_options.struct_size = (uint32_t)sizeof(request_options);
    request_options.abi_version = UINT32_C(1);
    status = kmipkit_client_execute_with_options_and_error_ttlv_v1(
        client, &batch, limits, &request_options, &response, &error_response_ttlv);
    REQUIRE(status == (int32_t)8); /* original sanitized protocol status */
    REQUIRE(batch == NULL && response == NULL && error_response_ttlv == NULL);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
                   KMIPKIT_SUCCESS);
    REQUIRE(status == (int32_t)8 && category == UINT32_C(2));
    REQUIRE(delivery == UINT32_C(3)); /* response started */

    /* A local validation failure keeps both optional output slots null. */
    REQUIRE_STATUS(kmipkit_client_batch_create(&batch), KMIPKIT_SUCCESS);
    status = kmipkit_client_execute_with_error_ttlv_v1(
        client, &batch, limits, &response, &error_response_ttlv);
    REQUIRE(status == (int32_t)4);
    REQUIRE(batch == NULL && response == NULL && error_response_ttlv == NULL);
    kmipkit_client_batch_item_response_release(response_item);
    response_item = NULL;
    kmipkit_client_batch_item_response_release(response_item_2);
    response_item_2 = NULL;
    /* Duplicate and missing IDs are rejected before a request reaches the peer. */
    REQUIRE_STATUS(kmipkit_client_batch_create(&batch), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_item_discover_versions(&item), KMIPKIT_SUCCESS);
    {
        static const uint8_t duplicate_id[] = {0x44};
        struct kmipkit_client_batch_item_t *identified_item = NULL;
        REQUIRE_STATUS(kmipkit_client_batch_item_with_unique_batch_item_id(
                           item, duplicate_id, (uint64_t)sizeof(duplicate_id), &identified_item),
                       KMIPKIT_SUCCESS);
        item = identified_item;
    }
    REQUIRE_STATUS(kmipkit_client_batch_add_item(batch, &item), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_item_discover_versions(&item), KMIPKIT_SUCCESS);
    {
        static const uint8_t duplicate_id[] = {0x44};
        struct kmipkit_client_batch_item_t *identified_item = NULL;
        REQUIRE_STATUS(kmipkit_client_batch_item_with_unique_batch_item_id(
                           item, duplicate_id, (uint64_t)sizeof(duplicate_id), &identified_item),
                       KMIPKIT_SUCCESS);
        item = identified_item;
    }
    REQUIRE_STATUS(kmipkit_client_batch_add_item(batch, &item), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_execute(client, &batch, limits, &response),
                   (int32_t)4);
    REQUIRE(batch == NULL && response == NULL);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
                   KMIPKIT_SUCCESS);
    REQUIRE(category == UINT32_C(1) && delivery == UINT32_C(1)); /* validation / NotSent */

    REQUIRE_STATUS(kmipkit_client_batch_create(&batch), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_item_discover_versions(&item), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_add_item(batch, &item), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_item_discover_versions(&item), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_add_item(batch, &item), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_execute(client, &batch, limits, &response),
                   (int32_t)4);
    REQUIRE(batch == NULL && response == NULL);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
                   KMIPKIT_SUCCESS);
    REQUIRE(category == UINT32_C(1) && delivery == UINT32_C(1)); /* validation / NotSent */

    REQUIRE_STATUS(kmipkit_client_batch_create(&batch), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_item_discover_versions(&item), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_add_item(batch, &item), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_set_asynchronous_indicator(batch, UINT32_C(0)),
                   KMIPKIT_ERROR_INVALID_INPUT);
    kmipkit_client_batch_release(batch);
    batch = NULL;

    /* The peer reads this explicit second request, then closes without a response.
     * The client must report PossiblySent and must not retry the dispatched request. */
    REQUIRE_STATUS(kmipkit_client_batch_create(&batch), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_item_discover_versions(&item), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_batch_add_item(batch, &item), KMIPKIT_SUCCESS);
    error_response_ttlv = (struct kmipkit_ttlv_structure_t *)(uintptr_t)1;
    REQUIRE_STATUS(kmipkit_client_execute_with_error_ttlv_v1(
                       client, &batch, limits, &response, &error_response_ttlv),
                   (int32_t)9);
    REQUIRE(batch == NULL && response == NULL && error_response_ttlv == NULL);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
                   KMIPKIT_SUCCESS);
    REQUIRE(status == (int32_t)9); /* Transport */
    REQUIRE(category == UINT32_C(3)); /* Transport */
    REQUIRE(delivery == UINT32_C(2)); /* Possibly sent */

    kmipkit_client_batch_release(batch);
    kmipkit_client_release(client);
    kmipkit_codec_limits_release(limits);
    kmipkit_client_configuration_release(configuration);
    kmipkit_transport_config_release(transport_configuration);
    return true;
}

static bool test_t076_transport_config_rejects_invalid_discriminators(void)
{
    kmipkit_transport_config_v1_t configuration = {0};
    struct kmipkit_transport_config_t *out = NULL;

    configuration.struct_size = (uint32_t)sizeof(configuration);
    configuration.abi_version = UINT32_C(1);
    configuration.endpoint_kind = UINT32_C(99);
    REQUIRE_STATUS(kmipkit_transport_config_create_v1(&configuration, &out),
                   (int32_t)4);
    REQUIRE(out == NULL);

    configuration.endpoint_kind = UINT32_C(1);
    configuration.flags = UINT32_C(0x80000000);
    REQUIRE_STATUS(kmipkit_transport_config_create_v1(&configuration, &out),
                   (int32_t)4);
    REQUIRE(out == NULL);

    configuration.flags = UINT32_C(0);
    configuration.connect_timeout.kind = UINT32_C(1);
    configuration.connect_timeout.nanoseconds = UINT32_C(1000000000);
    REQUIRE_STATUS(kmipkit_transport_config_create_v1(&configuration, &out),
                   (int32_t)4);
    REQUIRE(out == NULL);

    configuration.connect_timeout = (kmipkit_timeout_limit_v1_t){0};
    configuration.reserved = UINT32_C(1);
    REQUIRE_STATUS(kmipkit_transport_config_create_v1(&configuration, &out),
                   (int32_t)4);
    REQUIRE(out == NULL);
    return true;
}

static bool test_capability_input_boundaries_and_error_categories(void)
{
    static const uint8_t invalid_utf8[] = {UINT8_C(0xff)};
    uint8_t available = UINT8_C(0xa5);
    int32_t status = INT32_C(0);
    const int32_t invalid_input_status = INT32_C(4);
    uint32_t category = UINT32_C(0);
    uint32_t cause = UINT32_C(0);
    uint32_t delivery = UINT32_C(0);

    REQUIRE_STATUS(kmipkit_last_error_clear(), KMIPKIT_SUCCESS);

    /* Oversize is rejected before the NULL data pointer is examined. */
    REQUIRE_STATUS(kmipkit_capability_is_available(NULL, UINT64_C(129), &available),
        KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(available == UINT8_C(0xa5));
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
        KMIPKIT_SUCCESS);
    REQUIRE(status == KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(category == UINT32_C(1)); /* Validation */
    REQUIRE(cause == UINT32_C(10)); /* Other */
    REQUIRE(delivery == UINT32_C(0)); /* No request delivery */

    /* A rejected last-error output does not overwrite the saved failure. */
    REQUIRE_STATUS(kmipkit_last_error_get(NULL, &category, &cause, &delivery),
        invalid_input_status);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
        KMIPKIT_SUCCESS);
    REQUIRE(status == KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(category == UINT32_C(1));
    REQUIRE(cause == UINT32_C(10));
    REQUIRE(delivery == UINT32_C(0));

    REQUIRE_STATUS(kmipkit_capability_is_available(invalid_utf8,
        (uint64_t)sizeof(invalid_utf8), &available), invalid_input_status);
    REQUIRE(available == UINT8_C(0xa5));
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
        KMIPKIT_SUCCESS);
    REQUIRE(status == invalid_input_status);
    REQUIRE(category == UINT32_C(1)); /* Validation */
    REQUIRE(cause == UINT32_C(1)); /* InvalidInput */
    REQUIRE(delivery == UINT32_C(0)); /* No request delivery */

    REQUIRE_STATUS(kmipkit_capability_is_available(NULL, UINT64_C(1), &available),
        invalid_input_status);
    REQUIRE(available == UINT8_C(0xa5));
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
        KMIPKIT_SUCCESS);
    REQUIRE(status == invalid_input_status);
    REQUIRE(category == UINT32_C(1));
    REQUIRE(cause == UINT32_C(1));
    REQUIRE(delivery == UINT32_C(0));

    REQUIRE_STATUS(kmipkit_capability_is_available(NULL, UINT64_C(0), &available),
        KMIPKIT_SUCCESS);
    REQUIRE(available == UINT8_C(0));
    REQUIRE_STATUS(kmipkit_capability_is_available(NULL, UINT64_C(0), NULL),
        invalid_input_status);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
        KMIPKIT_SUCCESS);
    REQUIRE(status == invalid_input_status);
    REQUIRE(category == UINT32_C(1));
    REQUIRE(cause == UINT32_C(1));
    REQUIRE(delivery == UINT32_C(0));
    REQUIRE_STATUS(kmipkit_last_error_clear(), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_last_error_get(&status, &category, &cause, &delivery),
        KMIPKIT_SUCCESS);
    REQUIRE(status == KMIPKIT_SUCCESS);
    REQUIRE(category == UINT32_C(0));
    REQUIRE(cause == UINT32_C(0));
    REQUIRE(delivery == UINT32_C(0));
    return true;
}

static bool create_fixture_definition(kmipkit_codec_limits_t *codec_limits,
                                      const uint8_t *name,
                                      uint64_t name_length,
                                      uint32_t discriminator_tag,
                                      const uint8_t *discriminator_text,
                                      uint64_t discriminator_length,
                                      kmipkit_extension_identity_t **out_identity,
                                      kmipkit_extension_definition_t **out_definition)
{
    static const uint8_t vendor[] = "example.vendor";
    static const uint8_t version[] = "1";
    static const uint8_t compatibility_minimum[] = "0.0.0";
    static const uint8_t compatibility_maximum[] = "99.0.0";
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_extension_compatibility_t *compatibility = NULL;
    kmipkit_ttlv_path_t *path = NULL;
    kmipkit_ttlv_value_t *discriminator_value = NULL;
    kmipkit_extension_discriminator_t *discriminator = NULL;
    kmipkit_extension_schema_t *text_schema = NULL;
    kmipkit_extension_schema_t *integer_schema = NULL;
    kmipkit_extension_schema_t *bounded_integer_schema = NULL;
    kmipkit_extension_schema_t *enumeration_schema = NULL;
    kmipkit_extension_schema_t *one_value_enumeration_schema = NULL;
    kmipkit_extension_schema_t *allowed_enumeration_schema = NULL;
    kmipkit_extension_child_rule_t *text_rule = NULL;
    kmipkit_extension_child_rule_t *integer_rule = NULL;
    kmipkit_extension_child_rule_t *enumeration_rule = NULL;
    kmipkit_extension_schema_t *root_schema = NULL;
    kmipkit_extension_definition_t *definition = NULL;
    kmipkit_extension_child_rule_t *children[3];
    bool succeeded = false;

    *out_identity = NULL;
    *out_definition = NULL;

    if (kmipkit_extension_identity_create(
            vendor, (uint64_t)(sizeof(vendor) - 1U), name, name_length,
            version, (uint64_t)(sizeof(version) - 1U), &identity) != KMIPKIT_SUCCESS ||
        kmipkit_extension_compatibility_create(
            2U, 1U, 2U, 1U, compatibility_minimum,
            (uint64_t)(sizeof(compatibility_minimum) - 1U), compatibility_maximum,
            (uint64_t)(sizeof(compatibility_maximum) - 1U), &compatibility) != KMIPKIT_SUCCESS ||
        kmipkit_ttlv_path_create(discriminator_tag, &path) != KMIPKIT_SUCCESS ||
        kmipkit_ttlv_value_text_string(codec_limits, discriminator_text,
            discriminator_length, &discriminator_value) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    {
        const int32_t status = kmipkit_extension_discriminator_create(path,
            discriminator_value, &discriminator);
        path = NULL;
        discriminator_value = NULL; /* Both handles are consumed by this call. */
        if (status != KMIPKIT_SUCCESS) {
            goto cleanup;
        }
    }
    if (kmipkit_extension_schema_scalar(KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING,
            &text_schema) != KMIPKIT_SUCCESS ||
        kmipkit_extension_child_rule_required(discriminator_tag, text_schema,
            &text_rule) != KMIPKIT_SUCCESS ||
        kmipkit_extension_schema_scalar(KMIPKIT_TTLV_ITEM_TYPE_LONG_INTEGER,
            &integer_schema) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    {
        const int32_t status = kmipkit_extension_schema_signed_numeric_range(
            integer_schema, 0, 99, &bounded_integer_schema);
        integer_schema = NULL; /* The range builder consumes its source schema. */
        if (status != KMIPKIT_SUCCESS) {
            goto cleanup;
        }
    }
    if (kmipkit_extension_child_rule_required(KMIPKIT_PAYLOAD_TAG_VALUE,
            bounded_integer_schema, &integer_rule) != KMIPKIT_SUCCESS ||
        kmipkit_extension_schema_scalar(KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION,
            &enumeration_schema) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    {
        const int32_t status = kmipkit_extension_schema_allowed_enumeration(
            enumeration_schema, UINT32_MAX, &one_value_enumeration_schema);
        enumeration_schema = NULL; /* Enumeration constraints consume their schema. */
        if (status != KMIPKIT_SUCCESS) {
            goto cleanup;
        }
    }
    {
        const int32_t status = kmipkit_extension_schema_allowed_enumeration(
            one_value_enumeration_schema, UINT32_C(314159),
            &allowed_enumeration_schema);
        one_value_enumeration_schema = NULL;
        if (status != KMIPKIT_SUCCESS) {
            goto cleanup;
        }
    }
    if (
        kmipkit_extension_child_rule_required(KMIPKIT_PAYLOAD_TAG_ENUMERATION,
            allowed_enumeration_schema, &enumeration_rule) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }

    children[0] = text_rule;
    children[1] = enumeration_rule;
    children[2] = integer_rule;
    if (kmipkit_extension_schema_structure(children, 3U, NULL, 0U, 1U,
            &root_schema) != KMIPKIT_SUCCESS ||
        kmipkit_extension_definition_create(identity, compatibility, discriminator,
            root_schema, &definition) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }

    *out_identity = identity;
    *out_definition = definition;
    identity = NULL;
    definition = NULL;
    succeeded = true;

cleanup:
    if (identity != NULL) kmipkit_extension_identity_release(identity);
    if (compatibility != NULL) kmipkit_extension_compatibility_release(compatibility);
    if (path != NULL) kmipkit_ttlv_path_release(path);
    if (discriminator_value != NULL) kmipkit_ttlv_value_release(discriminator_value);
    if (discriminator != NULL) kmipkit_extension_discriminator_release(discriminator);
    if (text_schema != NULL) kmipkit_extension_schema_release(text_schema);
    if (integer_schema != NULL) kmipkit_extension_schema_release(integer_schema);
    if (bounded_integer_schema != NULL) kmipkit_extension_schema_release(bounded_integer_schema);
    if (enumeration_schema != NULL) kmipkit_extension_schema_release(enumeration_schema);
    if (one_value_enumeration_schema != NULL) kmipkit_extension_schema_release(one_value_enumeration_schema);
    if (allowed_enumeration_schema != NULL) kmipkit_extension_schema_release(allowed_enumeration_schema);
    if (text_rule != NULL) kmipkit_extension_child_rule_release(text_rule);
    if (integer_rule != NULL) kmipkit_extension_child_rule_release(integer_rule);
    if (enumeration_rule != NULL) kmipkit_extension_child_rule_release(enumeration_rule);
    if (root_schema != NULL) kmipkit_extension_schema_release(root_schema);
    if (definition != NULL) kmipkit_extension_definition_release(definition);
    return succeeded;
}

static int32_t create_registry_status(
    kmipkit_extension_definition_t **definitions,
    uint64_t definition_count,
    const kmipkit_extension_registry_limits_v1_t *limits,
    kmipkit_client_extension_registry_t **out_registry)
{
    return kmipkit_client_extension_registry_create_v1(
        definitions, definition_count, limits, out_registry);
}

static bool create_registry(kmipkit_extension_definition_t **definitions,
                            uint64_t definition_count,
                            const kmipkit_extension_registry_limits_v1_t *limits,
                            kmipkit_client_extension_registry_t **out_registry)
{
    return create_registry_status(definitions, definition_count, limits,
        out_registry) == KMIPKIT_SUCCESS;
}

static bool create_fixture_payload_with_discriminator(
    kmipkit_codec_limits_t *codec_limits,
    int64_t integer_value,
    uint32_t enumeration_value,
    bool include_synthetic_secret,
    const uint8_t *discriminator,
    uint64_t discriminator_length,
    kmipkit_ttlv_structure_t **out_structure)
{
    static const uint8_t order_marker[] = "preserve-this-child-order";
    static const uint8_t vendor_range_marker[] = "preserve-vendor-range-tag";
    static const uint8_t synthetic_secret[] = "SYNTHETIC-ONLY-EXTENSION-SECRET-7C4A";
    kmipkit_ttlv_structure_t *structure = NULL;
    kmipkit_ttlv_structure_t *updated = NULL;
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_ttlv_item_t *item = NULL;
    bool succeeded = false;

    *out_structure = NULL;
    if (kmipkit_ttlv_structure_create(&structure) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }

#define APPEND_VALUE(tag_number, constructor_call)                                \
    do {                                                                          \
        int32_t append_status;                                                    \
        if (kmipkit_ttlv_raw_tag_create((tag_number), &raw_tag) != KMIPKIT_SUCCESS || \
            kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag) != KMIPKIT_SUCCESS || \
            (constructor_call) != KMIPKIT_SUCCESS) {                             \
            goto cleanup;                                                         \
        }                                                                         \
        append_status = kmipkit_ttlv_item_create(tag, value, codec_limits, &item); \
        value = NULL; /* Item construction consumes the value on every result. */ \
        if (append_status != KMIPKIT_SUCCESS) {                                  \
            goto cleanup;                                                         \
        }                                                                         \
        append_status = kmipkit_ttlv_structure_with_item(structure, item, codec_limits, &updated); \
        structure = NULL;                                                         \
        item = NULL; /* Structure construction consumes both input handles. */   \
        if (append_status != KMIPKIT_SUCCESS) {                                  \
            goto cleanup;                                                         \
        }                                                                         \
        kmipkit_tag_release(tag);                                                 \
        kmipkit_raw_tag_release(raw_tag);                                         \
        structure = updated;                                                      \
        tag = NULL;                                                               \
        raw_tag = NULL;                                                           \
        updated = NULL;                                                           \
    } while (0)

    APPEND_VALUE(KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR,
        kmipkit_ttlv_value_text_string(codec_limits, discriminator,
            discriminator_length, &value));
    APPEND_VALUE(KMIPKIT_PAYLOAD_TAG_ENUMERATION,
        kmipkit_ttlv_value_enumeration(enumeration_value, &value));
    APPEND_VALUE(KMIPKIT_PAYLOAD_TAG_VALUE,
        kmipkit_ttlv_value_long_integer(integer_value, &value));
    APPEND_VALUE(KMIPKIT_PAYLOAD_TAG_ORDER_MARKER,
        kmipkit_ttlv_value_text_string(codec_limits, order_marker,
            (uint64_t)(sizeof(order_marker) - 1U), &value));
    APPEND_VALUE(KMIPKIT_EXTENSION_TAG,
        kmipkit_ttlv_value_text_string(codec_limits, vendor_range_marker,
            (uint64_t)(sizeof(vendor_range_marker) - 1U), &value));
    if (include_synthetic_secret) {
        APPEND_VALUE(UINT32_C(0x420005),
            kmipkit_ttlv_value_text_string(codec_limits, synthetic_secret,
                (uint64_t)(sizeof(synthetic_secret) - 1U), &value));
    }

#undef APPEND_VALUE
    *out_structure = structure;
    structure = NULL;
    succeeded = true;

cleanup:
    if (item != NULL) kmipkit_ttlv_item_release(item);
    if (value != NULL) kmipkit_ttlv_value_release(value);
    if (tag != NULL) kmipkit_tag_release(tag);
    if (raw_tag != NULL) kmipkit_raw_tag_release(raw_tag);
    if (updated != NULL) kmipkit_ttlv_structure_release(updated);
    if (structure != NULL) kmipkit_ttlv_structure_release(structure);
    return succeeded;
}

static bool create_fixture_payload(kmipkit_codec_limits_t *codec_limits,
                                   int64_t integer_value,
                                   uint32_t enumeration_value,
                                   bool include_synthetic_secret,
                                   kmipkit_ttlv_structure_t **out_structure)
{
    static const uint8_t discriminator[] = "alpha-v1";
    return create_fixture_payload_with_discriminator(codec_limits, integer_value,
        enumeration_value, include_synthetic_secret, discriminator,
        (uint64_t)(sizeof(discriminator) - 1U), out_structure);
}

static bool test_typed_length_safety(void)
{
    static const uint8_t small[] = {'x', 'y'};
    static const uint8_t name[] = "alpha";
    static const uint8_t version[] = "1";
    static const uint8_t compatibility_text[] = "1.0.0";
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_extension_compatibility_t *compatibility = NULL;
    kmipkit_extension_information_t *information = NULL;
    kmipkit_extension_information_t *updated_information = NULL;
    kmipkit_codec_limits_t *codec_limits = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    uint64_t oversized_text_length = UINT64_C(4097);

    /* Explicit byte lengths accept a non-NUL-terminated fixed-size span. */
    REQUIRE_STATUS(kmipkit_extension_identity_create(
        small, UINT64_C(2), name, (uint64_t)(sizeof(name) - 1U),
        version, (uint64_t)(sizeof(version) - 1U), &identity), KMIPKIT_SUCCESS);
    kmipkit_extension_identity_release(identity);
    identity = NULL;

    /* An over-limit length paired with an unreadable pointer must fail first. */
    REQUIRE_STATUS(kmipkit_extension_identity_create(
        INVALID_INPUT_PTR, oversized_text_length, name,
        (uint64_t)(sizeof(name) - 1U), version,
        (uint64_t)(sizeof(version) - 1U), &identity), KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(identity == NULL);
    REQUIRE_STATUS(kmipkit_extension_identity_create(
        small, UINT64_C(2), INVALID_INPUT_PTR, oversized_text_length,
        version, (uint64_t)(sizeof(version) - 1U), &identity), KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(identity == NULL);
    REQUIRE_STATUS(kmipkit_extension_identity_create(
        small, UINT64_C(2), name, (uint64_t)(sizeof(name) - 1U),
        INVALID_INPUT_PTR, oversized_text_length, &identity), KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(identity == NULL);

    REQUIRE_STATUS(kmipkit_extension_compatibility_create(
        2U, 1U, 2U, 1U, INVALID_INPUT_PTR, oversized_text_length,
        compatibility_text, (uint64_t)(sizeof(compatibility_text) - 1U),
        &compatibility), KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(compatibility == NULL);
    REQUIRE_STATUS(kmipkit_extension_compatibility_create(
        2U, 1U, 2U, 1U, compatibility_text,
        (uint64_t)(sizeof(compatibility_text) - 1U), INVALID_INPUT_PTR,
        oversized_text_length, &compatibility), KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(compatibility == NULL);

    REQUIRE_STATUS(kmipkit_extension_information_create(
        INVALID_INPUT_PTR, oversized_text_length, &information),
        KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(information == NULL);
    REQUIRE_STATUS(kmipkit_extension_information_create(
        name, (uint64_t)(sizeof(name) - 1U), &information), KMIPKIT_SUCCESS);
    {
        kmipkit_extension_information_t *consumed_information = information;
        information = NULL;
        REQUIRE_STATUS(kmipkit_extension_information_description(
            consumed_information, INVALID_INPUT_PTR, oversized_text_length,
            &updated_information), KMIPKIT_ERROR_RESOURCE_LIMIT);
    }
    REQUIRE(updated_information == NULL);

    REQUIRE_STATUS(kmipkit_codec_limits_create(8U, 64U, 100U, &codec_limits),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_text_string(codec_limits,
        INVALID_INPUT_PTR, 9U, &value), KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(value == NULL);
    REQUIRE_STATUS(kmipkit_ttlv_value_byte_string(codec_limits,
        INVALID_INPUT_PTR, 9U, &value), KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(value == NULL);
    REQUIRE_STATUS(kmipkit_ttlv_value_big_integer(codec_limits,
        INVALID_INPUT_PTR, 9U, &value), KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(value == NULL);
    REQUIRE_STATUS(kmipkit_ttlv_value_text_string(codec_limits,
        NULL, 1U, &value), KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(value == NULL);

    kmipkit_extension_information_release(updated_information);
    kmipkit_extension_information_release(information);
    kmipkit_extension_compatibility_release(compatibility);
    kmipkit_codec_limits_release(codec_limits);
    return true;
}

static bool configuration_ownership_and_isolation(
    const uint8_t *alpha_name,
    uint64_t alpha_name_length,
    const uint8_t *beta_name,
    uint64_t beta_name_length,
    uint64_t expected_alpha_count,
    uint64_t expected_beta_count,
    uint8_t expected_registry_state_is_shared)
{
    static const uint8_t alpha_text[] = "alpha-v1";
    static const uint8_t beta_text[] = "beta-v1";
    kmipkit_codec_limits_t *codec_limits = NULL;
    kmipkit_extension_identity_t *alpha_identity = NULL;
    kmipkit_extension_identity_t *beta_identity = NULL;
    kmipkit_extension_definition_t *alpha_definition = NULL;
    kmipkit_extension_definition_t *beta_definition = NULL;
    kmipkit_client_extension_registry_t *alpha_registry = NULL;
    kmipkit_client_extension_registry_t *beta_registry = NULL;
    kmipkit_client_extension_registry_t *alpha_view = NULL;
    kmipkit_client_extension_registry_t *beta_view = NULL;
    kmipkit_client_configuration_t *alpha_configuration = NULL;
    kmipkit_client_configuration_t *beta_configuration = NULL;
    kmipkit_extension_definition_t *found_definition = NULL;
    kmipkit_extension_registry_limits_v1_t limits;
    kmipkit_extension_definition_t *alpha_definitions[1];
    kmipkit_extension_definition_t *beta_definitions[1];
    uint64_t definition_count = 0U;

    REQUIRE_STATUS(kmipkit_codec_limits_defaults(&codec_limits), KMIPKIT_SUCCESS);
    REQUIRE(load_default_limits(&limits));
    REQUIRE(create_fixture_definition(codec_limits, alpha_name,
        alpha_name_length, KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR,
        alpha_text, (uint64_t)(sizeof(alpha_text) - 1U),
        &alpha_identity, &alpha_definition));
    REQUIRE(create_fixture_definition(codec_limits, beta_name,
        beta_name_length, UINT32_C(0x420010),
        beta_text, (uint64_t)(sizeof(beta_text) - 1U),
        &beta_identity, &beta_definition));

    alpha_definitions[0] = alpha_definition;
    beta_definitions[0] = beta_definition;
    REQUIRE(create_registry(alpha_definitions, 1U, &limits, &alpha_registry));
    REQUIRE(create_registry(beta_definitions, 1U, &limits, &beta_registry));
    REQUIRE_STATUS(kmipkit_client_configuration_create(alpha_registry,
        &alpha_configuration), KMIPKIT_SUCCESS);
    alpha_registry = NULL; /* Ownership transfers to the configuration. */
    REQUIRE_STATUS(kmipkit_client_configuration_create(beta_registry,
        &beta_configuration), KMIPKIT_SUCCESS);
    beta_registry = NULL;

    /* Registration inputs are borrowed; the configuration-owned copies live on. */
    kmipkit_extension_definition_release(alpha_definition);
    alpha_definition = NULL;
    kmipkit_extension_definition_release(beta_definition);
    beta_definition = NULL;

    REQUIRE_STATUS(kmipkit_client_configuration_extension_registry(
        alpha_configuration, &alpha_view), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_configuration_extension_registry(
        beta_configuration, &beta_view), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_count(
        alpha_view, &definition_count), KMIPKIT_SUCCESS);
    REQUIRE(definition_count == expected_alpha_count);
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_count(
        beta_view, &definition_count), KMIPKIT_SUCCESS);
    REQUIRE(definition_count == expected_beta_count);

    /* Each configuration exposes only the definition declared for that case. */
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_for_identity(
        alpha_view, beta_identity, &found_definition), KMIPKIT_SUCCESS);
    REQUIRE((found_definition != NULL) == (expected_registry_state_is_shared != 0U));
    kmipkit_extension_definition_release(found_definition);
    found_definition = NULL;
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_for_identity(
        alpha_view, alpha_identity, &found_definition), KMIPKIT_SUCCESS);
    REQUIRE(found_definition != NULL);
    kmipkit_extension_definition_release(found_definition);
    found_definition = NULL;
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_for_identity(
        beta_view, alpha_identity, &found_definition), KMIPKIT_SUCCESS);
    REQUIRE((found_definition != NULL) == (expected_registry_state_is_shared != 0U));
    kmipkit_extension_definition_release(found_definition);
    found_definition = NULL;
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_for_identity(
        beta_view, beta_identity, &found_definition), KMIPKIT_SUCCESS);
    REQUIRE(found_definition != NULL);
    kmipkit_extension_definition_release(found_definition);
    found_definition = NULL;

    /* Releasing an accessor handle does not mutate or release its owner. */
    kmipkit_client_extension_registry_release(alpha_view);
    alpha_view = NULL;
    REQUIRE_STATUS(kmipkit_client_configuration_extension_registry(
        alpha_configuration, &alpha_view), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_for_identity(
        alpha_view, NULL, &found_definition), KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(found_definition == NULL);

    kmipkit_extension_identity_release(alpha_identity);
    alpha_identity = NULL;
    kmipkit_extension_identity_release(beta_identity);
    beta_identity = NULL;
    kmipkit_extension_definition_release(found_definition);
    kmipkit_client_extension_registry_release(alpha_view);
    kmipkit_client_extension_registry_release(beta_view);
    kmipkit_client_configuration_release(alpha_configuration);
    kmipkit_client_configuration_release(beta_configuration);
    kmipkit_extension_definition_release(alpha_definition);
    kmipkit_extension_definition_release(beta_definition);
    kmipkit_extension_identity_release(alpha_identity);
    kmipkit_extension_identity_release(beta_identity);
    kmipkit_client_extension_registry_release(alpha_registry);
    kmipkit_client_extension_registry_release(beta_registry);
    kmipkit_codec_limits_release(codec_limits);
    return true;
}

static bool test_configuration_ownership_and_isolation(void)
{
    static const uint8_t alpha_name[] = "alpha";
    static const uint8_t beta_name[] = "beta";
    return configuration_ownership_and_isolation(
        alpha_name, (uint64_t)(sizeof(alpha_name) - 1U),
        beta_name, (uint64_t)(sizeof(beta_name) - 1U),
        UINT64_C(1), UINT64_C(1), UINT8_C(0));
}

int shared_registry_fixture_matches_cleanup_and_isolation(
    const uint8_t *alpha_name,
    uint64_t alpha_name_length,
    const uint8_t *beta_name,
    uint64_t beta_name_length,
    uint64_t expected_alpha_count,
    uint64_t expected_beta_count,
    uint8_t expected_registry_state_is_shared,
    const char *close_configurations_action,
    const char *release_registry_views_action)
{
    if (alpha_name == NULL || beta_name == NULL || close_configurations_action == NULL ||
        release_registry_views_action == NULL ||
        strcmp(close_configurations_action, "close-configuration-owned-native-handles-once") != 0 ||
        strcmp(release_registry_views_action, "release-returned-registry-views-once") != 0) {
        return 1;
    }
    return configuration_ownership_and_isolation(
        alpha_name, alpha_name_length, beta_name, beta_name_length,
        expected_alpha_count, expected_beta_count, expected_registry_state_is_shared)
        ? 0 : 1;
}

static int32_t create_fixture_schema(const kmipkit_fixture_schema_t *fixture,
                                     kmipkit_extension_schema_t **out_schema)
{
    kmipkit_extension_schema_t *base = NULL;
    kmipkit_extension_schema_t *bounded = NULL;
    kmipkit_extension_child_rule_t **rules = NULL;
    size_t index;
    int32_t status = KMIPKIT_ERROR_INVALID_INPUT;

    *out_schema = NULL;
    if (fixture->type != KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE) {
        status = kmipkit_extension_schema_scalar(fixture->type, &base);
        if (status == KMIPKIT_SUCCESS && fixture->has_range) {
            status = kmipkit_extension_schema_signed_numeric_range(
                base, fixture->minimum, fixture->maximum, &bounded);
            base = NULL; /* The range constructor consumes the source schema. */
            if (status == KMIPKIT_SUCCESS) {
                *out_schema = bounded;
                bounded = NULL;
            }
        } else if (status == KMIPKIT_SUCCESS) {
            *out_schema = base;
            base = NULL;
        }
        kmipkit_extension_schema_release(base);
        kmipkit_extension_schema_release(bounded);
        return status;
    }

    if (fixture->child_count != 0U) {
        rules = (kmipkit_extension_child_rule_t **)calloc(
            fixture->child_count, sizeof(*rules));
        if (rules == NULL) {
            return KMIPKIT_ERROR_RESOURCE_LIMIT;
        }
    }
    for (index = 0U; index < fixture->child_count; ++index) {
        kmipkit_extension_schema_t *child_schema = NULL;
        status = create_fixture_schema(fixture->children[index].nested, &child_schema);
        if (status == KMIPKIT_SUCCESS) {
            status = kmipkit_extension_child_rule_required(
                fixture->children[index].tag, child_schema, &rules[index]);
        }
        kmipkit_extension_schema_release(child_schema);
        if (status != KMIPKIT_SUCCESS) {
            break;
        }
    }
    if (status == KMIPKIT_SUCCESS) {
        status = kmipkit_extension_schema_structure(
            rules, fixture->child_count, NULL, 0U, 1U, out_schema);
    }
    for (index = 0U; index < fixture->child_count; ++index) {
        kmipkit_extension_child_rule_release(rules[index]);
    }
    free(rules);
    return status;
}

static int32_t create_fixture_discriminator_value(
    kmipkit_codec_limits_t *limits, uint8_t type, const char *text,
    int64_t number, kmipkit_ttlv_value_t **out_value)
{
    if (type == KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING) {
        return kmipkit_ttlv_value_text_string(limits,
            (const uint8_t *)text, (uint64_t)strlen(text), out_value);
    }
    if (type == KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION) {
        return kmipkit_ttlv_value_enumeration((uint32_t)number, out_value);
    }
    if (type == KMIPKIT_TTLV_ITEM_TYPE_LONG_INTEGER) {
        return kmipkit_ttlv_value_long_integer(number, out_value);
    }
    return KMIPKIT_ERROR_INVALID_INPUT;
}

static bool create_shared_fixture_definition(
    kmipkit_codec_limits_t *limits,
    const kmipkit_fixture_definition_t *fixture,
    kmipkit_extension_definition_t **out_definition)
{
    static const uint8_t compatibility_minimum[] = "0.0.0";
    static const uint8_t compatibility_maximum[] = "99.0.0";
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_extension_compatibility_t *compatibility = NULL;
    kmipkit_ttlv_path_t *path = NULL;
    kmipkit_extension_discriminator_t *discriminator = NULL;
    kmipkit_ttlv_value_t *discriminator_value = NULL;
    kmipkit_extension_schema_t *schema = NULL;
    bool succeeded = false;
    size_t index;

    *out_definition = NULL;
    if (kmipkit_extension_identity_create(
            (const uint8_t *)fixture->vendor, (uint64_t)strlen(fixture->vendor),
            (const uint8_t *)fixture->name, (uint64_t)strlen(fixture->name),
            (const uint8_t *)fixture->version, (uint64_t)strlen(fixture->version),
            &identity) != KMIPKIT_SUCCESS ||
        kmipkit_extension_compatibility_create(
            2U, 1U, 2U, 1U, compatibility_minimum,
            (uint64_t)(sizeof(compatibility_minimum) - 1U), compatibility_maximum,
            (uint64_t)(sizeof(compatibility_maximum) - 1U), &compatibility) != KMIPKIT_SUCCESS ||
        kmipkit_ttlv_path_create(fixture->path[0], &path) != KMIPKIT_SUCCESS ||
        create_fixture_discriminator_value(limits, fixture->discriminator_type,
            fixture->discriminator_text, fixture->discriminator_number,
            &discriminator_value) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    for (index = 1U; index < fixture->path_count; ++index) {
        kmipkit_ttlv_path_t *updated = NULL;
        const int32_t status = kmipkit_ttlv_path_with_child_tag(
            path, fixture->path[index], &updated);
        path = NULL; /* Path extension consumes the previous path handle. */
        if (status != KMIPKIT_SUCCESS) {
            goto cleanup;
        }
        path = updated;
    }
    {
        const int32_t status = kmipkit_extension_discriminator_create(
            path, discriminator_value, &discriminator);
        path = NULL;
        discriminator_value = NULL;
        if (status != KMIPKIT_SUCCESS) {
            goto cleanup;
        }
    }
    if (create_fixture_schema(fixture->schema, &schema) != KMIPKIT_SUCCESS ||
        kmipkit_extension_definition_create(identity, compatibility, discriminator,
            schema, out_definition) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    succeeded = true;

cleanup:
    kmipkit_extension_identity_release(identity);
    kmipkit_extension_compatibility_release(compatibility);
    kmipkit_ttlv_path_release(path);
    kmipkit_extension_discriminator_release(discriminator);
    kmipkit_ttlv_value_release(discriminator_value);
    kmipkit_extension_schema_release(schema);
    if (!succeeded) {
        kmipkit_extension_definition_release(*out_definition);
        *out_definition = NULL;
    }
    return succeeded;
}

static int32_t create_fixture_item_value(
    kmipkit_codec_limits_t *limits, const kmipkit_fixture_item_t *fixture,
    kmipkit_ttlv_value_t **out_value);

static int32_t create_fixture_structure(
    kmipkit_codec_limits_t *limits, const kmipkit_fixture_item_t *items,
    size_t item_count, kmipkit_ttlv_structure_t **out_structure)
{
    kmipkit_ttlv_structure_t *structure = NULL;
    kmipkit_ttlv_structure_t *updated = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_ttlv_item_t *item = NULL;
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    size_t index;
    int32_t status = kmipkit_ttlv_structure_create(&structure);

    *out_structure = NULL;
    if (status != KMIPKIT_SUCCESS) {
        return status;
    }
    for (index = 0U; index < item_count; ++index) {
        status = create_fixture_item_value(limits, &items[index], &value);
        if (status != KMIPKIT_SUCCESS ||
            kmipkit_ttlv_raw_tag_create(items[index].tag, &raw_tag) != KMIPKIT_SUCCESS ||
            kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag) != KMIPKIT_SUCCESS) {
            goto cleanup;
        }
        status = kmipkit_ttlv_item_create(tag, value, limits, &item);
        value = NULL; /* Item construction consumes the value. */
        if (status != KMIPKIT_SUCCESS) {
            goto cleanup;
        }
        status = kmipkit_ttlv_structure_with_item(structure, item, limits, &updated);
        structure = NULL; /* Appending consumes the prior Structure and Item. */
        item = NULL;
        if (status != KMIPKIT_SUCCESS) {
            goto cleanup;
        }
        kmipkit_tag_release(tag);
        kmipkit_raw_tag_release(raw_tag);
        tag = NULL;
        raw_tag = NULL;
        structure = updated;
        updated = NULL;
    }
    *out_structure = structure;
    structure = NULL;

cleanup:
    kmipkit_ttlv_structure_release(structure);
    kmipkit_ttlv_structure_release(updated);
    kmipkit_ttlv_value_release(value);
    kmipkit_ttlv_item_release(item);
    kmipkit_tag_release(tag);
    kmipkit_raw_tag_release(raw_tag);
    return status;
}

static int32_t create_fixture_item_value(
    kmipkit_codec_limits_t *limits, const kmipkit_fixture_item_t *fixture,
    kmipkit_ttlv_value_t **out_value)
{
    if (fixture->type == KMIPKIT_TTLV_ITEM_TYPE_INTEGER) {
        return kmipkit_ttlv_value_integer((int32_t)fixture->signed_value, out_value);
    }
    if (fixture->type == KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE) {
        kmipkit_ttlv_structure_t *nested = NULL;
        const int32_t status = create_fixture_structure(
            limits, fixture->children, fixture->child_count, &nested);
        if (status != KMIPKIT_SUCCESS) {
            return status;
        }
        return kmipkit_ttlv_value_structure(nested, limits, out_value);
    }
    if (fixture->type == KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING) {
        return kmipkit_ttlv_value_text_string(limits,
            (const uint8_t *)fixture->text, (uint64_t)strlen(fixture->text), out_value);
    }
    if (fixture->type == KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING) {
        return kmipkit_ttlv_value_byte_string(limits,
            (const uint8_t *)fixture->text, (uint64_t)strlen(fixture->text), out_value);
    }
    if (fixture->type == KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION) {
        return kmipkit_ttlv_value_enumeration(fixture->enum_value, out_value);
    }
    if (fixture->type == KMIPKIT_TTLV_ITEM_TYPE_LONG_INTEGER) {
        return kmipkit_ttlv_value_long_integer(fixture->signed_value, out_value);
    }
    return KMIPKIT_ERROR_INVALID_INPUT;
}

static int32_t create_register_opaque_object(
    kmipkit_codec_limits_t *limits, kmipkit_ttlv_item_t **out_object)
{
    static const kmipkit_fixture_item_t fields[] = {
        {UINT32_C(0x420059), KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, NULL,
            INT64_C(0), UINT32_C(0x80000001), NULL, 0U},
        {UINT32_C(0x42005A), KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, "opaque-data",
            INT64_C(0), UINT32_C(0), NULL, 0U}
    };
    kmipkit_ttlv_structure_t *contents = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_ttlv_item_t *object = NULL;
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    int32_t status;

    *out_object = NULL;
    status = create_fixture_structure(limits, fields,
        sizeof(fields) / sizeof(fields[0]), &contents);
    if (status == KMIPKIT_SUCCESS) {
        status = kmipkit_ttlv_value_structure(contents, limits, &value);
        contents = NULL;
    }
    if (status == KMIPKIT_SUCCESS) {
        status = kmipkit_ttlv_raw_tag_create(UINT32_C(0x42005B), &raw_tag);
    }
    if (status == KMIPKIT_SUCCESS) {
        status = kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag);
    }
    if (status == KMIPKIT_SUCCESS) {
        status = kmipkit_ttlv_item_create(tag, value, limits, &object);
        value = NULL;
    }
    if (status == KMIPKIT_SUCCESS) {
        *out_object = object;
        object = NULL;
    }

    kmipkit_tag_release(tag);
    kmipkit_raw_tag_release(raw_tag);
    kmipkit_ttlv_item_release(object);
    kmipkit_ttlv_value_release(value);
    kmipkit_ttlv_structure_release(contents);
    return status;
}

static int32_t create_register_attributes(
    kmipkit_codec_limits_t *limits, bool usage_mask, bool algorithm, bool length,
    kmipkit_ttlv_structure_t **out_attributes)
{
    kmipkit_fixture_item_t items[4];
    size_t count = 0U;

    if (usage_mask) {
        items[count++] = (kmipkit_fixture_item_t){
            UINT32_C(0x42002C), KMIPKIT_TTLV_ITEM_TYPE_INTEGER, NULL,
            INT64_C(3), UINT32_C(0), NULL, 0U};
    }
    if (algorithm) {
        items[count++] = (kmipkit_fixture_item_t){
            UINT32_C(0x420028), KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, NULL,
            INT64_C(0), UINT32_C(3), NULL, 0U};
    }
    if (length) {
        items[count++] = (kmipkit_fixture_item_t){
            UINT32_C(0x42002A), KMIPKIT_TTLV_ITEM_TYPE_INTEGER, NULL,
            INT64_C(256), UINT32_C(0), NULL, 0U};
    }
    items[count++] = (kmipkit_fixture_item_t){
        UINT32_C(0x541234), KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, NULL,
        INT64_C(0), UINT32_C(0xE1020304), NULL, 0U};
    return create_fixture_structure(limits, items, count, out_attributes);
}

static bool compare_fixture_structure(kmipkit_ttlv_structure_view_t *view,
                                      const kmipkit_fixture_item_t *expected,
                                      size_t expected_count);

static bool compare_fixture_value(kmipkit_ttlv_value_view_t *value,
                                  const kmipkit_fixture_item_t *expected)
{
    uint8_t actual_type = 0U;
    bool matches = kmipkit_ttlv_value_view_type(value, &actual_type) == KMIPKIT_SUCCESS &&
        actual_type == expected->type;
    if (!matches) {
        return false;
    }
    if (expected->type == KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE) {
        kmipkit_ttlv_structure_view_t *nested = NULL;
        matches = kmipkit_ttlv_value_view_structure(value, &nested) == KMIPKIT_SUCCESS &&
            compare_fixture_structure(nested, expected->children, expected->child_count);
        kmipkit_ttlv_structure_view_release(nested);
    } else if (expected->type == KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING) {
        uint64_t actual_length = 0U;
        const uint64_t expected_length = (uint64_t)strlen(expected->text);
        matches = kmipkit_ttlv_value_view_byte_length(value, &actual_length) == KMIPKIT_SUCCESS &&
            actual_length == expected_length;
        for (uint64_t index = 0U; matches && index < expected_length; ++index) {
            uint8_t actual = 0U;
            matches = kmipkit_ttlv_value_view_byte_at(value, index, &actual) == KMIPKIT_SUCCESS &&
                actual == (uint8_t)expected->text[index];
        }
    } else if (expected->type == KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION) {
        uint32_t actual = 0U;
        matches = kmipkit_ttlv_value_view_enumeration(value, &actual) == KMIPKIT_SUCCESS &&
            actual == expected->enum_value;
    } else if (expected->type == KMIPKIT_TTLV_ITEM_TYPE_LONG_INTEGER) {
        int64_t actual = 0;
        matches = kmipkit_ttlv_value_view_long_integer(value, &actual) == KMIPKIT_SUCCESS &&
            actual == expected->signed_value;
    }
    return matches;
}

static bool compare_fixture_structure(kmipkit_ttlv_structure_view_t *view,
                                      const kmipkit_fixture_item_t *expected,
                                      size_t expected_count)
{
    uint64_t count = 0U;
    size_t index;
    if (kmipkit_ttlv_structure_view_item_count(view, &count) != KMIPKIT_SUCCESS ||
        count != (uint64_t)expected_count) {
        return false;
    }
    for (index = 0U; index < expected_count; ++index) {
        kmipkit_ttlv_item_view_t *item = NULL;
        kmipkit_tag_t *tag = NULL;
        kmipkit_ttlv_value_view_t *value = NULL;
        uint32_t actual_tag = 0U;
        uint8_t actual_type = 0U;
        bool matches = kmipkit_ttlv_structure_view_item_at(view, (uint64_t)index, &item) == KMIPKIT_SUCCESS &&
            kmipkit_ttlv_item_view_tag(item, &tag) == KMIPKIT_SUCCESS &&
            kmipkit_ttlv_tag_value(tag, &actual_tag) == KMIPKIT_SUCCESS &&
            kmipkit_ttlv_item_view_type(item, &actual_type) == KMIPKIT_SUCCESS &&
            actual_tag == expected[index].tag && actual_type == expected[index].type &&
            kmipkit_ttlv_item_view_value(item, &value) == KMIPKIT_SUCCESS &&
            compare_fixture_value(value, &expected[index]);
        kmipkit_ttlv_value_view_release(value);
        kmipkit_tag_release(tag);
        kmipkit_ttlv_item_view_release(item);
        if (!matches) {
            return false;
        }
    }
    return true;
}

static bool ttlv_value_matches_text(kmipkit_ttlv_value_t *value,
                                    const uint8_t *expected,
                                    uint64_t expected_length);

static bool inspect_shared_fixture_case(kmipkit_client_extension_registry_t *registry,
                                        kmipkit_codec_limits_t *limits,
                                        const kmipkit_fixture_case_t *fixture)
{
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_extension_recognition_t *recognition = NULL;
    kmipkit_validated_extension_value_t *typed = NULL;
    kmipkit_ttlv_structure_view_t *generic = NULL;
    uint32_t recognized = 0U;
    bool expected_recognized = strcmp(fixture->outcome, "recognized") == 0;
    bool succeeded = false;

    if (create_fixture_structure(limits, fixture->payload,
            fixture->payload_count, &payload) != KMIPKIT_SUCCESS ||
        kmipkit_client_extension_registry_inspect(registry,
            (const uint8_t *)fixture->vendor, (uint64_t)strlen(fixture->vendor),
            payload, &recognition, limits) != KMIPKIT_SUCCESS ||
        kmipkit_extension_recognition_is_recognized(recognition, &recognized) != KMIPKIT_SUCCESS ||
        (recognized != 0U) != expected_recognized ||
        kmipkit_extension_recognition_validated_value(recognition, &typed) != KMIPKIT_SUCCESS ||
        (typed != NULL) != fixture->typed ||
        kmipkit_extension_recognition_generic_value(recognition, &generic) != KMIPKIT_SUCCESS ||
        !compare_fixture_structure(generic, fixture->payload, fixture->payload_count)) {
        fprintf(stderr, "FAIL shared fixture %s: internal C FFI behavior mismatch\n", fixture->id);
        goto cleanup;
    }
    succeeded = true;

cleanup:
    kmipkit_ttlv_structure_view_release(generic);
    kmipkit_validated_extension_value_release(typed);
    kmipkit_extension_recognition_release(recognition);
    kmipkit_ttlv_structure_release(payload);
    return succeeded;
}

static const kmipkit_fixture_case_t *shared_fixture_case(const char *fixture_id)
{
    size_t index;
    for (index = 0U; index < KMIPKIT_FIXTURE_CASE_COUNT; ++index) {
        if (strcmp(kmipkit_fixture_cases[index].id, fixture_id) == 0) {
            return &kmipkit_fixture_cases[index];
        }
    }
    return NULL;
}

static size_t shared_fixture_definition_index(const char *definition_id)
{
    size_t index;
    for (index = 0U; index < KMIPKIT_FIXTURE_DEFINITION_COUNT; ++index) {
        if (strcmp(kmipkit_fixture_definitions[index].id, definition_id) == 0) {
            return index;
        }
    }
    return KMIPKIT_FIXTURE_DEFINITION_COUNT;
}

static bool identity_matches_fixture(kmipkit_extension_identity_t *identity,
                                     const kmipkit_fixture_definition_t *fixture)
{
    kmipkit_ttlv_value_t *field = NULL;
    bool matches = kmipkit_extension_identity_vendor_identifier(identity, &field) == KMIPKIT_SUCCESS &&
        ttlv_value_matches_text(field, (const uint8_t *)fixture->vendor,
            (uint64_t)strlen(fixture->vendor));
    kmipkit_ttlv_value_release(field);
    field = NULL;
    matches = matches && kmipkit_extension_identity_name(identity, &field) == KMIPKIT_SUCCESS &&
        ttlv_value_matches_text(field, (const uint8_t *)fixture->name,
            (uint64_t)strlen(fixture->name));
    kmipkit_ttlv_value_release(field);
    field = NULL;
    matches = matches && kmipkit_extension_identity_version(identity, &field) == KMIPKIT_SUCCESS &&
        ttlv_value_matches_text(field, (const uint8_t *)fixture->version,
            (uint64_t)strlen(fixture->version));
    kmipkit_ttlv_value_release(field);
    return matches;
}

static bool inspect_shared_outbound_request(
    kmipkit_client_extension_registry_t *registry,
    kmipkit_codec_limits_t *limits,
    kmipkit_extension_definition_t *const *definitions,
    const kmipkit_fixture_outbound_request_t *request)
{
    kmipkit_client_batch_item_t *item = NULL;
    kmipkit_client_batch_item_t *updated_item = NULL;
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_registered_extension_value_t *registered = NULL;
    kmipkit_client_request_message_extension_t *extension = NULL;
    kmipkit_fixture_case_t const *owner_case = shared_fixture_case(request->fixture_id);
    const char *failure = "request fixture has a recognized owner case";
    bool succeeded = false;
    size_t index;

    if (strcmp(request->outcome, "outbound.validated") != 0 || owner_case == NULL ||
        !owner_case->typed || strcmp(owner_case->outcome, "recognized") != 0 ||
        kmipkit_client_batch_item_discover_versions(&item) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    for (index = 0U; index < request->attachment_count; ++index) {
        const kmipkit_fixture_attachment_t *attachment = &request->attachments[index];
        const kmipkit_fixture_case_t *target = shared_fixture_case(attachment->fixture_id);
        size_t definition_index;
        uint64_t count = 0U;
        uint8_t criticality = UINT8_C(0xFF);
        failure = "outbound attachment resolves to one typed recognized case";
        if (target == NULL || !target->typed || target->matched_count != 1U ||
            strcmp(target->outcome, "recognized") != 0) {
            goto cleanup;
        }
        definition_index = shared_fixture_definition_index(target->matched_ids[0]);
        failure = "outbound fixture match resolves to a generated definition";
        if (definition_index >= KMIPKIT_FIXTURE_DEFINITION_COUNT ||
            kmipkit_extension_definition_identity(definitions[definition_index],
                &identity) != KMIPKIT_SUCCESS ||
            create_fixture_structure(limits, target->payload,
                target->payload_count, &payload) != KMIPKIT_SUCCESS ||
            kmipkit_client_extension_registry_validate(registry, identity,
                payload, limits, &registered) != KMIPKIT_SUCCESS) {
            goto cleanup;
        }
        failure = "internal C FFI creates an explicit-criticality wrapper";
        if (kmipkit_client_request_message_extension_create(registered,
                attachment->criticality_indicator ? UINT8_C(1) : UINT8_C(0),
                &extension) != KMIPKIT_SUCCESS) {
            registered = NULL;
            goto cleanup;
        }
        registered = NULL;
        failure = "internal C FFI appends the ordered outbound wrapper";
        if (kmipkit_client_batch_item_with_extension(item, extension,
                &updated_item) != KMIPKIT_SUCCESS) {
            item = NULL;
            extension = NULL;
            goto cleanup;
        }
        item = NULL;
        extension = NULL;
        item = updated_item;
        updated_item = NULL;
        kmipkit_extension_identity_release(identity);
        identity = NULL;
        kmipkit_ttlv_structure_release(payload);
        payload = NULL;
        failure = "internal C FFI exposes generated outbound order and criticality";
        if (kmipkit_client_batch_item_extension_count(item, &count) != KMIPKIT_SUCCESS ||
            count != (uint64_t)(index + 1U) ||
            kmipkit_client_batch_item_extension_identity_at(item, (uint64_t)index,
                &identity) != KMIPKIT_SUCCESS || identity == NULL ||
            !identity_matches_fixture(identity, &kmipkit_fixture_definitions[definition_index]) ||
            kmipkit_client_batch_item_extension_criticality_indicator_at(item,
                (uint64_t)index, &criticality) != KMIPKIT_SUCCESS ||
            criticality != (attachment->criticality_indicator ? UINT8_C(1) : UINT8_C(0))) {
            goto cleanup;
        }
        kmipkit_extension_identity_release(identity);
        identity = NULL;
    }
    succeeded = true;

cleanup:
    if (!succeeded) {
        fprintf(stderr, "FAIL %s: %s (%s)\n", __func__, failure, request->fixture_id);
    }
    kmipkit_client_batch_item_release(updated_item);
    kmipkit_client_batch_item_release(item);
    kmipkit_extension_identity_release(identity);
    kmipkit_ttlv_structure_release(payload);
    kmipkit_registered_extension_value_release(registered);
    kmipkit_client_request_message_extension_release(extension);
    return succeeded;
}

static bool inspect_shared_outbound_requests(
    kmipkit_client_extension_registry_t *registry,
    kmipkit_codec_limits_t *limits,
    kmipkit_extension_definition_t *const *definitions)
{
    size_t index;
    for (index = 0U; index < KMIPKIT_FIXTURE_OUTBOUND_REQUEST_COUNT; ++index) {
        if (!inspect_shared_outbound_request(registry, limits, definitions,
                &kmipkit_fixture_outbound_requests[index])) {
            return false;
        }
    }
    return true;
}

static bool test_inbound_inspection_and_generic_preservation(void)
{
    kmipkit_extension_definition_t *definitions[KMIPKIT_FIXTURE_DEFINITION_COUNT] = {NULL};
    kmipkit_client_extension_registry_t *registry = NULL;
    kmipkit_codec_limits_t *codec_limits = NULL;
    kmipkit_extension_registry_limits_v1_t limits;
    bool succeeded = false;
    size_t index;
    unsigned int order;

    if (kmipkit_codec_limits_defaults(&codec_limits) != KMIPKIT_SUCCESS ||
        !load_default_limits(&limits)) {
        goto cleanup;
    }
    for (index = 0U; index < KMIPKIT_FIXTURE_DEFINITION_COUNT; ++index) {
        if (!create_shared_fixture_definition(codec_limits,
                &kmipkit_fixture_definitions[index], &definitions[index])) {
            goto cleanup;
        }
    }
    for (order = 0U; order < 2U; ++order) {
        kmipkit_extension_definition_t *ordered[KMIPKIT_FIXTURE_DEFINITION_COUNT];
        if (registry != NULL) {
            kmipkit_client_extension_registry_release(registry);
            registry = NULL;
        }
        for (index = 0U; index < KMIPKIT_FIXTURE_DEFINITION_COUNT; ++index) {
            const size_t source = order == 0U ? index : KMIPKIT_FIXTURE_DEFINITION_COUNT - index - 1U;
            ordered[index] = definitions[source];
        }
        if (!create_registry(ordered, KMIPKIT_FIXTURE_DEFINITION_COUNT,
                &limits, &registry)) {
            goto cleanup;
        }
        for (index = 0U; index < KMIPKIT_FIXTURE_CASE_COUNT; ++index) {
            if (!inspect_shared_fixture_case(registry, codec_limits,
                    &kmipkit_fixture_cases[index])) {
                goto cleanup;
            }
        }
        if (!inspect_shared_outbound_requests(registry, codec_limits, definitions)) {
            goto cleanup;
        }
    }
    succeeded = true;

cleanup:
    kmipkit_client_extension_registry_release(registry);
    for (index = 0U; index < KMIPKIT_FIXTURE_DEFINITION_COUNT; ++index) {
        kmipkit_extension_definition_release(definitions[index]);
    }
    kmipkit_codec_limits_release(codec_limits);
    return succeeded;
}

static bool test_redacted_stable_errors_and_invalid_handles(void)
{
    static const uint8_t name[] = "alpha";
    static const uint8_t discriminator[] = "alpha-v1";
    static const uint8_t vendor[] = "example.vendor";
    kmipkit_codec_limits_t *codec_limits = NULL;
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_extension_definition_t *definition = NULL;
    kmipkit_extension_definition_t *definitions[1];
    kmipkit_client_extension_registry_t *registry = NULL;
    kmipkit_ttlv_structure_t *invalid_payload = NULL;
    kmipkit_registered_extension_value_t *registered_value = NULL;
    kmipkit_client_request_message_extension_t *message_extension = NULL;
    kmipkit_extension_recognition_t *recognition = NULL;
    kmipkit_client_extension_registry_t *configuration_registry = NULL;
    kmipkit_validated_extension_value_t *inspected_value = NULL;
    kmipkit_ttlv_structure_view_t *generic = NULL;
    kmipkit_extension_registry_limits_v1_t limits;
    uint64_t definition_count = 0U;
    uint64_t generic_item_count = 0U;
    uint32_t recognized = 0U;
    int32_t first_error;
    int32_t second_error;

    REQUIRE_STATUS(kmipkit_codec_limits_defaults(&codec_limits), KMIPKIT_SUCCESS);
    REQUIRE(load_default_limits(&limits));
    REQUIRE(create_fixture_definition(codec_limits, name,
        (uint64_t)(sizeof(name) - 1U), KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR,
        discriminator, (uint64_t)(sizeof(discriminator) - 1U),
        &identity, &definition));
    definitions[0] = definition;
    REQUIRE(create_registry(definitions, 1U, &limits, &registry));
    REQUIRE(create_fixture_payload(codec_limits, 42, UINT32_MAX, false,
        &invalid_payload));

    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_count(
        NULL, &definition_count), KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_client_configuration_extension_registry(
        NULL, &configuration_registry), KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(configuration_registry == NULL);
    REQUIRE_STATUS(kmipkit_client_extension_registry_inspect(
        NULL, vendor, (uint64_t)(sizeof(vendor) - 1U), NULL,
        &recognition, codec_limits), KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(recognition == NULL);
    REQUIRE_STATUS(kmipkit_client_extension_registry_validate(
        NULL, identity, NULL, codec_limits, &registered_value),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(registered_value == NULL);

    REQUIRE_STATUS(kmipkit_client_extension_registry_validate(
        (kmipkit_client_extension_registry_t *)identity, identity,
        invalid_payload, codec_limits, &registered_value),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(registered_value == NULL);
    REQUIRE_STATUS(kmipkit_client_extension_registry_validate(registry,
        (kmipkit_extension_identity_t *)registry, invalid_payload,
        codec_limits, &registered_value), KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(registered_value == NULL);
    REQUIRE_STATUS(kmipkit_client_extension_registry_inspect(registry, vendor,
        (uint64_t)(sizeof(vendor) - 1U),
        (kmipkit_ttlv_structure_t *)identity, &recognition, codec_limits),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(recognition == NULL);
    REQUIRE_STATUS(kmipkit_client_request_message_extension_create(
        (kmipkit_registered_extension_value_t *)identity, 0U,
        &message_extension), KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(message_extension == NULL);
    REQUIRE_STATUS(kmipkit_extension_recognition_is_recognized(
        (kmipkit_extension_recognition_t *)identity, &recognized),
        KMIPKIT_ERROR_INVALID_INPUT);

    /* A live identity handle passed in the registry position has the wrong kind. */
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_count(
        (kmipkit_client_extension_registry_t *)identity, &definition_count),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_client_configuration_extension_registry(
        (kmipkit_client_configuration_t *)identity, &configuration_registry),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(configuration_registry == NULL);

    /* Repeated failures expose the same category; this ABI has no text channel. */
    kmipkit_ttlv_structure_release(invalid_payload);
    invalid_payload = NULL;
    REQUIRE(create_fixture_payload(codec_limits, 100, UINT32_MAX, true,
        &invalid_payload));

    REQUIRE_STATUS(kmipkit_client_extension_registry_inspect(registry, vendor,
        (uint64_t)(sizeof(vendor) - 1U), invalid_payload, &recognition,
        codec_limits), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_extension_recognition_is_recognized(recognition,
        &recognized), KMIPKIT_SUCCESS);
    REQUIRE(recognized == 0U);
    REQUIRE_STATUS(kmipkit_extension_recognition_validated_value(recognition,
        &inspected_value), KMIPKIT_SUCCESS);
    REQUIRE(inspected_value == NULL);
    REQUIRE_STATUS(kmipkit_extension_recognition_generic_value(recognition,
        &generic), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_structure_view_item_count(generic,
        &generic_item_count), KMIPKIT_SUCCESS);
    REQUIRE(generic_item_count == 6U);
    kmipkit_ttlv_structure_view_release(generic);
    generic = NULL;
    kmipkit_extension_recognition_release(recognition);
    recognition = NULL;

    first_error = kmipkit_client_extension_registry_validate(registry, identity,
        invalid_payload, codec_limits, &registered_value);
    REQUIRE(first_error == KMIPKIT_ERROR_INVALID_SCHEMA);
    REQUIRE(registered_value == NULL);
    second_error = kmipkit_client_extension_registry_validate(registry, identity,
        invalid_payload, codec_limits, &registered_value);
    REQUIRE(second_error == first_error);
    REQUIRE(registered_value == NULL);

    /* The request-use wrapper requires an explicit Boolean criticality. */
    REQUIRE_STATUS(kmipkit_client_extension_registry_validate(registry, identity,
        invalid_payload, codec_limits, &registered_value), KMIPKIT_ERROR_INVALID_SCHEMA);
    REQUIRE(registered_value == NULL);

    kmipkit_ttlv_structure_release(invalid_payload);
    kmipkit_extension_recognition_release(recognition);
    kmipkit_ttlv_structure_view_release(generic);
    kmipkit_validated_extension_value_release(inspected_value);
    kmipkit_registered_extension_value_release(registered_value);
    kmipkit_client_request_message_extension_release(message_extension);
    kmipkit_client_extension_registry_release(registry);
    kmipkit_extension_definition_release(definition);
    kmipkit_extension_identity_release(identity);
    kmipkit_codec_limits_release(codec_limits);
    return true;
}

int shared_schema_redaction_fixture_matches_fixture(
    const uint8_t *diagnostic_marker,
    uint64_t diagnostic_marker_length,
    const char *expected_category)
{
    static const uint8_t name[] = "alpha";
    kmipkit_codec_limits_t *codec_limits = NULL;
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_extension_definition_t *definition = NULL;
    kmipkit_extension_definition_t *definitions[1];
    kmipkit_client_extension_registry_t *registry = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_registered_extension_value_t *registered = NULL;
    kmipkit_extension_registry_limits_v1_t limits;
    int32_t status = KMIPKIT_ERROR_INVALID_INPUT;
    int32_t error_status = KMIPKIT_SUCCESS;
    uint32_t error_category = UINT32_C(0);
    uint32_t error_cause = UINT32_C(0);
    uint32_t error_delivery = UINT32_C(0);
    int result = 1;

    if (diagnostic_marker == NULL || diagnostic_marker_length == UINT64_C(0) ||
        expected_category == NULL || strcmp(expected_category, "invalid_schema") != 0) {
        goto cleanup;
    }
    if (kmipkit_codec_limits_defaults(&codec_limits) != KMIPKIT_SUCCESS ||
        !load_default_limits(&limits) ||
        !create_fixture_definition(codec_limits, name,
            (uint64_t)(sizeof(name) - 1U), KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR,
            diagnostic_marker, diagnostic_marker_length,
            &identity, &definition)) {
        goto cleanup;
    }
    definitions[0] = definition;
    if (!create_registry(definitions, UINT64_C(1), &limits, &registry) ||
        !create_fixture_payload_with_discriminator(codec_limits, INT64_C(42), UINT32_C(0),
            false, diagnostic_marker, diagnostic_marker_length, &payload)) {
        goto cleanup;
    }

    status = kmipkit_client_extension_registry_validate(
        registry, identity, payload, codec_limits, &registered);
    if (status != KMIPKIT_ERROR_INVALID_SCHEMA || registered != NULL) {
        goto cleanup;
    }
    if (kmipkit_last_error_get(&error_status, &error_category, &error_cause,
            &error_delivery) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    if (error_status != KMIPKIT_ERROR_INVALID_SCHEMA ||
        error_category != UINT32_C(1) || error_cause != UINT32_C(10) ||
        error_delivery != UINT32_C(0)) {
        goto cleanup;
    }
    /* The public C error result contains only numeric status metadata. */
    result = 0;

cleanup:
    kmipkit_ttlv_structure_release(payload);
    kmipkit_registered_extension_value_release(registered);
    kmipkit_client_extension_registry_release(registry);
    kmipkit_extension_definition_release(definition);
    kmipkit_extension_identity_release(identity);
    kmipkit_codec_limits_release(codec_limits);
    return result;
}

static bool test_explicit_outbound_criticality(void)
{
    static const uint8_t name[] = "alpha";
    static const uint8_t discriminator[] = "alpha-v1";
    kmipkit_codec_limits_t *codec_limits = NULL;
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_extension_definition_t *definition = NULL;
    kmipkit_extension_definition_t *definitions[1];
    kmipkit_client_extension_registry_t *registry = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_registered_extension_value_t *registered = NULL;
    kmipkit_client_request_message_extension_t *extension = NULL;
    kmipkit_extension_registry_limits_v1_t limits;

    REQUIRE_STATUS(kmipkit_codec_limits_defaults(&codec_limits), KMIPKIT_SUCCESS);
    REQUIRE(load_default_limits(&limits));
    REQUIRE(create_fixture_definition(codec_limits, name,
        (uint64_t)(sizeof(name) - 1U), KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR,
        discriminator, (uint64_t)(sizeof(discriminator) - 1U),
        &identity, &definition));
    definitions[0] = definition;
    REQUIRE(create_registry(definitions, 1U, &limits, &registry));
    REQUIRE(create_fixture_payload(codec_limits, 42, UINT32_MAX, false, &payload));

    REQUIRE_STATUS(kmipkit_client_extension_registry_validate(registry, identity,
        payload, codec_limits, &registered), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_request_message_extension_create(
        registered, 0U, &extension), KMIPKIT_SUCCESS);
    registered = NULL; /* Ownership transfers to request-use creation. */
    REQUIRE(extension != NULL);
    kmipkit_client_request_message_extension_release(extension);
    extension = NULL;

    REQUIRE_STATUS(kmipkit_client_extension_registry_validate(registry, identity,
        payload, codec_limits, &registered), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_request_message_extension_create(
        registered, 1U, &extension), KMIPKIT_SUCCESS);
    registered = NULL;
    REQUIRE(extension != NULL);
    kmipkit_client_request_message_extension_release(extension);
    extension = NULL;

    REQUIRE_STATUS(kmipkit_client_extension_registry_validate(registry, identity,
        payload, codec_limits, &registered), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_request_message_extension_create(
        registered, 2U, &extension), KMIPKIT_ERROR_INVALID_INPUT);
    registered = NULL; /* The consumed input is not reused after failure. */
    REQUIRE(extension == NULL);

    kmipkit_client_request_message_extension_release(extension);
    kmipkit_registered_extension_value_release(registered);
    kmipkit_ttlv_structure_release(payload);
    kmipkit_client_extension_registry_release(registry);
    kmipkit_extension_definition_release(definition);
    kmipkit_extension_identity_release(identity);
    kmipkit_codec_limits_release(codec_limits);
    return true;
}

static bool ttlv_value_matches_text(kmipkit_ttlv_value_t *value,
                                    const uint8_t *expected,
                                    uint64_t expected_length)
{
    kmipkit_ttlv_value_view_t *view = NULL;
    uint8_t item_type = 0U;
    uint64_t actual_length = 0U;
    bool matches = true;
    uint8_t *actual = NULL;

    if (kmipkit_ttlv_value_view(value, &view) != KMIPKIT_SUCCESS ||
        kmipkit_ttlv_value_view_type(view, &item_type) != KMIPKIT_SUCCESS ||
        item_type != KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING ||
        kmipkit_ttlv_value_view_byte_length(view, &actual_length) != KMIPKIT_SUCCESS ||
        actual_length != expected_length) {
        matches = false;
        goto cleanup;
    }

    if (expected_length > (uint64_t)SIZE_MAX) {
        matches = false;
        goto cleanup;
    }
    if (expected_length != 0U) {
        actual = (uint8_t *)malloc((size_t)expected_length);
        if (actual == NULL) {
            matches = false;
            goto cleanup;
        }
    }
    if (kmipkit_ttlv_value_view_copy_bytes(view, actual, expected_length) != KMIPKIT_SUCCESS ||
        (expected_length != 0U && memcmp(actual, expected, (size_t)expected_length) != 0)) {
        matches = false;
    }

cleanup:
    free(actual);
    kmipkit_ttlv_value_view_release(view);
    return matches;
}

static bool identity_name_matches(kmipkit_extension_identity_t *identity,
                                  const uint8_t *expected,
                                  uint64_t expected_length)
{
    kmipkit_ttlv_value_t *name = NULL;
    const int32_t status = kmipkit_extension_identity_name(identity, &name);
    const bool matches = status == KMIPKIT_SUCCESS && name != NULL &&
        ttlv_value_matches_text(name, expected, expected_length);
    kmipkit_ttlv_value_release(name);
    return matches;
}

static bool test_null_closed_and_wrong_kind_handles_are_rejected(void)
{
    static const uint8_t vendor[] = "example.vendor";
    static const uint8_t name[] = "release-check";
    static const uint8_t version[] = "1";
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_ttlv_value_t *identity_name = NULL;

    REQUIRE_STATUS(kmipkit_extension_identity_create(vendor,
        (uint64_t)(sizeof(vendor) - 1U), name,
        (uint64_t)(sizeof(name) - 1U), version,
        (uint64_t)(sizeof(version) - 1U), &identity), KMIPKIT_SUCCESS);

    kmipkit_extension_identity_release(NULL);
    kmipkit_client_extension_registry_release(
        (kmipkit_client_extension_registry_t *)identity);
    REQUIRE_STATUS(kmipkit_extension_identity_name(identity, &identity_name),
        KMIPKIT_SUCCESS);
    REQUIRE(ttlv_value_matches_text(identity_name, name,
        (uint64_t)(sizeof(name) - 1U)));

    kmipkit_ttlv_value_release(identity_name);
    kmipkit_extension_identity_release(identity);
    /* A caller represents closure with NULL; never pass the freed pointer. */
    identity = NULL;
    identity_name = NULL;
    REQUIRE_STATUS(kmipkit_extension_identity_name(identity, &identity_name),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(identity_name == NULL);
    return true;
}

static bool test_identity_fields_and_batch_extension_order(void)
{
    static const uint8_t alpha_name[] = "alpha";
    static const uint8_t beta_name[] = "beta";
    static const uint8_t vendor[] = "example.vendor";
    static const uint8_t version[] = "1";
    static const uint8_t alpha_discriminator[] = "alpha-v1";
    static const uint8_t beta_discriminator[] = "beta-v1";
    kmipkit_codec_limits_t *codec_limits = NULL;
    kmipkit_extension_identity_t *alpha_identity = NULL;
    kmipkit_extension_identity_t *beta_identity = NULL;
    kmipkit_extension_identity_t *first_identity = NULL;
    kmipkit_extension_identity_t *second_identity = NULL;
    kmipkit_extension_identity_t *missing_identity = NULL;
    kmipkit_extension_definition_t *alpha_definition = NULL;
    kmipkit_extension_definition_t *beta_definition = NULL;
    kmipkit_extension_definition_t *definitions[2];
    kmipkit_client_extension_registry_t *registry = NULL;
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_ttlv_structure_t *alpha_payload = NULL;
    kmipkit_ttlv_structure_t *beta_payload = NULL;
    kmipkit_registered_extension_value_t *registered = NULL;
    kmipkit_client_request_message_extension_t *extension = NULL;
    kmipkit_client_batch_item_t *batch_item = NULL;
    kmipkit_client_batch_item_t *updated_batch_item = NULL;
    kmipkit_client_batch_item_t *readback_item = NULL;
    kmipkit_extension_identity_t *readback_first_identity = NULL;
    kmipkit_extension_identity_t *readback_second_identity = NULL;
    kmipkit_ttlv_value_t *field_value = NULL;
    kmipkit_extension_registry_limits_v1_t limits;
    uint64_t extension_count = 0U;
    uint8_t criticality = UINT8_C(0xFF);
    int32_t status;
    const char *failure_reason = "create codec limits and definitions";
    bool succeeded = false;

    if (kmipkit_codec_limits_defaults(&codec_limits) != KMIPKIT_SUCCESS ||
        !load_default_limits(&limits) ||
        !create_fixture_definition(codec_limits, alpha_name,
            (uint64_t)(sizeof(alpha_name) - 1U), KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR,
            alpha_discriminator, (uint64_t)(sizeof(alpha_discriminator) - 1U),
            &alpha_identity, &alpha_definition) ||
        !create_fixture_definition(codec_limits, beta_name,
            (uint64_t)(sizeof(beta_name) - 1U), KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR,
            beta_discriminator, (uint64_t)(sizeof(beta_discriminator) - 1U),
            &beta_identity, &beta_definition)) {
        goto cleanup;
    }

    failure_reason = "read the three identity fields";
    if (kmipkit_extension_identity_vendor_identifier(alpha_identity, &field_value) != KMIPKIT_SUCCESS ||
        !ttlv_value_matches_text(field_value, vendor, (uint64_t)(sizeof(vendor) - 1U))) {
        goto cleanup;
    }
    kmipkit_ttlv_value_release(field_value);
    field_value = NULL;
    if (kmipkit_extension_identity_name(alpha_identity, &field_value) != KMIPKIT_SUCCESS ||
        !ttlv_value_matches_text(field_value, alpha_name,
            (uint64_t)(sizeof(alpha_name) - 1U))) {
        goto cleanup;
    }
    kmipkit_ttlv_value_release(field_value);
    field_value = NULL;
    if (kmipkit_extension_identity_version(alpha_identity, &field_value) != KMIPKIT_SUCCESS ||
        !ttlv_value_matches_text(field_value, version,
            (uint64_t)(sizeof(version) - 1U))) {
        goto cleanup;
    }
    kmipkit_ttlv_value_release(field_value);
    field_value = NULL;

    failure_reason = "create registry and validate alpha extension";
    definitions[0] = alpha_definition;
    definitions[1] = beta_definition;
    if (!create_registry(definitions, UINT64_C(2), &limits, &registry) ||
        !create_fixture_payload_with_discriminator(codec_limits, 42, UINT32_MAX,
            false, alpha_discriminator,
            (uint64_t)(sizeof(alpha_discriminator) - 1U), &alpha_payload) ||
        kmipkit_client_extension_registry_validate(registry, alpha_identity,
            alpha_payload, codec_limits, &registered) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    status = kmipkit_client_request_message_extension_create(registered, UINT8_C(1),
        &extension);
    registered = NULL;
    if (status != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    failure_reason = "attach alpha extension";
    if (kmipkit_client_batch_item_discover_versions(&batch_item) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    status = kmipkit_client_batch_item_with_extension(batch_item, extension,
        &updated_batch_item);
    batch_item = NULL;
    extension = NULL;
    if (status != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    batch_item = updated_batch_item;
    updated_batch_item = NULL;

    failure_reason = "validate beta extension";
    if (!create_fixture_payload_with_discriminator(codec_limits, 43, UINT32_MAX,
            false, beta_discriminator,
            (uint64_t)(sizeof(beta_discriminator) - 1U), &beta_payload)) {
        goto cleanup;
    }
    if (kmipkit_client_extension_registry_validate(registry, beta_identity,
            beta_payload, codec_limits, &registered) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    status = kmipkit_client_request_message_extension_create(registered, UINT8_C(0),
        &extension);
    registered = NULL;
    if (status != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    failure_reason = "attach beta extension";
    updated_batch_item = NULL;
    status = kmipkit_client_batch_item_with_extension(batch_item, extension,
        &updated_batch_item);
    batch_item = NULL;
    extension = NULL;
    if (status != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    batch_item = updated_batch_item;
    updated_batch_item = NULL;

    failure_reason = "inspect extension order and first criticality";
    if (kmipkit_client_batch_item_extension_count(batch_item,
            &extension_count) != KMIPKIT_SUCCESS || extension_count != UINT64_C(2) ||
        kmipkit_client_batch_item_extension_identity_at(batch_item, UINT64_C(0),
            &first_identity) != KMIPKIT_SUCCESS || first_identity == NULL ||
        kmipkit_client_batch_item_extension_identity_at(batch_item, UINT64_C(1),
            &second_identity) != KMIPKIT_SUCCESS || second_identity == NULL ||
        !identity_name_matches(first_identity, alpha_name,
            (uint64_t)(sizeof(alpha_name) - 1U)) ||
        !identity_name_matches(second_identity, beta_name,
            (uint64_t)(sizeof(beta_name) - 1U)) ||
        kmipkit_client_batch_item_extension_criticality_indicator_at(batch_item,
            UINT64_C(0), &criticality) != KMIPKIT_SUCCESS || criticality != UINT8_C(1)) {
        goto cleanup;
    }
    criticality = UINT8_C(0xFF);
    failure_reason = "inspect second criticality";
    if (kmipkit_client_batch_item_extension_criticality_indicator_at(batch_item,
            UINT64_C(1), &criticality) != KMIPKIT_SUCCESS || criticality != UINT8_C(0)) {
        goto cleanup;
    }
    failure_reason = "handle a missing extension index";
    if (kmipkit_client_batch_item_extension_identity_at(batch_item,
            UINT64_C(2), &missing_identity) != KMIPKIT_SUCCESS ||
        missing_identity != NULL ||
        kmipkit_client_batch_item_extension_criticality_indicator_at(batch_item,
            UINT64_C(2), &criticality) != KMIPKIT_ERROR_INVALID_INPUT) {
        goto cleanup;
    }

    failure_reason = "read extension metadata through an owned batch item view";
    if (kmipkit_client_batch_create(&batch) != KMIPKIT_SUCCESS ||
        kmipkit_client_batch_add_item(batch, &batch_item) != KMIPKIT_SUCCESS ||
        batch_item != NULL ||
        kmipkit_client_batch_item_count(batch, &extension_count) != KMIPKIT_SUCCESS ||
        extension_count != UINT64_C(1) ||
        kmipkit_client_batch_item_at(batch, UINT64_C(0), &readback_item) != KMIPKIT_SUCCESS ||
        readback_item == NULL) {
        goto cleanup;
    }
    kmipkit_client_batch_release(batch);
    batch = NULL;
    if (kmipkit_client_batch_item_extension_count(readback_item,
            &extension_count) != KMIPKIT_SUCCESS || extension_count != UINT64_C(2) ||
        kmipkit_client_batch_item_extension_identity_at(readback_item, UINT64_C(0),
            &readback_first_identity) != KMIPKIT_SUCCESS || readback_first_identity == NULL ||
        kmipkit_client_batch_item_extension_identity_at(readback_item, UINT64_C(1),
            &readback_second_identity) != KMIPKIT_SUCCESS || readback_second_identity == NULL ||
        !identity_name_matches(readback_first_identity, alpha_name,
            (uint64_t)(sizeof(alpha_name) - 1U)) ||
        !identity_name_matches(readback_second_identity, beta_name,
            (uint64_t)(sizeof(beta_name) - 1U)) ||
        kmipkit_client_batch_item_extension_criticality_indicator_at(readback_item,
            UINT64_C(0), &criticality) != KMIPKIT_SUCCESS || criticality != UINT8_C(1) ||
        kmipkit_client_batch_item_extension_criticality_indicator_at(readback_item,
            UINT64_C(1), &criticality) != KMIPKIT_SUCCESS || criticality != UINT8_C(0)) {
        goto cleanup;
    }
    succeeded = true;

cleanup:
    if (!succeeded) {
        fprintf(stderr, "FAIL %s: %s\n", __func__, failure_reason);
    }
    kmipkit_ttlv_value_release(field_value);
    kmipkit_extension_identity_release(readback_first_identity);
    kmipkit_extension_identity_release(readback_second_identity);
    kmipkit_extension_identity_release(first_identity);
    kmipkit_extension_identity_release(second_identity);
    kmipkit_extension_identity_release(missing_identity);
    kmipkit_client_batch_item_release(updated_batch_item);
    kmipkit_client_batch_item_release(readback_item);
    kmipkit_client_batch_item_release(batch_item);
    kmipkit_client_batch_release(batch);
    kmipkit_client_request_message_extension_release(extension);
    kmipkit_registered_extension_value_release(registered);
    kmipkit_ttlv_structure_release(alpha_payload);
    kmipkit_ttlv_structure_release(beta_payload);
    kmipkit_client_extension_registry_release(registry);
    kmipkit_extension_definition_release(alpha_definition);
    kmipkit_extension_definition_release(beta_definition);
    kmipkit_extension_identity_release(alpha_identity);
    kmipkit_extension_identity_release(beta_identity);
    kmipkit_codec_limits_release(codec_limits);
    return succeeded;
}

static bool test_handle_release_and_null_output_on_error(void)
{
    static const uint8_t name[] = "alpha";
    static const uint8_t discriminator[] = "alpha-v1";
    kmipkit_codec_limits_t *codec_limits = NULL;
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_extension_definition_t *definition = NULL;
    kmipkit_extension_definition_t *definitions[1];
    kmipkit_client_extension_registry_t *registry = NULL;
    kmipkit_client_configuration_t *configuration = NULL;
    kmipkit_client_extension_registry_t *accessor = NULL;
    kmipkit_extension_definition_t *indexed_definition = NULL;
    kmipkit_extension_definition_t *matched_definition = NULL;
    kmipkit_extension_identity_t *observed_identity = NULL;
    kmipkit_extension_information_t *observed_information = NULL;
    kmipkit_extension_registry_limits_v1_t limits;
    uint64_t count = 0U;

    REQUIRE_STATUS(kmipkit_codec_limits_defaults(&codec_limits), KMIPKIT_SUCCESS);
    REQUIRE(load_default_limits(&limits));
    REQUIRE(create_fixture_definition(codec_limits, name,
        (uint64_t)(sizeof(name) - 1U), KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR,
        discriminator, (uint64_t)(sizeof(discriminator) - 1U),
        &identity, &definition));
    definitions[0] = definition;
    REQUIRE(create_registry(definitions, 1U, &limits, &registry));
    REQUIRE_STATUS(kmipkit_client_configuration_create(registry, &configuration),
        KMIPKIT_SUCCESS);
    registry = NULL;
    REQUIRE_STATUS(kmipkit_client_configuration_extension_registry(configuration,
        &accessor), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_count(accessor,
        &count), KMIPKIT_SUCCESS);
    REQUIRE(count == 1U);

    kmipkit_client_extension_registry_release(accessor);
    accessor = NULL;
    REQUIRE_STATUS(kmipkit_client_configuration_extension_registry(configuration,
        &accessor), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_count(accessor,
        &count), KMIPKIT_SUCCESS);
    REQUIRE(count == 1U);
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_at(accessor,
        UINT64_MAX, &indexed_definition), KMIPKIT_SUCCESS);
    REQUIRE(indexed_definition == NULL);
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_at(accessor,
        0U, &indexed_definition), KMIPKIT_SUCCESS);
    REQUIRE(indexed_definition != NULL);
    REQUIRE_STATUS(kmipkit_extension_definition_identity(indexed_definition,
        &observed_identity), KMIPKIT_SUCCESS);
    REQUIRE(identity_name_matches(observed_identity, name,
        (uint64_t)(sizeof(name) - 1U)));
    REQUIRE_STATUS(kmipkit_extension_definition_information(indexed_definition,
        &observed_information), KMIPKIT_SUCCESS);
    REQUIRE(observed_information == NULL);
    REQUIRE_STATUS(kmipkit_client_extension_registry_definition_for_identity(
        accessor, identity, &matched_definition), KMIPKIT_SUCCESS);
    REQUIRE(matched_definition != NULL);

    kmipkit_extension_definition_release(matched_definition);
    kmipkit_extension_definition_release(indexed_definition);
    kmipkit_extension_information_release(observed_information);
    kmipkit_extension_identity_release(observed_identity);
    kmipkit_client_extension_registry_release(accessor);
    kmipkit_client_configuration_release(configuration);
    kmipkit_client_extension_registry_release(registry);
    kmipkit_extension_definition_release(definition);
    kmipkit_extension_identity_release(identity);
    kmipkit_codec_limits_release(codec_limits);
    return true;
}

static bool value_view_has_type(kmipkit_ttlv_value_view_t *view,
                                kmipkit_ttlv_item_type_t expected)
{
    uint8_t observed = 0U;
    return kmipkit_ttlv_value_view_type(view, &observed) == KMIPKIT_SUCCESS &&
        observed == expected;
}

static bool test_ttlv_scalar_views_and_limits(void)
{
    static const uint8_t big_integer_bytes[] = {0x01U, 0x02U, 0x03U};
    static const uint8_t text_bytes[] = {'K', 'M', 'I', 'P'};
    static const uint8_t byte_string_bytes[] = {0U, 0x7FU, 0xFFU};
    kmipkit_codec_limits_t *limits = NULL;
    kmipkit_codec_limits_t *invalid_limits = NULL;
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_ttlv_value_view_t *view = NULL;
    kmipkit_ttlv_structure_t *structure = NULL;
    kmipkit_ttlv_structure_t *updated_structure = NULL;
    kmipkit_ttlv_structure_view_t *structure_view = NULL;
    kmipkit_ttlv_item_t *item = NULL;
    kmipkit_ttlv_item_view_t *item_view = NULL;
    kmipkit_ttlv_value_view_t *item_value_view = NULL;
    kmipkit_tag_t *item_tag = NULL;
    uint64_t observed = 0U;
    uint64_t item_count = UINT64_MAX;
    uint8_t item_type = 0U;
    uint8_t byte = 0U;
    int32_t integer = 0;
    uint32_t interval = 0U;
    uint32_t enumeration = 0U;
    uint8_t boolean = 0U;
    int64_t date_time = 0;
    uint32_t observed_raw_tag = 0U;

    REQUIRE_STATUS(kmipkit_codec_limits_create(4096U, 32U, 256U, &limits),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_codec_limits_max_message_bytes(limits, &observed),
        KMIPKIT_SUCCESS);
    REQUIRE(observed == UINT64_C(4096));
    REQUIRE_STATUS(kmipkit_codec_limits_max_structure_depth(limits, &observed),
        KMIPKIT_SUCCESS);
    REQUIRE(observed == UINT64_C(32));
    REQUIRE_STATUS(kmipkit_codec_limits_max_elements(limits, &observed),
        KMIPKIT_SUCCESS);
    REQUIRE(observed == UINT64_C(256));
    REQUIRE_STATUS(kmipkit_codec_limits_create(4096U, 65U, 256U, &invalid_limits),
        KMIPKIT_ERROR_RESOURCE_LIMIT);
    REQUIRE(invalid_limits == NULL);

    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(KMIPKIT_PAYLOAD_TAG_VALUE, &raw_tag),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_value(raw_tag, &observed_raw_tag), KMIPKIT_SUCCESS);
    REQUIRE(observed_raw_tag == KMIPKIT_PAYLOAD_TAG_VALUE);
    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_tag_value(tag, &observed_raw_tag), KMIPKIT_SUCCESS);
    REQUIRE(observed_raw_tag == KMIPKIT_PAYLOAD_TAG_VALUE);
    kmipkit_tag_release(tag);
    tag = NULL;
    kmipkit_raw_tag_release(raw_tag);
    raw_tag = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x01000000), &raw_tag),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(raw_tag == NULL);

    REQUIRE_STATUS(kmipkit_ttlv_value_integer(-17, &value), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view(value, &view), KMIPKIT_SUCCESS);
    REQUIRE(value_view_has_type(view, KMIPKIT_TTLV_ITEM_TYPE_INTEGER));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_type(view, &item_type), KMIPKIT_SUCCESS);
    REQUIRE(item_type == KMIPKIT_TTLV_ITEM_TYPE_INTEGER);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_integer(view, &integer), KMIPKIT_SUCCESS);
    REQUIRE(integer == -17);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_structure(view, &structure_view),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(structure_view == NULL);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_long_integer(view, &date_time),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_enumeration(view, &enumeration),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_date_time(view, &date_time),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_interval(view, &interval),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_date_time_extended(view, &date_time),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_byte_length(view, &observed),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_byte_at(view, 0U, &byte),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_boolean(view, &boolean),
        KMIPKIT_ERROR_INVALID_INPUT);
    kmipkit_ttlv_value_view_release(view);
    view = NULL;
    kmipkit_ttlv_value_release(value);
    value = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_long_integer(INT64_C(-9000000001), &value),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view(value, &view), KMIPKIT_SUCCESS);
    REQUIRE(value_view_has_type(view, KMIPKIT_TTLV_ITEM_TYPE_LONG_INTEGER));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_long_integer(view, &date_time), KMIPKIT_SUCCESS);
    REQUIRE(date_time == INT64_C(-9000000001));
    kmipkit_ttlv_value_view_release(view);
    view = NULL;
    kmipkit_ttlv_value_release(value);
    value = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_enumeration(UINT32_C(314159), &value),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view(value, &view), KMIPKIT_SUCCESS);
    REQUIRE(value_view_has_type(view, KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_enumeration(view, &enumeration), KMIPKIT_SUCCESS);
    REQUIRE(enumeration == UINT32_C(314159));
    kmipkit_ttlv_value_view_release(view);
    view = NULL;
    kmipkit_ttlv_value_release(value);
    value = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_boolean(2U, &value), KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(value == NULL);
    REQUIRE_STATUS(kmipkit_ttlv_value_boolean(1U, &value), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view(value, &view), KMIPKIT_SUCCESS);
    REQUIRE(value_view_has_type(view, KMIPKIT_TTLV_ITEM_TYPE_BOOLEAN));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_boolean(view, &boolean), KMIPKIT_SUCCESS);
    REQUIRE(boolean == 1U);
    kmipkit_ttlv_value_view_release(view);
    view = NULL;
    kmipkit_ttlv_value_release(value);
    value = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_big_integer(limits, big_integer_bytes,
        (uint64_t)sizeof(big_integer_bytes), &value), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view(value, &view), KMIPKIT_SUCCESS);
    REQUIRE(value_view_has_type(view, KMIPKIT_TTLV_ITEM_TYPE_BIG_INTEGER));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_byte_length(view, &observed), KMIPKIT_SUCCESS);
    REQUIRE(observed == (uint64_t)sizeof(big_integer_bytes));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_byte_at(view, 2U, &byte), KMIPKIT_SUCCESS);
    REQUIRE(byte == big_integer_bytes[2]);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_byte_at(view, 3U, &byte),
        KMIPKIT_ERROR_INVALID_INPUT);
    kmipkit_ttlv_value_view_release(view);
    view = NULL;
    kmipkit_ttlv_value_release(value);
    value = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_text_string(limits, text_bytes,
        (uint64_t)sizeof(text_bytes), &value), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view(value, &view), KMIPKIT_SUCCESS);
    REQUIRE(value_view_has_type(view, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_byte_length(view, &observed), KMIPKIT_SUCCESS);
    REQUIRE(observed == (uint64_t)sizeof(text_bytes));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_byte_at(view, 0U, &byte), KMIPKIT_SUCCESS);
    REQUIRE(byte == (uint8_t)'K');
    kmipkit_ttlv_value_view_release(view);
    view = NULL;
    kmipkit_ttlv_value_release(value);
    value = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_byte_string(limits, byte_string_bytes,
        (uint64_t)sizeof(byte_string_bytes), &value), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view(value, &view), KMIPKIT_SUCCESS);
    REQUIRE(value_view_has_type(view, KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_byte_length(view, &observed), KMIPKIT_SUCCESS);
    REQUIRE(observed == (uint64_t)sizeof(byte_string_bytes));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_byte_at(view, 1U, &byte), KMIPKIT_SUCCESS);
    REQUIRE(byte == byte_string_bytes[1]);
    kmipkit_ttlv_value_view_release(view);
    view = NULL;
    kmipkit_ttlv_value_release(value);
    value = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_date_time(INT64_C(1700000000), &value),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view(value, &view), KMIPKIT_SUCCESS);
    REQUIRE(value_view_has_type(view, KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_date_time(view, &date_time), KMIPKIT_SUCCESS);
    REQUIRE(date_time == INT64_C(1700000000));
    kmipkit_ttlv_value_view_release(view);
    view = NULL;
    kmipkit_ttlv_value_release(value);
    value = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_interval(42U, &value), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view(value, &view), KMIPKIT_SUCCESS);
    REQUIRE(value_view_has_type(view, KMIPKIT_TTLV_ITEM_TYPE_INTERVAL));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_interval(view, &interval), KMIPKIT_SUCCESS);
    REQUIRE(interval == 42U);
    kmipkit_ttlv_value_view_release(view);
    view = NULL;
    kmipkit_ttlv_value_release(value);
    value = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_date_time_extended(INT64_C(1700000012), &value),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view(value, &view), KMIPKIT_SUCCESS);
    REQUIRE(value_view_has_type(view, KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME_EXTENDED));
    REQUIRE_STATUS(kmipkit_ttlv_value_view_date_time_extended(view, &date_time),
        KMIPKIT_SUCCESS);
    REQUIRE(date_time == INT64_C(1700000012));
    kmipkit_ttlv_value_view_release(view);
    view = NULL;
    kmipkit_ttlv_value_release(value);
    value = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(KMIPKIT_PAYLOAD_TAG_VALUE, &raw_tag),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_integer(11, &value), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_item_create(tag, value, limits, &item), KMIPKIT_SUCCESS);
    value = NULL; /* Item construction consumes the value handle. */
    REQUIRE_STATUS(kmipkit_ttlv_structure_create(&structure), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_structure_with_item(structure, item, limits,
        &updated_structure), KMIPKIT_SUCCESS);
    structure = NULL; /* Structure construction consumes both input handles. */
    item = NULL;
    structure = updated_structure;
    updated_structure = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_structure_view(structure, &structure_view),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_structure_view_item_count(structure_view, &item_count),
        KMIPKIT_SUCCESS);
    REQUIRE(item_count == 1U);
    REQUIRE_STATUS(kmipkit_ttlv_structure_view_item_at(structure_view, 0U, &item_view),
        KMIPKIT_SUCCESS);
    REQUIRE(item_view != NULL);
    REQUIRE_STATUS(kmipkit_ttlv_item_view_tag(item_view, &item_tag), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_tag_value(item_tag, &observed_raw_tag), KMIPKIT_SUCCESS);
    REQUIRE(observed_raw_tag == KMIPKIT_PAYLOAD_TAG_VALUE);
    REQUIRE_STATUS(kmipkit_ttlv_item_view_type(item_view, &item_type), KMIPKIT_SUCCESS);
    REQUIRE(item_type == KMIPKIT_TTLV_ITEM_TYPE_INTEGER);
    REQUIRE_STATUS(kmipkit_ttlv_item_view_value(item_view, &item_value_view),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_view_integer(item_value_view, &integer),
        KMIPKIT_SUCCESS);
    REQUIRE(integer == 11);
    kmipkit_ttlv_item_view_release(item_view);
    item_view = NULL;
    kmipkit_ttlv_value_view_release(item_value_view);
    item_value_view = NULL;
    item_count = UINT64_MAX;
    REQUIRE_STATUS(kmipkit_ttlv_structure_view_item_at(structure_view, 1U, &item_view),
        KMIPKIT_ERROR_INVALID_INPUT);
    REQUIRE(item_view == NULL);

    kmipkit_tag_release(item_tag);
    kmipkit_ttlv_item_view_release(item_view);
    kmipkit_ttlv_value_view_release(item_value_view);
    kmipkit_ttlv_structure_view_release(structure_view);
    kmipkit_ttlv_value_view_release(view);
    kmipkit_ttlv_value_release(value);
    kmipkit_ttlv_item_release(item);
    kmipkit_ttlv_structure_release(updated_structure);
    kmipkit_ttlv_structure_release(structure);
    kmipkit_tag_release(tag);
    kmipkit_raw_tag_release(raw_tag);
    kmipkit_codec_limits_release(invalid_limits);
    kmipkit_codec_limits_release(limits);
    return true;
}

static bool test_schema_path_and_order_builders(void)
{
    kmipkit_ttlv_path_t *path = NULL;
    kmipkit_ttlv_path_t *child_path = NULL;
    kmipkit_extension_schema_t *bytes_schema = NULL;
    kmipkit_extension_schema_t *updated_schema = NULL;
    kmipkit_extension_schema_t *integer_schema = NULL;
    kmipkit_extension_schema_t *masked_integer_schema = NULL;
    kmipkit_extension_schema_t *required_mask_schema = NULL;
    kmipkit_extension_schema_t *unsigned_schema = NULL;
    kmipkit_extension_schema_t *masked_schema = NULL;
    kmipkit_extension_schema_t *enum_schema = NULL;
    kmipkit_extension_schema_t *repeated_schema = NULL;
    kmipkit_extension_schema_t *scalar_schema = NULL;
    kmipkit_extension_schema_t *invalid_schema = NULL;
    kmipkit_extension_child_rule_t *optional_rule = NULL;
    kmipkit_extension_child_rule_t *required_rule = NULL;
    kmipkit_extension_child_rule_t *mask_rule = NULL;
    kmipkit_extension_child_rule_t *repeated_rule = NULL;
    kmipkit_extension_child_rule_t *children[4];
    kmipkit_extension_order_constraint_t *constraint = NULL;
    kmipkit_extension_schema_t *structure_schema = NULL;
    static const uint32_t scalar_types[] = {
        KMIPKIT_TTLV_ITEM_TYPE_INTEGER,
        KMIPKIT_TTLV_ITEM_TYPE_LONG_INTEGER,
        KMIPKIT_TTLV_ITEM_TYPE_BIG_INTEGER,
        KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION,
        KMIPKIT_TTLV_ITEM_TYPE_BOOLEAN,
        KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING,
        KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING,
        KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME,
        KMIPKIT_TTLV_ITEM_TYPE_INTERVAL,
        KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME_EXTENDED
    };
    size_t index;

    for (index = 0U; index < sizeof(scalar_types) / sizeof(scalar_types[0]); ++index) {
        REQUIRE_STATUS(kmipkit_extension_schema_scalar(scalar_types[index],
            &scalar_schema), KMIPKIT_SUCCESS);
        kmipkit_extension_schema_release(scalar_schema);
        scalar_schema = NULL;
    }
    REQUIRE_STATUS(kmipkit_extension_schema_scalar(KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE,
        &invalid_schema), KMIPKIT_ERROR_INVALID_SCHEMA);
    REQUIRE(invalid_schema == NULL);
    REQUIRE_STATUS(kmipkit_extension_schema_scalar(0U, &invalid_schema),
        KMIPKIT_ERROR_INVALID_SCHEMA);
    REQUIRE(invalid_schema == NULL);

    REQUIRE_STATUS(kmipkit_ttlv_path_create(KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR, &path),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_path_with_child_tag(path, KMIPKIT_PAYLOAD_TAG_VALUE,
        &child_path), KMIPKIT_SUCCESS);
    path = NULL; /* Appending a path tag consumes the original path handle. */
    REQUIRE(child_path != NULL);

    REQUIRE_STATUS(kmipkit_extension_schema_scalar(KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING,
        &bytes_schema), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_extension_schema_minimum_length(bytes_schema, 2U,
        &updated_schema), KMIPKIT_SUCCESS);
    bytes_schema = NULL; /* Schema transforms consume the source schema. */
    bytes_schema = updated_schema;
    updated_schema = NULL;
    REQUIRE_STATUS(kmipkit_extension_schema_maximum_length(bytes_schema, 16U,
        &updated_schema), KMIPKIT_SUCCESS);
    bytes_schema = NULL;
    bytes_schema = updated_schema;
    updated_schema = NULL;
    REQUIRE_STATUS(kmipkit_extension_schema_scalar(KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING,
        &invalid_schema), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_extension_schema_minimum_length(invalid_schema, 4U,
        &updated_schema), KMIPKIT_SUCCESS);
    invalid_schema = NULL; /* Schema transforms consume their input handle. */
    invalid_schema = updated_schema;
    updated_schema = NULL;
    REQUIRE_STATUS(kmipkit_extension_schema_maximum_length(invalid_schema, 2U,
        &updated_schema), KMIPKIT_ERROR_INVALID_SCHEMA);
    invalid_schema = NULL; /* Failed transforms also consume their input handle. */
    REQUIRE(updated_schema == NULL);
    REQUIRE_STATUS(kmipkit_extension_child_rule_optional(KMIPKIT_PAYLOAD_TAG_VALUE,
        bytes_schema, &optional_rule), KMIPKIT_SUCCESS);

    REQUIRE_STATUS(kmipkit_extension_schema_scalar(KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION,
        &integer_schema), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_extension_schema_unsigned_numeric_range(integer_schema,
        1U, 100U, &unsigned_schema), KMIPKIT_SUCCESS);
    integer_schema = NULL;
    REQUIRE_STATUS(kmipkit_extension_schema_allowed_enumeration(unsigned_schema,
        UINT32_C(7), &enum_schema), KMIPKIT_SUCCESS);
    unsigned_schema = NULL; /* Enumeration constraints consume their source schema. */
    REQUIRE_STATUS(kmipkit_extension_child_rule_required(
        KMIPKIT_PAYLOAD_TAG_ORDER_MARKER, enum_schema, &required_rule),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_extension_schema_scalar(KMIPKIT_TTLV_ITEM_TYPE_INTEGER,
        &integer_schema), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_extension_schema_allowed_bit_mask(integer_schema,
        UINT32_C(0x03), &masked_integer_schema), KMIPKIT_SUCCESS);
    integer_schema = NULL;
    REQUIRE_STATUS(kmipkit_extension_schema_required_bit_mask(masked_integer_schema,
        UINT32_C(0x01), &required_mask_schema), KMIPKIT_SUCCESS);
    masked_integer_schema = NULL;
    REQUIRE_STATUS(kmipkit_extension_child_rule_required(UINT32_C(0x420007),
        required_mask_schema, &mask_rule), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_extension_schema_scalar(KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING,
        &repeated_schema), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_extension_child_rule_repeated(UINT32_C(0x420008),
        repeated_schema, &repeated_rule), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_extension_order_constraint_create(
        KMIPKIT_PAYLOAD_TAG_VALUE, KMIPKIT_PAYLOAD_TAG_ORDER_MARKER, &constraint),
        KMIPKIT_SUCCESS);
    children[0] = optional_rule;
    children[1] = required_rule;
    children[2] = mask_rule;
    children[3] = repeated_rule;
    REQUIRE_STATUS(kmipkit_extension_schema_structure(children, 4U, &constraint, 1U,
        1U, &structure_schema), KMIPKIT_SUCCESS);
    REQUIRE(structure_schema != NULL);

    kmipkit_extension_schema_release(structure_schema);
    kmipkit_extension_order_constraint_release(constraint);
    kmipkit_extension_child_rule_release(repeated_rule);
    kmipkit_extension_child_rule_release(mask_rule);
    kmipkit_extension_child_rule_release(required_rule);
    kmipkit_extension_child_rule_release(optional_rule);
    kmipkit_extension_schema_release(required_mask_schema);
    kmipkit_extension_schema_release(masked_integer_schema);
    kmipkit_extension_schema_release(enum_schema);
    kmipkit_extension_schema_release(repeated_schema);
    kmipkit_extension_schema_release(scalar_schema);
    kmipkit_extension_schema_release(invalid_schema);
    kmipkit_extension_schema_release(masked_schema);
    kmipkit_extension_schema_release(unsigned_schema);
    kmipkit_extension_schema_release(integer_schema);
    kmipkit_extension_schema_release(updated_schema);
    kmipkit_extension_schema_release(bytes_schema);
    kmipkit_ttlv_path_release(child_path);
    kmipkit_ttlv_path_release(path);
    return true;
}

static bool test_extension_information_and_definition_accessors(void)
{
    static const uint8_t info_name[] = "extension-information";
    static const uint8_t description[] = "vendor metadata";
    static const uint8_t name[] = "alpha";
    static const uint8_t discriminator[] = "alpha-v1";
    kmipkit_codec_limits_t *codec_limits = NULL;
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_extension_identity_t *observed_identity = NULL;
    kmipkit_extension_definition_t *definition = NULL;
    kmipkit_extension_definition_t *updated_definition = NULL;
    kmipkit_extension_information_t *information = NULL;
    kmipkit_extension_information_t *updated_information = NULL;
    kmipkit_extension_information_t *observed_information = NULL;
    kmipkit_ttlv_structure_t *information_ttlv = NULL;
    kmipkit_ttlv_structure_view_t *information_view = NULL;
    uint64_t item_count = 0U;
    bool succeeded = false;

    if (kmipkit_codec_limits_defaults(&codec_limits) != KMIPKIT_SUCCESS ||
        !create_fixture_definition(codec_limits, name, sizeof(name) - 1U,
            KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR, discriminator,
            sizeof(discriminator) - 1U, &identity, &definition) ||
        kmipkit_extension_information_create(info_name, sizeof(info_name) - 1U,
            &information) != KMIPKIT_SUCCESS ||
        kmipkit_extension_information_tag(information, KMIPKIT_EXTENSION_TAG,
            &updated_information) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    information = updated_information;
    updated_information = NULL;
    if (kmipkit_extension_information_type(information,
            KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &updated_information) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    information = updated_information;
    updated_information = NULL;
    if (kmipkit_extension_information_enumeration(information, UINT32_C(7),
            &updated_information) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    information = updated_information;
    updated_information = NULL;
    if (kmipkit_extension_information_attribute(information, 1U,
            &updated_information) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    information = updated_information;
    updated_information = NULL;
    if (kmipkit_extension_information_parent_structure_tag(information,
            KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR, &updated_information) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    information = updated_information;
    updated_information = NULL;
    if (kmipkit_extension_information_description(information, description,
            sizeof(description) - 1U, &updated_information) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    information = updated_information;
    updated_information = NULL;
    if (kmipkit_extension_information_to_ttlv(information, &information_ttlv) !=
            KMIPKIT_SUCCESS ||
        kmipkit_ttlv_structure_view(information_ttlv, &information_view) !=
            KMIPKIT_SUCCESS ||
        kmipkit_ttlv_structure_view_item_count(information_view, &item_count) !=
            KMIPKIT_SUCCESS || item_count < UINT64_C(6)) {
        goto cleanup;
    }
    if (kmipkit_extension_definition_with_information(definition, information,
            &updated_definition) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }
    definition = NULL;
    if (kmipkit_extension_definition_identity(updated_definition,
            &observed_identity) != KMIPKIT_SUCCESS ||
        kmipkit_extension_definition_information(updated_definition,
            &observed_information) != KMIPKIT_SUCCESS || observed_information == NULL) {
        goto cleanup;
    }
    succeeded = true;

cleanup:
    if (!succeeded) {
        fprintf(stderr, "FAIL %s: extension information round-trip failed\n", __func__);
    }
    kmipkit_ttlv_structure_view_release(information_view);
    kmipkit_ttlv_structure_release(information_ttlv);
    kmipkit_extension_information_release(observed_information);
    kmipkit_extension_information_release(updated_information);
    kmipkit_extension_information_release(information);
    kmipkit_extension_definition_release(updated_definition);
    kmipkit_extension_definition_release(definition);
    kmipkit_extension_identity_release(observed_identity);
    kmipkit_extension_identity_release(identity);
    kmipkit_codec_limits_release(codec_limits);
    return succeeded;
}

static bool test_definition_validation_and_ttlv_identity_readback(void)
{
    static const uint8_t name[] = "alpha";
    static const uint8_t discriminator[] = "alpha-v1";
    static const uint8_t extra_bytes[] = {0x01U, 0x02U};
    static const uint8_t expected_extra_types[] = {
        KMIPKIT_TTLV_ITEM_TYPE_INTEGER,
        KMIPKIT_TTLV_ITEM_TYPE_BIG_INTEGER,
        KMIPKIT_TTLV_ITEM_TYPE_BOOLEAN,
        KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING,
        KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME,
        KMIPKIT_TTLV_ITEM_TYPE_INTERVAL,
        KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME_EXTENDED
    };
    kmipkit_codec_limits_t *codec_limits = NULL;
    kmipkit_extension_identity_t *identity = NULL;
    kmipkit_extension_identity_t *validated_identity = NULL;
    kmipkit_extension_definition_t *definition = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_ttlv_structure_t *nested = NULL;
    kmipkit_ttlv_structure_t *updated = NULL;
    kmipkit_ttlv_structure_view_t *generic_value = NULL;
    kmipkit_validated_extension_value_t *validated = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_ttlv_value_t *nested_value = NULL;
    kmipkit_ttlv_value_view_t *value_view = NULL;
    kmipkit_ttlv_item_view_t *item_view = NULL;
    kmipkit_ttlv_path_t *path = NULL;
    kmipkit_ttlv_path_t *updated_path = NULL;
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    kmipkit_ttlv_item_t *item = NULL;
    uint64_t generic_item_count = 0U;
    uint64_t index;
    int32_t call_status;
    int64_t observed = 0;
    uint8_t observed_type = 0U;
    bool succeeded = false;

    REQUIRE_STATUS_CLEANUP(kmipkit_codec_limits_defaults(&codec_limits), KMIPKIT_SUCCESS);
    REQUIRE_CLEANUP(create_fixture_definition(codec_limits, name, sizeof(name) - 1U,
        KMIPKIT_PAYLOAD_TAG_DISCRIMINATOR, discriminator,
        sizeof(discriminator) - 1U, &identity, &definition));
    REQUIRE_CLEANUP(create_fixture_payload_with_discriminator(codec_limits, 42,
        UINT32_C(314159), false, discriminator, sizeof(discriminator) - 1U, &payload));

    /*
     * These calls receive live, uniquely owned handles and valid tag constants.
     * Their INVALID_INPUT returns are therefore pre-transfer validation failures;
     * later fallible work reports model or resource-limit errors after transfer.
     * Preserve owners on that early status so the shared cleanup remains safe.
     */
    /* Add a nested, unknown structure to exercise recursive generic path access. */
    REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_structure_create(&nested), KMIPKIT_SUCCESS);
    REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_raw_tag_create(UINT32_C(0x420008), &raw_tag),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag), KMIPKIT_SUCCESS);
    REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_value_long_integer(73, &value), KMIPKIT_SUCCESS);
    call_status = kmipkit_ttlv_item_create(tag, value, codec_limits, &item);
    if (call_status != KMIPKIT_ERROR_INVALID_INPUT) {
        value = NULL; /* Valid inputs are consumed before later validation. */
    }
    REQUIRE_STATUS_CLEANUP(call_status, KMIPKIT_SUCCESS);
    call_status = kmipkit_ttlv_structure_with_item(nested, item, codec_limits,
        &updated);
    if (call_status != KMIPKIT_ERROR_INVALID_INPUT) {
        nested = NULL; /* Valid inputs are consumed before later validation. */
        item = NULL;
    }
    REQUIRE_STATUS_CLEANUP(call_status, KMIPKIT_SUCCESS);
    nested = updated;
    updated = NULL;
    kmipkit_tag_release(tag);
    tag = NULL;
    kmipkit_raw_tag_release(raw_tag);
    raw_tag = NULL;

    REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_raw_tag_create(UINT32_C(0x420007), &raw_tag),
        KMIPKIT_SUCCESS);
    REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag), KMIPKIT_SUCCESS);
    call_status = kmipkit_ttlv_value_structure(nested, codec_limits, &nested_value);
    if (call_status != KMIPKIT_ERROR_INVALID_INPUT) {
        nested = NULL; /* Valid inputs are consumed before later validation. */
    }
    REQUIRE_STATUS_CLEANUP(call_status, KMIPKIT_SUCCESS);
    call_status = kmipkit_ttlv_item_create(tag, nested_value, codec_limits, &item);
    if (call_status != KMIPKIT_ERROR_INVALID_INPUT) {
        nested_value = NULL; /* Valid inputs are consumed before later validation. */
    }
    REQUIRE_STATUS_CLEANUP(call_status, KMIPKIT_SUCCESS);
    call_status = kmipkit_ttlv_structure_with_item(payload, item, codec_limits,
        &updated);
    if (call_status != KMIPKIT_ERROR_INVALID_INPUT) {
        payload = NULL; /* Valid inputs are consumed before later validation. */
        item = NULL;
    }
    REQUIRE_STATUS_CLEANUP(call_status, KMIPKIT_SUCCESS);
    payload = updated;
    updated = NULL;
    kmipkit_tag_release(tag);
    tag = NULL;
    kmipkit_raw_tag_release(raw_tag);
    raw_tag = NULL;

#define APPEND_EXTRA_VALUE(tag_number, constructor_call)                          \
    do {                                                                          \
        int32_t append_status;                                                    \
        REQUIRE_STATUS_CLEANUP(                                                   \
            kmipkit_ttlv_raw_tag_create((tag_number), &raw_tag), KMIPKIT_SUCCESS); \
        REQUIRE_STATUS_CLEANUP(                                                   \
            kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag), KMIPKIT_SUCCESS);    \
        REQUIRE_STATUS_CLEANUP((constructor_call), KMIPKIT_SUCCESS);             \
        append_status = kmipkit_ttlv_item_create(tag, value, codec_limits, &item); \
        if (append_status != KMIPKIT_ERROR_INVALID_INPUT) {                       \
            value = NULL; /* Valid inputs are consumed before later validation. */ \
        }                                                                         \
        REQUIRE_STATUS_CLEANUP(append_status, KMIPKIT_SUCCESS);                  \
        append_status = kmipkit_ttlv_structure_with_item(payload, item,           \
            codec_limits, &updated);                                              \
        if (append_status != KMIPKIT_ERROR_INVALID_INPUT) {                       \
            payload = NULL; /* Valid inputs are consumed before later validation. */ \
            item = NULL;                                                          \
        }                                                                         \
        REQUIRE_STATUS_CLEANUP(append_status, KMIPKIT_SUCCESS);                  \
        payload = updated;                                                        \
        updated = NULL;                                                           \
        kmipkit_tag_release(tag);                                                 \
        tag = NULL;                                                               \
        kmipkit_raw_tag_release(raw_tag);                                         \
        raw_tag = NULL;                                                           \
    } while (0)

    APPEND_EXTRA_VALUE(UINT32_C(0x540002), kmipkit_ttlv_value_integer(9, &value));
    APPEND_EXTRA_VALUE(UINT32_C(0x540003), kmipkit_ttlv_value_big_integer(
        codec_limits, extra_bytes, (uint64_t)sizeof(extra_bytes), &value));
    APPEND_EXTRA_VALUE(UINT32_C(0x540004), kmipkit_ttlv_value_boolean(1U, &value));
    APPEND_EXTRA_VALUE(UINT32_C(0x540005), kmipkit_ttlv_value_byte_string(
        codec_limits, extra_bytes, (uint64_t)sizeof(extra_bytes), &value));
    APPEND_EXTRA_VALUE(UINT32_C(0x540006), kmipkit_ttlv_value_date_time(73, &value));
    APPEND_EXTRA_VALUE(UINT32_C(0x540007), kmipkit_ttlv_value_interval(74U, &value));
    APPEND_EXTRA_VALUE(UINT32_C(0x540008), kmipkit_ttlv_value_date_time_extended(
        75, &value));

#undef APPEND_EXTRA_VALUE

    REQUIRE_STATUS_CLEANUP(kmipkit_extension_definition_validate(definition, payload,
        &validated, codec_limits), KMIPKIT_SUCCESS);
    REQUIRE_STATUS_CLEANUP(kmipkit_validated_extension_value_identity(validated,
        &validated_identity), KMIPKIT_SUCCESS);
    REQUIRE_CLEANUP(identity_name_matches(validated_identity, name, sizeof(name) - 1U));
    REQUIRE_STATUS_CLEANUP(kmipkit_validated_extension_value_generic_value(validated,
        &generic_value), KMIPKIT_SUCCESS);
    REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_structure_view_item_count(generic_value,
        &generic_item_count), KMIPKIT_SUCCESS);
    REQUIRE_CLEANUP(generic_item_count == UINT64_C(13));
    for (index = UINT64_C(0); index < UINT64_C(7); ++index) {
        REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_structure_view_item_at(generic_value,
            index + UINT64_C(6), &item_view), KMIPKIT_SUCCESS);
        REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_item_view_type(item_view, &observed_type),
            KMIPKIT_SUCCESS);
        REQUIRE_CLEANUP(observed_type == expected_extra_types[index]);
        kmipkit_ttlv_item_view_release(item_view);
        item_view = NULL;
    }

    REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_path_create(UINT32_C(0x420007), &path),
        KMIPKIT_SUCCESS);
    call_status = kmipkit_ttlv_path_with_child_tag(path, UINT32_C(0x420008),
        &updated_path);
    if (call_status != KMIPKIT_ERROR_INVALID_INPUT) {
        path = NULL; /* Valid inputs are consumed before later validation. */
    }
    REQUIRE_STATUS_CLEANUP(call_status, KMIPKIT_SUCCESS);
    path = updated_path;
    updated_path = NULL;
    REQUIRE_STATUS_CLEANUP(kmipkit_validated_extension_value_value_at(validated, path,
        &value_view), KMIPKIT_SUCCESS);
    REQUIRE_STATUS_CLEANUP(kmipkit_ttlv_value_view_long_integer(value_view, &observed),
        KMIPKIT_SUCCESS);
    REQUIRE_CLEANUP(observed == 73);
    succeeded = true;

cleanup:
    kmipkit_ttlv_structure_view_release(generic_value);
    kmipkit_ttlv_item_view_release(item_view);
    kmipkit_ttlv_value_view_release(value_view);
    kmipkit_ttlv_value_release(value);
    kmipkit_ttlv_value_release(nested_value);
    kmipkit_ttlv_item_release(item);
    kmipkit_ttlv_structure_release(updated);
    kmipkit_ttlv_structure_release(nested);
    kmipkit_ttlv_path_release(path);
    kmipkit_validated_extension_value_release(validated);
    kmipkit_ttlv_structure_release(payload);
    kmipkit_extension_definition_release(definition);
    kmipkit_extension_identity_release(validated_identity);
    kmipkit_extension_identity_release(identity);
    kmipkit_codec_limits_release(codec_limits);
    return succeeded;
}

static bool run_register_context_case(
    uint32_t object_type, bool usage_mask, bool algorithm, bool length,
    bool select_context, uint32_t context, bool expect_success)
{
    kmipkit_codec_limits_t *limits = NULL;
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_ttlv_item_t *object = NULL;
    kmipkit_register_request_t *request = NULL;
    kmipkit_register_request_t *context_request = NULL;
    kmipkit_client_batch_item_t *batch_item = NULL;
    int32_t status;
    bool succeeded = false;

    status = kmipkit_codec_limits_defaults(&limits);
    if (status != KMIPKIT_SUCCESS ||
        create_register_attributes(limits, usage_mask, algorithm, length,
            &attributes) != KMIPKIT_SUCCESS ||
        create_register_opaque_object(limits, &object) != KMIPKIT_SUCCESS) {
        goto cleanup;
    }

    status = kmipkit_register_request_create(object_type, attributes, object,
        &request);
    attributes = NULL;
    object = NULL;
    if (status != KMIPKIT_SUCCESS) {
        goto cleanup;
    }

    if (select_context) {
        status = kmipkit_register_request_with_opaque_object_context(
            request, context, &context_request);
        request = NULL;
        if (status != KMIPKIT_SUCCESS) {
            succeeded = !expect_success && status == KMIPKIT_ERROR_INVALID_INPUT;
            goto cleanup;
        }
    }

    status = kmipkit_client_batch_item_register(
        select_context ? context_request : request, &batch_item);
    if (select_context) {
        context_request = NULL;
    } else {
        request = NULL;
    }
    succeeded = expect_success
        ? status == KMIPKIT_SUCCESS && batch_item != NULL
        : status == KMIPKIT_ERROR_INVALID_INPUT && batch_item == NULL;

cleanup:
    kmipkit_client_batch_item_release(batch_item);
    kmipkit_register_request_release(context_request);
    kmipkit_register_request_release(request);
    kmipkit_ttlv_item_release(object);
    kmipkit_ttlv_structure_release(attributes);
    kmipkit_codec_limits_release(limits);
    return succeeded;
}

static bool test_register_opaque_context_binding_contract(void)
{
    REQUIRE(run_register_context_case(UINT32_C(8), false, false, false,
        false, UINT32_C(0), true));
    REQUIRE(run_register_context_case(UINT32_C(8), true, true, true,
        true, UINT32_C(2), true));
    REQUIRE(run_register_context_case(UINT32_C(8), false, true, true,
        true, UINT32_C(2), false));
    REQUIRE(run_register_context_case(UINT32_C(8), true, false, true,
        true, UINT32_C(2), false));
    REQUIRE(run_register_context_case(UINT32_C(8), true, true, false,
        true, UINT32_C(2), false));
    REQUIRE(run_register_context_case(UINT32_C(2), true, true, true,
        true, UINT32_C(1), false));
    REQUIRE(run_register_context_case(UINT32_C(8), true, true, true,
        true, UINT32_C(3), false));
    return true;
}

static bool test_kmip_v3_and_lifecycle_parity(void)
{
    /* 1. TTLV KMIP 3.0 primitive constructors */
    kmipkit_codec_limits_t *limits = NULL;
    REQUIRE_STATUS(kmipkit_codec_limits_defaults(&limits), KMIPKIT_SUCCESS);
    REQUIRE(limits != NULL);

    kmipkit_ttlv_value_t *v = NULL;
    const uint8_t id_bytes[] = "id-123";
    REQUIRE_STATUS(kmipkit_ttlv_value_identifier(limits, id_bytes, 6, &v), KMIPKIT_SUCCESS);
    REQUIRE(v != NULL);
    kmipkit_ttlv_value_release(v);
    v = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_reference(limits, id_bytes, 6, &v), KMIPKIT_SUCCESS);
    REQUIRE(v != NULL);
    kmipkit_ttlv_value_release(v);
    v = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_value_name_reference(limits, id_bytes, 6, &v), KMIPKIT_SUCCESS);
    REQUIRE(v != NULL);
    kmipkit_ttlv_value_release(v);
    v = NULL;

    /* 2. Link Normalizer */
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x42004B), &raw_tag), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag), KMIPKIT_SUCCESS);
    kmipkit_raw_tag_release(raw_tag);
    raw_tag = NULL;
    kmipkit_ttlv_value_t *link_type_val = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_value_enumeration(UINT32_C(0x00000101), &link_type_val), KMIPKIT_SUCCESS);
    kmipkit_ttlv_item_t *link_type_item = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_item_create(tag, link_type_val, limits, &link_type_item), KMIPKIT_SUCCESS);
    kmipkit_tag_release(tag);
    tag = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x42004C), &raw_tag), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag), KMIPKIT_SUCCESS);
    kmipkit_raw_tag_release(raw_tag);
    raw_tag = NULL;
    kmipkit_ttlv_value_t *linked_id_val = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_value_enumeration(UINT32_C(0xCAFEBABE), &linked_id_val), KMIPKIT_SUCCESS);
    kmipkit_ttlv_item_t *linked_id_item = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_item_create(tag, linked_id_val, limits, &linked_id_item), KMIPKIT_SUCCESS);
    kmipkit_tag_release(tag);
    tag = NULL;

    kmipkit_ttlv_structure_t *link_struct = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_structure_create(&link_struct), KMIPKIT_SUCCESS);
    kmipkit_ttlv_structure_t *s1 = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_structure_with_item(link_struct, link_type_item, limits, &s1), KMIPKIT_SUCCESS);
    kmipkit_ttlv_structure_release(link_struct);
    kmipkit_ttlv_item_release(link_type_item);

    kmipkit_ttlv_structure_t *s2 = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_structure_with_item(s1, linked_id_item, limits, &s2), KMIPKIT_SUCCESS);
    kmipkit_ttlv_structure_release(s1);
    kmipkit_ttlv_item_release(linked_id_item);

    kmipkit_ttlv_value_t *link_val = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_value_structure(s2, limits, &link_val), KMIPKIT_SUCCESS);
    kmipkit_ttlv_structure_release(s2);

    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x42004A), &raw_tag), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag), KMIPKIT_SUCCESS);
    kmipkit_raw_tag_release(raw_tag);
    raw_tag = NULL;
    kmipkit_ttlv_item_t *generic_link = NULL;
    REQUIRE_STATUS(kmipkit_ttlv_item_create(tag, link_val, limits, &generic_link), KMIPKIT_SUCCESS);
    kmipkit_tag_release(tag);
    tag = NULL;

    kmipkit_ttlv_item_t *v3_link = NULL;
    REQUIRE_STATUS(kmipkit_link_normalizer_v2_to_v3(generic_link, &v3_link), KMIPKIT_SUCCESS);
    REQUIRE(v3_link != NULL);
    kmipkit_ttlv_item_release(generic_link);

    kmipkit_ttlv_item_t *restored_link = NULL;
    REQUIRE_STATUS(kmipkit_link_normalizer_v3_to_v2(v3_link, &restored_link), KMIPKIT_SUCCESS);
    REQUIRE(restored_link != NULL);
    kmipkit_ttlv_item_release(v3_link);
    kmipkit_ttlv_item_release(restored_link);

    kmipkit_codec_limits_release(limits);

    /* 3. Version Gate */
    REQUIRE_STATUS(kmipkit_version_gate_validate_operation(3, 0, 60), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_version_gate_validate_operation(2, 0, 60), KMIPKIT_ERROR_INVALID_INPUT);

    REQUIRE_STATUS(kmipkit_version_gate_validate_tag(3, 0, UINT32_C(0x4201BF)), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_version_gate_validate_tag(2, 0, UINT32_C(0x4201BF)), KMIPKIT_ERROR_INVALID_INPUT);

    /* 4. NIST Key Lifecycle Guards */
    uint8_t can_orig = 0;
    uint8_t can_proc = 0;
    REQUIRE_STATUS(kmipkit_nist_key_lifecycle_can_originate(KMIPKIT_ENUMERATION_STATE_ACTIVE, &can_orig), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_nist_key_lifecycle_can_process(KMIPKIT_ENUMERATION_STATE_ACTIVE, &can_proc), KMIPKIT_SUCCESS);
    REQUIRE(can_orig == 1 && can_proc == 1);

    REQUIRE_STATUS(kmipkit_nist_key_lifecycle_can_originate(KMIPKIT_ENUMERATION_STATE_DEACTIVATED, &can_orig), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_nist_key_lifecycle_can_process(KMIPKIT_ENUMERATION_STATE_DEACTIVATED, &can_proc), KMIPKIT_SUCCESS);
    REQUIRE(can_orig == 0 && can_proc == 1);

    REQUIRE_STATUS(kmipkit_nist_key_lifecycle_can_originate(KMIPKIT_ENUMERATION_STATE_DESTROYED, &can_orig), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_nist_key_lifecycle_can_process(KMIPKIT_ENUMERATION_STATE_DESTROYED, &can_proc), KMIPKIT_SUCCESS);
    REQUIRE(can_orig == 0 && can_proc == 0);

    /* 5. Lease Context */
    kmipkit_unique_identifier_v1_t uid;
    memset(&uid, 0, sizeof(uid));
    uid.struct_size = sizeof(uid);
    uid.abi_version = 1;
    uid.kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING;
    uid.text_data = (const uint8_t *)"lease-target-key";
    uid.text_length = 16;
    kmipkit_lease_context_t *lease = NULL;
    REQUIRE_STATUS(kmipkit_lease_context_create(&uid, 1000, 300, &lease), KMIPKIT_SUCCESS);
    REQUIRE(lease != NULL);

    int64_t exp = 0;
    REQUIRE_STATUS(kmipkit_lease_context_expires_at(lease, &exp), KMIPKIT_SUCCESS);
    REQUIRE(exp == 1300);

    uint8_t expired = 1;
    REQUIRE_STATUS(kmipkit_lease_context_is_expired(lease, 1200, &expired), KMIPKIT_SUCCESS);
    REQUIRE(expired == 0);
    REQUIRE_STATUS(kmipkit_lease_context_check_valid(lease, 1200), KMIPKIT_SUCCESS);

    REQUIRE_STATUS(kmipkit_lease_context_is_expired(lease, 1301, &expired), KMIPKIT_SUCCESS);
    REQUIRE(expired == 1);
    REQUIRE_STATUS(kmipkit_lease_context_check_valid(lease, 1301), KMIPKIT_ERROR_INVALID_INPUT);

    kmipkit_lease_context_release(lease);

    /* 6. Cryptographic Parameters v2 (KMIP 3.0 PQC/KEM fields) */
    kmipkit_cryptographic_parameters_fields_v2_t params_in;
    memset(&params_in, 0, sizeof(params_in));
    params_in.struct_size = sizeof(params_in);
    params_in.abi_version = 2;
    params_in.kem_algorithm_present = 1;
    params_in.kem_algorithm = 3;
    params_in.deterministic_present = 1;
    params_in.deterministic = 1;

    kmipkit_cryptographic_parameters_t *params = NULL;
    REQUIRE_STATUS(kmipkit_cryptographic_parameters_from_fields_v2(&params_in, &params), KMIPKIT_SUCCESS);
    REQUIRE(params != NULL);

    kmipkit_cryptographic_parameters_fields_v2_t params_out;
    memset(&params_out, 0, sizeof(params_out));
    params_out.struct_size = sizeof(params_out);
    params_out.abi_version = 2;
    REQUIRE_STATUS(kmipkit_cryptographic_parameters_read_fields_v2(params, &params_out), KMIPKIT_SUCCESS);
    REQUIRE(params_out.kem_algorithm_present == 1);
    REQUIRE(params_out.kem_algorithm == 3);
    REQUIRE(params_out.deterministic_present == 1);
    REQUIRE(params_out.deterministic == 1);

    kmipkit_cryptographic_parameters_release(params);

    return true;
}

static bool test_s2c_extension_query_public_abi(void)
{
    static const uint8_t name[] = "TenantLabel";
    kmipkit_extension_information_t *named = NULL;
    kmipkit_extension_information_t *tagged = NULL;
    kmipkit_extension_information_t *mapped = NULL;
    REQUIRE(kmipkit_extension_information_create(name, sizeof(name) - 1U, &named) == KMIPKIT_SUCCESS);
    REQUIRE(kmipkit_extension_information_tag(named, 0x540001U, &tagged) == KMIPKIT_SUCCESS);
    REQUIRE(kmipkit_extension_information_type(tagged, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING,
                                              &mapped) == KMIPKIT_SUCCESS);

    kmipkit_extension_information_t *entries[] = {mapped};
    kmipkit_s2c_capabilities_v2_t caps = {0};
    caps.struct_size = (uint32_t)sizeof(caps);
    caps.abi_version = 2U;
    caps.base.struct_size = (uint32_t)sizeof(caps.base);
    caps.base.abi_version = 1U;
    caps.extension_information = entries;
    caps.extension_information_count = 1U;
    const kmipkit_protocol_version_v1_t versions[] = {{2, 0}, {2, 1}, {3, 0}};

    for (size_t index = 0U; index < sizeof(versions) / sizeof(versions[0]); ++index) {
        kmipkit_ttlv_structure_t *payload = NULL;
        kmipkit_ttlv_structure_view_t *view = NULL;
        kmipkit_ttlv_item_view_t *information = NULL;
        kmipkit_ttlv_value_view_t *value = NULL;
        kmipkit_ttlv_structure_view_t *fields = NULL;
        uint64_t count = 0U;

        REQUIRE(kmipkit_s2c_query_respond_with_capabilities_v2(
                    0x30U, versions[index], &caps, &payload) == KMIPKIT_SUCCESS);
        REQUIRE(kmipkit_ttlv_structure_view(payload, &view) == KMIPKIT_SUCCESS);
        REQUIRE(kmipkit_ttlv_structure_view_item_count(view, &count) == KMIPKIT_SUCCESS);
        REQUIRE(count == 1U);
        REQUIRE(kmipkit_ttlv_structure_view_item_at(view, 0U, &information) == KMIPKIT_SUCCESS);
        REQUIRE(kmipkit_ttlv_item_view_value(information, &value) == KMIPKIT_SUCCESS);
        REQUIRE(kmipkit_ttlv_value_view_structure(value, &fields) == KMIPKIT_SUCCESS);
        REQUIRE(kmipkit_ttlv_structure_view_item_count(fields, &count) == KMIPKIT_SUCCESS);
        REQUIRE(count == 3U);

        kmipkit_ttlv_structure_view_release(fields);
        kmipkit_ttlv_value_view_release(value);
        kmipkit_ttlv_item_view_release(information);
        kmipkit_ttlv_structure_view_release(view);
        kmipkit_ttlv_structure_release(payload);
    }
    kmipkit_extension_information_release(mapped);
    return true;
}

static bool test_ffi_fluent_parity_builders(void)
{
    static const uint8_t text[] = "builder parity";
    const kmipkit_byte_span_v1_t span = {
        .data = text,
        .length = sizeof(text) - 1U,
    };
    const kmipkit_unique_identifier_v1_t uid = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1U,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .reserved = 0U,
        .text_data = text,
        .text_length = sizeof(text) - 1U,
        .enumeration_value = 0U,
        .integer_value = 0,
    };
    const kmipkit_attribute_reference_v1_t attribute_reference = {
        .struct_size = (uint32_t)sizeof(kmipkit_attribute_reference_v1_t),
        .abi_version = 1U,
        .kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG,
        .reserved = 0U,
        .tag_value = UINT32_C(0x00420094),
        .reserved2 = 0U,
        .vendor_identification_data = NULL,
        .vendor_identification_length = 0U,
        .attribute_name_data = NULL,
        .attribute_name_length = 0U,
    };
    kmipkit_ttlv_structure_t *structure = NULL;
    kmipkit_attribute_set_t *attributes = NULL;
    kmipkit_codec_limits_t *limits = NULL;
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_ttlv_item_t *item = NULL;
    kmipkit_fluent_builder_t *builder = NULL;

    REQUIRE_STATUS(kmipkit_ttlv_structure_create(&structure), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_attribute_set_create(structure, &attributes), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_codec_limits_defaults(&limits), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x0042000A), &raw_tag), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag), KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_value_text_string(
                       limits, text, sizeof(text) - 1U, &value),
                   KMIPKIT_SUCCESS);
    REQUIRE_STATUS(kmipkit_ttlv_item_create(tag, value, limits, &item), KMIPKIT_SUCCESS);

#define EXERCISE_FLUENT_BUILDER(expression)                                      \
    do {                                                                          \
        builder = NULL;                                                           \
        REQUIRE_STATUS((expression), KMIPKIT_SUCCESS);                            \
        REQUIRE(builder != NULL);                                                 \
        (void)kmipkit_fluent_builder_validate(builder);                           \
        kmipkit_client_batch_item_t *built_item = NULL;                           \
        if (kmipkit_fluent_builder_build_batch_item(builder, &built_item) ==       \
            KMIPKIT_SUCCESS) {                                                    \
            REQUIRE(built_item != NULL);                                          \
            kmipkit_client_batch_item_release(built_item);                        \
        }                                                                         \
        kmipkit_fluent_builder_release(builder);                                  \
        builder = NULL;                                                           \
    } while (0)

    EXERCISE_FLUENT_BUILDER(kmipkit_logout_builder_create_with_ticket_v1(1U, &span, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_adjust_attribute_builder_create(
        &uid, &attribute_reference, 1U, NULL, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_cancel_builder_create(&span, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_certify_builder_create(
        &uid, 1U, 1U, &span, structure, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_check_builder_create(&uid, 1U, 1, 1U, 1, 1U, 1U, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_create_split_key_builder_create(
        1U, &uid, 2, 1, 1U, NULL, attributes, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_delegated_login_builder_create(
        structure, 1U, 1U, 1U, 1, 1U, 1, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_derive_key_builder_create(
        1U, NULL, 0U, 1U, structure, attributes, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_discover_versions_builder_create(NULL, 0U, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_export_builder_create(
        &uid, 1U, 1U, 1U, 1U, 1U, 1U, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_get_builder_create_v1(&uid, 0U, 0U, 0U, 0U, 0U, 0U, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_get_constraints_builder_create(&builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_get_usage_allocation_builder_create(&uid, 1, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_import_builder_create(
        &uid, 1U, 1U, 1U, 1U, 1U, attributes, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_interop_builder_create(1U, &span, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_join_split_key_builder_create(
        1U, NULL, 0U, 1U, 1U, attributes, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_log_builder_create(&span, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_login_builder_create(1U, 1U, 1U, 1, 1U, 1, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_logout_builder_create(structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_modify_attribute_builder_create(&uid, item, item, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_obtain_lease_builder_create(&uid, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_pkcs11_builder_create(structure, structure, &span, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_poll_builder_create(&span, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_process_builder_create(&span, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_query_builder_create(NULL, 0U, NULL, 0U, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_query_async_requests_builder_create(NULL, 0U, NULL, 0U, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_recertify_builder_create(
        &uid, &uid, 1U, 1U, &span, 1U, 1U, structure, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_register_builder_create(1U, attributes, structure, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_rekey_builder_create(&uid, 1U, 1U, structure, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_rekey_key_pair_builder_create(
        &uid, 1U, 1U, structure, structure, structure, structure, structure, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_reprovision_builder_create(structure, structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_rng_retrieve_builder_create(1, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_rng_seed_builder_create(&span, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_set_constraints_builder_create(structure, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_set_defaults_builder_create(structure, &builder));
    REQUIRE_STATUS(
        kmipkit_set_endpoint_role_builder_create(1U, &span, &builder),
        KMIPKIT_ERROR_INVALID_INPUT);
    EXERCISE_FLUENT_BUILDER(kmipkit_set_endpoint_role_builder_create(1U, NULL, &builder));
    EXERCISE_FLUENT_BUILDER(kmipkit_validate_builder_create(NULL, 0U, NULL, 0U, 1U, 1, &builder));

    /* Phase 1 regressions: Import/Register preserve object type, ID_PLACEHOLDER, PQC Sign/Verify, Query >32. */
    {
        kmipkit_raw_tag_t *kb_raw_tag = NULL;
        kmipkit_tag_t *kb_tag = NULL;
        kmipkit_ttlv_structure_t *kb_struct = NULL;
        kmipkit_ttlv_value_t *kb_val = NULL;
        kmipkit_ttlv_item_t *kb_item = NULL;
        kmipkit_ttlv_structure_t *sym_obj = NULL;
        kmipkit_fluent_builder_t *imp_builder = NULL;
        kmipkit_fluent_builder_t *reg_builder = NULL;
        kmipkit_client_batch_item_t *built = NULL;
        kmipkit_raw_tag_t *kf_raw_tag = NULL;
        kmipkit_tag_t *kf_tag = NULL;
        kmipkit_ttlv_value_t *kf_val = NULL;
        kmipkit_ttlv_item_t *kf_item = NULL;
        kmipkit_ttlv_structure_t *kb_non_empty = NULL;
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x00420042), &kf_raw_tag), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(kf_raw_tag, &kf_tag), KMIPKIT_SUCCESS);
        kmipkit_raw_tag_release(kf_raw_tag);
        REQUIRE_STATUS(kmipkit_ttlv_value_enumeration(UINT32_C(1), &kf_val), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_item_create(kf_tag, kf_val, limits, &kf_item), KMIPKIT_SUCCESS);
        kmipkit_tag_release(kf_tag);
        kmipkit_ttlv_value_release(kf_val);
        REQUIRE_STATUS(kmipkit_ttlv_structure_create(&kb_struct), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(
            kmipkit_ttlv_structure_with_item(kb_struct, kf_item, limits, &kb_non_empty),
            KMIPKIT_SUCCESS);
        kmipkit_ttlv_item_release(kf_item);
        kmipkit_ttlv_structure_release(kb_struct);
        kb_struct = kb_non_empty;

        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x00420040), &kb_raw_tag), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(kb_raw_tag, &kb_tag), KMIPKIT_SUCCESS);
        kmipkit_raw_tag_release(kb_raw_tag);
        REQUIRE_STATUS(kmipkit_ttlv_value_structure(kb_struct, limits, &kb_val), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_item_create(kb_tag, kb_val, limits, &kb_item), KMIPKIT_SUCCESS);
        kmipkit_tag_release(kb_tag);
        kmipkit_ttlv_value_release(kb_val);
        kb_val = NULL;
        kmipkit_ttlv_structure_t *sym_base = NULL;
        REQUIRE_STATUS(kmipkit_ttlv_structure_create(&sym_base), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(
            kmipkit_ttlv_structure_with_item(sym_base, kb_item, limits, &sym_obj),
            KMIPKIT_SUCCESS);
        kmipkit_ttlv_item_release(kb_item);
        kb_item = NULL;

        /* 1-child SymmetricKey [KeyBlock] must not be unwrapped; wrong object_type rejects */
        REQUIRE_STATUS(
            kmipkit_import_builder_create(&uid, UINT32_C(2), 0U, 0U, 0U, 0U, attributes, sym_obj, &imp_builder),
            KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_fluent_builder_build_batch_item(imp_builder, &built), KMIPKIT_SUCCESS);
        kmipkit_client_batch_item_release(built);
        built = NULL;
        kmipkit_fluent_builder_release(imp_builder);
        imp_builder = NULL;

        /* SymmetricKey (type 2) with 1-child [KeyBlock] works with Register */
        kmipkit_raw_tag_t *rg_raw_tag = NULL;
        kmipkit_tag_t *rg_tag = NULL;
        kmipkit_ttlv_value_t *rg_val = NULL;
        kmipkit_ttlv_item_t *rg_item = NULL;
        kmipkit_ttlv_structure_t *rg_s0 = NULL;
        kmipkit_ttlv_structure_t *rg_s1 = NULL;
        kmipkit_ttlv_structure_t *rg_s2 = NULL;
        kmipkit_ttlv_structure_t *rg_s3 = NULL;
        kmipkit_attribute_set_t *rg_attrs = NULL;
        REQUIRE_STATUS(kmipkit_ttlv_structure_create(&rg_s0), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x00420028), &rg_raw_tag), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(rg_raw_tag, &rg_tag), KMIPKIT_SUCCESS);
        kmipkit_raw_tag_release(rg_raw_tag);
        REQUIRE_STATUS(kmipkit_ttlv_value_enumeration(UINT32_C(3), &rg_val), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_item_create(rg_tag, rg_val, limits, &rg_item), KMIPKIT_SUCCESS);
        kmipkit_tag_release(rg_tag);
        kmipkit_ttlv_value_release(rg_val);
        REQUIRE_STATUS(kmipkit_ttlv_structure_with_item(rg_s0, rg_item, limits, &rg_s1), KMIPKIT_SUCCESS);
        kmipkit_ttlv_item_release(rg_item);

        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x0042002A), &rg_raw_tag), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(rg_raw_tag, &rg_tag), KMIPKIT_SUCCESS);
        kmipkit_raw_tag_release(rg_raw_tag);
        REQUIRE_STATUS(kmipkit_ttlv_value_integer(128, &rg_val), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_item_create(rg_tag, rg_val, limits, &rg_item), KMIPKIT_SUCCESS);
        kmipkit_tag_release(rg_tag);
        kmipkit_ttlv_value_release(rg_val);
        REQUIRE_STATUS(kmipkit_ttlv_structure_with_item(rg_s1, rg_item, limits, &rg_s2), KMIPKIT_SUCCESS);
        kmipkit_ttlv_item_release(rg_item);

        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x0042002C), &rg_raw_tag), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(rg_raw_tag, &rg_tag), KMIPKIT_SUCCESS);
        kmipkit_raw_tag_release(rg_raw_tag);
        REQUIRE_STATUS(kmipkit_ttlv_value_integer(4, &rg_val), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_item_create(rg_tag, rg_val, limits, &rg_item), KMIPKIT_SUCCESS);
        kmipkit_tag_release(rg_tag);
        kmipkit_ttlv_value_release(rg_val);
        REQUIRE_STATUS(kmipkit_ttlv_structure_with_item(rg_s2, rg_item, limits, &rg_s3), KMIPKIT_SUCCESS);
        kmipkit_ttlv_item_release(rg_item);
        REQUIRE_STATUS(kmipkit_attribute_set_create(rg_s3, &rg_attrs), KMIPKIT_SUCCESS);
        kmipkit_ttlv_structure_release(rg_s3);

        REQUIRE_STATUS(
            kmipkit_register_builder_create(UINT32_C(2), rg_attrs, sym_obj, NULL, &reg_builder),
            KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_fluent_builder_build_batch_item(reg_builder, &built), KMIPKIT_SUCCESS);
        kmipkit_client_batch_item_release(built);
        built = NULL;
        kmipkit_fluent_builder_release(reg_builder);
        reg_builder = NULL;
        kmipkit_attribute_set_release(rg_attrs);

        /* Mismatched managed object tag vs object_type must fail loudly */
        kmipkit_raw_tag_t *cert_raw_tag = NULL;
        kmipkit_tag_t *cert_tag = NULL;
        kmipkit_ttlv_item_t *cert_wrap = NULL;
        kmipkit_ttlv_structure_t *cw_s0 = NULL;
        kmipkit_ttlv_structure_t *cert_wrap_struct = NULL;
        REQUIRE_STATUS(kmipkit_ttlv_structure_create(&cw_s0), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x00420013), &cert_raw_tag), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(cert_raw_tag, &cert_tag), KMIPKIT_SUCCESS);
        kmipkit_raw_tag_release(cert_raw_tag);
        REQUIRE_STATUS(kmipkit_ttlv_value_structure(sym_obj, limits, &kb_val), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_item_create(cert_tag, kb_val, limits, &cert_wrap), KMIPKIT_SUCCESS);
        kmipkit_tag_release(cert_tag);
        kmipkit_ttlv_value_release(kb_val);
        kb_val = NULL;
        REQUIRE_STATUS(
            kmipkit_ttlv_structure_with_item(cw_s0, cert_wrap, limits, &cert_wrap_struct),
            KMIPKIT_SUCCESS);
        kmipkit_ttlv_item_release(cert_wrap);
        REQUIRE_STATUS(
            kmipkit_import_builder_create(&uid, UINT32_C(2), 0U, 0U, 0U, 0U, attributes, cert_wrap_struct, &imp_builder),
            KMIPKIT_ERROR_INVALID_INPUT);
        kmipkit_ttlv_structure_release(cert_wrap_struct);
        kmipkit_ttlv_structure_release(sym_obj);

        /* DeriveKey with ID Placeholder */
        kmipkit_raw_tag_t *dk_raw_tag = NULL;
        kmipkit_tag_t *dk_tag = NULL;
        kmipkit_ttlv_value_t *dk_val = NULL;
        kmipkit_ttlv_item_t *dk_item = NULL;
        kmipkit_ttlv_structure_t *dk_s0 = NULL;
        kmipkit_ttlv_structure_t *dk_attrs_1 = NULL;
        kmipkit_ttlv_structure_t *dk_attrs = NULL;
        REQUIRE_STATUS(kmipkit_ttlv_structure_create(&dk_s0), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x00420028), &dk_raw_tag), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(dk_raw_tag, &dk_tag), KMIPKIT_SUCCESS);
        kmipkit_raw_tag_release(dk_raw_tag);
        REQUIRE_STATUS(kmipkit_ttlv_value_enumeration(UINT32_C(3), &dk_val), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_item_create(dk_tag, dk_val, limits, &dk_item), KMIPKIT_SUCCESS);
        kmipkit_tag_release(dk_tag);
        kmipkit_ttlv_value_release(dk_val);
        REQUIRE_STATUS(
            kmipkit_ttlv_structure_with_item(dk_s0, dk_item, limits, &dk_attrs_1),
            KMIPKIT_SUCCESS);
        kmipkit_ttlv_item_release(dk_item);

        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_create(UINT32_C(0x0042002A), &dk_raw_tag), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_raw_tag_try_checked(dk_raw_tag, &dk_tag), KMIPKIT_SUCCESS);
        kmipkit_raw_tag_release(dk_raw_tag);
        REQUIRE_STATUS(kmipkit_ttlv_value_integer(128, &dk_val), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_ttlv_item_create(dk_tag, dk_val, limits, &dk_item), KMIPKIT_SUCCESS);
        kmipkit_tag_release(dk_tag);
        kmipkit_ttlv_value_release(dk_val);
        REQUIRE_STATUS(
            kmipkit_ttlv_structure_with_item(dk_attrs_1, dk_item, limits, &dk_attrs),
            KMIPKIT_SUCCESS);
        kmipkit_ttlv_item_release(dk_item);

        REQUIRE_STATUS(
            kmipkit_client_batch_item_derive_key_with_id_placeholder_v1(
                UINT32_C(2), UINT32_C(3), structure, dk_attrs, &built),
            KMIPKIT_SUCCESS);
        kmipkit_ttlv_structure_release(dk_attrs);
        kmipkit_client_batch_item_release(built);
        built = NULL;

        /* PQC Sign v2 and CryptoOperationBuilder setters */
        kmipkit_crypto_operation_builder_t *sign_b = NULL;
        REQUIRE_STATUS(kmipkit_sign_builder_create(&sign_b), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_crypto_operation_builder_set_unique_identifier(sign_b, &uid), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_crypto_operation_builder_set_cryptographic_parameters_structure(sign_b, structure), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_crypto_operation_builder_set_data(sign_b, &span), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_crypto_operation_builder_set_deterministic(sign_b, 2U), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_crypto_operation_builder_set_context_string(sign_b, &span), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_crypto_operation_builder_set_external_mu(sign_b, 1U), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_crypto_operation_builder_set_random(sign_b, &span), KMIPKIT_SUCCESS);
        REQUIRE_STATUS(kmipkit_crypto_operation_builder_build_batch_item(sign_b, &built), KMIPKIT_SUCCESS);
        kmipkit_client_batch_item_release(built);
        built = NULL;
        kmipkit_crypto_operation_builder_release(sign_b);

        /* Query v4 response with QueryFunction > 32 & 0x80000001 vendor function */
        const uint32_t q_fns[3] = {UINT32_C(1), UINT32_C(35), UINT32_C(0x80000001)};
        const uint32_t q_ops[1] = {UINT32_C(0x0A)};
        kmipkit_s2c_capabilities_v3_t caps;
        memset(&caps, 0, sizeof(caps));
        caps.struct_size = (uint32_t)sizeof(caps);
        caps.abi_version = 3U;
        caps.base.struct_size = (uint32_t)sizeof(caps.base);
        caps.base.abi_version = 2U;
        caps.base.base.struct_size = (uint32_t)sizeof(caps.base.base);
        caps.base.base.abi_version = 1U;
        caps.base.base.operations = q_ops;
        caps.base.base.operations_count = 1U;
        kmipkit_ttlv_structure_t *q_resp = NULL;
        REQUIRE_STATUS(
            kmipkit_s2c_query_respond_with_capabilities_v4(
                q_fns, 3U, (kmipkit_protocol_version_v1_t){3, 0}, &caps, &q_resp),
            KMIPKIT_SUCCESS);
        kmipkit_ttlv_structure_release(q_resp);
    }

#undef EXERCISE_FLUENT_BUILDER
    kmipkit_ttlv_item_release(item);
    kmipkit_ttlv_value_release(value);
    kmipkit_tag_release(tag);
    kmipkit_raw_tag_release(raw_tag);
    kmipkit_codec_limits_release(limits);
    kmipkit_attribute_set_release(attributes);
    kmipkit_ttlv_structure_release(structure);
    return true;
}

#undef REQUIRE_STATUS_CLEANUP
#undef REQUIRE_CLEANUP

int main(int argc, char **argv)
{
    struct test_case {
        const char *name;
        bool (*run)(void);
    } tests_without_arguments[] = {
        {"client ABI versioned transport config rejects null input",
         test_t076_transport_config_null_input_contract},
        {"client ABI transport config rejects unknown ABI version",
         test_t076_transport_config_rejects_unknown_abi_version},
        {"client ABI transport config rejects unknown discriminators and reserved fields",
         test_t076_transport_config_rejects_invalid_discriminators},
        {"runtime metadata and error snapshot", test_runtime_metadata_and_error_snapshot},
        {"capability input boundaries and error categories", test_capability_input_boundaries_and_error_categories},
        {"ExtensionRegistryLimits defaults and boundaries", test_extension_registry_limits},
        {"Register Opaque Object context binding contract",
         test_register_opaque_context_binding_contract},
        {"legacy ExtensionRegistryLimits ABI remains callable", test_legacy_extension_registry_limits_abi},
        {"typed pointers and uint64_t length safety", test_typed_length_safety},
        {"client configuration ownership and isolation", test_configuration_ownership_and_isolation},
        {"inbound inspection and generic preservation", test_inbound_inspection_and_generic_preservation},
        {"stable redacted errors and invalid handles", test_redacted_stable_errors_and_invalid_handles},
        {"explicit outbound criticality", test_explicit_outbound_criticality},
        {"null, closed, and wrong-kind handles are rejected",
         test_null_closed_and_wrong_kind_handles_are_rejected},
        {"identity fields and batch extension order", test_identity_fields_and_batch_extension_order},
        {"handle release and null output semantics", test_handle_release_and_null_output_on_error},
        {"TTLV scalar views and limits", test_ttlv_scalar_views_and_limits},
        {"schema path and order builders", test_schema_path_and_order_builders},
        {"extension information and definition accessors", test_extension_information_and_definition_accessors},
        {"definition validation and TTLV identity readback", test_definition_validation_and_ttlv_identity_readback},
        {"KMIP 3.0 and lifecycle parity", test_kmip_v3_and_lifecycle_parity},
        {"Fluent parity builders build and validate", test_ffi_fluent_parity_builders},
        {"S2C extension Query public ABI across versions", test_s2c_extension_query_public_abi}
    };
    size_t index;
    size_t failures = 0U;

    for (index = 0; index < sizeof(tests_without_arguments) / sizeof(tests_without_arguments[0]); ++index) {
        if (!tests_without_arguments[index].run()) {
            ++failures;
        } else {
            printf("PASS %s\n", tests_without_arguments[index].name);
            (void)fflush(stdout);
        }
    }
    if (failures != 0U) {
        fprintf(stderr, "%lu C consumer test(s) failed\n", (unsigned long)failures);
        return EXIT_FAILURE;
    }
    if (argc == 7 && !test_t076_validated_client_reports_delivery_state(argc, argv)) {
        fprintf(stderr, "client ABI validated client response metadata test failed\n");
        return EXIT_FAILURE;
    }
    if (argc == 7) {
        puts("PASS client ABI validated client returns ordered metadata and possibly-sent delivery state");
    }
    puts("All internal extension registry FFI harness tests passed.");
    return EXIT_SUCCESS;
}
