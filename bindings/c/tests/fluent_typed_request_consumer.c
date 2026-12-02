#include "kmipkit_fluent.h"

#include <stddef.h>
#include <stdio.h>

#define CHECK(call) do { if ((call) != 0) { result = __LINE__; goto cleanup; } } while (0)

static int exercise_builder(kmipkit_fluent_builder_t *builder) {
    kmipkit_client_batch_item_t *item = NULL;
    int32_t status = kmipkit_fluent_builder_build_batch_item(builder, &item);
    int failed = status != 0 && status != KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && item == NULL) failed = 1;
    kmipkit_client_batch_item_release(item);
    kmipkit_fluent_builder_release(builder);
    return failed;
}

int main(void) {
    int result = 0;
    uint32_t operation = 0;
    const kmipkit_fluent_field_v1_t attribute = {
        .tag = KMIPKIT_ENUMERATION_TAG_CERTIFICATE_TYPE,
        .item_type = KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION,
        .number = KMIPKIT_ENUMERATION_CERTIFICATE_TYPE_X_509,
    };
    kmipkit_attribute_set_builder_t *attributes_builder = NULL;
    kmipkit_attribute_set_t *attributes = NULL;
    kmipkit_protection_storage_masks_builder_t *masks = NULL;
    kmipkit_fluent_builder_t *certify = NULL;
    struct {
        int32_t (*create)(const kmipkit_unique_identifier_v1_t *, kmipkit_fluent_builder_t **);
        uint32_t operation;
        kmipkit_fluent_builder_t *builder;
    } simple_builders[] = {
        {kmipkit_activate_builder_create_v1, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, NULL},
        {kmipkit_archive_builder_create_v1, KMIPKIT_ENUMERATION_OPERATION_ARCHIVE, NULL},
        {kmipkit_destroy_builder_create_v1, KMIPKIT_ENUMERATION_OPERATION_DESTROY, NULL},
        {kmipkit_recover_builder_create_v1, KMIPKIT_ENUMERATION_OPERATION_RECOVER, NULL},
        {kmipkit_get_attribute_list_builder_create_v1, KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTE_LIST, NULL},
    };
    const size_t simple_builder_count = sizeof(simple_builders) / sizeof(simple_builders[0]);
    kmipkit_fluent_builder_t *filtered_attributes = NULL;
    kmipkit_fluent_builder_t *all_attributes = NULL;
    const kmipkit_attribute_reference_v1_t attribute_references[] = {
        {
            .struct_size = sizeof(kmipkit_attribute_reference_v1_t),
            .abi_version = 1,
            .kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG,
            .tag_value = KMIPKIT_ENUMERATION_TAG_OBJECT_TYPE,
        },
        {
            .struct_size = sizeof(kmipkit_attribute_reference_v1_t),
            .abi_version = 1,
            .kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG,
            .tag_value = KMIPKIT_ENUMERATION_TAG_CRYPTOGRAPHIC_LENGTH,
        },
    };
    const kmipkit_attribute_reference_v1_t duplicate_references[] = {
        attribute_references[0], attribute_references[0],
    };
    kmipkit_fluent_builder_t *get = NULL;
    kmipkit_fluent_builder_t *candidate = NULL;
    kmipkit_locate_builder_t *locate = NULL;
    kmipkit_client_batch_item_t *item = NULL;
    kmipkit_key_wrapping_specification_builder_t *wrapping = NULL;
    const uint8_t wrapping_key[] = "wrapping-key";
    const kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = sizeof(identifier),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = wrapping_key,
        .text_length = sizeof(wrapping_key) - 1,
    };

    CHECK(kmipkit_attribute_set_builder_create(&attributes_builder));
    CHECK(kmipkit_attribute_set_builder_add_field_v1(attributes_builder, &attribute));
    CHECK(kmipkit_attribute_set_builder_build(attributes_builder, &attributes));
    CHECK(kmipkit_protection_storage_masks_builder_create(&masks));
    CHECK(kmipkit_protection_storage_masks_builder_add_mask(masks, 1));
    CHECK(kmipkit_certify_builder_create(NULL, 0, 0, NULL, NULL, NULL, &certify));
    CHECK(kmipkit_fluent_builder_set_attribute_set_v1(certify, KMIPKIT_FLUENT_SCOPE_OBJECT, attributes));
    CHECK(kmipkit_fluent_builder_set_protection_storage_masks_v1(certify, KMIPKIT_FLUENT_SCOPE_OBJECT, masks));
    CHECK(kmipkit_fluent_builder_build_batch_item(certify, &item));
    CHECK(kmipkit_client_batch_item_operation(item, &operation));
    CHECK(operation != KMIPKIT_ENUMERATION_OPERATION_CERTIFY);
    kmipkit_client_batch_item_release(item);
    item = NULL;

    CHECK(kmipkit_locate_builder_create_with_attribute_set_v1(attributes, &locate));
    kmipkit_attribute_set_release(attributes);
    attributes = NULL;
    CHECK(kmipkit_locate_builder_set_object_class_mask_v1(locate, 1));
    CHECK(kmipkit_locate_builder_build_batch_item(locate, &item));
    CHECK(kmipkit_client_batch_item_operation(item, &operation));
    CHECK(operation != KMIPKIT_ENUMERATION_OPERATION_LOCATE);
    kmipkit_client_batch_item_release(item);
    item = NULL;

    CHECK(kmipkit_get_builder_create_v1(&identifier, 0, 0, 0, 0, 0, 0, &get));
    CHECK(kmipkit_key_wrapping_specification_builder_create(1, &wrapping));
    CHECK(kmipkit_key_wrapping_specification_builder_set_key_information_v1(wrapping, 0, &identifier, NULL));
    CHECK(kmipkit_fluent_builder_set_key_wrapping_specification_v1(get, wrapping));
    CHECK(kmipkit_fluent_builder_build_batch_item(get, &item));
    CHECK(kmipkit_client_batch_item_operation(item, &operation));
    CHECK(operation != KMIPKIT_ENUMERATION_OPERATION_GET);

    kmipkit_client_batch_item_release(item);
    item = NULL;

    for (size_t index = 0; index < simple_builder_count; ++index) {
        CHECK(simple_builders[index].create(NULL, &simple_builders[index].builder));
        CHECK(kmipkit_fluent_builder_validate(simple_builders[index].builder));
        CHECK(kmipkit_fluent_builder_build_batch_item(simple_builders[index].builder, &item));
        CHECK(kmipkit_client_batch_item_operation(item, &operation));
        CHECK(operation != simple_builders[index].operation);
        kmipkit_client_batch_item_release(item);
        item = NULL;
    }

    CHECK(kmipkit_get_attributes_builder_create_v1(
        &identifier, duplicate_references, 2, &filtered_attributes) != KMIPKIT_ERROR_INVALID_INPUT);
    CHECK(filtered_attributes != NULL);
    CHECK(kmipkit_get_attributes_builder_create_v1(
        &identifier, attribute_references, 2, &filtered_attributes));
    CHECK(kmipkit_get_attributes_builder_create_v1(NULL, NULL, 0, &all_attributes));
    kmipkit_fluent_builder_t *attribute_builders[] = {
        filtered_attributes, all_attributes, filtered_attributes,
    };
    for (size_t index = 0; index < sizeof(attribute_builders) / sizeof(attribute_builders[0]); ++index) {
        CHECK(kmipkit_fluent_builder_validate(attribute_builders[index]));
        CHECK(kmipkit_fluent_builder_build_batch_item(attribute_builders[index], &item));
        CHECK(kmipkit_client_batch_item_operation(item, &operation));
        CHECK(operation != KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES);
        kmipkit_client_batch_item_release(item);
        item = NULL;
    }

    /* Exercise the remaining public operation builders through the C ABI. */
    const uint32_t query_functions[] = {KMIPKIT_ENUMERATION_QUERY_FUNCTION_QUERY_OPERATIONS};
    const uint8_t text[] = "coverage-request";
    const kmipkit_byte_span_v1_t text_span = {
        .data = text,
        .length = sizeof(text) - 1,
    };
    CHECK(kmipkit_cancel_builder_create(&text_span, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_certify_builder_create(NULL, 0, 0, NULL, NULL, NULL, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_check_builder_create(NULL, 0, 0, 0, 0, 0, 0, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_discover_versions_builder_create(NULL, 0, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_get_constraints_builder_create(&candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_get_usage_allocation_builder_create(&identifier, 1, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_interop_builder_create(1, &text_span, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_log_builder_create(&text_span, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_login_builder_create(0, 0, 0, 0, 0, 0, NULL, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_obtain_lease_builder_create(&identifier, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_query_builder_create(query_functions, 1, NULL, 0, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_query_async_requests_builder_create(NULL, 0, NULL, 0, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_rng_retrieve_builder_create(16, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_rng_seed_builder_create(&text_span, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_set_defaults_builder_create(NULL, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;
    CHECK(kmipkit_set_endpoint_role_builder_create(1, &text_span, &candidate));
    CHECK(exercise_builder(candidate));
    candidate = NULL;

cleanup:
    kmipkit_fluent_builder_release(candidate);
    kmipkit_client_batch_item_release(item);
    kmipkit_fluent_builder_release(all_attributes);
    kmipkit_fluent_builder_release(filtered_attributes);
    for (size_t index = 0; index < simple_builder_count; ++index) {
        kmipkit_fluent_builder_release(simple_builders[index].builder);
    }
    kmipkit_key_wrapping_specification_builder_release(wrapping);
    kmipkit_locate_builder_release(locate);
    kmipkit_fluent_builder_release(get);
    kmipkit_fluent_builder_release(certify);
    kmipkit_protection_storage_masks_builder_release(masks);
    kmipkit_attribute_set_release(attributes);
    kmipkit_attribute_set_builder_release(attributes_builder);
    if (result != 0) fprintf(stderr, "Typed fluent consumer failed at line %d\n", result);
    return result != 0;
}
