#include "kmipkit_fluent.h"

#include <stddef.h>
#include <stdio.h>

#define CHECK(call) do { if ((call) != 0) { result = __LINE__; goto cleanup; } } while (0)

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
    kmipkit_fluent_builder_t *get = NULL;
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

cleanup:
    kmipkit_client_batch_item_release(item);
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
