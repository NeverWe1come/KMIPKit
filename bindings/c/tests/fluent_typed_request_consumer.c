#include "kmipkit_fluent.h"

#include <stddef.h>
#include <stdio.h>

#define CHECK(call) do { if ((call) != 0) { result = __LINE__; goto cleanup; } } while (0)

static int exercise_builder(kmipkit_fluent_builder_t **candidate) {
    kmipkit_fluent_builder_t *builder = *candidate;
    *candidate = NULL;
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

    kmipkit_fluent_builder_t *dk_ph = NULL;
    kmipkit_fluent_builder_t *val_ext = NULL;
    kmipkit_fluent_builder_t *reg_ctx = NULL;
    kmipkit_attribute_set_builder_t *dk_attrs_builder = NULL;
    kmipkit_attribute_set_t *dk_attrs = NULL;
    kmipkit_ttlv_structure_t *empty_struct = NULL;
    kmipkit_ttlv_item_t *cert_item = NULL;
    kmipkit_derivation_parameters_builder_t *dp_builder = NULL;
    kmipkit_ttlv_structure_t *dp_struct = NULL;
    kmipkit_defaults_information_builder_t *di_builder = NULL;
    kmipkit_fluent_builder_t *sd_builder = NULL;
    kmipkit_fluent_builder_t *rp_builder = NULL;
    kmipkit_symmetric_key_builder_t *sym_builder = NULL;
    kmipkit_create_key_pair_builder_t *kp_builder = NULL;
    kmipkit_kmip30_operation_builder_t *deact_builder = NULL;
    kmipkit_client_batch_t *batch_out = NULL;
    kmipkit_ttlv_item_t *cred_obj_item = NULL;
    kmipkit_ttlv_structure_t *otp_cred_struct = NULL;
    kmipkit_ttlv_structure_t *otp_unwrapped = NULL;
    kmipkit_one_time_password_credential_t *otp_cred = NULL;
    kmipkit_ttlv_structure_view_t *otp_view = NULL;
    kmipkit_ttlv_item_t *f0 = NULL;
    kmipkit_ttlv_item_t *f1 = NULL;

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

    const kmipkit_fluent_field_v1_t dk_alg = {
        .tag = UINT32_C(0x00420028),
        .item_type = KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION,
        .number = 3,
    };
    const kmipkit_fluent_field_v1_t dk_len = {
        .tag = UINT32_C(0x0042002A),
        .item_type = KMIPKIT_TTLV_ITEM_TYPE_INTEGER,
        .number = 128,
    };
    CHECK(kmipkit_attribute_set_builder_create(&dk_attrs_builder));
    CHECK(kmipkit_attribute_set_builder_add_field_v1(dk_attrs_builder, &dk_alg));
    CHECK(kmipkit_attribute_set_builder_add_field_v1(dk_attrs_builder, &dk_len));
    CHECK(kmipkit_attribute_set_builder_build(dk_attrs_builder, &dk_attrs));
    CHECK(kmipkit_ttlv_structure_create(&empty_struct));
    CHECK(kmipkit_derive_key_builder_with_id_placeholder_v1(
        UINT32_C(2), UINT32_C(3), empty_struct, dk_attrs, &dk_ph));
    CHECK(kmipkit_fluent_builder_build_batch_item(dk_ph, &item));
    kmipkit_client_batch_item_release(item);
    item = NULL;
    CHECK(kmipkit_validate_builder_create(NULL, 0, NULL, 0, 0, 0, &val_ext));
    const kmipkit_fluent_field_v1_t ext_field = {
        .tag = UINT32_C(0x00540001),
        .item_type = KMIPKIT_TTLV_ITEM_TYPE_INTEGER,
        .number = 42,
    };
    CHECK(kmipkit_fluent_item_from_field_v1(&ext_field, &cert_item));
    CHECK(kmipkit_fluent_builder_add_extension_v1(val_ext, cert_item));
    CHECK(kmipkit_register_builder_create(UINT32_C(1), dk_attrs, empty_struct, NULL, &reg_ctx));
    CHECK(kmipkit_register_builder_set_opaque_object_context_v1(reg_ctx, 1U, UINT32_C(2)));

    /* Phase 2 C API verification: typed builders, KMIP 3.0 objects, OTP cred, envelope separation */

    const uint8_t iv_bytes[] = {1, 2, 3, 4};
    const uint8_t salt_bytes[] = {5, 6, 7, 8};
    const kmipkit_byte_span_v1_t iv_span = {iv_bytes, sizeof(iv_bytes)};
    const kmipkit_byte_span_v1_t salt_span = {salt_bytes, sizeof(salt_bytes)};
    CHECK(kmipkit_derivation_parameters_builder_create(&dp_builder));
    CHECK(kmipkit_derivation_parameters_builder_set_initialization_vector(dp_builder, &iv_span));
    CHECK(kmipkit_derivation_parameters_builder_set_salt(dp_builder, &salt_span));
    CHECK(kmipkit_derivation_parameters_builder_set_iteration_count(dp_builder, 1000));
    CHECK(kmipkit_derivation_parameters_builder_build(dp_builder, &dp_struct));
    CHECK(kmipkit_derive_key_builder_set_derivation_parameters_builder_v1(dk_ph, dp_builder));
    kmipkit_ttlv_structure_release(dp_struct);
    dp_struct = NULL;

    const uint32_t obj_type = UINT32_C(2);
    const uint8_t group_ref_bytes[] = "group-ref-1";
    const kmipkit_unique_identifier_v1_t group_link_ref = {
        .struct_size = sizeof(group_link_ref),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_REFERENCE,
        .text_data = group_ref_bytes,
        .text_length = sizeof(group_ref_bytes) - 1,
    };
    CHECK(kmipkit_defaults_information_builder_create(&di_builder));
    CHECK(kmipkit_defaults_information_builder_add_object_defaults_v1(
        di_builder, &obj_type, 1, 1, dk_attrs, &group_link_ref, 1));
    CHECK(kmipkit_set_defaults_builder_create(NULL, &sd_builder));
    CHECK(kmipkit_set_defaults_builder_set_defaults_information_builder_v1(sd_builder, di_builder));
    CHECK(kmipkit_fluent_builder_set_protocol_version_v1(sd_builder, 3, 0));
    CHECK(kmipkit_fluent_builder_validate(sd_builder));

    const uint8_t cert_bytes[] = {0x30, 0x82, 0x01, 0x00};
    const kmipkit_byte_span_v1_t cert_span = {cert_bytes, sizeof(cert_bytes)};
    CHECK(kmipkit_reprovision_builder_create(NULL, NULL, &rp_builder));
    CHECK(kmipkit_reprovision_builder_set_certificate_v1(rp_builder, UINT32_C(1), &cert_span));
    CHECK(kmipkit_reprovision_builder_set_certificate_request_v1(rp_builder, UINT32_C(1), &cert_span));
    CHECK(kmipkit_fluent_builder_set_ephemeral_v1(rp_builder, UINT32_C(1)));
    const uint8_t batch_id_bytes[] = "item-1";
    const kmipkit_byte_span_v1_t batch_id_span = {batch_id_bytes, sizeof(batch_id_bytes) - 1};
    const uint8_t corr_bytes[] = "corr-1";
    const kmipkit_byte_span_v1_t corr_span = {corr_bytes, sizeof(corr_bytes) - 1};
    CHECK(kmipkit_fluent_builder_set_unique_batch_item_id_v1(rp_builder, &batch_id_span));
    CHECK(kmipkit_fluent_builder_set_protocol_version_v1(rp_builder, 3, 0));
    CHECK(kmipkit_fluent_builder_set_request_time_stamp_v1(rp_builder, 1700000000000LL));
    CHECK(kmipkit_fluent_builder_set_batch_order_option_v1(rp_builder, 1));
    CHECK(kmipkit_fluent_builder_add_batch_error_continuation_option_v1(rp_builder, 1));
    CHECK(kmipkit_fluent_builder_set_client_correlation_value_v1(rp_builder, &corr_span));
    CHECK(kmipkit_fluent_builder_set_server_correlation_value_v1(rp_builder, &corr_span));
    CHECK(kmipkit_fluent_builder_set_maximum_response_size_v1(rp_builder, 4096));
    CHECK(kmipkit_fluent_builder_set_attestation_capable_indicator_v1(rp_builder, 1));
    CHECK(kmipkit_fluent_builder_add_attestation_type_v1(rp_builder, 1));
    CHECK(kmipkit_fluent_builder_set_asynchronous_indicator(rp_builder, 1));
    CHECK(kmipkit_fluent_builder_build_batch_v1(rp_builder, &batch_out));
    uint8_t ts_present = 0;
    int64_t ts_val = 0;
    CHECK(kmipkit_client_batch_request_time_stamp(batch_out, &ts_present, &ts_val));
    CHECK(ts_present != 1 || ts_val != 1700000000000LL);
    kmipkit_client_batch_release(batch_out);
    batch_out = NULL;

    CHECK(kmipkit_symmetric_key_builder_create(&sym_builder));
    CHECK(kmipkit_symmetric_key_builder_set_protection_storage_masks_builder_v1(sym_builder, masks));
    CHECK(kmipkit_create_key_pair_builder_create(&kp_builder));
    CHECK(kmipkit_create_key_pair_builder_set_common_protection_storage_masks_builder_v1(kp_builder, masks));
    CHECK(kmipkit_create_key_pair_builder_set_private_protection_storage_masks_builder_v1(kp_builder, masks));
    CHECK(kmipkit_create_key_pair_builder_set_public_protection_storage_masks_builder_v1(kp_builder, masks));

    const uint8_t reason_msg[] = "compromised";
    const kmipkit_byte_span_v1_t reason_span = {reason_msg, sizeof(reason_msg) - 1};
    CHECK(kmipkit_deactivate_builder_create(&identifier, &deact_builder));
    CHECK(kmipkit_kmip30_operation_builder_set_deactivation_reason_typed_v1(
        deact_builder, UINT32_C(4), &reason_span));
    CHECK(kmipkit_kmip30_operation_builder_set_protocol_version_v1(deact_builder, 3, 0));
    CHECK(kmipkit_kmip30_operation_builder_set_ephemeral_v1(deact_builder, UINT32_C(1)));
    CHECK(kmipkit_kmip30_operation_builder_build_batch_v1(deact_builder, &batch_out));
    kmipkit_client_batch_release(batch_out);
    batch_out = NULL;

    /* OTP Credential handle + KMIP 3.0 managed object constructor (15 = OTP Credential Object) */
    const uint8_t alice_bytes[] = "alice";
    const uint8_t otp_bytes[] = "123456";
    const kmipkit_fluent_field_v1_t otp_fields[] = {
        { .tag = UINT32_C(0x00420099), .item_type = KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING,
          .bytes = { alice_bytes, sizeof(alice_bytes) - 1 } },
        { .tag = UINT32_C(0x00420156), .item_type = KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING,
          .bytes = { otp_bytes, sizeof(otp_bytes) - 1 } },
    };
    CHECK(kmipkit_fluent_structure_from_fields_v1(otp_fields, 2, &otp_cred_struct));
    CHECK(kmipkit_one_time_password_credential_from_ttlv(otp_cred_struct, &otp_cred));
    otp_cred_struct = NULL;
    CHECK(kmipkit_one_time_password_credential_ttlv_view(otp_cred, &otp_view));
    kmipkit_ttlv_structure_view_release(otp_view);
    otp_view = NULL;
    CHECK(kmipkit_one_time_password_credential_into_ttlv(otp_cred, &otp_unwrapped));
    otp_cred = NULL;
    kmipkit_ttlv_structure_release(otp_unwrapped);
    otp_unwrapped = NULL;

    const kmipkit_fluent_field_v1_t otp_obj_fields[] = {
        { .tag = UINT32_C(0x004201A8), .item_type = KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, .number = 1 },
        { .tag = UINT32_C(0x004201AB), .item_type = KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING,
          .bytes = { iv_bytes, sizeof(iv_bytes) } },
    };
    CHECK(kmipkit_fluent_item_from_field_v1(&otp_obj_fields[0], &f0));
    CHECK(kmipkit_fluent_item_from_field_v1(&otp_obj_fields[1], &f1));
    kmipkit_ttlv_item_t *otp_obj_items[2] = { f0, f1 };
    CHECK(kmipkit_one_time_password_credential_from_fields(otp_obj_items, 2, &cred_obj_item));

    /* Exercise the remaining public operation builders through the C ABI. */
    const uint32_t query_functions[] = {KMIPKIT_ENUMERATION_QUERY_FUNCTION_QUERY_OPERATIONS};
    const uint8_t text[] = "coverage-request";
    const kmipkit_byte_span_v1_t text_span = {
        .data = text,
        .length = sizeof(text) - 1,
    };
    CHECK(kmipkit_cancel_builder_create(&text_span, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_certify_builder_create(NULL, 0, 0, NULL, NULL, NULL, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_check_builder_create(NULL, 0, 0, 0, 0, 0, 0, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_discover_versions_builder_create(NULL, 0, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_get_constraints_builder_create(&candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_get_usage_allocation_builder_create(&identifier, 1, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_interop_builder_create(1, &text_span, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_log_builder_create(&text_span, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_login_builder_create(0, 0, 0, 0, 0, 0, NULL, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_obtain_lease_builder_create(&identifier, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_query_builder_create(query_functions, 1, NULL, 0, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_query_async_requests_builder_create(NULL, 0, NULL, 0, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_rng_retrieve_builder_create(16, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_rng_seed_builder_create(&text_span, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_set_defaults_builder_create(NULL, &candidate));
    CHECK(exercise_builder(&candidate));
    CHECK(kmipkit_set_endpoint_role_builder_create(1, NULL, &candidate));
    CHECK(exercise_builder(&candidate));
    {
        static const uint8_t ref_name[] = "group-ref";
        static const uint8_t name_ref[] = "group-name";
        const kmipkit_unique_identifier_v1_t group_links[2] = {
            {
                .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
                .abi_version = 1,
                .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_REFERENCE,
                .text_data = ref_name,
                .text_length = sizeof(ref_name) - 1,
            },
            {
                .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
                .abi_version = 1,
                .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_NAME_REFERENCE,
                .text_data = name_ref,
                .text_length = sizeof(name_ref) - 1,
            },
        };
        const uint32_t object_types[1] = {2};
        const uint32_t operations[1] = {0x0A};
        CHECK(kmipkit_set_constraints_builder_create(NULL, &candidate));
        CHECK(kmipkit_set_constraints_builder_add_constraint_v2(
            candidate, object_types, 1, NULL, 0, group_links, 2, NULL));
        CHECK(exercise_builder(&candidate));
        CHECK(kmipkit_delegated_login_builder_create(NULL, 0, 0, 0, 0, 0, 0, NULL, &candidate));
        CHECK(kmipkit_delegated_login_builder_add_right_v2(
            candidate, operations, 1, &identifier, 1, NULL, 0, group_links, 2, 0, 0, 0, 0));
        CHECK(exercise_builder(&candidate));
        {
            static const uint8_t legacy_group_name[] = "legacy-group";
            static const uint8_t ext_corr[] = "ext-poll-corr";
            const kmipkit_byte_span_v1_t legacy_groups[1] = {
                {
                    .data = legacy_group_name,
                    .length = sizeof(legacy_group_name) - 1,
                },
            };
            const kmipkit_byte_span_v1_t poll_corr = {
                .data = ext_corr,
                .length = sizeof(ext_corr) - 1,
            };
            kmipkit_poll_request_t *poll_req = NULL;
            CHECK(kmipkit_poll_builder_create(&poll_corr, &candidate));
            CHECK(kmipkit_poll_builder_set_original_operation_v1(
                candidate, KMIPKIT_ENUMERATION_OPERATION_REVOKE));
            CHECK(exercise_builder(&candidate));
            CHECK(kmipkit_poll_request_create_with_original_operation_v1(
                ext_corr, sizeof(ext_corr) - 1, 1, KMIPKIT_ENUMERATION_OPERATION_REVOKE, &poll_req));
            kmipkit_poll_request_release(poll_req);

            /* KMIP 3.0 Set Constraints & Delegated Login reject legacy Object Group by default */
            CHECK(kmipkit_set_constraints_builder_create(NULL, &candidate));
            CHECK(kmipkit_set_constraints_builder_add_constraint_v2(
                candidate, object_types, 1, legacy_groups, 1, NULL, 0, NULL));
            CHECK(kmipkit_fluent_builder_set_protocol_version_v1(candidate, 3, 0));
            CHECK(kmipkit_fluent_builder_validate(candidate) != KMIPKIT_ERROR_INVALID_INPUT);
            CHECK(kmipkit_fluent_builder_allow_legacy_object_groups_v1(candidate, 1));
            CHECK(kmipkit_fluent_builder_validate(candidate));
            CHECK(exercise_builder(&candidate));

            CHECK(kmipkit_delegated_login_builder_create(NULL, 0, 0, 0, 0, 0, 0, NULL, &candidate));
            CHECK(kmipkit_delegated_login_builder_add_right_v2(
                candidate, operations, 1, &group_links[0], 1, legacy_groups, 1, NULL, 0, 0, 0, 0, 0));
            CHECK(kmipkit_fluent_builder_set_protocol_version_v1(candidate, 3, 0));
            CHECK(kmipkit_fluent_builder_validate(candidate) != KMIPKIT_ERROR_INVALID_INPUT);
            CHECK(kmipkit_fluent_builder_allow_legacy_object_groups_v1(candidate, 1));
            CHECK(kmipkit_fluent_builder_validate(candidate));
            CHECK(exercise_builder(&candidate));
        }
    }

    {
        kmipkit_client_batch_item_response_t *s2c_resp = NULL;
        kmipkit_protocol_version_v1_t pv = {2, 1};
        uint32_t qfn = 1;
        if (kmipkit_role_reversed_session_set_extension_registry_v1(NULL, NULL) == 0 ||
            kmipkit_role_reversed_session_send_discover_versions_v1(NULL, pv, &pv, 1, NULL, 1000, &s2c_resp) == 0 ||
            kmipkit_role_reversed_session_send_notify_v1(NULL, pv, &identifier, NULL, NULL, 0, NULL, 1000, &s2c_resp) == 0 ||
            kmipkit_role_reversed_session_send_put_v1(NULL, pv, 1, &identifier, NULL, NULL, NULL, NULL, 1000, &s2c_resp) == 0 ||
            kmipkit_role_reversed_session_send_query_v1(NULL, pv, &qfn, 1, NULL, 1000, &s2c_resp) == 0 ||
            kmipkit_role_reversed_session_send_set_endpoint_role_v1(NULL, pv, 1, NULL, 1000, &s2c_resp) == 0) {
            result = __LINE__;
            goto cleanup;
        }
    }

cleanup:
    kmipkit_ttlv_item_release(f0);
    kmipkit_ttlv_item_release(f1);
    kmipkit_fluent_builder_release(candidate);
    kmipkit_ttlv_item_release(cred_obj_item);
    kmipkit_ttlv_structure_release(otp_unwrapped);
    kmipkit_ttlv_structure_view_release(otp_view);
    kmipkit_one_time_password_credential_release(otp_cred);
    kmipkit_ttlv_structure_release(otp_cred_struct);
    kmipkit_client_batch_release(batch_out);
    kmipkit_kmip30_operation_builder_release(deact_builder);
    kmipkit_create_key_pair_builder_release(kp_builder);
    kmipkit_symmetric_key_builder_release(sym_builder);
    kmipkit_fluent_builder_release(rp_builder);
    kmipkit_fluent_builder_release(sd_builder);
    kmipkit_defaults_information_builder_release(di_builder);
    kmipkit_ttlv_structure_release(dp_struct);
    kmipkit_derivation_parameters_builder_release(dp_builder);
    kmipkit_ttlv_item_release(cert_item);
    kmipkit_fluent_builder_release(reg_ctx);
    kmipkit_fluent_builder_release(val_ext);
    kmipkit_fluent_builder_release(dk_ph);
    kmipkit_attribute_set_release(dk_attrs);
    kmipkit_attribute_set_builder_release(dk_attrs_builder);
    kmipkit_ttlv_structure_release(empty_struct);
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
