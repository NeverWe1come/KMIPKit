#include "kmipkit_fluent.h"
#include "live_driver.h"

#ifdef KMIPKIT_C_GENERIC_TLS
#include "generic_tls.h"
#include "generic_wire.h"
#include <openssl/crypto.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef KMIPKIT_C_VERSION_PROPAGATION_AVAILABLE
#define KMIPKIT_C_VERSION_PROPAGATION_AVAILABLE 0
#endif

#define KMIP_MAX_REQUEST_BYTES UINT64_C(16777216)

static kmipkit_byte_span_v1_t borrowed_span(const char *text) {
    kmipkit_byte_span_v1_t span = {0};
    if (text) {
        span.data = (const uint8_t *)text;
        span.length = (uint64_t)strlen(text);
    }
    return span;
}

static kmipkit_timeout_limit_v1_t bounded_timeout(uint64_t seconds) {
    kmipkit_timeout_limit_v1_t timeout = {
        .kind = KMIPKIT_TRANSPORT_TIMEOUT_BOUNDED,
        .reserved = 0,
        .seconds = seconds,
        .nanoseconds = 0,
        .reserved2 = 0
    };
    return timeout;
}

static bool parse_version(const char *text, int32_t *major, int32_t *minor) {
    if (strcmp(text, "3.0") == 0) {
        *major = 3;
        *minor = 0;
        return true;
    }
    if (strcmp(text, "2.0") == 0) {
        *major = 2;
        *minor = 0;
        return true;
    }
    if (strcmp(text, "2.1") == 0) {
        *major = 2;
        *minor = 1;
        return true;
    }
    return false;
}

static bool parse_attribute_reference_tag(const char *text, uint32_t *out_tag) {
    if (!text || text[0] == '\0' || !out_tag) return false;
    char *end = NULL;
    unsigned long value = strtoul(text, &end, 16);
    if (end == text || *end != '\0' || value == 0 || value > UINT32_C(0xFFFFFF)) return false;
    *out_tag = (uint32_t)value;
    return true;
}

static bool parse_attribute_response_type(const char *text, uint8_t *out_type) {
    if (!text || text[0] == '\0' || !out_type) return false;
    char *end = NULL;
    unsigned long value = strtoul(text, &end, 10);
    if (end == text || *end != '\0' || value < KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE ||
        value > KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME_EXTENDED) return false;
    *out_type = (uint8_t)value;
    return true;
}

static bool parse_wire_encoding(const char *text, uint32_t *encoding) {
    if (strcmp(text, "TTLV") == 0) *encoding = KMIPKIT_WIRE_ENCODING_TTLV;
    else if (strcmp(text, "JSON") == 0) *encoding = KMIPKIT_WIRE_ENCODING_JSON;
    else if (strcmp(text, "XML") == 0) *encoding = KMIPKIT_WIRE_ENCODING_XML;
    else return false;
    return true;
}

static void set_error(char *error, size_t capacity, const char *message, int32_t status) {
    if (error && capacity > 0) {
        if (status == 0) snprintf(error, capacity, "%s", message);
        else snprintf(error, capacity, "%s (KMIPKit status %d)", message, status);
    }
}

static bool append_ttlv_value(kmip_live_client_t *client,
                              kmipkit_ttlv_structure_t **structure,
                              uint32_t raw_tag_value,
                              kmipkit_ttlv_value_t **value) {
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    kmipkit_ttlv_item_t *item = NULL;
    kmipkit_ttlv_structure_t *updated = NULL;
    int32_t status = kmipkit_ttlv_raw_tag_create(raw_tag_value, &raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag);
    if (status == 0) {
        status = kmipkit_ttlv_item_create(tag, *value, client->limits, &item);
        *value = NULL;
    }
    if (status == 0) {
        status = kmipkit_ttlv_structure_with_item(*structure, item, client->limits, &updated);
        *structure = NULL;
        item = NULL;
        if (status == 0) {
            *structure = updated;
            updated = NULL;
        }
    }
    if (item) kmipkit_ttlv_item_release(item);
    if (updated) kmipkit_ttlv_structure_release(updated);
    if (tag) kmipkit_tag_release(tag);
    if (raw_tag) kmipkit_raw_tag_release(raw_tag);
    return status == 0;
}

static bool append_secret_text(kmip_live_client_t *client,
                               kmipkit_ttlv_structure_t **structure,
                               uint32_t raw_tag,
                               const char *text) {
    kmipkit_secret_text_t *secret = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    int32_t status = kmipkit_secret_text_create((const uint8_t *)text,
                                                (uint64_t)strlen(text), &secret);
    if (status == 0) {
        status = kmipkit_secret_text_into_ttlv_value(secret, &value);
        secret = NULL;
    }
    bool appended = status == 0 && append_ttlv_value(client, structure, raw_tag, &value);
    if (secret) kmipkit_secret_text_release(secret);
    if (value) kmipkit_ttlv_value_release(value);
    return appended;
}

static bool structure_into_value(kmip_live_client_t *client,
                                 kmipkit_ttlv_structure_t **structure,
                                 kmipkit_ttlv_value_t **value) {
    int32_t status = kmipkit_ttlv_value_structure(*structure, client->limits, value);
    *structure = NULL;
    return status == 0;
}

static bool create_cryptographic_key_attributes(kmip_live_client_t *client,
                                               uint32_t algorithm,
                                               int32_t length,
                                               kmipkit_ttlv_structure_t **out_attributes) {
    int32_t status = kmipkit_ttlv_structure_create(out_attributes);
    kmipkit_ttlv_value_t *value = NULL;
    bool valid = status == 0 && kmipkit_ttlv_value_enumeration(algorithm, &value) == 0 &&
        append_ttlv_value(client, out_attributes, UINT32_C(0x420028), &value) &&
        kmipkit_ttlv_value_integer(length, &value) == 0 &&
        append_ttlv_value(client, out_attributes, UINT32_C(0x42002A), &value);
    if (value) kmipkit_ttlv_value_release(value);
    if (!valid && *out_attributes) {
        kmipkit_ttlv_structure_release(*out_attributes);
        *out_attributes = NULL;
    }
    return valid;
}

static bool create_symmetric_key_attributes(kmip_live_client_t *client,
                                            kmipkit_ttlv_structure_t **out_attributes) {
    return create_cryptographic_key_attributes(
        client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, 128, out_attributes);
}

static bool create_rsa_key_attributes(kmip_live_client_t *client,
                                      kmipkit_ttlv_structure_t **out_attributes) {
    return create_cryptographic_key_attributes(
        client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, out_attributes);
}

static bool create_export_key_wrapping_specification(
    kmip_live_client_t *client,
    kmipkit_ttlv_structure_t **out_specification) {
    kmipkit_ttlv_structure_t *key_information = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    if (kmipkit_ttlv_structure_create(out_specification) != 0 ||
        kmipkit_ttlv_structure_create(&key_information) != 0) {
        if (*out_specification) kmipkit_ttlv_structure_release(*out_specification);
        if (key_information) kmipkit_ttlv_structure_release(key_information);
        *out_specification = NULL;
        return false;
    }
    bool valid = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_WRAPPING_METHOD_ENCRYPT, &value) == 0 &&
        append_ttlv_value(client, out_specification, UINT32_C(0x42009E), &value) &&
        append_secret_text(client, &key_information, UINT32_C(0x420094),
                           "fixture-wrapping-key") &&
        structure_into_value(client, &key_information, &value) &&
        append_ttlv_value(client, out_specification, UINT32_C(0x420036), &value);
    if (value) kmipkit_ttlv_value_release(value);
    if (key_information) kmipkit_ttlv_structure_release(key_information);
    if (!valid && *out_specification) {
        kmipkit_ttlv_structure_release(*out_specification);
        *out_specification = NULL;
    }
    return valid;
}

static bool item_view_has_tag(kmipkit_ttlv_item_view_t *item,
                              uint32_t expected_tag,
                              uint8_t expected_type,
                              kmipkit_ttlv_value_view_t **out_value) {
    kmipkit_tag_t *tag = NULL;
    uint32_t raw_tag = 0;
    uint8_t item_type = 0;
    bool valid = kmipkit_ttlv_item_view_tag(item, &tag) == 0 &&
        kmipkit_ttlv_tag_value(tag, &raw_tag) == 0 &&
        kmipkit_ttlv_item_view_type(item, &item_type) == 0 &&
        raw_tag == expected_tag && item_type == expected_type;
    if (tag) kmipkit_tag_release(tag);
    if (valid && out_value) valid = kmipkit_ttlv_item_view_value(item, out_value) == 0;
    return valid;
}

static int32_t register_payload_identifier_status(
    kmipkit_ttlv_structure_view_t *payload_view,
    const kmipkit_unique_identifier_v1_t *expected_identifier) {
    if (!payload_view || !expected_identifier ||
        expected_identifier->kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
        !expected_identifier->text_data || expected_identifier->text_length == 0) {
        return KMIPKIT_ERROR_INVALID_INPUT;
    }
    uint64_t item_count = 0;
    int32_t status = kmipkit_ttlv_structure_view_item_count(payload_view, &item_count);
    bool identifier_found = false;
    bool identifier_matches = false;
    for (uint64_t index = 0; status == 0 && index < item_count; ++index) {
        kmipkit_ttlv_item_view_t *item_view = NULL;
        kmipkit_ttlv_value_view_t *value_view = NULL;
        status = kmipkit_ttlv_structure_view_item_at(payload_view, index, &item_view);
        if (status == 0 && item_view_has_tag(item_view, UINT32_C(0x420094),
                                              KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING, &value_view)) {
            if (identifier_found) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            } else {
                identifier_found = true;
                uint64_t value_length = 0;
                status = kmipkit_ttlv_value_view_byte_length(value_view, &value_length);
                identifier_matches = status == 0 &&
                    value_length == expected_identifier->text_length;
                if (status == 0 && !identifier_matches) status = KMIPKIT_ERROR_INVALID_INPUT;
                for (uint64_t byte_index = 0; status == 0 && byte_index < value_length; ++byte_index) {
                    uint8_t byte = 0;
                    status = kmipkit_ttlv_value_view_byte_at(value_view, byte_index, &byte);
                    identifier_matches = status == 0 &&
                        byte == expected_identifier->text_data[byte_index];
                    if (status == 0 && !identifier_matches) status = KMIPKIT_ERROR_INVALID_INPUT;
                }
            }
        }
        if (value_view) kmipkit_ttlv_value_view_release(value_view);
        if (item_view) kmipkit_ttlv_item_view_release(item_view);
    }
    if (status == 0 && (!identifier_found || !identifier_matches)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    return status;
}

typedef int32_t (*client_response_ttlv_accessor_t)(
    kmipkit_client_batch_item_response_t *, uint8_t *, kmipkit_ttlv_structure_t **);

/* A successful response item includes Operation, Result Status, its batch ID, and payload. */
static const uint64_t COMPLETE_RESPONSE_ITEM_TTLV_FIELD_COUNT = UINT64_C(4);

static bool response_ttlv_matches_identifier(
    kmipkit_client_batch_item_response_t *response_item,
    client_response_ttlv_accessor_t accessor,
    const kmipkit_unique_identifier_v1_t *expected_identifier,
    int32_t *out_status) {
    if (!out_status) return false;
    *out_status = KMIPKIT_ERROR_INVALID_INPUT;
    if (!response_item || !expected_identifier ||
        expected_identifier->kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
        !expected_identifier->text_data || expected_identifier->text_length == 0) {
        return false;
    }
    uint8_t present = 0;
    kmipkit_ttlv_structure_t *structure = NULL;
    kmipkit_ttlv_structure_view_t *structure_view = NULL;
    int32_t status = accessor(response_item, &present, &structure);
    if (status == 0 && (!present || !structure)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view(structure, &structure_view);
    uint64_t item_count = 0;
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(structure_view, &item_count);
    bool payload_found = false;
    for (uint64_t index = 0; status == 0 && index < item_count; ++index) {
        kmipkit_ttlv_item_view_t *item_view = NULL;
        kmipkit_ttlv_value_view_t *value_view = NULL;
        kmipkit_ttlv_structure_view_t *payload_view = NULL;
        status = kmipkit_ttlv_structure_view_item_at(structure_view, index, &item_view);
        if (status == 0 && item_view_has_tag(item_view, UINT32_C(0x42007C),
                                              KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &value_view)) {
            if (payload_found) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            } else {
                payload_found = true;
                status = kmipkit_ttlv_value_view_structure(value_view, &payload_view);
                if (status == 0) status = register_payload_identifier_status(
                    payload_view, expected_identifier);
            }
        }
        if (payload_view) kmipkit_ttlv_structure_view_release(payload_view);
        if (value_view) kmipkit_ttlv_value_view_release(value_view);
        if (item_view) kmipkit_ttlv_item_view_release(item_view);
    }
    if (status == 0 && !payload_found) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (structure_view) kmipkit_ttlv_structure_view_release(structure_view);
    if (structure) kmipkit_ttlv_structure_release(structure);
    *out_status = status;
    return status == 0;
}

static bool attributes_match_created_symmetric_key(kmipkit_ttlv_structure_t *attributes) {
    kmipkit_ttlv_structure_view_t *view = NULL;
    uint64_t count = 0;
    bool valid = attributes && kmipkit_ttlv_structure_view(attributes, &view) == 0 &&
        kmipkit_ttlv_structure_view_item_count(view, &count) == 0;
    bool algorithm_found = false;
    bool length_found = false;
    for (uint64_t index = 0; valid && index < count; ++index) {
        kmipkit_ttlv_item_view_t *item = NULL;
        if (kmipkit_ttlv_structure_view_item_at(view, index, &item) != 0) {
            valid = false;
            break;
        }
        kmipkit_ttlv_value_view_t *value = NULL;
        if (item_view_has_tag(item, UINT32_C(0x420028),
                              KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &value)) {
            uint32_t actual = 0;
            algorithm_found = kmipkit_ttlv_value_view_enumeration(value, &actual) == 0 &&
                actual == KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES;
        } else if (item_view_has_tag(item, UINT32_C(0x42002A),
                                     KMIPKIT_TTLV_ITEM_TYPE_INTEGER, &value)) {
            int32_t actual = 0;
            length_found = kmipkit_ttlv_value_view_integer(value, &actual) == 0 && actual == 128;
        }
        if (value) kmipkit_ttlv_value_view_release(value);
        kmipkit_ttlv_item_view_release(item);
    }
    if (view) kmipkit_ttlv_structure_view_release(view);
    return valid && algorithm_found && length_found;
}

static bool attributes_contain_value(kmipkit_ttlv_structure_t *attributes,
                                     uint32_t expected_tag,
                                     uint8_t expected_type,
                                     uint32_t expected_enumeration,
                                     int32_t expected_integer) {
    kmipkit_ttlv_structure_view_t *view = NULL;
    uint64_t count = 0;
    bool valid = attributes && kmipkit_ttlv_structure_view(attributes, &view) == 0 &&
        kmipkit_ttlv_structure_view_item_count(view, &count) == 0;
    bool expected_value_found = false;
    for (uint64_t index = 0; valid && index < count; ++index) {
        kmipkit_ttlv_item_view_t *item = NULL;
        if (kmipkit_ttlv_structure_view_item_at(view, index, &item) != 0) {
            valid = false;
            break;
        }
        kmipkit_ttlv_value_view_t *value = NULL;
        if (item_view_has_tag(item, expected_tag, expected_type, &value)) {
            if (expected_type == KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION) {
                uint32_t actual = 0;
                expected_value_found = kmipkit_ttlv_value_view_enumeration(value, &actual) == 0 &&
                    actual == expected_enumeration;
            } else if (expected_type == KMIPKIT_TTLV_ITEM_TYPE_INTEGER) {
                int32_t actual = 0;
                expected_value_found = kmipkit_ttlv_value_view_integer(value, &actual) == 0 &&
                    actual == expected_integer;
            }
        }
        if (value) kmipkit_ttlv_value_view_release(value);
        kmipkit_ttlv_item_view_release(item);
    }
    if (view) kmipkit_ttlv_structure_view_release(view);
    return valid && expected_value_found;
}

static bool attributes_contain_typed_tag(kmipkit_ttlv_structure_t *attributes,
                                         uint32_t expected_tag,
                                         uint8_t expected_type) {
    kmipkit_ttlv_structure_view_t *view = NULL;
    uint64_t count = 0;
    bool valid = attributes && kmipkit_ttlv_structure_view(attributes, &view) == 0 &&
        kmipkit_ttlv_structure_view_item_count(view, &count) == 0;
    bool found = false;
    for (uint64_t index = 0; valid && index < count; ++index) {
        kmipkit_ttlv_item_view_t *item = NULL;
        kmipkit_ttlv_value_view_t *value = NULL;
        if (kmipkit_ttlv_structure_view_item_at(view, index, &item) != 0) {
            valid = false;
            break;
        }
        found = item_view_has_tag(item, expected_tag, expected_type, &value);
        if (value) kmipkit_ttlv_value_view_release(value);
        kmipkit_ttlv_item_view_release(item);
        if (found) break;
    }
    if (view) kmipkit_ttlv_structure_view_release(view);
    return valid && found;
}

static bool attributes_contain_field_list(kmipkit_ttlv_structure_t *attributes,
                                          const char *field_list) {
    if (!field_list || field_list[0] == '\0' ||
        strlen(field_list) >= KMIP_MAX_NAME_LEN) return false;
    char remaining[KMIP_MAX_NAME_LEN];
    memcpy(remaining, field_list, strlen(field_list) + 1);
    size_t field_count = 0;
    char *field = remaining;
    while (field && *field) {
        char *next = strchr(field, ',');
        if (next) *next++ = '\0';
        char *separator = strchr(field, ':');
        if (!separator || separator == field || separator[1] == '\0') return false;
        *separator++ = '\0';
        uint32_t tag = 0;
        uint8_t item_type = 0;
        if (!parse_attribute_reference_tag(field, &tag) ||
            !parse_attribute_response_type(separator, &item_type) ||
            !attributes_contain_typed_tag(attributes, tag, item_type)) return false;
        ++field_count;
        field = next;
    }
    return field_count > 0;
}

static bool text_value_matches(kmipkit_ttlv_value_view_t *value,
                               const uint8_t *expected,
                               uint64_t expected_length) {
    uint8_t item_type = 0;
    uint64_t actual_length = 0;
    if (!value || (!expected && expected_length != 0) ||
        kmipkit_ttlv_value_view_type(value, &item_type) != 0 ||
        item_type != KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING ||
        kmipkit_ttlv_value_view_byte_length(value, &actual_length) != 0 ||
        actual_length != expected_length) return false;
    for (uint64_t index = 0; index < actual_length; ++index) {
        uint8_t actual_byte = 0;
        if (kmipkit_ttlv_value_view_byte_at(value, index, &actual_byte) != 0 ||
            actual_byte != expected[index]) return false;
    }
    return true;
}

static bool byte_value_matches(kmipkit_ttlv_value_view_t *value,
                               const uint8_t *expected,
                               uint64_t expected_length) {
    uint8_t item_type = 0;
    uint64_t actual_length = 0;
    if (!value || (!expected && expected_length != 0) ||
        kmipkit_ttlv_value_view_type(value, &item_type) != 0 ||
        item_type != KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING ||
        kmipkit_ttlv_value_view_byte_length(value, &actual_length) != 0 ||
        actual_length != expected_length) return false;
    for (uint64_t index = 0; index < actual_length; ++index) {
        uint8_t actual_byte = 0;
        if (kmipkit_ttlv_value_view_byte_at(value, index, &actual_byte) != 0 ||
            actual_byte != expected[index]) return false;
    }
    return true;
}

static bool structure_view_has_text(kmipkit_ttlv_structure_view_t *structure,
                                    uint32_t tag,
                                    const uint8_t *expected,
                                    uint64_t expected_length) {
    uint64_t count = 0;
    if (!structure || kmipkit_ttlv_structure_view_item_count(structure, &count) != 0) return false;
    for (uint64_t index = 0; index < count; ++index) {
        kmipkit_ttlv_item_view_t *item = NULL;
        kmipkit_ttlv_value_view_t *value = NULL;
        if (kmipkit_ttlv_structure_view_item_at(structure, index, &item) != 0) return false;
        bool matches = item_view_has_tag(item, tag, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING, &value) &&
            text_value_matches(value, expected, expected_length);
        if (value) kmipkit_ttlv_value_view_release(value);
        kmipkit_ttlv_item_view_release(item);
        if (matches) return true;
    }
    return false;
}

static bool attribute_reference_name_matches(kmipkit_ttlv_item_view_t *item,
                                             const kmipkit_attribute_reference_v1_t *reference) {
    kmipkit_ttlv_value_view_t *value = NULL;
    kmipkit_ttlv_structure_view_t *structure = NULL;
    bool matches = reference && reference->kind == KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME &&
        reference->vendor_identification_data && reference->attribute_name_data &&
        item_view_has_tag(item, UINT32_C(0x42013B), KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &value) &&
        kmipkit_ttlv_value_view_structure(value, &structure) == 0 &&
        structure_view_has_text(structure, UINT32_C(0x42009D),
                                reference->vendor_identification_data,
                                reference->vendor_identification_length) &&
        structure_view_has_text(structure, UINT32_C(0x42000A),
                                reference->attribute_name_data,
                                reference->attribute_name_length);
    if (structure) kmipkit_ttlv_structure_view_release(structure);
    if (value) kmipkit_ttlv_value_view_release(value);
    return matches;
}

static bool same_text_identifier(const kmipkit_unique_identifier_v1_t *left,
                                 const kmipkit_unique_identifier_v1_t *right) {
    return left->kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING &&
        right->kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING &&
        left->text_length == right->text_length &&
        left->text_data != NULL && right->text_data != NULL &&
        memcmp(left->text_data, right->text_data, (size_t)left->text_length) == 0;
}

static int32_t set_batch_item_id(kmipkit_client_batch_item_t **item, const char *id) {
    kmipkit_client_batch_item_t *identified_item = NULL;
    int32_t status = kmipkit_client_batch_item_with_unique_batch_item_id(
        *item, (const uint8_t *)id, (uint64_t)strlen(id), &identified_item);
    if (status == 0) *item = identified_item;
    return status;
}

static bool request_item_is_valid(kmipkit_client_batch_item_t *item,
                                  char *diagnostic,
                                  size_t diagnostic_capacity) {
    kmipkit_validation_report_t *report = NULL;
    uint8_t is_valid = 0;
    int32_t status = kmipkit_client_batch_item_validation_report(item, &report);
    if (status == 0) status = kmipkit_validation_report_is_valid(report, &is_valid);
    if (status != 0) {
        snprintf(diagnostic, diagnostic_capacity,
                 "KMIPKit request validation failed with status %d", status);
        if (report) kmipkit_validation_report_release(report);
        return false;
    }
    if (is_valid) {
        kmipkit_validation_report_release(report);
        return true;
    }
    uint64_t issue_count = 0;
    if (kmipkit_validation_report_issue_count(report, &issue_count) == 0 && issue_count > 0) {
        kmipkit_validation_issue_view_v1_t issue = {
            .struct_size = (uint32_t)sizeof(kmipkit_validation_issue_view_v1_t),
            .abi_version = 1
        };
        if (kmipkit_validation_report_issue_at_v1(report, 0, &issue) == 0 &&
            issue.code.data && issue.code.length <= 120 &&
            issue.path.data && issue.path.length <= 160) {
            snprintf(diagnostic, diagnostic_capacity,
                     "KMIPKit rejected request schema code=%.*s path=%.*s",
                     (int)issue.code.length, (const char *)issue.code.data,
                     (int)issue.path.length, (const char *)issue.path.data);
        } else {
            snprintf(diagnostic, diagnostic_capacity,
                     "KMIPKit rejected request schema with %llu finding(s)",
                     (unsigned long long)issue_count);
        }
    } else {
        snprintf(diagnostic, diagnostic_capacity,
                 "KMIPKit rejected request schema without a readable finding");
    }
    kmipkit_validation_report_release(report);
    return false;
}

static bool response_ttlv_matches_field_count(
    kmipkit_client_batch_item_response_t *response_item,
    client_response_ttlv_accessor_t accessor,
    uint64_t expected_field_count,
    int32_t *out_status) {
    uint8_t present = 0;
    kmipkit_ttlv_structure_t *structure = NULL;
    kmipkit_ttlv_structure_view_t *view = NULL;
    uint64_t field_count = 0;
    int32_t status = accessor(response_item, &present, &structure);
    if (status == 0 && present && structure) {
        status = kmipkit_ttlv_structure_view(structure, &view);
    }
    if (status == 0 && present && view) {
        status = kmipkit_ttlv_structure_view_item_count(view, &field_count);
    }
    bool matches = status == 0 && present && structure && view &&
        field_count == expected_field_count;
    if (view) kmipkit_ttlv_structure_view_release(view);
    if (structure) kmipkit_ttlv_structure_release(structure);
    *out_status = status;
    return matches;
}

static bool get_attribute_list_response_matches_key(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    uint8_t present = 0;
    kmipkit_unique_identifier_v1_t response_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    uint64_t reference_count = 0;
    int32_t status = kmipkit_client_batch_item_response_get_attribute_list(
        response_item, &present, &response_identifier, NULL, 0, &reference_count);
    bool valid = status == 0 && present && reference_count > 0 &&
        reference_count <= UINT64_C(4096) &&
        same_text_identifier(created_identifier, &response_identifier);
    kmipkit_attribute_reference_v1_t *references = NULL;
    if (valid) {
        references = calloc((size_t)reference_count, sizeof(*references));
        valid = references != NULL;
        if (!valid) status = KMIPKIT_ERROR_RESOURCE_LIMIT;
    }
    for (uint64_t index = 0; valid && index < reference_count; ++index) {
        references[index].struct_size = (uint32_t)sizeof(kmipkit_attribute_reference_v1_t);
        references[index].abi_version = 1;
    }
    uint64_t copied_reference_count = 0;
    if (valid) {
        status = kmipkit_client_batch_item_response_get_attribute_list(
            response_item, &present, &response_identifier, references,
            reference_count, &copied_reference_count);
        valid = status == 0 && present && copied_reference_count == reference_count &&
            same_text_identifier(created_identifier, &response_identifier);
    }
    bool algorithm_found = false;
    bool length_found = false;
    for (uint64_t index = 0; valid && index < copied_reference_count; ++index) {
        if (references[index].kind == KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG &&
            references[index].tag_value == UINT32_C(0x420028)) algorithm_found = true;
        if (references[index].kind == KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG &&
            references[index].tag_value == UINT32_C(0x42002A)) length_found = true;
    }
    free(references);
    if (valid) valid = response_ttlv_matches_field_count(
        response_item, kmipkit_client_batch_item_response_get_attribute_list_payload_ttlv,
        copied_reference_count + 1, &status);
    *out_status = status;
    return valid && algorithm_found && length_found;
}

static bool destroy_response_matches_key(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    uint8_t present = 0;
    kmipkit_unique_identifier_v1_t destroyed_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    *out_status = kmipkit_client_batch_item_response_destroy(
        response_item, &present, &destroyed_identifier);
    return *out_status == 0 && present &&
        same_text_identifier(created_identifier, &destroyed_identifier);
}

static bool archive_response_matches_key(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    uint8_t present = 0;
    kmipkit_unique_identifier_v1_t archived_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    *out_status = kmipkit_client_batch_item_response_archive(
        response_item, &present, &archived_identifier);
    return *out_status == 0 && present &&
        same_text_identifier(created_identifier, &archived_identifier);
}

static bool recover_response_matches_key(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    uint8_t present = 0;
    kmipkit_unique_identifier_v1_t recovered_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    *out_status = kmipkit_client_batch_item_response_recover(
        response_item, &present, &recovered_identifier);
    return *out_status == 0 && present &&
        same_text_identifier(created_identifier, &recovered_identifier);
}

static bool structure_view_find_value(kmipkit_ttlv_structure_view_t *structure,
                                      uint32_t expected_tag,
                                      uint8_t expected_type,
                                      kmipkit_ttlv_value_view_t **out_value);

static bool export_response_matches_created_key(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    /* OASIS KMIP v2.0 §6.1.18 Table 203 and v2.1 §6.1.18 Table 218. */
    uint8_t present = 0;
    uint8_t payload_present = 0;
    uint32_t object_type = 0;
    kmipkit_unique_identifier_v1_t response_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_ttlv_structure_t *any_object = NULL;
    kmipkit_ttlv_structure_view_t *any_object_view = NULL;
    kmipkit_ttlv_structure_view_t *symmetric_key_view = NULL;
    kmipkit_ttlv_structure_view_t *key_block_view = NULL;
    kmipkit_ttlv_structure_view_t *key_value_view = NULL;
    kmipkit_ttlv_value_view_t *symmetric_key_value = NULL;
    kmipkit_ttlv_value_view_t *key_block_value = NULL;
    kmipkit_ttlv_value_view_t *key_value_value = NULL;
    kmipkit_ttlv_value_view_t *algorithm_value = NULL;
    kmipkit_ttlv_value_view_t *key_material = NULL;
    int32_t status = kmipkit_client_batch_item_response_export(
        response_item, &present, &payload_present, &object_type,
        &response_identifier, &attributes, &any_object);
    bool valid = status == 0 && present && payload_present &&
        object_type == KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY &&
        same_text_identifier(created_identifier, &response_identifier) &&
        attributes && any_object &&
        attributes_contain_value(attributes, UINT32_C(0x420028),
            KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION,
            KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, 0) &&
        attributes_contain_value(attributes, UINT32_C(0x42002A),
            KMIPKIT_TTLV_ITEM_TYPE_INTEGER, 0, 128);
    if (status == 0) valid = valid && response_ttlv_matches_field_count(
        response_item, kmipkit_client_batch_item_response_export_ttlv, 4, &status);
    if (valid) status = kmipkit_ttlv_structure_view(any_object, &any_object_view);
    uint64_t object_count = 0;
    if (status == 0 && any_object_view)
        status = kmipkit_ttlv_structure_view_item_count(any_object_view, &object_count);
    valid = valid && status == 0 && object_count == 1 &&
        structure_view_find_value(any_object_view, UINT32_C(0x42008F),
            KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &symmetric_key_value);
    if (valid) status = kmipkit_ttlv_value_view_structure(
        symmetric_key_value, &symmetric_key_view);
    if (status == 0 && valid) valid = structure_view_find_value(
        symmetric_key_view, UINT32_C(0x420040), KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE,
        &key_block_value) && kmipkit_ttlv_value_view_structure(
            key_block_value, &key_block_view) == 0;
    if (valid) valid = structure_view_find_value(
        key_block_view, UINT32_C(0x420028), KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION,
        &algorithm_value);
    uint32_t algorithm = 0;
    if (valid) status = kmipkit_ttlv_value_view_enumeration(algorithm_value, &algorithm);
    valid = valid && status == 0 &&
        algorithm == KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES &&
        structure_view_find_value(key_block_view, UINT32_C(0x420045),
            KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &key_value_value);
    if (valid) status = kmipkit_ttlv_value_view_structure(key_value_value, &key_value_view);
    if (status == 0 && valid) valid = structure_view_find_value(
        key_value_view, UINT32_C(0x420043), KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING,
        &key_material);
    uint64_t key_material_length = 0;
    if (valid) status = kmipkit_ttlv_value_view_byte_length(key_material, &key_material_length);
    valid = valid && status == 0 && key_material_length == 16;
    if (key_material) kmipkit_ttlv_value_view_release(key_material);
    if (algorithm_value) kmipkit_ttlv_value_view_release(algorithm_value);
    if (key_value_view) kmipkit_ttlv_structure_view_release(key_value_view);
    if (key_value_value) kmipkit_ttlv_value_view_release(key_value_value);
    if (key_block_view) kmipkit_ttlv_structure_view_release(key_block_view);
    if (key_block_value) kmipkit_ttlv_value_view_release(key_block_value);
    if (symmetric_key_view) kmipkit_ttlv_structure_view_release(symmetric_key_view);
    if (symmetric_key_value) kmipkit_ttlv_value_view_release(symmetric_key_value);
    if (any_object_view) kmipkit_ttlv_structure_view_release(any_object_view);
    if (any_object) kmipkit_ttlv_structure_release(any_object);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    *out_status = status;
    return valid;
}

static bool structure_view_find_value(kmipkit_ttlv_structure_view_t *structure,
                                      uint32_t expected_tag,
                                      uint8_t expected_type,
                                      kmipkit_ttlv_value_view_t **out_value) {
    uint64_t count = 0;
    if (kmipkit_ttlv_structure_view_item_count(structure, &count) != 0) return false;
    for (uint64_t index = 0; index < count; ++index) {
        kmipkit_ttlv_item_view_t *item = NULL;
        if (kmipkit_ttlv_structure_view_item_at(structure, index, &item) != 0) return false;
        bool found = item_view_has_tag(item, expected_tag, expected_type, out_value);
        kmipkit_ttlv_item_view_release(item);
        if (found) return true;
    }
    return false;
}

static bool delegated_login_response_matches_fixture(
    kmipkit_client_batch_item_response_t *response_item, int32_t *status) {
    /* OASIS KMIP v2.0 §6.1.12 Table 185 and v2.1 §6.1.12 Table 200. */
    static const uint8_t expected_ticket[] = "controlled-delegated-login-ticket";
    uint8_t present = 0, ticket_present = 0, ttlv_present = 0;
    uint32_t ticket_type = 0;
    kmipkit_byte_span_v1_t ticket_value = {0};
    kmipkit_ttlv_structure_t *ticket_ttlv = NULL;
    kmipkit_ttlv_structure_view_t *ticket_view = NULL;
    kmipkit_ttlv_item_view_t *field = NULL;
    kmipkit_ttlv_value_view_t *value = NULL;
    *status = kmipkit_client_batch_item_response_delegated_login(
        response_item, &present, &ticket_present, &ticket_type, &ticket_value);
    bool typed_matches = *status == 0 && present && ticket_present &&
        ticket_type == KMIPKIT_ENUMERATION_TICKET_TYPE_LOGIN && ticket_value.data &&
        ticket_value.length == sizeof(expected_ticket) - 1 &&
        memcmp(ticket_value.data, expected_ticket, sizeof(expected_ticket) - 1) == 0;
    if (*status == 0) *status = kmipkit_client_batch_item_response_delegated_login_ttlv(
        response_item, &ttlv_present, &ticket_ttlv);
    bool generic_matches = *status == 0 && ttlv_present && ticket_ttlv;
    if (generic_matches) *status = kmipkit_ttlv_structure_view(ticket_ttlv, &ticket_view);
    uint64_t field_count = 0;
    if (*status == 0 && ticket_view)
        *status = kmipkit_ttlv_structure_view_item_count(ticket_view, &field_count);
    generic_matches = generic_matches && *status == 0 && field_count == 2;
    for (uint64_t index = 0; generic_matches && index < field_count; ++index) {
        *status = kmipkit_ttlv_structure_view_item_at(ticket_view, index, &field);
        generic_matches = *status == 0 && item_view_has_tag(
            field, index == 0 ? UINT32_C(0x42014A) : UINT32_C(0x42014B),
            index == 0 ? KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION :
                         KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &value);
        if (generic_matches && index == 0) {
            uint32_t raw_type = 0;
            *status = kmipkit_ttlv_value_view_enumeration(value, &raw_type);
            generic_matches = *status == 0 && raw_type == KMIPKIT_ENUMERATION_TICKET_TYPE_LOGIN;
        } else if (generic_matches) {
            uint64_t length = 0;
            *status = kmipkit_ttlv_value_view_byte_length(value, &length);
            generic_matches = *status == 0 && length == sizeof(expected_ticket) - 1;
            for (uint64_t offset = 0; generic_matches && offset < length; ++offset) {
                uint8_t byte = 0;
                *status = kmipkit_ttlv_value_view_byte_at(value, offset, &byte);
                generic_matches = *status == 0 && byte == expected_ticket[offset];
            }
        }
        if (value) kmipkit_ttlv_value_view_release(value);
        value = NULL;
        if (field) kmipkit_ttlv_item_view_release(field);
        field = NULL;
    }
    if (ticket_view) kmipkit_ttlv_structure_view_release(ticket_view);
    if (ticket_ttlv) kmipkit_ttlv_structure_release(ticket_ttlv);
    return typed_matches && generic_matches;
}

static bool get_response_matches_created_key(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    uint8_t present = 0;
    uint8_t payload_present = 0;
    uint32_t object_type = 0;
    kmipkit_unique_identifier_v1_t response_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    kmipkit_ttlv_structure_t *any_object = NULL;
    int32_t status = kmipkit_client_batch_item_response_get(
        response_item, &present, &payload_present, &object_type,
        &response_identifier, &any_object);
    bool valid = status == 0 && present && payload_present &&
        object_type == KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY &&
        same_text_identifier(created_identifier, &response_identifier) && any_object;
    kmipkit_ttlv_structure_view_t *any_object_view = NULL;
    kmipkit_ttlv_value_view_t *symmetric_key_value = NULL;
    kmipkit_ttlv_structure_view_t *symmetric_key = NULL;
    kmipkit_ttlv_value_view_t *key_block_value = NULL;
    kmipkit_ttlv_structure_view_t *key_block = NULL;
    kmipkit_ttlv_value_view_t *key_value_value = NULL;
    kmipkit_ttlv_structure_view_t *key_value = NULL;
    kmipkit_ttlv_value_view_t *algorithm_value = NULL;
    kmipkit_ttlv_value_view_t *key_material = NULL;
    if (valid) valid = kmipkit_ttlv_structure_view(any_object, &any_object_view) == 0 &&
        structure_view_find_value(any_object_view, UINT32_C(0x42008F),
                                  KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &symmetric_key_value) &&
        kmipkit_ttlv_value_view_structure(symmetric_key_value, &symmetric_key) == 0 &&
        structure_view_find_value(symmetric_key, UINT32_C(0x420040),
                                  KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &key_block_value) &&
        kmipkit_ttlv_value_view_structure(key_block_value, &key_block) == 0 &&
        structure_view_find_value(key_block, UINT32_C(0x420028),
                                  KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &algorithm_value);
    if (valid) {
        uint32_t algorithm = 0;
        valid = algorithm_value &&
            kmipkit_ttlv_value_view_enumeration(algorithm_value, &algorithm) == 0 &&
            algorithm == KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES;
    }
    if (algorithm_value) kmipkit_ttlv_value_view_release(algorithm_value);
    if (valid) valid = structure_view_find_value(key_block, UINT32_C(0x420045),
                                                KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE,
                                                &key_value_value) &&
        kmipkit_ttlv_value_view_structure(key_value_value, &key_value) == 0 &&
        structure_view_find_value(key_value, UINT32_C(0x420043),
                                  KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &key_material);
    if (valid) {
        uint64_t key_length = 0;
        valid = kmipkit_ttlv_value_view_byte_length(key_material, &key_length) == 0 &&
            key_length > 0;
    }
    if (key_material) kmipkit_ttlv_value_view_release(key_material);
    if (key_value) kmipkit_ttlv_structure_view_release(key_value);
    if (key_value_value) kmipkit_ttlv_value_view_release(key_value_value);
    if (key_block) kmipkit_ttlv_structure_view_release(key_block);
    if (key_block_value) kmipkit_ttlv_value_view_release(key_block_value);
    if (symmetric_key) kmipkit_ttlv_structure_view_release(symmetric_key);
    if (symmetric_key_value) kmipkit_ttlv_value_view_release(symmetric_key_value);
    if (any_object_view) kmipkit_ttlv_structure_view_release(any_object_view);
    if (any_object) kmipkit_ttlv_structure_release(any_object);
    *out_status = status;
    return valid;
}

static bool failed_get_response_accessors_match(
    kmipkit_client_batch_item_response_t *response_item, int32_t *out_status) {
    /* OASIS KMIP v2.0/v2.1 §§6.1.19, 8.2, 9.6, and 11.5: a failed Get has no
     * Response Payload; Continue may process later items, while STOP ends the batch. */
    kmipkit_client_batch_item_metadata_v1_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v1_t),
        .abi_version = 1
    };
    uint8_t get_present = 0;
    uint8_t payload_present = 1;
    uint32_t object_type = UINT32_MAX;
    const kmipkit_unique_identifier_v1_t empty_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    kmipkit_unique_identifier_v1_t identifier = empty_identifier;
    kmipkit_ttlv_structure_t *any_object = NULL;
    uint8_t raw_payload_present = 1;
    kmipkit_ttlv_structure_t *raw_payload = NULL;
    uint8_t header_present = 0;
    kmipkit_ttlv_structure_t *header = NULL;
    kmipkit_ttlv_structure_view_t *header_view = NULL;
    uint64_t header_item_count = 0;
    uint8_t pending_present = 1;
    kmipkit_byte_span_v1_t pending_value = {0};
    bool valid = false;

    *out_status = kmipkit_client_batch_item_response_metadata_v1(
        response_item, &metadata);
    if (*out_status == 0) *out_status = kmipkit_client_batch_item_response_get(
        response_item, &get_present, &payload_present, &object_type,
        &identifier, &any_object);
    if (*out_status == 0) *out_status = kmipkit_client_batch_item_response_raw_ttlv(
        response_item, &raw_payload_present, &raw_payload);
    if (*out_status == 0) *out_status = kmipkit_client_batch_item_response_header_ttlv(
        response_item, &header_present, &header);
    if (*out_status == 0 && header_present && header)
        *out_status = kmipkit_ttlv_structure_view(header, &header_view);
    if (*out_status == 0 && header_view)
        *out_status = kmipkit_ttlv_structure_view_item_count(header_view, &header_item_count);
    if (*out_status == 0) *out_status = kmipkit_client_batch_item_response_pending_correlation_value(
        response_item, &pending_present, &pending_value);

    valid = *out_status == 0 &&
        metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
        metadata.has_result_reason != 0 &&
        metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OBJECT_NOT_FOUND &&
        get_present != 0 && payload_present == 0 && object_type == 0 &&
        identifier.kind == 0 && identifier.text_data == NULL && identifier.text_length == 0 &&
        identifier.enumeration_value == 0 && identifier.integer_value == 0 && any_object == NULL &&
        raw_payload_present == 0 && raw_payload == NULL && header_present != 0 && header != NULL &&
        header_view != NULL && header_item_count > 0 && pending_present == 0 &&
        pending_value.data == NULL && pending_value.length == 0;
    if (*out_status == 0 && !valid) *out_status = KMIPKIT_ERROR_INVALID_INPUT;

    if (header_view) kmipkit_ttlv_structure_view_release(header_view);
    if (header) kmipkit_ttlv_structure_release(header);
    if (raw_payload) kmipkit_ttlv_structure_release(raw_payload);
    if (any_object) kmipkit_ttlv_structure_release(any_object);
    return valid;
}

static bool undone_create_response_is_empty(
    kmipkit_client_batch_item_response_t *response_item, int32_t *out_status) {
    uint8_t present = 1;
    uint32_t object_type = UINT32_MAX;
    kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1,
        .kind = UINT32_MAX,
        .text_data = (const uint8_t *)"unexpected",
        .text_length = 10
    };
    *out_status = kmipkit_client_batch_item_response_create(
        response_item, &present, &object_type, &identifier);
    bool valid = *out_status == 0 && !present && object_type == 0 && identifier.kind == 0 &&
        !identifier.text_data && identifier.text_length == 0;
    if (*out_status == 0 && !valid) *out_status = KMIPKIT_ERROR_INVALID_INPUT;
    return valid;
}

static bool successful_batch_response_common_fields_match(
    kmipkit_client_batch_item_response_t *response_item,
    uint32_t expected_result_status,
    int32_t *out_status) {
    kmipkit_client_batch_item_metadata_v1_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v1_t),
        .abi_version = 1
    };
    uint8_t payload_present = 0;
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_ttlv_structure_view_t *payload_view = NULL;
    uint64_t payload_item_count = 0;
    uint8_t header_present = 0;
    kmipkit_ttlv_structure_t *header = NULL;
    kmipkit_ttlv_structure_view_t *header_view = NULL;
    uint64_t header_item_count = 0;
    uint8_t pending_present = 1;
    kmipkit_byte_span_v1_t pending_value = {0};
    int32_t status = kmipkit_client_batch_item_response_metadata_v1(
        response_item, &metadata);
    if (status == 0) status = kmipkit_client_batch_item_response_raw_ttlv(
        response_item, &payload_present, &payload);
    if (status == 0) status = kmipkit_client_batch_item_response_header_ttlv(
        response_item, &header_present, &header);
    if (status == 0) status = kmipkit_client_batch_item_response_pending_correlation_value(
        response_item, &pending_present, &pending_value);
    if (status == 0 && payload_present && payload) status = kmipkit_ttlv_structure_view(
        payload, &payload_view);
    if (status == 0 && payload_view) status = kmipkit_ttlv_structure_view_item_count(
        payload_view, &payload_item_count);
    if (status == 0 && header_present && header) status = kmipkit_ttlv_structure_view(
        header, &header_view);
    if (status == 0 && header_view) status = kmipkit_ttlv_structure_view_item_count(
        header_view, &header_item_count);

    bool valid = status == 0 && metadata.result_status == expected_result_status &&
        metadata.has_result_reason == 0 && payload_present != 0 && payload != NULL &&
        payload_view != NULL && payload_item_count > 0 && header_present != 0 &&
        header != NULL && header_view != NULL && header_item_count > 0 &&
        pending_present == 0 && pending_value.data == NULL && pending_value.length == 0;
    if (status == 0 && !valid) status = KMIPKIT_ERROR_INVALID_INPUT;

    if (header_view) kmipkit_ttlv_structure_view_release(header_view);
    if (payload_view) kmipkit_ttlv_structure_view_release(payload_view);
    if (header) kmipkit_ttlv_structure_release(header);
    if (payload) kmipkit_ttlv_structure_release(payload);
    *out_status = status;
    return valid;
}

static bool check_response_matches_created_key(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    uint8_t present = 0;
    uint8_t unique_identifier_present = 0;
    uint8_t usage_limits_count_present = 0;
    uint8_t cryptographic_usage_mask_present = 0;
    uint8_t lease_time_present = 0;
    int64_t usage_limits_count = 0;
    int32_t cryptographic_usage_mask = 0;
    uint32_t lease_time = 0;
    kmipkit_unique_identifier_v1_t response_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    int32_t status = kmipkit_client_batch_item_response_check(
        response_item, &present, &unique_identifier_present, &response_identifier,
        &usage_limits_count_present, &usage_limits_count,
        &cryptographic_usage_mask_present, &cryptographic_usage_mask,
        &lease_time_present, &lease_time);
    bool valid = status == 0 && present && unique_identifier_present &&
        same_text_identifier(created_identifier, &response_identifier) &&
        !usage_limits_count_present && !cryptographic_usage_mask_present &&
        !lease_time_present;
    if (valid) valid = response_ttlv_matches_field_count(
        response_item, kmipkit_client_batch_item_response_check_ttlv, 4, &status);
    *out_status = status;
    return valid;
}

static bool revoke_response_matches_created_key(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    uint8_t present = 0;
    kmipkit_unique_identifier_v1_t response_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    int32_t status = kmipkit_client_batch_item_response_revoke(
        response_item, &present, &response_identifier);
    bool valid = status == 0 && present &&
        same_text_identifier(created_identifier, &response_identifier);
    if (valid) valid = response_ttlv_matches_field_count(
        response_item, kmipkit_client_batch_item_response_revoke_ttlv, 4, &status);
    *out_status = status;
    return valid;
}

static bool activate_response_matches_created_key(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    uint8_t present = 0;
    kmipkit_unique_identifier_v1_t response_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    int32_t status = kmipkit_client_batch_item_response_activate(
        response_item, &present, &response_identifier);
    *out_status = status;
    return status == 0 && present &&
        same_text_identifier(created_identifier, &response_identifier);
}

static bool get_constraints_response_is_typed(
    kmipkit_client_batch_item_response_t *response_item,
    int32_t *out_status) {
    uint8_t present = 0;
    kmipkit_ttlv_structure_t *constraints = NULL;
    int32_t status = kmipkit_client_batch_item_response_get_constraints_ttlv(
        response_item, &present, &constraints);
    bool valid = status == 0 && present && constraints;
    if (valid) {
        kmipkit_ttlv_structure_view_t *view = NULL;
        uint64_t field_count = 0;
        valid = kmipkit_ttlv_structure_view(constraints, &view) == 0 && view &&
            kmipkit_ttlv_structure_view_item_count(view, &field_count) == 0;
        if (view) kmipkit_ttlv_structure_view_release(view);
    }
    if (constraints) kmipkit_ttlv_structure_release(constraints);
    *out_status = status;
    return valid;
}

static bool get_usage_allocation_response_matches_identifier(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    uint8_t present = 0;
    kmipkit_unique_identifier_v1_t allocation_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    int32_t status = kmipkit_client_batch_item_response_get_usage_allocation(
        response_item, &present, &allocation_identifier);
    *out_status = status;
    return status == 0 && present &&
        same_text_identifier(created_identifier, &allocation_identifier);
}

static bool locate_response_matches_single_identifier(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *expected_identifier,
    int32_t *out_status) {
    uint8_t present = 0;
    uint8_t payload_present = 0;
    uint8_t located_items_present = 0;
    int32_t located_items = 0;
    uint64_t identifier_count = 0;
    kmipkit_unique_identifier_v1_t located_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    int32_t status = kmipkit_client_batch_item_response_locate(
        response_item, &present, &payload_present, &located_items_present,
        &located_items, &identifier_count);
    if (status == 0 && identifier_count == 1) {
        status = kmipkit_client_batch_item_response_locate_unique_identifier_at(
            response_item, 0, &located_identifier);
    } else if (status == 0) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    *out_status = status;
    return status == 0 && present && payload_present && located_items_present &&
        located_items == 1 && same_text_identifier(expected_identifier, &located_identifier);
}

static bool get_usage_allocation_response_ttlv_matches_identifier(
    kmipkit_client_batch_item_response_t *response_item,
    const kmipkit_unique_identifier_v1_t *created_identifier,
    int32_t *out_status) {
    return response_ttlv_matches_identifier(
        response_item, kmipkit_client_batch_item_response_get_usage_allocation_ttlv,
        created_identifier, out_status);
}

static int32_t create_get_usage_allocation_variant_item(
    bool include_identifier,
    kmipkit_client_batch_item_t **out_item) {
    static const uint8_t fixture_identifier[] = "fixture-key-1";
    const kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = fixture_identifier,
        .text_length = sizeof(fixture_identifier) - 1
    };
    return kmipkit_client_batch_item_get_usage_allocation(
        include_identifier ? &identifier : NULL, 1, out_item);
}

static bool query_response_ttlv_matches_field_count(
    kmipkit_client_batch_item_response_t *response_item,
    uint64_t expected_field_count,
    int32_t *out_status) {
    return response_ttlv_matches_field_count(
        response_item, kmipkit_client_batch_item_response_query_ttlv,
        expected_field_count, out_status);
}

static int32_t create_revocation_item(
    const kmipkit_unique_identifier_v1_t *unique_identifier,
    kmipkit_client_batch_item_t **out_item) {
    kmipkit_revocation_reason_t *reason = NULL;
    kmipkit_revoke_request_t *request = NULL;
    int32_t status = kmipkit_revocation_reason_create(
        KMIPKIT_ENUMERATION_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION,
        0, NULL, 0, &reason);
    if (status == 0) {
        status = kmipkit_revoke_request_create(
            unique_identifier, reason, 0, 0, &request);
        reason = NULL;
    }
    if (status == 0) {
        status = kmipkit_client_batch_item_revoke(request, out_item);
        request = NULL;
    }
    if (request) kmipkit_revoke_request_release(request);
    if (reason) kmipkit_revocation_reason_release(reason);
    return status;
}

static int32_t build_fluent_revocation_item(const kmipkit_unique_identifier_v1_t *identifier,
                                             kmipkit_client_batch_item_t **out_item) {
    kmipkit_revoke_builder_t *builder = NULL;
    int32_t status = kmipkit_revoke_builder_create(
        KMIPKIT_ENUMERATION_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, &builder);
    if (status == 0) status = kmipkit_revoke_builder_set_unique_identifier(builder, identifier);
    if (status == 0) status = kmipkit_revoke_builder_build_batch_item(builder, out_item);
    if (builder) kmipkit_revoke_builder_release(builder);
    return status;
}

static bool create_authentication(kmip_live_client_t *client,
                                  kmipkit_authentication_t **out_authentication);

static bool cleanup_placeholder_chain_object(
    kmip_live_client_t *client,
    const kmipkit_unique_identifier_v1_t *unique_identifier,
    bool placeholder_batch_ids,
    int32_t *out_status) {
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_client_batch_item_t *revoke_item = NULL;
    kmipkit_client_batch_item_t *destroy_item = NULL;
    kmipkit_client_batch_item_response_t *revoke_response = NULL;
    kmipkit_client_batch_item_response_t *destroy_response = NULL;
    kmipkit_client_batch_item_metadata_v2_t revoke_metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    kmipkit_client_batch_item_metadata_v2_t destroy_metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    uint64_t response_count = 0;
    int32_t status = kmipkit_client_batch_create(&batch);
    if (status == 0 && client->username_env[0] != '\0') {
        kmipkit_authentication_t *authentication = NULL;
        if (!create_authentication(client, &authentication)) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        } else {
            status = kmipkit_client_batch_set_authentication(batch, authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
        }
    }
    if (status == 0) status = create_revocation_item(unique_identifier, &revoke_item);
    if (status == 0) status = kmipkit_client_batch_item_destroy(unique_identifier, &destroy_item);
    if (status == 0) status = set_batch_item_id(&revoke_item,
        placeholder_batch_ids ? "placeholder-revoke-cleanup" : "interop-revoke");
    if (status == 0) status = set_batch_item_id(&destroy_item,
        placeholder_batch_ids ? "placeholder-destroy-cleanup" : "interop-destroy");
    if (status == 0) status = kmipkit_client_batch_set_order_option(batch, 1);
    if (status == 0) status = kmipkit_client_batch_add_error_continuation_value(
        batch, KMIPKIT_ENUMERATION_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE);
    if (status == 0) status = kmipkit_client_batch_add_item(batch, &revoke_item);
    if (status == 0) status = kmipkit_client_batch_add_item(batch, &destroy_item);
    if (status == 0) status = kmipkit_client_execute(client->client, &batch, client->limits, &response);
    if (status == 0) status = kmipkit_client_batch_response_item_count(response, &response_count);
    if (status == 0 && response_count == 2) {
        status = kmipkit_client_batch_response_item_at(response, 0, &revoke_response);
    } else if (status == 0) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_response_item_at(response, 1, &destroy_response);
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        revoke_response, &revoke_metadata);
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        destroy_response, &destroy_metadata);
    bool valid = status == 0 &&
        revoke_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
        destroy_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
        revoke_response_matches_created_key(revoke_response, unique_identifier, &status) &&
        destroy_response_matches_key(destroy_response, unique_identifier, &status);
    if (revoke_response) kmipkit_client_batch_item_response_release(revoke_response);
    if (destroy_response) kmipkit_client_batch_item_response_release(destroy_response);
    if (response) kmipkit_client_batch_response_release(response);
    if (batch) kmipkit_client_batch_release(batch);
    if (revoke_item) kmipkit_client_batch_item_release(revoke_item);
    if (destroy_item) kmipkit_client_batch_item_release(destroy_item);
    *out_status = status;
    return valid;
}

static bool build_authentication_ttlv(kmip_live_client_t *client, const char *username_name,
                                      const char *password_name, kmipkit_ttlv_structure_t **out) {
    const char *username = getenv(username_name);
    const char *password = getenv(password_name);
    if (!username || username[0] == '\0' || !password) return false;

    kmipkit_ttlv_structure_t *credential_value = NULL;
    kmipkit_ttlv_structure_t *credential = NULL;
    kmipkit_ttlv_structure_t *authentication = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    int32_t status = kmipkit_ttlv_structure_create(&credential_value);
    bool valid = status == 0 &&
        append_secret_text(client, &credential_value, UINT32_C(0x420099), username) &&
        append_secret_text(client, &credential_value, UINT32_C(0x4200A1), password) &&
        kmipkit_ttlv_structure_create(&credential) == 0 &&
        kmipkit_ttlv_value_enumeration(
            KMIPKIT_ENUMERATION_CREDENTIAL_TYPE_USERNAME_AND_PASSWORD, &value) == 0 &&
        append_ttlv_value(client, &credential, UINT32_C(0x420024), &value) &&
        structure_into_value(client, &credential_value, &value) &&
        append_ttlv_value(client, &credential, UINT32_C(0x420025), &value);
    if (valid) {
        valid = kmipkit_ttlv_structure_create(&authentication) == 0 &&
            structure_into_value(client, &credential, &value) &&
            append_ttlv_value(client, &authentication, UINT32_C(0x420023), &value);
    }
    if (valid) {
        *out = authentication;
        authentication = NULL;
    }
    if (value) kmipkit_ttlv_value_release(value);
    if (credential_value) kmipkit_ttlv_structure_release(credential_value);
    if (credential) kmipkit_ttlv_structure_release(credential);
    if (authentication) kmipkit_ttlv_structure_release(authentication);
    return valid;
}

static bool create_authentication(kmip_live_client_t *client,
                                  kmipkit_authentication_t **out_authentication) {
    kmipkit_ttlv_structure_t *authentication = NULL;
    return build_authentication_ttlv(client, client->username_env, client->password_env, &authentication) &&
        kmipkit_authentication_from_ttlv(authentication, out_authentication) == 0;
}

static bool has_tls_material(const kmip_connection_config_t *configuration) {
    return configuration->ca_cert_path[0] != '\0' &&
           configuration->client_cert_path[0] != '\0' &&
           configuration->client_key_path[0] != '\0';
}

static bool create_client(const kmip_connection_config_t *configuration,
                          kmip_live_client_t *client, char *error,
                          size_t error_capacity) {
    kmipkit_extension_registry_limits_v1_t registry_limits = {
        .struct_size = (uint32_t)sizeof(kmipkit_extension_registry_limits_v1_t),
        .abi_version = 1
    };
    kmipkit_client_extension_registry_t *registry = NULL;
    kmipkit_client_configuration_t *default_configuration = NULL;
    kmipkit_client_configuration_t *version_configuration = NULL;
    kmipkit_client_configuration_t *encoding_configuration = NULL;
    kmipkit_transport_config_t *transport_configuration = NULL;
    kmipkit_transport_input_v1_t certificate = {0};
    kmipkit_transport_input_v1_t trust_certificate = {0};
    kmipkit_transport_config_v1_t transport = {0};
    int32_t status = kmipkit_extension_registry_limits_v1_default_values(&registry_limits);
    if (status != 0) {
        set_error(error, error_capacity, "could not initialize extension registry limits", status);
        goto fail;
    }
    status = kmipkit_client_extension_registry_create_v1(NULL, 0, &registry_limits, &registry);
    if (status != 0) {
        set_error(error, error_capacity, "could not create the standard-only extension registry", status);
        goto fail;
    }
    status = kmipkit_client_configuration_create(registry, &default_configuration);
    registry = NULL;
    if (status != 0) {
        set_error(error, error_capacity, "could not create client configuration", status);
        goto fail;
    }
    status = kmipkit_client_configuration_with_protocol_version(
        default_configuration, client->protocol_major, client->protocol_minor,
        &version_configuration);
    if (status != 0) {
        set_error(error, error_capacity, "could not set the requested KMIP version", status);
        goto fail;
    }
    status = kmipkit_client_configuration_with_wire_encoding(
        version_configuration, client->wire_encoding, &encoding_configuration);
    if (status != 0) {
        set_error(error, error_capacity, "could not set the requested wire encoding", status);
        goto fail;
    }

    certificate.source_kind = KMIPKIT_TRANSPORT_SOURCE_FILE;
    certificate.encoding = KMIPKIT_TRANSPORT_ENCODING_PEM;
    certificate.data = borrowed_span(configuration->client_cert_path);
    trust_certificate.source_kind = KMIPKIT_TRANSPORT_SOURCE_FILE;
    trust_certificate.encoding = KMIPKIT_TRANSPORT_ENCODING_PEM;
    trust_certificate.data = borrowed_span(configuration->ca_cert_path);
    transport.struct_size = (uint32_t)sizeof(transport);
    transport.abi_version = 1;
    transport.trust_kind = KMIPKIT_TRANSPORT_TRUST_CERTIFICATES;
    transport.client_certificates = &certificate;
    transport.client_certificate_count = 1;
    transport.client_private_key.source_kind = KMIPKIT_TRANSPORT_SOURCE_FILE;
    transport.client_private_key.encoding = KMIPKIT_TRANSPORT_ENCODING_PEM;
    transport.client_private_key.data = borrowed_span(configuration->client_key_path);
    transport.trust_certificates = &trust_certificate;
    transport.trust_certificate_count = 1;
    transport.connect_timeout = bounded_timeout(10);
    transport.write_timeout = bounded_timeout(30);
    transport.read_timeout = bounded_timeout(30);
    transport.total_timeout = bounded_timeout(60);
    transport.max_request_bytes = KMIP_MAX_REQUEST_BYTES;
    if (configuration->server_name_override[0] != '\0') {
        transport.flags |= KMIPKIT_TRANSPORT_CONFIG_FLAG_TLS_SERVER_NAME;
        transport.tls_server_name = borrowed_span(configuration->server_name_override);
    }
    if (strcmp(configuration->transport, "raw_tls") == 0) {
        transport.endpoint_kind = KMIPKIT_TRANSPORT_ENDPOINT_RAW_TLS;
        transport.endpoint = borrowed_span(configuration->host);
        transport.endpoint_port = configuration->port;
    } else if (strcmp(configuration->transport, "https") == 0) {
        transport.endpoint_kind = KMIPKIT_TRANSPORT_ENDPOINT_HTTPS;
        transport.endpoint = borrowed_span(configuration->https_url);
        transport.endpoint_port = 0;
    } else {
        set_error(error, error_capacity, "unsupported configured transport", 0);
        goto fail;
    }
    status = kmipkit_transport_config_create_v1(&transport, &transport_configuration);
    if (status != 0) {
        set_error(error, error_capacity, "could not construct the configured mutual-TLS transport", status);
        goto fail;
    }
    status = kmipkit_client_create(encoding_configuration, &transport_configuration, &client->client);
    if (status != 0) {
        set_error(error, error_capacity, "could not construct the KMIPKit client", status);
        goto fail;
    }
    kmipkit_client_configuration_release(encoding_configuration);
    kmipkit_client_configuration_release(version_configuration);
    kmipkit_client_configuration_release(default_configuration);
    return true;

fail:
    if (client->limits) kmipkit_codec_limits_release(client->limits);
    if (client->client) kmipkit_client_release(client->client);
    if (transport_configuration) kmipkit_transport_config_release(transport_configuration);
    if (encoding_configuration) kmipkit_client_configuration_release(encoding_configuration);
    if (version_configuration) kmipkit_client_configuration_release(version_configuration);
    if (default_configuration) kmipkit_client_configuration_release(default_configuration);
    if (registry) kmipkit_client_extension_registry_release(registry);
    return false;
}

bool kmip_live_client_open(const kmip_connection_config_t *configuration,
                           kmip_live_client_t *out_client, char *error,
                           size_t error_capacity) {
    if (!configuration || !out_client) {
        set_error(error, error_capacity, "missing live client configuration", 0);
        return false;
    }
    memset(out_client, 0, sizeof(*out_client));
    out_client->configuration = configuration;
    if (!parse_version(configuration->protocol_version, &out_client->protocol_major,
                       &out_client->protocol_minor) ||
        !parse_wire_encoding(configuration->encoding, &out_client->wire_encoding)) {
        set_error(error, error_capacity, "unsupported KMIP version or encoding", 0);
        return false;
    }
    const bool native_client = strcmp(configuration->api_level, "generic-ttlv") != 0;
    if (native_client &&
        !has_tls_material(configuration)) {
        set_error(error, error_capacity, "CA certificate, client certificate and client key are required", 0);
        return false;
    }
    if (native_client &&
        (configuration->username_env[0] != '\0' || configuration->password_env[0] != '\0')) {
        if (configuration->username_env[0] == '\0' || configuration->password_env[0] == '\0' ||
            !getenv(configuration->username_env) || getenv(configuration->username_env)[0] == '\0' ||
            !getenv(configuration->password_env)) {
            set_error(error, error_capacity,
                      "configured Username/Password environment variables are unavailable", 0);
            return false;
        }
        snprintf(out_client->username_env, sizeof(out_client->username_env), "%s",
                 configuration->username_env);
        snprintf(out_client->password_env, sizeof(out_client->password_env), "%s",
                 configuration->password_env);
    }
    snprintf(out_client->api_level, sizeof(out_client->api_level), "%s", configuration->api_level);
    out_client->configured_version_propagation_available =
        KMIPKIT_C_VERSION_PROPAGATION_AVAILABLE != 0;
    if (native_client &&
        out_client->protocol_minor == 0 &&
        !out_client->configured_version_propagation_available) {
        set_error(error, error_capacity,
                  "pinned KMIPKit C artifact does not preserve the configured KMIP 2.0 version", 0);
        return false;
    }
    int32_t limits_status = kmipkit_codec_limits_defaults(&out_client->limits);
    if (limits_status != 0) {
        set_error(error, error_capacity, "could not create codec limits", limits_status);
        kmip_live_client_close(out_client);
        return false;
    }
    if (native_client &&
        !create_client(configuration, out_client, error, error_capacity)) {
        kmip_live_client_close(out_client);
        return false;
    }
    return true;
}

bool kmip_live_bind_typed_listener(kmip_live_client_t *client, const char *address,
                                   const char *certificate, const char *key, const char *ready_path) {
    const char *separator = strrchr(address, ':');
    if (!separator || separator == address || !separator[1]) return false;
    const char *port_text = separator + 1;
    if (strspn(port_text, "0123456789") != strlen(port_text)) return false;
    unsigned long port = strtoul(port_text, NULL, 10);
    if (port > UINT16_MAX) return false;
    char host[64];
    size_t length = (size_t)(separator - address);
    if (address[0] == '[' && length > 2 && address[length - 1] == ']') {
        ++address;
        length -= 2;
    }
    if (length >= sizeof(host)) return false;
    memcpy(host, address, length);
    host[length] = '\0';
    const bool ipv6 = strchr(host, ':') != NULL;
    if (strspn(host, ipv6 ? "0123456789abcdefABCDEF:." : "0123456789.") != length) return false;

    const kmip_connection_config_t *connection = client->configuration;
    const kmipkit_transport_input_v1_t cert = {
        .source_kind = KMIPKIT_TRANSPORT_SOURCE_FILE, .encoding = KMIPKIT_TRANSPORT_ENCODING_PEM,
        .data = borrowed_span(certificate),
    };
    const kmipkit_transport_input_v1_t trust = {
        .source_kind = KMIPKIT_TRANSPORT_SOURCE_FILE, .encoding = KMIPKIT_TRANSPORT_ENCODING_PEM,
        .data = borrowed_span(connection->ca_cert_path),
    };
    const kmipkit_listener_transport_config_v1_t config = {
        .struct_size = sizeof(config), .abi_version = 1,
        .bind_host = borrowed_span(host), .bind_port = (uint16_t)port,
        .server_certificates = &cert, .server_certificate_count = 1,
        .server_private_key = {
            .source_kind = KMIPKIT_TRANSPORT_SOURCE_FILE, .encoding = KMIPKIT_TRANSPORT_ENCODING_PEM,
            .data = borrowed_span(key),
        },
        .trust_certificates = &trust, .trust_certificate_count = 1,
        .read_timeout = bounded_timeout(connection->read_timeout_seconds),
        .write_timeout = bounded_timeout(connection->read_timeout_seconds),
        .max_request_bytes = KMIP_MAX_REQUEST_BYTES,
    };
    if (kmipkit_client_listener_bind_raw_tls(&config, &client->typed_incoming) != 0) return false;
    if (!ready_path) return true;

    uint16_t bound_port = 0;
    if (kmipkit_client_listener_get_port(client->typed_incoming, &bound_port) != 0) return false;
    FILE *ready = fopen(ready_path, "wx");
    if (!ready) return false;
    bool written = fprintf(ready, ipv6 ? "[%s]:%u" : "%s:%u", host, (unsigned)bound_port) > 0;
    return fclose(ready) == 0 && written;
}

void kmip_live_client_close(kmip_live_client_t *client) {
    if (!client) return;
#ifdef KMIPKIT_C_GENERIC_TLS
    kmip_generic_tls_listener_close(client->incoming);
#endif
    kmipkit_client_listener_release(client->typed_incoming);
    if (client->limits) kmipkit_codec_limits_release(client->limits);
    if (client->client) kmipkit_client_release(client->client);
    memset(client, 0, sizeof(*client));
}

static kmip_execution_outcome_t outcome_not_run(const char *reason) {
    kmip_execution_outcome_t outcome = {0};
    if (reason) snprintf(outcome.result_reason, sizeof(outcome.result_reason), "%s", reason);
    return outcome;
}

static kmip_execution_outcome_t outcome_failed(const char *reason) {
    kmip_execution_outcome_t outcome = {0};
    if (reason) snprintf(outcome.result_reason, sizeof(outcome.result_reason), "%s", reason);
    return outcome;
}

static bool raw_get_payload_preserves_key_format_type(
    kmipkit_client_batch_item_response_t *response_item,
    uint32_t expected_key_format_type,
    int32_t *out_status) {
    uint8_t payload_present = 0;
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_ttlv_structure_view_t *payload_view = NULL;
    kmipkit_ttlv_value_view_t *public_key_value = NULL;
    kmipkit_ttlv_structure_view_t *public_key_view = NULL;
    kmipkit_ttlv_value_view_t *key_block_value = NULL;
    kmipkit_ttlv_structure_view_t *key_block_view = NULL;
    kmipkit_ttlv_value_view_t *key_format_value = NULL;
    uint32_t actual_key_format_type = 0;

    *out_status = kmipkit_client_batch_item_response_raw_ttlv(
        response_item, &payload_present, &payload);
    if (*out_status == 0 && payload_present && payload)
        *out_status = kmipkit_ttlv_structure_view(payload, &payload_view);
    bool valid = *out_status == 0 && payload_present && payload && payload_view &&
        structure_view_find_value(payload_view, UINT32_C(0x42006D),
                                  KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &public_key_value);
    if (valid) *out_status = kmipkit_ttlv_value_view_structure(
        public_key_value, &public_key_view);
    if (*out_status == 0 && valid)
        valid = structure_view_find_value(public_key_view, UINT32_C(0x420040),
                                          KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &key_block_value);
    if (valid) *out_status = kmipkit_ttlv_value_view_structure(
        key_block_value, &key_block_view);
    if (*out_status == 0 && valid)
        valid = structure_view_find_value(key_block_view, UINT32_C(0x420042),
                                          KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &key_format_value);
    if (valid) *out_status = kmipkit_ttlv_value_view_enumeration(
        key_format_value, &actual_key_format_type);
    valid = *out_status == 0 && valid && actual_key_format_type == expected_key_format_type;
    if (*out_status == 0 && !valid) *out_status = KMIPKIT_ERROR_INVALID_INPUT;

    if (key_format_value) kmipkit_ttlv_value_view_release(key_format_value);
    if (key_block_view) kmipkit_ttlv_structure_view_release(key_block_view);
    if (key_block_value) kmipkit_ttlv_value_view_release(key_block_value);
    if (public_key_view) kmipkit_ttlv_structure_view_release(public_key_view);
    if (public_key_value) kmipkit_ttlv_value_view_release(public_key_value);
    if (payload_view) kmipkit_ttlv_structure_view_release(payload_view);
    if (payload) kmipkit_ttlv_structure_release(payload);
    return valid;
}

static kmip_execution_outcome_t execute_key_format_raw_ttlv_route(
    kmip_live_client_t *client) {
    static const uint8_t fixture_identifier[] = "fixture-unknown-key-format";
    const uint32_t expected_key_format_type = UINT32_C(0xF1234567);
    const kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = fixture_identifier,
        .text_length = sizeof(fixture_identifier) - 1
    };
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *request_item = NULL;
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_client_batch_item_response_t *response_item = NULL;
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    uint64_t response_count = 0;
    int32_t status = kmipkit_client_batch_item_get(
        &identifier, 0, 0, 0, 0, 0, 0, NULL, &request_item);
    if (status == 0) status = kmipkit_client_batch_create(&batch);
    if (status == 0) status = kmipkit_client_batch_add_item(batch, &request_item);
    if (status == 0 && client->username_env[0] != '\0') {
        kmipkit_authentication_t *authentication = NULL;
        if (!create_authentication(client, &authentication)) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        } else {
            status = kmipkit_client_batch_set_authentication(batch, authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
        }
    }
    if (status == 0) status = kmipkit_client_execute(
        client->client, &batch, client->limits, &response);
    if (status == 0) status = kmipkit_client_batch_response_item_count(
        response, &response_count);
    if (status == 0 && response_count == 1)
        status = kmipkit_client_batch_response_item_at(response, 0, &response_item);
    else if (status == 0)
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        response_item, &metadata);
    bool valid = status == 0 && metadata.operation == KMIPKIT_ENUMERATION_OPERATION_GET &&
        metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
        metadata.has_result_reason == 0;
    if (valid) valid = raw_get_payload_preserves_key_format_type(
        response_item, expected_key_format_type, &status);
    if (status == 0 && valid) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    } else {
        outcome.library_failed = status != 0 || !valid;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit raw Get response did not preserve the vendor Key Format Type (status=%d)",
                 status);
    }
    if (response_item) kmipkit_client_batch_item_response_release(response_item);
    if (response) kmipkit_client_batch_response_release(response);
    if (batch) kmipkit_client_batch_release(batch);
    if (request_item) kmipkit_client_batch_item_release(request_item);
    return outcome;
}

static bool hash_response_ttlv_matches(
    kmipkit_client_batch_item_response_t *response_item,
    const uint8_t *expected_bytes,
    uint64_t expected_bytes_length,
    uint32_t field_tag,
    const uint8_t *optional_correlation,
    uint64_t optional_correlation_length,
    int32_t *out_status) {
    uint8_t present = 0;
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_ttlv_structure_view_t *view = NULL;
    kmipkit_ttlv_structure_view_t *payload_view = NULL;
    kmipkit_ttlv_item_view_t *byte_item = NULL;
    kmipkit_ttlv_value_view_t *byte_value = NULL;
    uint64_t response_field_count = 0;
    uint64_t payload_field_count = 0;
    int32_t status = kmipkit_client_batch_item_response_hash_ttlv(
        response_item, &present, &payload);
    if (status == 0 && present && payload) status = kmipkit_ttlv_structure_view(payload, &view);
    if (status == 0 && present && view)
        status = kmipkit_ttlv_structure_view_item_count(view, &response_field_count);
    bool valid = status == 0 && present && payload && view &&
        response_field_count == 3;
    bool response_payload_found = false;
    for (uint64_t index = 0; valid && index < response_field_count; ++index) {
        kmipkit_ttlv_item_view_t *field = NULL;
        kmipkit_ttlv_value_view_t *field_value = NULL;
        status = kmipkit_ttlv_structure_view_item_at(view, index, &field);
        if (status == 0 && item_view_has_tag(
                field, UINT32_C(0x42007C), KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &field_value)) {
            response_payload_found = !response_payload_found &&
                kmipkit_ttlv_value_view_structure(field_value, &payload_view) == 0;
            if (!response_payload_found && status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
        }
        if (field_value) kmipkit_ttlv_value_view_release(field_value);
        if (field) kmipkit_ttlv_item_view_release(field);
    }
    if (status == 0 && response_payload_found)
        status = kmipkit_ttlv_structure_view_item_count(payload_view, &payload_field_count);
    valid = valid && status == 0 && response_payload_found &&
        (field_tag ? (payload_field_count == 1U ||
                      (optional_correlation && payload_field_count == 2U))
                   : payload_field_count <= 1U);
    if (valid && field_tag == UINT32_C(0x4200c2) && optional_correlation) {
        bool data_matches = false;
        bool correlation_matches = false;
        for (uint64_t index = 0; valid && index < payload_field_count; ++index) {
            kmipkit_ttlv_item_view_t *field = NULL;
            kmipkit_ttlv_value_view_t *value = NULL;
            status = kmipkit_ttlv_structure_view_item_at(payload_view, index, &field);
            if (status == 0 && item_view_has_tag(field, field_tag,
                    KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &value) && !data_matches) {
                data_matches = byte_value_matches(value, expected_bytes, expected_bytes_length);
            } else if (status == 0 && item_view_has_tag(field, UINT32_C(0x4200d6),
                    KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &value) && !correlation_matches) {
                correlation_matches = byte_value_matches(
                    value, optional_correlation, optional_correlation_length);
            } else {
                valid = false;
            }
            if (value) kmipkit_ttlv_value_view_release(value);
            if (field) kmipkit_ttlv_item_view_release(field);
        }
        valid = valid && status == 0 && data_matches &&
            (payload_field_count == 1U || correlation_matches);
    } else if (valid && field_tag) {
        valid = kmipkit_ttlv_structure_view_item_at(payload_view, 0, &byte_item) == 0 &&
            item_view_has_tag(byte_item, field_tag,
                              KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &byte_value) &&
            byte_value_matches(byte_value, expected_bytes,
                               expected_bytes_length);
    } else if (valid && payload_field_count == 1) {
        valid = kmipkit_ttlv_structure_view_item_at(payload_view, 0, &byte_item) == 0 &&
            item_view_has_tag(byte_item, UINT32_C(0x4200d6),
                              KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &byte_value) &&
            byte_value_matches(byte_value, expected_bytes,
                               expected_bytes_length);
    }
    if (byte_value) kmipkit_ttlv_value_view_release(byte_value);
    if (byte_item) kmipkit_ttlv_item_view_release(byte_item);
    if (payload_view) kmipkit_ttlv_structure_view_release(payload_view);
    if (view) kmipkit_ttlv_structure_view_release(view);
    if (payload) kmipkit_ttlv_structure_release(payload);
    *out_status = status;
    return valid;
}

static const uint8_t multipart_hash_digest[] = {
    0x48, 0x4e, 0x69, 0xbd, 0x8a, 0xe4, 0x5e, 0xd2, 0x44, 0x0b, 0xf9, 0x3f, 0x35, 0xe4, 0x64, 0xf8,
    0x6e, 0xd9, 0x55, 0x72, 0x58, 0xf0, 0x37, 0x7c, 0x0c, 0x07, 0x0a, 0x4f, 0x78, 0x6b, 0x5b, 0x0a,
};

static kmip_execution_outcome_t execute_multipart_hash_route(kmip_live_client_t *client, bool fluent) {
    static const uint8_t initial_data[] = "KMIP ";
    static const uint8_t update_data[] = "Hash";
    static const uint8_t final_data[] = "!";
    const uint8_t *chunks[] = {initial_data, update_data, final_data};
    const uint64_t chunk_lengths[] = {
        sizeof(initial_data) - 1, sizeof(update_data) - 1, sizeof(final_data) - 1
    };
    uint8_t *correlation_storage = NULL;
    size_t correlation_length = 0;
    kmip_execution_outcome_t outcome = {.executed = true};
    int32_t status = 0;
    uint32_t failed_exchange = 0;
    uint32_t failure_details = 0;
    const char *failed_stage = "request construction";

    if (!client || !client->client || !client->limits ||
        (client->protocol_minor != 0 && client->protocol_minor != 1)) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit multipart Hash fixture client configuration is invalid");
        return outcome;
    }

    for (uint32_t exchange_index = 0; exchange_index < 3 && status == 0 && !outcome.server_unsupported && !outcome.policy_restricted; ++exchange_index) {
        failed_exchange = exchange_index;
        kmipkit_ttlv_structure_t *parameters = NULL;
        kmipkit_ttlv_value_t *algorithm = NULL;
        kmipkit_ttlv_value_t *data = NULL;
        kmipkit_client_batch_item_t *item = NULL;
        kmipkit_client_batch_t *batch = NULL;
        kmipkit_client_batch_response_t *response = NULL;
        kmipkit_client_batch_item_response_t *response_item = NULL;
        kmipkit_client_batch_item_metadata_v2_t metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        kmipkit_byte_span_v1_t request_correlation = {
            .data = correlation_storage,
            .length = correlation_length
        };
        kmipkit_byte_span_v1_t response_data = {0};
        kmipkit_byte_span_v1_t response_correlation = {0};
        uint8_t present = 0;
        uint8_t data_present = 0;
        uint8_t correlation_present = 0;
        uint64_t response_count = 0;
        bool first_response = exchange_index == 0;
        bool final_response = exchange_index == 2;

        status = kmipkit_ttlv_structure_create(&parameters);
        if (status == 0) status = kmipkit_ttlv_value_enumeration(
            KMIPKIT_ENUMERATION_HASHING_ALGORITHM_SHA_256, &algorithm);
        if (status == 0 && !append_ttlv_value(
                client, &parameters, UINT32_C(0x420038), &algorithm)) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
        if (status == 0) status = kmipkit_ttlv_value_byte_string(
            client->limits, chunks[exchange_index], chunk_lengths[exchange_index], &data);
        if (status == 0 && fluent) {
            kmipkit_crypto_operation_builder_t *builder = NULL;
            status = kmipkit_hash_builder_create(&builder);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_cryptographic_parameters_structure(builder, parameters);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_data_value(builder, data);
            if (status == 0 && first_response)
                status = kmipkit_crypto_operation_builder_set_init_indicator(builder, 2);
            if (status == 0 && final_response)
                status = kmipkit_crypto_operation_builder_set_final_indicator(builder, 2);
            if (status == 0 && !first_response)
                status = kmipkit_crypto_operation_builder_set_correlation_value(builder, &request_correlation);
            if (status == 0) status = kmipkit_crypto_operation_builder_build_batch_item(builder, &item);
            if (builder) kmipkit_crypto_operation_builder_release(builder);
        } else if (status == 0) {
            status = kmipkit_client_batch_item_hash(
                parameters, data, first_response ? NULL : &request_correlation,
                first_response ? 2 : 0, final_response ? 2 : 0, &item);
        }
        if (algorithm) kmipkit_ttlv_value_release(algorithm);
        if (data) kmipkit_ttlv_value_release(data);
        if (parameters) kmipkit_ttlv_structure_release(parameters);
        if (status == 0) status = kmipkit_client_batch_create(&batch);
        if (status == 0) status = kmipkit_client_batch_add_item(batch, &item);
        if (status == 0 && client->username_env[0] != '\0') {
            kmipkit_authentication_t *authentication = NULL;
            if (!create_authentication(client, &authentication)) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            } else {
                status = kmipkit_client_batch_set_authentication(batch, authentication);
                if (status != 0) kmipkit_authentication_release(authentication);
            }
        }
        if (status == 0) {
            failed_stage = "request execution";
            status = kmipkit_client_execute(client->client, &batch, client->limits, &response);
        }
        if (status == 0) {
            failed_stage = "response count";
            status = kmipkit_client_batch_response_item_count(response, &response_count);
        }
        if (status == 0 && response_count == 1)
            status = kmipkit_client_batch_response_item_at(response, 0, &response_item);
        else if (status == 0)
            status = KMIPKIT_ERROR_INVALID_INPUT;
        if (status == 0) {
            failed_stage = "response metadata";
            status = kmipkit_client_batch_item_response_metadata_v2(response_item, &metadata);
        }
        if (status == 0 && metadata.operation == KMIPKIT_ENUMERATION_OPERATION_HASH) {
            outcome.has_result_status_code = true;
            outcome.result_status_code = metadata.result_status;
            outcome.has_result_reason_code = metadata.has_result_reason != 0;
            outcome.result_reason_code = metadata.result_reason;
            if (metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS && metadata.has_result_reason) {
                outcome.server_unsupported =
                    metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OPERATION_NOT_SUPPORTED ||
                    metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_FEATURE_NOT_SUPPORTED;
                outcome.policy_restricted =
                    metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_PERMISSION_DENIED ||
                    metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_AUTHENTICATION_NOT_SUCCESSFUL;
            }
        }
        if (status == 0 && !outcome.server_unsupported && !outcome.policy_restricted) {
            failed_stage = "typed response accessor";
            status = kmipkit_client_batch_item_response_hash(
                response_item, &present, &data_present, &response_data,
                &correlation_present, &response_correlation);
        }
        if (status == 0 && !outcome.server_unsupported && !outcome.policy_restricted) {
            failed_stage = "typed response validation";
            uint32_t response_shape_mismatch = 0;
            if (metadata.operation != KMIPKIT_ENUMERATION_OPERATION_HASH) response_shape_mismatch |= 1U;
            if (metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) response_shape_mismatch |= 2U;
            if (metadata.has_result_reason != 0) response_shape_mismatch |= 4U;
            if (present != 1) response_shape_mismatch |= 8U;
            bool data_matches = final_response ?
                data_present == 1 && response_data.data && response_data.length == sizeof(multipart_hash_digest) &&
                    memcmp(response_data.data, multipart_hash_digest, sizeof(multipart_hash_digest)) == 0 :
                data_present == 0 && response_data.data == NULL && response_data.length == 0;
            if (!data_matches) response_shape_mismatch |= 16U;
            bool correlation_matches = first_response ? correlation_present == 1 :
                ((correlation_present == 0 && response_correlation.data == NULL &&
                  response_correlation.length == 0) ||
                 (correlation_present == 1 && response_correlation.data &&
                  response_correlation.length == correlation_length &&
                  CRYPTO_memcmp(response_correlation.data, correlation_storage, correlation_length) == 0));
            if (!correlation_matches) response_shape_mismatch |= 32U;
            bool expected_response_shape = metadata.operation == KMIPKIT_ENUMERATION_OPERATION_HASH &&
                metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
                metadata.has_result_reason == 0 && present == 1 && data_matches &&
                correlation_matches;
            if (first_response) {
                if (expected_response_shape && response_correlation.data &&
                    response_correlation.length > 0 && response_correlation.length <= SIZE_MAX) {
                    correlation_length = (size_t)response_correlation.length;
                    correlation_storage = malloc(correlation_length);
                    if (correlation_storage)
                        memcpy(correlation_storage, response_correlation.data, correlation_length);
                }
                if (!correlation_storage) response_shape_mismatch |= 64U;
                expected_response_shape = expected_response_shape && correlation_storage;

            }
            if (!expected_response_shape) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
                failure_details = response_shape_mismatch;
            }
        }
        if (status == 0 && !outcome.server_unsupported && !outcome.policy_restricted) {
            failed_stage = "response TTLV accessor";
            if (!hash_response_ttlv_matches(
                    response_item, first_response || !final_response ? correlation_storage : multipart_hash_digest,
                    first_response || !final_response ? correlation_length : sizeof(multipart_hash_digest),
                    first_response ? 0x4200d6 : final_response ? 0x4200c2 : 0,
                    final_response ? correlation_storage : NULL,
                    final_response ? correlation_length : 0, &status) && status == 0) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        }
        if (response_item) kmipkit_client_batch_item_response_release(response_item);
        if (response) kmipkit_client_batch_response_release(response);
        if (batch) kmipkit_client_batch_release(batch);
        if (item) kmipkit_client_batch_item_release(item);
    }

    free(correlation_storage);
    if (outcome.server_unsupported || outcome.policy_restricted) return outcome;
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    } else {
        int32_t failure_status = status;
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        if (status != 0) (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit multipart Hash route failed at %s exchange %u (details=%u auth_configured=%u status=%d category=%u cause=%u delivery=%u)",
                 failed_stage, failed_exchange, failure_details,
                 client->username_env[0] != '\0', failure_status,
                 category, cause, delivery);
    }
    return outcome;
}

static int32_t read_pending_create_correlation(
    kmipkit_client_batch_response_t *response,
    const uint8_t *expected_correlation,
    uint64_t expected_correlation_length,
    kmipkit_client_batch_item_response_t **out_response_item,
    kmipkit_byte_span_v1_t *out_correlation) {
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    uint64_t response_count = 0;
    uint8_t create_present = 1;
    uint8_t correlation_present = 0;
    uint32_t object_type = UINT32_MAX;
    int32_t status = kmipkit_client_batch_response_item_count(response, &response_count);
    if (status == 0 && response_count == 1) {
        status = kmipkit_client_batch_response_item_at(response, 0, out_response_item);
    } else if (status == 0) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        *out_response_item, &metadata);
    if (status == 0) status = kmipkit_client_batch_item_response_create(
        *out_response_item, &create_present, &object_type, &identifier);
    if (status == 0) status = kmipkit_client_batch_item_response_pending_correlation_value(
        *out_response_item, &correlation_present, out_correlation);
    if (status == 0 && (metadata.operation != KMIPKIT_ENUMERATION_OPERATION_CREATE ||
                        metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_PENDING ||
                        create_present != 0 || object_type != 0 || identifier.kind != 0 ||
                        correlation_present != 1 || out_correlation->data == NULL ||
                        out_correlation->length != expected_correlation_length ||
                        memcmp(out_correlation->data, expected_correlation,
                               (size_t)expected_correlation_length) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    return status;
}

static int32_t read_pending_operation_correlation(
    kmipkit_client_batch_response_t *response,
    uint32_t expected_operation,
    const uint8_t *expected_correlation,
    uint64_t expected_correlation_length,
    kmipkit_client_batch_item_response_t **out_response_item,
    kmipkit_byte_span_v1_t *out_correlation) {
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    uint64_t response_count = 0;
    uint8_t correlation_present = 0;
    int32_t status = kmipkit_client_batch_response_item_count(response, &response_count);
    if (status == 0 && response_count == 1) {
        status = kmipkit_client_batch_response_item_at(response, 0, out_response_item);
    } else if (status == 0) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        *out_response_item, &metadata);
    if (status == 0) status = kmipkit_client_batch_item_response_pending_correlation_value(
        *out_response_item, &correlation_present, out_correlation);
    if (status == 0 && (metadata.operation != expected_operation ||
                        metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_PENDING ||
                        correlation_present != 1 || out_correlation->data == NULL ||
                        out_correlation->length != expected_correlation_length ||
                        memcmp(out_correlation->data, expected_correlation,
                               (size_t)expected_correlation_length) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    return status;
}

typedef struct {
    const char *name;
    uint32_t value;
} cancellation_result_entry_t;

static const cancellation_result_entry_t cancellation_result_values[] = {
    {"Canceled", KMIPKIT_ENUMERATION_CANCELLATION_RESULT_CANCELED},
    {"Unable to Cancel", KMIPKIT_ENUMERATION_CANCELLATION_RESULT_UNABLE_TO_CANCEL},
    {"Completed", KMIPKIT_ENUMERATION_CANCELLATION_RESULT_COMPLETED},
    {"Failed", KMIPKIT_ENUMERATION_CANCELLATION_RESULT_FAILED},
    {"Unavailable", KMIPKIT_ENUMERATION_CANCELLATION_RESULT_UNAVAILABLE},
};

static bool cancellation_result_from_name(const char *name, uint32_t *result) {
    if (!name || name[0] == '\0') {
        name = "Canceled";
    }
    for (size_t index = 0;
         index < sizeof(cancellation_result_values) / sizeof(cancellation_result_values[0]);
         ++index) {
        if (strcmp(name, cancellation_result_values[index].name) == 0) {
            *result = cancellation_result_values[index].value;
            return true;
        }
    }
    return false;
}

static int32_t set_async_seed_authentication(kmip_live_client_t *client,
                                             kmipkit_client_batch_t *seed_batch) {
    if (!client || !seed_batch) return KMIPKIT_ERROR_INVALID_INPUT;
    if (client->username_env[0] == '\0') return 0;
    kmipkit_authentication_t *authentication = NULL;
    if (!create_authentication(client, &authentication)) return KMIPKIT_ERROR_INVALID_INPUT;
    int32_t status = kmipkit_client_batch_set_authentication(seed_batch, authentication);
    if (status != 0) kmipkit_authentication_release(authentication);
    return status;
}

static int32_t create_symmetric_key_batch(
    kmip_live_client_t *client, bool has_async_indicator, uint32_t async_indicator,
    kmipkit_ttlv_structure_t **out_attributes,
    kmipkit_client_batch_item_t **out_create_item,
    kmipkit_client_batch_t **out_batch) {
    if (!client || !out_attributes || !out_create_item || !out_batch) {
        return KMIPKIT_ERROR_INVALID_INPUT;
    }
    *out_attributes = NULL;
    *out_create_item = NULL;
    *out_batch = NULL;
    int32_t status = create_symmetric_key_attributes(client, out_attributes) ? 0 : -1;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, *out_attributes, NULL, out_create_item);
    if (status == 0) status = kmipkit_client_batch_create(out_batch);
    if (status == 0 && has_async_indicator) {
        status = kmipkit_client_batch_set_asynchronous_indicator(*out_batch, async_indicator);
    }
    if (status == 0) status = set_async_seed_authentication(client, *out_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(*out_batch, out_create_item);
    return status;
}

static kmip_execution_outcome_t execute_mandatory_async_create_route(
    kmip_live_client_t *client) {
    static const uint8_t expected_correlation[] = "fixture-cancel-correlation";
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_client_batch_item_response_t *response_item = NULL;
    kmipkit_byte_span_v1_t correlation = {0};
    kmip_execution_outcome_t outcome = { .executed = true };
    int32_t status = create_symmetric_key_batch(
        client, true, KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_MANDATORY,
        &attributes, &create_item, &batch);
    if (status == 0) status = kmipkit_client_execute(client->client, &batch, client->limits, &response);
    if (status == 0) status = read_pending_create_correlation(
        response, expected_correlation, sizeof(expected_correlation) - 1,
        &response_item, &correlation);
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_PENDING;
    } else {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit mandatory asynchronous Create did not return Pending with correlation (category=%u cause=%u delivery=%u)",
                 category, cause, delivery);
    }
    if (response_item) kmipkit_client_batch_item_response_release(response_item);
    if (response) kmipkit_client_batch_response_release(response);
    if (batch) kmipkit_client_batch_release(batch);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return outcome;
}

static kmip_execution_outcome_t execute_sync_create_route(
    kmip_live_client_t *client, bool has_async_indicator, uint32_t async_indicator) {
    static const uint8_t expected_identifier[] = "fixture-key-1";
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_client_batch_item_response_t *response_item = NULL;
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    kmipkit_byte_span_v1_t correlation = {0};
    kmip_execution_outcome_t outcome = { .executed = true };
    uint64_t response_count = 0;
    uint8_t identifier_present = 0;
    uint8_t correlation_present = 1;
    uint32_t object_type = 0;
    const char *failed_stage = "Create request setup";
    int32_t status = create_symmetric_key_batch(
        client, has_async_indicator, async_indicator, &attributes, &create_item, &batch);
    if (status == 0) {
        failed_stage = "request execution";
        status = kmipkit_client_execute(client->client, &batch, client->limits, &response);
    }
    if (status == 0) {
        failed_stage = "response item count";
        status = kmipkit_client_batch_response_item_count(response, &response_count);
    }
    if (status == 0 && response_count == 1) {
        failed_stage = "response item lookup";
        status = kmipkit_client_batch_response_item_at(response, 0, &response_item);
    } else if (status == 0) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) {
        failed_stage = "response metadata";
        status = kmipkit_client_batch_item_response_metadata_v2(response_item, &metadata);
    }
    if (status == 0) {
        failed_stage = "typed Create response";
        status = kmipkit_client_batch_item_response_create(
            response_item, &identifier_present, &object_type, &identifier);
    }
    if (status == 0) {
        failed_stage = "correlation accessor";
        status = kmipkit_client_batch_item_response_pending_correlation_value(
            response_item, &correlation_present, &correlation);
    }
    if (status == 0) {
        failed_stage = "synchronous response shape";
        if (metadata.operation != KMIPKIT_ENUMERATION_OPERATION_CREATE ||
            metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
            metadata.has_result_reason != 0 || identifier_present != 1 ||
            object_type != KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY ||
            identifier.kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
            identifier.text_data == NULL ||
            identifier.text_length != sizeof(expected_identifier) - 1 ||
            memcmp(identifier.text_data, expected_identifier,
                   sizeof(expected_identifier) - 1) != 0 ||
            correlation_present != 0 || correlation.data != NULL ||
            correlation.length != 0) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
    }
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    } else {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit synchronous Create did not complete at %s (category=%u cause=%u delivery=%u)",
                 failed_stage, category, cause, delivery);
    }
    if (response_item) kmipkit_client_batch_item_response_release(response_item);
    if (response) kmipkit_client_batch_response_release(response);
    if (batch) kmipkit_client_batch_release(batch);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return outcome;
}

static kmip_execution_outcome_t execute_cancel_route(kmip_live_client_t *client,
                                                     const char *cancellation_result) {
    static const uint8_t expected_correlation[] = "fixture-cancel-correlation";
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_t *seed_batch = NULL;
    kmipkit_client_batch_response_t *seed_response = NULL;
    kmipkit_client_batch_item_response_t *seed_response_item = NULL;
    kmipkit_client_async_operation_outcome_t *async_outcome = NULL;
    kmipkit_client_async_operation_response_v1_t cancel_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_byte_span_v1_t correlation = {0};
    uint8_t response_present = 0;
    uint32_t expected_cancel_result = KMIPKIT_ENUMERATION_CANCELLATION_RESULT_CANCELED;
    const char *failed_stage = "Cancellation Result selection";
    kmip_execution_outcome_t outcome = { .executed = true };
    int32_t status = cancellation_result_from_name(cancellation_result,
                                                   &expected_cancel_result) ? 0 :
        KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) {
        failed_stage = "Create attributes";
        status = create_symmetric_key_attributes(client, &attributes) ? 0 : -1;
    }
    if (status == 0) failed_stage = "Create item construction";
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (status == 0) failed_stage = "asynchronous batch construction";
    if (status == 0) status = kmipkit_client_batch_create(&seed_batch);
    if (status == 0) status = kmipkit_client_batch_set_asynchronous_indicator(seed_batch, 1);
    if (status == 0) status = set_async_seed_authentication(client, seed_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(seed_batch, &create_item);
    if (status == 0) {
        failed_stage = "asynchronous Create exchange";
        status = kmipkit_client_execute(client->client, &seed_batch, client->limits, &seed_response);
    }
    if (status == 0) {
        failed_stage = "Pending Create response validation";
        status = read_pending_create_correlation(
        seed_response, expected_correlation, sizeof(expected_correlation) - 1,
        &seed_response_item, &correlation);
    }
    if (status == 0) {
        failed_stage = "Cancel exchange";
        status = kmipkit_client_execute_cancel(
            client->client, correlation.data, correlation.length, client->limits, &async_outcome);
    }
    if (status == 0) {
        failed_stage = "typed Cancel response decoding";
        status = kmipkit_client_async_operation_outcome_cancel_response_v1(
            async_outcome, &response_present, &cancel_response);
    }
    if (status == 0) {
        bool valid = response_present != 0 &&
            cancel_response.operation == KMIPKIT_ENUMERATION_OPERATION_CANCEL &&
            cancel_response.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
            cancel_response.is_pending == 0 &&
            cancel_response.has_cancellation_result == 1 &&
            cancel_response.cancellation_result == expected_cancel_result &&
            cancel_response.has_asynchronous_correlation_value == 1 &&
            cancel_response.asynchronous_correlation_value.data != NULL &&
            cancel_response.asynchronous_correlation_value.length == correlation.length &&
            memcmp(cancel_response.asynchronous_correlation_value.data, correlation.data,
                   (size_t)correlation.length) == 0;
        outcome.success = valid;
        outcome.library_validated = valid;
        outcome.library_failed = !valid;
        outcome.has_result_status_code = true;
        outcome.result_status_code = cancel_response.result_status;
        if (!valid) {
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Cancel response did not preserve the successful result, echo, or Cancellation Result");
        }
    } else {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        const char *failure = "KMIPKit asynchronous seed or Cancel response was invalid";
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "%s during %s (status=%d category=%u cause=%u delivery=%u)",
                 failure, failed_stage, status, category, cause, delivery);
    }
    if (async_outcome) kmipkit_client_async_operation_outcome_release(async_outcome);
    if (seed_response_item) kmipkit_client_batch_item_response_release(seed_response_item);
    if (seed_response) kmipkit_client_batch_response_release(seed_response);
    if (seed_batch) kmipkit_client_batch_release(seed_batch);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return outcome;
}

static bool async_request_payload_preserves_correlation(kmipkit_ttlv_structure_t *payload,
                                                        const kmipkit_byte_span_v1_t *correlation) {
    if (!payload || !correlation || !correlation->data || correlation->length == 0) return false;
    kmipkit_ttlv_structure_view_t *view = NULL;
    kmipkit_ttlv_item_view_t *item = NULL;
    kmipkit_ttlv_value_view_t *value = NULL;
    uint64_t count = 0;
    bool valid = kmipkit_ttlv_structure_view(payload, &view) == 0 &&
        kmipkit_ttlv_structure_view_item_count(view, &count) == 0 && count == 1 &&
        kmipkit_ttlv_structure_view_item_at(view, 0, &item) == 0 &&
        item_view_has_tag(item, UINT32_C(0x420006), KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &value);
    uint64_t length = 0;
    if (valid) valid = kmipkit_ttlv_value_view_byte_length(value, &length) == 0 &&
        length == correlation->length;
    for (uint64_t index = 0; valid && index < length; ++index) {
        uint8_t byte = 0;
        valid = kmipkit_ttlv_value_view_byte_at(value, index, &byte) == 0 &&
            byte == correlation->data[index];
    }
    if (value) kmipkit_ttlv_value_view_release(value);
    if (item) kmipkit_ttlv_item_view_release(item);
    if (view) kmipkit_ttlv_structure_view_release(view);
    return valid;
}

static kmip_execution_outcome_t execute_v20_process_boundary_route(
    kmip_live_client_t *client) {
    static const uint8_t correlation_data[] = "fixture-process-v20-boundary";
    const kmipkit_byte_span_v1_t correlation = {
        .data = correlation_data,
        .length = sizeof(correlation_data) - 1,
    };
    kmipkit_process_request_t *request = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_client_async_operation_outcome_t *process_outcome = NULL;
    kmip_execution_outcome_t outcome = { .executed = true };
    int32_t status = kmipkit_process_request_create(
        correlation.data, correlation.length, &request);
    if (status == 0) {
        status = kmipkit_process_request_to_ttlv_payload(request, &payload);
    }
    if (status == 0 && !async_request_payload_preserves_correlation(payload, &correlation)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) {
        status = kmipkit_client_execute_process(
            client->client, correlation.data, correlation.length, 0, 0,
            client->limits, &process_outcome);
    }
    if (status != 0) {
        int32_t last_status = 0;
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&last_status, &category, &cause, &delivery);
        if (last_status != 0 && delivery == 1) {
            outcome.success = true;
            outcome.library_validated = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit rejected Process before sending under KMIP 2.0");
        } else {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not report a pre-send Process rejection under KMIP 2.0");
        }
    } else {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit accepted Process under KMIP 2.0");
    }
    if (process_outcome) kmipkit_client_async_operation_outcome_release(process_outcome);
    if (payload) kmipkit_ttlv_structure_release(payload);
    if (request) kmipkit_process_request_release(request);
    return outcome;
}

static kmip_execution_outcome_t execute_v20_query_async_requests_boundary_route(
    kmip_live_client_t *client) {
    kmipkit_query_async_requests_request_t *request = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_ttlv_structure_view_t *payload_view = NULL;
    kmipkit_client_async_operation_outcome_t *query_outcome = NULL;
    kmip_execution_outcome_t outcome = { .executed = true };
    uint64_t payload_item_count = 0;
    bool query_invoked = false;
    int32_t status = kmipkit_query_async_requests_request_create(&request);
    if (status == 0) status = kmipkit_query_async_requests_request_to_ttlv_payload(
        request, &payload);
    if (status == 0) status = kmipkit_ttlv_structure_view(payload, &payload_view);
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(
        payload_view, &payload_item_count);
    if (status == 0 && payload_item_count != 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) {
        query_invoked = true;
        status = kmipkit_client_execute_query_async_requests(
            client->client, 0, NULL, 0, 0, NULL, 0, 0, 0,
            client->limits, &query_outcome);
    }
    if (status != 0) {
        int32_t last_status = 0;
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        if (query_invoked) {
            (void)kmipkit_last_error_get(&last_status, &category, &cause, &delivery);
        }
        if (query_invoked && last_status != 0 && delivery == 1) {
            outcome.success = true;
            outcome.library_validated = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit rejected Query Asynchronous Requests before sending under KMIP 2.0");
        } else {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not report a pre-send Query Asynchronous Requests rejection under KMIP 2.0");
        }
    } else {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit accepted Query Asynchronous Requests under KMIP 2.0");
    }
    if (query_outcome) kmipkit_client_async_operation_outcome_release(query_outcome);
    if (payload_view) kmipkit_ttlv_structure_view_release(payload_view);
    if (payload) kmipkit_ttlv_structure_release(payload);
    if (request) kmipkit_query_async_requests_request_release(request);
    return outcome;
}

static bool async_response_correlation_matches(
    const kmipkit_client_async_operation_response_v1_t *response,
    const kmipkit_byte_span_v1_t *correlation) {
    if (!response || !correlation || !correlation->data ||
        response->has_asynchronous_correlation_value != 1 ||
        !response->asynchronous_correlation_value.data ||
        response->asynchronous_correlation_value.length != correlation->length) return false;
    return memcmp(response->asynchronous_correlation_value.data, correlation->data,
                  (size_t)correlation->length) == 0;
}

static kmip_execution_outcome_t execute_cancel_poll_race_route(kmip_live_client_t *client) {
    static const uint8_t expected_correlation[] = "fixture-cancel-correlation";
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_ttlv_structure_t *poll_payload = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_t *seed_batch = NULL;
    kmipkit_client_batch_response_t *seed_response = NULL;
    kmipkit_client_batch_item_response_t *seed_response_item = NULL;
    kmipkit_poll_request_t *poll_request = NULL;
    kmipkit_cancel_request_t *cancel_request = NULL;
    kmipkit_client_async_operation_outcome_t *poll_outcome = NULL;
    kmipkit_client_async_operation_outcome_t *cancel_outcome = NULL;
    kmipkit_ttlv_structure_t *cancel_payload = NULL;
    kmipkit_client_async_operation_response_v1_t poll_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_client_async_operation_response_v1_t cancel_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_byte_span_v1_t correlation = {0};
    kmipkit_byte_span_v1_t poll_request_correlation = {0};
    kmipkit_byte_span_v1_t cancel_request_correlation = {0};
    uint8_t poll_response_present = 0;
    uint8_t cancel_response_present = 0;
    kmip_execution_outcome_t outcome = { .executed = true };
    int32_t status = create_symmetric_key_attributes(client, &attributes) ? 0 : -1;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (status == 0) status = kmipkit_client_batch_create(&seed_batch);
    if (status == 0) status = kmipkit_client_batch_set_asynchronous_indicator(seed_batch, 1);
    if (status == 0) status = set_async_seed_authentication(client, seed_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(seed_batch, &create_item);
    if (status == 0) status = kmipkit_client_execute(
        client->client, &seed_batch, client->limits, &seed_response);
    if (status == 0) status = read_pending_create_correlation(
        seed_response, expected_correlation, sizeof(expected_correlation) - 1,
        &seed_response_item, &correlation);
    if (status == 0) status = kmipkit_poll_request_create(
        correlation.data, correlation.length, &poll_request);
    if (status == 0) status = kmipkit_poll_request_asynchronous_correlation_value(
        poll_request, &poll_request_correlation);
    if (status == 0 && (poll_request_correlation.length != correlation.length ||
        !poll_request_correlation.data || memcmp(poll_request_correlation.data, correlation.data,
                                                  (size_t)correlation.length) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_poll_request_to_ttlv_payload(poll_request, &poll_payload);
    if (status == 0 && !async_request_payload_preserves_correlation(poll_payload, &correlation)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_execute_poll(
        client->client, correlation.data, correlation.length, client->limits, &poll_outcome);
    if (status == 0) status = kmipkit_client_async_operation_outcome_poll_response_v1(
        poll_outcome, &poll_response_present, &poll_response);
    if (status == 0) {
        bool pending = poll_response_present != 0 &&
            poll_response.operation == KMIPKIT_ENUMERATION_OPERATION_POLL &&
            poll_response.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_PENDING &&
            poll_response.is_pending == 1 && poll_response.has_cancellation_result == 0 &&
            poll_response.has_response_payload == 0 &&
            async_response_correlation_matches(&poll_response, &correlation);
        if (!pending) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_cancel_request_create(
        correlation.data, correlation.length, &cancel_request);
    if (status == 0) status = kmipkit_cancel_request_asynchronous_correlation_value(
        cancel_request, &cancel_request_correlation);
    if (status == 0 && (cancel_request_correlation.length != correlation.length ||
        !cancel_request_correlation.data || memcmp(cancel_request_correlation.data, correlation.data,
                                                    (size_t)correlation.length) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_cancel_request_to_ttlv_payload(cancel_request, &cancel_payload);
    if (status == 0 && !async_request_payload_preserves_correlation(cancel_payload, &correlation)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_execute_cancel(
        client->client, correlation.data, correlation.length, client->limits, &cancel_outcome);
    if (status == 0) status = kmipkit_client_async_operation_outcome_cancel_response_v1(
        cancel_outcome, &cancel_response_present, &cancel_response);
    if (status == 0) {
        bool terminal = cancel_response_present != 0 &&
            cancel_response.operation == KMIPKIT_ENUMERATION_OPERATION_CANCEL &&
            cancel_response.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
            cancel_response.is_pending == 0 && cancel_response.has_cancellation_result == 1 &&
            cancel_response.cancellation_result == KMIPKIT_ENUMERATION_CANCELLATION_RESULT_CANCELED &&
            async_response_correlation_matches(&cancel_response, &correlation);
        outcome.success = terminal;
        outcome.library_validated = terminal;
        outcome.library_failed = !terminal;
        outcome.has_result_status_code = true;
        outcome.result_status_code = cancel_response.result_status;
        if (!terminal) {
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Poll/Cancel route did not preserve one pending and one terminal response");
        }
    } else {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit asynchronous Create/Poll/Cancel route failed (category=%u cause=%u delivery=%u)",
                 category, cause, delivery);
    }
    if (cancel_outcome) kmipkit_client_async_operation_outcome_release(cancel_outcome);
    if (poll_outcome) kmipkit_client_async_operation_outcome_release(poll_outcome);
    if (cancel_payload) kmipkit_ttlv_structure_release(cancel_payload);
    if (cancel_request) kmipkit_cancel_request_release(cancel_request);
    if (seed_response_item) kmipkit_client_batch_item_response_release(seed_response_item);
    if (seed_response) kmipkit_client_batch_response_release(seed_response);
    if (seed_batch) kmipkit_client_batch_release(seed_batch);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (poll_payload) kmipkit_ttlv_structure_release(poll_payload);
    if (poll_request) kmipkit_poll_request_release(poll_request);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return outcome;
}

static bool async_query_payload_preserves_correlation(
    kmipkit_ttlv_structure_t *payload, const kmipkit_byte_span_v1_t *correlation) {
    if (!payload || !correlation || !correlation->data || correlation->length == 0) return false;
    kmipkit_ttlv_structure_view_t *outer = NULL;
    kmipkit_ttlv_item_view_t *values_item = NULL;
    kmipkit_ttlv_value_view_t *values_value = NULL;
    kmipkit_ttlv_structure_view_t *values = NULL;
    kmipkit_ttlv_item_view_t *correlation_item = NULL;
    kmipkit_ttlv_value_view_t *correlation_value = NULL;
    uint64_t outer_count = 0;
    uint64_t values_count = 0;
    uint64_t actual_length = 0;
    bool matches = kmipkit_ttlv_structure_view(payload, &outer) == 0 &&
        kmipkit_ttlv_structure_view_item_count(outer, &outer_count) == 0 && outer_count == 1 &&
        kmipkit_ttlv_structure_view_item_at(outer, 0, &values_item) == 0 &&
        item_view_has_tag(values_item, UINT32_C(0x420176),
                          KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &values_value) &&
        kmipkit_ttlv_value_view_structure(values_value, &values) == 0 &&
        kmipkit_ttlv_structure_view_item_count(values, &values_count) == 0 && values_count == 1 &&
        kmipkit_ttlv_structure_view_item_at(values, 0, &correlation_item) == 0 &&
        item_view_has_tag(correlation_item, UINT32_C(0x420006),
                          KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &correlation_value) &&
        kmipkit_ttlv_value_view_byte_length(correlation_value, &actual_length) == 0 &&
        actual_length == correlation->length;
    for (uint64_t index = 0; matches && index < actual_length; ++index) {
        uint8_t actual = 0;
        matches = kmipkit_ttlv_value_view_byte_at(correlation_value, index, &actual) == 0 &&
            actual == correlation->data[index];
    }
    if (correlation_value) kmipkit_ttlv_value_view_release(correlation_value);
    if (correlation_item) kmipkit_ttlv_item_view_release(correlation_item);
    if (values) kmipkit_ttlv_structure_view_release(values);
    if (values_value) kmipkit_ttlv_value_view_release(values_value);
    if (values_item) kmipkit_ttlv_item_view_release(values_item);
    if (outer) kmipkit_ttlv_structure_view_release(outer);
    return matches;
}

static bool async_query_payload_preserves_filters(
    kmipkit_ttlv_structure_t *payload,
    const kmipkit_byte_span_v1_t *correlations,
    uint64_t correlation_count,
    const uint32_t *operations,
    uint64_t operation_count) {
    kmipkit_ttlv_structure_view_t *outer = NULL;
    kmipkit_ttlv_item_view_t *field = NULL;
    kmipkit_ttlv_value_view_t *field_value = NULL;
    kmipkit_ttlv_structure_view_t *operation_values = NULL;
    kmipkit_ttlv_structure_view_t *correlation_values = NULL;
    uint64_t field_count = 0;
    uint64_t operation_fields = 0;
    uint64_t correlation_fields = 0;
    bool valid = payload && correlations && correlation_count > 0 &&
        operations && operation_count > 0 &&
        kmipkit_ttlv_structure_view(payload, &outer) == 0 &&
        kmipkit_ttlv_structure_view_item_count(outer, &field_count) == 0 &&
        field_count == 2;
    for (uint64_t index = 0; valid && index < field_count; ++index) {
        field = NULL;
        field_value = NULL;
        valid = kmipkit_ttlv_structure_view_item_at(outer, index, &field) == 0;
        if (valid && item_view_has_tag(field, UINT32_C(0x42014F),
                                       KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &field_value)) {
            uint64_t actual_count = 0;
            kmipkit_ttlv_item_view_t *operation_item = NULL;
            kmipkit_ttlv_value_view_t *operation_value = NULL;
            uint32_t operation = 0;
            ++operation_fields;
            valid = operation_fields == 1 &&
                kmipkit_ttlv_value_view_structure(field_value, &operation_values) == 0 &&
                kmipkit_ttlv_structure_view_item_count(operation_values, &actual_count) == 0 &&
                actual_count == operation_count;
            for (uint64_t operation_index = 0;
                 valid && operation_index < operation_count; ++operation_index) {
                operation_item = NULL;
                operation_value = NULL;
                valid = kmipkit_ttlv_structure_view_item_at(
                    operation_values, operation_index, &operation_item) == 0 &&
                    item_view_has_tag(operation_item, UINT32_C(0x42005C),
                                      KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &operation_value) &&
                    kmipkit_ttlv_value_view_enumeration(operation_value, &operation) == 0 &&
                    operation == operations[operation_index];
                if (operation_value) kmipkit_ttlv_value_view_release(operation_value);
                if (operation_item) kmipkit_ttlv_item_view_release(operation_item);
            }
            if (operation_values) {
                kmipkit_ttlv_structure_view_release(operation_values);
                operation_values = NULL;
            }
        } else if (valid && item_view_has_tag(field, UINT32_C(0x420176),
                                              KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &field_value)) {
            uint64_t actual_count = 0;
            ++correlation_fields;
            valid = correlation_fields == 1 &&
                kmipkit_ttlv_value_view_structure(field_value, &correlation_values) == 0 &&
                kmipkit_ttlv_structure_view_item_count(correlation_values, &actual_count) == 0 &&
                actual_count == correlation_count;
            for (uint64_t correlation_index = 0;
                 valid && correlation_index < correlation_count; ++correlation_index) {
                kmipkit_ttlv_item_view_t *correlation_item = NULL;
                kmipkit_ttlv_value_view_t *correlation_value = NULL;
                uint64_t actual_length = 0;
                valid = kmipkit_ttlv_structure_view_item_at(
                    correlation_values, correlation_index, &correlation_item) == 0 &&
                    item_view_has_tag(correlation_item, UINT32_C(0x420006),
                                      KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &correlation_value) &&
                    correlations[correlation_index].data &&
                    kmipkit_ttlv_value_view_byte_length(correlation_value, &actual_length) == 0 &&
                    actual_length == correlations[correlation_index].length;
                for (uint64_t byte_index = 0; valid && byte_index < actual_length; ++byte_index) {
                    uint8_t actual = 0;
                    valid = kmipkit_ttlv_value_view_byte_at(
                        correlation_value, byte_index, &actual) == 0 &&
                        actual == correlations[correlation_index].data[byte_index];
                }
                if (correlation_value) kmipkit_ttlv_value_view_release(correlation_value);
                if (correlation_item) kmipkit_ttlv_item_view_release(correlation_item);
            }
        } else {
            valid = false;
        }
        if (field_value) kmipkit_ttlv_value_view_release(field_value);
        if (field) kmipkit_ttlv_item_view_release(field);
    }
    valid = valid && operation_fields == 1 && correlation_fields == 1;
    if (operation_values) kmipkit_ttlv_structure_view_release(operation_values);
    if (correlation_values) kmipkit_ttlv_structure_view_release(correlation_values);
    if (outer) kmipkit_ttlv_structure_view_release(outer);
    return valid;
}

static bool async_query_response_has_exact_pending_create(
    kmipkit_ttlv_structure_t *payload,
    const uint8_t *expected_correlation,
    uint64_t expected_correlation_length) {
    kmipkit_ttlv_structure_view_t *outer = NULL;
    kmipkit_ttlv_item_view_t *request_item = NULL;
    kmipkit_ttlv_value_view_t *request_value = NULL;
    kmipkit_ttlv_structure_view_t *request = NULL;
    uint64_t outer_count = 0;
    uint64_t member_count = 0;
    bool has_correlation = false;
    bool has_operation = false;
    bool has_submission_date = false;
    bool has_processing_stage = false;
    bool valid = payload && expected_correlation && expected_correlation_length > 0 &&
        kmipkit_ttlv_structure_view(payload, &outer) == 0 &&
        kmipkit_ttlv_structure_view_item_count(outer, &outer_count) == 0 && outer_count == 1 &&
        kmipkit_ttlv_structure_view_item_at(outer, 0, &request_item) == 0 &&
        item_view_has_tag(request_item, UINT32_C(0x420173),
                          KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &request_value) &&
        kmipkit_ttlv_value_view_structure(request_value, &request) == 0 &&
        kmipkit_ttlv_structure_view_item_count(request, &member_count) == 0 && member_count == 4;
    for (uint64_t index = 0; valid && index < member_count; ++index) {
        kmipkit_ttlv_item_view_t *member = NULL;
        kmipkit_ttlv_value_view_t *value = NULL;
        valid = kmipkit_ttlv_structure_view_item_at(request, index, &member) == 0;
        if (valid && item_view_has_tag(member, UINT32_C(0x420006),
                                       KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &value)) {
            uint64_t length = 0;
            has_correlation = true;
            valid = kmipkit_ttlv_value_view_byte_length(value, &length) == 0 &&
                length == expected_correlation_length;
            for (uint64_t byte_index = 0; valid && byte_index < length; ++byte_index) {
                uint8_t actual = 0;
                valid = kmipkit_ttlv_value_view_byte_at(value, byte_index, &actual) == 0 &&
                    actual == expected_correlation[byte_index];
            }
        } else if (valid && item_view_has_tag(member, UINT32_C(0x42005C),
                                              KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &value)) {
            uint32_t operation = 0;
            has_operation = true;
            valid = kmipkit_ttlv_value_view_enumeration(value, &operation) == 0 &&
                operation == KMIPKIT_ENUMERATION_OPERATION_CREATE;
        } else if (valid && item_view_has_tag(member, UINT32_C(0x420174),
                                              KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME_EXTENDED, &value)) {
            int64_t submission_date = 0;
            has_submission_date = true;
            valid = kmipkit_ttlv_value_view_date_time_extended(value, &submission_date) == 0;
        } else if (valid && item_view_has_tag(member, UINT32_C(0x420175),
                                              KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &value)) {
            uint32_t processing_stage = 0;
            has_processing_stage = true;
            valid = kmipkit_ttlv_value_view_enumeration(value, &processing_stage) == 0 &&
                processing_stage == 2;
        } else {
            valid = false;
        }
        if (value) kmipkit_ttlv_value_view_release(value);
        if (member) kmipkit_ttlv_item_view_release(member);
    }
    valid = valid && has_correlation && has_operation && has_submission_date &&
        has_processing_stage;
    if (request) kmipkit_ttlv_structure_view_release(request);
    if (request_value) kmipkit_ttlv_value_view_release(request_value);
    if (request_item) kmipkit_ttlv_item_view_release(request_item);
    if (outer) kmipkit_ttlv_structure_view_release(outer);
    return valid;
}

static bool poll_create_payload_matches_fixture(kmipkit_ttlv_structure_t *payload) {
    static const uint8_t expected_identifier[] = "fixture-key-1";
    if (!payload) return false;
    kmipkit_ttlv_structure_view_t *view = NULL;
    kmipkit_ttlv_item_view_t *object_type_item = NULL;
    kmipkit_ttlv_value_view_t *object_type_value = NULL;
    kmipkit_ttlv_item_view_t *identifier_item = NULL;
    kmipkit_ttlv_value_view_t *identifier_value = NULL;
    uint64_t field_count = 0;
    uint32_t object_type = 0;
    uint64_t identifier_length = 0;
    bool matches = kmipkit_ttlv_structure_view(payload, &view) == 0 &&
        kmipkit_ttlv_structure_view_item_count(view, &field_count) == 0 && field_count == 2 &&
        kmipkit_ttlv_structure_view_item_at(view, 0, &object_type_item) == 0 &&
        item_view_has_tag(object_type_item, UINT32_C(0x420057),
                          KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &object_type_value) &&
        kmipkit_ttlv_value_view_enumeration(object_type_value, &object_type) == 0 &&
        object_type == KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY &&
        kmipkit_ttlv_structure_view_item_at(view, 1, &identifier_item) == 0 &&
        item_view_has_tag(identifier_item, UINT32_C(0x420094),
                          KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING, &identifier_value) &&
        kmipkit_ttlv_value_view_byte_length(identifier_value, &identifier_length) == 0 &&
        identifier_length == sizeof(expected_identifier) - 1;
    for (uint64_t index = 0; matches && index < identifier_length; ++index) {
        uint8_t actual = 0;
        matches = kmipkit_ttlv_value_view_byte_at(identifier_value, index, &actual) == 0 &&
            actual == expected_identifier[index];
    }
    if (identifier_value) kmipkit_ttlv_value_view_release(identifier_value);
    if (identifier_item) kmipkit_ttlv_item_view_release(identifier_item);
    if (object_type_value) kmipkit_ttlv_value_view_release(object_type_value);
    if (object_type_item) kmipkit_ttlv_item_view_release(object_type_item);
    if (view) kmipkit_ttlv_structure_view_release(view);
    return matches;
}

static bool poll_create_payload_matches_identifier(
    kmipkit_ttlv_structure_t *payload,
    const uint8_t *expected_identifier,
    uint64_t expected_identifier_length) {
    if (!payload || !expected_identifier || expected_identifier_length == 0) return false;
    kmipkit_ttlv_structure_view_t *view = NULL;
    kmipkit_ttlv_item_view_t *object_type_item = NULL;
    kmipkit_ttlv_value_view_t *object_type_value = NULL;
    kmipkit_ttlv_item_view_t *identifier_item = NULL;
    kmipkit_ttlv_value_view_t *identifier_value = NULL;
    uint64_t field_count = 0;
    uint32_t object_type = 0;
    uint64_t identifier_length = 0;
    bool matches = kmipkit_ttlv_structure_view(payload, &view) == 0 &&
        kmipkit_ttlv_structure_view_item_count(view, &field_count) == 0 && field_count == 2 &&
        kmipkit_ttlv_structure_view_item_at(view, 0, &object_type_item) == 0 &&
        item_view_has_tag(object_type_item, UINT32_C(0x420057),
                          KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &object_type_value) &&
        kmipkit_ttlv_value_view_enumeration(object_type_value, &object_type) == 0 &&
        object_type == KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY &&
        kmipkit_ttlv_structure_view_item_at(view, 1, &identifier_item) == 0 &&
        item_view_has_tag(identifier_item, UINT32_C(0x420094),
                          KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING, &identifier_value) &&
        kmipkit_ttlv_value_view_byte_length(identifier_value, &identifier_length) == 0 &&
        identifier_length == expected_identifier_length;
    for (uint64_t index = 0; matches && index < identifier_length; ++index) {
        uint8_t actual = 0;
        matches = kmipkit_ttlv_value_view_byte_at(identifier_value, index, &actual) == 0 &&
            actual == expected_identifier[index];
    }
    if (identifier_value) kmipkit_ttlv_value_view_release(identifier_value);
    if (identifier_item) kmipkit_ttlv_item_view_release(identifier_item);
    if (object_type_value) kmipkit_ttlv_value_view_release(object_type_value);
    if (object_type_item) kmipkit_ttlv_item_view_release(object_type_item);
    if (view) kmipkit_ttlv_structure_view_release(view);
    return matches;
}

static int32_t execute_async_query_poll(
    kmip_live_client_t *client,
    const kmipkit_byte_span_v1_t *correlation,
    uint32_t expected_status,
    const uint8_t *expected_identifier,
    uint64_t expected_identifier_length) {
    kmipkit_poll_request_t *request = NULL;
    kmipkit_ttlv_structure_t *request_payload = NULL;
    kmipkit_client_async_operation_outcome_t *outcome = NULL;
    kmipkit_ttlv_structure_t *response_payload = NULL;
    kmipkit_client_async_operation_response_v1_t response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_byte_span_v1_t request_correlation = {0};
    uint8_t response_present = 0;
    uint8_t payload_present = 0;
    int32_t status = correlation && correlation->data && correlation->length > 0 ?
        kmipkit_poll_request_create(correlation->data, correlation->length, &request) :
        KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_poll_request_asynchronous_correlation_value(
        request, &request_correlation);
    if (status == 0 && (request_correlation.length != correlation->length ||
        !request_correlation.data || memcmp(request_correlation.data, correlation->data,
                                             (size_t)correlation->length) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_poll_request_to_ttlv_payload(request, &request_payload);
    if (status == 0 && !async_request_payload_preserves_correlation(request_payload, correlation)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_execute_poll(
        client->client, correlation->data, correlation->length, client->limits, &outcome);
    if (status == 0) status = kmipkit_client_async_operation_outcome_poll_response_v1(
        outcome, &response_present, &response);
    if (status == 0 && (response_present == 0 ||
        response.operation != KMIPKIT_ENUMERATION_OPERATION_POLL ||
        response.result_status != expected_status || response.is_pending != 0 ||
        response.has_cancellation_result != 0 ||
        response.has_asynchronous_correlation_value != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0 && expected_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        if (response.has_response_payload != 1 || !expected_identifier ||
            expected_identifier_length == 0) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
        if (status == 0) status = kmipkit_client_async_operation_outcome_response_payload_ttlv(
            outcome, &payload_present, &response_payload);
        if (status == 0 && (!payload_present || !poll_create_payload_matches_identifier(
            response_payload, expected_identifier, expected_identifier_length))) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
    } else if (status == 0 && response.has_response_payload != 0) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (response_payload) kmipkit_ttlv_structure_release(response_payload);
    if (outcome) kmipkit_client_async_operation_outcome_release(outcome);
    if (request_payload) kmipkit_ttlv_structure_release(request_payload);
    if (request) kmipkit_poll_request_release(request);
    return status;
}

static int32_t destroy_async_query_created_key(
    kmip_live_client_t *client,
    const uint8_t *identifier_bytes,
    uint64_t identifier_length) {
    kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = identifier_bytes,
        .text_length = identifier_length
    };
    kmipkit_client_batch_item_t *item = NULL;
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_client_batch_item_response_t *response_item = NULL;
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    uint64_t response_count = 0;
    int32_t status = kmipkit_client_batch_item_destroy(&identifier, &item);
    if (status == 0) status = kmipkit_client_batch_create(&batch);
    if (status == 0) status = set_async_seed_authentication(client, batch);
    if (status == 0) status = kmipkit_client_batch_add_item(batch, &item);
    if (status == 0) status = kmipkit_client_execute(
        client->client, &batch, client->limits, &response);
    if (status == 0) status = kmipkit_client_batch_response_item_count(response, &response_count);
    if (status == 0 && response_count == 1) {
        status = kmipkit_client_batch_response_item_at(response, 0, &response_item);
    } else if (status == 0) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        response_item, &metadata);
    if (status == 0 && (!destroy_response_matches_key(response_item, &identifier, &status) ||
        metadata.operation != KMIPKIT_ENUMERATION_OPERATION_DESTROY ||
        metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
        if (status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (response_item) kmipkit_client_batch_item_response_release(response_item);
    if (response) kmipkit_client_batch_response_release(response);
    if (batch) kmipkit_client_batch_release(batch);
    if (item) kmipkit_client_batch_item_release(item);
    return status;
}

static kmip_execution_outcome_t execute_async_poll_cancel_no_recursion_route(
    kmip_live_client_t *client) {
    static const uint8_t correlation_bytes[] = "fixture-cancel-correlation";
    kmipkit_poll_request_t *poll_request = NULL;
    kmipkit_ttlv_structure_t *poll_payload = NULL;
    kmipkit_cancel_request_t *cancel_request = NULL;
    kmipkit_ttlv_structure_t *cancel_payload = NULL;
    kmipkit_client_async_operation_outcome_t *poll_outcome = NULL;
    kmipkit_client_async_operation_outcome_t *cancel_outcome = NULL;
    kmipkit_client_async_operation_response_v1_t poll_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_client_async_operation_response_v1_t cancel_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_byte_span_v1_t correlation = {
        .data = correlation_bytes,
        .length = sizeof(correlation_bytes) - 1
    };
    kmipkit_byte_span_v1_t poll_correlation = {0};
    kmipkit_byte_span_v1_t cancel_correlation = {0};
    uint8_t poll_present = 0;
    uint8_t cancel_present = 0;
    kmip_execution_outcome_t outcome = { .executed = true };
    int32_t status = kmipkit_poll_request_create(
        correlation.data, correlation.length, &poll_request);
    if (status == 0) status = kmipkit_poll_request_asynchronous_correlation_value(
        poll_request, &poll_correlation);
    if (status == 0 && (poll_correlation.length != correlation.length ||
        !poll_correlation.data || memcmp(poll_correlation.data, correlation.data,
                                         (size_t)correlation.length) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_poll_request_to_ttlv_payload(poll_request, &poll_payload);
    if (status == 0 && !async_request_payload_preserves_correlation(poll_payload, &correlation)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_execute_poll(
        client->client, correlation.data, correlation.length, client->limits, &poll_outcome);
    if (status == 0) status = kmipkit_client_async_operation_outcome_poll_response_v1(
        poll_outcome, &poll_present, &poll_response);
    if (status == 0 && (poll_present == 0 ||
        poll_response.operation != KMIPKIT_ENUMERATION_OPERATION_POLL ||
        poll_response.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
        poll_response.is_pending != 0 || poll_response.has_cancellation_result != 0 ||
        poll_response.has_asynchronous_correlation_value != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_cancel_request_create(
        correlation.data, correlation.length, &cancel_request);
    if (status == 0) status = kmipkit_cancel_request_asynchronous_correlation_value(
        cancel_request, &cancel_correlation);
    if (status == 0 && (cancel_correlation.length != correlation.length ||
        !cancel_correlation.data || memcmp(cancel_correlation.data, correlation.data,
                                           (size_t)correlation.length) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_cancel_request_to_ttlv_payload(cancel_request, &cancel_payload);
    if (status == 0 && !async_request_payload_preserves_correlation(cancel_payload, &correlation)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_execute_cancel(
        client->client, correlation.data, correlation.length, client->limits, &cancel_outcome);
    if (status == 0) status = kmipkit_client_async_operation_outcome_cancel_response_v1(
        cancel_outcome, &cancel_present, &cancel_response);
    if (status == 0) {
        bool valid = cancel_present != 0 &&
            cancel_response.operation == KMIPKIT_ENUMERATION_OPERATION_CANCEL &&
            cancel_response.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
            cancel_response.is_pending == 0 &&
            cancel_response.has_cancellation_result == 1 &&
            cancel_response.cancellation_result == KMIPKIT_ENUMERATION_CANCELLATION_RESULT_CANCELED &&
            async_response_correlation_matches(&cancel_response, &correlation);
        outcome.success = valid;
        outcome.library_validated = valid;
        outcome.library_failed = !valid;
        outcome.has_result_status_code = true;
        outcome.result_status_code = cancel_response.result_status;
        if (!valid) {
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Poll was pending or Cancel did not echo its request correlation");
        }
    } else {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit non-recursive Poll/Cancel route failed (category=%u cause=%u delivery=%u)",
                 category, cause, delivery);
    }
    if (cancel_outcome) kmipkit_client_async_operation_outcome_release(cancel_outcome);
    if (poll_outcome) kmipkit_client_async_operation_outcome_release(poll_outcome);
    if (cancel_payload) kmipkit_ttlv_structure_release(cancel_payload);
    if (cancel_request) kmipkit_cancel_request_release(cancel_request);
    if (poll_payload) kmipkit_ttlv_structure_release(poll_payload);
    if (poll_request) kmipkit_poll_request_release(poll_request);
    return outcome;
}

static bool async_pending_poll_response_matches(
    const kmipkit_client_async_operation_response_v1_t *response,
    const kmipkit_byte_span_v1_t *correlation) {
    return response && correlation && correlation->data &&
        response->operation == KMIPKIT_ENUMERATION_OPERATION_POLL &&
        response->result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_PENDING &&
        response->is_pending != 0 && response->has_asynchronous_correlation_value == 1 &&
        response->asynchronous_correlation_value.length == correlation->length &&
        response->asynchronous_correlation_value.data &&
        memcmp(response->asynchronous_correlation_value.data, correlation->data,
               (size_t)correlation->length) == 0 &&
        response->has_response_payload == 0;
}

static kmip_execution_outcome_t execute_async_poll_final_failure_route(
    kmip_live_client_t *client) {
    static const uint8_t expected_correlation[] = "fixture-cancel-correlation";
    static const uint8_t expected_result_message[] = "controlled Create failure";
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_t *create_batch = NULL;
    kmipkit_client_batch_response_t *create_response = NULL;
    kmipkit_client_batch_item_response_t *create_response_item = NULL;
    kmipkit_poll_request_t *poll_request = NULL;
    kmipkit_ttlv_structure_t *poll_payload = NULL;
    kmipkit_client_async_operation_outcome_t *pending_poll_outcome = NULL;
    kmipkit_client_async_operation_outcome_t *failed_poll_outcome = NULL;
    kmipkit_client_async_operation_response_v1_t pending_poll = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_client_async_operation_response_v1_t failed_poll = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_client_async_operation_metadata_v1_t failed_metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_metadata_v1_t),
        .abi_version = 1
    };
    kmipkit_byte_span_v1_t correlation = {0};
    kmipkit_byte_span_v1_t poll_correlation = {0};
    uint8_t pending_present = 0;
    uint8_t failed_present = 0;
    kmip_execution_outcome_t outcome = { .executed = true };
    const char *failed_stage = "asynchronous Create setup";
    int32_t status = create_symmetric_key_attributes(client, &attributes) ? 0 : -1;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (status == 0) status = kmipkit_client_batch_create(&create_batch);
    if (status == 0) status = kmipkit_client_batch_set_asynchronous_indicator(
        create_batch, KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_MANDATORY);
    if (status == 0) status = set_async_seed_authentication(client, create_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(create_batch, &create_item);
    if (status == 0) status = kmipkit_client_execute(
        client->client, &create_batch, client->limits, &create_response);
    if (status == 0) status = read_pending_create_correlation(
        create_response, expected_correlation, sizeof(expected_correlation) - 1,
        &create_response_item, &correlation);
    if (status == 0) {
        failed_stage = "Poll request construction";
        status = kmipkit_poll_request_create(
            correlation.data, correlation.length, &poll_request);
    }
    if (status == 0) status = kmipkit_poll_request_asynchronous_correlation_value(
        poll_request, &poll_correlation);
    if (status == 0 && (poll_correlation.length != correlation.length ||
        !poll_correlation.data || memcmp(poll_correlation.data, correlation.data,
                                         (size_t)correlation.length) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_poll_request_to_ttlv_payload(poll_request, &poll_payload);
    if (status == 0 && !async_request_payload_preserves_correlation(poll_payload, &correlation)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) {
        failed_stage = "first Poll execution";
        status = kmipkit_client_execute_poll(
            client->client, correlation.data, correlation.length,
            client->limits, &pending_poll_outcome);
    }
    if (status == 0) status = kmipkit_client_async_operation_outcome_poll_response_v1(
        pending_poll_outcome, &pending_present, &pending_poll);
    if (status == 0 && (pending_present == 0 ||
        !async_pending_poll_response_matches(&pending_poll, &correlation))) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) {
        failed_stage = "terminal Poll execution";
        status = kmipkit_client_execute_poll(
            client->client, correlation.data, correlation.length,
            client->limits, &failed_poll_outcome);
    }
    if (status == 0) status = kmipkit_client_async_operation_outcome_poll_response_v1(
        failed_poll_outcome, &failed_present, &failed_poll);
    if (status == 0) status = kmipkit_client_async_operation_outcome_metadata_v1(
        failed_poll_outcome, &failed_metadata);
    if (status == 0) {
        bool valid = failed_present != 0 &&
            failed_poll.operation == KMIPKIT_ENUMERATION_OPERATION_POLL &&
            failed_poll.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
            failed_poll.is_pending == 0 && failed_poll.has_asynchronous_correlation_value == 0 &&
            failed_poll.has_response_payload == 0 &&
            failed_metadata.operation == KMIPKIT_ENUMERATION_OPERATION_POLL &&
            failed_metadata.outcome_kind == 1 &&
            failed_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
            failed_metadata.has_result_reason == 1 &&
            failed_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_GENERAL_FAILURE &&
            failed_metadata.has_result_message == 1 &&
            failed_metadata.result_message_length == sizeof(expected_result_message) - 1 &&
            failed_metadata.result_message_data &&
            memcmp(failed_metadata.result_message_data, expected_result_message,
                   sizeof(expected_result_message) - 1) == 0;
        outcome.success = valid;
        outcome.library_validated = valid;
        outcome.library_failed = !valid;
        outcome.has_result_status_code = true;
        outcome.result_status_code = failed_poll.result_status;
        outcome.has_result_reason_code = failed_metadata.has_result_reason != 0;
        outcome.result_reason_code = failed_metadata.result_reason;
        if (!valid) {
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not preserve the terminal asynchronous Create failure");
        }
    }
    if (status != 0) {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit asynchronous Create/Poll failure route failed at %s (category=%u cause=%u delivery=%u)",
                 failed_stage, category, cause, delivery);
    }
    if (failed_poll_outcome) kmipkit_client_async_operation_outcome_release(failed_poll_outcome);
    if (pending_poll_outcome) kmipkit_client_async_operation_outcome_release(pending_poll_outcome);
    if (poll_payload) kmipkit_ttlv_structure_release(poll_payload);
    if (poll_request) kmipkit_poll_request_release(poll_request);
    if (create_response_item) kmipkit_client_batch_item_response_release(create_response_item);
    if (create_response) kmipkit_client_batch_response_release(create_response);
    if (create_batch) kmipkit_client_batch_release(create_batch);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return outcome;
}

static kmip_execution_outcome_t execute_async_unknown_correlation_route(
    kmip_live_client_t *client) {
    static const uint8_t unknown_correlation[] = "unknown-unissued-value";
    kmipkit_poll_request_t *poll_request = NULL;
    kmipkit_ttlv_structure_t *poll_payload = NULL;
    kmipkit_client_async_operation_outcome_t *poll_outcome = NULL;
    kmipkit_client_async_operation_response_v1_t poll_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_client_async_operation_metadata_v1_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_metadata_v1_t),
        .abi_version = 1
    };
    kmipkit_byte_span_v1_t request_correlation = {0};
    uint8_t response_present = 0;
    kmip_execution_outcome_t outcome = { .executed = true };
    const char *failed_stage = "Poll request construction";
    int32_t status = kmipkit_poll_request_create(
        unknown_correlation, sizeof(unknown_correlation) - 1, &poll_request);
    if (status == 0) status = kmipkit_poll_request_asynchronous_correlation_value(
        poll_request, &request_correlation);
    if (status == 0 && (request_correlation.length != sizeof(unknown_correlation) - 1 ||
        !request_correlation.data ||
        memcmp(request_correlation.data, unknown_correlation,
               sizeof(unknown_correlation) - 1) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_poll_request_to_ttlv_payload(
        poll_request, &poll_payload);
    kmipkit_byte_span_v1_t expected_correlation = {
        .data = unknown_correlation,
        .length = sizeof(unknown_correlation) - 1
    };
    if (status == 0 &&
        !async_request_payload_preserves_correlation(poll_payload, &expected_correlation)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) {
        failed_stage = "Poll execution";
        status = kmipkit_client_execute_poll(
            client->client, unknown_correlation, sizeof(unknown_correlation) - 1,
            client->limits, &poll_outcome);
    }
    if (status == 0) status = kmipkit_client_async_operation_outcome_poll_response_v1(
        poll_outcome, &response_present, &poll_response);
    if (status == 0) status = kmipkit_client_async_operation_outcome_metadata_v1(
        poll_outcome, &metadata);
    if (status == 0) {
        bool valid = response_present != 0 &&
            poll_response.operation == KMIPKIT_ENUMERATION_OPERATION_POLL &&
            poll_response.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
            poll_response.is_pending == 0 &&
            poll_response.has_asynchronous_correlation_value == 0 &&
            poll_response.has_response_payload == 0 &&
            metadata.operation == KMIPKIT_ENUMERATION_OPERATION_POLL &&
            metadata.outcome_kind == 1 &&
            metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
            metadata.has_result_reason == 1 &&
            metadata.result_reason ==
                KMIPKIT_ENUMERATION_RESULT_REASON_INVALID_ASYNCHRONOUS_CORRELATION_VALUE &&
            metadata.has_result_message == 0;
        outcome.success = valid;
        outcome.library_validated = valid;
        outcome.library_failed = !valid;
        outcome.has_result_status_code = true;
        outcome.result_status_code = poll_response.result_status;
        outcome.has_result_reason_code = metadata.has_result_reason != 0;
        outcome.result_reason_code = metadata.result_reason;
        if (!valid) {
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not preserve the terminal invalid asynchronous correlation result");
        }
    }
    if (status != 0) {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit unknown-correlation Poll failed at %s (category=%u cause=%u delivery=%u)",
                 failed_stage, category, cause, delivery);
    }
    if (poll_outcome) kmipkit_client_async_operation_outcome_release(poll_outcome);
    if (poll_payload) kmipkit_ttlv_structure_release(poll_payload);
    if (poll_request) kmipkit_poll_request_release(poll_request);
    return outcome;
}

static kmip_execution_outcome_t execute_async_poll_repeated_pending_route(
    kmip_live_client_t *client) {
    static const uint8_t expected_correlation[] = "fixture-cancel-correlation";
    static const uint8_t expected_identifier[] = "fixture-key-1";
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_t *create_batch = NULL;
    kmipkit_client_batch_response_t *create_response = NULL;
    kmipkit_client_batch_item_response_t *create_response_item = NULL;
    kmipkit_poll_request_t *poll_request = NULL;
    kmipkit_ttlv_structure_t *poll_request_payload = NULL;
    kmipkit_client_async_operation_outcome_t *poll_outcomes[3] = {NULL, NULL, NULL};
    kmipkit_ttlv_structure_t *poll_response_payload = NULL;
    kmipkit_client_batch_item_t *destroy_item = NULL;
    kmipkit_client_batch_t *destroy_batch = NULL;
    kmipkit_client_batch_response_t *destroy_response = NULL;
    kmipkit_client_batch_item_response_t *destroy_response_item = NULL;
    kmipkit_unique_identifier_v1_t destroy_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = expected_identifier,
        .text_length = sizeof(expected_identifier) - 1
    };
    kmipkit_client_batch_item_metadata_v2_t destroy_metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    kmipkit_client_async_operation_response_v1_t poll_responses[3] = {
        {.struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
         .abi_version = 1},
        {.struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
         .abi_version = 1},
        {.struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
         .abi_version = 1},
    };
    kmipkit_byte_span_v1_t correlation = {0};
    kmipkit_byte_span_v1_t poll_correlation = {0};
    uint8_t poll_present[3] = {0, 0, 0};
    uint64_t destroy_response_count = 0;
    kmip_execution_outcome_t outcome = { .executed = true };
    const char *failed_stage = "asynchronous Create setup";
    int32_t status = create_symmetric_key_attributes(client, &attributes) ? 0 : -1;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (status == 0) status = kmipkit_client_batch_create(&create_batch);
    if (status == 0) status = kmipkit_client_batch_set_asynchronous_indicator(
        create_batch, KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_MANDATORY);
    if (status == 0) status = set_async_seed_authentication(client, create_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(create_batch, &create_item);
    if (status == 0) status = kmipkit_client_execute(
        client->client, &create_batch, client->limits, &create_response);
    if (status == 0) status = read_pending_create_correlation(
        create_response, expected_correlation, sizeof(expected_correlation) - 1,
        &create_response_item, &correlation);
    if (status == 0) {
        failed_stage = "Poll request construction";
        status = kmipkit_poll_request_create(
            correlation.data, correlation.length, &poll_request);
    }
    if (status == 0) status = kmipkit_poll_request_asynchronous_correlation_value(
        poll_request, &poll_correlation);
    if (status == 0 && (poll_correlation.length != correlation.length ||
        !poll_correlation.data || memcmp(poll_correlation.data, correlation.data,
                                         (size_t)correlation.length) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_poll_request_to_ttlv_payload(
        poll_request, &poll_request_payload);
    if (status == 0 && !async_request_payload_preserves_correlation(
        poll_request_payload, &correlation)) status = KMIPKIT_ERROR_INVALID_INPUT;
    for (size_t poll_index = 0; status == 0 && poll_index < 3; ++poll_index) {
        failed_stage = poll_index < 2 ? "Pending Poll execution" : "terminal Poll execution";
        status = kmipkit_client_execute_poll(
            client->client, correlation.data, correlation.length,
            client->limits, &poll_outcomes[poll_index]);
        if (status == 0) status = kmipkit_client_async_operation_outcome_poll_response_v1(
            poll_outcomes[poll_index], &poll_present[poll_index], &poll_responses[poll_index]);
        if (status != 0 || poll_present[poll_index] == 0 ||
            poll_responses[poll_index].operation != KMIPKIT_ENUMERATION_OPERATION_POLL) {
            if (status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
            break;
        }
        if (poll_index < 2) {
            if (!async_pending_poll_response_matches(
                    &poll_responses[poll_index], &correlation)) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        } else {
            const kmipkit_client_async_operation_response_v1_t *completed =
                &poll_responses[poll_index];
            if (completed->result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
                completed->is_pending != 0 ||
                completed->has_asynchronous_correlation_value != 0 ||
                completed->has_response_payload != 1) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
            if (status == 0) status = kmipkit_client_async_operation_outcome_response_payload_ttlv(
                poll_outcomes[poll_index], &poll_present[poll_index], &poll_response_payload);
            if (status == 0 && (!poll_present[poll_index] ||
                !poll_create_payload_matches_fixture(poll_response_payload))) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        }
    }
    if (status == 0) {
        failed_stage = "Create cleanup setup";
        status = kmipkit_client_batch_item_destroy(&destroy_identifier, &destroy_item);
    }
    if (status == 0) status = kmipkit_client_batch_create(&destroy_batch);
    if (status == 0) status = set_async_seed_authentication(client, destroy_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(destroy_batch, &destroy_item);
    if (status == 0) {
        failed_stage = "Create cleanup execution";
        status = kmipkit_client_execute(
            client->client, &destroy_batch, client->limits, &destroy_response);
    }
    if (status == 0) failed_stage = "Create cleanup response inspection";
    if (status == 0) status = kmipkit_client_batch_response_item_count(
        destroy_response, &destroy_response_count);
    if (status == 0 && destroy_response_count == 1) {
        status = kmipkit_client_batch_response_item_at(
            destroy_response, 0, &destroy_response_item);
    } else if (status == 0) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        destroy_response_item, &destroy_metadata);
    if (status == 0 && (!destroy_response_item || !destroy_response_matches_key(
        destroy_response_item, &destroy_identifier, &status))) {
        if (status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0 && (destroy_metadata.operation != KMIPKIT_ENUMERATION_OPERATION_DESTROY ||
        destroy_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = poll_responses[2].result_status;
    } else {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit repeated asynchronous Poll route failed at %s (category=%u cause=%u delivery=%u)",
                 failed_stage, category, cause, delivery);
    }
    if (destroy_response_item) kmipkit_client_batch_item_response_release(destroy_response_item);
    if (destroy_response) kmipkit_client_batch_response_release(destroy_response);
    if (destroy_batch) kmipkit_client_batch_release(destroy_batch);
    if (destroy_item) kmipkit_client_batch_item_release(destroy_item);
    if (poll_response_payload) kmipkit_ttlv_structure_release(poll_response_payload);
    for (size_t poll_index = 0; poll_index < 3; ++poll_index) {
        if (poll_outcomes[poll_index]) {
            kmipkit_client_async_operation_outcome_release(poll_outcomes[poll_index]);
        }
    }
    if (poll_request_payload) kmipkit_ttlv_structure_release(poll_request_payload);
    if (poll_request) kmipkit_poll_request_release(poll_request);
    if (create_response_item) kmipkit_client_batch_item_response_release(create_response_item);
    if (create_response) kmipkit_client_batch_response_release(create_response);
    if (create_batch) kmipkit_client_batch_release(create_batch);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return outcome;
}

static kmip_execution_outcome_t execute_async_process_then_poll_route(
    kmip_live_client_t *client,
    const char *create_batch_item_id) {
    static const uint8_t expected_correlation[] = "fixture-cancel-correlation";
    static const uint8_t expected_identifier[] = "fixture-key-1";
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_t *create_batch = NULL;
    kmipkit_client_batch_response_t *create_response = NULL;
    kmipkit_client_batch_item_response_t *create_response_item = NULL;
    kmipkit_process_request_t *process_request = NULL;
    kmipkit_ttlv_structure_t *process_request_payload = NULL;
    kmipkit_client_async_operation_outcome_t *process_outcome = NULL;
    kmipkit_client_async_operation_response_v1_t process_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_poll_request_t *poll_request = NULL;
    kmipkit_ttlv_structure_t *poll_request_payload = NULL;
    kmipkit_client_async_operation_outcome_t *poll_outcome = NULL;
    kmipkit_client_async_operation_response_v1_t poll_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_ttlv_structure_t *completed_payload = NULL;
    kmipkit_client_batch_item_t *revoke_item = NULL;
    kmipkit_client_batch_t *revoke_batch = NULL;
    kmipkit_client_batch_response_t *revoke_response = NULL;
    kmipkit_client_batch_item_t *destroy_item = NULL;
    kmipkit_client_batch_t *destroy_batch = NULL;
    kmipkit_client_batch_response_t *destroy_response = NULL;
    kmipkit_client_batch_item_response_t *revoke_response_item = NULL;
    kmipkit_client_batch_item_response_t *destroy_response_item = NULL;
    kmipkit_client_batch_item_metadata_v2_t revoke_metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    kmipkit_unique_identifier_v1_t destroy_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = expected_identifier,
        .text_length = sizeof(expected_identifier) - 1
    };
    kmipkit_client_batch_item_metadata_v2_t destroy_metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    kmipkit_byte_span_v1_t correlation = {0};
    uint8_t process_present = 0;
    uint8_t poll_present = 0;
    uint64_t destroy_response_count = 0;
    const bool revoke_created_key = create_batch_item_id != NULL;
    kmip_execution_outcome_t outcome = { .executed = true };
    const char *failed_stage = "asynchronous Create setup";
    int32_t status = create_symmetric_key_attributes(client, &attributes) ? 0 : -1;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (status == 0 && create_batch_item_id) {
        status = set_batch_item_id(&create_item, create_batch_item_id);
    }
    if (status == 0) status = kmipkit_client_batch_create(&create_batch);
    if (status == 0) status = kmipkit_client_batch_set_asynchronous_indicator(
        create_batch, KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_MANDATORY);
    if (status == 0) status = set_async_seed_authentication(client, create_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(create_batch, &create_item);
    if (status == 0) status = kmipkit_client_execute(
        client->client, &create_batch, client->limits, &create_response);
    if (status == 0) status = read_pending_create_correlation(
        create_response, expected_correlation, sizeof(expected_correlation) - 1,
        &create_response_item, &correlation);

    if (status == 0) {
        failed_stage = "Process request construction";
        status = kmipkit_process_request_create(
            correlation.data, correlation.length, &process_request);
    }
    if (status == 0) status = kmipkit_process_request_to_ttlv_payload(
        process_request, &process_request_payload);
    if (status == 0 && !async_request_payload_preserves_correlation(
        process_request_payload, &correlation)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) {
        failed_stage = "Process execution";
        status = kmipkit_client_execute_process(
            client->client, correlation.data, correlation.length, 1,
            KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_PROHIBITED,
            client->limits, &process_outcome);
    }
    if (status == 0) status = kmipkit_client_async_operation_outcome_process_response_v1(
        process_outcome, &process_present, &process_response);
    if (status == 0 && (process_present == 0 ||
        process_response.operation != KMIPKIT_ENUMERATION_OPERATION_PROCESS ||
        process_response.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
        process_response.is_pending != 0 ||
        process_response.has_asynchronous_correlation_value != 0 ||
        process_response.has_response_payload != 1 ||
        process_response.response_payload_member_count != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }

    if (status == 0) {
        failed_stage = "Poll request construction";
        status = kmipkit_poll_request_create(
            correlation.data, correlation.length, &poll_request);
    }
    if (status == 0) status = kmipkit_poll_request_to_ttlv_payload(
        poll_request, &poll_request_payload);
    if (status == 0 && !async_request_payload_preserves_correlation(
        poll_request_payload, &correlation)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) {
        failed_stage = "Poll execution";
        status = kmipkit_client_execute_poll(
            client->client, correlation.data, correlation.length,
            client->limits, &poll_outcome);
    }
    if (status == 0) status = kmipkit_client_async_operation_outcome_poll_response_v1(
        poll_outcome, &poll_present, &poll_response);
    if (status == 0 && (poll_present == 0 ||
        poll_response.operation != KMIPKIT_ENUMERATION_OPERATION_POLL ||
        poll_response.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
        poll_response.is_pending != 0 ||
        poll_response.has_asynchronous_correlation_value != 0 ||
        poll_response.has_response_payload != 1)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_async_operation_outcome_response_payload_ttlv(
        poll_outcome, &poll_present, &completed_payload);
    if (status == 0 && (!poll_present ||
        !poll_create_payload_matches_fixture(completed_payload))) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }

    if (status == 0) {
        failed_stage = "Create cleanup setup";
        if (create_batch_item_id) {
            status = create_revocation_item(&destroy_identifier, &revoke_item);
        }
    }
    if (status == 0 && revoke_item) status = set_batch_item_id(
        &revoke_item, "process-operation-revoke");
    if (status == 0 && revoke_created_key) status = kmipkit_client_batch_create(&revoke_batch);
    if (status == 0 && revoke_created_key) status = set_async_seed_authentication(client, revoke_batch);
    if (status == 0 && revoke_created_key) status = kmipkit_client_batch_add_item(
        revoke_batch, &revoke_item);
    if (status == 0 && revoke_created_key) {
        failed_stage = "Create revoke cleanup execution";
        status = kmipkit_client_execute(
            client->client, &revoke_batch, client->limits, &revoke_response);
    }
    if (status == 0 && revoke_created_key) {
        failed_stage = "Create revoke cleanup response inspection";
    }
    if (status == 0 && revoke_created_key) status = kmipkit_client_batch_response_item_count(
        revoke_response, &destroy_response_count);
    if (status == 0 && revoke_created_key && destroy_response_count == 1) {
        status = kmipkit_client_batch_response_item_at(
            revoke_response, 0, &revoke_response_item);
    } else if (status == 0 && revoke_created_key) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0 && revoke_created_key) status = kmipkit_client_batch_item_response_metadata_v2(
        revoke_response_item, &revoke_metadata);
    if (status == 0 && revoke_created_key &&
        (revoke_metadata.operation != KMIPKIT_ENUMERATION_OPERATION_REVOKE ||
         revoke_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0 && revoke_created_key && !revoke_response_matches_created_key(
        revoke_response_item, &destroy_identifier, &status) && status == 0) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (revoke_response_item) {
        kmipkit_client_batch_item_response_release(revoke_response_item);
        revoke_response_item = NULL;
    }
    if (revoke_response) {
        kmipkit_client_batch_response_release(revoke_response);
        revoke_response = NULL;
    }
    if (revoke_batch) {
        kmipkit_client_batch_release(revoke_batch);
        revoke_batch = NULL;
    }
    if (status == 0) {
        status = kmipkit_client_batch_item_destroy(&destroy_identifier, &destroy_item);
    }
    if (status == 0 && create_batch_item_id) status = set_batch_item_id(
        &destroy_item, "process-operation-destroy");
    if (status == 0) status = kmipkit_client_batch_create(&destroy_batch);
    if (status == 0) status = set_async_seed_authentication(client, destroy_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(destroy_batch, &destroy_item);
    if (status == 0) {
        failed_stage = "Create cleanup execution";
        status = kmipkit_client_execute(
            client->client, &destroy_batch, client->limits, &destroy_response);
    }
    if (status == 0) failed_stage = "Create cleanup response inspection";
    if (status == 0) status = kmipkit_client_batch_response_item_count(
        destroy_response, &destroy_response_count);
    if (status == 0 && destroy_response_count == 1) {
        status = kmipkit_client_batch_response_item_at(
            destroy_response, 0, &destroy_response_item);
    } else if (status == 0) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        destroy_response_item, &destroy_metadata);
    if (status == 0 && (!destroy_response_item || !destroy_response_matches_key(
        destroy_response_item, &destroy_identifier, &status))) {
        if (status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0 && (destroy_metadata.operation != KMIPKIT_ENUMERATION_OPERATION_DESTROY ||
        destroy_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = poll_response.result_status;
    } else {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit asynchronous Process/Poll route failed at %s (status=%d category=%u cause=%u delivery=%u)",
                 failed_stage, status, category, cause, delivery);
    }
    if (destroy_response_item) kmipkit_client_batch_item_response_release(destroy_response_item);
    if (revoke_response_item) kmipkit_client_batch_item_response_release(revoke_response_item);
    if (destroy_response) kmipkit_client_batch_response_release(destroy_response);
    if (destroy_batch) kmipkit_client_batch_release(destroy_batch);
    if (destroy_item) kmipkit_client_batch_item_release(destroy_item);
    if (revoke_response) kmipkit_client_batch_response_release(revoke_response);
    if (revoke_batch) kmipkit_client_batch_release(revoke_batch);
    if (revoke_item) kmipkit_client_batch_item_release(revoke_item);
    if (completed_payload) kmipkit_ttlv_structure_release(completed_payload);
    if (poll_outcome) kmipkit_client_async_operation_outcome_release(poll_outcome);
    if (poll_request_payload) kmipkit_ttlv_structure_release(poll_request_payload);
    if (poll_request) kmipkit_poll_request_release(poll_request);
    if (process_outcome) kmipkit_client_async_operation_outcome_release(process_outcome);
    if (process_request_payload) kmipkit_ttlv_structure_release(process_request_payload);
    if (process_request) kmipkit_process_request_release(process_request);
    if (create_response_item) kmipkit_client_batch_item_response_release(create_response_item);
    if (create_response) kmipkit_client_batch_response_release(create_response);
    if (create_batch) kmipkit_client_batch_release(create_batch);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return outcome;
}

static kmip_execution_outcome_t execute_query_async_empty_route(kmip_live_client_t *client) {
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_t *create_batch = NULL;
    kmipkit_client_batch_response_t *create_response = NULL;
    kmipkit_client_batch_item_response_t *create_response_item = NULL;
    kmipkit_client_async_operation_outcome_t *query_outcome = NULL;
    kmipkit_ttlv_structure_t *query_payload = NULL;
    kmipkit_client_batch_item_t *revoke_item = NULL;
    kmipkit_client_batch_item_t *destroy_item = NULL;
    kmipkit_client_batch_t *cleanup_batch = NULL;
    kmipkit_client_batch_response_t *cleanup_response = NULL;
    kmipkit_client_batch_item_response_t *cleanup_responses[2] = {NULL, NULL};
    kmipkit_client_batch_item_metadata_v2_t create_metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t), .abi_version = 2
    };
    kmipkit_client_batch_item_metadata_v2_t cleanup_metadata[2] = {
        {.struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t), .abi_version = 2},
        {.struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t), .abi_version = 2}
    };
    kmipkit_client_async_operation_response_v1_t query_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t), .abi_version = 1
    };
    kmipkit_unique_identifier_v1_t created_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1
    };
    uint8_t create_present = 0;
    uint32_t created_object_type = 0;
    uint8_t query_response_present = 0;
    uint8_t query_payload_present = 0;
    uint64_t response_count = 0;
    uint64_t query_payload_count = UINT64_MAX;
    int32_t create_status = create_symmetric_key_attributes(client, &attributes) ? 0 :
        KMIPKIT_ERROR_INVALID_INPUT;
    bool created = false;
    int32_t query_status = KMIPKIT_ERROR_INVALID_INPUT;
    int32_t cleanup_status = 0;

    if (create_status == 0) create_status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (create_status == 0) create_status = set_batch_item_id(&create_item, "interop-create");
    if (create_status == 0) create_status = kmipkit_client_batch_create(&create_batch);
    if (create_status == 0) create_status = set_async_seed_authentication(client, create_batch);
    if (create_status == 0) create_status = kmipkit_client_batch_add_item(create_batch, &create_item);
    if (create_status == 0) create_status = kmipkit_client_execute(
        client->client, &create_batch, client->limits, &create_response);
    if (create_status == 0) create_status = kmipkit_client_batch_response_item_count(
        create_response, &response_count);
    if (create_status == 0 && response_count == 1) create_status = kmipkit_client_batch_response_item_at(
        create_response, 0, &create_response_item);
    else if (create_status == 0) create_status = KMIPKIT_ERROR_INVALID_INPUT;
    if (create_status == 0) create_status = kmipkit_client_batch_item_response_metadata_v2(
        create_response_item, &create_metadata);
    if (create_status == 0 && (create_metadata.operation != KMIPKIT_ENUMERATION_OPERATION_CREATE ||
            create_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
        create_status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (create_status == 0) create_status = kmipkit_client_batch_item_response_create(
        create_response_item, &create_present, &created_object_type, &created_identifier);
    created = create_status == 0 && create_present != 0 &&
        created_object_type == KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY &&
        created_identifier.kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING &&
        created_identifier.text_data != NULL && created_identifier.text_length != 0;
    if (create_status == 0 && !created) create_status = KMIPKIT_ERROR_INVALID_INPUT;

    if (created) {
        query_status = kmipkit_client_execute_query_async_requests(
            client->client, 0, NULL, 0, 0, NULL, 0, 0, 0, client->limits, &query_outcome);
        if (query_status == 0) query_status =
            kmipkit_client_async_operation_outcome_query_async_requests_response_v1(
                query_outcome, &query_response_present, &query_response);
        if (query_status == 0 && (query_response_present == 0 ||
                query_response.operation != KMIPKIT_ENUMERATION_OPERATION_QUERY_ASYNCHRONOUS_REQUESTS ||
                query_response.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
                query_response.is_pending != 0 || query_response.has_response_payload != 1 ||
                query_response.response_payload_member_count != 0)) {
            query_status = KMIPKIT_ERROR_INVALID_INPUT;
        }
        if (query_status == 0) query_status =
            kmipkit_client_async_operation_outcome_response_payload_ttlv(
                query_outcome, &query_payload_present, &query_payload);
        if (query_status == 0 && (!query_payload_present || query_payload == NULL))
            query_status = KMIPKIT_ERROR_INVALID_INPUT;
        if (query_status == 0) {
            kmipkit_ttlv_structure_view_t *payload_view = NULL;
            query_status = kmipkit_ttlv_structure_view(query_payload, &payload_view);
            if (query_status == 0) query_status = kmipkit_ttlv_structure_view_item_count(
                payload_view, &query_payload_count);
            if (payload_view) kmipkit_ttlv_structure_view_release(payload_view);
            if (query_status == 0 && query_payload_count != 0)
                query_status = KMIPKIT_ERROR_INVALID_INPUT;
        }

        cleanup_status = create_revocation_item(&created_identifier, &revoke_item);
        if (cleanup_status == 0) cleanup_status = kmipkit_client_batch_item_destroy(
            &created_identifier, &destroy_item);
        if (cleanup_status == 0) cleanup_status = set_batch_item_id(&revoke_item, "interop-revoke");
        if (cleanup_status == 0) cleanup_status = set_batch_item_id(&destroy_item, "interop-destroy");
        if (cleanup_status == 0) cleanup_status = kmipkit_client_batch_create(&cleanup_batch);
        if (cleanup_status == 0) cleanup_status = set_async_seed_authentication(client, cleanup_batch);
        if (cleanup_status == 0) cleanup_status = kmipkit_client_batch_add_error_continuation_value(
            cleanup_batch, KMIPKIT_ENUMERATION_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE);
        if (cleanup_status == 0) cleanup_status = kmipkit_client_batch_add_item(
            cleanup_batch, &revoke_item);
        if (cleanup_status == 0) cleanup_status = kmipkit_client_batch_add_item(
            cleanup_batch, &destroy_item);
        if (cleanup_status == 0) cleanup_status = kmipkit_client_execute(
            client->client, &cleanup_batch, client->limits, &cleanup_response);
        if (cleanup_status == 0) cleanup_status = kmipkit_client_batch_response_item_count(
            cleanup_response, &response_count);
        if (cleanup_status == 0 && response_count == 2) cleanup_status =
            kmipkit_client_batch_response_item_at(cleanup_response, 0, &cleanup_responses[0]);
        else if (cleanup_status == 0) cleanup_status = KMIPKIT_ERROR_INVALID_INPUT;
        if (cleanup_status == 0) cleanup_status = kmipkit_client_batch_response_item_at(
            cleanup_response, 1, &cleanup_responses[1]);
        for (size_t index = 0; cleanup_status == 0 && index < 2; ++index)
            cleanup_status = kmipkit_client_batch_item_response_metadata_v2(
                cleanup_responses[index], &cleanup_metadata[index]);
        if (cleanup_status == 0 &&
                (cleanup_metadata[0].operation != KMIPKIT_ENUMERATION_OPERATION_REVOKE ||
                 cleanup_metadata[0].result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
                 cleanup_metadata[1].operation != KMIPKIT_ENUMERATION_OPERATION_DESTROY ||
                 cleanup_metadata[1].result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
            cleanup_status = KMIPKIT_ERROR_INVALID_INPUT;
        }
        if (cleanup_status == 0 && !revoke_response_matches_created_key(
                cleanup_responses[0], &created_identifier, &cleanup_status) && cleanup_status == 0)
            cleanup_status = KMIPKIT_ERROR_INVALID_INPUT;
        if (cleanup_status == 0 && !destroy_response_matches_key(
                cleanup_responses[1], &created_identifier, &cleanup_status) && cleanup_status == 0)
            cleanup_status = KMIPKIT_ERROR_INVALID_INPUT;
    }

    if (created && query_status == 0 && cleanup_status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = query_response.result_status;
    } else {
        int32_t failure_status = create_status != 0 ? create_status :
            query_status != 0 ? query_status : cleanup_status;
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&failure_status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit empty Query Asynchronous Requests route failed "
                 "(category=%u cause=%u delivery=%u)", category, cause, delivery);
    }
    if (cleanup_responses[1]) kmipkit_client_batch_item_response_release(cleanup_responses[1]);
    if (cleanup_responses[0]) kmipkit_client_batch_item_response_release(cleanup_responses[0]);
    if (cleanup_response) kmipkit_client_batch_response_release(cleanup_response);
    if (cleanup_batch) kmipkit_client_batch_release(cleanup_batch);
    if (destroy_item) kmipkit_client_batch_item_release(destroy_item);
    if (revoke_item) kmipkit_client_batch_item_release(revoke_item);
    if (query_payload) kmipkit_ttlv_structure_release(query_payload);
    if (query_outcome) kmipkit_client_async_operation_outcome_release(query_outcome);
    if (create_response_item) kmipkit_client_batch_item_response_release(create_response_item);
    if (create_response) kmipkit_client_batch_response_release(create_response);
    if (create_batch) kmipkit_client_batch_release(create_batch);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return outcome;
}

static kmip_execution_outcome_t execute_async_query_outstanding_filter_route(
    kmip_live_client_t *client) {
    static const uint8_t completed_correlation[] = "fixture-query-create-completed";
    static const uint8_t pending_correlation[] = "fixture-query-create-pending";
    static const uint8_t get_correlation[] = "fixture-query-get-pending";
    static const uint8_t completed_identifier[] = "fixture-key-2";
    static const uint8_t pending_identifier[] = "fixture-key-3";
    static const uint8_t get_identifier_bytes[] = "fixture-key-1";
    const uint8_t *expected_correlations[] = {
        completed_correlation, pending_correlation, get_correlation
    };
    const uint64_t expected_correlation_lengths[] = {
        sizeof(completed_correlation) - 1,
        sizeof(pending_correlation) - 1,
        sizeof(get_correlation) - 1
    };
    const uint32_t operations[] = {KMIPKIT_ENUMERATION_OPERATION_CREATE};
    kmipkit_byte_span_v1_t correlations[3] = {{0}};
    kmipkit_ttlv_structure_t *attributes[2] = {NULL, NULL};
    kmipkit_client_batch_item_t *create_items[2] = {NULL, NULL};
    kmipkit_client_batch_t *create_batches[2] = {NULL, NULL};
    kmipkit_client_batch_response_t *create_responses[2] = {NULL, NULL};
    kmipkit_client_batch_item_response_t *create_response_items[2] = {NULL, NULL};
    kmipkit_unique_identifier_v1_t get_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = get_identifier_bytes,
        .text_length = sizeof(get_identifier_bytes) - 1
    };
    kmipkit_client_batch_item_t *get_item = NULL;
    kmipkit_client_batch_t *get_batch = NULL;
    kmipkit_client_batch_response_t *get_response = NULL;
    kmipkit_client_batch_item_response_t *get_response_item = NULL;
    kmipkit_query_async_requests_request_t *query_request = NULL;
    kmipkit_query_async_requests_request_t *correlation_filtered_query = NULL;
    kmipkit_query_async_requests_request_t *fully_filtered_query = NULL;
    kmipkit_ttlv_structure_t *query_request_payload = NULL;
    kmipkit_client_async_operation_outcome_t *query_outcome = NULL;
    kmipkit_ttlv_structure_t *query_response_payload = NULL;
    kmipkit_client_async_operation_response_v1_t query_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    uint8_t query_response_present = 0;
    uint8_t query_payload_present = 0;
    kmip_execution_outcome_t outcome = {.executed = true};
    const char *failed_stage = "pending Create setup";
    int32_t status = 0;

    for (uint64_t index = 0; status == 0 && index < 2; ++index) {
        status = create_symmetric_key_attributes(client, &attributes[index]) ?
            0 : KMIPKIT_ERROR_INVALID_INPUT;
        if (status == 0) status = kmipkit_client_batch_item_create(
            KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY,
            attributes[index], NULL, &create_items[index]);
        if (status == 0) status = kmipkit_client_batch_create(&create_batches[index]);
        if (status == 0) status = kmipkit_client_batch_set_asynchronous_indicator(
            create_batches[index], KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_MANDATORY);
        if (status == 0) status = set_async_seed_authentication(client, create_batches[index]);
        if (status == 0) status = kmipkit_client_batch_add_item(
            create_batches[index], &create_items[index]);
        if (status == 0) status = kmipkit_client_execute(
            client->client, &create_batches[index], client->limits, &create_responses[index]);
        if (status == 0) status = read_pending_create_correlation(
            create_responses[index],
            expected_correlations[index], expected_correlation_lengths[index],
            &create_response_items[index], &correlations[index]);
    }

    if (status == 0) {
        failed_stage = "asynchronous Get setup";
        status = kmipkit_client_batch_item_get(
            &get_identifier, 0, 0, 0, 0, 0, 0, NULL, &get_item);
    }
    if (status == 0) status = kmipkit_client_batch_create(&get_batch);
    if (status == 0) status = kmipkit_client_batch_set_asynchronous_indicator(
        get_batch, KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_MANDATORY);
    if (status == 0) status = set_async_seed_authentication(client, get_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(get_batch, &get_item);
    if (status == 0) status = kmipkit_client_execute(
        client->client, &get_batch, client->limits, &get_response);
    if (status == 0) status = read_pending_operation_correlation(
        get_response, KMIPKIT_ENUMERATION_OPERATION_GET,
        expected_correlations[2], expected_correlation_lengths[2],
        &get_response_item, &correlations[2]);

    if (status == 0) {
        failed_stage = "completed Create Poll";
        status = execute_async_query_poll(
            client, &correlations[0], KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS,
            completed_identifier, sizeof(completed_identifier) - 1);
    }

    if (status == 0) {
        failed_stage = "Query Asynchronous Requests constructor";
        status = kmipkit_query_async_requests_request_create(&query_request);
    }
    if (status == 0) {
        failed_stage = "Query correlation filter constructor";
        status = kmipkit_query_async_requests_request_with_correlation_values(
            query_request, correlations, 3, &correlation_filtered_query);
    }
    if (status == 0) {
        failed_stage = "Query operation filter constructor";
        status = kmipkit_query_async_requests_request_with_operations(
            correlation_filtered_query, operations, 1, &fully_filtered_query);
    }
    if (status == 0) {
        failed_stage = "Query request encoder";
        status = kmipkit_query_async_requests_request_to_ttlv_payload(
            fully_filtered_query, &query_request_payload);
    }
    if (status == 0) {
        failed_stage = "Query filter payload inspection";
        if (!async_query_payload_preserves_filters(
            query_request_payload, correlations, 3, operations, 1)) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
    }
    if (status == 0) {
        failed_stage = "filtered Query Asynchronous Requests execution";
        status = kmipkit_client_execute_query_async_requests(
            client->client, 1, correlations, 3, 1, operations, 1, 0, 0,
            client->limits, &query_outcome);
    }
    if (status == 0) status = kmipkit_client_async_operation_outcome_query_async_requests_response_v1(
        query_outcome, &query_response_present, &query_response);
    if (status == 0 && (query_response_present == 0 ||
        query_response.operation != KMIPKIT_ENUMERATION_OPERATION_QUERY_ASYNCHRONOUS_REQUESTS ||
        query_response.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
        query_response.is_pending != 0 || query_response.has_response_payload != 1)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_async_operation_outcome_response_payload_ttlv(
        query_outcome, &query_payload_present, &query_response_payload);
    if (status == 0 && (!query_payload_present || !async_query_response_has_exact_pending_create(
        query_response_payload, pending_correlation, sizeof(pending_correlation) - 1))) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }

    if (status == 0) {
        failed_stage = "outstanding Create Poll";
        status = execute_async_query_poll(
            client, &correlations[1], KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS,
            pending_identifier, sizeof(pending_identifier) - 1);
    }
    if (status == 0) {
        failed_stage = "other-operation Poll";
        status = execute_async_query_poll(
            client, &correlations[2], KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED,
            NULL, 0);
    }
    if (status == 0) {
        failed_stage = "completed Create cleanup";
        status = destroy_async_query_created_key(
            client, completed_identifier, sizeof(completed_identifier) - 1);
    }
    if (status == 0) {
        failed_stage = "outstanding Create cleanup";
        status = destroy_async_query_created_key(
            client, pending_identifier, sizeof(pending_identifier) - 1);
    }

    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = query_response.result_status;
    } else {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit asynchronous Query filter route failed at %s (category=%u cause=%u delivery=%u)",
                 failed_stage, category, cause, delivery);
    }
    if (query_response_payload) kmipkit_ttlv_structure_release(query_response_payload);
    if (query_outcome) kmipkit_client_async_operation_outcome_release(query_outcome);
    if (query_request_payload) kmipkit_ttlv_structure_release(query_request_payload);
    if (fully_filtered_query) kmipkit_query_async_requests_request_release(fully_filtered_query);
    if (correlation_filtered_query) kmipkit_query_async_requests_request_release(correlation_filtered_query);
    if (query_request) kmipkit_query_async_requests_request_release(query_request);
    if (get_response_item) kmipkit_client_batch_item_response_release(get_response_item);
    if (get_response) kmipkit_client_batch_response_release(get_response);
    if (get_batch) kmipkit_client_batch_release(get_batch);
    if (get_item) kmipkit_client_batch_item_release(get_item);
    for (uint64_t index = 0; index < 2; ++index) {
        if (create_response_items[index]) {
            kmipkit_client_batch_item_response_release(create_response_items[index]);
        }
        if (create_responses[index]) kmipkit_client_batch_response_release(create_responses[index]);
        if (create_batches[index]) kmipkit_client_batch_release(create_batches[index]);
        if (create_items[index]) kmipkit_client_batch_item_release(create_items[index]);
        if (attributes[index]) kmipkit_ttlv_structure_release(attributes[index]);
    }
    return outcome;
}

static kmip_execution_outcome_t execute_async_lifecycle_poll_route(
    kmip_live_client_t *client) {
    static const uint8_t expected_correlation[] = "fixture-cancel-correlation";
    static const uint8_t expected_identifier[] = "fixture-key-1";
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_t *seed_batch = NULL;
    kmipkit_client_batch_response_t *seed_response = NULL;
    kmipkit_client_batch_item_response_t *seed_response_item = NULL;
    kmipkit_query_async_requests_request_t *query_request = NULL;
    kmipkit_query_async_requests_request_t *filtered_query_request = NULL;
    kmipkit_ttlv_structure_t *query_request_payload = NULL;
    kmipkit_client_async_operation_outcome_t *query_outcome = NULL;
    kmipkit_ttlv_structure_t *query_response_payload = NULL;
    kmipkit_poll_request_t *poll_request = NULL;
    kmipkit_ttlv_structure_t *poll_request_payload = NULL;
    kmipkit_client_async_operation_outcome_t *poll_outcome = NULL;
    kmipkit_ttlv_structure_t *poll_response_payload = NULL;
    kmipkit_client_batch_item_t *destroy_item = NULL;
    kmipkit_client_batch_t *destroy_batch = NULL;
    kmipkit_client_batch_response_t *destroy_response = NULL;
    kmipkit_client_batch_item_response_t *destroy_response_item = NULL;
    kmipkit_client_async_operation_response_v1_t query_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_client_async_operation_response_v1_t poll_response = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_async_operation_response_v1_t),
        .abi_version = 1
    };
    kmipkit_client_batch_item_metadata_v2_t destroy_metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    kmipkit_unique_identifier_v1_t destroy_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = expected_identifier,
        .text_length = sizeof(expected_identifier) - 1
    };
    kmipkit_byte_span_v1_t correlation = {0};
    kmipkit_byte_span_v1_t poll_correlation = {0};
    uint8_t query_response_present = 0;
    uint8_t poll_response_present = 0;
    uint8_t query_payload_present = 0;
    uint8_t poll_payload_present = 0;
    uint64_t response_count = 0;
    kmip_execution_outcome_t outcome = { .executed = true };
    const char *failed_stage = "asynchronous Create setup";
    int32_t status = create_symmetric_key_attributes(client, &attributes) ? 0 : -1;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (status == 0) status = kmipkit_client_batch_create(&seed_batch);
    if (status == 0) status = kmipkit_client_batch_set_asynchronous_indicator(
        seed_batch, KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_MANDATORY);
    if (status == 0) status = set_async_seed_authentication(client, seed_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(seed_batch, &create_item);
    if (status == 0) status = kmipkit_client_execute(
        client->client, &seed_batch, client->limits, &seed_response);
    if (status == 0) status = read_pending_create_correlation(
        seed_response, expected_correlation, sizeof(expected_correlation) - 1,
        &seed_response_item, &correlation);
    if (status == 0) {
        failed_stage = "Query Asynchronous Requests construction";
        status = kmipkit_query_async_requests_request_create(&query_request);
    }
    if (status == 0) status = kmipkit_query_async_requests_request_with_correlation_values(
        query_request, &correlation, 1, &filtered_query_request);
    if (status == 0) status = kmipkit_query_async_requests_request_to_ttlv_payload(
        filtered_query_request, &query_request_payload);
    if (status == 0 && !async_query_payload_preserves_correlation(
        query_request_payload, &correlation)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) {
        failed_stage = "Query Asynchronous Requests execution";
        status = kmipkit_client_execute_query_async_requests(
            client->client, 1, &correlation, 1, 0, NULL, 0, 0, 0,
            client->limits, &query_outcome);
    }
    if (status == 0) status = kmipkit_client_async_operation_outcome_query_async_requests_response_v1(
        query_outcome, &query_response_present, &query_response);
    if (status == 0 && (!query_response_present ||
        query_response.operation != KMIPKIT_ENUMERATION_OPERATION_QUERY_ASYNCHRONOUS_REQUESTS ||
        query_response.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
        query_response.is_pending != 0 || query_response.has_cancellation_result != 0 ||
        query_response.has_response_payload != 1)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_async_operation_outcome_response_payload_ttlv(
        query_outcome, &query_payload_present, &query_response_payload);
    if (status == 0 && (!query_payload_present || !async_query_payload_preserves_correlation(
        query_response_payload, &correlation))) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) {
        failed_stage = "Poll construction";
        status = kmipkit_poll_request_create(
            correlation.data, correlation.length, &poll_request);
    }
    if (status == 0) status = kmipkit_poll_request_asynchronous_correlation_value(
        poll_request, &poll_correlation);
    if (status == 0 && (poll_correlation.length != correlation.length || !poll_correlation.data ||
        memcmp(poll_correlation.data, correlation.data, (size_t)correlation.length) != 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_poll_request_to_ttlv_payload(
        poll_request, &poll_request_payload);
    if (status == 0 && !async_request_payload_preserves_correlation(
        poll_request_payload, &correlation)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) {
        failed_stage = "Poll execution";
        status = kmipkit_client_execute_poll(
            client->client, correlation.data, correlation.length,
            client->limits, &poll_outcome);
    }
    if (status == 0) status = kmipkit_client_async_operation_outcome_poll_response_v1(
        poll_outcome, &poll_response_present, &poll_response);
    if (status == 0 && (!poll_response_present ||
        poll_response.operation != KMIPKIT_ENUMERATION_OPERATION_POLL ||
        poll_response.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
        poll_response.is_pending != 0 || poll_response.has_cancellation_result != 0 ||
        poll_response.has_response_payload != 1)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_async_operation_outcome_response_payload_ttlv(
        poll_outcome, &poll_payload_present, &poll_response_payload);
    if (status == 0 && (!poll_payload_present ||
        !poll_create_payload_matches_fixture(poll_response_payload))) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) {
        failed_stage = "Create cleanup setup";
        status = kmipkit_client_batch_item_destroy(&destroy_identifier, &destroy_item);
    }
    if (status == 0) status = kmipkit_client_batch_create(&destroy_batch);
    if (status == 0) status = set_async_seed_authentication(client, destroy_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(destroy_batch, &destroy_item);
    if (status == 0) {
        failed_stage = "Create cleanup execution";
        status = kmipkit_client_execute(
            client->client, &destroy_batch, client->limits, &destroy_response);
    }
    if (status == 0) status = kmipkit_client_batch_response_item_count(
        destroy_response, &response_count);
    if (status == 0 && response_count == 1) status = kmipkit_client_batch_response_item_at(
        destroy_response, 0, &destroy_response_item);
    else if (status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        destroy_response_item, &destroy_metadata);
    if (status == 0 && (!destroy_response_item || !destroy_response_matches_key(
        destroy_response_item, &destroy_identifier, &status))) {
        if (status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0 && (destroy_metadata.operation != KMIPKIT_ENUMERATION_OPERATION_DESTROY ||
        destroy_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = poll_response.result_status;
    } else {
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit asynchronous Create/Query/Poll route failed at %s (category=%u cause=%u delivery=%u)",
                 failed_stage, category, cause, delivery);
    }
    if (destroy_response_item) kmipkit_client_batch_item_response_release(destroy_response_item);
    if (destroy_response) kmipkit_client_batch_response_release(destroy_response);
    if (destroy_batch) kmipkit_client_batch_release(destroy_batch);
    if (destroy_item) kmipkit_client_batch_item_release(destroy_item);
    if (poll_response_payload) kmipkit_ttlv_structure_release(poll_response_payload);
    if (poll_outcome) kmipkit_client_async_operation_outcome_release(poll_outcome);
    if (poll_request_payload) kmipkit_ttlv_structure_release(poll_request_payload);
    if (poll_request) kmipkit_poll_request_release(poll_request);
    if (query_response_payload) kmipkit_ttlv_structure_release(query_response_payload);
    if (query_outcome) kmipkit_client_async_operation_outcome_release(query_outcome);
    if (query_request_payload) kmipkit_ttlv_structure_release(query_request_payload);
    if (filtered_query_request) kmipkit_query_async_requests_request_release(filtered_query_request);
    if (query_request) kmipkit_query_async_requests_request_release(query_request);
    if (seed_response_item) kmipkit_client_batch_item_response_release(seed_response_item);
    if (seed_response) kmipkit_client_batch_response_release(seed_response);
    if (seed_batch) kmipkit_client_batch_release(seed_batch);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return outcome;
}

typedef const char *(*kmip_enumeration_name_fn)(uint32_t);
typedef uint32_t (*kmip_bitmask_split_fn)(uint32_t);

typedef struct {
    const char *name;
    uint32_t tag;
    kmip_enumeration_name_fn name_for_value;
} kmip_enum_probe_t;

static const kmip_enum_probe_t KMIP_ENUM_PROBES[] = {
    {"Adjustment Type", UINT32_C(0x420158), KMIPKIT_ENUMERATION_ADJUSTMENT_TYPE_name},
    {"Alternative Name Type", UINT32_C(0x4200C1), KMIPKIT_ENUMERATION_ALTERNATIVE_NAME_TYPE_name},
    {"Asynchronous Indicator", UINT32_C(0x420007), KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_name},
    {"Attestation Type", UINT32_C(0x4200C7), KMIPKIT_ENUMERATION_ATTESTATION_TYPE_name},
    {"Batch Error Continuation Option", UINT32_C(0x42000E), KMIPKIT_ENUMERATION_BATCH_ERROR_CONTINUATION_OPTION_name},
    {"Block Cipher Mode", UINT32_C(0x420011), KMIPKIT_ENUMERATION_BLOCK_CIPHER_MODE_name},
    {"Cancellation Result", UINT32_C(0x420012), KMIPKIT_ENUMERATION_CANCELLATION_RESULT_name},
    {"Certificate Request Type", UINT32_C(0x420019), KMIPKIT_ENUMERATION_CERTIFICATE_REQUEST_TYPE_name},
    {"Certificate Type", UINT32_C(0x42001D), KMIPKIT_ENUMERATION_CERTIFICATE_TYPE_name},
    {"Client Registration Method", UINT32_C(0x4200F6), KMIPKIT_ENUMERATION_CLIENT_REGISTRATION_METHOD_name},
    {"Credential Type", UINT32_C(0x420024), KMIPKIT_ENUMERATION_CREDENTIAL_TYPE_name},
    {"Cryptographic Algorithm", UINT32_C(0x420028), KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_name},
    {"DRBG Algorithm", UINT32_C(0x4200DB), KMIPKIT_ENUMERATION_DRBG_ALGORITHM_name},
    {"Data", UINT32_C(0x4200C2), KMIPKIT_ENUMERATION_DATA_name},
    {"Derivation Method", UINT32_C(0x420031), KMIPKIT_ENUMERATION_DERIVATION_METHOD_name},
    {"Destroy Action", UINT32_C(0x4200F3), KMIPKIT_ENUMERATION_DESTROY_ACTION_name},
    {"Digital Signature Algorithm", UINT32_C(0x4200AE), KMIPKIT_ENUMERATION_DIGITAL_SIGNATURE_ALGORITHM_name},
    {"Encoding Option", UINT32_C(0x4200A3), KMIPKIT_ENUMERATION_ENCODING_OPTION_name},
    {"Endpoint Role", UINT32_C(0x420151), KMIPKIT_ENUMERATION_ENDPOINT_ROLE_name},
    {"FIPS186 Variation", UINT32_C(0x4200DC), KMIPKIT_ENUMERATION_FIPS186_VARIATION_name},
    {"Hashing Algorithm", UINT32_C(0x420038), KMIPKIT_ENUMERATION_HASHING_ALGORITHM_name},
    {"Interop Function", UINT32_C(0x420160), KMIPKIT_ENUMERATION_INTEROP_FUNCTION_name},
    {"Item Type", 0, NULL},
    {"Key Compression Type", UINT32_C(0x420041), KMIPKIT_ENUMERATION_KEY_COMPRESSION_TYPE_name},
    {"Key Format Type", UINT32_C(0x420042), KMIPKIT_ENUMERATION_KEY_FORMAT_TYPE_name},
    {"Key Role Type", UINT32_C(0x420083), KMIPKIT_ENUMERATION_KEY_ROLE_TYPE_name},
    {"Key Value Location Type", UINT32_C(0x4200BA), KMIPKIT_ENUMERATION_KEY_VALUE_LOCATION_TYPE_name},
    {"Key Wrap Type", UINT32_C(0x4200F8), KMIPKIT_ENUMERATION_KEY_WRAP_TYPE_name},
    {"Link Type", UINT32_C(0x42004B), KMIPKIT_ENUMERATION_LINK_TYPE_name},
    {"Mask Generator", UINT32_C(0x420101), KMIPKIT_ENUMERATION_MASK_GENERATOR_name},
    {"NIST Key Type", UINT32_C(0x42013A), KMIPKIT_ENUMERATION_NIST_KEY_TYPE_name},
    {"Name Type", UINT32_C(0x420054), KMIPKIT_ENUMERATION_NAME_TYPE_name},
    {"Object Group Member", UINT32_C(0x4200AC), KMIPKIT_ENUMERATION_OBJECT_GROUP_MEMBER_name},
    {"Object Type", UINT32_C(0x420057), KMIPKIT_ENUMERATION_OBJECT_TYPE_name},
    {"Opaque Data Type", UINT32_C(0x420059), KMIPKIT_ENUMERATION_OPAQUE_DATA_TYPE_name},
    {"Operation", UINT32_C(0x42005C), KMIPKIT_ENUMERATION_OPERATION_name},
    {"PKCS#11 Function", UINT32_C(0x42015A), KMIPKIT_ENUMERATION_PKCS_11_FUNCTION_name},
    {"PKCS#11 Return Code", UINT32_C(0x42015D), KMIPKIT_ENUMERATION_PKCS_11_RETURN_CODE_name},
    {"Padding Method", UINT32_C(0x42005F), KMIPKIT_ENUMERATION_PADDING_METHOD_name},
    {"Processing Stage", UINT32_C(0x420175), KMIPKIT_ENUMERATION_PROCESSING_STAGE_name},
    {"Profile Name", UINT32_C(0x4200EC), KMIPKIT_ENUMERATION_PROFILE_NAME_name},
    {"Protection Level", UINT32_C(0x420145), KMIPKIT_ENUMERATION_PROTECTION_LEVEL_name},
    {"Put Function", UINT32_C(0x420070), KMIPKIT_ENUMERATION_PUT_FUNCTION_name},
    {"Query Function", UINT32_C(0x420074), KMIPKIT_ENUMERATION_QUERY_FUNCTION_name},
    {"RNG Algorithm", UINT32_C(0x4200DA), KMIPKIT_ENUMERATION_RNG_ALGORITHM_name},
    {"RNG Mode", UINT32_C(0x4200F5), KMIPKIT_ENUMERATION_RNG_MODE_name},
    {"Recommended Curve", UINT32_C(0x420075), KMIPKIT_ENUMERATION_RECOMMENDED_CURVE_name},
    {"Result Reason", UINT32_C(0x42007E), KMIPKIT_ENUMERATION_RESULT_REASON_name},
    {"Result Status", UINT32_C(0x42007F), KMIPKIT_ENUMERATION_RESULT_STATUS_name},
    {"Revocation Reason Code", UINT32_C(0x420082), KMIPKIT_ENUMERATION_REVOCATION_REASON_CODE_name},
    {"Rotate Name Type", UINT32_C(0x420171), KMIPKIT_ENUMERATION_ROTATE_NAME_TYPE_name},
    {"Secret Data Type", UINT32_C(0x420086), KMIPKIT_ENUMERATION_SECRET_DATA_TYPE_name},
    {"Shredding Algorithm", UINT32_C(0x4200F4), KMIPKIT_ENUMERATION_SHREDDING_ALGORITHM_name},
    {"Split Key Method", UINT32_C(0x42008A), KMIPKIT_ENUMERATION_SPLIT_KEY_METHOD_name},
    {"State", UINT32_C(0x42008D), KMIPKIT_ENUMERATION_STATE_name},
    {"Tag", UINT32_C(0x420138), KMIPKIT_ENUMERATION_TAG_name},
    {"Ticket Type", UINT32_C(0x42014A), KMIPKIT_ENUMERATION_TICKET_TYPE_name},
    {"Unique Identifier", UINT32_C(0x420094), KMIPKIT_ENUMERATION_UNIQUE_IDENTIFIER_name},
    {"Unwrap Mode", UINT32_C(0x4200F2), KMIPKIT_ENUMERATION_UNWRAP_MODE_name},
    {"Usage Limits Unit", UINT32_C(0x420098), KMIPKIT_ENUMERATION_USAGE_LIMITS_UNIT_name},
    {"Validation Authority Type", UINT32_C(0x4200E0), KMIPKIT_ENUMERATION_VALIDATION_AUTHORITY_TYPE_name},
    {"Validation Type", UINT32_C(0x4200E5), KMIPKIT_ENUMERATION_VALIDATION_TYPE_name},
    {"Validity Indicator", UINT32_C(0x42009B), KMIPKIT_ENUMERATION_VALIDITY_INDICATOR_name},
    {"Wrapping Method", UINT32_C(0x42009E), KMIPKIT_ENUMERATION_WRAPPING_METHOD_name}
};

typedef struct {
    const char *name;
    uint32_t raw_value;
} kmip_enum_fallback_probe_t;

/* These standard value forms have no assigned name in the installed C helper. */
static const kmip_enum_fallback_probe_t KMIP_ENUM_FALLBACK_PROBES[] = {
    {"Opaque Data Type", UINT32_C(0x80000000)}, /* OASIS KMIP 2.1 §11.35 */
    {"PKCS#11 Function", UINT32_C(1)}, /* OASIS KMIP 2.1 §11.38: one-based offset */
    {"PKCS#11 Return Code", UINT32_C(0)}, /* OASIS KMIP 2.1 §11.39: CK_RV value */
    {"Tag", UINT32_C(0x420001)} /* OASIS KMIP 2.1 §11.56: assigned KMIP tag */
};

typedef struct {
    const char *name;
    uint32_t tag;
    uint32_t known_mask;
    kmip_bitmask_split_fn known_bits;
    kmip_bitmask_split_fn unknown_bits;
} kmip_bitmask_probe_t;

static const kmip_bitmask_probe_t KMIP_BITMASK_PROBES[] = {
    {"Cryptographic Usage Mask", UINT32_C(0x42002C), KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_KNOWN_MASK,
     KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_known_bits, KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_unknown_bits},
    {"Protection Storage Mask", UINT32_C(0x42015E), KMIPKIT_BITMASK_PROTECTION_STORAGE_MASK_KNOWN_MASK,
     KMIPKIT_BITMASK_PROTECTION_STORAGE_MASK_known_bits, KMIPKIT_BITMASK_PROTECTION_STORAGE_MASK_unknown_bits},
    {"Storage Status Mask", UINT32_C(0x42008E), KMIPKIT_BITMASK_STORAGE_STATUS_MASK_KNOWN_MASK,
     KMIPKIT_BITMASK_STORAGE_STATUS_MASK_known_bits, KMIPKIT_BITMASK_STORAGE_STATUS_MASK_unknown_bits}
};

static const kmip_enum_probe_t *find_enum_probe(const char *name) {
    for (size_t index = 0; index < sizeof(KMIP_ENUM_PROBES) / sizeof(KMIP_ENUM_PROBES[0]); ++index) {
        if (strcmp(name, KMIP_ENUM_PROBES[index].name) == 0) return &KMIP_ENUM_PROBES[index];
    }
    return NULL;
}

static const kmip_enum_fallback_probe_t *find_enum_fallback_probe(const char *name) {
    for (size_t index = 0; index < sizeof(KMIP_ENUM_FALLBACK_PROBES) /
                            sizeof(KMIP_ENUM_FALLBACK_PROBES[0]); ++index) {
        if (strcmp(name, KMIP_ENUM_FALLBACK_PROBES[index].name) == 0)
            return &KMIP_ENUM_FALLBACK_PROBES[index];
    }
    return NULL;
}

static const kmip_bitmask_probe_t *find_bitmask_probe(const char *name) {
    for (size_t index = 0; index < sizeof(KMIP_BITMASK_PROBES) / sizeof(KMIP_BITMASK_PROBES[0]); ++index) {
        if (strcmp(name, KMIP_BITMASK_PROBES[index].name) == 0) return &KMIP_BITMASK_PROBES[index];
    }
    return NULL;
}

static bool roundtrip_scalar_for_inspection(bool enumeration, uint32_t tag_code,
                                            int64_t raw_value) {
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_ttlv_item_t *item = NULL;
    kmipkit_ttlv_structure_t *structure = NULL;
    kmipkit_ttlv_structure_t *updated_structure = NULL;
    kmipkit_ttlv_structure_view_t *structure_view = NULL;
    kmipkit_ttlv_item_view_t *item_view = NULL;
    kmipkit_ttlv_value_view_t *value_view = NULL;
    kmipkit_codec_limits_t *limits = NULL;
    uint64_t item_count = 0;
    uint32_t actual_enumeration = 0;
    int32_t actual_integer = 0;
    uint8_t item_type = 0;
    bool valid = false;
    int32_t status = kmipkit_codec_limits_defaults(&limits);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(tag_code, &raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag);
    if (status == 0) {
        status = enumeration
            ? kmipkit_ttlv_value_enumeration((uint32_t)raw_value, &value)
            : kmipkit_ttlv_value_integer((int32_t)raw_value, &value);
    }
    if (status == 0) status = kmipkit_ttlv_item_create(tag, value, limits, &item);
    if (status == 0) {
        value = NULL;
        status = kmipkit_ttlv_structure_create(&structure);
    }
    if (status == 0)
        status = kmipkit_ttlv_structure_with_item(structure, item, limits, &updated_structure);
    if (status == 0) {
        structure = updated_structure;
        updated_structure = NULL;
        item = NULL;
        status = kmipkit_ttlv_structure_view(structure, &structure_view);
    }
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(structure_view, &item_count);
    if (status == 0 && item_count == 1)
        status = kmipkit_ttlv_structure_view_item_at(structure_view, 0, &item_view);
    if (status == 0) status = kmipkit_ttlv_item_view_type(item_view, &item_type);
    if (status == 0) status = kmipkit_ttlv_item_view_value(item_view, &value_view);
    if (status == 0 && enumeration) {
        status = kmipkit_ttlv_value_view_enumeration(value_view, &actual_enumeration);
        valid = status == 0 && item_type == KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION &&
                actual_enumeration == (uint32_t)raw_value;
    } else if (status == 0) {
        status = kmipkit_ttlv_value_view_integer(value_view, &actual_integer);
        valid = status == 0 && item_type == KMIPKIT_TTLV_ITEM_TYPE_INTEGER &&
                (int64_t)actual_integer == raw_value;
    }
    if (value_view) kmipkit_ttlv_value_view_release(value_view);
    if (item_view) kmipkit_ttlv_item_view_release(item_view);
    if (structure_view) kmipkit_ttlv_structure_view_release(structure_view);
    if (updated_structure) kmipkit_ttlv_structure_release(updated_structure);
    if (structure) kmipkit_ttlv_structure_release(structure);
    if (item) kmipkit_ttlv_item_release(item);
    if (value) kmipkit_ttlv_value_release(value);
    if (tag) kmipkit_tag_release(tag);
    if (raw_tag) kmipkit_raw_tag_release(raw_tag);
    if (limits) kmipkit_codec_limits_release(limits);
    return valid;
}

static bool roundtrip_ttlv_item_type(uint32_t expected_type) {
    static const uint8_t bigint_bytes[] = {UINT8_C(1)};
    static const uint8_t byte_string[] = {UINT8_C(0xA5)};
    static const uint8_t text_string[] = {'i', 't', 'e', 'm'};
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_ttlv_item_t *item = NULL;
    kmipkit_ttlv_structure_t *nested_structure = NULL;
    kmipkit_ttlv_structure_t *structure = NULL;
    kmipkit_ttlv_structure_t *updated_structure = NULL;
    kmipkit_ttlv_structure_view_t *structure_view = NULL;
    kmipkit_ttlv_item_view_t *item_view = NULL;
    kmipkit_codec_limits_t *limits = NULL;
    uint64_t item_count = 0;
    uint8_t actual_type = 0;
    int32_t status = kmipkit_codec_limits_defaults(&limits);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(UINT32_C(0x420057), &raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag);

    if (status == 0) {
        switch (expected_type) {
            case KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE:
                status = kmipkit_ttlv_structure_create(&nested_structure);
                if (status == 0)
                    status = kmipkit_ttlv_value_structure(nested_structure, limits, &value);
                break;
            case KMIPKIT_TTLV_ITEM_TYPE_INTEGER:
                status = kmipkit_ttlv_value_integer(-7, &value);
                break;
            case KMIPKIT_TTLV_ITEM_TYPE_LONG_INTEGER:
                status = kmipkit_ttlv_value_long_integer(INT64_C(-7000000001), &value);
                break;
            case KMIPKIT_TTLV_ITEM_TYPE_BIG_INTEGER:
                status = kmipkit_ttlv_value_big_integer(
                    limits, bigint_bytes, sizeof(bigint_bytes), &value);
                break;
            case KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION:
                status = kmipkit_ttlv_value_enumeration(UINT32_C(0xF1234567), &value);
                break;
            case KMIPKIT_TTLV_ITEM_TYPE_BOOLEAN:
                status = kmipkit_ttlv_value_boolean(1, &value);
                break;
            case KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING:
                status = kmipkit_ttlv_value_text_string(
                    limits, text_string, sizeof(text_string), &value);
                break;
            case KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING:
                status = kmipkit_ttlv_value_byte_string(
                    limits, byte_string, sizeof(byte_string), &value);
                break;
            case KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME:
                status = kmipkit_ttlv_value_date_time(INT64_C(1700000000), &value);
                break;
            case KMIPKIT_TTLV_ITEM_TYPE_INTERVAL:
                status = kmipkit_ttlv_value_interval(UINT32_C(60), &value);
                break;
            case KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME_EXTENDED:
                status = kmipkit_ttlv_value_date_time_extended(INT64_C(1700000000), &value);
                break;
            default:
                status = -1;
                break;
        }
    }
    if (status == 0) status = kmipkit_ttlv_item_create(tag, value, limits, &item);
    if (status == 0) {
        value = NULL;
        status = kmipkit_ttlv_structure_create(&structure);
    }
    if (status == 0)
        status = kmipkit_ttlv_structure_with_item(structure, item, limits, &updated_structure);
    if (status == 0) {
        structure = updated_structure;
        updated_structure = NULL;
        item = NULL;
        status = kmipkit_ttlv_structure_view(structure, &structure_view);
    }
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(structure_view, &item_count);
    if (status == 0 && item_count == 1)
        status = kmipkit_ttlv_structure_view_item_at(structure_view, 0, &item_view);
    if (status == 0) status = kmipkit_ttlv_item_view_type(item_view, &actual_type);

    bool valid = status == 0 && item_count == 1 && actual_type == expected_type;
    if (item_view) kmipkit_ttlv_item_view_release(item_view);
    if (structure_view) kmipkit_ttlv_structure_view_release(structure_view);
    if (updated_structure) kmipkit_ttlv_structure_release(updated_structure);
    if (structure) kmipkit_ttlv_structure_release(structure);
    if (item) kmipkit_ttlv_item_release(item);
    if (nested_structure) kmipkit_ttlv_structure_release(nested_structure);
    if (value) kmipkit_ttlv_value_release(value);
    if (tag) kmipkit_tag_release(tag);
    if (raw_tag) kmipkit_raw_tag_release(raw_tag);
    if (limits) kmipkit_codec_limits_release(limits);
    return valid;
}

static bool roundtrip_all_ttlv_item_types(void) {
    static const uint32_t item_types[] = {
        KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE,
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
    for (size_t index = 0; index < sizeof(item_types) / sizeof(item_types[0]); ++index) {
        if (!KMIPKIT_ENUMERATION_ITEM_TYPE_name(item_types[index]) ||
            !roundtrip_ttlv_item_type(item_types[index])) return false;
    }
    return true;
}

static kmip_execution_outcome_t local_model_failure(const char *message,
                                                    const char *type_name) {
    kmip_execution_outcome_t outcome = { .executed = true, .library_failed = true };
    snprintf(outcome.result_reason, sizeof(outcome.result_reason), "%s: %s",
             message, type_name);
    return outcome;
}

static kmip_execution_outcome_t local_model_success(void) {
    return (kmip_execution_outcome_t){
        .executed = true, .success = true, .library_validated = true
    };
}

static bool parse_catalog_tag_endpoint(const char *text, bool upper_bound, uint32_t *value) {
    char normalized[16];
    size_t length = strlen(text);
    if (length == 0 || length >= sizeof(normalized)) return false;
    for (size_t index = 0; index < length; ++index) {
        char character = text[index];
        if (character == 'x' || character == 'X') {
            normalized[index] = upper_bound ? 'F' : '0';
        } else if ((character >= '0' && character <= '9') ||
                   (character >= 'a' && character <= 'f') ||
                   (character >= 'A' && character <= 'F')) {
            normalized[index] = character;
        } else {
            return false;
        }
    }
    normalized[length] = '\0';
    char *end = NULL;
    unsigned long parsed = strtoul(normalized, &end, 16);
    if (!end || *end != '\0' || parsed > UINT32_MAX) return false;
    *value = (uint32_t)parsed;
    return true;
}

static kmip_execution_outcome_t execute_local_model_case(const kmip_test_case_t *test_case) {
    if ((strcmp(test_case->target_kind, "tag") == 0 ||
         strcmp(test_case->target_kind, "tag_range") == 0) && test_case->wire_value[0]) {
        uint32_t raw_values[2] = {0, 0};
        size_t value_count = 1;
        if (strcmp(test_case->target_kind, "tag_range") == 0) {
            char range[sizeof(test_case->wire_value)];
            snprintf(range, sizeof(range), "%s", test_case->wire_value);
            char *unicode_dash = strstr(range, "\xE2\x80\x93");
            if (unicode_dash) {
                size_t suffix_length = strlen(unicode_dash + 3);
                unicode_dash[0] = '-';
                memmove(unicode_dash + 1, unicode_dash + 3, suffix_length + 1);
            }
            char first[16] = {0}, last[16] = {0};
            if (sscanf(range, " %15s - %15s", first, last) != 2 ||
                !parse_catalog_tag_endpoint(first, false, &raw_values[0]) ||
                !parse_catalog_tag_endpoint(last, true, &raw_values[1])) {
                return local_model_failure("catalog tag range could not be parsed", test_case->case_id);
            }
            value_count = 2;
        } else if (!parse_catalog_tag_endpoint(test_case->wire_value, false, &raw_values[0])) {
            return local_model_failure("catalog tag value is not a 32-bit hexadecimal tag",
                                       test_case->case_id);
        }
        bool should_be_checked = strcmp(test_case->allocation, "assigned") == 0 ||
                                 strcmp(test_case->allocation, "extension") == 0;
        for (size_t index = 0; index < value_count; ++index) {
            uint32_t raw = raw_values[index];
            kmipkit_raw_tag_t *raw_tag = NULL;
            kmipkit_tag_t *checked_tag = NULL;
            uint32_t observed_raw = 0;
            int32_t raw_status = kmipkit_ttlv_raw_tag_create(raw, &raw_tag);
            if (raw_status == 0) raw_status = kmipkit_ttlv_raw_tag_value(raw_tag, &observed_raw);
            bool raw_roundtrip = raw_status == 0 && observed_raw == raw;
            int32_t checked_status = raw_roundtrip
                ? kmipkit_ttlv_raw_tag_try_checked(raw_tag, &checked_tag)
                : KMIPKIT_ERROR_INVALID_INPUT;
            bool checked_roundtrip = false;
            if (checked_status == 0) {
                observed_raw = 0;
                checked_roundtrip = kmipkit_ttlv_tag_value(checked_tag, &observed_raw) == 0 &&
                                    observed_raw == raw;
            }
            if (checked_tag) kmipkit_tag_release(checked_tag);
            if (raw_tag) kmipkit_raw_tag_release(raw_tag);
            if (!raw_roundtrip || (should_be_checked ? !checked_roundtrip : checked_status == 0)) {
                return local_model_failure("generic TTLV raw/checked tag construction did not match allocation",
                                           test_case->case_id);
            }
        }
        return local_model_success();
    }
    if (test_case->enum_type[0]) {
        if (strcmp(test_case->enum_type, "Item Type") == 0) {
            return roundtrip_all_ttlv_item_types()
                ? local_model_success()
                : local_model_failure("generic TTLV item-type roundtrip failed", test_case->enum_type);
        }
        const kmip_enum_probe_t *probe = find_enum_probe(test_case->enum_type);
        if (!probe || !probe->name_for_value || probe->tag == 0) {
            return outcome_not_run(
                "no standard field tag and named-value helper are mapped for this KMIP enumeration");
        }
        uint32_t known_value = 0;
        bool found_known_value = false;
        for (uint32_t candidate = 0; candidate <= UINT16_MAX; ++candidate) {
            if (probe->name_for_value(candidate)) {
                known_value = candidate;
                found_known_value = true;
                break;
            }
        }
        if (!found_known_value) {
            const kmip_enum_fallback_probe_t *fallback =
                find_enum_fallback_probe(test_case->enum_type);
            if (!fallback) {
                return outcome_not_run(
                    "the installed C named-value helper exposes no assigned value and no normative fallback is mapped");
            }
            known_value = fallback->raw_value;
        }
        if (!roundtrip_scalar_for_inspection(true, probe->tag, known_value) ||
            !roundtrip_scalar_for_inspection(true, probe->tag, UINT32_MAX)) {
            return local_model_failure("KMIP Enumeration roundtrip failed", test_case->enum_type);
        }
        return local_model_success();
    }
    if (test_case->bitmask_type[0]) {
        const kmip_bitmask_probe_t *probe = find_bitmask_probe(test_case->bitmask_type);
        if (!probe || !probe->known_bits || !probe->unknown_bits || probe->tag == 0) {
            return outcome_not_run("no standard tag and bit-preservation helpers are mapped for this KMIP mask");
        }
        uint32_t unknown_bit = UINT32_C(0x80000000);
        while (unknown_bit != 0 && (probe->known_mask & unknown_bit) != 0) unknown_bit >>= 1;
        uint32_t combined_mask = probe->known_mask | unknown_bit;
        int64_t unknown_as_integer = unknown_bit == UINT32_C(0x80000000)
            ? INT32_MIN : (int64_t)unknown_bit;
        if (unknown_bit == 0 ||
            probe->known_bits(combined_mask) != probe->known_mask ||
            probe->unknown_bits(combined_mask) != unknown_bit ||
            !roundtrip_scalar_for_inspection(false, probe->tag, probe->known_mask) ||
            !roundtrip_scalar_for_inspection(false, probe->tag, unknown_as_integer)) {
            return local_model_failure("KMIP bitmask construction or roundtrip failed",
                                       test_case->bitmask_type);
        }
        return local_model_success();
    }
    return outcome_not_run("local model catalog case has no enum or bitmask discriminator");
}


/* Standalone typed requests are a distinct installed construction route. The
 * fixture selector is consumed only by this independent test executable. */
static bool standalone_attribute_route_selected(void) {
    const char *route = getenv("KMIPKIT_C_ATTRIBUTE_REQUEST_ROUTE");
    return route && strcmp(route, "standalone") == 0;
}

static bool exported_attribute_payload_matches(
    kmipkit_ttlv_structure_t *payload,
    const kmipkit_unique_identifier_v1_t *identifier,
    const kmipkit_attribute_reference_v1_t *references,
    uint64_t reference_count) {
    kmipkit_ttlv_structure_view_t *view = NULL;
    uint64_t count = 0;
    bool valid = kmipkit_ttlv_structure_view(payload, &view) == 0 &&
        kmipkit_ttlv_structure_view_item_count(view, &count) == 0 &&
        count == reference_count + (identifier ? 1U : 0U);
    for (uint64_t index = 0; valid && index < reference_count; ++index) {
        kmipkit_ttlv_item_view_t *item = NULL;
        kmipkit_ttlv_value_view_t *value = NULL;
        uint32_t actual_reference = 0;
        valid = kmipkit_ttlv_structure_view_item_at(view, index + (identifier ? 1U : 0U), &item) == 0;
        if (valid && references[index].kind == KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG) {
            valid = item_view_has_tag(item, UINT32_C(0x42013B),
                                      KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &value) &&
                kmipkit_ttlv_value_view_enumeration(value, &actual_reference) == 0 &&
                actual_reference == references[index].tag_value;
        } else if (valid && references[index].kind == KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME) {
            valid = attribute_reference_name_matches(item, &references[index]);
        } else if (valid) {
            valid = false;
        }
        if (value) kmipkit_ttlv_value_view_release(value);
        if (item) kmipkit_ttlv_item_view_release(item);
    }
    if (view) kmipkit_ttlv_structure_view_release(view);
    return valid;
}

static int32_t build_get_attributes_item(
    const kmipkit_unique_identifier_v1_t *identifier,
    const kmipkit_attribute_reference_v1_t *references,
    uint64_t reference_count,
    kmipkit_client_batch_item_t **out_item) {
    if (!standalone_attribute_route_selected()) {
        return kmipkit_client_batch_item_get_attributes(identifier, references, reference_count, out_item);
    }
    kmipkit_get_attributes_request_t *request = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    int32_t status = kmipkit_get_attributes_request_create(identifier, references, reference_count, &request);
    if (status == 0) status = kmipkit_get_attributes_request_to_ttlv_payload(request, &payload);
    if (status == 0 && !exported_attribute_payload_matches(payload, identifier, references, reference_count)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_item_get_attributes_from_request(request, out_item);
    if (payload) kmipkit_ttlv_structure_release(payload);
    if (request) kmipkit_get_attributes_request_release(request);
    return status;
}

static int32_t read_register_fixture_bytes(
    const char *path,
    uint8_t **out_data,
    uint64_t *out_length) {
    if (!path || path[0] == '\0' || !out_data || !out_length) return -1;
    *out_data = NULL;
    *out_length = 0;
    FILE *source = fopen(path, "rb");
    if (!source) return -1;
    int32_t status = 0;
    if (fseek(source, 0, SEEK_END) != 0) status = -1;
    long file_length = status == 0 ? ftell(source) : -1;
    if (file_length <= 0 || (unsigned long)file_length > KMIP_MAX_REQUEST_BYTES ||
        file_length > INT32_MAX || fseek(source, 0, SEEK_SET) != 0) status = -1;
    uint8_t *data = NULL;
    if (status == 0) {
        data = malloc((size_t)file_length);
        if (!data) status = KMIPKIT_ERROR_RESOURCE_LIMIT;
    }
    if (status == 0 && fread(data, 1, (size_t)file_length, source) != (size_t)file_length) {
        status = -1;
    }
    (void)fclose(source);
    if (status != 0) {
        if (data) {
            memset(data, 0, (size_t)(file_length > 0 ? file_length : 0));
            free(data);
        }
        return status;
    }
    *out_data = data;
    *out_length = (uint64_t)file_length;
    return 0;
}

static int32_t build_certificate_register_item(
    kmip_live_client_t *client,
    const char *certificate_path,
    kmipkit_client_batch_item_t **out_item,
    bool fluent) {
    if (!client || !certificate_path || certificate_path[0] == '\0' || !out_item) return -1;
    uint8_t *certificate_data = NULL;
    uint64_t certificate_length = 0;
    int32_t status = read_register_fixture_bytes(
        certificate_path, &certificate_data, &certificate_length);
    kmipkit_ttlv_structure_t *certificate_attributes = NULL;
    kmipkit_ttlv_structure_t *certificate_fields = NULL;
    kmipkit_ttlv_value_t *type_value = NULL;
    kmipkit_ttlv_value_t *certificate_value = NULL;
    kmipkit_ttlv_value_t *object_value = NULL;
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    kmipkit_ttlv_item_t *object_item = NULL;
    kmipkit_register_request_t *request = NULL;
    if (status == 0 && !create_cryptographic_key_attributes(
            client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048,
            &certificate_attributes)) status = -1;
    if (status == 0 && kmipkit_ttlv_value_integer(
            (int32_t)(KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_SIGN |
                      KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_VERIFY), &type_value) == 0 &&
        append_ttlv_value(client, &certificate_attributes, UINT32_C(0x42002C), &type_value)) {
        status = kmipkit_ttlv_value_enumeration(
            KMIPKIT_ENUMERATION_CERTIFICATE_TYPE_X_509, &type_value);
    } else {
        status = -1;
    }
    if (status == 0 && !append_ttlv_value(
            client, &certificate_attributes, UINT32_C(0x42001D), &type_value)) status = -1;
    if (status == 0 && kmipkit_ttlv_value_integer((int32_t)certificate_length, &type_value) != 0) status = -1;
    if (status == 0 && !append_ttlv_value(
            client, &certificate_attributes, UINT32_C(0x4200AD), &type_value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_structure_create(&certificate_fields);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_CERTIFICATE_TYPE_X_509, &type_value);
    if (status == 0 && !append_ttlv_value(
            client, &certificate_fields, UINT32_C(0x42001D), &type_value)) status = -1;
    if (type_value) kmipkit_ttlv_value_release(type_value);
    if (status == 0) status = kmipkit_ttlv_value_byte_string(
        client->limits, certificate_data, certificate_length, &certificate_value);
    if (status == 0 && !append_ttlv_value(
            client, &certificate_fields, UINT32_C(0x42001E), &certificate_value)) status = -1;
    if (certificate_value) kmipkit_ttlv_value_release(certificate_value);
    if (status == 0) status = kmipkit_ttlv_value_structure(
        certificate_fields, client->limits, &object_value);
    if (status == 0) certificate_fields = NULL;
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(UINT32_C(0x420013), &raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        tag, object_value, client->limits, &object_item);
    if (status == 0 && fluent) {
        kmipkit_fluent_register_params_t params = KMIPKIT_FLUENT_REGISTER_PARAMS_INIT;
        params.object_type = KMIPKIT_ENUMERATION_OBJECT_TYPE_CERTIFICATE;
        params.attributes = certificate_attributes;
        params.object = object_item;
        status = kmipkit_fluent_item_register(&params, out_item);
    } else {
        if (status == 0) {
            kmipkit_ttlv_structure_t *owned_attributes = certificate_attributes;
            certificate_attributes = NULL;
            status = kmipkit_register_request_create(
                KMIPKIT_ENUMERATION_OBJECT_TYPE_CERTIFICATE, owned_attributes, object_item, &request);
        }
        if (status == 0) status = kmipkit_client_batch_item_register(request, out_item);
    }
    if (request) kmipkit_register_request_release(request);
    if (object_item) kmipkit_ttlv_item_release(object_item);
    if (tag) kmipkit_tag_release(tag);
    if (raw_tag) kmipkit_raw_tag_release(raw_tag);
    if (object_value) kmipkit_ttlv_value_release(object_value);
    if (certificate_attributes) kmipkit_ttlv_structure_release(certificate_attributes);
    if (certificate_fields) kmipkit_ttlv_structure_release(certificate_fields);
    if (type_value) kmipkit_ttlv_value_release(type_value);
    if (certificate_value) kmipkit_ttlv_value_release(certificate_value);
    if (certificate_data) {
        memset(certificate_data, 0, (size_t)certificate_length);
        free(certificate_data);
    }
    return status;
}

static int32_t build_pgp_key_register_item(
    kmip_live_client_t *client,
    kmipkit_client_batch_item_t **out_item,
    bool fluent) {
    if (!client || !out_item) return KMIPKIT_ERROR_INVALID_INPUT;
    uint8_t key_material_bytes[] = {UINT8_C(0xA1)};
    kmipkit_ttlv_value_t *pgp_key_version_value = NULL;
    kmipkit_ttlv_value_t *key_format_value = NULL;
    kmipkit_ttlv_value_t *key_material_value = NULL;
    kmipkit_ttlv_value_t *usage_mask_value = NULL;
    kmipkit_raw_tag_t *pgp_key_version_raw_tag = NULL;
    kmipkit_raw_tag_t *key_format_raw_tag = NULL;
    kmipkit_raw_tag_t *key_material_raw_tag = NULL;
    kmipkit_tag_t *pgp_key_version_tag = NULL;
    kmipkit_tag_t *key_format_tag = NULL;
    kmipkit_tag_t *key_material_tag = NULL;
    kmipkit_ttlv_item_t *pgp_key_version_item = NULL;
    kmipkit_ttlv_item_t *key_format_item = NULL;
    kmipkit_ttlv_item_t *key_material_item = NULL;
    kmipkit_ttlv_item_t *key_value_item = NULL;
    kmipkit_ttlv_item_t *key_block_item = NULL;
    kmipkit_ttlv_item_t *pgp_key_item = NULL;
    kmipkit_ttlv_item_t *key_value_fields[1] = {NULL};
    kmipkit_ttlv_item_t *key_block_fields[2] = {NULL, NULL};
    kmipkit_ttlv_item_t *pgp_key_fields[2] = {NULL, NULL};
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_register_request_t *request = NULL;
    /* KMIP §2.4 permits PGP Key versions 3 and 4; use the newer supported form. */
    int32_t status = kmipkit_ttlv_value_integer(4, &pgp_key_version_value);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(
        UINT32_C(0x4200BE), &pgp_key_version_raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(
        pgp_key_version_raw_tag, &pgp_key_version_tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        pgp_key_version_tag, pgp_key_version_value, client->limits, &pgp_key_version_item);
    if (status == 0) pgp_key_version_value = NULL;
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_KEY_FORMAT_TYPE_RAW, &key_format_value);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(
        UINT32_C(0x420042), &key_format_raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(
        key_format_raw_tag, &key_format_tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        key_format_tag, key_format_value, client->limits, &key_format_item);
    if (status == 0) key_format_value = NULL;
    if (status == 0) status = kmipkit_ttlv_value_byte_string(
        client->limits, key_material_bytes, sizeof(key_material_bytes), &key_material_value);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(
        UINT32_C(0x420043), &key_material_raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(
        key_material_raw_tag, &key_material_tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        key_material_tag, key_material_value, client->limits, &key_material_item);
    if (status == 0) key_material_value = NULL;
    if (status == 0) {
        key_value_fields[0] = key_material_item;
        status = kmipkit_key_value_from_fields(
            KMIPKIT_ENUMERATION_KEY_FORMAT_TYPE_RAW,
            key_value_fields, 1, &key_value_item);
    }
    if (status == 0) {
        key_block_fields[0] = key_format_item;
        key_block_fields[1] = key_value_item;
        status = kmipkit_key_block_from_fields(key_block_fields, 2, &key_block_item);
    }
    if (status == 0) {
        pgp_key_fields[0] = pgp_key_version_item;
        pgp_key_fields[1] = key_block_item;
        status = kmipkit_pgp_key_from_fields(pgp_key_fields, 2, &pgp_key_item);
    }
    if (status == 0 && !create_cryptographic_key_attributes(
            client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, &attributes)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) {
        status = kmipkit_ttlv_value_integer(
            (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_SIGN, &usage_mask_value);
    }
    if (status == 0 && !append_ttlv_value(
            client, &attributes, UINT32_C(0x42002C), &usage_mask_value)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0 && fluent) {
        kmipkit_fluent_register_params_t params = KMIPKIT_FLUENT_REGISTER_PARAMS_INIT;
        params.object_type = KMIPKIT_ENUMERATION_OBJECT_TYPE_PGP_KEY;
        params.attributes = attributes;
        params.object = pgp_key_item;
        status = kmipkit_fluent_item_register(&params, out_item);
    } else {
        if (status == 0) {
            kmipkit_ttlv_structure_t *owned_attributes = attributes;
            attributes = NULL;
            status = kmipkit_register_request_create(
                KMIPKIT_ENUMERATION_OBJECT_TYPE_PGP_KEY,
                owned_attributes, pgp_key_item, &request);
            pgp_key_item = NULL;
        }
        if (status == 0) {
            status = kmipkit_client_batch_item_register(request, out_item);
            request = NULL;
        }
    }
    if (request) kmipkit_register_request_release(request);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (pgp_key_item) kmipkit_ttlv_item_release(pgp_key_item);
    if (key_block_item) kmipkit_ttlv_item_release(key_block_item);
    if (key_value_item) kmipkit_ttlv_item_release(key_value_item);
    if (key_material_item) kmipkit_ttlv_item_release(key_material_item);
    if (key_format_item) kmipkit_ttlv_item_release(key_format_item);
    if (pgp_key_version_item) kmipkit_ttlv_item_release(pgp_key_version_item);
    if (key_material_tag) kmipkit_tag_release(key_material_tag);
    if (key_format_tag) kmipkit_tag_release(key_format_tag);
    if (pgp_key_version_tag) kmipkit_tag_release(pgp_key_version_tag);
    if (key_material_raw_tag) kmipkit_raw_tag_release(key_material_raw_tag);
    if (key_format_raw_tag) kmipkit_raw_tag_release(key_format_raw_tag);
    if (pgp_key_version_raw_tag) kmipkit_raw_tag_release(pgp_key_version_raw_tag);
    if (key_material_value) kmipkit_ttlv_value_release(key_material_value);
    if (usage_mask_value) kmipkit_ttlv_value_release(usage_mask_value);
    if (key_format_value) kmipkit_ttlv_value_release(key_format_value);
    if (pgp_key_version_value) kmipkit_ttlv_value_release(pgp_key_version_value);
    memset(key_material_bytes, 0, sizeof(key_material_bytes));
    return status;
}

static int32_t build_secret_data_register_item(
    kmip_live_client_t *client,
    kmipkit_client_batch_item_t **out_item,
    bool fluent) {
    /* OASIS KMIP 2.0 §2.7/Table 8 and §6.1.39/Table 267; KMIP 2.1 §2.7/Table 8 and
     * §6.1.43/Table 293 define the Secret Data structure and require the Register Usage Mask.
     * DERIVE_KEY is selected explicitly as the fixture's Password usage; §6.1.14 requires
     * this bit when a Managed Object is used as a Derive Key source. No derivation is run. */
    if (!client || !out_item) return KMIPKIT_ERROR_INVALID_INPUT;
    uint8_t secret_data_bytes[] = "synthetic-secret-material";
    kmipkit_ttlv_value_t *secret_data_type_value = NULL;
    kmipkit_ttlv_value_t *key_format_value = NULL;
    kmipkit_ttlv_value_t *key_material_value = NULL;
    kmipkit_ttlv_value_t *usage_mask_value = NULL;
    kmipkit_raw_tag_t *secret_data_type_raw_tag = NULL;
    kmipkit_raw_tag_t *key_format_raw_tag = NULL;
    kmipkit_raw_tag_t *key_material_raw_tag = NULL;
    kmipkit_tag_t *secret_data_type_tag = NULL;
    kmipkit_tag_t *key_format_tag = NULL;
    kmipkit_tag_t *key_material_tag = NULL;
    kmipkit_ttlv_item_t *secret_data_type_item = NULL;
    kmipkit_ttlv_item_t *key_format_item = NULL;
    kmipkit_ttlv_item_t *key_material_item = NULL;
    kmipkit_ttlv_item_t *key_value_item = NULL;
    kmipkit_ttlv_item_t *key_block_item = NULL;
    kmipkit_ttlv_item_t *secret_data_item = NULL;
    kmipkit_ttlv_item_t *key_value_fields[1] = {NULL};
    kmipkit_ttlv_item_t *key_block_fields[2] = {NULL, NULL};
    kmipkit_ttlv_item_t *secret_data_fields[2] = {NULL, NULL};
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_register_request_t *request = NULL;
    int32_t status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_SECRET_DATA_TYPE_PASSWORD, &secret_data_type_value);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(
        UINT32_C(0x420086), &secret_data_type_raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(
        secret_data_type_raw_tag, &secret_data_type_tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        secret_data_type_tag, secret_data_type_value, client->limits, &secret_data_type_item);
    if (status == 0) secret_data_type_value = NULL;
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_KEY_FORMAT_TYPE_RAW, &key_format_value);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(
        UINT32_C(0x420042), &key_format_raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(
        key_format_raw_tag, &key_format_tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        key_format_tag, key_format_value, client->limits, &key_format_item);
    if (status == 0) key_format_value = NULL;
    if (status == 0) status = kmipkit_ttlv_value_byte_string(
        client->limits, secret_data_bytes, sizeof(secret_data_bytes) - 1, &key_material_value);
    memset(secret_data_bytes, 0, sizeof(secret_data_bytes));
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(
        UINT32_C(0x420043), &key_material_raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(
        key_material_raw_tag, &key_material_tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        key_material_tag, key_material_value, client->limits, &key_material_item);
    if (status == 0) key_material_value = NULL;
    if (status == 0) {
        key_value_fields[0] = key_material_item;
        status = kmipkit_key_value_from_fields(
            KMIPKIT_ENUMERATION_KEY_FORMAT_TYPE_RAW,
            key_value_fields, 1, &key_value_item);
    }
    if (status == 0) {
        key_block_fields[0] = key_format_item;
        key_block_fields[1] = key_value_item;
        status = kmipkit_key_block_from_fields(key_block_fields, 2, &key_block_item);
    }
    if (status == 0) {
        secret_data_fields[0] = secret_data_type_item;
        secret_data_fields[1] = key_block_item;
        status = kmipkit_secret_data_from_fields(secret_data_fields, 2, &secret_data_item);
    }
    if (status == 0) status = kmipkit_ttlv_structure_create(&attributes);
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY, &usage_mask_value);
    if (status == 0 && !append_ttlv_value(
            client, &attributes, UINT32_C(0x42002C), &usage_mask_value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && fluent) {
        kmipkit_fluent_register_params_t params = KMIPKIT_FLUENT_REGISTER_PARAMS_INIT;
        params.object_type = KMIPKIT_ENUMERATION_OBJECT_TYPE_SECRET_DATA;
        params.attributes = attributes;
        params.object = secret_data_item;
        status = kmipkit_fluent_item_register(&params, out_item);
    } else {
        if (status == 0) {
            status = kmipkit_register_request_create(
                KMIPKIT_ENUMERATION_OBJECT_TYPE_SECRET_DATA, attributes, secret_data_item, &request);
            attributes = NULL;
            secret_data_item = NULL;
        }
        if (status == 0) {
            status = kmipkit_client_batch_item_register(request, out_item);
            request = NULL;
        }
    }
    if (request) kmipkit_register_request_release(request);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (secret_data_item) kmipkit_ttlv_item_release(secret_data_item);
    if (key_block_item) kmipkit_ttlv_item_release(key_block_item);
    if (key_value_item) kmipkit_ttlv_item_release(key_value_item);
    if (key_material_item) kmipkit_ttlv_item_release(key_material_item);
    if (key_format_item) kmipkit_ttlv_item_release(key_format_item);
    if (secret_data_type_item) kmipkit_ttlv_item_release(secret_data_type_item);
    if (key_material_tag) kmipkit_tag_release(key_material_tag);
    if (key_format_tag) kmipkit_tag_release(key_format_tag);
    if (secret_data_type_tag) kmipkit_tag_release(secret_data_type_tag);
    if (key_material_raw_tag) kmipkit_raw_tag_release(key_material_raw_tag);
    if (key_format_raw_tag) kmipkit_raw_tag_release(key_format_raw_tag);
    if (secret_data_type_raw_tag) kmipkit_raw_tag_release(secret_data_type_raw_tag);
    if (key_material_value) kmipkit_ttlv_value_release(key_material_value);
    if (key_format_value) kmipkit_ttlv_value_release(key_format_value);
    if (secret_data_type_value) kmipkit_ttlv_value_release(secret_data_type_value);
    if (usage_mask_value) kmipkit_ttlv_value_release(usage_mask_value);
    return status;
}

static int32_t build_opaque_object_register_item(
    kmip_live_client_t *client,
    kmipkit_client_batch_item_t **out_item,
    bool fluent) {
    if (!client || !out_item) return KMIPKIT_ERROR_INVALID_INPUT;
    static const uint8_t opaque_data[] = "opaque-register-data";
    kmipkit_ttlv_value_t *opaque_data_type_value = NULL;
    kmipkit_ttlv_value_t *opaque_data_value = NULL;
    kmipkit_raw_tag_t *opaque_data_type_raw_tag = NULL;
    kmipkit_raw_tag_t *opaque_data_value_raw_tag = NULL;
    kmipkit_tag_t *opaque_data_type_tag = NULL;
    kmipkit_tag_t *opaque_data_value_tag = NULL;
    kmipkit_ttlv_item_t *opaque_data_type_item = NULL;
    kmipkit_ttlv_item_t *opaque_data_value_item = NULL;
    kmipkit_ttlv_item_t *opaque_object_item = NULL;
    kmipkit_ttlv_item_t *opaque_fields[2] = {NULL, NULL};
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_register_request_t *request = NULL;
    kmipkit_register_request_t *contextual_request = NULL;
    int32_t status = kmipkit_ttlv_value_enumeration(
        UINT32_C(0x80000001), &opaque_data_type_value);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(
        UINT32_C(0x420059), &opaque_data_type_raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(
        opaque_data_type_raw_tag, &opaque_data_type_tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        opaque_data_type_tag, opaque_data_type_value, client->limits, &opaque_data_type_item);
    if (status == 0) status = kmipkit_ttlv_value_byte_string(
        client->limits, opaque_data, sizeof(opaque_data) - 1, &opaque_data_value);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(
        UINT32_C(0x42005A), &opaque_data_value_raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(
        opaque_data_value_raw_tag, &opaque_data_value_tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        opaque_data_value_tag, opaque_data_value, client->limits, &opaque_data_value_item);
    if (status == 0) {
        opaque_fields[0] = opaque_data_type_item;
        opaque_fields[1] = opaque_data_value_item;
        status = kmipkit_opaque_object_from_fields(opaque_fields, 2, &opaque_object_item);
    }
    if (status == 0) status = kmipkit_ttlv_structure_create(&attributes);
    if (status == 0 && fluent) {
        kmipkit_fluent_register_params_t params = KMIPKIT_FLUENT_REGISTER_PARAMS_INIT;
        params.object_type = KMIPKIT_ENUMERATION_OBJECT_TYPE_OPAQUE_OBJECT;
        params.attributes = attributes;
        params.object = opaque_object_item;
        params.has_opaque_object_context = 1;
        params.opaque_object_context = KMIPKIT_OPAQUE_OBJECT_CONTEXT_GENERIC;
        status = kmipkit_fluent_item_register(&params, out_item);
    } else {
        if (status == 0) {
            kmipkit_ttlv_structure_t *owned_attributes = attributes;
            attributes = NULL;
            status = kmipkit_register_request_create(
                KMIPKIT_ENUMERATION_OBJECT_TYPE_OPAQUE_OBJECT,
                owned_attributes, opaque_object_item, &request);
        }
        if (status == 0) status = kmipkit_register_request_with_opaque_object_context(
            request, KMIPKIT_OPAQUE_OBJECT_CONTEXT_GENERIC, &contextual_request);
        if (status == 0) status = kmipkit_client_batch_item_register(contextual_request, out_item);
    }
    if (contextual_request) kmipkit_register_request_release(contextual_request);
    if (request) kmipkit_register_request_release(request);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (opaque_object_item) kmipkit_ttlv_item_release(opaque_object_item);
    if (opaque_data_type_item) kmipkit_ttlv_item_release(opaque_data_type_item);
    if (opaque_data_value_item) kmipkit_ttlv_item_release(opaque_data_value_item);
    if (opaque_data_type_tag) kmipkit_tag_release(opaque_data_type_tag);
    if (opaque_data_value_tag) kmipkit_tag_release(opaque_data_value_tag);
    if (opaque_data_type_raw_tag) kmipkit_raw_tag_release(opaque_data_type_raw_tag);
    if (opaque_data_value_raw_tag) kmipkit_raw_tag_release(opaque_data_value_raw_tag);
    if (opaque_data_type_value) kmipkit_ttlv_value_release(opaque_data_type_value);
    if (opaque_data_value) kmipkit_ttlv_value_release(opaque_data_value);
    return status;
}

static int32_t build_certificate_request_register_item(
    kmip_live_client_t *client,
    const char *request_path,
    kmipkit_client_batch_item_t **out_item) {
    if (!client || !request_path || request_path[0] == '\0' || !out_item) return -1;
    uint8_t *request_data = NULL;
    uint64_t request_length = 0;
    int32_t status = read_register_fixture_bytes(request_path, &request_data, &request_length);
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_ttlv_structure_t *name_structure = NULL;
    kmipkit_ttlv_value_t *request_type_value = NULL;
    kmipkit_ttlv_value_t *request_bytes_value = NULL;
    kmipkit_ttlv_value_t *name_value = NULL;
    kmipkit_ttlv_value_t *name_type_value = NULL;
    kmipkit_ttlv_value_t *name_attribute_value = NULL;
    kmipkit_raw_tag_t *request_type_raw_tag = NULL;
    kmipkit_raw_tag_t *request_bytes_raw_tag = NULL;
    kmipkit_tag_t *request_type_tag = NULL;
    kmipkit_tag_t *request_bytes_tag = NULL;
    kmipkit_ttlv_item_t *request_type_item = NULL;
    kmipkit_ttlv_item_t *request_bytes_item = NULL;
    kmipkit_ttlv_item_t *object_item = NULL;
    kmipkit_register_request_t *request = NULL;
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_CERTIFICATE_REQUEST_TYPE_PKCS_10, &request_type_value);
    if (status == 0) status = kmipkit_ttlv_value_byte_string(
        client->limits, request_data, request_length, &request_bytes_value);
    if (status == 0 && !create_cryptographic_key_attributes(
        client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_RSA, 2048, &attributes)) status = -1;
    if (status == 0) status = kmipkit_ttlv_structure_create(&name_structure);
    static const uint8_t request_name[] = "KMIPKit C interop certificate request";
    if (status == 0) status = kmipkit_ttlv_value_text_string(
        client->limits, request_name, sizeof(request_name) - 1, &name_value);
    if (status == 0 && !append_ttlv_value(
        client, &name_structure, UINT32_C(0x42000B), &name_value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_NAME_TYPE_UNINTERPRETED_TEXT_STRING, &name_type_value);
    if (status == 0 && !append_ttlv_value(
        client, &name_structure, UINT32_C(0x420054), &name_type_value)) status = -1;
    if (status == 0 && !structure_into_value(client, &name_structure, &name_attribute_value)) status = -1;
    if (status == 0 && !append_ttlv_value(
        client, &attributes, UINT32_C(0x42000A), &name_attribute_value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(
        UINT32_C(0x420019), &request_type_raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(
        request_type_raw_tag, &request_type_tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        request_type_tag, request_type_value, client->limits, &request_type_item);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(
        UINT32_C(0x420140), &request_bytes_raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(
        request_bytes_raw_tag, &request_bytes_tag);
    if (status == 0) status = kmipkit_ttlv_item_create(
        request_bytes_tag, request_bytes_value, client->limits, &request_bytes_item);
    if (status == 0) {
        kmipkit_ttlv_item_t *fields[] = {request_type_item, request_bytes_item};
        status = kmipkit_certificate_request_from_fields(fields, 2, &object_item);
    }
    if (status == 0) {
        kmipkit_ttlv_structure_t *owned_attributes = attributes;
        attributes = NULL;
        status = kmipkit_register_request_create(
            KMIPKIT_ENUMERATION_OBJECT_TYPE_CERTIFICATE_REQUEST,
            owned_attributes, object_item, &request);
    }
    if (status == 0) status = kmipkit_client_batch_item_register(request, out_item);
    if (request) kmipkit_register_request_release(request);
    if (object_item) kmipkit_ttlv_item_release(object_item);
    if (name_structure) kmipkit_ttlv_structure_release(name_structure);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (request_bytes_item) kmipkit_ttlv_item_release(request_bytes_item);
    if (request_type_item) kmipkit_ttlv_item_release(request_type_item);
    if (request_bytes_tag) kmipkit_tag_release(request_bytes_tag);
    if (request_type_tag) kmipkit_tag_release(request_type_tag);
    if (request_bytes_raw_tag) kmipkit_raw_tag_release(request_bytes_raw_tag);
    if (request_type_raw_tag) kmipkit_raw_tag_release(request_type_raw_tag);
    if (request_bytes_value) kmipkit_ttlv_value_release(request_bytes_value);
    if (request_type_value) kmipkit_ttlv_value_release(request_type_value);
    if (name_attribute_value) kmipkit_ttlv_value_release(name_attribute_value);
    if (name_type_value) kmipkit_ttlv_value_release(name_type_value);
    if (name_value) kmipkit_ttlv_value_release(name_value);
    if (request_data) {
        memset(request_data, 0, (size_t)request_length);
        free(request_data);
    }
    return status;
}

static int32_t build_get_attribute_list_item(
    const kmipkit_unique_identifier_v1_t *identifier,
    kmipkit_client_batch_item_t **out_item) {
    if (!standalone_attribute_route_selected()) {
        return kmipkit_client_batch_item_get_attribute_list(identifier, out_item);
    }
    kmipkit_get_attribute_list_request_t *request = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    int32_t status = kmipkit_get_attribute_list_request_create(identifier, &request);
    if (status == 0) status = kmipkit_get_attribute_list_request_to_ttlv_payload(request, &payload);
    if (status == 0 && !exported_attribute_payload_matches(payload, identifier, NULL, 0)) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_item_get_attribute_list_from_request(request, out_item);
    if (payload) kmipkit_ttlv_structure_release(payload);
    if (request) kmipkit_get_attribute_list_request_release(request);
    return status;
}

typedef enum {
    ATTRIBUTE_MUTATION_ADD,
    ATTRIBUTE_MUTATION_MODIFY,
    ATTRIBUTE_MUTATION_SET,
    ATTRIBUTE_MUTATION_DELETE,
    ATTRIBUTE_MUTATION_ADJUST
} attribute_mutation_kind_t;

static int32_t create_named_comment_attribute(
    kmip_live_client_t *client,
    const char *comment,
    kmipkit_ttlv_item_t **out_attribute) {
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    int32_t status = kmipkit_ttlv_value_text_string(
        client->limits, (const uint8_t *)comment, (uint64_t)strlen(comment), &value);
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(UINT32_C(0x4200FD), &raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag);
    if (status == 0) status = kmipkit_ttlv_item_create(tag, value, client->limits, out_attribute);
    if (status == 0) value = NULL;
    if (value) kmipkit_ttlv_value_release(value);
    if (tag) kmipkit_tag_release(tag);
    if (raw_tag) kmipkit_raw_tag_release(raw_tag);
    return status;
}

static bool attribute_mutation_payload_matches(
    kmipkit_ttlv_structure_t *payload,
    const kmipkit_unique_identifier_v1_t *identifier,
    bool mismatched_current) {
    static const uint8_t expected_comment[] = "KMIPKit interoperability comment";
    static const uint8_t expected_mismatch_comment[] = "KMIPKit interop test";
    const uint8_t *expected_value = mismatched_current ? expected_mismatch_comment : expected_comment;
    size_t expected_value_length = mismatched_current ? sizeof(expected_mismatch_comment) - 1 :
                                                        sizeof(expected_comment) - 1;
    kmipkit_ttlv_structure_view_t *payload_view = NULL;
    kmipkit_ttlv_item_view_t *identifier_item = NULL;
    kmipkit_ttlv_item_view_t *new_attribute_item = NULL;
    kmipkit_ttlv_value_view_t *identifier_value = NULL;
    kmipkit_ttlv_value_view_t *new_attribute_value = NULL;
    kmipkit_ttlv_structure_view_t *new_attribute_view = NULL;
    kmipkit_ttlv_item_view_t *comment_item = NULL;
    kmipkit_ttlv_value_view_t *comment_value = NULL;
    uint64_t payload_count = 0;
    uint64_t new_attribute_count = 0;
    uint64_t identifier_length = 0;
    uint64_t comment_length = 0;
    int32_t status = kmipkit_ttlv_structure_view(payload, &payload_view);
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(payload_view, &payload_count);
    if (status == 0 && payload_count != 2) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view_item_at(payload_view, 0, &identifier_item);
    if (status == 0 && !item_view_has_tag(
            identifier_item, UINT32_C(0x420094), KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING,
            &identifier_value)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_view_byte_length(
        identifier_value, &identifier_length);
    bool identifier_matches = status == 0 && identifier_length == identifier->text_length;
    for (uint64_t index = 0; identifier_matches && index < identifier_length; ++index) {
        uint8_t byte = 0;
        status = kmipkit_ttlv_value_view_byte_at(identifier_value, index, &byte);
        identifier_matches = status == 0 && byte == identifier->text_data[index];
    }
    if (status == 0 && !identifier_matches) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view_item_at(
        payload_view, 1, &new_attribute_item);
    if (status == 0 && !item_view_has_tag(
            new_attribute_item, UINT32_C(0x42013D), KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE,
            &new_attribute_value)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_view_structure(
        new_attribute_value, &new_attribute_view);
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(
        new_attribute_view, &new_attribute_count);
    if (status == 0 && new_attribute_count != 1) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view_item_at(
        new_attribute_view, 0, &comment_item);
    if (status == 0 && !item_view_has_tag(
            comment_item, UINT32_C(0x4200FD), KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING,
            &comment_value)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_view_byte_length(comment_value, &comment_length);
    bool comment_matches = status == 0 && comment_length == expected_value_length;
    for (uint64_t index = 0; comment_matches && index < comment_length; ++index) {
        uint8_t byte = 0;
        status = kmipkit_ttlv_value_view_byte_at(comment_value, index, &byte);
        comment_matches = status == 0 && byte == expected_value[index];
    }
    if (payload_view) kmipkit_ttlv_structure_view_release(payload_view);
    if (identifier_item) kmipkit_ttlv_item_view_release(identifier_item);
    if (new_attribute_item) kmipkit_ttlv_item_view_release(new_attribute_item);
    if (identifier_value) kmipkit_ttlv_value_view_release(identifier_value);
    if (new_attribute_value) kmipkit_ttlv_value_view_release(new_attribute_value);
    if (new_attribute_view) kmipkit_ttlv_structure_view_release(new_attribute_view);
    if (comment_item) kmipkit_ttlv_item_view_release(comment_item);
    if (comment_value) kmipkit_ttlv_value_view_release(comment_value);
    return status == 0 && identifier_matches && comment_matches;
}

static int32_t build_fluent_comment_mutation(
    const kmipkit_unique_identifier_v1_t *identifier,
    attribute_mutation_kind_t mutation,
    kmipkit_ttlv_item_t *current_attribute,
    kmipkit_ttlv_item_t *attribute,
    kmipkit_client_batch_item_t **out_item) {
    if (mutation == ATTRIBUTE_MUTATION_MODIFY) {
        kmipkit_fluent_modify_attribute_params_t params =
            KMIPKIT_FLUENT_MODIFY_ATTRIBUTE_PARAMS_INIT;
        params.has_unique_identifier = 1;
        params.unique_identifier = *identifier;
        params.current_attribute = current_attribute;
        params.new_attribute = attribute;
        params.limits = NULL;
        return kmipkit_fluent_item_modify_attribute(&params, out_item);
    }
    if (mutation == ATTRIBUTE_MUTATION_SET) {
        kmipkit_set_attribute_builder_t *builder = NULL;
        int32_t status = kmipkit_set_attribute_builder_create(&builder);
        if (status == 0) status = kmipkit_set_attribute_builder_set_unique_identifier(
            builder, identifier->text_data, identifier->text_length);
        if (status == 0) status = kmipkit_set_attribute_builder_add_attribute_item(builder, attribute);
        if (status == 0) status = kmipkit_set_attribute_builder_build_batch_item(builder, out_item);
        kmipkit_set_attribute_builder_release(builder);
        return status;
    }
    kmipkit_add_attribute_builder_t *builder = NULL;
    int32_t status = kmipkit_add_attribute_builder_create(&builder);
    if (status == 0) status = kmipkit_add_attribute_builder_set_unique_identifier(
        builder, identifier->text_data, identifier->text_length);
    if (status == 0) status = kmipkit_add_attribute_builder_add_attribute_item(builder, attribute);
    if (status == 0) status = kmipkit_add_attribute_builder_build_batch_item(builder, out_item);
    kmipkit_add_attribute_builder_release(builder);
    return status;
}

static int32_t build_comment_attribute_mutation_item(
    kmip_live_client_t *client,
    const kmipkit_unique_identifier_v1_t *identifier,
    attribute_mutation_kind_t mutation,
    bool mismatched_current,
    bool fluent,
    kmipkit_client_batch_item_t **out_item) {
    static const char comment[] = "KMIPKit interoperability comment";
    kmipkit_ttlv_item_t *attribute = NULL;
    kmipkit_ttlv_item_t *current_attribute = NULL;
    kmipkit_add_attribute_request_t *add_request = NULL;
    kmipkit_modify_attribute_request_t *modify_request = NULL;
    kmipkit_set_attribute_request_t *set_request = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    int32_t status = 0;
    if (mutation == ATTRIBUTE_MUTATION_MODIFY) {
        static const char old_comment[] = "KMIPKit interoperability comment";
        static const char new_comment[] = "KMIPKit modified interoperability comment";
        static const char mismatch_current[] = "old test value";
        static const char mismatch_new[] = "new test value";
        const char *current_form = getenv("KMIPKIT_C_MODIFY_CURRENT_ATTRIBUTE");
        bool include_current = !current_form || strcmp(current_form, "omitted") != 0;
        if (include_current) status = create_named_comment_attribute(
            client, mismatched_current ? mismatch_current : old_comment, &current_attribute);
        if (status == 0) status = create_named_comment_attribute(
            client, mismatched_current ? mismatch_new : new_comment, &attribute);
        if (status == 0 && standalone_attribute_route_selected()) {
            status = kmipkit_modify_attribute_request_create(
                identifier, current_attribute, attribute, &modify_request);
            if (status == 0) status = kmipkit_modify_attribute_request_to_ttlv_payload(
                modify_request, &payload);
            if (status == 0) status = kmipkit_client_batch_item_modify_attribute_from_request(
                modify_request, out_item);
        } else if (status == 0) {
            status = kmipkit_client_batch_item_modify_attribute(
                identifier, current_attribute, attribute, out_item);
        }
    } else {
        status = create_named_comment_attribute(
            client, mismatched_current ? "KMIPKit interop test" : comment, &attribute);
    }
    if (status == 0 && fluent) {
        status = build_fluent_comment_mutation(
            identifier, mutation, current_attribute, attribute, out_item);
    } else if (status == 0 && mutation != ATTRIBUTE_MUTATION_MODIFY &&
        standalone_attribute_route_selected()) {
        if (mutation == ATTRIBUTE_MUTATION_SET) {
            status = kmipkit_set_attribute_request_create(identifier, attribute, &set_request);
            if (status == 0) status = kmipkit_set_attribute_request_to_ttlv_payload(
                set_request, &payload);
            if (status == 0 && !attribute_mutation_payload_matches(
                    payload, identifier, mismatched_current)) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
            if (status == 0) status = kmipkit_client_batch_item_set_attribute_from_request(
                set_request, out_item);
        } else {
            status = kmipkit_add_attribute_request_create(identifier, attribute, &add_request);
            if (status == 0) status = kmipkit_add_attribute_request_to_ttlv_payload(
                add_request, &payload);
            if (status == 0 && !attribute_mutation_payload_matches(
                    payload, identifier, mismatched_current)) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
            if (status == 0) status = kmipkit_client_batch_item_add_attribute_from_request(
                add_request, out_item);
        }
    } else if (status == 0 && mutation != ATTRIBUTE_MUTATION_MODIFY &&
               mutation == ATTRIBUTE_MUTATION_SET) {
        status = kmipkit_client_batch_item_set_attribute(identifier, attribute, out_item);
    } else if (status == 0 && mutation == ATTRIBUTE_MUTATION_ADD) {
        status = kmipkit_client_batch_item_add_attribute(identifier, attribute, out_item);
    }
    if (payload) kmipkit_ttlv_structure_release(payload);
    if (add_request) kmipkit_add_attribute_request_release(add_request);
    if (modify_request) kmipkit_modify_attribute_request_release(modify_request);
    if (set_request) kmipkit_set_attribute_request_release(set_request);
    if (attribute) kmipkit_ttlv_item_release(attribute);
    if (current_attribute) kmipkit_ttlv_item_release(current_attribute);
    return status;
}

static int32_t build_adjust_attribute_item(
    const kmipkit_unique_identifier_v1_t *identifier,
    kmipkit_client_batch_item_t **out_item) {
    static const uint8_t vendor_identification[] = "KMIPKit";
    static const uint8_t attribute_name[] = "Counter";
    kmipkit_attribute_reference_v1_t reference = {
        .struct_size = (uint32_t)sizeof(kmipkit_attribute_reference_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME,
        .vendor_identification_data = vendor_identification,
        .vendor_identification_length = sizeof(vendor_identification) - 1,
        .attribute_name_data = attribute_name,
        .attribute_name_length = sizeof(attribute_name) - 1
    };
    kmipkit_ttlv_value_t *adjustment_value = NULL;
    kmipkit_adjust_attribute_request_t *request = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    int32_t status = kmipkit_ttlv_value_integer(5, &adjustment_value);
    if (status == 0 && standalone_attribute_route_selected()) {
        status = kmipkit_adjust_attribute_request_create(
            identifier, &reference, KMIPKIT_ENUMERATION_ADJUSTMENT_TYPE_INCREMENT,
            adjustment_value, &request);
        if (status == 0) status = kmipkit_adjust_attribute_request_to_ttlv_payload(
            request, &payload);
        if (status == 0) status = kmipkit_client_batch_item_adjust_attribute_from_request(
            request, out_item);
    } else if (status == 0) {
        status = kmipkit_client_batch_item_adjust_attribute(
            identifier, &reference, KMIPKIT_ENUMERATION_ADJUSTMENT_TYPE_INCREMENT,
            adjustment_value, out_item);
    }
    if (payload) kmipkit_ttlv_structure_release(payload);
    if (request) kmipkit_adjust_attribute_request_release(request);
    if (adjustment_value) kmipkit_ttlv_value_release(adjustment_value);
    return status;
}

static bool delete_attribute_payload_matches(
    kmipkit_ttlv_structure_t *payload,
    const kmipkit_unique_identifier_v1_t *identifier) {
    kmipkit_ttlv_structure_view_t *payload_view = NULL;
    kmipkit_ttlv_item_view_t *identifier_item = NULL;
    kmipkit_ttlv_item_view_t *reference_item = NULL;
    kmipkit_ttlv_value_view_t *identifier_value = NULL;
    kmipkit_ttlv_value_view_t *reference_value = NULL;
    uint64_t payload_count = 0;
    uint64_t identifier_length = 0;
    uint32_t reference_tag = 0;
    int32_t status = kmipkit_ttlv_structure_view(payload, &payload_view);
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(payload_view, &payload_count);
    if (status == 0 && payload_count != 2) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view_item_at(payload_view, 0, &identifier_item);
    if (status == 0 && !item_view_has_tag(
            identifier_item, UINT32_C(0x420094), KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING,
            &identifier_value)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_view_byte_length(
        identifier_value, &identifier_length);
    bool identifier_matches = status == 0 && identifier_length == identifier->text_length;
    for (uint64_t index = 0; identifier_matches && index < identifier_length; ++index) {
        uint8_t byte = 0;
        status = kmipkit_ttlv_value_view_byte_at(identifier_value, index, &byte);
        identifier_matches = status == 0 && byte == identifier->text_data[index];
    }
    if (status == 0 && !identifier_matches) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view_item_at(payload_view, 1, &reference_item);
    if (status == 0 && !item_view_has_tag(
            reference_item, UINT32_C(0x42013B), KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION,
            &reference_value)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_view_enumeration(reference_value, &reference_tag);
    if (payload_view) kmipkit_ttlv_structure_view_release(payload_view);
    if (identifier_item) kmipkit_ttlv_item_view_release(identifier_item);
    if (reference_item) kmipkit_ttlv_item_view_release(reference_item);
    if (identifier_value) kmipkit_ttlv_value_view_release(identifier_value);
    if (reference_value) kmipkit_ttlv_value_view_release(reference_value);
    return status == 0 && identifier_matches && reference_tag == UINT32_C(0x4200FD);
}

static int32_t build_delete_comment_attribute_item(
    const kmipkit_unique_identifier_v1_t *identifier,
    bool fluent,
    kmipkit_client_batch_item_t **out_item) {
    kmipkit_attribute_reference_v1_t reference = {
        .struct_size = (uint32_t)sizeof(kmipkit_attribute_reference_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG,
        .tag_value = UINT32_C(0x4200FD)
    };
    kmipkit_delete_attribute_request_t *request = NULL;
    kmipkit_ttlv_structure_t *payload = NULL;
    int32_t status = 0;
    if (fluent) {
        kmipkit_delete_attribute_builder_t *builder = NULL;
        status = kmipkit_delete_attribute_builder_create(&builder);
        if (status == 0) status = kmipkit_delete_attribute_builder_set_unique_identifier(
            builder, identifier->text_data, identifier->text_length);
        if (status == 0) status = kmipkit_delete_attribute_builder_set_attribute_reference(builder, &reference);
        if (status == 0) status = kmipkit_delete_attribute_builder_build_batch_item(builder, out_item);
        kmipkit_delete_attribute_builder_release(builder);
    } else if (standalone_attribute_route_selected()) {
        status = kmipkit_delete_attribute_request_create(identifier, NULL, &reference, &request);
        if (status == 0) status = kmipkit_delete_attribute_request_to_ttlv_payload(request, &payload);
        if (status == 0 && !delete_attribute_payload_matches(payload, identifier)) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
        if (status == 0) status = kmipkit_client_batch_item_delete_attribute_from_request(
            request, out_item);
    } else {
        status = kmipkit_client_batch_item_delete_attribute(identifier, NULL, &reference, out_item);
    }
    if (payload) kmipkit_ttlv_structure_release(payload);
    if (request) kmipkit_delete_attribute_request_release(request);
    return status;
}

static const char *attribute_mutation_name(attribute_mutation_kind_t mutation) {
    switch (mutation) {
        case ATTRIBUTE_MUTATION_ADD: return "Add Attribute";
        case ATTRIBUTE_MUTATION_MODIFY: return "Modify Attribute";
        case ATTRIBUTE_MUTATION_SET: return "Set Attribute";
        case ATTRIBUTE_MUTATION_DELETE: return "Delete Attribute";
        case ATTRIBUTE_MUTATION_ADJUST: return "Adjust Attribute";
    }
    return "attribute mutation";
}

static kmip_execution_outcome_t execute_attribute_mutation_case(
    kmip_live_client_t *client,
    attribute_mutation_kind_t mutation,
    bool expect_rejection) {
    kmip_execution_outcome_t outcome = { .executed = true };
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_t *create_batch = NULL;
    kmipkit_client_batch_response_t *create_response = NULL;
    kmipkit_client_batch_item_response_t *create_item_response = NULL;
    kmipkit_client_batch_item_t *seed_item = NULL;
    kmipkit_client_batch_t *seed_batch = NULL;
    kmipkit_client_batch_response_t *seed_response = NULL;
    kmipkit_client_batch_item_response_t *seed_item_response = NULL;
    kmipkit_client_batch_item_t *mutation_item = NULL;
    kmipkit_client_batch_t *mutation_batch = NULL;
    kmipkit_client_batch_response_t *mutation_response = NULL;
    kmipkit_client_batch_item_response_t *mutation_item_response = NULL;
    kmipkit_unique_identifier_v1_t created_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    uint8_t identifier_present = 0;
    bool cleanup_needed = false;
    uint32_t object_type = 0;
    uint64_t response_count = 0;
    int32_t status = create_symmetric_key_attributes(client, &attributes) ? 0 :
        KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (status == 0) status = set_batch_item_id(&create_item, "interop-create");
    if (status == 0) status = kmipkit_client_batch_create(&create_batch);
    if (status == 0 && client->username_env[0] != '\0') {
        kmipkit_authentication_t *authentication = NULL;
        if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
        else {
            status = kmipkit_client_batch_set_authentication(create_batch, authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
        }
    }
    if (status == 0) status = kmipkit_client_batch_add_item(create_batch, &create_item);
    if (status == 0) status = kmipkit_client_execute(
        client->client, &create_batch, client->limits, &create_response);
    if (status == 0) status = kmipkit_client_batch_response_item_count(
        create_response, &response_count);
    if (status == 0 && response_count == 1) status = kmipkit_client_batch_response_item_at(
        create_response, 0, &create_item_response);
    else if (status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    kmipkit_client_batch_item_metadata_v2_t create_metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        create_item_response, &create_metadata);
    if (status == 0 && create_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = create_metadata.result_status;
        outcome.has_result_reason_code = create_metadata.has_result_reason != 0;
        outcome.result_reason_code = create_metadata.result_reason;
        outcome.server_unsupported = create_metadata.has_result_reason != 0 &&
            (create_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OPERATION_NOT_SUPPORTED ||
             create_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_FEATURE_NOT_SUPPORTED);
        outcome.policy_restricted = create_metadata.has_result_reason != 0 &&
            (create_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_NOT_AUTHORISED ||
             create_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_PERMISSION_DENIED);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "server rejected the isolated %s setup Create",
                 attribute_mutation_name(mutation));
        goto cleanup;
    }
    if (status == 0) status = kmipkit_client_batch_item_response_create(
        create_item_response, &identifier_present, &object_type, &created_identifier);
    if (status != 0 || !identifier_present ||
        object_type != KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY ||
        created_identifier.kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
        !created_identifier.text_data || created_identifier.text_length == 0) {
        outcome.library_failed = status != 0;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit did not return the created %s fixture identifier",
                 attribute_mutation_name(mutation));
        goto cleanup;
    }
    cleanup_needed = true;

    if (mutation == ATTRIBUTE_MUTATION_DELETE || mutation == ATTRIBUTE_MUTATION_MODIFY) {
        status = build_comment_attribute_mutation_item(
            client, &created_identifier, ATTRIBUTE_MUTATION_ADD, expect_rejection, false, &seed_item);
        if (status == 0) status = set_batch_item_id(&seed_item, "interop-attributes");
        if (status == 0) status = kmipkit_client_batch_create(&seed_batch);
        if (status == 0 && client->username_env[0] != '\0') {
            kmipkit_authentication_t *authentication = NULL;
            if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
            else {
                status = kmipkit_client_batch_set_authentication(seed_batch, authentication);
                if (status != 0) kmipkit_authentication_release(authentication);
            }
        }
        if (status == 0) status = kmipkit_client_batch_add_item(seed_batch, &seed_item);
        if (status == 0) status = kmipkit_client_execute(
            client->client, &seed_batch, client->limits, &seed_response);
        response_count = 0;
        if (status == 0) status = kmipkit_client_batch_response_item_count(seed_response, &response_count);
        if (status == 0 && response_count == 1) status = kmipkit_client_batch_response_item_at(
            seed_response, 0, &seed_item_response);
        else if (status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
        kmipkit_client_batch_item_metadata_v2_t seed_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            seed_item_response, &seed_metadata);
        uint8_t seed_present = 0;
        kmipkit_unique_identifier_v1_t seed_identifier = {
            .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
            .abi_version = 1
        };
        if (status == 0 && seed_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
            status = kmipkit_client_batch_item_response_add_attribute(
                seed_item_response, &seed_present, &seed_identifier);
        }
        if (status != 0 || !seed_present ||
            seed_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
            !same_text_identifier(&created_identifier, &seed_identifier)) {
            outcome.library_failed = status != 0;
            outcome.library_validated = status == 0;
            outcome.has_result_status_code = status == 0;
            outcome.result_status_code = seed_metadata.result_status;
            outcome.has_result_reason_code = status == 0 && seed_metadata.has_result_reason != 0;
            outcome.result_reason_code = seed_metadata.result_reason;
            outcome.server_unsupported = status == 0 && seed_metadata.has_result_reason != 0 &&
                (seed_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OPERATION_NOT_SUPPORTED ||
                 seed_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_FEATURE_NOT_SUPPORTED);
            outcome.policy_restricted = status == 0 && seed_metadata.has_result_reason != 0 &&
                (seed_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_NOT_AUTHORISED ||
                 seed_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_PERMISSION_DENIED);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not seed the isolated %s Comment fixture",
                     attribute_mutation_name(mutation));
            goto cleanup;
        }
    }

    bool fluent = strcmp(client->api_level, "fluent") == 0;
    status = mutation == ATTRIBUTE_MUTATION_DELETE ? build_delete_comment_attribute_item(
        &created_identifier, fluent, &mutation_item) : mutation == ATTRIBUTE_MUTATION_ADJUST ?
        build_adjust_attribute_item(&created_identifier, &mutation_item) :
        build_comment_attribute_mutation_item(
            client, &created_identifier, mutation, expect_rejection, fluent, &mutation_item);
    if (status == 0) status = set_batch_item_id(
        &mutation_item, mutation == ATTRIBUTE_MUTATION_DELETE ?
            "interop-delete-attribute" : "interop-attributes");
    if (status == 0) status = kmipkit_client_batch_create(&mutation_batch);
    if (status == 0 && client->username_env[0] != '\0') {
        kmipkit_authentication_t *authentication = NULL;
        if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
        else {
            status = kmipkit_client_batch_set_authentication(mutation_batch, authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
        }
    }
    if (status == 0) status = kmipkit_client_batch_add_item(mutation_batch, &mutation_item);
    if (status == 0) status = kmipkit_client_execute(
        client->client, &mutation_batch, client->limits, &mutation_response);
    response_count = 0;
    if (status == 0) status = kmipkit_client_batch_response_item_count(
        mutation_response, &response_count);
    if (status == 0 && response_count == 1) status = kmipkit_client_batch_response_item_at(
        mutation_response, 0, &mutation_item_response);
    else if (status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    kmipkit_client_batch_item_metadata_v2_t mutation_metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        mutation_item_response, &mutation_metadata);
    uint8_t mutation_present = 0;
    kmipkit_unique_identifier_v1_t mutation_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    if (status == 0 && (mutation_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
                        expect_rejection)) {
        switch (mutation) {
            case ATTRIBUTE_MUTATION_ADD:
                status = kmipkit_client_batch_item_response_add_attribute(
                    mutation_item_response, &mutation_present, &mutation_identifier);
                break;
            case ATTRIBUTE_MUTATION_MODIFY:
                status = kmipkit_client_batch_item_response_modify_attribute(
                    mutation_item_response, &mutation_present, &mutation_identifier);
                break;
            case ATTRIBUTE_MUTATION_SET:
                status = kmipkit_client_batch_item_response_set_attribute(
                    mutation_item_response, &mutation_present, &mutation_identifier);
                break;
            case ATTRIBUTE_MUTATION_DELETE:
                status = kmipkit_client_batch_item_response_delete_attribute(
                    mutation_item_response, &mutation_present, &mutation_identifier);
                break;
            case ATTRIBUTE_MUTATION_ADJUST:
                status = kmipkit_client_batch_item_response_adjust_attribute(
                    mutation_item_response, &mutation_present, &mutation_identifier);
                break;
        }
    }
    bool mutation_response_valid = status == 0 && mutation_present &&
        mutation_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
        same_text_identifier(&created_identifier, &mutation_identifier);
    /* KMIP 2.1 §9.18 requires a failure reason. Section 6.1.34 Table 267
     * lists Attribute Instance Not Found for Modify Attribute failures. */
    bool expected_rejection_valid = expect_rejection && status == 0 && !mutation_present &&
        mutation_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
        mutation_metadata.has_result_reason != 0 &&
        mutation_metadata.result_reason ==
            KMIPKIT_ENUMERATION_RESULT_REASON_ATTRIBUTE_INSTANCE_NOT_FOUND;
    if (expected_rejection_valid) {
        mutation_response_valid = true;
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = mutation_metadata.result_status;
        outcome.has_result_reason_code = true;
        outcome.result_reason_code = mutation_metadata.result_reason;
    }
    if (!mutation_response_valid) {
        outcome.library_failed = status != 0;
        outcome.library_validated = status == 0;
        outcome.has_result_status_code = status == 0;
        outcome.result_status_code = mutation_metadata.result_status;
        outcome.has_result_reason_code = status == 0 && mutation_metadata.has_result_reason != 0;
        outcome.result_reason_code = mutation_metadata.result_reason;
        outcome.server_unsupported = status == 0 && mutation_metadata.has_result_reason != 0 &&
            (mutation_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OPERATION_NOT_SUPPORTED ||
             mutation_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_FEATURE_NOT_SUPPORTED);
        outcome.policy_restricted = status == 0 && mutation_metadata.has_result_reason != 0 &&
            (mutation_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_NOT_AUTHORISED ||
             mutation_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_PERMISSION_DENIED);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit %s response did not match expected result (status=%d result=%u present=%u)",
                 attribute_mutation_name(mutation), status, mutation_metadata.result_status,
                 mutation_present);
    } else {
        if (!expected_rejection_valid) {
            outcome.success = true;
            outcome.library_validated = true;
            outcome.has_result_status_code = true;
            outcome.result_status_code = mutation_metadata.result_status;
        }
    }
    cleanup_needed = false;
    if (!cleanup_placeholder_chain_object(client, &created_identifier, false, &status)) {
        outcome.success = false;
        outcome.library_failed = status != 0;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not clean up the isolated %s fixture",
                 attribute_mutation_name(mutation));
    }

cleanup:
    if (cleanup_needed) {
        cleanup_needed = false;
        if (!cleanup_placeholder_chain_object(client, &created_identifier, false, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not clean up the isolated %s fixture",
                     attribute_mutation_name(mutation));
        }
    }
    if (seed_item_response) kmipkit_client_batch_item_response_release(seed_item_response);
    if (seed_response) kmipkit_client_batch_response_release(seed_response);
    if (seed_batch) kmipkit_client_batch_release(seed_batch);
    if (seed_item) kmipkit_client_batch_item_release(seed_item);
    if (mutation_item_response) kmipkit_client_batch_item_response_release(mutation_item_response);
    if (mutation_response) kmipkit_client_batch_response_release(mutation_response);
    if (mutation_batch) kmipkit_client_batch_release(mutation_batch);
    if (mutation_item) kmipkit_client_batch_item_release(mutation_item);
    if (create_item_response) kmipkit_client_batch_item_response_release(create_item_response);
    if (create_response) kmipkit_client_batch_response_release(create_response);
    if (create_batch) kmipkit_client_batch_release(create_batch);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return outcome;
}

/* Public deterministic AES-128 fixture (FIPS 197, Appendix C.1). */
static const uint8_t BATCH_CRYPTO_KEY[] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};
static const uint8_t BATCH_CRYPTO_PLAINTEXT[] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
};
static const uint8_t BATCH_CRYPTO_CIPHERTEXT[] = {
    0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
    0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a
};
static const uint8_t BATCH_CRYPTO_AES256_CBC_CIPHERTEXT[] = {
    0x78, 0xe1, 0x6b, 0x06, 0x81, 0x7a, 0x44, 0x53,
    0xab, 0xef, 0x8a, 0x23, 0x5f, 0xa9, 0xfa, 0x51
};

static int32_t batch_crypto_secret_value(const uint8_t *data, uint64_t length,
                                         kmipkit_ttlv_value_t **out_value) {
    kmipkit_secret_bytes_t *secret = NULL;
    int32_t status = kmipkit_secret_bytes_create(data, length, &secret);
    if (status == 0) {
        status = kmipkit_secret_bytes_into_ttlv_value(secret, out_value);
        secret = NULL;
    }
    if (secret) kmipkit_secret_bytes_release(secret);
    return status;
}

static int32_t batch_crypto_register_item(kmip_live_client_t *client,
                                         kmipkit_client_batch_item_t **out_item) {
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_ttlv_structure_t *key_value = NULL;
    kmipkit_ttlv_structure_t *key_block = NULL;
    kmipkit_ttlv_structure_t *object_fields = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_raw_tag_t *raw_tag = NULL;
    kmipkit_tag_t *tag = NULL;
    kmipkit_ttlv_item_t *object = NULL;
    kmipkit_register_request_t *request = NULL;
    int32_t status = create_symmetric_key_attributes(client, &attributes) ? 0 : -1;
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)(KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                  KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT), &value);
    if (status == 0 && !append_ttlv_value(client, &attributes, UINT32_C(0x42002C), &value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_structure_create(&key_value);
    if (status == 0) status = batch_crypto_secret_value(
        BATCH_CRYPTO_KEY, sizeof(BATCH_CRYPTO_KEY), &value);
    if (status == 0 && !append_ttlv_value(client, &key_value, UINT32_C(0x420043), &value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_structure_create(&key_block);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_KEY_FORMAT_TYPE_RAW, &value);
    if (status == 0 && !append_ttlv_value(client, &key_block, UINT32_C(0x420042), &value)) status = -1;
    if (status == 0 && !structure_into_value(client, &key_value, &value)) status = -1;
    if (status == 0 && !append_ttlv_value(client, &key_block, UINT32_C(0x420045), &value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, &value);
    if (status == 0 && !append_ttlv_value(client, &key_block, UINT32_C(0x420028), &value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_value_integer(128, &value);
    if (status == 0 && !append_ttlv_value(client, &key_block, UINT32_C(0x42002A), &value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_structure_create(&object_fields);
    if (status == 0 && !structure_into_value(client, &key_block, &value)) status = -1;
    if (status == 0 && !append_ttlv_value(client, &object_fields, UINT32_C(0x420040), &value)) status = -1;
    if (status == 0 && !structure_into_value(client, &object_fields, &value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_raw_tag_create(UINT32_C(0x42008F), &raw_tag);
    if (status == 0) status = kmipkit_ttlv_raw_tag_try_checked(raw_tag, &tag);
    if (status == 0) {
        kmipkit_ttlv_value_t *owned_value = value;
        value = NULL;
        status = kmipkit_ttlv_item_create(tag, owned_value, client->limits, &object);
    }
    if (status == 0) {
        kmipkit_ttlv_structure_t *owned_attributes = attributes;
        kmipkit_ttlv_item_t *owned_object = object;
        attributes = NULL;
        object = NULL;
        status = kmipkit_register_request_create(
            KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, owned_attributes, owned_object, &request);
    }
    if (status == 0) {
        kmipkit_register_request_t *owned_request = request;
        request = NULL;
        status = kmipkit_client_batch_item_register(owned_request, out_item);
    }
    if (request) kmipkit_register_request_release(request);
    if (object) kmipkit_ttlv_item_release(object);
    if (tag) kmipkit_tag_release(tag);
    if (raw_tag) kmipkit_raw_tag_release(raw_tag);
    if (value) kmipkit_ttlv_value_release(value);
    if (object_fields) kmipkit_ttlv_structure_release(object_fields);
    if (key_block) kmipkit_ttlv_structure_release(key_block);
    if (key_value) kmipkit_ttlv_structure_release(key_value);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return status;
}

static bool batch_crypto_response_matches(kmipkit_client_batch_item_response_t *item,
                                          const kmipkit_unique_identifier_v1_t *identifier,
                                          bool encrypt, int32_t *out_status) {
    uint8_t present = 0, data_present = 0, iv_present = 0, correlation_present = 0, tag_present = 0;
    kmipkit_unique_identifier_v1_t result_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1
    };
    kmipkit_byte_span_v1_t data = {0}, iv = {0}, correlation = {0}, tag = {0};
    int32_t status = encrypt ? kmipkit_client_batch_item_response_encrypt(
        item, &present, &result_identifier, &data_present, &data,
        &iv_present, &iv, &correlation_present, &correlation, &tag_present, &tag) :
        kmipkit_client_batch_item_response_decrypt(
            item, &present, &result_identifier, &data_present, &data,
            &correlation_present, &correlation);
    const uint8_t *expected = encrypt ? BATCH_CRYPTO_CIPHERTEXT : BATCH_CRYPTO_PLAINTEXT;
    *out_status = status;
    return status == 0 && present && same_text_identifier(identifier, &result_identifier) &&
        data_present && data.length == sizeof(BATCH_CRYPTO_PLAINTEXT) && data.data &&
        memcmp(data.data, expected, sizeof(BATCH_CRYPTO_PLAINTEXT)) == 0 &&
        !iv_present && !correlation_present && !tag_present;
}

static bool created_key_crypto_response_matches(kmipkit_client_batch_item_response_t *item,
                                                const kmipkit_unique_identifier_v1_t *identifier,
                                                uint32_t operation, bool aes256_cbc,
                                                int32_t *out_status) {
    if (operation == KMIPKIT_ENUMERATION_OPERATION_MAC_VERIFY) {
        uint8_t present = 0, validity_present = 0, correlation_present = 0;
        uint32_t validity_indicator = 0;
        kmipkit_unique_identifier_v1_t result_identifier = {
            .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1
        };
        kmipkit_byte_span_v1_t correlation = {0};
        int32_t status = kmipkit_client_batch_item_response_mac_verify(
            item, &present, &result_identifier, &validity_present, &validity_indicator,
            &correlation_present, &correlation);
        *out_status = status;
        bool valid = status == 0 && present && same_text_identifier(identifier, &result_identifier) &&
            validity_present && validity_indicator == KMIPKIT_ENUMERATION_VALIDITY_INDICATOR_VALID &&
            !correlation_present;
        if (valid) {
            valid = response_ttlv_matches_field_count(
                item, kmipkit_client_batch_item_response_mac_verify_ttlv,
                COMPLETE_RESPONSE_ITEM_TTLV_FIELD_COUNT, out_status);
        }
        return valid;
    }
    uint8_t present = 0, data_present = 0, iv_present = 0, correlation_present = 0, tag_present = 0;
    kmipkit_unique_identifier_v1_t result_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1
    };
    kmipkit_byte_span_v1_t data = {0}, iv = {0}, correlation = {0}, tag = {0};
    int32_t status = operation == KMIPKIT_ENUMERATION_OPERATION_ENCRYPT ?
        kmipkit_client_batch_item_response_encrypt(
        item, &present, &result_identifier, &data_present, &data,
        &iv_present, &iv, &correlation_present, &correlation, &tag_present, &tag) :
        operation == KMIPKIT_ENUMERATION_OPERATION_DECRYPT ?
        kmipkit_client_batch_item_response_decrypt(
            item, &present, &result_identifier, &data_present, &data,
            &correlation_present, &correlation) :
        kmipkit_client_batch_item_response_mac(
            item, &present, &result_identifier, &data_present, &data,
            &correlation_present, &correlation);
    uint64_t expected_length = operation == KMIPKIT_ENUMERATION_OPERATION_MAC ? 32U :
        (uint64_t)sizeof(BATCH_CRYPTO_PLAINTEXT);
    *out_status = status;
    bool valid = status == 0 && present && same_text_identifier(identifier, &result_identifier) &&
        data_present && data.length == expected_length && data.data &&
        !iv_present && !correlation_present && !tag_present;
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_MAC) {
        valid = response_ttlv_matches_field_count(
            item, kmipkit_client_batch_item_response_mac_ttlv,
            COMPLETE_RESPONSE_ITEM_TTLV_FIELD_COUNT, out_status);
    }
    return valid;
}

static kmip_execution_outcome_t execute_registered_crypto_batch(kmip_live_client_t *client) {
    static const uint32_t operations[] = {
        KMIPKIT_ENUMERATION_OPERATION_REGISTER, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE,
        KMIPKIT_ENUMERATION_OPERATION_ENCRYPT, KMIPKIT_ENUMERATION_OPERATION_DECRYPT,
        KMIPKIT_ENUMERATION_OPERATION_REVOKE, KMIPKIT_ENUMERATION_OPERATION_DESTROY
    };
    static const char *item_ids[] = {
        "crypto-register", "crypto-activate", "crypto-encrypt", "crypto-decrypt",
        "crypto-revoke", "crypto-destroy"
    };
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_client_batch_item_t *items[6] = {NULL};
    kmipkit_client_batch_item_response_t *responses[6] = {NULL};
    kmipkit_ttlv_structure_t *parameters = NULL;
    kmipkit_ttlv_value_t *value = NULL, *plaintext = NULL, *ciphertext = NULL;
    const kmipkit_unique_identifier_v1_t placeholder = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION,
        .enumeration_value = KMIPKIT_ENUMERATION_UNIQUE_IDENTIFIER_ID_PLACEHOLDER
    };
    int32_t status = batch_crypto_register_item(client, &items[0]);
    if (status == 0) status = kmipkit_client_batch_item_activate(&placeholder, &items[1]);
    if (status == 0) status = kmipkit_ttlv_structure_create(&parameters);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_BLOCK_CIPHER_MODE_ECB, &value);
    if (status == 0 && !append_ttlv_value(client, &parameters, UINT32_C(0x420011), &value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_PADDING_METHOD_NONE, &value);
    if (status == 0 && !append_ttlv_value(client, &parameters, UINT32_C(0x42005F), &value)) status = -1;
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, &value);
    if (status == 0 && !append_ttlv_value(client, &parameters, UINT32_C(0x420028), &value)) status = -1;
    if (status == 0) status = batch_crypto_secret_value(
        BATCH_CRYPTO_PLAINTEXT, sizeof(BATCH_CRYPTO_PLAINTEXT), &plaintext);
    if (status == 0) status = batch_crypto_secret_value(
        BATCH_CRYPTO_CIPHERTEXT, sizeof(BATCH_CRYPTO_CIPHERTEXT), &ciphertext);
    if (status == 0) status = kmipkit_client_batch_item_encrypt(
        &placeholder, parameters, plaintext, NULL, NULL, 0, 0, NULL, &items[2]);
    if (status == 0) status = kmipkit_client_batch_item_decrypt(
        &placeholder, parameters, ciphertext, NULL, NULL, NULL, 0, 0, NULL, &items[3]);
    if (status == 0) status = create_revocation_item(&placeholder, &items[4]);
    if (status == 0) status = kmipkit_client_batch_item_destroy(&placeholder, &items[5]);
    char validation_diagnostic[256] = {0};
    for (size_t index = 0; status == 0 && index < 6; ++index) {
        status = set_batch_item_id(&items[index], item_ids[index]);
        if (status == 0 && !request_item_is_valid(
                items[index], validation_diagnostic, sizeof(validation_diagnostic)))
            status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_create(&batch);
    if (status == 0) status = kmipkit_client_batch_set_order_option(batch, 1);
    /* Continue ensures Revoke/Destroy are attempted if a preceding crypto item fails. */
    if (status == 0) status = kmipkit_client_batch_add_error_continuation_value(
        batch, KMIPKIT_ENUMERATION_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE);
    for (size_t index = 0; status == 0 && index < 6; ++index)
        status = kmipkit_client_batch_add_item(batch, &items[index]);
    if (status == 0 && client->username_env[0] != '\0') {
        kmipkit_authentication_t *authentication = NULL;
        if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
        else {
            status = kmipkit_client_batch_set_authentication(batch, authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
        }
    }
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct the isolated registered-key batch (status %d)", status);
        goto cleanup;
    }
    status = kmipkit_client_execute(client->client, &batch, client->limits, &response);
    if (status != 0) {
        int32_t last_status = 0;
        uint32_t category = 0, cause = 0, delivery = 0;
        (void)kmipkit_last_error_get(&last_status, &category, &cause, &delivery);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit registered-key batch failed (status=%d category=%u cause=%u delivery=%u)",
                 status, category, cause, delivery);
        goto cleanup;
    }
    uint64_t response_count = 0;
    status = kmipkit_client_batch_response_item_count(response, &response_count);
    if (status == 0 && response_count != 6) status = KMIPKIT_ERROR_INVALID_INPUT;
    for (size_t index = 0; status == 0 && index < 6; ++index) {
        kmipkit_client_batch_item_metadata_v2_t metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t), .abi_version = 2
        };
        status = kmipkit_client_batch_response_item_at(response, index, &responses[index]);
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            responses[index], &metadata);
        if (status == 0 && metadata.operation != operations[index]) status = KMIPKIT_ERROR_INVALID_INPUT;
        if (status == 0 && metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
            outcome.library_validated = true;
            outcome.has_result_status_code = true;
            outcome.result_status_code = metadata.result_status;
            outcome.has_result_reason_code = metadata.has_result_reason != 0;
            outcome.result_reason_code = metadata.result_reason;
            outcome.server_unsupported = metadata.has_result_reason &&
                (metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OPERATION_NOT_SUPPORTED ||
                 metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_FEATURE_NOT_SUPPORTED);
            outcome.policy_restricted = metadata.has_result_reason &&
                (metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_NOT_AUTHORISED ||
                 metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_PERMISSION_DENIED);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "server rejected registered-key batch item %llu (status=%u reason=%u)",
                     (unsigned long long)index, metadata.result_status, metadata.result_reason);
            goto cleanup;
        }
    }
    uint8_t present = 0;
    kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1
    };
    if (status == 0) status = kmipkit_client_batch_item_response_register(
        responses[0], &present, &identifier);
    bool valid = status == 0 && present && identifier.kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING &&
        identifier.text_data && identifier.text_length &&
        response_ttlv_matches_identifier(responses[0], kmipkit_client_batch_item_response_register_ttlv,
                                        &identifier, &status) &&
        activate_response_matches_created_key(responses[1], &identifier, &status) &&
        batch_crypto_response_matches(responses[2], &identifier, true, &status) &&
        batch_crypto_response_matches(responses[3], &identifier, false, &status) &&
        revoke_response_matches_created_key(responses[4], &identifier, &status) &&
        response_ttlv_matches_identifier(responses[4], kmipkit_client_batch_item_response_revoke_ttlv,
                                        &identifier, &status) &&
        destroy_response_matches_key(responses[5], &identifier, &status);
    outcome.success = valid;
    outcome.library_failed = status != 0;
    outcome.library_validated = status == 0;
    outcome.has_result_status_code = status == 0;
    outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    if (!valid) snprintf(outcome.result_reason, sizeof(outcome.result_reason),
        "KMIPKit registered-key batch response did not match ordered operations, identifiers, data, or cleanup");

cleanup:
    for (size_t index = 0; index < 6; ++index) {
        if (responses[index]) kmipkit_client_batch_item_response_release(responses[index]);
        if (items[index]) kmipkit_client_batch_item_release(items[index]);
    }
    if (response) kmipkit_client_batch_response_release(response);
    if (batch) kmipkit_client_batch_release(batch);
    if (parameters) kmipkit_ttlv_structure_release(parameters);
    if (plaintext) kmipkit_ttlv_value_release(plaintext);
    if (ciphertext) kmipkit_ttlv_value_release(ciphertext);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static void record_kmip_result(kmip_execution_outcome_t *outcome,
                               const kmipkit_client_batch_item_metadata_v2_t *metadata) {
    outcome->has_result_status_code = true;
    outcome->result_status_code = metadata->result_status;
    outcome->has_result_reason_code = metadata->has_result_reason != 0;
    outcome->result_reason_code = metadata->result_reason;
    outcome->library_validated = true;
    outcome->success = metadata->result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    if (!outcome->success && outcome->has_result_reason_code) {
        outcome->server_unsupported =
            metadata->result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OPERATION_NOT_SUPPORTED ||
            metadata->result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_FEATURE_NOT_SUPPORTED;
        outcome->policy_restricted =
            metadata->result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_NOT_AUTHORISED ||
            metadata->result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_PERMISSION_DENIED;
    }
}

static bool preactive_encrypt_response_has_no_output(
    kmipkit_client_batch_item_response_t *item, int32_t *out_status) {
    uint8_t present = 0, data_present = 0, iv_present = 0;
    uint8_t correlation_present = 0, tag_present = 0;
    kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1
    };
    kmipkit_byte_span_v1_t data = {0}, iv = {0}, correlation = {0}, tag = {0};
    int32_t status = kmipkit_client_batch_item_response_encrypt(
        item, &present, &identifier, &data_present, &data, &iv_present, &iv,
        &correlation_present, &correlation, &tag_present, &tag);
    *out_status = status;
    return status == 0 && !present && !data_present && !data.data && data.length == 0U &&
        !iv_present && !iv.data && iv.length == 0U && !correlation_present &&
        !correlation.data && correlation.length == 0U && !tag_present &&
        !tag.data && tag.length == 0U;
}

static void release_created_identifier_copy(
    kmipkit_unique_identifier_v1_t *id,
    char **backing_text) {
    if (backing_text && *backing_text) {
        free(*backing_text);
        *backing_text = NULL;
    }
    if (id) {
        memset(id, 0, sizeof(*id));
        id->struct_size = (uint32_t)sizeof(*id);
        id->abi_version = 1;
    }
}

static bool copy_text_unique_identifier(
    const kmipkit_unique_identifier_v1_t *src,
    kmipkit_unique_identifier_v1_t *dst,
    char **out_backing) {
    if (!src || !dst || !out_backing ||
        src->kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
        !src->text_data || src->text_length == 0) {
        return false;
    }
    char *copy = malloc((size_t)src->text_length + 1U);
    if (!copy) return false;
    memcpy(copy, src->text_data, (size_t)src->text_length);
    copy[src->text_length] = '\0';
    *out_backing = copy;
    *dst = (kmipkit_unique_identifier_v1_t){
        .struct_size = (uint32_t)sizeof(*dst),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = (const uint8_t *)copy,
        .text_length = src->text_length,
    };
    return true;
}

static int32_t execute_single_typed_item(
    kmip_live_client_t *client,
    kmipkit_client_batch_item_t **item,
    const char *item_id,
    bool validate_request,
    kmipkit_client_batch_response_t **out_response,
    kmipkit_client_batch_item_response_t **out_item_response,
    kmipkit_client_batch_item_metadata_v2_t *out_metadata,
    kmip_execution_outcome_t *out_outcome,
    uint32_t expected_operation,
    const char *step_label) {
    if (!client || !item || !*item || !out_response || !out_item_response || !out_metadata) {
        return KMIPKIT_ERROR_INVALID_INPUT;
    }
    *out_response = NULL;
    *out_item_response = NULL;
    *out_metadata = (kmipkit_client_batch_item_metadata_v2_t){
        .struct_size = (uint32_t)sizeof(*out_metadata),
        .abi_version = 2,
    };
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_authentication_t *authentication = NULL;
    char diagnostic[256] = {0};
    int32_t status = 0;
    if (item_id && item_id[0] != '\0') status = set_batch_item_id(item, item_id);
    if (status == 0 && validate_request &&
        !request_item_is_valid(*item, diagnostic, sizeof(diagnostic))) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_create(&batch);
    if (status == 0 && client->username_env[0] != '\0') {
        if (!create_authentication(client, &authentication)) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        } else {
            status = kmipkit_client_batch_set_authentication(batch, authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
            else authentication = NULL;
        }
    }
    if (status == 0) status = kmipkit_client_batch_add_item(batch, item);
    if (status != 0) {
        if (batch) kmipkit_client_batch_release(batch);
        if (out_outcome && !out_outcome->result_reason[0]) {
            out_outcome->library_failed = true;
            if (diagnostic[0] != '\0') {
                snprintf(out_outcome->result_reason, sizeof(out_outcome->result_reason),
                         "KMIPKit rejected %s: %.160s", step_label, diagnostic);
            } else {
                snprintf(out_outcome->result_reason, sizeof(out_outcome->result_reason),
                         "KMIPKit could not construct %s (status %d)", step_label, status);
            }
        }
        return status;
    }
    status = kmipkit_client_execute(client->client, &batch, client->limits, out_response);
    if (batch) kmipkit_client_batch_release(batch);
    if (status != 0) {
        uint32_t category = 0, cause = 0, delivery = 0;
        int32_t last_status = status;
        (void)kmipkit_last_error_get(&last_status, &category, &cause, &delivery);
        if (out_outcome && !out_outcome->result_reason[0]) {
            out_outcome->library_failed = true;
            snprintf(out_outcome->result_reason, sizeof(out_outcome->result_reason),
                     "KMIPKit could not execute %s (category=%u cause=%u delivery=%u)",
                     step_label, category, cause, delivery);
        }
        return status;
    }
    uint64_t response_count = 0;
    status = kmipkit_client_batch_response_item_count(*out_response, &response_count);
    if (status == 0 && response_count != 1U) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_response_item_at(*out_response, 0, out_item_response);
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        *out_item_response, out_metadata);
    if (status == 0 && expected_operation != 0U && out_metadata->operation != expected_operation) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status != 0 && out_outcome && !out_outcome->result_reason[0]) {
        out_outcome->library_failed = true;
        snprintf(out_outcome->result_reason, sizeof(out_outcome->result_reason),
                 "KMIPKit returned an invalid %s response (status %d)", step_label, status);
    }
    return status;
}

static bool cleanup_single_object_sequential(
    kmip_live_client_t *client,
    const kmipkit_unique_identifier_v1_t *id,
    bool revoke_first,
    const char *revoke_item_id,
    const char *destroy_item_id,
    int32_t *out_status) {
    if (!client || !id || id->kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
        !id->text_data || id->text_length == 0) {
        if (out_status) *out_status = 0;
        return true;
    }
    int32_t status = 0;
    bool valid = true;
    if (revoke_first) {
        kmipkit_client_batch_item_t *revoke_item = NULL;
        kmipkit_client_batch_response_t *revoke_response = NULL;
        kmipkit_client_batch_item_response_t *revoke_result = NULL;
        kmipkit_client_batch_item_metadata_v2_t revoke_metadata = {0};
        status = create_revocation_item(id, &revoke_item);
        if (status == 0) {
            status = execute_single_typed_item(
                client, &revoke_item, revoke_item_id, true,
                &revoke_response, &revoke_result, &revoke_metadata,
                NULL, KMIPKIT_ENUMERATION_OPERATION_REVOKE, "cleanup Revoke");
        }
        valid = status == 0 &&
            revoke_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
            revoke_response_matches_created_key(revoke_result, id, &status);
        if (revoke_result) kmipkit_client_batch_item_response_release(revoke_result);
        if (revoke_response) kmipkit_client_batch_response_release(revoke_response);
        if (revoke_item) kmipkit_client_batch_item_release(revoke_item);
    }
    if (valid) {
        kmipkit_client_batch_item_t *destroy_item = NULL;
        kmipkit_client_batch_response_t *destroy_response = NULL;
        kmipkit_client_batch_item_response_t *destroy_result = NULL;
        kmipkit_client_batch_item_metadata_v2_t destroy_metadata = {0};
        status = kmipkit_client_batch_item_destroy(id, &destroy_item);
        if (status == 0) {
            status = execute_single_typed_item(
                client, &destroy_item, destroy_item_id, true,
                &destroy_response, &destroy_result, &destroy_metadata,
                NULL, KMIPKIT_ENUMERATION_OPERATION_DESTROY, "cleanup Destroy");
        }
        valid = status == 0 &&
            destroy_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
            destroy_response_matches_key(destroy_result, id, &status);
        if (destroy_result) kmipkit_client_batch_item_response_release(destroy_result);
        if (destroy_response) kmipkit_client_batch_response_release(destroy_response);
        if (destroy_item) kmipkit_client_batch_item_release(destroy_item);
    }
    if (out_status) *out_status = status;
    return valid;
}

static kmip_execution_outcome_t execute_created_key_action(kmip_live_client_t *client,
                                                           uint32_t operation,
                                                           bool aes256_cbc,
                                                           bool preactive_rejection) {
    /* Archive follows KMIP 2.0/2.1 §6.1.4; crypto fixtures follow §§6.1.11,
     * 6.1.17, and 6.1.31–6.1.33. Each fixture sends explicit-UID single ops
     * and cleans up its created object cleanly. */
    bool archive = operation == KMIPKIT_ENUMERATION_OPERATION_ARCHIVE;
    bool recover = operation == KMIPKIT_ENUMERATION_OPERATION_RECOVER;
    bool archived_lifecycle = archive || recover;
    bool fluent = strcmp(client->api_level, "fluent") == 0;
    bool preactive_encrypt_rejection = preactive_rejection &&
        operation == KMIPKIT_ENUMERATION_OPERATION_ENCRYPT;
    bool decrypt = operation == KMIPKIT_ENUMERATION_OPERATION_DECRYPT;
    bool mac_verify = operation == KMIPKIT_ENUMERATION_OPERATION_MAC_VERIFY;
    bool mac = operation == KMIPKIT_ENUMERATION_OPERATION_MAC || mac_verify;
    const char *operation_name = preactive_encrypt_rejection ? "pre-active Encrypt" :
        mac_verify ? "MAC Verify" :
        recover ? "Recover" :
        archive ? "Archive" : mac ? "MAC" : decrypt ? "Decrypt" : "Encrypt";
    const char *create_id = preactive_encrypt_rejection ? "preactive-encrypt-create" :
        mac_verify ? "mac-verify-create" : recover ? "recover-create" : archive ? "archive-create" :
        mac ? "mac-create" : decrypt ? "decrypt-create" : "encrypt-create";
    const char *activate_id = mac_verify ? "mac-verify-activate" :
        recover ? "recover-archive" : mac ? "mac-activate" :
        decrypt ? "decrypt-activate" : "encrypt-activate";
    const char *target_id_str = preactive_encrypt_rejection ? "preactive-encrypt-target" :
        mac_verify ? "mac-verify-target" : recover ? "recover-target" : archive ? "archive-target" :
        mac ? "mac-target" : decrypt ? "decrypt-target" : "encrypt-target";
    const char *revoke_id = preactive_encrypt_rejection ? "preactive-encrypt-revoke" :
        mac_verify ? "mac-verify-revoke" : archive ? "archive-revoke" :
        mac ? "mac-revoke" : decrypt ? "decrypt-revoke" : "encrypt-revoke";
    const char *destroy_id = preactive_encrypt_rejection ? "preactive-encrypt-destroy" :
        mac_verify ? "mac-verify-destroy" : recover ? "recover-destroy" : archive ? "archive-destroy" :
        mac ? "mac-destroy" : decrypt ? "decrypt-destroy" : "encrypt-destroy";
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *create_item = NULL, *prep_item = NULL, *mac_item = NULL, *target_item = NULL;
    kmipkit_client_batch_response_t *create_resp = NULL, *prep_resp = NULL, *mac_resp = NULL, *target_resp = NULL;
    kmipkit_client_batch_item_response_t *create_res = NULL, *prep_res = NULL, *mac_res = NULL, *target_res = NULL;
    kmipkit_ttlv_structure_t *attributes = NULL, *parameters = NULL;
    kmipkit_ttlv_value_t *value = NULL, *plaintext = NULL;
    kmipkit_unique_identifier_v1_t key_id = {.struct_size = (uint32_t)sizeof(key_id), .abi_version = 1};
    char *key_id_backing = NULL;
    bool needs_revoke = false;
    static const uint8_t mac_data_bytes[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    kmipkit_byte_span_v1_t mac_data = {mac_data_bytes, sizeof(mac_data_bytes)};
    uint32_t key_algorithm = mac ? KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_HMAC_SHA256 :
        KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES;
    uint32_t key_length = mac || aes256_cbc ? 256U : 128U;
    uint32_t usage_mask = archive ? KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT :
        mac_verify ? (KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_MAC_GENERATE |
                      KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_MAC_VERIFY) :
        mac ? KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_MAC_GENERATE :
        decrypt ? KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT :
        KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT;
    int32_t status = create_cryptographic_key_attributes(
        client, key_algorithm, key_length, &attributes) ? 0 : -1;
    if (status == 0) status = kmipkit_ttlv_value_integer((int32_t)usage_mask, &value);
    if (status == 0 && !append_ttlv_value(client, &attributes, UINT32_C(0x42002C), &value)) status = -1;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    kmipkit_client_batch_item_metadata_v2_t meta = {0};
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct %s Create request (status %d)", operation_name, status);
        goto cleanup;
    }
    status = execute_single_typed_item(
        client, &create_item, create_id, true, &create_resp, &create_res, &meta,
        &outcome, KMIPKIT_ENUMERATION_OPERATION_CREATE, "isolated Create");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        if (archived_lifecycle) {
            outcome = outcome_not_run("the server rejected the isolated Create setup");
            goto cleanup;
        }
        record_kmip_result(&outcome, &meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "isolated %s setup Create was rejected (status=%u reason=%u)",
                 operation_name, meta.result_status, meta.result_reason);
        goto cleanup;
    }
    {
        uint8_t identifier_present = 0;
        uint32_t object_type = 0;
        kmipkit_unique_identifier_v1_t raw_id = {.struct_size = (uint32_t)sizeof(raw_id), .abi_version = 1};
        status = kmipkit_client_batch_item_response_create(
            create_res, &identifier_present, &object_type, &raw_id);
        if (status != 0 || !identifier_present ||
            object_type != KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY ||
            !copy_text_unique_identifier(&raw_id, &key_id, &key_id_backing)) {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not return a valid Create identifier for %s", operation_name);
            goto cleanup;
        }
    }
    if (!archived_lifecycle && !preactive_encrypt_rejection) {
        status = kmipkit_client_batch_item_activate(&key_id, &prep_item);
        if (status == 0) status = execute_single_typed_item(
            client, &prep_item, activate_id, true, &prep_resp, &prep_res, &meta,
            &outcome, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, "isolated Activate");
        if (status != 0) goto cleanup;
        if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
            !activate_response_matches_created_key(prep_res, &key_id, &status)) {
            if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) record_kmip_result(&outcome, &meta);
            else outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "isolated %s Activate failed (status=%u reason=%u)",
                     operation_name, meta.result_status, meta.result_reason);
            goto cleanup;
        }
        needs_revoke = true;
    } else if (recover) {
        status = kmipkit_client_batch_item_archive(&key_id, &prep_item);
        if (status == 0) status = execute_single_typed_item(
            client, &prep_item, activate_id, true, &prep_resp, &prep_res, &meta,
            &outcome, KMIPKIT_ENUMERATION_OPERATION_ARCHIVE, "isolated Archive setup");
        if (status != 0) goto cleanup;
        if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
            !archive_response_matches_key(prep_res, &key_id, &status)) {
            if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)
                outcome = outcome_not_run("the server rejected Archive during Recover setup");
            else outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "isolated Recover Archive setup failed (status=%u reason=%u)",
                     meta.result_status, meta.result_reason);
            goto cleanup;
        }
    }
    if (status == 0) status = kmipkit_ttlv_structure_create(&parameters);
    if (status == 0 && !mac && !archived_lifecycle) status = kmipkit_ttlv_value_enumeration(
        aes256_cbc ? KMIPKIT_ENUMERATION_BLOCK_CIPHER_MODE_CBC :
                     KMIPKIT_ENUMERATION_BLOCK_CIPHER_MODE_ECB, &value);
    if (status == 0 && !mac && !archived_lifecycle && !append_ttlv_value(
            client, &parameters, UINT32_C(0x420011), &value)) status = -1;
    if (status == 0 && !mac && !archived_lifecycle) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_PADDING_METHOD_NONE, &value);
    if (status == 0 && !mac && !archived_lifecycle && !append_ttlv_value(
            client, &parameters, UINT32_C(0x42005F), &value)) status = -1;
    if (status == 0 && mac && !archived_lifecycle) status = kmipkit_ttlv_value_enumeration(6, &value);
    if (status == 0 && mac && !archived_lifecycle &&
        !append_ttlv_value(client, &parameters, UINT32_C(0x420038), &value)) status = -1;
    if (status == 0 && !mac && !archived_lifecycle) status = kmipkit_ttlv_value_enumeration(key_algorithm, &value);
    if (status == 0 && !mac && !archived_lifecycle &&
        !append_ttlv_value(client, &parameters, UINT32_C(0x420028), &value)) status = -1;
    const uint8_t *input = decrypt ?
        (aes256_cbc ? BATCH_CRYPTO_AES256_CBC_CIPHERTEXT : BATCH_CRYPTO_CIPHERTEXT) :
        BATCH_CRYPTO_PLAINTEXT;
    static const uint8_t cbc_iv_bytes[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    const kmipkit_byte_span_v1_t cbc_iv = {.data = cbc_iv_bytes, .length = sizeof(cbc_iv_bytes)};
    if (status == 0 && !archived_lifecycle) status = batch_crypto_secret_value(
        input, sizeof(BATCH_CRYPTO_PLAINTEXT), &plaintext);
    if (status == 0 && mac_verify) {
        status = kmipkit_client_batch_item_mac(
            &key_id, parameters, plaintext, NULL, 0, 0, &mac_item);
        if (status != 0) {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not construct MAC Verify setup MAC request (status %d)", status);
            goto cleanup;
        }
        status = execute_single_typed_item(
            client, &mac_item, "mac-verify-setup-mac", true, &mac_resp, &mac_res, &meta,
            &outcome, KMIPKIT_ENUMERATION_OPERATION_MAC, "MAC Verify setup MAC");
        if (status != 0) goto cleanup;
        if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
            record_kmip_result(&outcome, &meta);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "MAC Verify setup MAC was rejected (status=%u reason=%u)",
                     meta.result_status, meta.result_reason);
            goto cleanup;
        }
        uint8_t mac_id_present = 0, mac_bytes_present = 0, mac_corr_present = 0;
        kmipkit_unique_identifier_v1_t mac_res_id = {
            .struct_size = (uint32_t)sizeof(mac_res_id), .abi_version = 1
        };
        kmipkit_byte_span_v1_t mac_span = {0}, mac_corr = {0};
        status = kmipkit_client_batch_item_response_mac(
            mac_res, &mac_id_present, &mac_res_id, &mac_bytes_present, &mac_span,
            &mac_corr_present, &mac_corr);
        if (status != 0 || !mac_bytes_present || !mac_span.data || mac_span.length == 0) {
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "MAC Verify setup MAC returned no MAC bytes");
            goto cleanup;
        }
        mac_data = mac_span;
        if (fluent) {
            kmipkit_crypto_operation_builder_t *builder = NULL;
            const kmipkit_byte_span_v1_t data_span = {
                .data = input, .length = sizeof(BATCH_CRYPTO_PLAINTEXT)
            };
            status = kmipkit_mac_verify_builder_create(&builder);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_unique_identifier(
                builder, &key_id);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_cryptographic_parameters_structure(
                builder, parameters);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_data(builder, &data_span);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_mac_data(builder, &mac_data);
            if (status == 0) status = kmipkit_crypto_operation_builder_build_batch_item(builder, &target_item);
            if (builder) kmipkit_crypto_operation_builder_release(builder);
        } else {
            status = kmipkit_client_batch_item_mac_verify(
                &key_id, parameters, plaintext, &mac_data, NULL, 0, 0, &target_item);
        }
    }
    else if (status == 0 && mac) {
        if (fluent) {
            kmipkit_crypto_operation_builder_t *builder = NULL;
            const kmipkit_byte_span_v1_t data_span = {
                .data = input, .length = sizeof(BATCH_CRYPTO_PLAINTEXT)
            };
            status = kmipkit_mac_builder_create(&builder);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_unique_identifier(
                builder, &key_id);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_cryptographic_parameters_structure(
                builder, parameters);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_data(builder, &data_span);
            if (status == 0) status = kmipkit_crypto_operation_builder_build_batch_item(builder, &target_item);
            if (builder) kmipkit_crypto_operation_builder_release(builder);
        } else status = kmipkit_client_batch_item_mac(
            &key_id, parameters, plaintext, NULL, 0, 0, &target_item);
    }
    else if (status == 0 && decrypt) {
        if (fluent) {
            kmipkit_crypto_operation_builder_t *builder = NULL;
            const kmipkit_byte_span_v1_t data_span = {
                .data = input, .length = sizeof(BATCH_CRYPTO_PLAINTEXT)
            };
            status = kmipkit_decrypt_builder_create(&builder);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_unique_identifier(
                builder, &key_id);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_cryptographic_parameters_structure(
                builder, parameters);
            if (status == 0) status = kmipkit_crypto_operation_builder_set_data(builder, &data_span);
            if (status == 0 && aes256_cbc) status = kmipkit_crypto_operation_builder_set_iv_counter_nonce(
                builder, &cbc_iv);
            if (status == 0) status = kmipkit_crypto_operation_builder_build_batch_item(builder, &target_item);
            if (builder) kmipkit_crypto_operation_builder_release(builder);
        } else status = kmipkit_client_batch_item_decrypt(
            &key_id, parameters, plaintext, aes256_cbc ? &cbc_iv : NULL,
            NULL, NULL, 0, 0, NULL, &target_item);
    }
    else if (status == 0 && archive) {
        if (fluent) {
            kmipkit_fluent_archive_params_t params = {
                .has_unique_identifier = 1, .unique_identifier = key_id
            };
            status = kmipkit_fluent_item_archive(&params, &target_item);
        } else {
            status = kmipkit_client_batch_item_archive(&key_id, &target_item);
        }
    } else if (status == 0 && recover) {
        if (fluent) {
            kmipkit_fluent_recover_params_t params = {
                .has_unique_identifier = 1, .unique_identifier = key_id
            };
            status = kmipkit_fluent_item_recover(&params, &target_item);
        } else {
            status = kmipkit_client_batch_item_recover(&key_id, &target_item);
        }
    } else if (status == 0 && fluent) {
        kmipkit_crypto_operation_builder_t *builder = NULL;
        const kmipkit_byte_span_v1_t data_span = {
            .data = input, .length = sizeof(BATCH_CRYPTO_PLAINTEXT)
        };
        status = kmipkit_encrypt_builder_create(&builder);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_unique_identifier(
            builder, &key_id);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_cryptographic_parameters_structure(
            builder, parameters);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_data(builder, &data_span);
        if (status == 0 && aes256_cbc) status = kmipkit_crypto_operation_builder_set_iv_counter_nonce(
            builder, &cbc_iv);
        if (status == 0) status = kmipkit_crypto_operation_builder_build_batch_item(builder, &target_item);
        if (builder) kmipkit_crypto_operation_builder_release(builder);
    } else if (status == 0) status = kmipkit_client_batch_item_encrypt(
        &key_id, parameters, plaintext, aes256_cbc ? &cbc_iv : NULL,
        NULL, 0, 0, NULL, &target_item);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct target %s request (status %d)", operation_name, status);
        goto cleanup;
    }
    status = execute_single_typed_item(
        client, &target_item, target_id_str, true, &target_resp, &target_res, &meta,
        &outcome, operation, operation_name);
    if (status != 0) goto cleanup;
    bool expected_encrypt_failure = false;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        if (preactive_encrypt_rejection &&
            meta.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
            meta.has_result_reason != 0 &&
            meta.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_CRYPTOGRAPHIC_FAILURE) {
            record_kmip_result(&outcome, &meta);
            expected_encrypt_failure = true;
        } else {
            record_kmip_result(&outcome, &meta);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "controlled %s target was rejected (status=%u reason=%u)",
                     operation_name, meta.result_status, meta.result_reason);
            goto cleanup;
        }
    }
    bool valid = preactive_encrypt_rejection
        ? (expected_encrypt_failure && preactive_encrypt_response_has_no_output(target_res, &status))
        : recover ? recover_response_matches_key(target_res, &key_id, &status)
        : archive ? archive_response_matches_key(target_res, &key_id, &status)
        : created_key_crypto_response_matches(target_res, &key_id, operation, aes256_cbc, &status);
    outcome.success = valid;
    outcome.library_failed = status != 0;
    outcome.library_validated = status == 0;
    if (!preactive_encrypt_rejection || !expected_encrypt_failure) {
        outcome.has_result_status_code = status == 0;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    }
    if (valid && preactive_encrypt_rejection) {
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit preserved the expected OperationFailed/CryptographicFailure result and omitted Encrypt output");
    } else if (!valid) {
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit %s response did not match the created key or cryptographic data", operation_name);
    }
    /* Archive must be reversible before fixture teardown. This also keeps the
     * object available when the Archive response itself failed validation. */
    if (archive && meta.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        int32_t restore_status = 0;
        status = kmipkit_client_batch_item_recover(&key_id, &prep_item);
        if (status == 0) status = execute_single_typed_item(
            client, &prep_item, "archive-restore", true, &prep_resp, &prep_res, &meta,
            &outcome, KMIPKIT_ENUMERATION_OPERATION_RECOVER, "Archive fixture Recover");
        if (status != 0 || meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
            !recover_response_matches_key(prep_res, &key_id, &restore_status)) {
            if (outcome.success) outcome.success = false;
            outcome.library_failed = status != 0 || restore_status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not restore the archived fixture before cleanup");
        }
    }

cleanup:
    if (key_id_backing) {
        int32_t cleanup_status = 0;
        if (!cleanup_single_object_sequential(
                client, &key_id, needs_revoke, revoke_id, destroy_id, &cleanup_status)) {
            if (outcome.success) {
                outcome.success = false;
                outcome.library_failed = cleanup_status != 0;
                snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                         "KMIPKit did not complete %s fixture cleanup", operation_name);
            }
        }
        release_created_identifier_copy(&key_id, &key_id_backing);
    }
    if (target_res) kmipkit_client_batch_item_response_release(target_res);
    if (mac_res) kmipkit_client_batch_item_response_release(mac_res);
    if (prep_res) kmipkit_client_batch_item_response_release(prep_res);
    if (create_res) kmipkit_client_batch_item_response_release(create_res);
    if (target_resp) kmipkit_client_batch_response_release(target_resp);
    if (mac_resp) kmipkit_client_batch_response_release(mac_resp);
    if (prep_resp) kmipkit_client_batch_response_release(prep_resp);
    if (create_resp) kmipkit_client_batch_response_release(create_resp);
    if (target_item) kmipkit_client_batch_item_release(target_item);
    if (mac_item) kmipkit_client_batch_item_release(mac_item);
    if (prep_item) kmipkit_client_batch_item_release(prep_item);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (parameters) kmipkit_ttlv_structure_release(parameters);
    if (plaintext) kmipkit_ttlv_value_release(plaintext);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static bool created_key_signature_response_matches(
    kmipkit_client_batch_item_response_t *item,
    const kmipkit_unique_identifier_v1_t *identifier,
    uint32_t operation,
    uint64_t expected_signature_length,
    int32_t *out_status) {
    uint8_t present = 0, output_present = 0, correlation_present = 0;
    kmipkit_unique_identifier_v1_t result_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1
    };
    kmipkit_byte_span_v1_t output = {0}, correlation = {0};
    int32_t status = 0;
    if (operation == KMIPKIT_ENUMERATION_OPERATION_SIGN) {
        status = kmipkit_client_batch_item_response_sign(
            item, &present, &result_identifier, &output_present, &output,
            &correlation_present, &correlation);
        *out_status = status;
        bool signature_length_matches = expected_signature_length == 0U ?
            output.length > 0U : output.length == expected_signature_length;
        bool valid = status == 0 && present && same_text_identifier(identifier, &result_identifier) &&
            output_present && output.data && signature_length_matches && !correlation_present;
        if (valid) {
            valid = response_ttlv_matches_field_count(
                item, kmipkit_client_batch_item_response_sign_ttlv,
                COMPLETE_RESPONSE_ITEM_TTLV_FIELD_COUNT, out_status);
        }
        return valid;
    }

    uint8_t validity_present = 0, recovered_data_present = 0;
    uint32_t validity_indicator = 0;
    status = kmipkit_client_batch_item_response_signature_verify(
        item, &present, &result_identifier, &validity_present, &validity_indicator,
        &recovered_data_present, &output, &correlation_present, &correlation);
    *out_status = status;
    /* OASIS KMIP 2.0 §6.1.50/Table 451 and 2.1 §6.1.56/Table 492: the
     * all-zero signature fixture is invalid although the operation succeeds. */
    bool valid = status == 0 && present && same_text_identifier(identifier, &result_identifier) &&
        validity_present && validity_indicator == KMIPKIT_ENUMERATION_VALIDITY_INDICATOR_INVALID &&
        !recovered_data_present && !correlation_present;
    if (valid) {
        valid = response_ttlv_matches_field_count(
            item, kmipkit_client_batch_item_response_signature_verify_ttlv,
            COMPLETE_RESPONSE_ITEM_TTLV_FIELD_COUNT, out_status);
    }
    return valid;
}

static bool created_key_sign_failure_response_is_empty(
    kmipkit_client_batch_item_response_t *item,
    int32_t *out_status) {
    uint8_t response_present = 1, signature_present = 1, correlation_present = 1;
    kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1
    };
    kmipkit_byte_span_v1_t signature = {.data = (const uint8_t *)"unexpected", .length = 10};
    kmipkit_byte_span_v1_t correlation = {.data = (const uint8_t *)"unexpected", .length = 10};
    kmipkit_ttlv_structure_t *response_ttlv = NULL;
    int32_t status = kmipkit_client_batch_item_response_sign(
        item, &response_present, &identifier, &signature_present, &signature,
        &correlation_present, &correlation);
    if (status == 0) status = kmipkit_client_batch_item_response_sign_ttlv(
        item, &response_present, &response_ttlv);
    bool valid = status == 0 && !response_present && !signature_present && !signature.data &&
        signature.length == 0 && !correlation_present && !correlation.data &&
        correlation.length == 0 && !response_ttlv && identifier.kind == 0;
    if (status == 0 && !valid) status = KMIPKIT_ERROR_INVALID_INPUT;
    *out_status = status;
    if (response_ttlv) kmipkit_ttlv_structure_release(response_ttlv);
    return valid;
}

static kmip_execution_outcome_t execute_create_key_pair(kmip_live_client_t *client, bool fluent) {
    /* OASIS KMIP 2.0/2.1 §6.1.9 returns identifiers for both created objects. */
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_response_t *create_resp = NULL;
    kmipkit_client_batch_item_response_t *create_res = NULL;
    kmipkit_ttlv_structure_t *common_attributes = NULL;
    kmipkit_ttlv_structure_t *private_attributes = NULL;
    kmipkit_ttlv_structure_t *public_attributes = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_unique_identifier_v1_t priv_id = {.struct_size = (uint32_t)sizeof(priv_id), .abi_version = 1};
    kmipkit_unique_identifier_v1_t pub_id = {.struct_size = (uint32_t)sizeof(pub_id), .abi_version = 1};
    char *priv_backing = NULL, *pub_backing = NULL;
    int32_t status = 0;
    if (fluent) {
        kmipkit_create_key_pair_builder_t *builder = NULL;
        status = kmipkit_create_key_pair_builder_create(&builder);
        if (status == 0) status = kmipkit_create_key_pair_builder_set_algorithm(
            builder, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_RSA);
        if (status == 0) status = kmipkit_create_key_pair_builder_set_length(builder, 2048);
        if (status == 0) status = kmipkit_create_key_pair_builder_set_private_usage_mask(
            builder, (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_SIGN);
        if (status == 0) status = kmipkit_create_key_pair_builder_set_public_usage_mask(
            builder, (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_VERIFY);
        if (status == 0) status = kmipkit_create_key_pair_builder_build_batch_item(builder, &create_item);
        if (builder) kmipkit_create_key_pair_builder_release(builder);
    } else {
        status = kmipkit_ttlv_structure_create(&common_attributes);
        if (status == 0) status = kmipkit_ttlv_value_enumeration(
            KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_RSA, &value);
        if (status == 0 && !append_ttlv_value(
                client, &common_attributes, UINT32_C(0x420028), &value))
            status = KMIPKIT_ERROR_INVALID_INPUT;
        if (status == 0) status = kmipkit_ttlv_value_integer(2048, &value);
        if (status == 0 && !append_ttlv_value(
                client, &common_attributes, UINT32_C(0x42002A), &value))
            status = KMIPKIT_ERROR_INVALID_INPUT;
        if (status == 0) status = kmipkit_ttlv_structure_create(&private_attributes);
        if (status == 0) status = kmipkit_ttlv_value_integer(
            (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_SIGN, &value);
        if (status == 0 && !append_ttlv_value(
                client, &private_attributes, UINT32_C(0x42002C), &value))
            status = KMIPKIT_ERROR_INVALID_INPUT;
        if (status == 0) status = kmipkit_ttlv_structure_create(&public_attributes);
        if (status == 0) status = kmipkit_ttlv_value_integer(
            (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, &value);
        if (status == 0 && !append_ttlv_value(
                client, &public_attributes, UINT32_C(0x42002C), &value))
            status = KMIPKIT_ERROR_INVALID_INPUT;
        if (status == 0) status = kmipkit_client_batch_item_create_key_pair(
            common_attributes, private_attributes, public_attributes, NULL, NULL, NULL, &create_item);
    }
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct the isolated Create Key Pair request (status %d)", status);
        goto cleanup;
    }
    kmipkit_client_batch_item_metadata_v2_t meta = {0};
    status = execute_single_typed_item(
        client, &create_item, "create-pair", true, &create_resp, &create_res, &meta,
        &outcome, KMIPKIT_ENUMERATION_OPERATION_CREATE_KEY_PAIR, "isolated Create Key Pair");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "controlled Create Key Pair was rejected (status=%u reason=%u)",
                 meta.result_status, meta.result_reason);
        goto cleanup;
    }
    uint8_t pair_present = 0;
    kmipkit_unique_identifier_v1_t raw_priv = {.struct_size = (uint32_t)sizeof(raw_priv), .abi_version = 1};
    kmipkit_unique_identifier_v1_t raw_pub = {.struct_size = (uint32_t)sizeof(raw_pub), .abi_version = 1};
    status = kmipkit_client_batch_item_response_create_key_pair(
        create_res, &pair_present, &raw_priv, &raw_pub);
    bool valid = status == 0 && pair_present &&
        copy_text_unique_identifier(&raw_priv, &priv_id, &priv_backing) &&
        copy_text_unique_identifier(&raw_pub, &pub_id, &pub_backing) &&
        !same_text_identifier(&priv_id, &pub_id);
    if (!valid) {
        outcome.library_failed = status != 0;
        outcome.library_validated = status == 0;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Create Key Pair response did not return distinct identifiers");
        goto cleanup;
    }
    outcome.success = true;
    outcome.library_validated = true;
    outcome.has_result_status_code = true;
    outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;

cleanup:
    {
        int32_t priv_status = 0, pub_status = 0;
        bool priv_ok = cleanup_single_object_sequential(
            client, &priv_id, false, NULL, "destroy-private", &priv_status);
        bool pub_ok = cleanup_single_object_sequential(
            client, &pub_id, false, NULL, "destroy-public", &pub_status);
        if (outcome.success && (!priv_ok || !pub_ok)) {
            outcome.success = false;
            outcome.library_failed = (priv_status != 0 || pub_status != 0);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Create Key Pair cleanup failed");
        }
    }
    release_created_identifier_copy(&priv_id, &priv_backing);
    release_created_identifier_copy(&pub_id, &pub_backing);
    if (create_res) kmipkit_client_batch_item_response_release(create_res);
    if (create_resp) kmipkit_client_batch_response_release(create_resp);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (common_attributes) kmipkit_ttlv_structure_release(common_attributes);
    if (private_attributes) kmipkit_ttlv_structure_release(private_attributes);
    if (public_attributes) kmipkit_ttlv_structure_release(public_attributes);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static void record_kmip_result(kmip_execution_outcome_t *outcome,
                               const kmipkit_client_batch_item_metadata_v2_t *metadata);

static kmip_execution_outcome_t execute_create_split_key(kmip_live_client_t *client) {
    /* OASIS KMIP 2.0/2.1 §6.1.10 returns one identifier for each split part. */
    static const uint32_t operations[] = {
        KMIPKIT_ENUMERATION_OPERATION_CREATE_SPLIT_KEY,
        KMIPKIT_ENUMERATION_OPERATION_DESTROY,
        KMIPKIT_ENUMERATION_OPERATION_DESTROY
    };
    static const char *const item_ids[] = {
        "split-create", "split-destroy-part-1", "split-destroy-part-2"
    };
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_t *batches[3] = {NULL};
    kmipkit_client_batch_response_t *batch_responses[3] = {NULL};
    kmipkit_client_batch_item_t *items[3] = {NULL};
    kmipkit_client_batch_item_response_t *responses[3] = {NULL};
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_authentication_t *authentication = NULL;
    kmipkit_unique_identifier_v1_t identifiers[2] = {
        {.struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1},
        {.struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1}
    };
    int32_t status = create_cryptographic_key_attributes(
        client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, 128, &attributes) ?
        0 : KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT, &value);
    if (status == 0 && !append_ttlv_value(
            client, &attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && strcmp(client->api_level, "fluent") == 0) {
        kmipkit_fluent_create_split_key_params_t params =
            KMIPKIT_FLUENT_CREATE_SPLIT_KEY_PARAMS_INIT;
        params.object_type = KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY;
        params.split_key_parts = 2;
        params.split_key_threshold = 2;
        params.split_key_method = KMIPKIT_ENUMERATION_SPLIT_KEY_METHOD_XOR;
        params.attributes = attributes;
        params.limits = client->limits;
        status = kmipkit_fluent_item_create_split_key(&params, &items[0]);
    } else if (status == 0) {
        status = kmipkit_client_batch_item_create_split_key(
            KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, NULL, 2, 2,
            KMIPKIT_ENUMERATION_SPLIT_KEY_METHOD_XOR, 0, NULL, 0,
            attributes, NULL, &items[0]);
    }
    char diagnostic[256] = {0};
    if (status == 0) status = set_batch_item_id(&items[0], item_ids[0]);
    if (status == 0 && !request_item_is_valid(items[0], diagnostic, sizeof(diagnostic)))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_create(&batches[0]);
    if (status == 0) status = kmipkit_client_batch_add_item(batches[0], &items[0]);
    if (status == 0 && client->username_env[0] != '\0') {
        if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
        else {
            status = kmipkit_client_batch_set_authentication(batches[0], authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
            else authentication = NULL;
        }
    }
    if (status == 0) status = kmipkit_client_execute(
        client->client, &batches[0], client->limits, &batch_responses[0]);
    if (status == 0) {
        uint64_t response_count = 0;
        status = kmipkit_client_batch_response_item_count(batch_responses[0], &response_count);
        if (status == 0 && response_count != 1) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_response_item_at(
        batch_responses[0], 0, &responses[0]);
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t), .abi_version = 2
    };
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
        responses[0], &metadata);
    if (status == 0 && (metadata.operation != operations[0] ||
            metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
        record_kmip_result(&outcome, &metadata);
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    uint8_t identifiers_present = 0;
    uint64_t identifier_count = 0;
    if (status == 0) status = kmipkit_client_batch_item_response_create_split_key_count(
        responses[0], &identifiers_present, &identifier_count);
    if (status == 0 && (!identifiers_present || identifier_count != 2))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    for (uint64_t index = 0; status == 0 && index < identifier_count; ++index)
        status = kmipkit_client_batch_item_response_create_split_key_unique_identifier_at(
            responses[0], index, &identifiers[index]);
    if (status == 0 && (identifiers[0].kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
            identifiers[1].kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
            !identifiers[0].text_data || !identifiers[0].text_length ||
            !identifiers[1].text_data || !identifiers[1].text_length ||
            same_text_identifier(&identifiers[0], &identifiers[1])))
        status = KMIPKIT_ERROR_INVALID_INPUT;

    for (size_t index = 1; status == 0 && index < 3; ++index) {
        status = kmipkit_client_batch_item_destroy(&identifiers[index - 1], &items[index]);
        if (status == 0) status = set_batch_item_id(&items[index], item_ids[index]);
        if (status == 0 && !request_item_is_valid(items[index], diagnostic, sizeof(diagnostic)))
            status = KMIPKIT_ERROR_INVALID_INPUT;
        if (status == 0) status = kmipkit_client_batch_create(&batches[index]);
        if (status == 0) status = kmipkit_client_batch_add_item(batches[index], &items[index]);
        if (status == 0 && client->username_env[0] != '\0') {
            if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
            else {
                status = kmipkit_client_batch_set_authentication(batches[index], authentication);
                if (status != 0) kmipkit_authentication_release(authentication);
                else authentication = NULL;
            }
        }
        if (status == 0) status = kmipkit_client_execute(
            client->client, &batches[index], client->limits, &batch_responses[index]);
        if (status == 0) {
            uint64_t response_count = 0;
            status = kmipkit_client_batch_response_item_count(
                batch_responses[index], &response_count);
            if (status == 0 && response_count != 1) status = KMIPKIT_ERROR_INVALID_INPUT;
        }
        if (status == 0) status = kmipkit_client_batch_response_item_at(
            batch_responses[index], 0, &responses[index]);
        metadata = (kmipkit_client_batch_item_metadata_v2_t){
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t), .abi_version = 2
        };
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            responses[index], &metadata);
        if (status == 0 && (metadata.operation != operations[index] ||
                metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
            record_kmip_result(&outcome, &metadata);
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
        if (status == 0 && !destroy_response_matches_key(
                responses[index], &identifiers[index - 1], &status))
            status = status == 0 ? KMIPKIT_ERROR_INVALID_INPUT : status;
    }
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    } else {
        outcome.library_failed = true;
        if (!outcome.result_reason[0])
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Create Split Key did not return and destroy both distinct part identifiers (status %d)",
                     status);
    }

    if (authentication) kmipkit_authentication_release(authentication);
    for (size_t index = 0; index < 3; ++index)
        if (responses[index]) kmipkit_client_batch_item_response_release(responses[index]);
    for (size_t index = 0; index < 3; ++index)
        if (items[index]) kmipkit_client_batch_item_release(items[index]);
    for (size_t index = 0; index < 3; ++index)
        if (batch_responses[index]) kmipkit_client_batch_response_release(batch_responses[index]);
    for (size_t index = 0; index < 3; ++index)
        if (batches[index]) kmipkit_client_batch_release(batches[index]);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static kmip_execution_outcome_t execute_import_opaque_object(kmip_live_client_t *client, bool fluent) {
    /* OASIS KMIP 2.0 §6.1.24 and KMIP 2.1 §6.1.25 define Import's required
     * Object Type, Attributes, and Any Object. The fixture imports a nonsecret
     * Opaque Object, verifies the typed/full response, then destroys it. */
    static const uint8_t identifier_bytes[] = "fixture-imported-secret-data";
    static const char *const item_ids[] = {"import-object", "import-destroy"};
    static const uint32_t operations[] = {
        KMIPKIT_ENUMERATION_OPERATION_IMPORT,
        KMIPKIT_ENUMERATION_OPERATION_DESTROY
    };
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *batch_response = NULL;
    kmipkit_client_batch_item_t *items[2] = {NULL, NULL};
    kmipkit_client_batch_item_response_t *responses[2] = {NULL, NULL};
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_ttlv_structure_t *any_object = NULL;
    kmipkit_ttlv_structure_t *opaque_object = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_authentication_t *authentication = NULL;
    const kmipkit_unique_identifier_v1_t identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = identifier_bytes,
        .text_length = sizeof(identifier_bytes) - 1
    };
    int32_t status = kmipkit_ttlv_structure_create(&attributes);
    if (status == 0) status = kmipkit_ttlv_structure_create(&opaque_object);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(UINT32_C(0x80000001), &value);
    if (status == 0 && !append_ttlv_value(client, &opaque_object, UINT32_C(0x420059), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    static const uint8_t opaque_data[] = "controlled-import-object";
    if (status == 0) status = kmipkit_ttlv_value_byte_string(
        client->limits, opaque_data, sizeof(opaque_data) - 1, &value);
    if (status == 0 && !append_ttlv_value(client, &opaque_object, UINT32_C(0x42005A), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && !structure_into_value(client, &opaque_object, &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&any_object);
    if (status == 0 && !append_ttlv_value(client, &any_object, UINT32_C(0x42005B), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && fluent) {
        kmipkit_fluent_import_object_params_t params = KMIPKIT_FLUENT_IMPORT_OBJECT_PARAMS_INIT;
        params.unique_identifier = identifier;
        params.object_type = KMIPKIT_ENUMERATION_OBJECT_TYPE_OPAQUE_OBJECT;
        params.attributes = attributes;
        params.any_object = any_object;
        status = kmipkit_fluent_item_import_object(&params, &items[0]);
    } else if (status == 0) {
        status = kmipkit_client_batch_item_import(
            &identifier, KMIPKIT_ENUMERATION_OBJECT_TYPE_OPAQUE_OBJECT, 0, 0, 0, 0,
            attributes, any_object, &items[0]);
    }
    if (status == 0) status = kmipkit_client_batch_item_destroy(&identifier, &items[1]);
    char diagnostic[256] = {0};
    for (size_t index = 0; status == 0 && index < 2; ++index) {
        status = set_batch_item_id(&items[index], item_ids[index]);
        if (status == 0 && !request_item_is_valid(items[index], diagnostic, sizeof(diagnostic)))
            status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_create(&batch);
    if (status == 0) status = kmipkit_client_batch_set_order_option(batch, 1);
    if (status == 0) status = kmipkit_client_batch_add_error_continuation_value(
        batch, KMIPKIT_ENUMERATION_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE);
    for (size_t index = 0; status == 0 && index < 2; ++index)
        status = kmipkit_client_batch_add_item(batch, &items[index]);
    if (status == 0 && client->username_env[0] != '\0') {
        if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
        else {
            status = kmipkit_client_batch_set_authentication(batch, authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
            else authentication = NULL;
        }
    }
    if (status == 0) status = kmipkit_client_execute(
        client->client, &batch, client->limits, &batch_response);
    uint64_t response_count = 0;
    if (status == 0) status = kmipkit_client_batch_response_item_count(batch_response, &response_count);
    if (status == 0 && response_count != 2) status = KMIPKIT_ERROR_INVALID_INPUT;
    for (size_t index = 0; status == 0 && index < 2; ++index) {
        status = kmipkit_client_batch_response_item_at(batch_response, index, &responses[index]);
        kmipkit_client_batch_item_metadata_v2_t metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t), .abi_version = 2
        };
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            responses[index], &metadata);
        if (status == 0 && (metadata.operation != operations[index] ||
                metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
            record_kmip_result(&outcome, &metadata);
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
    }
    uint8_t identifier_present = 0;
    kmipkit_unique_identifier_v1_t imported_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1
    };
    if (status == 0) status = kmipkit_client_batch_item_response_import(
        responses[0], &identifier_present, &imported_identifier);
    if (status == 0 && (!identifier_present || !same_text_identifier(&identifier, &imported_identifier)))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && !response_ttlv_matches_identifier(
            responses[0], kmipkit_client_batch_item_response_import_ttlv, &identifier, &status))
        status = status == 0 ? KMIPKIT_ERROR_INVALID_INPUT : status;
    if (status == 0 && !destroy_response_matches_key(responses[1], &identifier, &status))
        status = status == 0 ? KMIPKIT_ERROR_INVALID_INPUT : status;
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    } else {
        outcome.library_failed = true;
        if (!outcome.result_reason[0])
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Import response or isolated cleanup did not match the requested object (status %d)",
                     status);
    }
    if (authentication) kmipkit_authentication_release(authentication);
    for (size_t index = 0; index < 2; ++index) {
        if (responses[index]) kmipkit_client_batch_item_response_release(responses[index]);
        if (items[index]) kmipkit_client_batch_item_release(items[index]);
    }
    if (batch_response) kmipkit_client_batch_response_release(batch_response);
    if (batch) kmipkit_client_batch_release(batch);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (any_object) kmipkit_ttlv_structure_release(any_object);
    if (opaque_object) kmipkit_ttlv_structure_release(opaque_object);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static kmip_execution_outcome_t execute_join_split_key(kmip_live_client_t *client, bool fluent) {
    /* OASIS KMIP 2.0 §6.1.26 and 2.1 §6.1.27 join the two returned parts. */
    static const uint32_t operations[] = {
        KMIPKIT_ENUMERATION_OPERATION_CREATE_SPLIT_KEY,
        KMIPKIT_ENUMERATION_OPERATION_JOIN_SPLIT_KEY,
        KMIPKIT_ENUMERATION_OPERATION_DESTROY,
        KMIPKIT_ENUMERATION_OPERATION_DESTROY,
        KMIPKIT_ENUMERATION_OPERATION_DESTROY
    };
    static const char *const item_ids[] = {
        "join-split-create", "join-split-target", "join-split-destroy-joined",
        "join-split-destroy-part-1", "join-split-destroy-part-2"
    };
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_t *create_batch = NULL;
    kmipkit_client_batch_response_t *create_response = NULL;
    kmipkit_client_batch_item_t *create_item = NULL;
    kmipkit_client_batch_item_response_t *create_result = NULL;
    kmipkit_client_batch_t *join_batch = NULL;
    kmipkit_client_batch_response_t *join_response = NULL;
    kmipkit_client_batch_item_t *items[4] = {NULL};
    kmipkit_client_batch_item_response_t *responses[4] = {NULL};
    kmipkit_split_key_reference_t *references[2] = {NULL};
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_ttlv_structure_t *response_ttlv = NULL;
    kmipkit_ttlv_structure_view_t *response_ttlv_view = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_authentication_t *authentication = NULL;
    kmipkit_unique_identifier_v1_t split_identifiers[2] = {
        {.struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1},
        {.struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1}
    };
    kmipkit_unique_identifier_v1_t joined_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1
    };
    uint8_t response_ttlv_present = 0;
    uint64_t response_ttlv_item_count = 0;
    int32_t status = create_cryptographic_key_attributes(
        client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, 128, &attributes) ?
        0 : KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT, &value);
    if (status == 0 && !append_ttlv_value(
            client, &attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_create_split_key(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, NULL, 2, 2,
        KMIPKIT_ENUMERATION_SPLIT_KEY_METHOD_XOR, 0, NULL, 0,
        attributes, NULL, &create_item);
    char diagnostic[256] = {0};
    if (status == 0) status = set_batch_item_id(&create_item, item_ids[0]);
    if (status == 0 && !request_item_is_valid(create_item, diagnostic, sizeof(diagnostic)))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_create(&create_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(create_batch, &create_item);
    if (status == 0 && client->username_env[0] != '\0') {
        if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
        else {
            status = kmipkit_client_batch_set_authentication(create_batch, authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
            else authentication = NULL;
        }
    }
    if (status == 0) status = kmipkit_client_execute(
        client->client, &create_batch, client->limits, &create_response);
    if (status == 0) {
        uint64_t response_count = 0;
        status = kmipkit_client_batch_response_item_count(create_response, &response_count);
        if (status == 0 && response_count != 1) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_response_item_at(
        create_response, 0, &create_result);
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t), .abi_version = 2
    };
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(create_result, &metadata);
    if (status == 0 && (metadata.operation != operations[0] ||
            metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
        record_kmip_result(&outcome, &metadata);
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    uint8_t split_ids_present = 0;
    uint64_t split_id_count = 0;
    if (status == 0) status = kmipkit_client_batch_item_response_create_split_key_count(
        create_result, &split_ids_present, &split_id_count);
    if (status == 0 && (!split_ids_present || split_id_count != 2))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    for (uint64_t index = 0; status == 0 && index < split_id_count; ++index)
        status = kmipkit_client_batch_item_response_create_split_key_unique_identifier_at(
            create_result, index, &split_identifiers[index]);
    if (status == 0 && (split_identifiers[0].kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
            split_identifiers[1].kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
            !split_identifiers[0].text_data || !split_identifiers[0].text_length ||
            !split_identifiers[1].text_data || !split_identifiers[1].text_length ||
            same_text_identifier(&split_identifiers[0], &split_identifiers[1])))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    kmipkit_unique_identifier_v1_t split_id_copies[2] = {
        {.struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1},
        {.struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t), .abi_version = 1}
    };
    char *split_backings[2] = {NULL, NULL};
    char *joined_backing = NULL;
    if (status == 0) {
        for (size_t index = 0; index < 2; ++index) {
            if (!copy_text_unique_identifier(&split_identifiers[index], &split_id_copies[index],
                                             &split_backings[index])) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
                break;
            }
        }
    }
    for (size_t index = 0; status == 0 && index < 2; ++index)
        status = kmipkit_split_key_reference_create(
            &split_id_copies[index], 2, &references[index]);
    if (fluent) {
        kmipkit_fluent_join_split_key_params_t params = KMIPKIT_FLUENT_JOIN_SPLIT_KEY_PARAMS_INIT;
        params.object_type = KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY;
        params.references = references;
        params.reference_count = 2;
        if (status == 0) status = kmipkit_fluent_item_join_split_key(&params, &items[0]);
    } else if (status == 0) status = kmipkit_client_batch_item_join_split_key(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, references, 2,
        0, 0, NULL, NULL, &items[0]);
    if (status == 0) status = set_batch_item_id(&items[0], item_ids[1]);
    if (status == 0 && !request_item_is_valid(items[0], diagnostic, sizeof(diagnostic)))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_create(&join_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(join_batch, &items[0]);
    if (status == 0 && client->username_env[0] != '\0') {
        if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
        else {
            status = kmipkit_client_batch_set_authentication(join_batch, authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
            else authentication = NULL;
        }
    }
    if (status == 0) status = kmipkit_client_execute(
        client->client, &join_batch, client->limits, &join_response);
    if (status == 0) {
        uint64_t response_count = 0;
        status = kmipkit_client_batch_response_item_count(join_response, &response_count);
        if (status == 0 && response_count != 1U) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0) status = kmipkit_client_batch_response_item_at(join_response, 0, &responses[0]);
    if (status == 0) {
        metadata = (kmipkit_client_batch_item_metadata_v2_t){
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t), .abi_version = 2
        };
        status = kmipkit_client_batch_item_response_metadata_v2(responses[0], &metadata);
        if (status == 0 && (metadata.operation != operations[1] ||
                metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)) {
            record_kmip_result(&outcome, &metadata);
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
    }
    uint8_t joined_present = 0;
    kmipkit_unique_identifier_v1_t joined_copy = {.struct_size = (uint32_t)sizeof(joined_copy), .abi_version = 1};
    if (status == 0) status = kmipkit_client_batch_item_response_join_split_key(
        responses[0], &joined_present, &joined_identifier);
    if (status == 0 && (!joined_present ||
            !copy_text_unique_identifier(&joined_identifier, &joined_copy, &joined_backing) ||
            same_text_identifier(&joined_copy, &split_id_copies[0]) ||
            same_text_identifier(&joined_copy, &split_id_copies[1])))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_response_join_split_key_ttlv(
        responses[0], &response_ttlv_present, &response_ttlv);
    if (status == 0 && (!response_ttlv_present || !response_ttlv))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view(response_ttlv, &response_ttlv_view);
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(
        response_ttlv_view, &response_ttlv_item_count);
    if (status == 0 && response_ttlv_item_count == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    {
        int32_t clean_j = 0, clean_0 = 0, clean_1 = 0;
        bool j_ok = cleanup_single_object_sequential(
            client, &joined_copy, false, NULL, item_ids[2], &clean_j);
        bool s0_ok = cleanup_single_object_sequential(
            client, &split_id_copies[0], false, NULL, item_ids[3], &clean_0);
        bool s1_ok = cleanup_single_object_sequential(
            client, &split_id_copies[1], false, NULL, item_ids[4], &clean_1);
        if (status == 0 && (!j_ok || !s0_ok || !s1_ok)) {
            status = (clean_j ? clean_j : clean_0 ? clean_0 : clean_1 ? clean_1 : KMIPKIT_ERROR_INVALID_INPUT);
        }
    }
    release_created_identifier_copy(&joined_copy, &joined_backing);
    release_created_identifier_copy(&split_id_copies[0], &split_backings[0]);
    release_created_identifier_copy(&split_id_copies[1], &split_backings[1]);
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    } else {
        outcome.library_failed = true;
        if (!outcome.result_reason[0])
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Join Split Key did not join and clean the returned identifiers (status %d)",
                     status);
    }

    if (authentication) kmipkit_authentication_release(authentication);
    for (size_t index = 0; index < 4; ++index)
        if (responses[index]) kmipkit_client_batch_item_response_release(responses[index]);
    if (create_result) kmipkit_client_batch_item_response_release(create_result);
    for (size_t index = 0; index < 4; ++index)
        if (items[index]) kmipkit_client_batch_item_release(items[index]);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (join_response) kmipkit_client_batch_response_release(join_response);
    if (join_batch) kmipkit_client_batch_release(join_batch);
    if (create_response) kmipkit_client_batch_response_release(create_response);
    if (create_batch) kmipkit_client_batch_release(create_batch);
    for (size_t index = 0; index < 2; ++index)
        if (references[index]) kmipkit_split_key_reference_release(references[index]);
    if (response_ttlv_view) kmipkit_ttlv_structure_view_release(response_ttlv_view);
    if (response_ttlv) kmipkit_ttlv_structure_release(response_ttlv);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static kmip_execution_outcome_t execute_rekey(kmip_live_client_t *client, bool fluent) {
    /* OASIS KMIP 2.0 §6.1.42 and 2.1 §6.1.46 return a replacement identifier. */
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *create_item = NULL, *rekey_item = NULL;
    kmipkit_client_batch_response_t *create_response = NULL, *rekey_response = NULL;
    kmipkit_client_batch_item_response_t *create_result = NULL, *rekey_result = NULL;
    kmipkit_ttlv_structure_t *attributes = NULL, *response_ttlv = NULL;
    kmipkit_ttlv_structure_view_t *response_ttlv_view = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_unique_identifier_v1_t orig_id = {.struct_size = (uint32_t)sizeof(orig_id), .abi_version = 1};
    kmipkit_unique_identifier_v1_t repl_id = {.struct_size = (uint32_t)sizeof(repl_id), .abi_version = 1};
    char *orig_backing = NULL, *repl_backing = NULL;
    uint8_t identifier_present = 0, response_ttlv_present = 0, replacement_present = 0;
    uint32_t object_type = 0;
    uint64_t response_ttlv_item_count = 0;
    int32_t status = create_cryptographic_key_attributes(
        client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, 128, &attributes) ?
        0 : KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT, &value);
    if (status == 0 && !append_ttlv_value(client, &attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Re-key could not construct setup Create (status %d)", status);
        goto cleanup;
    }
    kmipkit_client_batch_item_metadata_v2_t meta = {0};
    status = execute_single_typed_item(
        client, &create_item, "rekey-create", true, &create_response, &create_result,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_CREATE, "Re-key setup Create");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        goto cleanup;
    }
    kmipkit_unique_identifier_v1_t raw_orig = {.struct_size = (uint32_t)sizeof(raw_orig), .abi_version = 1};
    status = kmipkit_client_batch_item_response_create(
        create_result, &identifier_present, &object_type, &raw_orig);
    if (status != 0 || !identifier_present ||
        object_type != KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY ||
        !copy_text_unique_identifier(&raw_orig, &orig_id, &orig_backing)) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Re-key Create did not return a valid identifier");
        goto cleanup;
    }
    if (fluent) {
        kmipkit_fluent_rekey_params_t params = KMIPKIT_FLUENT_REKEY_PARAMS_INIT;
        params.has_unique_identifier = 1;
        params.unique_identifier = orig_id;
        status = kmipkit_fluent_item_rekey(&params, &rekey_item);
    } else {
        status = kmipkit_client_batch_item_rekey(&orig_id, 0, 0, NULL, NULL, &rekey_item);
    }
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Re-key could not construct target request (status %d)", status);
        goto cleanup;
    }
    status = execute_single_typed_item(
        client, &rekey_item, "rekey-target", true, &rekey_response, &rekey_result,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_RE_KEY, "Re-key");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Re-key was rejected (status=%u reason=%u)", meta.result_status, meta.result_reason);
        goto cleanup;
    }
    kmipkit_unique_identifier_v1_t raw_repl = {.struct_size = (uint32_t)sizeof(raw_repl), .abi_version = 1};
    status = kmipkit_client_batch_item_response_rekey(rekey_result, &replacement_present, &raw_repl);
    bool copied_repl = status == 0 && replacement_present &&
        copy_text_unique_identifier(&raw_repl, &repl_id, &repl_backing);
    if (!copied_repl || same_text_identifier(&repl_id, &orig_id)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_response_rekey_ttlv(
        rekey_result, &response_ttlv_present, &response_ttlv);
    if (status == 0 && (!response_ttlv_present || !response_ttlv)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view(response_ttlv, &response_ttlv_view);
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(
        response_ttlv_view, &response_ttlv_item_count);
    if (status == 0 && response_ttlv_item_count == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    } else {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Re-key did not return a valid replacement identifier (status %d)", status);
    }

cleanup:
    {
        int32_t repl_status = 0, orig_status = 0;
        bool repl_ok = cleanup_single_object_sequential(
            client, &repl_id, false, NULL, "rekey-destroy-replacement", &repl_status);
        bool orig_ok = cleanup_single_object_sequential(
            client, &orig_id, false, NULL, "rekey-destroy-original", &orig_status);
        if (outcome.success && (!repl_ok || !orig_ok)) {
            outcome.success = false;
            outcome.library_failed = (repl_status != 0 || orig_status != 0);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Re-key did not complete cleanup of both keys");
        }
    }
    release_created_identifier_copy(&repl_id, &repl_backing);
    release_created_identifier_copy(&orig_id, &orig_backing);
    if (rekey_result) kmipkit_client_batch_item_response_release(rekey_result);
    if (create_result) kmipkit_client_batch_item_response_release(create_result);
    if (rekey_item) kmipkit_client_batch_item_release(rekey_item);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (rekey_response) kmipkit_client_batch_response_release(rekey_response);
    if (create_response) kmipkit_client_batch_response_release(create_response);
    if (response_ttlv_view) kmipkit_ttlv_structure_view_release(response_ttlv_view);
    if (response_ttlv) kmipkit_ttlv_structure_release(response_ttlv);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static kmip_execution_outcome_t execute_derive_key(kmip_live_client_t *client, bool fluent) {
    /* OASIS KMIP 2.0/2.1 §6.1.14 and §7.12: derive from an explicitly permitted AES key. */
    static const uint8_t derivation_data[] = "synthetic-derivation-data";
    static const uint8_t derivation_salt[] = "synthetic-derivation-salt";
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *create_item = NULL, *activate_item = NULL, *derive_item = NULL;
    kmipkit_client_batch_response_t *create_resp = NULL, *activate_resp = NULL, *derive_resp = NULL;
    kmipkit_client_batch_item_response_t *create_res = NULL, *activate_res = NULL, *derive_res = NULL;
    kmipkit_ttlv_structure_t *source_attributes = NULL, *output_attributes = NULL;
    kmipkit_ttlv_structure_t *derivation_parameters = NULL, *cryptographic_parameters = NULL;
    kmipkit_ttlv_structure_t *response_ttlv = NULL;
    kmipkit_ttlv_structure_view_t *response_ttlv_view = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_unique_identifier_v1_t source_id = {.struct_size = (uint32_t)sizeof(source_id), .abi_version = 1};
    kmipkit_unique_identifier_v1_t derived_id = {.struct_size = (uint32_t)sizeof(derived_id), .abi_version = 1};
    char *source_backing = NULL, *derived_backing = NULL;
    bool source_active = false;
    uint8_t source_identifier_present = 0, derived_identifier_present = 0, response_ttlv_present = 0;
    uint32_t source_object_type = 0;
    uint64_t response_ttlv_item_count = 0;
    int32_t status = create_cryptographic_key_attributes(
        client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, 128, &source_attributes) ?
        0 : KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_DERIVE_KEY, &value);
    if (status == 0 && !append_ttlv_value(client, &source_attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, source_attributes, NULL, &create_item);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Derive Key could not construct setup Create (status %d)", status);
        goto cleanup;
    }
    kmipkit_client_batch_item_metadata_v2_t meta = {0};
    status = execute_single_typed_item(
        client, &create_item, "derive-create", true, &create_resp, &create_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_CREATE, "Derive Key Create");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        goto cleanup;
    }
    kmipkit_unique_identifier_v1_t raw_source = {.struct_size = (uint32_t)sizeof(raw_source), .abi_version = 1};
    status = kmipkit_client_batch_item_response_create(
        create_res, &source_identifier_present, &source_object_type, &raw_source);
    if (status != 0 || !source_identifier_present ||
        source_object_type != KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY ||
        !copy_text_unique_identifier(&raw_source, &source_id, &source_backing)) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Derive Key Create did not return a valid identifier");
        goto cleanup;
    }
    status = kmipkit_client_batch_item_activate(&source_id, &activate_item);
    if (status == 0) status = execute_single_typed_item(
        client, &activate_item, "derive-activate", true, &activate_resp, &activate_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, "Derive Key Activate");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        goto cleanup;
    }
    source_active = true;
    if (status == 0) status = kmipkit_ttlv_structure_create(&derivation_parameters);
    if (status == 0) status = kmipkit_ttlv_structure_create(&cryptographic_parameters);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_HASHING_ALGORITHM_SHA_256, &value);
    if (status == 0 && !append_ttlv_value(client, &cryptographic_parameters, UINT32_C(0x420038), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && !structure_into_value(client, &cryptographic_parameters, &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && !append_ttlv_value(client, &derivation_parameters, UINT32_C(0x42002B), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_byte_string(
        client->limits, derivation_data, sizeof(derivation_data) - 1, &value);
    if (status == 0 && !append_ttlv_value(client, &derivation_parameters, UINT32_C(0x420030), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_byte_string(
        client->limits, derivation_salt, sizeof(derivation_salt) - 1, &value);
    if (status == 0 && !append_ttlv_value(client, &derivation_parameters, UINT32_C(0x420084), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_integer(1000, &value);
    if (status == 0 && !append_ttlv_value(client, &derivation_parameters, UINT32_C(0x42003C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && !create_cryptographic_key_attributes(
            client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, 128, &output_attributes))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT, &value);
    if (status == 0 && !append_ttlv_value(client, &output_attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && fluent) {
        kmipkit_fluent_derive_key_params_t params = KMIPKIT_FLUENT_DERIVE_KEY_PARAMS_INIT;
        params.object_type = KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY;
        params.unique_identifiers = &source_id;
        params.unique_identifier_count = 1;
        params.derivation_method = KMIPKIT_ENUMERATION_DERIVATION_METHOD_PBKDF2;
        params.derivation_parameters = derivation_parameters;
        params.attributes = output_attributes;
        status = kmipkit_fluent_item_derive_key(&params, &derive_item);
    } else if (status == 0) {
        status = kmipkit_client_batch_item_derive_key(
            KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, &source_id, 1,
            KMIPKIT_ENUMERATION_DERIVATION_METHOD_PBKDF2, derivation_parameters,
            output_attributes, &derive_item);
    }
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit rejected Derive Key construction (status %d)", status);
        goto cleanup;
    }
    status = execute_single_typed_item(
        client, &derive_item, "derive-target", true, &derive_resp, &derive_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_DERIVE_KEY, "Derive Key");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Derive Key was rejected (status=%u reason=%u)", meta.result_status, meta.result_reason);
        goto cleanup;
    }
    kmipkit_unique_identifier_v1_t raw_derived = {.struct_size = (uint32_t)sizeof(raw_derived), .abi_version = 1};
    status = kmipkit_client_batch_item_response_derive_key(derive_res, &derived_identifier_present, &raw_derived);
    bool copied_derived = status == 0 && derived_identifier_present &&
        copy_text_unique_identifier(&raw_derived, &derived_id, &derived_backing);
    if (!copied_derived || same_text_identifier(&derived_id, &source_id)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_response_derive_key_ttlv(
        derive_res, &response_ttlv_present, &response_ttlv);
    if (status == 0 && (!response_ttlv_present || !response_ttlv)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view(response_ttlv, &response_ttlv_view);
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(
        response_ttlv_view, &response_ttlv_item_count);
    if (status == 0 && response_ttlv_item_count == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) {
        outcome.success = true;
        outcome.library_validated = true;
        outcome.has_result_status_code = true;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    } else {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Derive Key did not return its typed result (status %d)", status);
    }

cleanup:
    {
        int32_t drv_status = 0, src_status = 0;
        bool drv_ok = cleanup_single_object_sequential(
            client, &derived_id, false, NULL, "derive-destroy-derived", &drv_status);
        bool src_ok = cleanup_single_object_sequential(
            client, &source_id, source_active, "derive-revoke-source", "derive-destroy-source", &src_status);
        if (outcome.success && (!drv_ok || !src_ok)) {
            outcome.success = false;
            outcome.library_failed = (drv_status != 0 || src_status != 0);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Derive Key did not complete fixture cleanup");
        }
    }
    release_created_identifier_copy(&derived_id, &derived_backing);
    release_created_identifier_copy(&source_id, &source_backing);
    if (derive_res) kmipkit_client_batch_item_response_release(derive_res);
    if (activate_res) kmipkit_client_batch_item_response_release(activate_res);
    if (create_res) kmipkit_client_batch_item_response_release(create_res);
    if (derive_resp) kmipkit_client_batch_response_release(derive_resp);
    if (activate_resp) kmipkit_client_batch_response_release(activate_resp);
    if (create_resp) kmipkit_client_batch_response_release(create_resp);
    if (derive_item) kmipkit_client_batch_item_release(derive_item);
    if (activate_item) kmipkit_client_batch_item_release(activate_item);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (response_ttlv_view) kmipkit_ttlv_structure_view_release(response_ttlv_view);
    if (response_ttlv) kmipkit_ttlv_structure_release(response_ttlv);
    if (source_attributes) kmipkit_ttlv_structure_release(source_attributes);
    if (output_attributes) kmipkit_ttlv_structure_release(output_attributes);
    if (derivation_parameters) kmipkit_ttlv_structure_release(derivation_parameters);
    if (cryptographic_parameters) kmipkit_ttlv_structure_release(cryptographic_parameters);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static kmip_execution_outcome_t execute_rekey_key_pair(kmip_live_client_t *client, bool fluent) {
    /* OASIS KMIP 2.0 §6.1.43 and 2.1 §6.1.47 return both replacement key identifiers. */
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *create_item = NULL, *activate_item = NULL, *target_item = NULL;
    kmipkit_client_batch_response_t *create_resp = NULL, *activate_resp = NULL, *target_resp = NULL;
    kmipkit_client_batch_item_response_t *create_res = NULL, *activate_res = NULL, *target_res = NULL;
    kmipkit_ttlv_structure_t *common_attributes = NULL, *private_attributes = NULL, *public_attributes = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_unique_identifier_v1_t orig_priv = {.struct_size = (uint32_t)sizeof(orig_priv), .abi_version = 1};
    kmipkit_unique_identifier_v1_t orig_pub = {.struct_size = (uint32_t)sizeof(orig_pub), .abi_version = 1};
    kmipkit_unique_identifier_v1_t repl_priv = {.struct_size = (uint32_t)sizeof(repl_priv), .abi_version = 1};
    kmipkit_unique_identifier_v1_t repl_pub = {.struct_size = (uint32_t)sizeof(repl_pub), .abi_version = 1};
    char *orig_priv_b = NULL, *orig_pub_b = NULL, *repl_priv_b = NULL, *repl_pub_b = NULL;
    bool orig_priv_active = false;
    uint8_t pair_present = 0, repl_pair_present = 0;
    int32_t status = kmipkit_ttlv_structure_create(&common_attributes);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_RSA, &value);
    if (status == 0 && !append_ttlv_value(client, &common_attributes, UINT32_C(0x420028), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_integer(2048, &value);
    if (status == 0 && !append_ttlv_value(client, &common_attributes, UINT32_C(0x42002A), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&private_attributes);
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_SIGN, &value);
    if (status == 0 && !append_ttlv_value(client, &private_attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&public_attributes);
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, &value);
    if (status == 0 && !append_ttlv_value(client, &public_attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_create_key_pair(
        common_attributes, private_attributes, public_attributes, NULL, NULL, NULL, &create_item);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Re-key Key Pair: could not construct initial key pair (status %d)", status);
        goto cleanup;
    }
    kmipkit_client_batch_item_metadata_v2_t meta = {0};
    status = execute_single_typed_item(
        client, &create_item, "rekey-pair-create", true, &create_resp, &create_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_CREATE_KEY_PAIR, "Re-key Key Pair Create");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        goto cleanup;
    }
    kmipkit_unique_identifier_v1_t raw_priv = {.struct_size = (uint32_t)sizeof(raw_priv), .abi_version = 1};
    kmipkit_unique_identifier_v1_t raw_pub = {.struct_size = (uint32_t)sizeof(raw_pub), .abi_version = 1};
    status = kmipkit_client_batch_item_response_create_key_pair(
        create_res, &pair_present, &raw_priv, &raw_pub);
    if (status != 0 || !pair_present ||
        !copy_text_unique_identifier(&raw_priv, &orig_priv, &orig_priv_b) ||
        !copy_text_unique_identifier(&raw_pub, &orig_pub, &orig_pub_b) ||
        same_text_identifier(&orig_priv, &orig_pub)) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Re-key Key Pair: initial Create Key Pair response was invalid");
        goto cleanup;
    }
    status = kmipkit_client_batch_item_activate(&orig_priv, &activate_item);
    if (status == 0) status = execute_single_typed_item(
        client, &activate_item, "rekey-pair-activate", true, &activate_resp, &activate_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, "Re-key Key Pair Activate");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
        !activate_response_matches_created_key(activate_res, &orig_priv, &status)) {
        if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) record_kmip_result(&outcome, &meta);
        else outcome.library_failed = status != 0;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Re-key Key Pair: Activate failed (status=%u reason=%u)",
                 meta.result_status, meta.result_reason);
        goto cleanup;
    }
    orig_priv_active = true;
    if (fluent) {
        kmipkit_fluent_rekey_key_pair_params_t params = KMIPKIT_FLUENT_REKEY_KEY_PAIR_PARAMS_INIT;
        params.has_unique_identifier = 1;
        params.unique_identifier = orig_priv;
        status = kmipkit_fluent_item_rekey_key_pair(&params, &target_item);
    } else {
        status = kmipkit_client_batch_item_rekey_key_pair(
            &orig_priv, 0, 0, NULL, NULL, NULL, NULL, NULL, NULL, &target_item);
    }
    if (status == 0) status = execute_single_typed_item(
        client, &target_item, "rekey-pair-target", true, &target_resp, &target_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_RE_KEY_KEY_PAIR, "Re-key Key Pair");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Re-key Key Pair was rejected (status=%u reason=%u)",
                 meta.result_status, meta.result_reason);
        goto cleanup;
    }
    kmipkit_unique_identifier_v1_t raw_rpriv = {.struct_size = (uint32_t)sizeof(raw_rpriv), .abi_version = 1};
    kmipkit_unique_identifier_v1_t raw_rpub = {.struct_size = (uint32_t)sizeof(raw_rpub), .abi_version = 1};
    status = kmipkit_client_batch_item_response_rekey_key_pair(
        target_res, &repl_pair_present, &raw_rpriv, &raw_rpub);
    if (status != 0 || !repl_pair_present ||
        !copy_text_unique_identifier(&raw_rpriv, &repl_priv, &repl_priv_b) ||
        !copy_text_unique_identifier(&raw_rpub, &repl_pub, &repl_pub_b) ||
        same_text_identifier(&repl_priv, &repl_pub) ||
        same_text_identifier(&orig_priv, &repl_priv) ||
        same_text_identifier(&orig_priv, &repl_pub) ||
        same_text_identifier(&orig_pub, &repl_priv) ||
        same_text_identifier(&orig_pub, &repl_pub) ||
        !response_ttlv_matches_field_count(
            target_res, kmipkit_client_batch_item_response_rekey_key_pair_ttlv,
            COMPLETE_RESPONSE_ITEM_TTLV_FIELD_COUNT, &status)) {
        outcome.library_failed = status != 0;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Re-key Key Pair response did not return distinct replacement identifiers");
        goto cleanup;
    }
    outcome.success = true;
    outcome.library_validated = true;
    outcome.has_result_status_code = true;
    outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;

cleanup:
    {
        int32_t s1 = 0, s2 = 0, s3 = 0, s4 = 0;
        bool ok1 = cleanup_single_object_sequential(
            client, &repl_priv, false, NULL, "rekey-pair-destroy-replacement-private", &s1);
        bool ok2 = cleanup_single_object_sequential(
            client, &repl_pub, false, NULL, "rekey-pair-destroy-replacement-public", &s2);
        bool ok3 = cleanup_single_object_sequential(
            client, &orig_priv, orig_priv_active,
            "rekey-pair-revoke-original", "rekey-pair-destroy-original-private", &s3);
        bool ok4 = cleanup_single_object_sequential(
            client, &orig_pub, false, NULL, "rekey-pair-destroy-original-public", &s4);
        if (outcome.success && (!ok1 || !ok2 || !ok3 || !ok4)) {
            outcome.success = false;
            outcome.library_failed = (s1 || s2 || s3 || s4);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "Re-key Key Pair cleanup failed");
        }
    }
    release_created_identifier_copy(&repl_priv, &repl_priv_b);
    release_created_identifier_copy(&repl_pub, &repl_pub_b);
    release_created_identifier_copy(&orig_priv, &orig_priv_b);
    release_created_identifier_copy(&orig_pub, &orig_pub_b);
    if (target_res) kmipkit_client_batch_item_response_release(target_res);
    if (activate_res) kmipkit_client_batch_item_response_release(activate_res);
    if (create_res) kmipkit_client_batch_item_response_release(create_res);
    if (target_resp) kmipkit_client_batch_response_release(target_resp);
    if (activate_resp) kmipkit_client_batch_response_release(activate_resp);
    if (create_resp) kmipkit_client_batch_response_release(create_resp);
    if (target_item) kmipkit_client_batch_item_release(target_item);
    if (activate_item) kmipkit_client_batch_item_release(activate_item);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (common_attributes) kmipkit_ttlv_structure_release(common_attributes);
    if (private_attributes) kmipkit_ttlv_structure_release(private_attributes);
    if (public_attributes) kmipkit_ttlv_structure_release(public_attributes);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static kmip_execution_outcome_t execute_certify_public_key(
    kmip_live_client_t *client, bool recertify, bool fluent) {
    /* OASIS KMIP 2.0/2.1 §6.1.6 and §12.1: Certify the Public Key;
     * §6.1.41/§6.1.45 renews the resulting certificate for the same key pair. */
    const char *create_id = recertify ? "recertify-create-pair" : "certify-create-pair";
    const char *act_id = recertify ? "recertify-activate-private" : "certify-activate-private";
    const char *cert_id_str = recertify ? "recertify-public-key" : "certify-public-key";
    const char *revoke_priv_id = recertify ? "recertify-revoke-private" : "certify-revoke-private";
    const char *destroy_priv_id = recertify ? "recertify-destroy-private" : "certify-destroy-private";
    const char *destroy_pub_id = recertify ? "recertify-destroy-public" : "certify-destroy-public";
    const char *destroy_cert_id = recertify ? "recertify-destroy-old-certificate" : "certify-destroy-certificate";
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *create_item = NULL, *act_item = NULL, *cert_item = NULL, *recert_item = NULL;
    kmipkit_client_batch_response_t *create_resp = NULL, *act_resp = NULL, *cert_resp = NULL, *recert_resp = NULL;
    kmipkit_client_batch_item_response_t *create_res = NULL, *act_res = NULL, *cert_res = NULL, *recert_res = NULL;
    kmipkit_ttlv_structure_t *common_attributes = NULL, *private_attributes = NULL;
    kmipkit_ttlv_structure_t *public_attributes = NULL, *certify_attributes = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_unique_identifier_v1_t priv_id = {.struct_size = (uint32_t)sizeof(priv_id), .abi_version = 1};
    kmipkit_unique_identifier_v1_t pub_id = {.struct_size = (uint32_t)sizeof(pub_id), .abi_version = 1};
    kmipkit_unique_identifier_v1_t cert_id = {.struct_size = (uint32_t)sizeof(cert_id), .abi_version = 1};
    kmipkit_unique_identifier_v1_t recert_id = {.struct_size = (uint32_t)sizeof(recert_id), .abi_version = 1};
    char *priv_backing = NULL, *pub_backing = NULL, *cert_backing = NULL, *recert_backing = NULL;
    bool priv_active = false;
    int32_t status = kmipkit_ttlv_structure_create(&common_attributes);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_RSA, &value);
    if (status == 0 && !append_ttlv_value(client, &common_attributes, UINT32_C(0x420028), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_integer(2048, &value);
    if (status == 0 && !append_ttlv_value(client, &common_attributes, UINT32_C(0x42002A), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&private_attributes);
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_CERTIFICATE_SIGN, &value);
    if (status == 0 && !append_ttlv_value(client, &private_attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&public_attributes);
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, &value);
    if (status == 0 && !append_ttlv_value(client, &public_attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&certify_attributes);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_CERTIFICATE_TYPE_X_509, &value);
    if (status == 0 && !append_ttlv_value(client, &certify_attributes, UINT32_C(0x42001D), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_create_key_pair(
        common_attributes, private_attributes, public_attributes, NULL, NULL, NULL, &create_item);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct Certify setup key pair (status %d)", status);
        goto cleanup;
    }
    kmipkit_client_batch_item_metadata_v2_t meta = {0};
    status = execute_single_typed_item(
        client, &create_item, create_id, true, &create_resp, &create_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_CREATE_KEY_PAIR, "Certify Create Key Pair");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        goto cleanup;
    }
    uint8_t pair_present = 0, cert_present = 0, recert_present = 0;
    kmipkit_unique_identifier_v1_t raw_priv = {.struct_size = (uint32_t)sizeof(raw_priv), .abi_version = 1};
    kmipkit_unique_identifier_v1_t raw_pub = {.struct_size = (uint32_t)sizeof(raw_pub), .abi_version = 1};
    status = kmipkit_client_batch_item_response_create_key_pair(create_res, &pair_present, &raw_priv, &raw_pub);
    if (status != 0 || !pair_present ||
        !copy_text_unique_identifier(&raw_priv, &priv_id, &priv_backing) ||
        !copy_text_unique_identifier(&raw_pub, &pub_id, &pub_backing) ||
        same_text_identifier(&priv_id, &pub_id)) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Certify Create Key Pair did not return valid identifiers");
        goto cleanup;
    }
    status = kmipkit_client_batch_item_activate(&priv_id, &act_item);
    if (status == 0) status = execute_single_typed_item(
        client, &act_item, act_id, true, &act_resp, &act_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, "Certify Activate");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
        !activate_response_matches_created_key(act_res, &priv_id, &status)) {
        if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) record_kmip_result(&outcome, &meta);
        else outcome.library_failed = status != 0;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Certify Activate failed (status=%u reason=%u)", meta.result_status, meta.result_reason);
        goto cleanup;
    }
    priv_active = true;
    if (fluent) {
        kmipkit_fluent_certify_params_t params = KMIPKIT_FLUENT_CERTIFY_PARAMS_INIT;
        params.has_unique_identifier = 1;
        params.unique_identifier = pub_id;
        params.attributes = certify_attributes;
        status = kmipkit_fluent_item_certify(&params, &cert_item);
    } else {
        status = kmipkit_client_batch_item_certify(
            &pub_id, 0, 0, NULL, certify_attributes, NULL, &cert_item);
    }
    if (status == 0) status = execute_single_typed_item(
        client, &cert_item, cert_id_str, true, &cert_resp, &cert_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_CERTIFY, "Certify");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "controlled Certify was rejected (status=%u reason=%u)", meta.result_status, meta.result_reason);
        goto cleanup;
    }
    kmipkit_unique_identifier_v1_t raw_cert = {.struct_size = (uint32_t)sizeof(raw_cert), .abi_version = 1};
    status = kmipkit_client_batch_item_response_certify(cert_res, &cert_present, &raw_cert);
    if (status != 0 || !cert_present ||
        !copy_text_unique_identifier(&raw_cert, &cert_id, &cert_backing) ||
        same_text_identifier(&cert_id, &priv_id) || same_text_identifier(&cert_id, &pub_id) ||
        !response_ttlv_matches_field_count(
            cert_res, kmipkit_client_batch_item_response_certify_ttlv,
            COMPLETE_RESPONSE_ITEM_TTLV_FIELD_COUNT, &status)) {
        outcome.library_failed = status != 0;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Certify response did not return a valid certificate identifier");
        goto cleanup;
    }
    if (recertify) {
        if (strcmp(client->api_level, "fluent") == 0) {
            kmipkit_fluent_recertify_params_t params = KMIPKIT_FLUENT_RECERTIFY_PARAMS_INIT;
            params.has_unique_identifier = 1;
            params.unique_identifier = cert_id;
            status = kmipkit_fluent_item_recertify(&params, &recert_item);
        } else {
            status = kmipkit_client_batch_item_recertify(
                &cert_id, NULL, 0, 0, NULL, 0, 0, NULL, NULL, &recert_item);
        }
        if (status == 0) status = execute_single_typed_item(
            client, &recert_item, "recertify-renew-certificate", true, &recert_resp, &recert_res,
            &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_RE_CERTIFY, "Re-certify");
        if (status != 0) goto cleanup;
        if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
            record_kmip_result(&outcome, &meta);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "controlled Re-certify was rejected (status=%u reason=%u)",
                     meta.result_status, meta.result_reason);
            goto cleanup;
        }
        kmipkit_unique_identifier_v1_t raw_recert = {.struct_size = (uint32_t)sizeof(raw_recert), .abi_version = 1};
        status = kmipkit_client_batch_item_response_recertify(recert_res, &recert_present, &raw_recert);
        if (status != 0 || !recert_present ||
            !copy_text_unique_identifier(&raw_recert, &recert_id, &recert_backing) ||
            same_text_identifier(&recert_id, &cert_id) ||
            same_text_identifier(&recert_id, &priv_id) ||
            same_text_identifier(&recert_id, &pub_id) ||
            !response_ttlv_matches_field_count(
                recert_res, kmipkit_client_batch_item_response_recertify_ttlv,
                COMPLETE_RESPONSE_ITEM_TTLV_FIELD_COUNT, &status)) {
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Re-certify response did not return a renewed certificate identifier");
            goto cleanup;
        }
    }
    outcome.success = true;
    outcome.library_validated = true;
    outcome.has_result_status_code = true;
    outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;

cleanup:
    {
        int32_t s1 = 0, s2 = 0, s3 = 0, s4 = 0;
        bool ok1 = cleanup_single_object_sequential(
            client, &recert_id, false, NULL, "recertify-destroy-new-certificate", &s1);
        bool ok2 = cleanup_single_object_sequential(
            client, &cert_id, false, NULL, destroy_cert_id, &s2);
        bool ok3 = cleanup_single_object_sequential(
            client, &priv_id, priv_active, revoke_priv_id, destroy_priv_id, &s3);
        bool ok4 = cleanup_single_object_sequential(
            client, &pub_id, false, NULL, destroy_pub_id, &s4);
        if (outcome.success && (!ok1 || !ok2 || !ok3 || !ok4)) {
            outcome.success = false;
            outcome.library_failed = (s1 || s2 || s3 || s4);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit certificate lifecycle cleanup failed");
        }
    }
    release_created_identifier_copy(&recert_id, &recert_backing);
    release_created_identifier_copy(&cert_id, &cert_backing);
    release_created_identifier_copy(&priv_id, &priv_backing);
    release_created_identifier_copy(&pub_id, &pub_backing);
    if (recert_res) kmipkit_client_batch_item_response_release(recert_res);
    if (cert_res) kmipkit_client_batch_item_response_release(cert_res);
    if (act_res) kmipkit_client_batch_item_response_release(act_res);
    if (create_res) kmipkit_client_batch_item_response_release(create_res);
    if (recert_resp) kmipkit_client_batch_response_release(recert_resp);
    if (cert_resp) kmipkit_client_batch_response_release(cert_resp);
    if (act_resp) kmipkit_client_batch_response_release(act_resp);
    if (create_resp) kmipkit_client_batch_response_release(create_resp);
    if (recert_item) kmipkit_client_batch_item_release(recert_item);
    if (cert_item) kmipkit_client_batch_item_release(cert_item);
    if (act_item) kmipkit_client_batch_item_release(act_item);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (common_attributes) kmipkit_ttlv_structure_release(common_attributes);
    if (private_attributes) kmipkit_ttlv_structure_release(private_attributes);
    if (public_attributes) kmipkit_ttlv_structure_release(public_attributes);
    if (certify_attributes) kmipkit_ttlv_structure_release(certify_attributes);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static kmip_execution_outcome_t execute_validate_certificate_chain(kmip_live_client_t *client, bool fluent) {
    /* OASIS KMIP 2.0 §6.1.51 Tables 308–309 and 2.1 §6.1.57 Tables 340–341. */
    static const char item_id[] = "validate-certificate-chain";
    kmip_execution_outcome_t outcome = {.executed = true};
    uint8_t *certificate_bytes = NULL;
    uint64_t certificate_length = 0;
    kmipkit_ttlv_structure_t *certificate = NULL;
    kmipkit_ttlv_structure_t *certificates[1] = {NULL};
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_client_batch_item_t *item = NULL;
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_client_batch_item_response_t *response_item = NULL;
    kmipkit_authentication_t *authentication = NULL;
    kmipkit_ttlv_structure_t *response_ttlv = NULL;
    uint8_t response_ttlv_present = 0;
    uint8_t validity_present = 0;
    uint32_t validity_indicator = 0;
    bool unsupported_response = false;
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    uint64_t response_count = 0;
    int32_t status = read_register_fixture_bytes(
        KMIPKIT_C_CERTIFICATE_FIXTURE_PATH, &certificate_bytes, &certificate_length);
    char validation_diagnostic[256] = {0};
    if (status == 0) status = kmipkit_ttlv_structure_create(&certificate);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_CERTIFICATE_TYPE_X_509, &value);
    if (status == 0 && !append_ttlv_value(
            client, &certificate, UINT32_C(0x42001D), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_byte_string(
        client->limits, certificate_bytes, certificate_length, &value);
    if (status == 0 && !append_ttlv_value(
            client, &certificate, UINT32_C(0x42001E), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    certificates[0] = certificate;
    if (status == 0 && fluent) {
        kmipkit_fluent_validate_params_t params = KMIPKIT_FLUENT_VALIDATE_PARAMS_INIT;
        params.certificates = certificates;
        params.certificate_count = 1;
        status = kmipkit_fluent_item_validate(&params, &item);
    } else if (status == 0) {
        status = kmipkit_client_batch_item_validate(
            certificates, 1, NULL, 0, NULL, 0, 0, 0, &item);
    }
    if (status == 0) status = set_batch_item_id(&item, item_id);
    if (status == 0 && !request_item_is_valid(
            item, validation_diagnostic, sizeof(validation_diagnostic))) {
        status = KMIPKIT_ERROR_INVALID_INPUT;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit rejected Validate batch item: %.180s", validation_diagnostic);
    }
    if (status == 0) status = kmipkit_client_batch_create(&batch);
    if (status == 0) status = kmipkit_client_batch_add_item(batch, &item);
    if (status == 0 && client->username_env[0] != '\0') {
        if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
        else {
            status = kmipkit_client_batch_set_authentication(batch, authentication);
            if (status != 0) kmipkit_authentication_release(authentication);
            else authentication = NULL;
        }
    }
    if (status == 0) status = kmipkit_client_execute(
        client->client, &batch, client->limits, &response);
    if (status != 0 && outcome.result_reason[0] == '\0') {
        uint32_t category = 0, cause = 0, delivery = 0;
        (void)kmipkit_last_error_get(&status, &category, &cause, &delivery);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not execute the isolated Validate request "
                 "(category=%u cause=%u delivery=%u)", category, cause, delivery);
    }
    if (status == 0) status = kmipkit_client_batch_response_item_count(response, &response_count);
    if (status == 0 && response_count != 1) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_response_item_at(response, 0, &response_item);
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(response_item, &metadata);
    if (status == 0 && metadata.operation != KMIPKIT_ENUMERATION_OPERATION_VALIDATE) {
        record_kmip_result(&outcome, &metadata);
        status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0 && metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &metadata);
        unsupported_response = metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
            metadata.has_result_reason &&
            (metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OPERATION_NOT_SUPPORTED ||
             metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_FEATURE_NOT_SUPPORTED);
        if (!unsupported_response) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0 && !unsupported_response) status = kmipkit_client_batch_item_response_validate(
        response_item, &validity_present, &validity_indicator);
    if (status == 0 && !unsupported_response) status = kmipkit_client_batch_item_response_validate_ttlv(
        response_item, &response_ttlv_present, &response_ttlv);
    if (status == 0 && !unsupported_response && (!validity_present ||
                        validity_indicator != KMIPKIT_ENUMERATION_VALIDITY_INDICATOR_VALID ||
                        !response_ttlv_present || !response_ttlv))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    outcome.success = status == 0 && !unsupported_response;
    outcome.server_unsupported = unsupported_response;
    outcome.library_failed = status != 0;
    outcome.library_validated = status == 0;
    if (!unsupported_response && status == 0) {
        outcome.has_result_status_code = 1;
        outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    }
    if (status != 0 && outcome.result_reason[0] == '\0')
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Validate response did not report a valid certificate chain (status %d)",
                 status);
    if (response_ttlv) kmipkit_ttlv_structure_release(response_ttlv);
    if (response_item) kmipkit_client_batch_item_response_release(response_item);
    if (response) kmipkit_client_batch_response_release(response);
    if (authentication) kmipkit_authentication_release(authentication);
    if (batch) kmipkit_client_batch_release(batch);
    if (item) kmipkit_client_batch_item_release(item);
    if (certificate) kmipkit_ttlv_structure_release(certificate);
    if (value) kmipkit_ttlv_value_release(value);
    if (certificate_bytes) {
        memset(certificate_bytes, 0, (size_t)certificate_length);
        free(certificate_bytes);
    }
    return outcome;
}

static bool pkcs11_single_scalar_matches(kmipkit_ttlv_structure_t *structure,
                                         uint32_t tag,
                                         uint8_t expected_type,
                                         int32_t expected_integer,
                                         uint32_t expected_enumeration) {
    kmipkit_ttlv_structure_view_t *view = NULL;
    kmipkit_ttlv_item_view_t *item = NULL;
    kmipkit_ttlv_value_view_t *value = NULL;
    uint64_t count = 0;
    int32_t status = structure ? kmipkit_ttlv_structure_view(structure, &view) :
        KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(view, &count);
    bool valid = status == 0 && count == 1 &&
        kmipkit_ttlv_structure_view_item_at(view, 0, &item) == 0 &&
        item_view_has_tag(item, tag, expected_type, &value);
    if (valid && expected_type == KMIPKIT_TTLV_ITEM_TYPE_INTEGER) {
        int32_t actual = 0;
        valid = kmipkit_ttlv_value_view_integer(value, &actual) == 0 &&
            actual == expected_integer;
    } else if (valid && expected_type == KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION) {
        uint32_t actual = 0;
        valid = kmipkit_ttlv_value_view_enumeration(value, &actual) == 0 &&
            actual == expected_enumeration;
    } else {
        valid = false;
    }
    if (value) kmipkit_ttlv_value_view_release(value);
    if (item) kmipkit_ttlv_item_view_release(item);
    if (view) kmipkit_ttlv_structure_view_release(view);
    return valid;
}

static bool pkcs11_single_bytes_match(kmipkit_ttlv_structure_t *structure,
                                      uint32_t tag,
                                      const uint8_t *expected,
                                      uint64_t expected_length) {
    kmipkit_ttlv_structure_view_t *view = NULL;
    kmipkit_ttlv_item_view_t *item = NULL;
    kmipkit_ttlv_value_view_t *value = NULL;
    uint64_t count = 0, actual_length = 0;
    int32_t status = structure ? kmipkit_ttlv_structure_view(structure, &view) :
        KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(view, &count);
    bool valid = status == 0 && count == 1 &&
        kmipkit_ttlv_structure_view_item_at(view, 0, &item) == 0 &&
        item_view_has_tag(item, tag, KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &value) &&
        kmipkit_ttlv_value_view_byte_length(value, &actual_length) == 0 &&
        actual_length == expected_length;
    for (uint64_t index = 0; valid && index < expected_length; ++index) {
        uint8_t actual = 0;
        valid = kmipkit_ttlv_value_view_byte_at(value, index, &actual) == 0 &&
            actual == expected[index];
    }
    if (value) kmipkit_ttlv_value_view_release(value);
    if (item) kmipkit_ttlv_item_view_release(item);
    if (view) kmipkit_ttlv_structure_view_release(view);
    return valid;
}

static kmip_execution_outcome_t execute_pkcs11_operation(kmip_live_client_t *client) {
    /* OASIS KMIP 2.0 §6.1.35 and 2.1 §6.1.37, Tables 273–275. */
    static const uint8_t interface_text[] = "test-interface";
    static const uint8_t request_correlation[] = "pkcs11-request-correlation";
    static const uint8_t request_input[] = "controlled-pkcs11-input";
    static const uint8_t expected_correlation[] = "pkcs11-response-correlation";
    static const uint8_t expected_output[] = "controlled-pkcs11-output";
    const kmipkit_byte_span_v1_t correlation = {
        .data = request_correlation, .length = sizeof(request_correlation) - 1
    };
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *create_item = NULL, *activate_item = NULL, *pkcs11_item = NULL;
    kmipkit_client_batch_response_t *create_resp = NULL, *activate_resp = NULL, *pkcs11_resp = NULL;
    kmipkit_client_batch_item_response_t *create_res = NULL, *activate_res = NULL, *pkcs11_res = NULL;
    kmipkit_client_batch_item_metadata_v2_t create_meta = {0}, activate_meta = {0}, pkcs11_meta = {0};
    kmipkit_unique_identifier_v1_t created_id = {0};
    char *created_id_backing = NULL;
    bool revoke_cleanup = false;
    kmipkit_ttlv_structure_t *attributes = NULL, *function = NULL;
    kmipkit_ttlv_structure_t *interface_structure = NULL, *input_parameters = NULL;
    kmipkit_ttlv_structure_t *function_response = NULL, *interface_response = NULL;
    kmipkit_ttlv_structure_t *output_parameters = NULL, *return_code = NULL;
    kmipkit_ttlv_structure_t *raw_response = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_byte_span_v1_t response_correlation = {0};
    uint8_t interface_present = 0, function_present = 0, correlation_present = 0;
    uint8_t output_present = 0, return_code_present = 0, raw_response_present = 0;
    int32_t status = create_cryptographic_key_attributes(
        client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, 128, &attributes) ? 0 : -1;
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT, &value);
    if (status == 0 && !append_ttlv_value(client, &attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct PKCS#11 setup Create (status %d)", status);
        goto cleanup;
    }
    status = execute_single_typed_item(
        client, &create_item, "pkcs11-create", true, &create_resp, &create_res,
        &create_meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_CREATE, "PKCS#11 setup Create");
    if (status != 0) goto cleanup;
    if (create_meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &create_meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "server rejected PKCS#11 setup Create (status=%u reason=%u)",
                 create_meta.result_status, create_meta.result_reason);
        goto cleanup;
    }
    uint8_t raw_id_present = 0;
    uint32_t raw_object_type = 0;
    kmipkit_unique_identifier_v1_t raw_id = {
        .struct_size = (uint32_t)sizeof(raw_id), .abi_version = 1
    };
    status = kmipkit_client_batch_item_response_create(
        create_res, &raw_id_present, &raw_object_type, &raw_id);
    if (status != 0 || !raw_id_present ||
        !copy_text_unique_identifier(&raw_id, &created_id, &created_id_backing)) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit returned an invalid PKCS#11 setup Create identifier (status %d)", status);
        goto cleanup;
    }
    status = kmipkit_client_batch_item_activate(&created_id, &activate_item);
    if (status == 0) {
        status = execute_single_typed_item(
            client, &activate_item, "pkcs11-activate", true, &activate_resp, &activate_res,
            &activate_meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, "PKCS#11 setup Activate");
    } else {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct PKCS#11 setup Activate (status %d)", status);
    }
    if (status != 0) goto cleanup;
    if (activate_meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &activate_meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "server rejected PKCS#11 setup Activate (status=%u reason=%u)",
                 activate_meta.result_status, activate_meta.result_reason);
        goto cleanup;
    }
    revoke_cleanup = true;
    status = kmipkit_ttlv_structure_create(&function);
    if (status == 0) status = kmipkit_ttlv_value_integer(-12345, &value);
    if (status == 0 && !append_ttlv_value(client, &function, UINT32_C(0x42015A), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&interface_structure);
    if (status == 0) status = kmipkit_ttlv_value_text_string(
        client->limits, interface_text, sizeof(interface_text) - 1, &value);
    if (status == 0 && !append_ttlv_value(
            client, &interface_structure, UINT32_C(0x420159), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&input_parameters);
    if (status == 0) status = kmipkit_ttlv_value_byte_string(
        client->limits, request_input, sizeof(request_input) - 1, &value);
    if (status == 0 && !append_ttlv_value(
            client, &input_parameters, UINT32_C(0x42015B), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_pkcs11(
        function, interface_structure, &correlation, input_parameters, &pkcs11_item);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct PKCS#11 request (status %d)", status);
        goto cleanup;
    }
    status = execute_single_typed_item(
        client, &pkcs11_item, "pkcs11-target", true, &pkcs11_resp, &pkcs11_res,
        &pkcs11_meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_PKCS_11, "PKCS#11");
    if (status != 0) goto cleanup;
    if (pkcs11_meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &pkcs11_meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "server rejected PKCS#11 (status=%u reason=%u)",
                 pkcs11_meta.result_status, pkcs11_meta.result_reason);
        goto cleanup;
    }
    status = kmipkit_client_batch_item_response_pkcs11_function_ttlv(
        pkcs11_res, &function_present, &function_response);
    if (status == 0) status = kmipkit_client_batch_item_response_pkcs11_interface_ttlv(
        pkcs11_res, &interface_present, &interface_response);
    if (status == 0) status = kmipkit_client_batch_item_response_pkcs11_correlation_value(
        pkcs11_res, &correlation_present, &response_correlation);
    if (status == 0) status = kmipkit_client_batch_item_response_pkcs11_output_parameters_ttlv(
        pkcs11_res, &output_present, &output_parameters);
    if (status == 0) status = kmipkit_client_batch_item_response_pkcs11_return_code_ttlv(
        pkcs11_res, &return_code_present, &return_code);
    if (status == 0) status = kmipkit_client_batch_item_response_pkcs11_ttlv(
        pkcs11_res, &raw_response_present, &raw_response);
    bool correlation_matches = correlation_present && response_correlation.data &&
        response_correlation.length == sizeof(expected_correlation) - 1 &&
        memcmp(response_correlation.data, expected_correlation,
               sizeof(expected_correlation) - 1) == 0;
    bool function_matches = function_present && function_response &&
        pkcs11_single_scalar_matches(function_response, UINT32_C(0x42015A),
            KMIPKIT_TTLV_ITEM_TYPE_INTEGER, -12345, 0);
    bool output_matches = output_present && output_parameters &&
        pkcs11_single_bytes_match(output_parameters, UINT32_C(0x42015C),
            expected_output, sizeof(expected_output) - 1);
    bool return_code_matches = return_code_present && return_code &&
        pkcs11_single_scalar_matches(return_code, UINT32_C(0x42015D),
            KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, 0, UINT32_C(0xFFFF1234));
    bool valid = status == 0 && !interface_present && !interface_response &&
        function_matches && correlation_matches && output_matches &&
        return_code_matches && raw_response_present && raw_response;
    outcome.success = valid;
    outcome.library_failed = status != 0;
    outcome.library_validated = status == 0;
    outcome.has_result_status_code = status == 0;
    outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    if (!valid) snprintf(outcome.result_reason, sizeof(outcome.result_reason),
        "KMIPKit PKCS#11 response mismatch (status=%d interface=%u function=%u correlation=%u output=%u return=%u raw=%u)",
        status, interface_present, function_matches, correlation_matches,
        output_matches, return_code_matches, raw_response_present && raw_response != NULL);

cleanup:
    if (created_id_backing != NULL) {
        int32_t cleanup_status = 0;
        if (!cleanup_single_object_sequential(
                client, &created_id, revoke_cleanup, "pkcs11-revoke", "pkcs11-destroy",
                &cleanup_status) && outcome.success) {
            outcome.success = false;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "PKCS#11 cleanup failed (status %d)", cleanup_status);
        }
        release_created_identifier_copy(&created_id, &created_id_backing);
    }
    if (pkcs11_res) kmipkit_client_batch_item_response_release(pkcs11_res);
    if (activate_res) kmipkit_client_batch_item_response_release(activate_res);
    if (create_res) kmipkit_client_batch_item_response_release(create_res);
    if (pkcs11_resp) kmipkit_client_batch_response_release(pkcs11_resp);
    if (activate_resp) kmipkit_client_batch_response_release(activate_resp);
    if (create_resp) kmipkit_client_batch_response_release(create_resp);
    if (pkcs11_item) kmipkit_client_batch_item_release(pkcs11_item);
    if (activate_item) kmipkit_client_batch_item_release(activate_item);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (function) kmipkit_ttlv_structure_release(function);
    if (interface_structure) kmipkit_ttlv_structure_release(interface_structure);
    if (input_parameters) kmipkit_ttlv_structure_release(input_parameters);
    if (function_response) kmipkit_ttlv_structure_release(function_response);
    if (interface_response) kmipkit_ttlv_structure_release(interface_response);
    if (output_parameters) kmipkit_ttlv_structure_release(output_parameters);
    if (return_code) kmipkit_ttlv_structure_release(return_code);
    if (raw_response) kmipkit_ttlv_structure_release(raw_response);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static kmip_execution_outcome_t execute_obtain_lease(kmip_live_client_t *client, bool fluent) {
    /* OASIS KMIP 2.0 §6.1.34, Tables 250–252; 2.1 §6.1.35, Tables 268–270. */
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *create_item = NULL, *lease_item = NULL;
    kmipkit_client_batch_response_t *create_resp = NULL, *lease_resp = NULL;
    kmipkit_client_batch_item_response_t *create_res = NULL, *lease_res = NULL;
    kmipkit_ttlv_structure_t *attributes = NULL, *response_ttlv = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_unique_identifier_v1_t key_id = {.struct_size = (uint32_t)sizeof(key_id), .abi_version = 1};
    kmipkit_unique_identifier_v1_t identifier = {.struct_size = (uint32_t)sizeof(identifier), .abi_version = 1};
    char *key_id_backing = NULL;
    uint8_t lease_present = 0, ttlv_present = 0, create_present = 0;
    uint32_t lease_time = 0, object_type = 0;
    int64_t last_change_date = 0;
    int32_t status = create_cryptographic_key_attributes(
        client, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, 128, &attributes) ? 0 : -1;
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT, &value);
    if (status == 0 && !append_ttlv_value(client, &attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_create(
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, attributes, NULL, &create_item);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct Obtain Lease setup Create (status %d)", status);
        goto cleanup;
    }
    kmipkit_client_batch_item_metadata_v2_t meta = {0};
    status = execute_single_typed_item(
        client, &create_item, "lease-create", true, &create_resp, &create_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_CREATE, "Obtain Lease Create");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        outcome = outcome_not_run("the server rejected the isolated Obtain Lease setup");
        goto cleanup;
    }
    kmipkit_unique_identifier_v1_t raw_id = {.struct_size = (uint32_t)sizeof(raw_id), .abi_version = 1};
    status = kmipkit_client_batch_item_response_create(create_res, &create_present, &object_type, &raw_id);
    if (status != 0 || !create_present ||
        object_type != KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY ||
        !copy_text_unique_identifier(&raw_id, &key_id, &key_id_backing)) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit Obtain Lease Create did not return a valid identifier");
        goto cleanup;
    }
    if (fluent) {
        kmipkit_fluent_obtain_lease_params_t params = {
            .has_unique_identifier = 1, .unique_identifier = key_id
        };
        status = kmipkit_fluent_item_obtain_lease(&params, &lease_item);
    } else {
        status = kmipkit_client_batch_item_obtain_lease(&key_id, &lease_item);
    }
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct Obtain Lease (status %d)", status);
        goto cleanup;
    }
    if (status == 0) status = execute_single_typed_item(
        client, &lease_item, "lease-target", true, &lease_resp, &lease_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_OBTAIN_LEASE, "Obtain Lease");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Obtain Lease was rejected (status=%u reason=%u)",
                 meta.result_status, meta.result_reason);
        goto cleanup;
    }
    status = kmipkit_client_batch_item_response_obtain_lease(
        lease_res, &lease_present, &identifier, &lease_time, &last_change_date);
    if (status == 0) status = kmipkit_client_batch_item_response_obtain_lease_ttlv(
        lease_res, &ttlv_present, &response_ttlv);
    bool identifier_matches = same_text_identifier(&key_id, &identifier);
    bool valid = status == 0 && lease_present && identifier_matches && ttlv_present && response_ttlv;
    outcome.success = valid;
    outcome.library_failed = status != 0;
    outcome.library_validated = status == 0;
    outcome.has_result_status_code = status == 0;
    outcome.result_status_code = KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    if (!valid) snprintf(outcome.result_reason, sizeof(outcome.result_reason),
        "KMIPKit Obtain Lease response mismatch (status=%d present=%u identifier=%u ttlv=%u)",
        status, lease_present, identifier_matches, ttlv_present && response_ttlv);

cleanup:
    if (key_id_backing) {
        int32_t cleanup_status = 0;
        if (!cleanup_single_object_sequential(
                client, &key_id, false, NULL, "lease-destroy", &cleanup_status) && outcome.success) {
            outcome.success = false;
            outcome.library_failed = cleanup_status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Obtain Lease cleanup failed");
        }
        release_created_identifier_copy(&key_id, &key_id_backing);
    }
    if (lease_res) kmipkit_client_batch_item_response_release(lease_res);
    if (create_res) kmipkit_client_batch_item_response_release(create_res);
    if (lease_resp) kmipkit_client_batch_response_release(lease_resp);
    if (create_resp) kmipkit_client_batch_response_release(create_resp);
    if (lease_item) kmipkit_client_batch_item_release(lease_item);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (response_ttlv) kmipkit_ttlv_structure_release(response_ttlv);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static kmip_execution_outcome_t execute_created_key_signature(kmip_live_client_t *client,
                                                               uint32_t operation,
                                                               bool expect_missing_parameters,
                                                               bool ecdsa,
                                                               bool fluent) {
    /* OASIS KMIP 2.0 §§6.1.49–6.1.50, 2.1 §§6.1.55–6.1.56, and §12.1. */
    bool verify = operation == KMIPKIT_ENUMERATION_OPERATION_SIGNATURE_VERIFY;
    const char *create_id = verify ? "verify-create-pair" : "sign-create-pair";
    const char *act_id = verify ? "verify-activate" : "sign-activate";
    const char *target_id_str = verify ? "verify-target" : "sign-target";
    const char *revoke_id = verify ? "verify-revoke" : "sign-revoke";
    const char *destroy_target_id = verify ? "verify-destroy-public" : "sign-destroy-private";
    const char *destroy_other_id = verify ? "verify-destroy-private" : "sign-destroy-public";
    const char *operation_name = verify ? "Signature Verify" : "Sign";
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *create_item = NULL, *act_item = NULL, *target_item = NULL;
    kmipkit_client_batch_response_t *create_resp = NULL, *act_resp = NULL, *target_resp = NULL;
    kmipkit_client_batch_item_response_t *create_res = NULL, *act_res = NULL, *target_res = NULL;
    kmipkit_ttlv_structure_t *common_attributes = NULL, *private_attributes = NULL;
    kmipkit_ttlv_structure_t *public_attributes = NULL, *parameters = NULL, *domain_parameters = NULL;
    kmipkit_ttlv_value_t *value = NULL, *data = NULL;
    kmipkit_unique_identifier_v1_t priv_id = {.struct_size = (uint32_t)sizeof(priv_id), .abi_version = 1};
    kmipkit_unique_identifier_v1_t pub_id = {.struct_size = (uint32_t)sizeof(pub_id), .abi_version = 1};
    char *priv_backing = NULL, *pub_backing = NULL;
    bool target_active = false;
    static const uint8_t signature_bytes[256] = {0};
    const kmipkit_byte_span_v1_t signature_data = {
        .data = signature_bytes, .length = ecdsa ? 64U : sizeof(signature_bytes)
    };
    int32_t status = kmipkit_ttlv_structure_create(&common_attributes);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        ecdsa ? KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_ECDSA :
                KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_RSA, &value);
    if (status == 0 && !append_ttlv_value(client, &common_attributes, UINT32_C(0x420028), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_integer(ecdsa ? 256 : 2048, &value);
    if (status == 0 && !append_ttlv_value(client, &common_attributes, UINT32_C(0x42002A), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (ecdsa && status == 0) status = kmipkit_ttlv_structure_create(&domain_parameters);
    if (ecdsa && status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_RECOMMENDED_CURVE_P_256, &value);
    if (ecdsa && status == 0 && !append_ttlv_value(client, &domain_parameters, UINT32_C(0x420075), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (ecdsa && status == 0 && !structure_into_value(client, &domain_parameters, &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (ecdsa && status == 0 && !append_ttlv_value(client, &common_attributes, UINT32_C(0x420029), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&private_attributes);
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_SIGN, &value);
    if (status == 0 && !append_ttlv_value(client, &private_attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&public_attributes);
    if (status == 0) status = kmipkit_ttlv_value_integer(
        (int32_t)KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_VERIFY, &value);
    if (status == 0 && !append_ttlv_value(client, &public_attributes, UINT32_C(0x42002C), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_create_key_pair(
        common_attributes, private_attributes, public_attributes, NULL, NULL, NULL, &create_item);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct %s key pair (status %d)", operation_name, status);
        goto cleanup;
    }
    kmipkit_client_batch_item_metadata_v2_t meta = {0};
    status = execute_single_typed_item(
        client, &create_item, create_id, true, &create_resp, &create_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_CREATE_KEY_PAIR, "signature Create Key Pair");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
        record_kmip_result(&outcome, &meta);
        goto cleanup;
    }
    uint8_t pair_present = 0;
    kmipkit_unique_identifier_v1_t raw_priv = {.struct_size = (uint32_t)sizeof(raw_priv), .abi_version = 1};
    kmipkit_unique_identifier_v1_t raw_pub = {.struct_size = (uint32_t)sizeof(raw_pub), .abi_version = 1};
    status = kmipkit_client_batch_item_response_create_key_pair(
        create_res, &pair_present, &raw_priv, &raw_pub);
    if (status != 0 || !pair_present ||
        !copy_text_unique_identifier(&raw_priv, &priv_id, &priv_backing) ||
        !copy_text_unique_identifier(&raw_pub, &pub_id, &pub_backing) ||
        same_text_identifier(&priv_id, &pub_id)) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit %s Create Key Pair did not return valid identifiers", operation_name);
        goto cleanup;
    }
    const kmipkit_unique_identifier_v1_t *target = verify ? &pub_id : &priv_id;
    status = kmipkit_client_batch_item_activate(target, &act_item);
    if (status == 0) status = execute_single_typed_item(
        client, &act_item, act_id, true, &act_resp, &act_res,
        &meta, &outcome, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, "signature Activate");
    if (status != 0) goto cleanup;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
        !activate_response_matches_created_key(act_res, target, &status)) {
        if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) record_kmip_result(&outcome, &meta);
        else outcome.library_failed = status != 0;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "controlled %s Activate failed (status=%u reason=%u)",
                 operation_name, meta.result_status, meta.result_reason);
        goto cleanup;
    }
    target_active = true;
    if (status == 0 && !expect_missing_parameters)
        status = kmipkit_ttlv_structure_create(&parameters);
    if (status == 0 && !expect_missing_parameters) status = kmipkit_ttlv_value_enumeration(
        ecdsa ? KMIPKIT_ENUMERATION_DIGITAL_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256 :
                KMIPKIT_ENUMERATION_DIGITAL_SIGNATURE_ALGORITHM_SHA_256_WITH_RSA_ENCRYPTION,
        &value);
    if (status == 0 && !expect_missing_parameters && !append_ttlv_value(
            client, &parameters, UINT32_C(0x42004E), &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = batch_crypto_secret_value(
        BATCH_CRYPTO_PLAINTEXT, sizeof(BATCH_CRYPTO_PLAINTEXT), &data);
    if (status == 0 && fluent) {
        kmipkit_crypto_operation_builder_t *builder = NULL;
        const kmipkit_byte_span_v1_t data_span = {
            .data = BATCH_CRYPTO_PLAINTEXT, .length = sizeof(BATCH_CRYPTO_PLAINTEXT)
        };
        status = verify ? kmipkit_signature_verify_builder_create(&builder) :
            kmipkit_sign_builder_create(&builder);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_unique_identifier(builder, target);
        if (status == 0 && parameters) status =
            kmipkit_crypto_operation_builder_set_cryptographic_parameters_structure(builder, parameters);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_data(builder, &data_span);
        if (status == 0 && verify) status =
            kmipkit_crypto_operation_builder_set_signature_data(builder, &signature_data);
        if (status == 0) status = kmipkit_crypto_operation_builder_build_batch_item(builder, &target_item);
        if (builder) kmipkit_crypto_operation_builder_release(builder);
    } else if (status == 0 && verify) status = kmipkit_client_batch_item_signature_verify(
        target, parameters, data, NULL, &signature_data, NULL, 0, 0, &target_item);
    else if (status == 0) status = kmipkit_client_batch_item_sign(
        target, parameters, data, NULL, NULL, 0, 0, &target_item);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not construct %s target request (status %d)", operation_name, status);
        goto cleanup;
    }
    status = execute_single_typed_item(
        client, &target_item, target_id_str, true, &target_resp, &target_res,
        &meta, &outcome, operation, operation_name);
    if (status != 0) goto cleanup;
    bool expected_sign_failure = expect_missing_parameters &&
        meta.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
        meta.has_result_reason &&
        meta.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_BAD_CRYPTOGRAPHIC_PARAMETERS;
    if (meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS && !expected_sign_failure) {
        record_kmip_result(&outcome, &meta);
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "controlled %s was rejected (status=%u reason=%u)",
                 operation_name, meta.result_status, meta.result_reason);
        goto cleanup;
    }
    bool valid = expect_missing_parameters
        ? (expected_sign_failure && created_key_sign_failure_response_is_empty(target_res, &status))
        : created_key_signature_response_matches(
            target_res, target, operation, ecdsa ? 0U : 256U, &status);
    outcome.success = valid;
    outcome.library_failed = status != 0;
    outcome.library_validated = status == 0;
    outcome.has_result_status_code = status == 0;
    outcome.result_status_code = expect_missing_parameters ?
        KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED :
        KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    outcome.has_result_reason_code = expect_missing_parameters;
    outcome.result_reason_code = expect_missing_parameters ?
        KMIPKIT_ENUMERATION_RESULT_REASON_BAD_CRYPTOGRAPHIC_PARAMETERS : 0;
    if (!valid) snprintf(outcome.result_reason, sizeof(outcome.result_reason),
        "KMIPKit %s response did not match the key pair or signature result", operation_name);

cleanup:
    {
        int32_t s_tgt = 0, s_oth = 0;
        const kmipkit_unique_identifier_v1_t *tgt_clean = verify ? &pub_id : &priv_id;
        const kmipkit_unique_identifier_v1_t *oth_clean = verify ? &priv_id : &pub_id;
        bool ok1 = cleanup_single_object_sequential(
            client, tgt_clean, target_active, revoke_id, destroy_target_id, &s_tgt);
        bool ok2 = cleanup_single_object_sequential(
            client, oth_clean, false, NULL, destroy_other_id, &s_oth);
        if (outcome.success && (!ok1 || !ok2)) {
            outcome.success = false;
            outcome.library_failed = (s_tgt != 0 || s_oth != 0);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit %s cleanup failed", operation_name);
        }
    }
    release_created_identifier_copy(&priv_id, &priv_backing);
    release_created_identifier_copy(&pub_id, &pub_backing);
    if (target_res) kmipkit_client_batch_item_response_release(target_res);
    if (act_res) kmipkit_client_batch_item_response_release(act_res);
    if (create_res) kmipkit_client_batch_item_response_release(create_res);
    if (target_resp) kmipkit_client_batch_response_release(target_resp);
    if (act_resp) kmipkit_client_batch_response_release(act_resp);
    if (create_resp) kmipkit_client_batch_response_release(create_resp);
    if (target_item) kmipkit_client_batch_item_release(target_item);
    if (act_item) kmipkit_client_batch_item_release(act_item);
    if (create_item) kmipkit_client_batch_item_release(create_item);
    if (common_attributes) kmipkit_ttlv_structure_release(common_attributes);
    if (private_attributes) kmipkit_ttlv_structure_release(private_attributes);
    if (public_attributes) kmipkit_ttlv_structure_release(public_attributes);
    if (parameters) kmipkit_ttlv_structure_release(parameters);
    if (domain_parameters) kmipkit_ttlv_structure_release(domain_parameters);
    if (data) kmipkit_ttlv_value_release(data);
    if (value) kmipkit_ttlv_value_release(value);
    return outcome;
}

static kmip_execution_outcome_t execute_logout_with_login_ticket(kmip_live_client_t *client) {
    /* OASIS KMIP 2.0 §6.1.29-§6.1.30; KMIP 2.1 §6.1.30-§6.1.31. */
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *login_item = NULL;
    kmipkit_client_batch_item_t *logout_item = NULL;
    kmipkit_client_batch_t *login_batch = NULL;
    kmipkit_client_batch_t *logout_batch = NULL;
    kmipkit_client_batch_response_t *login_response = NULL;
    kmipkit_client_batch_response_t *logout_response = NULL;
    kmipkit_client_batch_item_response_t *login_result = NULL;
    kmipkit_client_batch_item_response_t *logout_result = NULL;
    kmipkit_ttlv_structure_t *ticket = NULL;
    kmipkit_authentication_t *authentication = NULL;
    int32_t status = 0;
    uint64_t response_count = 0;
    uint8_t response_present = 0;
    uint8_t ticket_present = 0;
    uint32_t ticket_type = 0;
    kmipkit_byte_span_v1_t ticket_value = {0};
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };

    status = kmipkit_client_batch_item_login(0, 0, 1, 2, NULL, &login_item);
    if (status == 0) status = kmipkit_client_batch_create(&login_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(login_batch, &login_item);
    if (status == 0 && client->username_env[0] != '\0') {
        if (!create_authentication(client, &authentication)) {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not construct configured Username/Password authentication for Login");
            goto cleanup;
        }
        status = kmipkit_client_batch_set_authentication(login_batch, authentication);
        if (status != 0) {
            kmipkit_authentication_release(authentication);
            authentication = NULL;
        } else {
            authentication = NULL;
        }
    }
    if (status == 0) status = kmipkit_client_execute(
        client->client, &login_batch, client->limits, &login_response);
    if (status == 0) status = kmipkit_client_batch_response_item_count(
        login_response, &response_count);
    if (status == 0 && response_count == 1) status = kmipkit_client_batch_response_item_at(
        login_response, 0, &login_result);
    if (status != 0 || response_count != 1 || !login_result) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not complete the Login prerequisite for Logout (status %d)", status);
        goto cleanup;
    }
    status = kmipkit_client_batch_item_response_metadata_v2(login_result, &metadata);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not inspect the Login prerequisite result (status %d)", status);
        goto cleanup;
    }
    record_kmip_result(&outcome, &metadata);
    if (!outcome.success) {
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "server rejected the Login prerequisite for Logout (status=%u reason=%u)",
                 metadata.result_status, metadata.result_reason);
        goto cleanup;
    }
    status = kmipkit_client_batch_item_response_login(
        login_result, &response_present, &ticket_present, &ticket_type, &ticket_value);
    if (status == 0) status = kmipkit_client_batch_item_response_login_ttlv(
        login_result, &response_present, &ticket);
    if (status != 0 || !response_present || !ticket_present || !ticket ||
        ticket_type != KMIPKIT_ENUMERATION_TICKET_TYPE_LOGIN ||
        !ticket_value.data || ticket_value.length == 0) {
        outcome.library_failed = true;
        outcome.success = false;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit did not preserve a valid server-issued Login Ticket for Logout");
        goto cleanup;
    }

    outcome.library_validated = false;
    outcome.has_result_status_code = false;
    outcome.has_result_reason_code = false;
    outcome.success = false;
    status = kmipkit_client_batch_item_logout(ticket, &logout_item);
    if (status == 0) status = kmipkit_client_batch_create(&logout_batch);
    if (status == 0) status = kmipkit_client_batch_add_item(logout_batch, &logout_item);
    if (status == 0 && client->username_env[0] != '\0') {
        if (!create_authentication(client, &authentication)) {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not construct configured Username/Password authentication for Logout");
            goto cleanup;
        }
        status = kmipkit_client_batch_set_authentication(logout_batch, authentication);
        if (status != 0) {
            kmipkit_authentication_release(authentication);
            authentication = NULL;
        } else {
            authentication = NULL;
        }
    }
    if (status == 0) status = kmipkit_client_execute(
        client->client, &logout_batch, client->limits, &logout_response);
    if (status == 0) status = kmipkit_client_batch_response_item_count(
        logout_response, &response_count);
    if (status == 0 && response_count == 1) status = kmipkit_client_batch_response_item_at(
        logout_response, 0, &logout_result);
    if (status != 0 || response_count != 1 || !logout_result) {
        outcome.library_failed = true;
        outcome.success = false;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not complete Logout with the server-issued Ticket (status %d)", status);
        goto cleanup;
    }
    metadata.struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t);
    metadata.abi_version = 2;
    status = kmipkit_client_batch_item_response_metadata_v2(logout_result, &metadata);
    if (status != 0) {
        outcome.library_failed = true;
        outcome.success = false;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not inspect the Logout result (status %d)", status);
        goto cleanup;
    }
    record_kmip_result(&outcome, &metadata);
    if (!outcome.success) {
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "server returned KMIP Logout status=%u reason=%u",
                 metadata.result_status, metadata.result_reason);
        goto cleanup;
    }
    status = kmipkit_client_batch_item_response_logout(logout_result, &response_present);
    if (status == 0 && response_present) {
        uint8_t payload_present = 0;
        uint64_t payload_field_count = UINT64_MAX;
        kmipkit_ttlv_structure_t *raw_payload = NULL;
        kmipkit_ttlv_structure_view_t *payload_view = NULL;
        status = kmipkit_client_batch_item_response_raw_ttlv(
            logout_result, &payload_present, &raw_payload);
        if (status == 0 && payload_present && raw_payload) status =
            kmipkit_ttlv_structure_view(raw_payload, &payload_view);
        if (status == 0 && payload_view) status = kmipkit_ttlv_structure_view_item_count(
            payload_view, &payload_field_count);
        bool empty_success_payload = status == 0 && payload_present && raw_payload &&
            payload_view && payload_field_count == 0;
        if (payload_view) kmipkit_ttlv_structure_view_release(payload_view);
        if (raw_payload) kmipkit_ttlv_structure_release(raw_payload);
        if (!empty_success_payload) {
            outcome.library_failed = true;
            outcome.success = false;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Logout typed response did not preserve its empty success payload (status=%d present=%u fields=%llu)",
                     status, payload_present, (unsigned long long)payload_field_count);
            goto cleanup;
        }
    }
    if (status != 0 || !response_present) {
        outcome.library_failed = status != 0 || !response_present;
        outcome.success = false;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit did not expose a valid typed Logout response");
    }

cleanup:
    if (authentication) kmipkit_authentication_release(authentication);
    if (ticket) kmipkit_ttlv_structure_release(ticket);
    if (login_result) kmipkit_client_batch_item_response_release(login_result);
    if (logout_result) kmipkit_client_batch_item_response_release(logout_result);
    if (login_response) kmipkit_client_batch_response_release(login_response);
    if (logout_response) kmipkit_client_batch_response_release(logout_response);
    if (login_batch) kmipkit_client_batch_release(login_batch);
    if (logout_batch) kmipkit_client_batch_release(logout_batch);
    if (login_item) kmipkit_client_batch_item_release(login_item);
    if (logout_item) kmipkit_client_batch_item_release(logout_item);
    return outcome;
}

static int32_t build_fluent_create(uint32_t object_type, kmipkit_ttlv_structure_t *attributes,
                                    kmipkit_ttlv_structure_t *masks, kmipkit_client_batch_item_t **out) {
    kmipkit_create_builder_t *builder = NULL;
    int32_t status = kmipkit_create_builder_create(&builder);
    if (status == 0) status = kmipkit_create_builder_set_object_type(builder, object_type);
    if (status == 0) status = kmipkit_create_builder_set_attributes(builder, attributes);
    if (status == 0 && masks) status = kmipkit_create_builder_set_protection_storage_masks(builder, masks);
    if (status == 0) status = kmipkit_create_builder_build_batch_item(builder, out);
    kmipkit_create_builder_release(builder);
    return status;
}

static int32_t build_fluent_ping(kmipkit_client_batch_item_t **out) {
    kmipkit_ping_builder_t *builder = NULL;
    int32_t status = kmipkit_ping_builder_create(&builder);
    if (status == 0) status = kmipkit_ping_builder_build_batch_item(builder, out);
    kmipkit_ping_builder_release(builder);
    return status;
}

static int32_t build_fluent_query(uint32_t function, kmipkit_client_batch_item_t **out) {
    kmipkit_query_builder_t *builder = NULL;
    int32_t status = kmipkit_query_builder_create(&builder);
    if (status == 0) status = kmipkit_query_builder_add_function(builder, function);
    if (status == 0) status = kmipkit_query_builder_build_batch_item(builder, out);
    kmipkit_query_builder_release(builder);
    return status;
}

static int32_t build_fluent_discover_versions(
    kmipkit_protocol_version_v1_t offered, kmipkit_client_batch_item_t **out) {
    kmipkit_discover_versions_builder_t *builder = NULL;
    int32_t status = kmipkit_discover_versions_builder_create(&builder);
    if (status == 0) status = kmipkit_discover_versions_builder_add_version(builder, offered.major, offered.minor);
    if (status == 0) status = kmipkit_discover_versions_builder_build_batch_item(builder, out);
    kmipkit_discover_versions_builder_release(builder);
    return status;
}

static int32_t build_hash_request(kmip_live_client_t *client, bool fluent,
                                  kmipkit_client_batch_item_t **out) {
    static const uint8_t input[] = {0x61, 0x62, 0x63};
    kmipkit_ttlv_structure_t *parameters = NULL;
    kmipkit_ttlv_value_t *algorithm = NULL;
    kmipkit_ttlv_value_t *data = NULL;
    kmipkit_crypto_operation_builder_t *builder = NULL;
    int32_t status = kmipkit_ttlv_structure_create(&parameters);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_HASHING_ALGORITHM_SHA_256, &algorithm);
    if (status == 0 && !append_ttlv_value(client, &parameters, UINT32_C(0x420038), &algorithm))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_byte_string(client->limits, input, sizeof(input), &data);
    if (status == 0 && fluent) {
        status = kmipkit_hash_builder_create(&builder);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_cryptographic_parameters_structure(
            builder, parameters);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_data_value(builder, data);
        if (status == 0) status = kmipkit_crypto_operation_builder_build_batch_item(builder, out);
    } else if (status == 0) {
        status = kmipkit_client_batch_item_hash(parameters, data, NULL, 0, 0, out);
    }
    if (builder) kmipkit_crypto_operation_builder_release(builder);
    if (data) kmipkit_ttlv_value_release(data);
    if (algorithm) kmipkit_ttlv_value_release(algorithm);
    if (parameters) kmipkit_ttlv_structure_release(parameters);
    return status;
}

static const uint8_t expected_sha256[] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
    0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
    0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

static bool hash_response_matches_fixture(kmipkit_client_batch_item_response_t *item,
                                          int32_t *status) {
    uint8_t present = 0, data_present = 0, correlation_present = 0;
    kmipkit_byte_span_v1_t data = {0}, correlation = {0};
    *status = kmipkit_client_batch_item_response_hash(
        item, &present, &data_present, &data, &correlation_present, &correlation);
    if (*status != 0 || !present || !data_present || correlation_present || !data.data ||
        data.length != sizeof(expected_sha256) ||
        memcmp(data.data, expected_sha256, sizeof(expected_sha256)) != 0)
        return false;

    kmipkit_ttlv_structure_t *raw = NULL;
    *status = kmipkit_client_batch_item_response_hash_ttlv(item, &present, &raw);
    bool valid = *status == 0 && present && raw;
    if (raw) kmipkit_ttlv_structure_release(raw);
    return valid;
}

static int32_t build_fluent_locate(kmipkit_ttlv_structure_t *attributes,
                                    int32_t maximum, bool explicit_offset,
                                    kmipkit_client_batch_item_t **out) {
    kmipkit_locate_builder_t *builder = NULL;
    int32_t status = kmipkit_locate_builder_create(attributes, &builder);
    if (status == 0) status = kmipkit_locate_builder_set_maximum_items(builder, maximum);
    if (status == 0 && explicit_offset) status = kmipkit_locate_builder_set_offset_items(builder, 0);
    if (status == 0) status = kmipkit_locate_builder_build_batch_item(builder, out);
    if (builder) kmipkit_locate_builder_release(builder);
    return status;
}

static int32_t rotate_attribute_structure(kmip_live_client_t *client, const char *hex,
                                          kmipkit_ttlv_structure_t **output, uint32_t *tag) {
    uint8_t wire[256];
    const size_t length = strlen(hex);
    if (length < 16 || length > 2 * sizeof(wire) || length % 2 != 0) return KMIPKIT_ERROR_INVALID_INPUT;
    for (size_t index = 0; index < length / 2; ++index) {
        unsigned int value = 0;
        const char digits[] = {hex[2 * index], hex[2 * index + 1], '\0'};
        if (strspn(digits, "0123456789abcdefABCDEF") != 2 || sscanf(digits, "%2x", &value) != 1)
            return KMIPKIT_ERROR_INVALID_INPUT;
        wire[index] = (uint8_t)value;
    }
    *tag = ((uint32_t)wire[0] << 16) | ((uint32_t)wire[1] << 8) | wire[2];
    if (!(0x42016a <= *tag && *tag <= 0x42016f) && *tag != 0x420172)
        return KMIPKIT_ERROR_INVALID_INPUT;

    kmipkit_ttlv_item_t *item = NULL;
    kmipkit_ttlv_structure_t *empty = NULL;
    kmipkit_ttlv_decode_error_v1_t error = {.struct_size = sizeof(error), .abi_version = 1};
    int32_t status = kmipkit_ttlv_decode(wire, length / 2, &error, &item);
    if (status == 0) status = kmipkit_ttlv_structure_create(&empty);
    if (status == 0) {
        status = kmipkit_ttlv_structure_with_item(empty, item, client->limits, output);
        empty = NULL;
        item = NULL;
    }
    kmipkit_ttlv_item_release(item);
    kmipkit_ttlv_structure_release(empty);
    return status;
}

static int32_t build_bounded_locate(kmip_live_client_t *client, bool fluent,
                                    kmipkit_client_batch_item_t **out) {
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_ttlv_value_t *algorithm = NULL;
    int32_t status = kmipkit_ttlv_structure_create(&attributes);
    if (status == 0) status = kmipkit_ttlv_value_enumeration(
        KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, &algorithm);
    if (status == 0 && !append_ttlv_value(client, &attributes, UINT32_C(0x420028), &algorithm))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && fluent) {
        status = build_fluent_locate(attributes, 1, true, out);
    } else if (status == 0) {
        status = kmipkit_client_batch_item_locate(1, 1, 1, 0, 0, 0, 0, 0, attributes, out);
    }
    if (algorithm) kmipkit_ttlv_value_release(algorithm);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return status;
}

static bool bounded_locate_response(kmipkit_client_batch_item_response_t *item, int32_t *status) {
    uint8_t present = 0, payload_present = 0, count_present = 0;
    int32_t located_items = 0;
    uint64_t identifier_count = 0;
    *status = kmipkit_client_batch_item_response_locate(
        item, &present, &payload_present, &count_present, &located_items, &identifier_count);
    return *status == 0 && present && payload_present && identifier_count <= 1
        && (!count_present || located_items >= (int32_t)identifier_count);
}

static bool query_response_has_operations(kmipkit_client_batch_item_response_t *item,
                                          int32_t *status) {
    uint8_t present = 0;
    uint64_t field_count = 0;
    *status = kmipkit_client_batch_item_response_query_field_count(item, &present, &field_count);
    if (*status != 0 || !present) return false;
    bool operation_found = false;
    for (uint64_t index = 0; index < field_count; ++index) {
        uint8_t field_present = 0, field_kind = 0;
        uint32_t field_tag = 0, enumeration = 0;
        kmipkit_ttlv_item_t *field = NULL;
        *status = kmipkit_client_batch_item_response_query_field_at(
            item, index, &field_present, &field_tag, &field_kind, &enumeration, &field);
        if (field) kmipkit_ttlv_item_release(field);
        if (*status != 0 || !field_present) return false;
        if (field_tag == UINT32_C(0x42005C) && field_kind == 1 && enumeration != 0)
            operation_found = true;
    }
    return operation_found && query_response_ttlv_matches_field_count(item, field_count, status);
}

static bool parse_query_field_fixture(const kmip_test_case_t *test_case,
                                      uint32_t *function, uint32_t *tag) {
    char suffix = 0;
    unsigned parsed_function = 0, parsed_tag = 0;
    if (sscanf(test_case->query_function, "%u%c", &parsed_function, &suffix) != 1 ||
        sscanf(test_case->query_result_tag, "%u%c", &parsed_tag, &suffix) != 1 ||
        parsed_function == 0 || parsed_function > 0x0e || parsed_tag > 0xffffff)
        return false;
    *function = parsed_function;
    *tag = parsed_tag;
    return true;
}

static bool query_response_has_structure(kmipkit_client_batch_item_response_t *item,
                                         uint32_t tag, int32_t *status) {
    uint8_t present = 0;
    kmipkit_ttlv_structure_t *payload = NULL;
    kmipkit_ttlv_structure_view_t *view = NULL, *field = NULL;
    kmipkit_ttlv_value_view_t *value = NULL;
    uint64_t members = 0;
    *status = kmipkit_client_batch_item_response_query_ttlv(item, &present, &payload);
    if (*status == 0 && present) *status = kmipkit_ttlv_structure_view(payload, &view);
    bool valid = *status == 0 && view &&
        structure_view_find_value(view, tag, KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &value);
    if (valid) *status = kmipkit_ttlv_value_view_structure(value, &field);
    if (*status == 0 && field) *status = kmipkit_ttlv_structure_view_item_count(field, &members);
    if (field) kmipkit_ttlv_structure_view_release(field);
    if (value) kmipkit_ttlv_value_view_release(value);
    if (view) kmipkit_ttlv_structure_view_release(view);
    if (payload) kmipkit_ttlv_structure_release(payload);
    return valid && *status == 0 && members > 0;
}

static const uint8_t gcm_plaintext[16] = {
    'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
};
static const uint8_t gcm_iv[12] = {0};
static const uint8_t gcm_aad[] = "kmipkit authenticated data";

static uint32_t gcm_case_operation(const char *case_id) {
    if (strcmp(case_id, "test-crypto-encrypt-aes-256-gcm") == 0)
        return KMIPKIT_ENUMERATION_OPERATION_ENCRYPT;
    if (strcmp(case_id, "test-crypto-decrypt-aes-256-gcm") == 0 ||
        strcmp(case_id, "test-crypto-decrypt-aes-256-gcm-invalid-tag") == 0)
        return KMIPKIT_ENUMERATION_OPERATION_DECRYPT;
    return 0;
}

static void check_gcm_negative_result(kmip_execution_outcome_t *outcome) {
    outcome->success = outcome->library_validated && outcome->has_result_status_code &&
        outcome->result_status_code == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
        outcome->has_result_reason_code &&
        outcome->result_reason_code == KMIPKIT_ENUMERATION_RESULT_REASON_CRYPTOGRAPHIC_FAILURE;
}

static kmip_execution_outcome_t execute_typed_single_item(
    kmip_live_client_t *client, kmipkit_client_batch_item_t **request, uint32_t operation,
    kmipkit_client_batch_item_response_t **item) {
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_authentication_t *authentication = NULL;
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = sizeof(metadata), .abi_version = 2,
    };
    int32_t status = kmipkit_client_batch_create(&batch);
    if (status == 0 && client->username_env[0]) {
        if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
        else {
            status = kmipkit_client_batch_set_authentication(batch, authentication);
            if (status == 0) authentication = NULL;
        }
    }
    if (status == 0) status = kmipkit_client_batch_add_item(batch, request);
    if (status == 0) status = kmipkit_client_execute(client->client, &batch, client->limits, &response);
    uint64_t count = 0;
    if (status == 0) status = kmipkit_client_batch_response_item_count(response, &count);
    if (status == 0 && count == 1) status = kmipkit_client_batch_response_item_at(response, 0, item);
    if (status == 0 && *item) status = kmipkit_client_batch_item_response_metadata_v2(*item, &metadata);
    if (status == 0 && metadata.operation == operation) record_kmip_result(&outcome, &metadata);
    else {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason), "Invalid single-item exchange response.");
    }
    if (authentication) kmipkit_authentication_release(authentication);
    if (response) kmipkit_client_batch_response_release(response);
    if (batch) kmipkit_client_batch_release(batch);
    return outcome;
}

static int register_hex_digit(char digit) {
    if (digit >= '0' && digit <= '9') return digit - '0';
    if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
    return -1;
}

static int32_t decode_register_fixture(const char *hex, kmip_live_client_t *client,
                                       kmipkit_ttlv_item_t **item) {
    uint8_t wire[768];
    const size_t length = strlen(hex);
    if (length == 0 || length % 2 != 0 || length / 2 > sizeof(wire)) return KMIPKIT_ERROR_INVALID_INPUT;
    for (size_t i = 0; i < length / 2; ++i) {
        const int high = register_hex_digit(hex[2 * i]);
        const int low = register_hex_digit(hex[2 * i + 1]);
        if (high < 0 || low < 0) return KMIPKIT_ERROR_INVALID_INPUT;
        wire[i] = (uint8_t)(high * 16 + low);
    }
    kmipkit_ttlv_decode_error_v1_t error = {.struct_size = sizeof(error), .abi_version = 1};
    return kmipkit_ttlv_decode_with_limits(wire, (uint64_t)(length / 2), client->limits, &error, item);
}

static uint32_t transparent_register_type(const kmip_test_case_t *test_case) {
    if (strcmp(test_case->register_object_type, "2") == 0) return 2;
    if (strcmp(test_case->register_object_type, "3") == 0) return 3;
    if (strcmp(test_case->register_object_type, "4") == 0) return 4;
    return 0;
}

static int32_t register_attributes_from_item(kmip_live_client_t *client, kmipkit_ttlv_item_t *item,
                                             kmipkit_ttlv_structure_t **attributes) {
    kmipkit_ttlv_item_view_t *source = NULL;
    kmipkit_ttlv_value_view_t *value = NULL;
    kmipkit_ttlv_structure_view_t *fields = NULL;
    uint64_t count = 0;
    int32_t status = kmipkit_ttlv_item_view_from_item(item, &source);
    if (status == 0 && !item_view_has_tag(source, 0x420125, KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &value))
        status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_view_structure(value, &fields);
    if (status == 0) status = kmipkit_ttlv_structure_view_item_count(fields, &count);
    if (status == 0) status = kmipkit_ttlv_structure_create(attributes);
    for (uint64_t i = 0; status == 0 && i < count; ++i) {
        kmipkit_ttlv_item_view_t *field = NULL;
        kmipkit_ttlv_item_t *copy = NULL;
        status = kmipkit_ttlv_structure_view_item_at(fields, i, &field);
        if (status == 0) status = kmipkit_ttlv_item_view_copy(field, &copy);
        if (status == 0) {
            kmipkit_ttlv_structure_t *previous = *attributes;
            *attributes = NULL;
            status = kmipkit_ttlv_structure_with_item(previous, copy, client->limits, attributes);
            copy = NULL;
        }
        kmipkit_ttlv_item_release(copy);
        kmipkit_ttlv_item_view_release(field);
    }
    kmipkit_ttlv_structure_view_release(fields);
    kmipkit_ttlv_value_view_release(value);
    kmipkit_ttlv_item_view_release(source);
    return status;
}

static bool matches_registered_attribute(kmipkit_ttlv_structure_view_t *attrs,
                                         const kmip_test_case_t *test_case) {
    const char *expected[] = {test_case->attribute_vendor_identification,
                             test_case->attribute_reference_name, test_case->register_attribute_value};
    const uint32_t tags[] = {0x42009d, 0x42000a, 0x42000b};
    uint64_t count = 0;
    if (!attrs || kmipkit_ttlv_structure_view_item_count(attrs, &count) != 0) return false;
    for (uint64_t index = 0; index < count; ++index) {
        kmipkit_ttlv_item_view_t *item = NULL;
        kmipkit_ttlv_value_view_t *value = NULL;
        kmipkit_ttlv_structure_view_t *fields = NULL;
        uint64_t field_count = 0;
        bool match = kmipkit_ttlv_structure_view_item_at(attrs, index, &item) == 0 &&
            item_view_has_tag(item, 0x420008, KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &value) &&
            kmipkit_ttlv_value_view_structure(value, &fields) == 0 &&
            kmipkit_ttlv_structure_view_item_count(fields, &field_count) == 0 && field_count == 3;
        for (size_t i = 0; match && i < 3; ++i) {
            match = structure_view_has_text(fields, tags[i], (const uint8_t *)expected[i], strlen(expected[i]));
        }
        kmipkit_ttlv_structure_view_release(fields);
        kmipkit_ttlv_value_view_release(value);
        kmipkit_ttlv_item_view_release(item);
        if (match) return true;
    }
    return false;
}

static kmip_execution_outcome_t read_registered_attribute(
    kmip_live_client_t *client, const kmip_test_case_t *test_case,
    const kmipkit_unique_identifier_v1_t *id, bool fluent) {
    kmip_execution_outcome_t outcome = {.executed = true, .library_failed = true};
    kmipkit_client_batch_item_t *request = NULL;
    kmipkit_client_batch_item_response_t *response = NULL;
    kmipkit_ttlv_structure_t *attrs = NULL;
    kmipkit_ttlv_structure_view_t *view = NULL;
    const kmipkit_attribute_reference_v1_t reference = KMIPKIT_ATTR_REF_CUSTOM(
        test_case->attribute_vendor_identification, test_case->attribute_reference_name);
    int32_t status;
    if (fluent) {
        kmipkit_fluent_get_attributes_params_t params = KMIPKIT_FLUENT_GET_ATTRIBUTES_PARAMS_INIT;
        params.has_unique_identifier = 1;
        params.unique_identifier = *id;
        params.attribute_references = &reference;
        params.attribute_reference_count = 1;
        status = kmipkit_fluent_item_get_attributes(&params, &request);
    } else {
        status = kmipkit_client_batch_item_get_attributes(id, &reference, 1, &request);
    }
    if (status == 0) {
        outcome = execute_typed_single_item(client, &request, KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES, &response);
    }
    if (outcome.success) {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t observed = {.struct_size = sizeof(observed), .abi_version = 1};
        status = kmipkit_client_batch_item_response_get_attributes(response, &present, &observed, &attrs);
        if (status != 0 || !present || !same_text_identifier(id, &observed) || !attrs ||
            kmipkit_ttlv_structure_view(attrs, &view) != 0 || !matches_registered_attribute(view, test_case)) {
            outcome.success = false;
        }
    }
    if (!outcome.success && !outcome.result_reason[0])
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Get Attributes did not return the registered vendor value.");
    kmipkit_ttlv_structure_view_release(view);
    kmipkit_ttlv_structure_release(attrs);
    kmipkit_client_batch_item_response_release(response);
    kmipkit_client_batch_item_release(request);
    return outcome;
}

static kmip_execution_outcome_t execute_typed_transparent_register(
    kmip_live_client_t *client, const kmip_test_case_t *test_case, bool fluent) {
    const uint32_t operation = KMIPKIT_ENUMERATION_OPERATION_REGISTER;
    kmip_execution_outcome_t outcome = {.executed = true, .library_failed = true};
    kmipkit_ttlv_item_t *object = NULL, *attribute_item = NULL;
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *request = NULL;
    kmipkit_client_batch_item_response_t *response = NULL, *destroyed = NULL;
    kmipkit_fluent_result_t result = {0};
    const uint32_t object_type = transparent_register_type(test_case);
    int32_t status = object_type == 0 ? KMIPKIT_ERROR_INVALID_INPUT :
        decode_register_fixture(test_case->register_object_ttlv, client, &object);
    if (status == 0) status = decode_register_fixture(test_case->register_attributes_ttlv, client, &attribute_item);
    if (status == 0) status = register_attributes_from_item(client, attribute_item, &attributes);
    if (status == 0 && fluent && !client->username_env[0]) {
        kmipkit_fluent_register_params_t params = KMIPKIT_FLUENT_REGISTER_PARAMS_INIT;
        params.object_type = object_type;
        params.attributes = attributes;
        params.object = object;
        params.limits = client->limits;
        status = kmipkit_fluent_register_outcome(client->client, &params, &result);
        if (status == 0) {
            kmipkit_client_batch_item_metadata_v2_t metadata = {
                .struct_size = sizeof(metadata), .abi_version = 2
            };
            status = kmipkit_client_batch_item_response_metadata_v2(result.item, &metadata);
            if (status == 0 && metadata.operation == operation) {
                record_kmip_result(&outcome, &metadata);
                outcome.library_failed = false;
            }
        }
    } else if (status == 0) {
        if (fluent) {
            kmipkit_fluent_register_params_t params = KMIPKIT_FLUENT_REGISTER_PARAMS_INIT;
            params.object_type = object_type;
            params.attributes = attributes;
            params.object = object;
            status = kmipkit_fluent_item_register(&params, &request);
        } else {
            kmipkit_register_request_t *payload = NULL;
            status = kmipkit_register_request_create(object_type, attributes, object, &payload);
            attributes = NULL;
            object = NULL;
            if (status == 0) status = kmipkit_client_batch_item_register(payload, &request);
        }
        if (status == 0) outcome = execute_typed_single_item(client, &request, operation, &response);
    }

    if (outcome.success) {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t id = {.struct_size = sizeof(id), .abi_version = 1};
        kmipkit_client_batch_item_response_t *registered = response ? response : result.item;
        status = kmipkit_client_batch_item_response_register(registered, &present, &id);
        if (status == 0 && present && test_case->register_attribute_value[0])
            outcome = read_registered_attribute(client, test_case, &id, fluent);
        if (status == 0 && present) status = kmipkit_client_batch_item_destroy(&id, &request);
        if (status == 0 && present) {
            const kmip_execution_outcome_t cleanup = execute_typed_single_item(
                client, &request, KMIPKIT_ENUMERATION_OPERATION_DESTROY, &destroyed);
            if (!cleanup.success || !destroy_response_matches_key(destroyed, &id, &status))
                status = KMIPKIT_ERROR_INVALID_INPUT;
        }
        if (status != 0 || !present) {
            outcome.success = false;
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "Could not verify and destroy the transparent Register fixture.");
        }
    } else if (outcome.library_failed && !outcome.result_reason[0]) {
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Could not construct or execute the transparent Register recipe (status=%d).", status);
    }
    kmipkit_client_batch_item_response_release(destroyed);
    kmipkit_client_batch_item_response_release(response);
    kmipkit_fluent_result_release(&result);
    kmipkit_client_batch_item_release(request);
    kmipkit_ttlv_structure_release(attributes);
    kmipkit_ttlv_item_release(attribute_item);
    kmipkit_ttlv_item_release(object);
    return outcome;
}

static bool key_block_case(const char *case_id) {
    return strcmp(case_id, "test-op-get-transparent-symmetric-key") == 0 ||
        strcmp(case_id, "test-op-get-wrapped-symmetric-key") == 0;
}

static uint32_t asymmetric_key_format(const char *case_id) {
    if (strcmp(case_id, "test-op-get-transparent-rsa-private-key") == 0) return 10;
    if (strcmp(case_id, "test-op-get-transparent-rsa-public-key") == 0) return 11;
    if (strcmp(case_id, "test-op-get-transparent-ec-private-key") == 0) return 20;
    if (strcmp(case_id, "test-op-get-transparent-ec-public-key") == 0) return 21;
    return 0;
}

static bool append_key_block_number(kmip_live_client_t *client, kmipkit_ttlv_structure_t **fields,
    uint32_t tag, uint32_t actual, bool enumeration) {
    kmipkit_ttlv_value_t *value = NULL;
    int32_t status = enumeration ? kmipkit_ttlv_value_enumeration(actual, &value)
                                 : kmipkit_ttlv_value_integer((int32_t)actual, &value);
    bool appended = status == 0 && append_ttlv_value(client, fields, tag, &value);
    if (value) kmipkit_ttlv_value_release(value);
    return appended;
}

static bool create_get_wrapping_spec(kmip_live_client_t *client,
    const uint8_t *identifier, uint64_t length, kmipkit_ttlv_structure_t **out) {
    kmipkit_ttlv_structure_t *spec = NULL, *key = NULL, *parameters = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    bool valid = identifier && length &&
        kmipkit_ttlv_structure_create(&spec) == 0 && kmipkit_ttlv_structure_create(&key) == 0 &&
        kmipkit_ttlv_structure_create(&parameters) == 0 &&
        append_key_block_number(client, &spec, 0x42009e, 1, true) &&
        kmipkit_ttlv_value_text_string(client->limits, identifier, length, &value) == 0 &&
        append_ttlv_value(client, &key, 0x420094, &value) &&
        append_key_block_number(client, &parameters, 0x420011, 12, true) &&
        structure_into_value(client, &parameters, &value) && append_ttlv_value(client, &key, 0x42002b, &value) &&
        structure_into_value(client, &key, &value) && append_ttlv_value(client, &spec, 0x420036, &value) &&
        append_key_block_number(client, &spec, 0x4200a3, 1, true);
    if (parameters) kmipkit_ttlv_structure_release(parameters);
    if (key) kmipkit_ttlv_structure_release(key);
    if (value) kmipkit_ttlv_value_release(value);
    if (!valid && spec) kmipkit_ttlv_structure_release(spec);
    *out = valid ? spec : NULL;
    return valid;
}

static bool key_block_structure(kmipkit_ttlv_structure_view_t *fields, uint32_t tag,
    kmipkit_ttlv_structure_view_t **out) {
    kmipkit_ttlv_value_view_t *value = NULL;
    bool valid = structure_view_find_value(fields, tag, KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &value) &&
        kmipkit_ttlv_value_view_structure(value, out) == 0;
    if (value) kmipkit_ttlv_value_view_release(value);
    return valid;
}

static bool key_block_number_is(kmipkit_ttlv_structure_view_t *fields, uint32_t tag,
    uint32_t expected, bool enumeration) {
    kmipkit_ttlv_value_view_t *value = NULL;
    uint32_t actual_enum = 0;
    int32_t actual_int = 0;
    bool valid = structure_view_find_value(fields, tag,
        enumeration ? KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION : KMIPKIT_TTLV_ITEM_TYPE_INTEGER, &value);
    if (valid) valid = enumeration
        ? kmipkit_ttlv_value_view_enumeration(value, &actual_enum) == 0 && actual_enum == expected
        : kmipkit_ttlv_value_view_integer(value, &actual_int) == 0 && actual_int == (int32_t)expected;
    if (value) kmipkit_ttlv_value_view_release(value);
    return valid;
}

static bool key_block_bytes_match(kmipkit_ttlv_structure_view_t *fields, uint32_t tag,
    const uint8_t *expected, uint64_t length) {
    kmipkit_ttlv_value_view_t *view = NULL;
    uint64_t actual_length = 0;
    bool valid = structure_view_find_value(fields, tag,
        expected ? KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING : KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &view) &&
        kmipkit_ttlv_value_view_byte_length(view, &actual_length) == 0 && actual_length == length;
    for (uint64_t index = 0; valid && expected && index < length; ++index) {
        uint8_t byte = 0;
        valid = kmipkit_ttlv_value_view_byte_at(view, index, &byte) == 0 && byte == expected[index];
    }
    if (view) kmipkit_ttlv_value_view_release(view);
    return valid;
}

static uint64_t key_block_integer_length(kmipkit_ttlv_structure_view_t *fields, uint32_t tag) {
    kmipkit_ttlv_value_view_t *value = NULL;
    uint64_t length = 0;
    if (structure_view_find_value(fields, tag, KMIPKIT_TTLV_ITEM_TYPE_BIG_INTEGER, &value))
        (void)kmipkit_ttlv_value_view_byte_length(value, &length);
    if (value) kmipkit_ttlv_value_view_release(value);
    return length;
}

static bool key_block_material_matches(kmipkit_ttlv_structure_view_t *fields, uint32_t format) {
    if (format == 7) return key_block_bytes_match(fields, 0x42003f, NULL, 32);
    if (format >= 20) {
        if (!key_block_number_is(fields, 0x420075, 7, true)) return false;
        if (format == 21) return key_block_bytes_match(fields, 0x420072, NULL, 65);
        uint64_t scalar = key_block_integer_length(fields, 0x42002e);
        return scalar > 0 && scalar <= 40;
    }
    uint64_t modulus = key_block_integer_length(fields, 0x420052);
    return (modulus == 256 || modulus == 264) &&
        key_block_integer_length(fields, format == 10 ? 0x420063 : 0x42006c) != 0;
}

static bool fixture_key_block_matches(kmipkit_ttlv_structure_view_t *object,
    const uint8_t *wrapper, uint64_t wrapper_length, uint32_t format) {
    kmipkit_ttlv_structure_view_t *symmetric = NULL, *block = NULL, *value = NULL, *nested = NULL;
    bool public_key = format == 11 || format == 21;
    uint32_t tag = format == 7 ? 0x42008f : public_key ? 0x42006d : 0x420064;
    uint32_t bits = format == 10 || format == 11 ? 2048 : 256;
    bool valid = key_block_structure(object, tag, &symmetric) &&
        key_block_structure(symmetric, 0x420040, &block) &&
        key_block_number_is(block, 0x42002a, bits, false);
    if (valid) valid = format >= 20
        ? key_block_number_is(block, 0x420028, 26, true) || key_block_number_is(block, 0x420028, 14, true)
            || key_block_number_is(block, 0x420028, 6, true)
        : key_block_number_is(block, 0x420028, format == 7 ? 3 : 4, true);
    if (valid && wrapper) {
        valid = key_block_bytes_match(block, 0x420045, NULL, 40) &&
            key_block_structure(block, 0x420046, &value) &&
            key_block_number_is(value, 0x42009e, 1, true) && key_block_number_is(value, 0x4200a3, 1, true) &&
            key_block_structure(value, 0x420036, &nested) &&
            key_block_bytes_match(nested, 0x420094, wrapper, wrapper_length);
    } else if (valid) {
        kmipkit_ttlv_structure_view_t *wrapping = NULL;
        valid = !key_block_structure(block, 0x420046, &wrapping) &&
            key_block_number_is(block, 0x420042, format, true) && key_block_structure(block, 0x420045, &value) &&
            key_block_structure(value, 0x420043, &nested) && key_block_material_matches(nested, format);
        if (wrapping) kmipkit_ttlv_structure_view_release(wrapping);
    }
    if (nested) kmipkit_ttlv_structure_view_release(nested);
    if (value) kmipkit_ttlv_structure_view_release(value);
    if (block) kmipkit_ttlv_structure_view_release(block);
    if (symmetric) kmipkit_ttlv_structure_view_release(symmetric);
    return valid;
}

static bool make_key_block_attributes(kmip_live_client_t *client, uint32_t mask,
    kmipkit_ttlv_structure_t **attributes) {
    kmipkit_ttlv_value_t *value = NULL;
    bool valid = create_cryptographic_key_attributes(client, 3, 256, attributes) &&
        append_key_block_number(client, attributes, 0x42002c, mask, false) &&
        kmipkit_ttlv_value_boolean(1, &value) == 0 &&
        append_ttlv_value(client, attributes, 0x420122, &value);
    if (value) kmipkit_ttlv_value_release(value);
    return valid;
}

static bool create_typed_key_block_fixture(kmip_live_client_t *client, uint32_t mask,
    bool fluent, kmipkit_unique_identifier_v1_t *id,
    kmipkit_client_batch_item_response_t **created) {
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_client_batch_item_t *request = NULL;
    uint32_t object_type = 0;
    uint8_t present = 0;
    bool valid = make_key_block_attributes(client, mask, &attributes);
    if (valid && fluent) {
        const kmipkit_fluent_create_params_t params = {
            .object_type = 2, .attributes = attributes,
        };
        valid = kmipkit_fluent_item_create(&params, &request) == 0;
    } else if (valid) {
        valid = kmipkit_client_batch_item_create(2, attributes, NULL, &request) == 0;
    }
    valid = valid &&
        execute_typed_single_item(client, &request, 1, created).success &&
        kmipkit_client_batch_item_response_create(*created, &present, &object_type, id) == 0 &&
        present && object_type == 2 && id->text_data && id->text_length;
    if (request) kmipkit_client_batch_item_release(request);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return valid;
}

static bool cleanup_typed_key_block(kmip_live_client_t *client,
    const kmipkit_unique_identifier_v1_t *id, bool active, bool fluent) {
    if (!id->text_data || !id->text_length) return true;
    kmipkit_client_batch_item_t *request = NULL;
    kmipkit_client_batch_item_response_t *response = NULL;
    if (active) {
        if (fluent) (void)build_fluent_revocation_item(id, &request);
        else (void)create_revocation_item(id, &request);
        if (request) (void)execute_typed_single_item(client, &request, 0x13, &response);
    }
    if (request) kmipkit_client_batch_item_release(request);
    if (response) kmipkit_client_batch_item_response_release(response);
    request = NULL;
    response = NULL;
    if (fluent) {
        const kmipkit_fluent_destroy_params_t params = {
            .has_unique_identifier = 1, .unique_identifier = *id,
        };
        (void)kmipkit_fluent_item_destroy(&params, &request);
    } else {
        (void)kmipkit_client_batch_item_destroy(id, &request);
    }
    bool destroyed = request &&
        execute_typed_single_item(client, &request, 0x14, &response).success;
    if (request) kmipkit_client_batch_item_release(request);
    if (response) kmipkit_client_batch_item_response_release(response);
    return destroyed;
}

static kmip_execution_outcome_t execute_typed_key_block(kmip_live_client_t *client, bool wrapped, bool fluent) {
    kmipkit_client_batch_item_response_t *owned = NULL, *wrapping = NULL, *result = NULL;
    kmipkit_client_batch_item_t *request = NULL;
    kmipkit_ttlv_structure_t *spec = NULL, *object = NULL;
    kmipkit_ttlv_structure_view_t *view = NULL;
    kmipkit_unique_identifier_v1_t id = {.struct_size = sizeof(id), .abi_version = 1},
        wrapper = {.struct_size = sizeof(wrapper), .abi_version = 1},
        returned = {.struct_size = sizeof(returned), .abi_version = 1};
    uint8_t present = 0, payload_present = 0;
    uint32_t object_type = 0;
    bool active = false;
    kmip_execution_outcome_t out = outcome_not_run("The prerequisite Create request failed.");
    if (!create_typed_key_block_fixture(client, 12, fluent, &id, &owned) ||
        (wrapped && !create_typed_key_block_fixture(client, 48, fluent, &wrapper, &wrapping))) goto cleanup;
    if (wrapped) {
        out = outcome_not_run("The prerequisite Activate request failed.");
        if (fluent) {
            const kmipkit_fluent_activate_params_t params = {
                .has_unique_identifier = 1, .unique_identifier = wrapper,
            };
            if (kmipkit_fluent_item_activate(&params, &request) != 0) goto cleanup;
        } else if (kmipkit_client_batch_item_activate(&wrapper, &request) != 0) goto cleanup;
        kmip_execution_outcome_t activation = execute_typed_single_item(client, &request, 0x12, &result);
        active = activation.success;
        if (!active || kmipkit_client_batch_item_response_activate(result, &present, &returned) != 0 ||
            !present || !same_text_identifier(&wrapper, &returned)) goto cleanup;
        kmipkit_client_batch_item_response_release(result);
        result = NULL;
        if (!create_get_wrapping_spec(client, wrapper.text_data, wrapper.text_length, &spec)) goto cleanup;
    }
    out = outcome_not_run("Could not construct the Key Block Get request.");
    if (fluent) {
        const kmipkit_fluent_get_params_t params = {
            .has_unique_identifier = 1, .unique_identifier = id,
            .has_key_format_type = wrapped ? 0 : 1, .key_format_type = 7,
            .key_wrapping_specification = spec,
        };
        if (kmipkit_fluent_item_get(&params, &request) != 0) goto cleanup;
    } else if (kmipkit_client_batch_item_get(
            &id, wrapped ? 0 : 1, wrapped ? 0 : 7, 0, 0, 0, 0, spec, &request) != 0) goto cleanup;
    out = execute_typed_single_item(client, &request, 0x0a, &result);
    if (out.success) {
        out.success = kmipkit_client_batch_item_response_get(
            result, &present, &payload_present, &object_type, &returned, &object) == 0 &&
            present && payload_present && object_type == 2 && same_text_identifier(&id, &returned) &&
            kmipkit_ttlv_structure_view(object, &view) == 0 &&
            fixture_key_block_matches(view, wrapper.text_data, wrapper.text_length, 7);
        if (!out.success) snprintf(out.result_reason, sizeof(out.result_reason), "Get returned an unexpected Key Block.");
    }

cleanup:
    if (request) kmipkit_client_batch_item_release(request);
    if (spec) kmipkit_ttlv_structure_release(spec);
    if (view) kmipkit_ttlv_structure_view_release(view);
    if (object) kmipkit_ttlv_structure_release(object);
    if (result) kmipkit_client_batch_item_response_release(result);
    bool wrapping_destroyed = cleanup_typed_key_block(client, &wrapper, active, fluent);
    bool target_destroyed = cleanup_typed_key_block(client, &id, false, fluent);
    if (!wrapping_destroyed || !target_destroyed) {
        out.success = false;
        snprintf(out.result_reason, sizeof(out.result_reason), "Could not destroy a Key Block fixture.");
    }
    if (wrapping) kmipkit_client_batch_item_response_release(wrapping);
    if (owned) kmipkit_client_batch_item_response_release(owned);
    return out;
}

static bool asymmetric_key_attributes(kmip_live_client_t *client, uint32_t format,
    kmipkit_ttlv_structure_t *attributes[3]) {
    bool ec = format >= 20;
    kmipkit_ttlv_structure_t *domain = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    bool valid = create_cryptographic_key_attributes(client, ec ? 26 : 4, ec ? 256 : 2048, &attributes[0]);
    if (valid && ec) valid = kmipkit_ttlv_structure_create(&domain) == 0 &&
        append_key_block_number(client, &domain, 0x420075, 7, true) &&
        structure_into_value(client, &domain, &value) &&
        append_ttlv_value(client, &attributes[0], 0x420029, &value);
    for (size_t index = 1; valid && index < 3; ++index) {
        valid = kmipkit_ttlv_structure_create(&attributes[index]) == 0 &&
            append_key_block_number(client, &attributes[index], 0x42002c, (uint32_t)index, false) &&
            kmipkit_ttlv_value_boolean(1, &value) == 0 &&
            append_ttlv_value(client, &attributes[index], 0x420122, &value);
    }
    if (domain) kmipkit_ttlv_structure_release(domain);
    if (value) kmipkit_ttlv_value_release(value);
    return valid;
}

static kmip_execution_outcome_t execute_typed_asymmetric_key(
    kmip_live_client_t *client, uint32_t format, bool fluent) {
    kmipkit_ttlv_structure_t *attributes[3] = {NULL}, *object = NULL;
    kmipkit_ttlv_structure_view_t *view = NULL;
    kmipkit_client_batch_item_t *request = NULL;
    kmipkit_client_batch_item_response_t *created = NULL, *response = NULL;
    kmipkit_unique_identifier_v1_t private_id = {.struct_size = sizeof(private_id), .abi_version = 1},
        public_id = {.struct_size = sizeof(public_id), .abi_version = 1},
        returned = {.struct_size = sizeof(returned), .abi_version = 1};
    uint8_t present = 0, payload_present = 0;
    uint32_t object_type = 0;
    bool public_key = format == 11 || format == 21;
    const kmipkit_unique_identifier_v1_t *target = public_key ? &public_id : &private_id;
    kmip_execution_outcome_t outcome = outcome_not_run("The prerequisite Create Key Pair failed.");
    if (!asymmetric_key_attributes(client, format, attributes)) goto cleanup;
    if (fluent) {
        const kmipkit_fluent_create_key_pair_params_t params = {
            .common_attributes = attributes[0], .private_key_attributes = attributes[1],
            .public_key_attributes = attributes[2],
        };
        if (kmipkit_fluent_item_create_key_pair(&params, &request) != 0) goto cleanup;
    } else if (kmipkit_client_batch_item_create_key_pair(
            attributes[0], attributes[1], attributes[2], NULL, NULL, NULL, &request) != 0) goto cleanup;
    if (
        !execute_typed_single_item(client, &request, 2, &created).success ||
        kmipkit_client_batch_item_response_create_key_pair(created, &present, &private_id, &public_id) != 0 ||
        !present || !private_id.text_data || !private_id.text_length || !public_id.text_data ||
        !public_id.text_length || same_text_identifier(&private_id, &public_id))
        goto cleanup;
    outcome = outcome_not_run("Could not construct the transparent key Get request.");
    if (fluent) {
        const kmipkit_fluent_get_params_t params = {
            .has_unique_identifier = 1, .unique_identifier = *target,
            .has_key_format_type = 1, .key_format_type = format,
        };
        if (kmipkit_fluent_item_get(&params, &request) != 0) goto cleanup;
    } else if (kmipkit_client_batch_item_get(target, 1, format, 0, 0, 0, 0, NULL, &request) != 0)
        goto cleanup;
    outcome = execute_typed_single_item(client, &request, 0x0a, &response);
    if (outcome.success) {
        outcome.success = kmipkit_client_batch_item_response_get(
            response, &present, &payload_present, &object_type, &returned, &object) == 0 &&
            present && payload_present && object_type == (public_key ? 3U : 4U) &&
            same_text_identifier(target, &returned) && kmipkit_ttlv_structure_view(object, &view) == 0 &&
            fixture_key_block_matches(view, NULL, 0, format);
        if (!outcome.success) snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                                       "Get returned unexpected transparent key material.");
    }

cleanup:
    if (request) kmipkit_client_batch_item_release(request);
    if (view) kmipkit_ttlv_structure_view_release(view);
    if (object) kmipkit_ttlv_structure_release(object);
    if (response) kmipkit_client_batch_item_response_release(response);
    bool cleanup_private = cleanup_typed_key_block(client, &private_id, false, fluent);
    bool cleanup_public = cleanup_typed_key_block(client, &public_id, false, fluent);
    if (!cleanup_private || !cleanup_public) {
        outcome.success = false;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason), "Could not destroy an asymmetric fixture key.");
    }
    if (created) kmipkit_client_batch_item_response_release(created);
    for (size_t index = 0; index < 3; ++index)
        if (attributes[index]) kmipkit_ttlv_structure_release(attributes[index]);
    return outcome;
}

static int32_t build_typed_gcm_request(kmip_live_client_t *client, bool fluent,
    const kmipkit_unique_identifier_v1_t *identifier, const kmipkit_byte_span_v1_t *input,
    const kmipkit_byte_span_v1_t *tag, kmipkit_client_batch_item_t **request) {
    const kmipkit_byte_span_v1_t iv = {.data = gcm_iv, .length = sizeof(gcm_iv)};
    const kmipkit_byte_span_v1_t aad = {.data = gcm_aad, .length = sizeof(gcm_aad) - 1};
    const kmipkit_cryptographic_parameters_fields_v1_t fields = {
        .struct_size = sizeof(fields), .abi_version = 1,
        .block_cipher_mode_present = 1, .block_cipher_mode = 9,
        .padding_method_present = 1, .padding_method = 1,
        .iv_length_present = 1, .iv_length = 96,
        .tag_length_present = 1, .tag_length = 16,
    };
    kmipkit_cryptographic_parameters_t *typed = NULL;
    kmipkit_ttlv_structure_t *parameters = NULL;
    kmipkit_ttlv_value_t *data = NULL;
    kmipkit_crypto_operation_builder_t *builder = NULL;
    int32_t status = kmipkit_cryptographic_parameters_from_fields_v1(&fields, &typed);
    if (fluent) {
        if (status == 0) status = tag ? kmipkit_decrypt_builder_create(&builder) :
                                       kmipkit_encrypt_builder_create(&builder);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_unique_identifier(builder, identifier);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_cryptographic_parameters(builder, typed);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_data(builder, input);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_iv_counter_nonce(builder, &iv);
        if (status == 0) status = kmipkit_crypto_operation_builder_set_authenticated_encryption_additional_data(builder, &aad);
        if (status == 0 && tag) status = kmipkit_crypto_operation_builder_set_authenticated_encryption_tag(builder, tag);
        if (status == 0) status = kmipkit_crypto_operation_builder_build_batch_item(builder, request);
    } else {
        if (status == 0) {
            status = kmipkit_cryptographic_parameters_into_ttlv(typed, &parameters);
            typed = NULL;
        }
        if (status == 0) status = kmipkit_ttlv_value_byte_string(client->limits, input->data, input->length, &data);
        if (status == 0) status = tag
            ? kmipkit_client_batch_item_decrypt(identifier, parameters, data, &iv, tag, NULL, 0, 0, &aad, request)
            : kmipkit_client_batch_item_encrypt(identifier, parameters, data, &iv, NULL, 0, 0, &aad, request);
    }
    if (builder) kmipkit_crypto_operation_builder_release(builder);
    if (typed) kmipkit_cryptographic_parameters_release(typed);
    if (parameters) kmipkit_ttlv_structure_release(parameters);
    if (data) kmipkit_ttlv_value_release(data);
    return status;
}

static kmip_execution_outcome_t execute_typed_gcm(
    kmip_live_client_t *client, uint32_t operation, bool fluent, bool invalid_tag) {
    kmipkit_ttlv_structure_t *attributes = NULL;
    kmipkit_ttlv_value_t *mask = NULL;
    kmipkit_client_batch_item_t *request = NULL;
    kmipkit_client_batch_item_response_t *created = NULL, *response = NULL, *encrypted = NULL;
    kmipkit_unique_identifier_v1_t key = {.struct_size = sizeof(key), .abi_version = 1};
    kmipkit_unique_identifier_v1_t returned = {.struct_size = sizeof(returned), .abi_version = 1};
    uint32_t object_type = 0;
    uint8_t present = 0, has_data = 0, has_iv = 0, has_correlation = 0, has_tag = 0;
    kmipkit_byte_span_v1_t data = {0}, iv = {0}, correlation = {0}, tag = {0};
    uint8_t changed_tag[16] = {0};
    const kmipkit_byte_span_v1_t plain = {.data = gcm_plaintext, .length = sizeof(gcm_plaintext)};
    kmip_execution_outcome_t outcome = outcome_not_run("The prerequisite Create request failed.");
    if (!create_cryptographic_key_attributes(client, 3, 256, &attributes) ||
        kmipkit_ttlv_value_integer(12, &mask) != 0 ||
        !append_ttlv_value(client, &attributes, 0x42002c, &mask) ||
        kmipkit_client_batch_item_create(2, attributes, NULL, &request) != 0)
        goto cleanup;
    if (!execute_typed_single_item(client, &request, 1, &created).success ||
        kmipkit_client_batch_item_response_create(created, &present, &object_type, &key) != 0 ||
        !present || object_type != 2 || !key.text_data || !key.text_length)
        goto cleanup;
    outcome = outcome_not_run("The prerequisite Activate request failed.");
    if (kmipkit_client_batch_item_activate(&key, &request) != 0 ||
        !execute_typed_single_item(client, &request, 0x12, &response).success ||
        kmipkit_client_batch_item_response_activate(response, &present, &returned) != 0 ||
        !present || !same_text_identifier(&key, &returned))
        goto cleanup;
    kmipkit_client_batch_item_response_release(response);
    response = NULL;

    outcome = outcome_not_run("Could not construct the AES-GCM Encrypt request.");
    if (build_typed_gcm_request(client, fluent, &key, &plain, NULL, &request) != 0) goto cleanup;
    outcome = execute_typed_single_item(client, &request, 0x1f, &encrypted);
    if (outcome.success) {
        outcome.success = kmipkit_client_batch_item_response_encrypt(
            encrypted, &present, &returned, &has_data, &data, &has_iv, &iv,
            &has_correlation, &correlation, &has_tag, &tag) == 0 &&
            present && same_text_identifier(&key, &returned) && has_data &&
            data.data && data.length == sizeof(gcm_plaintext) &&
            has_tag && tag.data && tag.length == sizeof(changed_tag);
    }
    if (operation == KMIPKIT_ENUMERATION_OPERATION_ENCRYPT) goto cleanup;
    if (!outcome.success) {
        outcome = outcome_not_run("The prerequisite Encrypt request failed.");
        goto cleanup;
    }
    if (invalid_tag) {
        memcpy(changed_tag, tag.data, sizeof(changed_tag));
        changed_tag[0] ^= 1;
        tag.data = changed_tag;
    }
    outcome = outcome_not_run("Could not construct the AES-GCM Decrypt request.");
    if (build_typed_gcm_request(client, fluent, &key, &data, &tag, &request) != 0) goto cleanup;
    outcome = execute_typed_single_item(client, &request, 0x20, &response);
    if (invalid_tag) check_gcm_negative_result(&outcome);
    else if (outcome.success) {
        outcome.success = kmipkit_client_batch_item_response_decrypt(
            response, &present, &returned, &has_data, &data, &has_correlation, &correlation) == 0 &&
            present && same_text_identifier(&key, &returned) && has_data && data.data &&
            data.length == sizeof(gcm_plaintext) && memcmp(data.data, gcm_plaintext, data.length) == 0;
    }

cleanup:
    if (request) kmipkit_client_batch_item_release(request);
    if (key.text_data && key.text_length) {
        request = NULL;
        kmipkit_client_batch_item_response_t *cleanup_response = NULL;
        if (create_revocation_item(&key, &request) == 0)
            (void)execute_typed_single_item(client, &request, 0x13, &cleanup_response);
        if (request) kmipkit_client_batch_item_release(request);
        if (cleanup_response) kmipkit_client_batch_item_response_release(cleanup_response);
        request = NULL;
        cleanup_response = NULL;
        if (kmipkit_client_batch_item_destroy(&key, &request) == 0 &&
            !execute_typed_single_item(client, &request, 0x14, &cleanup_response).success) {
            outcome.success = false;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason), "Could not destroy the AES-GCM fixture.");
        }
        if (request) kmipkit_client_batch_item_release(request);
        if (cleanup_response) kmipkit_client_batch_item_response_release(cleanup_response);
    }
    if (response) kmipkit_client_batch_item_response_release(response);
    if (encrypted) kmipkit_client_batch_item_response_release(encrypted);
    if (created) kmipkit_client_batch_item_response_release(created);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (mask) kmipkit_ttlv_value_release(mask);
    return outcome;
}

static bool nonce_in_header(kmipkit_ttlv_structure_t *header) {
    kmipkit_ttlv_structure_view_t *view = NULL, *nonce = NULL;
    kmipkit_ttlv_value_view_t *nonce_value = NULL;
    uint64_t count = 0;
    bool valid = kmipkit_ttlv_structure_view(header, &view) == 0 &&
        structure_view_find_value(view, 0x4200C8, KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &nonce_value) &&
        kmipkit_ttlv_value_view_structure(nonce_value, &nonce) == 0 &&
        kmipkit_ttlv_structure_view_item_count(nonce, &count) == 0 && count == 2;
    for (uint64_t index = 0; valid && index < count; ++index) {
        kmipkit_ttlv_item_view_t *field = NULL;
        kmipkit_ttlv_value_view_t *value = NULL;
        uint64_t size = 0;
        valid = kmipkit_ttlv_structure_view_item_at(nonce, index, &field) == 0 &&
            item_view_has_tag(field, UINT32_C(0x4200C9) + (uint32_t)index,
                              KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &value) &&
            kmipkit_ttlv_value_view_byte_length(value, &size) == 0 && size != 0;
        if (value) kmipkit_ttlv_value_view_release(value);
        if (field) kmipkit_ttlv_item_view_release(field);
    }
    if (nonce) kmipkit_ttlv_structure_view_release(nonce);
    if (nonce_value) kmipkit_ttlv_value_view_release(nonce_value);
    if (view) kmipkit_ttlv_structure_view_release(view);
    return valid;
}

static bool typed_nonce_valid(kmipkit_client_batch_item_response_t *item, int32_t *status) {
    kmipkit_ttlv_structure_t *header = NULL;
    uint8_t present = 0;
    *status = kmipkit_client_batch_item_response_header_ttlv(item, &present, &header);
    const bool valid = *status == 0 && present && nonce_in_header(header);
    if (header) kmipkit_ttlv_structure_release(header);
    return valid;
}

static const uint8_t rng_fixture_seed[] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
enum { RNG_FIXTURE_LENGTH = sizeof(rng_fixture_seed) - 1 };

static bool typed_rng_response_matches(kmipkit_client_batch_item_response_t *item,
                                        bool retrieve, int32_t *status) {
    uint8_t present = 0, data_present = 0;
    kmipkit_ttlv_structure_t *raw = NULL;
    bool valid;
    if (retrieve) {
        kmipkit_byte_span_v1_t data = {0};
        *status = kmipkit_client_batch_item_response_rng_retrieve(item, &present, &data_present, &data);
        valid = *status == 0 && present && data_present && data.data && data.length == RNG_FIXTURE_LENGTH;
        if (valid) *status = kmipkit_client_batch_item_response_rng_retrieve_ttlv(item, &present, &raw);
    } else {
        int32_t used = 0;
        *status = kmipkit_client_batch_item_response_rng_seed(item, &present, &data_present, &used);
        valid = *status == 0 && present && data_present && used >= 0 && used <= RNG_FIXTURE_LENGTH;
        if (valid) *status = kmipkit_client_batch_item_response_rng_seed_ttlv(item, &present, &raw);
    }
    valid = valid && *status == 0 && present && raw;
    if (raw) kmipkit_ttlv_structure_release(raw);
    return valid;
}

static kmip_execution_outcome_t execute_single_versioned_diagnostic(
    kmip_live_client_t *client, uint32_t operation, bool fluent, const char *rotate_attribute,
    const kmip_test_case_t *query_field) {
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_client_batch_item_t *request = NULL;
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_client_batch_item_response_t *item = NULL;
    kmipkit_authentication_t *authentication = NULL;
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(metadata), .abi_version = 2
    };
    int32_t status;
    uint64_t count = 0;
    const bool expect_nonce = query_field && strcmp(query_field->case_id, "test-query-attestation-nonce") == 0;
    uint32_t query_function = expect_nonce ? KMIPKIT_ENUMERATION_QUERY_FUNCTION_QUERY_ATTESTATION_TYPES
        : KMIPKIT_ENUMERATION_QUERY_FUNCTION_QUERY_OPERATIONS;
    uint32_t query_tag = 0;
    if (query_field && !expect_nonce && !parse_query_field_fixture(query_field, &query_function, &query_tag)) {
        snprintf(outcome.result_reason, sizeof(outcome.result_reason), "Invalid Query field fixture.");
        return outcome;
    }
    const bool high_level = strcmp(client->api_level, "high-level") == 0;
    if (high_level) {
        kmipkit_protocol_version_v1_t offered = {.major = client->protocol_major, .minor = client->protocol_minor};
        if (operation == KMIPKIT_ENUMERATION_OPERATION_DISCOVER_VERSIONS)
            status = kmipkit_client_discover_versions_v1(client->client, &offered, 1, client->limits, &response);
        else if (operation == KMIPKIT_ENUMERATION_OPERATION_RNG_RETRIEVE)
            status = kmipkit_client_rng_retrieve_v1(client->client, RNG_FIXTURE_LENGTH, client->limits, &response);
        else if (operation == KMIPKIT_ENUMERATION_OPERATION_RNG_SEED)
            status = kmipkit_client_rng_seed_v1(client->client, rng_fixture_seed, RNG_FIXTURE_LENGTH,
                client->limits, &response);
        else if (client->username_env[0] != 0) {
            status = create_authentication(client, &authentication)
                ? kmipkit_client_query_with_authentication_v1(
                    client->client, &query_function, 1, &authentication, client->limits, &response)
                : KMIPKIT_ERROR_INVALID_INPUT;
        } else {
            status = kmipkit_client_query_v1(client->client, &query_function, 1, client->limits, &response);
        }
        outcome.used_high_level = true;
        goto read_response;
    }
    if (operation == KMIPKIT_ENUMERATION_OPERATION_PING) {
        status = fluent ? build_fluent_ping(&request) : kmipkit_client_batch_item_ping(&request);
    } else if (operation == KMIPKIT_ENUMERATION_OPERATION_HASH) {
        status = build_hash_request(client, fluent, &request);
    } else if (operation == KMIPKIT_ENUMERATION_OPERATION_LOCATE) {
        if (rotate_attribute) {
            kmipkit_ttlv_structure_t *attributes = NULL;
            uint32_t raw_tag = 0;
            status = rotate_attribute_structure(client, rotate_attribute, &attributes, &raw_tag);
            if (status == 0) {
                status = fluent ? build_fluent_locate(attributes, 1, true, &request)
                    : kmipkit_client_batch_item_locate(1, 1, 1, 0, 0, 0, 0, 0, attributes, &request);
            }
            kmipkit_ttlv_structure_release(attributes);
        } else {
            status = build_bounded_locate(client, fluent, &request);
        }
    } else if (operation == KMIPKIT_ENUMERATION_OPERATION_QUERY) {
        status = fluent ? build_fluent_query(query_function, &request)
            : kmipkit_client_batch_item_query(&query_function, 1, 0, NULL, 0, &request);
    } else {
        status = kmipkit_client_batch_item_set_endpoint_role(1, NULL, 0, &request);
    }
    if (status == 0) status = kmipkit_client_batch_create(&batch);
    if (status == 0 && client->username_env[0] != 0) {
        if (!create_authentication(client, &authentication)) status = KMIPKIT_ERROR_INVALID_INPUT;
        else {
            status = kmipkit_client_batch_set_authentication(batch, authentication);
            if (status == 0) authentication = NULL;
        }
    }
    if (status == 0) status = kmipkit_client_batch_add_item(batch, &request);
    if (status == 0) {
        status = kmipkit_client_execute(client->client, &batch, client->limits, &response);
        if (rotate_attribute && client->protocol_major == 2 && client->protocol_minor == 0) {
            int32_t last_status = 0;
            uint32_t category = 0, cause = 0, delivery = 0;
            if (status != 0) (void)kmipkit_last_error_get(&last_status, &category, &cause, &delivery);
            outcome.success = status != 0 && category == 1 && cause == 1 && delivery == 1;
            outcome.library_validated = outcome.success;
            outcome.library_failed = !outcome.success;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason), "%s", outcome.success
                ? "KMIPKit rejected the Rotate attribute before transport"
                : "Locate with the Rotate attribute was not rejected before transport");
            goto cleanup;
        }
    }
read_response:
    if (status == 0) status = kmipkit_client_batch_response_item_count(response, &count);
    if (status == 0 && count != 1) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_response_item_at(response, 0, &item);
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(item, &metadata);
    if (status != 0 || metadata.operation != operation) {
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "versioned C exchange did not return the target operation");
    } else {
        record_kmip_result(&outcome, &metadata);
        if (outcome.success) {
            uint8_t present = 0;
            if (operation == KMIPKIT_ENUMERATION_OPERATION_PING) {
                status = kmipkit_client_batch_item_response_ping(item, &present);
            } else if (operation == KMIPKIT_ENUMERATION_OPERATION_HASH) {
                present = hash_response_matches_fixture(item, &status);
            } else if (operation == KMIPKIT_ENUMERATION_OPERATION_LOCATE) {
                present = bounded_locate_response(item, &status);
            } else if (operation == KMIPKIT_ENUMERATION_OPERATION_QUERY) {
                if (expect_nonce)
                    present = typed_nonce_valid(item, &status);
                else
                    present = query_field ? query_response_has_structure(item, query_tag, &status)
                        : query_response_has_operations(item, &status);
            } else if (operation == KMIPKIT_ENUMERATION_OPERATION_RNG_RETRIEVE ||
                       operation == KMIPKIT_ENUMERATION_OPERATION_RNG_SEED) {
                present = typed_rng_response_matches(item, operation == KMIPKIT_ENUMERATION_OPERATION_RNG_RETRIEVE, &status);
            } else if (operation == KMIPKIT_ENUMERATION_OPERATION_DISCOVER_VERSIONS) {
                kmipkit_protocol_version_v1_t returned = {0};
                uint64_t version_count = 0;
                status = kmipkit_client_batch_item_response_discover_versions_supported_versions(
                    item, &present, &returned, 1, &version_count);
                present = present && version_count == 1 && returned.major == client->protocol_major &&
                    returned.minor == client->protocol_minor;
            } else {
                uint32_t role = 0;
                kmipkit_byte_span_v1_t vendor = {0};
                status = kmipkit_client_batch_item_response_set_endpoint_role(item, &present, &role, &vendor);
                if (role != 1) present = 0;
            }
            outcome.success = status == 0 && present;
            if (!outcome.success) snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                                           "target response did not match its typed payload");
        }
    }
cleanup:
    if (item) kmipkit_client_batch_item_response_release(item);
    if (response) kmipkit_client_batch_response_release(response);
    if (batch) kmipkit_client_batch_release(batch);
    if (request) kmipkit_client_batch_item_release(request);
    if (authentication) kmipkit_authentication_release(authentication);
    return outcome;
}

#ifdef KMIPKIT_C_GENERIC_TLS
static bool add_generic_number(kmip_live_client_t *client, kmipkit_ttlv_structure_t **fields,
                               uint32_t tag, int32_t number, bool enumeration) {
    kmipkit_ttlv_value_t *value = NULL;
    int32_t status = enumeration ? kmipkit_ttlv_value_enumeration((uint32_t)number, &value) :
                                    kmipkit_ttlv_value_integer(number, &value);
    bool valid = status == 0 && append_ttlv_value(client, fields, tag, &value);
    if (value) kmipkit_ttlv_value_release(value);
    return valid;
}

static bool add_generic_structure(kmip_live_client_t *client, kmipkit_ttlv_structure_t **fields,
                                  uint32_t tag, kmipkit_ttlv_structure_t **children) {
    kmipkit_ttlv_value_t *value = NULL;
    bool valid = structure_into_value(client, children, &value) &&
        append_ttlv_value(client, fields, tag, &value);
    if (value) kmipkit_ttlv_value_release(value);
    return valid;
}

static bool add_generic_version(kmip_live_client_t *client, kmipkit_ttlv_structure_t **fields) {
    kmipkit_ttlv_structure_t *version = NULL;
    bool valid = kmipkit_ttlv_structure_create(&version) == 0 &&
        add_generic_number(client, &version, 0x42006a, 2, false) &&
        add_generic_number(client, &version, 0x42006b, client->protocol_minor, false) &&
        add_generic_structure(client, fields, 0x420069, &version);
    if (version) kmipkit_ttlv_structure_release(version);
    return valid;
}

static bool add_generic_boolean(kmip_live_client_t *client, kmipkit_ttlv_structure_t **fields,
                                uint32_t tag, bool boolean) {
    kmipkit_ttlv_value_t *value = NULL;
    bool valid = kmipkit_ttlv_value_boolean(boolean, &value) == 0 &&
        append_ttlv_value(client, fields, tag, &value);
    if (value) kmipkit_ttlv_value_release(value);
    return valid;
}

typedef struct {
    unsigned stage;
    const uint8_t *input;
    size_t input_length;
    uint8_t *correlation;
    size_t correlation_length;
} generic_hash_frame_t;

static bool add_generic_hash_input(kmip_live_client_t *client, kmipkit_ttlv_structure_t **payload,
                                   const generic_hash_frame_t *frame) {
    static const uint8_t single[] = {'a', 'b', 'c'};
    const uint8_t *input = frame ? frame->input : single;
    size_t input_length = frame ? frame->input_length : sizeof(single);
    kmipkit_ttlv_structure_t *parameters = NULL;
    kmipkit_ttlv_value_t *data = NULL, *correlation = NULL;
    bool valid = kmipkit_ttlv_structure_create(&parameters) == 0 &&
        add_generic_number(client, &parameters, 0x420038, 6, true) &&
        add_generic_structure(client, payload, 0x42002b, &parameters) &&
        kmipkit_ttlv_value_byte_string(client->limits, input, input_length, &data) == 0 &&
        append_ttlv_value(client, payload, 0x4200c2, &data);
    if (valid && frame && frame->stage != 0)
        valid = kmipkit_ttlv_value_byte_string(client->limits, frame->correlation, frame->correlation_length, &correlation) == 0 &&
            append_ttlv_value(client, payload, 0x4200d6, &correlation);
    if (valid && frame && frame->stage != 1)
        valid = add_generic_boolean(client, payload, frame->stage == 0 ? 0x4200d7 : 0x4200d8, true);
    if (correlation) kmipkit_ttlv_value_release(correlation);
    if (data) kmipkit_ttlv_value_release(data);
    if (parameters) kmipkit_ttlv_structure_release(parameters);
    return valid;
}

typedef struct {
    uint8_t *data;
    uint64_t size;
} generic_identifier_t;

static const uint8_t generic_text_attribute_fixture[] = "kmipkit-attribute-fixture";
static const uint8_t generic_changed_description[] = "kmipkit-changed-description";

typedef struct {
    const uint8_t *text;
    size_t length;
} generic_description_t;

static const generic_description_t description_initial = {
    generic_text_attribute_fixture, sizeof(generic_text_attribute_fixture) - 1
};
static const generic_description_t description_changed = {
    generic_changed_description, sizeof(generic_changed_description) - 1
};
static const generic_description_t description_absent = {0};

static bool generic_changes_description(uint32_t operation) {
    return operation == KMIPKIT_ENUMERATION_OPERATION_ADD_ATTRIBUTE ||
        operation == KMIPKIT_ENUMERATION_OPERATION_MODIFY_ATTRIBUTE ||
        operation == KMIPKIT_ENUMERATION_OPERATION_DELETE_ATTRIBUTE ||
        operation == KMIPKIT_ENUMERATION_OPERATION_SET_ATTRIBUTE;
}

static bool add_generic_description(kmip_live_client_t *client, kmipkit_ttlv_structure_t **payload,
                                    uint32_t wrapper, const generic_description_t *description) {
    kmipkit_ttlv_structure_t *fields = NULL;
    kmipkit_ttlv_value_t *text = NULL;
    bool valid = kmipkit_ttlv_structure_create(&fields) == 0 &&
        kmipkit_ttlv_value_text_string(client->limits, description->text, description->length, &text) == 0 &&
        append_ttlv_value(client, &fields, 0x4200fc, &text) &&
        add_generic_structure(client, payload, wrapper, &fields);
    kmipkit_ttlv_value_release(text);
    kmipkit_ttlv_structure_release(fields);
    return valid;
}

static bool add_generic_create_fields(kmip_live_client_t *client, kmipkit_ttlv_structure_t **payload,
                                      uint32_t attribute_tag, bool protection_storage_masks) {
    kmipkit_ttlv_structure_t *attrs = NULL;
    bool valid = add_generic_number(client, payload, 0x420057, 2, true) &&
        kmipkit_ttlv_structure_create(&attrs) == 0 &&
        add_generic_number(client, &attrs, 0x420028, 3, true) &&
        add_generic_number(client, &attrs, 0x42002a, 256, false) &&
        add_generic_number(client, &attrs, 0x42002c, 4, false);
    if (valid && attribute_tag >= 0x420120 && attribute_tag <= 0x420123)
        valid = add_generic_boolean(client, &attrs, 0x420120, true) &&
            add_generic_boolean(client, &attrs, 0x420122, false);
    if (valid && (attribute_tag == 0x420022 || attribute_tag == 0x4200fc || attribute_tag == 0x4200fd)) {
        kmipkit_ttlv_value_t *text = NULL;
        valid = kmipkit_ttlv_value_text_string(client->limits, generic_text_attribute_fixture,
            sizeof(generic_text_attribute_fixture) - 1, &text) == 0 &&
            append_ttlv_value(client, &attrs, attribute_tag, &text);
        if (text) kmipkit_ttlv_value_release(text);
    }
    valid = valid && add_generic_structure(client, payload, 0x420125, &attrs);
    if (attrs) kmipkit_ttlv_structure_release(attrs);
    if (valid && protection_storage_masks) {
        kmipkit_ttlv_structure_t *masks = NULL;
        valid = kmipkit_ttlv_structure_create(&masks) == 0 &&
            add_generic_number(client, &masks, 0x42015e, 258, false) &&
            add_generic_number(client, &masks, 0x42015e, 257, false) &&
            add_generic_structure(client, payload, 0x42015f, &masks);
        if (masks) kmipkit_ttlv_structure_release(masks);
    }
    return valid;
}

static bool add_generic_revoke_reason(kmip_live_client_t *client, kmipkit_ttlv_structure_t **payload) {
    kmipkit_ttlv_structure_t *reason = NULL;
    bool valid = kmipkit_ttlv_structure_create(&reason) == 0 &&
        add_generic_number(client, &reason, 0x420082,
            KMIPKIT_ENUMERATION_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, true) &&
        add_generic_structure(client, payload, 0x420081, &reason);
    if (reason) kmipkit_ttlv_structure_release(reason);
    return valid;
}

static bool add_generic_rng_seed(kmip_live_client_t *client, kmipkit_ttlv_structure_t **payload) {
    kmipkit_ttlv_value_t *data = NULL;
    bool valid = kmipkit_ttlv_value_byte_string(client->limits, rng_fixture_seed,
        sizeof(rng_fixture_seed) - 1, &data) == 0 &&
        append_ttlv_value(client, payload, 0x4200c2, &data);
    kmipkit_ttlv_value_release(data);
    return valid;
}

static kmipkit_ttlv_item_t *generic_request(kmip_live_client_t *client, uint32_t operation,
                                             const generic_identifier_t *identifier, uint32_t attribute_tag,
                                             const generic_hash_frame_t *frame, const char *rotate_attribute,
                                             const char *attribute_case_id) {
    kmipkit_ttlv_structure_t *root = NULL, *header = NULL, *batch = NULL, *payload = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_raw_tag_t *raw = NULL;
    kmipkit_tag_t *tag = NULL;
    kmipkit_ttlv_item_t *item = NULL;
    bool valid = kmipkit_ttlv_structure_create(&root) == 0 &&
        kmipkit_ttlv_structure_create(&header) == 0 &&
        add_generic_version(client, &header) &&
        add_generic_number(client, &header, 0x42000d, 1, false) &&
        add_generic_structure(client, &root, 0x420077, &header) &&
        kmipkit_ttlv_structure_create(&batch) == 0 &&
        add_generic_number(client, &batch, 0x42005c, (int32_t)operation, true) &&
        kmipkit_ttlv_structure_create(&payload) == 0;
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_CREATE)
        valid = add_generic_create_fields(client, &payload, attribute_tag,
            attribute_case_id && strcmp(attribute_case_id,
                "test-op-create-protection-storage-masks-present") == 0);
    if (valid && identifier)
        valid = kmipkit_ttlv_value_text_string(client->limits, identifier->data, identifier->size, &value) == 0 &&
            append_ttlv_value(client, &payload, 0x420094, &value);
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_MODIFY_ATTRIBUTE)
        valid = add_generic_description(client, &payload, 0x42013c, &description_initial);
    if (valid && generic_changes_description(operation)) {
        valid = operation == KMIPKIT_ENUMERATION_OPERATION_DELETE_ATTRIBUTE
            ? add_generic_number(client, &payload, 0x42013b, 0x4200fd, true)
            : add_generic_description(client, &payload, 0x42013d, &description_changed);
    }
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_CHECK)
        valid = add_generic_number(client, &payload, 0x42002c, 4, false);
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_REVOKE)
        valid = add_generic_revoke_reason(client, &payload);
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES) {
        if (attribute_tag == UINT32_MAX) {
            kmipkit_ttlv_structure_t *vendor_ref = NULL;
            kmipkit_ttlv_value_t *vendor_id = NULL, *attr_name = NULL;
            static const char vendor_text[] = "KMIPKit.Interop";
            static const char attr_text[] = "probe";
            valid = kmipkit_ttlv_structure_create(&vendor_ref) == 0 &&
                kmipkit_ttlv_value_text_string(client->limits, (const uint8_t *)vendor_text,
                    sizeof(vendor_text) - 1, &vendor_id) == 0 &&
                append_ttlv_value(client, &vendor_ref, 0x42009d, &vendor_id) &&
                kmipkit_ttlv_value_text_string(client->limits, (const uint8_t *)attr_text,
                    sizeof(attr_text) - 1, &attr_name) == 0 &&
                append_ttlv_value(client, &vendor_ref, 0x42000a, &attr_name) &&
                add_generic_structure(client, &payload, 0x42013b, &vendor_ref);
            if (vendor_id) kmipkit_ttlv_value_release(vendor_id);
            if (attr_name) kmipkit_ttlv_value_release(attr_name);
            if (vendor_ref) kmipkit_ttlv_structure_release(vendor_ref);
        } else {
            valid = add_generic_number(client, &payload, 0x42013b, (int32_t)attribute_tag, true);
        }
    }
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_LOCATE)
        valid = add_generic_number(client, &payload, 0x42004f, 1, false) &&
            add_generic_number(client, &payload, 0x4200d4, 0, false);
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_LOCATE && rotate_attribute) {
        kmipkit_ttlv_structure_t *rotate = NULL;
        uint32_t tag = 0;
        valid = rotate_attribute_structure(client, rotate_attribute, &rotate, &tag) == 0 &&
            add_generic_structure(client, &payload, 0x420125, &rotate);
        kmipkit_ttlv_structure_release(rotate);
    } else if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_LOCATE) {
        kmipkit_ttlv_structure_t *locate_attrs = NULL;
        valid = kmipkit_ttlv_structure_create(&locate_attrs) == 0 &&
            add_generic_structure(client, &payload, 0x420125, &locate_attrs);
        if (locate_attrs) kmipkit_ttlv_structure_release(locate_attrs);
    }
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_QUERY)
        valid = add_generic_number(client, &payload, 0x420074, 1, true);
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_DISCOVER_VERSIONS)
        valid = add_generic_version(client, &payload);
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_RNG_RETRIEVE)
        valid = add_generic_number(client, &payload, 0x4200c4, 32, false);
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_RNG_SEED)
        valid = add_generic_rng_seed(client, &payload);
    if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_HASH)
        valid = add_generic_hash_input(client, &payload, frame);
    valid = valid && add_generic_structure(client, &batch, 0x420079, &payload) &&
        add_generic_structure(client, &root, 0x42000f, &batch) &&
        structure_into_value(client, &root, &value) &&
        kmipkit_ttlv_raw_tag_create(0x420078, &raw) == 0 &&
        kmipkit_ttlv_raw_tag_try_checked(raw, &tag) == 0;
    if (valid) {
        (void)kmipkit_ttlv_item_create(tag, value, client->limits, &item);
        value = NULL;
    }
    if (tag) kmipkit_tag_release(tag);
    if (raw) kmipkit_raw_tag_release(raw);
    if (value) kmipkit_ttlv_value_release(value);
    if (payload) kmipkit_ttlv_structure_release(payload);
    if (batch) kmipkit_ttlv_structure_release(batch);
    if (header) kmipkit_ttlv_structure_release(header);
    if (root) kmipkit_ttlv_structure_release(root);
    return item;
}

static kmipkit_ttlv_structure_t *copy_generic_structure(kmipkit_ttlv_structure_view_t *view,
                                                        kmipkit_codec_limits_t *limits) {
    uint64_t count = 0;
    kmipkit_ttlv_structure_t *copy = NULL;
    if (kmipkit_ttlv_structure_view_item_count(view, &count) != 0 ||
        kmipkit_ttlv_structure_create(&copy) != 0) return NULL;
    for (uint64_t index = 0; index < count; ++index) {
        kmipkit_ttlv_item_view_t *child = NULL;
        kmipkit_ttlv_item_t *owned = NULL;
        kmipkit_ttlv_structure_t *next = NULL;
        bool valid = kmipkit_ttlv_structure_view_item_at(view, index, &child) == 0 &&
            kmipkit_ttlv_item_view_copy(child, &owned) == 0;
        if (child) kmipkit_ttlv_item_view_release(child);
        if (!valid) {
            kmipkit_ttlv_structure_release(copy);
            return NULL;
        }
        int32_t status = kmipkit_ttlv_structure_with_item(copy, owned, limits, &next);
        if (status != 0) return NULL;
        copy = next;
    }
    return copy;
}

static bool generic_structure_field(kmipkit_ttlv_structure_view_t *fields, uint32_t tag,
                                    kmipkit_ttlv_structure_view_t **output) {
    kmipkit_ttlv_value_view_t *value = NULL;
    bool valid = structure_view_find_value(fields, tag, KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &value) &&
        kmipkit_ttlv_value_view_structure(value, output) == 0;
    if (value) kmipkit_ttlv_value_view_release(value);
    return valid;
}

static bool generic_enum_field(kmipkit_ttlv_structure_view_t *fields, uint32_t tag, uint32_t *output) {
    kmipkit_ttlv_value_view_t *value = NULL;
    bool valid = structure_view_find_value(fields, tag, KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &value) &&
        kmipkit_ttlv_value_view_enumeration(value, output) == 0;
    if (value) kmipkit_ttlv_value_view_release(value);
    return valid;
}

static bool generic_integer_field(kmipkit_ttlv_structure_view_t *fields, uint32_t tag, int32_t wanted) {
    kmipkit_ttlv_value_view_t *value = NULL;
    int32_t actual = 0;
    bool valid = structure_view_find_value(fields, tag, KMIPKIT_TTLV_ITEM_TYPE_INTEGER, &value) &&
        kmipkit_ttlv_value_view_integer(value, &actual) == 0 && actual == wanted;
    if (value) kmipkit_ttlv_value_view_release(value);
    return valid;
}

static bool generic_hash_matches(kmipkit_ttlv_structure_view_t *payload, uint64_t fields,
                                 generic_hash_frame_t *frame) {
    kmipkit_ttlv_value_view_t *data = NULL;
    uint64_t size = 0;
    if (frame && frame->stage == 1) {
        if (fields == 0) return true;
        bool valid = fields == 1 &&
            structure_view_find_value(payload, UINT32_C(0x4200d6),
                                      KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &data) &&
            byte_value_matches(data, frame->correlation, frame->correlation_length);
        if (data) kmipkit_ttlv_value_view_release(data);
        return valid;
    }
    if (frame && frame->stage == 2) {
        kmipkit_ttlv_value_view_t *returned_correlation = NULL;
        bool valid = (fields == 1 || fields == 2) &&
            structure_view_find_value(payload, UINT32_C(0x4200c2),
                                      KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &data) &&
            byte_value_matches(data, multipart_hash_digest, sizeof(multipart_hash_digest));
        if (valid && fields == 2) {
            valid = structure_view_find_value(payload, UINT32_C(0x4200d6),
                                              KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &returned_correlation) &&
                byte_value_matches(returned_correlation, frame->correlation, frame->correlation_length);
        }
        if (returned_correlation) kmipkit_ttlv_value_view_release(returned_correlation);
        if (data) kmipkit_ttlv_value_view_release(data);
        return valid;
    }
    uint32_t tag = frame && frame->stage == 0 ? 0x4200d6 : 0x4200c2;
    bool valid = fields == 1 &&
        structure_view_find_value(payload, tag, KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &data);
    if (valid && tag == 0x4200c2) {
        valid = frame ? byte_value_matches(data, multipart_hash_digest, sizeof(multipart_hash_digest)) :
            byte_value_matches(data, expected_sha256, sizeof(expected_sha256));
    } else if (valid) {
        valid = kmipkit_ttlv_value_view_byte_length(data, &size) == 0 && size > 0 && size <= SIZE_MAX;
        if (valid) {
            frame->correlation = malloc((size_t)size);
            valid = frame->correlation != NULL;
            if (valid) frame->correlation_length = (size_t)size;
        }
        for (uint64_t index = 0; valid && index < size; ++index)
            valid = kmipkit_ttlv_value_view_byte_at(data, index, &frame->correlation[index]) == 0;
    }
    if (data) kmipkit_ttlv_value_view_release(data);
    return valid;
}

static bool generic_rng_matches(kmipkit_ttlv_structure_view_t *payload) {
    kmipkit_ttlv_value_view_t *data = NULL;
    uint64_t size = 0;
    bool valid = structure_view_find_value(payload, 0x4200c2, KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &data) &&
        kmipkit_ttlv_value_view_byte_length(data, &size) == 0 && size == 32;
    if (data) kmipkit_ttlv_value_view_release(data);
    return valid;
}

static bool generic_locate_matches(kmipkit_ttlv_structure_view_t *payload, uint64_t fields) {
    int32_t total = 0;
    bool has_total = false;
    int32_t identifiers = 0;
    for (uint64_t index = 0; index < fields; ++index) {
        kmipkit_ttlv_item_view_t *field = NULL;
        if (kmipkit_ttlv_structure_view_item_at(payload, index, &field) != 0) return false;
        kmipkit_ttlv_value_view_t *count = NULL;
        bool valid;
        if (!has_total && item_view_has_tag(field, 0x4200d5, KMIPKIT_TTLV_ITEM_TYPE_INTEGER, &count)) {
            valid = kmipkit_ttlv_value_view_integer(count, &total) == 0;
            has_total = true;
        } else {
            valid = item_view_has_tag(field, 0x420094, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING, NULL) ||
                item_view_has_tag(field, 0x420094, KMIPKIT_TTLV_ITEM_TYPE_INTEGER, NULL) ||
                item_view_has_tag(field, 0x420094, KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, NULL);
            identifiers++;
        }
        if (count) kmipkit_ttlv_value_view_release(count);
        kmipkit_ttlv_item_view_release(field);
        if (!valid || identifiers > 1) return false;
    }
    return !has_total || total >= identifiers;
}

static bool generic_id_matches(kmipkit_ttlv_structure_view_t *payload, const generic_identifier_t *expected,
                               generic_identifier_t *created) {
    kmipkit_ttlv_value_view_t *text = NULL;
    uint64_t size = 0;
    uint64_t fields = 0;
    if (kmipkit_ttlv_structure_view_item_count(payload, &fields) != 0) return false;
    bool valid = true;
    for (uint64_t index = 0; valid && index < fields; ++index) {
        kmipkit_ttlv_item_view_t *field = NULL;
        if (kmipkit_ttlv_structure_view_item_at(payload, index, &field) != 0) {
            valid = false;
        } else if (item_view_has_tag(field, 0x420094, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING, NULL)) {
            valid = !text && kmipkit_ttlv_item_view_value(field, &text) == 0;
        } else {
            kmipkit_tag_t *tag = NULL;
            uint32_t raw = 0;
            valid = kmipkit_ttlv_item_view_tag(field, &tag) == 0 &&
                kmipkit_ttlv_tag_value(tag, &raw) == 0 && raw != 0x420094;
            if (tag) kmipkit_tag_release(tag);
        }
        if (field) kmipkit_ttlv_item_view_release(field);
    }
    valid = valid && text && kmipkit_ttlv_value_view_byte_length(text, &size) == 0 && size > 0;
    if (valid && created) {
        created->data = malloc((size_t)size);
        valid = created->data != NULL;
    } else if (valid) {
        valid = expected && expected->size == size;
    }
    for (uint64_t index = 0; valid && index < size; ++index) {
        uint8_t byte = 0;
        valid = kmipkit_ttlv_value_view_byte_at(text, index, &byte) == 0;
        if (valid && created) created->data[index] = byte;
        if (valid && expected) valid = byte == expected->data[index];
    }
    if (created) {
        if (valid) created->size = size;
        else {
            free(created->data);
            *created = (generic_identifier_t){0};
        }
    }
    if (text) kmipkit_ttlv_value_view_release(text);
    return valid;
}

static bool generic_has_length_reference(kmipkit_ttlv_structure_view_t *payload, uint64_t count) {
    for (uint64_t index = 0; index < count; ++index) {
        kmipkit_ttlv_item_view_t *field = NULL;
        kmipkit_ttlv_value_view_t *value = NULL;
        uint32_t target = 0;
        if (kmipkit_ttlv_structure_view_item_at(payload, index, &field) != 0) return false;
        bool found = item_view_has_tag(field, 0x42013b, KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION, &value) &&
            kmipkit_ttlv_value_view_enumeration(value, &target) == 0 && target == 0x42002a;
        if (value) kmipkit_ttlv_value_view_release(value);
        kmipkit_ttlv_item_view_release(field);
        if (found) return true;
    }
    return false;
}

static bool generic_check_usage_matches(kmipkit_ttlv_structure_view_t *payload, uint64_t count) {
    bool found = false;
    for (uint64_t index = 0; index < count; ++index) {
        kmipkit_ttlv_item_view_t *field = NULL;
        kmipkit_tag_t *tag = NULL;
        kmipkit_ttlv_value_view_t *value = NULL;
        uint32_t raw = 0;
        int32_t mask = 0;
        bool valid = kmipkit_ttlv_structure_view_item_at(payload, index, &field) == 0 &&
            kmipkit_ttlv_item_view_tag(field, &tag) == 0 &&
            kmipkit_ttlv_tag_value(tag, &raw) == 0;
        if (valid && raw == 0x42002c) {
            valid = !found && kmipkit_ttlv_item_view_value(field, &value) == 0 &&
                kmipkit_ttlv_value_view_integer(value, &mask) == 0 && (mask & 4) != 0;
            found = true;
        }
        if (value) kmipkit_ttlv_value_view_release(value);
        if (tag) kmipkit_tag_release(tag);
        if (field) kmipkit_ttlv_item_view_release(field);
        if (!valid) return false;
    }
    return true;
}

static uint32_t c_catalog_attribute_tag(const char *attribute) {
    static const struct {
        const char *name;
        uint32_t tag;
    } catalog_attributes[] = {
        {"Activation Date", UINT32_C(0x420001)},
        {"Alternative Name", UINT32_C(0x4200bf)},
        {"Always Sensitive", UINT32_C(0x420121)},
        {"Application Specific Information", UINT32_C(0x420004)},
        {"Archive Date", UINT32_C(0x420005)},
        {"Certificate Attributes", UINT32_C(0x4200b5)},
        {"Certificate Length", UINT32_C(0x4200ad)},
        {"Certificate Type", UINT32_C(0x42001d)},
        {"Comment", UINT32_C(0x4200fd)},
        {"Compromise Date", UINT32_C(0x420020)},
        {"Compromise Occurrence Date", UINT32_C(0x420021)},
        {"Contact Information", UINT32_C(0x420022)},
        {"Cryptographic Algorithm", UINT32_C(0x420028)},
        {"Cryptographic Domain Parameters", UINT32_C(0x420029)},
        {"Cryptographic Length", UINT32_C(0x42002a)},
        {"Cryptographic Parameters", UINT32_C(0x42002b)},
        {"Cryptographic Usage Mask", UINT32_C(0x42002c)},
        {"Deactivation Date", UINT32_C(0x42002f)},
        {"Description", UINT32_C(0x4200fc)},
        {"Destroy Date", UINT32_C(0x420033)},
        {"Digest", UINT32_C(0x420034)},
        {"Digital Signature Algorithm", UINT32_C(0x4200ae)},
        {"Extractable", UINT32_C(0x420122)},
        {"Fresh", UINT32_C(0x4200a8)},
        {"Initial Date", UINT32_C(0x420039)},
        {"Key Format Type", UINT32_C(0x420042)},
        {"Key Value Location", UINT32_C(0x4200b8)},
        {"Key Value Present", UINT32_C(0x4200bb)},
        {"Last Change Date", UINT32_C(0x420048)},
        {"Lease Time", UINT32_C(0x420049)},
        {"Link", UINT32_C(0x42004a)},
        {"NIST Key Type", UINT32_C(0x42013a)},
        {"Name", UINT32_C(0x420053)},
        {"Never Extractable", UINT32_C(0x420123)},
        {"Object Group", UINT32_C(0x420056)},
        {"Object Type", UINT32_C(0x420057)},
        {"Opaque Data Type", UINT32_C(0x420059)},
        {"Original Creation Date", UINT32_C(0x4200bc)},
        {"PKCS#12 Friendly Name", UINT32_C(0x4200fb)},
        {"Process Start Date", UINT32_C(0x420067)},
        {"Protect Stop Date", UINT32_C(0x420068)},
        {"Protection Level", UINT32_C(0x420145)},
        {"Protection Period", UINT32_C(0x420146)},
        {"Protection Storage Mask", UINT32_C(0x42015e)},
        {"Quantum Safe", UINT32_C(0x420147)},
        {"Random Number Generator", UINT32_C(0x4200de)},
        {"Revocation Reason", UINT32_C(0x420081)},
        {"Rotate Automatic", UINT32_C(0x42016b)},
        {"Rotate Date", UINT32_C(0x42016d)},
        {"Rotate Generation", UINT32_C(0x42016e)},
        {"Rotate Interval", UINT32_C(0x42016a)},
        {"Rotate Latest", UINT32_C(0x420172)},
        {"Rotate Name", UINT32_C(0x42016f)},
        {"Rotate Offset", UINT32_C(0x42016c)},
        {"Sensitive", UINT32_C(0x420120)},
        {"Short Unique Identifier", UINT32_C(0x420136)},
        {"State", UINT32_C(0x42008d)},
        {"Unique Identifier", UINT32_C(0x420094)},
        {"Usage Limits", UINT32_C(0x420095)},
        {"Vendor Attribute", UINT32_MAX},
        {"X.509 Certificate Identifier", UINT32_C(0x4200b5)},
        {"X.509 Certificate Issuer", UINT32_C(0x4200b6)},
        {"X.509 Certificate Subject", UINT32_C(0x4200b7)},
    };
    if (!attribute || attribute[0] == '\0') return 0U;
    for (size_t i = 0; i < sizeof(catalog_attributes) / sizeof(catalog_attributes[0]); ++i) {
        if (strcmp(attribute, catalog_attributes[i].name) == 0)
            return catalog_attributes[i].tag;
    }
    return 0U;
}

static const struct {
    const char *case_id;
    uint32_t tag;
    int32_t expected;
    uint8_t type;
} generic_key_attributes[] = {
    {"test-attr-cryptographic-algorithm", 0x420028, 3, KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION},
    {"test-op-get-attributes", 0x42002a, 256, KMIPKIT_TTLV_ITEM_TYPE_INTEGER},
    {"test-attr-cryptographic-length", 0x42002a, 256, KMIPKIT_TTLV_ITEM_TYPE_INTEGER},
    {"test-attr-cryptographic-usage-mask", 0x42002c, 4, KMIPKIT_TTLV_ITEM_TYPE_INTEGER},
    {"test-attr-object-type", 0x420057, 2, KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION},
    {"test-attr-state", 0x42008d, 1, KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION},
    {"test-attr-contact-information", 0x420022, 0, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING},
    {"test-attr-description", 0x4200fc, 0, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING},
    {"test-attr-comment", 0x4200fd, 0, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING},
    {"test-attr-sensitive", 0x420120, 1, KMIPKIT_TTLV_ITEM_TYPE_BOOLEAN},
    {"test-attr-always-sensitive", 0x420121, 1, KMIPKIT_TTLV_ITEM_TYPE_BOOLEAN},
    {"test-attr-extractable", 0x420122, 0, KMIPKIT_TTLV_ITEM_TYPE_BOOLEAN},
    {"test-attr-never-extractable", 0x420123, 1, KMIPKIT_TTLV_ITEM_TYPE_BOOLEAN},
};

static uint32_t generic_key_attribute_reference(const char *case_id) {
    for (size_t i = 0; i < sizeof(generic_key_attributes) / sizeof(generic_key_attributes[0]); i++)
        if (strcmp(case_id, generic_key_attributes[i].case_id) == 0)
            return generic_key_attributes[i].tag;
    return 0;
}

static bool is_core_generic_key_attribute_tag(uint32_t tag) {
    for (size_t i = 0; i < sizeof(generic_key_attributes) / sizeof(generic_key_attributes[0]); i++)
        if (generic_key_attributes[i].tag == tag)
            return true;
    return false;
}

static bool generic_key_attribute_matches(kmipkit_ttlv_structure_view_t *attributes, uint32_t tag,
                                          const char *case_id) {
    if (case_id && strstr(case_id, "-normative") != NULL) {
        if (tag == UINT32_C(0x42002c)) return generic_integer_field(attributes, tag, 12);
        if (tag == UINT32_C(0x42008d)) {
            uint32_t actual = 0;
            return generic_enum_field(attributes, tag, &actual) && actual == 2;
        }
        const char *expected_text = NULL;
        if (tag == UINT32_C(0x420022)) expected_text = "kmip@example.test";
        if (tag == UINT32_C(0x4200fc)) expected_text = "fixture description";
        if (tag == UINT32_C(0x4200fd)) expected_text = "fixture comment";
        if (expected_text)
            return structure_view_has_text(attributes, tag, (const uint8_t *)expected_text,
                strlen(expected_text));
    }
    for (size_t i = 0; i < sizeof(generic_key_attributes) / sizeof(generic_key_attributes[0]); i++) {
        if (tag != generic_key_attributes[i].tag) continue;
        const int32_t expected = generic_key_attributes[i].expected;
        switch (generic_key_attributes[i].type) {
            case KMIPKIT_TTLV_ITEM_TYPE_INTEGER:
                return generic_integer_field(attributes, tag, expected);
            case KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION: {
                uint32_t actual;
                return generic_enum_field(attributes, tag, &actual) && actual == (uint32_t)expected;
            }
            case KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING:
                return structure_view_has_text(attributes, tag, generic_text_attribute_fixture,
                    sizeof(generic_text_attribute_fixture) - 1);
            case KMIPKIT_TTLV_ITEM_TYPE_BOOLEAN: {
                kmipkit_ttlv_value_view_t *value = NULL;
                uint8_t actual;
                bool valid = structure_view_find_value(attributes, tag, KMIPKIT_TTLV_ITEM_TYPE_BOOLEAN, &value) &&
                    kmipkit_ttlv_value_view_boolean(value, &actual) == 0 && actual == (uint8_t)expected;
                if (value) kmipkit_ttlv_value_view_release(value);
                return valid;
            }
        }
    }
    return false;
}

static bool generic_description_matches(kmipkit_ttlv_structure_view_t *payload, uint64_t fields,
                                        uint32_t target_tag, const generic_description_t *description) {
    if (description->text == NULL && fields == 1) return true;
    kmipkit_ttlv_structure_view_t *attributes = NULL;
    uint64_t count = 0;
    bool valid = generic_structure_field(payload, 0x420125, &attributes) &&
        kmipkit_ttlv_structure_view_item_count(attributes, &count) == 0;
    if (valid) {
        if (description->text == NULL) {
            for (uint64_t i = 0; valid && i < count; ++i) {
                kmipkit_ttlv_item_view_t *item = NULL;
                if (kmipkit_ttlv_structure_view_item_at(attributes, i, &item) != 0) {
                    valid = false;
                } else {
                    if (item_view_has_tag(item, target_tag, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING, NULL))
                        valid = false;
                    kmipkit_ttlv_item_view_release(item);
                }
            }
        } else {
            valid = structure_view_has_text(
                attributes, target_tag, description->text, description->length);
        }
    }
    if (attributes) kmipkit_ttlv_structure_view_release(attributes);
    return valid;
}

static bool check_generic_payload(kmipkit_ttlv_structure_view_t *batch, uint32_t operation, int32_t minor,
                                  const generic_identifier_t *expected, generic_identifier_t *created,
                                  uint32_t attribute_tag, generic_hash_frame_t *frame,
                                  const generic_description_t *description, const char *attribute_case_id) {
    kmipkit_ttlv_structure_view_t *payload = NULL, *offered = NULL;
    uint64_t fields = 0, version_fields = 0;
    uint32_t advertised_operation = 0;
    bool valid = generic_structure_field(batch, 0x42007c, &payload) &&
        kmipkit_ttlv_structure_view_item_count(payload, &fields) == 0;
    if (valid && (expected || created)) {
        valid = generic_id_matches(payload, expected, created);
        if (valid && (created || operation == KMIPKIT_ENUMERATION_OPERATION_GET)) {
            uint32_t type = 0;
            valid = generic_enum_field(payload, 0x420057, &type) && type == 2;
            if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_GET)
                valid = generic_structure_field(payload, 0x42008f, &offered);
        }
        if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_CHECK)
            valid = generic_check_usage_matches(payload, fields);
        if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_OBTAIN_LEASE) {
            kmipkit_ttlv_value_view_t *lease = NULL, *change_date = NULL;
            valid = structure_view_find_value(payload, 0x420049, KMIPKIT_TTLV_ITEM_TYPE_INTERVAL, &lease) &&
                structure_view_find_value(payload, 0x420048, KMIPKIT_TTLV_ITEM_TYPE_DATE_TIME, &change_date);
            if (change_date) kmipkit_ttlv_value_view_release(change_date);
            if (lease) kmipkit_ttlv_value_view_release(lease);
        }
        if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTE_LIST)
            valid = generic_has_length_reference(payload, fields);
        if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES) {
            if (description) {
                valid = generic_description_matches(payload, fields, attribute_tag, description);
            } else if (is_core_generic_key_attribute_tag(attribute_tag)) {
                valid = generic_structure_field(payload, 0x420125, &offered) &&
                    generic_key_attribute_matches(offered, attribute_tag, attribute_case_id);
            } else {
                valid = generic_structure_field(payload, 0x420125, &offered);
            }
        }
    } else if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_LOCATE) {
        valid = generic_locate_matches(payload, fields);
    } else if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_PING) {
        valid = fields == 0;
    } else if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_RNG_RETRIEVE) {
        valid = fields == 1 && generic_rng_matches(payload);
    } else if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_RNG_SEED) {
        kmipkit_ttlv_value_view_t *length_field = NULL;
        int32_t length = 0;
        valid = fields == 1 &&
            structure_view_find_value(payload, 0x4200c4, KMIPKIT_TTLV_ITEM_TYPE_INTEGER, &length_field) &&
            kmipkit_ttlv_value_view_integer(length_field, &length) == 0 &&
            length >= 0 && (size_t)length < sizeof(rng_fixture_seed);
        kmipkit_ttlv_value_view_release(length_field);
    } else if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_HASH) {
        valid = generic_hash_matches(payload, fields, frame);
    } else if (valid && operation == KMIPKIT_ENUMERATION_OPERATION_QUERY) {
        valid = generic_enum_field(payload, 0x42005c, &advertised_operation) && advertised_operation != 0;
    } else if (valid) {
        valid = fields == 1 && generic_structure_field(payload, 0x420069, &offered) &&
            kmipkit_ttlv_structure_view_item_count(offered, &version_fields) == 0 && version_fields == 2 &&
            generic_integer_field(offered, 0x42006a, 2) && generic_integer_field(offered, 0x42006b, minor);
    }
    if (offered) kmipkit_ttlv_structure_view_release(offered);
    if (payload) kmipkit_ttlv_structure_view_release(payload);
    return valid;
}

static bool read_generic_response(kmip_live_client_t *client, const uint8_t *wire, size_t size,
                                  uint32_t operation, kmip_execution_outcome_t *outcome,
                                  const generic_identifier_t *expected, generic_identifier_t *created,
                                  uint32_t attribute_tag, generic_hash_frame_t *frame,
                                  const generic_description_t *description, const char *attribute_case_id) {
    kmipkit_ttlv_decode_error_v1_t error = {.struct_size = sizeof(error), .abi_version = 1};
    kmipkit_ttlv_item_t *root = NULL;
    kmipkit_ttlv_item_view_t *item = NULL;
    kmipkit_ttlv_value_view_t *value = NULL;
    kmipkit_ttlv_structure_view_t *root_view = NULL, *batch_view = NULL;
    kmipkit_ttlv_structure_t *copy = NULL, *batch_ttlv = NULL;
    kmipkit_message_validation_error_t *validation_error = NULL;
    kmipkit_response_message_t *message = NULL;
    kmipkit_response_header_view_t *header = NULL;
    kmipkit_response_batch_item_view_t *batch = NULL;
    kmipkit_protocol_version_v1_t version = {0};
    uint32_t actual_operation = 0, status = 0, reason = 0;
    uint64_t count = 0;
    uint8_t present = 0;
    bool valid = kmipkit_ttlv_decode(wire, size, &error, &root) == 0 &&
        kmipkit_ttlv_item_view_from_item(root, &item) == 0 &&
        item_view_has_tag(item, 0x42007b, KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &value) &&
        kmipkit_ttlv_value_view_structure(value, &root_view) == 0;
    if (valid) copy = copy_generic_structure(root_view, client->limits);
    if (copy) {
        valid = kmipkit_response_message_from_ttlv(copy, &message, &validation_error) == 0;
    } else {
        valid = false;
    }
    valid = valid && kmipkit_response_message_header(message, &header) == 0 &&
        kmipkit_response_header_view_protocol_version(header, &version) == 0 &&
        version.major == 2 && version.minor == client->protocol_minor &&
        kmipkit_response_message_batch_item_count(message, &count) == 0 && count == 1 &&
        kmipkit_response_message_batch_item_at(message, 0, &batch) == 0 &&
        kmipkit_response_batch_item_view_result_status(batch, &present, &status) == 0 && present &&
        kmipkit_response_batch_item_view_ttlv(batch, &batch_ttlv) == 0 &&
        kmipkit_ttlv_structure_view(batch_ttlv, &batch_view) == 0;
    if (valid) {
        bool has_reason = generic_enum_field(batch_view, 0x42007e, &reason);
        uint8_t operation_present = 0;
        bool operation_valid = kmipkit_response_batch_item_view_operation(
            batch, &operation_present, &actual_operation) == 0 &&
            ((operation_present && actual_operation == operation) ||
             (!operation_present &&
              status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED && has_reason));
        valid = operation_valid;
        if (valid) {
            kmipkit_client_batch_item_metadata_v2_t metadata = {
                .result_status = status, .has_result_reason = has_reason, .result_reason = reason,
            };
            record_kmip_result(outcome, &metadata);
            if (outcome->success) {
                valid = !has_reason && check_generic_payload(batch_view, operation, client->protocol_minor,
                    expected, created, attribute_tag, frame, description, attribute_case_id);
            }
        }
    }
    if (batch_view) kmipkit_ttlv_structure_view_release(batch_view);
    if (batch_ttlv) kmipkit_ttlv_structure_release(batch_ttlv);
    if (batch) kmipkit_response_batch_item_release(batch);
    if (header) kmipkit_response_header_view_release(header);
    if (message) kmipkit_response_message_release(message);
    if (validation_error) kmipkit_message_validation_error_release(validation_error);
    if (root_view) kmipkit_ttlv_structure_view_release(root_view);
    if (value) kmipkit_ttlv_value_view_release(value);
    if (item) kmipkit_ttlv_item_view_release(item);
    if (root) kmipkit_ttlv_item_release(root);
    return valid;
}

static kmip_execution_outcome_t execute_generic_frame(kmip_live_client_t *client, uint32_t operation,
                                                     const generic_identifier_t *id, generic_identifier_t *created,
                                                     uint32_t attribute_tag, generic_hash_frame_t *frame,
                                                     const generic_description_t *description,
                                                     const char *rotate_attribute, const char *attribute_case_id) {
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_ttlv_item_t *request = generic_request(client, operation, id, attribute_tag, frame,
                                                   rotate_attribute, attribute_case_id);
    kmipkit_ttlv_item_view_t *view = NULL;
    size_t capacity = 512;
    if (id) capacity += (size_t)id->size;
    if (frame) capacity += frame->correlation_length;
    uint8_t *wire = malloc(capacity), *response = NULL;
    size_t request_size = 0, response_size = 0;
    bool valid = wire && request && kmipkit_ttlv_item_view_from_item(request, &view) == 0 &&
        encode_generic_item(view, wire, capacity, &request_size) && request_size <= KMIP_MAX_REQUEST_BYTES &&
        kmip_generic_tls_exchange(client->configuration, wire, request_size, KMIP_MAX_REQUEST_BYTES,
                                  &response, &response_size) &&
        read_generic_response(client, response, response_size, operation, &outcome, id, created,
            attribute_tag, frame, description, attribute_case_id);
    if (!valid) {
        outcome.success = false;
        outcome.library_validated = false;
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason), "Generic TTLV exchange or validation failed.");
    }
    free(wire);
    if (response) OPENSSL_cleanse(response, response_size);
    free(response);
    if (view) kmipkit_ttlv_item_view_release(view);
    if (request) kmipkit_ttlv_item_release(request);
    return outcome;
}
static kmip_execution_outcome_t execute_generic_exchange_with_reference(kmip_live_client_t *client, uint32_t operation,
                                                          const generic_identifier_t *id, generic_identifier_t *created,
                                                          uint32_t attribute_tag) {
    return execute_generic_frame(client, operation, id, created, attribute_tag, NULL, NULL, NULL, NULL);
}

typedef bool (*generic_payload_check_fn)(kmipkit_ttlv_structure_view_t *payload, void *ctx);

static kmipkit_ttlv_structure_t *make_ttlv_struct(void) {
    kmipkit_ttlv_structure_t *s = NULL;
    return kmipkit_ttlv_structure_create(&s) == 0 ? s : NULL;
}

static bool append_ttlv_enum(kmip_live_client_t *client, kmipkit_ttlv_structure_t **s, uint32_t tag, uint32_t val) {
    kmipkit_ttlv_value_t *v = NULL;
    return kmipkit_ttlv_value_enumeration(val, &v) == 0 && append_ttlv_value(client, s, tag, &v);
}

static bool append_ttlv_int(kmip_live_client_t *client, kmipkit_ttlv_structure_t **s, uint32_t tag, int32_t val) {
    kmipkit_ttlv_value_t *v = NULL;
    return kmipkit_ttlv_value_integer(val, &v) == 0 && append_ttlv_value(client, s, tag, &v);
}

static bool append_ttlv_long(kmip_live_client_t *client, kmipkit_ttlv_structure_t **s, uint32_t tag, int64_t val) {
    kmipkit_ttlv_value_t *v = NULL;
    return kmipkit_ttlv_value_long_integer(val, &v) == 0 && append_ttlv_value(client, s, tag, &v);
}

static bool append_ttlv_bool(kmip_live_client_t *client, kmipkit_ttlv_structure_t **s, uint32_t tag, bool val) {
    kmipkit_ttlv_value_t *v = NULL;
    return kmipkit_ttlv_value_boolean(val ? 1 : 0, &v) == 0 && append_ttlv_value(client, s, tag, &v);
}

static bool append_ttlv_interval(kmip_live_client_t *client, kmipkit_ttlv_structure_t **s, uint32_t tag, uint32_t val) {
    kmipkit_ttlv_value_t *v = NULL;
    return kmipkit_ttlv_value_interval(val, &v) == 0 && append_ttlv_value(client, s, tag, &v);
}

static bool append_ttlv_text(kmip_live_client_t *client, kmipkit_ttlv_structure_t **s, uint32_t tag, const char *text) {
    kmipkit_ttlv_value_t *v = NULL;
    return kmipkit_ttlv_value_text_string(client->limits, (const uint8_t *)text, (uint64_t)strlen(text), &v) == 0 &&
        append_ttlv_value(client, s, tag, &v);
}

static bool append_ttlv_bytes(kmip_live_client_t *client, kmipkit_ttlv_structure_t **s, uint32_t tag,
                              const uint8_t *data, size_t len) {
    kmipkit_ttlv_value_t *v = NULL;
    return kmipkit_ttlv_value_byte_string(client->limits, data, (uint64_t)len, &v) == 0 &&
        append_ttlv_value(client, s, tag, &v);
}

static bool move_ttlv_struct(kmip_live_client_t *client, kmipkit_ttlv_structure_t **parent, uint32_t tag,
                             kmipkit_ttlv_structure_t **child) {
    kmipkit_ttlv_value_t *value = NULL;
    bool appended = *child && structure_into_value(client, child, &value) &&
        append_ttlv_value(client, parent, tag, &value);
    if (value) kmipkit_ttlv_value_release(value);
    return appended;
}

static bool append_ttlv_struct(kmip_live_client_t *client, kmipkit_ttlv_structure_t **parent, uint32_t tag,
                               kmipkit_ttlv_structure_t *child) {
    return move_ttlv_struct(client, parent, tag, &child);
}

static kmipkit_ttlv_item_t *wrap_ttlv_root(kmip_live_client_t *client, uint32_t tag, kmipkit_ttlv_structure_t *body) {
    kmipkit_raw_tag_t *raw = NULL;
    kmipkit_tag_t *t = NULL;
    kmipkit_ttlv_value_t *v = NULL;
    kmipkit_ttlv_item_t *item = NULL;
    if (body && kmipkit_ttlv_raw_tag_create(tag, &raw) == 0 &&
        kmipkit_ttlv_raw_tag_try_checked(raw, &t) == 0 &&
        kmipkit_ttlv_value_structure(body, client->limits, &v) == 0) {
        if (kmipkit_ttlv_item_create(t, v, client->limits, &item) != 0) item = NULL;
    } else if (body) {
        kmipkit_ttlv_structure_release(body);
    }
    if (t) kmipkit_tag_release(t);
    if (raw) kmipkit_raw_tag_release(raw);
    return item;
}

static bool generic_extract_value_bytes(kmipkit_ttlv_value_view_t *val, uint8_t *out, size_t cap, size_t *out_len) {
    uint64_t len = 0;
    if (kmipkit_ttlv_value_view_byte_length(val, &len) != 0 || len == 0 || len > cap) return false;
    for (uint64_t i = 0; i < len; i++) {
        if (kmipkit_ttlv_value_view_byte_at(val, i, &out[i]) != 0) return false;
    }
    *out_len = (size_t)len;
    return true;
}

static bool generic_extract_text(kmipkit_ttlv_structure_view_t *payload, uint32_t wanted_tag, char *out, size_t cap) {
    uint64_t count = 0;
    if (kmipkit_ttlv_structure_view_item_count(payload, &count) != 0) return false;
    for (uint64_t i = 0; i < count; i++) {
        kmipkit_ttlv_item_view_t *field = NULL;
        kmipkit_ttlv_value_view_t *val = NULL;
        size_t len = 0;
        bool match = kmipkit_ttlv_structure_view_item_at(payload, i, &field) == 0 &&
            item_view_has_tag(field, wanted_tag, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING, &val) &&
            generic_extract_value_bytes(val, (uint8_t *)out, cap - 1, &len);
        if (val) kmipkit_ttlv_value_view_release(val);
        if (field) kmipkit_ttlv_item_view_release(field);
        if (match) {
            out[len] = '\0';
            return true;
        }
    }
    return false;
}

static bool generic_extract_bytes(kmipkit_ttlv_structure_view_t *payload, uint32_t wanted_tag,
                                  uint8_t *out, size_t cap, size_t *out_len) {
    uint64_t count = 0;
    if (kmipkit_ttlv_structure_view_item_count(payload, &count) != 0) return false;
    for (uint64_t i = 0; i < count; i++) {
        kmipkit_ttlv_item_view_t *field = NULL;
        kmipkit_ttlv_value_view_t *val = NULL;
        bool match = kmipkit_ttlv_structure_view_item_at(payload, i, &field) == 0 &&
            item_view_has_tag(field, wanted_tag, KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING, &val) &&
            generic_extract_value_bytes(val, out, cap, out_len);
        if (val) kmipkit_ttlv_value_view_release(val);
        if (field) kmipkit_ttlv_item_view_release(field);
        if (match) return true;
    }
    return false;
}

typedef struct {
    uint8_t bytes[512];
    size_t size;
} generic_correlation_t;

static bool generic_nonce_valid(kmipkit_response_header_view_t *header) {
    kmipkit_ttlv_structure_t *owned = NULL;
    const bool valid = kmipkit_response_header_view_ttlv(header, &owned) == 0 && nonce_in_header(owned);
    if (owned) kmipkit_ttlv_structure_release(owned);
    return valid;
}

static bool append_attestation_capable(kmip_live_client_t *client, kmipkit_ttlv_structure_t **header) {
    kmipkit_ttlv_value_t *value = NULL;
    bool appended = kmipkit_ttlv_value_boolean(1, &value) == 0 &&
        append_ttlv_value(client, header, 0x4200D3, &value);
    if (value) kmipkit_ttlv_value_release(value);
    return appended;
}

static kmip_execution_outcome_t execute_generic_custom_with_pending(
    kmip_live_client_t *client, uint32_t operation, kmipkit_ttlv_structure_t *payload_body,
    generic_payload_check_fn check_fn, void *ctx, generic_correlation_t *pending, bool expect_nonce,
    kmipkit_ttlv_structure_t *authentication) {
    kmip_execution_outcome_t outcome = {.executed = true};
    kmipkit_ttlv_structure_t *ver = make_ttlv_struct();
    kmipkit_ttlv_structure_t *hdr = make_ttlv_struct();
    kmipkit_ttlv_structure_t *batch = make_ttlv_struct();
    kmipkit_ttlv_structure_t *msg = make_ttlv_struct();
    bool built = ver && hdr && batch && msg &&
        append_ttlv_int(client, &ver, 0x42006a, 2) &&
        append_ttlv_int(client, &ver, 0x42006b, client->protocol_minor) &&
        move_ttlv_struct(client, &hdr, 0x420069, &ver) &&
        (!pending || operation != 1 || append_ttlv_enum(client, &hdr, 0x420007, 1)) &&
        (!expect_nonce || append_attestation_capable(client, &hdr)) &&
        (!authentication || move_ttlv_struct(client, &hdr, 0x42000C, &authentication)) &&
        append_ttlv_int(client, &hdr, 0x42000d, 1) &&
        append_ttlv_enum(client, &batch, 0x42005c, operation) &&
        move_ttlv_struct(client, &batch, 0x420079, &payload_body) &&
        move_ttlv_struct(client, &msg, 0x420077, &hdr) &&
        move_ttlv_struct(client, &msg, 0x42000f, &batch);
    if (authentication) kmipkit_ttlv_structure_release(authentication);
    if (ver) kmipkit_ttlv_structure_release(ver);
    if (hdr) kmipkit_ttlv_structure_release(hdr);
    if (batch) kmipkit_ttlv_structure_release(batch);
    if (payload_body) kmipkit_ttlv_structure_release(payload_body);
    kmipkit_ttlv_item_t *request = built ? wrap_ttlv_root(client, 0x420078, msg) : (kmipkit_ttlv_structure_release(msg), NULL);
    kmipkit_ttlv_item_view_t *view = NULL;
    size_t capacity = 2048;
    uint8_t *wire = malloc(capacity), *response = NULL;
    size_t request_size = 0, response_size = 0;
    bool ok = wire && request && kmipkit_ttlv_item_view_from_item(request, &view) == 0 &&
        encode_generic_item(view, wire, capacity, &request_size) && request_size <= KMIP_MAX_REQUEST_BYTES &&
        kmip_generic_tls_exchange(client->configuration, wire, request_size, KMIP_MAX_REQUEST_BYTES,
                                  &response, &response_size);
    if (ok) {
        kmipkit_ttlv_decode_error_v1_t err = {.struct_size = sizeof(err), .abi_version = 1};
        kmipkit_ttlv_item_t *root = NULL;
        kmipkit_ttlv_item_view_t *riv = NULL;
        kmipkit_ttlv_value_view_t *rvv = NULL;
        kmipkit_ttlv_structure_view_t *rsv = NULL, *bview = NULL, *pview = NULL;
        kmipkit_ttlv_structure_t *copy = NULL, *bttlv = NULL;
        kmipkit_message_validation_error_t *merr = NULL;
        kmipkit_response_message_t *rmsg = NULL;
        kmipkit_response_header_view_t *rhdr = NULL;
        kmipkit_response_batch_item_view_t *rbatch = NULL;
        kmipkit_protocol_version_v1_t pver = {0};
        uint32_t actual_op = 0, status = 0, reason = 0;
        uint64_t bcount = 0;
        uint8_t present = 0, has_operation = 0;
        ok = kmipkit_ttlv_decode(response, response_size, &err, &root) == 0 &&
            kmipkit_ttlv_item_view_from_item(root, &riv) == 0 &&
            item_view_has_tag(riv, 0x42007b, KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &rvv) &&
            kmipkit_ttlv_value_view_structure(rvv, &rsv) == 0 &&
            (copy = copy_generic_structure(rsv, client->limits)) != NULL &&
            kmipkit_response_message_from_ttlv(copy, &rmsg, &merr) == 0 &&
            kmipkit_response_message_header(rmsg, &rhdr) == 0 &&
            kmipkit_response_header_view_protocol_version(rhdr, &pver) == 0 &&
            pver.major == 2 && pver.minor == client->protocol_minor &&
            kmipkit_response_message_batch_item_count(rmsg, &bcount) == 0 && bcount == 1 &&
            kmipkit_response_message_batch_item_at(rmsg, 0, &rbatch) == 0 &&
            kmipkit_response_batch_item_view_operation(rbatch, &has_operation, &actual_op) == 0 &&
            kmipkit_response_batch_item_view_result_status(rbatch, &present, &status) == 0 && present &&
            (has_operation ? actual_op == operation : status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED) &&
            kmipkit_response_batch_item_view_ttlv(rbatch, &bttlv) == 0 &&
            kmipkit_ttlv_structure_view(bttlv, &bview) == 0;
        if (ok) {
            bool has_reason = generic_enum_field(bview, 0x42007e, &reason);
            kmipkit_client_batch_item_metadata_v2_t meta = {
                .result_status = status, .has_result_reason = has_reason, .result_reason = reason,
            };
            record_kmip_result(&outcome, &meta);
            if (outcome.success) {
                ok = !has_reason && generic_structure_field(bview, 0x42007c, &pview) &&
                    (!check_fn || check_fn(pview, ctx)) && (!expect_nonce || generic_nonce_valid(rhdr));
            } else if (status == 2 && (pending || operation == 0x19)) {
                const bool has_payload = generic_structure_field(bview, 0x42007c, &pview);
                uint64_t count = 0;
                ok = pending && !has_reason &&
                    ((operation == 1 && has_payload &&
                      kmipkit_ttlv_structure_view_item_count(pview, &count) == 0 && count == 0) ||
                     (operation == 0x1a && !has_payload)) &&
                    generic_extract_bytes(bview, 0x420006, pending->bytes, sizeof(pending->bytes), &pending->size) &&
                    pending->size != 0;
            }
        }
        if (pview) kmipkit_ttlv_structure_view_release(pview);
        if (bview) kmipkit_ttlv_structure_view_release(bview);
        if (bttlv) kmipkit_ttlv_structure_release(bttlv);
        if (rbatch) kmipkit_response_batch_item_release(rbatch);
        if (rhdr) kmipkit_response_header_view_release(rhdr);
        if (rmsg) kmipkit_response_message_release(rmsg);
        if (merr) kmipkit_message_validation_error_release(merr);
        if (rsv) kmipkit_ttlv_structure_view_release(rsv);
        if (rvv) kmipkit_ttlv_value_view_release(rvv);
        if (riv) kmipkit_ttlv_item_view_release(riv);
        if (root) kmipkit_ttlv_item_release(root);
    }
    if (!ok) {
        outcome.success = false;
        outcome.library_validated = false;
        outcome.library_failed = true;
        const char *diagnostic = expect_nonce && outcome.has_result_status_code && outcome.result_status_code == 0
            ? "Generic Query did not return a usable Nonce."
            : "Generic TTLV exchange or validation failed.";
        snprintf(outcome.result_reason, sizeof(outcome.result_reason), "%s", diagnostic);
    }
    if (wire) OPENSSL_cleanse(wire, capacity);
    free(wire);
    if (response) OPENSSL_cleanse(response, response_size);
    free(response);
    if (view) kmipkit_ttlv_item_view_release(view);
    if (request) kmipkit_ttlv_item_release(request);
    return outcome;
}

static kmip_execution_outcome_t execute_generic_custom(kmip_live_client_t *client, uint32_t operation,
                                                       kmipkit_ttlv_structure_t *payload_body,
                                                       generic_payload_check_fn check_fn, void *ctx) {
    return execute_generic_custom_with_pending(client, operation, payload_body, check_fn, ctx, NULL, false, NULL);
}

typedef struct {
    char ids[4][256];
    size_t count;
    uint8_t bytes[512];
    size_t bytes_len;
    const char *expected_id;
    const uint8_t *expected_bytes;
    size_t expected_bytes_len;
} generic_ext_ctx_t;

static bool check_ext_single_id(kmipkit_ttlv_structure_view_t *payload, void *raw) {
    generic_ext_ctx_t *ctx = raw;
    if (ctx->count < 4 && generic_extract_text(payload, 0x420094, ctx->ids[ctx->count], sizeof(ctx->ids[0]))) {
        if (ctx->expected_id && strcmp(ctx->ids[ctx->count], ctx->expected_id) == 0) return false;
        ctx->count++;
        return true;
    }
    return false;
}

static bool check_ext_same_id(kmipkit_ttlv_structure_view_t *payload, void *raw) {
    generic_ext_ctx_t *ctx = raw;
    char buf[256] = {0};
    return generic_extract_text(payload, 0x420094, buf, sizeof(buf)) && strcmp(buf, ctx->expected_id) == 0;
}

static bool check_ext_export(kmipkit_ttlv_structure_view_t *payload, void *raw) {
    kmipkit_ttlv_structure_view_t *sk = NULL;
    bool ok = check_ext_same_id(payload, raw) && generic_structure_field(payload, 0x42008f, &sk);
    if (sk) kmipkit_ttlv_structure_view_release(sk);
    return ok;
}

static bool check_ext_key_pair(kmipkit_ttlv_structure_view_t *payload, void *raw) {
    generic_ext_ctx_t *ctx = raw;
    return ctx->count + 2 <= 4 &&
        generic_extract_text(payload, 0x420066, ctx->ids[ctx->count], sizeof(ctx->ids[0])) &&
        generic_extract_text(payload, 0x42006f, ctx->ids[ctx->count + 1], sizeof(ctx->ids[0])) &&
        (ctx->count += 2, true);
}

static bool check_ext_split_parts(kmipkit_ttlv_structure_view_t *payload, void *raw) {
    generic_ext_ctx_t *ctx = raw;
    uint64_t count = 0;
    if (kmipkit_ttlv_structure_view_item_count(payload, &count) != 0) return false;
    size_t found = 0;
    for (uint64_t i = 0; i < count && ctx->count < 4; i++) {
        kmipkit_ttlv_item_view_t *f = NULL;
        kmipkit_ttlv_value_view_t *v = NULL;
        size_t len = 0;
        if (kmipkit_ttlv_structure_view_item_at(payload, i, &f) == 0 &&
            item_view_has_tag(f, 0x420094, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING, &v) &&
            generic_extract_value_bytes(v, (uint8_t *)ctx->ids[ctx->count], 255, &len)) {
            ctx->ids[ctx->count][len] = '\0';
            ctx->count++;
            found++;
        }
        if (v) kmipkit_ttlv_value_view_release(v);
        if (f) kmipkit_ttlv_item_view_release(f);
    }
    return found == 2;
}

static bool check_ext_bytes_field(kmipkit_ttlv_structure_view_t *payload, void *raw, uint32_t tag) {
    generic_ext_ctx_t *ctx = raw;
    return (!ctx->expected_id || check_ext_same_id(payload, raw)) &&
        generic_extract_bytes(payload, tag, ctx->bytes, sizeof(ctx->bytes), &ctx->bytes_len);
}

static bool check_ext_data(kmipkit_ttlv_structure_view_t *p, void *ctx) { return check_ext_bytes_field(p, ctx, 0x4200c2); }
static bool check_ext_mac(kmipkit_ttlv_structure_view_t *p, void *ctx) { return check_ext_bytes_field(p, ctx, 0x4200c6); }
static bool check_ext_sig(kmipkit_ttlv_structure_view_t *p, void *ctx) { return check_ext_bytes_field(p, ctx, 0x4200c3); }

static bool check_ext_decrypt(kmipkit_ttlv_structure_view_t *p, void *raw) {
    generic_ext_ctx_t *ctx = raw;
    return check_ext_data(p, raw) && ctx->bytes_len == ctx->expected_bytes_len &&
        memcmp(ctx->bytes, ctx->expected_bytes, ctx->expected_bytes_len) == 0;
}

static bool check_ext_valid(kmipkit_ttlv_structure_view_t *p, void *raw) {
    (void)raw;
    uint32_t v = 0;
    return generic_enum_field(p, 0x42009b, &v) && v == 1;
}

static kmip_execution_outcome_t generic_ext_id_op(kmip_live_client_t *client, uint32_t op, const char *uid) {
    kmipkit_ttlv_structure_t *p = make_ttlv_struct();
    append_ttlv_text(client, &p, 0x420094, uid);
    if (op == KMIPKIT_ENUMERATION_OPERATION_REVOKE) {
        kmipkit_ttlv_structure_t *rr = make_ttlv_struct();
        append_ttlv_enum(client, &rr, 0x420082, 6);
        append_ttlv_struct(client, &p, 0x420081, rr);
    }
    return execute_generic_custom(client, op, p, NULL, NULL);
}

static bool append_register_fixture(kmip_live_client_t *client, kmipkit_ttlv_structure_t **payload,
                                    const char *hex) {
    kmipkit_ttlv_item_t *item = NULL;
    if (decode_register_fixture(hex, client, &item) != 0) return false;
    kmipkit_ttlv_structure_t *previous = *payload;
    *payload = NULL;
    return kmipkit_ttlv_structure_with_item(previous, item, client->limits, payload) == 0;
}

typedef struct {
    const kmip_test_case_t *test_case;
    const char *identifier;
    bool matched;
} generic_attribute_readback_t;

static bool check_generic_registered_attribute(kmipkit_ttlv_structure_view_t *payload, void *raw) {
    generic_attribute_readback_t *context = raw;
    kmipkit_ttlv_structure_view_t *attrs = NULL;
    context->matched = structure_view_has_text(payload, 0x420094, (const uint8_t *)context->identifier,
        strlen(context->identifier)) && generic_structure_field(payload, 0x420125, &attrs) &&
        matches_registered_attribute(attrs, context->test_case);
    kmipkit_ttlv_structure_view_release(attrs);
    return true;
}

static kmip_execution_outcome_t read_generic_registered_attribute(
    kmip_live_client_t *client, const kmip_test_case_t *test_case, const char *identifier) {
    kmipkit_ttlv_structure_t *payload = make_ttlv_struct();
    kmipkit_ttlv_structure_t *reference = make_ttlv_struct();
    const bool built = payload && reference && append_ttlv_text(client, &payload, 0x420094, identifier) &&
        append_ttlv_text(client, &reference, 0x42009d, test_case->attribute_vendor_identification) &&
        append_ttlv_text(client, &reference, 0x42000a, test_case->attribute_reference_name) &&
        move_ttlv_struct(client, &payload, 0x42013b, &reference);
    kmipkit_ttlv_structure_release(reference);
    if (!built) {
        kmipkit_ttlv_structure_release(payload);
        return (kmip_execution_outcome_t){.executed = true, .library_failed = true};
    }
    generic_attribute_readback_t context = {.test_case = test_case, .identifier = identifier};
    kmip_execution_outcome_t result = execute_generic_custom(client, KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES,
        payload, check_generic_registered_attribute, &context);
    if (result.success && !context.matched) {
        result.success = false;
        snprintf(result.result_reason, sizeof(result.result_reason),
                 "Get Attributes did not return the registered vendor value.");
    }
    return result;
}

static kmip_execution_outcome_t execute_generic_transparent_register(
    kmip_live_client_t *client, const kmip_test_case_t *test_case) {
    const uint32_t object_type = transparent_register_type(test_case);
    kmipkit_ttlv_structure_t *payload = make_ttlv_struct();
    if (!payload || !object_type || !append_ttlv_enum(client, &payload, 0x420057, object_type) ||
        !append_register_fixture(client, &payload, test_case->register_attributes_ttlv) ||
        !append_register_fixture(client, &payload, test_case->register_object_ttlv)) {
        kmipkit_ttlv_structure_release(payload);
        kmip_execution_outcome_t failure = {.executed = true, .library_failed = true};
        snprintf(failure.result_reason, sizeof(failure.result_reason), "Invalid transparent Register fixture.");
        return failure;
    }
    generic_ext_ctx_t owned = {0};
    kmip_execution_outcome_t outcome = execute_generic_custom(
        client, KMIPKIT_ENUMERATION_OPERATION_REGISTER, payload, check_ext_single_id, &owned);
    if (outcome.success && test_case->register_attribute_value[0])
        outcome = read_generic_registered_attribute(client, test_case, owned.ids[0]);
    if (owned.count &&
        !generic_ext_id_op(client, KMIPKIT_ENUMERATION_OPERATION_DESTROY, owned.ids[0]).success) {
        outcome.success = false;
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Could not destroy the generic transparent Register fixture.");
    }
    return outcome;
}

static void generic_ext_cleanup(kmip_live_client_t *client, const generic_ext_ctx_t *ctx);

typedef struct {
    const char *identifier;
    bool matched;
} generic_certificate_attributes_t;

static bool check_generic_certificate_attributes(
    kmipkit_ttlv_structure_view_t *payload, void *raw) {
    generic_certificate_attributes_t *context = raw;
    kmipkit_ttlv_structure_view_t *attributes = NULL;
    kmipkit_ttlv_structure_view_t *issuer = NULL;
    kmipkit_ttlv_structure_view_t *subject = NULL;
    context->matched = structure_view_has_text(
            payload, UINT32_C(0x420094), (const uint8_t *)context->identifier,
            (uint64_t)strlen(context->identifier)) &&
        generic_structure_field(payload, UINT32_C(0x420125), &attributes) &&
        generic_structure_field(attributes, UINT32_C(0x4200b6), &issuer) &&
        generic_structure_field(attributes, UINT32_C(0x4200b7), &subject);
    if (subject) kmipkit_ttlv_structure_view_release(subject);
    if (issuer) kmipkit_ttlv_structure_view_release(issuer);
    if (attributes) kmipkit_ttlv_structure_view_release(attributes);
    return true;
}

static kmip_execution_outcome_t read_generic_certificate_attributes(
    kmip_live_client_t *client, const char *identifier) {
    kmipkit_ttlv_structure_t *payload = make_ttlv_struct();
    if (!payload || !append_ttlv_text(client, &payload, UINT32_C(0x420094), identifier)) {
        kmipkit_ttlv_structure_release(payload);
        return (kmip_execution_outcome_t){.executed = true, .library_failed = true};
    }
    generic_certificate_attributes_t context = {.identifier = identifier};
    kmip_execution_outcome_t outcome = execute_generic_custom(
        client, KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES, payload,
        check_generic_certificate_attributes, &context);
    if (outcome.success && !context.matched) {
        outcome.success = false;
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "Get Attributes omitted the requested X.509 issuer or subject fields.");
    }
    return outcome;
}

static kmip_execution_outcome_t execute_generic_managed_object_register(
    kmip_live_client_t *client, const kmip_test_case_t *test_case) {
    static const uint8_t key_material[32] = {
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    };
    const char *object_name = test_case ? test_case->object_type : NULL;
    uint32_t object_type = 0;
    uint32_t object_tag = 0;
    if (!object_name) return outcome_not_run("The generic Register fixture has no managed object type.");
    if (strcmp(object_name, "Certificate") == 0) {
        object_type = 1;
        object_tag = 0x420013;
    } else if (strcmp(object_name, "PGP Key") == 0) {
        object_type = 9;
        object_tag = 0x4200bd;
    } else if (strcmp(object_name, "Opaque Object") == 0) {
        object_type = 8;
        object_tag = 0x42005b;
    } else if (strcmp(object_name, "Secret Data") == 0) {
        object_type = 7;
        object_tag = 0x420085;
    } else {
        return outcome_not_run("The generic Register fixture does not support this managed object.");
    }

    kmipkit_ttlv_structure_t *payload = make_ttlv_struct();
    kmipkit_ttlv_structure_t *attributes = make_ttlv_struct();
    kmipkit_ttlv_structure_t *object = make_ttlv_struct();
    kmipkit_ttlv_structure_t *key_block = make_ttlv_struct();
    kmipkit_ttlv_structure_t *key_value = make_ttlv_struct();
    bool built = payload && attributes && object && append_ttlv_enum(client, &payload, 0x420057, object_type);
    uint8_t *certificate_data = NULL;
    uint64_t certificate_length = 0;
    if (built && object_type == 1) {
        const char *path = test_case->register_object_path[0] ?
            test_case->register_object_path : test_case->certificate_object_path;
        built = read_register_fixture_bytes(path, &certificate_data, &certificate_length) == 0 &&
            append_ttlv_enum(client, &attributes, 0x420028, 6) &&
            append_ttlv_int(client, &attributes, 0x42002a, 256) &&
            append_ttlv_int(client, &attributes, 0x42002c, 0x20) &&
            append_ttlv_int(client, &attributes, 0x4200ad, (int64_t)certificate_length * 8) &&
            append_ttlv_enum(client, &object, 0x42001d, 1) &&
            append_ttlv_bytes(client, &object, 0x42001e, certificate_data, (size_t)certificate_length);
    } else if (built && object_type == 8) {
        static const uint8_t opaque_data[] = "KMIPKit generic opaque fixture";
        built = append_ttlv_enum(client, &object, 0x420059, 0x80000001) &&
            append_ttlv_bytes(client, &object, 0x42005a, opaque_data, sizeof(opaque_data) - 1);
    } else if (built) {
        built = append_ttlv_enum(client, &key_block, 0x420042, 1) &&
            append_ttlv_bytes(client, &key_value, 0x420043, key_material, sizeof(key_material)) &&
            move_ttlv_struct(client, &key_block, 0x420045, &key_value);
        if (built && object_type == 9) {
            built = append_ttlv_enum(client, &object, 0x4200be, 4) &&
                append_ttlv_enum(client, &key_block, 0x420028, 3) &&
                append_ttlv_int(client, &key_block, 0x42002a, 256);
        } else if (built) {
            built = append_ttlv_enum(client, &object, 0x420086, 1) &&
                append_ttlv_int(client, &attributes, 0x42002c, 12);
        }
        if (built) built = move_ttlv_struct(client, &object, 0x420040, &key_block);
    }
    if (built && object_type == 9) built = append_ttlv_int(client, &attributes, 0x42002c, 4);
    if (built) built = move_ttlv_struct(client, &payload, 0x420125, &attributes) &&
        move_ttlv_struct(client, &payload, object_tag, &object);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (object) kmipkit_ttlv_structure_release(object);
    if (key_block) kmipkit_ttlv_structure_release(key_block);
    if (key_value) kmipkit_ttlv_structure_release(key_value);
    if (certificate_data) {
        OPENSSL_cleanse(certificate_data, (size_t)certificate_length);
        free(certificate_data);
    }
    if (!built) {
        if (payload) kmipkit_ttlv_structure_release(payload);
        kmip_execution_outcome_t failure = {.executed = true, .library_failed = true};
        snprintf(failure.result_reason, sizeof(failure.result_reason), "Could not construct generic managed object.");
        return failure;
    }
    generic_ext_ctx_t owned = {0};
    kmip_execution_outcome_t outcome = execute_generic_custom(
        client, KMIPKIT_ENUMERATION_OPERATION_REGISTER, payload, check_ext_single_id, &owned);
    if (outcome.success && strcmp(test_case->attribute, "Certificate Attributes") == 0 &&
        owned.count == 1)
        outcome = read_generic_certificate_attributes(client, owned.ids[0]);
    generic_ext_cleanup(client, &owned);
    return outcome;
}

static void generic_ext_cleanup(kmip_live_client_t *client, const generic_ext_ctx_t *ctx) {
    for (size_t i = 0; i < ctx->count; i++) {
        generic_ext_id_op(client, KMIPKIT_ENUMERATION_OPERATION_REVOKE, ctx->ids[i]);
        generic_ext_id_op(client, KMIPKIT_ENUMERATION_OPERATION_DESTROY, ctx->ids[i]);
    }
}

static uint32_t generic_extended_operation(const char *id) {
    if (strcmp(id, "test-op-create-key-pair") == 0 ||
        strcmp(id, "test-obj-private-key") == 0 ||
        strcmp(id, "test-obj-public-key") == 0) return 0x02;
    if (strcmp(id, "test-op-register") == 0 ||
        strcmp(id, "test-obj-certificate") == 0 ||
        strcmp(id, "test-obj-pgp-key") == 0 ||
        strcmp(id, "test-obj-opaque-object") == 0 ||
        strcmp(id, "test-obj-secret-data") == 0) return 0x03;
    if (strcmp(id, "test-op-re-key") == 0) return 0x04;
    if (strcmp(id, "test-op-derive-key") == 0) return 0x05;
    if (strcmp(id, "test-op-certify") == 0) return 0x06;
    if (strcmp(id, "test-op-re-certify") == 0) return 0x07;
    if (strcmp(id, "test-op-get-usage-allocation") == 0) return 0x11;
    if (strcmp(id, "test-op-validate") == 0) return 0x17;
    if (strcmp(id, "test-op-cancel") == 0) return 0x19;
    if (strcmp(id, "test-op-poll") == 0) return 0x1a;
    if (strcmp(id, "test-op-re-key-key-pair") == 0) return 0x1d;
    if (strcmp(id, "test-op-encrypt") == 0 || strcmp(id, "test-crypto-encrypt-aes-256-cbc") == 0) return 0x1f;
    if (strcmp(id, "test-op-decrypt") == 0 || strcmp(id, "test-crypto-decrypt-aes-256-cbc") == 0) return 0x20;
    if (strcmp(id, "test-op-sign") == 0 || strcmp(id, "test-crypto-sign-rsa-2048-pkcs1_v1_5") == 0 ||
        strcmp(id, "test-crypto-sign-ecdsa-256-p_256") == 0) return 0x21;
    if (strcmp(id, "test-op-signature-verify") == 0 || strcmp(id, "test-crypto-signature-verify-rsa-2048-pkcs1_v1_5") == 0 ||
        strcmp(id, "test-crypto-signature-verify-ecdsa-256-p_256") == 0) return 0x22;
    if (strcmp(id, "test-op-mac") == 0 || strcmp(id, "test-crypto-mac-hmac_sha256-256") == 0) return 0x23;
    if (strcmp(id, "test-op-mac-verify") == 0 || strcmp(id, "test-crypto-mac-verify-hmac_sha256-256") == 0) return 0x24;
    if (strcmp(id, "test-op-create-split-key") == 0 ||
        strcmp(id, "test-obj-split-key") == 0) return 0x28;
    if (strcmp(id, "test-op-join-split-key") == 0) return 0x29;
    if (strcmp(id, "test-op-import") == 0) return 0x2a;
    if (strcmp(id, "test-op-export") == 0) return 0x2b;
    return 0;
}

typedef struct {
    generic_ext_ctx_t *key;
    uint8_t tag[16];
} generic_gcm_response_t;

static bool check_generic_gcm_encrypt(kmipkit_ttlv_structure_view_t *payload, void *context) {
    generic_gcm_response_t *response = context;
    size_t tag_size = 0;
    return check_ext_data(payload, response->key) && response->key->bytes_len == sizeof(gcm_plaintext) &&
        generic_extract_bytes(payload, 0x4200ff, response->tag, sizeof(response->tag), &tag_size) &&
        tag_size == sizeof(response->tag);
}

static bool check_generic_gcm_unexpected_success(kmipkit_ttlv_structure_view_t *payload, void *context) {
    (void)payload;
    (void)context;
    return false;
}

static kmipkit_ttlv_structure_t *generic_gcm_payload(kmip_live_client_t *client, const char *identifier,
    const uint8_t *data, const uint8_t *tag) {
    kmipkit_ttlv_structure_t *payload = make_ttlv_struct(), *parameters = make_ttlv_struct();
    bool valid = payload && parameters && append_ttlv_enum(client, &parameters, 0x420011, 9) &&
        append_ttlv_enum(client, &parameters, 0x42005f, 1) &&
        append_ttlv_int(client, &parameters, 0x4200cd, 96) &&
        append_ttlv_int(client, &parameters, 0x4200ce, 16) &&
        append_ttlv_text(client, &payload, 0x420094, identifier) &&
        move_ttlv_struct(client, &payload, 0x42002b, &parameters) &&
        append_ttlv_bytes(client, &payload, 0x4200c2, data, sizeof(gcm_plaintext)) &&
        append_ttlv_bytes(client, &payload, 0x42003d, gcm_iv, sizeof(gcm_iv)) &&
        append_ttlv_bytes(client, &payload, 0x4200fe, gcm_aad, sizeof(gcm_aad) - 1) &&
        (!tag || append_ttlv_bytes(client, &payload, 0x4200ff, tag, 16));
    if (parameters) kmipkit_ttlv_structure_release(parameters);
    if (!valid && payload) kmipkit_ttlv_structure_release(payload);
    return valid ? payload : NULL;
}

static kmip_execution_outcome_t execute_generic_gcm(kmip_live_client_t *client, uint32_t operation,
    generic_ext_ctx_t *key, bool invalid_tag) {
    if (!generic_ext_id_op(client, 0x12, key->ids[0]).success)
        return outcome_not_run("The prerequisite Activate request failed.");
    generic_gcm_response_t response = {.key = key};
    kmipkit_ttlv_structure_t *payload = generic_gcm_payload(client, key->ids[0], gcm_plaintext, NULL);
    if (!payload) return outcome_not_run("Could not construct the AES-GCM Encrypt request.");
    kmip_execution_outcome_t outcome =
        execute_generic_custom(client, 0x1f, payload, check_generic_gcm_encrypt, &response);
    if (operation == KMIPKIT_ENUMERATION_OPERATION_DECRYPT) {
        if (!outcome.success) {
            outcome = outcome_not_run("The prerequisite Encrypt request failed.");
        } else {
            if (invalid_tag) response.tag[0] ^= 1;
            payload = generic_gcm_payload(client, key->ids[0], key->bytes, response.tag);
            if (!payload) {
                outcome = outcome_not_run("Could not construct the AES-GCM Decrypt request.");
            } else {
                key->expected_bytes = gcm_plaintext;
                key->expected_bytes_len = sizeof(gcm_plaintext);
                outcome = execute_generic_custom(client, 0x20, payload,
                    invalid_tag ? check_generic_gcm_unexpected_success : check_ext_decrypt, key);
                if (invalid_tag) check_gcm_negative_result(&outcome);
            }
        }
    }
    OPENSSL_cleanse(response.tag, sizeof(response.tag));
    return outcome;
}

static bool generic_key_block_response(kmipkit_ttlv_structure_view_t *payload, void *raw) {
    const generic_ext_ctx_t *context = raw;
    const char *wrapping_key = context->count == 2 ? context->ids[1] : NULL;
    return key_block_number_is(payload, 0x420057, 2, true) &&
        key_block_bytes_match(payload, 0x420094, (const uint8_t *)context->ids[0], strlen(context->ids[0])) &&
        fixture_key_block_matches(payload, (const uint8_t *)wrapping_key, wrapping_key ? strlen(wrapping_key) : 0, 7);
}

static bool create_generic_key_block_fixture(kmip_live_client_t *client, uint32_t mask,
    generic_ext_ctx_t *context) {
    kmipkit_ttlv_structure_t *attrs = NULL, *payload = make_ttlv_struct();
    bool built = payload && make_key_block_attributes(client, mask, &attrs) &&
        append_ttlv_enum(client, &payload, 0x420057, 2) &&
        move_ttlv_struct(client, &payload, 0x420125, &attrs);
    if (attrs) kmipkit_ttlv_structure_release(attrs);
    if (built) return execute_generic_custom(client, 1, payload, check_ext_single_id, context).success;
    if (payload) kmipkit_ttlv_structure_release(payload);
    return false;
}

static kmip_execution_outcome_t execute_generic_key_block(kmip_live_client_t *client, bool wrapped) {
    generic_ext_ctx_t context = {0};
    kmipkit_ttlv_structure_t *payload = NULL, *spec = NULL;
    kmip_execution_outcome_t out = outcome_not_run("The prerequisite Create request failed.");
    if (!create_generic_key_block_fixture(client, 12, &context) ||
        (wrapped && !create_generic_key_block_fixture(client, 48, &context))) goto cleanup;
    if (wrapped) {
        out = outcome_not_run("The prerequisite Activate request failed.");
        if (!generic_ext_id_op(client, 0x12, context.ids[1]).success) goto cleanup;
    }
    out = outcome_not_run("Could not construct the Key Block Get request.");
    payload = make_ttlv_struct();
    if (!payload || !append_ttlv_text(client, &payload, 0x420094, context.ids[0])) goto cleanup;
    if (wrapped) {
        if (!create_get_wrapping_spec(client, (const uint8_t *)context.ids[1], strlen(context.ids[1]), &spec) ||
            !move_ttlv_struct(client, &payload, 0x420047, &spec)) goto cleanup;
    } else if (!append_ttlv_enum(client, &payload, 0x420042, 7)) goto cleanup;
    out = execute_generic_custom(client, 0x0a, payload, generic_key_block_response, &context);
    payload = NULL;

cleanup:
    if (payload) kmipkit_ttlv_structure_release(payload);
    if (spec) kmipkit_ttlv_structure_release(spec);
    generic_ext_cleanup(client, &context);
    return out;
}

typedef struct {
    const char *identifier;
    uint32_t format;
    uint32_t object_type;
} generic_asymmetric_material_t;

static bool generic_asymmetric_material(kmipkit_ttlv_structure_view_t *payload, void *raw) {
    const generic_asymmetric_material_t *context = raw;
    return key_block_number_is(payload, 0x420057, context->object_type, true) &&
        key_block_bytes_match(payload, 0x420094, (const uint8_t *)context->identifier, strlen(context->identifier)) &&
        fixture_key_block_matches(payload, NULL, 0, context->format);
}

static kmip_execution_outcome_t execute_generic_asymmetric_key(kmip_live_client_t *client, uint32_t format) {
    kmipkit_ttlv_structure_t *attrs[3] = {NULL}, *payload = make_ttlv_struct();
    generic_ext_ctx_t keys = {0};
    bool public_key = format == 11 || format == 21;
    generic_asymmetric_material_t proof = {
        .identifier = keys.ids[public_key ? 1 : 0], .format = format, .object_type = public_key ? 3 : 4
    };
    kmip_execution_outcome_t outcome = outcome_not_run("The prerequisite Create Key Pair failed.");
    if (!payload || !asymmetric_key_attributes(client, format, attrs)) goto cleanup;
    for (uint32_t index = 0; index < 3; ++index) {
        if (!move_ttlv_struct(client, &payload, 0x420126 + index, &attrs[index])) goto cleanup;
    }
    kmip_execution_outcome_t created = execute_generic_custom(client, 2, payload, check_ext_key_pair, &keys);
    payload = NULL;
    if (!created.success || keys.count != 2 || strcmp(keys.ids[0], keys.ids[1]) == 0) goto cleanup;
    outcome = outcome_not_run("Could not construct the transparent key Get request.");
    payload = make_ttlv_struct();
    if (!payload || !append_ttlv_text(client, &payload, 0x420094, proof.identifier) ||
        !append_ttlv_enum(client, &payload, 0x420042, format)) goto cleanup;
    outcome = execute_generic_custom(client, 0x0a, payload, generic_asymmetric_material, &proof);
    payload = NULL;

cleanup:
    if (payload) kmipkit_ttlv_structure_release(payload);
    for (size_t index = 0; index < 3; ++index)
        if (attrs[index]) kmipkit_ttlv_structure_release(attrs[index]);
    generic_ext_cleanup(client, &keys);
    return outcome;
}

static kmip_execution_outcome_t execute_generic_extended(kmip_live_client_t *client, uint32_t op,
    bool gcm, bool invalid_tag) {
    generic_ext_ctx_t ctx = {0};
    kmip_execution_outcome_t out = {.executed = true};
    if (op == 0x03 || op == 0x2a) {
        static const uint8_t key16[16] = {0x11};
        kmipkit_ttlv_structure_t *p = make_ttlv_struct();
        kmipkit_ttlv_structure_t *attrs = make_ttlv_struct();
        kmipkit_ttlv_structure_t *kv = make_ttlv_struct();
        kmipkit_ttlv_structure_t *kb = make_ttlv_struct();
        kmipkit_ttlv_structure_t *sk = make_ttlv_struct();
        if (op == 0x2a) append_ttlv_text(client, &p, 0x420094, "kmipkit-generic-import");
        append_ttlv_enum(client, &p, 0x420057, 2);
        if (op == 0x2a) append_ttlv_bool(client, &p, 0x420124, false);
        append_ttlv_enum(client, &attrs, 0x420028, 3);
        append_ttlv_int(client, &attrs, 0x42002a, 128);
        append_ttlv_int(client, &attrs, 0x42002c, 4);
        append_ttlv_struct(client, &p, 0x420125, attrs);
        append_ttlv_bytes(client, &kv, 0x420043, key16, sizeof(key16));
        append_ttlv_enum(client, &kb, 0x420042, 1);
        append_ttlv_struct(client, &kb, 0x420045, kv);
        append_ttlv_struct(client, &sk, 0x420040, kb);
        append_ttlv_struct(client, &p, 0x42008f, sk);
        out = execute_generic_custom(client, op, p, check_ext_single_id, &ctx);
        generic_ext_cleanup(client, &ctx);
        return out;
    }
    if (op == 0x02 || op == 0x1d || op == 0x06 || op == 0x07 || op == 0x17 || op == 0x21 || op == 0x22) {
        kmipkit_ttlv_structure_t *p = make_ttlv_struct();
        kmipkit_ttlv_structure_t *c = make_ttlv_struct();
        kmipkit_ttlv_structure_t *pr = make_ttlv_struct();
        kmipkit_ttlv_structure_t *pu = make_ttlv_struct();
        append_ttlv_enum(client, &c, 0x420028, 4);
        append_ttlv_int(client, &c, 0x42002a, 2048);
        append_ttlv_int(client, &pr, 0x42002c, 1);
        append_ttlv_int(client, &pu, 0x42002c, 2);
        append_ttlv_struct(client, &p, 0x420126, c);
        append_ttlv_struct(client, &p, 0x420127, pr);
        append_ttlv_struct(client, &p, 0x420128, pu);
        out = execute_generic_custom(client, 0x02, p, check_ext_key_pair, &ctx);
        if (op == 0x02 || !out.success) {
            generic_ext_cleanup(client, &ctx);
            return op == 0x02 ? out : outcome_not_run("The prerequisite Create Key Pair request failed.");
        }
        if (op == 0x1d) {
            kmipkit_ttlv_structure_t *rk = make_ttlv_struct();
            append_ttlv_text(client, &rk, 0x420066, ctx.ids[0]);
            append_ttlv_interval(client, &rk, 0x420058, 3600);
            out = execute_generic_custom(client, 0x1d, rk, check_ext_key_pair, &ctx);
        } else if (op == 0x06 || op == 0x07 || op == 0x17) {
            kmipkit_ttlv_structure_t *cp = make_ttlv_struct();
            kmipkit_ttlv_structure_t *attributes = make_ttlv_struct();
            append_ttlv_text(client, &cp, 0x420094, ctx.ids[1]);
            append_ttlv_enum(client, &attributes, 0x42001d, 1);
            append_ttlv_struct(client, &cp, 0x420125, attributes);
            out = execute_generic_custom(client, 0x06, cp, check_ext_single_id, &ctx);
            if (op != 0x06 && out.success) {
                kmipkit_ttlv_structure_t *vp = make_ttlv_struct();
                append_ttlv_text(client, &vp, 0x420094, ctx.ids[2]);
                out = execute_generic_custom(client, op, vp, op == 0x07 ? check_ext_single_id : check_ext_valid, &ctx);
            } else if (op != 0x06) {
                out = outcome_not_run("The server rejected the prerequisite Certify request.");
            }
        } else {
            out = generic_ext_id_op(client, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, ctx.ids[0]);
            if (out.success) out = generic_ext_id_op(client, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, ctx.ids[1]);
            if (out.success) {
                static const uint8_t msg[3] = {'a', 'b', 'c'};
                kmipkit_ttlv_structure_t *sp = make_ttlv_struct();
                kmipkit_ttlv_structure_t *cp = make_ttlv_struct();
                append_ttlv_enum(client, &cp, 0x420028, 4);
                append_ttlv_enum(client, &cp, 0x420038, 6);
                append_ttlv_enum(client, &cp, 0x42005f, 8);
                append_ttlv_enum(client, &cp, 0x4200ae, 5);
                append_ttlv_text(client, &sp, 0x420094, ctx.ids[0]);
                append_ttlv_struct(client, &sp, 0x42002b, cp);
                append_ttlv_bytes(client, &sp, 0x4200c2, msg, sizeof(msg));
                ctx.expected_id = ctx.ids[0];
                out = execute_generic_custom(client, 0x21, sp, check_ext_sig, &ctx);
                if (op == 0x22 && out.success) {
                    kmipkit_ttlv_structure_t *vp = make_ttlv_struct();
                    kmipkit_ttlv_structure_t *cp2 = make_ttlv_struct();
                    append_ttlv_enum(client, &cp2, 0x420028, 4);
                    append_ttlv_enum(client, &cp2, 0x420038, 6);
                    append_ttlv_enum(client, &cp2, 0x42005f, 8);
                    append_ttlv_enum(client, &cp2, 0x4200ae, 5);
                    append_ttlv_text(client, &vp, 0x420094, ctx.ids[1]);
                    append_ttlv_struct(client, &vp, 0x42002b, cp2);
                    append_ttlv_bytes(client, &vp, 0x4200c2, msg, sizeof(msg));
                    append_ttlv_bytes(client, &vp, 0x4200c3, ctx.bytes, ctx.bytes_len);
                    out = execute_generic_custom(client, 0x22, vp, check_ext_valid, &ctx);
                }
            }
        }
        generic_ext_cleanup(client, &ctx);
        return out;
    }
    /* Symmetric key setup (AES-256 or HMAC-SHA256) */
    uint32_t alg = (op == 0x23 || op == 0x24) ? 9 : 3;
    int32_t mask = (op == 0x23 || op == 0x24) ? 384 : (op == 0x05 ? 512 : 12);
    kmipkit_ttlv_structure_t *kp = make_ttlv_struct();
    kmipkit_ttlv_structure_t *attrs = make_ttlv_struct();
    append_ttlv_enum(client, &kp, 0x420057, 2);
    append_ttlv_enum(client, &attrs, 0x420028, alg);
    append_ttlv_int(client, &attrs, 0x42002a, 256);
    append_ttlv_int(client, &attrs, 0x42002c, mask);
    if (op == 0x2b) append_ttlv_bool(client, &attrs, 0x420122, true);
    append_ttlv_struct(client, &kp, 0x420125, attrs);
    out = execute_generic_custom(client, 0x01, kp, check_ext_single_id, &ctx);
    if (!out.success) {
        generic_ext_cleanup(client, &ctx);
        return gcm ? outcome_not_run("The prerequisite Create request failed.") : out;
    }
    ctx.expected_id = ctx.ids[0];
    if (gcm) {
        out = execute_generic_gcm(client, op, &ctx, invalid_tag);
        generic_ext_cleanup(client, &ctx);
        OPENSSL_cleanse(ctx.bytes, sizeof(ctx.bytes));
        return out;
    }
    if (op == 0x04) {
        kmipkit_ttlv_structure_t *p = make_ttlv_struct();
        append_ttlv_text(client, &p, 0x420094, ctx.ids[0]);
        append_ttlv_interval(client, &p, 0x420058, 3600);
        out = execute_generic_custom(client, 0x04, p, check_ext_single_id, &ctx);
    } else if (op == 0x2b) {
        kmipkit_ttlv_structure_t *p = make_ttlv_struct();
        append_ttlv_text(client, &p, 0x420094, ctx.ids[0]);
        append_ttlv_enum(client, &p, 0x420042, 1);
        out = execute_generic_custom(client, 0x2b, p, check_ext_export, &ctx);
    } else if (op == 0x11) {
        kmipkit_ttlv_structure_t *p = make_ttlv_struct();
        append_ttlv_text(client, &p, 0x420094, ctx.ids[0]);
        append_ttlv_long(client, &p, 0x420096, 32);
        out = execute_generic_custom(client, 0x11, p, check_ext_same_id, &ctx);
    } else if (op == 0x05) {
        generic_ext_id_op(client, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, ctx.ids[0]);
        kmipkit_ttlv_structure_t *p = make_ttlv_struct();
        kmipkit_ttlv_structure_t *dp = make_ttlv_struct();
        kmipkit_ttlv_structure_t *da = make_ttlv_struct();
        append_ttlv_enum(client, &dp, 0x420038, 6);
        append_ttlv_enum(client, &da, 0x420028, 3);
        append_ttlv_int(client, &da, 0x42002a, 128);
        append_ttlv_int(client, &da, 0x42002c, 4);
        append_ttlv_enum(client, &p, 0x420057, 2);
        append_ttlv_text(client, &p, 0x420094, ctx.ids[0]);
        append_ttlv_enum(client, &p, 0x420031, 2);
        append_ttlv_struct(client, &p, 0x420032, dp);
        append_ttlv_struct(client, &p, 0x420125, da);
        ctx.expected_id = NULL;
        out = execute_generic_custom(client, 0x05, p, check_ext_single_id, &ctx);
    } else if (op == 0x28 || op == 0x29) {
        kmipkit_ttlv_structure_t *p = make_ttlv_struct();
        kmipkit_ttlv_structure_t *sa = make_ttlv_struct();
        append_ttlv_enum(client, &sa, 0x420028, 3);
        append_ttlv_int(client, &sa, 0x42002a, 256);
        append_ttlv_int(client, &sa, 0x42002c, 12);
        append_ttlv_enum(client, &p, 0x420057, 2);
        append_ttlv_text(client, &p, 0x420094, ctx.ids[0]);
        append_ttlv_int(client, &p, 0x42008b, 2);
        append_ttlv_int(client, &p, 0x42008c, 2);
        append_ttlv_enum(client, &p, 0x42008a, 1);
        append_ttlv_struct(client, &p, 0x420125, sa);
        out = execute_generic_custom(client, 0x28, p, check_ext_split_parts, &ctx);
        if (op == 0x29 && out.success) {
            kmipkit_ttlv_structure_t *jp = make_ttlv_struct();
            kmipkit_ttlv_structure_t *ja = make_ttlv_struct();
            append_ttlv_enum(client, &ja, 0x420028, 3);
            append_ttlv_int(client, &ja, 0x42002a, 256);
            append_ttlv_int(client, &ja, 0x42002c, 12);
            append_ttlv_enum(client, &jp, 0x420057, 2);
            append_ttlv_text(client, &jp, 0x420094, ctx.ids[1]);
            append_ttlv_text(client, &jp, 0x420094, ctx.ids[2]);
            append_ttlv_struct(client, &jp, 0x420125, ja);
            ctx.expected_id = NULL;
            out = execute_generic_custom(client, 0x29, jp, check_ext_single_id, &ctx);
        }
    } else if (op == 0x1f || op == 0x20) {
        out = generic_ext_id_op(client, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, ctx.ids[0]);
        if (out.success) {
            static const uint8_t iv[16] = {1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1};
            static const uint8_t pt[16] = {'0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'};
            kmipkit_ttlv_structure_t *ep = make_ttlv_struct();
            kmipkit_ttlv_structure_t *cp = make_ttlv_struct();
            append_ttlv_enum(client, &cp, 0x420011, 1);
            append_ttlv_enum(client, &cp, 0x42005f, 3);
            append_ttlv_text(client, &ep, 0x420094, ctx.ids[0]);
            append_ttlv_struct(client, &ep, 0x42002b, cp);
            append_ttlv_bytes(client, &ep, 0x4200c2, pt, sizeof(pt));
            append_ttlv_bytes(client, &ep, 0x42003d, iv, sizeof(iv));
            out = execute_generic_custom(client, 0x1f, ep, check_ext_data, &ctx);
            if (op == 0x20 && out.success) {
                kmipkit_ttlv_structure_t *dp = make_ttlv_struct();
                kmipkit_ttlv_structure_t *cp2 = make_ttlv_struct();
                append_ttlv_enum(client, &cp2, 0x420011, 1);
                append_ttlv_enum(client, &cp2, 0x42005f, 3);
                append_ttlv_text(client, &dp, 0x420094, ctx.ids[0]);
                append_ttlv_struct(client, &dp, 0x42002b, cp2);
                append_ttlv_bytes(client, &dp, 0x4200c2, ctx.bytes, ctx.bytes_len);
                append_ttlv_bytes(client, &dp, 0x42003d, iv, sizeof(iv));
                ctx.expected_bytes = pt;
                ctx.expected_bytes_len = sizeof(pt);
                out = execute_generic_custom(client, 0x20, dp, check_ext_decrypt, &ctx);
            }
        }
    } else if (op == 0x23 || op == 0x24) {
        out = generic_ext_id_op(client, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, ctx.ids[0]);
        if (out.success) {
            static const uint8_t msg[3] = {'a', 'b', 'c'};
            kmipkit_ttlv_structure_t *mp = make_ttlv_struct();
            kmipkit_ttlv_structure_t *cp = make_ttlv_struct();
            append_ttlv_enum(client, &cp, 0x420038, 6);
            append_ttlv_text(client, &mp, 0x420094, ctx.ids[0]);
            append_ttlv_struct(client, &mp, 0x42002b, cp);
            append_ttlv_bytes(client, &mp, 0x4200c2, msg, sizeof(msg));
            out = execute_generic_custom(client, 0x23, mp, check_ext_mac, &ctx);
            if (op == 0x24 && out.success) {
                kmipkit_ttlv_structure_t *vp = make_ttlv_struct();
                kmipkit_ttlv_structure_t *cp2 = make_ttlv_struct();
                append_ttlv_enum(client, &cp2, 0x420038, 6);
                append_ttlv_text(client, &vp, 0x420094, ctx.ids[0]);
                append_ttlv_struct(client, &vp, 0x42002b, cp2);
                append_ttlv_bytes(client, &vp, 0x4200c2, msg, sizeof(msg));
                append_ttlv_bytes(client, &vp, 0x4200c6, ctx.bytes, ctx.bytes_len);
                out = execute_generic_custom(client, 0x24, vp, check_ext_valid, &ctx);
            }
        }
    }
    generic_ext_cleanup(client, &ctx);
    return out;
}

static kmip_execution_outcome_t execute_generic_multipart_hash(kmip_live_client_t *client) {
    static const uint8_t first[] = "KMIP ", update[] = "Hash", last[] = "!";
    const uint8_t *chunks[] = {first, update, last};
    const size_t lengths[] = {sizeof(first) - 1, sizeof(update) - 1, sizeof(last) - 1};
    generic_hash_frame_t frame = {0};
    kmip_execution_outcome_t outcome = {0};
    for (frame.stage = 0; frame.stage < 3; ++frame.stage) {
        frame.input = chunks[frame.stage];
        frame.input_length = lengths[frame.stage];
        outcome = execute_generic_frame(client, KMIPKIT_ENUMERATION_OPERATION_HASH, NULL, NULL, 0, &frame, NULL, NULL, NULL);
        if (!outcome.success) break;
    }
    if (frame.correlation) OPENSSL_cleanse(frame.correlation, frame.correlation_length);
    free(frame.correlation);
    return outcome;
}

static kmip_execution_outcome_t execute_generic_exchange(kmip_live_client_t *client, uint32_t operation,
                                                          const generic_identifier_t *id, generic_identifier_t *created) {
    return execute_generic_exchange_with_reference(client, operation, id, created, 0);
}

static kmip_execution_outcome_t execute_generic_probe(kmip_live_client_t *client, uint32_t operation) {
    return execute_generic_exchange(client, operation, NULL, NULL);
}

static kmip_execution_outcome_t generic_cleanup_failure(const char *message) {
    kmip_execution_outcome_t outcome = {.executed = true, .library_failed = true};
    snprintf(outcome.result_reason, sizeof(outcome.result_reason), "%s", message);
    return outcome;
}

static bool check_generic_async_cancel(kmipkit_ttlv_structure_view_t *payload, void *context) {
    const generic_correlation_t *expected = context;
    generic_correlation_t observed = {0};
    uint64_t fields = 0;
    uint32_t result = 0;
    bool valid = kmipkit_ttlv_structure_view_item_count(payload, &fields) == 0 && fields == 2 &&
        generic_enum_field(payload, 0x420012, &result) && result >= 1 && result <= 5 &&
        generic_extract_bytes(payload, 0x420006, observed.bytes, sizeof(observed.bytes), &observed.size) &&
        observed.size == expected->size && CRYPTO_memcmp(observed.bytes, expected->bytes, expected->size) == 0;
    OPENSSL_cleanse(&observed, sizeof(observed));
    return valid;
}

static bool check_generic_async_create(kmipkit_ttlv_structure_view_t *payload, void *context) {
    uint32_t object_type = 0;
    const bool owns_identifier = check_ext_single_id(payload, context);
    return owns_identifier && generic_enum_field(payload, 0x420057, &object_type) && object_type == 2;
}

static kmip_execution_outcome_t execute_generic_async_target(
    kmip_live_client_t *client, uint32_t operation, generic_correlation_t *current,
    generic_correlation_t *next, generic_ext_ctx_t *owned) {
    kmipkit_ttlv_structure_t *body = make_ttlv_struct();
    if (!body || !append_ttlv_bytes(client, &body, 0x420006, current->bytes, current->size)) {
        if (body) kmipkit_ttlv_structure_release(body);
        return generic_cleanup_failure("Could not build the generic asynchronous target.");
    }
    return execute_generic_custom_with_pending(
        client, operation, body, operation == 0x19 ? check_generic_async_cancel : check_generic_async_create,
        operation == 0x19 ? (void *)current : (void *)owned, operation == 0x1a ? next : NULL, false, NULL);
}

static kmip_execution_outcome_t execute_generic_async(
    kmip_live_client_t *client, uint32_t operation, const char *name) {
    kmipkit_ttlv_structure_t *body = make_ttlv_struct();
    kmipkit_ttlv_structure_t *attributes = make_ttlv_struct();
    kmipkit_ttlv_structure_t *name_fields = make_ttlv_struct();
    bool built = body && attributes && name_fields &&
        append_ttlv_text(client, &name_fields, 0x420055, name) &&
        append_ttlv_enum(client, &name_fields, 0x420054, 1);
    if (built) {
        built = move_ttlv_struct(client, &attributes, 0x420053, &name_fields);
    }
    built = built && append_ttlv_enum(client, &attributes, 0x420028, 3) &&
        append_ttlv_int(client, &attributes, 0x42002a, 128) &&
        append_ttlv_int(client, &attributes, 0x42002c, 4) &&
        append_ttlv_enum(client, &body, 0x420057, 2);
    if (built) {
        built = move_ttlv_struct(client, &body, 0x420125, &attributes);
    }
    if (name_fields) kmipkit_ttlv_structure_release(name_fields);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    if (!built) {
        if (body) kmipkit_ttlv_structure_release(body);
        return generic_cleanup_failure("Could not build the generic asynchronous Create fixture.");
    }

    generic_correlation_t current = {0}, next = {0};
    generic_ext_ctx_t owned = {0};
    const kmip_execution_outcome_t setup = execute_generic_custom_with_pending(
        client, 1, body, check_generic_async_create, &owned, &current, false, NULL);
    kmip_execution_outcome_t result = outcome_not_run("The prerequisite Create returned no Pending correlation.");
    if (setup.library_validated && current.size != 0) {
        for (unsigned poll = 0; poll < 16; ++poll) {
            result = execute_generic_async_target(client, operation, &current, &next, &owned);
            if (next.size == 0 || result.library_failed) break;
            current = next;
            OPENSSL_cleanse(&next, sizeof(next));
            if (poll == 15) {
                const kmip_execution_outcome_t cleanup = execute_generic_async_target(
                    client, 0x19, &current, NULL, &owned);
                result = cleanup.success ? outcome_not_run("The server remained Pending after the bounded Poll sequence.")
                    : generic_cleanup_failure("Could not cancel the fixture after the bounded Poll sequence.");
            }
        }
    }
    for (size_t i = 0; i < owned.count; ++i) {
        kmip_execution_outcome_t cleanup = generic_ext_id_op(client, KMIPKIT_ENUMERATION_OPERATION_DESTROY, owned.ids[i]);
        if (!cleanup.success) result = generic_cleanup_failure("Could not destroy the asynchronous Create fixture.");
    }
    OPENSSL_cleanse(&current, sizeof(current));
    OPENSSL_cleanse(&next, sizeof(next));
    return result;
}

static bool check_generic_query_field(kmipkit_ttlv_structure_view_t *payload, void *context) {
    const uint32_t result_tag = *(const uint32_t *)context;
    kmipkit_ttlv_structure_view_t *field = NULL;
    uint64_t members = 0;
    const bool valid = generic_structure_field(payload, result_tag, &field) &&
        kmipkit_ttlv_structure_view_item_count(field, &members) == 0 && members > 0;
    if (field) kmipkit_ttlv_structure_view_release(field);
    return valid;
}

static bool check_generic_credential_query(kmipkit_ttlv_structure_view_t *payload, void *context) {
    (void)context;
    uint32_t operation = 0;
    return generic_enum_field(payload, 0x42005C, &operation) && operation != 0;
}

static kmip_execution_outcome_t execute_generic_credential_query(kmip_live_client_t *client) {
    kmipkit_ttlv_structure_t *payload = make_ttlv_struct(), *authentication = NULL;
    const kmip_connection_config_t *connection = client->configuration;
    if (!payload || !append_ttlv_enum(client, &payload, 0x420074, 1) ||
        !build_authentication_ttlv(client, connection->username_env, connection->password_env, &authentication)) {
        if (payload) kmipkit_ttlv_structure_release(payload);
        return generic_cleanup_failure("Could not build Query Operations with the configured Credential.");
    }
    return execute_generic_custom_with_pending(client, KMIPKIT_ENUMERATION_OPERATION_QUERY, payload,
                                                check_generic_credential_query, NULL, NULL, false, authentication);
}

static kmip_execution_outcome_t execute_generic_nonce_query(kmip_live_client_t *client) {
    kmipkit_ttlv_structure_t *payload = make_ttlv_struct();
    if (!payload || !append_ttlv_enum(client, &payload, 0x420074, 7)) {
        if (payload) kmipkit_ttlv_structure_release(payload);
        return generic_cleanup_failure("Could not build Query Attestation Types.");
    }
    return execute_generic_custom_with_pending(client, KMIPKIT_ENUMERATION_OPERATION_QUERY, payload,
                                                NULL, NULL, NULL, true, NULL);
}

static kmip_execution_outcome_t execute_generic_query_field(
    kmip_live_client_t *client, const kmip_test_case_t *test_case) {
    uint32_t function = 0, tag = 0;
    if (!parse_query_field_fixture(test_case, &function, &tag))
        return generic_cleanup_failure("Invalid Query field fixture.");
    kmipkit_ttlv_structure_t *payload = make_ttlv_struct();
    if (!payload || !append_ttlv_enum(client, &payload, 0x420074, function)) {
        if (payload) kmipkit_ttlv_structure_release(payload);
        return generic_cleanup_failure("Could not build the Query field fixture.");
    }
    return execute_generic_custom(client, KMIPKIT_ENUMERATION_OPERATION_QUERY, payload,
                                  check_generic_query_field, &tag);
}

static kmip_execution_outcome_t execute_generic_rotate_locate(kmip_live_client_t *client, const char *rotate) {
    if (client->protocol_minor == 1)
        return execute_generic_frame(client, KMIPKIT_ENUMERATION_OPERATION_LOCATE, NULL, NULL,
                                     0, NULL, NULL, rotate, NULL);
    kmipkit_ttlv_structure_t *attributes = NULL;
    uint32_t tag = 0;
    if (rotate_attribute_structure(client, rotate, &attributes, &tag) != 0)
        return generic_cleanup_failure("Could not construct the Rotate attribute fixture.");
    kmipkit_ttlv_structure_release(attributes);
    if (kmipkit_version_gate_validate_tag(2, 0, tag) == 0)
        return generic_cleanup_failure("The Rotate tag was accepted under KMIP 2.0.");
    kmip_execution_outcome_t outcome = {.executed = true, .success = true, .library_validated = true};
    snprintf(outcome.result_reason, sizeof(outcome.result_reason),
             "Rotate tag rejected before transport by the KMIP version gate.");
    return outcome;
}

static kmip_execution_outcome_t execute_generic_description_change(kmip_live_client_t *client, uint32_t operation,
                                                                  const generic_identifier_t *id) {
    const uint32_t attr_tag = operation == KMIPKIT_ENUMERATION_OPERATION_DELETE_ATTRIBUTE
        ? 0x4200fdU : 0x4200fcU;
    const generic_description_t *initial = operation == KMIPKIT_ENUMERATION_OPERATION_ADD_ATTRIBUTE
        ? &description_absent : &description_initial;
    kmip_execution_outcome_t before = execute_generic_frame(client, KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES,
        id, NULL, attr_tag, NULL, initial, NULL, NULL);
    if (!before.success) return generic_cleanup_failure("Could not read the initial Description.");

    kmip_execution_outcome_t target = execute_generic_exchange(client, operation, id, NULL);
    if (target.success) {
        const generic_description_t *expected = operation == KMIPKIT_ENUMERATION_OPERATION_DELETE_ATTRIBUTE
            ? &description_absent : &description_changed;
        kmip_execution_outcome_t after = execute_generic_frame(client, KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES,
            id, NULL, attr_tag, NULL, expected, NULL, NULL);
        if (!after.success) {
            target.success = false;
            snprintf(target.result_reason, sizeof(target.result_reason),
                     "%s", operation == KMIPKIT_ENUMERATION_OPERATION_DELETE_ATTRIBUTE
                         ? "Delete Attribute returned Success, but Description remained present."
                         : "Add Attribute returned Success, but Description did not match the requested value.");
            return target;
        }
    }
    return target;
}

static kmip_execution_outcome_t execute_generic_owned_key(kmip_live_client_t *client, uint32_t operation, const kmip_test_case_t *test_case) {
    generic_identifier_t id = {0};
    uint32_t attribute_tag = generic_key_attribute_reference(test_case->case_id);
    if (attribute_tag == 0U && strncmp(test_case->case_id, "test-attr-", 10) == 0)
        attribute_tag = c_catalog_attribute_tag(test_case->attribute);
    const uint32_t initial_tag = operation == KMIPKIT_ENUMERATION_OPERATION_DELETE_ATTRIBUTE
        ? 0x4200fdU
        : (generic_changes_description(operation) &&
            operation != KMIPKIT_ENUMERATION_OPERATION_ADD_ATTRIBUTE ? 0x4200fcU : attribute_tag);
    kmip_execution_outcome_t outcome =
        (strcmp(test_case->case_id, "test-op-create-protection-storage-masks-present") == 0 ||
         strcmp(test_case->case_id, "test-op-create-protection-storage-masks-omitted") == 0)
        ? execute_generic_frame(client, KMIPKIT_ENUMERATION_OPERATION_CREATE, NULL, &id,
            initial_tag, NULL, NULL, NULL, test_case->case_id)
        : execute_generic_exchange_with_reference(
            client, KMIPKIT_ENUMERATION_OPERATION_CREATE, NULL, &id, initial_tag);
    if (!id.data) {
        if (operation != KMIPKIT_ENUMERATION_OPERATION_CREATE && (outcome.server_unsupported || outcome.policy_restricted))
            return outcome_not_run("server rejected isolated Create setup");
        return outcome;
    }
    if (outcome.success && operation == KMIPKIT_ENUMERATION_OPERATION_DESTROY) {
        outcome = execute_generic_exchange(client, KMIPKIT_ENUMERATION_OPERATION_DESTROY, &id, NULL);
        free(id.data);
        return outcome;
    }
    if (outcome.success && (operation == KMIPKIT_ENUMERATION_OPERATION_GET ||
                            operation == KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES ||
                            operation == KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTE_LIST ||
                            operation == KMIPKIT_ENUMERATION_OPERATION_OBTAIN_LEASE))
        outcome = operation == KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES
            ? execute_generic_frame(client, operation, &id, NULL, attribute_tag, NULL, NULL, NULL,
                                    test_case->case_id)
            : execute_generic_exchange_with_reference(client, operation, &id, NULL, attribute_tag);
    if (outcome.success && (operation == KMIPKIT_ENUMERATION_OPERATION_ACTIVATE ||
                            operation == KMIPKIT_ENUMERATION_OPERATION_REVOKE ||
                            operation == KMIPKIT_ENUMERATION_OPERATION_CHECK)) {
        outcome = execute_generic_exchange(client, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE, &id, NULL);
        if ((outcome.has_result_status_code && outcome.result_status_code == 0) || outcome.library_failed) {
            bool activated = outcome.success;
            if (activated && operation == KMIPKIT_ENUMERATION_OPERATION_CHECK)
                outcome = execute_generic_exchange(client, operation, &id, NULL);
            kmip_execution_outcome_t revoke = execute_generic_exchange(
                client, KMIPKIT_ENUMERATION_OPERATION_REVOKE, &id, NULL);
            if (activated) {
                if (operation == KMIPKIT_ENUMERATION_OPERATION_REVOKE) outcome = revoke;
                else if (!revoke.success) outcome = generic_cleanup_failure("Cleanup Revoke failed for the activated key.");
            }
        } else if (operation != KMIPKIT_ENUMERATION_OPERATION_ACTIVATE) {
            outcome = outcome_not_run("server rejected isolated Activate setup");
        }
    }
    if (outcome.success && generic_changes_description(operation))
        outcome = execute_generic_description_change(client, operation, &id);
    if (outcome.success && (operation == KMIPKIT_ENUMERATION_OPERATION_ARCHIVE || operation == KMIPKIT_ENUMERATION_OPERATION_RECOVER)) {
        outcome = execute_generic_exchange(client, KMIPKIT_ENUMERATION_OPERATION_ARCHIVE, &id, NULL);
        if (outcome.has_result_status_code && outcome.result_status_code == 0) {
            kmip_execution_outcome_t recover = execute_generic_exchange(client, KMIPKIT_ENUMERATION_OPERATION_RECOVER, &id, NULL);
            if (outcome.success) {
                if (operation == KMIPKIT_ENUMERATION_OPERATION_RECOVER) outcome = recover;
                else if (!recover.success) outcome = generic_cleanup_failure("Cleanup Recover failed.");
            }
        } else if (operation == KMIPKIT_ENUMERATION_OPERATION_RECOVER && (outcome.server_unsupported || outcome.policy_restricted)) {
            outcome = outcome_not_run("server rejected isolated Archive setup");
        }
    }
    kmip_execution_outcome_t cleanup = execute_generic_exchange(client, KMIPKIT_ENUMERATION_OPERATION_DESTROY, &id, NULL);
    free(id.data);
    return cleanup.success ? outcome : generic_cleanup_failure("Cleanup Destroy failed for the isolated key.");
}

typedef struct {
    kmip_live_client_t *client;
    uint32_t operation;
    uint32_t status;
} generic_incoming_context_t;

static bool echo_incoming_field(kmip_live_client_t *client, kmipkit_ttlv_structure_view_t *request,
                                kmipkit_ttlv_structure_t **response, uint32_t raw, uint8_t type) {
    kmipkit_ttlv_value_view_t *view = NULL;
    if (!structure_view_find_value(request, raw, type, &view)) return true;
    uint64_t length = 0;
    uint8_t *bytes = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    bool valid = kmipkit_ttlv_value_view_byte_length(view, &length) == 0 &&
                 length <= KMIP_MAX_REQUEST_BYTES;
    if (valid && length) {
        bytes = malloc((size_t)length);
        valid = bytes != NULL;
    }
    for (uint64_t index = 0; valid && index < length; ++index)
        valid = kmipkit_ttlv_value_view_byte_at(view, index, &bytes[index]) == 0;
    if (valid) {
        int32_t result = type == KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING
            ? kmipkit_ttlv_value_text_string(client->limits, bytes, length, &value)
            : kmipkit_ttlv_value_byte_string(client->limits, bytes, length, &value);
        valid = result == 0 && append_ttlv_value(client, response, raw, &value);
    }
    if (bytes) OPENSSL_cleanse(bytes, (size_t)length);
    free(bytes);
    kmipkit_ttlv_value_release(value);
    kmipkit_ttlv_value_view_release(view);
    return valid;
}

static bool generic_incoming_payload(generic_incoming_context_t *context,
                                      kmipkit_incoming_server_batch_t *request,
                                      kmipkit_ttlv_structure_t **payload) {
    kmip_live_client_t *client = context->client;
    if (context->operation == KMIPKIT_ENUMERATION_OPERATION_DISCOVER_VERSIONS) {
        uint32_t versions[128] = {0}, count = 0;
        if (kmipkit_incoming_server_batch_item_discover_versions(request, 0, versions, 128, &count) != 0) return false;
        bool offered = count == 0;
        const uint32_t expected = (2U << 16) | (uint32_t)client->protocol_minor;
        for (uint32_t index = 0; index < count; ++index) offered |= versions[index] == expected;
        return !offered || add_generic_version(client, payload);
    }
    if (context->operation == KMIPKIT_ENUMERATION_OPERATION_SET_ENDPOINT_ROLE) {
        uint32_t role = 0;
        return kmipkit_incoming_server_batch_item_set_endpoint_role(request, 0, &role) == 0 &&
            add_generic_number(client, payload, 0x420151, (int32_t)role, true);
    }
    if (context->operation == KMIPKIT_ENUMERATION_OPERATION_QUERY) {
        uint32_t flags = 0;
        bool valid = kmipkit_incoming_server_batch_item_query(request, 0, &flags) == 0;
        static const int32_t operations[] = {0x1e, 0x1b, 0x1c, 0x18, 0x32};
        if (flags & 1U)
            for (size_t index = 0; valid && index < sizeof(operations) / sizeof(operations[0]); ++index)
                valid = add_generic_number(client, payload, 0x42005c, operations[index], true);
        if (valid && (flags & 4U)) {
            static const uint8_t vendor[] = "KMIPKit";
            kmipkit_ttlv_value_t *name = NULL;
            kmipkit_ttlv_structure_t *info = NULL;
            valid = kmipkit_ttlv_value_text_string(client->limits, vendor, sizeof(vendor) - 1, &name) == 0 &&
                append_ttlv_value(client, payload, 0x42009d, &name) &&
                kmipkit_ttlv_structure_create(&info) == 0 &&
                add_generic_structure(client, payload, 0x420088, &info);
            kmipkit_ttlv_value_release(name);
            kmipkit_ttlv_structure_release(info);
        }
        return valid;
    }
    /* Notify and Put were payload-validated by the incoming batch decoder. */
    return true;
}

static bool encode_incoming_reply(
    generic_incoming_context_t *context, kmipkit_ttlv_structure_view_t *request_header,
    kmipkit_ttlv_structure_view_t *request_item, kmipkit_incoming_server_batch_t *parsed,
    uint8_t **wire, size_t *size) {
    kmip_live_client_t *client = context->client;
    kmipkit_ttlv_structure_t *envelope = NULL, *tree = NULL, *header = NULL, *batch = NULL, *payload = NULL;
    kmipkit_ttlv_structure_view_t *view = NULL;
    kmipkit_ttlv_item_view_t *response = NULL;
    kmipkit_ttlv_value_t *timestamp = NULL;
    kmipkit_ttlv_value_view_t *limit = NULL;
    int32_t capacity = KMIP_MAX_REQUEST_BYTES;
    bool valid = true;
    if (structure_view_find_value(request_header, 0x420050, KMIPKIT_TTLV_ITEM_TYPE_INTEGER, &limit)) {
        valid = kmipkit_ttlv_value_view_integer(limit, &capacity) == 0 && capacity >= 8;
        kmipkit_ttlv_value_view_release(limit);
    }
    if (!valid) return false;
    if ((size_t)capacity > KMIP_MAX_REQUEST_BYTES) capacity = (int32_t)KMIP_MAX_REQUEST_BYTES;
    context->status = parsed ? 0 : 1;
    valid = kmipkit_ttlv_structure_create(&envelope) == 0 && kmipkit_ttlv_structure_create(&tree) == 0 &&
        kmipkit_ttlv_structure_create(&header) == 0 && kmipkit_ttlv_structure_create(&batch) == 0 &&
        add_generic_version(client, &header) &&
        kmipkit_ttlv_value_date_time((int64_t)time(NULL), &timestamp) == 0 &&
        append_ttlv_value(client, &header, 0x420092, &timestamp) &&
        echo_incoming_field(client, request_header, &header, 0x420105, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING) &&
        add_generic_number(client, &header, 0x42000d, 1, false) &&
        add_generic_structure(client, &tree, 0x42007a, &header) &&
        add_generic_number(client, &batch, 0x42005c, (int32_t)context->operation, true) &&
        echo_incoming_field(client, request_item, &batch, 0x420093, KMIPKIT_TTLV_ITEM_TYPE_BYTE_STRING) &&
        add_generic_number(client, &batch, 0x42007f, (int32_t)context->status, true);
    if (valid && parsed)
        valid = kmipkit_ttlv_structure_create(&payload) == 0 &&
            generic_incoming_payload(context, parsed, &payload) &&
            add_generic_structure(client, &batch, 0x42007c, &payload);
    else if (valid)
        valid = add_generic_number(client, &batch, 0x42007e, 7, true);
    valid = valid && add_generic_structure(client, &tree, 0x42000f, &batch) &&
        add_generic_structure(client, &envelope, 0x42007b, &tree) &&
        kmipkit_ttlv_structure_view(envelope, &view) == 0 &&
        kmipkit_ttlv_structure_view_item_at(view, 0, &response) == 0;
    if (valid) {
        uint8_t *encoded = malloc((size_t)capacity);
        size_t offset = 0;
        valid = encoded && encode_generic_item(response, encoded, (size_t)capacity, &offset);
        if (valid) {
            *wire = encoded;
            *size = offset;
        } else {
            if (encoded) OPENSSL_cleanse(encoded, offset);
            free(encoded);
        }
    }
    kmipkit_ttlv_item_view_release(response);
    kmipkit_ttlv_structure_view_release(view);
    kmipkit_ttlv_value_release(timestamp);
    kmipkit_ttlv_structure_release(payload);
    kmipkit_ttlv_structure_release(batch);
    kmipkit_ttlv_structure_release(header);
    kmipkit_ttlv_structure_release(tree);
    kmipkit_ttlv_structure_release(envelope);
    return valid;
}

static bool generic_reply(const uint8_t *wire, size_t size, uint8_t **response, size_t *response_size,
                          void *user_data) {
    generic_incoming_context_t *context = user_data;
    kmip_live_client_t *client = context->client;
    kmipkit_ttlv_decode_error_v1_t error = {.struct_size = sizeof(error), .abi_version = 1};
    kmipkit_ttlv_item_t *root = NULL;
    kmipkit_ttlv_item_view_t *item = NULL;
    kmipkit_ttlv_value_view_t *root_value = NULL;
    kmipkit_ttlv_structure_view_t *tree = NULL, *request_header = NULL, *request_item = NULL;
    kmipkit_request_message_t *message = NULL;
    kmipkit_message_validation_error_t *validation = NULL;
    kmipkit_incoming_server_batch_t *parsed = NULL;
    kmipkit_request_header_view_t *header = NULL;
    kmipkit_protocol_version_v1_t version = {0};
    uint64_t items = 0;
    uint32_t operation = 0;
    bool valid = kmipkit_ttlv_decode(wire, size, &error, &root) == 0 &&
        kmipkit_ttlv_item_view_from_item(root, &item) == 0 &&
        item_view_has_tag(item, 0x420078, KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE, &root_value) &&
        kmipkit_ttlv_value_view_structure(root_value, &tree) == 0;
    if (valid) {
        kmipkit_ttlv_structure_t *copy = copy_generic_structure(tree, client->limits);
        valid = copy && kmipkit_request_message_from_ttlv(copy, &message, &validation) == 0 &&
            kmipkit_request_message_header(message, &header) == 0 &&
            kmipkit_request_header_view_protocol_version(header, &version) == 0 &&
            version.major == 2 && version.minor == client->protocol_minor &&
            kmipkit_request_message_batch_item_count(message, &items) == 0 && items == 1 &&
            generic_structure_field(tree, 0x420077, &request_header) &&
            generic_structure_field(tree, 0x42000f, &request_item) &&
            generic_enum_field(request_item, 0x42005c, &operation) && operation == context->operation;
    }
    if (valid) {
        (void)kmipkit_incoming_server_batch_decode_ttlv(wire, size, client->limits, &parsed);
        valid = encode_incoming_reply(context, request_header, request_item, parsed, response, response_size);
    }
    kmipkit_incoming_server_batch_release(parsed);
    kmipkit_request_header_view_release(header);
    kmipkit_request_message_release(message);
    kmipkit_message_validation_error_release(validation);
    kmipkit_ttlv_structure_view_release(request_item);
    kmipkit_ttlv_structure_view_release(request_header);
    kmipkit_ttlv_structure_view_release(tree);
    kmipkit_ttlv_value_view_release(root_value);
    kmipkit_ttlv_item_view_release(item);
    kmipkit_ttlv_item_release(root);
    return valid;
}

static kmip_execution_outcome_t receive_generic_case(kmip_live_client_t *client, const char *operation) {
    generic_incoming_context_t context = {.client = client};
    if (strcmp(operation, "Discover Versions") == 0) context.operation = 0x1e;
    else if (strcmp(operation, "Notify") == 0) context.operation = 0x1b;
    else if (strcmp(operation, "Put") == 0) context.operation = 0x1c;
    else if (strcmp(operation, "Query") == 0) context.operation = 0x18;
    else if (strcmp(operation, "Set Endpoint Role") == 0) context.operation = 0x32;
    else return outcome_not_run("unknown incoming operation");
    kmip_generic_reception_t received = kmip_generic_tls_receive(
        client->incoming, KMIP_MAX_REQUEST_BYTES, generic_reply, &context);
    if (received == KMIP_GENERIC_PEER_UNAVAILABLE)
        return outcome_not_run("incoming peer did not connect before the listener deadline");
    if (received != KMIP_GENERIC_REPLIED)
        return generic_cleanup_failure("incoming request validation or response delivery failed");
    kmip_execution_outcome_t outcome = {
        .executed = true, .success = context.status == 0, .library_validated = context.status == 0,
        .has_result_status_code = true, .result_status_code = context.status,
        .has_result_reason_code = context.status != 0, .result_reason_code = 7,
    };
    if (context.status)
        snprintf(outcome.result_reason, sizeof(outcome.result_reason), "peer sent an invalid payload; Invalid Field sent");
    return outcome;
}

static uint32_t generic_owned_operation(const kmip_test_case_t *test_case) {
    const char *id = test_case->case_id;
    if (strcmp(id, "test-op-create") == 0 || strcmp(id, "test-obj-symmetric-key") == 0 ||
        strcmp(id, "test-op-create-protection-storage-masks-present") == 0 ||
        strcmp(id, "test-op-create-protection-storage-masks-omitted") == 0)
        return KMIPKIT_ENUMERATION_OPERATION_CREATE;
    if (strcmp(id, "test-op-check") == 0) return KMIPKIT_ENUMERATION_OPERATION_CHECK;
    if (strcmp(id, "test-op-get") == 0) return KMIPKIT_ENUMERATION_OPERATION_GET;
    if (generic_key_attribute_reference(id) ||
        (strncmp(id, "test-attr-", 10) == 0 && c_catalog_attribute_tag(test_case->attribute) != 0U))
        return KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTES;
    if (strcmp(id, "test-op-get-attribute-list") == 0) return KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTE_LIST;
    if (strcmp(id, "test-op-add-attribute") == 0) return KMIPKIT_ENUMERATION_OPERATION_ADD_ATTRIBUTE;
    if (strcmp(id, "test-op-modify-attribute") == 0) return KMIPKIT_ENUMERATION_OPERATION_MODIFY_ATTRIBUTE;
    if (strcmp(id, "test-op-delete-attribute") == 0) return KMIPKIT_ENUMERATION_OPERATION_DELETE_ATTRIBUTE;
    if (strcmp(id, "test-op-set-attribute") == 0) return KMIPKIT_ENUMERATION_OPERATION_SET_ATTRIBUTE;
    if (strcmp(id, "test-op-obtain-lease") == 0) return KMIPKIT_ENUMERATION_OPERATION_OBTAIN_LEASE;
    if (strcmp(id, "test-op-activate") == 0) return KMIPKIT_ENUMERATION_OPERATION_ACTIVATE;
    if (strcmp(id, "test-op-revoke") == 0) return KMIPKIT_ENUMERATION_OPERATION_REVOKE;
    if (strcmp(id, "test-op-destroy") == 0) return KMIPKIT_ENUMERATION_OPERATION_DESTROY;
    if (strcmp(id, "test-op-archive") == 0) return KMIPKIT_ENUMERATION_OPERATION_ARCHIVE;
    if (strcmp(id, "test-op-recover") == 0) return KMIPKIT_ENUMERATION_OPERATION_RECOVER;
    return 0;
}
#endif

static uint32_t typed_listener_result(kmipkit_s2c_operation_result_v1_t *result, bool valid) {
    *result = (kmipkit_s2c_operation_result_v1_t) {
        .struct_size = sizeof(*result), .abi_version = 1,
        .result_status = valid ? 0U : 1U, .has_result_reason = valid ? 0U : 1U,
        .result_reason = valid ? 0U : 7U,
    };
    return result->result_status;
}

static uint32_t typed_listener_notify(
    void *context, const kmipkit_server_request_item_view_v1_t *item,
    const uint8_t *uid, uint64_t uid_length, const uint8_t *attributes, uint64_t attributes_length,
    kmipkit_s2c_operation_result_v1_t *result
) {
    (void)item;
    (void)attributes;
    (void)attributes_length;
    *(bool *)context = true;
    return typed_listener_result(result, uid != NULL && uid_length != 0);
}

static uint32_t typed_listener_put(
    void *context, const kmipkit_server_request_item_view_v1_t *item, uint32_t function,
    const uint8_t *uid, uint64_t uid_length, const uint8_t *replaced, uint64_t replaced_length,
    const uint8_t *object, uint64_t object_length, const uint8_t *attributes, uint64_t attributes_length,
    kmipkit_s2c_operation_result_v1_t *result
) {
    (void)item;
    (void)attributes;
    (void)attributes_length;
    *(bool *)context = true;
    return typed_listener_result(result, uid != NULL && uid_length != 0 &&
        (function == 1 || (function == 2 && replaced != NULL && replaced_length != 0)) &&
        object != NULL && object_length >= 8 && object[3] == KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE);
}

static kmip_execution_outcome_t receive_typed_case(kmip_live_client_t *client, const char *operation) {
    uint32_t target;
    if (strcmp(operation, "Notify") == 0) target = KMIPKIT_ENUMERATION_OPERATION_NOTIFY;
    else if (strcmp(operation, "Put") == 0) target = KMIPKIT_ENUMERATION_OPERATION_PUT;
    else return outcome_not_run("no typed C incoming recipe for this operation");

    const uint64_t timeout = UINT64_C(1000) * client->configuration->read_timeout_seconds;
    kmipkit_client_listener_connection_t *connection = NULL;
    if (kmipkit_client_listener_accept(client->typed_incoming, timeout, &connection) != 0)
        return outcome_not_run("incoming peer unavailable");

    bool invoked = false;
    const kmipkit_server_request_handler_v3_t handler = {
        .struct_size = sizeof(handler), .abi_version = 3, .user_data = &invoked,
        .handle_notify = typed_listener_notify, .handle_put = typed_listener_put,
    };
    kmipkit_incoming_server_batch_t *batch = NULL;
    kmipkit_server_request_dispatcher_t *dispatcher = NULL;
    kmipkit_response_message_t *response = NULL;
    kmipkit_response_batch_item_view_t *item = NULL;
    uint32_t major = 0, minor = 0, count = 0, actual = 0, status = 0;
    uint8_t has_status = 0;
    bool sent = kmipkit_client_listener_connection_recv_batch(connection, client->limits, timeout, &batch) == 0 &&
        kmipkit_incoming_server_batch_protocol_version(batch, &major, &minor) == 0 &&
        major == (uint32_t)client->protocol_major && minor == (uint32_t)client->protocol_minor &&
        kmipkit_incoming_server_batch_item_count(batch, &count) == 0 && count == 1 &&
        kmipkit_incoming_server_batch_item_operation(batch, 0, &actual) == 0 && actual == target &&
        kmipkit_server_request_dispatcher_create(&dispatcher) == 0 &&
        kmipkit_server_request_dispatcher_dispatch_v3(dispatcher, batch, &handler, &response) == 0 && invoked &&
        kmipkit_response_message_batch_item_at(response, 0, &item) == 0 &&
        kmipkit_response_batch_item_view_result_status(item, &has_status, &status) == 0 && has_status &&
        kmipkit_client_listener_connection_send_response(connection, response, timeout) == 0;
    kmipkit_response_batch_item_release(item);
    kmipkit_response_message_release(response);
    kmipkit_server_request_dispatcher_release(dispatcher);
    kmipkit_incoming_server_batch_release(batch);
    kmipkit_client_listener_connection_release(connection);
    const bool succeeded = sent && status == 0;
    kmip_execution_outcome_t outcome = {
        .executed = true, .success = succeeded, .library_validated = succeeded,
        .has_result_status_code = sent, .result_status_code = status,
        .has_result_reason_code = sent && status == 1, .result_reason_code = 7,
    };
    if (!succeeded)
        snprintf(outcome.result_reason, sizeof(outcome.result_reason), "Typed incoming validation or response delivery failed");
    return outcome;
}

typedef struct {
    uint8_t correlation[512];
    uint64_t correlation_length;
    uint8_t identifier[256];
    uint64_t identifier_length;
} typed_async_fixture_t;

static bool copy_async_token(typed_async_fixture_t *fixture, kmipkit_byte_span_v1_t span) {
    if (!span.data || !span.length || span.length > sizeof(fixture->correlation)) return false;
    memcpy(fixture->correlation, span.data, (size_t)span.length);
    fixture->correlation_length = span.length;
    return true;
}

static int32_t begin_typed_async_fixture(kmip_live_client_t *client, const char *fixture_name,
                                         typed_async_fixture_t *fixture) {
    kmipkit_ttlv_structure_t *attributes = NULL, *name = NULL;
    kmipkit_ttlv_value_t *value = NULL;
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_item_t *request = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_client_batch_item_response_t *item = NULL;
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = sizeof(metadata), .abi_version = 2,
    };
    kmipkit_unique_identifier_v1_t id = {
        .struct_size = sizeof(id), .abi_version = 1,
    };
    uint64_t count = 0;
    uint8_t present = 0;
    uint32_t object_type = 0;
    kmipkit_byte_span_v1_t token = {0};
    int32_t status = create_symmetric_key_attributes(client, &attributes) ? 0 : KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_structure_create(&name);
    if (status == 0) status = kmipkit_ttlv_value_text_string(
        client->limits, (const uint8_t *)fixture_name, (uint64_t)strlen(fixture_name), &value);
    if (status == 0 && !append_ttlv_value(client, &name, 0x420055, &value)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_ttlv_value_enumeration(1, &value);
    if (status == 0 && !append_ttlv_value(client, &name, 0x420054, &value)) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && (!structure_into_value(client, &name, &value) ||
        !append_ttlv_value(client, &attributes, 0x420053, &value))) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_item_create(2, attributes, NULL, &request);
    if (status == 0) status = kmipkit_client_batch_create(&batch);
    if (status == 0) status = kmipkit_client_batch_set_asynchronous_indicator(batch, 1);
    if (status == 0) status = set_async_seed_authentication(client, batch);
    if (status == 0) status = kmipkit_client_batch_add_item(batch, &request);
    if (status == 0) status = kmipkit_client_execute(client->client, &batch, client->limits, &response);
    if (status == 0) status = kmipkit_client_batch_response_item_count(response, &count);
    if (status == 0 && count != 1) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0) status = kmipkit_client_batch_response_item_at(response, 0, &item);
    if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(item, &metadata);
    if (status == 0 && metadata.operation != 1) status = KMIPKIT_ERROR_INVALID_INPUT;
    if (status == 0 && metadata.result_status == 2) {
        status = kmipkit_client_batch_item_response_pending_correlation_value(item, &present, &token);
        if (status == 0 && (!present || !copy_async_token(fixture, token))) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (status == 0 && metadata.result_status == 0) {
        status = kmipkit_client_batch_item_response_create(item, &present, &object_type, &id);
        if (status == 0 && present && id.kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING &&
                id.text_data && id.text_length > 0 && id.text_length <= sizeof(fixture->identifier)) {
            memcpy(fixture->identifier, id.text_data, (size_t)id.text_length);
            fixture->identifier_length = id.text_length;
        }
        if (status == 0 && (!fixture->identifier_length || object_type != 2)) status = KMIPKIT_ERROR_INVALID_INPUT;
    }
    if (item) kmipkit_client_batch_item_response_release(item);
    if (response) kmipkit_client_batch_response_release(response);
    if (batch) kmipkit_client_batch_release(batch);
    if (request) kmipkit_client_batch_item_release(request);
    if (value) kmipkit_ttlv_value_release(value);
    if (name) kmipkit_ttlv_structure_release(name);
    if (attributes) kmipkit_ttlv_structure_release(attributes);
    return status;
}

static bool read_typed_poll_identifier(kmipkit_client_async_operation_outcome_t *outcome,
                                      typed_async_fixture_t *fixture) {
    kmipkit_ttlv_structure_t *body = NULL;
    kmipkit_ttlv_structure_view_t *view = NULL;
    kmipkit_ttlv_item_view_t *field = NULL;
    kmipkit_ttlv_value_view_t *value = NULL;
    uint64_t count = 0, length = 0;
    uint8_t present = 0;
    bool passed = kmipkit_client_async_operation_outcome_response_payload_ttlv(outcome, &present, &body) == 0 &&
        present && kmipkit_ttlv_structure_view(body, &view) == 0 &&
        kmipkit_ttlv_structure_view_item_count(view, &count) == 0 && count == 2 &&
        kmipkit_ttlv_structure_view_item_at(view, 1, &field) == 0 &&
        item_view_has_tag(field, 0x420094, KMIPKIT_TTLV_ITEM_TYPE_TEXT_STRING, &value) &&
        kmipkit_ttlv_value_view_byte_length(value, &length) == 0 &&
        length > 0 && length <= sizeof(fixture->identifier);
    for (uint64_t i = 0; passed && i < length; ++i)
        passed = kmipkit_ttlv_value_view_byte_at(value, i, &fixture->identifier[i]) == 0;
    if (value) kmipkit_ttlv_value_view_release(value);
    if (field) kmipkit_ttlv_item_view_release(field);
    if (view) kmipkit_ttlv_structure_view_release(view);
    if (passed) {
        passed = poll_create_payload_matches_identifier(body, fixture->identifier, length);
        if (passed) fixture->identifier_length = length;
    }
    if (body) kmipkit_ttlv_structure_release(body);
    return passed;
}

static kmip_execution_outcome_t typed_async_target(kmip_live_client_t *client,
    uint32_t operation, typed_async_fixture_t *fixture, bool *pending) {
    if (strcmp(client->api_level, "fluent") == 0) {
        kmipkit_client_batch_item_t *request = NULL;
        int32_t status;
        if (operation == KMIPKIT_ENUMERATION_OPERATION_CANCEL) {
            kmipkit_fluent_cancel_params_t params = KMIPKIT_FLUENT_CANCEL_PARAMS_INIT;
            params.correlation_value_data = fixture->correlation;
            params.correlation_value_length = fixture->correlation_length;
            params.limits = client->limits;
            status = kmipkit_fluent_item_cancel(&params, &request);
        } else {
            kmipkit_fluent_poll_params_t params = KMIPKIT_FLUENT_POLL_PARAMS_INIT;
            params.correlation_value_data = fixture->correlation;
            params.correlation_value_length = fixture->correlation_length;
            params.limits = client->limits;
            status = kmipkit_fluent_item_poll(&params, &request);
        }
        if (request) kmipkit_client_batch_item_release(request);
        if (status != 0) {
            kmip_execution_outcome_t failed = {.executed = true, .library_failed = true};
            snprintf(failed.result_reason, sizeof(failed.result_reason),
                     "C Fluent asynchronous request builder rejected the correlation value (status=%d).", status);
            *pending = false;
            return failed;
        }
    }
    kmipkit_client_async_operation_outcome_t *response = NULL;
    kmipkit_client_async_operation_metadata_v1_t metadata = {
        .struct_size = sizeof(metadata), .abi_version = 1,
    };
    kmipkit_client_async_operation_response_v1_t details = {
        .struct_size = sizeof(details), .abi_version = 1,
    };
    kmip_execution_outcome_t result = {.executed = true};
    uint8_t present = 0;
    const bool cancel = operation == KMIPKIT_ENUMERATION_OPERATION_CANCEL;
    int32_t status = cancel
        ? kmipkit_client_execute_cancel(client->client, fixture->correlation, fixture->correlation_length,
                                        client->limits, &response)
        : kmipkit_client_execute_poll(client->client, fixture->correlation, fixture->correlation_length,
                                      client->limits, &response);
    if (status == 0) status = kmipkit_client_async_operation_outcome_metadata_v1(response, &metadata);
    if (status == 0) status = cancel
        ? kmipkit_client_async_operation_outcome_cancel_response_v1(response, &present, &details)
        : kmipkit_client_async_operation_outcome_poll_response_v1(response, &present, &details);
    bool valid = status == 0 && present && details.operation == operation && metadata.operation == operation;
    *pending = valid && !cancel && details.is_pending;
    if (*pending) valid = copy_async_token(fixture, details.asynchronous_correlation_value);
    if (valid && details.result_status == 0) {
        if (cancel) {
            valid = details.has_cancellation_result && details.cancellation_result >= 1 &&
                details.cancellation_result <= 5;
        } else {
            valid = read_typed_poll_identifier(response, fixture);
        }
    }
    if (valid) {
        const kmipkit_client_batch_item_metadata_v2_t observed = {
            .result_status = metadata.result_status, .has_result_reason = metadata.has_result_reason,
            .result_reason = metadata.result_reason,
        };
        record_kmip_result(&result, &observed);
    } else {
        result.library_failed = true;
        snprintf(result.result_reason, sizeof(result.result_reason), "Typed asynchronous target response was invalid.");
        *pending = false;
    }
    if (response) kmipkit_client_async_operation_outcome_release(response);
    return result;
}

static kmip_execution_outcome_t execute_typed_async_fixture(
    kmip_live_client_t *client, uint32_t operation, const char *name) {
    typed_async_fixture_t fixture = {0};
    const int32_t status = begin_typed_async_fixture(client, name, &fixture);
    kmip_execution_outcome_t result = outcome_not_run("The prerequisite Create returned no Pending correlation.");
    if (status == 0 && fixture.correlation_length != 0) {
        for (unsigned poll = 0; poll < 16; ++poll) {
            bool pending = false;
            result = typed_async_target(client, operation, &fixture, &pending);
            if (!pending) break;
            if (poll == 15) {
                const kmip_execution_outcome_t cleanup = typed_async_target(
                    client, KMIPKIT_ENUMERATION_OPERATION_CANCEL, &fixture, &pending);
                result = outcome_not_run("The server remained Pending after the bounded Poll sequence.");
                if (!cleanup.success) {
                    result.executed = true;
                    result.library_failed = true;
                    snprintf(result.result_reason, sizeof(result.result_reason),
                             "Could not cancel the fixture after the bounded Poll sequence.");
                }
            }
        }
    }
    if (fixture.identifier_length > 0 &&
        destroy_async_query_created_key(client, fixture.identifier, fixture.identifier_length) != 0) {
        result = (kmip_execution_outcome_t){.executed = true, .library_failed = true};
        snprintf(result.result_reason, sizeof(result.result_reason), "Could not destroy the asynchronous Create fixture.");
    }
    volatile uint8_t *token = fixture.correlation;
    for (size_t i = 0; i < sizeof(fixture.correlation); ++i) token[i] = 0;
    return result;
}

static uint32_t rng_fixture_operation(const kmip_test_case_t *test_case) {
    if (strcmp(test_case->case_id, "test-op-rng-retrieve") == 0 ||
        strcmp(test_case->case_id, "test-crypto-rng-retrieve-rng-32") == 0)
        return KMIPKIT_ENUMERATION_OPERATION_RNG_RETRIEVE;
    if (strcmp(test_case->case_id, "test-op-rng-seed") == 0 ||
        strcmp(test_case->case_id, "test-crypto-rng-seed-rng-32") == 0)
        return KMIPKIT_ENUMERATION_OPERATION_RNG_SEED;
    return 0;
}

kmip_execution_outcome_t kmip_live_execute_case(const kmip_test_case_t *test_case,
                                                const kmip_attempt_context_t *attempt,
                                                void *user_data) {
    (void)attempt;
    kmip_live_client_t *client = user_data;
    if (!test_case || !client) {
        return outcome_not_run("live client is not initialized");
    }
    if (strcmp(test_case->mutation, "mutating") == 0 && !client->allow_mutations) {
        kmip_execution_outcome_t outcome = { .executed = true, .policy_restricted = true };
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "mutating operation requires configuration and command-line opt-in");
        return outcome;
    }
    if (strcmp(test_case->workflow_type, "server_to_client") == 0) {
        if (client->typed_incoming) return receive_typed_case(client, test_case->operation);
#ifdef KMIPKIT_C_GENERIC_TLS
        if (client->incoming) return receive_generic_case(client, test_case->operation);
#endif
        return outcome_not_run("server-initiated exchange requires a supported API, --listen and a peer trigger");
    }
    const bool nonce_query = strcmp(test_case->case_id, "test-query-attestation-nonce") == 0;
    const bool credential_query = strcmp(test_case->case_id, "test-query-username-password-credential") == 0;
    if (credential_query && (!client->configuration ||
        !client->configuration->username_env[0] || !client->configuration->password_env[0]))
        return outcome_not_run("the Credential recipe requires configured Username/Password environment names");
    const uint32_t rng = rng_fixture_operation(test_case);
    if (strcmp(client->api_level, "high-level") == 0) {
        if (rng != 0 && client->protocol_major == 2) {
            if (client->username_env[0] != 0)
                return outcome_not_run("the high-level RNG method cannot set a KMIP batch credential");
            return execute_single_versioned_diagnostic(client, rng, false, NULL, NULL);
        }
        const bool discover = strcmp(test_case->case_id, "test-op-discover-versions") == 0;
        const bool query = strcmp(test_case->operation, "Query") == 0 &&
            (nonce_query || credential_query || test_case->query_function[0] || strcmp(test_case->case_id, "test-op-query") == 0);
        if (!discover && !query)
            return outcome_not_run("the C validator has no high-level recipe for this case");
        if (discover && client->username_env[0] != 0)
            return outcome_not_run("the high-level Discover Versions method cannot set a KMIP batch credential");
        const uint32_t operation = discover ? KMIPKIT_ENUMERATION_OPERATION_DISCOVER_VERSIONS
            : KMIPKIT_ENUMERATION_OPERATION_QUERY;
        return execute_single_versioned_diagnostic(client, operation, false, NULL,
            query && (nonce_query || test_case->query_function[0]) ? test_case : NULL);
    }
    if (test_case->register_object_ttlv[0] && strcmp(test_case->operation, "Register") == 0 &&
        client->protocol_major == 2) {
#ifdef KMIPKIT_C_GENERIC_TLS
        if (strcmp(client->api_level, "generic-ttlv") == 0 && client->configuration &&
            client->wire_encoding == KMIPKIT_WIRE_ENCODING_TTLV &&
            has_tls_material(client->configuration) &&
            strcmp(client->configuration->transport, "raw_tls") == 0 &&
            !client->username_env[0])
            return execute_generic_transparent_register(client, test_case);
#endif
        if (strcmp(client->api_level, "typed-protocol") == 0 || strcmp(client->api_level, "fluent") == 0)
            return execute_typed_transparent_register(client, test_case, strcmp(client->api_level, "fluent") == 0);
        return outcome_not_run("the transparent Register recipe requires raw TLS or the typed client");
    }
    bool get_key_block = key_block_case(test_case->case_id);
    uint32_t key_material_format = asymmetric_key_format(test_case->case_id);
    bool wrapped_key = strcmp(test_case->case_id, "test-op-get-wrapped-symmetric-key") == 0;
    uint32_t gcm_operation = gcm_case_operation(test_case->case_id);
    bool gcm_invalid_tag = strcmp(test_case->case_id, "test-crypto-decrypt-aes-256-gcm-invalid-tag") == 0;
    bool fluent_route = strcmp(client->api_level, "fluent") == 0;
    const char *rotate = test_case->rotate_attribute_ttlv[0] && strcmp(test_case->operation, "Locate") == 0
        ? test_case->rotate_attribute_ttlv : NULL;
    bool hash_workflow = strcmp(test_case->case_id, "test-op-hash") == 0 ||
        strcmp(test_case->case_id, "test-crypto-hash-sha_256-0") == 0 ||
        strcmp(test_case->case_id, "test-crypto-hash-sha_256-0-normative") == 0;
    bool locate_workflow = strcmp(test_case->case_id, "test-op-locate") == 0;
    bool create_key_pair_workflow = strcmp(test_case->case_id, "test-op-create-key-pair") == 0 ||
        strcmp(test_case->case_id, "test-obj-private-key") == 0 ||
        strcmp(test_case->case_id, "test-obj-public-key") == 0;
    bool draft_locate = client->protocol_major == 3 && locate_workflow;
    bool multipart_hash = strcmp(test_case->case_id, "test-multipart-hash-sha256") == 0;
    if (fluent_route && strcmp(test_case->case_id, "test-norm-payload-client-query-request-21-002") == 0)
        return outcome_not_run("the C Fluent Query builder cannot set Object Groups");
    if (fluent_route && strcmp(test_case->mode, "local_model") != 0 && !multipart_hash && !gcm_operation &&
        strcmp(test_case->operation, "Create") != 0 && strcmp(test_case->operation, "Ping") != 0 &&
        strcmp(test_case->operation, "Discover Versions") != 0 && strcmp(test_case->operation, "Query") != 0 &&
        strcmp(test_case->operation, "RNG Retrieve") != 0 && strcmp(test_case->operation, "RNG Seed") != 0 &&
        strcmp(test_case->operation, "Get") != 0 && strcmp(test_case->operation, "Destroy") != 0 &&
        strcmp(test_case->operation, "Activate") != 0 && strcmp(test_case->operation, "Archive") != 0 &&
        strcmp(test_case->operation, "Recover") != 0 && strcmp(test_case->operation, "Obtain Lease") != 0 &&
        strcmp(test_case->operation, "Get Attributes") != 0 &&
        strcmp(test_case->case_id, "test-op-get-usage-allocation") != 0 &&
        strcmp(test_case->operation, "Get Attribute List") != 0 && strcmp(test_case->operation, "Check") != 0 &&
        strcmp(test_case->operation, "Export") != 0 &&
        strcmp(test_case->operation, "Create Split Key") != 0 &&
        !hash_workflow && !locate_workflow && !rotate && !create_key_pair_workflow &&
        strcmp(test_case->case_id, "test-op-revoke") != 0 && strcmp(test_case->case_id, "test-op-add-attribute") != 0 &&
        strcmp(test_case->case_id, "test-op-modify-attribute") != 0 &&
        strcmp(test_case->case_id, "test-norm-payload-client-add-attribute-request-20-002") != 0 &&
        strcmp(test_case->case_id, "test-norm-payload-client-add-attribute-request-21-002") != 0 &&
        strcmp(test_case->case_id, "test-op-set-attribute") != 0 &&
        strcmp(test_case->case_id, "test-op-delete-attribute") != 0 &&
        strcmp(test_case->case_id, "test-op-encrypt") != 0 &&
        strcmp(test_case->case_id, "test-op-decrypt") != 0 &&
        strcmp(test_case->case_id, "test-op-mac") != 0 &&
        strcmp(test_case->case_id, "test-op-mac-verify") != 0 &&
        strcmp(test_case->case_id, "test-op-sign") != 0 &&
        strcmp(test_case->case_id, "test-op-signature-verify") != 0 &&
        strcmp(test_case->case_id, "test-op-register") != 0 &&
        strcmp(test_case->case_id, "test-attr-certificate-attributes") != 0 &&
        strcmp(test_case->case_id, "test-attr-certificate-attributes-normative") != 0 &&
        strcmp(test_case->case_id, "test-obj-certificate") != 0 &&
        strcmp(test_case->case_id, "test-obj-pgp-key") != 0 &&
        strcmp(test_case->case_id, "test-obj-secret-data") != 0 &&
        strcmp(test_case->case_id, "test-obj-opaque-object") != 0 &&
        strcmp(test_case->case_id, "test-crypto-sign-rsa-2048-pkcs1_v1_5") != 0 &&
        strcmp(test_case->case_id, "test-crypto-signature-verify-rsa-2048-pkcs1_v1_5") != 0 &&
        strcmp(test_case->case_id, "test-crypto-mac-hmac_sha256-256") != 0 &&
        strcmp(test_case->case_id, "test-crypto-mac-verify-hmac_sha256-256") != 0 &&
        strcmp(test_case->case_id, "test-op-re-key-key-pair") != 0 &&
        strcmp(test_case->case_id, "test-op-re-key") != 0 &&
        strcmp(test_case->case_id, "test-op-join-split-key") != 0 &&
        strcmp(test_case->case_id, "test-op-import") != 0 &&
        strcmp(test_case->case_id, "test-op-derive-key") != 0 &&
        strcmp(test_case->case_id, "test-op-certify") != 0 &&
        strcmp(test_case->case_id, "test-op-validate") != 0 &&
        strcmp(test_case->operation, "Cancel") != 0 &&
        strcmp(test_case->operation, "Poll") != 0 &&
        strcmp(test_case->operation, "Re-certify") != 0) {
        return outcome_not_run("the C Fluent API has no equivalent recipe for this case");
    }
    if (strcmp(test_case->mode, "server_exchange") == 0 &&
        strcmp(client->api_level, "generic-ttlv") != 0) {
        if (client->protocol_major == 2 && key_material_format && strcmp(test_case->mutation, "mutating") == 0)
            return execute_typed_asymmetric_key(client, key_material_format, fluent_route);
        if (client->protocol_major == 2 && get_key_block && strcmp(test_case->mutation, "mutating") == 0)
            return execute_typed_key_block(client, wrapped_key, fluent_route);
        if (client->protocol_major == 2 && gcm_operation && strcmp(test_case->mutation, "mutating") == 0)
            return execute_typed_gcm(client, gcm_operation, fluent_route, gcm_invalid_tag);
        if (strcmp(test_case->operation, "Set Endpoint Role") == 0 &&
            strcmp(test_case->workflow_type, "client_to_server") == 0) {
            if (strcmp(test_case->mutation, "mutating") != 0)
                return outcome_not_run("outbound role exchange requires a mutating fixture");
            return execute_single_versioned_diagnostic(
                client, KMIPKIT_ENUMERATION_OPERATION_SET_ENDPOINT_ROLE, false, NULL, NULL);
        }
        if (client->protocol_major == 3 && strcmp(test_case->operation, "Ping") == 0)
            return execute_single_versioned_diagnostic(client, KMIPKIT_ENUMERATION_OPERATION_PING, fluent_route, NULL, NULL);
        if (hash_workflow)
            return execute_single_versioned_diagnostic(client, KMIPKIT_ENUMERATION_OPERATION_HASH, fluent_route, NULL, NULL);
        if (draft_locate || rotate)
            return execute_single_versioned_diagnostic(client, KMIPKIT_ENUMERATION_OPERATION_LOCATE, fluent_route, rotate, NULL);
        if (credential_query)
            return execute_single_versioned_diagnostic(
                client, KMIPKIT_ENUMERATION_OPERATION_QUERY, fluent_route, NULL, NULL);
        if (strcmp(test_case->operation, "Query") == 0 && (nonce_query || test_case->query_function[0]))
            return execute_single_versioned_diagnostic(
                client, KMIPKIT_ENUMERATION_OPERATION_QUERY, fluent_route, NULL, test_case);
        if (strcmp(test_case->case_id, "test-op-query") == 0)
            return execute_single_versioned_diagnostic(client, KMIPKIT_ENUMERATION_OPERATION_QUERY, fluent_route, NULL, NULL);
    }
    if (client->protocol_major == 3)
        return outcome_not_run("C recipe requires a KMIP 3.0 request and response fixture");
    bool unsupported_version_boundary_workflow =
        strcmp(test_case->case_id, "test-v20-reject-get-constraints") == 0 ||
        strcmp(test_case->case_id, "test-v20-reject-ping") == 0 ||
        strcmp(test_case->case_id, "test-v20-reject-process") == 0 ||
        strcmp(test_case->case_id, "test-v20-reject-set-defaults") == 0 ||
        strcmp(test_case->case_id, "test-v20-reject-set-constraints") == 0 ||
        strcmp(test_case->case_id, "test-v20-reject-query-asynchronous-requests") == 0;
    bool process_v20_boundary_workflow =
        strcmp(test_case->case_id, "test-v20-reject-process") == 0;
    bool batch_forward_placeholder_workflow =
        strcmp(test_case->case_id,
               "test-batch-placeholder-forward-reference-rejected") == 0;
    bool export_workflow = strcmp(test_case->operation, "Export") == 0;
    const char *export_request_field = getenv("KMIPKIT_C_EXPORT_REQUEST_FIELD");
    const char *export_request_variant = getenv("KMIPKIT_C_EXPORT_REQUEST_VARIANT");
    bool export_request_field_present = export_request_variant &&
        strcmp(export_request_variant, "present") == 0;
    bool ping_boundary_workflow = strcmp(test_case->case_id, "test-v20-reject-ping") == 0;
    bool get_usage_allocation_uid_variant =
        strcmp(test_case->case_id,
               "test-norm-payload-client-get-usage-allocation-request-20-001") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-get-usage-allocation-request-21-001") == 0;
    const char *usage_allocation_identifier_form =
        getenv("KMIPKIT_C_USAGE_ALLOCATION_IDENTIFIER_FORM");
    bool usage_allocation_identifier_explicit = usage_allocation_identifier_form &&
        strcmp(usage_allocation_identifier_form, "explicit") == 0;
    bool usage_allocation_identifier_omitted = usage_allocation_identifier_form &&
        strcmp(usage_allocation_identifier_form, "omitted") == 0;
    bool set_constraints_workflow =
        strcmp(test_case->case_id, "test-op-set-constraints") == 0;
    bool set_constraints_v20_boundary_workflow =
        strcmp(test_case->case_id, "test-v20-reject-set-constraints") == 0;
    bool set_defaults_workflow =
        strcmp(test_case->case_id, "test-op-set-defaults") == 0;
    bool set_defaults_v20_boundary_workflow =
        strcmp(test_case->case_id, "test-v20-reject-set-defaults") == 0;
    bool query_async_requests_v20_boundary_workflow =
        strcmp(test_case->case_id, "test-v20-reject-query-asynchronous-requests") == 0;
    bool interop_workflow = strcmp(test_case->case_id, "test-op-interop") == 0;
    bool batch_count_mismatch_workflow =
        strcmp(test_case->case_id, "test-batch-count-mismatch-rejected") == 0;
    if (strcmp(test_case->mode, "local_model") == 0) {
        if (!unsupported_version_boundary_workflow && !get_usage_allocation_uid_variant &&
            !export_workflow && !batch_count_mismatch_workflow &&
            !batch_forward_placeholder_workflow)
            return execute_local_model_case(test_case);
        if (strcmp(client->api_level, "typed-protocol") != 0) {
            return outcome_not_run(
                "the generic C TTLV API cannot invoke a typed request to verify pre-transport version rejection");
        }
    }
    if (strcmp(client->api_level, "generic-ttlv") == 0) {
#ifdef KMIPKIT_C_GENERIC_TLS
        const kmip_connection_config_t *connection = client->configuration;
        uint32_t owned = generic_owned_operation(test_case);
        uint32_t extended = gcm_operation ? gcm_operation : generic_extended_operation(test_case->case_id);
        const char *case_id = test_case->case_id;
        if (connection && client->protocol_major == 2 && client->wire_encoding == KMIPKIT_WIRE_ENCODING_TTLV &&
            has_tls_material(connection) && strcmp(connection->transport, "raw_tls") == 0 &&
            (credential_query || (!connection->username_env[0] && !connection->password_env[0])) &&
            strcmp(test_case->mode, "server_exchange") == 0 &&
            (strcmp(test_case->mutation, "read_only") == 0 || ((rng || owned || extended || hash_workflow || multipart_hash || get_key_block || key_material_format) && client->allow_mutations))) {
            if (strcmp(case_id, "test-obj-pgp-key") == 0 ||
                strcmp(case_id, "test-obj-opaque-object") == 0 ||
                strcmp(case_id, "test-obj-secret-data") == 0 ||
                strcmp(case_id, "test-obj-certificate") == 0 ||
                strcmp(case_id, "test-attr-certificate-attributes") == 0 ||
                strcmp(case_id, "test-attr-certificate-attributes-normative") == 0)
                return execute_generic_managed_object_register(client, test_case);
            if (key_material_format && client->allow_mutations && strcmp(test_case->mutation, "mutating") == 0)
                return execute_generic_asymmetric_key(client, key_material_format);
            if (get_key_block && client->allow_mutations && strcmp(test_case->mutation, "mutating") == 0)
                return execute_generic_key_block(client, wrapped_key);
            if (owned && client->allow_mutations && strcmp(test_case->mutation, "mutating") == 0)
                return execute_generic_owned_key(client, owned, test_case);
            if (extended && client->allow_mutations && strcmp(test_case->mutation, "mutating") == 0) {
                if (extended == 0x19 || extended == 0x1a)
                    return execute_generic_async(client, extended, attempt ? attempt->unique_name : "kmipkit-c-async");
                return execute_generic_extended(client, extended, gcm_operation != 0, gcm_invalid_tag);
            }
            if (rng)
                return execute_generic_probe(client, rng);
            if (strcmp(test_case->case_id, "test-op-query") == 0)
                return execute_generic_probe(client, KMIPKIT_ENUMERATION_OPERATION_QUERY);
            if (nonce_query)
                return execute_generic_nonce_query(client);
            if (credential_query)
                return execute_generic_credential_query(client);
            if (strcmp(test_case->operation, "Query") == 0 && test_case->query_function[0])
                return execute_generic_query_field(client, test_case);
            if (strcmp(test_case->case_id, "test-op-discover-versions") == 0)
                return execute_generic_probe(client, KMIPKIT_ENUMERATION_OPERATION_DISCOVER_VERSIONS);
            if (rotate)
                return execute_generic_rotate_locate(client, rotate);
            if (locate_workflow)
                return execute_generic_probe(client, KMIPKIT_ENUMERATION_OPERATION_LOCATE);
            if (multipart_hash)
                return execute_generic_multipart_hash(client);
            if (hash_workflow)
                return execute_generic_probe(client, KMIPKIT_ENUMERATION_OPERATION_HASH);
            if (client->protocol_minor == 1 && strcmp(test_case->case_id, "test-op-ping") == 0)
                return execute_generic_probe(client, KMIPKIT_ENUMERATION_OPERATION_PING);
        }
#endif
        return outcome_not_run("the selected C generic TTLV case or connection has no exchange recipe");
    }
    if (!client->client || !client->limits) {
        return outcome_not_run("live client is not initialized");
    }
    if (strcmp(test_case->mode, "server_exchange") != 0 &&
        !unsupported_version_boundary_workflow && !get_usage_allocation_uid_variant &&
        !batch_count_mismatch_workflow && !batch_forward_placeholder_workflow) {
        return outcome_not_run("catalog mode is not supported by the C validator");
    }
    if (process_v20_boundary_workflow) {
        return execute_v20_process_boundary_route(client);
    }
    if (query_async_requests_v20_boundary_workflow) {
        return execute_v20_query_async_requests_boundary_route(client);
    }
    if (strcmp(test_case->case_id, "test-enum-key-format-type") == 0) {
        return execute_key_format_raw_ttlv_route(client);
    }
    if (multipart_hash) {
        return execute_multipart_hash_route(client, fluent_route);
    }
    if (strcmp(test_case->case_id, "test-op-cancel") == 0 || strcmp(test_case->case_id, "test-op-poll") == 0) {
        uint32_t operation = strcmp(test_case->case_id, "test-op-cancel") == 0
            ? KMIPKIT_ENUMERATION_OPERATION_CANCEL : KMIPKIT_ENUMERATION_OPERATION_POLL;
        return execute_typed_async_fixture(client, operation, attempt ? attempt->unique_name : "kmipkit-c-async");
    }
    if (strncmp(test_case->case_id, "test-async-cancel-result-", 25) == 0) {
        return execute_cancel_route(client, test_case->cancellation_result);
    }
    if (strcmp(test_case->case_id, "test-async-indicator-mandatory-pending") == 0) {
        return execute_mandatory_async_create_route(client);
    }
    if (strcmp(test_case->case_id, "test-async-indicator-omitted-default") == 0) {
        return execute_sync_create_route(client, false, 0);
    }
    if (strcmp(test_case->case_id,
               "test-async-indicator-optional-completes-or-pends") == 0) {
        return execute_sync_create_route(
            client, true, KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_OPTIONAL);
    }
    if (strcmp(test_case->case_id,
               "test-async-indicator-prohibited-synchronous") == 0) {
        return execute_sync_create_route(
            client, true, KMIPKIT_ENUMERATION_ASYNCHRONOUS_INDICATOR_PROHIBITED);
    }
    if (strcmp(test_case->case_id, "test-async-lifecycle-poll") == 0) {
        return execute_async_lifecycle_poll_route(client);
    }
    if (strcmp(test_case->case_id, "test-async-query-outstanding-filter") == 0) {
        return execute_async_query_outstanding_filter_route(client);
    }
    if (strcmp(test_case->case_id, "test-op-query-asynchronous-requests") == 0) {
        return execute_query_async_empty_route(client);
    }
    if (strcmp(test_case->case_id,
               "test-async-unknown-correlation-rejected") == 0) {
        return execute_async_unknown_correlation_route(client);
    }
    if (strcmp(test_case->case_id,
               "test-async-no-recursive-async-poll-cancel") == 0) {
        return execute_async_poll_cancel_no_recursion_route(client);
    }
    if (strcmp(test_case->case_id,
               "test-async-poll-final-operation-failure") == 0) {
        return execute_async_poll_final_failure_route(client);
    }
    if (strcmp(test_case->case_id,
               "test-async-poll-repeated-pending-to-success") == 0) {
        return execute_async_poll_repeated_pending_route(client);
    }
    if (strcmp(test_case->case_id,
               "test-async-process-then-poll-state") == 0) {
        return execute_async_process_then_poll_route(client, NULL);
    }
    if (strcmp(test_case->case_id, "test-op-process") == 0) {
        return execute_async_process_then_poll_route(client, "process-operation-seed");
    }
    if (strcmp(test_case->case_id, "test-async-cancel-vs-poll-race") == 0) {
        return execute_cancel_poll_race_route(client);
    }
    if (get_usage_allocation_uid_variant &&
        !usage_allocation_identifier_explicit && !usage_allocation_identifier_omitted) {
        return outcome_not_run(
            "controlled peer did not select an optional Unique Identifier form");
    }
    if (strcmp(test_case->operation, "Logout") == 0) {
        if (strcmp(test_case->mode, "server_exchange") != 0) {
            return outcome_not_run("Logout's live request/response route requires a server exchange");
        }
        return execute_logout_with_login_ticket(client);
    }
    if (strcmp(test_case->case_id, "test-op-add-attribute") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-add-attribute-request-20-002") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-add-attribute-request-21-002") == 0)
        return execute_attribute_mutation_case(client, ATTRIBUTE_MUTATION_ADD, false);
    if (strcmp(test_case->case_id,
               "test-neg-modify-attribute-current-mismatch") == 0)
        return execute_attribute_mutation_case(client, ATTRIBUTE_MUTATION_MODIFY, true);
    if (strcmp(test_case->case_id, "test-op-modify-attribute") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-modify-attribute-request-20-002") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-modify-attribute-request-20-003") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-modify-attribute-response-20-001") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-modify-attribute-request-21-002") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-modify-attribute-request-21-003") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-modify-attribute-response-21-001") == 0)
        return execute_attribute_mutation_case(client, ATTRIBUTE_MUTATION_MODIFY, false);
    if (strcmp(test_case->case_id, "test-op-set-attribute") == 0)
        return execute_attribute_mutation_case(client, ATTRIBUTE_MUTATION_SET, false);
    if (strcmp(test_case->case_id, "test-op-adjust-attribute") == 0)
        return execute_attribute_mutation_case(client, ATTRIBUTE_MUTATION_ADJUST, false);
    if (strcmp(test_case->case_id, "test-op-delete-attribute") == 0)
        return execute_attribute_mutation_case(client, ATTRIBUTE_MUTATION_DELETE, false);
    if (strcmp(test_case->case_id, "test-batch-register-encrypt-decrypt-destroy") == 0)
        return execute_registered_crypto_batch(client);
    if (strcmp(test_case->case_id, "test-crypto-encrypt-aes-256-cbc") == 0)
        return execute_created_key_action(client, KMIPKIT_ENUMERATION_OPERATION_ENCRYPT, true, false);
    if (strcmp(test_case->case_id, "test-op-encrypt") == 0)
        return execute_created_key_action(client, KMIPKIT_ENUMERATION_OPERATION_ENCRYPT, false, false);
    if (strcmp(test_case->case_id, "test-neg-encrypt-preactive-key") == 0)
        return execute_created_key_action(client, KMIPKIT_ENUMERATION_OPERATION_ENCRYPT, false, true);
    if (strcmp(test_case->case_id, "test-op-archive") == 0)
        return execute_created_key_action(client, KMIPKIT_ENUMERATION_OPERATION_ARCHIVE, false, false);
    if (strcmp(test_case->case_id, "test-op-recover") == 0)
        return execute_created_key_action(client, KMIPKIT_ENUMERATION_OPERATION_RECOVER, false, false);
    if (strcmp(test_case->case_id, "test-op-decrypt") == 0)
        return execute_created_key_action(client, KMIPKIT_ENUMERATION_OPERATION_DECRYPT, false, false);
    if (strcmp(test_case->case_id, "test-crypto-decrypt-aes-256-cbc") == 0)
        return execute_created_key_action(client, KMIPKIT_ENUMERATION_OPERATION_DECRYPT, true, false);
    if (strcmp(test_case->case_id, "test-op-mac") == 0 ||
        strcmp(test_case->case_id, "test-crypto-mac-hmac_sha256-256") == 0)
        return execute_created_key_action(client, KMIPKIT_ENUMERATION_OPERATION_MAC, false, false);
    if (strcmp(test_case->case_id, "test-op-mac-verify") == 0 ||
        strcmp(test_case->case_id, "test-crypto-mac-verify-hmac_sha256-256") == 0)
        return execute_created_key_action(client, KMIPKIT_ENUMERATION_OPERATION_MAC_VERIFY, false, false);
    if (create_key_pair_workflow)
        return execute_create_key_pair(client, fluent_route);
    if (strcmp(test_case->case_id, "test-op-create-split-key") == 0 ||
        strcmp(test_case->case_id, "test-obj-split-key") == 0)
        return execute_create_split_key(client);
    if (strcmp(test_case->case_id, "test-op-join-split-key") == 0)
        return execute_join_split_key(client, fluent_route);
    if (strcmp(test_case->case_id, "test-op-re-key") == 0)
        return execute_rekey(client, fluent_route);
    if (strcmp(test_case->case_id, "test-op-re-key-key-pair") == 0)
        return execute_rekey_key_pair(client, fluent_route);
    if (strcmp(test_case->case_id, "test-op-import") == 0)
        return execute_import_opaque_object(client, fluent_route);
    if (strcmp(test_case->case_id, "test-op-derive-key") == 0)
        return execute_derive_key(client, fluent_route);
    if (strcmp(test_case->case_id, "test-op-certify") == 0)
        return execute_certify_public_key(client, false, fluent_route);
    if (strcmp(test_case->case_id, "test-op-re-certify") == 0)
        return execute_certify_public_key(client, true, false);
    if (strcmp(test_case->case_id, "test-op-validate") == 0)
        return execute_validate_certificate_chain(client, fluent_route);
    if (strcmp(test_case->case_id, "test-op-pkcs#11") == 0)
        return execute_pkcs11_operation(client);
    if (strcmp(test_case->case_id, "test-op-obtain-lease") == 0)
        return execute_obtain_lease(client, fluent_route);
    if (strcmp(test_case->case_id, "test-op-sign") == 0)
        return execute_created_key_signature(client, KMIPKIT_ENUMERATION_OPERATION_SIGN, false, false,
            fluent_route);
    if (strcmp(test_case->case_id, "test-crypto-sign-rsa-2048-pkcs1_v1_5") == 0)
        return execute_created_key_signature(client, KMIPKIT_ENUMERATION_OPERATION_SIGN, false, false,
            fluent_route);
    if (strcmp(test_case->case_id, "test-crypto-sign-ecdsa-256-p_256") == 0)
        return execute_created_key_signature(client, KMIPKIT_ENUMERATION_OPERATION_SIGN, false, true, false);
    if (strcmp(test_case->case_id,
               "test-sign-missing-managed-object-cryptographic-parameters") == 0)
        return execute_created_key_signature(client, KMIPKIT_ENUMERATION_OPERATION_SIGN, true, false, false);
    if (strcmp(test_case->case_id, "test-op-signature-verify") == 0)
        return execute_created_key_signature(
            client, KMIPKIT_ENUMERATION_OPERATION_SIGNATURE_VERIFY, false, false, fluent_route);
    if (strcmp(test_case->case_id, "test-crypto-signature-verify-ecdsa-256-p_256") == 0)
        return execute_created_key_signature(
            client, KMIPKIT_ENUMERATION_OPERATION_SIGNATURE_VERIFY, false, true, false);
    if (strcmp(test_case->case_id,
               "test-crypto-signature-verify-rsa-2048-pkcs1_v1_5") == 0)
        return execute_created_key_signature(
            client, KMIPKIT_ENUMERATION_OPERATION_SIGNATURE_VERIFY, false, false, fluent_route);
    bool cryptographic_algorithm_attribute_workflow =
        strcmp(test_case->case_id, "test-attr-cryptographic-algorithm") == 0;
    bool cryptographic_length_attribute_workflow =
        strcmp(test_case->case_id, "test-attr-cryptographic-length") == 0;
    const char *register_object_path = test_case->register_object_path[0] != '\0' ?
        test_case->register_object_path : test_case->certificate_object_path;
    bool certificate_attributes_workflow =
        strcmp(test_case->attribute, "Certificate Attributes") == 0 &&
        register_object_path[0] != '\0';
    bool register_certificate_object_workflow =
        strcmp(test_case->case_id, "test-obj-certificate") == 0;
    bool register_certificate_request_workflow =
        strcmp(test_case->case_id, "test-obj-certificate-request") == 0;
    bool register_opaque_object_workflow =
        strcmp(test_case->case_id, "test-op-register") == 0 ||
        strcmp(test_case->case_id, "test-obj-opaque-object") == 0;
    bool register_pgp_key_workflow =
        strcmp(test_case->case_id, "test-obj-pgp-key") == 0;
    bool register_secret_data_workflow =
        strcmp(test_case->case_id, "test-obj-secret-data") == 0;
    bool register_object_workflow = register_certificate_object_workflow ||
        register_opaque_object_workflow ||
        register_pgp_key_workflow ||
        register_secret_data_workflow ||
        register_certificate_request_workflow;
    bool fluent_register_workflow = register_certificate_object_workflow ||
        register_opaque_object_workflow || register_pgp_key_workflow ||
        register_secret_data_workflow;
    bool register_certificate_workflow = certificate_attributes_workflow ||
        register_certificate_object_workflow;
    if ((register_certificate_object_workflow || register_certificate_request_workflow) &&
        register_object_path[0] == '\0') {
        return outcome_not_run("Register requires the isolated object fixture prepared by the route matrix");
    }
    bool batch_create_activate_get_attribute_list_revoke_destroy_workflow =
        strcmp(test_case->case_id, "test-batch-create-activate-destroy") == 0;
    bool batch_placeholder_chain_workflow =
        strcmp(test_case->case_id, "test-batch-placeholder-chain-resolves") == 0;
    bool batch_order_placeholder_workflow =
        strcmp(test_case->case_id,
               "test-batch-order-required-placeholder-resolution") == 0 ||
        strcmp(test_case->case_id,
               "test-batch-order-omitted-defaults-true") == 0;
    bool batch_order_placeholder_option_omitted =
        strcmp(test_case->case_id,
               "test-batch-order-omitted-defaults-true") == 0;
    bool add_attribute_workflow = strcmp(test_case->case_id, "test-op-add-attribute") == 0;
    bool read_back_attribute_workflow = test_case->attribute_reference_kind[0] != '\0';
    uint32_t read_back_attribute_tag = 0;
    uint32_t read_back_attribute_response_tag = 0;
    uint8_t read_back_attribute_type = 0;
    bool attribute_reference_by_tag =
        strcmp(test_case->attribute_reference_kind, "tag") == 0;
    bool attribute_reference_by_name =
        strcmp(test_case->attribute_reference_kind, "name") == 0;
    bool attribute_reference_by_all =
        strcmp(test_case->attribute_reference_kind, "all") == 0;
    if (read_back_attribute_workflow &&
        ((!attribute_reference_by_tag && !attribute_reference_by_name && !attribute_reference_by_all) ||
         (attribute_reference_by_tag &&
          !parse_attribute_reference_tag(test_case->attribute_reference_tag,
                                         &read_back_attribute_tag)) ||
         (!attribute_reference_by_all &&
          (!parse_attribute_reference_tag(test_case->attribute_response_tag,
                                          &read_back_attribute_response_tag) ||
           !parse_attribute_response_type(test_case->attribute_response_type,
                                          &read_back_attribute_type))) ||
         (attribute_reference_by_name &&
          (!test_case->attribute_reference_name[0] ||
           !test_case->attribute_vendor_identification[0])) ||
         (attribute_reference_by_all &&
          (!test_case->attribute_response_fields[0] ||
           !test_case->certificate_object_path[0])))) {
        return outcome_failed("read-back attribute fixture metadata is invalid");
    }
    bool delegated_login_workflow =
        strcmp(test_case->case_id, "test-op-delegated-login") == 0;
    bool rng_retrieve_workflow = rng == KMIPKIT_ENUMERATION_OPERATION_RNG_RETRIEVE;
    bool rng_seed_workflow = rng == KMIPKIT_ENUMERATION_OPERATION_RNG_SEED;
    uint32_t catalog_attribute_tag = strncmp(test_case->case_id, "test-attr-", 10) == 0
        ? c_catalog_attribute_tag(test_case->attribute)
        : 0U;
    bool extra_catalog_attribute_workflow = catalog_attribute_tag != 0U &&
        !cryptographic_algorithm_attribute_workflow &&
        !cryptographic_length_attribute_workflow &&
        !certificate_attributes_workflow &&
        !read_back_attribute_workflow;
    bool get_attributes_workflow = strcmp(test_case->case_id, "test-op-get-attributes") == 0 ||
        cryptographic_algorithm_attribute_workflow || cryptographic_length_attribute_workflow ||
        certificate_attributes_workflow ||
        read_back_attribute_workflow || extra_catalog_attribute_workflow;
    bool normative_get_attribute_list_payload_workflow =
        strcmp(test_case->case_id,
               "test-norm-payload-client-get-attribute-list-request-20-001") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-get-attribute-list-request-21-001") == 0;
    bool get_attribute_list_workflow = strcmp(test_case->case_id, "test-op-get-attribute-list") == 0 ||
        normative_get_attribute_list_payload_workflow;
    const char *get_attribute_list_identifier_text =
        getenv("KMIPKIT_C_ATTRIBUTE_REQUEST_IDENTIFIER");
    const kmipkit_unique_identifier_v1_t get_attribute_list_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1,
        .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
        .text_data = (const uint8_t *)get_attribute_list_identifier_text,
        .text_length = get_attribute_list_identifier_text ?
            (uint64_t)strlen(get_attribute_list_identifier_text) : 0
    };
    bool get_constraints_workflow = strcmp(test_case->case_id, "test-op-get-constraints") == 0;
    bool get_usage_allocation_workflow =
        strcmp(test_case->case_id, "test-op-get-usage-allocation") == 0 ||
        get_usage_allocation_uid_variant;
    bool get_usage_allocation_identifier_variants_workflow =
        strcmp(test_case->case_id,
               "test-norm-payload-client-get-usage-allocation-request-20-001") == 0 ||
        strcmp(test_case->case_id,
               "test-norm-payload-client-get-usage-allocation-request-21-001") == 0;
    bool get_workflow = strcmp(test_case->case_id, "test-op-get") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-get-request-20-001") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-get-request-21-001") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-get-response-20-001") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-get-response-20-002") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-get-response-20-003") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-get-response-21-001") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-get-response-21-002") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-get-response-21-003") == 0 ||
        strcmp(test_case->case_id, "test-batch-single-item-default-continuation") == 0;
    bool stop_on_first_failure_workflow =
        strcmp(test_case->case_id, "test-batch-stop-on-first-failure") == 0;
    bool undo_batch_workflow =
        strcmp(test_case->case_id, "test-batch-undo-rolls-back-prior-success") == 0;
    bool batch_two_read_items_workflow =
        strcmp(test_case->case_id, "test-batch-count-matches-items") == 0 ||
        batch_count_mismatch_workflow ||
        strcmp(test_case->case_id, "test-batch-unique-item-id-response-correlation") == 0 ||
        strcmp(test_case->case_id, "test-batch-order-false-correlates-response-items") == 0 ||
        strcmp(test_case->case_id, "test-batch-continue-after-failure") == 0 ||
        stop_on_first_failure_workflow || undo_batch_workflow ||
        get_usage_allocation_identifier_variants_workflow;
    bool continue_after_failure_workflow =
        strcmp(test_case->case_id, "test-batch-continue-after-failure") == 0;
    bool placeholder_without_producer_workflow =
        strcmp(test_case->case_id, "test-batch-placeholder-without-producer-rejected") == 0;
    bool single_item_batch_options_workflow =
        strcmp(test_case->case_id, "test-batch-single-item-options-omitted") == 0 ||
        strcmp(test_case->case_id, "test-batch-single-item-default-continuation") == 0 ||
        placeholder_without_producer_workflow;
    bool single_item_default_continuation_workflow =
        strcmp(test_case->case_id, "test-batch-single-item-default-continuation") == 0;
    bool single_item_response_workflow = single_item_default_continuation_workflow ||
        strcmp(test_case->case_id, "test-batch-single-item-options-omitted") == 0;
    bool check_workflow = strcmp(test_case->case_id, "test-op-check") == 0;
    bool private_key_workflow = strcmp(test_case->case_id, "test-obj-private-key") == 0;
    bool public_key_workflow = strcmp(test_case->case_id, "test-obj-public-key") == 0;
    bool rsa_key_workflow = private_key_workflow || public_key_workflow;
    bool create_storage_masks_workflow =
        strcmp(test_case->case_id, "test-op-create-protection-storage-masks-present") == 0;
    bool create_payload_workflow =
        strcmp(test_case->case_id, "test-norm-payload-client-create-request-20-001") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-create-request-20-002") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-create-request-21-001") == 0 ||
        strcmp(test_case->case_id, "test-norm-payload-client-create-request-21-002") == 0 ||
        strcmp(test_case->case_id, "test-op-create-protection-storage-masks-omitted") == 0 ||
        create_storage_masks_workflow;
    bool create_workflow = strcmp(test_case->case_id, "test-op-create") == 0 ||
        strcmp(test_case->case_id, "test-obj-symmetric-key") == 0 || rsa_key_workflow ||
        create_payload_workflow || register_object_workflow;
    uint32_t requested_object_type = private_key_workflow ?
        KMIPKIT_ENUMERATION_OBJECT_TYPE_PRIVATE_KEY : public_key_workflow ?
        KMIPKIT_ENUMERATION_OBJECT_TYPE_PUBLIC_KEY :
        register_certificate_request_workflow ? KMIPKIT_ENUMERATION_OBJECT_TYPE_CERTIFICATE_REQUEST :
        register_opaque_object_workflow ? KMIPKIT_ENUMERATION_OBJECT_TYPE_OPAQUE_OBJECT :
        register_pgp_key_workflow ? KMIPKIT_ENUMERATION_OBJECT_TYPE_PGP_KEY :
        register_secret_data_workflow ? KMIPKIT_ENUMERATION_OBJECT_TYPE_SECRET_DATA :
        register_certificate_workflow ? KMIPKIT_ENUMERATION_OBJECT_TYPE_CERTIFICATE :
        KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY;
    bool revoke_workflow = strcmp(test_case->case_id, "test-op-revoke") == 0;
    bool activate_workflow = strcmp(test_case->case_id, "test-op-activate") == 0;
    bool destroy_workflow = strcmp(test_case->case_id, "test-op-destroy") == 0;
    bool active_destroy_negative_workflow =
        strcmp(test_case->case_id, "test-neg-destroy-active-without-revoke") == 0;
    bool revoke_cleanup_workflow = check_workflow || activate_workflow || destroy_workflow ||
        get_constraints_workflow || get_usage_allocation_workflow || active_destroy_negative_workflow ||
        add_attribute_workflow || export_workflow ||
        batch_create_activate_get_attribute_list_revoke_destroy_workflow;
    bool object_lifecycle_workflow = create_workflow ||
        batch_create_activate_get_attribute_list_revoke_destroy_workflow ||
        batch_placeholder_chain_workflow || batch_order_placeholder_workflow ||
        batch_forward_placeholder_workflow || revoke_workflow ||
        revoke_cleanup_workflow || export_workflow ||
        (get_workflow && !single_item_default_continuation_workflow) ||
        get_attributes_workflow || get_attribute_list_workflow || get_constraints_workflow ||
        get_usage_allocation_workflow || add_attribute_workflow;
    bool explicit_batch_placeholder_workflow =
        batch_create_activate_get_attribute_list_revoke_destroy_workflow ||
        batch_placeholder_chain_workflow || batch_order_placeholder_workflow ||
        batch_forward_placeholder_workflow || get_usage_allocation_uid_variant;
    bool sequential_object_lifecycle = object_lifecycle_workflow &&
        !create_workflow && !explicit_batch_placeholder_workflow;
    if (fluent_route && strcmp(test_case->operation, "Create") == 0 &&
        (!create_workflow || (register_object_workflow && !fluent_register_workflow))) {
        return outcome_not_run("C Fluent Create requires an isolated Create request fixture");
    }
    if (strcmp(test_case->operation, "Create") == 0 && !create_workflow &&
        !batch_create_activate_get_attribute_list_revoke_destroy_workflow &&
        !batch_placeholder_chain_workflow && !batch_order_placeholder_workflow &&
        !undo_batch_workflow) {
        return outcome_not_run("Create variations are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Check") == 0 && !check_workflow) {
        return outcome_not_run("Check variations are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Activate") == 0 && !activate_workflow &&
        !placeholder_without_producer_workflow && !batch_forward_placeholder_workflow) {
        return outcome_not_run("Activate variations are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Revoke") == 0 && !revoke_workflow) {
        return outcome_not_run("Revoke variations are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Export") == 0 && !export_workflow) {
        return outcome_not_run("Export variations are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Destroy") == 0 && !destroy_workflow &&
        !active_destroy_negative_workflow) {
        return outcome_not_run("Destroy variations are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Get Constraints") == 0 &&
        !get_constraints_workflow && !unsupported_version_boundary_workflow) {
        return outcome_not_run("Get Constraints variations are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Get") == 0 && !get_workflow &&
        !single_item_batch_options_workflow && !batch_two_read_items_workflow) {
        return outcome_not_run("object-specific Get recipes are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Get Attributes") == 0 && !get_attributes_workflow) {
        return outcome_not_run(
            "attribute-specific Get Attributes recipes are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Get Attribute List") == 0 && !get_attribute_list_workflow) {
        return outcome_not_run(
            "attribute-specific Get Attribute List recipes are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Add Attribute") == 0 && !add_attribute_workflow) {
        return outcome_not_run("Add Attribute variations are not yet mapped to isolated C fixtures");
    }
    if (strcmp(test_case->operation, "Delegated Login") == 0 && !delegated_login_workflow) {
        return outcome_not_run("Delegated Login variations are not yet mapped to isolated C fixtures");
    }

    kmipkit_client_batch_item_t *item = NULL;
    kmipkit_client_batch_item_t *second_item = NULL;
    kmipkit_client_batch_item_t *third_item = NULL;
    kmipkit_client_batch_item_t *setup_item = NULL;
    kmipkit_client_batch_item_t *activate_item = NULL;
    kmipkit_client_batch_item_t *revoke_item = NULL;
    kmipkit_client_batch_item_t *cleanup_item = NULL;
    kmipkit_ttlv_structure_t *request_attributes = NULL;
    kmipkit_ttlv_structure_t *request_storage_masks = NULL;
    kmipkit_ttlv_value_t *request_data = NULL;
    kmip_execution_outcome_t outcome = { .executed = true };
    kmipkit_client_batch_t *batch = NULL;
    kmipkit_client_batch_response_t *response = NULL;
    kmipkit_client_batch_response_t *seq_setup_response = NULL;
    kmipkit_client_batch_response_t *seq_activate_response = NULL;
    kmipkit_client_batch_item_response_t *response_item = NULL;
    kmipkit_client_batch_item_response_t *second_response_item = NULL;
    kmipkit_client_batch_item_response_t *third_response_item = NULL;
    kmipkit_client_batch_item_response_t *setup_response_item = NULL;
    kmipkit_client_batch_item_response_t *activate_response_item = NULL;
    kmipkit_client_batch_item_response_t *revoke_response_item = NULL;
    kmipkit_client_batch_item_response_t *cleanup_response_item = NULL;
    kmipkit_ttlv_structure_t *response_attributes = NULL;
    kmipkit_unique_identifier_v1_t created_identifier = {
        .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
        .abi_version = 1
    };
    char *seq_created_backing = NULL;
    bool seq_needs_revoke = false;
    bool seq_object_destroyed = false;
    uint8_t created_identifier_present = 0;
    int32_t status = 0;
    const char *request_construction_step = "typed request";
    char request_validation_diagnostic[256] = {0};
    if (ping_boundary_workflow) {
        status = kmipkit_client_batch_item_ping(&item);
    } else if (set_constraints_v20_boundary_workflow) {
        request_construction_step = "Set Constraints structure";
        status = kmipkit_ttlv_structure_create(&request_attributes);
        if (status == 0) status = kmipkit_client_batch_item_set_constraints(
            request_attributes, &item);
        if (status == 0) status = set_batch_item_id(&item, "interop-set-constraints-v20-boundary");
    } else if (set_defaults_v20_boundary_workflow) {
        request_construction_step = "Set Defaults optional payload";
        status = kmipkit_client_batch_item_set_defaults(NULL, &item);
    } else if (unsupported_version_boundary_workflow) {
        status = kmipkit_client_batch_item_get_constraints(&item);
    } else if (set_constraints_workflow) {
        request_construction_step = "Set Constraints structure";
        status = kmipkit_ttlv_structure_create(&request_attributes);
        if (status == 0) status = kmipkit_client_batch_item_set_constraints(
            request_attributes, &item);
        if (status == 0) status = set_batch_item_id(&item, "interop-set-constraints");
    } else if (set_defaults_workflow || set_defaults_v20_boundary_workflow) {
        request_construction_step = "Set Defaults optional payload";
        status = kmipkit_client_batch_item_set_defaults(NULL, &item);
        if (status == 0) status = set_batch_item_id(&item, "interop-set-defaults");
    } else if (strcmp(test_case->operation, "Discover Versions") == 0) {
        const kmipkit_protocol_version_v1_t offered = {.major = client->protocol_major,
                                                     .minor = client->protocol_minor};
        status = fluent_route ? build_fluent_discover_versions(offered, &item)
            : kmipkit_client_batch_item_discover_versions_with_versions(&offered, 1, &item);
    } else if (strcmp(test_case->operation, "Ping") == 0 && client->protocol_minor == 1) {
        status = fluent_route ? build_fluent_ping(&item) : kmipkit_client_batch_item_ping(&item);
    } else if (strcmp(test_case->operation, "Locate") == 0) {
        status = kmipkit_ttlv_structure_create(&request_attributes);
        if (status == 0) {
            status = fluent_route ? build_fluent_locate(request_attributes, 3, false, &item)
                : kmipkit_client_batch_item_locate(1, 3, 0, 0, 0, 0, 0, 0, request_attributes, &item);
        }
    } else if (strcmp(test_case->operation, "Query") == 0) {
        const uint32_t query_function = KMIPKIT_ENUMERATION_QUERY_FUNCTION_QUERY_OPERATIONS;
        if (strcmp(test_case->case_id, "test-norm-payload-client-query-request-21-002") == 0) {
            static const uint8_t query_group[] = "KMIPKit-Test-Group";
            const kmipkit_byte_span_v1_t object_group = {
                .data = query_group,
                .length = sizeof(query_group) - 1
            };
            status = kmipkit_client_batch_item_query(
                &query_function, 1, 1, &object_group, 1, &item);
        } else {
            status = fluent_route ? build_fluent_query(query_function, &item)
                : kmipkit_client_batch_item_query(&query_function, 1, 0, NULL, 0, &item);
        }
    } else if (strcmp(test_case->operation, "Log") == 0) {
        static const uint8_t message[] = "KMIPKit interoperability validation probe";
        status = kmipkit_client_batch_item_log(message, sizeof(message) - 1, &item);
    } else if (strcmp(test_case->operation, "Login") == 0) {
        status = kmipkit_client_batch_item_login(0, 0, 0, 0, NULL, &item);
    } else if (interop_workflow) {
        static const uint8_t interop_identifier[] = "KMIPKit controlled interoperability fixture";
        status = kmipkit_client_batch_item_interop(
            KMIPKIT_ENUMERATION_INTEROP_FUNCTION_BEGIN,
            interop_identifier, sizeof(interop_identifier) - 1, &item);
        if (status == 0) status = set_batch_item_id(&item, "interop-begin");
        if (status == 0) status = kmipkit_client_batch_item_interop(
            KMIPKIT_ENUMERATION_INTEROP_FUNCTION_END,
            interop_identifier, sizeof(interop_identifier) - 1, &second_item);
        if (status == 0) status = set_batch_item_id(&second_item, "interop-end");
        if (status == 0) status = kmipkit_client_batch_item_interop(
            KMIPKIT_ENUMERATION_INTEROP_FUNCTION_RESET,
            interop_identifier, sizeof(interop_identifier) - 1, &third_item);
        if (status == 0) status = set_batch_item_id(&third_item, "interop-reset");
    } else if (delegated_login_workflow) {
        status = kmipkit_ttlv_structure_create(&request_attributes);
        if (status == 0) status = kmipkit_client_batch_item_delegated_login(
            request_attributes, 0, 0, 0, 0, NULL, &item);
    } else if (rng_retrieve_workflow) {
        if (fluent_route) {
            kmipkit_fluent_rng_retrieve_params_t params = KMIPKIT_FLUENT_RNG_RETRIEVE_PARAMS_INIT;
            params.data_length = RNG_FIXTURE_LENGTH;
            status = kmipkit_fluent_item_rng_retrieve(&params, &item);
        } else {
            status = kmipkit_client_batch_item_rng_retrieve(RNG_FIXTURE_LENGTH, &item);
        }
    } else if (rng_seed_workflow) {
        const kmipkit_byte_span_v1_t span = {.data = rng_fixture_seed, .length = RNG_FIXTURE_LENGTH};
        if (fluent_route) {
            kmipkit_fluent_rng_seed_params_t params = KMIPKIT_FLUENT_RNG_SEED_PARAMS_INIT;
            params.data = span;
            status = kmipkit_fluent_item_rng_seed(&params, &item);
        } else {
            status = kmipkit_client_batch_item_rng_seed(&span, &item);
        }
    } else if (single_item_batch_options_workflow &&
               !placeholder_without_producer_workflow) {
        static const uint8_t fixture_identifier[] = "fixture-key-1";
        const kmipkit_unique_identifier_v1_t identifier = {
            .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
            .abi_version = 1,
            .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
            .text_data = fixture_identifier,
            .text_length = sizeof(fixture_identifier) - 1
        };
        status = kmipkit_client_batch_item_get(&identifier, 0, 0, 0, 0, 0, 0, NULL, &item);
        if (status == 0) status = set_batch_item_id(&item, "interop-get");
        if (status == 0 && !request_item_is_valid(
                item, request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
    } else if (get_usage_allocation_identifier_variants_workflow) {
        /* KMIP §6.1 names Locate as a placeholder producer; Get Usage Allocation
         * itself does not replace the placeholder after its explicit-ID item. */
        static const uint8_t fixture_identifier[] = "fixture-key-1";
        const kmipkit_unique_identifier_v1_t explicit_identifier = {
            .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
            .abi_version = 1,
            .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
            .text_data = fixture_identifier,
            .text_length = sizeof(fixture_identifier) - 1
        };
        status = kmipkit_ttlv_structure_create(&request_attributes);
        if (status == 0) status = kmipkit_client_batch_item_locate(
            1, 3, 0, 0, 0, 0, 0, 0, request_attributes, &item);
        if (status == 0) status = kmipkit_client_batch_item_get_usage_allocation(
            &explicit_identifier, 1, &second_item);
        if (status == 0) status = kmipkit_client_batch_item_get_usage_allocation(
            NULL, 1, &third_item);
        if (status == 0) status = set_batch_item_id(&item, "usage-locate");
        if (status == 0) status = set_batch_item_id(&second_item, "usage-explicit");
        if (status == 0) status = set_batch_item_id(&third_item, "usage-placeholder");
        if (status == 0 && (!request_item_is_valid(
                item, request_validation_diagnostic, sizeof(request_validation_diagnostic)) ||
                !request_item_is_valid(
                second_item, request_validation_diagnostic, sizeof(request_validation_diagnostic)) ||
                !request_item_is_valid(
                third_item, request_validation_diagnostic, sizeof(request_validation_diagnostic)))) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
    } else if (batch_two_read_items_workflow) {
        static const uint8_t fixture_identifier[] = "fixture-key-1";
        static const uint8_t missing_identifier[] = "missing-key";
        const uint8_t *get_identifier_data =
            (continue_after_failure_workflow || stop_on_first_failure_workflow || undo_batch_workflow) ?
            missing_identifier : fixture_identifier;
        const uint64_t get_identifier_length =
            (continue_after_failure_workflow || stop_on_first_failure_workflow || undo_batch_workflow) ?
            sizeof(missing_identifier) - 1 : sizeof(fixture_identifier) - 1;
        const kmipkit_unique_identifier_v1_t get_identifier = {
            .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
            .abi_version = 1,
            .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
            .text_data = get_identifier_data,
            .text_length = get_identifier_length
        };
        const kmipkit_unique_identifier_v1_t attribute_list_identifier = {
            .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
            .abi_version = 1,
            .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
            .text_data = fixture_identifier,
            .text_length = sizeof(fixture_identifier) - 1
        };
        if (undo_batch_workflow) {
            status = create_symmetric_key_attributes(client, &request_attributes) ?
                0 : KMIPKIT_ERROR_INVALID_INPUT;
            if (status == 0) status = kmipkit_client_batch_item_create(
                KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY, request_attributes, NULL, &item);
            if (status == 0) status = kmipkit_client_batch_item_get(
                &get_identifier, 0, 0, 0, 0, 0, 0, NULL, &second_item);
        } else {
            status = kmipkit_client_batch_item_get(
                &get_identifier, 0, 0, 0, 0, 0, 0, NULL, &item);
        }
        if (status == 0 && stop_on_first_failure_workflow) {
            status = kmipkit_client_batch_item_get(
                &attribute_list_identifier, 0, 0, 0, 0, 0, 0, NULL, &second_item);
        } else if (status == 0 && !undo_batch_workflow) {
            status = build_get_attribute_list_item(&attribute_list_identifier, &second_item);
        }
        if (status == 0) status = set_batch_item_id(
            &item, undo_batch_workflow ? "undo-create" : "item-a");
        if (status == 0) status = set_batch_item_id(
            &second_item, undo_batch_workflow ? "undo-get" : "item-b");
        if (status == 0 && (!request_item_is_valid(
                item, request_validation_diagnostic, sizeof(request_validation_diagnostic)) ||
                !request_item_is_valid(
                second_item, request_validation_diagnostic, sizeof(request_validation_diagnostic)))) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
    } else if (placeholder_without_producer_workflow) {
        /* KMIP §6.1.1 resolves an omitted Activate identifier from the current
         * batch's ID Placeholder; §9.7 invalidates that placeholder after each batch. */
        status = kmipkit_client_batch_item_activate(NULL, &item);
        if (status == 0) status = set_batch_item_id(&item, "orphan-activate");
        if (status == 0 && !request_item_is_valid(
                item, request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
            status = KMIPKIT_ERROR_INVALID_INPUT;
        }
    } else if (object_lifecycle_workflow) {
        kmipkit_unique_identifier_v1_t placeholder = {
            .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
            .abi_version = 1,
            .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION,
            .enumeration_value = KMIPKIT_ENUMERATION_UNIQUE_IDENTIFIER_ID_PLACEHOLDER
        };
        request_construction_step = register_pgp_key_workflow ? "Register PGP Key" :
            register_secret_data_workflow ? "Register Secret Data" :
            register_opaque_object_workflow ? "Register Opaque Object" :
            register_certificate_request_workflow ? "Register Certificate Request" :
            register_certificate_workflow ? "Register Certificate" :
            rsa_key_workflow ? "RSA key Attributes" : "symmetric key Attributes";
        status = (register_certificate_workflow || register_certificate_request_workflow ||
                  register_opaque_object_workflow || register_pgp_key_workflow ||
                  register_secret_data_workflow) ? 0 : (rsa_key_workflow ?
            create_rsa_key_attributes(client, &request_attributes) :
            create_symmetric_key_attributes(client, &request_attributes)) ? 0 : -1;
        if (status == 0 && create_storage_masks_workflow) {
            status = kmipkit_ttlv_structure_create(&request_storage_masks) == 0 &&
                add_generic_number(client, &request_storage_masks, 0x42015e, 258, false) &&
                add_generic_number(client, &request_storage_masks, 0x42015e, 257, false)
                    ? 0 : KMIPKIT_ERROR_INVALID_INPUT;
        }
        if (status == 0 && register_pgp_key_workflow) {
            status = build_pgp_key_register_item(
                client, create_workflow ? &item : &setup_item, fluent_route);
            if (status == 0 && !request_item_is_valid(
                    create_workflow ? item : setup_item,
                    request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        } else if (status == 0 && register_secret_data_workflow) {
            status = build_secret_data_register_item(
                client, create_workflow ? &item : &setup_item, fluent_route);
            if (status == 0 && !request_item_is_valid(
                    create_workflow ? item : setup_item,
                    request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        } else if (status == 0 && register_opaque_object_workflow) {
            status = build_opaque_object_register_item(
                client, create_workflow ? &item : &setup_item, fluent_route);
            if (status == 0 && !request_item_is_valid(
                    create_workflow ? item : setup_item,
                    request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        } else if (status == 0 && (register_certificate_workflow || register_certificate_request_workflow)) {
            status = register_certificate_request_workflow ?
                build_certificate_request_register_item(
                    client, register_object_path, create_workflow ? &item : &setup_item) :
                build_certificate_register_item(
                    client, register_object_path, create_workflow ? &item : &setup_item,
                    fluent_route);
            if (status == 0 && !request_item_is_valid(
                    create_workflow ? item : setup_item,
                    request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        } else if (status == 0) {
            request_construction_step = rsa_key_workflow ? "Create RSA Key" :
                "Create Symmetric Key";
            kmipkit_client_batch_item_t **create_item = create_workflow ? &item : &setup_item;
            status = fluent_route && create_workflow
                ? build_fluent_create(requested_object_type, request_attributes, request_storage_masks, create_item)
                : kmipkit_client_batch_item_create(
                      requested_object_type, request_attributes, request_storage_masks, create_item);
            if (status == 0 && !request_item_is_valid(
                    *create_item, request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        }
        if (status == 0 && !create_workflow) {
            const kmipkit_unique_identifier_v1_t *target_uid = &placeholder;
            if (sequential_object_lifecycle) {
                const char *setup_id_str = register_certificate_workflow ? "interop-register" : "interop-create";
                uint32_t expected_setup_op = (register_certificate_workflow ||
                    register_certificate_request_workflow || register_opaque_object_workflow ||
                    register_pgp_key_workflow || register_secret_data_workflow)
                    ? KMIPKIT_ENUMERATION_OPERATION_REGISTER
                    : KMIPKIT_ENUMERATION_OPERATION_CREATE;
                kmipkit_client_batch_item_metadata_v2_t seq_setup_meta = {0};
                status = execute_single_typed_item(
                    client, &setup_item, setup_id_str, true,
                    &seq_setup_response, &setup_response_item, &seq_setup_meta,
                    &outcome, expected_setup_op, "isolated object setup");
                if (status != 0) goto cleanup;
                if (seq_setup_meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
                    record_kmip_result(&outcome, &seq_setup_meta);
                    snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                             "server rejected isolated setup (status=%u reason=%u)",
                             seq_setup_meta.result_status, seq_setup_meta.result_reason);
                    goto cleanup;
                }
                uint32_t response_object_type = 0;
                kmipkit_unique_identifier_v1_t raw_id = {
                    .struct_size = (uint32_t)sizeof(raw_id), .abi_version = 1
                };
                status = (expected_setup_op == KMIPKIT_ENUMERATION_OPERATION_REGISTER)
                    ? kmipkit_client_batch_item_response_register(
                        setup_response_item, &created_identifier_present, &raw_id)
                    : kmipkit_client_batch_item_response_create(
                        setup_response_item, &created_identifier_present,
                        &response_object_type, &raw_id);
                if (status != 0 || !created_identifier_present ||
                    (expected_setup_op == KMIPKIT_ENUMERATION_OPERATION_CREATE &&
                     response_object_type != requested_object_type) ||
                    !copy_text_unique_identifier(&raw_id, &created_identifier, &seq_created_backing) ||
                    (expected_setup_op == KMIPKIT_ENUMERATION_OPERATION_REGISTER &&
                     !response_ttlv_matches_identifier(
                         setup_response_item, kmipkit_client_batch_item_response_register_ttlv,
                         &created_identifier, &status))) {
                    outcome.library_failed = true;
                    snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                             "KMIPKit did not return a valid setup identifier for the isolated fixture");
                    goto cleanup;
                }
                target_uid = &created_identifier;
                if (active_destroy_negative_workflow) {
                    kmipkit_client_batch_item_metadata_v2_t seq_act_meta = {0};
                    status = kmipkit_client_batch_item_activate(target_uid, &activate_item);
                    if (status == 0) status = execute_single_typed_item(
                        client, &activate_item, "interop-activate-before-destroy", true,
                        &seq_activate_response, &activate_response_item, &seq_act_meta,
                        &outcome, KMIPKIT_ENUMERATION_OPERATION_ACTIVATE,
                        "isolated Activate before Destroy");
                    if (status != 0) goto cleanup;
                    if (seq_act_meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
                        !activate_response_matches_created_key(
                            activate_response_item, target_uid, &status)) {
                        if (seq_act_meta.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS)
                            record_kmip_result(&outcome, &seq_act_meta);
                        else
                            outcome.library_failed = status != 0;
                        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                                 "KMIPKit did not confirm activation before the negative Destroy probe");
                        goto cleanup;
                    }
                    seq_needs_revoke = true;
                }
            }
            request_construction_step = sequential_object_lifecycle
                ? "target operation using created UID"
                : "operation using ID Placeholder";
            if (batch_create_activate_get_attribute_list_revoke_destroy_workflow) {
                status = kmipkit_client_batch_item_activate(&placeholder, &activate_item);
                if (status == 0 && !request_item_is_valid(
                        activate_item, request_validation_diagnostic,
                        sizeof(request_validation_diagnostic))) {
                    status = KMIPKIT_ERROR_INVALID_INPUT;
                }
                if (status == 0) status = build_get_attribute_list_item(NULL, &item);
                if (status == 0 && !request_item_is_valid(
                        item, request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                    status = KMIPKIT_ERROR_INVALID_INPUT;
                }
            } else if (batch_placeholder_chain_workflow || batch_order_placeholder_workflow) {
                status = kmipkit_client_batch_item_activate(&placeholder, &activate_item);
                /* ID Placeholder validation depends on the preceding Create item and
                 * effective Batch Order Option, so validate the complete batch below. */
                if (status == 0 && !batch_order_placeholder_workflow && !request_item_is_valid(
                        activate_item, request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                    status = KMIPKIT_ERROR_INVALID_INPUT;
                }
                if (status == 0 && batch_placeholder_chain_workflow) status = kmipkit_client_batch_item_get(
                    &placeholder, 0, 0, 0, 0, 0, 0, NULL, &item);
                if (status == 0 && !batch_order_placeholder_workflow && !request_item_is_valid(
                        item, request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                    status = KMIPKIT_ERROR_INVALID_INPUT;
                }
            } else if (batch_forward_placeholder_workflow) {
                /* Preserve the invalid Activate-before-Create order for validation. */
                status = kmipkit_client_batch_item_activate(&placeholder, &activate_item);
            } else if (active_destroy_negative_workflow) {
                if (!sequential_object_lifecycle) {
                    status = kmipkit_client_batch_item_activate(&placeholder, &activate_item);
                    if (status == 0 && !request_item_is_valid(
                            activate_item, request_validation_diagnostic,
                            sizeof(request_validation_diagnostic))) {
                        status = KMIPKIT_ERROR_INVALID_INPUT;
                    }
                }
                if (status == 0) {
                    status = kmipkit_client_batch_item_destroy(target_uid, &item);
                }
            } else if (check_workflow) {
                status = kmipkit_client_batch_item_check(
                    target_uid, 0, 0, 0, 0, 0, 0, &item);
            } else if (activate_workflow) {
                status = kmipkit_client_batch_item_activate(target_uid, &item);
            } else if (revoke_workflow) {
                request_construction_step = "Revoke target operation";
                status = fluent_route ? build_fluent_revocation_item(target_uid, &item)
                                      : create_revocation_item(target_uid, &item);
            } else if (export_workflow) {
                request_construction_step = "Export target operation";
                bool export_identifier_present = !export_request_field ||
                    strcmp(export_request_field, "Unique Identifier") != 0 ||
                    export_request_field_present;
                bool has_export_key_format = export_request_field_present &&
                    export_request_field && strcmp(export_request_field, "Key Format Type") == 0;
                bool has_export_key_wrap_type = export_request_field_present &&
                    export_request_field && strcmp(export_request_field, "Key Wrap Type") == 0;
                bool has_export_key_compression_type = export_request_field_present &&
                    export_request_field && strcmp(export_request_field, "Key Compression Type") == 0;
                bool has_export_wrapping_specification = export_request_field_present &&
                    export_request_field && strcmp(export_request_field, "Key Wrapping Specification") == 0;
                kmipkit_ttlv_structure_t *export_wrapping_specification = NULL;
                if (has_export_wrapping_specification &&
                    !create_export_key_wrapping_specification(client, &export_wrapping_specification)) {
                    status = KMIPKIT_ERROR_INVALID_INPUT;
                }
                if (status == 0) {
                    status = kmipkit_client_batch_item_export(
                        export_identifier_present ? target_uid : NULL,
                        has_export_key_format ? 1U : 0U,
                        has_export_key_format ? KMIPKIT_ENUMERATION_KEY_FORMAT_TYPE_RAW : 0U,
                        has_export_key_wrap_type ? 1U : 0U,
                        has_export_key_wrap_type ? KMIPKIT_ENUMERATION_KEY_WRAP_TYPE_NOT_WRAPPED : 0U,
                        has_export_key_compression_type ? 1U : 0U,
                        has_export_key_compression_type ?
                            KMIPKIT_ENUMERATION_KEY_COMPRESSION_TYPE_EC_PUBLIC_KEY_TYPE_UNCOMPRESSED : 0U,
                        export_wrapping_specification, &item);
                }
                if (export_wrapping_specification) {
                    kmipkit_ttlv_structure_release(export_wrapping_specification);
                }
            } else if (destroy_workflow) {
                status = kmipkit_client_batch_item_destroy(target_uid, &item);
            } else if (get_constraints_workflow) {
                status = kmipkit_client_batch_item_get_constraints(&item);
            } else if (get_usage_allocation_workflow) {
                if (get_usage_allocation_uid_variant) {
                    request_construction_step =
                        "Get Usage Allocation optional Unique Identifier variant";
                    status = create_get_usage_allocation_variant_item(
                        usage_allocation_identifier_explicit, &item);
                } else if (fluent_route) {
                    kmipkit_fluent_get_usage_allocation_params_t params = {
                        .has_unique_identifier = 1, .unique_identifier = *target_uid,
                        .usage_limits_count = 1
                    };
                    status = kmipkit_fluent_item_get_usage_allocation(&params, &item);
                } else {
                    status = kmipkit_client_batch_item_get_usage_allocation(
                        target_uid, 1, &item);
                }
            } else if (get_workflow) {
                status = kmipkit_client_batch_item_get(target_uid, 0, 0, 0, 0, 0, 0, NULL, &item);
            } else if (get_attributes_workflow) {
                const kmipkit_unique_identifier_v1_t *get_attr_uid =
                    sequential_object_lifecycle ? target_uid : NULL;
                if (certificate_attributes_workflow) {
                    kmipkit_attribute_reference_v1_t references[2] = {
                        {
                            .struct_size = (uint32_t)sizeof(kmipkit_attribute_reference_v1_t),
                            .abi_version = 1,
                            .kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG,
                            .tag_value = UINT32_C(0x4200b6)
                        },
                        {
                            .struct_size = (uint32_t)sizeof(kmipkit_attribute_reference_v1_t),
                            .abi_version = 1,
                            .kind = KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG,
                            .tag_value = UINT32_C(0x4200b7)
                        }
                    };
                    if (fluent_route) {
                        kmipkit_fluent_get_attributes_params_t params =
                            KMIPKIT_FLUENT_GET_ATTRIBUTES_PARAMS_INIT;
                        params.has_unique_identifier = get_attr_uid != NULL;
                        if (get_attr_uid) params.unique_identifier = *get_attr_uid;
                        params.attribute_references = references;
                        params.attribute_reference_count = 2;
                        status = kmipkit_fluent_item_get_attributes(&params, &item);
                    } else {
                        status = build_get_attributes_item(get_attr_uid, references, 2, &item);
                    }
                } else if ((read_back_attribute_workflow && !attribute_reference_by_all) ||
                    cryptographic_algorithm_attribute_workflow ||
                    cryptographic_length_attribute_workflow ||
                    extra_catalog_attribute_workflow) {
                    bool by_name = attribute_reference_by_name ||
                        (extra_catalog_attribute_workflow && catalog_attribute_tag == UINT32_MAX);
                    kmipkit_attribute_reference_v1_t attribute_reference = {
                        .struct_size = (uint32_t)sizeof(kmipkit_attribute_reference_v1_t),
                        .abi_version = 1,
                        .kind = by_name ? KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME :
                            KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG,
                        .tag_value = read_back_attribute_workflow ? read_back_attribute_tag :
                            extra_catalog_attribute_workflow ?
                                (catalog_attribute_tag == UINT32_MAX ? 0U : catalog_attribute_tag) :
                            cryptographic_algorithm_attribute_workflow ? UINT32_C(0x420028) :
                            UINT32_C(0x42002A)
                    };
                    if (by_name) {
                        const char *vendor_id = attribute_reference_by_name
                            ? test_case->attribute_vendor_identification
                            : "KMIPKit.Interop";
                        const char *attr_name = attribute_reference_by_name
                            ? test_case->attribute_reference_name
                            : "probe";
                        attribute_reference.vendor_identification_data = (const uint8_t *)vendor_id;
                        attribute_reference.vendor_identification_length = (uint64_t)strlen(vendor_id);
                        attribute_reference.attribute_name_data = (const uint8_t *)attr_name;
                        attribute_reference.attribute_name_length = (uint64_t)strlen(attr_name);
                    }
                    if (fluent_route) {
                        kmipkit_fluent_get_attributes_params_t params =
                            KMIPKIT_FLUENT_GET_ATTRIBUTES_PARAMS_INIT;
                        params.has_unique_identifier = get_attr_uid != NULL;
                        if (get_attr_uid) params.unique_identifier = *get_attr_uid;
                        params.attribute_references = &attribute_reference;
                        params.attribute_reference_count = 1;
                        status = kmipkit_fluent_item_get_attributes(&params, &item);
                    } else {
                        status = build_get_attributes_item(
                            get_attr_uid, &attribute_reference, 1, &item);
                    }
                } else {
                    if (fluent_route) {
                        kmipkit_fluent_get_attributes_params_t params =
                            KMIPKIT_FLUENT_GET_ATTRIBUTES_PARAMS_INIT;
                        params.has_unique_identifier = get_attr_uid != NULL;
                        if (get_attr_uid) params.unique_identifier = *get_attr_uid;
                        status = kmipkit_fluent_item_get_attributes(&params, &item);
                    } else {
                        status = build_get_attributes_item(get_attr_uid, NULL, 0, &item);
                    }
                }
            } else if (add_attribute_workflow) {
                status = build_comment_attribute_mutation_item(
                    client, target_uid, ATTRIBUTE_MUTATION_ADD, false, false, &item);
            } else {
                const kmipkit_unique_identifier_v1_t *identifier =
                    normative_get_attribute_list_payload_workflow ?
                        (get_attribute_list_identifier_text &&
                         get_attribute_list_identifier_text[0] ?
                         &get_attribute_list_identifier : NULL) :
                        (sequential_object_lifecycle ? target_uid : NULL);
                status = build_get_attribute_list_item(identifier, &item);
            }
            if (status == 0 && !batch_order_placeholder_workflow &&
                !batch_forward_placeholder_workflow && !request_item_is_valid(
                    item, request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        }
        if (status == 0 && explicit_batch_placeholder_workflow && revoke_cleanup_workflow) {
            request_construction_step = "Revoke cleanup using ID Placeholder";
            status = create_revocation_item(&placeholder, &revoke_item);
            if (status == 0 && !request_item_is_valid(
                    revoke_item, request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        }
        if (status == 0 && explicit_batch_placeholder_workflow && !batch_placeholder_chain_workflow &&
            !batch_order_placeholder_workflow && !batch_forward_placeholder_workflow) {
            request_construction_step = "Destroy using ID Placeholder";
            status = kmipkit_client_batch_item_destroy(&placeholder, &cleanup_item);
            if (status == 0 && !request_item_is_valid(
                    cleanup_item, request_validation_diagnostic, sizeof(request_validation_diagnostic))) {
                status = KMIPKIT_ERROR_INVALID_INPUT;
            }
        }
        if (status == 0) {
            request_construction_step = "Unique Batch Item IDs";
            if (create_workflow) {
                status = set_batch_item_id(&item,
                    register_object_workflow ? "interop-register" : "interop-create");
            } else {
                if (!sequential_object_lifecycle) {
                    status = set_batch_item_id(&setup_item,
                        register_certificate_workflow ? "interop-register" :
                        batch_forward_placeholder_workflow ? "forward-create" :
                        batch_order_placeholder_workflow ? "ordered-create" :
                        batch_placeholder_chain_workflow ? "placeholder-create" : "interop-create");
                }
                if (status == 0 && !sequential_object_lifecycle &&
                                    (active_destroy_negative_workflow ||
                                     batch_placeholder_chain_workflow ||
                                     batch_order_placeholder_workflow ||
                                     batch_forward_placeholder_workflow ||
                                     batch_create_activate_get_attribute_list_revoke_destroy_workflow)) {
                    status = set_batch_item_id(&activate_item,
                        active_destroy_negative_workflow ? "interop-activate-before-destroy" :
                        batch_forward_placeholder_workflow ? "forward-activate" :
                        batch_order_placeholder_workflow ? "ordered-activate" :
                        batch_placeholder_chain_workflow ? "placeholder-activate" : "interop-activate");
                }
                if (status == 0 && !batch_order_placeholder_workflow &&
                    !batch_forward_placeholder_workflow) status = set_batch_item_id(
                    &item, batch_placeholder_chain_workflow ? "placeholder-get" :
                           active_destroy_negative_workflow ? "interop-destroy-active-target" :
                           check_workflow ? "interop-check" :
                           activate_workflow ? "interop-activate" :
                           revoke_workflow ? "interop-revoke" :
                           export_workflow ? "interop-export" :
                           destroy_workflow ? "interop-destroy-target" :
                           get_constraints_workflow ? "interop-get-constraints" :
                           get_usage_allocation_uid_variant
                               ? (usage_allocation_identifier_explicit
                                   ? "usage-allocation-explicit" : "usage-allocation-omitted") :
                           get_usage_allocation_workflow ? "interop-get-usage-allocation" :
                           get_workflow ? "interop-get" : "interop-attributes");
                if (status == 0 && explicit_batch_placeholder_workflow && revoke_cleanup_workflow) {
                    status = set_batch_item_id(&revoke_item,
                        (destroy_workflow || active_destroy_negative_workflow) ?
                            "interop-revoke-cleanup" : "interop-revoke");
                }
            }
                if (status == 0 && explicit_batch_placeholder_workflow &&
                    !batch_placeholder_chain_workflow &&
                    !batch_order_placeholder_workflow && !batch_forward_placeholder_workflow)
                    status = set_batch_item_id(&cleanup_item,
                (destroy_workflow || active_destroy_negative_workflow) ?
                    "interop-destroy-cleanup" : "interop-destroy");
        }
    } else {
        return outcome_not_run("no installed typed C request route is mapped for this case");
    }
    if (request_data) {
        kmipkit_ttlv_value_release(request_data);
        request_data = NULL;
    }
    if (status != 0) {
        kmip_execution_outcome_t outcome = outcome_not_run("KMIPKit rejected typed request construction");
        int32_t last_status = 0;
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&last_status, &category, &cause, &delivery);
        outcome.executed = true;
        outcome.library_failed = true;
        if (request_validation_diagnostic[0] != '\0') {
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit request validation failed at %.64s: %.128s",
                     request_construction_step, request_validation_diagnostic);
        } else {
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit request construction failed at %s (status %d, category=%u cause=%u)",
                     request_construction_step, status, category, cause);
        }
        if (request_attributes) kmipkit_ttlv_structure_release(request_attributes);
        return outcome;
    }

    if (single_item_response_workflow) {
        static const uint8_t fixture_identifier[] = "fixture-key-1";
        created_identifier.kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING;
        created_identifier.text_data = fixture_identifier;
        created_identifier.text_length = sizeof(fixture_identifier) - 1;
    }
    status = kmipkit_client_batch_create(&batch);
    if (status == 0 && interop_workflow) {
        status = kmipkit_client_batch_set_order_option(batch, 1);
        if (status == 0) status = kmipkit_client_batch_add_item(batch, &item);
        if (status == 0) status = kmipkit_client_batch_add_item(batch, &second_item);
        if (status == 0) status = kmipkit_client_batch_add_item(batch, &third_item);
    } else if (status == 0 && single_item_batch_options_workflow) {
        status = kmipkit_client_batch_add_item(batch, &item);
    } else if (status == 0 && batch_two_read_items_workflow) {
        if (undo_batch_workflow) status = kmipkit_client_batch_set_order_option(batch, 1);
        if (strcmp(test_case->case_id, "test-batch-order-false-correlates-response-items") == 0) {
            status = kmipkit_client_batch_set_order_option(batch, 0);
        }
        if (status == 0 && strcmp(test_case->case_id,
                                   "test-batch-continue-after-failure") == 0) {
            status = kmipkit_client_batch_add_error_continuation_value(
                batch, KMIPKIT_ENUMERATION_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE);
        }
        if (status == 0 && stop_on_first_failure_workflow) {
            status = kmipkit_client_batch_add_error_continuation_value(
                batch, KMIPKIT_ENUMERATION_BATCH_ERROR_CONTINUATION_OPTION_STOP);
        }
        if (status == 0 && undo_batch_workflow) {
            status = kmipkit_client_batch_add_error_continuation_value(
                batch, KMIPKIT_ENUMERATION_BATCH_ERROR_CONTINUATION_OPTION_UNDO);
        }
        if (status == 0) status = kmipkit_client_batch_add_item(batch, &item);
        if (status == 0) status = kmipkit_client_batch_add_item(batch, &second_item);
        if (status == 0 && get_usage_allocation_identifier_variants_workflow) {
            status = kmipkit_client_batch_add_item(batch, &third_item);
        }
    } else if (status == 0 && (create_workflow || sequential_object_lifecycle)) {
        if (status == 0) status = kmipkit_client_batch_add_item(batch, &item);
    } else if (status == 0 && batch_forward_placeholder_workflow) {
        status = kmipkit_client_batch_add_item(batch, &activate_item);
        if (status == 0) status = kmipkit_client_batch_add_item(batch, &setup_item);
    } else if (status == 0 && object_lifecycle_workflow) {
        if (!batch_order_placeholder_option_omitted) {
            status = kmipkit_client_batch_set_order_option(batch, 1);
        }
        if (status == 0) status = kmipkit_client_batch_add_error_continuation_value(
            batch, KMIPKIT_ENUMERATION_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE);
        if (status == 0) status = kmipkit_client_batch_add_item(batch, &setup_item);
        if (status == 0 && (active_destroy_negative_workflow ||
                            batch_placeholder_chain_workflow ||
                            batch_order_placeholder_workflow ||
                            batch_create_activate_get_attribute_list_revoke_destroy_workflow)) {
            status = kmipkit_client_batch_add_item(batch, &activate_item);
        }
        if (status == 0 && !batch_order_placeholder_workflow) {
            status = kmipkit_client_batch_add_item(batch, &item);
        }
        if (status == 0 && revoke_cleanup_workflow) {
            status = kmipkit_client_batch_add_item(batch, &revoke_item);
        }
        if (status == 0 && !batch_placeholder_chain_workflow &&
            !batch_order_placeholder_workflow) {
            status = kmipkit_client_batch_add_item(batch, &cleanup_item);
        }
    } else if (status == 0) {
        status = kmipkit_client_batch_add_item(batch, &item);
    }
    if (status == 0 && client->username_env[0] != '\0') {
        kmipkit_authentication_t *authentication = NULL;
        if (!create_authentication(client, &authentication)) {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not construct configured Username/Password authentication");
            goto cleanup;
        }
        status = kmipkit_client_batch_set_authentication(batch, authentication);
        if (status != 0) {
            kmipkit_authentication_release(authentication);
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit rejected configured authentication (status %d)", status);
            goto cleanup;
        }
    }
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not assemble the typed request batch (status %d)", status);
        goto cleanup;
    }
    status = kmipkit_client_execute(client->client, &batch, client->limits, &response);
    if (status != 0) {
        int32_t last_status = 0;
        uint32_t category = 0;
        uint32_t cause = 0;
        uint32_t delivery = 0;
        (void)kmipkit_last_error_get(&last_status, &category, &cause, &delivery);
        if (unsupported_version_boundary_workflow && delivery == 1) {
            outcome.success = true;
            outcome.library_validated = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit rejected the operation before sending under KMIP 2.0");
            goto cleanup;
        }
        if (placeholder_without_producer_workflow && category == 1 && cause == 1 &&
            delivery == 1) {
            outcome.success = true;
            outcome.library_validated = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit rejected the unbound ID Placeholder before transport");
            goto cleanup;
        }
        if (batch_forward_placeholder_workflow && category == 1 && cause == 1 &&
            delivery == 1) {
            outcome.success = true;
            outcome.library_validated = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit rejected the forward ID Placeholder before transport");
            goto cleanup;
        }
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit exchange failed with status %d (category=%u cause=%u delivery=%u)",
                 status, category, cause, delivery);
        outcome.success = false;
        goto cleanup;
    }

    uint64_t response_count = 0;
    status = kmipkit_client_batch_response_item_count(response, &response_count);
    uint64_t expected_response_count = interop_workflow ? 3 :
        stop_on_first_failure_workflow ? 1 :
        get_usage_allocation_identifier_variants_workflow ? 3 :
        batch_two_read_items_workflow ? 2 :
        (create_workflow || sequential_object_lifecycle) ? 1 :
        batch_order_placeholder_workflow ? 2 :
        batch_placeholder_chain_workflow ? 3 :
        (active_destroy_negative_workflow ||
         batch_create_activate_get_attribute_list_revoke_destroy_workflow) ? 5 :
        revoke_cleanup_workflow ? 4 : object_lifecycle_workflow ? 3 : 1;
    if (status != 0 || response_count != expected_response_count) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit returned an unexpected response item count (status=%d count=%llu expected=%llu)",
                 status, (unsigned long long)response_count,
                 (unsigned long long)expected_response_count);
        goto cleanup;
    }
    if (interop_workflow) {
        for (uint64_t index = 0; status == 0 && index < 3; ++index) {
            kmipkit_client_batch_item_response_t **response_slot =
                index == 0 ? &response_item : index == 1 ? &second_response_item :
                    &third_response_item;
            kmipkit_client_batch_item_metadata_v2_t interop_metadata = {
                .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
                .abi_version = 2
            };
            status = kmipkit_client_batch_response_item_at(response, index, response_slot);
            if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
                *response_slot, &interop_metadata);
            bool complete_response = status == 0 &&
                interop_metadata.operation == KMIPKIT_ENUMERATION_OPERATION_INTEROP &&
                interop_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
                response_ttlv_matches_field_count(
                    *response_slot, kmipkit_client_batch_item_response_interop_ttlv, 4, &status);
            if (!complete_response) {
                outcome.success = false;
                outcome.library_failed = status != 0;
                snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                         "KMIPKit did not preserve the ordered Interop success response (item %llu, status %d)",
                         (unsigned long long)index, status);
                goto cleanup;
            }
        }
        if (status != 0) {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not inspect the complete Interop response batch (status %d)", status);
            goto cleanup;
        }
    }
    if (batch_two_read_items_workflow) {
        bool get_matched = false;
        bool attribute_list_matched = false;
        bool usage_placeholder_matched = false;
        bool undo_create_matched = false;
        uint64_t expected_read_response_count = stop_on_first_failure_workflow ? 1 :
            get_usage_allocation_identifier_variants_workflow ? 3 : 2;
        static const uint8_t allocation_identifier[] = "fixture-key-1";
        const kmipkit_unique_identifier_v1_t expected_allocation_identifier = {
            .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
            .abi_version = 1,
            .kind = KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING,
            .text_data = allocation_identifier,
            .text_length = sizeof(allocation_identifier) - 1
        };
        for (uint64_t index = 0; status == 0 && index < expected_read_response_count; ++index) {
            kmipkit_client_batch_item_response_t **response_slot =
                index == 0 ? &response_item : index == 1 ? &second_response_item :
                    &third_response_item;
            kmipkit_client_batch_item_metadata_v2_t metadata = {
                .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
                .abi_version = 2
            };
            uint8_t id_present = 0;
            kmipkit_byte_span_v1_t id = {0};
            status = kmipkit_client_batch_response_item_at(response, index, response_slot);
            if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
                *response_slot, &metadata);
            if (status == 0) status = kmipkit_client_batch_item_response_unique_batch_item_id(
                *response_slot, &id_present, &id);
            if (status == 0 && metadata.result_status ==
                    KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
                !successful_batch_response_common_fields_match(
                    *response_slot, metadata.result_status, &status)) {
                if (status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
            }
            if (status == 0 && !get_usage_allocation_identifier_variants_workflow &&
                metadata.operation == KMIPKIT_ENUMERATION_OPERATION_GET) {
                bool response_valid = false;
                if (metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
                    (continue_after_failure_workflow || stop_on_first_failure_workflow ||
                     undo_batch_workflow)) {
                    response_valid = failed_get_response_accessors_match(*response_slot, &status);
                } else if (metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
                    response_valid = get_response_matches_created_key(
                        *response_slot, &expected_allocation_identifier, &status);
                }
                if (!response_valid && status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
            }
            if (status == 0 && !get_usage_allocation_identifier_variants_workflow &&
                metadata.operation == KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTE_LIST &&
                metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
                bool response_valid = get_attribute_list_response_matches_key(
                    *response_slot, &expected_allocation_identifier, &status);
                if (!response_valid && status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
            }
            if (status != 0 || !id_present || !id.data) break;
            if (undo_batch_workflow) {
                if (index == 0 && metadata.operation == KMIPKIT_ENUMERATION_OPERATION_CREATE &&
                    metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_UNDONE &&
                    !metadata.has_result_reason &&
                    id.length == sizeof("undo-create") - 1 &&
                    memcmp(id.data, "undo-create", sizeof("undo-create") - 1) == 0) {
                    undo_create_matched = undone_create_response_is_empty(*response_slot, &status);
                    if (!undo_create_matched && status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
                } else if (index == 1 && id.length == sizeof("undo-get") - 1 &&
                           memcmp(id.data, "undo-get", sizeof("undo-get") - 1) == 0 &&
                           metadata.operation == KMIPKIT_ENUMERATION_OPERATION_GET &&
                           metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
                           metadata.has_result_reason &&
                           metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OBJECT_NOT_FOUND) {
                    get_matched = true;
                } else {
                    status = KMIPKIT_ERROR_INVALID_INPUT;
                }
            } else if (get_usage_allocation_identifier_variants_workflow) {
                const char *expected_item_id = index == 0 ? "usage-locate" :
                    index == 1 ? "usage-explicit" : "usage-placeholder";
                size_t expected_item_id_length = strlen(expected_item_id);
                bool response_item_id_valid = id.length == expected_item_id_length &&
                    memcmp(id.data, expected_item_id, expected_item_id_length) == 0 &&
                    metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
                if (index == 0) {
                    get_matched = response_item_id_valid &&
                        metadata.operation == KMIPKIT_ENUMERATION_OPERATION_LOCATE &&
                        locate_response_matches_single_identifier(
                            *response_slot, &expected_allocation_identifier, &status);
                    if (status == 0 && !get_matched) status = KMIPKIT_ERROR_INVALID_INPUT;
                } else {
                    bool allocation_response_valid = response_item_id_valid &&
                        metadata.operation == KMIPKIT_ENUMERATION_OPERATION_GET_USAGE_ALLOCATION &&
                        get_usage_allocation_response_matches_identifier(
                            *response_slot, &expected_allocation_identifier, &status);
                    if (allocation_response_valid) {
                        allocation_response_valid =
                            get_usage_allocation_response_ttlv_matches_identifier(
                                *response_slot, &expected_allocation_identifier, &status);
                    }
                    if (allocation_response_valid && index == 1) {
                        attribute_list_matched = true;
                    } else if (allocation_response_valid && index == 2) {
                        usage_placeholder_matched = true;
                    } else {
                        status = KMIPKIT_ERROR_INVALID_INPUT;
                    }
                }
                if (status != 0) {
                    break;
                }
                continue;
            } else {
                bool expected_get_status = (continue_after_failure_workflow ||
                    stop_on_first_failure_workflow) &&
                    metadata.operation == KMIPKIT_ENUMERATION_OPERATION_GET &&
                    metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
                    metadata.has_result_reason != 0 &&
                    metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OBJECT_NOT_FOUND;
                if (id.length == sizeof("item-a") - 1 &&
                    memcmp(id.data, "item-a", sizeof("item-a") - 1) == 0 &&
                    metadata.operation == KMIPKIT_ENUMERATION_OPERATION_GET &&
                    (expected_get_status || (!continue_after_failure_workflow &&
                     metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS))) {
                    get_matched = true;
                } else if (id.length == sizeof("item-b") - 1 &&
                           memcmp(id.data, "item-b", sizeof("item-b") - 1) == 0 &&
                           metadata.operation == KMIPKIT_ENUMERATION_OPERATION_GET_ATTRIBUTE_LIST &&
                           metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
                    attribute_list_matched = true;
                } else {
                    status = KMIPKIT_ERROR_INVALID_INPUT;
                }
            }
        }
        if (status != 0 || !get_matched ||
            (undo_batch_workflow ? !undo_create_matched :
             (!stop_on_first_failure_workflow && !attribute_list_matched)) ||
            (get_usage_allocation_identifier_variants_workflow && !usage_placeholder_matched)) {
            outcome.library_failed = status != 0;
            if (undo_batch_workflow) {
                snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                         "KMIPKit did not confirm Undo rollback responses (create=%u get=%u status=%d)",
                         (unsigned int)undo_create_matched, (unsigned int)get_matched, status);
            } else {
                snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     get_usage_allocation_identifier_variants_workflow ?
                         "KMIPKit did not resolve the omitted allocation identifier after Locate" :
                     stop_on_first_failure_workflow ?
                         "KMIPKit did not accept the partial Stop batch response" :
                     continue_after_failure_workflow ?
                         "KMIPKit did not correlate both Continue batch responses by Unique Batch Item ID" :
                         "KMIPKit did not correlate both read responses by Unique Batch Item ID");
            }
            goto cleanup;
        }
        outcome.success = true;
        outcome.library_validated = true;
        goto cleanup;
    }
    if (batch_order_placeholder_workflow) {
        kmipkit_client_batch_item_metadata_v2_t create_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        kmipkit_client_batch_item_metadata_v2_t activate_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        status = kmipkit_client_batch_response_item_at(response, 0, &setup_response_item);
        if (status == 0) status = kmipkit_client_batch_response_item_at(
            response, 1, &activate_response_item);
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            setup_response_item, &create_metadata);
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            activate_response_item, &activate_metadata);
        uint32_t response_object_type = 0;
        if (status == 0 && create_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
            status = kmipkit_client_batch_item_response_create(
                setup_response_item, &created_identifier_present,
                &response_object_type, &created_identifier);
        }
        bool create_response_valid = status == 0 && created_identifier_present &&
            response_object_type == KMIPKIT_ENUMERATION_OBJECT_TYPE_SYMMETRIC_KEY &&
            created_identifier.kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING &&
            created_identifier.text_length != 0 && created_identifier.text_data &&
            create_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
            activate_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
        bool activate_response_valid = create_response_valid &&
            activate_response_matches_created_key(activate_response_item, &created_identifier, &status);
        if (!activate_response_valid) {
            outcome.library_failed = status != 0;
            outcome.library_validated = status == 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not resolve ordered Create/Activate responses to one object");
            goto cleanup;
        }
        if (!cleanup_placeholder_chain_object(client, &created_identifier, true, &status)) {
            outcome.library_failed = status != 0;
            outcome.library_validated = status == 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not complete Revoke/Destroy fixture cleanup");
            goto cleanup;
        }
        outcome.success = true;
        outcome.library_validated = true;
        goto cleanup;
    }
    if (batch_placeholder_chain_workflow) {
        kmipkit_client_batch_item_metadata_v2_t create_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        kmipkit_client_batch_item_metadata_v2_t activate_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        kmipkit_client_batch_item_metadata_v2_t get_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        status = kmipkit_client_batch_response_item_at(response, 0, &setup_response_item);
        if (status == 0) status = kmipkit_client_batch_response_item_at(
            response, 1, &activate_response_item);
        if (status == 0) status = kmipkit_client_batch_response_item_at(response, 2, &response_item);
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            setup_response_item, &create_metadata);
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            activate_response_item, &activate_metadata);
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            response_item, &get_metadata);
        uint32_t response_object_type = 0;
        if (status == 0 && create_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
            status = kmipkit_client_batch_item_response_create(
                setup_response_item, &created_identifier_present,
                &response_object_type, &created_identifier);
        }
        bool create_response_valid = status == 0 && created_identifier_present &&
            response_object_type == requested_object_type &&
            created_identifier.kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING &&
            created_identifier.text_length != 0 && created_identifier.text_data &&
            create_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
            activate_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
            get_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
        bool activate_response_valid = create_response_valid &&
            activate_response_matches_created_key(activate_response_item, &created_identifier, &status);
        bool get_response_valid = activate_response_valid &&
            get_response_matches_created_key(response_item, &created_identifier, &status);
        bool chain_resolved = create_response_valid && activate_response_valid && get_response_valid;
        if (!chain_resolved) {
            outcome.library_failed = status != 0;
            outcome.library_validated = status == 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not resolve the Activate/Get placeholder chain to one object");
            goto cleanup;
        }
        // The normative batch ends at Get; clean up in a second request with the returned ID.
        if (!cleanup_placeholder_chain_object(client, &created_identifier, true, &status)) {
            outcome.library_failed = status != 0;
            outcome.library_validated = status == 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not complete Revoke/Destroy fixture cleanup");
            goto cleanup;
        }
        outcome.success = true;
        outcome.library_validated = true;
        goto cleanup;
    }
    if (create_workflow) {
        kmipkit_client_batch_item_metadata_v2_t setup_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        status = kmipkit_client_batch_response_item_at(response, 0, &response_item);
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            response_item, &setup_metadata);
        if (status != 0) {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not read Create/Register result metadata (status %d)", status);
            goto cleanup;
        }
        if (setup_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
            record_kmip_result(&outcome, &setup_metadata);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "server rejected Create/Register (status=%u reason=%u)",
                     setup_metadata.result_status, setup_metadata.result_reason);
            goto cleanup;
        }
        uint32_t response_object_type = 0;
        kmipkit_unique_identifier_v1_t raw_id = {
            .struct_size = (uint32_t)sizeof(raw_id), .abi_version = 1
        };
        status = (register_certificate_workflow || register_certificate_request_workflow ||
                  register_opaque_object_workflow || register_pgp_key_workflow ||
                  register_secret_data_workflow) ?
            kmipkit_client_batch_item_response_register(
                response_item, &created_identifier_present, &raw_id) :
            kmipkit_client_batch_item_response_create(
                response_item, &created_identifier_present, &response_object_type, &raw_id);
        if (status != 0 || !created_identifier_present ||
            (!(register_certificate_workflow || register_certificate_request_workflow ||
               register_opaque_object_workflow || register_pgp_key_workflow ||
               register_secret_data_workflow) &&
             response_object_type != requested_object_type) ||
            !copy_text_unique_identifier(&raw_id, &created_identifier, &seq_created_backing)) {
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not expose the typed Create/Register response for the isolated fixture");
            goto cleanup;
        }
        if ((register_certificate_workflow || register_certificate_request_workflow ||
             register_opaque_object_workflow || register_pgp_key_workflow ||
             register_secret_data_workflow) &&
            !response_ttlv_matches_identifier(
                response_item, kmipkit_client_batch_item_response_register_ttlv,
                &created_identifier, &status)) {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Register response TTLV disagreed with its typed Unique Identifier");
            goto cleanup;
        }
    } else if (object_lifecycle_workflow && !sequential_object_lifecycle) {
        kmipkit_client_batch_item_metadata_v2_t setup_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        kmipkit_client_batch_item_metadata_v2_t cleanup_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        kmipkit_client_batch_item_metadata_v2_t revoke_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        kmipkit_client_batch_item_metadata_v2_t activate_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        kmipkit_client_batch_item_metadata_v2_t target_metadata = {
            .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
            .abi_version = 2
        };
        status = kmipkit_client_batch_response_item_at(response, 0, &setup_response_item);
        if (status == 0 && (active_destroy_negative_workflow ||
                            batch_create_activate_get_attribute_list_revoke_destroy_workflow)) {
            status = kmipkit_client_batch_response_item_at(response, 1, &activate_response_item);
            if (status == 0) status = kmipkit_client_batch_response_item_at(response, 2, &response_item);
        }
        if (status == 0 && destroy_workflow) {
            status = kmipkit_client_batch_response_item_at(response, 1, &response_item);
            if (status == 0) status = kmipkit_client_batch_response_item_at(
                response, 2, &revoke_response_item);
            if (status == 0) status = kmipkit_client_batch_response_item_at(
                response, 3, &cleanup_response_item);
        } else if (status == 0 && (active_destroy_negative_workflow ||
                                   batch_create_activate_get_attribute_list_revoke_destroy_workflow)) {
            status = kmipkit_client_batch_response_item_at(response, 3, &revoke_response_item);
            if (status == 0) status = kmipkit_client_batch_response_item_at(
                response, 4, &cleanup_response_item);
        } else if (status == 0 && revoke_cleanup_workflow) {
            status = kmipkit_client_batch_response_item_at(response, 2, &revoke_response_item);
            if (status == 0) status = kmipkit_client_batch_response_item_at(
                response, 3, &cleanup_response_item);
        }
        if (status == 0 && object_lifecycle_workflow && !create_workflow &&
            !revoke_cleanup_workflow) {
            status = kmipkit_client_batch_response_item_at(response, 2, &cleanup_response_item);
        } else if (status == 0 && create_workflow) {
            status = kmipkit_client_batch_response_item_at(response, 1, &cleanup_response_item);
        }
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            setup_response_item, &setup_metadata);
        if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
            cleanup_response_item, &cleanup_metadata);
        if (status == 0 && revoke_cleanup_workflow) {
            status = kmipkit_client_batch_item_response_metadata_v2(
                revoke_response_item, &revoke_metadata);
        }
        if (status == 0 && (active_destroy_negative_workflow ||
                            batch_create_activate_get_attribute_list_revoke_destroy_workflow)) {
            status = kmipkit_client_batch_item_response_metadata_v2(
                activate_response_item, &activate_metadata);
        }
        if (status == 0 && destroy_workflow) {
            status = kmipkit_client_batch_item_response_metadata_v2(response_item, &target_metadata);
        } else if (status == 0 && (active_destroy_negative_workflow ||
                                   batch_create_activate_get_attribute_list_revoke_destroy_workflow)) {
            status = kmipkit_client_batch_item_response_metadata_v2(response_item, &target_metadata);
        }
        if (status != 0) {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not read setup or cleanup result metadata (status %d)", status);
            goto cleanup;
        }
        bool target_destroy_succeeded = (destroy_workflow || active_destroy_negative_workflow) &&
            target_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
        bool revoke_cleanup_acceptable = !revoke_cleanup_workflow ||
            revoke_metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
            (target_destroy_succeeded && revoke_metadata.has_result_reason != 0 &&
             revoke_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OBJECT_NOT_FOUND);
        bool destroy_cleanup_acceptable = cleanup_metadata.result_status ==
                KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
            (target_destroy_succeeded && cleanup_metadata.has_result_reason != 0 &&
             cleanup_metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OBJECT_NOT_FOUND);
        if (setup_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
            !revoke_cleanup_acceptable || !destroy_cleanup_acceptable) {
            const kmipkit_client_batch_item_metadata_v2_t *failure =
                setup_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS
                    ? &setup_metadata :
                !revoke_cleanup_acceptable
                    ? &revoke_metadata : &cleanup_metadata;
            outcome.library_validated = true;
            outcome.has_result_status_code = true;
            outcome.result_status_code = failure->result_status;
            outcome.has_result_reason_code = failure->has_result_reason != 0;
            outcome.result_reason_code = failure->result_reason;
            outcome.server_unsupported = failure->has_result_reason != 0 &&
                (failure->result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OPERATION_NOT_SUPPORTED ||
                 failure->result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_FEATURE_NOT_SUPPORTED);
            outcome.policy_restricted = failure->has_result_reason != 0 &&
                (failure->result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_NOT_AUTHORISED ||
                 failure->result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_PERMISSION_DENIED);
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "server rejected an isolated object lifecycle batch (status=%u reason=%u)",
                     failure->result_status, failure->result_reason);
            goto cleanup;
        }
        uint32_t response_object_type = 0;
        status = (register_certificate_workflow || register_certificate_request_workflow ||
                  register_opaque_object_workflow || register_pgp_key_workflow ||
                  register_secret_data_workflow) ?
            kmipkit_client_batch_item_response_register(
                setup_response_item, &created_identifier_present, &created_identifier) :
            kmipkit_client_batch_item_response_create(
                setup_response_item, &created_identifier_present,
                &response_object_type, &created_identifier);
        if (status != 0 || !created_identifier_present ||
            (!(register_certificate_workflow || register_certificate_request_workflow ||
               register_opaque_object_workflow || register_pgp_key_workflow ||
               register_secret_data_workflow) &&
             response_object_type != requested_object_type) ||
            created_identifier.kind != KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING ||
            created_identifier.text_length == 0 || !created_identifier.text_data) {
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not expose the typed Create/Register response for the isolated fixture");
            goto cleanup;
        }
        if ((register_certificate_workflow || register_certificate_request_workflow ||
             register_opaque_object_workflow || register_pgp_key_workflow ||
             register_secret_data_workflow) &&
            !response_ttlv_matches_identifier(
                setup_response_item, kmipkit_client_batch_item_response_register_ttlv,
                &created_identifier, &status)) {
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Register response TTLV disagreed with its typed Unique Identifier");
            goto cleanup;
        }
        if (batch_create_activate_get_attribute_list_revoke_destroy_workflow &&
            (activate_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
             !activate_response_matches_created_key(
                 activate_response_item, &created_identifier, &status) ||
             target_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
             !get_attribute_list_response_matches_key(
                 response_item, &created_identifier, &status))) {
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit batch did not confirm activation and attribute-list read-back");
            goto cleanup;
        }
        if (!destroy_workflow &&
            !destroy_response_matches_key(cleanup_response_item, &created_identifier, &status)) {
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not confirm cleanup of the isolated test object");
            goto cleanup;
        }
        if (revoke_cleanup_workflow && !destroy_workflow && !revoke_response_matches_created_key(
                revoke_response_item, &created_identifier, &status)) {
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not confirm revocation of the isolated test object");
            goto cleanup;
        }
        if (active_destroy_negative_workflow &&
            (activate_metadata.result_status != KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS ||
             !activate_response_matches_created_key(
                activate_response_item, &created_identifier, &status))) {
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not confirm activation before the negative Destroy probe");
            goto cleanup;
        }
    }
    if (!response_item) {
        status = kmipkit_client_batch_response_item_at(
            response, explicit_batch_placeholder_workflow && !create_workflow ? 1 : 0, &response_item);
    }
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not read the batch result (status %d)", status);
        goto cleanup;
    }
    kmipkit_client_batch_item_metadata_v2_t metadata = {
        .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
        .abi_version = 2
    };
    status = kmipkit_client_batch_item_response_metadata_v2(response_item, &metadata);
    if (status != 0) {
        outcome.library_failed = true;
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "KMIPKit could not read KMIP result metadata (status %d)", status);
        goto cleanup;
    }
    outcome.has_result_status_code = true;
    outcome.library_validated = true;
    outcome.result_status_code = metadata.result_status;
    outcome.has_result_reason_code = metadata.has_result_reason != 0;
    outcome.result_reason_code = metadata.result_reason;
    outcome.success = metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS;
    if (!outcome.success && outcome.has_result_reason_code) {
        outcome.server_unsupported =
            metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_OPERATION_NOT_SUPPORTED ||
            metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_FEATURE_NOT_SUPPORTED;
        outcome.policy_restricted =
            metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_NOT_AUTHORISED ||
            metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_PERMISSION_DENIED;
    }
    if (active_destroy_negative_workflow) {
        if (sequential_object_lifecycle &&
            metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS) {
            seq_object_destroyed = true;
        }
        outcome.success = metadata.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_OPERATION_FAILED &&
            metadata.has_result_reason != 0 &&
            metadata.result_reason == KMIPKIT_ENUMERATION_RESULT_REASON_WRONG_KEY_LIFECYCLE_STATE;
        if (!outcome.success) {
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "server did not reject Destroy with Wrong Key Lifecycle State");
        } else {
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "server rejected illegal Destroy and the isolated object was cleaned up");
        }
        goto cleanup;
    }
    if (!outcome.success) {
        snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                 "server result status=%u reason=%u",
                 metadata.result_status, metadata.result_reason);
        goto cleanup;
    }
    client_response_ttlv_accessor_t server_configuration_accessor =
        set_constraints_workflow ? kmipkit_client_batch_item_response_set_constraints_ttlv :
        set_defaults_workflow ? kmipkit_client_batch_item_response_set_defaults_ttlv : NULL;
    if (server_configuration_accessor) {
        bool valid = response_ttlv_matches_field_count(
            response_item, server_configuration_accessor, 4, &status);
        if (!valid) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit server configuration response TTLV did not preserve the complete success item");
            goto cleanup;
        }
    } else if (strcmp(test_case->operation, "Log") == 0) {
        bool valid = response_ttlv_matches_field_count(
            response_item, kmipkit_client_batch_item_response_log_ttlv, 3, &status);
        if (!valid) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Log response TTLV did not preserve the complete result item");
            goto cleanup;
        }
    } else if (export_workflow) {
        if (!export_response_matches_created_key(response_item, &created_identifier, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Export response did not preserve its typed payload and complete response TTLV");
            goto cleanup;
        }
    } else if (strcmp(test_case->operation, "Discover Versions") == 0) {
        kmipkit_protocol_version_v1_t versions[16] = {0};
        uint8_t present = 0;
        uint64_t version_count = 0;
        status = kmipkit_client_batch_item_response_discover_versions_supported_versions(
            response_item, &present, versions, 16, &version_count);
        if (status != 0) {
            outcome.success = false;
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not read the typed Discover Versions payload (status %d)", status);
            goto cleanup;
        }
        const bool offer_matches = version_count == 1 &&
            versions[0].major == client->protocol_major && versions[0].minor == client->protocol_minor;
        if (!present || !offer_matches) {
            outcome.success = false;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "Discover Versions did not return exactly the offered version");
        }
    } else if (delegated_login_workflow) {
        if (!delegated_login_response_matches_fixture(response_item, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Delegated Login typed or TTLV response did not preserve the fixture Ticket");
        }
    } else if (strcmp(test_case->operation, "Login") == 0) {
        uint8_t present = 0;
        uint8_t ticket_present = 0;
        uint32_t ticket_type = 0;
        kmipkit_byte_span_v1_t ticket_value = {0};
        status = kmipkit_client_batch_item_response_login(
            response_item, &present, &ticket_present, &ticket_type, &ticket_value);
        if (status != 0 || !present || !ticket_present ||
            ticket_type != KMIPKIT_ENUMERATION_TICKET_TYPE_LOGIN ||
            ticket_value.length == 0 || !ticket_value.data) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not expose a valid typed Login response");
        } else {
            /* Inspect only the TTLV structure shape; never copy or expose the Ticket bytes. */
            kmipkit_ttlv_structure_t *login_response_ttlv = NULL;
            kmipkit_ttlv_structure_view_t *login_response_view = NULL;
            uint8_t ttlv_present = 0;
            uint64_t item_count = 0;
            status = kmipkit_client_batch_item_response_login_ttlv(
                response_item, &ttlv_present, &login_response_ttlv);
            if (status == 0 && ttlv_present && login_response_ttlv)
                status = kmipkit_ttlv_structure_view(login_response_ttlv, &login_response_view);
            else if (status == 0)
                status = KMIPKIT_ERROR_INVALID_INPUT;
            if (status == 0) status = kmipkit_ttlv_structure_view_item_count(
                login_response_view, &item_count);
            if (status == 0 && item_count == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
            if (login_response_view)
                kmipkit_ttlv_structure_view_release(login_response_view);
            if (login_response_ttlv)
                kmipkit_ttlv_structure_release(login_response_ttlv);
            if (status != 0) {
                outcome.success = false;
                outcome.library_failed = true;
                snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                         "KMIPKit did not expose a nonempty Login response TTLV structure");
            }
        }
    } else if (strcmp(test_case->operation, "Ping") == 0) {
        uint8_t present = 0;
        status = kmipkit_client_batch_item_response_ping(response_item, &present);
        if (status != 0 || !present) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not expose a valid typed Ping response");
        }
    } else if (strcmp(test_case->operation, "Locate") == 0) {
        uint8_t present = 0;
        uint8_t payload_present = 0;
        uint8_t located_items_present = 0;
        int32_t located_items = 0;
        uint64_t identifier_count = 0;
        status = kmipkit_client_batch_item_response_locate(
            response_item, &present, &payload_present, &located_items_present,
            &located_items, &identifier_count);
        bool valid_response = status == 0 && present && payload_present;
        if (!valid_response) {
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit could not read the typed Locate payload (status=%d present=%u payload=%u)",
                     status, present, payload_present);
        }
        if (valid_response && located_items_present && located_items < 0) {
            valid_response = false;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "server returned a negative Located Items value");
        }
        for (uint64_t index = 0; valid_response && index < identifier_count; ++index) {
            kmipkit_unique_identifier_v1_t identifier = {
                .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
                .abi_version = 1
            };
            status = kmipkit_client_batch_item_response_locate_unique_identifier_at(
                response_item, index, &identifier);
            bool valid_identifier = identifier.kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION ||
                identifier.kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_INTEGER ||
                (identifier.kind == KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING &&
                 (identifier.text_length == 0 || identifier.text_data != NULL));
            valid_response = status == 0 && valid_identifier;
            if (!valid_response) {
                snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                         "KMIPKit could not read Locate identifier %llu (status=%d kind=%u)",
                         (unsigned long long)index, status, (unsigned int)identifier.kind);
            }
        }
        if (!valid_response) {
            outcome.success = false;
            outcome.library_failed = status != 0;
        }
    } else if (strcmp(test_case->operation, "Query") == 0) {
        uint8_t present = 0;
        uint64_t field_count = 0;
        status = kmipkit_client_batch_item_response_query_field_count(
            response_item, &present, &field_count);
        if (status != 0 || !present || field_count == 0) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit did not expose Query response fields");
            goto cleanup;
        }
        bool operation_field_found = false;
        for (uint64_t index = 0; index < field_count; ++index) {
            uint8_t field_present = 0;
            uint8_t field_kind = 0;
            uint32_t field_tag = 0;
            uint32_t enumeration = 0;
            kmipkit_ttlv_item_t *field_item = NULL;
            status = kmipkit_client_batch_item_response_query_field_at(
                response_item, index, &field_present, &field_tag, &field_kind,
                &enumeration, &field_item);
            bool field_has_item = field_item != NULL;
            bool valid_field = status == 0 && field_present && field_kind >= 1 && field_kind <= 4 &&
                ((field_kind == 1 && !field_has_item) ||
                 (field_kind != 1 && field_has_item));
            if (valid_field && field_tag == UINT32_C(0x42005C) &&
                field_kind == 1 && enumeration != 0) {
                operation_field_found = true;
            }
            if (field_item) kmipkit_ttlv_item_release(field_item);
            if (!valid_field) {
                outcome.success = false;
                outcome.library_failed = status != 0 || field_present != 0;
                snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                         "KMIPKit returned a malformed typed Query response field");
                goto cleanup;
            }
        }
        int32_t query_ttlv_status = 0;
        if (!query_response_ttlv_matches_field_count(
                response_item, field_count, &query_ttlv_status)) {
            status = query_ttlv_status;
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Query response TTLV disagreed with its typed field count");
            goto cleanup;
        }
        if (!operation_field_found) {
            outcome.success = false;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Query response omitted Operation enumeration fields");
        }
    } else if (rng_retrieve_workflow || rng_seed_workflow) {
        if (!typed_rng_response_matches(response_item, rng_retrieve_workflow, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "typed RNG response did not match the requested data length");
        }
    } else if (get_constraints_workflow) {
        if (!get_constraints_response_is_typed(response_item, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Get Constraints did not return a typed Constraints structure");
            goto cleanup;
        }
    } else if (get_usage_allocation_workflow) {
        if (!get_usage_allocation_response_matches_identifier(
                response_item, &created_identifier, &status) ||
            !get_usage_allocation_response_ttlv_matches_identifier(
                response_item, &created_identifier, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Get Usage Allocation typed or TTLV response lost the isolated object identifier");
            goto cleanup;
        }
    } else if (destroy_workflow) {
        if (!destroy_response_matches_key(response_item, &created_identifier, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Destroy did not confirm deletion of the created object");
            goto cleanup;
        }
    } else if (revoke_workflow) {
        if (!revoke_response_matches_created_key(response_item, &created_identifier, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Revoke did not return the created object's identifier");
            goto cleanup;
        }
    } else if (activate_workflow) {
        if (!activate_response_matches_created_key(response_item, &created_identifier, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Activate did not return the created object's identifier");
            goto cleanup;
        }
    } else if (check_workflow) {
        if (!check_response_matches_created_key(response_item, &created_identifier, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Check did not return the created object's identifier");
            goto cleanup;
        }
    } else if (get_workflow || single_item_response_workflow) {
        if (single_item_response_workflow) {
            static const uint8_t expected_batch_item_id[] = "interop-get";
            uint8_t id_present = 0;
            kmipkit_byte_span_v1_t id = {0};
            status = kmipkit_client_batch_item_response_unique_batch_item_id(
                response_item, &id_present, &id);
            kmipkit_client_batch_item_metadata_v2_t metadata_v2 = {
                .struct_size = (uint32_t)sizeof(kmipkit_client_batch_item_metadata_v2_t),
                .abi_version = 2
            };
            if (status == 0) status = kmipkit_client_batch_item_response_metadata_v2(
                response_item, &metadata_v2);
            bool response_fields_valid = status == 0 && id_present != 0 &&
                id.length == sizeof(expected_batch_item_id) - 1 && id.data &&
                memcmp(id.data, expected_batch_item_id, sizeof(expected_batch_item_id) - 1) == 0 &&
                metadata_v2.operation == KMIPKIT_ENUMERATION_OPERATION_GET &&
                metadata_v2.result_status == KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS &&
                metadata_v2.has_result_reason == 0 &&
                successful_batch_response_common_fields_match(
                    response_item, KMIPKIT_ENUMERATION_RESULT_STATUS_SUCCESS, &status) &&
                get_response_matches_created_key(response_item, &created_identifier, &status);
            if (!response_fields_valid && status == 0) status = KMIPKIT_ERROR_INVALID_INPUT;
        } else if (!get_response_matches_created_key(
                       response_item, &created_identifier, &status)) {
            status = status == 0 ? KMIPKIT_ERROR_INVALID_INPUT : status;
        }
        if (status != 0) {
            outcome.success = false;
            outcome.library_failed = true;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Get did not return the expected isolated key response");
            goto cleanup;
        }
    } else if (get_attributes_workflow) {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t response_identifier = {
            .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
            .abi_version = 1
        };
        status = kmipkit_client_batch_item_response_get_attributes(
            response_item, &present, &response_identifier, &response_attributes);
        bool attributes_valid = response_attributes &&
            (attribute_reference_by_all ?
                attributes_contain_field_list(response_attributes,
                                              test_case->attribute_response_fields) :
             certificate_attributes_workflow ?
                attributes_contain_typed_tag(response_attributes, UINT32_C(0x4200b6),
                                             KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE) &&
                attributes_contain_typed_tag(response_attributes, UINT32_C(0x4200b7),
                                             KMIPKIT_TTLV_ITEM_TYPE_STRUCTURE) :
             read_back_attribute_workflow ?
                attributes_contain_typed_tag(response_attributes, read_back_attribute_response_tag,
                                             read_back_attribute_type) :
             cryptographic_algorithm_attribute_workflow ?
                attributes_contain_value(response_attributes, UINT32_C(0x420028),
                    KMIPKIT_TTLV_ITEM_TYPE_ENUMERATION,
                    KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES, 0) :
             cryptographic_length_attribute_workflow ?
                attributes_contain_value(response_attributes, UINT32_C(0x42002A),
                    KMIPKIT_TTLV_ITEM_TYPE_INTEGER, 0, 128) :
             extra_catalog_attribute_workflow ? true :
                attributes_match_created_symmetric_key(response_attributes));
        bool valid_response = status == 0 && present && attributes_valid &&
            same_text_identifier(&created_identifier, &response_identifier);
        if (!valid_response) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Get Attributes did not return the requested attribute shape");
            goto cleanup;
        }
    } else if (get_attribute_list_workflow) {
        if (!get_attribute_list_response_matches_key(response_item, &created_identifier, &status)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Get Attribute List omitted the created AES-128 attributes");
            goto cleanup;
        }
    } else if (add_attribute_workflow) {
        uint8_t present = 0;
        kmipkit_unique_identifier_v1_t response_identifier = {
            .struct_size = (uint32_t)sizeof(kmipkit_unique_identifier_v1_t),
            .abi_version = 1
        };
        status = kmipkit_client_batch_item_response_add_attribute(
            response_item, &present, &response_identifier);
        if (status != 0 || !present ||
            !same_text_identifier(&created_identifier, &response_identifier)) {
            outcome.success = false;
            outcome.library_failed = status != 0;
            snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                     "KMIPKit Add Attribute response did not return the created object's identifier");
            goto cleanup;
        }
    }

cleanup:
    if (seq_created_backing) {
        if (activate_workflow && outcome.success) seq_needs_revoke = true;
        if (revoke_workflow && outcome.success) seq_needs_revoke = false;
        if (destroy_workflow && outcome.success) seq_object_destroyed = true;
        if (!seq_object_destroyed) {
            int32_t cleanup_status = 0;
            const char *rev_id = (destroy_workflow || active_destroy_negative_workflow)
                ? "interop-revoke-cleanup" : "interop-revoke";
            const char *des_id = (destroy_workflow || active_destroy_negative_workflow)
                ? "interop-destroy-cleanup" : "interop-destroy";
            if (!cleanup_single_object_sequential(
                    client, &created_identifier, seq_needs_revoke, rev_id, des_id, &cleanup_status) &&
                outcome.success) {
                outcome.success = false;
                outcome.library_failed = cleanup_status != 0;
                snprintf(outcome.result_reason, sizeof(outcome.result_reason),
                         "KMIPKit did not confirm cleanup of the isolated test object");
            }
        }
        release_created_identifier_copy(&created_identifier, &seq_created_backing);
    }
    if (seq_activate_response) kmipkit_client_batch_response_release(seq_activate_response);
    if (seq_setup_response) kmipkit_client_batch_response_release(seq_setup_response);
    if (response_attributes) kmipkit_ttlv_structure_release(response_attributes);
    if (setup_response_item) kmipkit_client_batch_item_response_release(setup_response_item);
    if (activate_response_item) kmipkit_client_batch_item_response_release(activate_response_item);
    if (revoke_response_item) kmipkit_client_batch_item_response_release(revoke_response_item);
    if (cleanup_response_item) kmipkit_client_batch_item_response_release(cleanup_response_item);
    if (response_item) kmipkit_client_batch_item_response_release(response_item);
    if (second_response_item) kmipkit_client_batch_item_response_release(second_response_item);
    if (third_response_item) kmipkit_client_batch_item_response_release(third_response_item);
    if (response) kmipkit_client_batch_response_release(response);
    if (batch) kmipkit_client_batch_release(batch);
    if (item) kmipkit_client_batch_item_release(item);
    if (second_item) kmipkit_client_batch_item_release(second_item);
    if (third_item) kmipkit_client_batch_item_release(third_item);
    if (setup_item) kmipkit_client_batch_item_release(setup_item);
    if (activate_item) kmipkit_client_batch_item_release(activate_item);
    if (revoke_item) kmipkit_client_batch_item_release(revoke_item);
    if (cleanup_item) kmipkit_client_batch_item_release(cleanup_item);
    if (request_attributes) kmipkit_ttlv_structure_release(request_attributes);
    if (request_storage_masks) kmipkit_ttlv_structure_release(request_storage_masks);
    return outcome;
}
