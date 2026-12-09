/*
 * The C ABI, used from C: what a C program does with the header, against a
 * server on the loopback interface (the fake server of the Rust tests,
 * started by tests/c.rs, which also compiles and runs this file with the
 * address and undefined-behaviour sanitizers).
 *
 * The environment says where the server is and where the certificates are:
 * KMIP_TEST_PORT, KMIP_TEST_CA, KMIP_TEST_CERT, KMIP_TEST_KEY, and for the
 * listener of this program KMIP_TEST_SERVER_CERT and KMIP_TEST_SERVER_KEY;
 * the same keys encrypted are KMIP_TEST_ENCRYPTED_KEY and
 * KMIP_TEST_ENCRYPTED_SERVER_KEY, with the passphrase
 * KMIP_TEST_KEY_PASSPHRASE. KMIP_TEST_ECHO_PORT is a server that answers
 * each request in JSON or XML with a failure whose message is the request
 * as it arrived: what the tests of the settings look at.
 */

/* strdup */
#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kmipkit.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

/* Fails the test with the error's message if the call did not work. */
#define OK(call)                                                              \
    do {                                                                      \
        kmip_error *error = NULL;                                             \
        kmip_status status = (call);                                          \
        if (status != KMIP_STATUS_OK) {                                       \
            fprintf(stderr, "%s:%d: %s -> %s: %s\n", __FILE__, __LINE__,      \
                    #call, kmip_status_name(status),                          \
                    error ? kmip_error_message(error) : "(no details)");      \
            failures++;                                                       \
        }                                                                     \
        kmip_error_free(error);                                               \
    } while (0)

static const char *env(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "%s is not set: run this through `cargo test -p kmipkit-ffi`\n", name);
        exit(2);
    }
    return value;
}

static kmip_options options(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(env("KMIP_TEST_PORT"));
    options.ca_file = env("KMIP_TEST_CA");
    options.certificate_file = env("KMIP_TEST_CERT");
    options.key_file = env("KMIP_TEST_KEY");
    options.timeout_ms = 10000;
    return options;
}

/* An AES key of 256 bits called `name`; the caller frees the identifier. */
static char *create_key(kmip_client *client, const char *name)
{
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                          KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    CHECK(kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256));
    CHECK(kmip_attributes_add_integer(
        attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    CHECK(kmip_attributes_add_name(attributes, name, 0));

    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response response = {0};
    char *id = NULL;
    OK(kmip_create(client, &request, &response, &error));
    if (response.owner != NULL) {
        CHECK(response.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
        CHECK(response.unique_identifier.kind == KMIP_ID_TEXT);
        CHECK(response.unique_identifier.text != NULL);
        /* The response as it arrived, in the encoding of the connection. */
        CHECK((response.raw_ttlv.data != NULL && response.raw_ttlv.len > 8) ||
              (response.raw_json.data != NULL && response.raw_json.len > 8));
        id = strdup(response.unique_identifier.text);
    }
    kmip_response_free(&response);
    CHECK(response.owner == NULL);
    kmip_attributes_free(attributes);
    return id;
}

static void test_names_and_statuses(void)
{
    CHECK(strcmp(kmip_status_name(KMIP_STATUS_OK), "OK") == 0);
    CHECK(strcmp(kmip_status_name(KMIP_STATUS_TIMEOUT), "TIMEOUT") == 0);
    CHECK(strcmp(kmip_status_name(KMIP_STATUS_INVALID_ARGUMENT), "INVALID_ARGUMENT") == 0);
    CHECK(kmip_status_name(999) == NULL);
    CHECK(strcmp(kmip_tag_name(KMIP_TAG_UNIQUE_IDENTIFIER), "Unique Identifier") == 0);
    CHECK(kmip_tag_name(0x123456) == NULL);
    CHECK(strcmp(kmip_value_name(KMIP_TAG_OBJECT_TYPE, KMIP_OBJECT_TYPE_SYMMETRIC_KEY),
                 "Symmetric Key") == 0);
    CHECK(strcmp(kmip_value_name(KMIP_TAG_OPERATION, KMIP_OPERATION_RE_KEY), "Re-key") == 0);
    CHECK(strcmp(kmip_value_name(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                 KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT),
                 "Encrypt") == 0);
    CHECK(kmip_value_name(KMIP_TAG_OBJECT_TYPE, 0x7777) == NULL);
    CHECK(kmip_tag_in_version(KMIP_TAG_UNIQUE_IDENTIFIER, KMIP_VERSION_2_0));
    CHECK(kmip_tag_in_version(KMIP_TAG_ROTATE_NAME, KMIP_VERSION_2_1));
    CHECK(!kmip_tag_in_version(KMIP_TAG_ROTATE_NAME, KMIP_VERSION_2_0));
    CHECK(!kmip_tag_in_version(0x123456, KMIP_VERSION_2_0));
    CHECK(!kmip_tag_in_version(KMIP_TAG_UNIQUE_IDENTIFIER, 7));
    CHECK(strlen(kmip_library_version()) >= 5);
    /* The library this program runs with is of the ABI of its header. */
    CHECK(kmip_abi_version() == KMIP_ABI_VERSION);
    CHECK(KMIP_ABI_VERSION >= 1);
    CHECK(strcmp(kmip_vendor_product("cosmian"), "Cosmian KMS") == 0);
    CHECK(kmip_vendor_product("no such product") == NULL);
    CHECK(kmip_vendor_product_count() >= 1);
    CHECK(strcmp(kmip_vendor_product_at(0), "Cosmian KMS") == 0);
    CHECK(kmip_vendor_product_at(kmip_vendor_product_count()) == NULL);
    CHECK(kmip_vendor_tag("Cosmian KMS", "CertificateAttributes") ==
          KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
    CHECK(KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES >= KMIP_TAG_EXTENSION_FIRST &&
          KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES <= KMIP_TAG_EXTENSION_LAST);
    CHECK(KMIP_COSMIAN_BLOCK_CIPHER_MODE_GCM_SIV >= KMIP_ENUMERATION_EXTENSION_FIRST);

    char *mask = kmip_mask_describe(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                    KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                        KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    CHECK(mask != NULL && strcmp(mask, "Encrypt | Decrypt") == 0);
    kmip_string_free(mask);
    mask = kmip_mask_describe(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, 0);
    CHECK(mask != NULL && strcmp(mask, "0") == 0);
    kmip_string_free(mask);
    mask = kmip_mask_describe(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, 0x80000004u);
    CHECK(mask != NULL && strcmp(mask, "Encrypt | 0x80000000") == 0);
    kmip_string_free(mask);
    CHECK(kmip_mask_describe(KMIP_TAG_OBJECT_TYPE, 1) == NULL);
    CHECK(kmip_value_name(KMIP_TAG_NAME_VALUE, 1) == NULL);
}

static void test_items(void)
{
    kmip_item *parameters = kmip_item_structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    bool added = true;
    added &= kmip_item_add(parameters, kmip_item_enumeration(KMIP_TAG_BLOCK_CIPHER_MODE,
                                                             KMIP_BLOCK_CIPHER_MODE_GCM));
    added &= kmip_item_add(parameters, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 16));
    added &= kmip_item_add(parameters, kmip_item_text(KMIP_TAG_NAME_VALUE, "héllo"));
    CHECK(added);
    CHECK(!kmip_item_add(parameters, NULL));
    CHECK(!kmip_item_add(NULL, kmip_item_integer(KMIP_TAG_TAG_LENGTH, 1)));
    CHECK(kmip_item_structure(0x12) == NULL);

    /* The identifier of an object has the type its version gives it. */
    kmip_item *before = kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, "a-key",
                                                    KMIP_VERSION_2_1);
    kmip_item *since = kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, "a-key",
                                                   KMIP_VERSION_3_0);
    CHECK(kmip_item_type(before) == KMIP_ITEM_TYPE_TEXT_STRING);
    CHECK(kmip_item_type(since) == KMIP_ITEM_TYPE_IDENTIFIER);
    CHECK(kmip_item_unique_identifier(KMIP_TAG_UNIQUE_IDENTIFIER, "a-key", 7) == NULL);
    kmip_item_free(before);
    kmip_item_free(since);
    kmip_item *mask = kmip_item_mask(KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                     KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                         KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    int32_t bits = 0;
    CHECK(kmip_item_type(mask) == KMIP_ITEM_TYPE_INTEGER);
    CHECK(kmip_item_get_integer(mask, &bits) && bits == 12);
    kmip_item_free(mask);

    CHECK(kmip_item_tag(parameters) == KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS);
    CHECK(kmip_item_type(parameters) == KMIP_ITEM_TYPE_STRUCTURE);
    CHECK(kmip_item_count(parameters) == 3);
    uint32_t mode = 0;
    CHECK(kmip_item_get_enumeration(kmip_item_child(parameters, KMIP_TAG_BLOCK_CIPHER_MODE), &mode));
    CHECK(mode == KMIP_BLOCK_CIPHER_MODE_GCM);
    int32_t length = 0;
    CHECK(kmip_item_get_integer(kmip_item_at(parameters, 1), &length) && length == 16);
    CHECK(!kmip_item_get_integer(kmip_item_at(parameters, 0), &length));
    CHECK(kmip_item_at(parameters, 3) == NULL);
    kmip_bytes text = kmip_item_get_text(kmip_item_find(parameters, KMIP_TAG_NAME_VALUE));
    CHECK(text.len == 6 && memcmp(text.data, "h\xc3\xa9llo", 6) == 0);
    char *copy = kmip_item_copy_text(kmip_item_at(parameters, 2));
    CHECK(copy != NULL && strcmp(copy, "héllo") == 0);
    kmip_string_free(copy);

    /* The three encodings, there and back. */
    for (uint32_t encoding = KMIP_ENCODING_TTLV; encoding <= KMIP_ENCODING_XML; encoding++) {
        kmip_buffer encoded = {0};
        OK(kmip_item_encode(parameters, encoding, &encoded, &error));
        kmip_item *decoded = NULL;
        OK(kmip_item_decode(encoding, encoded.data, encoded.len, &decoded, &error));
        CHECK(kmip_item_count(decoded) == 3);
        CHECK(kmip_item_get_enumeration(kmip_item_at(decoded, 0), &mode) &&
              mode == KMIP_BLOCK_CIPHER_MODE_GCM);
        kmip_item_free(decoded);
        kmip_buffer_free(&encoded);
        CHECK(encoded.data == NULL);
    }

    char *described = kmip_item_describe(parameters);
    CHECK(described != NULL && strstr(described, "GCM") != NULL);
    kmip_string_free(described);

    kmip_item *clone = kmip_item_clone(parameters);
    kmip_item_free(parameters);
    CHECK(kmip_item_count(clone) == 3);
    kmip_item_free(clone);

    /* JSON and XML with the names a vendor uses, and with numbers. */
    kmip_item *theirs = kmip_item_structure(KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
    kmip_item_add(theirs, kmip_item_enumeration(KMIP_TAG_OBJECT_TYPE,
                                                KMIP_OBJECT_TYPE_SYMMETRIC_KEY));
    const char *products[] = {"cosmian"};
    kmip_naming names = KMIP_NAMING_INIT;
    names.vendors.items = products;
    names.vendors.count = 1;
    names.vendor_names = true;
    names.hexadecimal_enumerations = true;
    kmip_error *naming_error = NULL;
    for (uint32_t encoding = KMIP_ENCODING_TTLV; encoding <= KMIP_ENCODING_XML; encoding++) {
        kmip_buffer plain = {0}, named = {0};
        kmip_item *back = NULL;
        CHECK(kmip_item_encode(theirs, encoding, &plain, &naming_error) == KMIP_STATUS_OK);
        CHECK(kmip_item_encode_naming(theirs, encoding, &names, &named, &naming_error) ==
              KMIP_STATUS_OK);
        if (encoding != KMIP_ENCODING_TTLV && named.data != NULL && plain.data != NULL) {
            char *text = calloc(named.len + 1, 1);
            memcpy(text, named.data, named.len);
            CHECK(strstr(text, "CertificateAttributes") != NULL);
            CHECK(strstr(text, "0x00000002") != NULL && strstr(text, "SymmetricKey") == NULL);
            free(text);
            text = calloc(plain.len + 1, 1);
            memcpy(text, plain.data, plain.len);
            CHECK(strstr(text, "CertificateAttributes") == NULL);
            CHECK(strstr(text, "SymmetricKey") != NULL);
            free(text);
        }
        CHECK(kmip_item_decode_naming(encoding, named.data, named.len, &names, &back,
                                      &naming_error) == KMIP_STATUS_OK);
        CHECK(kmip_item_tag(back) == KMIP_COSMIAN_TAG_CERTIFICATE_ATTRIBUTES);
        CHECK(kmip_item_count(back) == 1);
        kmip_item_free(back);
        back = NULL;
        /* Without the vendor, its name means nothing. */
        if (encoding != KMIP_ENCODING_TTLV) {
            CHECK(kmip_item_decode_naming(encoding, named.data, named.len, NULL, &back,
                                          &naming_error) == KMIP_STATUS_INVALID_ARGUMENT);
            kmip_error_free(naming_error);
            naming_error = NULL;
        }
        kmip_buffer_free(&plain);
        kmip_buffer_free(&named);
    }
    products[0] = "no such product";
    kmip_buffer never = {0};
    CHECK(kmip_item_encode_naming(theirs, KMIP_ENCODING_JSON, &names, &never, &naming_error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(naming_error);
    kmip_item_free(theirs);

    /* What is not KMIP is an error with a message, not a crash. */
    kmip_error *error = NULL;
    kmip_item *nothing = NULL;
    const uint8_t garbage[] = {1, 2, 3};
    CHECK(kmip_item_decode(KMIP_ENCODING_TTLV, garbage, sizeof garbage, &nothing, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(nothing == NULL && error != NULL && strlen(kmip_error_message(error)) > 0);
    CHECK(kmip_error_status(error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
}

static void test_attributes(void)
{
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_name(attributes, "a key", 0));
    CHECK(kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true));
    CHECK(kmip_attributes_add_date_time(attributes, KMIP_TAG_ACTIVATION_DATE, 978307200));
    CHECK(kmip_attributes_add_item(attributes, kmip_item_text(KMIP_TAG_OBJECT_GROUP, "group")));
    CHECK(!kmip_attributes_add_text(attributes, KMIP_TAG_OBJECT_GROUP, NULL));
    CHECK(kmip_attributes_count(attributes) == 4);
    bool sensitive = false;
    CHECK(kmip_item_get_boolean(kmip_attributes_get(attributes, KMIP_TAG_SENSITIVE), &sensitive));
    CHECK(sensitive);
    CHECK(kmip_attributes_get(attributes, KMIP_TAG_STATE) == NULL);
    CHECK(kmip_item_tag(kmip_attributes_at(attributes, 2)) == KMIP_TAG_ACTIVATION_DATE);
    char *name = kmip_attributes_copy_name(attributes);
    CHECK(name != NULL && strcmp(name, "a key") == 0);
    kmip_string_free(name);
    kmip_attributes_free(attributes);
}

struct trace {
    int requests;
    int responses;
    int failed;
    int asynchronous;
    int vendor_fields;
};

static void on_event(void *user, const kmip_event *event)
{
    struct trace *trace = user;
    CHECK(event->text != NULL);
    if (event->kind == KMIP_EVENT_REQUEST) {
        CHECK(event->message != NULL && strstr(event->message, "RequestMessage") != NULL);
        trace->requests++;
        if (event->message != NULL) {
            trace->asynchronous += strstr(event->message, "AsynchronousIndicator") != NULL;
            trace->vendor_fields += strstr(event->message, "a vendor's field") != NULL;
        }
    } else if (event->kind == KMIP_EVENT_RESPONSE) {
        trace->responses++;
    } else if (event->kind == KMIP_EVENT_FAILED) {
        CHECK(event->error != NULL);
        trace->failed++;
    }
}

static void test_key_lifecycle(void)
{
    struct trace trace = {0};
    kmip_options opts = options();
    opts.trace = on_event;
    opts.trace_user = &trace;
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return;
    }
    CHECK(kmip_client_version(client) == KMIP_VERSION_2_1);

    char *id = create_key(client, "abi-test-key");
    CHECK(id != NULL);
    if (id == NULL) {
        kmip_client_free(client);
        return;
    }

    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = id;
    kmip_get_response got = {0};
    OK(kmip_get(client, &get, &got, &error));
    CHECK(got.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(strcmp(got.unique_identifier.text, id) == 0);
    CHECK(kmip_item_tag(got.object) == KMIP_TAG_SYMMETRIC_KEY);
    kmip_bytes material = kmip_item_get_bytes(kmip_item_find(got.object, KMIP_TAG_KEY_MATERIAL));
    CHECK(material.data != NULL && material.len == 32);
    kmip_buffer key = {0};
    OK(kmip_object_key_bytes(got.object, kmip_client_version(client), &key, &error));
    CHECK(key.len == 32 && memcmp(key.data, material.data, 32) == 0);
    kmip_buffer_free(&key);
    kmip_response_free(&got);

    /* A request the caller got wrong never leaves: nothing was sent. */
    kmip_get_request empty = KMIP_GET_REQUEST_INIT;
    empty.unique_identifier.kind = 77;
    kmip_error *error = NULL;
    CHECK(kmip_get(client, &empty, &got, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL && strstr(kmip_error_message(error), "unique_identifier") != NULL);
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    error = NULL;

    /* What the server refuses comes back with its reason. */
    kmip_get_request missing = KMIP_GET_REQUEST_INIT;
    missing.unique_identifier.text = "no-such-object";
    CHECK(kmip_get(client, &missing, &got, &error) == KMIP_STATUS_SERVER);
    CHECK(kmip_error_result_status(error) == KMIP_RESULT_STATUS_OPERATION_FAILED);
    CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_ITEM_NOT_FOUND ||
          kmip_error_result_reason(error) == KMIP_RESULT_REASON_OBJECT_NOT_FOUND);
    CHECK(!kmip_error_nothing_was_sent(error));
    CHECK(!kmip_error_is_connection_failure(error));
    kmip_error_free(error);
    error = NULL;

    /* A request can be checked and read before it is sent. */
    char *preview = NULL;
    OK(kmip_request_validate(client, KMIP_OPERATION_GET, &get, NULL, &error));
    OK(kmip_request_preview(client, KMIP_OPERATION_GET, &get, NULL, &preview, &error));
    CHECK(preview != NULL && strstr(preview, "Get") != NULL);
    CHECK(preview != NULL && strstr(preview, id) != NULL);
    kmip_string_free(preview);
    preview = NULL;
    kmip_get_request by_name = KMIP_GET_REQUEST_INIT;
    by_name.unique_identifier.kind = KMIP_ID_NAME;
    by_name.unique_identifier.text = "a-name";
    CHECK(kmip_request_validate(client, KMIP_OPERATION_GET, &by_name, NULL, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(kmip_error_nothing_was_sent(error));
    /* The hint speaks of the header, not of the Rust behind it. */
    CHECK(kmip_error_hint(error) != NULL && strstr(kmip_error_hint(error), "::") == NULL);
    CHECK(strstr(kmip_error_hint(error), "kmip_client_version") != NULL);
    CHECK(kmip_error_is_not_in_version(error));
    /* An error can be copied, to keep one that is only lent. */
    kmip_error *copy = kmip_error_clone(error);
    kmip_error_free(error);
    error = NULL;
    CHECK(copy != NULL && kmip_error_status(copy) == KMIP_STATUS_INVALID_REQUEST);
    CHECK(copy != NULL && kmip_error_message(copy) != NULL && kmip_error_hint(copy) != NULL);
    kmip_error_free(copy);
    CHECK(kmip_error_clone(NULL) == NULL);
    CHECK(kmip_request_preview(client, KMIP_OPERATION_GET, &by_name, NULL, &preview, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(preview == NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_request_validate(client, 0x7777, &get, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);

    /* A request is sent with more than its fields: an Asynchronous Indicator
     * and fields of a vendor, which the server must find in the message. */
    kmip_call call = KMIP_CALL_INIT;
    call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_PROHIBITED;
    const kmip_item *fields[] = {kmip_item_text(0x540002, "a vendor's field")};
    call.extensions.items = fields;
    call.extensions.count = 1;
    int before = trace.asynchronous + trace.vendor_fields;
    /* The server of the test knows no vendor, and says what it found. */
    CHECK(kmip_send_with(client, KMIP_OPERATION_GET, &get, &call, &got, &error) ==
          KMIP_STATUS_SERVER);
    CHECK(error != NULL && strstr(kmip_error_result_message(error), "0x540002") != NULL);
    CHECK(!kmip_error_is_not_in_version(error));
    kmip_error_free(error);
    error = NULL;
    CHECK(trace.asynchronous + trace.vendor_fields == before + 2);
    call.extensions.count = 0;
    OK(kmip_send_with(client, KMIP_OPERATION_GET, &get, &call, &got, &error));
    CHECK(got.object_type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    kmip_response_free(&got);
    CHECK(trace.asynchronous + trace.vendor_fields == before + 3);
    OK(kmip_send_with(client, KMIP_OPERATION_GET, &get, NULL, &got, &error));
    kmip_response_free(&got);
    CHECK(trace.asynchronous + trace.vendor_fields == before + 3);
    call.asynchronous = 77;
    CHECK(kmip_send_with(client, KMIP_OPERATION_GET, &get, &call, &got, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    kmip_item_free((kmip_item *)fields[0]);

    /* An attribute of a later version is refused by the library, unless it
     * is given to be sent as it is. */
    kmip_create_request later = KMIP_CREATE_REQUEST_INIT;
    later.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    kmip_attributes *checked = kmip_attributes_new();
    kmip_attributes *raw = kmip_attributes_new();
    CHECK(kmip_attributes_add_item(checked, kmip_item_text(KMIP_TAG_ROTATE_NAME, "next")));
    CHECK(kmip_attributes_add_raw(raw, kmip_item_text(KMIP_TAG_ROTATE_NAME, "next")));
    CHECK(!kmip_attributes_add_raw(raw, NULL));
    CHECK(kmip_attributes_count(raw) == 1);
    later.attributes = checked;
    CHECK(kmip_request_validate(client, KMIP_OPERATION_CREATE, &later, NULL, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    kmip_error_free(error);
    error = NULL;
    later.attributes = raw;
    OK(kmip_request_validate(client, KMIP_OPERATION_CREATE, &later, NULL, &error));
    kmip_attributes_free(checked);
    kmip_attributes_free(raw);

    /* A value of a later version, anywhere in a request, is refused by the
     * library unless the call says to send the numbers as given. */
    kmip_create_request newer = KMIP_CREATE_REQUEST_INIT;
    newer.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    kmip_attributes *of_3_0 = kmip_attributes_new();
    kmip_attributes_add_enumeration(of_3_0, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_ML_KEM_768);
    newer.attributes = of_3_0;
    kmip_call as_given = KMIP_CALL_INIT;
    CHECK(kmip_request_validate(client, KMIP_OPERATION_CREATE, &newer, &as_given, &error) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(kmip_error_is_not_in_version(error));
    kmip_error_free(error);
    error = NULL;
    as_given.values_as_given = true;
    OK(kmip_request_validate(client, KMIP_OPERATION_CREATE, &newer, &as_given, &error));
    as_given.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
    OK(kmip_request_preview(client, KMIP_OPERATION_CREATE, &newer, &as_given, &preview, &error));
    CHECK(preview != NULL && strstr(preview, "AsynchronousIndicator") != NULL);
    kmip_string_free(preview);
    preview = NULL;
    kmip_attributes_free(of_3_0);

    /* The payload of a response as it arrived, without reading it. */
    kmip_item *payload = NULL;
    OK(kmip_send_raw(client, KMIP_OPERATION_GET, &get, NULL, &payload, &error));
    CHECK(kmip_item_tag(payload) == KMIP_TAG_RESPONSE_PAYLOAD);
    uint32_t type = 0;
    CHECK(kmip_item_get_enumeration(kmip_item_child(payload, KMIP_TAG_OBJECT_TYPE), &type) &&
          type == KMIP_OBJECT_TYPE_SYMMETRIC_KEY);
    CHECK(kmip_item_child(payload, KMIP_TAG_SYMMETRIC_KEY) != NULL);
    kmip_item_free(payload);
    payload = NULL;
    CHECK(kmip_send_raw(client, KMIP_OPERATION_GET, &missing, NULL, &payload, &error) ==
          KMIP_STATUS_SERVER);
    CHECK(payload == NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_send_raw(client, KMIP_OPERATION_GET, &get, NULL, NULL, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;

    /* Nothing is set apart from what a raw send gives: the attribute the
     * server of the test writes against KMIP (a Short Unique Identifier as a
     * Text String) is there, whether nobody, the call or the connection says
     * to keep such attributes apart. */
    kmip_get_attributes_request attributes_of = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    attributes_of.unique_identifier.text = id;
    kmip_call keep = KMIP_CALL_INIT;
    keep.unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP;
    for (int told = 0; told < 3; told++) {
        if (told == 2) {
            OK(kmip_client_set_unreadable_attributes(client, KMIP_UNREADABLE_ATTRIBUTES_KEEP,
                                                     &error));
        }
        OK(kmip_send_raw(client, KMIP_OPERATION_GET_ATTRIBUTES, &attributes_of,
                         told == 1 ? &keep : NULL, &payload, &error));
        const kmip_item *short_id = kmip_item_child(kmip_item_child(payload, KMIP_TAG_ATTRIBUTES),
                                                    KMIP_TAG_SHORT_UNIQUE_IDENTIFIER);
        CHECK(short_id != NULL && kmip_item_type(short_id) == KMIP_ITEM_TYPE_TEXT_STRING);
        kmip_item_free(payload);
        payload = NULL;
    }
    /* A typed answer does set it apart. */
    kmip_get_attributes_response read = {0};
    OK(kmip_get_attributes(client, &attributes_of, &read, &error));
    CHECK(read.unread_attributes.count == 1 &&
          kmip_item_tag(read.unread_attributes.items[0]) == KMIP_TAG_SHORT_UNIQUE_IDENTIFIER);
    kmip_response_free(&read);
    OK(kmip_client_set_unreadable_attributes(client, KMIP_UNREADABLE_ATTRIBUTES_FAIL, &error));

    /* An operation the server does not have. */
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = id;
    kmip_activate_response activated = {0};
    CHECK(kmip_activate(client, &activate, &activated, &error) == KMIP_STATUS_SERVER);
    CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_OPERATION_NOT_SUPPORTED);
    CHECK(kmip_error_hint(error) != NULL);
    kmip_error_free(error);
    error = NULL;

    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = id;
    kmip_destroy_response destroyed = {0};
    OK(kmip_destroy(client, &destroy, &destroyed, &error));
    CHECK(strcmp(destroyed.unique_identifier.text, id) == 0);
    kmip_response_free(&destroyed);

    CHECK(trace.requests >= 5 && trace.responses >= 5 && trace.failed >= 2);
    free(id);
    kmip_client_free(client);
}

/* KMIP 3.0: identifiers are their own type, and an object is named in more
 * ways than by its identifier. */
static void test_kmip_3_0(void)
{
    /* The server of the test that speaks KMIP 3.0 is the HTTPS one: the
     * newest version both have is agreed, and the messages go in JSON. */
    kmip_options opts = options();
    opts.port = (uint16_t)atoi(env("KMIP_TEST_HTTPS_PORT"));
    opts.https = true;
    opts.encoding = KMIP_ENCODING_JSON;
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return;
    }
    CHECK(kmip_client_version(client) == KMIP_VERSION_3_0);
    char *id = create_key(client, "abi-3-0-key");
    CHECK(id != NULL);
    if (id != NULL) {
        kmip_get_request get = KMIP_GET_REQUEST_INIT;
        get.unique_identifier.text = id;
        kmip_get_response got = {0};
        OK(kmip_get(client, &get, &got, &error));
        CHECK(got.unique_identifier.kind == KMIP_ID_TEXT);
        CHECK(got.unique_identifier.text != NULL && strcmp(got.unique_identifier.text, id) == 0);
        kmip_response_free(&got);

        /* By name: what KMIP 2.x cannot say is a valid request here. */
        kmip_get_request by_name = KMIP_GET_REQUEST_INIT;
        by_name.unique_identifier.kind = KMIP_ID_NAME;
        by_name.unique_identifier.text = "abi-3-0-key";
        OK(kmip_request_validate(client, KMIP_OPERATION_GET, &by_name, NULL, &error));
        char *preview = NULL;
        OK(kmip_request_preview(client, KMIP_OPERATION_GET, &by_name, NULL, &preview, &error));
        CHECK(preview != NULL && strstr(preview, "abi-3-0-key") != NULL);
        kmip_string_free(preview);

        /* The payload as it arrived has the identifier as KMIP 3.0 writes it. */
        kmip_item *payload = NULL;
        OK(kmip_send_raw(client, KMIP_OPERATION_GET, &get, NULL, &payload, &error));
        CHECK(kmip_item_type(kmip_item_child(payload, KMIP_TAG_UNIQUE_IDENTIFIER)) ==
              KMIP_ITEM_TYPE_IDENTIFIER);
        kmip_item_free(payload);

        kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
        destroy.unique_identifier.text = id;
        kmip_destroy_response destroyed = {0};
        OK(kmip_destroy(client, &destroy, &destroyed, &error));
        kmip_response_free(&destroyed);
        free(id);
    }
    kmip_client_free(client);
}

static void test_batch(void)
{
    kmip_options opts = options();
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    if (client == NULL) {
        return;
    }
    char *id = create_key(client, "abi-batch-key");

    kmip_batch *batch = kmip_batch_new(client);
    kmip_get_request get = KMIP_GET_REQUEST_INIT;
    get.unique_identifier.text = id;
    kmip_get_request missing = KMIP_GET_REQUEST_INIT;
    missing.unique_identifier.text = "no-such-object";
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = id;
    size_t first = 99, second = 99, third = 99;
    OK(kmip_batch_set_error_continuation(batch, KMIP_BATCH_ERROR_CONTINUATION_OPTION_CONTINUE,
                                         &error));
    OK(kmip_batch_add_get(batch, &get, &first, &error));
    OK(kmip_batch_add_get(batch, &missing, &second, &error));
    OK(kmip_batch_add_destroy(batch, &destroy, &third, &error));
    CHECK(first == 0 && second == 1 && third == 2);

    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    CHECK(kmip_batch_results_count(results) == 3);
    CHECK(kmip_batch_results_raw(results, KMIP_ENCODING_TTLV).data != NULL);
    CHECK(kmip_batch_results_raw(results, KMIP_ENCODING_JSON).data == NULL);

    kmip_get_response got = {0};
    OK(kmip_batch_get_get(results, first, &got, &error));
    CHECK(got.object != NULL);
    kmip_response_free(&got);

    kmip_error *error = NULL;
    CHECK(kmip_batch_get_get(results, second, &got, &error) == KMIP_STATUS_SERVER);
    kmip_error_free(error);
    error = NULL;

    /* A receipt asked with the structure of another operation is refused. */
    kmip_destroy_response destroyed = {0};
    CHECK(kmip_batch_get_destroy(results, first, &destroyed, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    OK(kmip_batch_get_destroy(results, third, &destroyed, &error));
    kmip_response_free(&destroyed);

    kmip_batch_results_free(results);
    kmip_batch_free(batch);
    free(id);
    kmip_client_free(client);
}

static void *pool_worker(void *argument)
{
    kmip_pool *pool = argument;
    for (int i = 0; i < 3; i++) {
        kmip_client *client = NULL;
        OK(kmip_pool_get(pool, &client, &error));
        if (client == NULL) {
            return NULL;
        }
        char *id = create_key(client, "abi-pool-key");
        kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
        destroy.unique_identifier.text = id;
        kmip_destroy_response destroyed = {0};
        OK(kmip_destroy(client, &destroy, &destroyed, &error));
        kmip_response_free(&destroyed);
        free(id);
        kmip_client_free(client);
    }
    return NULL;
}

static void test_pool(void)
{
    kmip_options opts = options();
    opts.pool_wait_ms = 10000;
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&opts, 2, &pool, &error));
    CHECK(kmip_pool_size(pool) == 2);
    pthread_t workers[4];
    for (int i = 0; i < 4; i++) {
        pthread_create(&workers[i], NULL, pool_worker, pool);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(workers[i], NULL);
    }
    CHECK(kmip_pool_idle(pool) >= 1 && kmip_pool_idle(pool) <= 2);

    kmip_client *one = NULL, *two = NULL, *three = (kmip_client *)1;
    OK(kmip_pool_try_get(pool, &one, &error));
    OK(kmip_pool_try_get(pool, &two, &error));
    OK(kmip_pool_try_get(pool, &three, &error));
    CHECK(one != NULL && two != NULL && three == NULL);
    kmip_client_free(one);
    kmip_client_free(two);
    kmip_pool_free(pool);
}

static void test_connection_errors(void)
{
    kmip_error *error = NULL;
    kmip_client *client = NULL;

    /* A structure that did not start from its _INIT macro. */
    kmip_options zeroed;
    memset(&zeroed, 0, sizeof zeroed);
    CHECK(kmip_connect(&zeroed, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(strstr(kmip_error_message(error), "_INIT") != NULL);
    kmip_error_free(error);
    error = NULL;

    kmip_options nowhere = KMIP_OPTIONS_INIT;
    CHECK(kmip_connect(&nowhere, &client, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;

    /* Without the CA the server's certificate is not trusted. */
    kmip_options untrusting = options();
    untrusting.ca_file = NULL;
    CHECK(kmip_connect(&untrusting, &client, &error) == KMIP_STATUS_TLS);
    CHECK(kmip_error_nothing_was_sent(error));
    CHECK(kmip_error_hint(error) != NULL);
    kmip_error_free(error);
    error = NULL;

    /* Nobody listens on port 1: the request never left. */
    kmip_options closed = options();
    closed.port = 1;
    CHECK(kmip_connect(&closed, &client, &error) == KMIP_STATUS_CONNECTION);
    CHECK(kmip_error_is_connection_failure(error));
    CHECK(kmip_error_nothing_was_sent(error));
    kmip_error_free(error);
    error = NULL;
    CHECK(client == NULL);

    /* An encrypted key: without its passphrase an error at once, never a
     * question on the terminal; with it, a connection. */
    kmip_options encrypted = options();
    encrypted.key_file = env("KMIP_TEST_ENCRYPTED_KEY");
    CHECK(kmip_connect(&encrypted, &client, &error) == KMIP_STATUS_CONFIGURATION);
    CHECK(strstr(kmip_error_message(error), "encrypted") != NULL);
    CHECK(kmip_error_hint(error) != NULL &&
          strstr(kmip_error_hint(error), "kmip_options.key_passphrase") != NULL);
    kmip_error_free(error);
    error = NULL;
    encrypted.key_passphrase = "wrong";
    CHECK(kmip_connect(&encrypted, &client, &error) == KMIP_STATUS_CONFIGURATION);
    kmip_error_free(error);
    error = NULL;
    encrypted.key_passphrase = env("KMIP_TEST_KEY_PASSPHRASE");
    OK(kmip_connect(&encrypted, &client, &error));
    kmip_client_free(client);
    client = NULL;

    /* An older caller, whose structure ends before the newest fields. */
    kmip_options older = options();
    older.size = offsetof(kmip_options, vendors);
    OK(kmip_connect(&older, &client, &error));
    kmip_client_free(client);

    /* Every null is refused, none crashes. */
    CHECK(kmip_send(NULL, KMIP_OPERATION_GET, NULL, NULL, NULL) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(kmip_client_version(NULL) == 0);
    kmip_client_free(NULL);
    kmip_response_free(NULL);
    kmip_buffer_free(NULL);
    kmip_error_free(NULL);
}

/* --- The other direction: what a server sends to the client ----------------- */

struct received {
    int puts;
    int notifications;
    int queries;
    char put_id[64];
    uint32_t put_object_tag;
};

static uint32_t on_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    struct received *received = user;
    if (put->unique_identifier.text != NULL && strcmp(put->unique_identifier.text, "refuse-me") == 0) {
        kmip_refusal_set_message(refusal, "not this one");
        return KMIP_RESULT_REASON_PERMISSION_DENIED;
    }
    received->puts++;
    snprintf(received->put_id, sizeof received->put_id, "%s", put->unique_identifier.text);
    received->put_object_tag = kmip_item_tag(put->object);
    CHECK(put->put_function == KMIP_PUT_FUNCTION_NEW);
    return 0;
}

static uint32_t on_notify(void *user, const kmip_notify_request *notification,
                          kmip_refusal *refusal)
{
    struct received *received = user;
    (void)refusal;
    CHECK(strcmp(notification->unique_identifier.text, "changed-key") == 0);
    CHECK(kmip_attributes_count(notification->attributes) == 1);
    received->notifications++;
    return 0;
}

static uint32_t on_query(void *user, const kmip_query_request *query, uint32_t version,
                         kmip_query_response *response, kmip_refusal *refusal)
{
    struct received *received = user;
    (void)refusal;
    CHECK(version == KMIP_VERSION_2_1);
    CHECK(query->query_functions.count == 1);
    received->queries++;
    response->vendor_identification = "abi.c";
    return 0;
}

/* A secret key as a server would put it. */
static kmip_item *symmetric_key(void)
{
    static const uint8_t bytes[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    kmip_item *value = kmip_item_structure(KMIP_TAG_KEY_VALUE);
    kmip_item_add(value, kmip_item_bytes(KMIP_TAG_KEY_MATERIAL, bytes, sizeof bytes));
    kmip_item *block = kmip_item_structure(KMIP_TAG_KEY_BLOCK);
    kmip_item_add(block, kmip_item_enumeration(KMIP_TAG_KEY_FORMAT_TYPE, KMIP_KEY_FORMAT_TYPE_RAW));
    kmip_item_add(block, value);
    kmip_item_add(block, kmip_item_enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                               KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    kmip_item_add(block, kmip_item_integer(KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 128));
    kmip_item *key = kmip_item_structure(KMIP_TAG_SYMMETRIC_KEY);
    kmip_item_add(key, block);
    return key;
}

/* What the "server" of these tests does over a client: Put, Notify, Query. */
static void send_as_server(kmip_client *server, struct received *received)
{
    kmip_item *key = symmetric_key();
    kmip_put_request put = KMIP_PUT_REQUEST_INIT;
    put.unique_identifier.text = "pushed-key";
    put.put_function = KMIP_PUT_FUNCTION_NEW;
    put.object = key;
    kmip_put_response put_response = {0};
    OK(kmip_put(server, &put, &put_response, &error));
    kmip_response_free(&put_response);
    CHECK(received->puts == 1 && strcmp(received->put_id, "pushed-key") == 0);
    CHECK(received->put_object_tag == KMIP_TAG_SYMMETRIC_KEY);

    put.unique_identifier.text = "refuse-me";
    kmip_error *error = NULL;
    CHECK(kmip_put(server, &put, &put_response, &error) == KMIP_STATUS_SERVER);
    CHECK(kmip_error_result_reason(error) == KMIP_RESULT_REASON_PERMISSION_DENIED);
    CHECK(strcmp(kmip_error_result_message(error), "not this one") == 0);
    kmip_error_free(error);
    kmip_item_free(key);

    kmip_attributes *changed = kmip_attributes_new();
    kmip_attributes_add_enumeration(changed, KMIP_TAG_STATE, KMIP_STATE_ACTIVE);
    kmip_notify_request notify = KMIP_NOTIFY_REQUEST_INIT;
    notify.unique_identifier.text = "changed-key";
    notify.attributes = changed;
    kmip_notify_response notified = {0};
    OK(kmip_notify(server, &notify, &notified, &error));
    kmip_response_free(&notified);
    kmip_attributes_free(changed);
    CHECK(received->notifications == 1);

    const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    query.query_functions.items = functions;
    query.query_functions.count = 1;
    kmip_query_response answer = {0};
    OK(kmip_query(server, &query, &answer, &error));
    CHECK(answer.vendor_identification != NULL &&
          strcmp(answer.vendor_identification, "abi.c") == 0);
    kmip_response_free(&answer);
    CHECK(received->queries == 1);
}

static kmip_handler handler_for(struct received *received)
{
    kmip_handler handler = {received, on_put, on_notify, on_query};
    return handler;
}

/* A transport of the caller: here, straight into the handler. */
static void loop_back(void *user, const uint8_t *request, size_t len, kmip_reply *reply)
{
    kmip_handler *handler = user;
    kmip_bytes message = {request, len};
    kmip_buffer response = {0};
    kmip_error *error = NULL;
    uint32_t role = 0;
    if (kmip_respond(handler, message, &response, &role, &error) == KMIP_STATUS_OK) {
        kmip_reply_set(reply, response.data, response.len);
        kmip_buffer_free(&response);
    } else {
        kmip_reply_fail(reply, kmip_error_message(error));
        kmip_error_free(error);
    }
}

static int closed = 0;

static void count_close(void *user)
{
    (void)user;
    closed++;
}

static void test_transport_and_handler(void)
{
    struct received received = {0};
    kmip_handler handler = handler_for(&received);
    kmip_transport transport = {&handler, loop_back, count_close};
    kmip_client *server = NULL;
    OK(kmip_client_over(&transport, KMIP_VERSION_2_1, &server, &error));
    send_as_server(server, &received);
    kmip_client_free(server);
    CHECK(closed == 1);

    /* A transport that fails says why. */
    kmip_handler nothing = {0};
    (void)nothing;
    kmip_transport broken = {NULL, NULL, NULL};
    kmip_error *error = NULL;
    CHECK(kmip_client_over(&broken, KMIP_VERSION_2_1, &server, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
}

struct listening {
    kmip_listener *listener;
    struct received received;
    uint32_t how;
    kmip_status status;
};

static void *accept_and_serve(void *argument)
{
    struct listening *listening = argument;
    kmip_connection *connection = NULL;
    kmip_error *error = NULL;
    listening->status = kmip_listener_accept(listening->listener, &connection, &error);
    if (listening->status == KMIP_STATUS_OK) {
        char *peer = kmip_connection_peer(connection);
        CHECK(peer != NULL && strncmp(peer, "127.0.0.1:", 10) == 0);
        kmip_string_free(peer);
        kmip_buffer certificate = {0};
        kmip_connection_peer_certificate(connection, &certificate);
        CHECK(certificate.len > 100);
        kmip_buffer_free(&certificate);
        kmip_handler handler = handler_for(&listening->received);
        listening->status = kmip_connection_serve(connection, &handler, &listening->how, &error);
    }
    if (error != NULL) {
        fprintf(stderr, "listener: %s\n", kmip_error_message(error));
    }
    kmip_error_free(error);
    kmip_connection_free(connection);
    return NULL;
}

static void test_listener(void)
{
    struct listening listening = {0};
    kmip_listener_options listen = KMIP_LISTENER_OPTIONS_INIT;
    listen.address = "127.0.0.1:0";
    listen.certificate_file = env("KMIP_TEST_SERVER_CERT");
    listen.key_file = env("KMIP_TEST_SERVER_KEY");
    listen.ca_file = env("KMIP_TEST_CA");
    listen.timeout_ms = 10000;
    OK(kmip_listener_bind(&listen, &listening.listener, &error));
    uint16_t port = kmip_listener_port(listening.listener);
    CHECK(port != 0);
    pthread_t thread;
    pthread_create(&thread, NULL, accept_and_serve, &listening);

    /* The server's side: it connects to the client's listener. */
    kmip_options opts = options();
    opts.port = port;
    const uint32_t versions[] = {KMIP_VERSION_2_1};
    opts.versions.items = versions;
    opts.versions.count = 1;
    kmip_client *server = NULL;
    OK(kmip_connect(&opts, &server, &error));
    if (server != NULL) {
        send_as_server(server, &listening.received);
        kmip_client_free(server);
    }
    pthread_join(thread, NULL);
    CHECK(listening.status == KMIP_STATUS_OK);
    CHECK(listening.how == KMIP_SERVE_END_CLOSED);
    kmip_listener_free(listening.listener);

    /* An encrypted key needs its passphrase; an accept can give up. */
    kmip_listener_options timed = listen;
    timed.key_file = env("KMIP_TEST_ENCRYPTED_SERVER_KEY");
    kmip_listener *waiting = NULL;
    kmip_error *error = NULL;
    CHECK(kmip_listener_bind(&timed, &waiting, &error) == KMIP_STATUS_CONFIGURATION);
    CHECK(kmip_error_hint(error) != NULL &&
          strstr(kmip_error_hint(error), "kmip_listener_options.key_passphrase") != NULL);
    kmip_error_free(error);
    error = NULL;
    timed.key_passphrase = env("KMIP_TEST_KEY_PASSPHRASE");
    timed.accept_timeout_ms = 100;
    OK(kmip_listener_bind(&timed, &waiting, &error));
    kmip_connection *nobody = NULL;
    CHECK(kmip_listener_accept(waiting, &nobody, &error) == KMIP_STATUS_TIMEOUT);
    CHECK(nobody == NULL);
    CHECK(kmip_error_hint(error) != NULL && strstr(kmip_error_hint(error), "accept again") != NULL);
    kmip_error_free(error);
    error = NULL;
    /* Still usable: it times out again rather than failing otherwise. */
    CHECK(kmip_listener_accept(waiting, &nobody, &error) == KMIP_STATUS_TIMEOUT);
    kmip_error_free(error);
    kmip_listener_free(waiting);
}

/* --- Without waiting ---------------------------------------------------------- */

#define ASYNC_KEYS 6

struct async_state {
    pthread_mutex_t lock;
    const kmip_async_pool *pool;
    int created;
    int destroyed;
    int refused;
    int batches;
};

static void on_destroyed(void *user, kmip_status status, const void *response,
                         const kmip_error *error)
{
    struct async_state *state = user;
    const kmip_destroy_response *destroyed = response;
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    CHECK(destroyed != NULL && destroyed->unique_identifier.text != NULL);
    pthread_mutex_lock(&state->lock);
    state->destroyed++;
    pthread_mutex_unlock(&state->lock);
}

/* A completion function may give the pool more to do. */
static void on_created(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    struct async_state *state = user;
    const kmip_create_response *created = response;
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    if (created == NULL) {
        return;
    }
    pthread_mutex_lock(&state->lock);
    state->created++;
    pthread_mutex_unlock(&state->lock);
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier = created->unique_identifier;
    OK(kmip_async_destroy(state->pool, &destroy, on_destroyed, state, &error));
}

static void on_refused(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    struct async_state *state = user;
    CHECK(status == KMIP_STATUS_SERVER && response == NULL);
    CHECK(error != NULL && kmip_error_result_reason(error) != 0);
    pthread_mutex_lock(&state->lock);
    state->refused++;
    pthread_mutex_unlock(&state->lock);
}

static void on_batch(void *user, kmip_status status, const kmip_batch_results *results,
                     const kmip_error *error)
{
    struct async_state *state = user;
    CHECK(status == KMIP_STATUS_OK && error == NULL);
    CHECK(kmip_batch_results_count(results) == 2);
    kmip_create_response created = {0};
    OK(kmip_batch_get_create(results, 0, &created, &error));
    kmip_destroy_response destroyed = {0};
    OK(kmip_batch_get_destroy(results, 1, &destroyed, &error));
    CHECK(strcmp(created.unique_identifier.text, destroyed.unique_identifier.text) == 0);
    kmip_response_free(&created);
    kmip_response_free(&destroyed);
    pthread_mutex_lock(&state->lock);
    state->batches++;
    pthread_mutex_unlock(&state->lock);
}

static void test_async(void)
{
    kmip_options opts = options();
    kmip_async_pool *pool = NULL;
    OK(kmip_async_pool_new(&opts, 3, &pool, &error));
    if (pool == NULL) {
        return;
    }
    CHECK(kmip_async_pool_version(pool) == KMIP_VERSION_2_1);
    CHECK(kmip_async_pool_size(pool) == 3);
    CHECK(kmip_async_pool_idle(pool) == 1);
    CHECK(kmip_async_pool_size(NULL) == 0 && kmip_async_pool_idle(NULL) == 0);

    /* A request is checked and read before it goes through the pool, too. */
    kmip_get_request ask = KMIP_GET_REQUEST_INIT;
    ask.unique_identifier.text = "a-key";
    kmip_error *asked = NULL;
    char *message = NULL;
    CHECK(kmip_async_request_validate(pool, KMIP_OPERATION_GET, &ask, NULL, &asked) ==
          KMIP_STATUS_OK);
    CHECK(kmip_async_request_preview(pool, KMIP_OPERATION_GET, &ask, NULL, &message, &asked) ==
          KMIP_STATUS_OK);
    CHECK(message != NULL && strstr(message, "a-key") != NULL);
    kmip_string_free(message);
    ask.unique_identifier.kind = KMIP_ID_NAME;
    CHECK(kmip_async_request_validate(pool, KMIP_OPERATION_GET, &ask, NULL, &asked) ==
          KMIP_STATUS_INVALID_REQUEST);
    CHECK(kmip_error_is_not_in_version(asked));
    kmip_error_free(asked);
    CHECK(kmip_async_pool_idle(pool) == 1);
    struct async_state state = {.pool = pool};
    pthread_mutex_init(&state.lock, NULL);

    kmip_attributes *attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    create.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    create.attributes = attributes;
    for (int i = 0; i < ASYNC_KEYS; i++) {
        OK(kmip_async_create(pool, &create, on_created, &state, &error));
    }

    kmip_get_request missing = KMIP_GET_REQUEST_INIT;
    missing.unique_identifier.text = "no-such-object";
    OK(kmip_async_get(pool, &missing, on_refused, &state, &error));

    /* A request the library cannot read fails here, and no function is called. */
    kmip_get_request wrong = KMIP_GET_REQUEST_INIT;
    wrong.unique_identifier.kind = 77;
    kmip_error *error = NULL;
    CHECK(kmip_async_get(pool, &wrong, on_refused, &state, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);

    /* A batch: create a key and destroy it, the second naming the first. */
    kmip_batch *batch = kmip_async_batch_new(pool);
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.kind = KMIP_ID_PLACEHOLDER;
    destroy.unique_identifier.number = KMIP_UNIQUE_IDENTIFIER_ID_PLACEHOLDER;
    OK(kmip_batch_add_create(batch, &create, NULL, &error));
    OK(kmip_batch_add_destroy(batch, &destroy, NULL, &error));
    OK(kmip_async_batch_send(pool, batch, on_batch, &state, &error));
    kmip_batch_free(batch);
    /* What was given was read: it can go before the answers arrive. */
    kmip_attributes_free(attributes);

    /* Freeing the pool waits for everything in flight. */
    kmip_async_pool_free(pool);
    CHECK(state.created == ASYNC_KEYS && state.destroyed == ASYNC_KEYS);
    CHECK(state.refused == 1 && state.batches == 1);
    pthread_mutex_destroy(&state.lock);
}

/* What the echo server received for a Create with a mask on `client`,
 * sent with `call` (may be NULL); the caller frees it. */
static char *echoed_create(kmip_client *client, const kmip_call *call)
{
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                          KMIP_CRYPTOGRAPHIC_ALGORITHM_AES));
    CHECK(kmip_attributes_add_integer(
        attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response response = {0};
    kmip_error *error = NULL;
    char *sent = NULL;
    CHECK(kmip_send_with(client, KMIP_OPERATION_CREATE, &request, call, &response, &error) ==
          KMIP_STATUS_SERVER);
    if (error != NULL && kmip_error_result_message(error) != NULL) {
        sent = strdup(kmip_error_result_message(error));
    }
    kmip_error_free(error);
    kmip_attributes_free(attributes);
    return sent != NULL ? sent : strdup("");
}

/* A client of the echo server in `encoding`, with `opts` as given. */
static kmip_client *echo_client(kmip_options opts, uint32_t encoding)
{
    static const uint32_t version[] = {KMIP_VERSION_2_1};
    opts.port = (uint16_t)atoi(env("KMIP_TEST_ECHO_PORT"));
    opts.encoding = encoding;
    /* The echo server answers Discover Versions with a failure too. */
    opts.versions.items = version;
    opts.versions.count = 1;
    kmip_client *client = NULL;
    OK(kmip_connect(&opts, &client, &error));
    return client;
}

static void test_profiles_and_settings(void)
{
    const char *numbers = "\"CryptographicUsageMask\",\"type\":\"Integer\",\"value\":12}";
    const char *names = "\"value\":\"Encrypt|Decrypt\"}";
    const char *hexadecimal = "\"type\":\"Enumeration\",\"value\":\"0x00000002\"}";

    /* The standard, unless told. */
    kmip_client *standard = echo_client(options(), KMIP_ENCODING_JSON);
    char *sent = echoed_create(standard, NULL);
    CHECK(strstr(sent, names) != NULL);
    CHECK(strstr(sent, "\"value\":\"SymmetricKey\"") != NULL);
    free(sent);

    /* Told by one call: that call only. */
    kmip_call call = KMIP_CALL_INIT;
    call.mask_names = KMIP_MASK_NAMES_NUMBER;
    call.enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL;
    sent = echoed_create(standard, &call);
    CHECK(strstr(sent, numbers) != NULL && strstr(sent, hexadecimal) != NULL);
    free(sent);
    sent = echoed_create(standard, NULL);
    CHECK(strstr(sent, names) != NULL);
    free(sent);

    /* Every other form, by the connection. */
    kmip_options every = options();
    every.tag_names = KMIP_TAG_NAMES_HEXADECIMAL;
    every.json_numbers = KMIP_JSON_NUMBERS_HEXADECIMAL;
    every.structure_types = KMIP_STRUCTURE_TYPES_WRITTEN;
    every.text_reading = KMIP_TEXT_READING_STRICT;
    every.negotiation = KMIP_NEGOTIATION_ONLY_REFUSALS;
    kmip_client *told = echo_client(every, KMIP_ENCODING_JSON);
    sent = echoed_create(told, NULL);
    CHECK(strstr(sent, "{\"tag\":\"0x420078\",\"type\":\"Structure\"") != NULL);
    CHECK(strstr(sent, "\"tag\":\"0x42006A\",\"type\":\"Integer\",\"value\":\"0x00000002\"") !=
          NULL);
    free(sent);
    kmip_client_free(told);

    kmip_options xml = options();
    xml.xml_namespace = KMIP_XML_NAMESPACE_WRITTEN;
    xml.mask_names = KMIP_MASK_NAMES_NUMBER;
    told = echo_client(xml, KMIP_ENCODING_XML);
    sent = echoed_create(told, NULL);
    CHECK(strstr(sent, "<RequestMessage xmlns=\"urn:oasis:tc:kmip:xmlns\">") != NULL);
    CHECK(strstr(sent, "<CryptographicUsageMask type=\"Integer\" value=\"12\"/>") != NULL);
    free(sent);
    /* A call over the connection. */
    kmip_call by_name = KMIP_CALL_INIT;
    by_name.mask_names = KMIP_MASK_NAMES_BY_NAME;
    sent = echoed_create(told, &by_name);
    CHECK(strstr(sent, "value=\"Encrypt Decrypt\"") != NULL);
    free(sent);
    kmip_client_free(told);

    /* A profile, by product and version: what that server needs. */
    OK(kmip_profile_check("Cosmian KMS", "5.30.0", &error));
    kmip_error *error = NULL;
    CHECK(kmip_profile_check("Cosmian KMS", "5.31.0", &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL && strstr(kmip_error_message(error), "5.30.0") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_profile_check("Other KMS", "1.0.0", &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    kmip_options cosmian = options();
    cosmian.profile_product = "Cosmian KMS";
    cosmian.profile_version = "5.30.0";
    kmip_client *profiled = echo_client(cosmian, KMIP_ENCODING_JSON);
    sent = echoed_create(profiled, NULL);
    CHECK(strstr(sent, numbers) != NULL && strstr(sent, hexadecimal) != NULL);
    free(sent);
    /* The call comes before the profile. */
    sent = echoed_create(profiled, &by_name);
    CHECK(strstr(sent, names) != NULL && strstr(sent, hexadecimal) != NULL);
    free(sent);

    /* A batch takes the settings of a call. */
    kmip_batch *batch = kmip_batch_new(profiled);
    OK(kmip_batch_set_call(batch, &by_name, &error));
    kmip_attributes *attributes = kmip_attributes_new();
    CHECK(kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
                                      KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                                          KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT));
    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    size_t receipt = 0;
    OK(kmip_batch_add(batch, KMIP_OPERATION_CREATE, &request, &receipt, &error));
    kmip_batch_results *results = NULL;
    OK(kmip_batch_send(batch, &results, &error));
    kmip_create_response created = {0};
    CHECK(kmip_batch_get(results, receipt, KMIP_OPERATION_CREATE, &created, &error) ==
          KMIP_STATUS_SERVER);
    CHECK(error != NULL && strstr(kmip_error_result_message(error), names) != NULL);
    kmip_error_free(error);
    error = NULL;
    kmip_batch_results_free(results);
    /* A batch has no extensions of its own. */
    kmip_call extended = KMIP_CALL_INIT;
    const kmip_item *fields[] = {kmip_item_text(0x540002, "x")};
    extended.extensions.items = fields;
    extended.extensions.count = 1;
    CHECK(kmip_batch_set_call(batch, &extended, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    kmip_item_free((kmip_item *)fields[0]);
    kmip_batch_free(batch);
    kmip_attributes_free(attributes);

    /* A value that is not one of the constants. */
    kmip_options wrong = options();
    wrong.mask_names = 7;
    kmip_client *none = NULL;
    CHECK(kmip_connect(&wrong, &none, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(none == NULL);
    kmip_error_free(error);

    kmip_client_free(profiled);
    kmip_client_free(standard);
}

static void test_profile_list_and_live_settings(void)
{
    const char *numbers = "\"CryptographicUsageMask\",\"type\":\"Integer\",\"value\":12}";
    const char *names = "\"value\":\"Encrypt|Decrypt\"}";
    const char *hexadecimal = "\"type\":\"Enumeration\",\"value\":\"0x00000002\"}";
    kmip_error *error = NULL;

    /* Every profile, with what it sets and why. */
    CHECK(kmip_profile_count() >= 1);
    CHECK(kmip_profile_at(kmip_profile_count()) == NULL);
    const kmip_profile *cosmian = NULL;
    for (size_t i = 0; i < kmip_profile_count(); i++) {
        const kmip_profile *profile = kmip_profile_at(i);
        CHECK(profile != NULL && kmip_profile_product(profile) != NULL);
        CHECK(kmip_profile_version(profile) != NULL && kmip_profile_name(profile) != NULL);
        if (strcmp(kmip_profile_product(profile), "Cosmian KMS") == 0 &&
            strcmp(kmip_profile_version(profile), "5.30.0") == 0) {
            cosmian = profile;
        }
    }
    CHECK(cosmian != NULL);
    const kmip_profile *found = NULL;
    OK(kmip_profile_find("cosmian_kms", "5.30.0", &found, &error));
    CHECK(found == cosmian);
    CHECK(strcmp(kmip_profile_name(found), "cosmian_kms") == 0);
    CHECK(strcmp(kmip_profile_vendor(found), "Cosmian KMS") == 0);
    CHECK(kmip_profile_find("Cosmian KMS", "5.31.0", &found, &error) ==
          KMIP_STATUS_INVALID_ARGUMENT);
    CHECK(error != NULL && strstr(kmip_error_message(error), "5.30.0") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(kmip_profile_product(NULL) == NULL && kmip_profile_entry_count(NULL) == 0);

    int masks = 0;
    for (size_t i = 0; i < kmip_profile_entry_count(cosmian); i++) {
        const kmip_profile_entry *entry = kmip_profile_entry_at(cosmian, i);
        CHECK(entry != NULL && entry->setting != NULL && entry->value != 0);
        CHECK(entry->since != NULL && entry->date != NULL && entry->reason != NULL);
        CHECK(entry->change != NULL && entry->standard != NULL && entry->tested != NULL);
        if (strcmp(entry->setting, "mask_names") == 0) {
            masks++;
            CHECK(entry->value == KMIP_MASK_NAMES_NUMBER);
            CHECK(strcmp(entry->value_name, "Number") == 0);
            CHECK(strcmp(entry->since, "5.30.0") == 0 && entry->until == NULL);
        }
    }
    CHECK(masks == 1);
    CHECK(kmip_profile_entry_at(cosmian, kmip_profile_entry_count(cosmian)) == NULL);
    kmip_settings settings = KMIP_SETTINGS_INIT;
    OK(kmip_profile_settings(cosmian, &settings, &error));
    CHECK(settings.mask_names == KMIP_MASK_NAMES_NUMBER);
    CHECK(settings.enumeration_names == KMIP_ENUMERATION_NAMES_HEXADECIMAL);
    CHECK(settings.unreadable_attributes == KMIP_UNREADABLE_ATTRIBUTES_KEEP);
    CHECK(settings.tag_names == 0);
    CHECK(kmip_profile_negotiation(cosmian) == KMIP_NEGOTIATION_UNREADABLE_IS_REFUSAL);
    /* A structure without its size is refused, not overrun. */
    kmip_settings unsized = {0};
    CHECK(kmip_profile_settings(cosmian, &unsized, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;

    /* Settings given to a client already connected: the calls after use them. */
    kmip_client *client = echo_client(options(), KMIP_ENCODING_JSON);
    OK(kmip_client_settings(client, &settings, &error));
    CHECK(settings.mask_names == 0 && settings.enumeration_names == 0);
    kmip_settings numbers_please = KMIP_SETTINGS_INIT;
    numbers_please.mask_names = KMIP_MASK_NAMES_NUMBER;
    OK(kmip_client_set_settings(client, &numbers_please, &error));
    char *sent = echoed_create(client, NULL);
    CHECK(strstr(sent, numbers) != NULL);
    free(sent);
    /* What is 0 stays as it was. */
    kmip_settings hexadecimal_please = KMIP_SETTINGS_INIT;
    hexadecimal_please.enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL;
    OK(kmip_client_set_settings(client, &hexadecimal_please, &error));
    sent = echoed_create(client, NULL);
    CHECK(strstr(sent, numbers) != NULL && strstr(sent, hexadecimal) != NULL);
    free(sent);
    OK(kmip_client_settings(client, &settings, &error));
    CHECK(settings.mask_names == KMIP_MASK_NAMES_NUMBER);
    CHECK(settings.enumeration_names == KMIP_ENUMERATION_NAMES_HEXADECIMAL);
    /* A call still comes first. */
    kmip_call by_name = KMIP_CALL_INIT;
    by_name.mask_names = KMIP_MASK_NAMES_BY_NAME;
    sent = echoed_create(client, &by_name);
    CHECK(strstr(sent, names) != NULL);
    free(sent);
    /* A value that is not one of the constants changes nothing. */
    kmip_settings wrong = KMIP_SETTINGS_INIT;
    wrong.text_reading = 7;
    CHECK(kmip_client_set_settings(client, &wrong, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_error_free(error);
    error = NULL;
    kmip_client_free(client);

    /* On a client of a pool, until it goes back. */
    kmip_options opts = options();
    static const uint32_t version[] = {KMIP_VERSION_2_1};
    opts.port = (uint16_t)atoi(env("KMIP_TEST_ECHO_PORT"));
    opts.encoding = KMIP_ENCODING_JSON;
    opts.versions.items = version;
    opts.versions.count = 1;
    kmip_pool *pool = NULL;
    OK(kmip_pool_new(&opts, 1, &pool, &error));
    kmip_client *lent = NULL;
    OK(kmip_pool_get(pool, &lent, &error));
    OK(kmip_client_set_settings(lent, &numbers_please, &error));
    sent = echoed_create(lent, NULL);
    CHECK(strstr(sent, numbers) != NULL);
    free(sent);
    kmip_client_free(lent);
    lent = NULL;
    OK(kmip_pool_get(pool, &lent, &error));
    OK(kmip_client_settings(lent, &settings, &error));
    CHECK(settings.mask_names == 0);
    sent = echoed_create(lent, NULL);
    CHECK(strstr(sent, names) != NULL);
    free(sent);
    kmip_client_free(lent);
    kmip_pool_free(pool);
}

int main(void)
{
    test_names_and_statuses();
    test_items();
    test_attributes();
    test_key_lifecycle();
    test_kmip_3_0();
    test_batch();
    test_pool();
    test_connection_errors();
    test_transport_and_handler();
    test_listener();
    test_async();
    test_profiles_and_settings();
    test_profile_list_and_live_settings();
    if (failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("abi.c: ok\n");
    return 0;
}
