/*
 * The C ABI of kmipkit-agility used from C, with the core's library in the
 * same program: policies, signatures, the guard as a client's request hook,
 * findings, keys by recipe. tests/c.rs runs it against the fake server,
 * with the sanitizers, and then looks at what the server received.
 *
 * The environment: KMIP_TEST_PORT, KMIP_TEST_CA, KMIP_TEST_CERT,
 * KMIP_TEST_KEY, and KMIP_TEST_SIGNING_KEY and KMIP_TEST_TRUSTED_KEY (PEM
 * files of a key pair for policies).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The malloc of the header's inline functions, which can be made to fail. */
static int out_of_memory = 0;
static void *test_malloc(size_t size)
{
    return out_of_memory ? NULL : malloc(size);
}
#define malloc(size) test_malloc(size)

#include "kmipkit_agility.h"

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,  \
                    #condition);                                              \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static const char *POLICY =
    "format: 1\n"
    "name: payments\n"
    "serial: 7\n"
    "recipes:\n"
    "  payments-dek:\n"
    "    object_type: Symmetric Key\n"
    "    attributes:\n"
    "      Cryptographic Algorithm: AES\n"
    "      Cryptographic Length: 256\n"
    "  payments-signing:\n"
    "    object_type: Key Pair\n"
    "    attributes:\n"
    "      Cryptographic Algorithm: RSA\n"
    "      Cryptographic Length: 3072\n"
    "rules:\n"
    "  - rule: no-short-aes\n"
    "    field: Cryptographic Length\n"
    "    deny: [128]\n";

/* The whole file at the path in the variable `name`, for the caller to free. */
static char *read_file(const char *name, size_t *len)
{
    const char *path = getenv(name);
    FILE *file = path != NULL ? fopen(path, "rb") : NULL;
    if (file == NULL) {
        return NULL;
    }
    char *data = malloc(65536);
    *len = data != NULL ? fread(data, 1, 65535, file) : 0;
    fclose(file);
    if (data != NULL) {
        data[*len] = 0;
    }
    return data;
}

static int findings[5];
static uint32_t last_operation;

static void count(void *user, const kmip_agility_finding *finding)
{
    (void)user;
    if (finding->kind < 5) {
        findings[finding->kind]++;
    }
    last_operation = finding->operation;
}

static void policies(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_policy_from_yaml(POLICY, &policy, &error) == KMIP_STATUS_OK);
    CHECK(strcmp(kmip_agility_policy_name(policy), "payments") == 0);
    CHECK(strlen(kmip_agility_policy_version(policy)) == 16);
    CHECK(kmip_agility_policy_serial(policy) == 7);
    CHECK(!kmip_agility_policy_deprecated(policy));
    CHECK(kmip_agility_policy_recipe_count(policy) == 2);
    CHECK(kmip_agility_policy_recipe_name(policy, 2) == NULL);
    kmip_agility_policy_free(policy);

    /* An invalid policy says where. */
    kmip_status status = kmip_agility_policy_from_yaml(
        "format: 1\nname: bad\nrules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n",
        &policy, &error);
    CHECK(status == KMIP_AGILITY_STATUS_INVALID_POLICY);
    CHECK(kmip_agility_error_status(error) == KMIP_AGILITY_STATUS_INVALID_POLICY);
    CHECK(kmip_agility_error_line(error) == 5);
    CHECK(strstr(kmip_agility_error_message(error), "Nothing") != NULL);
    kmip_agility_error_free(error);
    error = NULL;

    /* Null where a pointer is required. */
    CHECK(kmip_agility_policy_from_yaml(NULL, &policy, &error) == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_error_free(error);
}

static void signatures(void)
{
    size_t private_len = 0, public_len = 0;
    char *private_pem = read_file("KMIP_TEST_SIGNING_KEY", &private_len);
    char *public_pem = read_file("KMIP_TEST_TRUSTED_KEY", &public_len);
    CHECK(private_pem != NULL && public_pem != NULL);
    kmip_agility_signing_key *signer = NULL;
    kmip_agility_trusted_key *trusted = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_signing_key_from_pem((const uint8_t *)private_pem, private_len, &signer,
                                            &error) == KMIP_STATUS_OK);
    CHECK(kmip_agility_trusted_key_from_pem((const uint8_t *)public_pem, public_len, &trusted,
                                            &error) == KMIP_STATUS_OK);
    char *signed_text = NULL;
    CHECK(kmip_agility_signing_key_sign(signer, POLICY, &signed_text, &error) == KMIP_STATUS_OK);

    const kmip_agility_trusted_key *keys[] = {trusted};
    kmip_agility_policy *policy = NULL;
    CHECK(kmip_agility_policy_from_signed_yaml(signed_text, keys, 1, &policy, &error)
          == KMIP_STATUS_OK);
    kmip_agility_policy_free(policy);
    /* Not signed: refused when a signature is required. */
    CHECK(kmip_agility_policy_from_signed_yaml(POLICY, keys, 1, &policy, &error)
          == KMIP_AGILITY_STATUS_INVALID_POLICY);
    kmip_agility_error_free(error);

    kmip_agility_string_free(signed_text);
    kmip_agility_signing_key_free(signer);
    kmip_agility_trusted_key_free(trusted);
    free(private_pem);
    free(public_pem);
}

static kmip_client *open_client(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "localhost";
    options.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    options.ca_file = getenv("KMIP_TEST_CA");
    options.certificate_file = getenv("KMIP_TEST_CERT");
    options.key_file = getenv("KMIP_TEST_KEY");
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    if (kmip_connect(&options, &client, &error) != KMIP_STATUS_OK) {
        fprintf(stderr, "connect: %s\n", kmip_error_message(error));
        kmip_error_free(error);
    }
    return client;
}

/* A Create of an AES key of `length` bits, as the program writes it. */
static kmip_status create_aes(kmip_client *client, int32_t length, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    kmip_create_request_set_aes_key(&create, attributes, length, error);
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    kmip_status status = kmip_create(client, &create, &created, error);
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    return status;
}

static void guard(void)
{
    kmip_agility_policy *policy = NULL;
    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_policy_from_yaml(POLICY, &policy, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_new(policy, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    kmip_agility_policy_free(policy); /* the guard has its own copy */
    CHECK(kmip_agility_guard_mode(guard) == KMIP_AGILITY_MODE_ENFORCE);
    CHECK(kmip_agility_guard_tag(guard) == KMIP_AGILITY_TAG_APPLICATION_SPECIFIC_INFORMATION);
    CHECK(kmip_agility_guard_policy_count(guard) == 1);
    kmip_agility_policy *in_force = NULL;
    CHECK(kmip_agility_guard_policy(guard, 0, &in_force, NULL) == KMIP_STATUS_OK);
    CHECK(strcmp(kmip_agility_policy_name(in_force), "payments") == 0);
    kmip_agility_policy_free(in_force);
    CHECK(kmip_agility_guard_on_finding(guard, count, NULL, NULL) == KMIP_STATUS_OK);

    kmip_client *client = open_client();
    CHECK(client != NULL);
    kmip_error *error = NULL;
    CHECK(kmip_client_set_request_hook(client, kmip_agility_hook, guard, &error)
          == KMIP_STATUS_OK);

    /* Allowed, and marked (tests/c.rs looks at what the server received). */
    CHECK(create_aes(client, 256, &error) == KMIP_STATUS_OK);
    /* Refused by the rule: nothing is sent. */
    CHECK(create_aes(client, 128, &error) == KMIP_STATUS_REFUSED);
    CHECK(strstr(kmip_error_message(error), "no-short-aes") != NULL);
    kmip_error_free(error);
    error = NULL;
    CHECK(findings[KMIP_AGILITY_FINDING_REFUSED] == 1);
    /* The operation's KMIP value, not its place in a list. */
    CHECK(last_operation == KMIP_OPERATION_CREATE);

    /* Warn mode: sent as written, and reported. */
    CHECK(kmip_agility_guard_set_mode(guard, KMIP_AGILITY_MODE_WARN, NULL) == KMIP_STATUS_OK);
    CHECK(create_aes(client, 128, &error) == KMIP_STATUS_OK);
    CHECK(findings[KMIP_AGILITY_FINDING_REFUSED] == 2);
    /* Without a listener, nothing is counted. */
    CHECK(kmip_agility_guard_on_finding(guard, NULL, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(create_aes(client, 128, &error) == KMIP_STATUS_OK);
    CHECK(findings[KMIP_AGILITY_FINDING_REFUSED] == 2);
    CHECK(kmip_agility_guard_on_finding(guard, count, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_set_mode(guard, KMIP_AGILITY_MODE_ENFORCE, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_guard_set_mode(guard, 9, NULL) == KMIP_STATUS_INVALID_ARGUMENT);

    /* A key by recipe. */
    kmip_agility_created created = {0};
    kmip_agility_error *refused = NULL;
    CHECK(kmip_agility_create_key(client, guard, "payments-dek", "orders", &created, &refused,
                                  &error) == KMIP_STATUS_OK);
    CHECK(created.unique_identifier != NULL && created.public_key == NULL);
    kmip_agility_created_free(&created);

    /* Made, but its identifier cannot be copied: a failure, not a null. */
    out_of_memory = 1;
    CHECK(kmip_agility_create_key(client, guard, "payments-dek", "lost", &created, &refused,
                                  &error) == KMIP_STATUS_INTERNAL);
    out_of_memory = 0;
    CHECK(created.unique_identifier == NULL && refused == NULL && error == NULL);

    /* A recipe no policy has: refused before anything is sent. */
    CHECK(kmip_agility_create_key(client, guard, "nothing", "x", &created, &refused, &error)
          == KMIP_STATUS_REFUSED);
    CHECK(refused != NULL && error == NULL);
    CHECK(strstr(kmip_agility_error_message(refused), "nothing") != NULL);
    kmip_agility_error_free(refused);

    /* A pair: the request, with its three lists. */
    kmip_agility_key_request pair = KMIP_AGILITY_KEY_REQUEST_INIT;
    CHECK(kmip_agility_guard_key_request(guard, "payments-signing", "signer",
                                         kmip_client_version(client), &pair, NULL)
          == KMIP_STATUS_OK);
    CHECK(pair.kind == KMIP_AGILITY_KEY_PAIR);
    CHECK(pair.attributes != NULL && pair.private_key_attributes != NULL
          && pair.public_key_attributes != NULL);
    kmip_agility_key_request_free(&pair);
    CHECK(pair.attributes == NULL);

    /* The decision itself, for a message that is not one. */
    kmip_agility_decision decision = KMIP_AGILITY_DECISION_INIT;
    const uint8_t junk[] = {1, 2, 3};
    CHECK(kmip_agility_guard_decide(guard, junk, sizeof junk, &decision, NULL)
          == KMIP_STATUS_INVALID_ARGUMENT);
    kmip_agility_decision_free(&decision);

    kmip_client_free(client);
    kmip_agility_guard_free(guard);
}

int main(void)
{
    CHECK(kmip_agility_abi_version() == KMIP_AGILITY_ABI_VERSION);
    policies();
    signatures();
    guard();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("agility: ok\n");
    return 0;
}
