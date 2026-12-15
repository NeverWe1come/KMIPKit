/*
 * The store of kmipkit-agility used from C: from a folder that changes
 * while the program runs, and from a KMIP server. tests/c.rs runs it with
 * the sanitizers, after it registered on the fake server the Opaque Object
 * "payments" with a policy of serial 5.
 *
 * The environment: KMIP_TEST_FOLDER (an empty folder of the program's),
 * KMIP_TEST_PORT, KMIP_TEST_CA, KMIP_TEST_CERT, KMIP_TEST_KEY.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static const char *VERSION_1 = "format: 1\nname: payments\nserial: 1\n"
                               "rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n"
                               "    deny: [DES]\n";
static const char *VERSION_2 = "format: 1\nname: payments\nserial: 2\n"
                               "rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n"
                               "    deny: [DES, 3DES]\n";
static const char *INVALID = "format: 1\nname: payments\nserial: 3\n"
                             "rules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n";

static void write_policy(const char *text)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/payments.yaml", getenv("KMIP_TEST_FOLDER"));
    FILE *file = fopen(path, "w");
    CHECK(file != NULL);
    if (file != NULL) {
        fputs(text, file);
        fclose(file);
    }
}

static int seen[8];

static void count(void *user, const kmip_agility_change *change)
{
    (void)user;
    CHECK(strcmp(change->policy, "payments") == 0);
    if (change->kind < 8) {
        seen[change->kind]++;
    }
}

/* The serial of the one policy a guard has in force. */
static uint64_t serial_in_force(const kmip_agility_guard *guard)
{
    kmip_agility_policy *policy = NULL;
    CHECK(kmip_agility_guard_policy(guard, 0, &policy, NULL) == KMIP_STATUS_OK);
    uint64_t serial = kmip_agility_policy_serial(policy);
    kmip_agility_policy_free(policy);
    return serial;
}

/* What one refresh changed: how many, and the kind of the first. */
static size_t refresh(const kmip_agility_store *store, uint32_t *kind)
{
    kmip_agility_changes *changes = NULL;
    CHECK(kmip_agility_store_refresh(store, &changes, NULL) == KMIP_STATUS_OK);
    size_t count = kmip_agility_changes_count(changes);
    if (count > 0) {
        *kind = kmip_agility_changes_at(changes, 0)->kind;
        CHECK(strcmp(kmip_agility_changes_at(changes, 0)->policy, "payments") == 0);
    }
    CHECK(kmip_agility_changes_at(changes, count) == NULL);
    kmip_agility_changes_free(changes);
    return count;
}

static void folder(void)
{
    write_policy(VERSION_1);
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_folder(getenv("KMIP_TEST_FOLDER"), &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_on_change(store, count, NULL, NULL) == KMIP_STATUS_OK);

    kmip_agility_guard *guard = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, NULL)
          == KMIP_STATUS_OK);
    CHECK(seen[KMIP_AGILITY_CHANGE_APPLIED] == 1);
    CHECK(serial_in_force(guard) == 1);

    kmip_agility_stored *stored = NULL;
    CHECK(kmip_agility_store_policies(store, &stored, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_stored_count(stored) == 1);
    CHECK(strcmp(kmip_agility_policy_name(kmip_agility_stored_policy(stored, 0)), "payments") == 0);
    CHECK(strlen(kmip_agility_stored_fingerprint(stored, 0)) == 64);
    CHECK(kmip_agility_stored_policy(stored, 1) == NULL);
    /* A copy outlives the list. */
    kmip_agility_policy *kept = kmip_agility_policy_clone(kmip_agility_stored_policy(stored, 0));
    kmip_agility_stored_free(stored);
    CHECK(kept != NULL && strcmp(kmip_agility_policy_name(kept), "payments") == 0);
    kmip_agility_policy_free(kept);
    CHECK(kmip_agility_policy_clone(NULL) == NULL);

    uint32_t kind = 0;
    CHECK(refresh(store, &kind) == 0);

    /* A new version: in force in the guard the program already has. */
    write_policy(VERSION_2);
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_APPLIED);
    CHECK(serial_in_force(guard) == 2);
    CHECK(seen[KMIP_AGILITY_CHANGE_APPLIED] == 2);

    /* An invalid one: reported, and the previous one stays. */
    write_policy(INVALID);
    CHECK(refresh(store, &kind) == 1 && kind == KMIP_AGILITY_CHANGE_INVALID);
    CHECK(serial_in_force(guard) == 2);

    /* Without the store, the guard keeps what it has. */
    kmip_agility_store_free(store);
    CHECK(serial_in_force(guard) == 2);
    kmip_agility_guard_free(guard);
}

static void mistakes(void)
{
    /* An option that names nothing: the source is taken all the same. */
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_folder(getenv("KMIP_TEST_FOLDER"), &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store_options options = KMIP_AGILITY_STORE_OPTIONS_INIT;
    options.when_unavailable = 9;
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, &options, &store, NULL) == KMIP_STATUS_INVALID_ARGUMENT);

    /* A folder that does not exist: the first guard says so. */
    CHECK(kmip_agility_source_folder("/nonexistent/kmipkit", &source, NULL) == KMIP_STATUS_OK);
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *error = NULL;
    CHECK(kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &error)
          == KMIP_AGILITY_STATUS_UNAVAILABLE);
    CHECK(kmip_agility_error_status(error) == KMIP_AGILITY_STATUS_UNAVAILABLE);
    kmip_agility_error_free(error);
    kmip_agility_store_free(store);

    /* A profile the library does not have. */
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.host = "localhost";
    connection.certificate_file = "client.pem";
    connection.key_file = "client.key";
    connection.profile_product = "Nothing";
    connection.profile_version = "1.0";
    const char *names[] = {"payments"};
    CHECK(kmip_agility_source_kmip(&connection, names, 1, &source, NULL)
          == KMIP_STATUS_CONFIGURATION);
}

static void kmip(void)
{
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.host = "localhost";
    connection.port = (uint16_t)atoi(getenv("KMIP_TEST_PORT"));
    connection.ca_file = getenv("KMIP_TEST_CA");
    connection.certificate_file = getenv("KMIP_TEST_CERT");
    connection.key_file = getenv("KMIP_TEST_KEY");
    connection.version = KMIP_VERSION_2_1;
    const char *names[] = {"payments"};
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_kmip(&connection, names, 1, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store_options options = KMIP_AGILITY_STORE_OPTIONS_INIT;
    options.when_unavailable = KMIP_AGILITY_UNAVAILABLE_REFUSE;
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, &options, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *error = NULL;
    kmip_status status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "guard: %s\n", kmip_agility_error_message(error));
        kmip_agility_error_free(error);
    }
    CHECK(status == KMIP_STATUS_OK);
    CHECK(guard != NULL && serial_in_force(guard) == 5);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
}

int main(void)
{
    folder();
    mistakes();
    kmip();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("store: ok\n");
    return 0;
}
