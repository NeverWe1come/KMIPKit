/*
 * The central server of kmipkit-agility used from C, and a store of the
 * same program connected to it: the folder checked, the server started,
 * the policy given to the client "client" (the Common Name of the test
 * certificate), deprecated and restored. tests/c.rs runs it with the
 * sanitizers.
 *
 * The environment: KMIP_TEST_FOLDER (an empty folder of the program's),
 * KMIP_TEST_CA, KMIP_TEST_CERT, KMIP_TEST_KEY (the client's),
 * KMIP_TEST_SERVER_CERT, KMIP_TEST_SERVER_KEY.
 */

/* nanosleep */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

/* The server does not wait for the threads of its connections, nor the
 * store for the one of its connection to the server: they end once their
 * connection closes. A moment for them to end before the program does, so
 * that the leak checker does not count what they still hold. */
static void pause_ms(long milliseconds)
{
    struct timespec wait = {milliseconds / 1000, (milliseconds % 1000) * 1000000L};
    nanosleep(&wait, NULL);
}

static void write_file(const char *name, const char *text)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", getenv("KMIP_TEST_FOLDER"), name);
    FILE *file = fopen(path, "w");
    CHECK(file != NULL);
    if (file != NULL) {
        fputs(text, file);
        fclose(file);
    }
}

/* How many lines kmip_agility_validate gives for `folder`. */
static size_t mistakes(const char *folder)
{
    kmip_agility_strings *found = NULL;
    CHECK(kmip_agility_validate(folder, NULL, NULL, 0, NULL, &found, NULL) == KMIP_STATUS_OK);
    size_t count = kmip_agility_strings_count(found);
    for (size_t index = 0; index < count; index++) {
        fprintf(stderr, "validate: %s\n", kmip_agility_strings_at(found, index));
    }
    kmip_agility_strings_free(found);
    return count;
}

/* The serial of the one policy in force in `guard`, 0 if there is none. */
static uint64_t in_force(const kmip_agility_store *store, const kmip_agility_guard *guard)
{
    kmip_agility_changes *changes = NULL;
    CHECK(kmip_agility_store_refresh(store, &changes, NULL) == KMIP_STATUS_OK);
    kmip_agility_changes_free(changes);
    if (kmip_agility_guard_policy_count(guard) == 0) {
        return 0;
    }
    kmip_agility_policy *policy = NULL;
    CHECK(kmip_agility_guard_policy(guard, 0, &policy, NULL) == KMIP_STATUS_OK);
    uint64_t serial = kmip_agility_policy_serial(policy);
    kmip_agility_policy_free(policy);
    return serial;
}

/* Has the server read the folder again, and is `name` the one new version? */
static int refreshed(const kmip_agility_central *central, const char *name)
{
    kmip_agility_strings *names = NULL;
    CHECK(kmip_agility_central_refresh(central, &names, NULL) == KMIP_STATUS_OK);
    int one = kmip_agility_strings_count(names) == 1
              && strcmp(kmip_agility_strings_at(names, 0), name) == 0;
    kmip_agility_strings_free(names);
    return one;
}

int main(void)
{
    const char *folder = getenv("KMIP_TEST_FOLDER");
    write_file("payments.yaml", "format: 1\nname: payments\nserial: 1\n"
                                "rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n"
                                "    deny: [DES]\n");
    write_file("clients.yaml",
               "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
    CHECK(mistakes(folder) == 0);
    fprintf(stderr, "(a mistake is expected next)\n");
    CHECK(mistakes("/nonexistent/kmipkit") >= 1);

    kmip_agility_central_options options = KMIP_AGILITY_CENTRAL_OPTIONS_INIT;
    options.folder = folder;
    options.certificate_file = getenv("KMIP_TEST_SERVER_CERT");
    options.key_file = getenv("KMIP_TEST_SERVER_KEY");
    options.ca_file = getenv("KMIP_TEST_CA");
    options.address = "127.0.0.1:0";
    kmip_agility_central *central = NULL;
    kmip_agility_error *error = NULL;
    kmip_status status = kmip_agility_central_start(&options, &central, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "start: %s\n", kmip_agility_error_message(error));
        kmip_agility_error_free(error);
        return 1;
    }
    CHECK(kmip_agility_central_port(central) != 0);
    CHECK(strncmp(kmip_agility_central_address(central), "127.0.0.1:", 10) == 0);

    /* A store of this program, given what clients.yaml gives "client". */
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.host = "localhost";
    connection.port = kmip_agility_central_port(central);
    connection.ca_file = getenv("KMIP_TEST_CA");
    connection.certificate_file = getenv("KMIP_TEST_CERT");
    connection.key_file = getenv("KMIP_TEST_KEY");
    kmip_agility_source *source = NULL;
    CHECK(kmip_agility_source_central(&connection, &source, NULL) == KMIP_STATUS_OK);
    kmip_agility_store *store = NULL;
    CHECK(kmip_agility_store_new(source, NULL, &store, NULL) == KMIP_STATUS_OK);
    kmip_agility_guard *guard = NULL;
    status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "guard: %s\n", kmip_agility_error_message(error));
        kmip_agility_error_free(error);
        error = NULL;
    }
    CHECK(status == KMIP_STATUS_OK);
    CHECK(in_force(store, guard) == 1);

    /* Deprecated: no longer applied. */
    char *written = NULL;
    CHECK(kmip_agility_deprecate(folder, "payments", NULL, &written, NULL) == KMIP_STATUS_OK);
    CHECK(written != NULL && strstr(written, "payments.yaml") != NULL);
    kmip_agility_string_free(written);
    CHECK(refreshed(central, "payments"));
    CHECK(in_force(store, guard) == 0);

    /* Restored: applied again, a later serial. */
    CHECK(kmip_agility_restore(folder, "payments", NULL, NULL, NULL) == KMIP_STATUS_OK);
    CHECK(refreshed(central, "payments"));
    CHECK(in_force(store, guard) == 3);

    /* A policy that is not there. */
    CHECK(kmip_agility_deprecate(folder, "nothing", NULL, NULL, &error)
          == KMIP_AGILITY_STATUS_FAILED);
    kmip_agility_error_free(error);

    char *json = NULL;
    CHECK(kmip_agility_central_status(central, &json, NULL) == KMIP_STATUS_OK);
    CHECK(json != NULL && strstr(json, "\"payments\"") != NULL && strstr(json, "client") != NULL);
    kmip_agility_string_free(json);

    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    pause_ms(300);
    kmip_agility_central_free(central);
    pause_ms(300);
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    printf("central: ok\n");
    return 0;
}
