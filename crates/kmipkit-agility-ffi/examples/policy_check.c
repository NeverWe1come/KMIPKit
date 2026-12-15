/*
 * Whether a KMS can make the keys of a policy, before the policy is
 * published: asked by the program of its own KMS, and by a central server
 * of the KMSs each program registered. The KMS is sent a Query and nothing
 * else, and no program applies the policy.
 *
 * The folder is the first argument, and the variables are those of the
 * example central.c. The answers are JSON, whose format is in
 * kmipkit_agility.h: a program reads them with a JSON library.
 */

#include "common.h"

#include "kmipkit_agility.h"

/* The policy its author thinks of publishing. */
static const char *NEXT =
    "format: 1\n"
    "name: next\n"
    "recipes:\n"
    "  next-dek:\n"
    "    object_type: Symmetric Key\n"
    "    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}\n"
    "  next-legacy:\n"
    "    object_type: Symmetric Key\n"
    "    attributes: {Cryptographic Algorithm: Twofish, Cryptographic Length: 256}\n"
    "  next-signing:\n"
    "    object_type: Key Pair\n"
    "    attributes: {Cryptographic Algorithm: ML-DSA-65}\n";

/* A connection to `host`, with the certificates of the environment. */
static kmip_agility_connection connection_to(const char *host, uint16_t port)
{
    const kmip_options options = common_options();
    kmip_agility_connection connection = KMIP_AGILITY_CONNECTION_INIT;
    connection.host = host != NULL ? host : options.host;
    connection.port = host != NULL ? port : options.port;
    connection.ca_file = options.ca_file;
    connection.certificate_file = options.certificate_file;
    connection.key_file = options.key_file;
    return connection;
}

/* Without a central server: the KMS of this program. */
static kmip_status check_alone(kmip_client *client, kmip_agility_error **problem,
                               kmip_error **error)
{
    /* [alone] */
    kmip_agility_policy *policy = NULL;
    char *report = NULL;
    kmip_status status = kmip_agility_policy_from_yaml(NEXT, &policy, problem);
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_policy_check(client, policy, &report, problem, error);
    }
    if (status == KMIP_STATUS_OK) {
        printf("this program's KMS: %s\n", report);
    }
    kmip_agility_string_free(report);
    kmip_agility_policy_free(policy);
    /* [/alone] */
    return status;
}

/* A program that listens to the central server, and the server asking it. */
static kmip_status check_programs(const kmip_agility_central *central, kmip_agility_store **store,
                                  kmip_agility_guard **guard, kmip_agility_error **problem)
{
    const kmip_agility_connection to_central =
        connection_to("localhost", kmip_agility_central_port(central));
    kmip_agility_source *source = NULL;
    kmip_status status = kmip_agility_source_central(&to_central, &source, problem);
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_new(source, NULL, store, problem);
    }
    /* [ask] */
    /* The program says which of its KMSs may be checked: here two names for
     * one KMS. */
    const kmip_agility_connection kms = connection_to(NULL, 0);
    const char *names[] = {"main", "backup"};
    for (size_t index = 0; index < 2 && status == KMIP_STATUS_OK; index++) {
        status = kmip_agility_store_check_with(*store, names[index], &kms, problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_guard(*store, KMIP_AGILITY_MODE_ENFORCE, guard, problem);
    }
    /* The server asks every program, for 30 seconds at most. Just started,
     * the program may not listen yet: asked again, for 10 seconds. */
    char *answers = NULL;
    for (int tries = 0; tries < 100 && status == KMIP_STATUS_OK; tries++) {
        kmip_agility_string_free(answers);
        answers = NULL;
        status = kmip_agility_central_check(central, NEXT, "*", 30000, &answers, problem);
        if (answers != NULL && strstr(answers, "\"checked\"") != NULL) {
            break;
        }
        const struct timespec pause = {0, 100000000L};
        nanosleep(&pause, NULL);
    }
    if (status == KMIP_STATUS_OK && strstr(answers, "\"checked\"") == NULL) {
        status = KMIP_STATUS_TIMEOUT;
    }
    if (status == KMIP_STATUS_OK) {
        printf("the programs' KMSs: %s\n", answers);
        printf("trouble: %s\n", strstr(answers, "\"trouble\":true") != NULL ? "yes" : "no");
    }
    kmip_agility_string_free(answers);
    /* [/ask] */
    return status;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: policy_check <the server's folder>\n");
        return EXIT_FAILURE;
    }
    kmip_agility_central_options options = KMIP_AGILITY_CENTRAL_OPTIONS_INIT;
    options.folder = argv[1];
    options.certificate_file = common_variable("CENTRAL_CERT");
    options.key_file = common_variable("CENTRAL_KEY");
    options.ca_file = common_variable("KMIP_CA");
    options.address = "127.0.0.1:0";
    kmip_agility_central *central = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *problem = NULL;
    const kmip_options own = common_options();
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&own, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = check_alone(client, &problem, &error);
    }
    kmip_client_free(client);
    if (error != NULL) {
        return common_report(status, error);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_central_start(&options, &central, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = check_programs(central, &store, &guard, &problem);
    }
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n",
                problem != NULL ? kmip_agility_error_message(problem)
                                : "the program does not listen to the server");
        kmip_agility_error_free(problem);
    }
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    kmip_agility_central_free(central);
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : EXIT_FAILURE;
}
