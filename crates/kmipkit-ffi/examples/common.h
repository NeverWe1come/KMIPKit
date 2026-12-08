/*
 * What every example shares: where the server is, and what to do when a
 * call fails. Not an example itself.
 *
 * The server is named with environment variables, so that the examples run
 * against any KMIP server without editing them:
 *
 *   KMIP_HOST              Host name of the server.            localhost
 *   KMIP_PORT              Port.                               5696
 *   KMIP_CA                PEM file with the authority that    the system's
 *                          signed the server's certificate.
 *   KMIP_CERT, KMIP_KEY    PEM files with the client           none
 *                          certificate and its key.
 *   KMIP_TRACE             Set to anything to print every      off
 *                          message exchanged.
 *
 * Include this file before any other: it asks the C library for the POSIX
 * functions the examples use (getpid, strdup, clock_gettime).
 */

#ifndef KMIPKIT_EXAMPLES_COMMON_H
#define KMIPKIT_EXAMPLES_COMMON_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "kmipkit.h"

/* A variable of the environment, or null if it is not set or is empty. */
static inline const char *common_variable(const char *name)
{
    const char *value = getenv(name);
    return (value != NULL && value[0] != '\0') ? value : NULL;
}

/* The trace function of KMIP_TRACE: every event, as text, to stderr. */
static inline void common_trace(void *user, const kmip_event *event)
{
    (void)user;
    fprintf(stderr, "%s\n", event->text);
}

/*
 * How to connect to the server the environment names. connect.c does the
 * same step by step. The texts belong to the environment: they live as long
 * as the program does.
 */
static inline kmip_options common_options(void)
{
    kmip_options options = KMIP_OPTIONS_INIT;
    const char *host = common_variable("KMIP_HOST");
    options.host = host != NULL ? host : "localhost";
    options.ca_file = common_variable("KMIP_CA");
    if (common_variable("KMIP_CERT") != NULL && common_variable("KMIP_KEY") != NULL) {
        options.certificate_file = common_variable("KMIP_CERT");
        options.key_file = common_variable("KMIP_KEY");
    }
    const char *port = common_variable("KMIP_PORT");
    if (port != NULL) {
        char *end = NULL;
        unsigned long number = strtoul(port, &end, 10);
        if (*end != '\0' || number == 0 || number > 65535) {
            fprintf(stderr, "KMIP_PORT is not a port number: %s\n", port);
            exit(EXIT_FAILURE);
        }
        options.port = (uint16_t)number;
    }
    if (common_variable("KMIP_TRACE") != NULL) {
        options.trace = common_trace;
    }
    return options;
}

/*
 * The name the specification gives to a value of the enumeration that the
 * tag `tag` holds ("Create" for KMIP_TAG_OPERATION and
 * KMIP_OPERATION_CREATE), or "?" for a value the standard does not define
 * (a vendor's own).
 */
static inline const char *common_value_name(uint32_t tag, uint32_t value)
{
    const char *name = kmip_value_name(tag, value);
    return name != NULL ? name : "?";
}

/*
 * Says why a call failed: the kind of error, what happened, what the server
 * gave as its reason if it was the server that refused, and, when the
 * library knows, what may fix it. `error` may be null: the kind is in
 * `status` anyway.
 */
static inline void common_print_error(kmip_status status, const kmip_error *error)
{
    const char *kind = kmip_status_name(status);
    fprintf(stderr, "error (%s): %s\n", kind != NULL ? kind : "?",
            error != NULL ? kmip_error_message(error) : "no details");
    if (error == NULL) {
        return;
    }
    if (kmip_error_result_reason(error) != 0) {
        fprintf(stderr, "result reason: %s\n",
                common_value_name(KMIP_TAG_RESULT_REASON, kmip_error_result_reason(error)));
    }
    if (kmip_error_hint(error) != NULL) {
        fprintf(stderr, "hint: %s\n", kmip_error_hint(error));
    }
}

/* The same, for the end of a program: frees the error, gives the exit code. */
static inline int common_report(kmip_status status, kmip_error *error)
{
    common_print_error(status, error);
    kmip_error_free(error);
    return EXIT_FAILURE;
}

/*
 * What an example is: a function that uses a connection and says how it
 * went. If it fails, it leaves the details in `error` like the library does.
 */
typedef kmip_status (*common_example)(kmip_client *client, kmip_error **error);

/* Connects and runs an example, reporting its error if it fails. */
static inline int common_run(common_example example)
{
    kmip_options options = common_options();
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = example(client, &error);
    }
    kmip_client_free(client);
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}

/*
 * A copy of a text of a response, to keep after the response is freed: the
 * identifier of an object, almost always. The caller frees it with free().
 */
static inline char *common_copy(const char *text)
{
    char *copy = text != NULL ? strdup(text) : NULL;
    if (copy == NULL) {
        fprintf(stderr, "no text to copy, or no memory\n");
        exit(EXIT_FAILURE);
    }
    return copy;
}

/*
 * Why an object is revoked: the *Revocation Reason* structure, which the
 * header does not spell out, built as an item. The examples always give the
 * same code; `message` may be null. The caller frees it with kmip_item_free.
 */
static inline kmip_item *common_revocation_reason(const char *message)
{
    kmip_item *reason = kmip_item_structure(KMIP_TAG_REVOCATION_REASON);
    bool added = kmip_item_add(
        reason, kmip_item_enumeration(KMIP_TAG_REVOCATION_REASON_CODE,
                                      KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION));
    if (message != NULL) {
        added &= kmip_item_add(reason, kmip_item_text(KMIP_TAG_REVOCATION_MESSAGE, message));
    }
    if (!added) {
        fprintf(stderr, "could not build the revocation reason\n");
        exit(EXIT_FAILURE);
    }
    return reason;
}

/*
 * Creates an AES key of 256 bits called `name` that may do what `usage`
 * says (KMIP_CRYPTOGRAPHIC_USAGE_MASK_*). `id` receives its identifier, for
 * the caller to free with free(). key_lifecycle.c does the same step by
 * step.
 */
static inline kmip_status common_create_aes_key(kmip_client *client, const char *name,
                                                uint32_t usage, char **id, kmip_error **error)
{
    kmip_attributes *attributes = kmip_attributes_new();
    bool added = true;
    added &= kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                             KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    added &= kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    added &= kmip_attributes_add_name(attributes, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    added &= kmip_attributes_add_mask(attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK, usage);
    if (!added) {
        fprintf(stderr, "could not build the attributes of the key\n");
        exit(EXIT_FAILURE);
    }

    kmip_create_request request = KMIP_CREATE_REQUEST_INIT;
    request.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    request.attributes = attributes;
    kmip_create_response response = {0};
    kmip_status status = kmip_create(client, &request, &response, error);
    if (status == KMIP_STATUS_OK) {
        *id = common_copy(response.unique_identifier.text);
    }
    kmip_response_free(&response);
    kmip_attributes_free(attributes);
    return status;
}

/* Activates an object: from then on it can be used. */
static inline kmip_status common_activate(kmip_client *client, const char *id, kmip_error **error)
{
    kmip_activate_request request = KMIP_ACTIVATE_REQUEST_INIT;
    request.unique_identifier.text = id;
    kmip_activate_response response = {0};
    kmip_status status = kmip_activate(client, &request, &response, error);
    kmip_response_free(&response);
    return status;
}

/*
 * Removes an object from the server whatever state it is in, so that an
 * example leaves nothing behind. key_lifecycle.c explains the steps. Null
 * is accepted: an object that was never created.
 */
static inline void common_retire(kmip_client *client, const char *id)
{
    if (id == NULL) {
        return;
    }
    /* Only an active object needs revoking: the result does not matter. */
    kmip_item *reason = common_revocation_reason(NULL);
    kmip_revoke_request revoke = KMIP_REVOKE_REQUEST_INIT;
    revoke.unique_identifier.text = id;
    revoke.revocation_reason = reason;
    kmip_revoke_response revoked = {0};
    if (kmip_revoke(client, &revoke, &revoked, NULL) == KMIP_STATUS_OK) {
        kmip_response_free(&revoked);
    }
    kmip_item_free(reason);

    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier.text = id;
    kmip_destroy_response destroyed = {0};
    kmip_error *error = NULL;
    if (kmip_destroy(client, &destroy, &destroyed, &error) == KMIP_STATUS_OK) {
        kmip_response_free(&destroyed);
    } else {
        fprintf(stderr, "could not destroy %s: %s\n", id,
                error != NULL ? kmip_error_message(error) : "no details");
        kmip_error_free(error);
    }
}

/* A name no other run of the examples uses, written into `name`. */
static inline void common_unique_name(char *name, size_t size, const char *what)
{
    snprintf(name, size, "kmipkit-example-%s-%ld", what, (long)getpid());
}

/* Milliseconds of a clock that only goes forward, to measure how long. */
static inline double common_milliseconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec * 1000.0 + (double)now.tv_nsec / 1e6;
}

#endif /* KMIPKIT_EXAMPLES_COMMON_H */
