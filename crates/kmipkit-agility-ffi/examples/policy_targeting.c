/*
 * Which policies each program is given: the central server's clients.yaml,
 * by the Common Name of each program's certificate. A policy given to the
 * program reaches it (Put), and one no longer given is taken away (Notify,
 * then the program reads its set again).
 *
 * The argument is a folder that does not exist yet: the example makes it,
 * writes the policies in it, and leaves it, as the server does with its
 * state (.state).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/policy_targeting targeting
 *
 * The variables are those of central.c: those of every example, and
 * CENTRAL_CERT and CENTRAL_KEY, the central server's certificate for
 * localhost and its key, signed by the authority of KMIP_CA.
 */

#include "agility_common.h"

/* A second policy, besides the sample. */
static const char ORDERS[] =
    "format: 1\n"
    "name: orders\n"
    "rules:\n"
    "  - rule: no-rc4\n"
    "    operations: [Create]\n"
    "    field: Cryptographic Algorithm\n"
    "    deny: [RC4]\n";

/* [assign] */
/* The assignments: the programs whose Common Name starts with "pay-" are
 * given `pay`; every other program, `others`. The first line that matches
 * decides. */
static bool assign(const char *folder, const char *pay, const char *others)
{
    char text[512];
    snprintf(text, sizeof text,
             "format: 1\n"
             "clients:\n"
             "  - cn: pay-*\n"
             "    policies: [%s]\n"
             "  - cn: \"*\"\n"
             "    policies: [%s]\n",
             pay, others);
    return agility_write(folder, "clients.yaml", text);
}
/* [/assign] */

/* Says which policies the guard applies: taken at once, since the store may
 * change them meanwhile. */
static void given(const kmip_agility_guard *guard)
{
    kmip_agility_stored *policies = NULL;
    if (kmip_agility_guard_policies(guard, &policies, NULL) != KMIP_STATUS_OK) {
        return;
    }
    printf("given: [");
    for (size_t index = 0; index < kmip_agility_stored_count(policies); index++) {
        printf("%s\"%s\"", index > 0 ? ", " : "",
               kmip_agility_policy_name(kmip_agility_stored_policy(policies, index)));
    }
    printf("]\n");
    kmip_agility_stored_free(policies);
}

/* Waits for the store to tell a change of `kind`. */
static bool expect(struct agility_service *service, uint32_t kind)
{
    struct agility_told_change change;
    if (!agility_next_change(&service->told, &change)) {
        return false;
    }
    printf("the store: \"%s\" %s: %s\n", change.policy, agility_change_name(change.kind),
           change.message);
    if (change.kind != kind) {
        fprintf(stderr, "error: expected %s\n", agility_change_name(kind));
        return false;
    }
    return true;
}

static bool run(struct agility_service *service, const char *folder)
{
    /* [targeting] */
    /* The program: its certificate is that of KMIP_CERT, whose Common Name
     * does not start with "pay-": it is given payments only. */
    given(service->guard);

    /* Every program is given orders too: the server sends it. */
    if (!assign(folder, "payments, orders", "payments, orders")
        || !expect(service, KMIP_AGILITY_CHANGE_APPLIED)) {
        return false;
    }
    given(service->guard);

    /* And then no longer: the server tells the program, which reads its set
     * again, and stops applying it. */
    if (!assign(folder, "payments, orders", "payments")
        || !expect(service, KMIP_AGILITY_CHANGE_WITHDRAWN)) {
        return false;
    }
    given(service->guard);
    /* [/targeting] */
    return true;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <a folder to make>\n", argv[0]);
        return 2;
    }
    const char *folder = argv[1];
    if (portable_mkdir(folder) != 0) {
        fprintf(stderr, "error: the folder %s cannot be made: is it there already?\n", folder);
        return EXIT_FAILURE;
    }
    char *payments = agility_read(AGILITY_SAMPLE);
    bool written = agility_write(folder, "payments.yaml", payments)
                   && agility_write(folder, "orders.yaml", ORDERS)
                   && assign(folder, "payments, orders", "payments");
    free(payments);
    if (!written) {
        fprintf(stderr, "error: the policies were not written: run from the repository\n");
        return EXIT_FAILURE;
    }
    struct agility_service service;
    bool good = agility_service_start(&service, folder) && run(&service, folder);
    agility_service_stop(&service);
    return good ? EXIT_SUCCESS : EXIT_FAILURE;
}
