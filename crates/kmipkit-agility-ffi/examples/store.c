/*
 * Keep a policy in a folder and change it while the program runs: a store
 * reads it and puts each valid new version in force in its guards; an
 * invalid one is reported and the previous one stays. The program never
 * reads the policy itself. The first version is
 * docs/agility/samples/payments.yaml (or the file given as the first
 * argument), copied into a folder of the example's own. The server is
 * named as for every example (common.h).
 *
 *     make -C crates/kmipkit-agility-ffi/examples
 *     crates/kmipkit-agility-ffi/examples/store
 */

#include "common.h"

#include "kmipkit_agility.h"

/* [told] */
/* What the store does: a real program logs it. */
static void told(void *user, const kmip_agility_change *change)
{
    (void)user;
    if (change->kind == KMIP_AGILITY_CHANGE_APPLIED) {
        printf("the store put a new version of %s in force\n", change->policy);
    } else {
        printf("the store says of %s: %s\n", change->policy, change->message);
    }
}
/* [/told] */

/* The text of a file, for the caller to free; null if it cannot be read. */
static char *read_text(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    char *text = calloc(1, 65536);
    if (text != NULL) {
        size_t read = fread(text, 1, 65535, file);
        text[read] = '\0';
    }
    fclose(file);
    return text;
}

/* Writes the policy of the folder: payments.yaml. */
static void write_policy(const char *path, const char *text)
{
    FILE *file = fopen(path, "wb");
    if (file != NULL) {
        fputs(text, file);
        fclose(file);
    }
}

/* `text` with `from` replaced by `to`, once, for the caller to free. */
static char *replaced(const char *text, const char *from, const char *to)
{
    const char *at = strstr(text, from);
    size_t before = at != NULL ? (size_t)(at - text) : strlen(text);
    size_t after = at != NULL ? strlen(at + strlen(from)) : 0;
    char *result = calloc(1, before + strlen(to) + after + 1);
    if (result != NULL && at != NULL) {
        memcpy(result, text, before);
        memcpy(result + before, to, strlen(to));
        memcpy(result + before + strlen(to), at + strlen(from), after);
    } else if (result != NULL) {
        memcpy(result, text, before);
    }
    return result;
}

/* Makes a key as the recipe "payments-dek" of the version in force says,
 * and removes it. */
static kmip_status make(kmip_client *client, const kmip_agility_guard *guard)
{
    char name[96];
    common_unique_name(name, sizeof name, "dek");
    kmip_agility_created key = {0};
    kmip_agility_error *refused = NULL;
    kmip_error *error = NULL;
    kmip_status status =
        kmip_agility_create_key(client, guard, "payments-dek", name, &key, &refused, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", refused != NULL ? kmip_agility_error_message(refused)
                                                       : kmip_error_message(error));
        kmip_agility_error_free(refused);
        kmip_error_free(error);
        return status;
    }
    printf("made %s as the recipe payments-dek says\n", key.unique_identifier);
    common_retire(client, key.unique_identifier);
    kmip_agility_created_free(&key);
    return KMIP_STATUS_OK;
}

/* Reads the folder again and puts in force what changed: what a store
 * with options.every_ms does on a thread of its own. */
static void refresh(const kmip_agility_store *store)
{
    kmip_agility_changes *changes = NULL;
    if (kmip_agility_store_refresh(store, &changes, NULL) == KMIP_STATUS_OK) {
        kmip_agility_changes_free(changes); /* the listener told them */
    }
}

static int run(const char *folder, const char *path, const char *first)
{
    /* [store] */
    /* 1. A store of the folder, and a guard that applies every policy in it. */
    kmip_agility_source *source = NULL;
    kmip_agility_store *store = NULL;
    kmip_agility_guard *guard = NULL;
    kmip_agility_error *problem = NULL;
    kmip_status status = kmip_agility_source_folder(folder, &source, &problem);
    if (status == KMIP_STATUS_OK) {
        /* The store takes the source. Options null: no thread of its own,
         * the program calls kmip_agility_store_refresh. */
        status = kmip_agility_store_new(source, NULL, &store, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        status = kmip_agility_store_on_change(store, told, NULL, &problem);
    }
    if (status == KMIP_STATUS_OK) {
        /* The first guard reads every policy, and fails if one is invalid. */
        status = kmip_agility_store_guard(store, KMIP_AGILITY_MODE_ENFORCE, &guard, &problem);
    }
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", kmip_agility_error_message(problem));
        kmip_agility_error_free(problem);
        kmip_agility_store_free(store);
        return EXIT_FAILURE;
    }
    /* [/store] */

    kmip_options options = common_options();
    options.request_hook = kmip_agility_hook;
    options.request_hook_user = guard;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = make(client, guard);
    }

    /* 2. A new version, which also refuses ChaCha20: in force at the next
     *    refresh, and the program has not changed. */
    char *stricter = replaced(first, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    if (status == KMIP_STATUS_OK) {
        write_policy(path, stricter);
        refresh(store);
        kmip_attributes *attributes = kmip_attributes_new();
        kmip_create_request chacha = KMIP_CREATE_REQUEST_INIT;
        kmip_create_request_set_symmetric_key(&chacha, attributes,
                                              KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20, 256, &error);
        kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
        status = kmip_create(client, &chacha, &created, &error);
        if (status == KMIP_STATUS_REFUSED) {
            printf("refused, as the new version says: %s\n", kmip_error_message(error));
            kmip_error_free(error);
            error = NULL;
            status = KMIP_STATUS_OK;
        } else if (status == KMIP_STATUS_OK) {
            fprintf(stderr, "the new version did not refuse ChaCha20\n");
            common_retire(client, created.unique_identifier.text);
            status = KMIP_STATUS_INTERNAL;
        }
        kmip_response_free(&created);
        kmip_attributes_free(attributes);
    }

    /* 3. A version with a mistake: reported, and the previous one stays. */
    char *mistaken = replaced(first, "[DES, 3DES, RC4]", "[DES, 3DES, Rc4]");
    if (status == KMIP_STATUS_OK) {
        write_policy(path, mistaken);
        refresh(store);
        status = make(client, guard);
    }
    free(stricter);
    free(mistaken);

    int outcome = EXIT_SUCCESS;
    if (status != KMIP_STATUS_OK) {
        outcome = error != NULL ? common_report(status, error) : EXIT_FAILURE;
    }
    kmip_client_free(client);
    kmip_agility_guard_free(guard);
    kmip_agility_store_free(store);
    return outcome;
}

int main(int argc, char **argv)
{
    char *first = read_text(argc > 1 ? argv[1] : "docs/agility/samples/payments.yaml");
    if (first == NULL) {
        fprintf(stderr, "error: the sample policy cannot be read: run from the repository\n");
        return EXIT_FAILURE;
    }
    /* The folder the policies are kept in; a real program is given one. */
    char folder[96];
    common_unique_name(folder, sizeof folder, "policies");
    char path[160];
    snprintf(path, sizeof path, "%s/payments.yaml", folder);
    if (portable_mkdir(folder) != 0) {
        fprintf(stderr, "error: the folder %s cannot be made: is it of another run?\n", folder);
        free(first);
        return EXIT_FAILURE;
    }
    write_policy(path, first);

    int outcome = run(folder, path, first);

    remove(path);
    portable_rmdir(folder);
    free(first);
    return outcome;
}
