/*
 * The life of a key: create it, find it by name, put it in use, rotate it,
 * retire it and destroy it.
 *
 * A key on a KMIP server has a *state*. It is created Pre-Active (nobody
 * can use it yet), becomes Active, and must be revoked (Deactivated or
 * Compromised) before it can be destroyed. The server enforces the order.
 *
 *   ./key_lifecycle
 */

#include "common.h"

static kmip_status print_state(kmip_client *client, const char *key, kmip_error **error)
{
    /*
     * Ask for the attributes wanted, by tag; without any, the server
     * returns all of them. An *Attribute Reference* is an item: an
     * Enumeration whose value is the tag of the attribute.
     */
    kmip_item *state = kmip_item_enumeration(KMIP_TAG_ATTRIBUTE_REFERENCE, KMIP_TAG_STATE);
    const kmip_item *const wanted[] = {state};
    kmip_get_attributes_request request = KMIP_GET_ATTRIBUTES_REQUEST_INIT;
    request.unique_identifier.text = key;
    request.attribute_references.items = wanted;
    request.attribute_references.count = 1;
    kmip_get_attributes_response read = KMIP_GET_ATTRIBUTES_RESPONSE_INIT;
    kmip_status status = kmip_get_attributes(client, &request, &read, error);
    if (status == KMIP_STATUS_OK) {
        uint32_t value = 0;
        if (kmip_item_get_enumeration(kmip_attributes_get(read.attributes, KMIP_TAG_STATE),
                                      &value)) {
            printf("state: %s\n", common_value_name(KMIP_TAG_STATE, value));
        }
    }
    kmip_response_free(&read);
    kmip_item_free(state);
    return status;
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    char name[64];
    common_unique_name(name, sizeof name, "lifecycle");
    /* The two keys of this example; null until the server has made them. */
    char *key = NULL;
    char *rotated = NULL;
    kmip_status status;

    /*
     * 1. Create. The server makes the key; it never has to leave it. The
     *    usage mask says what the key may do, and the server refuses the
     *    rest. The attributes of the key are a list, built one by one: the
     *    tag says which attribute, the function which type its value has.
     */
    kmip_attributes *attributes = kmip_attributes_new();
    bool added = true;
    added &= kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                             KMIP_CRYPTOGRAPHIC_ALGORITHM_AES);
    added &= kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 256);
    added &= kmip_attributes_add_name(attributes, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    added &= kmip_attributes_add_mask(
        attributes, KMIP_TAG_CRYPTOGRAPHIC_USAGE_MASK,
        KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
    if (!added) {
        fprintf(stderr, "could not build the attributes of the key\n");
        exit(EXIT_FAILURE);
    }
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    create.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    create.attributes = attributes;
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    status = kmip_create(client, &create, &created, error);
    /* What a request points to is only read during the call. */
    kmip_attributes_free(attributes);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* The identifier belongs to the response: copy it to keep it. */
    key = common_copy(created.unique_identifier.text);
    kmip_response_free(&created);
    printf("created %s\n", key);

    /*
     * 2. Find it again. A program usually keeps the name, not the
     *    identifier the server chose. Locate takes the attributes the
     *    objects wanted have.
     */
    kmip_attributes *named = kmip_attributes_new();
    kmip_attributes_add_name(named, name, KMIP_NAME_TYPE_UNINTERPRETED_TEXT_STRING);
    kmip_locate_request locate = KMIP_LOCATE_REQUEST_INIT;
    locate.attributes = named;
    kmip_locate_response found = KMIP_LOCATE_RESPONSE_INIT;
    status = kmip_locate(client, &locate, &found, error);
    kmip_attributes_free(named);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    for (size_t i = 0; i < found.unique_identifiers.count; i++) {
        printf("found by name: %s\n", found.unique_identifiers.items[i].text);
    }
    kmip_response_free(&found);

    /* 3. Activate: from now on the key can be used. */
    kmip_activate_request activate = KMIP_ACTIVATE_REQUEST_INIT;
    activate.unique_identifier.text = key;
    kmip_activate_response activated = KMIP_ACTIVATE_RESPONSE_INIT;
    status = kmip_activate(client, &activate, &activated, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    kmip_response_free(&activated);
    status = print_state(client, key, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }

    /*
     * 4. Rotate: a new key with the same attributes replaces this one. The
     *    server links the two, so the old one can still decrypt old data.
     */
    kmip_re_key_request re_key = KMIP_RE_KEY_REQUEST_INIT;
    re_key.unique_identifier.text = key;
    kmip_re_key_response replaced = KMIP_RE_KEY_RESPONSE_INIT;
    status = kmip_re_key(client, &re_key, &replaced, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    rotated = common_copy(replaced.unique_identifier.text);
    kmip_response_free(&replaced);
    printf("rotated: %s is replaced by %s\n", key, rotated);

    /* 5. Retire both. Revoking says why; an active key cannot be destroyed. */
    const char *const both[] = {key, rotated};
    for (size_t i = 0; i < 2 && status == KMIP_STATUS_OK; i++) {
        kmip_item *reason = common_revocation_reason("the example is over");
        kmip_revoke_request revoke = KMIP_REVOKE_REQUEST_INIT;
        revoke.unique_identifier.text = both[i];
        revoke.revocation_reason = reason;
        kmip_revoke_response revoked = KMIP_REVOKE_RESPONSE_INIT;
        /* The replacement may not have been activated by the server. */
        if (kmip_revoke(client, &revoke, &revoked, NULL) == KMIP_STATUS_OK) {
            kmip_response_free(&revoked);
        }
        kmip_item_free(reason);

        kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
        destroy.unique_identifier.text = both[i];
        kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
        status = kmip_destroy(client, &destroy, &destroyed, error);
        if (status == KMIP_STATUS_OK) {
            printf("destroyed %s\n", both[i]);
            kmip_response_free(&destroyed);
        }
    }

done:
    if (status != KMIP_STATUS_OK) {
        /* Something failed on the way: leave nothing behind all the same. */
        common_retire(client, key);
        common_retire(client, rotated);
    }
    free(key);
    free(rotated);
    return status;
}

int main(void)
{
    return common_run(example);
}
