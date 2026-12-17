/*
 * Envelope encryption: seal data here with a key of its own, used once,
 * that a key of the KMS protects. The KMS sees 32 bytes per message, never
 * the data, and its key never leaves it.
 *
 * The context ("table=users;column=iban") is not stored: data opens only
 * with the context it was sealed with. docs/envelope.md says when to use
 * this, and how.
 *
 *   ./envelope
 */

#include "common.h"

static kmip_status example(kmip_client *client, const char *key, kmip_error **error)
{
    const char iban[] = "ES91 2100 0418 4502 0005 1332";
    const char context[] = "table=users;column=iban";
    kmip_envelope *envelope = NULL;
    kmip_buffer sealed = KMIP_BUFFER_INIT;
    kmip_buffer opened = KMIP_BUFFER_INIT;
    kmip_sealed_info *info = NULL;

    kmip_status status = kmip_envelope_new(key, &envelope, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    /* One Encrypt of the KMS: it encrypts the data key, not the data. */
    status = kmip_envelope_seal(envelope, client, (const uint8_t *)iban, sizeof iban - 1,
                                (const uint8_t *)context, sizeof context - 1, &sealed, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    /* What the sealed data says of itself, without the KMS. */
    status = kmip_envelope_info(sealed.data, sealed.len, &info, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    printf("%zu bytes sealed to %zu, under the KMS key %s\n", sizeof iban - 1, sealed.len,
           strcmp(info->key, key) == 0 ? "created here" : info->key);

    /* One Decrypt of the KMS; the data is erased when the buffer is freed. */
    status = kmip_envelope_open(envelope, client, sealed.data, sealed.len,
                                (const uint8_t *)context, sizeof context - 1, &opened, error);
    if (status != KMIP_STATUS_OK) {
        goto done;
    }
    printf("opened: %.*s\n", (int)opened.len, (const char *)opened.data);

    /* With another context it does not open: KMIP_STATUS_INTEGRITY. */
    const char other[] = "table=users;column=name";
    kmip_buffer refused = KMIP_BUFFER_INIT;
    kmip_error *refusal = NULL;
    kmip_status moved = kmip_envelope_open(envelope, client, sealed.data, sealed.len,
                                           (const uint8_t *)other, sizeof other - 1, &refused,
                                           &refusal);
    printf("with another context: %s\n", kmip_status_name(moved));
    kmip_error_free(refusal);
    kmip_buffer_free(&refused);
    if (moved != KMIP_STATUS_INTEGRITY) {
        fprintf(stderr, "sealed data opened with another context\n");
        exit(EXIT_FAILURE);
    }

done:
    kmip_sealed_info_free(info);
    kmip_buffer_free(&opened);
    kmip_buffer_free(&sealed);
    kmip_envelope_free(envelope);
    return status;
}

static kmip_status with_key(kmip_client *client, kmip_error **error)
{
    char name[64];
    common_unique_name(name, sizeof name, "envelope");
    char *key = NULL;
    kmip_status status = common_create_aes_key(
        client, name, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT | KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT,
        &key, error);
    if (status != KMIP_STATUS_OK) {
        return status;
    }
    status = common_activate(client, key, error);
    if (status == KMIP_STATUS_OK) {
        status = example(client, key, error);
    }
    common_retire(client, key);
    free(key);
    return status;
}

int main(void)
{
    return common_run(with_key);
}
