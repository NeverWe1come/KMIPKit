# KMIPKit C Bindings (Stable C11 ABI)

The C binding exposes the full KMIPKit 2.0 / 2.1 / 3.0 client surface through opaque handles, fixed-width types, versioned structs (`struct_size`, `abi_version`), and thread-local error snapshots.

* **[Installation & CMake Integration](docs/installation.md)**
* **[Native Library & Memory Ownership](docs/native-library.md)**
* **[Testing & ABI Consumer Verification](docs/testing.md)**

## Quick Example

Create an AES-256 key with the fluent builder and activate it. Every handle has a `_release` function that accepts `NULL`; handles consumed by a constructor are set to `NULL` (see the comments). Build with `cc -std=c11 -Iinclude example.c -lkmipkit_ffi`.

```c
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kmipkit.h"
#include "kmipkit_fluent.h"

#define SPAN(text) {(const uint8_t *)(text), (uint64_t)strlen(text)}

static kmipkit_transport_input_v1_t pem_file(const char *path) {
    kmipkit_transport_input_v1_t input = {0};
    input.source_kind = KMIPKIT_TRANSPORT_SOURCE_FILE;
    input.encoding = KMIPKIT_TRANSPORT_ENCODING_PEM;
    input.data.data = (const uint8_t *)path;
    input.data.length = (uint64_t)strlen(path);
    return input;
}

int main(void) {
    kmipkit_transport_input_v1_t client_chain[1];
    kmipkit_transport_input_v1_t trust[1];
    kmipkit_transport_config_v1_t transport_input = {0};
    kmipkit_extension_registry_limits_v1_t registry_limits = {0};
    kmipkit_client_extension_registry_t *registry = NULL;
    kmipkit_client_configuration_t *configuration = NULL;
    kmipkit_transport_config_t *transport = NULL;
    kmipkit_client_t *client = NULL;
    kmipkit_codec_limits_t *limits = NULL;
    kmipkit_symmetric_key_builder_t *builder = NULL;
    kmipkit_client_batch_item_response_t *created = NULL;
    kmipkit_client_batch_response_t *activated = NULL;
    kmipkit_unique_identifier_v1_t key_id = {0};
    uint8_t present = 0;
    uint32_t object_type = 0;
    const char *host = "kms.internal.example.com";
    const char *name = "c-app-dek";
    int result = 1;

    client_chain[0] = pem_file("/etc/kmip/client.crt");
    trust[0] = pem_file("/etc/kmip/ca.crt");
    transport_input.struct_size = (uint32_t)sizeof(transport_input);
    transport_input.abi_version = 1;
    transport_input.endpoint_kind = KMIPKIT_TRANSPORT_ENDPOINT_RAW_TLS;
    transport_input.trust_kind = KMIPKIT_TRANSPORT_TRUST_CERTIFICATES;
    transport_input.endpoint = (kmipkit_byte_span_v1_t)SPAN(host);
    transport_input.endpoint_port = 5696;
    transport_input.client_certificates = client_chain;
    transport_input.client_certificate_count = 1;
    transport_input.client_private_key = pem_file("/etc/kmip/client.key");
    transport_input.trust_certificates = trust;
    transport_input.trust_certificate_count = 1;
    transport_input.total_timeout.kind = KMIPKIT_TRANSPORT_TIMEOUT_BOUNDED;
    transport_input.total_timeout.seconds = 15;
    transport_input.max_request_bytes = UINT64_C(8388608);

    registry_limits.struct_size = (uint32_t)sizeof(registry_limits);
    registry_limits.abi_version = 1;
    if (kmipkit_extension_registry_limits_v1_default_values(&registry_limits) != 0 ||
        kmipkit_client_extension_registry_create_v1(NULL, 0, &registry_limits, &registry) != 0 ||
        kmipkit_client_configuration_create(registry, &configuration) != 0) {
        goto cleanup;
    }
    registry = NULL; /* consumed by the configuration */
    if (kmipkit_transport_config_create_v1(&transport_input, &transport) != 0 ||
        kmipkit_client_create(configuration, &transport, &client) != 0) {
        goto cleanup;
    }
    transport = NULL; /* consumed by the client */
    if (kmipkit_codec_limits_defaults(&limits) != 0) {
        goto cleanup;
    }

    /* Create an AES-256 key with the fluent builder. */
    if (kmipkit_symmetric_key_builder_create(&builder) != 0 ||
        kmipkit_symmetric_key_builder_set_algorithm(
            builder, KMIPKIT_ENUMERATION_CRYPTOGRAPHIC_ALGORITHM_AES) != 0 ||
        kmipkit_symmetric_key_builder_set_length(builder, 256) != 0 ||
        kmipkit_symmetric_key_builder_set_usage_mask(
            builder, (int32_t)(KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
                               KMIPKIT_BITMASK_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT)) != 0 ||
        kmipkit_symmetric_key_builder_set_name(
            builder, (const uint8_t *)name, (uint64_t)strlen(name)) != 0 ||
        kmipkit_symmetric_key_builder_execute_one_v1(builder, client, limits, NULL, &created) != 0) {
        goto cleanup;
    }

    /* key_id.text_data is borrowed from `created`: keep it alive while key_id is used. */
    key_id.struct_size = (uint32_t)sizeof(key_id);
    key_id.abi_version = 1;
    if (kmipkit_client_batch_item_response_create(created, &present, &object_type, &key_id) != 0 ||
        !present ||
        kmipkit_client_activate_by_id_v1(client, &key_id, limits, &activated) != 0) {
        goto cleanup;
    }
    printf("key created and activated\n");
    result = 0;

cleanup:
    kmipkit_client_batch_response_release(activated);
    kmipkit_client_batch_item_response_release(created);
    kmipkit_symmetric_key_builder_release(builder);
    kmipkit_codec_limits_release(limits);
    kmipkit_client_release(client);
    kmipkit_transport_config_release(transport);
    kmipkit_client_configuration_release(configuration);
    kmipkit_client_extension_registry_release(registry);
    return result;
}
```
