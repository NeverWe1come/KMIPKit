# KMIPKit Python Bindings (CFFI)

Typed Python 3.12 API backed by `libkmipkit_ffi` via CFFI. Supports context managers (`with ... as ...`) for deterministic native handle release and secret zeroization.

* **[Installation](docs/installation.md)**
* **[Native Library Handling](docs/native-library.md)**
* **[Testing](docs/testing.md)**

## Quick Example

Create an AES-256 key with the fluent builder and activate it (`Client.request()` returns the task-oriented builder namespace; every native handle is a context manager):

```python
from pathlib import Path

from kmipkit import client, extensions, ttlv
from kmipkit.protocol_values import CryptographicAlgorithm, CryptographicUsageMask

PEM = client.CredentialEncoding.PEM
transport = client.TransportConfig(
    endpoint=client.Endpoint.raw_tls("kms.internal.example.com", 5696),
    client_certificates=(client.TransportInput.file(Path("/etc/kmip/client.crt"), PEM),),
    client_private_key=client.TransportInput.file(Path("/etc/kmip/client.key"), PEM),
    trust=client.TrustSource.certificate_authorities(
        (client.TransportInput.file(Path("/etc/kmip/ca.crt"), PEM),)
    ),
    connect_timeout=client.TimeoutLimit.bounded(5),
    write_timeout=client.TimeoutLimit.bounded(5),
    read_timeout=client.TimeoutLimit.bounded(5),
    total_timeout=client.TimeoutLimit.bounded(15),
)
registry = extensions.create_client_extension_registry(
    (), extensions.default_extension_registry_limits()
)
with extensions.create_client_configuration(registry) as configuration, client.Client.create(
    configuration, transport
) as kmip, ttlv.codec_limits_defaults() as limits:
    with (
        kmip.request()
        .create_symmetric_key()
        .algorithm(CryptographicAlgorithm.AES)
        .length(256)
        .usage_mask(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
        .name("python-service-dek")
    ) as builder, builder.execute_one(limits) as created:
        with kmip.activate_by_id(created.unique_identifier, limits) as activated:
            print(activated.items[0].result_status)
```
