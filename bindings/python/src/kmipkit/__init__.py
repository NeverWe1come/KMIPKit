"""KMIPKit for Python: a client of the Key Management Interoperability
Protocol (KMIP 2.0, 2.1 and 3.0), every operation, over TLS or HTTPS, in
TTLV, JSON or XML.

    from kmipkit import Attributes, Client, Options
    from kmipkit.constants import CryptographicAlgorithm, ObjectType, Tag

    options = Options(host="kms.example.com", ca_file="ca.pem",
                      certificate_file="client.pem", key_file="client.key")
    with Client(options) as client:
        attributes = (
            Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        )
        created = client.create(object_type=ObjectType.SYMMETRIC_KEY,
                                attributes=attributes)
        print(created.unique_identifier)

It is the C library of KMIPKit (`kmipkit_c`) called through `ctypes`: the
guide is docs/python.md in the repository.
"""

from __future__ import annotations

from ._core import Call, DataSource, Id, Receipt, Request, Response
from ._library import load_library
from .aio import AsyncPool
from .attributes import Attributes
from .batch import Batch, BatchResults
from .client import Client, Event, Options, Pool, Retry, Trace, Transport, Vendor
from .errors import (
    ConfigurationError,
    ConnectionFailure,
    HttpError,
    InternalError,
    InvalidArgument,
    InvalidRequest,
    InvalidResponse,
    KmipError,
    NoCommonVersion,
    NotPerformed,
    Pending,
    PoolTimeout,
    ServerError,
    TimeoutFailure,
    TlsError,
)
from .item import (
    Item,
    Naming,
    library_version,
    mask_describe,
    status_name,
    tag_in_version,
    tag_name,
    value_name,
    vendor_product,
    vendor_products,
    vendor_tag,
    vendor_value,
)
from .serve import Connection, Handler, Listener, ListenerOptions, Refusal, respond

__version__ = "0.1.0"

__all__ = [
    "AsyncPool",
    "Attributes",
    "Batch",
    "BatchResults",
    "Call",
    "Client",
    "ConfigurationError",
    "Connection",
    "ConnectionFailure",
    "DataSource",
    "Event",
    "Handler",
    "HttpError",
    "Id",
    "InternalError",
    "InvalidArgument",
    "InvalidRequest",
    "InvalidResponse",
    "Item",
    "KmipError",
    "Listener",
    "ListenerOptions",
    "Naming",
    "NoCommonVersion",
    "NotPerformed",
    "Options",
    "Pending",
    "Pool",
    "PoolTimeout",
    "Receipt",
    "Refusal",
    "Request",
    "Response",
    "Retry",
    "ServerError",
    "TimeoutFailure",
    "TlsError",
    "Trace",
    "Transport",
    "Vendor",
    "library_version",
    "load_library",
    "mask_describe",
    "respond",
    "status_name",
    "tag_in_version",
    "tag_name",
    "value_name",
    "vendor_product",
    "vendor_products",
    "vendor_tag",
    "vendor_value",
]
