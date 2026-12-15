"""What the examples share: how to connect to the server the environment
names, as the examples of the core do, a unique name, and how to leave
nothing behind. Not an example itself.

    KMIP_HOST              Host name of the server.            localhost
    KMIP_PORT              Port.                               5696
    KMIP_CA                PEM file with the authority that    the system's
                           signed the server's certificate.
    KMIP_CERT, KMIP_KEY    PEM files with the client           none
                           certificate and its key.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from kmipkit import Attributes, Client, KmipError, Options, RequestHook, RevocationReason
from kmipkit.constants import ObjectType, RevocationReasonCode, Tag
from kmipkit.operations import CreateRequest


def variable(name: str) -> str | None:
    """A variable of the environment, or None if it is not set or is empty."""
    value = os.environ.get(name)
    return value if value else None


def required(name: str) -> str:
    """A variable that must be set; the program ends if it is not."""
    value = variable(name)
    if value is None:
        sys.exit(f"error: {name} is not set")
    return value


def options(request_hook: RequestHook | None = None) -> Options:
    """How to connect to the server the environment names, every request
    going through `request_hook`."""
    settings = Options(
        host=variable("KMIP_HOST") or "localhost",
        ca_file=variable("KMIP_CA"),
        request_hook=request_hook,
    )
    certificate, key = variable("KMIP_CERT"), variable("KMIP_KEY")
    if certificate is not None and key is not None:
        settings.certificate_file = certificate
        settings.key_file = key
    port = variable("KMIP_PORT")
    if port is not None:
        settings.port = int(port)
    return settings


def central_folder(folder: Path) -> Path:
    """`folder`, made the folder of a central server: the sample policy,
    and a clients.yaml that gives it to every program."""
    samples = Path(__file__).resolve().parents[3] / "docs" / "agility" / "samples"
    shutil.copy(samples / "payments.yaml", folder)
    (folder / "clients.yaml").write_text(
        'format: 1\nclients:\n  - cn: "*"\n    policies: [payments]\n'
    )
    return folder


def unique_name(what: str) -> str:
    """A name no other run of the example has."""
    return f"kmipkit-example-{what}-{os.getpid()}"


def symmetric_key(algorithm: int, length: int) -> CreateRequest:
    """A symmetric key of `algorithm`, written by the program, not by a recipe."""
    return CreateRequest(
        object_type=ObjectType.SYMMETRIC_KEY,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, length),
    )


def retire(client: Client, identifier: str | None) -> None:
    """Removes an object from the server whatever state it is in; None is accepted."""
    if identifier is None:
        return
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, None).to_item()
    try:
        client.retire(identifier, reason)
    except KmipError as error:
        print(f"could not destroy {identifier}: {error.message}", file=sys.stderr)
