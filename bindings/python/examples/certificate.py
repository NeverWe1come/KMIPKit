"""Have the server issue an X.509 certificate for a key pair it holds, and
write it as PEM.

    python certificate.py
    KMIP_VENDOR=cosmian python certificate.py

The first form is KMIP and nothing else. The second is for Cosmian KMS,
which reads the subject only from a structure of its own: it shows how a
vendor's extension is used (`kmipkit.vendors`) with the same methods as
everything else.
"""

from __future__ import annotations

import base64
import os
import sys
import textwrap

from _common import retire, run, unique_name

from kmipkit import Attributes, Client, Item
from kmipkit.constants import (
    CertificateType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    ObjectType,
    Tag,
)
from kmipkit.vendors import Cosmian


def for_cosmian() -> bool:
    return os.environ.get("KMIP_VENDOR") == "cosmian"


def cosmian_subject(common_name: str) -> Item:
    """The subject as Cosmian KMS 5.30.0 reads it: every field of its
    *Certificate Attributes* structure, the empty ones too. The tag of the
    structure is the vendor's: `kmipkit.vendors` has it by the name the
    vendor gives it."""
    fields = {
        Tag.CERTIFICATE_SUBJECT_CN: common_name,
        Tag.CERTIFICATE_SUBJECT_O: "Example",
        Tag.CERTIFICATE_SUBJECT_OU: "",
        Tag.CERTIFICATE_SUBJECT_EMAIL: "",
        Tag.CERTIFICATE_SUBJECT_C: "ES",
        Tag.CERTIFICATE_SUBJECT_ST: "",
        Tag.CERTIFICATE_SUBJECT_L: "",
        Tag.CERTIFICATE_SUBJECT_UID: "",
        Tag.CERTIFICATE_SUBJECT_SERIAL_NUMBER: "",
        Tag.CERTIFICATE_SUBJECT_TITLE: "",
        Tag.CERTIFICATE_SUBJECT_DC: "",
        Tag.CERTIFICATE_SUBJECT_DN_QUALIFIER: "",
        Tag.CERTIFICATE_ISSUER_CN: "",
        Tag.CERTIFICATE_ISSUER_O: "",
        Tag.CERTIFICATE_ISSUER_OU: "",
        Tag.CERTIFICATE_ISSUER_EMAIL: "",
        Tag.CERTIFICATE_ISSUER_C: "",
        Tag.CERTIFICATE_ISSUER_ST: "",
        Tag.CERTIFICATE_ISSUER_L: "",
        Tag.CERTIFICATE_ISSUER_UID: "",
        Tag.CERTIFICATE_ISSUER_SERIAL_NUMBER: "",
        Tag.CERTIFICATE_ISSUER_TITLE: "",
        Tag.CERTIFICATE_ISSUER_DC: "",
        Tag.CERTIFICATE_ISSUER_DN_QUALIFIER: "",
    }
    return Item.structure(
        Cosmian.Tag.CERTIFICATE_ATTRIBUTES,
        *(Item.text(tag, value) for tag, value in fields.items()),
    )


def print_pem(der: bytes) -> None:
    """Writes DER bytes as a PEM certificate."""
    print("-----BEGIN CERTIFICATE-----")
    print("\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64)))
    print("-----END CERTIFICATE-----")


def example(client: Client, private_key: str, public_key: str) -> str:
    """Gives the identifier of what was issued."""
    client.activate(unique_identifier=private_key)
    client.activate(unique_identifier=public_key)
    common_name = unique_name("certificate")

    # Certify the public key. Without an issuer, the certificate is signed
    # with the private key of the same pair: self-signed.
    if for_cosmian():
        # A vendor's attribute goes in the list as the item it is.
        attributes = Attributes().add_item(cosmian_subject(common_name))
    else:
        # KMIP 2.x: the subject is one attribute per field.
        attributes = (
            Attributes()
            .add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
            .add_text(Tag.CERTIFICATE_SUBJECT_CN, common_name)
            .add_text(Tag.CERTIFICATE_SUBJECT_O, "Example")
            .add_text(Tag.CERTIFICATE_SUBJECT_C, "ES")
        )
    certified = client.certify(unique_identifier=public_key, attributes=attributes)
    certificate = str(certified.unique_identifier)
    print(f"issued certificate {certificate}")
    return certificate


def show(client: Client, certificate: str) -> None:
    # A certificate is a managed object like a key: Get returns it, in DER.
    got = client.get(unique_identifier=certificate)
    if got.object_type != ObjectType.CERTIFICATE:
        sys.exit(f"{certificate} is not a certificate")
    value = got.object.child(Tag.CERTIFICATE_VALUE)
    print_pem(value.get_bytes() or b"" if value is not None else b"")


def with_key_pair(client: Client) -> None:
    pair = client.create_key_pair(
        common_attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 2048),
        private_key_attributes=Attributes().add_mask(
            Tag.CRYPTOGRAPHIC_USAGE_MASK,
            CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN,
        ),
        public_key_attributes=Attributes().add_mask(
            Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY
        ),
    )
    private_key = str(pair.private_key_unique_identifier)
    public_key = str(pair.public_key_unique_identifier)
    certificate: str | None = None
    try:
        certificate = example(client, private_key, public_key)
        show(client, certificate)
    finally:
        retire(client, certificate)
        retire(client, private_key)
        retire(client, public_key)


if __name__ == "__main__":
    code = run(with_key_pair)
    if code != 0 and "KMIP_VENDOR" not in os.environ:
        print(
            "note: Cosmian KMS reads the subject from a structure of its own: "
            "set KMIP_VENDOR=cosmian",
            file=sys.stderr,
        )
    sys.exit(code)
