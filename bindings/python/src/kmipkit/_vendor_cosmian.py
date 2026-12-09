"""The structures Cosmian KMS adds to KMIP, built from named fields:
`kmipkit.vendors.Cosmian` has them (`Cosmian.CertificateAttributes`)."""

from __future__ import annotations

from ctypes import byref, sizeof
from dataclasses import dataclass, fields
from typing import Any

from . import _ffi, _library
from ._values import text
from .item import Item


@dataclass(frozen=True, kw_only=True)
class CertificateAttributes:
    """Cosmian KMS's *Certificate Attributes* (its tag 0x540001,
    `Cosmian.Tag.CERTIFICATE_ATTRIBUTES`): the subject and the issuer of the
    certificate *Certify* makes, as that server reads them. Each field is a
    Text String of KMIP's *Certificate Attributes* (KMIP 2.1 §4.6), named as
    there: `subject_cn` is *Certificate Subject CN*. A field left empty is
    sent empty, as the server wants all 24 of them.

        from kmipkit.vendors import Cosmian

        subject = Cosmian.CertificateAttributes(
            subject_cn="backup-signer", subject_o="Example", subject_c="ES"
        )
        client.certify(
            unique_identifier=public_key,
            attributes=Attributes().add_item(subject.to_item()),
        )

    The standard way, one attribute per field
    (`Attributes().add_text(Tag.CERTIFICATE_SUBJECT_CN, ...)`), is what KMIP
    says and what other servers read; Cosmian KMS 5.30.0 refuses it ("the
    subject name is not found in the attributes") and reads this structure
    instead (docs/interop.md in the repository).
    """

    subject_cn: str = ""
    subject_o: str = ""
    subject_ou: str = ""
    subject_email: str = ""
    subject_c: str = ""
    subject_st: str = ""
    subject_l: str = ""
    subject_uid: str = ""
    subject_serial_number: str = ""
    subject_title: str = ""
    subject_dc: str = ""
    subject_dn_qualifier: str = ""
    issuer_cn: str = ""
    issuer_o: str = ""
    issuer_ou: str = ""
    issuer_email: str = ""
    issuer_c: str = ""
    issuer_st: str = ""
    issuer_l: str = ""
    issuer_uid: str = ""
    issuer_serial_number: str = ""
    issuer_title: str = ""
    issuer_dc: str = ""
    issuer_dn_qualifier: str = ""

    def to_item(self) -> Item:
        """The structure as an item, with every field in the order the
        server reads them: for `Attributes.add_item`."""
        c = _ffi.kmip_cosmian_certificate_attributes()
        c.size = sizeof(c)
        keep: list[Any] = []
        for each in fields(self):
            value = text(getattr(self, each.name), f"CertificateAttributes.{each.name}")
            keep.append(value)
            setattr(c, each.name, value)
        made = _library.lib().kmip_item_cosmian_certificate_attributes(byref(c))
        return Item._own(made, "Certificate Attributes")


__all__ = ["CertificateAttributes"]
