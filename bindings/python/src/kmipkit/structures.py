"""The structures of KMIP a program builds most, from named fields.

Each class holds the fields of one structure of the specification and
gives it as the `Item` the requests take (`to_item()`), built by the
library as the Rust API builds it:

    from kmipkit import CryptographicParameters, RevocationReason
    from kmipkit.constants import BlockCipherMode, RevocationReasonCode

    client.encrypt(
        unique_identifier=key,
        cryptographic_parameters=CryptographicParameters(
            block_cipher_mode=BlockCipherMode.GCM, tag_length=16
        ).to_item(),
        data=b"hello",
    )
    client.revoke(
        unique_identifier=key,
        revocation_reason=RevocationReason(
            RevocationReasonCode.CESSATION_OF_OPERATION
        ).to_item(),
    )

| Class | Structure | Where it goes |
| --- | --- | --- |
| `Name` | *Name* (Uninterpreted Text String) | Add/Modify Attribute, a list of attributes |
| `RevocationReason` | *Revocation Reason* | Revoke |
| `CryptographicParameters` | *Cryptographic Parameters* | Encrypt, Sign, MAC... and an attribute |
| `CryptographicDomainParameters` | *Cryptographic Domain Parameters* | Create Key Pair |
| `KeyBlock` | *Key Block* in the clear | inside the objects below |
| `SymmetricKey`, `PrivateKey`, `PublicKey`, `SecretData`, `Certificate` | the objects | Register |

Every other structure is built with `Item.structure` and the items inside
it: these classes are a shorter way to the same items, not the only one.
An enumeration takes any number, a vendor's too (`Cosmian.BlockCipherMode`):
the library sends it as it is. A field of KMIP 3.0 makes a request of an
older version fail when it is sent.
"""

from __future__ import annotations

from collections.abc import Callable
from ctypes import POINTER, Array, byref, c_bool, c_int32, c_uint8, c_uint32, cast, sizeof
from dataclasses import dataclass, field
from typing import Any

from . import _ffi, _library
from ._values import buffer, flag, number, text, wipe
from .item import Item


def _lib() -> Any:
    return _library.lib()


def _enumeration(value: int, what: str) -> int:
    return number(value, c_uint32, what)


def _made(handle: int | None, what: str) -> Item:
    """The item the library made, or ValueError if it refused the fields."""
    if not handle:
        raise ValueError(f"the {what} could not be made from the fields given")
    return Item._own(handle, what)


def _with_bytes(value: object, what: str, call: Callable[[Any, int], Any]) -> Any:
    """Calls `call` with a C copy of the bytes `value` and their length, and
    erases the copy after: the library keeps its own."""
    array, length = buffer(value, what)
    try:
        return call(array, length)
    finally:
        wipe(array)


@dataclass(frozen=True)
class Name:
    """A *Name* of type *Uninterpreted Text String*: the attribute *Add
    Attribute* and *Modify Attribute* take (`new_attribute`,
    `attribute`), and a list of attributes. It is a structure in KMIP 2.x
    and a Text String in 3.0: the connection writes the form of its
    version. `Attributes.add_name` adds one to a list of attributes."""

    value: str

    def to_item(self) -> Item:
        """The *Name* as an item."""
        value = text(self.value, "Name.value")
        return _made(_lib().kmip_item_name(value), "Name")


@dataclass(frozen=True)
class RevocationReason:
    """A *Revocation Reason*, what *Revoke* takes (`revocation_reason`):
    its code (`RevocationReasonCode`) and, if given, a *Revocation
    Message*."""

    code: int
    message: str | None = None

    def to_item(self) -> Item:
        """The *Revocation Reason* as an item."""
        code = _enumeration(self.code, "RevocationReason.code")
        if code == 0:
            raise ValueError("RevocationReason.code is a RevocationReasonCode, not 0")
        message = None if self.message is None else text(self.message, "RevocationReason.message")
        return _made(_lib().kmip_item_revocation_reason(code, message), "Revocation Reason")


@dataclass(frozen=True, kw_only=True)
class CryptographicDomainParameters:
    """*Cryptographic Domain Parameters*, what *Create Key Pair* takes for
    an elliptic curve or a DSA or DH key (as an attribute of the common
    attributes): a curve (`RecommendedCurve`) and the bit length of Q. 0
    leaves either out."""

    recommended_curve: int = 0
    qlength: int = 0

    def to_item(self) -> Item:
        """The *Cryptographic Domain Parameters* as an item: for
        `Attributes.add_item`."""
        curve = _enumeration(
            self.recommended_curve, "CryptographicDomainParameters.recommended_curve"
        )
        qlength = number(self.qlength, c_int32, "CryptographicDomainParameters.qlength")
        made = _lib().kmip_item_cryptographic_domain_parameters(curve, qlength)
        return _made(made, "Cryptographic Domain Parameters")


#: The fields of `CryptographicParameters` by the C type they cross as: an
#: enumeration (0 is absent), a whole number or a Boolean behind a pointer
#: (null is absent), bytes (null is absent).
_ENUMERATIONS = (
    "block_cipher_mode",
    "padding_method",
    "hashing_algorithm",
    "key_role_type",
    "digital_signature_algorithm",
    "cryptographic_algorithm",
    "mask_generator",
    "mask_generator_hashing_algorithm",
    "kem_algorithm",
)
_NUMBERS = (
    "iv_length",
    "tag_length",
    "fixed_field_length",
    "invocation_field_length",
    "counter_length",
    "initial_counter_value",
    "salt_length",
    "trailer_field",
)
_BOOLEANS = ("random_iv", "deterministic", "internal", "external_mu")
_BYTES = ("p_source", "context_string", "input_key_material", "random")


@dataclass(frozen=True, kw_only=True)
class CryptographicParameters:
    """*Cryptographic Parameters*: how a key is used by *Encrypt*, *Sign*,
    *MAC* and the other operations that take them
    (`cryptographic_parameters`), and an attribute. Every field is
    optional: an enumeration is left out with 0, the rest with None.

    Attributes:
        block_cipher_mode: *Block Cipher Mode* (`BlockCipherMode`).
        padding_method: *Padding Method* (`PaddingMethod`).
        hashing_algorithm: *Hashing Algorithm* (`HashingAlgorithm`).
        key_role_type: *Key Role Type* (`KeyRoleType`).
        digital_signature_algorithm: *Digital Signature Algorithm*
            (`DigitalSignatureAlgorithm`).
        cryptographic_algorithm: *Cryptographic Algorithm*
            (`CryptographicAlgorithm`).
        random_iv: *Random IV*: whether the server generates the IV.
        iv_length: *IV Length*, in bytes.
        tag_length: *Tag Length*, in bytes, for authenticated encryption.
        fixed_field_length: *Fixed Field Length*, in bits.
        invocation_field_length: *Invocation Field Length*, in bits.
        counter_length: *Counter Length*, in bits.
        initial_counter_value: *Initial Counter Value*.
        salt_length: *Salt Length*, in bytes.
        mask_generator: *Mask Generator* (`MaskGenerator`); MGF1 if absent.
        mask_generator_hashing_algorithm: *Mask Generator Hashing
            Algorithm*; SHA-1 if absent.
        p_source: *P Source*: the encoding input P of OAEP.
        trailer_field: *Trailer Field* of PSS.
        kem_algorithm: *KEM Algorithm* (`KemAlgorithm`). KMIP 3.0.
        deterministic: *Deterministic*. KMIP 3.0.
        context_string: *Context String*. KMIP 3.0.
        input_key_material: *Input Key Material*. KMIP 3.0.
        internal: *Internal*. KMIP 3.0.
        external_mu: *External Mu*, for ML-DSA. KMIP 3.0.
        random: *Random*. KMIP 3.0.
    """

    block_cipher_mode: int = 0
    padding_method: int = 0
    hashing_algorithm: int = 0
    key_role_type: int = 0
    digital_signature_algorithm: int = 0
    cryptographic_algorithm: int = 0
    random_iv: bool | None = None
    iv_length: int | None = None
    tag_length: int | None = None
    fixed_field_length: int | None = None
    invocation_field_length: int | None = None
    counter_length: int | None = None
    initial_counter_value: int | None = None
    salt_length: int | None = None
    mask_generator: int = 0
    mask_generator_hashing_algorithm: int = 0
    p_source: bytes | None = None
    trailer_field: int | None = None
    kem_algorithm: int = 0
    deterministic: bool | None = None
    context_string: bytes | None = None
    input_key_material: bytes | None = field(default=None, repr=False)
    internal: bool | None = None
    external_mu: bool | None = None
    random: bytes | None = field(default=None, repr=False)

    def to_item(self) -> Item:
        """The *Cryptographic Parameters* as an item."""
        c = _ffi.kmip_cryptographic_parameters()
        c.size = sizeof(c)
        keep: list[Any] = []
        copies: list[Array[c_uint8]] = []
        try:
            for name in _ENUMERATIONS:
                what = f"CryptographicParameters.{name}"
                setattr(c, name, _enumeration(getattr(self, name), what))
            for name in _NUMBERS:
                value = getattr(self, name)
                if value is not None:
                    given = c_int32(number(value, c_int32, f"CryptographicParameters.{name}"))
                    keep.append(given)
                    setattr(c, name, POINTER(c_int32)(given))
            for name in _BOOLEANS:
                value = getattr(self, name)
                if value is not None:
                    given_flag = c_bool(flag(value, f"CryptographicParameters.{name}"))
                    keep.append(given_flag)
                    setattr(c, name, POINTER(c_bool)(given_flag))
            for name in _BYTES:
                value = getattr(self, name)
                if value is not None:
                    array, length = buffer(value, f"CryptographicParameters.{name}")
                    copies.append(array)
                    setattr(c, name, _ffi.kmip_bytes(cast(array, POINTER(c_uint8)), length))
            made = _lib().kmip_item_cryptographic_parameters(byref(c))
        finally:
            # The library keeps copies: the bytes given (a key material) are
            # erased here.
            for array in copies:
                wipe(array)
        return _made(made, "Cryptographic Parameters")


@dataclass(frozen=True)
class KeyBlock:
    """A *Key Block* in the clear, not wrapped: the `key_material` bytes in
    the format `key_format_type` (`KeyFormatType.RAW`, `OPAQUE`, `PKCS_8`,
    `PKCS_1`, `X_509`...), with its algorithm (`CryptographicAlgorithm`)
    and its length in bits, each left out with 0. What `SymmetricKey` and
    the other objects of *Register* hold; the key material is not shown by
    `repr` and its copies are erased."""

    key_format_type: int
    key_material: bytes | bytearray | memoryview = field(repr=False)
    cryptographic_algorithm: int = 0
    cryptographic_length: int = 0

    def _handle(self) -> int:
        """A new *Key Block* the caller owns."""
        key_format = _enumeration(self.key_format_type, "KeyBlock.key_format_type")
        if key_format == 0:
            raise ValueError("KeyBlock.key_format_type is a KeyFormatType, not 0")
        algorithm = _enumeration(self.cryptographic_algorithm, "KeyBlock.cryptographic_algorithm")
        length = number(self.cryptographic_length, c_int32, "KeyBlock.cryptographic_length")
        handle = _with_bytes(
            self.key_material,
            "KeyBlock.key_material",
            lambda data, n: _lib().kmip_item_key_block(key_format, data, n, algorithm, length),
        )
        if not handle:
            raise ValueError("the Key Block could not be made from the fields given")
        made: int = handle
        return made

    def to_item(self) -> Item:
        """The *Key Block* as an item."""
        return Item._own(self._handle(), "Key Block")


@dataclass(frozen=True)
class SymmetricKey:
    """A *Symmetric Key*: what *Register* takes for a key the program has
    (`object`, with `object_type=ObjectType.SYMMETRIC_KEY`)."""

    key_block: KeyBlock

    def to_item(self) -> Item:
        """The *Symmetric Key* as an item."""
        made = _lib().kmip_item_symmetric_key(_key_block(self.key_block, "SymmetricKey"))
        return _made(made, "Symmetric Key")


@dataclass(frozen=True)
class PrivateKey:
    """A *Private Key* (`ObjectType.PRIVATE_KEY`), for *Register*: its key
    block is usually in `KeyFormatType.PKCS_8`."""

    key_block: KeyBlock

    def to_item(self) -> Item:
        """The *Private Key* as an item."""
        made = _lib().kmip_item_private_key(_key_block(self.key_block, "PrivateKey"))
        return _made(made, "Private Key")


@dataclass(frozen=True)
class PublicKey:
    """A *Public Key* (`ObjectType.PUBLIC_KEY`), for *Register*: its key
    block is usually in `KeyFormatType.X_509` (SubjectPublicKeyInfo)."""

    key_block: KeyBlock

    def to_item(self) -> Item:
        """The *Public Key* as an item."""
        made = _lib().kmip_item_public_key(_key_block(self.key_block, "PublicKey"))
        return _made(made, "Public Key")


@dataclass(frozen=True)
class SecretData:
    """A *Secret Data* (`ObjectType.SECRET_DATA`) of type
    `secret_data_type` (`SecretDataType.PASSWORD`...), for *Register*: its
    key block is usually in `KeyFormatType.OPAQUE`."""

    secret_data_type: int
    key_block: KeyBlock

    def to_item(self) -> Item:
        """The *Secret Data* as an item."""
        kind = _enumeration(self.secret_data_type, "SecretData.secret_data_type")
        if kind == 0:
            raise ValueError("SecretData.secret_data_type is a SecretDataType, not 0")
        made = _lib().kmip_item_secret_data(kind, _key_block(self.key_block, "SecretData"))
        return _made(made, "Secret Data")


@dataclass(frozen=True)
class Certificate:
    """A *Certificate* (`ObjectType.CERTIFICATE`) of type
    `certificate_type` (`CertificateType.X_509`...) with its value (DER for
    X.509), for *Register*."""

    certificate_type: int
    value: bytes | bytearray | memoryview = field(repr=False)

    def to_item(self) -> Item:
        """The *Certificate* as an item."""
        kind = _enumeration(self.certificate_type, "Certificate.certificate_type")
        if kind == 0:
            raise ValueError("Certificate.certificate_type is a CertificateType, not 0")
        made = _with_bytes(
            self.value,
            "Certificate.value",
            lambda data, n: _lib().kmip_item_certificate(kind, data, n),
        )
        return _made(made, "Certificate")


def _key_block(block: KeyBlock, owner: str) -> int:
    """The handle of a new key block for an object, which takes it (and
    frees it if it cannot be made)."""
    if not isinstance(block, KeyBlock):
        raise TypeError(f"{owner}.key_block is a KeyBlock, not {type(block).__name__}")
    return block._handle()


__all__ = [
    "Certificate",
    "CryptographicDomainParameters",
    "CryptographicParameters",
    "KeyBlock",
    "Name",
    "PrivateKey",
    "PublicKey",
    "RevocationReason",
    "SecretData",
    "SymmetricKey",
]
