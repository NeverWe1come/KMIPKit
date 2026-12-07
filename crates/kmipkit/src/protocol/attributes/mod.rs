//! Attributes: the typed properties of managed objects.
//!
//! [`Attribute`] has one variant per attribute of the specification's *Object
//! Attributes* chapter (KMIP 2.0, 2.1 and 3.0 together), declared in one table
//! in this file: a line per attribute, giving its Rust value and how it is
//! encoded. An attribute travels as an item with the attribute's own tag, for
//! instance inside an *Attributes* structure.
//!
//! ```
//! use kmipkit::Version;
//! use kmipkit::protocol::attributes::{Attribute, Name};
//! use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, Tag};
//!
//! let attributes = vec![
//!     Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
//!     Attribute::CryptographicLength(256),
//!     Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT),
//!     Attribute::Name(Name::new("backup key")),
//! ];
//! let tree = Attribute::encode_all(Tag::Attributes, &attributes, Version::V2_1)?;
//! assert_eq!(Attribute::decode_all(&tree, Tag::Attributes, Version::V2_1)?, attributes);
//! # Ok::<(), kmipkit::protocol::Error>(())
//! ```
//!
//! # Versions
//!
//! Whether an attribute exists in a version comes from the generated tables
//! (its tag's `VersionSet`): writing or reading *Object Group* in a 3.0
//! message, or *Public Key Link* in a 2.1 one, is
//! [`Error::NotInVersion`](super::Error::NotInVersion). Three attributes change
//! encoding instead, and their types handle it:
//!
//! | Attribute | 2.0, 2.1 | 3.0 |
//! |---|---|---|
//! | [`Name`], [`RotateName`] | structure (value and type) | Text String |
//! | *Unique Identifier* ([`Identifier`]) | Text String | Identifier |
//! | Links | one [`Link`] attribute with a *Link Type* | one attribute per kind of link |
//!
//! # Attributes this library does not know
//!
//! A vendor attribute in the standard *Attribute* structure is
//! [`Attribute::Vendor`]. Any other item this library has no variant for (an
//! attribute of a newer KMIP version, or a vendor's own tag) is kept whole as
//! [`Attribute::Other`], so that one unknown attribute does not prevent
//! reading the rest.

mod structures;

use std::marker::PhantomData;

pub use structures::{
    AlternativeName, ApplicationSpecificInformation, CryptographicDomainParameters,
    CryptographicParameters, DeactivationReason, Digest, KeyValueLocation, Link, Name,
    RevocationReason, RngParameters, RotateName, UsageLimits, VendorAttribute,
    X509CertificateIdentifier, X509CertificateIssuer, X509CertificateSubject,
};

use super::fields::{self, Item, Reader, Result, Writer};
use super::{Enumerated, Identifier};
use crate::Version;
use crate::spec::{self, Enumeration, Mask, Tag};
use crate::ttlv::{Ttlv, Value};

// --- How each kind of value is encoded ---------------------------------------

/// A way of writing an attribute value as an item. The implementors are
/// markers, named like the specification's *Encoding* column.
trait Encoding {
    /// The Rust type of the value.
    type Value;
    fn encode(value: &Self::Value, tag: Tag, version: Version) -> Result<Ttlv>;
    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<Self::Value>;
}

/// Declares a marker for a simple item type.
macro_rules! simple_encoding {
    ($(#[$doc:meta])* $marker:ident, $value:ty, $variant:ident, $read:path) => {
        $(#[$doc])*
        struct $marker;

        impl Encoding for $marker {
            type Value = $value;

            fn encode(value: &$value, tag: Tag, version: Version) -> Result<Ttlv> {
                fields::item(tag, Value::$variant(value.clone()), version)
            }

            fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<$value> {
                $read(item)
            }
        }
    };
}

simple_encoding!(
    /// Seconds since the Unix epoch.
    DateTime,
    i64,
    DateTime,
    fields::date_time
);
simple_encoding!(Boolean, bool, Boolean, fields::boolean);
simple_encoding!(Integer, i32, Integer, fields::integer);
simple_encoding!(LongInteger, i64, LongInteger, fields::long_integer);
simple_encoding!(
    /// A duration in seconds.
    Interval,
    u32,
    Interval,
    fields::interval
);
simple_encoding!(TextString, String, TextString, fields::text);
simple_encoding!(ByteString, Vec<u8>, ByteString, fields::bytes);

/// An Enumeration with a table in the specification.
struct Enumerate<T>(PhantomData<T>);

impl<T: Enumeration> Encoding for Enumerate<T> {
    type Value = Enumerated<T>;

    fn encode(value: &Enumerated<T>, tag: Tag, version: Version) -> Result<Ttlv> {
        fields::enumeration_item(tag, *value, version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<Enumerated<T>> {
        fields::enumeration(item)
    }
}

/// An Enumeration for which the specification defines no values, only the
/// extension range (*Opaque Data Type*).
struct ExtensionEnumeration;

impl Encoding for ExtensionEnumeration {
    type Value = u32;

    fn encode(value: &u32, tag: Tag, version: Version) -> Result<Ttlv> {
        fields::item(tag, Value::Enumeration(*value), version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<u32> {
        match item.value {
            Value::Enumeration(value) => Ok(value),
            _ => Err(fields::wrong_type(item, spec::ItemType::Enumeration)),
        }
    }
}

/// An Integer holding a bit mask. Bits the specification does not define are
/// kept.
struct BitMask<T>(PhantomData<T>);

impl<T: Mask> Encoding for BitMask<T> {
    type Value = T;

    fn encode(value: &T, tag: Tag, version: Version) -> Result<Ttlv> {
        fields::item(tag, Value::Integer(value.bits() as i32), version)
    }

    fn decode(item: &Ttlv, _tag: Tag, _version: Version) -> Result<T> {
        fields::integer(item).map(|bits| T::from_bits(bits as u32))
    }
}

/// A value with its own type, usually a structure.
struct Typed<T>(PhantomData<T>);

impl<T: Item> Encoding for Typed<T> {
    type Value = T;

    fn encode(value: &T, tag: Tag, version: Version) -> Result<Ttlv> {
        value.encode(tag, version)
    }

    fn decode(item: &Ttlv, tag: Tag, version: Version) -> Result<T> {
        T::decode(item, tag, version)
    }
}

// --- The attributes ---------------------------------------------------------------

/// Declares [`Attribute`]: `Variant(Rust value) = Encoding`. The variant has
/// the name of the attribute's tag in [`Tag`].
macro_rules! attributes {
    ($( $(#[$doc:meta])* $name:ident($value:ty) = $encoding:ty, )*) => {
        /// One attribute of a managed object.
        ///
        /// See the [module documentation](self).
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum Attribute {
            $( $(#[$doc])* $name($value), )*
            /// A vendor attribute, in the standard *Attribute* structure.
            Vendor(VendorAttribute),
            /// An item this library has no variant for, kept as received.
            Other(Ttlv),
        }

        impl Attribute {
            /// The tag this attribute is written with.
            pub fn tag(&self) -> crate::ttlv::TagId {
                match self {
                    $( Attribute::$name(_) => Tag::$name.into(), )*
                    Attribute::Vendor(_) => Tag::Attribute.into(),
                    Attribute::Other(item) => item.tag,
                }
            }

            /// Writes the attribute as one item. Fails if the attribute, or a
            /// value in it, does not exist in `version`.
            pub fn encode(&self, version: Version) -> Result<Ttlv> {
                match self {
                    $( Attribute::$name(value) => {
                        // First, so that the error names the attribute.
                        fields::check_version(Tag::$name, version)?;
                        <$encoding as Encoding>::encode(value, Tag::$name, version)
                    } )*
                    Attribute::Vendor(vendor) => vendor.encode(Tag::Attribute, version),
                    Attribute::Other(item) => Ok(item.clone()),
                }
            }

            /// Reads an attribute from one item. Fails if the attribute does
            /// not exist in `version` or is not encoded as that version
            /// defines.
            pub fn decode(item: &Ttlv, version: Version) -> Result<Attribute> {
                let Some(tag) = item.tag.known() else {
                    return Ok(Attribute::Other(item.clone()));
                };
                fields::check_version(tag, version)?;
                match tag {
                    $( Tag::$name => <$encoding as Encoding>::decode(item, tag, version).map(Attribute::$name), )*
                    Tag::Attribute => VendorAttribute::decode(item, tag, version).map(Attribute::Vendor),
                    _ => Ok(Attribute::Other(item.clone())),
                }
            }
        }
    };
}

attributes! {
    /// *Activation Date*: when the object may begin to be used.
    ActivationDate(i64) = DateTime,
    /// *Alternative Name*.
    AlternativeName(AlternativeName) = Typed<AlternativeName>,
    /// *Always Sensitive*: whether *Sensitive* has always been true.
    AlwaysSensitive(bool) = Boolean,
    /// *Application Specific Information*.
    ApplicationSpecificInformation(ApplicationSpecificInformation) = Typed<ApplicationSpecificInformation>,
    /// *Archive Date*.
    ArchiveDate(i64) = DateTime,
    /// *Certificate Attributes*: *Certificate Subject CN*.
    CertificateSubjectCn(String) = TextString,
    /// *Certificate Subject O*.
    CertificateSubjectO(String) = TextString,
    /// *Certificate Subject OU*.
    CertificateSubjectOu(String) = TextString,
    /// *Certificate Subject Email*.
    CertificateSubjectEmail(String) = TextString,
    /// *Certificate Subject C*.
    CertificateSubjectC(String) = TextString,
    /// *Certificate Subject ST*.
    CertificateSubjectSt(String) = TextString,
    /// *Certificate Subject L*.
    CertificateSubjectL(String) = TextString,
    /// *Certificate Subject UID*.
    CertificateSubjectUid(String) = TextString,
    /// *Certificate Subject Serial Number*.
    CertificateSubjectSerialNumber(String) = TextString,
    /// *Certificate Subject Title*.
    CertificateSubjectTitle(String) = TextString,
    /// *Certificate Subject DC*.
    CertificateSubjectDc(String) = TextString,
    /// *Certificate Subject DN Qualifier*.
    CertificateSubjectDnQualifier(String) = TextString,
    /// *Certificate Subject DN*. KMIP 3.0.
    CertificateSubjectDn(String) = TextString,
    /// *Certificate Attributes*: *Certificate Issuer CN*.
    CertificateIssuerCn(String) = TextString,
    /// *Certificate Issuer O*.
    CertificateIssuerO(String) = TextString,
    /// *Certificate Issuer OU*.
    CertificateIssuerOu(String) = TextString,
    /// *Certificate Issuer Email*.
    CertificateIssuerEmail(String) = TextString,
    /// *Certificate Issuer C*.
    CertificateIssuerC(String) = TextString,
    /// *Certificate Issuer ST*.
    CertificateIssuerSt(String) = TextString,
    /// *Certificate Issuer L*.
    CertificateIssuerL(String) = TextString,
    /// *Certificate Issuer UID*.
    CertificateIssuerUid(String) = TextString,
    /// *Certificate Issuer Serial Number*.
    CertificateIssuerSerialNumber(String) = TextString,
    /// *Certificate Issuer Title*.
    CertificateIssuerTitle(String) = TextString,
    /// *Certificate Issuer DC*.
    CertificateIssuerDc(String) = TextString,
    /// *Certificate Issuer DN Qualifier*.
    CertificateIssuerDnQualifier(String) = TextString,
    /// *Certificate Issuer DN*. KMIP 3.0.
    CertificateIssuerDn(String) = TextString,
    /// *Certificate Type*.
    CertificateType(Enumerated<spec::CertificateType>) = Enumerate<spec::CertificateType>,
    /// *Certificate Length*, in bytes.
    CertificateLength(i32) = Integer,
    /// *Comment*.
    Comment(String) = TextString,
    /// *Compromise Date*: when the object entered the compromised state.
    CompromiseDate(i64) = DateTime,
    /// *Compromise Occurrence Date*: when it was first believed compromised.
    CompromiseOccurrenceDate(i64) = DateTime,
    /// *Contact Information*.
    ContactInformation(String) = TextString,
    /// *Counters*: *Certify Counter*. KMIP 3.0.
    CertifyCounter(i64) = LongInteger,
    /// *Decrypt Counter*. KMIP 3.0.
    DecryptCounter(i64) = LongInteger,
    /// *Encrypt Counter*. KMIP 3.0.
    EncryptCounter(i64) = LongInteger,
    /// *Sign Counter*. KMIP 3.0.
    SignCounter(i64) = LongInteger,
    /// *Signature Verify Counter*. KMIP 3.0.
    SignatureVerifyCounter(i64) = LongInteger,
    /// *Credential Type*. KMIP 3.0.
    CredentialType(Enumerated<spec::CredentialType>) = Enumerate<spec::CredentialType>,
    /// *Cryptographic Algorithm*.
    CryptographicAlgorithm(Enumerated<spec::CryptographicAlgorithm>) = Enumerate<spec::CryptographicAlgorithm>,
    /// *Cryptographic Domain Parameters*.
    CryptographicDomainParameters(CryptographicDomainParameters) = Typed<CryptographicDomainParameters>,
    /// *Cryptographic Length*, in bits.
    CryptographicLength(i32) = Integer,
    /// *Cryptographic Parameters*.
    CryptographicParameters(CryptographicParameters) = Typed<CryptographicParameters>,
    /// *Cryptographic Usage Mask*: what the object may be used for.
    CryptographicUsageMask(spec::CryptographicUsageMask) = BitMask<spec::CryptographicUsageMask>,
    /// *Deactivation Date*.
    DeactivationDate(i64) = DateTime,
    /// *Deactivation Reason*. KMIP 3.0.
    DeactivationReason(DeactivationReason) = Typed<DeactivationReason>,
    /// *Description*.
    Description(String) = TextString,
    /// *Destroy Date*.
    DestroyDate(i64) = DateTime,
    /// *Digest*.
    Digest(Digest) = Typed<Digest>,
    /// *Digital Signature Algorithm*.
    DigitalSignatureAlgorithm(Enumerated<spec::DigitalSignatureAlgorithm>) = Enumerate<spec::DigitalSignatureAlgorithm>,
    /// *Extractable*: whether the key material may leave the server.
    Extractable(bool) = Boolean,
    /// *Fresh*: whether the key material has never been given to a client.
    Fresh(bool) = Boolean,
    /// *Initial Date*: when the object was created or registered.
    InitialDate(i64) = DateTime,
    /// *Key Format Type*.
    KeyFormatType(Enumerated<spec::KeyFormatType>) = Enumerate<spec::KeyFormatType>,
    /// *Key Part Identifier*. KMIP 3.0.
    KeyPartIdentifier(i32) = Integer,
    /// *Key Value Location*.
    KeyValueLocation(KeyValueLocation) = Typed<KeyValueLocation>,
    /// *Key Value Present*: whether the server holds the key material.
    KeyValuePresent(bool) = Boolean,
    /// *Last Change Date*.
    LastChangeDate(i64) = DateTime,
    /// *Lease Time*, in seconds.
    LeaseTime(u32) = Interval,
    /// *Link*. KMIP 2.0 and 2.1.
    Link(Link) = Typed<Link>,
    /// *Links*: *Certificate Link*. KMIP 3.0, like every link below.
    CertificateLink(Identifier) = Typed<Identifier>,
    /// *Certificate Request Link*.
    CertificateRequestLink(Identifier) = Typed<Identifier>,
    /// *Child Link*.
    ChildLink(Identifier) = Typed<Identifier>,
    /// *Credential Link*.
    CredentialLink(Identifier) = Typed<Identifier>,
    /// *Derivation Base Object Link* (the tag table calls it *Derivation
    /// Object Link*).
    DerivationObjectLink(Identifier) = Typed<Identifier>,
    /// *Derived Object Link*.
    DerivedObjectLink(Identifier) = Typed<Identifier>,
    /// *Group Link*.
    GroupLink(Identifier) = Typed<Identifier>,
    /// *Joined Split Key Parts Link*.
    JoinedSplitKeyPartsLink(Identifier) = Typed<Identifier>,
    /// *Next Link*.
    NextLink(Identifier) = Typed<Identifier>,
    /// *Parent Link*.
    ParentLink(Identifier) = Typed<Identifier>,
    /// *Password Link*.
    PasswordLink(Identifier) = Typed<Identifier>,
    /// *PKCS#12 Certificate Link*.
    Pkcs12CertificateLink(Identifier) = Typed<Identifier>,
    /// *PKCS#12 Password Link*.
    Pkcs12PasswordLink(Identifier) = Typed<Identifier>,
    /// *Previous Link*.
    PreviousLink(Identifier) = Typed<Identifier>,
    /// *Private Key Link*.
    PrivateKeyLink(Identifier) = Typed<Identifier>,
    /// *Public Key Link*.
    PublicKeyLink(Identifier) = Typed<Identifier>,
    /// *Replaced Object Link*.
    ReplacedObjectLink(Identifier) = Typed<Identifier>,
    /// *Replacement Object Link*.
    ReplacementObjectLink(Identifier) = Typed<Identifier>,
    /// *Split Key Base Link*.
    SplitKeyBaseLink(Identifier) = Typed<Identifier>,
    /// *Wrapping Key Link*.
    WrappingKeyLink(Identifier) = Typed<Identifier>,
    /// *Name*.
    Name(Name) = Typed<Name>,
    /// *Never Extractable*: whether *Extractable* has always been false.
    NeverExtractable(bool) = Boolean,
    /// *NIST Key Type*.
    NistKeyType(Enumerated<spec::NistKeyType>) = Enumerate<spec::NistKeyType>,
    /// *NIST Security Category*. KMIP 3.0.
    NistSecurityCategory(i32) = Integer,
    /// *Object Class*. KMIP 3.0.
    ObjectClass(Enumerated<spec::ObjectClass>) = Enumerate<spec::ObjectClass>,
    /// *Object Group*. KMIP 2.0 and 2.1.
    ObjectGroup(String) = TextString,
    /// *Object Type*.
    ObjectType(Enumerated<spec::ObjectType>) = Enumerate<spec::ObjectType>,
    /// *Opaque Data Type*: the specification defines no values, only the
    /// extension range.
    OpaqueDataType(u32) = ExtensionEnumeration,
    /// *Original Creation Date*.
    OriginalCreationDate(i64) = DateTime,
    /// *OTP Counter*. KMIP 3.0.
    OtpCounter(Vec<u8>) = ByteString,
    /// *PKCS#12 Friendly Name*.
    Pkcs12FriendlyName(String) = TextString,
    /// *Process Start Date*: when the key may begin to process (decrypt,
    /// unwrap) protected data.
    ProcessStartDate(i64) = DateTime,
    /// *Protect Stop Date*: when the key must stop protecting (encrypting,
    /// wrapping) data.
    ProtectStopDate(i64) = DateTime,
    /// *Protection Level*.
    ProtectionLevel(Enumerated<spec::ProtectionLevel>) = Enumerate<spec::ProtectionLevel>,
    /// *Protection Period*, in seconds.
    ProtectionPeriod(u32) = Interval,
    /// *Protection Storage Mask*.
    ProtectionStorageMask(spec::ProtectionStorageMask) = BitMask<spec::ProtectionStorageMask>,
    /// *Quantum Safe*.
    QuantumSafe(bool) = Boolean,
    /// *Random Number Generator*: the generator that made the object.
    RandomNumberGenerator(RngParameters) = Typed<RngParameters>,
    /// *Revocation Reason*.
    RevocationReason(RevocationReason) = Typed<RevocationReason>,
    /// *Rotate Automatic*. KMIP 2.1 and 3.0, like every rotate attribute.
    RotateAutomatic(bool) = Boolean,
    /// *Rotate Date*.
    RotateDate(i64) = DateTime,
    /// *Rotate Generation*.
    RotateGeneration(i32) = Integer,
    /// *Rotate Interval*, in seconds.
    RotateInterval(u32) = Interval,
    /// *Rotate Latest*.
    RotateLatest(bool) = Boolean,
    /// *Rotate Name*.
    RotateName(RotateName) = Typed<RotateName>,
    /// *Rotate Offset*, in seconds.
    RotateOffset(u32) = Interval,
    /// *Sensitive*: whether the key material must be wrapped when it leaves
    /// the server.
    Sensitive(bool) = Boolean,
    /// *Short Unique Identifier*.
    ShortUniqueIdentifier(Vec<u8>) = ByteString,
    /// *Split Key Polynomial*. KMIP 3.0, like every split key attribute.
    SplitKeyPolynomial(Enumerated<spec::SplitKeyPolynomial>) = Enumerate<spec::SplitKeyPolynomial>,
    /// *Split Key Method*.
    SplitKeyMethod(Enumerated<spec::SplitKeyMethod>) = Enumerate<spec::SplitKeyMethod>,
    /// *Split Key Parts*.
    SplitKeyParts(i32) = Integer,
    /// *Split Key Threshold*.
    SplitKeyThreshold(i32) = Integer,
    /// *State*.
    State(Enumerated<spec::State>) = Enumerate<spec::State>,
    /// *Unique Identifier*.
    UniqueIdentifier(Identifier) = Typed<Identifier>,
    /// *Usage Limits*.
    UsageLimits(UsageLimits) = Typed<UsageLimits>,
    /// *X.509 Certificate Identifier*.
    X509CertificateIdentifier(X509CertificateIdentifier) = Typed<X509CertificateIdentifier>,
    /// *X.509 Certificate Issuer*.
    X509CertificateIssuer(X509CertificateIssuer) = Typed<X509CertificateIssuer>,
    /// *X.509 Certificate Subject*.
    X509CertificateSubject(X509CertificateSubject) = Typed<X509CertificateSubject>,
}

impl Attribute {
    /// Writes a structure with tag `tag` (usually *Attributes*) containing
    /// `attributes`, in order.
    pub fn encode_all(tag: Tag, attributes: &[Attribute], version: Version) -> Result<Ttlv> {
        let mut structure = Writer::new(tag, version)?;
        for attribute in attributes {
            structure.put_item(attribute.encode(version)?);
        }
        Ok(structure.finish())
    }

    /// Reads every attribute of a structure with tag `tag`.
    pub fn decode_all(item: &Ttlv, tag: Tag, version: Version) -> Result<Vec<Attribute>> {
        Reader::new(item, tag, version)?; // checks the tag and the type
        fields::structure(item)?
            .iter()
            .map(|attribute| Attribute::decode(attribute, version))
            .collect()
    }
}
