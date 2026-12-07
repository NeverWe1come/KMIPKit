//! What Cosmian KMS 5.30.0 says it supports, as data, so that the report can
//! compare it with what the checks measure.
//!
//! Transcribed on 2026-12-07 from the tag `5.30.0` of
//! <https://github.com/Cosmian/kms>:
//!
//! - `README.md`, section "KMIP support" (generated there from
//!   `documentation/docs/kmip_support/support.md`): operations, managed
//!   objects, base objects, transparent key structures and attributes, by KMIP
//!   version. Only the 2.0 and 2.1 columns are kept.
//! - `documentation/docs/kmip_support/formats.md`: key format types.
//! - `documentation/docs/kmip_support/objects.md`: object types and their
//!   primitives.
//! - `documentation/docs/certifications_and_compliance/cryptographic_algorithms/algorithms.md`
//!   and `documentation/docs/kmip_support/_mac.md`, `_hash.md`,
//!   `_signature.md`: algorithms. These pages make no difference between KMIP
//!   versions, so their claims count for 2.0 and 2.1 alike. The server under
//!   test is the non-FIPS build, so "non-FIPS only" counts as supported.
//!
//! A row marked [`Claim::Unlisted`] is something the standard defines (or a
//! variant worth knowing about) that those pages do not mention.

use super::harness::Area;

/// What the documentation says about one row, for one KMIP version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// ✅ in the README, or listed as supported in the linked pages.
    Yes,
    /// ❌ in the README, or described as not implemented.
    No,
    /// N/A in the README: not defined in that KMIP version.
    NotApplicable,
    /// Not mentioned.
    Unlisted,
}

use Claim::{No as N, NotApplicable as NA, Unlisted as U, Yes as Y};

/// One row of a table of the report.
#[derive(Debug, Clone, Copy)]
pub struct Row {
    pub name: &'static str,
    /// The claim for KMIP 2.0 and for 2.1.
    pub claims: [Claim; 2],
    /// A remark about the claim, shown under the table.
    pub remark: &'static str,
}

const fn row(name: &'static str, v2_0: Claim, v2_1: Claim) -> Row {
    Row {
        name,
        claims: [v2_0, v2_1],
        remark: "",
    }
}

const fn both(name: &'static str, claim: Claim) -> Row {
    row(name, claim, claim)
}

const fn remark(mut row: Row, remark: &'static str) -> Row {
    row.remark = remark;
    row
}

/// Every operation of KMIP 2.0 and 2.1, in the order of the README table
/// (alphabetical), with the operations the README does not list in their
/// place.
pub const OPERATIONS: &[Row] = &[
    both("Activate", Y),
    both("Add Attribute", Y),
    both("Adjust Attribute", U),
    both("Archive", N),
    both("Cancel", N),
    both("Certify", Y),
    both("Check", Y),
    both("Create", Y),
    both("Create Key Pair", Y),
    both("Create Split Key", Y),
    both("Decrypt", Y),
    both("Delegated Login", N),
    both("Delete Attribute", Y),
    both("Derive Key", Y),
    both("Destroy", Y),
    both("Discover Versions", Y),
    both("Encrypt", Y),
    both("Export", Y),
    both("Get", Y),
    both("Get Attribute List", Y),
    both("Get Attributes", Y),
    row("Get Constraints", NA, Y),
    both("Get Usage Allocation", N),
    both("Hash", Y),
    both("Import", Y),
    both("Interop", U),
    both("Join Split Key", Y),
    both("Locate", Y),
    both("Log", U),
    both("Login", Y),
    both("Logout", Y),
    both("MAC", Y),
    both("MAC Verify", Y),
    remark(
        both("Modify Attribute", Y),
        "The README has one row, \"Set Attribute (Modify)\", for *Set Attribute* and *Modify Attribute*.",
    ),
    both("Notify", N),
    both("Obtain Lease", N),
    remark(
        both("PKCS#11", U),
        "Not in the README table; the text under it says PKCS#11 needs an HSM and a Crypto Officer, which this server does not have.",
    ),
    row("Ping", U, U),
    both("Poll", N),
    row("Process", U, U),
    both("Put", N),
    both("Query", Y),
    row("Query Asynchronous Requests", U, U),
    both("RNG Retrieve", Y),
    both("RNG Seed", Y),
    both("Re-Provision", U),
    both("Re-certify", Y),
    both("Re-key", Y),
    both("Re-key Key Pair", Y),
    both("Recover", N),
    both("Register", Y),
    both("Revoke", Y),
    both("Set Attribute", Y),
    row("Set Constraints", NA, Y),
    row("Set Defaults", U, U),
    both("Set Endpoint Role", U),
    both("Sign", Y),
    both("Signature Verify", Y),
    both("Validate", Y),
];

/// Managed objects: the README table, plus *Certificate Request*, which only
/// `objects.md` and `formats.md` list.
pub const OBJECT_TYPES: &[Row] = &[
    both("Certificate", Y),
    remark(
        both("Certificate Request", Y),
        "Not in the README table; listed in `objects.md` and `formats.md`.",
    ),
    both("Symmetric Key", Y),
    both("Public Key", Y),
    both("Private Key", Y),
    both("Split Key", Y),
    both("Secret Data", Y),
    remark(both("Opaque Object", Y), "\"Opaque Data\" in the README."),
    both("PGP Key", Y),
];

/// Base objects, as in the README table.
pub const BASE_OBJECTS: &[Row] = &[
    remark(
        both("Attribute", N),
        "The README marks the *Attribute* structure ❌ and *Vendor Attribute* (which travels in it) ✅.",
    ),
    both("Credential", N),
    both("Key Block", Y),
    both("Key Value", N),
    both("Key Wrapping Data", Y),
    both("Key Wrapping Specification", Y),
    both("Server Information", Y),
    both("Extension Information", Y),
    both("Data", Y),
    both("Data Length", Y),
    both("Signature Data", Y),
    both("MAC Data", Y),
    remark(
        both("Nonce", Y),
        "The README note says the nonce is \"used by symmetric encryption paths\": measured as *IV/Counter/Nonce*.",
    ),
    both("Correlation Value", Y),
    both("Init Indicator", Y),
    both("Final Indicator", Y),
    both("RNG Parameters", Y),
    both("Profile Information", N),
    both("Validation Information", N),
    both("Capability Information", N),
    both("Authenticated Encryption Additional Data", Y),
    both("Authenticated Encryption Tag", Y),
];

/// Transparent key structures, as in the README table (the rows that exist
/// in KMIP 2.x).
pub const TRANSPARENT_KEYS: &[Row] = &[
    both("Symmetric Key", Y),
    both("DSA Private Key", Y),
    both("DSA Public Key", N),
    both("RSA Private Key", Y),
    both("RSA Public Key", Y),
    both("DH Private Key", N),
    both("DH Public Key", N),
    both("EC Private Key", Y),
    both("EC Public Key", Y),
];

/// Key format types by kind of object, from `formats.md`.
pub const KEY_FORMATS: &[Row] = &[
    both("Symmetric Key: Raw", Y),
    remark(
        both("Symmetric Key: Transparent Symmetric Key", Y),
        "`formats.md` lists only Raw for import and export; the README lists the transparent structure as supported.",
    ),
    both("Symmetric Key: Opaque", U),
    both("Secret Data: Raw", Y),
    both("Secret Data: Opaque", U),
    both("RSA Private Key: PKCS#1", Y),
    both("RSA Private Key: PKCS#8", Y),
    both("RSA Private Key: Transparent RSA Private Key", Y),
    both("RSA Public Key: PKCS#1", Y),
    remark(
        both("RSA Public Key: PKCS#8", Y),
        "`formats.md`: SubjectPublicKeyInfo is called PKCS#8 for public keys.",
    ),
    both("RSA Public Key: Transparent RSA Public Key", Y),
    both("RSA Public Key: X.509", U),
    both("EC Private Key: Transparent EC Private Key", Y),
    both("EC Private Key: PKCS#8", Y),
    both("EC Private Key: ECPrivateKey", Y),
    both("EC Public Key: Transparent EC Public Key", Y),
    both("EC Public Key: PKCS#8", Y),
    both("EC Public Key: X.509", U),
    both("DSA Private Key: Transparent DSA Private Key", Y),
    remark(
        both("DSA Public Key: Transparent DSA Public Key", N),
        "`formats.md` names it as the default format; the README marks the structure ❌.",
    ),
    both("Certificate: X.509", Y),
    both("Certificate Request: PKCS#10", Y),
    remark(
        both("Private Key: PKCS#12", Y),
        "`objects.md` and `_import.md`: a PKCS#12 file can be imported.",
    ),
    both("Key Compression Type: EC Public Key Type Uncompressed", Y),
    remark(
        both(
            "Key Compression Type: EC Public Key Type X9.62 Compressed Prime",
            N,
        ),
        "`formats.md`: any other compression gives *Key Compression Type Not Supported*.",
    ),
];

/// Symmetric keys and secrets the server can generate (*Create*).
pub const KEY_GENERATION: &[Row] = &[
    both("AES-128", Y),
    both("AES-192", Y),
    both("AES-256", Y),
    remark(
        both("AES-512 (for XTS)", Y),
        "`algorithms.md`: AES-XTS \"requires 2 keys (e.g. a double-sized key)\".",
    ),
    both("ChaCha20-256", Y),
    both("ChaCha20-Poly1305-256", U),
    both("HMAC-SHA1", U),
    both("HMAC-SHA224", U),
    both("HMAC-SHA256", Y),
    both("HMAC-SHA384", Y),
    both("HMAC-SHA512", Y),
    remark(
        both("HMAC-SHA3-256", Y),
        "`_mac.md`: \"keys of algorithm HMACSHA3224 to HMACSHA3512 can be created\".",
    ),
    both("HMAC-SHA3-512", Y),
    both("3DES-192", U),
    both("Camellia-256", U),
    both("ARIA-256", U),
    both("SM4-128", U),
    both("Twofish-256", U),
    both("Secret Data (Create)", Y),
];

/// Key pairs the server can generate (*Create Key Pair*).
pub const KEY_PAIRS: &[Row] = &[
    both("RSA-1024", U),
    both("RSA-2048", Y),
    both("RSA-3072", Y),
    both("RSA-4096", Y),
    both("EC P-192", U),
    both("EC P-224", U),
    both("EC P-256", Y),
    both("EC P-384", Y),
    both("EC P-521", Y),
    both("EC secp256k1", Y),
    both("EC brainpoolP256r1", U),
    both("X25519", Y),
    both("X448", Y),
    both("Ed25519", Y),
    both("Ed448", Y),
    both("DSA-2048", U),
    both("DH-2048", U),
    remark(
        both("ML-KEM-768", Y),
        "A KMIP 3.0 algorithm value: in a 2.x message it is outside the standard.",
    ),
    remark(both("ML-DSA-65", Y), "As ML-KEM."),
    remark(both("SLH-DSA-SHA2-128s", Y), "As ML-KEM."),
];

/// *Encrypt* and *Decrypt*.
pub const ENCRYPTION: &[Row] = &[
    both("AES-GCM", Y),
    both("AES-CBC (PKCS#5 padding)", U),
    both("AES-CBC (no padding)", U),
    both("AES-ECB", U),
    both("AES-CTR", U),
    both("AES-CFB", U),
    both("AES-OFB", U),
    both("AES-CCM", U),
    both("AES-XTS", Y),
    remark(
        both("AES-GCM-SIV", Y),
        "Not a KMIP block cipher mode: sent as Cosmian's extension value.",
    ),
    both("AES Key Wrap (RFC 3394) as a mode of Encrypt", U),
    both(
        "AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt",
        U,
    ),
    both("ChaCha20-Poly1305", Y),
    both("ChaCha20", U),
    both("3DES-CBC", U),
    both("RSA-OAEP", Y),
    both("RSA PKCS#1 v1.5", Y),
    remark(
        both("RSA-OAEP with AES-128-GCM (hybrid)", Y),
        "`algorithms.md`, \"RSA OAEP AES 128 GCM\": selected with an RSA key and *Cryptographic Algorithm* AES.",
    ),
    both("ECIES (NIST curves)", Y),
    both("Salsa sealed box (X25519)", Y),
];

/// *Sign* and *Signature Verify*.
pub const SIGNATURES: &[Row] = &[
    both("RSASSA-PSS, SHA-256", Y),
    both("RSASSA-PSS, SHA-384", Y),
    both("RSASSA-PSS, SHA-512", Y),
    both("RSA PKCS#1 v1.5, SHA-1", U),
    both("RSA PKCS#1 v1.5, SHA-256", Y),
    both("RSA PKCS#1 v1.5, SHA-384", Y),
    both("RSA PKCS#1 v1.5, SHA-512", Y),
    both("ECDSA P-256, SHA-256", Y),
    both("ECDSA P-384, SHA-384", Y),
    both("ECDSA P-521, SHA-512", Y),
    both("ECDSA secp256k1, SHA-256", Y),
    both("Ed25519", Y),
    both("Ed448", Y),
    both("Digested Data (RSASSA-PSS, SHA-256)", Y),
    both("Digested Data (ECDSA P-256, SHA-256)", Y),
    remark(
        both("ML-DSA-65", Y),
        "A KMIP 3.0 algorithm value: in a 2.x message it is outside the standard.",
    ),
];

/// *MAC* and *MAC Verify*.
pub const MACS: &[Row] = &[
    both("HMAC-MD5", U),
    both("HMAC-SHA1", Y),
    both("HMAC-SHA224", Y),
    both("HMAC-SHA256", Y),
    both("HMAC-SHA384", Y),
    both("HMAC-SHA512", Y),
    both("HMAC-SHA3-224", Y),
    both("HMAC-SHA3-256", Y),
    both("HMAC-SHA3-384", Y),
    both("HMAC-SHA3-512", Y),
    both("AES-CMAC", Y),
    both("AES-GMAC", Y),
];

/// *Hash*. `_hash.md`: "Other algorithms return Feature Not Supported".
pub const HASHES: &[Row] = &[
    both("MD5", N),
    both("SHA-1", N),
    both("SHA-224", Y),
    both("SHA-256", Y),
    both("SHA-384", Y),
    both("SHA-512", Y),
    both("SHA-512/224", N),
    both("SHA-512/256", N),
    both("SHA3-224", Y),
    both("SHA3-256", Y),
    both("SHA3-384", Y),
    both("SHA3-512", Y),
    both("RIPEMD-160", N),
];

/// *Derive Key*.
pub const DERIVATIONS: &[Row] = &[
    both("PBKDF2, SHA-1", Y),
    both("PBKDF2, SHA-256", Y),
    both("PBKDF2, SHA-512", Y),
    both("HKDF, SHA-256", Y),
    both("HKDF, SHA-512", Y),
    both("HASH, SHA-256", Y),
    both("HMAC, SHA-256", Y),
    both("ENCRYPT", U),
    both("NIST 800-108-C", U),
    both("NIST 800-108-F", U),
    both("NIST 800-108-DPI", U),
    both("Asymmetric Key", U),
    both("AWS Signature Version 4", U),
];

/// Key wrapping in *Get*, *Export*, *Register* and *Import*.
pub const WRAPPING: &[Row] = &[
    both("AES Key Wrap (RFC 3394)", Y),
    both("AES Key Wrap with Padding (RFC 5649)", Y),
    both("AES-GCM", Y),
    both("RSA-OAEP", Y),
    both("RSA PKCS#1 v1.5", Y),
    remark(
        both("RSA-AES Key Wrap (CKM_RSA_AES_KEY_WRAP)", Y),
        "`algorithms.md`: selected with an RSA key and *Padding Method* None.",
    ),
    both("ECIES (NIST curves)", Y),
    both("Salsa sealed box (X25519)", Y),
    both("Encoding Option: TTLV Encoding", U),
    both("Wrapping Method: MAC/sign", U),
];

/// Attributes, as in the README table (the three Cosmian extensions that
/// are not KMIP attributes are left out: *Attribute Index*, *Critical*,
/// *Object Group Member*).
pub const ATTRIBUTES: &[Row] = &[
    both("Activation Date", Y),
    both("Alternative Name", Y),
    both("Always Sensitive", Y),
    both("Application Specific Information", Y),
    both("Archive Date", Y),
    both("Certificate Attributes", Y),
    both("Certificate Length", Y),
    both("Certificate Type", Y),
    both("Comment", Y),
    both("Compromise Date", Y),
    both("Compromise Occurrence Date", Y),
    both("Contact Information", Y),
    both("Cryptographic Algorithm", Y),
    both("Cryptographic Domain Parameters", Y),
    both("Cryptographic Length", Y),
    both("Cryptographic Parameters", Y),
    both("Cryptographic Usage Mask", Y),
    both("Deactivation Date", Y),
    both("Description", Y),
    both("Destroy Date", Y),
    both("Digest", Y),
    both("Digital Signature Algorithm", Y),
    both("Extractable", Y),
    both("Fresh", Y),
    both("Initial Date", Y),
    both("Key Format Type", Y),
    both("Key Value Location", Y),
    both("Key Value Present", Y),
    both("Last Change Date", Y),
    both("Lease Time", Y),
    both("Link", Y),
    both("Name", Y),
    both("Never Extractable", Y),
    both("NIST Key Type", Y),
    both("Object Group", Y),
    both("Object Type", Y),
    both("Opaque Data Type", Y),
    both("Original Creation Date", Y),
    both("PKCS#12 Friendly Name", Y),
    both("Process Start Date", Y),
    both("Protect Stop Date", Y),
    both("Protection Level", Y),
    both("Protection Period", Y),
    both("Protection Storage Mask", Y),
    both("Quantum Safe", Y),
    both("Random Number Generator", Y),
    both("Revocation Reason", Y),
    row("Rotate Automatic", NA, Y),
    row("Rotate Date", NA, Y),
    row("Rotate Generation", NA, Y),
    row("Rotate Interval", NA, Y),
    row("Rotate Latest", NA, Y),
    row("Rotate Name", NA, Y),
    row("Rotate Offset", NA, Y),
    both("Sensitive", Y),
    both("Short Unique Identifier", Y),
    both("State", Y),
    both("Unique Identifier", Y),
    both("Usage Limits", Y),
    both("Vendor Attribute", Y),
    both("X.509 Certificate Identifier", Y),
    both("X.509 Certificate Issuer", Y),
    both("X.509 Certificate Subject", Y),
];

/// The tables of the report, in order: the area, its title, the heading of
/// the first column, where the claims come from, and the rows.
/// `documentation/docs/kmip_support/messages.md`, "Batch semantics". The
/// documentation says nothing of the Asynchronous Indicator; the README
/// marks Poll and Cancel as not implemented.
pub const MESSAGES: &[Row] = &[
    both("Batch: several operations in one message", Y),
    both("Batch: ID Placeholder", Y),
    both("Batch Error Continuation Option: Stop (and the default)", Y),
    both("Batch Error Continuation Option: Continue", Y),
    both("Batch Error Continuation Option: Undo", Y),
    both("Asynchronous Indicator: Prohibited", U),
    both("Asynchronous Indicator: Optional", U),
    remark(
        both("Asynchronous Indicator: Mandatory", U),
        "A server without asynchronous operations cannot honour it; the check passes only if the answer is *Operation Pending*.",
    ),
];

pub const TABLES: &[(Area, &str, &str, &str, &[Row])] = &[
    (
        Area::Operation,
        "Operations by KMIP version",
        "Operation",
        "README, \"Operations by KMIP Version\"",
        OPERATIONS,
    ),
    (
        Area::Message,
        "Messages: batches and the Asynchronous Indicator",
        "Feature",
        "`messages.md`, \"Batch semantics\"",
        MESSAGES,
    ),
    (
        Area::ObjectType,
        "Managed objects",
        "Managed object",
        "README, \"Managed Objects\"; `objects.md`",
        OBJECT_TYPES,
    ),
    (
        Area::BaseObject,
        "Base objects",
        "Base object",
        "README, \"Base Objects\"",
        BASE_OBJECTS,
    ),
    (
        Area::TransparentKey,
        "Transparent key structures",
        "Structure",
        "README, \"Transparent Key Structures\"",
        TRANSPARENT_KEYS,
    ),
    (
        Area::KeyFormat,
        "Key format types",
        "Object: Key Format Type",
        "`formats.md`",
        KEY_FORMATS,
    ),
    (
        Area::KeyGeneration,
        "Algorithms: symmetric key generation (Create)",
        "Key",
        "`objects.md`, `algorithms.md`, `_mac.md`",
        KEY_GENERATION,
    ),
    (
        Area::KeyPair,
        "Algorithms: key pairs (Create Key Pair)",
        "Key pair",
        "`objects.md`, `algorithms.md`",
        KEY_PAIRS,
    ),
    (
        Area::Encryption,
        "Algorithms and modes: Encrypt and Decrypt",
        "Algorithm",
        "`algorithms.md`, \"Encryption schemes\"",
        ENCRYPTION,
    ),
    (
        Area::Signature,
        "Algorithms: Sign and Signature Verify",
        "Algorithm",
        "`algorithms.md`, \"Signature schemes\"; `_signature.md`",
        SIGNATURES,
    ),
    (
        Area::Mac,
        "Algorithms: MAC and MAC Verify",
        "Algorithm",
        "`algorithms.md`, \"Message authentication codes\"; `_mac.md`",
        MACS,
    ),
    (
        Area::Hash,
        "Algorithms: Hash",
        "Algorithm",
        "`algorithms.md`, \"Hash functions\"; `_hash.md`",
        HASHES,
    ),
    (
        Area::Derivation,
        "Algorithms: Derive Key",
        "Method",
        "`algorithms.md`, \"Key derivation\"",
        DERIVATIONS,
    ),
    (
        Area::Wrapping,
        "Algorithms: key wrapping (Get, Export, Register, Import)",
        "Scheme",
        "`algorithms.md`, \"Key-wrapping schemes\"",
        WRAPPING,
    ),
    (
        Area::Attribute,
        "Attributes",
        "Attribute",
        "README, \"Attributes\"",
        ATTRIBUTES,
    ),
];
