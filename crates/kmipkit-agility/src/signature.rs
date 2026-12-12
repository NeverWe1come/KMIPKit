//! Signed policies (decision 0036, point 4): optional, and off by default.
//! The fingerprint of a policy says that it changed; its signature says who
//! changed it.
//!
//! The signature is the last line of the policy:
//!
//! ```text
//! # kmipkit-signature: <the signature, in base64>
//! ```
//!
//! and it signs the exact bytes before that line. A YAML reader takes the
//! line for a comment, so a signed policy is still a policy; the file or
//! the object holds both, so they never get out of step. The keys are those
//! that sign the text itself, with no digest to agree on: Ed25519, Ed448,
//! and ML-DSA and SLH-DSA where OpenSSL has them (3.5 and later).

use openssl::pkey::{Id, PKey, Private, Public};
use openssl::sign::{Signer, Verifier};

/// What starts the last line of a signed policy, before the signature.
pub const SIGNATURE_PREFIX: &str = "# kmipkit-signature: ";

/// Why a key could not be read, or a text could not be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureError(String);

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignatureError {}

/// The start of the algorithm identifier of ML-DSA and SLH-DSA keys, in
/// DER: the arc 2.16.840.1.101.3.4.3 of NIST's signature algorithms.
const NIST_SIGNATURES: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

/// Whether the key whose public part is `der` (a SubjectPublicKeyInfo)
/// signs the text itself: Ed25519 and Ed448 by their type, ML-DSA
/// (2.16.840.1.101.3.4.3.17 to 19) and SLH-DSA (.20 to .31) by their
/// algorithm identifier, since OpenSSL gives keys of a provider no type.
fn signs_the_text(id: Id, der: &[u8]) -> Result<(), SignatureError> {
    if id == Id::ED25519 || id == Id::ED448 {
        return Ok(());
    }
    // The identifier is the first item of the first structure.
    let nist = der
        .windows(NIST_SIGNATURES.len() + 1)
        .take(16)
        .any(|window| {
            window[..NIST_SIGNATURES.len()] == NIST_SIGNATURES
                && (0x11..=0x1f).contains(&window[NIST_SIGNATURES.len()])
        });
    if nist {
        return Ok(());
    }
    Err(SignatureError(
        "a policy is signed with an Ed25519, Ed448, ML-DSA or SLH-DSA key, which signs the text itself: this key is of another kind".into(),
    ))
}

/// A public key whose signatures a [`Store`](crate::Store) accepts
/// ([`StoreBuilder::signed_by`](crate::StoreBuilder::signed_by)).
#[derive(Clone)]
pub struct TrustedKey(PKey<Public>);

impl std::fmt::Debug for TrustedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("TrustedKey").field(&self.0.id()).finish()
    }
}

impl TrustedKey {
    /// The public key in `pem` (`-----BEGIN PUBLIC KEY-----`).
    pub fn from_pem(pem: &[u8]) -> Result<TrustedKey, SignatureError> {
        let key = PKey::public_key_from_pem(pem)
            .map_err(|error| SignatureError(format!("not a public key in PEM: {error}")))?;
        let der = key
            .public_key_to_der()
            .map_err(|error| SignatureError(format!("not a public key: {error}")))?;
        signs_the_text(key.id(), &der)?;
        Ok(TrustedKey(key))
    }

    fn verifies(&self, signature: &[u8], text: &[u8]) -> bool {
        Verifier::new_without_digest(&self.0)
            .and_then(|mut verifier| verifier.verify_oneshot(signature, text))
            .unwrap_or(false)
    }
}

/// A private key that signs policies, for whoever administers them: the
/// program that only follows policies needs none.
pub struct SigningKey(PKey<Private>);

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SigningKey").finish_non_exhaustive()
    }
}

impl SigningKey {
    /// The private key in `pem` (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pem(pem: &[u8]) -> Result<SigningKey, SignatureError> {
        let key = PKey::private_key_from_pem(pem)
            .map_err(|error| SignatureError(format!("not a private key in PEM: {error}")))?;
        let der = key
            .public_key_to_der()
            .map_err(|error| SignatureError(format!("not a private key: {error}")))?;
        signs_the_text(key.id(), &der)?;
        Ok(SigningKey(key))
    }

    /// `text` signed: its lines, without a signature line it had and
    /// without blank lines at its end, each ending as the text's lines end
    /// (`\r\n` if it has any), and then the signature line.
    pub fn sign(&self, text: &str) -> Result<String, SignatureError> {
        let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let trimmed = text.trim_end_matches(['\r', '\n']);
        let body = split(trimmed)
            .map_or(trimmed, |(body, _)| body)
            .trim_end_matches(['\r', '\n']);
        let body = if body.is_empty() {
            String::new()
        } else {
            format!("{body}{newline}")
        };
        let signature = Signer::new_without_digest(&self.0)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(body.as_bytes()))
            .map_err(|error| SignatureError(format!("cannot sign: {error}")))?;
        Ok(format!(
            "{body}{SIGNATURE_PREFIX}{}{newline}",
            openssl::base64::encode_block(&signature)
        ))
    }
}

/// `text` cut before its last line, and that line's signature in base64, if
/// the last line is a signature line: the prefix, base64, and at most a
/// `\r` and a `\n` after it, nothing else.
pub(crate) fn split(text: &str) -> Option<(&str, &str)> {
    let lines = text.strip_suffix('\n').unwrap_or(text);
    let lines = lines.strip_suffix('\r').unwrap_or(lines);
    let start = lines.rfind('\n').map_or(0, |newline| newline + 1);
    let signature = lines[start..].strip_prefix(SIGNATURE_PREFIX)?;
    let base64 = !signature.is_empty()
        && signature
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    base64.then_some((&text[..start], signature))
}

/// The part of `text` a key of `keys` signed, or why there is none.
pub(crate) fn verified<'a>(text: &'a str, keys: &[TrustedKey]) -> Result<&'a str, String> {
    let (body, signature) = split(text).ok_or_else(|| {
        format!("the policy is not signed: its last line is not \"{SIGNATURE_PREFIX}...\"")
    })?;
    let signature = openssl::base64::decode_block(signature)
        .map_err(|_| "the signature is not base64".to_string())?;
    if keys
        .iter()
        .any(|key| key.verifies(&signature, body.as_bytes()))
    {
        Ok(body)
    } else {
        Err(
            "the signature is not one of a trusted key, or the policy changed after it was signed"
                .into(),
        )
    }
}
