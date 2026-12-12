//! Signed policies: what a signing key signs, what a trusted key accepts,
//! and a store that asks for signatures.

use std::path::{Path, PathBuf};

use kmipkit::Version;
use kmipkit::client::Verdict;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::{CryptographicAlgorithm, Enumeration, ObjectType, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_agility::{
    ChangeKind, Guard, Mode, Policy, PolicyError, SIGNATURE_PREFIX, SigningKey, Source, Store,
    StoreError, TrustedKey,
};
use openssl::pkey::PKey;

const POLICY: &str = "format: 1
name: payments
rules:
  - rule: no-des
    field: Cryptographic Algorithm
    deny: [DES]
";

/// A new Ed25519 key pair: the signing key and its public key.
fn keys() -> (SigningKey, TrustedKey) {
    let key = PKey::generate_ed25519().unwrap();
    let signing = SigningKey::from_pem(&key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let trusted = TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap();
    (signing, trusted)
}

fn invalid(result: Result<Policy, PolicyError>) -> String {
    match result {
        Err(PolicyError::Invalid(problem)) => problem.message,
        other => panic!("not refused as invalid: {other:?}"),
    }
}

#[test]
fn a_signed_policy_is_the_text_and_a_last_line() {
    let (signing, trusted) = keys();
    let signed = signing.sign(POLICY).unwrap();
    assert!(signed.starts_with(POLICY));
    let last = signed.lines().last().unwrap();
    assert!(last.starts_with(SIGNATURE_PREFIX), "{last}");
    assert!(signed.ends_with('\n'));
    // It is still a policy: the line is a comment.
    Policy::from_yaml(&signed).unwrap();
    let policy = Policy::from_signed_yaml(&signed, std::slice::from_ref(&trusted)).unwrap();
    assert_eq!(policy.name(), "payments");

    // Signing again replaces the signature; a text without a final newline
    // gets one.
    assert_eq!(signing.sign(&signed).unwrap(), signed);
    let bare = POLICY.trim_end();
    assert_eq!(signing.sign(bare).unwrap(), signed);
}

#[test]
fn a_policy_changed_unsigned_or_signed_by_another_key_is_invalid() {
    let (signing, trusted) = keys();
    let (other, other_trusted) = keys();
    let signed = signing.sign(POLICY).unwrap();

    let changed = signed.replace("[DES]", "[RC4]");
    assert!(
        invalid(Policy::from_signed_yaml(
            &changed,
            std::slice::from_ref(&trusted)
        ))
        .contains("changed after it was signed")
    );
    assert!(
        invalid(Policy::from_signed_yaml(
            POLICY,
            std::slice::from_ref(&trusted)
        ))
        .contains("is not signed")
    );
    let by_other = other.sign(POLICY).unwrap();
    assert!(
        invalid(Policy::from_signed_yaml(
            &by_other,
            std::slice::from_ref(&trusted)
        ))
        .contains("not one of a trusted key")
    );
    let garbled = format!("{POLICY}{SIGNATURE_PREFIX}not base64!\n");
    assert!(
        invalid(Policy::from_signed_yaml(
            &garbled,
            std::slice::from_ref(&trusted)
        ))
        .contains("not base64")
    );

    // Two trusted keys: either signs, as while the signing key is changed.
    let both = [trusted, other_trusted];
    Policy::from_signed_yaml(&signed, &both).unwrap();
    Policy::from_signed_yaml(&by_other, &both).unwrap();
}

#[test]
fn only_keys_that_sign_the_text_itself_are_taken() {
    let rsa = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let error = SigningKey::from_pem(&rsa.private_key_to_pem_pkcs8().unwrap()).unwrap_err();
    assert!(
        error.to_string().contains("Ed25519, Ed448 or ML-DSA"),
        "{error}"
    );
    let error = TrustedKey::from_pem(&rsa.public_key_to_pem().unwrap()).unwrap_err();
    assert!(
        error.to_string().contains("Ed25519, Ed448 or ML-DSA"),
        "{error}"
    );
    let error = TrustedKey::from_pem(b"not a key").unwrap_err();
    assert!(error.to_string().contains("not a public key"), "{error}");

    let ed448 = PKey::generate_ed448().unwrap();
    let signing = SigningKey::from_pem(&ed448.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let trusted = TrustedKey::from_pem(&ed448.public_key_to_pem().unwrap()).unwrap();
    Policy::from_signed_yaml(&signing.sign(POLICY).unwrap(), &[trusted]).unwrap();
}

fn folder(test: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("signed-{test}"));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

fn write(folder: &Path, text: &str) {
    let temporary = folder.join(".payments.yaml.new");
    std::fs::write(&temporary, text).unwrap();
    std::fs::rename(temporary, folder.join("payments.yaml")).unwrap();
}

#[test]
fn a_store_that_asks_for_signatures_takes_only_signed_versions() {
    let (signing, trusted) = keys();
    let folder = folder("store");
    let store = Store::builder(Source::folder(&folder))
        .signed_by(trusted)
        .build();

    write(&folder, POLICY);
    let error = store.guard("payments", Mode::Enforce).unwrap_err();
    assert!(matches!(error, StoreError::Invalid(_)), "{error}");
    assert!(error.to_string().contains("is not signed"), "{error}");

    write(&folder, &signing.sign(POLICY).unwrap());
    let guard = store.guard("payments", Mode::Enforce).unwrap();

    // Someone changes the file without the key: refused, the signed
    // version stays.
    let tampered = signing.sign(POLICY).unwrap().replace("[DES]", "[RC4]");
    write(&folder, &tampered);
    let changes = store.refresh();
    assert_eq!(changes[0].kind, ChangeKind::Invalid);
    assert!(
        changes[0].message.contains("changed after it was signed"),
        "{}",
        changes[0].message
    );
    assert!(refused(&guard, CryptographicAlgorithm::Des));
    assert!(!refused(&guard, CryptographicAlgorithm::Rc4));

    write(
        &folder,
        &signing
            .sign(&POLICY.replace("[DES]", "[DES, RC4]"))
            .unwrap(),
    );
    assert_eq!(store.refresh()[0].kind, ChangeKind::Applied);
    assert!(refused(&guard, CryptographicAlgorithm::Rc4));
}

fn refused(guard: &Guard, algorithm: CryptographicAlgorithm) -> bool {
    let message = RequestMessage::new(
        Version::V2_1,
        vec![RequestBatchItem::new(
            Operation::Create,
            vec![
                Ttlv::new(
                    Tag::ObjectType,
                    Value::Enumeration(ObjectType::SymmetricKey.value()),
                ),
                Ttlv::structure(
                    Tag::Attributes,
                    vec![Ttlv::new(
                        Tag::CryptographicAlgorithm,
                        Value::Enumeration(algorithm.value()),
                    )],
                ),
            ],
        )],
    );
    matches!(guard.decide(&message), Verdict::Refuse(_))
}
