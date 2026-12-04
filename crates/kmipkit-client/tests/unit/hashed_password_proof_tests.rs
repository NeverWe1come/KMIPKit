use super::{hashed_password_digest, verify_server_hashed_password};
use kmipkit_protocol::SecretBytes;
use openssl::hash::{MessageDigest, hash};

#[test]
fn hashed_password_proof_is_bound_to_timestamp_and_both_secrets() {
    let timestamp = 123_i64;
    let digest = hashed_password_digest(6).unwrap();
    let secrets = (
        SecretBytes::new(vec![0x21; 32]),
        SecretBytes::new(vec![0x42; 32]),
    );
    let inner = hash(MessageDigest::sha256(), &[0x42; 32]).unwrap();
    let input = [timestamp.to_be_bytes().as_slice(), &[0x21; 32], &inner].concat();
    let expected = hash(MessageDigest::sha256(), &input).unwrap();
    assert!(verify_server_hashed_password(
        digest, &secrets, timestamp, &expected
    ));
    assert!(!verify_server_hashed_password(
        digest,
        &secrets,
        timestamp + 1,
        &expected
    ));
    assert!(!verify_server_hashed_password(
        digest,
        &secrets,
        timestamp,
        &expected[..12]
    ));
}
