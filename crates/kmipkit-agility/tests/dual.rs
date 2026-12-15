//! Two signatures with keys of two recipes (decision 0040), against the fake
//! server of the library's tests: what counts as two, and what does not.

mod keys;

use keys::{Lost, active, connected, names, over, sent, set};
use kmipkit::protocol::attributes::{Attribute, RevocationReason};
use kmipkit::spec::{CryptographicAlgorithm, Operation, RevocationReasonCode, Tag};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{
    Guard, KeyError, KeySignature, Mode, Policy, SignWith, SignatureCheck, VerifyOptions,
};

use SignatureCheck::{Denied, Invalid, Unknown, Valid};

const DATA: &[u8] = b"a contract";

fn policy(rules: &str) -> Policy {
    Policy::from_yaml(&format!(
        "format: 1
name: dual
recipes:
  rsa:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 3072}}
  ed:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}}
  ecdsa:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}}
  ec:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: EC, Cryptographic Length: 256}}
  dek:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 256}}
{rules}"
    ))
    .unwrap()
}

/// Two signatures, of the keys `one` (RSA) and `other` (Ed25519).
fn signed(version: Version) -> (Client, keys::fake::Shared, Guard, [KeySignature; 2]) {
    let (mut client, shared, guard) = connected(version);
    guard.set_policy(policy(""));
    active(&mut client, &guard, "rsa", "one");
    active(&mut client, &guard, "ed", "other");
    let signatures = guard.sign_dual(&mut client, &both(), DATA).unwrap();
    shared.0.lock().unwrap().received.clear();
    (client, shared, guard, signatures)
}

fn both() -> [SignWith; 2] {
    [SignWith::new("rsa", "one"), SignWith::new("ed", "other")]
}

#[test]
fn both_signatures_are_made_and_verified() {
    for version in Version::ALL {
        let (mut client, _, guard, signatures) = signed(version);
        assert_eq!(
            names(&mut client, &signatures[0].public_key),
            ["one-public"]
        );
        assert_eq!(
            names(&mut client, &signatures[1].public_key),
            ["other-public"]
        );
        let options = VerifyOptions::default();
        let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
        assert_eq!(checks.unwrap(), [Valid, Valid]);
        let checks = guard.verify_dual(&mut client, b"another", &signatures, options);
        assert!(matches!(checks, Err(KeyError::NotVerified(_))));
    }
}

#[test]
fn one_valid_signature_is_enough_only_if_the_program_says_so() {
    let (mut client, _, guard, good) = signed(Version::V2_1);
    for wrong in [0, 1] {
        let mut signatures = good.clone();
        signatures[wrong].signature[0] ^= 1;
        let mut verify = |options| guard.verify_dual(&mut client, DATA, &signatures, options);
        assert!(matches!(
            verify(VerifyOptions::default()),
            Err(KeyError::NotVerified(why)) if why.contains("not valid")
        ));
        let checks = verify(VerifyOptions::default().one_is_enough(true)).unwrap();
        assert_eq!((&checks[wrong], &checks[1 - wrong]), (&Invalid, &Valid));
    }
    let mut signatures = good;
    for signature in &mut signatures {
        signature.signature[0] ^= 1;
    }
    let options = VerifyOptions::default().one_is_enough(true);
    let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
    assert!(matches!(checks, Err(KeyError::NotVerified(_))));
}

#[test]
fn the_same_key_or_signature_twice_never_counts() {
    let (mut client, shared, guard, good) = signed(Version::V2_1);
    let [one, other] = good.clone();
    let all = VerifyOptions::default()
        .one_is_enough(true)
        .accept_denied(true);
    let mut altered = one.clone();
    altered.signature[0] ^= 1;
    let mut copied = other.clone();
    copied.signature = one.signature.clone();
    for pair in [
        [one.clone(), one.clone()],
        [one.clone(), altered],
        [one.clone(), copied],
    ] {
        for options in [VerifyOptions::default(), all] {
            let checks = guard.verify_dual(&mut client, DATA, &pair, options);
            assert!(matches!(checks, Err(KeyError::NotVerified(_))));
        }
    }
    assert_eq!(sent(&shared), []);
    // A key of the same kind may be the same one, registered twice.
    let twin = active(&mut client, &guard, "rsa", "twin");
    let public = twin.public_key.unwrap();
    let pair = [one, KeySignature::new(public, b"another".to_vec())];
    let checks = guard.verify_dual(&mut client, DATA, &pair, all);
    assert!(matches!(checks, Err(KeyError::NotVerified(why)) if why.contains("one kind")));
    assert!(!sent(&shared).contains(&Operation::SignatureVerify));
}

#[test]
fn a_key_the_policies_refuse_now_does_not_count_unless_accepted() {
    let (mut client, _, guard, signatures) = signed(Version::V2_1);
    let rules = [
        "field: Cryptographic Algorithm\n    deny: RSA",
        "field: Cryptographic Length\n    when: {Cryptographic Algorithm: RSA}\n    allow: 4096",
        "field: Cryptographic Algorithm\n    object_types: [Private Key]\n    deny: RSA",
    ];
    for rule in rules {
        // Of a policy that makes none: with its recipe it would not load.
        let text = format!(
            "format: 1\nname: later\nrules:\n  - rule: no-rsa\n    operations: [Create Key Pair]\n    {rule}\n"
        );
        guard.set_policy(Policy::from_yaml(&text).unwrap());
        // Whatever the mode: this is not a request to refuse.
        for mode in [Mode::Enforce, Mode::Off] {
            guard.set_mode(mode);
            let mut verify = |options| guard.verify_dual(&mut client, DATA, &signatures, options);
            assert!(matches!(
                verify(VerifyOptions::default()),
                Err(KeyError::NotVerified(why)) if why.contains("no-rsa")
            ));
            let checks = verify(VerifyOptions::default().one_is_enough(true)).unwrap();
            assert!(matches!(&checks, [Denied(why), Valid] if why.contains("no-rsa")));
            let checks = verify(VerifyOptions::default().accept_denied(true)).unwrap();
            assert_eq!(checks, [Valid, Valid]);
        }
    }
    // A rule about how a key is made says nothing of its kind.
    let way = "format: 1\nname: later\nrules:\n  - rule: grouped\n    operations: [Create Key Pair]\n    field: Object Group\n    require: true\n";
    guard.set_policy(Policy::from_yaml(way).unwrap());
    let options = VerifyOptions::default();
    let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
    assert_eq!(checks.unwrap(), [Valid, Valid]);
}

#[test]
fn what_the_server_does_not_say_is_not_valid() {
    type Change = fn(&mut keys::fake::FakeServer);
    let cases: [Change; 5] = [
        |s| s.refuses = vec![Operation::SignatureVerify],
        |s| s.refuses = vec![Operation::GetAttributes],
        |s| s.hides = vec![Tag::CryptographicAlgorithm],
        |s| s.says_states = false,
        |s| s.ignores = vec![Operation::SignatureVerify],
    ];
    for (index, change) in cases.into_iter().enumerate() {
        let (mut client, shared, guard, signatures) = signed(Version::V2_1);
        change(&mut shared.0.lock().unwrap());
        for options in [
            VerifyOptions::default(),
            VerifyOptions::default()
                .one_is_enough(true)
                .accept_denied(true),
        ] {
            let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
            assert!(
                matches!(&checks, Err(KeyError::NotVerified(why)) if why.contains("not known")),
                "{index}: {checks:?}"
            );
        }
    }
}

#[test]
fn a_compromised_key_never_counts() {
    let (mut client, _, guard, signatures) = signed(Version::V2_1);
    client
        .revoke(
            &signatures[0].public_key,
            RevocationReason::new(RevocationReasonCode::KeyCompromise),
        )
        .send()
        .unwrap();
    let options = VerifyOptions::default()
        .one_is_enough(true)
        .accept_denied(true);
    let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
    let checks = checks.unwrap();
    assert!(matches!(&checks, [Unknown(why), Valid] if why.contains("Compromised")));
    let options = VerifyOptions::default().accept_denied(true);
    let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
    assert!(matches!(checks, Err(KeyError::NotVerified(_))));
}

#[test]
fn two_keys_that_may_be_one_do_not_sign() {
    let (mut client, shared, guard, _) = signed(Version::V2_1);
    for recipe in ["ecdsa", "ec"] {
        active(&mut client, &guard, recipe, recipe);
    }
    active(&mut client, &guard, "dek", "dek");
    let mut sign = |one: (&str, &str), other: (&str, &str)| {
        let keys = [one, other].map(|(recipe, name)| SignWith::new(recipe, name));
        guard.sign_dual(&mut client, &keys, DATA)
    };
    let ed = ("ed", "other");
    for other in [ed, ("ec", "ec"), ("dek", "dek")] {
        let refused = sign(ed, other);
        assert!(matches!(refused, Err(KeyError::Client(Error::Refused(_)))));
    }
    let refused = sign(("ecdsa", "ecdsa"), ("ec", "ec"));
    assert!(matches!(refused, Err(KeyError::Client(Error::Refused(_)))));
    assert!(matches!(
        sign(ed, ("rsa", "ec")),
        Err(KeyError::NotAsRecipe(_))
    ));
    assert!(matches!(sign(ed, ("rsa", "x")), Err(KeyError::NotFound(_))));
    assert!(!sent(&shared).contains(&Operation::Sign));
    sign(ed, ("ecdsa", "ecdsa")).unwrap();
}

#[test]
fn one_signature_alone_is_not_given() {
    let (mut client, shared, guard, _) = signed(Version::V2_1);
    shared.0.lock().unwrap().ignores = vec![Operation::Sign];
    let signed = guard.sign_dual(&mut client, &both(), DATA);
    assert!(matches!(signed, Err(KeyError::NotKnown(_))));
    shared.0.lock().unwrap().ignores.clear();
    shared.0.lock().unwrap().hides = vec![Tag::Link];
    let signed = guard.sign_dual(&mut client, &both(), DATA);
    assert!(matches!(signed, Err(KeyError::NotKnown(_))));
    shared.0.lock().unwrap().hides.clear();
    let ed = guard.key(&mut client, "other").unwrap();
    let other = Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ed448.into());
    set(&mut client, &ed, other);
    let signed = guard.sign_dual(&mut client, &both(), DATA);
    assert!(matches!(signed, Err(KeyError::NotAsRecipe(_))));
}

#[test]
fn a_lost_connection_is_an_error_and_not_a_check() {
    for at in 0..4 {
        let (_, shared, guard, signatures) = signed(Version::V2_1);
        let lost = Lost {
            shared: shared.clone(),
            at,
            done: true,
        };
        let mut client = over(&guard, lost, Version::V2_1);
        let options = VerifyOptions::default().one_is_enough(true);
        let checks = guard.verify_dual(&mut client, DATA, &signatures, options);
        assert!(matches!(checks, Err(KeyError::Client(error)) if error.is_connection_failure()));
    }
    for at in 0.. {
        let (_, shared, guard, _) = signed(Version::V2_1);
        let lost = Lost {
            shared,
            at,
            done: true,
        };
        match guard.sign_dual(&mut over(&guard, lost, Version::V2_1), &both(), DATA) {
            Err(KeyError::Client(error)) => assert!(error.is_connection_failure()),
            Ok(_) => break,
            other => panic!("{other:?}"),
        }
    }
}
