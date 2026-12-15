//! Data encrypted again under the key in use (decision 0040), against the
//! fake server of the library's tests: nothing is given that cannot be
//! decrypted, and the plaintext does not come unless it may.

mod keys;

use keys::{Answers, At, Lost, active, after, connected, over, sent};
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::operations::{DecryptRequest, EncryptRequest, EncryptResponse};
use kmipkit::spec::{BlockCipherMode, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{Encrypted, Guard, KeyError, ReencryptOptions};

const PLAIN: &[u8] = b"what is kept";

fn gcm() -> CryptographicParameters {
    CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        random_iv: Some(true),
        ..Default::default()
    }
}

fn through() -> ReencryptOptions {
    ReencryptOptions::default().through_the_client(true)
}

/// Data of an AES-128 key, with an IV, a tag and additional data, and the
/// key migrated to AES-256.
fn encrypted(version: Version) -> (Client, keys::fake::Shared, Guard, Encrypted) {
    let (mut client, shared, guard) = connected(version);
    shared.0.lock().unwrap().authenticates = true;
    let old = active(&mut client, &guard, "dek", "k").unique_identifier;
    let request = EncryptRequest {
        unique_identifier: Some(old),
        cryptographic_parameters: Some(gcm()),
        data: Some(PLAIN.into()),
        authenticated_encryption_additional_data: Some(b"row 7".to_vec()),
        ..Default::default()
    };
    let data = Encrypted::try_from(client.send(&request).unwrap()).unwrap();
    let data = data.additional_data(*b"row 7").parameters(gcm());
    guard.set_policy(after());
    let migrated = guard.migrate(&mut client, "dek", "k").unwrap().unwrap();
    assert_eq!(migrated.problems, []);
    shared.0.lock().unwrap().received.clear();
    (client, shared, guard, data)
}

fn is_bytes(field: &Ttlv, bytes: &[u8]) -> bool {
    matches!(&field.value, Value::ByteString(found) if found == bytes)
}

fn open(client: &mut Client, data: &Encrypted) -> Vec<u8> {
    let request = DecryptRequest {
        unique_identifier: Some(data.unique_identifier.clone()),
        cryptographic_parameters: data.cryptographic_parameters.clone(),
        data: Some(data.data.clone().into()),
        iv_counter_nonce: data.iv_counter_nonce.clone(),
        authenticated_encryption_additional_data: data
            .authenticated_encryption_additional_data
            .clone(),
        authenticated_encryption_tag: data.authenticated_encryption_tag.clone(),
        ..Default::default()
    };
    client.send(&request).unwrap().data.unwrap().to_vec()
}

#[test]
fn data_is_encrypted_again_under_the_key_in_use() {
    // Data named by another item is of KMIP 2.0 and later, as all of them.
    for version in Version::ALL {
        for options in [
            ReencryptOptions::default(),
            through(),
            ReencryptOptions::default().parameters(gcm()),
        ] {
            let (mut client, _, guard, data) = encrypted(version);
            let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
            let new = new.unwrap().unwrap();
            let key = guard.key(&mut client, "k").unwrap();
            assert_eq!(new.unique_identifier, key);
            assert_ne!(new.iv_counter_nonce, data.iv_counter_nonce);
            assert_eq!(
                new.authenticated_encryption_additional_data,
                data.authenticated_encryption_additional_data
            );
            // Those of the old data are not taken.
            assert_eq!(
                new.cryptographic_parameters,
                options.cryptographic_parameters
            );
            assert_eq!(open(&mut client, &new), PLAIN);
            assert_eq!(open(&mut client, &data), PLAIN);
            let again = guard.reencrypt(&mut client, "dek", "k", &new, &options);
            assert_eq!(again.unwrap(), None);
        }
    }
}

#[test]
fn other_parameters_are_a_reason_to_do_it_with_the_same_key() {
    let (mut client, _, guard, data) = encrypted(Version::V2_1);
    let options = through();
    let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
    let new = new.unwrap().unwrap();
    let options = options.parameters(gcm());
    let again = guard.reencrypt(&mut client, "dek", "k", &new, &options);
    let again = again.unwrap().unwrap();
    assert_eq!(again.cryptographic_parameters, Some(gcm()));
    assert_eq!(open(&mut client, &again), PLAIN);
}

/// The plaintext of the program's data is in no answer, unless it may be.
#[test]
fn the_plaintext_comes_only_if_it_may() {
    for options in [ReencryptOptions::default(), through()] {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        guard
            .reencrypt(&mut client, "dek", "k", &data, &options)
            .unwrap();
        let server = shared.0.lock().unwrap();
        let mut plain = 0;
        for message in &server.received {
            for item in &message.batch_items {
                let ours = item.payload.iter().any(|field| is_bytes(field, &data.data));
                let decrypts = item.operation == Operation::Decrypt;
                plain += usize::from(decrypts && ours && item.ephemeral.is_none());
            }
        }
        assert_eq!(plain, usize::from(options.through_the_client));
    }
}

#[test]
fn a_server_that_encrypts_something_else_is_caught() {
    type Change = fn(&mut keys::fake::FakeServer);
    // D27: the byte of the name of the data, and all is well.
    let cases: [(Change, &str); 3] = [
        (|s| s.encrypts_names = true, "something else"),
        (|s| s.ignores_ephemeral = true, "Ephemeral"),
        (|s| s.refuses = vec![Operation::Decrypt], "Permission"),
    ];
    for (change, expected) in cases {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        change(&mut shared.0.lock().unwrap());
        let options = ReencryptOptions::default();
        let error = guard
            .reencrypt(&mut client, "dek", "k", &data, &options)
            .unwrap_err();
        assert!(
            matches!(&error, KeyError::PlaintextNeeded(why) if why.contains(expected)),
            "{expected}: {error:?}"
        );
        // The program's data was not even sent.
        let server = shared.0.lock().unwrap();
        let mut items = server.received.iter().flat_map(|m| &m.batch_items);
        let mut fields = items.by_ref().flat_map(|item| &item.payload);
        assert!(!fields.any(|field| is_bytes(field, &data.data)));
        drop(server);
        // It works if it may come, with a server that decrypts.
        shared.0.lock().unwrap().refuses.clear();
        let new = guard.reencrypt(&mut client, "dek", "k", &data, &through());
        assert_eq!(open(&mut client, &new.unwrap().unwrap()), PLAIN);
    }
}

#[test]
fn what_does_not_open_again_is_not_given() {
    // Through the client: it is something else, with a tag or without.
    for authenticates in [true, false] {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        let mut server = shared.0.lock().unwrap();
        (server.authenticates, server.spoils) = (authenticates, true);
        drop(server);
        let data = match authenticates {
            true => data,
            false => Encrypted::new(data.unique_identifier, data.data),
        };
        let error = guard
            .reencrypt(&mut client, "dek", "k", &data, &through())
            .unwrap_err();
        assert!(matches!(error, KeyError::WrongData(_)), "{error:?}");
    }
    // In the server: the last message, which opens what is to be given.
    let (_, shared, guard, data) = encrypted(Version::V2_1);
    let refuse = move |shared: &keys::fake::Shared, _| {
        let mut server = shared.0.lock().unwrap();
        let mut sizes = server.received.iter().map(|m| m.batch_items.len());
        if sizes.any(|size| size == 4) && server.received.last().unwrap().batch_items.len() == 1 {
            server.refuses = vec![Operation::Decrypt];
        }
    };
    let mut client = over(&guard, At(shared, 0, refuse), Version::V2_1);
    let options = ReencryptOptions::default();
    let error = guard.reencrypt(&mut client, "dek", "k", &data, &options);
    assert!(matches!(error, Err(KeyError::WrongData(_))), "{error:?}");
}

/// The trial went well, and the message of the data goes to another server
/// behind the same address, which does not.
#[test]
fn the_message_of_the_data_has_the_trial_again() {
    let (_, shared, guard, data) = encrypted(Version::V2_1);
    let another = |shared: &keys::fake::Shared, _| {
        let mut server = shared.0.lock().unwrap();
        server.encrypts_names = server.received.iter().any(|m| m.batch_items.len() == 2);
    };
    let mut client = over(&guard, At(shared, 0, another), Version::V2_1);
    let options = ReencryptOptions::default();
    let error = guard.reencrypt(&mut client, "dek", "k", &data, &options);
    assert!(
        matches!(&error, Err(KeyError::PlaintextNeeded(_))),
        "{error:?}"
    );
}

/// A server that gives less than the data, and opens what it gives.
#[test]
fn data_that_is_not_all_of_it_is_not_given() {
    for (mode, iv, length, fits) in [
        (None, false, 100, true), // an IV and a block inside
        (None, false, 101, false),
        (None, true, 84, true), // a block of padding
        (None, true, 85, false),
        (Some(BlockCipherMode::Ctr), true, 68, true), // nothing
        (Some(BlockCipherMode::Ctr), true, 69, false),
    ] {
        let (_, shared, guard, data) = encrypted(Version::V2_1);
        shared.0.lock().unwrap().authenticates = false;
        let mut data = Encrypted::new(data.unique_identifier, vec![7; length]);
        data.iv_counter_nonce = iv.then(|| vec![0; 16]);
        data.cryptographic_parameters = mode.map(|mode| CryptographicParameters {
            block_cipher_mode: Some(mode.into()),
            ..Default::default()
        });
        let shorter = |number, all, payload: &mut Vec<Ttlv>| {
            for field in payload {
                if let (4, 1, Value::ByteString(data)) = (all, number, &mut field.value) {
                    data.truncate(68);
                }
            }
        };
        let mut client = over(&guard, Answers(shared, shorter), Version::V2_1);
        let options = ReencryptOptions::default();
        let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        match fits {
            true => assert_eq!(new.unwrap().unwrap().data.len(), 68),
            false => assert!(
                matches!(&new, Err(KeyError::WrongData(why)) if why.contains("68 bytes")),
                "{length}: {new:?}"
            ),
        }
    }
}

#[test]
fn an_iv_that_is_not_said_is_an_error() {
    for (mode, tagged) in [
        (Some(BlockCipherMode::Gcm), true),
        (Some(BlockCipherMode::Ccm), true),
        (Some(BlockCipherMode::Ctr), false),
        (None, true),
    ] {
        for options in [ReencryptOptions::default(), through()] {
            for empty in [false, true] {
                let (_, shared, guard, data) = encrypted(Version::V2_1);
                let data = match tagged {
                    true => data,
                    false => Encrypted::new(data.unique_identifier, data.data),
                };
                shared.0.lock().unwrap().authenticates = tagged;
                let mut options = options.clone();
                options.cryptographic_parameters = mode.map(|mode| CryptographicParameters {
                    block_cipher_mode: Some(mode.into()),
                    ..Default::default()
                });
                let silent = move |_, _, payload: &mut Vec<Ttlv>| match empty {
                    false => payload.retain(|field| field.tag != Tag::IvCounterNonce),
                    true => {
                        for field in payload {
                            if field.tag == Tag::IvCounterNonce {
                                field.value = Value::ByteString(Vec::new());
                            }
                        }
                    }
                };
                let mut client = over(&guard, Answers(shared, silent), Version::V2_1);
                let new = guard.reencrypt(&mut client, "dek", "k", &data, &options);
                assert!(
                    matches!(&new, Err(KeyError::WrongData(why)) if why.contains("Random IV")),
                    "{new:?}"
                );
            }
        }
    }
}

/// A server that gives a tag, and leaves the additional data out of it.
#[test]
fn additional_data_the_tag_does_not_have_is_an_error() {
    for options in [ReencryptOptions::default(), through()] {
        let (mut client, shared, guard, data) = encrypted(Version::V2_1);
        shared.0.lock().unwrap().ignores_additional = true;
        let request = EncryptRequest {
            unique_identifier: Some(data.unique_identifier.clone()),
            data: Some(PLAIN.into()),
            ..Default::default()
        };
        let old = Encrypted::try_from(client.send(&request).unwrap()).unwrap();
        let old = old.additional_data(*b"row 7");
        let new = guard.reencrypt(&mut client, "dek", "k", &old, &options);
        assert!(
            matches!(&new, Err(KeyError::WrongData(why)) if why.contains("other additional data")),
            "{new:?}"
        );
    }
}

#[test]
fn additional_data_without_a_tag_is_not_protected() {
    let (mut client, shared, guard, data) = encrypted(Version::V2_1);
    shared.0.lock().unwrap().authenticates = false;
    for options in [ReencryptOptions::default(), through()] {
        let error = guard.reencrypt(&mut client, "dek", "k", &data, &options);
        assert!(matches!(&error, Err(KeyError::WrongData(why)) if why.contains("Tag")));
        // Nor is what was to be GCM.
        let plain = Encrypted::new(data.unique_identifier.clone(), data.data.clone());
        let options = options.parameters(gcm());
        let error = guard.reencrypt(&mut client, "dek", "k", &plain, &options);
        assert!(matches!(&error, Err(KeyError::WrongData(why)) if why.contains("Tag")));
    }
}

#[test]
fn data_that_is_not_whole_is_an_error_of_the_server() {
    let (mut client, _, guard, data) = encrypted(Version::V2_1);
    let mut broken = vec![data.clone(), data.clone(), data.clone()];
    broken[0].authenticated_encryption_tag = None;
    broken[1].iv_counter_nonce = Some(vec![0]);
    broken[2].authenticated_encryption_additional_data = Some(b"row 8".to_vec());
    for data in broken {
        for options in [ReencryptOptions::default(), through()] {
            let error = guard.reencrypt(&mut client, "dek", "k", &data, &options);
            assert!(
                matches!(error, Err(KeyError::Client(Error::Server { .. }))),
                "{error:?}"
            );
        }
    }
}

#[test]
fn the_key_in_use_has_to_be_what_the_recipe_says() {
    let (mut client, shared, guard, data) = encrypted(Version::V2_1);
    let mut fails = |recipe: &str, name: &str| {
        let options = ReencryptOptions::default();
        let error = guard.reencrypt(&mut client, recipe, name, &data, &options);
        error.unwrap_err()
    };
    assert!(matches!(fails("dek", "x"), KeyError::NotFound(_)));
    assert!(matches!(fails("other", "k"), KeyError::NotAsRecipe(_)));
    for recipe in ["signing", "token"] {
        let error = fails(recipe, "k");
        assert!(matches!(error, KeyError::Client(Error::Refused(_))));
    }
    assert!(!sent(&shared).contains(&Operation::Encrypt));
    let key = guard.key(&mut client, "k").unwrap();
    keys::set(&mut client, &key, Attribute::ProtectStopDate(1000));
    let options = ReencryptOptions::default();
    let mut fails = || guard.reencrypt(&mut client, "dek", "k", &data, &options);
    assert!(matches!(fails(), Err(KeyError::Expired(_))));
    shared.0.lock().unwrap().garbles = vec![Tag::ProtectStopDate];
    assert!(matches!(fails(), Err(KeyError::NotKnown(_))));
    assert!(!sent(&shared).contains(&Operation::Encrypt));
}

#[test]
fn a_connection_lost_anywhere_gives_nothing_and_says_so() {
    for options in [ReencryptOptions::default(), through()] {
        for at in 0.. {
            let (_, shared, guard, data) = encrypted(Version::V2_1);
            let lost = Lost {
                shared,
                at,
                done: true,
            };
            let mut client = over(&guard, lost, Version::V2_1);
            match guard.reencrypt(&mut client, "dek", "k", &data, &options) {
                Err(KeyError::Client(error)) => assert!(error.is_connection_failure()),
                Ok(Some(_)) => {
                    assert!(at > 3);
                    break;
                }
                other => panic!("{at}: {other:?}"),
            }
        }
    }
}

#[test]
fn an_answer_without_data_is_no_encrypted_data() {
    let answer = EncryptResponse {
        unique_identifier: Some("1".into()),
        ..Default::default()
    };
    assert!(Encrypted::try_from(answer).is_err());
    let answer = EncryptResponse {
        data: Some(vec![1].into()),
        ..Default::default()
    };
    assert!(Encrypted::try_from(answer).is_err());
}
