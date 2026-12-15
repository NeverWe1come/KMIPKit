//! Keys by name and their rotation (decision 0039), against the fake server
//! of the library's tests: what is sent, what is refused before anything
//! changes, and what is left when something fails after the *Re-key*.

#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;

use std::sync::{Arc, Mutex};

use fake::Shared;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{ApplicationSpecificInformation, Attribute};
use kmipkit::protocol::operations::{AddAttributeRequest, SetAttributeRequest};
use kmipkit::spec::{CryptographicAlgorithm, Operation, State, Tag};
use kmipkit::{Client, Error, Version};
use kmipkit_agility::{
    Created, Finding, FindingKind, Guard, Mode, Policy, PolicyTag, RotateOptions, Rotated,
    TAG_NAMESPACE,
};

/// A policy in its version `serial`, with a recipe of each kind.
fn policy(serial: u64) -> Policy {
    Policy::from_yaml(&format!(
        "format: 1
name: payments
serial: {serial}
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 256}}
  short:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: AES, Cryptographic Length: 128}}
  camellia:
    object_type: Symmetric Key
    attributes: {{Cryptographic Algorithm: Camellia, Cryptographic Length: 256}}
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}}
  token:
    object_type: Secret Data
    attributes: {{Cryptographic Length: 256}}
"
    ))
    .unwrap()
}

fn connected(version: Version) -> (Client, Shared, Guard) {
    let guard = Guard::new(policy(1), Mode::Enforce);
    let shared = Shared::new(&[version]);
    shared.0.lock().unwrap().certifies = true; // answers Create Key Pair
    let mut client = Client::over(shared.clone(), version);
    client.set_request_hook(guard.hook());
    (client, shared, guard)
}

/// An Active key of `recipe`, named `name`, and nothing in the record of
/// what the server received.
fn active(
    client: &mut Client,
    shared: &Shared,
    guard: &Guard,
    recipe: &str,
    name: &str,
) -> Created {
    let made = guard.create_key(client, recipe, name).unwrap();
    client.activate(&made.unique_identifier).send().unwrap();
    if let Some(public) = &made.public_key {
        client.activate(public).send().unwrap();
    }
    shared.0.lock().unwrap().received.clear();
    made
}

fn sent(shared: &Shared) -> Vec<Operation> {
    let server = shared.0.lock().unwrap();
    let items = server.received.iter().flat_map(|m| &m.batch_items);
    items.map(|item| item.operation.known().unwrap()).collect()
}

fn read(client: &mut Client, id: &Identifier, tag: Tag) -> Vec<Attribute> {
    let call = client.get_attributes(id).attribute(tag);
    let call = call.unreadable_attributes(kmipkit::client::UnreadableAttributes::Keep);
    let mut attributes = call.send().unwrap().attributes;
    attributes.retain(|attribute| attribute.tag() == tag);
    attributes
}

/// The texts of *Application Specific Information* of `id`, by namespace.
fn information(client: &mut Client, id: &Identifier) -> Vec<(String, String)> {
    read(client, id, Tag::ApplicationSpecificInformation)
        .into_iter()
        .map(|attribute| match attribute {
            Attribute::ApplicationSpecificInformation(found) => {
                (found.namespace, found.data.unwrap())
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

fn refusal<T: std::fmt::Debug>(result: Result<T, Error>) -> String {
    match result.unwrap_err() {
        Error::Refused(why) => why,
        other => panic!("not a refusal: {other:?}"),
    }
}

fn findings(guard: &Guard) -> Arc<Mutex<Vec<Finding>>> {
    let found = Arc::new(Mutex::new(Vec::new()));
    let into = Arc::clone(&found);
    guard.on_finding(move |finding| into.lock().unwrap().push(finding.clone()));
    found
}

fn rotate(guard: &Guard, client: &mut Client, recipe: &str) -> Result<Rotated, Error> {
    guard.rotate(client, recipe, "k", RotateOptions::default())
}

#[test]
fn a_name_gives_the_one_active_key_or_an_error() {
    for version in Version::ALL {
        let (mut client, shared, guard) = connected(version);
        let pair = active(&mut client, &shared, &guard, "signing", "pair");
        assert_eq!(
            guard.key(&mut client, "pair").unwrap(),
            pair.unique_identifier
        );
        assert_eq!(
            Some(guard.key(&mut client, "pair-public").unwrap()),
            pair.public_key
        );

        // None: a key that is not Active does not count.
        let first = guard
            .create_key(&mut client, "dek", "k")
            .unwrap()
            .unique_identifier;
        let why = refusal(guard.key(&mut client, "k"));
        assert!(why.starts_with("no Active key is named \"k\""), "{why}");
        client.activate(&first).send().unwrap();
        assert_eq!(guard.key(&mut client, "k").unwrap(), first);

        // Two: neither is chosen, also when the server says there are two
        // and gives one.
        let second = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
        let why = refusal(guard.key(&mut client, "k"));
        assert!(
            why.starts_with("more than one Active key is named \"k\"")
                && why.contains(&first.to_string())
                && why.contains(&second.to_string()),
            "{why}"
        );
        shared.0.lock().unwrap().longest_page = 1;
        let why = refusal(guard.key(&mut client, "k"));
        assert!(why.starts_with("more than one"), "{why}");
        shared.0.lock().unwrap().received.clear();
        refusal(rotate(&guard, &mut client, "dek"));
        assert_eq!(sent(&shared), [Operation::Locate]);
    }
}

#[test]
fn a_rotation_moves_the_name_and_leaves_the_old_key() {
    for version in Version::ALL {
        let (mut client, shared, guard) = connected(version);
        let old = active(&mut client, &shared, &guard, "dek", "k");
        let encrypt = client.encrypt(&old.unique_identifier, b"before".to_vec());
        let encrypted = encrypt.send().unwrap().data.unwrap();
        shared.0.lock().unwrap().received.clear();

        let rotated = rotate(&guard, &mut client, "dek").unwrap();
        // The mark was right already: nothing was written.
        assert_eq!(
            sent(&shared),
            [
                Operation::Locate,
                Operation::GetAttributes,
                Operation::ReKey,
                Operation::GetAttributes,
                Operation::GetAttributes
            ]
        );
        assert_eq!(rotated.problems, Vec::<String>::new());
        assert_eq!(rotated.replaced, old);
        assert_eq!(rotated.state, Some(State::Active));
        assert_eq!(rotated.replaced_state, Some(State::Active));
        let new = rotated.created.unique_identifier;
        assert_ne!(new, old.unique_identifier);
        assert_eq!(guard.key(&mut client, "k").unwrap(), new);
        let decrypt = client.decrypt(&old.unique_identifier, encrypted.as_slice().to_vec());
        assert_eq!(decrypt.send().unwrap().data.unwrap().as_slice(), b"before");
    }
}

#[test]
fn a_key_pair_rotates_whole() {
    for version in Version::ALL {
        let (mut client, shared, guard) = connected(version);
        let old = active(&mut client, &shared, &guard, "signing", "k");
        guard.set_policy(policy(2));
        let rotated = rotate(&guard, &mut client, "signing").unwrap();
        assert_eq!(rotated.problems, Vec::<String>::new());
        assert_eq!(rotated.replaced, old);
        let public = rotated.created.public_key.unwrap();
        assert_eq!(guard.key(&mut client, "k-public").unwrap(), public);
        // Both keys say the policies in force now.
        for id in [&rotated.created.unique_identifier, &public] {
            let marks = information(&mut client, id);
            assert_eq!(marks.len(), 1);
            assert!(marks[0].1.contains("\"serial\":2"), "{marks:?}");
        }
        // By the name of the public key there is nothing to rotate.
        let why =
            refusal(guard.rotate(&mut client, "signing", "k-public", RotateOptions::default()));
        assert!(
            why.contains("is Public Key") && why.contains("says Private Key"),
            "{why}"
        );
    }
}

#[test]
fn what_is_not_the_recipe_s_is_refused_before_anything_changes() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    for (recipe, expected) in [
        (
            "short",
            "the Cryptographic Length of fake-1, named \"k\", is 256, and the recipe \"short\" says 128",
        ),
        (
            "camellia",
            "the Cryptographic Algorithm of fake-1, named \"k\", is AES, and the recipe \"camellia\" says Camellia",
        ),
        ("signing", "is Symmetric Key"),
        ("token", "makes a Secret Data"),
        ("nothing", "has a recipe \"nothing\""),
    ] {
        let why = refusal(rotate(&guard, &mut client, recipe));
        assert!(why.contains(expected), "{why}");
    }
    // What the server does not say is not taken for right.
    for tag in [
        Tag::CryptographicAlgorithm,
        Tag::CryptographicLength,
        Tag::ObjectType,
    ] {
        shared.0.lock().unwrap().hides = vec![tag];
        let why = refusal(rotate(&guard, &mut client, "dek"));
        assert!(why.starts_with("the server does not say the "), "{why}");
    }
    for tag in [Tag::State, Tag::Name] {
        shared.0.lock().unwrap().hides = vec![tag];
        let why = refusal(rotate(&guard, &mut client, "dek"));
        assert!(why.contains("its attributes do not say so"), "{why}");
    }
    assert!(!sent(&shared).contains(&Operation::ReKey));
    assert_eq!(shared.0.lock().unwrap().stored(), 1);
}

#[test]
fn a_policy_or_a_server_that_refuses_re_key_leaves_the_key_as_it_was() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
    shared.0.lock().unwrap().refuses = vec![Operation::ReKey];
    let error = rotate(&guard, &mut client, "dek").unwrap_err();
    assert!(matches!(error, Error::Server { .. }), "{error:?}");
    assert_eq!(guard.key(&mut client, "k").unwrap(), old);

    shared.0.lock().unwrap().refuses.clear();
    shared.0.lock().unwrap().received.clear();
    let overlap = "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
rules:
  - rule: overlap
    operations: [Re-key]
    field: Offset
    require: true
";
    guard.set_policy(Policy::from_yaml(overlap).unwrap());
    let why = refusal(rotate(&guard, &mut client, "dek"));
    assert!(why.contains("rule \"overlap\""), "{why}");
    assert!(!sent(&shared).contains(&Operation::ReKey));
    let options = RotateOptions::default().offset(60);
    guard.rotate(&mut client, "dek", "k", options).unwrap();
}

#[test]
fn the_mark_is_written_again_beside_the_program_s_own() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
    let own = ApplicationSpecificInformation {
        namespace: "ledger".to_string(),
        data: Some("mine".to_string()),
    };
    client
        .send(&AddAttributeRequest {
            unique_identifier: Some(old),
            new_attribute: Attribute::ApplicationSpecificInformation(own),
        })
        .unwrap();
    guard.set_policy(policy(2));
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.problems, Vec::<String>::new());
    // The one to replace is named: there are two.
    let modified = format!("{:?}", shared.0.lock().unwrap().received);
    assert!(modified.contains("CurrentAttribute"), "{modified}");
    let mut texts = information(&mut client, &rotated.created.unique_identifier);
    texts.sort();
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert_eq!(texts[0].0, TAG_NAMESPACE);
    assert!(texts[0].1.contains("\"serial\":2") && texts[0].1.contains("\"recipe\":\"dek\""));
    assert_eq!(texts[1], ("ledger".to_string(), "mine".to_string()));

    // In another place, where the key has none yet.
    guard.set_tag(PolicyTag::VendorAttribute);
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.problems, Vec::<String>::new());
    assert!(sent(&shared).contains(&Operation::AddAttribute));

    // Nowhere: nothing is written.
    guard.set_tag(PolicyTag::Off);
    guard.set_policy(policy(3));
    shared.0.lock().unwrap().received.clear();
    rotate(&guard, &mut client, "dek").unwrap();
    assert!(!sent(&shared).contains(&Operation::ModifyAttribute));
    assert!(!sent(&shared).contains(&Operation::AddAttribute));
}

#[test]
fn a_mark_that_cannot_be_written_is_a_finding_and_the_rotation_stands() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    let found = findings(&guard);
    guard.set_policy(policy(2));
    shared.0.lock().unwrap().refuses = vec![Operation::ModifyAttribute];
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    let new = rotated.created.unique_identifier;
    assert_eq!(guard.key(&mut client, "k").unwrap(), new);
    assert_eq!(rotated.state, Some(State::Active));
    assert_eq!(rotated.problems.len(), 1);
    let finding = found.lock().unwrap().pop().unwrap();
    assert_eq!(finding.kind, FindingKind::NotMarked);
    assert_eq!(finding.message, rotated.problems[0]);
    assert!(
        finding.message.contains(&new.to_string()) && finding.message.contains("Permission Denied"),
        "{finding:?}"
    );

    // A Description of the program's is not written over.
    guard.set_tag(PolicyTag::Description);
    client
        .send(&AddAttributeRequest {
            unique_identifier: Some(new),
            new_attribute: Attribute::Description("the ledger's".to_string()),
        })
        .unwrap();
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert!(
        rotated.problems[0].contains("one of the program's"),
        "{:?}",
        rotated.problems
    );
    assert_eq!(
        read(
            &mut client,
            &rotated.created.unique_identifier,
            Tag::Description
        ),
        [Attribute::Description("the ledger's".to_string())]
    );
}

#[test]
fn a_new_key_the_server_leaves_pre_active_is_activated() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    shared.0.lock().unwrap().rekeyed_state = Some(State::PreActive);
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.state, Some(State::Active));
    let new = rotated.created.unique_identifier;
    assert_eq!(guard.key(&mut client, "k").unwrap(), new);

    // It cannot be: the program has its identifier, and why.
    shared.0.lock().unwrap().refuses_once_rekeyed = vec![Operation::Activate];
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.state, Some(State::PreActive));
    assert_eq!(rotated.replaced.unique_identifier, new);
    let new = rotated.created.unique_identifier.to_string();
    assert_eq!(rotated.problems.len(), 1);
    assert!(
        rotated.problems[0].starts_with(&format!("the new key {new} could not be activated")),
        "{:?}",
        rotated.problems
    );

    // Nor is another state taken for right.
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "dek", "k");
    shared.0.lock().unwrap().rekeyed_state = Some(State::Deactivated);
    let rotated = rotate(&guard, &mut client, "dek").unwrap();
    assert_eq!(rotated.state, Some(State::Deactivated));
    assert!(rotated.problems[0].ends_with("its state is Deactivated"));
}

#[test]
fn an_offset_leaves_an_overlap_if_the_server_does() {
    for deactivates in [false, true] {
        let (mut client, shared, guard) = connected(Version::V2_1);
        active(&mut client, &shared, &guard, "dek", "k");
        shared.0.lock().unwrap().deactivates_rekeyed = deactivates;
        let options = RotateOptions::default().offset(3600);
        let rotated = guard.rotate(&mut client, "dek", "k", options).unwrap();
        assert_eq!(rotated.state, Some(State::PreActive));
        assert!(!sent(&shared).contains(&Operation::Activate));
        // Until it passes, the name has no Active key.
        assert!(refusal(guard.key(&mut client, "k")).starts_with("no Active key"));
        if deactivates {
            assert_eq!(rotated.replaced_state, Some(State::Deactivated));
            assert!(
                rotated.problems[0].contains("no key protects data until the Offset passes"),
                "{:?}",
                rotated.problems
            );
        } else {
            assert_eq!(rotated.replaced_state, Some(State::Active));
            assert_eq!(rotated.problems, Vec::<String>::new());
        }
    }
}

#[test]
fn whatever_fails_after_the_re_key_the_program_gets_the_new_key() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let old = active(&mut client, &shared, &guard, "signing", "k");
    let found = findings(&guard);
    shared.0.lock().unwrap().refuses_once_rekeyed = vec![Operation::GetAttributes];
    let rotated = rotate(&guard, &mut client, "signing").unwrap();
    assert_eq!(rotated.replaced, old);
    assert_eq!((rotated.state, rotated.replaced_state), (None, None));
    let private = rotated.created.unique_identifier;
    let public = rotated.created.public_key.unwrap();
    assert_eq!(guard.key(&mut client, "k").unwrap(), private);
    // Two for each new key (its state, its mark), one for the old one.
    assert_eq!(rotated.problems.len(), 5, "{:?}", rotated.problems);
    for id in [&private, &public, &old.unique_identifier] {
        assert!(
            rotated.problems.iter().any(|p| p.contains(&id.to_string())),
            "{id}: {:?}",
            rotated.problems
        );
    }
    assert_eq!(found.lock().unwrap().len(), 2);
}

/// Gives the key `id` this *Initial Date*, and *Activation Date* if any.
fn date(client: &mut Client, id: &Identifier, initial: i64, activation: Option<i64>) {
    let dates = std::iter::once(Attribute::InitialDate(initial))
        .chain(activation.map(Attribute::ActivationDate));
    for new_attribute in dates {
        client
            .send(&SetAttributeRequest {
                unique_identifier: Some(id.clone()),
                new_attribute,
            })
            .unwrap();
    }
}

fn days_ago(days: i64) -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(now.as_secs()).unwrap() - days * 86_400
}

#[test]
fn a_key_is_rotated_when_it_is_older_than_its_recipe_says() {
    let due = |initial: Option<i64>, activation: Option<i64>| {
        let (mut client, shared, guard) = connected(Version::V2_1);
        let id = active(&mut client, &shared, &guard, "dek", "k").unique_identifier;
        match initial {
            Some(initial) => date(&mut client, &id, initial, activation),
            None => shared.0.lock().unwrap().hides = vec![Tag::InitialDate],
        }
        let options = RotateOptions::default();
        let first = guard.rotate_if_due(&mut client, "dek", "k", options);
        // Whatever it did, the key is not due again: Re-key copied its
        // Activation Date, which is as old as it was.
        if let Ok(Some(_)) = &first {
            let again = guard.rotate_if_due(&mut client, "dek", "k", options);
            assert_eq!(again.unwrap(), None);
        }
        first.map(|rotated| rotated.is_some())
    };
    assert!(due(Some(days_ago(91)), None).unwrap());
    assert!(due(Some(days_ago(90)), None).unwrap());
    assert!(due(Some(days_ago(200)), Some(days_ago(91))).unwrap());
    assert!(!due(Some(days_ago(89)), None).unwrap());
    // In use for less than its age.
    assert!(!due(Some(days_ago(200)), Some(days_ago(89))).unwrap());
    // Copied by an earlier rotation.
    assert!(!due(Some(days_ago(1)), Some(days_ago(200))).unwrap());
    // Not said: neither rotated nor taken for new.
    let why = refusal(due(None, None));
    assert!(why.contains("whether it is due cannot be known"), "{why}");
}

#[test]
fn a_recipe_without_rotate_every_is_never_due_and_nothing_is_sent() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    active(&mut client, &shared, &guard, "short", "k");
    let options = RotateOptions::default();
    let rotated = guard.rotate_if_due(&mut client, "short", "k", options);
    assert_eq!(rotated.unwrap(), None);
    assert!(sent(&shared).is_empty());
    refusal(guard.rotate_if_due(&mut client, "nothing", "k", options));
}

#[test]
fn a_key_the_program_made_otherwise_is_compared_too() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let made = client
        .create_symmetric_key(CryptographicAlgorithm::Blowfish, 256)
        .name("k")
        .send()
        .unwrap();
    client.activate(&made.unique_identifier).send().unwrap();
    let why = refusal(rotate(&guard, &mut client, "dek"));
    assert!(
        why.contains("Blowfish") && why.contains("says AES"),
        "{why}"
    );
    assert_eq!(shared.0.lock().unwrap().stored(), 1);
}
