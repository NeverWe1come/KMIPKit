//! The inventory (decision 0039), against the fake server of the library's
//! tests: each key against the policies in force, every page of a server,
//! and nothing taken for right that could not be read.

#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;

use std::io;

use fake::{FakeServer, Shared};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{
    ApplicationSpecificInformation, Attribute, CryptographicParameters,
};
use kmipkit::protocol::operations::{AddAttributeRequest, SetAttributeRequest};
use kmipkit::spec::{CryptographicAlgorithm, HashingAlgorithm, ObjectType, Operation, State, Tag};
use kmipkit::transport::{self, Transport};
use kmipkit::{Client, Version};
use kmipkit_agility::{
    Guard, Inventory, InventoryKey, MadeUnder, Mode, Policy, RotateOptions, RulesToday,
    TAG_NAMESPACE,
};

const RECIPES: &str = "format: 1
name: payments
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256, Cryptographic Usage Mask: [Encrypt, Decrypt]}
  signing:
    object_type: Key Pair
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
    private_key_attributes: {Cryptographic Usage Mask: Sign}
    public_key_attributes: {Cryptographic Usage Mask: Verify}
";

/// A guard of the recipes and `rules`.
fn policy(rules: &str) -> Policy {
    Policy::from_yaml(&format!("{RECIPES}{rules}")).unwrap()
}

fn connected(version: Version) -> (Client, Shared, Guard) {
    let guard = Guard::new(policy(""), Mode::Enforce);
    let shared = Shared::new(&[version]);
    shared.0.lock().unwrap().certifies = true; // answers Create Key Pair
    let mut client = Client::over(shared.clone(), version);
    client.set_request_hook(guard.hook());
    (client, shared, guard)
}

fn add(client: &mut Client, id: &Identifier, new_attribute: Attribute) {
    client
        .send(&AddAttributeRequest {
            unique_identifier: Some(id.clone()),
            new_attribute,
        })
        .unwrap();
}

/// An Active key `name` of the recipe `recipe`, made at `date`.
fn active(client: &mut Client, guard: &Guard, recipe: &str, name: &str, date: i64) -> Identifier {
    let made = guard.create_key(client, recipe, name).unwrap();
    for id in std::iter::once(&made.unique_identifier).chain(&made.public_key) {
        client.activate(id).send().unwrap();
        let new_attribute = Attribute::InitialDate(date);
        client
            .send(&SetAttributeRequest {
                unique_identifier: Some(id.clone()),
                new_attribute,
            })
            .unwrap();
    }
    made.unique_identifier
}

fn one<'a>(inventory: &'a Inventory, id: &Identifier) -> &'a InventoryKey {
    let mut found = inventory
        .keys
        .iter()
        .filter(|key| key.unique_identifier == *id);
    let key = found.next().unwrap();
    assert_eq!(found.next(), None);
    key
}

fn refusing_rule(today: &RulesToday) -> &str {
    match today {
        RulesToday::Refused { rule, .. } => rule,
        other => panic!("{other:?}"),
    }
}

const LONG_AGO: i64 = 978_307_200;
const FAR_AHEAD: i64 = 4_102_444_800;

#[test]
fn each_key_is_compared_with_the_policies_in_force() {
    for version in Version::ALL {
        let (mut client, shared, guard) = connected(version);
        let old = active(&mut client, &guard, "dek", "old", LONG_AGO);
        let policies = guard.policies();
        let first_version = policies[0].version().to_string();
        guard.set_policy(policy("# a newer version\n"));
        let new = active(&mut client, &guard, "dek", "new", FAR_AHEAD);
        guard.set_mode(Mode::Off);
        let other = client
            .create_symmetric_key(CryptographicAlgorithm::Des, 64)
            .name("other")
            .send()
            .unwrap()
            .unique_identifier;
        guard.set_mode(Mode::Enforce);
        let before = shared.0.lock().unwrap().live();
        shared.0.lock().unwrap().received.clear();

        let inventory = guard.inventory(&mut client).unwrap();
        assert!(inventory.complete);
        assert_eq!(inventory.keys.len(), 3);

        let key = one(&inventory, &new);
        assert_eq!(key.names, ["new"]);
        assert_eq!(key.object_type, ObjectType::SymmetricKey);
        assert_eq!(key.state, Some(State::Active));
        assert_eq!(key.algorithm, Some(CryptographicAlgorithm::Aes.into()));
        assert_eq!(key.length, Some(256));
        assert_eq!(key.made_under, MadeUnder::InForce);
        assert_eq!(key.recipe.as_deref(), Some("dek"));
        assert_eq!(key.today, RulesToday::Allowed);
        assert_eq!(key.due, Some(false));
        assert_eq!(key.error, None);

        let key = one(&inventory, &old);
        assert_eq!(key.made_under, MadeUnder::Other);
        assert_eq!(key.policies[0].version, first_version);
        assert_eq!(key.due, Some(true));

        let key = one(&inventory, &other);
        assert_eq!(key.made_under, MadeUnder::Unmarked);
        assert_eq!((key.recipe.as_deref(), key.due), (None, None));

        // It read, and changed nothing.
        let server = shared.0.lock().unwrap();
        assert!(
            server
                .received
                .iter()
                .flat_map(|m| &m.batch_items)
                .all(|item| item.operation == Operation::Locate
                    || item.operation == Operation::GetAttributes)
        );
        assert_eq!(server.live(), before);
    }
}

#[test]
fn the_rules_of_making_a_key_judge_those_there_are() {
    let (mut client, _shared, guard) = connected(Version::V2_1);
    let pair = guard.create_key(&mut client, "signing", "pair").unwrap();
    let public = pair.public_key.unwrap();
    let key = guard.create_key(&mut client, "dek", "k").unwrap();
    let key = key.unique_identifier;
    let mut today = |rules: &str, id: &Identifier| {
        // In force for the inventory, whatever its recipes: a recipe its
        // rules refuse is not read.
        let recipes = "format: 1\nname: payments\n";
        let policy = Policy::from_yaml(&format!("{recipes}rules:\n{rules}")).unwrap();
        guard.set_policy(policy);
        let inventory = guard.inventory(&mut client).unwrap();
        one(&inventory, id).today.clone()
    };
    let rule = |text: &str| format!("  - rule: r\n    {}\n", text.replace("; ", "\n    "));

    let no_aes = rule("operations: Create; field: Cryptographic Algorithm; deny: AES");
    assert_eq!(
        today(&no_aes, &key),
        RulesToday::Refused {
            policy: "payments".to_string(),
            rule: "r".to_string(),
            message: "Cryptographic Algorithm AES is denied".to_string(),
        }
    );
    // Rules of other operations, or of the other key of the pair, do not.
    assert_eq!(today(&no_aes, &public), RulesToday::Allowed);
    let others = rule("operations: Encrypt; field: Cryptographic Algorithm; deny: AES");
    assert_eq!(today(&others, &key), RulesToday::Allowed);
    let on_public = rule(
        "operations: Create Key Pair; object_types: Public Key; field: Cryptographic Usage Mask; allow: Encrypt",
    );
    assert_eq!(refusing_rule(&today(&on_public, &public)), "r");
    assert_eq!(
        today(&on_public, &pair.unique_identifier),
        RulesToday::Allowed
    );
    let required = rule(
        "operations: Create Key Pair; object_types: Public Key; field: Comment; require: true",
    );
    assert_eq!(refusing_rule(&today(&required, &public)), "r");
    assert_eq!(
        today(&required, &pair.unique_identifier),
        RulesToday::Allowed
    );
    // By name, as the key is called.
    let named = rule("names: [k*]; operations: Create; field: Object Group; require: true");
    assert_eq!(refusing_rule(&today(&named, &key)), "r");
    // What a rule fills in would be there.
    let filled = format!(
        "{named}  - rule: f\n    operations: Create\n    field: Object Group\n    fill: payments\n"
    );
    assert_eq!(today(&filled, &key), RulesToday::Allowed);
    // A warning is not a refusal.
    let warned = rule("operations: Create; field: Cryptographic Algorithm; warn: AES");
    assert_eq!(today(&warned, &key), RulesToday::Allowed);
}

#[test]
fn what_was_not_said_is_unknown_and_never_allowed() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &guard, "dek", "k", LONG_AGO);
    let rules = "rules:
  - rule: aes
    operations: [Create]
    field: Cryptographic Algorithm
    allow: AES
";
    guard.set_policy(policy(rules));
    let today = |client: &mut Client| {
        let inventory = guard.inventory(client).unwrap();
        one(&inventory, &id).clone()
    };
    assert_eq!(today(&mut client).today, RulesToday::Allowed);

    shared.0.lock().unwrap().hides = vec![Tag::CryptographicAlgorithm];
    let key = today(&mut client);
    assert_eq!(key.algorithm, None);
    assert_eq!(
        key.today,
        RulesToday::Unknown(
            "policy \"payments\", rule \"aes\": the Cryptographic Algorithm of the key was not read"
                .to_string()
        )
    );
    // What is certain is still said: another rule refuses it.
    let both = format!(
        "{rules}  - rule: grouped\n    names: [k]\n    operations: [Create]\n    field: Object Group\n    require: true\n"
    );
    guard.set_policy(policy(&both));
    assert_eq!(refusing_rule(&today(&mut client).today), "grouped");

    // Nor does a rule that only warns leave it unknown.
    guard.set_policy(policy(&rules.replace("allow", "warn")));
    assert_eq!(today(&mut client).today, RulesToday::Allowed);

    // Whether it is due, without its state or its dates.
    for tag in [Tag::State, Tag::InitialDate] {
        shared.0.lock().unwrap().hides = vec![tag];
        assert_eq!(today(&mut client).due, None);
    }
    shared.0.lock().unwrap().hides.clear();
    assert_eq!(today(&mut client).due, Some(true));

    // A field only a request has: a key does not show whether it was there.
    guard.set_policy(policy(
        "rules:\n  - rule: stored\n    names: [k]\n    operations: [Create]\n    field: Protection Storage Masks\n    require: true\n",
    ));
    assert!(matches!(today(&mut client).today, RulesToday::Unknown(_)));
}

#[test]
fn an_attribute_that_cannot_be_read_hides_no_other() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let id = active(&mut client, &guard, "dek", "k", LONG_AGO);
    add(&mut client, &id, Attribute::RotateInterval(90_000));
    // As Cosmian KMS 5.30.0 writes it after a Re-key: a Long Integer.
    shared.0.lock().unwrap().garbles = vec![Tag::RotateInterval];
    let rules = |operations: &str| {
        format!(
            "rules:\n  - rule: interval\n    operations: [{operations}]\n    field: Rotate Interval\n    allow: {{at_least: 86400}}\n"
        )
    };
    // No rule looks at it.
    guard.set_policy(policy(&rules("Register")));
    let inventory = guard.inventory(&mut client).unwrap();
    assert_eq!(one(&inventory, &id).today, RulesToday::Allowed);
    // One does: the rest is read, and the rule is not taken for passed.
    guard.set_policy(policy(&rules("Create")));
    let inventory = guard.inventory(&mut client).unwrap();
    let key = one(&inventory, &id);
    assert_eq!(key.error, None);
    assert_eq!(key.state, Some(State::Active));
    assert!(
        matches!(&key.today, RulesToday::Unknown(why) if why.contains("Rotate Interval")),
        "{:?}",
        key.today
    );
}

#[test]
fn a_rule_on_a_field_inside_an_attribute_sees_it() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let sha1 = active(&mut client, &guard, "dek", "a", LONG_AGO);
    let plain = active(&mut client, &guard, "dek", "b", LONG_AGO);
    let parameters = CryptographicParameters {
        hashing_algorithm: Some(HashingAlgorithm::Sha1.into()),
        ..Default::default()
    };
    add(
        &mut client,
        &sha1,
        Attribute::CryptographicParameters(parameters),
    );
    guard.set_policy(policy(
        "rules:\n  - rule: no-sha1\n    field: Hashing Algorithm\n    deny: SHA-1\n",
    ));
    let inventory = guard.inventory(&mut client).unwrap();
    assert_eq!(refusing_rule(&one(&inventory, &sha1).today), "no-sha1");
    assert_eq!(one(&inventory, &plain).today, RulesToday::Allowed);
    shared.0.lock().unwrap().garbles = vec![Tag::CryptographicParameters];
    let inventory = guard.inventory(&mut client).unwrap();
    let today = &one(&inventory, &sha1).today;
    assert!(matches!(today, RulesToday::Unknown(_)), "{today:?}");
}

#[test]
fn a_mark_that_cannot_be_read_is_unknown() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    let mut register = |attribute: Attribute| {
        guard.set_mode(Mode::Off);
        let made = client.create_aes_key(256).attribute(attribute).send();
        guard.set_mode(Mode::Enforce);
        let id = made.unwrap().unique_identifier;
        let inventory = guard.inventory(&mut client).unwrap();
        let key = one(&inventory, &id).clone();
        (key.made_under, key.policies.len())
    };
    let information = |namespace: &str, data: &str| {
        Attribute::ApplicationSpecificInformation(ApplicationSpecificInformation {
            namespace: namespace.to_string(),
            data: Some(data.to_string()),
        })
    };
    assert_eq!(
        register(information(TAG_NAMESPACE, "not a mark")),
        (MadeUnder::Unknown, 0)
    );
    assert_eq!(
        register(information("ledger", "x")),
        (MadeUnder::Unmarked, 0)
    );
    // Made under one more policy than there is in force.
    let version = guard.policies()[0].version().to_string();
    let two = format!(
        "{{\"policies\":[{{\"name\":\"base\",\"version\":\"0\",\"serial\":0}},{{\"name\":\"payments\",\"version\":\"{version}\",\"serial\":0}}]}}"
    );
    assert_eq!(
        register(information(TAG_NAMESPACE, &two)),
        (MadeUnder::Other, 2)
    );
    shared.0.lock().unwrap().garbles = vec![Tag::ApplicationSpecificInformation];
    assert_eq!(
        register(information("ledger", "x")),
        (MadeUnder::Unknown, 0)
    );
}

#[test]
fn a_replaced_key_is_not_due() {
    for deactivates in [true, false] {
        let (mut client, shared, guard) = connected(Version::V2_1);
        shared.0.lock().unwrap().deactivates_rekeyed = deactivates;
        let old = active(&mut client, &guard, "signing", "k", LONG_AGO);
        let before = guard.inventory(&mut client).unwrap();
        // The pair is one key to rotate, named by its private key.
        let due: Vec<_> = before.keys.iter().map(|k| (k.object_type, k.due)).collect();
        assert_eq!(
            due,
            [
                (ObjectType::PrivateKey, Some(true)),
                (ObjectType::PublicKey, Some(false))
            ]
        );
        shared.0.lock().unwrap().garbles = vec![Tag::Name];
        let unread = guard.inventory(&mut client).unwrap();
        assert_eq!(one(&unread, &old).due, None);
        shared.0.lock().unwrap().garbles.clear();
        guard
            .rotate(&mut client, "signing", "k", RotateOptions::default())
            .unwrap();
        // As old as it was, and not the one to rotate.
        let after = guard.inventory(&mut client).unwrap();
        assert_eq!(after.keys.len(), 4);
        let key = one(&after, &old);
        assert_eq!(key.names, Vec::<String>::new());
        let state = if deactivates {
            State::Deactivated
        } else {
            State::Active
        };
        assert_eq!((key.state, key.due), (Some(state), Some(false)));
    }
}

#[test]
fn every_page_is_read_and_a_server_without_pages_is_told() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    for number in 0..5 {
        let name = number.to_string();
        guard.create_key(&mut client, "dek", &name).unwrap();
    }
    // Shorter pages than asked for are not the end.
    shared.0.lock().unwrap().longest_page = 2;
    let inventory = guard.inventory(&mut client).unwrap();
    assert_eq!((inventory.keys.len(), inventory.complete), (5, true));
    // The first page again and again.
    shared.0.lock().unwrap().ignores_offset_items = true;
    let inventory = guard.inventory(&mut client).unwrap();
    assert_eq!((inventory.keys.len(), inventory.complete), (2, false));
}

/// A connection that does `before` something to the server when it is the
/// turn of each request, counted from 0; `false`: the connection is lost.
struct Watched<F>(Shared, usize, F);

impl<F: FnMut(&mut FakeServer, usize) -> bool + Send> Transport for Watched<F> {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let turn = self.1;
        self.1 += 1;
        if !(self.2)(&mut self.0.0.lock().unwrap(), turn) {
            return Err(io::Error::from(io::ErrorKind::ConnectionReset).into());
        }
        self.0.exchange(request)
    }
}

#[test]
fn a_key_that_cannot_be_read_is_listed_with_the_error() {
    let (mut client, shared, guard) = connected(Version::V2_1);
    for name in ["a", "b", "c"] {
        guard.create_key(&mut client, "dek", name).unwrap();
    }
    // Five Locates (each type, and the page after the one with keys), then
    // the keys. The second is refused, and only that one.
    let refuse_second = |server: &mut FakeServer, turn| {
        server.refuses = if turn == 6 {
            vec![Operation::GetAttributes]
        } else {
            Vec::new()
        };
        true
    };
    let mut watched = Client::over(Watched(shared.clone(), 0, refuse_second), Version::V2_1);
    let inventory = guard.inventory(&mut watched).unwrap();
    assert_eq!(inventory.keys.len(), 3);
    let errors: Vec<bool> = inventory.keys.iter().map(|k| k.error.is_some()).collect();
    assert_eq!(errors, [false, true, false]);
    let key = &inventory.keys[1];
    assert_eq!(key.object_type, ObjectType::SymmetricKey);
    assert_eq!((key.made_under, key.due), (MadeUnder::Unknown, None));
    assert!(matches!(key.today, RulesToday::Unknown(_)));

    // The connection is lost at the second: the first is kept, the rest are
    // listed, and nothing more is asked.
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = std::sync::Arc::clone(&asked);
    let lose = move |_: &mut FakeServer, turn| {
        count.store(turn + 1, std::sync::atomic::Ordering::SeqCst);
        turn < 6
    };
    let mut watched = Client::over(Watched(shared.clone(), 0, lose), Version::V2_1);
    let inventory = guard.inventory(&mut watched).unwrap();
    let errors: Vec<bool> = inventory.keys.iter().map(|k| k.error.is_some()).collect();
    assert_eq!(errors, [false, true, true]);
    assert_eq!(inventory.keys[1].error, inventory.keys[2].error);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 7);

    // Without the list there is no inventory.
    shared.0.lock().unwrap().refuses = vec![Operation::Locate];
    guard.inventory(&mut client).unwrap_err();
}
