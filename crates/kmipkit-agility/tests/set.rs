//! The set of policies a store applies, every one at once (decision 0037):
//! rules of all, recipes of all, deprecation, and policies taken away.

mod common;

use common::{folder, write};
use kmipkit::Version;
use kmipkit::client::Verdict;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::{CryptographicAlgorithm, Enumeration, ObjectType, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_agility::{
    ChangeKind, FindingKind, Guard, Mode, SigningKey, Source, Store, StoreError, TrustedKey,
};

/// A policy `name` that denies `deny`, with the recipe `<name>-dek`, and
/// whatever `more` adds at the end.
fn policy(name: &str, serial: u64, deny: &str, more: &str) -> String {
    format!(
        "format: 1
name: {name}
serial: {serial}
recipes:
  {name}-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
rules:
  - rule: no-weak
    field: Cryptographic Algorithm
    deny: [{deny}]
{more}"
    )
}

fn create(algorithm: CryptographicAlgorithm, more: Vec<Ttlv>) -> RequestMessage {
    let mut attributes = vec![Ttlv::new(
        Tag::CryptographicAlgorithm,
        Value::Enumeration(algorithm.value()),
    )];
    attributes.extend(more);
    RequestMessage::new(
        Version::V2_1,
        vec![RequestBatchItem::new(
            Operation::Create,
            vec![
                Ttlv::new(
                    Tag::ObjectType,
                    Value::Enumeration(ObjectType::SymmetricKey.value()),
                ),
                Ttlv::structure(Tag::Attributes, attributes),
            ],
        )],
    )
}

fn refusal(guard: &Guard, algorithm: CryptographicAlgorithm) -> Option<String> {
    match guard.decide(&create(algorithm, Vec::new())) {
        Verdict::Refuse(why) => Some(why),
        _ => None,
    }
}

fn kinds(store: &Store) -> Vec<(String, ChangeKind)> {
    store
        .refresh()
        .into_iter()
        .map(|change| (change.policy, change.kind))
        .collect()
}

#[test]
fn every_policy_of_the_set_applies_and_says_which_refused() {
    let folder = folder("every");
    write(&folder, "a", &policy("payments", 1, "DES", ""));
    write(&folder, "b", &policy("base", 1, "RC4", ""));
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let names: Vec<String> = guard
        .policies()
        .iter()
        .map(|policy| policy.name().to_string())
        .collect();
    assert_eq!(names, ["base", "payments"]);
    let des = refusal(&guard, CryptographicAlgorithm::Des).unwrap();
    assert!(
        des.starts_with("policy \"payments\", rule \"no-weak\""),
        "{des}"
    );
    let rc4 = refusal(&guard, CryptographicAlgorithm::Rc4).unwrap();
    assert!(
        rc4.starts_with("policy \"base\", rule \"no-weak\""),
        "{rc4}"
    );
    assert!(refusal(&guard, CryptographicAlgorithm::Aes).is_none());
    // The findings say the policy of the rule.
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = std::sync::Arc::clone(&seen);
    guard.on_finding(move |finding| {
        kept.lock()
            .unwrap()
            .push((finding.policy.clone(), finding.kind))
    });
    let _ = refusal(&guard, CryptographicAlgorithm::Rc4);
    assert_eq!(
        *seen.lock().unwrap(),
        [("base".to_string(), FindingKind::Refused)]
    );
    // The recipes of both.
    assert!(
        guard
            .policies()
            .iter()
            .any(|policy| policy.recipe("base-dek").is_some())
    );
}

#[test]
fn two_policies_with_a_recipe_of_one_name_do_not_go_together() {
    let folder = folder("same-recipe");
    write(&folder, "a", &policy("payments", 1, "DES", ""));
    let same = policy("billing", 1, "RC4", "").replace("billing-dek:", "payments-dek:");
    write(&folder, "b", &same);
    let error = Store::builder(Source::folder(&folder))
        .build()
        .guard(Mode::Enforce)
        .unwrap_err();
    assert!(matches!(error, StoreError::Invalid(_)), "{error}");
    assert!(
        error
            .to_string()
            .contains("both have a recipe \"payments-dek\""),
        "{error}"
    );

    // Running: the second is not put in force, and the first stays.
    std::fs::remove_file(folder.join("b.yaml")).unwrap();
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    write(&folder, "b", &same);
    let changes = store.refresh();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].kind, ChangeKind::Invalid);
    assert!(
        changes[0].message.contains("it is not put in force"),
        "{changes:?}"
    );
    assert_eq!(guard.policies().len(), 1);
    assert!(store.refresh().is_empty(), "reported once");
}

#[test]
fn a_recipe_another_policy_refuses_does_not_go_in() {
    let folder = folder("recipe-refused");
    write(&folder, "a", &policy("payments", 1, "DES", ""));
    // base refuses AES, which the recipe of payments makes.
    write(
        &folder,
        "b",
        &policy("base", 1, "AES", "").replace(
            "Cryptographic Algorithm: AES",
            "Cryptographic Algorithm: ChaCha20",
        ),
    );
    let error = Store::builder(Source::folder(&folder))
        .build()
        .guard(Mode::Enforce)
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("the rules of the policy \"base\" refuse it"),
        "{error}"
    );
}

#[test]
fn a_deprecated_policy_is_no_longer_applied_and_can_be_restored() {
    let folder = folder("deprecated");
    write(&folder, "a", &policy("payments", 1, "DES", ""));
    write(&folder, "b", &policy("base", 1, "RC4", ""));
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    assert!(refusal(&guard, CryptographicAlgorithm::Des).is_some());

    write(
        &folder,
        "a",
        &policy("payments", 2, "DES", "deprecated: true\n"),
    );
    assert_eq!(
        kinds(&store),
        [("payments".to_string(), ChangeKind::Deprecated)]
    );
    assert!(refusal(&guard, CryptographicAlgorithm::Des).is_none());
    assert!(refusal(&guard, CryptographicAlgorithm::Rc4).is_some());
    assert_eq!(guard.policies().len(), 1);
    let held = store.policies();
    assert_eq!(held.len(), 2);
    assert!(
        held.iter()
            .any(|held| held.policy.name() == "payments" && held.policy.deprecated())
    );
    // Its recipes went with it.
    let error = guard
        .create_key(&mut fake_client(), "payments-dek", "x")
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("of the policy \"payments\", which is deprecated"),
        "{error}"
    );
    let error = guard
        .create_key(&mut fake_client(), "none-dek", "x")
        .unwrap_err();
    assert!(error.to_string().contains("no policy in force"), "{error}");

    write(&folder, "a", &policy("payments", 3, "DES", ""));
    assert_eq!(
        kinds(&store),
        [("payments".to_string(), ChangeKind::Applied)]
    );
    assert!(refusal(&guard, CryptographicAlgorithm::Des).is_some());
}

#[test]
fn a_file_removed_takes_no_policy_away_and_a_signed_deprecation_does() {
    let folder = folder("removed");
    write(&folder, "a", &policy("payments", 1, "DES", ""));
    write(&folder, "b", &policy("base", 1, "RC4", ""));
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    std::fs::remove_file(folder.join("a.yaml")).unwrap();
    let changes = store.refresh();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].kind, ChangeKind::Invalid);
    assert!(
        changes[0].message.contains("deprecated: true"),
        "{changes:?}"
    );
    assert!(store.refresh().is_empty(), "reported once");
    assert!(refusal(&guard, CryptographicAlgorithm::Des).is_some());

    // Signed: a signed deprecation takes it away, and an older version,
    // signed then, cannot undo it.
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let signing = SigningKey::from_pem(&key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let trusted = TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap();
    let folder = self::folder("signed-deprecation");
    write(
        &folder,
        "a",
        &signing.sign(&policy("payments", 1, "DES", "")).unwrap(),
    );
    write(
        &folder,
        "b",
        &signing.sign(&policy("base", 1, "RC4", "")).unwrap(),
    );
    let store = Store::builder(Source::folder(&folder))
        .signed_by(trusted)
        .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    write(
        &folder,
        "a",
        &signing
            .sign(&policy("payments", 2, "DES", "deprecated: true\n"))
            .unwrap(),
    );
    assert_eq!(
        kinds(&store),
        [("payments".to_string(), ChangeKind::Deprecated)]
    );
    assert!(refusal(&guard, CryptographicAlgorithm::Des).is_none());
    write(
        &folder,
        "a",
        &signing.sign(&policy("payments", 1, "DES", "")).unwrap(),
    );
    assert_eq!(
        kinds(&store),
        [("payments".to_string(), ChangeKind::Invalid)]
    );
    assert!(refusal(&guard, CryptographicAlgorithm::Des).is_none());
}

#[test]
fn the_first_fill_of_a_field_by_policy_name_wins() {
    let folder = folder("fill");
    let fill = |group: &str| {
        format!(
            "  - rule: group\n    operations: [Create]\n    field: Object Group\n    fill: {group}\n"
        )
    };
    // The files in the other order than the names: the names decide.
    write(
        &folder,
        "a",
        &policy("50-payments", 1, "DES", &fill("payments")),
    );
    write(&folder, "b", &policy("00-base", 1, "RC4", &fill("base")));
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let Verdict::Fill(filled) = guard.decide(&create(CryptographicAlgorithm::Aes, Vec::new()))
    else {
        panic!("nothing filled");
    };
    let text = format!("{filled:?}");
    assert!(text.contains("\"base\""), "{text}");
    assert!(!text.contains("\"payments\""), "{text}");
}

/// A client whose requests the guard refuses before they are sent.
fn fake_client() -> kmipkit::Client {
    kmipkit::Client::over(Unused, Version::V2_1)
}

struct Unused;

impl kmipkit::transport::Transport for Unused {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
        unreachable!("nothing is sent")
    }
}

/// A policy with one recipe, named `recipe`, that denies `deny`.
fn with_recipe(name: &str, serial: u64, deny: &str, recipe: &str) -> String {
    policy(name, serial, deny, "").replace(&format!("{name}-dek:"), &format!("{recipe}:"))
}

#[test]
fn a_recipe_moves_to_a_policy_read_before_the_one_that_had_it() {
    let folder = folder("recipe-moves");
    write(&folder, "a", &with_recipe("a", 1, "DES", "a-dek"));
    write(&folder, "b", &with_recipe("b", 1, "DES", "shared"));
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let applied = |name: &str| (name.to_string(), ChangeKind::Applied);

    // Both at once: "a" is read first, and "b" still has the recipe.
    write(&folder, "a", &with_recipe("a", 2, "RC4", "shared"));
    write(&folder, "b", &with_recipe("b", 2, "DES", "b-dek"));
    assert_eq!(kinds(&store), [applied("b"), applied("a")]);
    assert!(refusal(&guard, CryptographicAlgorithm::Rc4).is_some());
    assert!(store.refresh().is_empty());

    // One refresh after the other.
    write(&folder, "a", &with_recipe("a", 3, "DES", "b-dek"));
    assert_eq!(kinds(&store), [("a".to_string(), ChangeKind::Invalid)]);
    write(&folder, "b", &with_recipe("b", 3, "RC4", "other"));
    assert_eq!(kinds(&store), [applied("b"), applied("a")]);

    // Each takes the recipe of the other: neither goes in alone.
    write(&folder, "a", &with_recipe("a", 4, "RC4", "other"));
    write(&folder, "b", &with_recipe("b", 4, "DES", "b-dek"));
    assert_eq!(kinds(&store), [applied("a"), applied("b")]);
    assert!(store.refresh().is_empty());
}

#[test]
fn a_version_refused_does_not_go_in_once_its_file_is_gone() {
    let folder = folder("refused-gone");
    write(&folder, "b", &with_recipe("b", 1, "DES", "shared"));
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    write(&folder, "a", &with_recipe("a", 1, "RC4", "shared"));
    assert_eq!(kinds(&store), [("a".to_string(), ChangeKind::Invalid)]);
    std::fs::remove_file(folder.join("a.yaml")).unwrap();
    write(&folder, "b", &with_recipe("b", 2, "DES", "b-dek"));
    assert_eq!(kinds(&store), [("b".to_string(), ChangeKind::Applied)]);
    assert_eq!(guard.policies().len(), 1);
    // Back, with the same text: it goes in.
    write(&folder, "a", &with_recipe("a", 1, "RC4", "shared"));
    assert_eq!(kinds(&store), [("a".to_string(), ChangeKind::Applied)]);
}

/// A policy `name` with `recipes` and `rules` as written.
fn written(name: &str, recipes: &str, rules: &str) -> String {
    format!("format: 1\nname: {name}\n{recipes}{rules}")
}

/// What fills the length in with `bits`.
fn fills(bits: u32) -> String {
    format!(
        "rules:\n  - rule: length\n    operations: [Create]\n    field: Cryptographic Length\n    fill: {bits}\n"
    )
}

const RECIPE: &str = "recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
";

#[test]
fn the_first_read_looks_at_the_whole_set() {
    let folder = folder("whole-set");
    // a requires what only c fills in the recipe of b.
    write(
        &folder,
        "a",
        &written(
            "a",
            "",
            "rules:\n  - rule: length\n    operations: [Create]\n    field: Cryptographic Length\n    require: true\n",
        ),
    );
    write(&folder, "b", &written("b", RECIPE, ""));
    write(&folder, "c", &written("c", "", &fills(256)));
    let store = Store::builder(Source::folder(&folder)).build();
    assert_eq!(store.guard(Mode::Enforce).unwrap().policies().len(), 3);
}

#[test]
fn a_refresh_changes_the_guards_once() {
    let folder = folder("at-once");
    let bans = |a: &str, b: &str| {
        write(&folder, "a", &policy("a", 1, a, ""));
        write(&folder, "b", &policy("b", 1, b, ""));
    };
    bans("DES, RC4", "DES");
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| {
            let mut sent = 0;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                sent += u32::from(refusal(&guard, CryptographicAlgorithm::Rc4).is_none());
            }
            sent
        });
        // The ban goes from one policy to the other, and back.
        for round in 0..100 {
            match round % 2 {
                0 => bans("DES", "DES, RC4"),
                _ => bans("DES, RC4", "DES"),
            }
            assert_eq!(store.refresh().len(), 2);
        }
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(asking.join().unwrap(), 0);
    });
}
