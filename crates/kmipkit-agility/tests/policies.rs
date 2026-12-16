//! Policies read from YAML, and what they say of request messages: what is
//! refused, warned of, required and filled in, in each mode.

use std::sync::{Arc, Mutex};

use kmipkit::Version;
use kmipkit::client::Verdict;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, Enumeration, ObjectType, Operation, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_agility::{Finding, FindingKind, Guard, Makes, Mode, Policy, PolicyError, PolicyTag};

/// A guard without the mark of its policies ([`PolicyTag::Off`]): these
/// tests are about what the rules do; `tag.rs` is about the mark.
fn guard(policy: Policy, mode: Mode) -> Guard {
    let guard = Guard::new(policy, mode);
    guard.set_tag(PolicyTag::Off);
    guard
}

/// The policy of the examples of `docs/agility/policy-format.md`.
const PAYMENTS: &str = "\
format: 1
name: payments
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  payments-signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: ECDSA
      Cryptographic Length: 256
    private_key_attributes:
      Cryptographic Usage Mask: Sign
    public_key_attributes:
      Cryptographic Usage Mask: Verify
rules:
  - rule: no-des
    operations: [Create, Register]
    field: Cryptographic Algorithm
    deny: [DES, 3DES]
    reason: DES is broken
  - rule: aes-256
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}
  - rule: usage
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Usage Mask
    allow: [Encrypt, Decrypt, Wrap Key, Unwrap Key]
  - rule: no-ecb
    operations: [Encrypt, Decrypt]
    field: Block Cipher Mode
    deny: ECB
  - rule: sha1
    field: Hashing Algorithm
    warn: SHA-1
  - rule: named
    operations: [Create, Create Key Pair]
    field: Name
    require: true
  - rule: group
    operations: [Create]
    names: [payments-*]
    field: Object Group
    fill: payments
";

fn policy() -> Policy {
    Policy::from_yaml(PAYMENTS).expect("the policy of the tests is valid")
}

fn invalid(text: &str) -> String {
    match Policy::from_yaml(text) {
        Err(PolicyError::Invalid(problem)) => problem.to_string(),
        other => panic!("expected an invalid policy, got {other:?}"),
    }
}

fn enumeration(tag: Tag, value: u32) -> Ttlv {
    Ttlv::new(tag, Value::Enumeration(value))
}

fn name(text: &str) -> Ttlv {
    Ttlv::structure(
        Tag::Name,
        vec![
            Ttlv::new(Tag::NameValue, Value::TextString(text.into())),
            enumeration(Tag::NameType, 1),
        ],
    )
}

/// A *Create* of a symmetric key with these attributes.
fn create(attributes: Vec<Ttlv>) -> RequestBatchItem {
    RequestBatchItem::new(
        Operation::Create,
        vec![
            enumeration(Tag::ObjectType, ObjectType::SymmetricKey.value()),
            Ttlv::structure(Tag::Attributes, attributes),
        ],
    )
}

fn aes(length: i32, name_text: &str) -> Vec<Ttlv> {
    vec![
        enumeration(
            Tag::CryptographicAlgorithm,
            CryptographicAlgorithm::Aes.value(),
        ),
        Ttlv::new(Tag::CryptographicLength, Value::Integer(length)),
        name(name_text),
    ]
}

fn message(items: Vec<RequestBatchItem>) -> RequestMessage {
    RequestMessage::new(Version::V2_1, items)
}

fn refusal(verdict: Verdict) -> String {
    match verdict {
        Verdict::Refuse(reason) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A guard whose findings are kept.
fn watched(mode: Mode) -> (Guard, Arc<Mutex<Vec<Finding>>>) {
    let guard = guard(policy(), mode);
    let findings = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&findings);
    guard.on_finding(move |finding| kept.lock().unwrap().push(finding.clone()));
    (guard, findings)
}

#[test]
fn a_policy_is_read_with_its_recipes() {
    let policy = policy();
    assert_eq!(policy.name(), "payments");
    let dek = policy.recipe("payments-dek").unwrap();
    assert_eq!(dek.makes(), Makes::Object(ObjectType::SymmetricKey));
    assert_eq!(dek.attributes().len(), 3);
    assert_eq!(dek.attributes()[2].value, Value::Integer(4 | 8));
    let signing = policy.recipe("payments-signing").unwrap();
    assert_eq!(signing.makes(), Makes::KeyPair);
    assert_eq!(signing.private_key_attributes().len(), 1);
    assert!(policy.recipe("nothing").is_none());
}

#[test]
fn a_request_the_policy_allows_is_sent_as_written() {
    let guard = guard(policy(), Mode::Enforce);
    let verdict = guard.decide(&message(vec![create(aes(256, "orders-1"))]));
    assert_eq!(verdict, Verdict::Send);
}

#[test]
fn a_denied_value_refuses_the_request_with_the_rule_and_its_reason() {
    let (guard, findings) = watched(Mode::Enforce);
    let mut attributes = aes(256, "orders-1");
    attributes[0] = enumeration(
        Tag::CryptographicAlgorithm,
        CryptographicAlgorithm::Des.value(),
    );
    let reason = refusal(guard.decide(&message(vec![create(attributes)])));
    assert_eq!(
        reason,
        "policy \"payments\", rule \"no-des\": Cryptographic Algorithm DES is denied: DES is broken"
    );
    let findings = findings.lock().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, FindingKind::Refused);
    assert_eq!(findings[0].rule, "no-des");
    assert_eq!(findings[0].operation, Some(Operation::Create));
    assert!(findings[0].enforced);
}

#[test]
fn allow_takes_a_range_and_the_bits_of_a_mask() {
    let guard = guard(policy(), Mode::Enforce);
    let reason = refusal(guard.decide(&message(vec![create(aes(128, "orders-1"))])));
    assert!(
        reason.ends_with(
            "rule \"aes-256\": Cryptographic Length 128 is not allowed (allowed: at least 256)"
        ),
        "{reason}"
    );

    let mut attributes = aes(256, "orders-1");
    attributes.push(Ttlv::new(
        Tag::CryptographicUsageMask,
        Value::Integer(4 | 8 | 0x80),
    ));
    let reason = refusal(guard.decide(&message(vec![create(attributes)])));
    assert!(
        reason.contains("Cryptographic Usage Mask [Encrypt, Decrypt, MAC Generate] is not allowed"),
        "{reason}"
    );
}

#[test]
fn a_rule_looks_inside_the_structures_of_any_operation() {
    let guard = guard(policy(), Mode::Enforce);
    let encrypt = |mode: BlockCipherMode| {
        message(vec![RequestBatchItem::new(
            Operation::Encrypt,
            vec![
                Ttlv::new(Tag::UniqueIdentifier, Value::TextString("1".into())),
                Ttlv::structure(
                    Tag::CryptographicParameters,
                    vec![enumeration(Tag::BlockCipherMode, mode.value())],
                ),
            ],
        )])
    };
    assert_eq!(guard.decide(&encrypt(BlockCipherMode::Gcm)), Verdict::Send);
    let reason = refusal(guard.decide(&encrypt(BlockCipherMode::Ecb)));
    assert!(
        reason.contains("rule \"no-ecb\": Block Cipher Mode ECB is denied"),
        "{reason}"
    );
}

#[test]
fn require_refuses_a_request_without_the_field() {
    let guard = guard(policy(), Mode::Enforce);
    let mut attributes = aes(256, "x");
    attributes.pop();
    let reason = refusal(guard.decide(&message(vec![create(attributes)])));
    assert!(
        reason.ends_with("rule \"named\": Name is required"),
        "{reason}"
    );
}

#[test]
fn fill_adds_an_omitted_field_in_the_scope_of_its_names() {
    let (guard, findings) = watched(Mode::Enforce);
    // Not a name the rule names: sent as written.
    assert_eq!(
        guard.decide(&message(vec![create(aes(256, "orders-1"))])),
        Verdict::Send
    );

    let Verdict::Fill(filled) = guard.decide(&message(vec![create(aes(256, "payments-1"))])) else {
        panic!("expected the request with the group filled in");
    };
    let Value::Structure(attributes) = &filled.batch_items[0].payload[1].value else {
        panic!("the attributes are a structure");
    };
    assert_eq!(
        attributes.last().unwrap(),
        &Ttlv::new(Tag::ObjectGroup, Value::TextString("payments".into()))
    );
    let findings = findings.lock().unwrap();
    assert_eq!(findings[0].kind, FindingKind::Filled);
    assert_eq!(findings[0].message, "Object Group filled in: payments");

    // A group the program wrote is never changed.
    let mut attributes = aes(256, "payments-1");
    attributes.push(Ttlv::new(
        Tag::ObjectGroup,
        Value::TextString("mine".into()),
    ));
    assert_eq!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Send
    );
}

#[test]
fn warn_reports_and_sends() {
    let (guard, findings) = watched(Mode::Enforce);
    let request = message(vec![RequestBatchItem::new(
        Operation::Hash,
        vec![Ttlv::structure(
            Tag::CryptographicParameters,
            vec![enumeration(Tag::HashingAlgorithm, 4)],
        )],
    )]);
    assert_eq!(guard.decide(&request), Verdict::Send);
    let findings = findings.lock().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, FindingKind::Warned);
    assert_eq!(
        findings[0].message,
        "Hashing Algorithm SHA-1 is discouraged"
    );
}

#[test]
fn warn_mode_sends_everything_and_reports_what_it_would_have_done() {
    let (guard, findings) = watched(Mode::Warn);
    let mut attributes = aes(256, "payments-1");
    attributes[0] = enumeration(
        Tag::CryptographicAlgorithm,
        CryptographicAlgorithm::Des.value(),
    );
    assert_eq!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Send
    );
    let findings = findings.lock().unwrap();
    let kinds: Vec<_> = findings.iter().map(|f| (f.kind, f.enforced)).collect();
    assert_eq!(
        kinds,
        [(FindingKind::Filled, false), (FindingKind::Refused, false)]
    );
}

#[test]
fn off_sends_everything_and_reports_nothing() {
    let (guard, findings) = watched(Mode::Off);
    let mut attributes = aes(256, "payments-1");
    attributes[0] = enumeration(
        Tag::CryptographicAlgorithm,
        CryptographicAlgorithm::Des.value(),
    );
    assert_eq!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Send
    );
    assert!(findings.lock().unwrap().is_empty());
    guard.set_mode(Mode::Enforce);
    assert_eq!(guard.mode(), Mode::Enforce);
}

#[test]
fn when_limits_a_rule_to_requests_whose_other_field_has_a_value() {
    let policy = Policy::from_yaml(
        "
format: 1
name: rsa
rules:
  - rule: rsa-3072
    operations: [Create Key Pair]
    when:
      Cryptographic Algorithm: RSA
    field: Cryptographic Length
    allow: {at_least: 3072}
",
    )
    .unwrap();
    let guard = guard(policy, Mode::Enforce);
    let pair = |algorithm: CryptographicAlgorithm, length: i32| {
        message(vec![RequestBatchItem::new(
            Operation::CreateKeyPair,
            vec![Ttlv::structure(
                Tag::CommonAttributes,
                vec![
                    enumeration(Tag::CryptographicAlgorithm, algorithm.value()),
                    Ttlv::new(Tag::CryptographicLength, Value::Integer(length)),
                ],
            )],
        )])
    };
    assert_eq!(
        guard.decide(&pair(CryptographicAlgorithm::Ecdsa, 256)),
        Verdict::Send
    );
    assert_eq!(
        guard.decide(&pair(CryptographicAlgorithm::Rsa, 4096)),
        Verdict::Send
    );
    let reason = refusal(guard.decide(&pair(CryptographicAlgorithm::Rsa, 2048)));
    assert!(
        reason.contains("Cryptographic Length 2048 is not allowed"),
        "{reason}"
    );
}

#[test]
fn a_batch_is_refused_whole_by_any_of_its_items() {
    let guard = guard(policy(), Mode::Enforce);
    let reason = refusal(guard.decide(&message(vec![
        create(aes(256, "orders-1")),
        create(aes(128, "orders-2")),
    ])));
    assert!(reason.contains("aes-256"), "{reason}");
}

#[test]
fn a_new_policy_applies_to_the_requests_sent_after_it() {
    let guard = guard(policy(), Mode::Enforce);
    let hook = guard.hook();
    let request = message(vec![create(aes(128, "orders-1"))]);
    assert!(matches!(hook(&request), Verdict::Refuse(_)));
    guard.set_policy(Policy::from_yaml("format: 1\nname: open\n").unwrap());
    assert_eq!(hook(&request), Verdict::Send);
    assert_eq!(guard.policies()[0].name(), "open");
}

#[test]
fn every_mistake_is_refused_with_where_it_is() {
    let cases = [
        (
            "format: 2\nname: x\n",
            "line 1, column 9: format: this library reads format 1, not \"2\"",
        ),
        ("format: 1\n", "name: required"),
        (
            "format: 1\nname: x\nrule: []\n",
            "line 3, column 1: rule: the format has no such key",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Cryptographic Algoritm\n    deny: DES\n",
            "line 5, column 12: rules[0].field: \"Cryptographic Algoritm\" is not a field of the specification",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Cryptographic Algorithm\n    deny: [DES, Des]\n",
            "line 6, column 17: rules[0].deny: \"Des\" is not a value of Cryptographic Algorithm",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Cryptographic Algorithm\n    deny: DES\n    warn: DES\n",
            "rules[0]: a rule says what it does with one of allow, deny, warn, require, fill; this one has deny and warn",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Cryptographic Algorithm\n",
            "this one has none",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Name\n    deny: x\n  - rule: a\n    field: Name\n    require: true\n",
            "rules[1]: a second rule \"a\"",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    operations: Crate\n    field: Name\n    require: true\n",
            "\"Crate\" is not an Operation of the specification",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Cryptographic Algorithm\n    allow: {at_least: 3}\n",
            "Cryptographic Algorithm is not a number",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Name\n    fill: x\n",
            "a Name is unique: it cannot be filled in",
        ),
        (
            "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes:\n      Cryptographic Length: long\n",
            "recipes.k.attributes.Cryptographic Length: Cryptographic Length is not an attribute a policy can set",
        ),
        (
            "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    private_key_attributes:\n      Cryptographic Length: 1\n",
            "private_key_attributes and public_key_attributes are for a Key Pair",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Initial Date\n    fill: 1\n",
            "the Initial Date cannot be filled in",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: a\n    field: Object Group\n    fill: []\n",
            "rules[0].fill: at least one value",
        ),
        (
            "format: 1\nname: x\nrules:\n  - rule: \"\"\n    field: Object Group\n    require: true\n",
            "rules[0].rule: a rule has a name",
        ),
        (
            "format: 1\nname: &a x\n",
            "anchors (`&name`) are not allowed",
        ),
        (
            "format: 1\nname: x\nname: y\n",
            "line 3, column 1: name: the key is given twice",
        ),
        (
            "format: 1\nname: x\n---\nformat: 1\n",
            "a policy file holds one document",
        ),
    ];
    for (text, expected) in cases {
        let problem = invalid(text);
        assert!(
            problem.contains(expected),
            "{text}\n  gave: {problem}\n  expected: {expected}"
        );
    }
}

#[test]
fn a_recipe_its_own_rules_refuse_makes_the_policy_invalid() {
    let text = PAYMENTS.replace(
        "Cryptographic Length: 256\n      Cryptographic Usage",
        "Cryptographic Length: 128\n      Cryptographic Usage",
    );
    let problem = invalid(&text);
    assert_eq!(
        problem,
        "line 4, column 3: recipes.payments-dek: its own rules refuse it in KMIP 2.0: rule \"aes-256\": Cryptographic Length 128 is not allowed (allowed: at least 256)"
    );
}

#[test]
fn a_recipe_says_how_often_its_key_is_rotated() {
    let recipe = |object_type: &str, every: &str| {
        Policy::from_yaml(&format!(
            "format: 1\nname: p\nrecipes:\n  k:\n    object_type: {object_type}\n    {every}\n"
        ))
    };
    let seconds = |every: &str| {
        let policy = recipe("Symmetric Key", every).unwrap();
        policy.recipes()[0].rotate_every().map(|e| e.as_secs())
    };
    assert_eq!(seconds("attributes: {}"), None);
    assert_eq!(seconds("rotate_every: 90 days"), Some(7_776_000));
    assert_eq!(seconds("rotate_every: 1 day"), Some(86_400));
    assert_eq!(seconds("rotate_every: 12 hours"), Some(43_200));
    for wrong in [
        "0 days",
        "-1 days",
        "+1 days",
        "90",
        "90days",
        "90  days",
        "1.5 days",
        "90 Days",
        "3 months",
        "days",
        "4294967296 days",
        "1 day 2 hours",
    ] {
        let error = recipe("Symmetric Key", &format!("rotate_every: {wrong}")).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "not a valid policy: line 6, column 19: recipes.k.rotate_every: {wrong:?}: a whole number, 1 or more, then one space and days or hours (90 days)"
            )
        );
    }
    let error = recipe("Symmetric Key", "rotate_every: [90 days]").unwrap_err();
    assert!(error.to_string().contains("a text"), "{error}");
    let error = recipe("Secret Data", "rotate_every: 90 days").unwrap_err();
    assert!(error.to_string().contains("line 6, column 19"), "{error}");
    assert!(error.to_string().contains("Secret Data"), "{error}");
    assert!(recipe("Key Pair", "rotate_every: 90 days").is_ok());
}

#[test]
fn a_policy_file_is_read_from_disk() {
    let error = Policy::from_file("/nonexistent/policy.yaml").unwrap_err();
    assert!(matches!(error, PolicyError::Io(_)));
    assert!(
        error
            .to_string()
            .starts_with("the policy could not be read: ")
    );
}

#[test]
fn the_sample_policies_of_the_documentation_are_valid() {
    let samples =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/agility/samples");
    let mut read = 0;
    for entry in std::fs::read_dir(&samples).unwrap() {
        let path = entry.unwrap().path();
        if let Err(error) = Policy::from_file(&path) {
            panic!("{}: {error}", path.display());
        }
        read += 1;
    }
    assert_eq!(read, 2);
}

/// Every YAML example of the reference of the format is a valid policy, or
/// a valid part of one: the page cannot show what the library refuses.
#[test]
fn every_example_of_the_reference_of_the_format_is_valid() {
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/agility/policy-format.md");
    // A checkout on Windows may end its lines with "\r\n".
    let text = std::fs::read_to_string(page).unwrap().replace("\r\n", "\n");
    let mut blocks = 0;
    for block in text.split("```yaml\n").skip(1) {
        let block = block.split("```").next().unwrap();
        let header = "format: 1\nname: example\n";
        let whole = if block.starts_with("format:") {
            block.to_string()
        } else if block.starts_with("recipes:") || block.starts_with("rules:") {
            format!("{header}{block}")
        } else if block.trim_start().starts_with("# ") || block.starts_with("  - rule:") {
            format!("{header}rules:\n{block}")
        } else {
            panic!("a block of the page this test does not know how to read:\n{block}");
        };
        if let Err(error) = Policy::from_yaml(&whole) {
            panic!("{error}\n{whole}");
        }
        blocks += 1;
    }
    assert!(blocks >= 9, "{blocks} blocks");
}

/// A policy of a few rules, for the tests below.
fn rules(text: &str) -> Guard {
    let policy = Policy::from_yaml(&format!("format: 1\nname: test\nrules:\n{text}"))
        .unwrap_or_else(|error| panic!("{error}"));
    guard(policy, Mode::Enforce)
}

fn create_in(version: Version, attributes: Vec<Ttlv>) -> RequestMessage {
    RequestMessage::new(version, vec![create(attributes)])
}

#[test]
fn a_rule_on_name_reads_its_text_in_every_version() {
    let guard = rules(
        "  - rule: prefix\n    operations: [Create]\n    field: Name\n    allow: [payments-*]\n",
    );
    let text_name = |text: &str| Ttlv::new(Tag::Name, Value::TextString(text.into()));
    for (version, named) in [
        (Version::V2_0, name("payments-1")),
        (Version::V2_1, name("payments-1")),
        (Version::V3_0, text_name("payments-1")),
    ] {
        assert_eq!(
            guard.decide(&create_in(version, vec![named])),
            Verdict::Send,
            "{version}"
        );
    }
    for (version, named) in [
        (Version::V2_1, name("orders-1")),
        (Version::V3_0, text_name("orders-1")),
    ] {
        let reason = refusal(guard.decide(&create_in(version, vec![named])));
        assert!(
            reason.contains("Name orders-1 is not allowed"),
            "{version}: {reason}"
        );
    }

    let guard = rules(
        "  - rule: no-test\n    field: Cryptographic Length\n    when:\n      Name: test-*\n    allow: {at_least: 256}\n",
    );
    let request = create_in(Version::V2_1, aes(128, "test-1"));
    assert!(matches!(guard.decide(&request), Verdict::Refuse(_)));
    assert_eq!(
        guard.decide(&create_in(Version::V2_1, aes(128, "prod-1"))),
        Verdict::Send
    );
}

#[test]
fn nothing_is_filled_in_a_search() {
    let guard = rules("  - rule: group\n    field: Object Group\n    fill: payments\n");
    let locate = message(vec![RequestBatchItem::new(
        Operation::Locate,
        vec![Ttlv::structure(Tag::Attributes, vec![name("payments-old")])],
    )]);
    assert_eq!(guard.decide(&locate), Verdict::Send);
    assert!(matches!(
        guard.decide(&message(vec![create(aes(256, "x"))])),
        Verdict::Fill(_)
    ));
}

#[test]
fn a_value_the_version_does_not_have_is_not_filled_in() {
    let guard = rules(
        "  - rule: pq\n    operations: [Create]\n    field: Cryptographic Algorithm\n    fill: ML-KEM-768\n",
    );
    let bare = |version| {
        create_in(
            version,
            vec![Ttlv::new(Tag::CryptographicLength, Value::Integer(256))],
        )
    };
    assert_eq!(guard.decide(&bare(Version::V2_1)), Verdict::Send);
    assert!(matches!(
        guard.decide(&bare(Version::V3_0)),
        Verdict::Fill(_)
    ));
}

#[test]
fn warn_mode_reports_every_rule_past_a_refusal() {
    let guard = rules(
        "  - rule: d1\n    field: Cryptographic Algorithm\n    deny: DES\n  - rule: d2\n    field: Cryptographic Length\n    deny: 56\n  - rule: w\n    field: Cryptographic Length\n    warn: 56\n",
    );
    guard.set_mode(Mode::Warn);
    let found = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&found);
    guard.on_finding(move |finding| kept.lock().unwrap().push(finding.rule.clone()));
    let mut attributes = aes(56, "x");
    attributes[0] = enumeration(
        Tag::CryptographicAlgorithm,
        CryptographicAlgorithm::Des.value(),
    );
    assert_eq!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Send
    );
    let mut found = found.lock().unwrap().clone();
    found.sort();
    assert_eq!(found, ["d1", "d2", "w"]);
}

#[test]
fn a_field_filled_in_a_refused_request_is_reported_as_not_enforced() {
    let (guard, findings) = watched(Mode::Enforce);
    let mut attributes = aes(256, "payments-1");
    attributes[0] = enumeration(
        Tag::CryptographicAlgorithm,
        CryptographicAlgorithm::Des.value(),
    );
    assert!(matches!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Refuse(_)
    ));
    let findings = findings.lock().unwrap();
    let filled = findings
        .iter()
        .find(|f| f.kind == FindingKind::Filled)
        .unwrap();
    assert!(!filled.enforced);
}

#[test]
fn values_have_the_type_of_their_field() {
    // Object Group is a text: "2019" is the text, not a number.
    let guard = rules("  - rule: g\n    field: Object Group\n    deny: [\"2019\"]\n");
    let mut attributes = aes(256, "x");
    attributes.push(Ttlv::new(
        Tag::ObjectGroup,
        Value::TextString("2019".into()),
    ));
    assert!(matches!(
        guard.decide(&message(vec![create(attributes)])),
        Verdict::Refuse(_)
    ));

    let mistakes = [
        (
            "field: Cryptographic Length\n    allow: [256, abc]",
            "Cryptographic Length is a number, not \"abc\"",
        ),
        (
            "field: Rotate Automatic\n    allow: True",
            "Rotate Automatic is true or false, not \"True\"",
        ),
        (
            "field: Object Group\n    allow: {at_least: 1}",
            "Object Group is not a number",
        ),
        (
            "field: Cryptographic Length\n    allow: {at_least: 300, at_most: 100}",
            "nothing is in it",
        ),
        (
            "operations: []\n    field: Name\n    require: true",
            "an empty list",
        ),
        (
            "field: Cryptographic Algorithm\n    deny: []",
            "at least one value",
        ),
    ];
    for (rule, expected) in mistakes {
        let text = format!("format: 1\nname: x\nrules:\n  - rule: a\n    {rule}\n");
        let problem = invalid(&text);
        assert!(problem.contains(expected), "{rule}\n  gave: {problem}");
    }
}

#[test]
fn a_recipe_makes_what_create_makes_and_sets_what_the_program_may() {
    let recipe = |body: &str| format!("format: 1\nname: x\nrecipes:\n  k:\n{body}");
    let mistakes = [
        (
            "    object_type: Private Key\n",
            "a recipe makes a \"Symmetric Key\"",
        ),
        (
            "    object_type: Symmetric Key\n    attributes:\n      State: Active\n",
            "the server sets the state",
        ),
        (
            "    object_type: Symmetric Key\n    attributes:\n      Cryptographic Usage Mask: []\n",
            "at least one value",
        ),
    ];
    for (body, expected) in mistakes {
        let problem = invalid(&recipe(body));
        assert!(problem.contains(expected), "{body}\n  gave: {problem}");
    }
}

#[test]
fn a_recipe_is_checked_as_the_request_it_makes() {
    // What a recipe leaves out and a rule requires.
    let problem = invalid(
        "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes:\n      Cryptographic Algorithm: AES\nrules:\n  - rule: usage\n    operations: [Create]\n    field: Cryptographic Usage Mask\n    require: true\n",
    );
    assert!(
        problem.contains("rule \"usage\": Cryptographic Usage Mask is required"),
        "{problem}"
    );
    // What a rule fills in and another refuses.
    let problem = invalid(
        "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes:\n      Cryptographic Algorithm: AES\nrules:\n  - rule: short\n    field: Cryptographic Length\n    fill: 128\n  - rule: long\n    field: Cryptographic Length\n    allow: {at_least: 256}\n",
    );
    assert!(problem.contains("rule \"long\""), "{problem}");
    // A rule on the name is the request's: the program names the key.
    Policy::from_yaml(
        "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes:\n      Cryptographic Algorithm: AES\nrules:\n  - rule: prefix\n    field: Name\n    allow: payments-*\n",
    )
    .unwrap();
}

#[test]
fn a_rule_for_one_key_of_a_pair_looks_at_that_key_only() {
    Policy::from_yaml(
        "
format: 1
name: x
recipes:
  signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: ECDSA
      Cryptographic Length: 256
    private_key_attributes:
      Cryptographic Usage Mask: Sign
    public_key_attributes:
      Cryptographic Usage Mask: Verify
rules:
  - rule: public-usage
    object_types: [Public Key]
    field: Cryptographic Usage Mask
    allow: [Verify, Encrypt]
  - rule: private-usage
    object_types: [Private Key]
    field: Cryptographic Usage Mask
    allow: [Sign, Decrypt]
",
    )
    .unwrap_or_else(|error| panic!("{error}"));
}

#[test]
fn the_limits_of_the_yaml_hold() {
    let big = format!("format: 1\nname: x\n# {}\n", "a".repeat(256 * 1024));
    assert!(invalid(&big).contains("at most 262144"));
    let deep = "format: 1\nname: x\nrules:\n  - rule: a\n    when:\n      Name:\n        - [x]\n";
    assert!(
        invalid(deep).contains("nested too deep"),
        "{}",
        invalid(deep)
    );
    let long = format!(
        "format: 1\nname: x\nrules:\n  - rule: a\n    field: Name\n    deny: [{}]\n",
        vec!["x"; 1025].join(", ")
    );
    assert!(invalid(&long).contains("at most 1024 items"));
    assert!(invalid("format: 1\nname: !!str x\n").contains("tags"));
    assert!(invalid("format: 1\nname: &n x\nrules: *n\n").contains("not allowed"));
}

#[test]
fn the_error_shown_in_the_format_is_the_one_given() {
    let format = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/agility/policy-format.md"
    ))
    .unwrap();
    let format = format.replace("\r\n", "\n");
    let problem = invalid(
        "format: 1\nname: x\nrules:\n  - rule: modes\n    field: Block Cipher Mode\n    deny: [ECB, ECD]\n",
    );
    assert!(format.contains(&format!("\n{problem}\n")), "{problem}");
}

#[test]
fn a_rule_on_a_rotate_name_reads_its_text_in_every_version() {
    // A structure up to KMIP 2.1, whose text is its Rotate Name Value.
    let guard = rules("  - rule: rotated\n    field: Rotate Name\n    deny: [legacy-*]\n");
    let rotate_name = |text: &str| {
        Ttlv::structure(
            Tag::RotateName,
            vec![
                Ttlv::new(Tag::RotateNameValue, Value::TextString(text.into())),
                enumeration(Tag::RotateNameType, 1),
            ],
        )
    };
    let request = create_in(Version::V2_1, vec![rotate_name("legacy-1")]);
    assert!(matches!(guard.decide(&request), Verdict::Refuse(_)));
    let request = create_in(Version::V2_1, vec![rotate_name("new-1")]);
    assert_eq!(guard.decide(&request), Verdict::Send);
    let text = Ttlv::new(Tag::RotateName, Value::TextString("legacy-2".into()));
    let request = create_in(Version::V3_0, vec![text]);
    assert!(matches!(guard.decide(&request), Verdict::Refuse(_)));
}

#[test]
fn a_field_of_no_known_type_takes_values_of_one_type_and_no_range() {
    // Application Data, in Application Specific Information: its type is
    // not known alone. A number is compared with a text as it is written.
    let guard = rules("  - rule: data\n    field: Application Data\n    deny: [\"1234\"]\n");
    let information = |data: &str| {
        Ttlv::structure(
            Tag::ApplicationSpecificInformation,
            vec![
                Ttlv::new(Tag::ApplicationNamespace, Value::TextString("app".into())),
                Ttlv::new(Tag::ApplicationData, Value::TextString(data.into())),
            ],
        )
    };
    let request = message(vec![create(vec![information("1234")])]);
    assert!(matches!(guard.decide(&request), Verdict::Refuse(_)));
    let request = message(vec![create(vec![information("12345")])]);
    assert_eq!(guard.decide(&request), Verdict::Send);
    // As it is written: with its zeros.
    let guard = rules("  - rule: data\n    field: Application Data\n    allow: [\"007\", 8]\n");
    for (data, allowed) in [("007", true), ("7", false), ("8", true)] {
        let request = message(vec![create(vec![information(data)])]);
        assert_eq!(guard.decide(&request) == Verdict::Send, allowed, "{data}");
    }

    let mistakes = [
        (
            "field: Application Data\n    deny: [4, abc]",
            "\"abc\" is not of the type of \"4\"",
        ),
        (
            "field: Application Data\n    allow: {at_least: 1}",
            "the library does not know the type of Application Data",
        ),
        // Tag Length is read inside Cryptographic Parameters: a number.
        (
            "field: Tag Length\n    deny: [4, 8b]",
            "Tag Length is a number, not \"8b\"",
        ),
    ];
    for (rule, expected) in mistakes {
        let text = format!("format: 1\nname: x\nrules:\n  - rule: a\n    {rule}\n");
        let problem = invalid(&text);
        assert!(problem.contains(expected), "{rule}\n  gave: {problem}");
    }
    rules("  - rule: tag\n    field: Tag Length\n    allow: {at_least: 12}\n");
}

#[test]
fn a_fill_for_one_key_of_a_pair_goes_in_that_key_s_attributes() {
    let guard = rules(
        "  - rule: private-sign\n    object_types: [Private Key]\n    field: Cryptographic Usage Mask\n    fill: [Sign]\n",
    );
    let usage = |bits: i32| Ttlv::new(Tag::CryptographicUsageMask, Value::Integer(bits));
    let pair = RequestBatchItem::new(
        Operation::CreateKeyPair,
        vec![
            Ttlv::structure(Tag::CommonAttributes, Vec::new()),
            Ttlv::structure(Tag::PrivateKeyAttributes, Vec::new()),
            // Verify, on the public key only: not the private key's.
            Ttlv::structure(Tag::PublicKeyAttributes, vec![usage(2)]),
        ],
    );
    let Verdict::Fill(filled) = guard.decide(&message(vec![pair])) else {
        panic!("expected the private key's usage to be filled in");
    };
    let of = |tag| {
        filled.batch_items[0]
            .payload
            .iter()
            .find(|item| item.tag.known() == Some(tag))
            .map(|item| match &item.value {
                Value::Structure(children) => children.clone(),
                _ => Vec::new(),
            })
            .unwrap()
    };
    // Sign is the bit 1.
    assert_eq!(of(Tag::PrivateKeyAttributes), [usage(1)]);
    assert!(of(Tag::CommonAttributes).is_empty());
    assert_eq!(of(Tag::PublicKeyAttributes), [usage(2)]);
}

#[test]
fn a_policy_has_a_name_and_so_does_a_recipe() {
    let recipe = "format: 1\nname: x\nrecipes:\n  \"\":\n    object_type: Symmetric Key\n";
    assert!(invalid(recipe).contains("a recipe has a name"));
    assert!(invalid("format: 1\nname: \"\"\n").contains("a policy has a name"));
}

#[test]
fn a_deprecated_policy_given_to_a_guard_is_not_applied() {
    let deprecated = Policy::from_yaml(&PAYMENTS.replace(
        "name: payments\n",
        "name: payments\nserial: 2\ndeprecated: true\n",
    ))
    .unwrap();
    let des = || {
        let mut attributes = aes(256, "payments-1");
        attributes[0] = enumeration(
            Tag::CryptographicAlgorithm,
            CryptographicAlgorithm::Des.value(),
        );
        message(vec![create(attributes)])
    };
    let check = |guard: &Guard| {
        assert!(guard.policies().is_empty());
        assert_eq!(guard.decide(&des()), Verdict::Send);
    };
    let guard = guard(deprecated.clone(), Mode::Enforce);
    check(&guard);
    let other = rules("  - rule: none\n    field: Object Group\n    deny: [x]\n");
    other.set_policy(deprecated);
    check(&other);
}

#[test]
fn a_rule_on_one_key_of_a_pair_does_not_take_the_name_of_the_other() {
    let text = "format: 1
name: x
rules:
  - rule: private
    object_types: [Private Key]
    names: [secret-*]
    field: Cryptographic Length
    allow: {at_least: 3072}
";
    let guard = guard(Policy::from_yaml(text).unwrap(), Mode::Enforce);
    let pair = |private: &str, public: &str| {
        let length = Ttlv::new(Tag::CryptographicLength, Value::Integer(2048));
        RequestBatchItem::new(
            Operation::CreateKeyPair,
            vec![
                Ttlv::structure(Tag::CommonAttributes, vec![length]),
                Ttlv::structure(Tag::PrivateKeyAttributes, vec![name(private)]),
                Ttlv::structure(Tag::PublicKeyAttributes, vec![name(public)]),
            ],
        )
    };
    let decide = |private, public| guard.decide(&message(vec![pair(private, public)]));
    assert_eq!(decide("plain", "secret-public"), Verdict::Send);
    assert!(refusal(decide("secret-a", "plain")).contains("private"));
}

#[test]
fn a_file_over_the_limit_is_too_long_even_if_it_cuts_a_character() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("over-the-limit.yaml");
    for start in ["", "a"] {
        std::fs::write(&path, format!("#{start}{}", "\u{f1}".repeat(1024 * 1024))).unwrap();
        match Policy::from_file(&path) {
            Err(PolicyError::Invalid(problem)) => {
                assert!(problem.message.contains("at most"), "{problem}");
            }
            other => panic!("{other:?}"),
        }
    }
}

/// A request of one field, for the rules that look at it.
fn asking(version: Version, operation: Operation, field: Ttlv) -> RequestMessage {
    RequestMessage::new(version, vec![RequestBatchItem::new(operation, vec![field])])
}

#[test]
fn a_rule_on_an_identifier_takes_texts_and_the_names_of_its_enumeration() {
    let of = |field: &str| {
        rules(&format!(
            "  - rule: r\n    field: {field}\n    deny: [root-*, ID Placeholder]\n"
        ))
    };
    let root = |text: &str| Value::Identifier(text.into());
    for (field, tag) in [
        ("Unique Identifier", Tag::UniqueIdentifier),
        ("Public Key Link", Tag::PublicKeyLink),
    ] {
        let decide = |value| {
            let request = asking(Version::V3_0, Operation::Get, Ttlv::new(tag, value));
            of(field).decide(&request)
        };
        assert!(refusal(decide(root("root-1"))).contains("root-1 is denied"));
        let placeholder = refusal(decide(Value::Enumeration(1)));
        assert!(placeholder.contains("ID Placeholder"), "{placeholder}");
        assert_eq!(decide(root("key-1")), Verdict::Send);
    }
    let text = Ttlv::new(Tag::UniqueIdentifier, Value::TextString("root-1".into()));
    let request = asking(Version::V2_1, Operation::Get, text);
    refusal(of("Unique Identifier").decide(&request));
}

#[test]
fn a_rule_on_an_attribute_reference_takes_the_names_of_the_attributes() {
    let reference = |tag: Tag| {
        let field = enumeration(Tag::AttributeReference, tag.value());
        asking(Version::V2_1, Operation::DeleteAttribute, field)
    };
    let deny = rules("  - rule: r\n    field: Attribute Reference\n    deny: [Name]\n");
    assert!(refusal(deny.decide(&reference(Tag::Name))).contains("Attribute Reference Name"));
    assert_eq!(deny.decide(&reference(Tag::Comment)), Verdict::Send);
    let allow = rules("  - rule: r\n    field: Attribute Reference\n    allow: [Name]\n");
    assert_eq!(allow.decide(&reference(Tag::Name)), Verdict::Send);
}

/// A structure up to KMIP 2.1 and a text in 3.0.
#[test]
fn a_rotate_name_is_set_and_filled_in_as_the_version_writes_it() {
    let recipe = "format: 1\nname: x\nrecipes:\n  k:\n    object_type: Symmetric Key\n    attributes: {Cryptographic Algorithm: AES, Rotate Name: payments}\n";
    let guard = guard(Policy::from_yaml(recipe).unwrap(), Mode::Enforce);
    for version in [Version::V2_1, Version::V3_0] {
        let request = guard.key_request("k", "a", version).unwrap();
        let kmipkit_agility::KeyRequest::Object(request) = request else {
            panic!("{request:?}")
        };
        let name = kmipkit::protocol::attributes::RotateName::new("payments");
        let name = kmipkit::protocol::attributes::Attribute::RotateName(name);
        assert!(request.attributes.contains(&name));
        let filling = rules("  - rule: r\n    field: Rotate Name\n    fill: payments\n");
        filling.set_tag(kmipkit_agility::PolicyTag::Off);
        let filled = create_in(version, vec![name.encode(version).unwrap()]);
        assert_eq!(
            filling.decide(&create_in(version, vec![])),
            Verdict::Fill(filled)
        );
    }
    assert!(guard.key_request("k", "a", Version::V2_0).is_err());
    // Object Group is not in 3.0, and 2.1 has both.
    Policy::from_yaml(&recipe.replace("Rotate", "Object Group: g, Rotate")).unwrap();
}

#[test]
fn a_deprecated_policy_takes_no_floor_with_it() {
    let floor = "format: 1\nname: floor\nrules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: DES\n";
    let floor = Policy::from_yaml(floor).unwrap();
    let outside = Policy::from_yaml("format: 1\nname: payments\ndeprecated: true\n").unwrap();
    let guard = Guard::new(outside.under(&floor).unwrap(), Mode::Enforce);
    assert_eq!(guard.policies()[0].name(), "floor");
    let item = RequestBatchItem::new(
        Operation::Create,
        vec![Ttlv::structure(
            Tag::Attributes,
            vec![Ttlv::new(
                Tag::CryptographicAlgorithm,
                Value::Enumeration(CryptographicAlgorithm::Des.value()),
            )],
        )],
    );
    let message = RequestMessage::new(Version::V2_1, vec![item]);
    assert!(matches!(guard.decide(&message), Verdict::Refuse(_)));
}

#[test]
fn a_password_is_not_said() {
    let text = "format: 1
name: credentials
rules:
  - rule: some
    field: Password
    EFFECT: \"*\"
";
    let payload = vec![Ttlv::structure(
        Tag::CredentialValue,
        vec![Ttlv::new(
            Tag::Password,
            Value::TextString("correct horse".into()),
        )],
    )];
    let item = RequestBatchItem::new(Operation::CreateCredential, payload);
    let message = RequestMessage::new(Version::V3_0, vec![item]);
    for effect in ["warn", "deny"] {
        let policy = Policy::from_yaml(&text.replace("EFFECT", effect)).unwrap();
        let guard = guard(policy, Mode::Enforce);
        let found = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&found);
        guard.on_finding(move |finding| into.lock().unwrap().push(format!("{finding:?}")));
        let verdict = format!("{:?}", guard.decide(&message));
        let said = format!("{verdict} {:?}", found.lock().unwrap());
        assert!(said.contains("Password (hidden)"), "{said}");
        assert!(!said.contains("horse"), "{said}");
    }
}

#[test]
fn a_pair_has_one_algorithm_and_one_length() {
    let text = "format: 1
name: pairs
recipes:
  signing:
    object_type: Key Pair
    private_key_attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    public_key_attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}
";
    let error = Policy::from_yaml(text).unwrap_err().to_string();
    assert!(error.contains("one Cryptographic Length"), "{error}");
    assert!(Policy::from_yaml(&text.replace("2048", "3072")).is_ok());
}

#[test]
fn a_rule_on_the_text_of_a_name_waits_for_the_name() {
    let text = "format: 1
name: names
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
rules:
  - rule: pay
    field: Name Value
    allow: pay-*
";
    assert!(Policy::from_yaml(text).is_ok());
}

#[test]
fn a_name_has_a_limit() {
    let text = |length| format!("format: 1\nname: {}\n", "n".repeat(length));
    assert!(Policy::from_yaml(&text(1024)).is_ok());
    let error = Policy::from_yaml(&text(1025)).unwrap_err().to_string();
    assert!(error.contains("at most 1024"), "{error}");
}

#[test]
fn the_post_quantum_sample_asks_for_the_algorithm() {
    let text = include_str!("../../../docs/agility/samples/post-quantum.yaml");
    let guard = guard(Policy::from_yaml(text).unwrap(), Mode::Enforce);
    let item = RequestBatchItem::new(Operation::CreateKeyPair, Vec::new());
    let message = RequestMessage::new(Version::V3_0, vec![item]);
    assert!(matches!(guard.decide(&message), Verdict::Refuse(_)));
}
