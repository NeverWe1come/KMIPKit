//! Reads every message of the OASIS vectors (`tests/vectors/oasis`) into the
//! typed model of `protocol::message` and writes it back: the result must be
//! the same tree, field for field and in the same order.
//!
//! Messages that the XML decoder rejects are covered by `oasis_vectors.rs`.
//! Messages the typed model rejects must fail with one of the errors of
//! [`KNOWN_DEVIATIONS`]. See `docs/testing.md`.

mod common;

use kmipkit::codec::xml;
use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::spec::Tag;

/// Messages of the vectors that are not valid for their version:
/// `(error, explanation)`. Each must still occur.
const KNOWN_DEVIATIONS: &[(&str, &str)] = &[
    (
        "Batch Item has no Unique Batch Item ID",
        "a 2.1 request with two batch items and no Unique Batch Item ID, which is required \
         when Batch Count is greater than 1 (TC-ASYNC-2-21, step 4)",
    ),
    (
        "Batch Item has no Result Status",
        "a response batch item with only an Operation; Result Status is required \
         (TC-ASYNC-9-21)",
    ),
    (
        "Result Reason Unknown Object Group does not exist in KMIP 3.0",
        "Result Reason 0x4A is Unknown Object Group in 2.1 and reserved in 3.0 (TC-MD-6-30)",
    ),
];

#[test]
fn oasis_messages() {
    let mut passed = 0;
    let mut deviations_seen = vec![0; KNOWN_DEVIATIONS.len()];
    let mut failures = Vec::new();
    common::for_each_message(|name, message| {
        let Ok(tree) = xml::decode(message) else {
            return; // a known deviation of oasis_vectors.rs
        };
        let rewritten = if tree.tag == Tag::RequestMessage {
            RequestMessage::decode(&tree).and_then(|m| m.encode())
        } else {
            ResponseMessage::decode(&tree).and_then(|m| m.encode())
        };
        match rewritten {
            Ok(rewritten) if rewritten == tree => passed += 1,
            Ok(_) => failures.push(format!("{name}: re-encoded differently")),
            Err(e) => {
                let error = e.to_string();
                match KNOWN_DEVIATIONS.iter().position(|(d, _)| error.contains(d)) {
                    Some(i) => deviations_seen[i] += 1,
                    None => failures.push(format!("{name}: {error}")),
                }
            }
        }
    });

    assert!(
        failures.is_empty(),
        "{} messages failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for ((error, _), seen) in KNOWN_DEVIATIONS.iter().zip(&deviations_seen) {
        assert!(*seen > 0, "known deviation no longer occurs: {error}");
    }
    let skipped: usize = deviations_seen.iter().sum();
    assert!(passed > 7000, "only {passed} messages passed");
    println!("{passed} messages, {skipped} known deviations");
}
