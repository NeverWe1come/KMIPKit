//! Reads every request and response payload of the OASIS vectors
//! (`tests/vectors/oasis`) into the types of `protocol::operations` and
//! writes it back: the result must be the same fields.
//!
//! Payloads of operations that are not implemented yet are counted and
//! reported, not checked. See `docs/testing.md`.

mod common;

use std::collections::BTreeMap;

use kmipkit::Version;
use kmipkit::codec::xml;
use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::{
    CreateRequest, DestroyRequest, DiscoverVersionsRequest, GetRequest, Operation, Payload,
};
use kmipkit::spec::{self, Enumeration, Tag};
use kmipkit::ttlv::Ttlv;

/// Payloads of the vectors that are not valid for their version:
/// `(error, explanation)`. Each must still occur.
const KNOWN_DEVIATIONS: &[(&str, &str)] = &[];

/// Which side of an operation a payload is.
#[derive(Clone, Copy)]
enum Side {
    Request,
    Response,
}

fn round_trip<P: Payload>(fields: &[Ttlv], version: Version) -> Result<(), String> {
    let rewritten = P::decode(fields, version)
        .and_then(|payload| payload.encode(version))
        .map_err(|e| e.to_string())?;
    if rewritten == fields {
        Ok(())
    } else {
        Err("re-encoded differently".into())
    }
}

fn check<O: Operation>(side: Side, fields: &[Ttlv], version: Version) -> Result<(), String> {
    match side {
        Side::Request => round_trip::<O>(fields, version),
        Side::Response => round_trip::<O::Response>(fields, version),
    }
}

/// Checks a payload of `operation`; `None` if the operation is not
/// implemented.
fn check_payload(
    operation: spec::Operation,
    side: Side,
    fields: &[Ttlv],
    version: Version,
) -> Option<Result<(), String>> {
    Some(match operation {
        spec::Operation::Create => check::<CreateRequest>(side, fields, version),
        spec::Operation::Destroy => check::<DestroyRequest>(side, fields, version),
        spec::Operation::DiscoverVersions => {
            check::<DiscoverVersionsRequest>(side, fields, version)
        }
        spec::Operation::Get => check::<GetRequest>(side, fields, version),
        _ => return None,
    })
}

#[test]
fn oasis_operations() {
    let mut passed = 0;
    let mut not_implemented = BTreeMap::<&str, usize>::new();
    let mut deviations_seen = vec![0; KNOWN_DEVIATIONS.len()];
    let mut failures = Vec::new();
    common::for_each_message(|name, message| {
        let Ok(tree) = xml::decode(message) else {
            return; // a known deviation of oasis_vectors.rs
        };
        // Messages that are not valid are the known deviations of
        // oasis_messages.rs.
        let (side, version, payloads) = if tree.tag == Tag::RequestMessage {
            let Ok(request) = RequestMessage::decode(&tree) else {
                return;
            };
            let payloads = request.batch_items.into_iter();
            let payloads = payloads.map(|item| (item.operation.known(), item.payload));
            (
                Side::Request,
                request.header.version,
                payloads.collect::<Vec<_>>(),
            )
        } else {
            let Ok(response) = ResponseMessage::decode(&tree) else {
                return;
            };
            let payloads = response.batch_items.into_iter().filter_map(|item| {
                let operation = item.operation.and_then(|operation| operation.known());
                item.payload.map(|payload| (operation, payload))
            });
            (Side::Response, response.header.version, payloads.collect())
        };
        for (operation, fields) in payloads {
            let Some(operation) = operation else {
                continue; // a vendor operation, or a response that names none
            };
            match check_payload(operation, side, &fields, version) {
                None => *not_implemented.entry(operation.name()).or_default() += 1,
                Some(Ok(())) => passed += 1,
                Some(Err(e)) => {
                    let error = format!("{}: {e}", operation.name());
                    match KNOWN_DEVIATIONS.iter().position(|(d, _)| error.contains(d)) {
                        Some(i) => deviations_seen[i] += 1,
                        None => failures.push(format!("{name}: {error}")),
                    }
                }
            }
        }
    });

    assert!(
        failures.is_empty(),
        "{} payloads failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for ((error, _), seen) in KNOWN_DEVIATIONS.iter().zip(&deviations_seen) {
        assert!(*seen > 0, "known deviation no longer occurs: {error}");
    }
    let skipped: usize = deviations_seen.iter().sum();
    assert!(passed > 2500, "only {passed} payloads passed");
    println!("{passed} payloads, {skipped} known deviations");
    println!(
        "not implemented yet: {} payloads of {} operations: {not_implemented:?}",
        not_implemented.values().sum::<usize>(),
        not_implemented.len()
    );
}
