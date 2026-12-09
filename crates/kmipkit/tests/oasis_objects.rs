//! Reads every managed object of the OASIS vectors (`tests/vectors/oasis`)
//! into the typed model of `protocol::objects` and writes it back: the result
//! must be the same item.
//!
//! Objects are found by tag anywhere in a message and read in the version of
//! that message. No transparent key may fall back to `KeyMaterial::Other`:
//! the vectors only use formats the specification defines. See
//! `docs/testing.md`.

mod common;

use kmipkit::codec::xml;
use kmipkit::protocol::objects::{KeyMaterial, ManagedObject};
use kmipkit::ttlv::{Ttlv, Value};

/// Objects of the vectors that are not valid for their version:
/// `(error, explanation)`. Each must still occur.
const KNOWN_DEVIATIONS: &[(&str, &str)] = &[];

/// Calls `visit` for every managed object in `tree`.
fn objects<'a>(tree: &'a Ttlv, visit: &mut impl FnMut(&'a Ttlv)) {
    // The Certify operation has a field named Certificate Request that is a
    // Byte String, not the managed object.
    let is_object = tree.tag.known().is_some_and(ManagedObject::is_object_tag)
        && matches!(tree.value, Value::Structure(_));
    if is_object {
        visit(tree);
    }
    for child in tree.children() {
        objects(child, visit);
    }
}

#[test]
fn oasis_objects() {
    let mut passed = 0;
    let mut transparent = 0;
    let mut deviations_seen = vec![0; KNOWN_DEVIATIONS.len()];
    let mut failures = Vec::new();
    common::for_each_message(|name, message| {
        let Ok(tree) = xml::decode(message) else {
            return; // a known deviation of oasis_vectors.rs
        };
        let version = common::message_version(&tree);
        objects(&tree, &mut |item| {
            let result = ManagedObject::decode(item, version).and_then(|object| {
                assert_eq!(item.tag, object.tag(), "{name}");
                // What the bindings read from an item before it is an object.
                assert_eq!(
                    item.tag.known().and_then(ManagedObject::object_type_of),
                    Some(object.object_type()),
                    "{name}"
                );
                match object.key_block().and_then(|block| block.key_material()) {
                    Some(KeyMaterial::Other(_)) => panic!("{name}: no layout for {}", item.tag),
                    Some(KeyMaterial::Bytes(_)) | None => {}
                    Some(_) => transparent += 1,
                }
                object.encode(version)
            });
            match result {
                Ok(rewritten) if rewritten == *item => passed += 1,
                Ok(_) => failures.push(format!("{name}: {} re-encoded differently", item.tag)),
                Err(e) => {
                    let error = format!("{}: {e}", item.tag);
                    match KNOWN_DEVIATIONS.iter().position(|(d, _)| error.contains(d)) {
                        Some(i) => deviations_seen[i] += 1,
                        None => failures.push(format!("{name}: {error}")),
                    }
                }
            }
        });
    });

    assert!(
        failures.is_empty(),
        "{} objects failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for ((error, _), seen) in KNOWN_DEVIATIONS.iter().zip(&deviations_seen) {
        assert!(*seen > 0, "known deviation no longer occurs: {error}");
    }
    let skipped: usize = deviations_seen.iter().sum();
    assert!(passed > 700, "only {passed} objects passed");
    assert!(transparent >= 30, "only {transparent} transparent keys");
    println!("{passed} objects ({transparent} transparent keys), {skipped} known deviations");
}
