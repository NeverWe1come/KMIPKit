//! Reads every attribute of the OASIS vectors (`tests/vectors/oasis`) into
//! the typed model of `protocol::attributes` and writes it back: the result
//! must be the same item.
//!
//! Attributes are taken from every structure that holds them (*Attributes*,
//! *Common Attributes*, *Private Key Attributes*, *Public Key Attributes*,
//! *New Attribute*, *Current Attribute*), in the version of the message. No
//! attribute may fall back to `Attribute::Other`: the vectors only use
//! attributes the specification defines. See `docs/testing.md`.

mod common;

use kmipkit::codec::xml;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::Tag;
use kmipkit::ttlv::Ttlv;

/// Attributes of the vectors that are not valid for their version:
/// `(error, explanation)`. Each must still occur.
const KNOWN_DEVIATIONS: &[(&str, &str)] = &[];

const HOLDERS: [Tag; 6] = [
    Tag::Attributes,
    Tag::CommonAttributes,
    Tag::PrivateKeyAttributes,
    Tag::PublicKeyAttributes,
    Tag::NewAttribute,
    Tag::CurrentAttribute,
];

/// Calls `visit` for every attribute holder in `tree`.
fn holders<'a>(tree: &'a Ttlv, visit: &mut impl FnMut(Tag, &'a Ttlv)) {
    if let Some(tag) = HOLDERS.into_iter().find(|tag| tree.tag == *tag) {
        visit(tag, tree);
    }
    for child in tree.children() {
        holders(child, visit);
    }
}

#[test]
fn oasis_attributes() {
    let mut passed = 0;
    let mut deviations_seen = vec![0; KNOWN_DEVIATIONS.len()];
    let mut failures = Vec::new();
    common::for_each_message(|name, message| {
        let Ok(tree) = xml::decode(message) else {
            return; // a known deviation of oasis_vectors.rs
        };
        let version = common::message_version(&tree);
        holders(&tree, &mut |tag, holder| {
            for item in holder.children() {
                let result = Attribute::decode(item, version).and_then(|attribute| {
                    assert!(
                        !matches!(attribute, Attribute::Other(_)),
                        "{name}: no variant for {}",
                        item.tag
                    );
                    attribute.encode(version)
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
            }
            // The whole holder, through the list functions.
            if let Ok(all) = Attribute::decode_all(holder, tag, version) {
                assert_eq!(
                    Attribute::encode_all(tag, &all, version).as_ref(),
                    Ok(holder),
                    "{name}"
                );
            }
        });
    });

    assert!(
        failures.is_empty(),
        "{} attributes failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    for ((error, _), seen) in KNOWN_DEVIATIONS.iter().zip(&deviations_seen) {
        assert!(*seen > 0, "known deviation no longer occurs: {error}");
    }
    let skipped: usize = deviations_seen.iter().sum();
    assert!(passed > 5000, "only {passed} attributes passed");
    println!("{passed} attributes, {skipped} known deviations");
}
