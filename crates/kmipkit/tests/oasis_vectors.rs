//! Runs every OASIS XML test vector (`tests/vectors/oasis`) through the codecs.
//!
//! For each request and response message in each file:
//!
//! 1. the XML decoder reads it;
//! 2. writing the result back as XML gives the same elements, types and values
//!    (comparing values in a normalized form: hexadecimal case, order of mask
//!    bits);
//! 3. the tree survives a round trip through TTLV, XML and JSON unchanged.
//!
//! Placeholders for server-generated values (`$NOW`, `$KEY_MATERIAL`, ...)
//! are replaced with fixed values first. Messages that use names the
//! specification does not define must fail with one of the errors listed in
//! [`KNOWN_DEVIATIONS`]. See `docs/testing.md`.

use std::path::{Path, PathBuf};

use kmipkit::codec::{json, xml};
use kmipkit::ttlv::{self, Ttlv};

/// Names used by the vectors that the specification does not define:
/// `(error, explanation)`. A message may fail to decode only with one of these
/// errors, and each must still occur, so the list cannot go stale.
const KNOWN_DEVIATIONS: &[(&str, &str)] = &[
    (
        "unknown value \"NotAuthorized\"",
        "Result Reason 0x39 is spelled \"Not Authorised\" in 2.0, 2.1 and 3.0, so its name \
         is NotAuthorised (TC-DLOGIN-*-20, TC-DLOGIN-*-21)",
    ),
    (
        "unknown mask bit \"ContentCommitment\"",
        "Cryptographic Usage Mask 0x40 was Content Commitment in KMIP 1.x and is reserved \
         since 2.0 (TC-CERTATTR-1-*, TC-PKCS12-*)",
    ),
    (
        "write \"C_",
        "PKCS#11 Function values are PKCS#11 function names, which the KMIP specification \
         does not list, so they must be written in hexadecimal (PKCS11-M-1-*)",
    ),
];

/// The instant `$NOW` stands for: 2001-01-01T00:00:00Z.
const NOW: i64 = 978_307_200;

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/oasis")
}

fn vector_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("vectors directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            vector_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "txt") {
            out.push(path);
        }
    }
}

/// Replaces placeholders in values that cannot hold arbitrary text. The
/// vectors write one element per line.
fn substitute(message: &str) -> String {
    message
        .lines()
        .map(|line| {
            let Some(start) = line.find("value=\"$") else {
                return line.to_string();
            };
            let start = start + "value=\"".len();
            let end = start + line[start..].find('"').expect("closing quote");
            let placeholder = &line[start + 1..end];
            let replacement = match attribute(line, "type").unwrap_or("Structure") {
                "TextString" | "Identifier" | "Reference" | "NameReference" => {
                    return line.to_string();
                }
                "DateTime" => format!("0x{:016X}", now_plus(placeholder)),
                "DateTimeExtended" => (now_plus(placeholder) * 1_000_000).to_string(),
                "ByteString" => placeholder.bytes().map(|b| format!("{b:02X}")).collect(),
                other => panic!("no substitution for {other} placeholder in {line:?}"),
            };
            format!("{}{replacement}{}", &line[..start], &line[end..])
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `NOW`, `NOW+60`, `NOW-3600`.
fn now_plus(placeholder: &str) -> i64 {
    let offset = placeholder
        .strip_prefix("NOW")
        .expect("date placeholder is $NOW...");
    if offset.is_empty() {
        NOW
    } else {
        NOW + offset.parse::<i64>().expect("offset")
    }
}

fn attribute<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let start = line.find(&format!(" {name}=\""))? + name.len() + 3;
    Some(&line[start..start + line[start..].find('"')?])
}

/// Checks that `ours` (written by the encoder) says the same as `theirs` (the
/// vector).
fn compare(theirs: roxmltree::Node<'_, '_>, ours: roxmltree::Node<'_, '_>, path: &str) {
    let path = format!("{path}/{}", theirs.tag_name().name());
    assert_eq!(theirs.tag_name().name(), ours.tag_name().name(), "{path}");
    let item_type = theirs.attribute("type").unwrap_or("Structure");
    let our_type = ours.attribute("type").unwrap_or("Structure");
    assert_eq!(item_type, our_type, "{path}");
    let (a, b) = (theirs.attribute("value"), ours.attribute("value"));
    match item_type {
        "Structure" => assert_eq!((a, b), (None, None), "{path}"),
        "ByteString" | "BigInteger" => {
            assert!(
                a.unwrap().eq_ignore_ascii_case(b.unwrap()),
                "{path}: {a:?} {b:?}"
            );
        }
        "Integer" => {
            let mut a_bits: Vec<_> = a.unwrap().split_whitespace().collect();
            let mut b_bits: Vec<_> = b.unwrap().split_whitespace().collect();
            a_bits.sort_unstable();
            b_bits.sort_unstable();
            assert_eq!(a_bits, b_bits, "{path}");
        }
        // Covered by the date-time unit tests; the vectors use several zones.
        "DateTime" | "DateTimeExtended" => {}
        _ => assert_eq!(a, b, "{path}"),
    }
    let theirs: Vec<_> = theirs.children().filter(|n| n.is_element()).collect();
    let ours: Vec<_> = ours.children().filter(|n| n.is_element()).collect();
    assert_eq!(theirs.len(), ours.len(), "{path}: number of children");
    for (t, o) in theirs.into_iter().zip(ours) {
        compare(t, o, &path);
    }
}

fn round_trips(item: &Ttlv, name: &str) {
    let bytes = ttlv::encode(item).unwrap_or_else(|e| panic!("{name}: {e}"));
    let back = ttlv::decode(&bytes).unwrap();
    assert_eq!(&back, item, "{name}: TTLV round trip");
    let back = xml::decode(&xml::encode(item).unwrap()).unwrap();
    assert_eq!(&back, item, "{name}: XML round trip");
    let back = json::decode(&json::encode(item).unwrap()).unwrap();
    assert_eq!(&back, item, "{name}: JSON round trip");
}

#[test]
fn oasis_vectors() {
    let mut files = Vec::new();
    vector_files(&vectors_dir(), &mut files);
    files.sort();
    assert!(
        files.len() >= 609,
        "found only {} vector files",
        files.len()
    );

    let mut messages = 0;
    let mut deviations_seen = vec![0; KNOWN_DEVIATIONS.len()];
    let mut failures = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        let file_name = file.file_name().unwrap().to_str().unwrap();
        let document =
            roxmltree::Document::parse(&text).unwrap_or_else(|e| panic!("{file_name}: {e}"));
        let messages_in_file = document
            .root_element()
            .children()
            .filter(|n| n.is_element());
        for (index, node) in messages_in_file.enumerate() {
            messages += 1;
            let name = format!("{file_name} #{index}");
            let message = substitute(&text[node.range()]);
            let item = match xml::decode(&message) {
                Ok(item) => item,
                Err(e) => {
                    let error = e.to_string();
                    match KNOWN_DEVIATIONS.iter().position(|(d, _)| error.contains(d)) {
                        Some(i) => deviations_seen[i] += 1,
                        None => failures.push(format!("{name}: {error}")),
                    }
                    continue;
                }
            };
            let ours = xml::encode(&item).unwrap();
            let theirs = roxmltree::Document::parse(&message).unwrap();
            let ours = roxmltree::Document::parse(&ours).unwrap();
            compare(theirs.root_element(), ours.root_element(), &name);
            round_trips(&item, &name);
        }
    }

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
    assert!(
        messages - skipped > 4000,
        "only {messages} messages, {skipped} skipped"
    );
    println!(
        "{} files, {messages} messages, {skipped} known deviations",
        files.len()
    );
}
