//! Shared by the integration tests that read the OASIS vectors
//! (`tests/vectors/oasis`).
#![allow(dead_code)] // each test binary uses a different part

use std::path::{Path, PathBuf};

/// The instant `$NOW` stands for: 2001-01-01T00:00:00Z.
pub const NOW: i64 = 978_307_200;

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
pub fn substitute(message: &str) -> String {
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

/// Calls `visit(name, xml)` for every request and response message of every
/// vector file, with placeholders replaced. Returns the number of files.
pub fn for_each_message(mut visit: impl FnMut(&str, &str)) -> usize {
    let mut files = Vec::new();
    vector_files(&vectors_dir(), &mut files);
    files.sort();
    assert!(
        files.len() >= 609,
        "found only {} vector files",
        files.len()
    );
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        let file_name = file.file_name().unwrap().to_str().unwrap();
        let document =
            roxmltree::Document::parse(&text).unwrap_or_else(|e| panic!("{file_name}: {e}"));
        let messages = document
            .root_element()
            .children()
            .filter(|n| n.is_element());
        for (index, node) in messages.enumerate() {
            visit(
                &format!("{file_name} #{index}"),
                &substitute(&text[node.range()]),
            );
        }
    }
    files.len()
}

/// The KMIP version a message declares in its header.
pub fn message_version(message: &kmipkit::ttlv::Ttlv) -> kmipkit::Version {
    use kmipkit::spec::Tag;
    use kmipkit::ttlv::Value;
    let header = message
        .child(Tag::RequestHeader)
        .or_else(|| message.child(Tag::ResponseHeader))
        .expect("header");
    let version = header
        .child(Tag::ProtocolVersion)
        .expect("protocol version");
    let part = |tag| match version.child(tag).map(|item| &item.value) {
        Some(Value::Integer(part)) => *part,
        _ => panic!("protocol version without {tag:?}"),
    };
    kmipkit::Version::from_parts(
        part(Tag::ProtocolVersionMajor),
        part(Tag::ProtocolVersionMinor),
    )
    .expect("a supported version")
}
