//! Checks that the fuzzer of payloads (`fuzz/fuzz_targets/payloads.rs`)
//! reads every operation: a payload nobody fuzzes is one whose reading of
//! what a server sends nobody has tried to break.

use std::fs;
use std::path::Path;

/// The request and response types `operations/mod.rs` exports that the
/// fuzzer does not name.
pub(crate) fn missing(root: &Path) -> Result<Vec<String>, String> {
    let read = |path: &str| {
        fs::read_to_string(root.join(path)).map_err(|error| format!("{path}: {error}"))
    };
    let operations = read("crates/kmipkit/src/protocol/operations/mod.rs")?;
    let fuzzer = read("fuzz/fuzz_targets/payloads.rs")?;
    Ok(payload_types(&operations)
        .into_iter()
        .filter(|name| !mentions(&fuzzer, name))
        .collect())
}

/// The names ending in `Request` or `Response` in the `pub use` lines.
fn payload_types(operations: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut exporting = false;
    for line in operations.lines() {
        exporting |= line.starts_with("pub use ");
        if exporting {
            let words = line.split(|c: char| !c.is_ascii_alphanumeric());
            names.extend(
                words
                    .filter(|word| word.ends_with("Request") || word.ends_with("Response"))
                    .map(str::to_string),
            );
        }
        exporting &= !line.contains(';');
    }
    // An operation is a request with its response; a name that only looks
    // like one (the *Asynchronous Request* structure) is not.
    let pair = |name: &str| match name.strip_suffix("Request") {
        Some(operation) => format!("{operation}Response"),
        None => format!("{}Request", name.trim_end_matches("Response")),
    };
    let all = names.clone();
    names.retain(|name| all.contains(&pair(name)));
    names
}

/// Whether `name` is in the code of `text` (not in a comment of a line) as
/// a whole word.
fn mentions(text: &str, name: &str) -> bool {
    text.lines()
        .filter_map(|line| line.split("//").next())
        .flat_map(|code| code.split(|c: char| !c.is_ascii_alphanumeric()))
        .any(|word| word == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_types_are_found_in_exports_of_one_or_several_lines() {
        let operations = "mod get;\npub use get::{GetRequest, GetResponse};\npub use data::{\n    \
                          Data, PutRequest, PutResponse, AsynchronousRequest,\n};\nfn take_request() {}\n";
        assert_eq!(
            payload_types(operations),
            ["GetRequest", "GetResponse", "PutRequest", "PutResponse"]
        );
        assert!(mentions("    GetRequest,\n", "GetRequest"));
        assert!(!mentions("    GetRequestMore,\n", "GetRequest"));
        assert!(!mentions("    // GetRequest,\n", "GetRequest"));
    }
}
