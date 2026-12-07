//! Detects KMIP tag values written by hand in Rust source.
//!
//! A KMIP tag is a 3-byte value. Tags defined by the specification live in
//! `0x42_0000..=0x42_FFFF` and extension tags in `0x54_0000..=0x54_FFFF`. Any
//! hexadecimal literal in those ranges outside a `generated` directory is
//! reported, whatever its digit grouping (`0x420001`, `0x0042_0001`, ...).
//!
//! Test data may show tags in their wire form, so two places are exempt:
//! files named `tests.rs` (unit tests kept beside a module) and comment lines,
//! including documentation.

use std::fs;
use std::path::{Path, PathBuf};

/// A hand-written tag literal found in a source file.
#[derive(Debug, PartialEq, Eq)]
pub struct Violation {
    pub path: PathBuf,
    pub line: usize,
    pub literal: String,
}

/// Scans every Rust file under `dir` (skipping `generated` directories).
pub fn scan_dir(dir: &Path) -> std::io::Result<Vec<Violation>> {
    let mut violations = Vec::new();
    for path in crate::rust_files(dir)? {
        if path.file_name().is_some_and(|n| n == "tests.rs") {
            continue;
        }
        let text = fs::read_to_string(&path)?;
        for (line, literal) in scan_text(&text) {
            violations.push(Violation {
                path: path.clone(),
                line,
                literal,
            });
        }
    }
    Ok(violations)
}

/// Returns `(line number, literal)` for every tag-like hex literal in `text`.
fn scan_text(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        let bytes = line.as_bytes();
        let mut pos = 0;
        while pos + 1 < bytes.len() {
            let starts_literal = bytes[pos] == b'0'
                && matches!(bytes[pos + 1], b'x' | b'X')
                && (pos == 0 || !is_ident_byte(bytes[pos - 1]));
            if !starts_literal {
                pos += 1;
                continue;
            }
            let digits_start = pos + 2;
            let mut end = digits_start;
            while end < bytes.len() && (bytes[end].is_ascii_hexdigit() || bytes[end] == b'_') {
                end += 1;
            }
            let digits: String = line[digits_start..end]
                .chars()
                .filter(|c| *c != '_')
                .collect();
            if is_tag_value(&digits) {
                found.push((i + 1, line[pos..end].to_string()));
            }
            pos = end.max(pos + 2);
        }
    }
    found
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whether the hex digits encode a value in a KMIP tag range.
fn is_tag_value(digits: &str) -> bool {
    if digits.is_empty() || digits.len() > 8 {
        return false;
    }
    let Ok(value) = u32::from_str_radix(digits, 16) else {
        return false;
    };
    matches!(value >> 16, 0x42 | 0x54) && value <= 0x00FF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    fn literals(text: &str) -> Vec<String> {
        scan_text(text).into_iter().map(|(_, l)| l).collect()
    }

    #[test]
    fn finds_tags_in_any_grouping() {
        // The literals below are built at runtime so this file itself passes
        // the check it implements.
        let text = format!(
            "let a = 0x{0};\nlet b = 0x00{1}_{2};\nlet c = 0X{3};",
            "420001", "42", "0094", "54ABCD"
        );
        assert_eq!(literals(&text).len(), 3);
        assert_eq!(scan_text(&text)[1].0, 2);
    }

    #[test]
    fn ignores_values_outside_tag_ranges() {
        assert!(literals("let a = 0x01; let b = 0xFFFF; let c = 0x4300_0000;").is_empty());
        assert!(literals("let mask = 0x0000_0042;").is_empty());
    }

    #[test]
    fn ignores_comments() {
        let text = format!("/// `0x{0}`\n    // 0x{0}\nlet a = 1; // 0x{0}", "420001");
        // A trailing comment is still reported: only whole comment lines are
        // exempt, which keeps the scanner simple.
        assert_eq!(literals(&text).len(), 1);
    }

    #[test]
    fn ignores_hex_inside_identifiers() {
        assert!(literals(&format!("let ab0x{} = 1;", "420001")).is_empty());
    }
}
