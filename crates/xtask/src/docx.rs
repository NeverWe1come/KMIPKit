//! Minimal reader for the body of a `.docx` (Office Open XML) document.
//!
//! Only what spec extraction needs: the sequence of headings and tables, with
//! the plain text of each table cell.

use std::fs::File;
use std::io::Read;
use std::path::Path;

const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

/// A top-level block of the document body.
#[derive(Debug)]
pub enum Block {
    /// A paragraph with a `HeadingN` style.
    Heading { level: u8, text: String },
    /// A table, as rows of cell texts.
    Table(Vec<Vec<String>>),
}

/// Reads the headings and tables of a `.docx` file, in document order.
pub fn read_blocks(path: &Path) -> Result<Vec<Block>, String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut xml = String::new();
    archive
        .by_name("word/document.xml")
        .map_err(|e| format!("{}: {e}", path.display()))?
        .read_to_string(&mut xml)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let doc = roxmltree::Document::parse(&xml).map_err(|e| format!("{}: {e}", path.display()))?;

    let body = doc
        .root_element()
        .children()
        .find(|n| is(n, "body"))
        .ok_or_else(|| format!("{}: no document body", path.display()))?;

    let mut blocks = Vec::new();
    for node in body.children() {
        if is(&node, "p") {
            if let Some(level) = heading_level(&node) {
                blocks.push(Block::Heading {
                    level,
                    text: text_of(&node),
                });
            }
        } else if is(&node, "tbl") {
            let rows = node
                .children()
                .filter(|n| is(n, "tr"))
                .map(|row| {
                    row.children()
                        .filter(|n| is(n, "tc"))
                        .map(|cell| text_of(&cell))
                        .collect()
                })
                .collect();
            blocks.push(Block::Table(rows));
        }
    }
    Ok(blocks)
}

fn is(node: &roxmltree::Node<'_, '_>, name: &str) -> bool {
    node.is_element() && node.tag_name().namespace() == Some(W) && node.tag_name().name() == name
}

fn attr<'a>(node: &roxmltree::Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attribute((W, name))
}

/// The level of a paragraph styled `Heading1`, `Heading2`, ...
fn heading_level(paragraph: &roxmltree::Node<'_, '_>) -> Option<u8> {
    let style = paragraph
        .children()
        .find(|n| is(n, "pPr"))?
        .children()
        .find(|n| is(n, "pStyle"))?;
    attr(&style, "val")?.strip_prefix("Heading")?.parse().ok()
}

/// Plain text of a paragraph or cell.
///
/// Deleted revisions are skipped, non-breaking hyphens become `-`, and
/// superscript runs are prefixed with `^` so that "GF(2<sup>8</sup>)" reads
/// `GF(2^8)` instead of the misleading `GF(28)`. Whitespace is collapsed.
fn text_of(node: &roxmltree::Node<'_, '_>) -> String {
    let mut out = String::new();
    for run in node.descendants().filter(|n| is(n, "r")) {
        let superscript = run
            .children()
            .find(|n| is(n, "rPr"))
            .and_then(|p| p.children().find(|n| is(n, "vertAlign")))
            .and_then(|v| attr(&v, "val"))
            == Some("superscript");
        let mut text = String::new();
        for child in run.children() {
            if is(&child, "t") {
                text.push_str(child.text().unwrap_or(""));
            } else if is(&child, "noBreakHyphen") {
                text.push('-');
            } else if is(&child, "tab") {
                text.push(' ');
            }
        }
        if superscript && !text.trim().is_empty() {
            out.push('^');
        }
        out.push_str(&text);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}
