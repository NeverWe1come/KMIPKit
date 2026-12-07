//! `cargo xtask codegen [--check]`: generates `crates/kmipkit/src/spec/generated/`
//! from the CSV tables in `spec/`.
//!
//! The three versions of each table are merged into one Rust type whose
//! entries record the versions they appear in (see
//! `docs/decisions/0004-generic-enums-with-version-metadata.md`). Generation
//! fails, rather than guessing, when the tables disagree:
//!
//! - the same value has different names in different versions;
//! - two names map to the same Rust identifier;
//! - a value is malformed (or, for a mask, not a single bit).
//!
//! Such problems are fixed with an explicit entry in `spec/corrections.csv`.
//! With `--check`, nothing is written and the command fails if the committed
//! files are out of date.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{VERSIONS, csv, ident};

const GENERATED_DIR: &str = "crates/kmipkit/src/spec/generated";

/// Rows whose name marks a gap or range rather than a defined value. The
/// tables write "(Reserved)", except for tag 0x420137 in every version, which
/// is written "Reserved".
const SKIPPED_NAMES: [&str; 3] = ["(Reserved)", "(Unused)", "Reserved"];
const EXTENSIONS_NAME: &str = "Extensions";
const UNUSED_NAME: &str = "(Unused)";

pub fn run(root: &Path, check: bool) -> Result<(), String> {
    let spec = Spec::load(&root.join("spec"))?;
    let files = [
        (
            "tags.rs",
            generate_tags(&spec.tags, spec.extension_tags, &spec.unused_tags)?,
        ),
        (
            "enumerations.rs",
            generate_enumerations(&spec.enumerations)?,
        ),
        ("masks.rs", generate_masks(&spec.masks)?),
    ];

    let dir = root.join(GENERATED_DIR);
    let mut stale = Vec::new();
    for (name, source) in files {
        let formatted = rustfmt(root, &source)?;
        let path = dir.join(name);
        let current = fs::read_to_string(&path).unwrap_or_default();
        if current == formatted {
            continue;
        }
        if check {
            stale.push(format!("{GENERATED_DIR}/{name}"));
        } else {
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            fs::write(&path, formatted).map_err(|e| format!("{}: {e}", path.display()))?;
            println!("wrote {GENERATED_DIR}/{name}");
        }
    }
    if !stale.is_empty() {
        return Err(format!(
            "generated code is out of date: {}; run `cargo xtask codegen`",
            stale.join(", ")
        ));
    }
    if check {
        println!("codegen: generated code is up to date");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Loading and merging the tables
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Table {
    /// Name of the table in the specification, e.g. "Object Type".
    spec_name: String,
    /// Entries by numeric value.
    entries: BTreeMap<u32, MergedEntry>,
}

struct MergedEntry {
    name: String,
    /// Presence in each of [`VERSIONS`].
    versions: [bool; VERSIONS.len()],
}

struct Spec {
    tags: Table,
    extension_tags: (u32, u32),
    /// Ranges of the `(Unused)` rows of the Tag table.
    unused_tags: Vec<(u32, u32)>,
    enumerations: BTreeMap<String, Table>,
    masks: BTreeMap<String, Table>,
}

struct Correction {
    version: String,
    table: String,
    value: String,
    document_name: String,
    corrected_name: String,
    used: bool,
}

impl Spec {
    fn load(spec_dir: &Path) -> Result<Spec, String> {
        let mut corrections = load_corrections(&spec_dir.join("corrections.csv"))?;
        let mut tags = Table {
            spec_name: "Tag".into(),
            ..Table::default()
        };
        let mut extension_tags = None;
        let mut unused_tags: Option<Vec<(u32, u32)>> = None;
        let mut enumerations = BTreeMap::new();
        let mut masks = BTreeMap::new();

        for (vi, version) in VERSIONS.iter().enumerate() {
            let dir = spec_dir.join(version);
            let read = |file: &str, header: &[&str]| {
                let path = dir.join(file);
                let text =
                    fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                csv::read(&text, header).map_err(|e| format!("{}: {e}", path.display()))
            };

            let mut unused = Vec::new();
            for row in read("tags.csv", &["name", "value"])? {
                let ctx = Row::new(version, "Tag", &row[0], &row[1], &mut corrections)?;
                if ctx.name == UNUSED_NAME {
                    unused.push(parse_range(&ctx.value, 6).ok_or_else(|| {
                        format!("{version} Tag: bad (Unused) range {:?}", ctx.value)
                    })?);
                } else if ctx.name == EXTENSIONS_NAME {
                    let range = parse_range(&ctx.value, 6).ok_or_else(|| {
                        format!("{version} Tag: bad Extensions range {:?}", ctx.value)
                    })?;
                    if extension_tags.is_some_and(|r| r != range) {
                        return Err(format!(
                            "{version} Tag: Extensions range differs between versions"
                        ));
                    }
                    extension_tags = Some(range);
                } else if !ctx.skipped() {
                    tags.insert(vi, &ctx, parse_hex(&ctx, 6)?)?;
                }
            }
            if unused_tags.as_ref().is_some_and(|u| *u != unused) {
                return Err(format!(
                    "{version} Tag: (Unused) ranges differ between versions"
                ));
            }
            unused_tags = Some(unused);
            for row in read("enumerations.csv", &["enumeration", "name", "value"])? {
                let ctx = Row::new(version, &row[0], &row[1], &row[2], &mut corrections)?;
                if ctx.skipped() || ctx.name == EXTENSIONS_NAME {
                    continue;
                }
                let value = parse_hex(&ctx, 8)?;
                table_for(&mut enumerations, &row[0]).insert(vi, &ctx, value)?;
            }
            for row in read("masks.csv", &["mask", "name", "value"])? {
                let ctx = Row::new(version, &row[0], &row[1], &row[2], &mut corrections)?;
                if ctx.skipped() || ctx.name == EXTENSIONS_NAME {
                    continue;
                }
                let value = parse_hex(&ctx, 8)?;
                if !value.is_power_of_two() {
                    return Err(format!("{ctx}: mask value is not a single bit"));
                }
                table_for(&mut masks, &row[0]).insert(vi, &ctx, value)?;
            }
        }

        if let Some(c) = corrections.iter().find(|c| !c.used) {
            return Err(format!(
                "unused correction in spec/corrections.csv: {} {} {} {:?}",
                c.version, c.table, c.value, c.document_name
            ));
        }
        Ok(Spec {
            tags,
            extension_tags: extension_tags.ok_or("no Extensions row in the Tag tables")?,
            unused_tags: unused_tags.unwrap_or_default(),
            enumerations,
            masks,
        })
    }
}

fn table_for<'a>(tables: &'a mut BTreeMap<String, Table>, name: &str) -> &'a mut Table {
    tables.entry(name.to_string()).or_insert_with(|| Table {
        spec_name: name.to_string(),
        ..Table::default()
    })
}

impl Table {
    fn insert(&mut self, version_index: usize, row: &Row<'_>, value: u32) -> Result<(), String> {
        let entry = self.entries.entry(value).or_insert_with(|| MergedEntry {
            name: row.name.clone(),
            versions: [false; VERSIONS.len()],
        });
        if entry.name != row.name {
            return Err(format!(
                "{row}: value is named {:?} in another version; \
                 add an entry to spec/corrections.csv if one of them is a mistake",
                entry.name
            ));
        }
        if entry.versions[version_index] {
            return Err(format!("{row}: duplicate value"));
        }
        entry.versions[version_index] = true;
        Ok(())
    }
}

/// One CSV row after corrections, with enough context for error messages.
struct Row<'a> {
    version: &'a str,
    table: &'a str,
    name: String,
    value: String,
}

impl<'a> Row<'a> {
    fn new(
        version: &'a str,
        table: &'a str,
        name: &str,
        value: &str,
        corrections: &mut [Correction],
    ) -> Result<Row<'a>, String> {
        let mut name = name.to_string();
        if let Some(c) = corrections
            .iter_mut()
            .find(|c| c.version == version && c.table == table && c.value == value)
        {
            if c.document_name != name {
                return Err(format!(
                    "{version} {table} {value}: spec/corrections.csv expects {:?} but the table says {name:?}",
                    c.document_name
                ));
            }
            name.clone_from(&c.corrected_name);
            c.used = true;
        }
        Ok(Row {
            version,
            table,
            name,
            value: value.to_string(),
        })
    }

    fn skipped(&self) -> bool {
        SKIPPED_NAMES.contains(&self.name.as_str())
    }
}

impl std::fmt::Display for Row<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} {:?} = {}",
            self.version, self.table, self.name, self.value
        )
    }
}

fn parse_hex(row: &Row<'_>, digits: usize) -> Result<u32, String> {
    if row.value.len() != digits || !row.value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{row}: expected {digits} hexadecimal digits"));
    }
    u32::from_str_radix(&row.value, 16).map_err(|e| format!("{row}: {e}"))
}

fn parse_range(value: &str, digits: usize) -> Option<(u32, u32)> {
    let (a, b) = value.split_once('-')?;
    let parse = |s: &str| {
        (s.len() == digits)
            .then(|| u32::from_str_radix(s, 16).ok())
            .flatten()
    };
    Some((parse(a)?, parse(b)?))
}

fn load_corrections(path: &Path) -> Result<Vec<Correction>, String> {
    let header = [
        "version",
        "table",
        "value",
        "document_name",
        "corrected_name",
        "reason",
    ];
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let rows = csv::read(&text, &header).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(rows
        .into_iter()
        .map(|r| Correction {
            version: r[0].clone(),
            table: r[1].clone(),
            value: r[2].clone(),
            document_name: r[3].clone(),
            corrected_name: r[4].clone(),
            used: false,
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Rust generation
// ---------------------------------------------------------------------------

const HEADER: &str = "// @generated by `cargo xtask codegen` from the tables in `spec/`.\n\
                      // Do not edit by hand: see docs/codegen.md.\n\n";

fn generate_tags(
    tags: &Table,
    extensions: (u32, u32),
    unused: &[(u32, u32)],
) -> Result<String, String> {
    let mut out = String::from(HEADER);
    out.push_str(
        "//! KMIP tags.\n\n\
         use std::ops::RangeInclusive;\n\n\
         use crate::spec::{Entry, Enumeration};\n\
         use crate::version::{Version, VersionSet};\n\n",
    );
    write_enum(
        &mut out,
        tags,
        "A KMIP tag: the number that identifies a field in a message.\n///\n\
         /// Generated from the *Tag Enumeration* table of each specification.",
    )?;
    let _ = writeln!(
        out,
        "\n/// Tag values reserved for vendor extensions (the *Extensions* row of the\n\
         /// *Tag Enumeration* table).\n\
         pub const EXTENSION_TAGS: RangeInclusive<u32> = {}..={};",
        hex(extensions.0),
        hex(extensions.1)
    );
    let _ = writeln!(
        out,
        "\n/// Tag values that are not used by KMIP (the *(Unused)* rows of the *Tag\n\
         /// Enumeration* table). A tag in one of these ranges is invalid.\n\
         pub const UNUSED_TAGS: [RangeInclusive<u32>; {}] = [",
        unused.len()
    );
    for (first, last) in unused {
        let _ = writeln!(out, "    {}..={},", hex(*first), hex(*last));
    }
    let _ = writeln!(out, "];");
    write_tests(&mut out, "check_enumeration", ["Tag".to_string()]);
    Ok(out)
}

fn generate_enumerations(tables: &BTreeMap<String, Table>) -> Result<String, String> {
    let mut out = String::from(HEADER);
    out.push_str(
        "//! KMIP enumerations.\n\n\
         use crate::spec::{Entry, Enumeration};\n\
         use crate::version::{Version, VersionSet};\n",
    );
    let mut types = Vec::new();
    for table in tables.values() {
        out.push('\n');
        let doc = format!(
            "The KMIP *{}* enumeration.\n///\n/// Defined in {}.",
            table.spec_name,
            versions_text(&table_versions(table))
        );
        types.push(write_enum(&mut out, table, &doc)?);
    }
    unique(&types, "enumeration type names")?;
    write_tests(&mut out, "check_enumeration", types);
    Ok(out)
}

/// Writes one enum and its `Enumeration` impl; returns the type name.
fn write_enum(out: &mut String, table: &Table, doc: &str) -> Result<String, String> {
    let type_name = ident::camel(&table.spec_name, &table.spec_name)?;
    let mut variants = Vec::new();
    for entry in table.entries.values() {
        variants.push(ident::camel(&table.spec_name, &entry.name)?);
    }
    unique(&variants, &format!("{} variants", table.spec_name))?;

    let _ = writeln!(out, "/// {doc}");
    let _ = writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]");
    let _ = writeln!(out, "pub enum {type_name} {{");
    for (entry, variant) in table.entries.values().zip(&variants) {
        let _ = writeln!(
            out,
            "    /// `{}` ({}).",
            entry.name,
            versions_text(&entry.versions)
        );
        let _ = writeln!(out, "    {variant},");
    }
    let _ = writeln!(out, "}}\n");
    let _ = writeln!(out, "impl Enumeration for {type_name} {{");
    let _ = writeln!(
        out,
        "    const SPEC_NAME: &'static str = {:?};",
        table.spec_name
    );
    let _ = writeln!(
        out,
        "    #[rustfmt::skip] // one line per specification row"
    );
    let _ = writeln!(out, "    const ENTRIES: &'static [Entry<Self>] = &[");
    for ((value, entry), variant) in table.entries.iter().zip(&variants) {
        let _ = writeln!(
            out,
            "        Entry {{ item: Self::{variant}, value: {}, name: {:?}, versions: {} }},",
            hex(*value),
            entry.name,
            version_set(&entry.versions)
        );
    }
    let _ = writeln!(out, "    ];\n");
    let _ = writeln!(out, "    fn entry(self) -> &'static Entry<Self> {{");
    let _ = writeln!(out, "        &Self::ENTRIES[self as usize]");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    Ok(type_name)
}

fn generate_masks(tables: &BTreeMap<String, Table>) -> Result<String, String> {
    let mut out = String::from(HEADER);
    out.push_str(
        "//! KMIP bit masks.\n\n\
         use crate::spec::{Entry, Mask};\n\
         use crate::version::{Version, VersionSet};\n",
    );
    let mut types = Vec::new();
    for table in tables.values() {
        let type_name = ident::camel(&table.spec_name, &table.spec_name)?;
        let mut consts = Vec::new();
        for entry in table.entries.values() {
            consts.push(ident::screaming(&table.spec_name, &entry.name)?);
        }
        unique(&consts, &format!("{} bits", table.spec_name))?;

        let _ = writeln!(
            out,
            "\n/// The KMIP *{}*.\n///\n/// Defined in {}.",
            table.spec_name,
            versions_text(&table_versions(table))
        );
        let _ = writeln!(
            out,
            "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]"
        );
        let _ = writeln!(out, "pub struct {type_name}(u32);\n");
        let _ = writeln!(out, "impl {type_name} {{");
        for ((value, entry), name) in table.entries.iter().zip(&consts) {
            let _ = writeln!(
                out,
                "    /// `{}` ({}).",
                entry.name,
                versions_text(&entry.versions)
            );
            let _ = writeln!(out, "    pub const {name}: Self = Self({});", hex(*value));
        }
        let _ = writeln!(out, "}}\n");
        let _ = writeln!(out, "impl Mask for {type_name} {{");
        let _ = writeln!(
            out,
            "    const SPEC_NAME: &'static str = {:?};",
            table.spec_name
        );
        let _ = writeln!(
            out,
            "    #[rustfmt::skip] // one line per specification row"
        );
        let _ = writeln!(out, "    const FLAGS: &'static [Entry<Self>] = &[");
        for ((value, entry), name) in table.entries.iter().zip(&consts) {
            let _ = writeln!(
                out,
                "        Entry {{ item: Self::{name}, value: {}, name: {:?}, versions: {} }},",
                hex(*value),
                entry.name,
                version_set(&entry.versions)
            );
        }
        let _ = writeln!(out, "    ];\n");
        let _ = writeln!(out, "    fn from_bits(bits: u32) -> Self {{ Self(bits) }}");
        let _ = writeln!(out, "    fn bits(self) -> u32 {{ self.0 }}");
        let _ = writeln!(out, "}}\n");
        let _ = writeln!(out, "crate::spec::mask_operators!({type_name});");
        types.push(type_name);
    }
    unique(&types, "mask type names")?;
    write_tests(&mut out, "check_mask", types);
    Ok(out)
}

fn write_tests(out: &mut String, checker: &str, types: impl IntoIterator<Item = String>) {
    let _ = writeln!(out, "\n#[cfg(test)]\nmod tests {{");
    let _ = writeln!(out, "    #[test]\n    fn tables_are_consistent() {{");
    for t in types {
        let _ = writeln!(
            out,
            "        crate::spec::tests::{checker}::<super::{t}>();"
        );
    }
    let _ = writeln!(out, "    }}\n}}");
}

fn unique(names: &[String], what: &str) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for n in names {
        if !seen.insert(n) {
            return Err(format!("duplicate identifier {n} among {what}"));
        }
    }
    Ok(())
}

fn table_versions(table: &Table) -> [bool; VERSIONS.len()] {
    let mut all = [false; VERSIONS.len()];
    for entry in table.entries.values() {
        for (a, b) in all.iter_mut().zip(entry.versions) {
            *a |= b;
        }
    }
    all
}

/// `0x0042_0001`
fn hex(value: u32) -> String {
    format!("0x{:04X}_{:04X}", value >> 16, value & 0xFFFF)
}

/// `KMIP 2.0, 2.1, 3.0`
fn versions_text(versions: &[bool]) -> String {
    let list: Vec<_> = VERSIONS
        .iter()
        .zip(versions)
        .filter(|(_, present)| **present)
        .map(|(v, _)| *v)
        .collect();
    format!("KMIP {}", list.join(", "))
}

/// Shortest `VersionSet` expression for a presence array.
fn version_set(versions: &[bool]) -> String {
    const VARIANTS: [&str; 3] = ["Version::V2_0", "Version::V2_1", "Version::V3_0"];
    let present: Vec<usize> = (0..versions.len()).filter(|i| versions[*i]).collect();
    let (first, last) = (present[0], *present.last().expect("at least one version"));
    let contiguous = last - first + 1 == present.len();
    if contiguous && first == 0 && last == versions.len() - 1 {
        "VersionSet::ALL".into()
    } else if present.len() == 1 {
        format!("VersionSet::only({})", VARIANTS[first])
    } else if contiguous && last == versions.len() - 1 {
        format!("VersionSet::since({})", VARIANTS[first])
    } else if contiguous {
        format!("VersionSet::range({}, {})", VARIANTS[first], VARIANTS[last])
    } else {
        present
            .iter()
            .fold("VersionSet::EMPTY".to_string(), |acc, i| {
                format!("{acc}.with({})", VARIANTS[*i])
            })
    }
}

fn rustfmt(root: &Path, source: &str) -> Result<String, String> {
    let mut child = Command::new("rustfmt")
        .args(["--edition", "2024"])
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run rustfmt: {e}"))?;
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(source.as_bytes())
        .map_err(|e| e.to_string())?;
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err("rustfmt failed on generated code".into());
    }
    String::from_utf8(output.stdout).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_set_expressions() {
        assert_eq!(version_set(&[true, true, true]), "VersionSet::ALL");
        assert_eq!(
            version_set(&[false, false, true]),
            "VersionSet::only(Version::V3_0)"
        );
        assert_eq!(
            version_set(&[false, true, true]),
            "VersionSet::since(Version::V2_1)"
        );
        assert_eq!(
            version_set(&[true, true, false]),
            "VersionSet::range(Version::V2_0, Version::V2_1)"
        );
        assert_eq!(
            version_set(&[true, false, true]),
            "VersionSet::EMPTY.with(Version::V2_0).with(Version::V3_0)"
        );
    }

    #[test]
    fn hex_is_grouped() {
        assert_eq!(hex(0x42_0001), "0x0042_0001");
        assert_eq!(hex(0x8000_0000), "0x8000_0000");
    }
}
