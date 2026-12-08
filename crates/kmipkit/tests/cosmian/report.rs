//! Writes the results file: the claims next to what was measured, table by
//! table, and the detail of every check that did not pass.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::Version;

use super::claims::{Claim, Row, TABLES};
use super::harness::{Area, Config, Outcome, Record, Transport};

/// What the server said about itself, for the header.
#[derive(Debug, Default)]
pub struct Server {
    pub name: String,
    pub version: String,
    pub vendor: String,
    pub versions: String,
}

const VERSIONS: [Version; 2] = [Version::V2_0, Version::V2_1];

/// The mark of a table cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Yes,
    /// Every check passed, some of them only the flexible way.
    Flexible,
    No,
    Partial,
    NotApplicable,
    /// No check ran.
    Nothing,
}

impl Mark {
    fn symbol(self) -> &'static str {
        match self {
            Mark::Yes => "✅",
            Mark::Flexible => "🔧",
            Mark::No => "❌",
            Mark::Partial => "⚠️",
            Mark::NotApplicable => "N/A",
            Mark::Nothing => "·",
        }
    }

    fn of(outcomes: &[&Outcome]) -> Mark {
        if outcomes.is_empty() {
            return Mark::Nothing;
        }
        let applicable: Vec<_> = outcomes
            .iter()
            .filter(|o| !matches!(o, Outcome::NotInVersion(_)))
            .collect();
        if applicable.is_empty() {
            return Mark::NotApplicable;
        }
        let passed = applicable.iter().filter(|o| o.is_pass()).count();
        let standard = applicable.iter().filter(|o| o.is_standard_pass()).count();
        if standard == applicable.len() {
            Mark::Yes
        } else if passed == applicable.len() {
            Mark::Flexible
        } else if passed == 0 {
            Mark::No
        } else {
            Mark::Partial
        }
    }
}

fn claim_symbol(claim: Claim) -> &'static str {
    match claim {
        Claim::Yes => "✅",
        Claim::No => "❌",
        Claim::NotApplicable => "N/A",
        Claim::Unlisted => "—",
    }
}

/// Whether what was measured is what the documentation says. `None` when
/// the documentation says nothing.
fn agrees(claim: Claim, mark: Mark) -> Option<bool> {
    match (claim, mark) {
        (_, Mark::Nothing) => None,
        (Claim::Yes, mark) => Some(mark == Mark::Yes),
        (Claim::No, mark) => Some(mark == Mark::No),
        (Claim::NotApplicable, mark) => Some(mark == Mark::NotApplicable),
        // Something that works and is not documented is worth a marker.
        (Claim::Unlisted, mark) => Some(matches!(mark, Mark::No | Mark::NotApplicable)),
    }
}

/// Replaces what changes from run to run (identifiers, the names of this
/// run's objects) so that equal outcomes compare equal and the file is
/// stable.
fn stable(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    let is_uuid = |at: usize| {
        at + 36 <= bytes.len()
            && bytes[at..at + 36].iter().enumerate().all(|(n, b)| match n {
                8 | 13 | 18 | 23 => *b == b'-',
                _ => b.is_ascii_hexdigit(),
            })
    };
    let name = "kmipkit-interop-";
    while i < bytes.len() {
        if is_uuid(i) {
            out.push_str("<id>");
            i += 36;
            // Cosmian names the public key of a pair after the private one.
            if text[i..].starts_with("_pk") {
                i += 3;
            }
        } else if text[i..].starts_with(name)
            && text[i + name.len()..].starts_with(|c: char| c.is_ascii_digit())
        {
            out.push_str("<name>");
            i += name.len();
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
                i += 1;
            }
        } else {
            let ch = text[i..].chars().next().expect("a character");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn cell(text: &str) -> String {
    stable(text).replace('|', "\\|").replace('\n', " ")
}

/// Days since the epoch to a civil date (proleptic Gregorian).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn now() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let (year, month, day) = civil(seconds.div_euclid(86_400));
    let time = seconds.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        time / 3600,
        time % 3600 / 60
    )
}

/// The records of one row, by variant in the order they ran.
struct RowRecords<'a> {
    variants: Vec<(&'a str, Vec<&'a Record>)>,
}

impl<'a> RowRecords<'a> {
    fn collect(records: &'a [Record], area: Area, row: &str) -> RowRecords<'a> {
        let mut variants: Vec<(&str, Vec<&Record>)> = Vec::new();
        for record in records.iter().filter(|r| r.area == area && r.row == row) {
            match variants.iter_mut().find(|(v, _)| *v == record.variant) {
                Some((_, list)) => list.push(record),
                None => variants.push((&record.variant, vec![record])),
            }
        }
        RowRecords { variants }
    }

    fn outcomes(&self, version: Version, transport: Option<Transport>) -> Vec<&'a Outcome> {
        self.variants
            .iter()
            .flat_map(|(_, list)| list.iter())
            .filter(|r| r.config.version == version)
            .filter(|r| transport.is_none_or(|t| r.config.transport == t))
            .map(|r| &r.outcome)
            .collect()
    }

    /// The mark for a version, and the marks by transport when they differ.
    fn measured(&self, version: Version, transports: &[Transport]) -> (Mark, Option<String>) {
        let overall = Mark::of(&self.outcomes(version, None));
        let each: Vec<(Transport, Mark)> = transports
            .iter()
            .map(|t| (*t, Mark::of(&self.outcomes(version, Some(*t)))))
            .collect();
        if each.windows(2).all(|pair| pair[0].1 == pair[1].1) {
            return (overall, None);
        }
        let breakdown = each
            .iter()
            .map(|(t, mark)| format!("{} {}", t.label(), mark.symbol()))
            .collect::<Vec<_>>()
            .join(", ");
        (overall, Some(breakdown))
    }

    fn passed(&self, version: Version) -> String {
        let outcomes: Vec<_> = self
            .outcomes(version, None)
            .into_iter()
            .filter(|o| !matches!(o, Outcome::NotInVersion(_)))
            .collect();
        if outcomes.is_empty() {
            return "–".into();
        }
        let passed = outcomes.iter().filter(|o| o.is_pass()).count();
        let flexible = passed - outcomes.iter().filter(|o| o.is_standard_pass()).count();
        if flexible == 0 {
            format!("{passed}/{}", outcomes.len())
        } else {
            format!("{passed}/{} ({flexible} 🔧)", outcomes.len())
        }
    }
}

/// Groups the configurations that had the same outcome: "2.0 and 2.1, all
/// transports".
fn configurations(configs: &[Config], all: &[Config]) -> String {
    if configs.len() == all.len() {
        return "every configuration".into();
    }
    let mut parts = Vec::new();
    for version in VERSIONS {
        let of_version: Vec<_> = configs.iter().filter(|c| c.version == version).collect();
        let total = all.iter().filter(|c| c.version == version).count();
        if of_version.is_empty() {
            continue;
        }
        if of_version.len() == total {
            parts.push(format!("KMIP {version}, every transport"));
        } else {
            let transports: Vec<_> = of_version.iter().map(|c| c.transport.label()).collect();
            parts.push(format!("KMIP {version} over {}", transports.join(" and ")));
        }
    }
    parts.join("; ")
}

/// The outcomes of one variant, grouped by equal outcome.
fn grouped(list: &[&Record], all: &[Config]) -> Vec<(String, String)> {
    let mut groups: Vec<(String, Vec<Config>)> = Vec::new();
    for record in list {
        let text = stable(&record.outcome.to_string());
        match groups.iter_mut().find(|(t, _)| *t == text) {
            Some((_, configs)) => configs.push(record.config),
            None => groups.push((text, vec![record.config])),
        }
    }
    groups
        .into_iter()
        .map(|(text, configs)| (configurations(&configs, all), text))
        .collect()
}

/// Builds the whole results document.
pub fn render(
    records: &[Record],
    configs: &[Config],
    server: &Server,
    left_behind: &[String],
) -> String {
    let mut out = String::new();
    let w = &mut out;
    let transports: Vec<Transport> = Transport::ALL
        .into_iter()
        .filter(|t| configs.iter().any(|c| c.transport == *t))
        .collect();

    writeln!(w, "# Cosmian KMS 5.30.0: interoperability results\n").unwrap();
    writeln!(
        w,
        "> **Generated file.** Written by the test suite `crates/kmipkit/tests/cosmian.rs` on {}. \
         Do not edit it: run the suite again.\n",
        now()
    )
    .unwrap();
    writeln!(w, "| | |\n|---|---|").unwrap();
    writeln!(
        w,
        "| Server (from *Query*) | {} {}, vendor identification `{}` |",
        cell(&server.name),
        cell(&server.version),
        cell(&server.vendor)
    )
    .unwrap();
    writeln!(
        w,
        "| KMIP versions the server offers (*Discover Versions*) | {} |",
        cell(&server.versions)
    )
    .unwrap();
    let labels: Vec<String> = configs.iter().map(|c| c.label()).collect();
    writeln!(w, "| Configurations run | {} |", labels.join("; ")).unwrap();
    writeln!(
        w,
        "| Claims compared against | `README.md` and `documentation/docs` of <https://github.com/Cosmian/kms> at tag `5.30.0`, read on 2026-12-07 (see `tests/cosmian/claims.rs`) |"
    )
    .unwrap();
    writeln!(
        w,
        "\nTo regenerate (the server of `docs/interop.md`, with its TLS port 5696 and HTTPS port 9998):\n\n\
         ```bash\n\
         C=/path/to/cosmian-kms/certs\n\
         KMIPKIT_INTEROP_HOST=localhost KMIPKIT_INTEROP_CA=$C/ca.crt \\\n\
         KMIPKIT_INTEROP_CERT=$C/client.crt KMIPKIT_INTEROP_KEY=$C/client.key \\\n\
         cargo test -p kmipkit --test cosmian -- --ignored --nocapture\n\
         ```\n\n\
         The analysis of these results is in `cosmian-kms-5.30.0-discrepancies.md`, and what to do \
         about them in `cosmian-kms-5.30.0-interop-changes.md`.\n"
    )
    .unwrap();

    // --- Summary -------------------------------------------------------------
    writeln!(w, "## Summary\n").unwrap();
    writeln!(
        w,
        "A *check* is one thing tried in one configuration (KMIP version, transport and encoding). \
         Its outcome is one of: **pass** (the server did it and the result was verified, with \
         KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not \
         pass that way, and passed with KMIPKit's options to adapt to a server turned on); \
         **server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit \
         could not write the request or read the response); **wrong result** (everything was \
         exchanged, and the result is not what it must be); **not in this version** (KMIPKit says \
         the request does not exist in that KMIP version, so nothing was sent); **transport error**.\n"
    )
    .unwrap();
    writeln!(
        w,
        "The transports: **TTLV/TLS** (port 5696), **TTLV/HTTPS** and **JSON/HTTPS** (port 9998).\n\n\
         Every check is tried **the standard way** first. If it does not pass, it is tried again, \
         from the start, **the flexible way**: `EnumerationNames::Hexadecimal` (enumeration values \
         written as numbers in JSON, the other form the KMIP Profiles define), \
         `UnreadableAttributes::Keep` (a response is read without the attributes that are not as \
         KMIP defines them, which are kept apart), and Cosmian's own tags and values declared and \
         written by name. Passing either way counts as compatible, and the outcome says which; a \
         check fails only if both ways fail, and then the outcome shown is that of the standard \
         way (with a note if the flexible way failed differently).\n"
    )
    .unwrap();
    writeln!(
        w,
        "| Configuration | Checks | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Not in this version | Transport error |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|"
    )
    .unwrap();
    let count = |config: Option<Config>, kind: &str| {
        records
            .iter()
            .filter(|r| config.is_none_or(|c| r.config == c))
            .filter(|r| kind.is_empty() || r.outcome.kind() == kind)
            .count()
    };
    let kinds = [
        "",
        "pass",
        "pass, flexible only",
        "server refuses",
        "library error",
        "wrong result",
        "not in this version",
        "transport error",
    ];
    for config in configs {
        let cells: Vec<String> = kinds
            .iter()
            .map(|kind| count(Some(*config), kind).to_string())
            .collect();
        writeln!(w, "| {} | {} |", config.label(), cells.join(" | ")).unwrap();
    }
    let cells: Vec<String> = kinds
        .iter()
        .map(|kind| count(None, kind).to_string())
        .collect();
    writeln!(w, "| **Total** | {} |", cells.join(" | ")).unwrap();
    writeln!(
        w,
        "\nA check that is the evidence for two tables (for example, *Query Server Information* \
         for the operation *Query* and for the base object *Server Information*) is counted in both.\n"
    )
    .unwrap();
    if !left_behind.is_empty() {
        writeln!(
            w,
            "**Objects the suite could not destroy:** {}\n",
            left_behind.join(", ")
        )
        .unwrap();
    }

    writeln!(
        w,
        "### How to read the tables\n\n\
         - **Claimed**: what Cosmian's documentation says. ✅ supported, ❌ not implemented, N/A not \
         defined in that KMIP version, — not mentioned.\n\
         - **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, \
         some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did \
         not; N/A KMIPKit does not send it in that version because the standard does not define it \
         there; · nothing was tried. When the transports disagree the cell lists them.\n\
         - **Passed**: checks passed / checks run for that version, over the three transports; in \
         brackets, how many of them only the flexible way.\n\
         - **≠**: what was measured is not what is claimed (or works without being documented). \
         Every ≠, 🔧 and ⚠️ is explained in the detail list at the end.\n"
    )
    .unwrap();

    // --- Tables --------------------------------------------------------------
    let mut number = 0;
    let mut mismatches: Vec<(Area, &str)> = Vec::new();
    for (area, title, heading, source, rows) in TABLES {
        number += 1;
        writeln!(w, "## {number}. {title}\n").unwrap();
        writeln!(w, "Claims from: {source}.\n").unwrap();
        writeln!(
            w,
            "| {heading} | Claimed 2.0 | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.0 | Passed 2.1 | |\n|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|"
        )
        .unwrap();
        let mut remarks = Vec::new();
        for row in *rows {
            let found = RowRecords::collect(records, *area, row.name);
            let mut cells = Vec::new();
            let mut differs = false;
            for (index, version) in VERSIONS.into_iter().enumerate() {
                let (mark, breakdown) = found.measured(version, &transports);
                if agrees(row.claims[index], mark) == Some(false) || breakdown.is_some() {
                    differs = true;
                }
                cells.push(match breakdown {
                    Some(breakdown) => format!("{} ({breakdown})", mark.symbol()),
                    None => mark.symbol().to_string(),
                });
            }
            if differs {
                mismatches.push((*area, row.name));
            }
            writeln!(
                w,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                row.name,
                claim_symbol(row.claims[0]),
                claim_symbol(row.claims[1]),
                cells[0],
                cells[1],
                found.passed(Version::V2_0),
                found.passed(Version::V2_1),
                if differs { "≠" } else { "" }
            )
            .unwrap();
            if !row.remark.is_empty() {
                remarks.push(row);
            }
        }
        if !remarks.is_empty() {
            writeln!(w).unwrap();
            for row in remarks {
                writeln!(w, "- **{}**: {}", row.name, row.remark).unwrap();
            }
        }
        writeln!(w).unwrap();
    }

    // --- Detail --------------------------------------------------------------
    number += 1;
    writeln!(w, "## {number}. Rows where measured and claimed differ\n").unwrap();
    if mismatches.is_empty() {
        writeln!(w, "None.\n").unwrap();
    }
    for (area, title, _, _, rows) in TABLES {
        let of_area: Vec<&Row> = rows
            .iter()
            .filter(|row| mismatches.contains(&(*area, row.name)))
            .collect();
        if of_area.is_empty() {
            continue;
        }
        writeln!(w, "### {title}\n").unwrap();
        for row in of_area {
            // A row that works against the documentation has no failure to
            // show: its passing checks are the evidence.
            let fails = records
                .iter()
                .any(|r| r.area == *area && r.row == row.name && !r.outcome.is_standard_pass());
            detail(w, records, configs, *area, row, !fails);
        }
    }

    number += 1;
    writeln!(
        w,
        "## {number}. Other checks that did not pass the standard way\n\n\
         Rows where the outcome is what the documentation says (not implemented, or not \
         mentioned and refused), for the record of what was sent and what came back.\n"
    )
    .unwrap();
    for (area, title, _, _, rows) in TABLES {
        let of_area: Vec<&Row> = rows
            .iter()
            .filter(|row| !mismatches.contains(&(*area, row.name)))
            .filter(|row| {
                records
                    .iter()
                    .any(|r| r.area == *area && r.row == row.name && !r.outcome.is_standard_pass())
            })
            .collect();
        if of_area.is_empty() {
            continue;
        }
        writeln!(w, "### {title}\n").unwrap();
        for row in of_area {
            detail(w, records, configs, *area, row, false);
        }
    }

    number += 1;
    writeln!(
        w,
        "## {number}. Every check\n\n\
         One line per check: what was sent and, when the check noted something, what the server \
         answered. \"pass\" without more means every configuration passed the standard way.\n"
    )
    .unwrap();
    for (area, title, _, _, rows) in TABLES {
        writeln!(w, "### {title}\n").unwrap();
        for row in *rows {
            detail(w, records, configs, *area, row, true);
        }
    }

    // Rows the checks name that no table has are a mistake in the suite.
    let mut orphans: BTreeMap<String, usize> = BTreeMap::new();
    for record in records {
        let known = TABLES.iter().any(|(area, _, _, _, rows)| {
            *area == record.area && rows.iter().any(|r| r.name == record.row)
        });
        if !known {
            *orphans
                .entry(format!("{:?}: {}", record.area, record.row))
                .or_default() += 1;
        }
    }
    assert!(
        orphans.is_empty(),
        "checks for rows no table has: {orphans:?}"
    );
    out
}

/// The variants of one row. With `everything`, the ones that passed too.
fn detail(
    w: &mut String,
    records: &[Record],
    configs: &[Config],
    area: Area,
    row: &Row,
    everything: bool,
) {
    let found = RowRecords::collect(records, area, row.name);
    if found.variants.is_empty() {
        if everything {
            writeln!(w, "- **{}**: nothing tried.", row.name).unwrap();
        }
        return;
    }
    writeln!(w, "- **{}**", row.name).unwrap();
    for (variant, list) in &found.variants {
        let all_pass = list.iter().all(|r| r.outcome.is_standard_pass());
        if all_pass && !everything {
            continue;
        }
        let sent = cell(&list[0].sent);
        if all_pass {
            writeln!(w, "    - *{variant}*: pass. Sent: {sent}.").unwrap();
        } else {
            writeln!(w, "    - *{variant}*. Sent: {sent}.").unwrap();
            for (where_, what) in grouped(list, configs) {
                writeln!(w, "        - {where_}: {}", cell(&what)).unwrap();
            }
        }
        if everything {
            let mut notes: Vec<String> = Vec::new();
            for record in list {
                for note in &record.notes {
                    let note = stable(note);
                    if !notes.contains(&note) {
                        notes.push(note);
                    }
                }
            }
            for note in notes {
                writeln!(w, "        - noted: {}", cell(&note)).unwrap();
            }
        }
    }
}
