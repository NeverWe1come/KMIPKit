//! `cargo xtask server-pages [--check]`: the compatibility tables of the
//! page of each tested server (`docs/interop/<server>.md`).
//!
//! The report of a verification (`docs/interop/<server>-results.md`) is
//! long: its tables, then every check. The page of the server is what a
//! reader looks at first, written by hand, and it shows the same tables.
//! They are copied here from the report, between two marks of the page, so
//! that they are always those of the last run: the summary and every
//! numbered table, up to the lists of checks.

use std::fs;
use std::path::Path;

const BEGIN: &str =
    "<!-- The tables below are copied from the report by `cargo xtask server-pages`. -->";
const END: &str = "<!-- End of the tables of the report. -->";
const RESULTS: &str = "-results.md";

/// The summary and the tables of a report: from `## Summary` to the first
/// heading that starts a list of checks.
fn tables(report: &str) -> Result<String, String> {
    let start = report
        .find("\n## Summary\n")
        .ok_or("the report has no `## Summary`")?;
    let rest = &report[start + 1..];
    let end = ["\n## 18. ", "\n## 19. "]
        .iter()
        .filter_map(|heading| rest.find(heading))
        .min()
        .or_else(|| rest.find("\n## Every check"))
        .ok_or("the report has no list of checks after its tables")?;
    Ok(rest[..end].trim_end().to_owned())
}

/// The page with the tables of the report between its marks.
fn with_tables(page: &str, tables: &str) -> Result<String, String> {
    let begin = page
        .find(BEGIN)
        .ok_or_else(|| format!("the page has no line `{BEGIN}`"))?;
    let end = page
        .find(END)
        .filter(|end| *end > begin)
        .ok_or_else(|| format!("the page has no line `{END}` after the first"))?;
    Ok(format!(
        "{}{BEGIN}\n\n{tables}\n\n{}",
        &page[..begin],
        &page[end..]
    ))
}

pub fn run(root: &Path, check: bool) -> Result<(), String> {
    let dir = root.join("docs/interop");
    let mut names: Vec<String> = fs::read_dir(&dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(RESULTS))
        .collect();
    names.sort();
    let mut stale = Vec::new();
    for name in &names {
        let server = name.trim_end_matches(RESULTS);
        let page_path = dir.join(format!("{server}.md"));
        let read = |path: &Path| {
            fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
        };
        let report = read(&dir.join(name))?;
        let page = read(&page_path)
            .map_err(|e| format!("{e}: every report in docs/interop has the page of its server"))?;
        let tables = tables(&report).map_err(|e| format!("{name}: {e}"))?;
        let wanted = with_tables(&page, &tables).map_err(|e| format!("{server}.md: {e}"))?;
        if wanted == page {
            continue;
        }
        if check {
            stale.push(format!("docs/interop/{server}.md"));
        } else {
            fs::write(&page_path, wanted)
                .map_err(|e| format!("cannot write {}: {e}", page_path.display()))?;
            println!("wrote docs/interop/{server}.md");
        }
    }
    if !stale.is_empty() {
        return Err(format!(
            "the tables of these pages are not those of their reports: {}. Run `cargo xtask server-pages`.",
            stale.join(", ")
        ));
    }
    println!(
        "server-pages: {} pages have the tables of their reports",
        names.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = "# X\n\nintro\n\n## Summary\n\n| a |\n\n## 1. Operations\n\n| b |\n\n## 18. Other checks\n\n- one\n\n## 19. Every check\n";

    #[test]
    fn the_tables_end_where_the_checks_start() {
        assert_eq!(
            tables(REPORT).unwrap(),
            "## Summary\n\n| a |\n\n## 1. Operations\n\n| b |"
        );
        assert!(tables("# X\n\nnothing\n").is_err());
    }

    #[test]
    fn the_tables_go_between_the_marks() {
        let page = format!("# S\n\nby hand\n\n{BEGIN}\n\nold\n\n{END}\n\nafter\n");
        let wanted = with_tables(&page, "new").unwrap();
        assert_eq!(
            wanted,
            format!("# S\n\nby hand\n\n{BEGIN}\n\nnew\n\n{END}\n\nafter\n")
        );
        // Written twice, it is the same.
        assert_eq!(with_tables(&wanted, "new").unwrap(), wanted);
        assert!(with_tables("# S\n", "new").is_err());
    }
}
