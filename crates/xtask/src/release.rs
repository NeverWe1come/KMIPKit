//! What the release workflow (`.github/workflows/release.yml`) asks of the
//! repository, so that it is written once and tested: the version of each
//! published package, the tag it is released under, and the section of its
//! changelog that becomes the notes of the release. `docs/releases.md` is
//! the process; `docs/decisions/0021-versions-and-releases.md` the reasons.
//!
//! - `release versions`: one line per package, `<package> <version> <tag>`.
//! - `release notes <package> [--or-unreleased]`: the section of the
//!   package's changelog for its version (with `--or-unreleased`, the
//!   *Unreleased* one if there is none: for a run that publishes nothing).
//!
//! `cargo xtask check` runs `problems` too: the versions a package states
//! in more than one place agree, and every changelog has its sections.

use std::fs;
use std::path::Path;

/// A package with its own version line.
pub struct Package {
    /// The name the workflow and the tags use.
    pub name: &'static str,
    /// What the tag starts with; the version follows.
    pub tag_prefix: &'static str,
    /// The changelog, from the root of the repository.
    pub changelog: &'static str,
    /// Where the version is: the file, and how it is read.
    source: Source,
}

enum Source {
    /// `version = "x"` in the `[package]` or `[project]` table of a TOML file.
    Toml(&'static str, &'static str),
    /// The `<version>` after the first `<artifactId>` of a pom.
    Pom(&'static str),
    /// `<prefix>"x"` on a line of a source file.
    Line(&'static str, &'static str),
}

/// The published packages, in the order they are released.
pub const PACKAGES: [Package; 5] = [
    Package {
        name: "rust",
        tag_prefix: "rust-v",
        changelog: "crates/kmipkit/CHANGELOG.md",
        source: Source::Toml("crates/kmipkit/Cargo.toml", "[package]"),
    },
    Package {
        name: "c",
        tag_prefix: "c-v",
        changelog: "crates/kmipkit-ffi/CHANGELOG.md",
        source: Source::Toml("crates/kmipkit-ffi/Cargo.toml", "[package]"),
    },
    Package {
        name: "java",
        tag_prefix: "java-v",
        changelog: "bindings/java/CHANGELOG.md",
        source: Source::Pom("bindings/java/pom.xml"),
    },
    Package {
        name: "python",
        tag_prefix: "python-v",
        changelog: "bindings/python/CHANGELOG.md",
        source: Source::Toml("bindings/python/pyproject.toml", "[project]"),
    },
    Package {
        name: "go",
        // The form Go asks of a module in a subdirectory.
        tag_prefix: "bindings/go/v",
        changelog: "bindings/go/CHANGELOG.md",
        source: Source::Line("bindings/go/version.go", "const ModuleVersion = "),
    },
];

/// Other places that state the version of a package, which must agree.
const ALSO: [(&str, &str, &str); 1] = [(
    "python",
    "bindings/python/src/kmipkit/__init__.py",
    "__version__ = ",
)];

fn read(root: &Path, file: &str) -> Result<String, String> {
    fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"))
}

fn quoted(text: &str) -> Option<String> {
    let text = text.trim();
    let text = text.strip_prefix('"')?;
    Some(text[..text.find('"')?].to_string())
}

fn from_line(text: &str, prefix: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix(prefix).and_then(quoted))
}

impl Package {
    /// The version the package's own file states.
    pub fn version(&self, root: &Path) -> Result<String, String> {
        let (file, found) = match self.source {
            Source::Toml(file, table) => {
                let text = read(root, file)?;
                let mut inside = false;
                let mut found = None;
                for line in text.lines() {
                    if line.starts_with('[') {
                        inside = line.trim() == table;
                    } else if inside && let Some(rest) = line.strip_prefix("version = ") {
                        found = quoted(rest);
                        break;
                    }
                }
                (file, found)
            }
            Source::Pom(file) => {
                let text = read(root, file)?;
                let found = text.find("<artifactId>").and_then(|start| {
                    let rest = &text[start..];
                    let open = rest.find("<version>")? + "<version>".len();
                    let close = rest[open..].find("</version>")?;
                    Some(rest[open..open + close].trim().to_string())
                });
                (file, found)
            }
            Source::Line(file, prefix) => (file, from_line(&read(root, file)?, prefix)),
        };
        let version = found.ok_or_else(|| format!("{file}: no version of the package"))?;
        if !is_version(&version) {
            return Err(format!("{file}: `{version}` is not a version X.Y.Z"));
        }
        Ok(version)
    }

    /// The tag of a version.
    pub fn tag(&self, version: &str) -> String {
        format!("{}{version}", self.tag_prefix)
    }
}

/// `X.Y.Z`, three numbers: what SemVer calls a release (no pre-release, no
/// build metadata, which the project does not use).
fn is_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && parts
            .iter()
            .all(|part| *part == "0" || !part.starts_with('0'))
}

/// The sections of a changelog: the text inside the brackets of each
/// `## [...]` heading, and the lines under it.
fn sections(text: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("## [") {
            let name = rest.split(']').next().unwrap_or_default().to_string();
            found.push((name, String::new()));
        } else if let Some((_, body)) = found.last_mut() {
            // The links at the end of the file are not part of a section.
            if line.starts_with('[') && line.contains("]: ") {
                continue;
            }
            body.push_str(line);
            body.push('\n');
        }
    }
    for (_, body) in &mut found {
        *body = body.trim().to_string();
    }
    found
}

/// The notes of the release of `package` at its version.
fn notes(root: &Path, package: &Package, or_unreleased: bool) -> Result<String, String> {
    let version = package.version(root)?;
    let text = read(root, package.changelog)?;
    let all = sections(&text);
    if let Some((_, body)) = all.iter().find(|(name, _)| *name == version) {
        return Ok(format!("{body}\n"));
    }
    if or_unreleased && let Some((_, body)) = all.iter().find(|(name, _)| name == "Unreleased") {
        return Ok(format!(
            "(No section for {version} in {}: what is under Unreleased.)\n\n{body}\n",
            package.changelog
        ));
    }
    Err(format!(
        "{}: no section `## [{version}] - <date>`; the version of a release is moved \
         there from Unreleased (docs/releases.md)",
        package.changelog
    ))
}

/// What is wrong with the versions and changelogs, one line each.
pub fn problems(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for package in &PACKAGES {
        let version = match package.version(root) {
            Ok(version) => version,
            Err(problem) => {
                found.push(problem);
                continue;
            }
        };
        for (name, file, prefix) in ALSO {
            if name != package.name {
                continue;
            }
            match read(root, file).map(|text| from_line(&text, prefix)) {
                Ok(Some(also)) if also == version => {}
                Ok(other) => found.push(format!(
                    "{file}: the version is {}, and the package's is {version}",
                    other.unwrap_or_else(|| "missing".into())
                )),
                Err(problem) => found.push(problem),
            }
        }
        let text = match read(root, package.changelog) {
            Ok(text) => text,
            Err(problem) => {
                found.push(problem);
                continue;
            }
        };
        let all = sections(&text);
        if !all.iter().any(|(name, _)| name == "Unreleased") {
            found.push(format!(
                "{}: no `## [Unreleased]` section",
                package.changelog
            ));
        }
        // Once a package has been released, its version is released with a
        // section of its own: a version changed without one is caught here,
        // not when the release fails.
        let released = all.iter().any(|(name, _)| is_version(name));
        if released && !all.iter().any(|(name, _)| *name == version) {
            found.push(format!(
                "{}: version {version} has no section `## [{version}] - <date>`",
                package.changelog
            ));
        }
    }
    found
}

/// `cargo xtask release ...`.
pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let usage = "usage: cargo xtask release versions | notes <package> [--or-unreleased]";
    match args.first().map(String::as_str) {
        Some("versions") => {
            let found = problems(root);
            if !found.is_empty() {
                return Err(found.join("\n"));
            }
            for package in &PACKAGES {
                let version = package.version(root)?;
                println!("{} {version} {}", package.name, package.tag(&version));
            }
            Ok(())
        }
        Some("notes") => {
            let name = args.get(1).ok_or(usage)?;
            let package = PACKAGES
                .iter()
                .find(|package| package.name == name)
                .ok_or_else(|| format!("no package `{name}`; {usage}"))?;
            let or_unreleased = args.get(2).map(String::as_str) == Some("--or-unreleased");
            print!("{}", notes(root, package, or_unreleased)?);
            Ok(())
        }
        _ => Err(usage.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn a_version_is_three_numbers() {
        assert!(is_version("0.1.0"));
        assert!(is_version("10.20.30"));
        assert!(!is_version("0.1"));
        assert!(!is_version("0.1.0-rc.1"));
        assert!(!is_version("01.1.0"));
        assert!(!is_version("v0.1.0"));
    }

    #[test]
    fn the_sections_of_a_changelog_are_found() {
        let text = "# Changelog\n\nIntro.\n\n## [Unreleased]\n\n### Fixed\n- b\n\n\
                    ## [0.2.0] - 2027-01-02\n\n### Added\n- a\n\n\
                    [0.2.0]: https://example.com\n";
        let found = sections(text);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], ("Unreleased".into(), "### Fixed\n- b".into()));
        assert_eq!(found[1], ("0.2.0".into(), "### Added\n- a".into()));
    }

    #[test]
    fn every_package_of_the_repository_has_a_version_and_a_changelog() {
        assert_eq!(problems(&root()), Vec::<String>::new());
        for package in &PACKAGES {
            let version = package.version(&root()).unwrap();
            assert!(package.tag(&version).ends_with(&version));
            notes(&root(), package, true).unwrap();
        }
        assert_eq!(PACKAGES[4].tag("1.2.3"), "bindings/go/v1.2.3");
    }
}
