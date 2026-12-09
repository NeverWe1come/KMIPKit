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
//! - `release branch <name>`: what a branch releases by its name under the
//!   branch model (`docs/branching.md`; decisions 0026 and 0027), checked
//!   against the versions of the tree: on `release/<package>-X.Y.Z` and
//!   `hotfix/<package>-X.Y.Z` the package is never past X.Y.Z, and once at
//!   it (the release) its changelog has the section; on a `release/` branch
//!   of any other name (a release of several packages), every package
//!   released before has the section of its version. Prints `<kind>
//!   <package> <version>`, `coordinated`, or `none` for a branch that
//!   releases nothing by its name. Which names a pull request may come
//!   from is `crate::branches`.
//!
//! `cargo xtask check` runs `problems` too: the versions a package states
//! in more than one place agree, and every changelog has its sections.

use std::fs;
use std::path::Path;

use crate::branches::{self, Branch};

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

    /// The file that states the version.
    fn file(&self) -> &'static str {
        match self.source {
            Source::Toml(file, _) | Source::Pom(file) | Source::Line(file, _) => file,
        }
    }
}

/// The numbers of an `X.Y.Z` that `is_version` accepted.
pub(crate) fn numbers(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.').map(|part| part.parse::<u64>().ok());
    let found = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(found)
}

/// What a branch releases, by its name (`crate::branches::parse`), checked
/// against the versions and changelogs of the tree at `root`:
///
/// - `release/<package>-X.Y.Z` and `hotfix/<package>-X.Y.Z`: the package
///   is never past X.Y.Z. Below it, the branch is being worked on; at it,
///   the branch is the release, and the changelog has its section. Prints
///   `release <package> X.Y.Z` or `hotfix <package> X.Y.Z`.
/// - `release/<any other name>`: a release of every package whose version
///   is bumped on it, as from `main`; every package released before has a
///   section for its version (what `cargo xtask check` asks too). Prints
///   `coordinated`.
/// - Any other name releases nothing by its name: prints `none`. (`main`
///   releases by the rules of the release workflow.)
pub fn check_branch(root: &Path, name: &str) -> Result<String, String> {
    let name = name.strip_prefix("refs/heads/").unwrap_or(name);
    let (kind, package, named) = match branches::parse(name)? {
        Branch::PackageRelease { package, version } => ("release", package, version),
        Branch::Hotfix { package, version } => ("hotfix", package, version),
        Branch::Coordinated => {
            let found = problems(root);
            if !found.is_empty() {
                return Err(format!(
                    "`{name}` releases every package whose version is bumped on it, and:\n{}",
                    found.join("\n")
                ));
            }
            return Ok("coordinated".to_string());
        }
        Branch::Main | Branch::Work(_) | Branch::Other => return Ok("none".to_string()),
    };
    let package = PACKAGES
        .iter()
        .find(|p| p.name == package)
        .expect("parse returns a name of PACKAGES");
    let version = package.version(root)?;
    if numbers(&version) > numbers(&named) {
        return Err(format!(
            "`{name}`: {} says {} {version}, past {named}: a branch is named for the release it \
             leads to (docs/branching.md)",
            package.file(),
            package.name,
        ));
    }
    if version == named {
        let text = read(root, package.changelog)?;
        if !sections(&text)
            .iter()
            .any(|(section, _)| *section == version)
        {
            return Err(format!(
                "`{name}`: {} {version} is the release of this branch, and {} has no section \
                 `## [{version}] - <date>`: move the lines under Unreleased there \
                 (docs/releases.md)",
                package.name, package.changelog
            ));
        }
    }
    Ok(format!("{kind} {} {named}", package.name))
}

/// `X.Y.Z`, three numbers: what SemVer calls a release (no pre-release, no
/// build metadata, which the project does not use).
pub(crate) fn is_version(text: &str) -> bool {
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
    let usage =
        "usage: cargo xtask release versions | notes <package> [--or-unreleased] | branch <name>";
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
        Some("branch") => {
            let name = args.get(1).ok_or(usage)?;
            println!("{}", check_branch(root, name)?);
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

    /// A tree with the crate's manifest and changelog, as `check_branch`
    /// reads them.
    fn tree(version: &str, changelog: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "xtask-branch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(dir.join("crates/kmipkit")).unwrap();
        fs::write(
            dir.join("crates/kmipkit/Cargo.toml"),
            format!("[package]\nname = \"kmipkit\"\nversion = \"{version}\"\n"),
        )
        .unwrap();
        fs::write(dir.join("crates/kmipkit/CHANGELOG.md"), changelog).unwrap();
        dir
    }

    #[test]
    fn a_release_branch_is_its_release_once_bumped() {
        let bumped = tree(
            "0.2.0",
            "# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2027-01-04\n\n### Added\n- a\n",
        );
        assert_eq!(
            check_branch(&bumped, "release/rust-0.2.0"),
            Ok("release rust 0.2.0".to_string())
        );
        // Not bumped yet: the release is still being stabilised.
        assert_eq!(
            check_branch(&bumped, "release/rust-0.3.0"),
            Ok("release rust 0.3.0".to_string())
        );
        // Past the name.
        let error = check_branch(&bumped, "release/rust-0.1.0").unwrap_err();
        assert!(
            error.contains("crates/kmipkit/Cargo.toml says rust 0.2.0, past 0.1.0"),
            "{error}"
        );
        // Bumped, but the changelog has no section for it.
        let unsectioned = tree("0.2.1", "# Changelog\n\n## [Unreleased]\n\n- b\n");
        let error = check_branch(&unsectioned, "hotfix/rust-0.2.1").unwrap_err();
        assert!(error.contains("no section `## [0.2.1]"), "{error}");
        // A hotfix cut from the tag of 0.2.0 and not bumped yet.
        assert_eq!(
            check_branch(&bumped, "hotfix/rust-0.2.1"),
            Ok("hotfix rust 0.2.1".to_string())
        );
        // Other names release nothing by their name; `fix/` is free.
        for name in ["feature/x", "fix/rust-0.1.9", "main", "patch-1"] {
            assert_eq!(check_branch(&unsectioned, name), Ok("none".to_string()));
        }
        // A 0.10.0 is after a 0.9.0: numbers, not text.
        let ten = tree("0.10.0", "# Changelog\n\n## [Unreleased]\n");
        assert!(check_branch(&ten, "release/rust-0.9.0").is_err());
        assert!(check_branch(&ten, "release/rust-0.10.1").is_ok());
        // A name out of form is refused (crate::branches has every case).
        assert!(check_branch(&bumped, "release/rust-0.2").is_err());
        assert!(check_branch(&bumped, "hotfix/c-0.2.0").is_err());
        fs::remove_dir_all(bumped).unwrap();
        fs::remove_dir_all(unsectioned).unwrap();
        fs::remove_dir_all(ten).unwrap();
    }

    #[test]
    fn a_release_of_several_packages_asks_the_changelog_of_each() {
        // The repository today: every package has what `check` asks.
        assert_eq!(
            check_branch(&root(), "release/kmip-3.1"),
            Ok("coordinated".to_string())
        );
        // A tree where the crate is at 0.2.1, released before (it has a
        // section for 0.2.0), and has no section for 0.2.1.
        let unsectioned = tree(
            "0.2.1",
            "# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2027-01-04\n\n- a\n",
        );
        let error = check_branch(&unsectioned, "release/2027-03").unwrap_err();
        assert!(
            error.contains("releases every package whose version is bumped on it"),
            "{error}"
        );
        assert!(
            error.contains("version 0.2.1 has no section `## [0.2.1] - <date>`"),
            "{error}"
        );
        fs::remove_dir_all(unsectioned).unwrap();
    }

    #[test]
    fn the_branches_of_the_repository_today() {
        // Whatever the versions are, a release branch of each package's
        // next PATCH names it back (not bumped yet: no section asked).
        assert_eq!(check_branch(&root(), "main"), Ok("none".to_string()));
        for package in &PACKAGES {
            let version = package.version(&root()).unwrap();
            let (x, y, z) = numbers(&version).unwrap();
            let next = format!("{x}.{y}.{}", z + 1);
            let name = format!("release/{}-{next}", package.name);
            assert_eq!(
                check_branch(&root(), &name),
                Ok(format!("release {} {next}", package.name))
            );
        }
    }
}
