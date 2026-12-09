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
//! - `release branch <name>`: what a branch's name says under the branch
//!   model (`docs/branching.md`, decision 0026), checked against the
//!   versions of the tree: on `release/<package>-X.Y.Z`,
//!   `hotfix/<package>-X.Y.Z` and `fix/<package>-X.Y.Z` the package is
//!   never past X.Y.Z, and on the first two, once it is at X.Y.Z (the
//!   release), its changelog has the section. Prints `<kind> <package>
//!   <version>`, or `topic` for any other name.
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

    /// The file that states the version.
    fn file(&self) -> &'static str {
        match self.source {
            Source::Toml(file, _) | Source::Pom(file) | Source::Line(file, _) => file,
        }
    }
}

/// The numbers of an `X.Y.Z` that `is_version` accepted.
fn numbers(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.').map(|part| part.parse::<u64>().ok());
    let found = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(found)
}

/// The three kinds of branch whose name carries a package and a version
/// (`docs/branching.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `release/<package>-X.Y.Z`: a release being stabilised.
    Release,
    /// `hotfix/<package>-X.Y.Z`: an urgent fix of a released version.
    Hotfix,
    /// `fix/<package>-X.Y.Z`: a fix aimed at a coming release.
    Fix,
}

impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Kind::Release => "release/",
            Kind::Hotfix => "hotfix/",
            Kind::Fix => "fix/",
        }
    }
}

/// A branch named for a package and a version.
#[derive(Debug, PartialEq, Eq)]
pub struct Named {
    pub kind: Kind,
    pub package: &'static str,
    pub version: String,
}

/// What a branch's name says. `Ok(None)` is a topic branch (any name
/// outside the model, `fix/` followed by something other than
/// `<package>-X.Y.Z` included); a `release/` or `hotfix/` name that is not
/// of the form is an error, because those branches make releases.
pub fn parse_branch(name: &str) -> Result<Option<Named>, String> {
    let name = name.strip_prefix("refs/heads/").unwrap_or(name);
    let packages = PACKAGES.map(|package| package.name).join(", ");
    for kind in [Kind::Release, Kind::Hotfix, Kind::Fix] {
        let Some(rest) = name.strip_prefix(kind.prefix()) else {
            continue;
        };
        let found = rest.rsplit_once('-').and_then(|(package, version)| {
            let package = PACKAGES.iter().find(|p| p.name == package)?;
            is_version(version).then(|| (package.name, version.to_string()))
        });
        return match (found, kind) {
            (None, Kind::Fix) => Ok(None),
            (None, _) => Err(format!(
                "`{name}`: a branch under `{}` is named `{}<package>-X.Y.Z`, the package one of \
                 {packages} (docs/branching.md)",
                kind.prefix(),
                kind.prefix()
            )),
            (Some((_, version)), Kind::Hotfix) if numbers(&version).is_some_and(|v| v.2 == 0) => {
                Err(format!(
                    "`{name}`: a hotfix is a PATCH, X.Y.Z with Z above 0; a new MINOR or MAJOR \
                     is stabilised on a `release/` branch (docs/branching.md)"
                ))
            }
            (Some((package, version)), kind) => Ok(Some(Named {
                kind,
                package,
                version,
            })),
        };
    }
    Ok(None)
}

/// The branch's name checked against the versions of the tree at `root`.
/// The package is never past the version of the name: below it, the
/// branch is being worked on; at it, the branch is the release (for a
/// `release/` or `hotfix/` branch, the changelog then has its section).
/// What is printed: `<kind> <package> <version of the name>`, or `topic`.
pub fn check_branch(root: &Path, name: &str) -> Result<String, String> {
    let Some(named) = parse_branch(name)? else {
        return Ok("topic".to_string());
    };
    let package = PACKAGES
        .iter()
        .find(|package| package.name == named.package)
        .expect("parse_branch returns a name of PACKAGES");
    let version = package.version(root)?;
    let name = name.strip_prefix("refs/heads/").unwrap_or(name);
    if numbers(&version) > numbers(&named.version) {
        return Err(format!(
            "`{name}`: {} says {} {version}, past {}: a branch is named for the release it \
             leads to (docs/branching.md)",
            package.file(),
            package.name,
            named.version
        ));
    }
    if named.kind != Kind::Fix && version == named.version {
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
    let kind = match named.kind {
        Kind::Release => "release",
        Kind::Hotfix => "hotfix",
        Kind::Fix => "fix",
    };
    Ok(format!("{kind} {} {}", named.package, named.version))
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

    fn named(kind: Kind, package: &'static str, version: &str) -> Option<Named> {
        Some(Named {
            kind,
            package,
            version: version.to_string(),
        })
    }

    #[test]
    fn a_branch_name_says_its_package_and_version() {
        assert_eq!(
            parse_branch("release/rust-0.2.0"),
            Ok(named(Kind::Release, "rust", "0.2.0"))
        );
        assert_eq!(
            parse_branch("refs/heads/hotfix/python-1.4.2"),
            Ok(named(Kind::Hotfix, "python", "1.4.2"))
        );
        assert_eq!(
            parse_branch("fix/go-0.1.1"),
            Ok(named(Kind::Fix, "go", "0.1.1"))
        );
        assert_eq!(
            parse_branch("fix/c-0.2.0"),
            Ok(named(Kind::Fix, "c", "0.2.0"))
        );
        // Anything else is a topic branch.
        for topic in [
            "main",
            "feat/locate-by-name",
            "docs/branching",
            "fix/a-crash-in-decode",
            "fix/rust-0.1",
            "releases/rust-0.2.0",
            "my-release/rust-0.2.0",
        ] {
            assert_eq!(parse_branch(topic), Ok(None), "{topic}");
        }
    }

    #[test]
    fn a_release_or_hotfix_branch_outside_the_form_is_refused() {
        for wrong in [
            "release/rust",
            "release/rust-0.2",
            "release/rust-v0.2.0",
            "release/ruby-1.0.0",
            "release/0.2.0",
            "hotfix/java-01.0.1",
            "hotfix/bindings/go-0.1.1",
            // A hotfix is a PATCH.
            "hotfix/c-0.2.0",
        ] {
            assert!(parse_branch(wrong).is_err(), "{wrong}");
        }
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
        // A topic branch is not checked.
        assert_eq!(
            check_branch(&unsectioned, "feat/x"),
            Ok("topic".to_string())
        );
        fs::remove_dir_all(bumped).unwrap();
        fs::remove_dir_all(unsectioned).unwrap();
    }

    #[test]
    fn a_fix_branch_does_not_aim_behind_its_package() {
        let dir = tree("0.2.0", "# Changelog\n\n## [Unreleased]\n");
        assert_eq!(
            check_branch(&dir, "fix/rust-0.2.1"),
            Ok("fix rust 0.2.1".to_string())
        );
        // A fix branch needs no changelog section: it is not a release.
        assert_eq!(
            check_branch(&dir, "fix/rust-0.2.0"),
            Ok("fix rust 0.2.0".to_string())
        );
        let error = check_branch(&dir, "fix/rust-0.1.9").unwrap_err();
        assert!(error.contains("past 0.1.9"), "{error}");
        // 0.10.0 is after 0.9.0: numbers, not text.
        let ten = tree("0.10.0", "# Changelog\n\n## [Unreleased]\n");
        assert!(check_branch(&ten, "fix/rust-0.9.0").is_err());
        assert!(check_branch(&ten, "fix/rust-0.10.1").is_ok());
        fs::remove_dir_all(dir).unwrap();
        fs::remove_dir_all(ten).unwrap();
    }

    #[test]
    fn the_branches_of_the_repository_today() {
        // Whatever the versions are, a topic branch passes and a release
        // branch of each package's own version names it back.
        assert_eq!(check_branch(&root(), "main"), Ok("topic".to_string()));
        for package in &PACKAGES {
            let version = package.version(&root()).unwrap();
            let name = format!("fix/{}-{version}", package.name);
            assert_eq!(
                check_branch(&root(), &name),
                Ok(format!("fix {} {version}", package.name))
            );
        }
    }
}
