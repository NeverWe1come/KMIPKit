//! `cargo xtask changelog --since REV`: every package whose shipped code
//! changed since `REV` has a line more in its changelog.
//!
//! A change to a package adds a line under *Unreleased* in the same commit
//! (each `CHANGELOG.md` says so). This finds the packages whose code changed
//! between `REV` and the working tree and fails for each whose changelog did
//! not. Tests, examples and documentation are not shipped code. A commit in
//! the range with a line `Changelog: none` in its message says that its
//! change needs no line (a comment, a rename nobody can see).

use std::path::Path;
use std::process::Command;

/// A package: its changelog, and whether a path is part of its shipped code.
struct Package {
    changelog: &'static str,
    ships: fn(&str) -> bool,
}

const PACKAGES: &[Package] = &[
    Package {
        changelog: "crates/kmipkit/CHANGELOG.md",
        ships: |path| path.starts_with("crates/kmipkit/src/"),
    },
    Package {
        changelog: "crates/kmipkit-ffi/CHANGELOG.md",
        ships: |path| {
            path.starts_with("crates/kmipkit-ffi/src/")
                || path.starts_with("crates/kmipkit-ffi/include/")
        },
    },
    Package {
        changelog: "crates/kmipkit-agility/CHANGELOG.md",
        ships: |path| path.starts_with("crates/kmipkit-agility/src/"),
    },
    Package {
        changelog: "crates/kmipkit-agility-ffi/CHANGELOG.md",
        ships: |path| {
            path.starts_with("crates/kmipkit-agility-ffi/src/")
                || path.starts_with("crates/kmipkit-agility-ffi/include/")
        },
    },
    Package {
        changelog: "crates/kmipkit-probe/CHANGELOG.md",
        ships: |path| path.starts_with("crates/kmipkit-probe/src/"),
    },
    Package {
        changelog: "bindings/cpp/CHANGELOG.md",
        ships: |path| {
            path.starts_with("bindings/cpp/include/")
                || path.starts_with("bindings/cpp/src/")
                || path == "bindings/cpp/CMakeLists.txt"
        },
    },
    Package {
        changelog: "bindings/go/CHANGELOG.md",
        ships: |path| {
            path.starts_with("bindings/go/")
                && !path.starts_with("bindings/go/examples/")
                && !path.ends_with("_test.go")
                && [".go", ".c", ".h"].iter().any(|end| path.ends_with(end))
        },
    },
    Package {
        changelog: "bindings/java/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/java/src/main/"),
    },
    Package {
        changelog: "bindings/csharp/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/csharp/src/"),
    },
    Package {
        changelog: "bindings/java-agility/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/java-agility/src/main/"),
    },
    Package {
        changelog: "bindings/csharp-agility/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/csharp-agility/src/"),
    },
    Package {
        changelog: "bindings/cpp-agility/CHANGELOG.md",
        ships: |path| {
            path.starts_with("bindings/cpp-agility/include/")
                || path.starts_with("bindings/cpp-agility/src/")
                || path == "bindings/cpp-agility/CMakeLists.txt"
        },
    },
    Package {
        changelog: "bindings/python-agility/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/python-agility/src/"),
    },
    Package {
        changelog: "bindings/go-agility/CHANGELOG.md",
        ships: |path| {
            path.starts_with("bindings/go-agility/")
                && !path.starts_with("bindings/go-agility/examples/")
                && !path.ends_with("_test.go")
                && [".go", ".c", ".h"].iter().any(|end| path.ends_with(end))
        },
    },
    Package {
        changelog: "bindings/python/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/python/src/"),
    },
];

/// The packages whose code changed and whose changelog did not, given the
/// paths that changed.
fn missing(changed: &[String]) -> Vec<&'static str> {
    PACKAGES
        .iter()
        .filter(|package| changed.iter().any(|path| (package.ships)(path)))
        .filter(|package| !changed.iter().any(|path| path == package.changelog))
        .map(|package| package.changelog)
        .collect()
}

fn git(root: &Path, arguments: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(arguments)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn run(root: &Path, arguments: &[String]) -> Result<(), String> {
    let [flag, since] = arguments else {
        return Err("usage: cargo xtask changelog --since REV".into());
    };
    if flag != "--since" {
        return Err("usage: cargo xtask changelog --since REV".into());
    }
    let messages = git(root, &["log", "--format=%B", &format!("{since}..HEAD")])?;
    if messages
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case("Changelog: none"))
    {
        println!("changelog: a commit says its change needs no line");
        return Ok(());
    }
    let changed: Vec<String> = git(root, &["diff", "--name-only", since])?
        .lines()
        .map(str::to_owned)
        .collect();
    let missing = missing(&changed);
    if missing.is_empty() {
        println!("changelog: ok (every package whose code changed since {since} says so)");
        return Ok(());
    }
    Err(format!(
        "the code of these packages changed since {since}, and their changelogs did not: {}. \
         Add a line under Unreleased, or `Changelog: none` in the commit message if the \
         change needs none.",
        missing.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(list: &[&str]) -> Vec<String> {
        list.iter().map(|path| (*path).to_owned()).collect()
    }

    #[test]
    fn code_without_its_changelog_is_found() {
        let changed = paths(&["crates/kmipkit/src/lib.rs", "bindings/go/client.go"]);
        assert_eq!(
            missing(&changed),
            ["crates/kmipkit/CHANGELOG.md", "bindings/go/CHANGELOG.md"]
        );
        let changed = paths(&["crates/kmipkit/src/lib.rs", "crates/kmipkit/CHANGELOG.md"]);
        assert!(missing(&changed).is_empty());
    }

    #[test]
    fn tests_examples_and_docs_are_not_shipped_code() {
        let changed = paths(&[
            "crates/kmipkit/tests/connection.rs",
            "bindings/go/kmipkit_test.go",
            "bindings/go/examples/basic/main.go",
            "bindings/java/src/test/java/A.java",
            "bindings/csharp/tests/KmipKit.Tests/ClientTest.cs",
            "bindings/csharp/examples/Quickstart.cs",
            "bindings/csharp-agility/examples/Common.cs",
            "bindings/python/tests/test_a.py",
            "bindings/cpp/tests/test_client.cpp",
            "bindings/cpp/examples/quickstart.cpp",
            "docs/rust/keys.md",
            "verifications/rust/src/main.rs",
        ]);
        assert!(missing(&changed).is_empty());
    }
}
