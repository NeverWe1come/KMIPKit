//! The C ABI of `kmipkit-agility` used from C, with the core's library in
//! the same program: compiles `tests/c/agility.c` against both headers and
//! both libraries, with the address and undefined-behaviour sanitizers,
//! runs it against the fake server of kmipkit's tests, and looks at what
//! the server received.
//!
//! A C compiler (`cc`, or the one `CC` names) is needed. Only on Unix.

#![cfg(unix)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use certificates::Certificates;
use kmipkit::spec::Operation;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;

/// Builds both libraries as a C program links them, and says where they are.
fn library_dir() -> PathBuf {
    let built = Command::new(env!("CARGO"))
        .args([
            "build",
            "--package",
            "kmipkit-ffi",
            "--package",
            "kmipkit-agility-ffi",
            "--quiet",
        ])
        .status()
        .expect("cargo runs");
    assert!(built.success(), "the two C libraries do not build");
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("the directory for tests is in the target directory")
        .join("debug")
}

/// How the program links: `-l` and the library directory, for the shared
/// libraries; the full paths of the archives, for the static ones.
fn compile(source: &Path, program: &Path, link: &[String]) {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let compiler = env::var("CC").unwrap_or_else(|_| "cc".into());
    let output = Command::new(&compiler)
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Wsign-conversion",
            "-Werror",
            "-g",
        ])
        .args([
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=undefined",
        ])
        .arg("-I")
        .arg(crate_dir.join("include"))
        .arg("-I")
        .arg(crate_dir.join("../kmipkit-ffi/include"))
        // common.h, which the examples share with the core's.
        .arg("-I")
        .arg(crate_dir.join("../kmipkit-ffi/examples"))
        .arg(source)
        .arg("-o")
        .arg(program)
        .args(link)
        .output()
        .unwrap_or_else(|error| panic!("cannot run the C compiler `{compiler}`: {error}"));
    assert!(
        output.status.success(),
        "{} does not compile:\n{}",
        source.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The program, linked one way, run against a fresh server: what it
/// printed, and the *Create* requests the server received.
fn run(name: &str, link: &[String]) -> Vec<String> {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("agility-{name}"));
    fs::create_dir_all(&directory).unwrap();
    let write = |file: &str, contents: Vec<u8>| {
        let path = directory.join(file);
        fs::write(&path, contents).unwrap();
        path
    };
    let signing = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/c/agility.c");
    let program = directory.join("agility");
    compile(&source, &program, link);
    let output = Command::new(&program)
        .env("KMIP_TEST_PORT", server.port.to_string())
        .env(
            "KMIP_TEST_CA",
            write("ca.pem", certificates.authority.certificate_pem()),
        )
        .env(
            "KMIP_TEST_CERT",
            write("client.pem", certificates.client.certificate_pem()),
        )
        .env(
            "KMIP_TEST_KEY",
            write("client.key", certificates.client.key_pem()),
        )
        .env(
            "KMIP_TEST_SIGNING_KEY",
            write("signing.pem", signing.private_key_to_pem_pkcs8().unwrap()),
        )
        .env(
            "KMIP_TEST_TRUSTED_KEY",
            write("trusted.pem", signing.public_key_to_pem().unwrap()),
        )
        .env(
            "ASAN_OPTIONS",
            if cfg!(target_os = "linux") {
                "detect_leaks=1"
            } else {
                ""
            },
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{name}: agility.c failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "agility: ok\n");
    let state = server.state.lock().unwrap();
    state
        .received
        .iter()
        .flat_map(|message| &message.batch_items)
        .filter(|item| item.operation.known() == Some(Operation::Create))
        .map(|item| format!("{:?}", item.payload))
        .collect()
}

/// What the server received: the AES key of 256 bits marked, the one of
/// 128 bits only in Warn mode (unmarked), the key by recipe marked once,
/// with its recipe.
fn check(creates: &[String]) {
    let marks = |create: &String| create.matches("kmipkit-agility").count();
    assert_eq!(creates.len(), 3, "{creates:#?}");
    assert_eq!(marks(&creates[0]), 1, "{}", creates[0]);
    assert!(!creates[0].contains("recipe"), "{}", creates[0]);
    assert_eq!(marks(&creates[1]), 0, "{}", creates[1]);
    assert_eq!(marks(&creates[2]), 1, "{}", creates[2]);
    assert!(
        creates[2].contains("\\\"recipe\\\":\\\"payments-dek\\\"") && creates[2].contains("orders"),
        "{}",
        creates[2]
    );
}

#[test]
fn the_two_shared_libraries_in_one_program() {
    let library = library_dir();
    let creates = run(
        "shared",
        &[
            "-L".into(),
            library.display().to_string(),
            format!("-Wl,-rpath,{}", library.display()),
            "-lkmipkit_agility_c".into(),
            "-lkmipkit_c".into(),
            "-lpthread".into(),
        ],
    );
    check(&creates);
}

/// The two static libraries carry each a copy of Rust's standard library:
/// the program still links (decision 0036 asked for this to be tried).
/// Only on Linux: elsewhere the system's OpenSSL is not where the linker
/// looks by itself.
#[cfg(target_os = "linux")]
#[test]
fn the_two_static_libraries_in_one_program() {
    let library = library_dir();
    let creates = run(
        "static",
        &[
            library.join("libkmipkit_agility_c.a").display().to_string(),
            library.join("libkmipkit_c.a").display().to_string(),
            "-lssl".into(),
            "-lcrypto".into(),
            "-lpthread".into(),
            "-ldl".into(),
            "-lm".into(),
        ],
    );
    check(&creates);
}

/// The example of the guide (`examples/policy.c`, which `docs/c/agility.md`
/// shows) makes a key by recipe and sees a DES key refused, and leaves
/// nothing behind on the server.
#[test]
fn the_example_runs() {
    let library = library_dir();
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agility-example");
    fs::create_dir_all(&directory).unwrap();
    let write = |file: &str, contents: Vec<u8>| {
        let path = directory.join(file);
        fs::write(&path, contents).unwrap();
        path
    };
    let program = directory.join("policy");
    compile(
        &crate_dir.join("examples/policy.c"),
        &program,
        &[
            "-L".into(),
            library.display().to_string(),
            format!("-Wl,-rpath,{}", library.display()),
            "-lkmipkit_agility_c".into(),
            "-lkmipkit_c".into(),
            "-lpthread".into(),
        ],
    );
    let output = Command::new(&program)
        .current_dir(crate_dir.join("../.."))
        .env("KMIP_HOST", "localhost")
        .env("KMIP_PORT", server.port.to_string())
        .env(
            "KMIP_CA",
            write("ca.pem", certificates.authority.certificate_pem()),
        )
        .env(
            "KMIP_CERT",
            write("client.pem", certificates.client.certificate_pem()),
        )
        .env(
            "KMIP_KEY",
            write("client.key", certificates.client.key_pem()),
        )
        .env_remove("KMIP_TRACE")
        .env_remove("KMIP_PROFILE")
        .env(
            "ASAN_OPTIONS",
            if cfg!(target_os = "linux") {
                "detect_leaks=1"
            } else {
                ""
            },
        )
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{printed}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 2, "{printed}");
    assert!(
        lines[0].starts_with("made ") && lines[0].ends_with(" as the recipe payments-dek says"),
        "{printed}"
    );
    assert!(
        lines[1].starts_with("refused, as the policy says: ") && lines[1].contains("no-des"),
        "{printed}"
    );
    assert_eq!(
        server.state.lock().unwrap().stored(),
        0,
        "the example left objects behind"
    );
}
