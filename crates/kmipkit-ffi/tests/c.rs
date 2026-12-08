//! The C ABI used from C: compiles the C programs of `tests/c` against the
//! header and the library, with the address and undefined-behaviour
//! sanitizers, and runs them against the fake server of kmipkit's tests on
//! the loopback interface.
//!
//! A C compiler (`cc`, or the one `CC` names) is needed. Only on Unix: the
//! programs use POSIX threads.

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

/// Builds the library as a C program links it (`cargo test` builds only
/// what the Rust tests need) and says where it is.
fn library_dir() -> PathBuf {
    let built = Command::new(env!("CARGO"))
        .args(["build", "--package", "kmipkit-ffi", "--quiet"])
        .status()
        .expect("cargo runs");
    assert!(built.success(), "`cargo build -p kmipkit-ffi` failed");
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("the directory for tests is in the target directory");
    target.join("debug")
}

fn compiler() -> String {
    env::var("CC").unwrap_or_else(|_| "cc".into())
}

fn compile(source: &Path, program: &Path) {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let library = library_dir();
    let compiler = compiler();
    let output = Command::new(&compiler)
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-g",
        ])
        .args([
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=undefined",
        ])
        .arg("-I")
        .arg(crate_dir.join("include"))
        .arg(source)
        .arg("-o")
        .arg(program)
        .arg("-L")
        .arg(&library)
        .arg(format!("-Wl,-rpath,{}", library.display()))
        .args(["-lkmipkit_c", "-lpthread"])
        .output()
        .unwrap_or_else(|error| panic!("cannot run the C compiler `{compiler}`: {error}"));
    assert!(
        output.status.success(),
        "{} does not compile:\n{}",
        source.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn leak_detection() -> &'static str {
    if cfg!(target_os = "linux") {
        "detect_leaks=1"
    } else {
        ""
    }
}

/// The C of the guide (`docs/c-abi.md`) is C the header accepts: every
/// block is compiled, so that the guide cannot show a function that does
/// not exist or a field that was renamed.
///
/// A block that declares functions is compiled as it is; any other is the
/// body of a function that has what the guide takes as given: a client, an
/// identifier, options and a place for an error.
#[test]
fn the_examples_of_the_guide_compile() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let guide = fs::read_to_string(crate_dir.join("../../docs/c-abi.md")).unwrap();
    let mut source =
        String::from("#include <stdio.h>\n#include <string.h>\n#include \"kmipkit.h\"\n\n");
    let mut blocks = 0;
    for block in guide.split("```c\n").skip(1) {
        let block = block.split("```").next().unwrap();
        blocks += 1;
        // A function, not a constant: `static const ... = ...;` is a statement.
        let declares = |line: &str| line.starts_with("static ") && !line.contains('=');
        if block.lines().any(declares) {
            source.push_str(block);
        } else {
            source.push_str(&format!(
                "static void block_{blocks}(kmip_client *client, const char *id, \
                 kmip_options options, kmip_error *error)\n{{\n\
                 (void)client; (void)id; (void)options; (void)error;\n{{\n{block}}}\n}}\n"
            ));
        }
        source.push('\n');
    }
    assert!(blocks >= 10, "the guide has its examples in ```c blocks");

    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("c-guide");
    fs::create_dir_all(&directory).unwrap();
    let path = directory.join("guide.c");
    fs::write(&path, source).unwrap();
    let output = Command::new(compiler())
        .args(["-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror"])
        // The blocks are fragments: nothing calls them.
        .args([
            "-Wno-unused-function",
            "-Wno-unused-variable",
            "-Wno-unused-but-set-variable",
            "-fsyntax-only",
        ])
        .arg("-I")
        .arg(crate_dir.join("include"))
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "the C of docs/c-abi.md does not compile ({}):\n{}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn the_abi_works_from_a_c_program() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);

    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("c-abi");
    fs::create_dir_all(&directory).unwrap();
    let write = |name: &str, contents: Vec<u8>| {
        let path = directory.join(name);
        fs::write(&path, contents).unwrap();
        path
    };
    let ca = write("ca.pem", certificates.authority.certificate_pem());
    let certificate = write("client.pem", certificates.client.certificate_pem());
    let key = write("client.key", certificates.client.key_pem());
    let server_certificate = write("server.pem", certificates.server.certificate_pem());
    let server_key = write("server.key", certificates.server.key_pem());

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/c/abi.c");
    let program = directory.join("abi");
    compile(&source, &program);

    let output = Command::new(&program)
        .env("KMIP_TEST_PORT", server.port.to_string())
        .env("KMIP_TEST_CA", ca)
        .env("KMIP_TEST_CERT", certificate)
        .env("KMIP_TEST_KEY", key)
        .env("KMIP_TEST_SERVER_CERT", server_certificate)
        .env("KMIP_TEST_SERVER_KEY", server_key)
        // Leaks are failures too, where the sanitizer can see them.
        .env("ASAN_OPTIONS", leak_detection())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "abi.c failed ({}):\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // Everything the program created it destroyed.
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}
