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

/// Compiles `source` without linking it, with every warning an error.
fn accepts(compiler: &str, standard: &str, defines: &[&str], source: &str) -> Result<(), String> {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("c-header");
    fs::create_dir_all(&directory).unwrap();
    let extension = if standard.contains("++") { "cpp" } else { "c" };
    let name = format!(
        "{}-{}.{extension}",
        standard.replace('+', "x"),
        defines.len()
    );
    let path = directory.join(name);
    fs::write(&path, source).unwrap();
    let output = Command::new(compiler)
        .arg(format!("-std={standard}"))
        .args(["-Wall", "-Wextra", "-Wpedantic", "-Werror", "-fsyntax-only"])
        .args(defines)
        .arg("-I")
        .arg(crate_dir.join("include"))
        .arg(&path)
        .output()
        .map_err(|error| format!("cannot run `{compiler}`: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

/// The header is also one a C++ program includes without a warning: the
/// `_INIT` macros, the constants and the functions written in the header.
#[test]
fn the_header_is_accepted_by_a_c_plus_plus_compiler() {
    let compiler = env::var("CXX").unwrap_or_else(|_| "c++".into());
    if Command::new(&compiler).arg("--version").output().is_err() {
        eprintln!("no C++ compiler (`{compiler}`): not checked");
        return;
    }
    let source = "#include \"kmipkit.h\"

int main()
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = \"localhost\";
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = \"a-key\";
    kmip_call call = KMIP_CALL_INIT;
    call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
    kmip_naming names = KMIP_NAMING_INIT;
    kmip_client *client = nullptr;
    kmip_error *error = nullptr;
    kmip_get_response response;
    if (kmip_connect(&options, &client, &error) == KMIP_STATUS_OK &&
        kmip_send_with(client, KMIP_OPERATION_GET, &request, &call, &response, &error) ==
            KMIP_STATUS_OK &&
        kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
        kmip_response_free(&response);
    }
    kmip_error_free(error);
    kmip_client_free(client);
    return options.size == sizeof options && request.size == sizeof request &&
                   call.size == sizeof call && names.size == sizeof names
               ? 0
               : 1;
}
";
    for standard in ["c++11", "c++17"] {
        if let Err(errors) = accepts(&compiler, standard, &[], source) {
            panic!("the header is not valid {standard}:\n{errors}");
        }
    }
}

/// A library built without its `async` feature has no asynchronous pool:
/// with `KMIP_NO_ASYNC` the header declares none of it, and says so if it
/// is used.
#[test]
fn the_header_leaves_out_what_a_build_without_async_lacks() {
    let uses_it = "#include \"kmipkit.h\"

int main(void)
{
    kmip_async_pool *pool = NULL;
    kmip_async_pool_free(pool);
    return 0;
}
";
    let does_not = "#include \"kmipkit.h\"\n\nint main(void)\n{\n    return 0;\n}\n";
    let compiler = compiler();
    accepts(&compiler, "c11", &[], uses_it).unwrap();
    accepts(&compiler, "c11", &["-DKMIP_NO_ASYNC"], does_not).unwrap();
    let refused = accepts(&compiler, "c11", &["-DKMIP_NO_ASYNC", "-DUSED"], uses_it);
    assert!(refused.is_err(), "the asynchronous pool is still declared");
}

#[test]
fn the_abi_works_from_a_c_program() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    // The one that also speaks KMIP 3.0.
    let (https_port, _requests) = servers::serve_https(&certificates, servers::Reply::KeepAlive);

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
        .env("KMIP_TEST_HTTPS_PORT", https_port.to_string())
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
