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
/// with its recipe, and again with no memory left for its identifier.
fn check(creates: &[String]) {
    let marks = |create: &String| create.matches("kmipkit-agility").count();
    // Enforce: marked; Warn, twice: sent as written; by recipe: marked.
    assert_eq!(creates.len(), 5, "{creates:#?}");
    assert_eq!(marks(&creates[0]), 1, "{}", creates[0]);
    assert!(!creates[0].contains("recipe"), "{}", creates[0]);
    assert_eq!(marks(&creates[1]), 0, "{}", creates[1]);
    assert_eq!(marks(&creates[2]), 0, "{}", creates[2]);
    assert_eq!(marks(&creates[3]), 1, "{}", creates[3]);
    assert!(
        creates[3].contains("\\\"recipe\\\":\\\"payments-dek\\\"") && creates[3].contains("orders"),
        "{}",
        creates[3]
    );
    assert_eq!(marks(&creates[4]), 1, "{}", creates[4]);
}

#[test]
fn the_two_shared_libraries_in_one_program() {
    let creates = run("shared", &shared(&library_dir()));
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

/// Compiles the example `examples/<name>.c` and runs it from the root of
/// the repository against a fresh fake server, as the guide says to: what
/// it printed. It must leave nothing behind on the server.
fn run_example(name: &str) -> String {
    run_example_with(name, &[], true)
}

/// The same, with arguments, and with the leak checker only if `leaks`.
fn run_example_with(name: &str, arguments: &[&Path], leaks: bool) -> String {
    let library = library_dir();
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("agility-example-{name}"));
    fs::create_dir_all(&directory).unwrap();
    let write = |file: &str, contents: Vec<u8>| {
        let path = directory.join(file);
        fs::write(&path, contents).unwrap();
        path
    };
    let program = directory.join(name);
    compile(
        &crate_dir.join(format!("examples/{name}.c")),
        &program,
        &shared(&library),
    );
    let output = Command::new(&program)
        .args(arguments)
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
        .env(
            "CENTRAL_CERT",
            write("server.pem", certificates.server.certificate_pem()),
        )
        .env(
            "CENTRAL_KEY",
            write("server.key", certificates.server.key_pem()),
        )
        .env_remove("KMIP_TRACE")
        .env_remove("KMIP_PROFILE")
        .env(
            "ASAN_OPTIONS",
            if leaks && cfg!(target_os = "linux") {
                "detect_leaks=1"
            } else {
                "detect_leaks=0"
            },
        )
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{name}: {printed}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        server.state.lock().unwrap().stored(),
        0,
        "{name} left objects behind"
    );
    printed
}

/// `examples/policy.c`, which `docs/c/agility.md` shows: a key by recipe,
/// and a DES key refused.
#[test]
fn the_example_of_a_policy_runs() {
    let printed = run_example("policy");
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
}

/// `examples/store.c`: a policy in a folder, changed while the program
/// runs; a stricter version is put in force, a mistaken one is reported and
/// the previous one stays.
#[test]
fn the_example_of_a_store_runs() {
    let printed = run_example("store");
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 6, "{printed}");
    let applied = "the store put a new version of payments in force";
    let made = |line: &str| {
        line.starts_with("made ") && line.ends_with(" as the recipe payments-dek says")
    };
    assert!(
        lines[0] == applied && made(lines[1]) && lines[2] == applied,
        "{printed}"
    );
    assert!(
        lines[3].starts_with("refused, as the new version says: ") && lines[3].contains("ChaCha20"),
        "{printed}"
    );
    assert!(
        lines[4].starts_with("the store says of payments: "),
        "{printed}"
    );
    assert!(made(lines[5]), "{printed}");
}

/// The folder of a central server for the example `name`: the sample
/// policy, given to every program.
fn central_folder(name: &str) -> PathBuf {
    let folder =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("agility-example-{name}-folder"));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    fs::copy(
        crate_dir.join("../../docs/agility/samples/payments.yaml"),
        folder.join("payments.yaml"),
    )
    .unwrap();
    fs::write(
        folder.join("clients.yaml"),
        "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n",
    )
    .unwrap();
    folder
}

/// `examples/policy_check.c`: the program's own KMS, then the central server
/// asking about two connections. The fake server does not say what it is:
/// no recipe is a *yes*.
#[test]
fn the_example_of_a_check_runs() {
    let folder = central_folder("policy_check");
    let printed = run_example_with("policy_check", &[&folder], false);
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 3, "{printed}");
    assert!(
        lines[0].starts_with("this program's KMS: {")
            && lines[0].contains(r#""can":"no""#)
            && lines[0].contains(r#""can":"unknown""#),
        "{printed}"
    );
    assert!(
        lines[1].contains(r#""name":"main""#) && lines[1].contains(r#""name":"backup""#),
        "{printed}"
    );
    assert_eq!(lines[2], "trouble: yes");
}

/// `examples/central.c`: a central server and a store of the same program,
/// a key by recipe, a new version pushed and in force. Without the leak
/// checker: the server does not wait for the threads of its connections,
/// which may still hold what they read when the example ends.
#[test]
fn the_example_of_a_central_server_runs() {
    let printed = run_example_with("central", &[&central_folder("central")], false);
    let lines: Vec<&str> = printed.lines().collect();
    assert!(
        lines[0].starts_with("the central server listens on 127.0.0.1:"),
        "{printed}"
    );
    assert!(
        lines[1].starts_with("made ") && lines[1].ends_with(" as the recipe says"),
        "{printed}"
    );
    assert_eq!(lines[2], "the server pushed 1 new version(s)", "{printed}");
    assert!(
        lines[3].starts_with("refused, as the new version says: ") && lines[3].contains("ChaCha20"),
        "{printed}"
    );
    assert_eq!(lines[4], "what the server knows:", "{printed}");
    assert!(printed.contains("\"payments\""), "{printed}");
}

/// The shared libraries, as `-l` flags.
fn shared(library: &Path) -> Vec<String> {
    vec![
        "-L".into(),
        library.display().to_string(),
        format!("-Wl,-rpath,{}", library.display()),
        "-lkmipkit_agility_c".into(),
        "-lkmipkit_c".into(),
        "-lpthread".into(),
    ]
}

/// The store from C (`tests/c/store.c`): a folder that changes while the
/// program runs, and the policy "payments" of serial 5, an *Opaque Object*
/// of the fake server, read through the store's own connection.
#[test]
fn the_store() {
    use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};

    let library = library_dir();
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let mut admin = kmipkit::Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config())
        .version(kmipkit::Version::V2_1)
        .connect()
        .unwrap();
    let policy = "format: 1\nname: payments\nserial: 5\nrules:\n  - rule: no-des\n    \
                  field: Cryptographic Algorithm\n    deny: [DES]\n";
    admin
        .register(ManagedObject::OpaqueObject(OpaqueObject {
            opaque_data_type: 0x8000_0001,
            opaque_data_value: policy.as_bytes().to_vec().into(),
        }))
        .name("payments")
        .send()
        .unwrap();

    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agility-store");
    let folder = directory.join("policies");
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    let write = |file: &str, contents: Vec<u8>| {
        let path = directory.join(file);
        fs::write(&path, contents).unwrap();
        path
    };
    let program = directory.join("store");
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    compile(
        &crate_dir.join("tests/c/store.c"),
        &program,
        &shared(&library),
    );
    let output = Command::new(&program)
        // The library's logs, as the environment asks.
        .env("KMIPKIT_LOG", "info")
        .env_remove("KMIPKIT_LOG_FILE")
        .env("KMIP_TEST_FOLDER", &folder)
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
        "store.c failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "store: ok\n");
    let logs = String::from_utf8_lossy(&output.stderr);
    assert!(
        logs.contains("kmipkit_agility_c: conn=- call=- logs at info"),
        "{logs}"
    );
}

/// The central server from C (`tests/c/central.c`), with a store of the
/// same program connected to it, and a KMS that says it is a product the
/// verification measured.
#[test]
fn the_central_server() {
    use kmipkit::protocol::operations::ServerInformation;

    let library = library_dir();
    let certificates = Certificates::new();
    let kms = servers::serve(&certificates, 0);
    kms.state.lock().unwrap().server_information = Some(ServerInformation {
        server_name: Some("Cosmian KMS".into()),
        server_version: Some("5.30.0".into()),
        ..ServerInformation::default()
    });
    kms.state.lock().unwrap().vendor_identification = Some("cosmian".into());
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agility-central");
    let folder = directory.join("policies");
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    let write = |file: &str, contents: Vec<u8>| {
        let path = directory.join(file);
        fs::write(&path, contents).unwrap();
        path
    };
    let program = directory.join("central");
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    compile(
        &crate_dir.join("tests/c/central.c"),
        &program,
        &shared(&library),
    );
    let output = Command::new(&program)
        .env("KMIP_TEST_FOLDER", &folder)
        .env("KMIP_TEST_PORT", kms.port.to_string())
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
            "KMIP_TEST_SERVER_CERT",
            write("server.pem", certificates.server.certificate_pem()),
        )
        .env(
            "KMIP_TEST_SERVER_KEY",
            write("server.key", certificates.server.key_pem()),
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
        "central.c failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "central: ok\n");
}
