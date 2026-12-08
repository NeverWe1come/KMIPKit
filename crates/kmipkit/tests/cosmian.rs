//! Everything Cosmian KMS 5.30.0 says it does over KMIP, tried with this
//! library, and the result written as a report.
//!
//! The test is ignored unless asked for, because it needs the server (see
//! `docs/interop.md` for the variables):
//!
//! ```text
//! C=/path/to/cosmian-kms/certs
//! KMIPKIT_INTEROP_HOST=localhost KMIPKIT_INTEROP_CA=$C/ca.crt \
//! KMIPKIT_INTEROP_CERT=$C/client.crt KMIPKIT_INTEROP_KEY=$C/client.key \
//! cargo test -p kmipkit --test cosmian -- --ignored --nocapture
//! ```
//!
//! One run tries every check in KMIP 2.0 and 2.1 over the three ways the
//! server listens: TTLV over TLS (`KMIPKIT_INTEROP_TLS_PORT`, 5696), and TTLV
//! and JSON over HTTPS (`KMIPKIT_INTEROP_HTTPS_PORT`, 9998, at
//! `KMIPKIT_INTEROP_HTTPS_PATH`, `/kmip`). `KMIPKIT_INTEROP_VERSION` and
//! `KMIPKIT_INTEROP_ENCODING` (`ttlv`, `json`) narrow the run to one of
//! them, and
//! `KMIPKIT_INTEROP_ONLY` to the rows whose name contains its value; the
//! report is only written by a complete run. `KMIPKIT_INTEROP_VERBOSE` prints
//! the checks that pass too.
//!
//! Every check is tried two ways. First the standard way: the library as it
//! is by default, which is what KMIP says and nothing else. If that does not
//! pass, the flexible way: with the options the library has to adapt to a
//! server (enumerations in hexadecimal in JSON, unreadable attributes kept
//! instead of failing, Cosmian's own items by name). A check that passes
//! either way passes, and the report says which; only one that fails both
//! ways fails.
//!
//! A check never stops the run: its outcome is recorded (pass, the server
//! refuses, the library fails, the result is wrong) and the next one starts.
//! Every object a check creates has a name starting with `kmipkit-interop-`
//! and is destroyed when the check ends.
//!
//! The report, `docs/interop/cosmian-kms-5.30.0-results.md`, compares the
//! outcomes with what the server's documentation claims, which
//! `cosmian/claims.rs` holds as data.

#[path = "cosmian/algorithms.rs"]
mod algorithms;
#[path = "cosmian/attributes.rs"]
mod attributes;
#[path = "cosmian/claims.rs"]
mod claims;
#[path = "cosmian/harness.rs"]
mod harness;
#[path = "cosmian/kit.rs"]
mod kit;
#[path = "cosmian/local.rs"]
mod local;
#[path = "cosmian/messages.rs"]
mod messages;
#[path = "cosmian/objects.rs"]
mod objects;
#[path = "cosmian/operations.rs"]
mod operations;
#[path = "cosmian/report.rs"]
mod report;

use std::path::Path;

use harness::{Config, Session, Way, variable};
use kmipkit::spec::QueryFunction;

/// Asks the server who it is, for the header of the report.
fn identify(config: Config) -> report::Server {
    let mut client = config
        .connect(Way::Standard)
        .expect("the server accepts the connection");
    let mut server = report::Server::default();
    if let Ok(versions) = client.discover_versions().send() {
        let listed: Vec<String> = versions
            .protocol_versions
            .iter()
            .map(|v| format!("{}.{}", v.major, v.minor))
            .collect();
        server.versions = listed.join(", ");
    }
    if let Ok(answer) = client.query([QueryFunction::QueryServerInformation]).send() {
        server.vendor = answer.vendor_identification.unwrap_or_default();
        if let Some(information) = answer.server_information {
            server.name = information.server_name.unwrap_or_default();
            server.version = information.server_version.unwrap_or_default();
        }
    }
    server
}

#[test]
#[ignore = "needs a Cosmian KMS server: see docs/interop.md"]
fn cosmian_kms_does_what_it_claims() {
    let configs = Config::selected();
    assert!(!configs.is_empty(), "no configuration selected");
    let complete = configs.len() == Config::all().len() && variable("ONLY").is_none();
    let server = identify(configs[0]);
    println!("server: {} {}", server.name, server.version);

    let mut records = Vec::new();
    let mut left_behind = Vec::new();
    for config in &configs {
        println!("--- KMIP {} ---", config.label());
        let mut session = Session::new(*config);
        operations::run(&mut session);
        messages::run(&mut session);
        objects::run(&mut session);
        algorithms::run(&mut session);
        attributes::run(&mut session);
        let passed = session
            .records
            .iter()
            .filter(|r| r.outcome.is_pass())
            .count();
        let flexible = session
            .records
            .iter()
            .filter(|r| r.outcome.is_pass() && !r.outcome.is_standard_pass())
            .count();
        println!(
            "{}: {passed} of {} checks pass, {flexible} of them only the flexible way",
            config.label(),
            session.records.len()
        );
        records.append(&mut session.records);
        left_behind.append(&mut session.left_behind);
    }

    let document = report::render(&records, &configs, &server, &left_behind);
    if complete {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/interop");
        std::fs::create_dir_all(&directory).expect("the report directory can be created");
        let path = directory.join("cosmian-kms-5.30.0-results.md");
        std::fs::write(&path, document).expect("the report can be written");
        println!("report written to {}", path.display());
    } else {
        println!("partial run: the report is not written");
    }
    assert!(
        left_behind.is_empty(),
        "objects left on the server: {left_behind:?}"
    );
    // A check that could not even reach the server says nothing about it.
    let unreachable = records
        .iter()
        .filter(
            |r| matches!(&r.outcome, harness::Outcome::Transport { step, .. } if step == "connect"),
        )
        .count();
    assert_eq!(unreachable, 0, "checks that could not connect");
}
