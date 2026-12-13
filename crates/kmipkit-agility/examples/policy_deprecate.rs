//! Deprecating a policy, and restoring it: whoever administers the
//! central server writes a new version that says `deprecated: true`
//! (`kmipkit_agility::deprecate`, or `kmipkit-agility-server deprecate`);
//! the program stops applying it, its recipes are gone, and the server's
//! status says where the program stands. Nothing is deleted:
//! `restore` brings it back as it was.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_deprecate
//! ```
//!
//! The variables of `policy_central`: those of every example, and
//! `CENTRAL_CERT` and `CENTRAL_KEY`, the central server's certificate for
//! `localhost` and its key, signed by the authority of `KMIP_CA`.

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use kmipkit::Client;
use kmipkit::transport::listener::ListenerConfig;
use kmipkit::transport::tls::TlsConfig;
use kmipkit_agility::{CentralServer, Change, ChangeKind, Mode, Source, Store};

const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

fn main() -> ExitCode {
    let folder = std::env::temp_dir().join(common::unique_name("deprecate"));
    let outcome = run(&folder);
    let _ = std::fs::remove_dir_all(&folder);
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn variable(name: &str) -> Result<String, String> {
    common::variable(name).ok_or_else(|| format!("{name} is not set"))
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(folder)?;
    std::fs::write(folder.join("payments.yaml"), PAYMENTS)?;
    std::fs::write(
        folder.join("clients.yaml"),
        "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n",
    )?;
    let listener = ListenerConfig::new()
        .identity_files(variable("CENTRAL_CERT")?, variable("CENTRAL_KEY")?)
        .ca_file(variable("KMIP_CA")?);
    let server = CentralServer::builder(folder, listener)
        .address("127.0.0.1:0")
        .every(Duration::from_millis(200))
        .start()?;
    let port = server.local_addr().port();
    let tls = TlsConfig::new()
        .ca_file(variable("KMIP_CA")?)
        .identity_files(variable("KMIP_CERT")?, variable("KMIP_KEY")?);
    let store = Store::builder(Source::central(move || {
        Client::builder("localhost")
            .port(port)
            .tls(tls.clone())
            .connect()
    }))
    .build();
    let guard = store.guard(Mode::Enforce)?;
    let (told, changes) = mpsc::channel();
    store.on_change(move |change| {
        let _ = told.send(change.clone());
    });
    let mut client = common::builder().request_hook(guard.hook()).connect()?;
    let key = guard.create_key(&mut client, "payments-dek", &common::unique_name("dek"))?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );
    common::retire(&mut client, &key.unique_identifier);

    // Deprecated: a new version of the file, serial raised, with
    // deprecated: true; its rules and recipes stay in it.
    let written = kmipkit_agility::deprecate(folder, "payments", None)?;
    println!("{}: deprecated", written.display());
    expect(&changes, ChangeKind::Deprecated)?;
    match guard.create_key(&mut client, "payments-dek", &common::unique_name("dek")) {
        Err(kmipkit::Error::Refused(why)) => println!("refused: {why}"),
        Err(other) => return Err(other.into()),
        Ok(made) => {
            common::retire(&mut client, &made.unique_identifier);
            return Err("a recipe of a deprecated policy was used".into());
        }
    }
    std::thread::sleep(Duration::from_millis(500));
    print!("{}", server.status());

    // Restored: the next version, as it was.
    kmipkit_agility::restore(folder, "payments", None)?;
    expect(&changes, ChangeKind::Applied)?;
    let key = guard.create_key(&mut client, "payments-dek", &common::unique_name("dek"))?;
    println!("made {} again", key.unique_identifier);
    common::retire(&mut client, &key.unique_identifier);
    Ok(())
}

/// Waits for the store to tell a change of `kind`.
fn expect(changes: &Receiver<Change>, kind: ChangeKind) -> Result<(), Box<dyn std::error::Error>> {
    let change = changes.recv_timeout(Duration::from_secs(10))?;
    println!("the store: {:?} {:?}", change.policy, change.kind);
    if change.kind != kind {
        return Err(format!("expected {kind:?}: {}", change.message).into());
    }
    Ok(())
}
