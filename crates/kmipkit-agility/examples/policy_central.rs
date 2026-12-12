//! A central server of policies and a program that listens to it: the
//! server reads the policies from a folder of its own and pushes each new
//! version to the program, which puts it in force and answers; the server
//! keeps the answer. The keys are still made on the KMS, as the policy says.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_central
//! ```
//!
//! Besides the variables of every example (`KMIP_HOST`, `KMIP_CA`,
//! `KMIP_CERT`, `KMIP_KEY`...), for the KMS: `CENTRAL_CERT` and
//! `CENTRAL_KEY`, the central server's certificate for `localhost` and its
//! key, signed by the authority of `KMIP_CA`, which also signed the
//! program's certificate (`KMIP_CERT`). The test server's folder has them
//! all: `server.pem`, `server.key`, `ca.pem`, `client.pem`, `client.key`.

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use kmipkit::spec::CryptographicAlgorithm;
use kmipkit::transport::listener::ListenerConfig;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};
use kmipkit_agility::{Answer, CentralServer, Change, ChangeKind, Mode, Source, Store};

/// The first version: the sample policy.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");

fn main() -> ExitCode {
    // The central server's folder; a real one is given its own.
    let folder = std::env::temp_dir().join(common::unique_name("central"));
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
    replace(folder, PAYMENTS)?;
    // Which policies each program is given, by the Common Name of its
    // certificate: here, every program is given payments.
    std::fs::write(
        folder.join("clients.yaml"),
        "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n",
    )?;

    // 1. The central server: its certificate, the authority the programs'
    //    certificates are signed by, and its folder. It reads the folder
    //    every second; port 0 is any free port.
    let listener = ListenerConfig::new()
        .identity_files(variable("CENTRAL_CERT")?, variable("CENTRAL_KEY")?)
        .ca_file(variable("KMIP_CA")?);
    let server = CentralServer::builder(folder, listener)
        .address("127.0.0.1:0")
        .start()?;
    let port = server.local_addr().port();
    println!("the central server listens on port {port}");

    // 2. The program: a store of the central server, which reads each
    //    policy from it and listens to what it pushes, on a connection of
    //    its own.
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
    // The client of the KMS, which the policy guards.
    let mut client = common::builder().request_hook(guard.hook()).connect()?;
    let name = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(&mut client, "payments-dek", &name)?;
    println!("made {} as the recipe says", key.unique_identifier);
    common::retire(&mut client, &key.unique_identifier);

    // 3. Whoever administers the policies writes a new version, which
    //    also refuses ChaCha20, in the server's folder. The server reads
    //    it within a second and pushes it; the program has not changed.
    let next = PAYMENTS
        .replace("serial: 1", "serial: 2")
        .replace("[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]");
    replace(folder, &next)?;
    wait(&changes)?;
    match client
        .create_symmetric_key(CryptographicAlgorithm::ChaCha20, 256)
        .name(common::unique_name("chacha"))
        .send()
    {
        Err(Error::Refused(reason)) => println!("refused, as the new version says: {reason}"),
        Err(other) => return Err(other.into()),
        Ok(created) => {
            common::retire(&mut client, &created.unique_identifier);
            return Err("the new version did not refuse ChaCha20".into());
        }
    }

    // 4. What the server knows of the program: who it is, and what it
    //    answered for the version it was sent.
    let version = server
        .policies()
        .into_iter()
        .find(|(policy, _)| policy == "payments")
        .map(|(_, id)| id)
        .ok_or("the server gives no policy payments")?;
    for _ in 0..100 {
        for report in server.clients() {
            if let Some(delivery) = report
                .deliveries
                .iter()
                .find(|delivery| delivery.object == version)
            {
                println!(
                    "the server: {} answered {:?} for {}",
                    report.identity, delivery.answer, delivery.object
                );
                return match delivery.answer {
                    Answer::Applied => Ok(()),
                    _ => Err("the program did not put the version in force".into()),
                };
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("the server has no answer of the program".into())
}

/// Puts a new version of the policy in the folder as a whole: written to
/// a file of its own, then renamed over the old one.
fn replace(folder: &Path, text: &str) -> std::io::Result<()> {
    let temporary = folder.join(".payments.yaml.new");
    std::fs::write(&temporary, text)?;
    std::fs::rename(temporary, folder.join("payments.yaml"))
}

/// Waits for the store to tell what it did with the version pushed.
fn wait(changes: &Receiver<Change>) -> Result<(), Box<dyn std::error::Error>> {
    let change = changes.recv_timeout(Duration::from_secs(10))?;
    match change.kind {
        ChangeKind::Applied => println!(
            "the server pushed a new version of {:?}, now in force",
            change.policy
        ),
        _ => return Err(format!("the store says: {}", change.message).into()),
    }
    Ok(())
}
