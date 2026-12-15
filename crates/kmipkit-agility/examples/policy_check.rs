//! Whether a KMS can make the keys of a policy, before the policy is
//! published: asked by the program of its own KMS, and by a central server
//! of the KMSs each program registered. The KMS is sent a *Query* and
//! nothing else, and no program applies the policy.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_check
//! ```
//!
//! The variables of `policy_central`: those of every example, and
//! `CENTRAL_CERT` and `CENTRAL_KEY`, the central server's certificate for
//! `localhost` and its key, signed by the authority of `KMIP_CA`.

mod central;
#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use kmipkit_agility::{CentralServer, Policy};

/// The policy in force, and the one its author thinks of publishing.
const PAYMENTS: &str = include_str!("../../../docs/agility/samples/payments.yaml");
const NEXT: &str = "format: 1
name: next
recipes:
  next-dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  next-legacy:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: Twofish, Cryptographic Length: 256}
  next-signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
";

fn main() -> ExitCode {
    central::in_folder("check", run)
}

fn run(folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    // Without a central server: the KMS of this program.
    let mut client = common::builder().connect()?;
    let report = Policy::from_yaml(NEXT)?.check(&mut client)?;
    for recipe in &report.recipes {
        println!("{}: {}, {}", recipe.recipe, recipe.can, recipe.why);
    }

    // A central server, and a program that listens to it and says which of
    // its KMSs may be checked: here two names for one KMS.
    std::fs::create_dir_all(folder)?;
    std::fs::write(folder.join("payments.yaml"), PAYMENTS)?;
    std::fs::write(
        folder.join("clients.yaml"),
        "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n",
    )?;
    let server = CentralServer::builder(folder, central::listener()?)
        .address("127.0.0.1:0")
        .start()?;
    let (store, guard, _changes) = central::listen(server.local_addr().port())?;
    for name in ["main", "backup"] {
        store.check_with(name, || common::builder().connect());
    }
    central::wait_listening(&server)?;

    // What `kmipkit-agility-server check` shows.
    for answer in server.check(NEXT, "*", Duration::from_secs(30))? {
        print!("{answer}");
        println!("trouble: {}", answer.has_trouble());
    }
    let in_force: Vec<String> = guard.policies().iter().map(|p| p.name().into()).collect();
    println!("in force: {in_force:?}");
    Ok(())
}
