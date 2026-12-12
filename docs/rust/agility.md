# Crypto-agility in Rust

Part of the [Rust guide](../rust.md). The crate `kmipkit-agility` applies a
policy kept outside the program to every request a client sends, and makes
keys as the policy's recipes say. What a policy says and how it is applied,
in every language: [Crypto-agility](../agility.md). The format of a policy:
[its reference](../agility/policy-format.md).

```toml
[dependencies]
kmipkit = "0.4"
kmipkit-agility = { path = "crates/kmipkit-agility" }
```

The crate is not on crates.io yet: it comes from the repository until its
first release. Its feature `tokio` adds `Guard::create_key_async`, for the
asynchronous client.

## The pieces

| Item | What it is |
|---|---|
| `Policy::from_file(path)`, `Policy::from_yaml(text)` | Reads a policy and checks it whole. Fails with `PolicyError::Io` if the file cannot be read, and `PolicyError::Invalid(problem)` if it is not a valid policy: `problem` has the line, the column, the key and why. |
| `Guard::new(policy, mode)` | A policy applied as `mode` says: `Mode::Enforce`, `Mode::Warn` (every rule is reported, past a refusal) or `Mode::Off` (`Mode::default()`). A clone of a guard is the same guard. |
| `guard.hook()` | The function to give to `ClientBuilder::request_hook`, or `Client::set_request_hook`: every request of the client goes through the policy. |
| `guard.create_key(&mut client, recipe, name)` | Makes the key `recipe` says, named `name`: a *Create* or a *Create Key Pair*. For a key pair, the private key is named `name` and the public key `name` with `PUBLIC_SUFFIX` (`-public`) after it: names are unique on a server. Returns `Created`, with `unique_identifier` and, for a key pair, `public_key`. `create_key_async` does the same with `kmipkit::aio::Client`. |
| `guard.on_finding(function)` | Calls `function` with every `Finding`: what a rule refused, warned of or filled in, of which policy, in which operation, and whether it was enforced (not in warn mode, nor a field filled in a request that was refused). A call's `preview` and `validate` ask the guard too, so what they would send is reported. On the thread that sends the request, before it is sent: it must be quick. |
| `guard.set_policy(policy)`, `guard.set_mode(mode)` | Change the policy or the mode for the requests sent from now on. |
| `guard.policy()`, `guard.mode()` | The policy and the mode in force. |
| `guard.decide(&message)` | What the policy says of one request message, as the hook answers: `Verdict::Send`, `Verdict::Refuse(reason)` or `Verdict::Fill(message)`. To try a policy on a message without a client. |
| `policy.recipe(name)`, `policy.recipes()` | The recipes: what each `makes` (`Makes::Object(object_type)` or `Makes::KeyPair`) and its attributes, as items. |

A refusal is the library's `Error::Refused(reason)`, of kind
`ErrorKind::Refused`: nothing was sent, and the reason names the policy,
the rule and what it found:

```text
policy "payments", rule "no-des": Cryptographic Algorithm DES is denied: broken algorithms are not used for new keys
```

`create_key` with a recipe the policy does not have fails the same way,
before anything is sent. An attribute of the recipe the connection's KMIP
version does not have fails with `Error::InvalidRequest`, also before
anything is sent.

What the policy does is logged with the `log` facade under the target
`kmipkit_agility::LOG_TARGET`, `kmipkit::agility`: refusals and warnings at
`warn`, fields filled in at `info`.

## Making keys by recipe, and a refusal

The program asks for a "payments-dek" of the policy
[`payments.yaml`](../agility/samples/payments.yaml), and names no
algorithm; a DES key is refused before it leaves. It runs against any
server, and against the
[test server](../../crates/kmipkit/examples/README.md#without-a-kmip-server),
with the same variables as [the examples of the library](../../crates/kmipkit/examples/README.md):

```bash
cargo run -p kmipkit-agility --example policy
```

What it prints against the test server, which names objects `fake-1`,
`fake-2`... in the order it makes them (another server gives its own
identifiers):

```text
made fake-1 as the recipe payments-dek says
refused, as the policy says: policy "payments", rule "no-des": Cryptographic Algorithm DES is denied: broken algorithms are not used for new keys
```

<!-- example: crates/kmipkit-agility/examples/policy.rs -->
```rust
//! Make keys as a policy kept outside the program says, and see the policy
//! refuse what it forbids. The policy is `docs/agility/samples/payments.yaml`:
//! the program asks for a "payments-dek" and names no algorithm; a DES key
//! is refused before the request leaves.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::spec::CryptographicAlgorithm;
use kmipkit::{Client, Error};
use kmipkit_agility::{Guard, Mode, Policy};

/// The policy, from the folder of the samples.
const POLICY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/agility/samples/payments.yaml"
);

fn main() -> ExitCode {
    let policy = match Policy::from_file(POLICY) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let guard = Guard::new(policy, Mode::Enforce);
    // Every request of this client goes through the policy.
    let result = common::builder()
        .request_hook(guard.hook())
        .connect()
        .and_then(|mut client| example(&guard, &mut client));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

fn example(guard: &Guard, client: &mut Client) -> Result<(), Error> {
    // 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
    //    encrypt and decrypt. Its name starts with "payments-", so the rule
    //    "group" puts it in the group "payments" too.
    let name = format!("payments-{}", common::unique_name("dek"));
    let key = guard.create_key(client, "payments-dek", &name)?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );

    // 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
    let legacy = client
        .create_symmetric_key(CryptographicAlgorithm::Des, 64)
        .name(common::unique_name("legacy"))
        .send();
    let outcome = match legacy {
        Err(Error::Refused(reason)) => {
            println!("refused, as the policy says: {reason}");
            Ok(())
        }
        Err(other) => Err(other),
        Ok(created) => {
            eprintln!("the policy did not refuse a DES key");
            common::retire(client, &created.unique_identifier);
            Ok(())
        }
    };
    common::retire(client, &key.unique_identifier);
    outcome
}
```

## Rolling out a stricter policy

A stricter policy is first tried in warn mode, where every request still
goes out and what it would refuse is reported to a function of the
program's; then it is enforced; then it is replaced while the program
runs, as a refresh from outside would:

```bash
cargo run -p kmipkit-agility --example policy_rollout
```

Against the test server, after the program above:

```text
policy strict, rule aes-256: refused (would be, once enforced): Cryptographic Length 128 is not allowed (allowed: at least 256): 128-bit keys are being retired
warn mode: made fake-2
policy strict, rule aes-256: refused: Cryptographic Length 128 is not allowed (allowed: at least 256): 128-bit keys are being retired
enforced: refused: policy "strict", rule "aes-256": Cryptographic Length 128 is not allowed (allowed: at least 256): 128-bit keys are being retired
policy relaxed, rule aes-128-reported: warned: Cryptographic Length 128 is discouraged
policy relaxed: made fake-3
```

<!-- example: crates/kmipkit-agility/examples/policy_rollout.rs -->
```rust
//! Roll out a stricter policy without breaking a running program: first in
//! warn mode, where every request still goes out and what the policy would
//! refuse is reported; then enforced; then replaced while the program runs,
//! as a refresh from outside would.
//!
//! ```text
//! cargo run -p kmipkit-agility --example policy_rollout
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::protocol::Identifier;
use kmipkit::{Client, Error};
use kmipkit_agility::{FindingKind, Guard, Mode, Policy, PolicyError};

/// The stricter policy: symmetric keys of 256 bits only.
const STRICT: &str = "
format: 1
name: strict
rules:
  - rule: aes-256
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}
    reason: 128-bit keys are being retired
";

/// What it is replaced with: 128 bits allowed again, and reported.
const RELAXED: &str = "
format: 1
name: relaxed
rules:
  - rule: aes-128-reported
    operations: [Create]
    field: Cryptographic Length
    warn: 128
";

fn main() -> ExitCode {
    let strict = match Policy::from_yaml(STRICT) {
        Ok(policy) => policy,
        Err(error) => return failed(&error),
    };
    // 1. Warn mode: nothing is refused yet, everything is reported.
    let guard = Guard::new(strict, Mode::Warn);
    guard.on_finding(|finding| {
        let applied = if finding.enforced {
            ""
        } else {
            " (would be, once enforced)"
        };
        let what = match finding.kind {
            FindingKind::Refused => "refused",
            FindingKind::Warned => "warned",
            FindingKind::Filled => "filled in",
            _ => "found",
        };
        println!(
            "policy {}, rule {}: {what}{applied}: {}",
            finding.policy, finding.rule, finding.message
        );
    });
    let result = common::builder()
        .request_hook(guard.hook())
        .connect()
        .and_then(|mut client| example(&guard, &mut client));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

fn failed(error: &PolicyError) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::FAILURE
}

/// An AES key of 128 bits: what the stricter policy retires.
fn short_key(client: &mut Client) -> Result<Identifier, Error> {
    Ok(client
        .create_aes_key(128)
        .name(common::unique_name("aes-128"))
        .send()?
        .unique_identifier)
}

fn example(guard: &Guard, client: &mut Client) -> Result<(), Error> {
    // In warn mode the key is made, and the finding is printed.
    let first = short_key(client)?;
    println!("warn mode: made {first}");
    common::retire(client, &first);

    // 2. Enforced: the same request is refused, and nothing is sent.
    guard.set_mode(Mode::Enforce);
    match short_key(client) {
        Err(Error::Refused(reason)) => println!("enforced: refused: {reason}"),
        Err(other) => return Err(other),
        Ok(made) => {
            eprintln!("the enforced policy did not refuse a 128-bit key");
            common::retire(client, &made);
        }
    }

    // 3. A new policy, put in force while the program runs: the requests
    //    sent from now on follow it.
    match Policy::from_yaml(RELAXED) {
        Ok(relaxed) => guard.set_policy(relaxed),
        Err(error) => {
            eprintln!("error: {error}");
            return Ok(());
        }
    }
    let last = short_key(client)?;
    println!("policy {}: made {last}", guard.policy().name());
    common::retire(client, &last);
    Ok(())
}
```

## With a pool, and with the asynchronous client

The hook is given to the builder, so every client of a pool, and the
asynchronous client, goes through the same guard:

<!-- example: crates/kmipkit-agility/examples/policy_async.rs -->
```rust
//! One guard for a pool of asynchronous clients: the hook is given to the
//! builder, so every client of the pool goes through the same policy, and
//! keys are made by recipe without blocking the thread.
//!
//! ```text
//! cargo run -p kmipkit-agility --features tokio --example policy_async
//! ```

#[path = "../../kmipkit/examples/common/mod.rs"]
mod common;

use std::process::ExitCode;

use kmipkit::Error;
use kmipkit::aio::Pool;
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::spec::{CryptographicAlgorithm, RevocationReasonCode};
use kmipkit_agility::{Guard, Mode, Policy};

const POLICY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/agility/samples/payments.yaml"
);

#[tokio::main]
async fn main() -> ExitCode {
    let policy = match Policy::from_file(POLICY) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let guard = Guard::new(policy, Mode::Enforce);
    // Every client the pool opens asks this guard.
    let pool: Pool = common::builder().request_hook(guard.hook()).pool_async(2);
    match example(&guard, &pool).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => common::report(&error),
    }
}

async fn example(guard: &Guard, pool: &Pool) -> Result<(), Error> {
    let mut client = pool.get().await?;
    let name = format!("payments-{}", common::unique_name("async-dek"));
    let key = guard
        .create_key_async(&mut client, "payments-dek", &name)
        .await?;
    println!(
        "made {} as the recipe payments-dek says",
        key.unique_identifier
    );

    // Another client of the pool: the same policy refuses a DES key.
    let mut other = pool.get().await?;
    match other
        .create_symmetric_key(CryptographicAlgorithm::Des, 64)
        .send()
        .await
    {
        Err(Error::Refused(reason)) => println!("refused: {reason}"),
        Err(error) => eprintln!("error: {error}"),
        Ok(created) => eprintln!("the policy did not refuse {}", created.unique_identifier),
    }

    let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    client.retire(&key.unique_identifier, reason).send().await?;
    Ok(())
}
```
