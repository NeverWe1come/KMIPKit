//! `kmipkit-probe`: measures what a KMIP server needs beyond the standard
//! and writes its profile and a report, leaving nothing of its own on the
//! server. `kmipkit-probe --help` lists the options; `docs/probe.md` is the
//! guide.
//!
//! Ctrl-C or SIGTERM stops the measuring and runs the cleanup; a second one
//! ends the process at once (the ledger then lets `--cleanup` finish).

mod logs;

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

fn main() -> ExitCode {
    logs::from_environment("kmipkit-probe");
    let code = match stop_on_signals() {
        Ok(stop) => kmipkit_probe::command::run(std::env::args().skip(1), &stop),
        Err(error) => {
            eprintln!("kmipkit-probe: {error}");
            1
        }
    };
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

/// Ctrl-C and SIGTERM set the flag the run looks at; a second one ends the
/// process.
fn stop_on_signals() -> Result<Arc<AtomicBool>, String> {
    use signal_hook::consts::{SIGINT, SIGTERM};
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM] {
        signal_hook::flag::register_conditional_shutdown(signal, 1, Arc::clone(&stop))
            .and_then(|_| signal_hook::flag::register(signal, Arc::clone(&stop)))
            .map_err(|error| format!("cannot catch signal {signal}: {error}"))?;
    }
    Ok(stop)
}
