//! `kmipkit-probe`: measures what a KMIP server needs beyond the standard
//! and writes its profile and a report, leaving nothing of its own on the
//! server. `kmipkit-probe --help` lists the options; `docs/probe.md` is the
//! guide.
//!
//! Ctrl-C or SIGTERM stops the measuring and runs the cleanup; a second one
//! ends the process at once (the ledger then lets `--cleanup` finish).

mod logs;

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::{env, fs};

use kmipkit_probe::options::{self, Cli, Command};
use kmipkit_probe::{Exit, LedgerFile, Progress, Transcript};

fn main() -> ExitCode {
    logs::from_environment("kmipkit-probe");
    let command = match options::parse(env::args().skip(1), |name| env::var(name).ok()) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("kmipkit-probe: {error}");
            return ExitCode::from(1);
        }
    };
    let result = match command {
        Command::Help(text) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        Command::Probe(cli) => probe(cli),
        Command::Cleanup(cli) => cleanup(cli),
        _ => Err("this command is not known".into()),
    };
    match result {
        Ok(exit) => ExitCode::from(exit.code() as u8),
        Err(error) => {
            eprintln!("kmipkit-probe: {error}");
            ExitCode::from(1)
        }
    }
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

fn probe(mut cli: Cli) -> Result<Exit, String> {
    fs::create_dir_all(&cli.out).map_err(|error| format!("{}: {error}", cli.out.display()))?;
    if let Some(path) = &cli.replay {
        let text =
            fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        cli.options.replay =
            Some(Transcript::parse(&text).map_err(|error| format!("{}: {error}", path.display()))?);
    }
    let run = cli.run.clone().unwrap_or_else(kmipkit_probe::new_run_id);
    cli.options.run_id = Some(run.clone());
    cli.options.record = cli.transcript.is_some();
    if cli.options.replay.is_none() {
        cli.options.ledger = Some(cli.out.join(kmipkit_probe::ledger_file(&run)));
    }
    cli.options.stop = Some(stop_on_signals()?);
    // How far it is, where a person is looking.
    let shown = std::io::stderr().is_terminal();
    if shown {
        cli.options.progress = Some(Progress::new(|number, what| {
            let what: String = what.chars().filter(|c| !c.is_control()).take(60).collect();
            eprint!("\r  request {number}: {what:<60}");
        }));
    }
    println!("kmipkit-probe: run {run} against {}", cli.options.host);

    let probe = kmipkit_probe::run(&cli.options);
    if shown {
        eprint!("\r{:<80}\r", "");
    }

    let name = slug(&format!(
        "{} {}",
        probe
            .identity
            .server_name
            .clone()
            .or_else(|| probe.identity.vendor_identification.clone())
            .unwrap_or_default(),
        probe.identity.server_version.clone().unwrap_or_default()
    ));
    let write = |file: &Path, text: &str| {
        fs::write(file, text).map_err(|error| format!("{}: {error}", file.display()))
    };
    for finding in &probe.findings {
        println!("  {:<22} {}", finding.setting, finding.outcome.describe());
    }
    for checked in &probe.objects {
        println!(
            "  object {} ({}): {}",
            checked.made.id,
            checked.made.name,
            match &checked.remains {
                kmipkit_probe::Remains::Nothing => "gone".to_string(),
                kmipkit_probe::Remains::DestroyedRecord(_) =>
                    "destroyed; the server keeps a record".into(),
                kmipkit_probe::Remains::Unusable(_) => "destroyed; nothing usable".into(),
                kmipkit_probe::Remains::Left(why) => format!("MAY STILL BE USABLE: {why}"),
                _ => "see the report".into(),
            }
        );
    }
    if let Some(profile) = &probe.profile {
        let path = cli.out.join(format!("{name}-profile.yaml"));
        write(&path, profile)?;
        println!("profile written to {}", path.display());
    }
    let path = cli.out.join(format!("{name}-report.md"));
    write(&path, &probe.report)?;
    println!("report written to {}", path.display());
    if let (Some(path), Some(transcript)) = (&cli.transcript, &probe.transcript) {
        write(path, &transcript.text())?;
        println!("transcript written to {}", path.display());
    }
    if let Some(mismatch) = &probe.replay_mismatch {
        eprintln!("kmipkit-probe: the run differs from the transcript: {mismatch}");
        return Ok(Exit::Failed);
    }
    for problem in &probe.problems {
        eprintln!("kmipkit-probe: {problem}");
    }
    Ok(probe.exit)
}

fn cleanup(mut cli: Cli) -> Result<Exit, String> {
    cli.options.stop = None;
    let mut ledgers = Vec::new();
    match &cli.run {
        Some(run) => {
            let path = cli.out.join(kmipkit_probe::ledger_file(run));
            let mut ledger = LedgerFile::of_run(run);
            if path.exists() {
                let file = LedgerFile::read(&path)?;
                // The names the ledger has were asked for; the others may
                // have been.
                ledger.possible.retain(|name| {
                    !file.names.contains(name) && !file.objects.iter().any(|(_, of)| of == name)
                });
                ledger.server = file.server;
                ledger.names = file.names;
                ledger.objects = file.objects;
            }
            ledgers.push((path, ledger));
        }
        None => {
            let entries = fs::read_dir(&cli.out)
                .map_err(|error| format!("{}: {error}", cli.out.display()))?;
            let mut paths: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| {
                            name.starts_with("kmipkit-probe-") && name.ends_with(".ledger")
                        })
                })
                .collect();
            paths.sort();
            for path in paths {
                let ledger = LedgerFile::read(&path)?;
                // A run whose own cleanup ended with nothing left needs none.
                if !ledger.clean {
                    ledgers.push((path, ledger));
                }
            }
            if ledgers.is_empty() {
                println!(
                    "kmipkit-probe: every ledger in {} says its run left nothing; --run ID looks again",
                    cli.out.display()
                );
                return Ok(Exit::Done);
            }
        }
    }
    if ledgers.is_empty() {
        return Err(format!(
            "no ledger (kmipkit-probe-<run>.ledger) in {}; --run ID names the run",
            cli.out.display()
        ));
    }
    let mut exit = Exit::Done;
    for (path, ledger) in ledgers {
        println!(
            "kmipkit-probe: cleanup of run {} ({})",
            ledger.run,
            path.display()
        );
        let cleanup = kmipkit_probe::cleanup(&cli.options, &ledger);
        for checked in &cleanup.objects {
            println!(
                "  object {} ({}): {}",
                checked.made.id, checked.made.name, checked.destroy
            );
        }
        for problem in &cleanup.problems {
            eprintln!("kmipkit-probe: {problem}");
        }
        let report = cli
            .out
            .join(format!("kmipkit-probe-{}-cleanup.md", ledger.run));
        fs::write(&report, &cleanup.report)
            .map_err(|error| format!("{}: {error}", report.display()))?;
        println!("report written to {}", report.display());
        if cleanup.exit == Exit::Done {
            if path.exists() {
                LedgerFile::mark_clean(&path)?;
            }
        } else {
            exit = Exit::Failed;
        }
    }
    Ok(exit)
}

/// A file name from what the server says of itself: letters, digits, dots
/// and hyphens, as `kmipkit-verify` names its report.
fn slug(name: &str) -> String {
    let mut slug = String::new();
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches(|c| c == '-' || c == '.');
    if slug.is_empty() {
        "kmip-server".into()
    } else {
        slug.chars().take(80).collect()
    }
}
