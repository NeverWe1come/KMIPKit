//! The command `kmipkit-probe`, whole: it reads the options, measures or
//! cleans up, says on the standard output what it found and writes the
//! files. The program of this crate and the command of every other language
//! (through the C library) are this function, so all of them take the same
//! options and write the same files.
//!
//! It catches no signal: whoever runs it does, and sets `stop`.

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{env, fs};

use crate::options::{self, Cli, Command};
use crate::{Exit, LedgerFile, Progress, Remains, Transcript};

/// Writes a line on the standard output. A reader that went away
/// (`kmipkit-probe | head`) does not end the run before its files are
/// written.
macro_rules! say {
    ($($text:tt)*) => {{
        let _ = writeln!(io::stdout(), $($text)*);
    }};
}

/// The same on the standard error, where the problems go.
macro_rules! complain {
    ($($text:tt)*) => {{
        let _ = writeln!(io::stderr(), "kmipkit-probe: {}", format_args!($($text)*));
    }};
}

/// Runs the command with `arguments` (without the name of the program) and
/// the variables `KMIPKIT_PROBE_*` of the process, and returns the exit code
/// of the process: that of [`Exit`].
///
/// When `stop` becomes true the measuring ends, the cleanup runs and the
/// report is written. The cleanup itself does not end: with `--cleanup`, the
/// run under way is finished and the next ones are left for another time.
pub fn run(arguments: impl IntoIterator<Item = String>, stop: &Arc<AtomicBool>) -> i32 {
    let command = match options::parse(arguments, |name| env::var(name).ok()) {
        Ok(command) => command,
        Err(error) => {
            complain!("{error}");
            return Exit::Failed.code();
        }
    };
    let result = match command {
        Command::Help(text) => {
            let _ = write!(io::stdout(), "{text}");
            return Exit::Done.code();
        }
        Command::Probe(cli) => probe(cli, stop),
        Command::Cleanup(cli) => cleanup(cli, stop),
    };
    match result {
        Ok(exit) => exit.code(),
        Err(error) => {
            complain!("{error}");
            Exit::Failed.code()
        }
    }
}

fn probe(mut cli: Cli, stop: &Arc<AtomicBool>) -> Result<Exit, String> {
    fs::create_dir_all(&cli.out).map_err(|error| format!("{}: {error}", cli.out.display()))?;
    if let Some(path) = &cli.replay {
        let text =
            fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        cli.options.replay =
            Some(Transcript::parse(&text).map_err(|error| format!("{}: {error}", path.display()))?);
    }
    let run = cli.run.clone().unwrap_or_else(crate::new_run_id);
    cli.options.run_id = Some(run.clone());
    cli.options.record = cli.transcript.is_some();
    if cli.options.replay.is_none() {
        cli.options.ledger = Some(cli.out.join(crate::ledger_file(&run)));
    }
    cli.options.stop = Some(Arc::clone(stop));
    // How far it is, where a person is looking.
    let shown = io::stderr().is_terminal();
    if shown {
        cli.options.progress = Some(Progress::new(|number, what| {
            let what: String = what.chars().filter(|c| !c.is_control()).take(60).collect();
            let _ = write!(io::stderr(), "\r  request {number}: {what:<60}");
        }));
    }
    say!("kmipkit-probe: run {run} against {}", cli.options.host);

    let probe = crate::run(&cli.options);
    if shown {
        let _ = write!(io::stderr(), "\r{:<80}\r", "");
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
        say!("  {:<22} {}", finding.setting, finding.outcome.describe());
    }
    for checked in &probe.objects {
        say!(
            "  object {} ({}): {}",
            checked.made.id,
            checked.made.name,
            match &checked.remains {
                Remains::Nothing => "gone".to_string(),
                Remains::DestroyedRecord(_) => "destroyed; the server keeps a record".into(),
                Remains::Unusable(_) => "destroyed; nothing usable".into(),
                Remains::Left(why) => format!("MAY STILL BE USABLE: {why}"),
            }
        );
    }
    if let Some(profile) = &probe.profile {
        let path = cli.out.join(format!("{name}-profile.yaml"));
        write(&path, profile)?;
        say!("profile written to {}", path.display());
    }
    let path = cli.out.join(format!("{name}-report.md"));
    write(&path, &probe.report)?;
    say!("report written to {}", path.display());
    if let (Some(path), Some(transcript)) = (&cli.transcript, &probe.transcript) {
        write(path, &transcript.text())?;
        say!("transcript written to {}", path.display());
    }
    if let Some(mismatch) = &probe.replay_mismatch {
        complain!("the run differs from the transcript: {mismatch}");
        return Ok(Exit::Failed);
    }
    for problem in &probe.problems {
        complain!("{problem}");
    }
    Ok(probe.exit)
}

fn cleanup(cli: Cli, stop: &AtomicBool) -> Result<Exit, String> {
    let mut ledgers = Vec::new();
    match &cli.run {
        Some(run) => {
            let path = cli.out.join(crate::ledger_file(run));
            let file = path.exists().then_some(path.as_path());
            let ledger = LedgerFile::to_clean(file, Some(run))?;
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
                say!(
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
        if stop.load(Ordering::SeqCst) {
            complain!(
                "told to stop: the run {} was not cleaned up; `--cleanup` does it",
                ledger.run
            );
            exit = Exit::Failed;
            continue;
        }
        say!(
            "kmipkit-probe: cleanup of run {} ({})",
            ledger.run,
            path.display()
        );
        let cleanup = crate::cleanup(&cli.options, &ledger);
        for checked in &cleanup.objects {
            say!(
                "  object {} ({}): {}",
                checked.made.id,
                checked.made.name,
                checked.destroy
            );
        }
        for problem in &cleanup.problems {
            complain!("{problem}");
        }
        let report = cli
            .out
            .join(format!("kmipkit-probe-{}-cleanup.md", ledger.run));
        fs::write(&report, &cleanup.report)
            .map_err(|error| format!("{}: {error}", report.display()))?;
        say!("report written to {}", report.display());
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
