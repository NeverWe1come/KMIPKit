//! The library's logs in a program of the repository: `KMIPKIT_LOG` and
//! `KMIPKIT_LOG_FILE` turn them on, as in a program over the C library
//! (`docs/diagnostics.md`, "The library's logs"). `kmipkit-probe` and
//! `kmipkit-verify` have this module, the second by `#[path]`.

mod environment;

use std::sync::OnceLock;

use environment::Output;
use log::{Log, Metadata, Record};

/// The logger of the program: each line to where the environment said.
struct Logger(OnceLock<Output>);

static LOGGER: Logger = Logger(OnceLock::new());

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if let Some(output) = self.0.get()
            && self.enabled(record.metadata())
        {
            output.write(record, &record.args().to_string());
        }
    }

    fn flush(&self) {}
}

/// Turns the logs on if the environment says so. `program` is the target of
/// the line that says it. What `main` does first.
pub(crate) fn from_environment(program: &str) {
    let Some((level, output)) = environment::read() else {
        return;
    };
    let turned_on = environment::turned_on(level, &output);
    if LOGGER.0.set(output).is_ok() && log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(level);
        log::info!(target: program, "{turned_on}");
    }
}
