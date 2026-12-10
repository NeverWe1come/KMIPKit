//! The library's logs: what it does inside, for whoever develops or
//! diagnoses a program. Off unless turned on, by code (`kmip_log_set`) or
//! by the environment (`KMIPKIT_LOG`, `KMIPKIT_LOG_FILE`), read once when
//! the library is first used.
//!
//! The Rust library logs through the `log` facade and never installs a
//! logger; this crate is the program, in Rust's terms, and installs the one
//! that hands each line to C: to the function `kmip_log_set` was given, to
//! the standard error, or to a file.

use std::cell::Cell;
use std::ffi::{CString, c_char, c_void};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Once};
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::logging::{self, LevelFilter};
use log::{Level, Log, Metadata, Record};

use crate::status::{Failure, guard, guard_value, kmip_status};

/// No logs: the default.
pub const KMIP_LOG_OFF: u32 = 0;
/// A call failed: its error, where it comes from, its hint.
pub const KMIP_LOG_ERROR: u32 = 1;
/// What the library tolerated or adjusted: a request sent again, a
/// connection opened again, attributes kept that are not as KMIP defines
/// them.
pub const KMIP_LOG_WARN: u32 = 2;
/// Connections opened and closed, pools, profiles, listeners.
pub const KMIP_LOG_INFO: u32 = 3;
/// Each request and response in short, and the settings in force.
pub const KMIP_LOG_DEBUG: u32 = 4;
/// Each message as text without its secrets, and the steps of the
/// transport.
pub const KMIP_LOG_TRACE: u32 = 5;

/// The function that receives the lines: called with the `context` given
/// with it, the level of the line (`KMIP_LOG_ERROR` to `KMIP_LOG_TRACE`),
/// its target (`"kmipkit::client"`...) and its text, both lent for the call
/// only. It may be called from any thread, also from several at once, and
/// must return: it must not unwind into the library.
pub type kmip_log_function =
    Option<unsafe extern "C" fn(*mut c_void, u32, *const c_char, *const c_char)>;

/// Where the lines go.
#[derive(Clone)]
enum Sink {
    Function {
        function: unsafe extern "C" fn(*mut c_void, u32, *const c_char, *const c_char),
        /// The caller's pointer, as a number: it is only given back.
        context: usize,
    },
    Stderr,
    File(Arc<Mutex<File>>),
}

/// What comes before the hint in the line of a failure (`Hint` of
/// `crates/kmipkit/src/logging.rs`); the bindings look for it too.
const HINT: &str = "; hint: ";

impl Sink {
    /// Where the lines go, for the line that says so.
    fn describe(&self) -> &'static str {
        match self {
            Sink::Function { .. } => "the program's function",
            Sink::Stderr => "the standard error",
            Sink::File(_) => "the file KMIPKIT_LOG_FILE names",
        }
    }
}

struct State {
    level: LevelFilter,
    sink: Sink,
    /// How many lines are being given to a function right now.
    in_flight: usize,
}

static STATE: Mutex<State> = Mutex::new(State {
    level: LevelFilter::Off,
    sink: Sink::Stderr,
    in_flight: 0,
});

/// Signalled when a line given to a function returns.
static RETURNED: Condvar = Condvar::new();

thread_local! {
    /// Whether this thread is in the function lines are given to: a line
    /// it logs then is dropped, and `kmip_log_set` from it does not wait
    /// for itself.
    static IN_FUNCTION: Cell<bool> = const { Cell::new(false) };
}

fn state() -> MutexGuard<'static, State> {
    // The state is a level and a destination: consistent even if a thread
    // panicked while holding it.
    STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Logger;

static LOGGER: Logger = Logger;

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) || IN_FUNCTION.with(Cell::get) {
            return;
        }
        let sink = {
            let mut state = state();
            if record.level() > state.level {
                return;
            }
            if matches!(state.sink, Sink::Function { .. }) {
                state.in_flight += 1;
            }
            state.sink.clone()
        };
        let text = record.args().to_string();
        // The hint at the end of a failure names what a C program knows, as
        // an error's does. Nothing else is touched: the rest may be the
        // server's words.
        let text = match text.rsplit_once(HINT) {
            Some((failure, hint)) if record.level() == log::Level::Error => {
                format!("{failure}{HINT}{}", crate::status::in_c(hint))
            }
            _ => text,
        };
        match sink {
            Sink::Function { function, context } => {
                let target = c_text(record.target());
                let text = c_text(&text);
                IN_FUNCTION.with(|inside| inside.set(true));
                // SAFETY: the function and its context are what the caller
                // gave `kmip_log_set`, which says they stay valid until it
                // is called again; the texts live for the call.
                unsafe {
                    function(
                        context as *mut c_void,
                        level_number(record.level()),
                        target.as_ptr(),
                        text.as_ptr(),
                    )
                };
                IN_FUNCTION.with(|inside| inside.set(false));
                state().in_flight -= 1;
                RETURNED.notify_all();
            }
            Sink::Stderr => {
                let line = line(record, &text);
                let _ = std::io::stderr().lock().write_all(line.as_bytes());
            }
            Sink::File(file) => {
                let line = line(record, &text);
                let mut file = file.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let _ = file.write_all(line.as_bytes());
            }
        }
    }

    fn flush(&self) {}
}

/// A line as the standard error and a file get it: the time in UTC, the
/// level, the target and the text.
fn line(record: &Record<'_>, text: &str) -> String {
    format!(
        "{} {:<5} {}: {text}\n",
        utc_now(),
        record.level(),
        record.target()
    )
}

/// Text as C reads it: a zero byte, which would end it early, written `\0`.
fn c_text(text: &str) -> CString {
    CString::new(text.replace('\0', "\\0")).unwrap_or_default()
}

fn level_number(level: Level) -> u32 {
    match level {
        Level::Error => KMIP_LOG_ERROR,
        Level::Warn => KMIP_LOG_WARN,
        Level::Info => KMIP_LOG_INFO,
        Level::Debug => KMIP_LOG_DEBUG,
        Level::Trace => KMIP_LOG_TRACE,
    }
}

fn level_filter(level: u32) -> Option<LevelFilter> {
    Some(match level {
        KMIP_LOG_OFF => LevelFilter::Off,
        KMIP_LOG_ERROR => LevelFilter::Error,
        KMIP_LOG_WARN => LevelFilter::Warn,
        KMIP_LOG_INFO => LevelFilter::Info,
        KMIP_LOG_DEBUG => LevelFilter::Debug,
        KMIP_LOG_TRACE => LevelFilter::Trace,
        _ => return None,
    })
}

/// The time now in UTC, to the millisecond: `2026-12-10T09:30:00.123Z`.
fn utc_now() -> String {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = since.as_secs() as i64;
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Howard Hinnant's days_from_civil, backwards.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60,
        since.subsec_millis()
    )
}

/// Whether this crate's logger is the one of the process.
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Sets the level and where the lines go, and waits for every line still
/// being given to the function set before, but one this thread is giving.
fn configure(level: LevelFilter, sink: Sink) {
    let mut state = state();
    state.level = level;
    state.sink = sink;
    // Another program's logger is that program's to set.
    if INSTALLED.load(Ordering::SeqCst) {
        log::set_max_level(level);
    }
    let own = usize::from(IN_FUNCTION.with(Cell::get));
    while state.in_flight > own {
        state = RETURNED
            .wait(state)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
}

/// Installs the logger and reads the environment, once: what every
/// function of the ABI does first (`status::guard` and its kin).
pub(crate) fn init() {
    static ONCE: Once = Once::new();
    // Nothing here may unwind into C.
    let _ = std::panic::catch_unwind(|| ONCE.call_once(install));
}

fn install() {
    {
        // Another logger set first (a Rust program that links this crate
        // and has its own): the lines go to it, and this one has none.
        if log::set_logger(&LOGGER).is_err() {
            return;
        }
        INSTALLED.store(true, Ordering::SeqCst);
        log::set_max_level(LevelFilter::Off);
        from_environment();
    }
}

/// What `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` say. A value that is not a
/// level, or a file that cannot be opened, is said in one line on the
/// standard error and otherwise ignored.
fn from_environment() {
    let Some(value) = std::env::var_os(logging::ENV) else {
        return;
    };
    let Some(level) = value.to_str().and_then(logging::parse_level) else {
        warn(format_args!(
            "KMIPKit: {}={value:?} is not a level (off, error, warn, info, debug, trace): the \
             library's logs stay off",
            logging::ENV
        ));
        return;
    };
    let sink = match std::env::var_os(logging::ENV_FILE) {
        Some(path) if !path.is_empty() => match open_log_file(&path) {
            Ok(file) => Sink::File(Arc::new(Mutex::new(file))),
            Err(error) => {
                warn(format_args!(
                    "KMIPKit: cannot open {}={path:?} ({error}): the library's logs go to the \
                     standard error",
                    logging::ENV_FILE
                ));
                Sink::Stderr
            }
        },
        _ => Sink::Stderr,
    };
    let to = sink.describe();
    configure(level, sink);
    log::info!(
        target: logging::FFI,
        "conn=- call=- logs at {}, from {}, to {to}",
        level.as_str().to_lowercase(),
        logging::ENV
    );
}

/// One line on the standard error, which may be closed: nothing then.
fn warn(text: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "{text}");
}

/// The file of the logs, appended to, and made readable and writable by
/// its owner alone if it is new.
fn open_log_file(path: &std::ffi::OsStr) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Turns the library's logs on or off, and says where they go: from the
/// most important down to `level` (`KMIP_LOG_ERROR` to `KMIP_LOG_TRACE`),
/// each line given to `function` with `context`, or written to the standard
/// error if `function` is null. `KMIP_LOG_OFF` turns them off; the default
/// is off.
///
/// What a program says here wins over the environment (`KMIPKIT_LOG`,
/// `KMIPKIT_LOG_FILE`), which the library reads once, when it is first
/// used. The logs are for developing and diagnosing a program; one in
/// production leaves them off. They never carry a secret (keys, passwords,
/// the data of cryptographic operations), but they do carry host names,
/// object identifiers and names.
///
/// `function` may be called from any thread, also from several at once,
/// and must return. When this returns, the function given before is no
/// longer called, and no call of it is still running (but one of this very
/// thread, if `kmip_log_set` is called from it): its `context` can then be
/// freed. A line the function itself makes the library log is dropped.
///
/// Returns `KMIP_STATUS_INVALID_ARGUMENT` for a level that is not one of
/// the six, and changes nothing then.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_log_set(
    level: u32,
    function: kmip_log_function,
    context: *mut c_void,
) -> kmip_status {
    guard(std::ptr::null_mut(), || {
        let level = level_filter(level).ok_or_else(|| {
            Failure::argument("the level of the logs is not one of KMIP_LOG_OFF to KMIP_LOG_TRACE")
        })?;
        let sink = match function {
            Some(function) => Sink::Function {
                function,
                context: context as usize,
            },
            None => Sink::Stderr,
        };
        let to = sink.describe();
        configure(level, sink);
        log::info!(
            target: logging::FFI,
            "conn=- call=- logs at {}, set by the program, to {to}",
            level.as_str().to_lowercase()
        );
        Ok(())
    })
}

/// The level the logs are at now: `KMIP_LOG_OFF` unless the program or the
/// environment turned them on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_log_level() -> u32 {
    guard_value(KMIP_LOG_OFF, || match state().level {
        LevelFilter::Off => KMIP_LOG_OFF,
        LevelFilter::Error => KMIP_LOG_ERROR,
        LevelFilter::Warn => KMIP_LOG_WARN,
        LevelFilter::Info => KMIP_LOG_INFO,
        LevelFilter::Debug => KMIP_LOG_DEBUG,
        LevelFilter::Trace => KMIP_LOG_TRACE,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_is_written_in_utc() {
        let now = utc_now();
        assert_eq!(now.len(), "2026-12-10T09:30:00.123Z".len(), "{now}");
        assert!(now.starts_with("20") && now.ends_with('Z'), "{now}");
    }

    #[test]
    fn the_levels_have_the_numbers_of_the_header() {
        for (number, level) in [
            (0, LevelFilter::Off),
            (1, LevelFilter::Error),
            (2, LevelFilter::Warn),
            (3, LevelFilter::Info),
            (4, LevelFilter::Debug),
            (5, LevelFilter::Trace),
        ] {
            assert_eq!(level_filter(number), Some(level));
        }
        assert_eq!(level_filter(6), None);
        assert_eq!(level_number(Level::Trace), KMIP_LOG_TRACE);
    }
}
