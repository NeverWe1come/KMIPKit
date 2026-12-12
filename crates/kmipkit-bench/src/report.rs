//! The report: Markdown, with the machine it ran on, so that numbers from
//! two machines are not compared as if they were one.

use std::fmt::Write;
use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::codec::Found;
use crate::harness::Plan;
use crate::scenarios::Row;

/// What the report says about where and how it was measured.
pub struct Context {
    /// What was measured against, as the command line named it.
    pub server: String,
    /// The command that measured it.
    pub command: String,
    /// The warm-up and the window of each scenario.
    pub plan: Plan,
}

/// A duration as a person reads it: microseconds below a millisecond.
pub fn time(duration: Duration) -> String {
    let nanos = duration.as_nanos();
    if nanos < 10_000 {
        format!("{:.2} µs", nanos as f64 / 1000.0)
    } else if nanos < 1_000_000 {
        format!("{:.1} µs", nanos as f64 / 1000.0)
    } else {
        format!("{:.2} ms", nanos as f64 / 1_000_000.0)
    }
}

fn rate(per_second: f64) -> String {
    if per_second >= 100.0 {
        format!("{per_second:.0}")
    } else {
        format!("{per_second:.1}")
    }
}

/// The machine: processor, cores, system, and how the program was built.
fn machine() -> String {
    let read = |path: &str| fs::read_to_string(path).unwrap_or_default();
    let cpu = read("/proc/cpuinfo")
        .lines()
        .find_map(|line| line.strip_prefix("model name"))
        .and_then(|rest| rest.split_once(':'))
        .map_or_else(|| "unknown".into(), |(_, name)| name.trim().to_string());
    let cores = std::thread::available_parallelism().map_or(0, usize::from);
    let memory = read("/proc/meminfo")
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
        .map_or_else(
            || "unknown".into(),
            |kib| format!("{:.1} GB", kib as f64 / 1_048_576.0),
        );
    let system = read("/etc/os-release")
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .map_or_else(
            || std::env::consts::OS.to_string(),
            |name| name.trim_matches('"').to_string(),
        );
    let kernel = read("/proc/sys/kernel/osrelease").trim().to_string();
    let build = if cfg!(debug_assertions) {
        "debug (not to be published: build with --release)"
    } else {
        "release"
    };
    let library = include_str!("../../kmipkit/Cargo.toml")
        .lines()
        .find_map(|line| line.strip_prefix("version = \""))
        .map_or("unknown", |rest| rest.trim_end_matches('"'));
    format!(
        "| Processor | {cpu}, {cores} logical cores |\n\
         | Memory | {memory} |\n\
         | System | {system}, kernel {kernel} |\n\
         | KMIPKit | {library}, built in {build} |\n"
    )
}

/// The date and time now, in UTC, as `2026-12-12 10:30 UTC`.
fn now() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let (days, rest) = ((seconds / 86_400) as i64, seconds % 86_400);
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rest / 3600,
        rest % 3600 / 60
    )
}

fn header(out: &mut String, title: &str, context: &Context) {
    let _ = writeln!(out, "# {title}\n");
    let _ = writeln!(
        out,
        "> **Generated file.** Written by `kmipkit-bench` (`crates/kmipkit-bench`) on {}. \
         Run it again rather than edit it.\n",
        now()
    );
    let _ = writeln!(out, "| | |\n|---|---|");
    let _ = writeln!(out, "| Measured against | {} |", context.server);
    out.push_str(&machine());
    let _ = writeln!(
        out,
        "| Each scenario | {} of warm-up, not counted, then {} measured |\n",
        time(context.plan.warmup),
        time(context.plan.measure)
    );
    let _ = writeln!(
        out,
        "To measure it again:\n\n```bash\n{}\n```\n",
        context.command
    );
}

/// The report of the scenarios against a server.
pub fn server(rows: &[Row], context: &Context) -> String {
    let mut out = String::new();
    header(&mut out, "KMIPKit performance against a server", context);
    out.push_str(
        "*Operations per second* counts KMIP operations (a batch of 100 is 100). \
         The times are of one call, from the moment the application makes it to the \
         moment it has the typed response: the median (p50), the 95th and 99th \
         percentiles, and the longest.\n",
    );
    let mut group = "";
    for row in rows {
        if row.group != group {
            group = row.group;
            let _ = writeln!(
                out,
                "\n## {group}\n\n\
                 | Scenario | Transport | At once | Operations/s | p50 | p95 | p99 | Longest | Failed |\n\
                 |---|---|---:|---:|---:|---:|---:|---:|---:|"
            );
        }
        let result = match &row.result {
            // Nothing succeeded: why, instead of zeros.
            Ok(measured) if measured.operations == 0 => Err(measured
                .first_error
                .clone()
                .unwrap_or_else(|| "no call ended in the window".into())),
            other => other.clone(),
        };
        match &result {
            Ok(measured) => {
                let failed = match &measured.first_error {
                    Some(error) if measured.errors > 0 => {
                        format!(
                            "{} ({})",
                            measured.errors,
                            error.lines().next().unwrap_or("")
                        )
                    }
                    _ => measured.errors.to_string(),
                };
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                    row.scenario,
                    row.wire.name(),
                    row.workers,
                    rate(measured.operations_per_second()),
                    time(measured.p50),
                    time(measured.p95),
                    time(measured.p99),
                    time(measured.max),
                    failed
                );
            }
            Err(error) => {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | not measured: {} | | | | | |",
                    row.scenario,
                    row.wire.name(),
                    row.workers,
                    error.lines().next().unwrap_or("").replace('|', "/")
                );
            }
        }
    }
    out
}

/// The report of what the library costs without a network.
pub fn codec(found: &Found, context: &Context) -> String {
    let mut out = String::new();
    header(&mut out, "KMIPKit performance without a network", context);
    out.push_str(
        "A call made against a server in the same process, which answers at once \
         from a cache: what is left is the library, from the application's call to \
         its typed response. Then each step of writing a request and of reading a \
         response, on its own.\n\n## Whole calls\n\n\
         | Call | Time of one call | Calls per second, one thread |\n|---|---:|---:|\n",
    );
    for row in &found.calls {
        let per_second = 1.0 / row.time.as_secs_f64().max(f64::MIN_POSITIVE);
        let _ = writeln!(
            out,
            "| {} | {} | {} |",
            row.call,
            time(row.time),
            rate(per_second)
        );
    }
    out.push_str(
        "\n## Steps\n\n| Message | TTLV size | Step | Time | Throughput |\n|---|---:|---|---:|---:|\n",
    );
    for row in &found.steps {
        let megabytes = row.bytes as f64 / row.time.as_secs_f64().max(f64::MIN_POSITIVE) / 1e6;
        let _ = writeln!(
            out,
            "| {} | {} B | {} | {} | {:.0} MB/s |",
            row.message,
            row.bytes,
            row.step,
            time(row.time),
            megabytes
        );
    }
    out
}
