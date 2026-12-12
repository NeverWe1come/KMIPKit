//! How a scenario is timed: workers call it again and again during a warm-up
//! that is not counted, then during the measured window; each call's time is
//! kept, and the throughput is what the window held.

use std::future::Future;
use std::sync::{Barrier, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// How long to warm up and how long to measure.
#[derive(Debug, Clone, Copy)]
pub struct Plan {
    /// Calls made before the measured window: connections opened, caches
    /// filled. Not counted.
    pub warmup: Duration,
    /// The measured window.
    pub measure: Duration,
}

/// When the warm-up ends and when the measured window ends.
#[derive(Debug, Clone, Copy)]
pub struct Window {
    measured_from: Instant,
    end: Instant,
}

impl Window {
    /// The window that starts now with `plan`.
    pub fn starting_now(plan: &Plan) -> Window {
        let measured_from = Instant::now() + plan.warmup;
        Window {
            measured_from,
            end: measured_from + plan.measure,
        }
    }
}

/// What one worker saw.
#[derive(Debug, Default)]
pub struct Tally {
    /// The time of each call started in the measured window, in nanoseconds.
    latencies: Vec<u64>,
    /// The failed calls of the measured window.
    errors: u64,
    /// Why the first call failed, warm-up included.
    first_error: Option<String>,
}

impl Tally {
    fn record(&mut self, started: Instant, window: &Window, result: Result<(), String>) {
        let took = started.elapsed();
        if let Err(error) = result {
            self.first_error.get_or_insert(error);
            if started >= window.measured_from {
                self.errors += 1;
            }
            return;
        }
        if started >= window.measured_from {
            self.latencies.push(took.as_nanos() as u64);
        }
    }
}

/// What a scenario measured, all its workers together.
#[derive(Debug, Clone)]
pub struct Measured {
    /// KMIP operations those calls performed (a batch performs several).
    pub operations: u64,
    /// Calls that failed in the window.
    pub errors: u64,
    /// Why the first call failed, if one did.
    pub first_error: Option<String>,
    /// The length of the window, in seconds.
    pub seconds: f64,
    /// The time of a call: median, 95th and 99th percentiles, and longest.
    pub p50: Duration,
    /// 95th percentile.
    pub p95: Duration,
    /// 99th percentile.
    pub p99: Duration,
    /// Longest.
    pub max: Duration,
}

impl Measured {
    /// Operations per second.
    pub fn operations_per_second(&self) -> f64 {
        self.operations as f64 / self.seconds
    }

    fn from(tallies: Vec<Tally>, plan: &Plan, operations_per_call: u64) -> Measured {
        let mut latencies = Vec::new();
        let (mut errors, mut first_error) = (0, None);
        for tally in tallies {
            latencies.extend(tally.latencies);
            errors += tally.errors;
            if first_error.is_none() {
                first_error = tally.first_error;
            }
        }
        latencies.sort_unstable();
        let at = |fraction: f64| -> Duration {
            if latencies.is_empty() {
                return Duration::ZERO;
            }
            let index = ((latencies.len() as f64 * fraction).ceil() as usize).max(1) - 1;
            Duration::from_nanos(latencies[index.min(latencies.len() - 1)])
        };
        Measured {
            operations: latencies.len() as u64 * operations_per_call,
            errors,
            first_error,
            seconds: plan.measure.as_secs_f64(),
            p50: at(0.50),
            p95: at(0.95),
            p99: at(0.99),
            max: at(1.0),
        }
    }
}

/// Runs `workers` threads. Each makes its call with `prepare` (it may
/// connect, and fail), then all start together and call it until the
/// window ends.
pub fn threads<P, F>(
    plan: &Plan,
    workers: usize,
    operations_per_call: u64,
    prepare: P,
) -> Result<Measured, String>
where
    P: Fn(usize) -> Result<F, String> + Sync,
    F: FnMut() -> Result<(), String>,
{
    let barrier = Barrier::new(workers);
    let window: OnceLock<Window> = OnceLock::new();
    let results: Vec<Result<Tally, String>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|index| {
                let (barrier, window, prepare) = (&barrier, &window, &prepare);
                scope.spawn(move || {
                    let call = prepare(index);
                    barrier.wait();
                    let mut call = call?;
                    let window = *window.get_or_init(|| Window::starting_now(plan));
                    let mut tally = Tally::default();
                    loop {
                        let started = Instant::now();
                        if started >= window.end {
                            break;
                        }
                        tally.record(started, &window, call());
                    }
                    Ok(tally)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("a worker panicked".into()))
            })
            .collect()
    });
    let tallies = results.into_iter().collect::<Result<Vec<_>, _>>()?;
    Ok(Measured::from(tallies, plan, operations_per_call))
}

/// One asynchronous worker: calls `call` until the window ends.
pub async fn task<F, Fut>(window: Window, mut call: F) -> Tally
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let mut tally = Tally::default();
    loop {
        let started = Instant::now();
        if started >= window.end {
            break;
        }
        let result = call().await;
        tally.record(started, &window, result);
    }
    tally
}

/// What the asynchronous workers saw, together.
pub fn together(tallies: Vec<Tally>, plan: &Plan, operations_per_call: u64) -> Measured {
    Measured::from(tallies, plan, operations_per_call)
}

/// How long one run of `f` takes on average, run again and again for
/// `measure` after `warmup`: for what takes microseconds, without a network.
pub fn repeat(plan: &Plan, mut f: impl FnMut()) -> Duration {
    let warm_end = Instant::now() + plan.warmup;
    while Instant::now() < warm_end {
        for _ in 0..16 {
            f();
        }
    }
    let started = Instant::now();
    let mut runs: u64 = 0;
    loop {
        for _ in 0..16 {
            f();
        }
        runs += 16;
        let elapsed = started.elapsed();
        if elapsed >= plan.measure {
            return Duration::from_nanos((elapsed.as_nanos() / u128::from(runs)) as u64);
        }
    }
}
