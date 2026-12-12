//! The central server of policies as a program (decision 0036, point 5):
//! [`kmipkit_agility::CentralServer`] with its settings on the command line.
//! The documentation is `docs/agility/central-server.md`.

use std::process::ExitCode;
use std::time::Duration;

use kmipkit::transport::listener::ListenerConfig;
use kmipkit_agility::{
    CentralServer, DEFAULT_EVERY, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_HANDSHAKES,
    DEFAULT_HANDSHAKES_PER_ADDRESS, DEFAULT_MAX_CONNECTIONS, DEFAULT_PING, TrustedKey,
};

const USAGE: &str = "\
kmipkit-agility-server: a central server of policies over KMIP

Usage:
  kmipkit-agility-server --folder <folder> --certificate <server.pem> --key <server.key> --ca <ca.pem> [options]

Required:
  --folder <folder>         the policies: every *.yaml and *.yml file, each the policy
                            its name: says; read again every --every. Its clients.yaml
                            says which policies each program is given, by the Common
                            Name of its certificate (docs/agility/clients-format.md)
  --certificate <file>      the server's certificate in PEM (and the chain after it)
  --key <file>              its private key in PEM
  --ca <file>               the authorities the clients' certificates must be signed by, in PEM

Options:
  --address <host:port>     where to listen (default 0.0.0.0:5696)
  --every <seconds>         how often the folder is read (default 1)
  --ping <seconds>          how often each store that listens is asked whether it is there (default 10)
  --clients <file>          the assignments, if not the folder's clients.yaml
  --timeout <seconds>       how long each read and write may wait (default 10)
  --handshake-timeout <s>   how long a whole TLS handshake may take (default 5)
  --handshakes <number>     how many TLS handshakes are made at once (default 64)
  --handshakes-per-address <number>
                            how many of them from one address (default 8)
  --max-connections <n>     how many connections are kept open at once (default 2048);
                            the limit of open files must allow them (ulimit -n)
  --trusted <public.pem>    publish only policies signed by this key; may be given more than once
  --help                    this text

It runs until it is stopped (Ctrl-C). Its log goes to the standard error:
KMIPKIT_LOG=debug for more, KMIPKIT_LOG=warn for less (default info).
";

/// Writes the log lines to the standard error.
struct Logger;

impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            eprintln!("{} {}", record.level(), record.args());
        }
    }

    fn flush(&self) {}
}

static LOGGER: Logger = Logger;

struct Settings {
    folder: String,
    certificate: String,
    key: String,
    ca: String,
    address: String,
    every: Duration,
    ping: Duration,
    timeout: Duration,
    clients: Option<String>,
    handshake_timeout: Duration,
    handshakes: usize,
    handshakes_per_address: usize,
    max_connections: usize,
    trusted: Vec<String>,
}

fn seconds(flag: &str, value: &str) -> Result<Duration, String> {
    value
        .parse::<f64>()
        .ok()
        .filter(|seconds| *seconds > 0.0)
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
        .ok_or_else(|| format!("{flag}: {value:?} is not a number of seconds above 0"))
}

fn count(flag: &str, value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|count| *count > 0)
        .ok_or_else(|| format!("{flag}: {value:?} is not a whole number above 0"))
}

fn settings(arguments: &[String]) -> Result<Option<Settings>, String> {
    let (mut folder, mut certificate, mut key, mut ca) = (None, None, None, None);
    let mut address = "0.0.0.0:5696".to_string();
    let (mut every, mut ping) = (DEFAULT_EVERY, DEFAULT_PING);
    let mut timeout = Duration::from_secs(10);
    let (mut handshakes, mut max_connections) = (DEFAULT_HANDSHAKES, DEFAULT_MAX_CONNECTIONS);
    let (mut handshake_timeout, mut handshakes_per_address) =
        (DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_HANDSHAKES_PER_ADDRESS);
    let mut clients = None;
    let mut trusted = Vec::new();
    let mut rest = arguments.iter();
    while let Some(flag) = rest.next() {
        if flag == "--help" || flag == "-h" {
            return Ok(None);
        }
        let value = rest
            .next()
            .ok_or_else(|| format!("{flag}: a value is missing"))?
            .clone();
        match flag.as_str() {
            "--folder" => folder = Some(value),
            "--certificate" => certificate = Some(value),
            "--key" => key = Some(value),
            "--ca" => ca = Some(value),
            "--address" => address = value,
            "--every" => every = seconds(flag, &value)?,
            "--ping" => ping = seconds(flag, &value)?,
            "--timeout" => timeout = seconds(flag, &value)?,
            "--clients" => clients = Some(value),
            "--handshake-timeout" => handshake_timeout = seconds(flag, &value)?,
            "--handshakes" => handshakes = count(flag, &value)?,
            "--handshakes-per-address" => handshakes_per_address = count(flag, &value)?,
            "--max-connections" => max_connections = count(flag, &value)?,
            "--trusted" => trusted.push(value),
            _ => return Err(format!("{flag}: not an option of this program")),
        }
    }
    let required = |value: Option<String>, flag: &str| value.ok_or(format!("{flag} is required"));
    Ok(Some(Settings {
        folder: required(folder, "--folder")?,
        certificate: required(certificate, "--certificate")?,
        key: required(key, "--key")?,
        ca: required(ca, "--ca")?,
        address,
        every,
        ping,
        timeout,
        clients,
        handshake_timeout,
        handshakes,
        handshakes_per_address,
        max_connections,
        trusted,
    }))
}

fn run(settings: Settings) -> Result<CentralServer, String> {
    let listener = ListenerConfig::new()
        .identity_files(&settings.certificate, &settings.key)
        .ca_file(&settings.ca)
        .timeout(Some(settings.timeout));
    let mut builder = CentralServer::builder(&settings.folder, listener)
        .address(settings.address)
        .every(settings.every)
        .ping_every(settings.ping)
        .handshakes(settings.handshakes)
        .handshakes_per_address(settings.handshakes_per_address)
        .handshake_timeout(settings.handshake_timeout)
        .max_connections(settings.max_connections);
    if let Some(clients) = &settings.clients {
        builder = builder.clients(clients);
    }
    for path in &settings.trusted {
        let pem = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
        let key = TrustedKey::from_pem(&pem).map_err(|error| format!("{path}: {error}"))?;
        builder = builder.signed_by(key);
    }
    builder.start().map_err(|error| error.to_string())
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let settings = match settings(&arguments) {
        Ok(Some(settings)) => settings,
        Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(why) => {
            eprintln!("{why}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(kmipkit::logging::env_level().unwrap_or(log::LevelFilter::Info));
    }
    match run(settings) {
        Ok(server) => {
            println!("listening on {}", server.local_addr());
            loop {
                std::thread::park();
            }
        }
        Err(why) => {
            eprintln!("the server could not start: {why}");
            ExitCode::FAILURE
        }
    }
}
