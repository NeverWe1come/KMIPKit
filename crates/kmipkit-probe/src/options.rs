//! The options of the command: flags on the command line, or the same
//! names in the environment (`--tls-port` is `KMIPKIT_PROBE_TLS_PORT`); a
//! flag wins. Those of a connection are those of `kmipkit-verify`. One
//! parser for every way the probe is started ([`parse`]): it reads, it
//! does not open files or connect.

use std::path::PathBuf;
use std::time::Duration;

use kmipkit::Version;
use kmipkit::protocol::credential::Credential;
use kmipkit::transport::tls::TlsConfig;

use crate::{Channel, Options};

/// One option: its flag, the placeholder of its value (empty for a switch)
/// and what it is for.
#[derive(Debug, Clone, Copy)]
pub struct Flag {
    /// The flag, without `--`.
    pub name: &'static str,
    /// The placeholder of its value; empty for a switch.
    pub value: &'static str,
    /// What it is for.
    pub help: &'static str,
}

const fn flag(name: &'static str, value: &'static str, help: &'static str) -> Flag {
    Flag { name, value, help }
}

/// Every option, in the order `--help` lists them.
pub const FLAGS: &[Flag] = &[
    flag("host", "HOST", "The server. Required."),
    flag(
        "transports",
        "LIST",
        "How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. \
         Default: all four; one the server does not answer on is said in the report.",
    ),
    flag(
        "versions",
        "LIST",
        "The KMIP versions to measure, separated by commas: 2.0, 2.1, 3.0. Default: every one \
         the server answers in.",
    ),
    flag(
        "tls-port",
        "PORT",
        "The port of KMIP over TLS. Default: 5696.",
    ),
    flag(
        "https-port",
        "PORT",
        "The port of KMIP over HTTPS. Default: 9998.",
    ),
    flag(
        "https-path",
        "PATH",
        "The path of KMIP over HTTPS. Default: /kmip.",
    ),
    flag(
        "ca",
        "FILE",
        "The CA certificates the server is verified with (PEM).",
    ),
    flag("cert", "FILE", "The client certificate (PEM), with --key."),
    flag("key", "FILE", "The client private key (PEM), with --cert."),
    flag(
        "pkcs12",
        "FILE",
        "The client certificate and key as a PKCS#12 archive.",
    ),
    flag(
        "pkcs12-password",
        "TEXT",
        "The password of the PKCS#12 archive. Better in the environment than as a flag.",
    ),
    flag(
        "server-name",
        "NAME",
        "The name the server certificate is checked against.",
    ),
    flag(
        "cipher-list",
        "LIST",
        "The TLS 1.2 cipher suites, as OpenSSL names them.",
    ),
    flag("insecure", "", "Do not verify the server certificate."),
    flag(
        "timeout",
        "SECONDS",
        "How long to wait for the server in each read and write. Default: 30.",
    ),
    flag(
        "username",
        "TEXT",
        "A Username and Password credential for every request.",
    ),
    flag(
        "password",
        "TEXT",
        "Its password. Better in the environment than as a flag.",
    ),
    flag(
        "vendor",
        "NAME",
        "The product's vendor tables, by the name of their directory in vendors/ (cosmian): \
         its items are read by name, extension_names is measured with them (this makes a key \
         pair and certificates of the probe's own, destroyed at the end), and the profile says \
         vendor:.",
    ),
    flag(
        "product",
        "NAME",
        "The product's name in the profile. Default: the Server Name of its answer to Query.",
    ),
    flag(
        "product-version",
        "X.Y.Z",
        "The product's version in the profile. Default: the Server Version of its answer to \
         Query.",
    ),
    flag(
        "read-only",
        "",
        "Send nothing that creates or changes anything: the settings that need an object of \
         the probe's own (unreadable_attributes, extension_names) are not probed.",
    ),
    flag(
        "out",
        "DIR",
        "Where the profile, the report and the ledger are written. Default: the current \
         directory.",
    ),
    flag(
        "cleanup",
        "",
        "Do not measure: destroy the objects of earlier runs that the ledgers in --out list \
         (or of the run --run names), and nothing else.",
    ),
    flag(
        "run",
        "ID",
        "With --cleanup: the run whose objects to destroy, by its identifier (in the names \
         kmipkit-probe-ID-N), also without its ledger. Without --cleanup: the identifier of this run.",
    ),
    flag(
        "transcript",
        "FILE",
        "Also write every exchange to FILE (no credential, no key material), to play the run \
         back without the server.",
    ),
    flag(
        "replay",
        "FILE",
        "Play the transcript FILE back instead of talking to a server (with the --run and \
         --date of the run it records).",
    ),
    flag(
        "date",
        "YYYY-MM-DD",
        "The date of the notes of the profile. Default: today (UTC).",
    ),
    flag("help", "", "Print this."),
];

/// What the command is asked to do.
#[derive(Debug)]
#[non_exhaustive]
pub enum Command {
    /// Print this text and stop.
    Help(String),
    /// Measure the server.
    Probe(Cli),
    /// Destroy what earlier runs left (`--cleanup`).
    Cleanup(Cli),
}

/// The command line, read.
#[derive(Debug)]
#[non_exhaustive]
pub struct Cli {
    /// What the run is told.
    pub options: Options,
    /// Where its files go (`--out`).
    pub out: PathBuf,
    /// Where the transcript goes (`--transcript`), if anywhere.
    pub transcript: Option<PathBuf>,
    /// The transcript to play back (`--replay`), if any.
    pub replay: Option<PathBuf>,
    /// `--run`.
    pub run: Option<String>,
}

/// Reads the command line `arguments`, and the environment through
/// `environment` (given the name of a variable, its value).
pub fn parse(
    arguments: impl IntoIterator<Item = String>,
    environment: impl Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut given: Vec<(&'static str, String)> = Vec::new();
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let Some(body) = argument.strip_prefix("--") else {
            return Err(format!("{argument}: options start with --"));
        };
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (body, None),
        };
        let Some(flag) = FLAGS.iter().find(|flag| flag.name == name) else {
            return Err(format!("--{name}: no such option (--help lists them)"));
        };
        let value = if flag.value.is_empty() {
            if inline.is_some() {
                return Err(format!("--{name} takes no value"));
            }
            "yes".to_string()
        } else {
            inline
                .or_else(|| arguments.next())
                .ok_or_else(|| format!("--{name} needs a value"))?
        };
        given.retain(|(known, _)| *known != flag.name);
        given.push((flag.name, value));
    }
    let option = |name: &str| -> Option<String> {
        given
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, value)| value.clone())
            .or_else(|| {
                environment(&format!(
                    "KMIPKIT_PROBE_{}",
                    name.replace('-', "_").to_uppercase()
                ))
            })
            .filter(|value| !value.is_empty())
    };
    if option("help").is_some() {
        return Ok(Command::Help(usage()));
    }
    let host = option("host").ok_or("--host is required (--help lists the options)")?;
    let mut options = Options::new(host);
    if let Some(keys) = option("transports") {
        let mut channels = Vec::new();
        for key in keys.split(',').map(str::trim).filter(|key| !key.is_empty()) {
            let channel = Channel::from_key(key).ok_or_else(|| {
                let known: Vec<_> = Channel::ALL.iter().map(|c| c.key()).collect();
                format!("--transports {key}: it is one of {}", known.join(", "))
            })?;
            if !channels.contains(&channel) {
                channels.push(channel);
            }
        }
        if channels.is_empty() {
            return Err("--transports names no transport".into());
        }
        options.channels = channels;
    }
    if let Some(names) = option("versions") {
        for name in names
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            let version = Version::ALL
                .into_iter()
                .find(|version| version.to_string() == name)
                .ok_or_else(|| format!("--versions {name}: KMIPKit speaks 2.0, 2.1 and 3.0"))?;
            if !options.versions.contains(&version) {
                options.versions.push(version);
            }
        }
    }
    let port = |name: &str, default: u16| -> Result<u16, String> {
        option(name).map_or(Ok(default), |port| {
            port.parse()
                .map_err(|_| format!("--{name} {port}: a port is a number from 1 to 65535"))
        })
    };
    options.tls_port = port("tls-port", 5696)?;
    options.https_port = port("https-port", 9998)?;
    if let Some(path) = option("https-path") {
        options.https_path = path;
    }
    let seconds = match option("timeout") {
        Some(text) => text
            .parse::<u64>()
            .map_err(|_| format!("--timeout {text}: a number of seconds"))?,
        None => 30,
    };
    let mut tls = TlsConfig::new().timeout(Some(Duration::from_secs(seconds)));
    if let Some(ca) = option("ca") {
        tls = tls.ca_file(ca);
    }
    match (option("cert"), option("key")) {
        (Some(certificate), Some(key)) => tls = tls.identity_files(certificate, key),
        (None, None) => {}
        _ => return Err("--cert and --key go together".into()),
    }
    if let Some(archive) = option("pkcs12") {
        let bytes =
            std::fs::read(&archive).map_err(|error| format!("--pkcs12 {archive}: {error}"))?;
        tls = tls.identity_pkcs12(bytes, option("pkcs12-password").unwrap_or_default());
    }
    if let Some(name) = option("server-name") {
        tls = tls.server_name(name);
    }
    if let Some(ciphers) = option("cipher-list") {
        tls = tls.cipher_list(ciphers);
    }
    if option("insecure").is_some() {
        tls = tls.insecure_skip_verification();
    }
    options.tls = tls;
    if let Some(username) = option("username") {
        options.credential = Some(Credential::UsernameAndPassword {
            username,
            password: option("password").map(|password| password.as_str().into()),
        });
    }
    if let Some(vendor) = option("vendor") {
        crate::vendor_table(&vendor)?;
        options.vendor = Some(vendor.to_lowercase());
    }
    options.product = option("product");
    options.product_version = option("product-version");
    options.read_only = option("read-only").is_some();
    if let Some(date) = option("date") {
        let valid = date.len() == 10
            && date.char_indices().all(|(at, c)| {
                if at == 4 || at == 7 {
                    c == '-'
                } else {
                    c.is_ascii_digit()
                }
            });
        if !valid {
            return Err(format!("--date {date}: YYYY-MM-DD"));
        }
        options.date = Some(date);
    }
    let run = option("run");
    if let Some(run) = &run
        && (run.is_empty() || run.len() > 32 || !run.chars().all(|c| c.is_ascii_alphanumeric()))
    {
        return Err(format!("--run {run}: letters and digits, at most 32"));
    }
    options.command = command(&option);
    let cli = Cli {
        out: PathBuf::from(option("out").unwrap_or_else(|| ".".into())),
        transcript: option("transcript").map(PathBuf::from),
        replay: option("replay").map(PathBuf::from),
        run,
        options,
    };
    if option("cleanup").is_some() {
        if cli.options.read_only {
            return Err("--cleanup destroys objects: it cannot be --read-only".into());
        }
        return Ok(Command::Cleanup(cli));
    }
    Ok(Command::Probe(cli))
}

/// The options that say what was measured, as a command line: no files and
/// no secrets, so that the report can show it.
fn command(option: &dyn Fn(&str) -> Option<String>) -> String {
    let shown = [
        "host",
        "transports",
        "versions",
        "tls-port",
        "https-port",
        "https-path",
        "vendor",
        "product",
        "product-version",
    ];
    let mut parts = vec!["kmipkit-probe".to_string()];
    for name in shown {
        if let Some(value) = option(name) {
            parts.push(format!("--{name} {value}"));
        }
    }
    if option("read-only").is_some() {
        parts.push("--read-only".into());
    }
    parts.join(" ")
}

/// The text of `--help`.
pub fn usage() -> String {
    let mut text = String::from(
        "kmipkit-probe: measures what a KMIP server needs beyond the standard, setting by \
         setting, and writes its profile and a report. It leaves nothing of its own on the \
         server: it makes an object only where a setting needs one, and destroys every one \
         (docs/probe.md says what KMIP cannot erase).\n\n\
         Usage: kmipkit-probe --host HOST [options]\n\
         \x20      kmipkit-probe --host HOST --cleanup [--out DIR | --run ID] [options]\n\n\
         Every option can also be given in the environment: --tls-port is \
         KMIPKIT_PROBE_TLS_PORT, --password is KMIPKIT_PROBE_PASSWORD.\n\n\
         Exit code: 0 every setting was decided; 2 something needs a person (no value of a \
         setting works, or channels disagree); 1 the run could not be done, or left an object \
         that can still be used.\n\n",
    );
    for flag in FLAGS {
        let left = if flag.value.is_empty() {
            format!("--{}", flag.name)
        } else {
            format!("--{} {}", flag.name, flag.value)
        };
        text.push_str(&format!("  {left}\n      {}\n", flag.help));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn flags_and_environment() {
        let command = parse(
            args("--host kms --transports json-https,ttlv-tls --vendor cosmian"),
            |name| (name == "KMIPKIT_PROBE_TLS_PORT").then(|| "15696".to_string()),
        )
        .unwrap();
        let Command::Probe(cli) = command else {
            panic!("a probe");
        };
        assert_eq!(cli.options.host, "kms");
        assert_eq!(cli.options.channels, [Channel::JsonHttps, Channel::TtlvTls]);
        assert_eq!(cli.options.tls_port, 15696);
        assert_eq!(cli.options.vendor.as_deref(), Some("cosmian"));
        assert_eq!(
            cli.options.command,
            "kmipkit-probe --host kms --transports json-https,ttlv-tls --tls-port 15696 --vendor cosmian"
        );
    }

    #[test]
    fn the_password_is_never_in_the_command() {
        let command = parse(
            args("--host kms --username probe --password hunter2"),
            |_| None,
        )
        .unwrap();
        let Command::Probe(cli) = command else {
            panic!("a probe");
        };
        assert!(!cli.options.command.contains("hunter2"));
        assert!(!format!("{:?}", cli.options.credential).contains("hunter2"));
    }

    #[test]
    fn what_is_wrong_is_said() {
        let wrong = |text: &str| parse(args(text), |_| None).unwrap_err();
        assert!(wrong("--port 1").contains("no such option"));
        assert!(wrong("--host kms --transports json").contains("it is one of"));
        assert!(wrong("--host kms --versions 1.4").contains("2.0, 2.1 and 3.0"));
        assert!(wrong("--host kms --vendor acme").contains("vendor tables"));
        assert!(wrong("--host kms --cleanup --read-only").contains("--read-only"));
        assert!(wrong("--host kms --run a-b").contains("letters and digits"));
        assert!(wrong("--host kms --cert c.pem").contains("go together"));
        assert!(matches!(
            parse(args("--help"), |_| None),
            Ok(Command::Help(_))
        ));
        assert!(matches!(
            parse(args("--host kms --cleanup"), |_| None),
            Ok(Command::Cleanup(_))
        ));
    }
}
