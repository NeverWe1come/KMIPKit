//! The options of a run: flags on the command line, or the same names in the
//! environment (`--tls-port` is `KMIPKIT_INTEROP_TLS_PORT`). A flag wins.

use std::collections::BTreeMap;
use std::env;
use std::sync::OnceLock;

use kmipkit::profiles::{self, Profile};
use kmipkit::vendors::{self, Vendor};

/// One option: its flag, the placeholder of its value (empty for a switch)
/// and what it is for.
pub struct Flag {
    pub name: &'static str,
    pub value: &'static str,
    pub help: &'static str,
}

const fn flag(name: &'static str, value: &'static str, help: &'static str) -> Flag {
    Flag { name, value, help }
}

/// Every option, in the order `--help` lists them.
pub const FLAGS: &[Flag] = &[
    flag(
        "host",
        "HOST",
        "The server. The only option that is required.",
    ),
    flag(
        "transports",
        "LIST",
        "How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. \
         Every check runs once over each. Default: ttlv-tls.",
    ),
    flag(
        "versions",
        "LIST",
        "The KMIP versions to verify, separated by commas: 2.0, 2.1, 3.0. Default: those of \
         them the server lists in Discover Versions.",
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
        "The password of the PKCS#12 archive.",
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
        "The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are \
         written by name in the flexible way, and the checks of its extensions run.",
    ),
    flag(
        "profile",
        "FILE",
        "A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible \
         way is then its settings, at the newest version it lists, instead of every option \
         that adapts to a server.",
    ),
    flag(
        "claims",
        "FILE",
        "What the server's documentation says it supports, to compare with what is measured \
         (see verifications/claims for the format).",
    ),
    flag(
        "name",
        "NAME",
        "The name of the report file. Default: the server's name and version from Query.",
    ),
    flag(
        "output",
        "DIR",
        "Where the report is written. Default: the current directory.",
    ),
    flag(
        "only",
        "TEXT",
        "Run only the rows whose name contains this. No report is written.",
    ),
    flag("verbose", "", "Print the checks that pass too."),
    flag("help", "", "Print this."),
];

static GIVEN: OnceLock<BTreeMap<&'static str, String>> = OnceLock::new();

/// Reads the command line. Fails with what is wrong in it.
pub fn parse(arguments: impl IntoIterator<Item = String>) -> Result<(), String> {
    let mut given = BTreeMap::new();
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
            return Err(format!("--{name}: no such option"));
        };
        let value = if flag.value.is_empty() {
            "yes".to_string()
        } else {
            inline
                .or_else(|| arguments.next())
                .ok_or_else(|| format!("--{name} needs a value"))?
        };
        given.insert(flag.name, value);
    }
    GIVEN
        .set(given)
        .map_err(|_| "the command line was read twice".to_string())
}

/// The value of an option, from its flag or from the environment; `None` if
/// it is not set or is empty.
pub fn option(name: &str) -> Option<String> {
    GIVEN
        .get()
        .and_then(|given| given.get(name).cloned())
        .or_else(|| {
            let variable = format!("KMIPKIT_INTEROP_{}", name.replace('-', "_").to_uppercase());
            env::var(variable).ok()
        })
        .filter(|value| !value.is_empty())
}

/// The items of an option that is a list separated by commas.
pub fn list(name: &str) -> Option<Vec<String>> {
    option(name).map(|value| {
        value
            .split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    })
}

/// The product `--vendor` names, among those KMIPKit has tables for.
pub fn vendor() -> Result<Option<&'static Vendor>, String> {
    let Some(name) = option("vendor") else {
        return Ok(None);
    };
    let wanted = name.to_lowercase();
    vendors::ALL
        .iter()
        .find(|vendor| vendor.product.to_lowercase().starts_with(&wanted))
        .map(|vendor| Some(*vendor))
        .ok_or_else(|| {
            let known: Vec<_> = vendors::ALL.iter().map(|v| v.product).collect();
            format!(
                "--vendor {name}: KMIPKit has tables for {}",
                known.join(", ")
            )
        })
}

/// The profile in the file `--profile` names, at the newest version it
/// lists. Read once.
pub fn profile() -> Result<Option<Profile>, String> {
    static PROFILE: OnceLock<Result<Option<Profile>, String>> = OnceLock::new();
    PROFILE
        .get_or_init(|| {
            let Some(path) = option("profile") else {
                return Ok(None);
            };
            let failed = |error: profiles::Error| format!("--profile {path}: {error}");
            let table = profiles::load_file(&path).map_err(failed)?;
            let newest = table.versions.iter().max();
            let newest = newest.ok_or_else(|| format!("--profile {path}: it lists no version"))?;
            table.at(&newest.to_string()).map(Some).map_err(failed)
        })
        .clone()
}

/// The text of `--help`.
pub fn usage() -> String {
    let mut text = String::from(
        "kmipkit-verify: tries everything KMIP defines against a server and writes what it \
         found as a report.\n\n\
         Usage: kmipkit-verify --host HOST [options]\n\n\
         Every option can also be given in the environment: --tls-port is \
         KMIPKIT_INTEROP_TLS_PORT.\n\n",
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
