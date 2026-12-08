//! The machinery of the suite: connecting, running one check without letting
//! it stop the run, recording what happened, and cleaning up.

use std::env;
use std::fmt;

use kmipkit::client::Call;
use kmipkit::client::{EnumerationNames, ExtensionNames, UnreadableAttributes};
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::{Operation, Payload, RawMessages, Response};
use kmipkit::protocol::{self, Identifier};
use kmipkit::spec::{ResultReason, RevocationReasonCode};
use kmipkit::transport::Encoding;
use kmipkit::transport::tls::TlsConfig;
use kmipkit::ttlv::Ttlv;
use kmipkit::vendors::cosmian;
use kmipkit::{Client, Error, Version};

/// The value of `KMIPKIT_INTEROP_<name>`, if set and not empty.
pub fn variable(name: &str) -> Option<String> {
    env::var(format!("KMIPKIT_INTEROP_{name}"))
        .ok()
        .filter(|value| !value.is_empty())
}

/// How messages travel to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Transport {
    /// TTLV straight over TLS (`KMIPKIT_INTEROP_PORT`, 5696).
    TtlvTls,
    /// TTLV in HTTPS requests (`KMIPKIT_INTEROP_HTTPS_PORT`, 9998).
    TtlvHttps,
    /// JSON in HTTPS requests (the same port).
    JsonHttps,
}

/// How the library behaves in a check. Every check is tried the standard
/// way first, and the flexible way only if that does not pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// The library as it is by default: what KMIP says and nothing else.
    Standard,
    /// With the options it has to adapt to a server turned on: enumerations
    /// in hexadecimal in JSON, the attributes of a response that cannot be
    /// read kept instead of failing, and Cosmian's own items by name.
    Flexible,
}

impl Transport {
    pub const ALL: [Transport; 3] = [
        Transport::TtlvTls,
        Transport::TtlvHttps,
        Transport::JsonHttps,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Transport::TtlvTls => "TTLV/TLS",
            Transport::TtlvHttps => "TTLV/HTTPS",
            Transport::JsonHttps => "JSON/HTTPS",
        }
    }
}

/// One way of talking to the server: every check runs once per
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Config {
    pub version: Version,
    pub transport: Transport,
}

impl Config {
    /// KMIP 2.0 and 2.1 over the three transports, in the order of the
    /// report.
    pub fn all() -> Vec<Config> {
        let mut all = Vec::new();
        for version in [Version::V2_0, Version::V2_1] {
            for transport in Transport::ALL {
                all.push(Config { version, transport });
            }
        }
        all
    }

    /// The configurations chosen with `KMIPKIT_INTEROP_VERSION` and
    /// `KMIPKIT_INTEROP_ENCODING`/`KMIPKIT_INTEROP_HTTPS_PATH`; all of them
    /// when none is set.
    pub fn selected() -> Vec<Config> {
        let version = variable("VERSION");
        let transport = match (variable("ENCODING").as_deref(), variable("HTTPS_PATH")) {
            (Some("json"), _) => Some(Transport::JsonHttps),
            (Some("ttlv"), Some(_)) | (None, Some(_)) => Some(Transport::TtlvHttps),
            (Some("ttlv"), None) => Some(Transport::TtlvTls),
            (None, None) => None,
            (Some(other), _) => panic!("KMIPKIT_INTEROP_ENCODING is ttlv or json, not {other}"),
        };
        Config::all()
            .into_iter()
            .filter(|config| {
                version
                    .as_ref()
                    .is_none_or(|v| *v == config.version.to_string())
            })
            .filter(|config| transport.is_none_or(|t| t == config.transport))
            .collect()
    }

    pub fn label(self) -> String {
        format!("{} {}", self.version, self.transport.label())
    }

    /// Connects as the `KMIPKIT_INTEROP_*` variables say, with this
    /// configuration's transport, encoding and version, and the library
    /// behaving the `way` asked.
    pub fn connect(self, way: Way) -> Result<Client, Error> {
        let host = variable("HOST").expect("set KMIPKIT_INTEROP_HOST (see docs/interop.md)");
        let mut tls = TlsConfig::new();
        if let Some(ca) = variable("CA") {
            tls = tls.ca_file(ca);
        }
        if let (Some(certificate), Some(key)) = (variable("CERT"), variable("KEY")) {
            tls = tls.identity_files(certificate, key);
        }
        if let Some(archive) = variable("PKCS12") {
            let archive = std::fs::read(archive).expect("the PKCS#12 file can be read");
            tls = tls.identity_pkcs12(archive, variable("PKCS12_PASSWORD").unwrap_or_default());
        }
        if let Some(name) = variable("SERVER_NAME") {
            tls = tls.server_name(name);
        }
        if let Some(ciphers) = variable("CIPHER_LIST") {
            tls = tls.cipher_list(ciphers);
        }
        if variable("INSECURE").is_some() {
            tls = tls.insecure_skip_verification();
        }

        let port = |name: &str, default: u16| {
            variable(name).map_or(default, |port| port.parse().expect("a port is a number"))
        };
        let path = variable("HTTPS_PATH").unwrap_or_else(|| "/kmip".into());
        let mut builder = Client::builder(host).tls(tls).version(self.version);
        builder = match self.transport {
            Transport::TtlvTls => builder.port(port("TLS_PORT", 5696)),
            _ => builder.port(port("HTTPS_PORT", 9998)).https_path(path),
        };
        if self.transport == Transport::JsonHttps {
            builder = builder.encoding(Encoding::Json);
        }
        if way == Way::Flexible {
            builder = builder
                .enumeration_names(EnumerationNames::Hexadecimal)
                .unreadable_attributes(UnreadableAttributes::Keep)
                .vendor(&cosmian::VENDOR)
                .extension_names(ExtensionNames::ByName);
        }
        if let Some(username) = variable("USERNAME") {
            builder = builder.credential(Credential::UsernameAndPassword {
                username,
                password: variable("PASSWORD").map(|password| password.as_str().into()),
            });
        }
        builder.connect()
    }
}

/// The table of the report a check belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Area {
    Operation,
    Message,
    ObjectType,
    BaseObject,
    TransparentKey,
    KeyFormat,
    KeyGeneration,
    KeyPair,
    Encryption,
    Signature,
    Mac,
    Hash,
    Derivation,
    Wrapping,
    Attribute,
}

/// What a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The server did it and the result is right.
    Pass,
    /// The server refused or failed: *Result Status* other than *Success*.
    Refused {
        step: String,
        reason: String,
        message: String,
    },
    /// The library could not write the request or read the response.
    Library { step: String, error: String },
    /// Everything was exchanged, and the result is not what it must be.
    Wrong(String),
    /// The library says the request does not exist in this KMIP version.
    NotInVersion(String),
    /// The message could not be exchanged.
    Transport { step: String, error: String },
    /// The check passes only the flexible way ([`Way::Flexible`]); the
    /// outcome of the standard way is kept.
    Flexible(Box<Outcome>),
}

impl Outcome {
    /// The check passes, the standard way or the flexible one: the server
    /// can be used for it.
    pub fn is_pass(&self) -> bool {
        matches!(self, Outcome::Pass | Outcome::Flexible(_))
    }

    /// The check passes with the library as it is by default.
    pub fn is_standard_pass(&self) -> bool {
        *self == Outcome::Pass
    }

    /// The server answered *Operation Not Supported*.
    #[allow(dead_code)]
    pub fn is_not_supported(&self) -> bool {
        matches!(self, Outcome::Refused { reason, .. } if reason == "Operation Not Supported")
    }

    /// A short name of the kind of outcome.
    pub fn kind(&self) -> &'static str {
        match self {
            Outcome::Pass => "pass",
            Outcome::Refused { .. } => "server refuses",
            Outcome::Library { .. } => "library error",
            Outcome::Wrong(_) => "wrong result",
            Outcome::NotInVersion(_) => "not in this version",
            Outcome::Transport { .. } => "transport error",
            Outcome::Flexible(_) => "pass, flexible only",
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Pass => f.write_str("pass"),
            Outcome::Refused {
                step,
                reason,
                message,
            } => write!(f, "server refuses {step}: {reason}: {message}"),
            Outcome::Library { step, error } => write!(f, "library error at {step}: {error}"),
            Outcome::Wrong(what) => write!(f, "wrong result: {what}"),
            Outcome::NotInVersion(what) => write!(f, "not in this version: {what}"),
            Outcome::Transport { step, error } => write!(f, "transport error at {step}: {error}"),
            Outcome::Flexible(standard) => {
                write!(
                    f,
                    "pass only the flexible way; the standard way: {standard}"
                )
            }
        }
    }
}

/// Why a check stops before passing.
#[derive(Debug)]
pub struct Fail(pub Outcome);

impl Fail {
    pub fn wrong(what: impl Into<String>) -> Fail {
        Fail(Outcome::Wrong(what.into()))
    }
}

/// The result of the body of a check.
pub type Checked<T = ()> = Result<T, Fail>;

/// Fails the check with `what` unless `condition` holds.
pub fn ensure(condition: bool, what: impl FnOnce() -> String) -> Checked {
    if condition {
        Ok(())
    } else {
        Err(Fail::wrong(what()))
    }
}

/// One check, in one configuration.
#[derive(Debug, Clone)]
pub struct Record {
    pub area: Area,
    /// The row of the table: an operation, an object type, an algorithm...
    pub row: String,
    /// What is tried for that row.
    pub variant: String,
    /// The requests of the check, for the detail list.
    pub sent: String,
    pub config: Config,
    pub outcome: Outcome,
    /// Facts worth showing next to the outcome.
    pub notes: Vec<String>,
}

fn reason_name(reason: Option<protocol::Enumerated<ResultReason>>) -> String {
    reason.map_or_else(|| "no Result Reason".into(), |reason| reason.to_string())
}

fn classify(step: &str, error: Error, encoding: bool) -> Outcome {
    let step = step.to_string();
    match error {
        Error::Server {
            reason, message, ..
        } => Outcome::Refused {
            step,
            reason: reason_name(reason),
            message: message.unwrap_or_default(),
        },
        // The payload is encoded before sending to tell these apart; the
        // operation itself is only refused when the message is written.
        Error::Protocol(protocol::Error::NotInVersion { what, version })
            if encoding || what.starts_with("Operation ") =>
        {
            Outcome::NotInVersion(format!("{what} does not exist in KMIP {version}"))
        }
        Error::Transport(error) => Outcome::Transport {
            step,
            error: error.to_string(),
        },
        error if encoding => Outcome::Library {
            step,
            error: format!("the request cannot be encoded: {error}"),
        },
        error => Outcome::Library {
            step,
            error: format!("the response cannot be read: {error}"),
        },
    }
}

/// A connection in one configuration, and what the checks did with it.
pub struct Session {
    pub config: Config,
    /// How the library behaves in the attempt that is running.
    way: Way,
    client: Option<Client>,
    pub records: Vec<Record>,
    created: Vec<Identifier>,
    notes: Vec<String>,
    counter: u32,
    /// Whether the last check ran (`KMIPKIT_INTEROP_ONLY` skips some).
    ran: bool,
    /// Objects that could not be destroyed.
    pub left_behind: Vec<String>,
}

impl Session {
    pub fn new(config: Config) -> Session {
        Session {
            config,
            way: Way::Standard,
            client: None,
            records: Vec::new(),
            created: Vec::new(),
            notes: Vec::new(),
            counter: 0,
            ran: false,
            left_behind: Vec::new(),
        }
    }

    pub fn version(&self) -> Version {
        self.config.version
    }

    /// The client, connecting first if there is no connection.
    pub fn client(&mut self) -> Checked<&mut Client> {
        if self.client.is_none() {
            let client = self.config.connect(self.way).map_err(|error| {
                Fail(Outcome::Transport {
                    step: "connect".into(),
                    error: error.to_string(),
                })
            })?;
            self.client = Some(client);
        }
        Ok(self.client.as_mut().expect("just connected"))
    }

    /// Sends the call `build` prepares. `step` names it in the outcome if it
    /// fails.
    pub fn go<O, F>(&mut self, step: &str, build: F) -> Checked<O::Response>
    where
        O: Operation,
        F: for<'c> FnOnce(&'c mut Client) -> Call<'c, O>,
    {
        let version = self.version();
        let client = self.client()?;
        let call = build(client);
        // Encoding first, apart from sending, tells a request the library
        // cannot write from a response it cannot read.
        if let Err(error) = call.request().encode(version) {
            return Err(Fail(classify(step, Error::Protocol(error), true)));
        }
        let result = call.send();
        self.settle(step, result)
    }

    /// What a failed step of a check is, for the checks that talk to the
    /// client themselves (batches).
    pub fn fail(step: &str, error: Error) -> Fail {
        Fail(classify(step, error, false))
    }

    /// Sends a request built by hand.
    pub fn send<O: Operation>(&mut self, step: &str, request: &O) -> Checked<O::Response> {
        let version = self.version();
        if let Err(error) = request.encode(version) {
            return Err(Fail(classify(step, Error::Protocol(error), true)));
        }
        let result = self.client()?.send(request);
        self.settle(step, result)
    }

    fn settle<T>(&mut self, step: &str, result: Result<T, Error>) -> Checked<T> {
        result.map_err(|error| {
            if matches!(error, Error::Transport(_)) {
                // The connection may be unusable: the next request opens
                // another.
                self.client = None;
            }
            Fail(classify(step, error, false))
        })
    }

    /// Sends every request from now on with `credential` too, on a new
    /// connection that the next check does not inherit.
    pub fn with_credential(&mut self, credential: Credential) -> Checked {
        self.client = None;
        self.client()?.add_credential(credential);
        Ok(())
    }

    /// Forgets the connection, so that the next request opens a clean one.
    pub fn reconnect(&mut self) {
        self.client = None;
    }

    /// A name no other object of this run has.
    pub fn name(&mut self) -> String {
        self.counter += 1;
        format!(
            "kmipkit-interop-{}-{}-{}",
            std::process::id(),
            self.config.label().replace([' ', '/', '.'], ""),
            self.counter
        )
    }

    /// Remembers an object to destroy when the check ends.
    pub fn track(&mut self, id: &Identifier) {
        self.created.push(id.clone());
    }

    /// Adds a fact to the record of the running check.
    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    /// Runs one check and records its outcome; whatever it created is
    /// destroyed afterwards.
    ///
    /// The check is tried the standard way. If it does not pass, it is
    /// tried again the flexible way, from the start and on a new
    /// connection: passing either way is passing (the record says which),
    /// and only failing both is failing.
    pub fn check(
        &mut self,
        area: Area,
        row: &str,
        variant: &str,
        sent: &str,
        body: impl Fn(&mut Session) -> Checked,
    ) {
        self.ran = variable("ONLY").is_none_or(|only| row.contains(&only));
        if !self.ran {
            return;
        }
        self.notes.clear();
        let mut outcome = match body(self) {
            Ok(()) => Outcome::Pass,
            Err(Fail(outcome)) => outcome,
        };
        // What the standard does not have in this version, no option adds.
        if !outcome.is_pass() && !matches!(outcome, Outcome::NotInVersion(_)) {
            self.clean_up();
            let standard_notes = std::mem::take(&mut self.notes);
            self.way = Way::Flexible;
            self.client = None;
            match body(self) {
                Ok(()) => outcome = Outcome::Flexible(Box::new(outcome)),
                Err(Fail(flexible)) => {
                    self.notes = standard_notes;
                    if flexible != outcome {
                        self.notes.push(format!("the flexible way: {flexible}"));
                    }
                }
            }
            self.clean_up();
            self.way = Way::Standard;
            self.client = None;
        }
        if env::var_os("KMIPKIT_INTEROP_VERBOSE").is_some() || !outcome.is_pass() {
            println!("[{}] {row} / {variant}: {outcome}", self.config.label());
        }
        self.records.push(Record {
            area,
            row: row.into(),
            variant: variant.into(),
            sent: sent.into(),
            config: self.config,
            outcome,
            notes: std::mem::take(&mut self.notes),
        });
        self.clean_up();
    }

    /// Records, for another row, the outcome the last check had: one
    /// exchange can be the evidence for two tables.
    pub fn also(&mut self, area: Area, row: &str) {
        if !self.ran {
            return;
        }
        let last = self.records.last().expect("a check ran").clone();
        self.records.push(Record {
            area,
            row: row.into(),
            ..last
        });
    }

    /// Destroys the objects of the check that just ended, whatever state
    /// they are in.
    fn clean_up(&mut self) {
        let created = std::mem::take(&mut self.created);
        if created.is_empty() {
            return;
        }
        // A check may have left credentials on the connection, or broken it.
        if self.client.is_none() && self.client().is_err() {
            self.left_behind
                .extend(created.iter().map(ToString::to_string));
            return;
        }
        let client = self.client.as_mut().expect("connected");
        for id in created.iter().rev() {
            let reason = RevocationReason {
                code: RevocationReasonCode::CessationOfOperation.into(),
                message: None,
            };
            // Only an active object needs revoking; the result does not
            // matter.
            let _ = client.revoke(id, reason).send();
            match client.destroy(id).send() {
                Ok(_) => {}
                // Destroyed already, with its key pair or by the check.
                Err(Error::Server { .. }) => {}
                Err(_) => {
                    self.left_behind.push(id.to_string());
                    self.client = None;
                    return;
                }
            }
        }
    }
}

/// A request sent as `O` whose response is kept as the fields the server
/// sent, for the checks that must read a response the library rejects.
#[derive(Debug, Clone)]
pub struct Raw<O>(pub O);

/// The fields of a response payload, undecoded.
#[derive(Debug, Clone)]
pub struct Fields(pub Vec<Ttlv>);

impl Response for Fields {
    fn set_raw(&mut self, _raw: RawMessages) {}

    // Every field is in the list, those of vendors too.
    fn extensions(&self) -> &[Ttlv] {
        &[]
    }

    // No field is read, so none is unreadable.
    fn unread_attributes(&self) -> &[Ttlv] {
        &[]
    }

    fn set_unread_attributes(&mut self, _attributes: Vec<Ttlv>) {}
}

impl<O: Operation> Payload for Raw<O> {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>, protocol::Error> {
        self.0.encode(version)
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<Self, protocol::Error> {
        O::decode(fields, version).map(Raw)
    }
}

impl<O: Operation> Operation for Raw<O> {
    const OPERATION: kmipkit::spec::Operation = O::OPERATION;
    type Response = Fields;
}

impl Payload for Fields {
    fn encode(&self, _version: Version) -> Result<Vec<Ttlv>, protocol::Error> {
        Ok(self.0.clone())
    }

    fn decode(fields: &[Ttlv], _version: Version) -> Result<Self, protocol::Error> {
        Ok(Fields(fields.to_vec()))
    }
}
