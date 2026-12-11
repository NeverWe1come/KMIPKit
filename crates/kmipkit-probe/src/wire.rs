//! How the probe reaches the server: the library's own transports, each
//! wrapped so that every exchange can be written to a transcript; or a
//! transcript played back, so that a run can be repeated without the server.
//!
//! The boundary is the library's [`Transport`]: what goes in is the request
//! in TTLV and how JSON and XML are written for it (the [`Naming`]); what
//! comes out is the answer in TTLV, with its text when it was JSON or XML,
//! or the transport's error. Everything the probe decides comes from what
//! the client makes of that, so a transcript played back gives the same
//! decisions.
//!
//! A transcript never holds a credential nor key material: the
//! *Authentication* of every request is taken out before it is written (and
//! before a request is compared with one played back), and the bytes of
//! every *Key Material* of an answer are written as zeros.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use kmipkit::codec::{self, Naming};
use kmipkit::spec::Tag;
use kmipkit::transport::https::HttpsTransport;
use kmipkit::transport::tls::{TlsConfig, TlsTransport};
use kmipkit::transport::{self, Encoding, Received, Transport, UnreadAnswer};
use kmipkit::ttlv::{self, Ttlv, Value};
use serde_json::{Value as Json, json};

/// One way of talking to the server: a transport and the encoding of its
/// messages. The names are those of `--transports`, as in `kmipkit-verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Channel {
    /// TTLV straight over TLS (`ttlv-tls`, port 5696 by default).
    TtlvTls,
    /// TTLV in HTTPS requests (`ttlv-https`, port 9998 and path `/kmip`).
    TtlvHttps,
    /// JSON in HTTPS requests (`json-https`).
    JsonHttps,
    /// XML in HTTPS requests (`xml-https`).
    XmlHttps,
}

impl Channel {
    /// Every channel, in the order of the report.
    pub const ALL: [Channel; 4] = [
        Channel::TtlvTls,
        Channel::TtlvHttps,
        Channel::JsonHttps,
        Channel::XmlHttps,
    ];

    /// The name in `--transports`.
    pub fn key(self) -> &'static str {
        match self {
            Channel::TtlvTls => "ttlv-tls",
            Channel::TtlvHttps => "ttlv-https",
            Channel::JsonHttps => "json-https",
            Channel::XmlHttps => "xml-https",
        }
    }

    /// The channel named `key` in `--transports`.
    pub fn from_key(key: &str) -> Option<Channel> {
        Channel::ALL
            .into_iter()
            .find(|channel| channel.key() == key)
    }

    /// How the report names it.
    pub fn label(self) -> &'static str {
        match self {
            Channel::TtlvTls => "TTLV/TLS",
            Channel::TtlvHttps => "TTLV/HTTPS",
            Channel::JsonHttps => "JSON/HTTPS",
            Channel::XmlHttps => "XML/HTTPS",
        }
    }

    /// The encoding of its messages.
    pub fn encoding(self) -> Encoding {
        match self {
            Channel::TtlvTls | Channel::TtlvHttps => Encoding::Ttlv,
            Channel::JsonHttps => Encoding::Json,
            Channel::XmlHttps => Encoding::Xml,
        }
    }

    /// Whether its messages are JSON or XML, which the settings of a
    /// profile are about.
    pub fn is_text(self) -> bool {
        self.encoding() != Encoding::Ttlv
    }

    /// Whether it is HTTPS.
    pub fn is_https(self) -> bool {
        self != Channel::TtlvTls
    }
}

/// Where the server is and how to reach it.
#[derive(Debug, Clone)]
pub(crate) struct Address {
    pub host: String,
    pub tls_port: u16,
    pub https_port: u16,
    pub https_path: String,
    pub tls: TlsConfig,
}

/// The transcript of a run: what went to the server and what came back,
/// in order, one JSON object per line. [`Transcript::text`] is what is
/// written to a file; [`Transcript::parse`] reads it back.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Transcript {
    entries: Vec<Json>,
}

impl Transcript {
    /// The first line of a transcript file.
    const HEADER: &'static str = "kmipkit-probe transcript 1";

    /// The transcript as text: a first line that says what it is, then one
    /// JSON object per line.
    pub fn text(&self) -> String {
        let mut text = format!("{}\n", Transcript::HEADER);
        for entry in &self.entries {
            text.push_str(&entry.to_string());
            text.push('\n');
        }
        text
    }

    /// Reads a transcript written by [`text`](Transcript::text).
    pub fn parse(text: &str) -> Result<Transcript, String> {
        let mut lines = text.lines();
        if lines.next() != Some(Transcript::HEADER) {
            return Err(format!(
                "not a transcript: the first line is not `{}`",
                Transcript::HEADER
            ));
        }
        let mut entries = Vec::new();
        for (number, line) in lines.enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: Json = serde_json::from_str(line)
                .map_err(|error| format!("line {}: {error}", number + 2))?;
            entries.push(entry);
        }
        Ok(Transcript { entries })
    }

    /// How many exchanges and connections it holds.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds nothing.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// What happens to the exchanges: written down, or played back.
enum Mode {
    /// Nothing is kept.
    Live,
    /// Every exchange is added to a transcript.
    Recording(Transcript),
    /// The answers come from a transcript, in order; `mismatch` says where
    /// the run first asked something the transcript does not have.
    Replaying {
        transcript: Transcript,
        next: usize,
        mismatch: Option<String>,
    },
}

/// How the probe opens connections: to the server, or to a transcript.
#[derive(Clone)]
pub(crate) struct Link {
    address: Address,
    mode: Arc<Mutex<Mode>>,
}

impl Link {
    pub fn live(address: Address, record: bool) -> Link {
        let mode = if record {
            Mode::Recording(Transcript::default())
        } else {
            Mode::Live
        };
        Link {
            address,
            mode: Arc::new(Mutex::new(mode)),
        }
    }

    pub fn replay(address: Address, transcript: Transcript) -> Link {
        Link {
            address,
            mode: Arc::new(Mutex::new(Mode::Replaying {
                transcript,
                next: 0,
                mismatch: None,
            })),
        }
    }

    /// The transcript recorded so far, if this link records.
    pub fn transcript(&self) -> Option<Transcript> {
        match &*self.mode.lock().unwrap_or_else(|e| e.into_inner()) {
            Mode::Recording(transcript) => Some(transcript.clone()),
            _ => None,
        }
    }

    /// Where a run played back first differed from its transcript, if it
    /// did; and whether it used every entry of it.
    pub fn replay_mismatch(&self) -> Option<String> {
        match &*self.mode.lock().unwrap_or_else(|e| e.into_inner()) {
            Mode::Replaying {
                transcript,
                next,
                mismatch,
            } => mismatch.clone().or_else(|| {
                (*next != transcript.len()).then(|| {
                    format!(
                        "the run used {next} of the {} entries of the transcript",
                        transcript.len()
                    )
                })
            }),
            _ => None,
        }
    }

    /// Opens a connection over `channel`, without sending anything.
    pub fn open(&self, channel: Channel) -> Result<Box<dyn Transport>, transport::Error> {
        let mut mode = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        if let Mode::Replaying { .. } = &*mode {
            let entry = json!({ "open": channel.key() });
            return match replay(&mut mode, &entry) {
                Ok(answer) => match answer.get("error") {
                    Some(error) => Err(error_from_json(error, channel.encoding())),
                    None => Ok(Box::new(Played {
                        channel,
                        mode: Arc::clone(&self.mode),
                    })),
                },
                Err(error) => Err(error),
            };
        }
        // Connecting writes lines of the logs, for a function of the program.
        drop(mode);
        let opened = self.connect(channel);
        let mut mode = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        if let Mode::Recording(transcript) = &mut *mode {
            let mut entry = json!({ "open": channel.key() });
            if let Err(error) = &opened {
                entry["error"] = error_to_json(error);
            }
            transcript.entries.push(entry);
        }
        let inner = opened?;
        Ok(Box::new(Recorded {
            inner,
            channel,
            mode: Arc::clone(&self.mode),
        }))
    }

    fn connect(&self, channel: Channel) -> Result<Box<dyn Transport>, transport::Error> {
        let address = &self.address;
        let encoding = channel.encoding();
        Ok(if channel.is_https() {
            Box::new(
                HttpsTransport::connect(&address.host, address.https_port, &address.tls)?
                    .with_path(address.https_path.clone())
                    .with_encoding(encoding),
            )
        } else {
            Box::new(
                TlsTransport::connect(&address.host, address.tls_port, &address.tls)?
                    .with_encoding(encoding),
            )
        })
    }
}

/// Takes the next entry of the transcript, which must be `expected`
/// (compared without its answer), and gives it whole.
fn replay(mode: &mut Mode, expected: &Json) -> Result<Json, transport::Error> {
    let Mode::Replaying {
        transcript,
        next,
        mismatch,
    } = mode
    else {
        unreachable!("only a link that replays replays");
    };
    let fail = |mismatch: &mut Option<String>, what: String| {
        if mismatch.is_none() {
            *mismatch = Some(what.clone());
        }
        transport::Error::Configuration(format!("transcript: {what}"))
    };
    let Some(entry) = transcript.entries.get(*next) else {
        return Err(fail(
            mismatch,
            format!("the run went on after its end, with {expected}"),
        ));
    };
    let asked = |entry: &Json| {
        let mut asked = entry.clone();
        if let Some(map) = asked.as_object_mut() {
            map.remove("error");
            map.remove("ttlv");
            map.remove("text");
        }
        asked
    };
    if asked(entry) != *expected {
        return Err(fail(
            mismatch,
            format!(
                "entry {} is {}, and the run asked {expected}",
                *next + 1,
                asked(entry)
            ),
        ));
    }
    *next += 1;
    Ok(entry.clone())
}

/// A connection to the server whose exchanges a transcript may record.
struct Recorded {
    inner: Box<dyn Transport>,
    channel: Channel,
    mode: Arc<Mutex<Mode>>,
}

impl Recorded {
    fn record(
        &self,
        naming: Option<&Naming>,
        request: &[u8],
        result: &Result<Received, transport::Error>,
    ) {
        let mut mode = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        if let Mode::Recording(transcript) = &mut *mode {
            let mut entry = exchange_entry(self.channel, naming, request);
            match result {
                Ok(received) => {
                    entry["ttlv"] = Json::String(hex(&redact_response(&received.ttlv)));
                    if let Some((_, text)) = &received.text {
                        entry["text"] = Json::String(redact_text(self.channel, text));
                    }
                }
                Err(error) => entry["error"] = error_to_json(error),
            }
            transcript.entries.push(entry);
        }
    }
}

impl Transport for Recorded {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        self.exchange_keeping_text(request)
            .map(|received| received.ttlv)
    }

    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, transport::Error> {
        let result = self.inner.exchange_keeping_text(request);
        self.record(None, request, &result);
        result
    }

    fn exchange_naming(
        &mut self,
        request: &[u8],
        naming: &Naming,
    ) -> Result<Received, transport::Error> {
        let result = self.inner.exchange_naming(request, naming);
        self.record(Some(naming), request, &result);
        result
    }

    fn encoding(&self) -> Option<Encoding> {
        self.inner.encoding()
    }
}

/// A connection whose answers come from a transcript.
struct Played {
    channel: Channel,
    mode: Arc<Mutex<Mode>>,
}

impl Played {
    fn play(&self, naming: Option<&Naming>, request: &[u8]) -> Result<Received, transport::Error> {
        let mut mode = self.mode.lock().unwrap_or_else(|e| e.into_inner());
        let entry = replay(&mut mode, &exchange_entry(self.channel, naming, request))?;
        if let Some(error) = entry.get("error") {
            return Err(error_from_json(error, self.channel.encoding()));
        }
        let ttlv = entry
            .get("ttlv")
            .and_then(Json::as_str)
            .and_then(unhex)
            .unwrap_or_default();
        let text = entry
            .get("text")
            .and_then(Json::as_str)
            .map(|text| (self.channel.encoding(), text.as_bytes().to_vec()));
        Ok(Received { ttlv, text })
    }
}

impl Transport for Played {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        self.play(None, request).map(|received| received.ttlv)
    }

    fn exchange_keeping_text(&mut self, request: &[u8]) -> Result<Received, transport::Error> {
        self.play(None, request)
    }

    fn exchange_naming(
        &mut self,
        request: &[u8],
        naming: &Naming,
    ) -> Result<Received, transport::Error> {
        self.play(Some(naming), request)
    }

    fn encoding(&self) -> Option<Encoding> {
        Some(self.channel.encoding())
    }
}

/// The entry of an exchange, without its answer.
fn exchange_entry(channel: Channel, naming: Option<&Naming>, request: &[u8]) -> Json {
    let mut entry = json!({
        "send": channel.key(),
        "request": hex(&redact_request(request)),
    });
    if let Some(naming) = naming {
        entry["naming"] = Json::String(naming_text(naming));
    }
    entry
}

/// How JSON and XML are written, as a short text that is the same for the
/// same naming.
pub(crate) fn naming_text(naming: &Naming) -> String {
    let mut parts: Vec<String> = naming
        .vendors
        .iter()
        .map(|vendor| format!("vendor={}", vendor.product))
        .collect();
    let flags = [
        (naming.vendor_names, "vendor_names"),
        (naming.hexadecimal_enumerations, "hexadecimal_enumerations"),
        (naming.hexadecimal_tags, "hexadecimal_tags"),
        (naming.mask_numbers, "mask_numbers"),
        (naming.hexadecimal_numbers, "hexadecimal_numbers"),
        (naming.hexadecimal_date_times, "hexadecimal_date_times"),
        (naming.structure_types, "structure_types"),
        (naming.xml_namespace, "xml_namespace"),
        (naming.strict_reading, "strict_reading"),
    ];
    parts.extend(
        flags
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, name)| (*name).to_string()),
    );
    parts.join(",")
}

/// The request without its *Authentication*: what the transcript keeps
/// and what a request played back is compared on.
fn redact_request(request: &[u8]) -> Vec<u8> {
    let Ok(mut tree) = ttlv::decode(request) else {
        return request.to_vec();
    };
    if let Value::Structure(items) = &mut tree.value {
        for item in items.iter_mut() {
            if item.tag.known() == Some(Tag::RequestHeader)
                && let Value::Structure(fields) = &mut item.value
            {
                fields.retain(|field| field.tag.known() != Some(Tag::Authentication));
            }
        }
    }
    ttlv::encode(&tree).unwrap_or_else(|_| request.to_vec())
}

/// The answer with the bytes of every *Key Material* written as zeros.
fn redact_response(response: &[u8]) -> Vec<u8> {
    let Ok(mut tree) = ttlv::decode(response) else {
        return response.to_vec();
    };
    zero_key_material(&mut tree, false);
    ttlv::encode(&tree).unwrap_or_else(|_| response.to_vec())
}

fn zero_key_material(item: &mut Ttlv, inside: bool) {
    let inside = inside || item.tag.known() == Some(Tag::KeyMaterial);
    match &mut item.value {
        Value::Structure(children) => {
            for child in children.iter_mut() {
                zero_key_material(child, inside);
            }
        }
        Value::ByteString(bytes) | Value::BigInteger(bytes) if inside => bytes.fill(0),
        _ => {}
    }
}

/// The text of an answer in JSON or XML, with its key material written as
/// zeros as in its TTLV; as it arrived when there is none.
fn redact_text(channel: Channel, text: &[u8]) -> String {
    let as_text = String::from_utf8_lossy(text).into_owned();
    let decoded = match channel.encoding() {
        Encoding::Json => codec::json::decode(&as_text),
        Encoding::Xml => codec::xml::decode(&as_text),
        _ => return as_text,
    };
    let Ok(tree) = decoded else {
        return as_text;
    };
    let mut redacted = tree.clone();
    zero_key_material(&mut redacted, false);
    if redacted == tree {
        return as_text;
    }
    let encoded = match channel.encoding() {
        Encoding::Json => codec::json::encode(&redacted),
        _ => codec::xml::encode(&redacted),
    };
    encoded.unwrap_or_default()
}

fn error_to_json(error: &transport::Error) -> Json {
    match error {
        transport::Error::Configuration(message) => {
            json!({ "kind": "configuration", "message": message })
        }
        transport::Error::Io(error) => {
            json!({ "kind": "io", "io": format!("{:?}", error.kind()), "message": error.to_string() })
        }
        transport::Error::Handshake(message) => json!({ "kind": "handshake", "message": message }),
        transport::Error::Framing(error) => {
            json!({ "kind": "framing", "message": error.to_string() })
        }
        transport::Error::Encoding(message) => json!({ "kind": "encoding", "message": message }),
        transport::Error::DecodeText { error, answer, .. } => json!({
            "kind": "decode_text",
            "path": error.path,
            "message": error.message,
            "answer": answer
                .as_ref()
                .map(|answer| String::from_utf8_lossy(answer.bytes()).into_owned()),
        }),
        transport::Error::Http(message) => json!({ "kind": "http", "message": message }),
        other => json!({ "kind": "other", "message": other.to_string() }),
    }
}

fn error_from_json(error: &Json, encoding: Encoding) -> transport::Error {
    let text = |key: &str| {
        error
            .get(key)
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string()
    };
    match text("kind").as_str() {
        "configuration" => transport::Error::Configuration(text("message")),
        "io" => {
            let kind = match text("io").as_str() {
                "ConnectionRefused" => std::io::ErrorKind::ConnectionRefused,
                "TimedOut" => std::io::ErrorKind::TimedOut,
                "ConnectionReset" => std::io::ErrorKind::ConnectionReset,
                "UnexpectedEof" => std::io::ErrorKind::UnexpectedEof,
                _ => std::io::ErrorKind::Other,
            };
            transport::Error::Io(std::io::Error::new(kind, text("message")))
        }
        "handshake" => transport::Error::Handshake(text("message")),
        "encoding" => transport::Error::Encoding(text("message")),
        "decode_text" => transport::Error::DecodeText {
            encoding,
            error: codec::Error::new(text("path"), text("message")),
            answer: error
                .get("answer")
                .and_then(Json::as_str)
                .map(|answer| UnreadAnswer::new(encoding, answer.as_bytes())),
        },
        "http" => transport::Error::Http(text("message")),
        // Framing and anything else: a failure of the connection, which is
        // what the client makes of them.
        _ => transport::Error::Io(std::io::Error::other(text("message"))),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_goes_both_ways() {
        let bytes = [0u8, 1, 0xab, 0xff];
        assert_eq!(hex(&bytes), "0001abff");
        assert_eq!(unhex("0001abff").unwrap(), bytes);
        assert!(unhex("abc").is_none());
    }

    /// Opening a connection writes lines of the logs, which go to a function
    /// of the program's: the link is not locked then.
    #[test]
    fn no_line_is_written_with_the_link_locked() {
        type Line = (Arc<Mutex<Mode>>, Vec<bool>);
        static LOOKED: Mutex<Option<Line>> = Mutex::new(None);
        struct Looks;
        impl log::Log for Looks {
            fn enabled(&self, _: &log::Metadata<'_>) -> bool {
                true
            }
            fn log(&self, _: &log::Record<'_>) {
                if let Some((mode, free)) = LOOKED.lock().unwrap().as_mut() {
                    free.push(mode.try_lock().is_ok());
                }
            }
            fn flush(&self) {}
        }
        log::set_logger(&Looks).unwrap();
        log::set_max_level(log::LevelFilter::Trace);

        let link = Link::live(
            Address {
                host: "localhost".to_owned(),
                tls_port: 1,
                https_port: 1,
                https_path: "/kmip".to_owned(),
                tls: TlsConfig::default(),
            },
            true,
        );
        *LOOKED.lock().unwrap() = Some((Arc::clone(&link.mode), Vec::new()));
        for channel in [Channel::TtlvTls, Channel::JsonHttps] {
            assert!(link.open(channel).is_err(), "nothing listens on port 1");
        }
        let (_, free) = LOOKED.lock().unwrap().take().unwrap();
        assert!(free.len() > 1, "no line was written");
        assert!(free.iter().all(|free| *free), "{free:?}");
        assert_eq!(link.transcript().unwrap().len(), 2);
    }

    #[test]
    fn key_material_is_written_as_zeros() {
        let tree = Ttlv::structure(
            Tag::KeyBlock,
            vec![Ttlv::structure(
                Tag::KeyValue,
                vec![Ttlv::structure(
                    Tag::KeyMaterial,
                    vec![Ttlv::new(Tag::Modulus, Value::BigInteger(vec![7; 8]))],
                )],
            )],
        );
        let bytes = ttlv::encode(&tree).unwrap();
        let redacted = ttlv::decode(&redact_response(&bytes)).unwrap();
        let text = format!("{redacted:?}");
        assert!(!text.contains('7'), "{text}");
    }
}
