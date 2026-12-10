//! The probe's own objects: made only where a setting cannot be measured
//! without one, each named `kmipkit-probe-<run>-<n>`; the ledger that lists
//! them; and the cleanup, which destroys every one of them, newest first,
//! and then checks that none is left that can be used.
//!
//! **What the probe may destroy.** An object is the probe's if the server
//! gave its identifier in the answer to the request that made it. That is
//! the only way an identifier enters the ledger. What *Locate* gives is
//! never trusted: a server that does not read the *Name* it is asked for
//! may answer with every object its client can see, and such a server is
//! what the probe is for. So before *Locate* is used ([`find`]: for a name
//! whose answer was lost, and to check at the end that nothing has the name
//! of an object destroyed) it is asked for a name no object has, as a
//! control; and each object it gives is asked for its *Name*, which must
//! be exactly the one looked for. Anything else is not touched.
//!
//! **The ledger** is also a file (`kmipkit-probe-<run>.ledger` in the
//! directory of the output, [`ledger_file`]), written and synced line by
//! line as the run goes: the name before the request that may make an
//! object with it, the identifier as soon as it is known. If a line cannot
//! be written, no object is made. If the process is killed before its
//! cleanup, `kmipkit-probe --cleanup` reads the file and destroys what it
//! lists, and nothing else.
//!
//! An object counts as gone only when the server said so: an answer that
//! did not arrive, or that could not be read, is not a *no*; and neither is
//! a *Locate* that finds nothing (Cosmian KMS 5.30.0 keeps no *Name* of a
//! certificate).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute, Name, RevocationReason};
use kmipkit::protocol::operations::AttributeReference;
use kmipkit::protocol::operations::{
    CreateRequest, DestroyRequest, GetAttributesRequest, GetRequest, RevokeRequest,
};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, ObjectType, RevocationReasonCode, State, Tag,
};

use crate::knobs::Choice;
use crate::session::{Answer, Session, answer_of};
use crate::wire::Channel;

/// The name of the ledger file of the run `run` in the directory of the
/// output: `kmipkit-probe-<run>.ledger`.
pub fn ledger_file(run: &str) -> String {
    format!("kmipkit-probe-{run}.ledger")
}

/// The first line of a ledger file.
const LEDGER_HEADER: &str = "kmipkit-probe ledger 1";

/// The most objects one run makes: what `--cleanup --run` looks for by
/// name when there is no ledger.
pub const MAX_OBJECTS: usize = 32;

/// The most objects that *Locate* gives for one name that are asked for
/// their *Name*: a server that looks by name gives one.
const MAX_ASKED: usize = 4;

/// An object the probe made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// Its *Unique Identifier*.
    pub id: String,
    /// Its name, `kmipkit-probe-<run>-<n>`.
    pub name: String,
    /// What it is, in a few words.
    pub what: String,
}

/// The objects of a run, and the names it gave or was about to give.
#[derive(Debug)]
pub(crate) struct Ledger {
    pub run: String,
    next: usize,
    pub objects: Vec<Made>,
    /// Every name asked for that the server did not refuse.
    pub names: Vec<String>,
    file: Option<PathBuf>,
    /// How much of the file is whole lines.
    written: u64,
    /// Why the file could not be written, once it could not: no object is
    /// made from then on.
    pub failure: Option<String>,
}

impl Ledger {
    /// A ledger for `run` against `server` ([`server_name`]), also written
    /// to `file` if given: a new one, since an old one may list objects that
    /// are still there.
    pub fn new(run: &str, server: &str, file: Option<PathBuf>) -> Result<Ledger, String> {
        let mut written = 0;
        if let Some(path) = &file {
            let header = format!("{LEDGER_HEADER}\nrun {run}\nserver {server}\n");
            create(path, &header).map_err(|error| {
                let why = if error.kind() == io::ErrorKind::AlreadyExists {
                    "it is there already: finish that run with --cleanup, or give this one another \
                     --run"
                        .to_string()
                } else {
                    error.to_string()
                };
                format!("{}: {why}", path.display())
            })?;
            written = header.len() as u64;
        }
        Ok(Ledger {
            run: run.to_string(),
            next: 0,
            objects: Vec::new(),
            names: Vec::new(),
            file,
            written,
            failure: None,
        })
    }

    /// Writes `line` and syncs it. The file is opened each time, so that one
    /// that was removed is noticed.
    fn write(&mut self, line: &str) -> Result<(), String> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        let line = format!("{line}\n");
        let written = OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|mut file| {
                if file.metadata()?.len() < self.written {
                    return Err(io::Error::other("it is shorter than it was"));
                }
                // Without what a write that failed left half-done.
                file.set_len(self.written)?;
                file.seek(SeekFrom::End(0))?;
                file.write_all(line.as_bytes())?;
                file.sync_data()
            });
        match written {
            Ok(()) => {
                self.written += line.len() as u64;
                Ok(())
            }
            Err(error) => {
                let why = format!("cannot write the ledger {}: {error}", path.display());
                self.failure = Some(why.clone());
                Err(why)
            }
        }
    }

    /// The name of the next object, written down before it is asked for. If
    /// it cannot be written, the object must not be asked for: after a kill
    /// nobody would know of it.
    pub fn reserve(&mut self) -> Result<String, String> {
        if let Some(why) = &self.failure {
            return Err(why.clone());
        }
        if self.next == MAX_OBJECTS {
            return Err(format!("a run makes at most {MAX_OBJECTS} objects"));
        }
        let name = format!("kmipkit-probe-{}-{}", self.run, self.next + 1);
        self.write(&format!("name {name}"))?;
        self.next += 1;
        self.names.push(name.clone());
        Ok(name)
    }

    /// The object with the name `name` was never asked for, or the server
    /// refused to make it: none has it.
    pub fn unused(&mut self, name: &str) {
        self.names.retain(|known| known != name);
        // If it cannot be written, a cleanup looks for a name nothing has.
        let _ = self.write(&format!("unused {name}"));
    }

    /// The request that was to make the object `name` failed with `error`.
    /// If the server refused it, or it was never sent, there is no object;
    /// otherwise the answer was lost, the object may be there, and its name
    /// stays for the cleanup to look for.
    pub fn not_made(&mut self, error: &kmipkit::Error, name: &str) {
        if matches!(error, kmipkit::Error::Server { .. }) || error.nothing_was_sent() {
            self.unused(name);
        }
    }

    /// The server made the object `id` with the name `name`: it said so in
    /// the answer to the request that made it. No other identifier may be
    /// recorded.
    pub fn record(&mut self, id: &str, name: &str, what: &str) -> Result<(), String> {
        if id.is_empty() {
            return Err(format!(
                "the server made the object {name} and gave no identifier"
            ));
        }
        if self.objects.iter().any(|made| made.id == id) {
            return Err(format!(
                "the server gave the identifier of another object of the run for {name}"
            ));
        }
        self.objects.push(Made {
            id: id.to_string(),
            name: name.to_string(),
            what: what.to_string(),
        });
        // The identifier is the server's text: any characters.
        self.write(&format!("object {name} {}", serde_json::json!(id)))
    }

    /// The names asked for whose object is not known.
    pub fn unanswered(&self) -> Vec<String> {
        let known = |name: &String| self.objects.iter().any(|made| made.name == *name);
        self.names
            .iter()
            .filter(|name| !known(name))
            .cloned()
            .collect()
    }

    /// The cleanup found nothing left that can be used.
    pub fn finished(&mut self) {
        // If it cannot be written, `--cleanup` looks again and finds the
        // same.
        let _ = self.write("clean");
    }
}

/// Makes the file `path` with `text`, which must not be there, and syncs
/// it and its directory.
fn create(path: &Path, text: &str) -> io::Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    // Only Unix opens a directory to sync it.
    if cfg!(unix)
        && let Some(directory) = path.parent()
    {
        let directory = if directory.as_os_str().is_empty() {
            Path::new(".")
        } else {
            directory
        };
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

/// The server of a run, as its ledger names it: the host and both ports.
pub(crate) fn server_name(host: &str, tls_port: u16, https_port: u16) -> String {
    format!("{} {tls_port} {https_port}", host.to_ascii_lowercase())
}

/// What a ledger file lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LedgerFile {
    /// The run.
    pub run: String,
    /// The server of the run: its host and its two ports, separated by
    /// spaces. Empty if it is not known: then no identifier is.
    pub server: String,
    /// Every name the run asked an object for, but those the server
    /// refused.
    pub names: Vec<String>,
    /// Every object the server made, with its name: the identifier is the
    /// one it answered.
    pub objects: Vec<(String, String)>,
    /// The names the run may have asked for, when there is no ledger.
    pub possible: Vec<String>,
    /// Whether the run's cleanup ended with nothing left.
    pub clean: bool,
}

impl LedgerFile {
    /// Reads the ledger at `path`.
    pub fn read(path: &Path) -> Result<LedgerFile, String> {
        let text =
            fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        LedgerFile::parse(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Reads a ledger from its text. A last line without its end was being
    /// written when the process ended, and is not read: what it announced
    /// had not been asked for, or is looked for by its name.
    pub fn parse(text: &str) -> Result<LedgerFile, String> {
        let mut lines = whole_lines(text).lines();
        if lines.next() != Some(LEDGER_HEADER) {
            return Err(format!(
                "not a ledger: the first line is not `{LEDGER_HEADER}`"
            ));
        }
        let mut file = LedgerFile::default();
        for line in lines {
            let mut words = line.splitn(3, ' ');
            match (words.next(), words.next(), words.next()) {
                (Some("run"), Some(run), None) => file.run = run.to_string(),
                (Some("server"), Some(host), Some(ports)) => {
                    file.server = format!("{host} {ports}");
                }
                (Some("name"), Some(name), None) if is_probe_name(name) => {
                    file.names.push(name.to_string());
                }
                (Some("unused"), Some(name), None) => file.names.retain(|known| known != name),
                (Some("object"), Some(name), Some(id)) if is_probe_name(name) => {
                    let id: String = serde_json::from_str(id)
                        .map_err(|_| format!("a line it cannot read: {line:?}"))?;
                    file.objects.push((id, name.to_string()));
                }
                (Some("clean"), None, None) => file.clean = true,
                (Some(""), None, None) | (None, _, _) => {}
                _ => return Err(format!("a line it cannot read: {line:?}")),
            }
        }
        if file.run.is_empty() {
            return Err("no `run` line".into());
        }
        // The first ledgers did not say their server, and had identifiers
        // that Locate gave: only their names are used.
        if file.server.is_empty() {
            for (_, name) in std::mem::take(&mut file.objects) {
                if !file.names.contains(&name) {
                    file.names.push(name);
                }
            }
        }
        Ok(file)
    }

    /// A run of which only the identifier is known, not the ledger: the
    /// names it may have asked for.
    pub fn of_run(run: &str) -> LedgerFile {
        LedgerFile {
            run: run.to_string(),
            possible: (1..=MAX_OBJECTS)
                .map(|n| format!("kmipkit-probe-{run}-{n}"))
                .collect(),
            ..LedgerFile::default()
        }
    }

    /// What to clean up of a run: what its ledger at `path` says, and, when
    /// its identifier `run` is given too, the names it may have asked for
    /// without the ledger saying so. One of the two is enough; if both are
    /// given, the ledger is of that run.
    pub fn to_clean(path: Option<&Path>, run: Option<&str>) -> Result<LedgerFile, String> {
        let Some(path) = path else {
            let run = run.ok_or("neither a ledger nor the identifier of a run")?;
            if !is_run_id(run) {
                return Err(format!("{run}: {RUN_ID_RULE}"));
            }
            return Ok(LedgerFile::of_run(run));
        };
        let file = LedgerFile::read(path)?;
        let Some(run) = run else {
            return Ok(file);
        };
        if file.run != run {
            return Err(format!(
                "{}: the ledger of the run {}, not of {run}",
                path.display(),
                file.run
            ));
        }
        let mut ledger = LedgerFile::of_run(run);
        // The names the ledger has were asked for; the others may have
        // been.
        ledger.possible.retain(|name| {
            !file.names.contains(name) && !file.objects.iter().any(|(_, of)| of == name)
        });
        Ok(LedgerFile {
            possible: ledger.possible,
            ..file
        })
    }

    /// Writes in the ledger at `path` that nothing of its run is left.
    pub fn mark_clean(path: &Path) -> Result<(), String> {
        fs::read_to_string(path)
            .and_then(|text| fs::write(path, format!("{}clean\n", whole_lines(&text))))
            .map_err(|error| format!("{}: {error}", path.display()))
    }
}

/// `text` up to the end of its last whole line.
fn whole_lines(text: &str) -> &str {
    &text[..text.rfind('\n').map_or(0, |end| end + 1)]
}

/// What the identifier of a run is, as a refusal says it.
pub(crate) const RUN_ID_RULE: &str = "letters and digits, at most 32";

/// Whether `run` can be the identifier of a run: it is in the names of its
/// objects and of its ledger.
pub(crate) fn is_run_id(run: &str) -> bool {
    (1..=32).contains(&run.len()) && run.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Whether `name` is one the probe gives: `kmipkit-probe-<run>-<n>`.
pub fn is_probe_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("kmipkit-probe-") else {
        return false;
    };
    let Some((run, number)) = rest.rsplit_once('-') else {
        return false;
    };
    !run.is_empty()
        && run.chars().all(|c| c.is_ascii_alphanumeric())
        && !number.is_empty()
        && number.chars().all(|c| c.is_ascii_digit())
        && number != "0"
}

/// Where the probe's objects are made and destroyed: one channel at one
/// version, with the settings that work there.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Place {
    pub channel: Channel,
    pub version: Version,
    pub choice: Choice,
}

/// Makes an AES key of 128 bits for encrypting and decrypting, with the
/// next name of the ledger: its identifier and its name.
pub(crate) fn make_key(
    session: &mut Session,
    place: Place,
    ledger: &mut Ledger,
) -> Result<(String, String), String> {
    let name = ledger.reserve()?;
    let request = CreateRequest {
        object_type: ObjectType::SymmetricKey.into(),
        attributes: vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(128),
            Attribute::CryptographicUsageMask(
                CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
            ),
            Attribute::Name(Name::new(name.clone())),
        ],
        protection_storage_masks: None,
    };
    let what = format!("Create (an AES key of 128 bits, named {name})");
    let (number, result) = session.send(
        place.channel,
        place.version,
        &what,
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        false,
    );
    match result {
        Ok(response) => {
            let id = response.unique_identifier.to_string();
            ledger.record(&id, &name, "an AES key of 128 bits")?;
            Ok((id, name))
        }
        Err(error) => {
            ledger.not_made(&error, &name);
            Err(format!(
                "Create (#{number}): {}",
                answer_of(&error).describe()
            ))
        }
    }
}

/// The identifiers *Locate* gives for the name `name`, or why the server
/// did not say. They are what the server says, not objects of the probe:
/// see [`find`]. Sent even if the run was interrupted.
fn locate(session: &mut Session, place: Place, name: &str) -> Result<Vec<String>, String> {
    let request = crate::cases::locate(vec![Attribute::Name(Name::new(name.to_string()))], None);
    let what = format!("Locate (the Name {name})");
    let (number, result) = session.send(
        place.channel,
        place.version,
        &what,
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        true,
    );
    match result {
        Ok(found) => Ok(found
            .unique_identifiers
            .iter()
            .map(ToString::to_string)
            .collect()),
        Err(error) => Err(format!("#{number}: {}", answer_of(&error).describe())),
    }
}

/// The *Name*s the server says the object `id` has, or why it did not say.
/// `which` is the object in the report's words: an identifier that is not
/// known to be of the probe is somebody's, and is not written there.
fn names_of(
    session: &mut Session,
    place: Place,
    id: &str,
    which: &str,
) -> Result<Vec<String>, String> {
    let request = GetAttributesRequest {
        unique_identifier: Some(id.to_string().into()),
        attribute_references: vec![AttributeReference::Standard(Tag::Name.into())],
    };
    let (number, result) = session.send(
        place.channel,
        place.version,
        &format!("Get Attributes ({which}, its Name)"),
        &place.choice.forms(place.channel),
        &request,
        // Another attribute that cannot be read does not hide the Name; a
        // Name that cannot be read is not one.
        place
            .choice
            .settings()
            .unreadable_attributes(kmipkit::client::UnreadableAttributes::Keep),
        true,
    );
    match result {
        Ok(response) => Ok(response
            .attributes
            .into_iter()
            .filter_map(|attribute| match attribute {
                Attribute::Name(name) => Some(name.value),
                _ => None,
            })
            .collect()),
        Err(error) => Err(format!("#{number}: {}", answer_of(&error).describe())),
    }
}

/// Names whose objects may be on the server: the probe asked for them, the
/// answer was lost, and it could not find them, or not prove that what it
/// found is its own.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Lost {
    /// The names, `kmipkit-probe-<run>-<n>`.
    pub names: Vec<String>,
    /// Why it is not known.
    pub why: String,
}

/// What [`find`] found.
#[derive(Default)]
struct Found {
    /// The objects proved to be the probe's, and how destroying each went
    /// ([`destroy`]).
    destroyed: Vec<(Made, bool, String)>,
    /// The names whose objects may be there.
    lost: Vec<Lost>,
    /// How the search went for the names whose object is known: for the
    /// report.
    said: String,
}

/// Looks for the objects of `work` by their names, other than those whose
/// identifier is known: the object of a name whose answer was lost, and any
/// other that has the name of one known. Each is destroyed as soon as it is
/// proved to be the probe's: the search may be long, and be cut.
///
/// An object *Locate* gives is proved to be the probe's when the server,
/// asked for the *Name* of that identifier, answers that name and no
/// other. If *Locate* finds something for the name no object has
/// ([`crate::cases::absent`]), the server does not look by name, and
/// nothing it gives is used.
fn find(session: &mut Session, place: Place, work: &ToClean<'_>) -> Found {
    let mut found = Found::default();
    let known: Vec<&String> = work.objects.iter().map(|made| &made.name).collect();
    let unknown: Vec<&String> = work.asked.iter().rev().chain(work.possible).collect();
    if known.is_empty() && unknown.is_empty() {
        return found;
    }
    let control = match locate(session, place, &crate::cases::absent(work.run)) {
        Ok(given) if given.is_empty() => None,
        Ok(given) => Some(format!(
            "this server does not look for objects by their Name: for a name no object has, \
             Locate gave {}. Nothing Locate gave was used or touched",
            given.len()
        )),
        Err(why) => Some(format!("the server cannot be asked for a name ({why})")),
    };
    if let Some(why) = control {
        found.said = format!("They could not be looked for by their names too: {why}.");
        if !unknown.is_empty() {
            let names = unknown.into_iter().cloned().collect();
            found.lost.push(Lost { names, why });
        }
        return found;
    }
    let mut doubts = Vec::new();
    for name in known.iter().chain(&unknown).copied() {
        let is_known = known.contains(&name);
        let given = match locate(session, place, name) {
            Ok(given) => given,
            Err(why) => {
                let why = format!("the server did not say whether it has it ({why})");
                if is_known {
                    doubts.push(format!("{name}: {why}"));
                } else {
                    found.lost.push(Lost {
                        names: vec![name.clone()],
                        why,
                    });
                }
                continue;
            }
        };
        // A server may list the record of an object already destroyed.
        let others: Vec<&String> = given
            .iter()
            .filter(|id| !work.objects.iter().any(|made| made.id == **id))
            .collect();
        // Of those asked: proved to be the probe's, known to be another's
        // (it has another name), and the rest, which may be either.
        let (mut ours, mut of_others) = (0, 0);
        for (n, id) in others.iter().take(MAX_ASKED).enumerate() {
            let which = format!("object {} of {} that Locate gave", n + 1, others.len());
            match names_of(session, place, id, &which) {
                Ok(names) if names == [name.as_str()] => {
                    ours += 1;
                    let made = Made {
                        id: (*id).clone(),
                        name: name.clone(),
                        what: "an object found by its name".into(),
                    };
                    let (done, how) = destroy(session, place, &made.id);
                    found.destroyed.push((made, done, how));
                }
                Ok(names) if !names.is_empty() && !names.contains(name) => of_others += 1,
                _ => {}
            }
        }
        let doubtful = others.len() - ours - of_others;
        let why = if doubtful > 0 {
            format!(
                "of {} that Locate gave for it, {doubtful} cannot be told to be the probe's or \
                 another's (the server did not say its Name, or they are too many to ask for): \
                 they were not touched",
                others.len()
            )
        } else if ours > 0 || is_known {
            continue;
        } else if of_others > 0 {
            format!(
                "Locate gave {of_others} for it, with other names: they are not the probe's, and \
                 they were not touched"
            )
        } else if work.asked.contains(name) {
            "Locate finds nothing with that name, but not every server keeps the name of every \
             object"
                .into()
        } else {
            continue;
        };
        found.lost.push(Lost {
            names: vec![name.clone()],
            why,
        });
    }
    found.said = if doubts.is_empty() {
        "Then Locate was asked for each of their names, to see that no other object has one.".into()
    } else {
        format!(
            "Then Locate was asked for each of their names. {}.",
            doubts.join("; ")
        )
    };
    found
}

/// What is known of an object after the cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Remains {
    /// The server knows nothing of it: *Get* and *Get Attributes* say
    /// *Item Not Found*, and *Locate* by its name finds nothing.
    Nothing,
    /// The server keeps a record of it in the state *Destroyed* (and its
    /// attributes), and gives nothing that can be used: what KMIP allows a
    /// server to keep after *Destroy* (see the guide).
    DestroyedRecord(String),
    /// *Get* gives nothing, and the server does not say whether it keeps
    /// a record: what it answered.
    Unusable(String),
    /// It is still there and can be used: the cleanup failed. Why.
    Left(String),
}

/// One object of the run after the cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The object.
    pub made: Made,
    /// What the server answered to *Destroy* (and *Revoke*), in words.
    pub destroy: String,
    /// What remains of it.
    pub remains: Remains,
}

/// What the cleanup has to see to.
pub(crate) struct ToClean<'a> {
    /// The run.
    pub run: &'a str,
    /// The objects whose identifier the server gave when it made them, in
    /// the order they were made.
    pub objects: &'a [Made],
    /// Whether they were read from a ledger file: time has passed, and the
    /// server may have given an identifier to somebody else's object.
    pub from_file: bool,
    /// The names asked for whose answer was lost.
    pub asked: &'a [String],
    /// The names that may have been asked for.
    pub possible: &'a [String],
}

/// What the cleanup did.
#[derive(Default)]
pub(crate) struct Cleaned {
    /// Every object of the probe's, and what remains of it.
    pub objects: Vec<Checked>,
    /// The names whose objects may be there.
    pub lost: Vec<Lost>,
    /// How the search by name went, for the report.
    pub by_name: String,
}

/// Destroys the objects of `work`, newest first, revoking one the server
/// will not destroy while it is active; then those that [`find`] proves to
/// be of its names; and says what remains of each, and the names whose
/// objects may be there. Requests are sent even if the run was interrupted.
pub(crate) fn clean(session: &mut Session, place: Place, work: &ToClean<'_>) -> Cleaned {
    let mut lost = Vec::new();
    let mut destroyed = Vec::new();
    for made in work.objects.iter().rev() {
        // The server need not say its name (Cosmian KMS 5.30.0 says none of
        // a certificate); if it says another, the object is another's.
        if work.from_file {
            let which = "an object of the ledger";
            let names = names_of(session, place, &made.id, which).unwrap_or_default();
            if !names.is_empty() && !names.contains(&made.name) {
                lost.push(Lost {
                    names: vec![made.name.clone()],
                    why: "the identifier the ledger has for it is now of an object with another \
                          name, which was not touched"
                        .into(),
                });
                continue;
            }
        }
        let (done, how) = destroy(session, place, &made.id);
        destroyed.push((made.clone(), done, how));
    }
    let found = find(session, place, work);
    lost.extend(found.lost);
    destroyed.extend(found.destroyed);
    let objects = destroyed
        .into_iter()
        .map(|(made, done, destroy)| Checked {
            remains: remains(session, place, &made, done),
            made,
            destroy,
        })
        .collect();
    Cleaned {
        objects,
        lost,
        by_name: found.said,
    }
}

/// *Destroy*, and if the server refuses it because the object is active,
/// *Revoke* (*Cessation of Operation*) and *Destroy* again: whether the
/// server said the object is gone, and how it went.
fn destroy(session: &mut Session, place: Place, id: &str) -> (bool, String) {
    let settings = place.choice.settings();
    let forms = place.choice.forms(place.channel);
    let request = DestroyRequest {
        unique_identifier: Some(id.to_string().into()),
    };
    let what = format!("Destroy ({id}, the probe's own)");
    let (number, result) = session.send(
        place.channel,
        place.version,
        &what,
        &forms,
        &request,
        settings,
        true,
    );
    let first = match result {
        Ok(_) => return (true, format!("destroyed (#{number})")),
        Err(error) => answer_of(&error),
    };
    if first.says_gone() {
        return (
            true,
            format!("already gone (#{number}: {})", first.describe()),
        );
    }
    let revoke = RevokeRequest {
        unique_identifier: Some(id.to_string().into()),
        revocation_reason: Some(RevocationReason::new(
            RevocationReasonCode::CessationOfOperation,
        )),
        compromise_occurrence_date: None,
    };
    let what = format!("Revoke ({id}, the probe's own; Cessation of Operation)");
    let (revoked, result) = session.send(
        place.channel,
        place.version,
        &what,
        &forms,
        &revoke,
        settings,
        true,
    );
    let revoke_answer = match result {
        Ok(_) => Answer::Done,
        Err(error) => answer_of(&error),
    };
    let what = format!("Destroy ({id}, the probe's own, after Revoke)");
    let (again, result) = session.send(
        place.channel,
        place.version,
        &what,
        &forms,
        &request,
        settings,
        true,
    );
    let last = match result {
        Ok(_) => Answer::Done,
        Err(error) => answer_of(&error),
    };
    let done = last == Answer::Done || last.says_gone();
    let how = format!(
        "{} (#{number}: {}; #{revoked}: {}; #{again}: {})",
        if done {
            "destroyed after Revoke"
        } else {
            "not destroyed"
        },
        first.describe(),
        revoke_answer.describe(),
        last.describe()
    );
    (done, how)
}

/// What remains of `made`: *Get* must give nothing; *Get Attributes* says
/// whether a record is kept, and in which state. `destroyed` is whether
/// the server answered *Destroy* with success: if not, only an answer that
/// says the object is gone counts.
fn remains(session: &mut Session, place: Place, made: &Made, destroyed: bool) -> Remains {
    let settings = place.choice.settings();
    let forms = place.choice.forms(place.channel);
    let get = GetRequest {
        unique_identifier: Some(made.id.clone().into()),
        ..GetRequest::default()
    };
    let what = format!("Get ({}, after the cleanup)", made.id);
    let (got, result) = session.send(
        place.channel,
        place.version,
        &what,
        &forms,
        &get,
        settings,
        true,
    );
    // Nothing of the answer is kept: only whether the object was given.
    let gave = match result {
        Ok(_) => Answer::Done,
        Err(error) => answer_of(&error),
    };
    let request = GetAttributesRequest {
        unique_identifier: Some(made.id.clone().into()),
        attribute_references: vec![AttributeReference::Standard(Tag::State.into())],
    };
    let what = format!("Get Attributes ({}, its State, after the cleanup)", made.id);
    let (asked, result) = session.send(
        place.channel,
        place.version,
        &what,
        &forms,
        &request,
        // A record may have attributes the client cannot read.
        place
            .choice
            .settings()
            .unreadable_attributes(kmipkit::client::UnreadableAttributes::Keep),
        true,
    );
    let state = match &result {
        Ok(response) => response
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::State(state) => Some(*state),
                _ => None,
            }),
        Err(_) => None,
    };
    let attributes = match &result {
        Ok(_) => Answer::Done,
        Err(error) => answer_of(error),
    };
    match &gave {
        Answer::Done => return Remains::Left(format!("Get still gives the object (#{got})")),
        // The server refused: it gives nothing.
        Answer::Refused { .. } => {}
        other => {
            return Remains::Left(format!(
                "it could not be checked: Get: {} (#{got})",
                other.describe()
            ));
        }
    }
    match (attributes, state) {
        (Answer::Done, Some(state))
            if matches!(
                state.known(),
                Some(State::Destroyed | State::DestroyedCompromised)
            ) =>
        {
            Remains::DestroyedRecord(format!(
                "Get Attributes answers State {state} (#{asked}); Get gives nothing (#{got})"
            ))
        }
        (Answer::Done, Some(state)) => Remains::Left(format!("its State is {state} (#{asked})")),
        (Answer::Done, None) => Remains::DestroyedRecord(format!(
            "Get Attributes answers, without a State (#{asked}); Get gives nothing (#{got})"
        )),
        (answer, _) if answer.says_gone() => Remains::Nothing,
        (answer, _) if destroyed || gave.says_gone() => Remains::Unusable(format!(
            "Get gives nothing (#{got}); Get Attributes: {} (#{asked})",
            answer.describe()
        )),
        (answer, _) => Remains::Left(format!(
            "the server did not destroy it, and does not say it is gone: Get: {} (#{got}); Get \
             Attributes: {} (#{asked})",
            gave.describe(),
            answer.describe()
        )),
    }
}

impl Remains {
    /// What the server answered, in words.
    pub fn describe(&self) -> &str {
        match self {
            Remains::Nothing => "the server knows nothing of it",
            Remains::DestroyedRecord(how) | Remains::Unusable(how) | Remains::Left(how) => how,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_to_clean_up() {
        let path = std::env::temp_dir().join(format!("kmipkit-to-clean-{}", std::process::id()));
        fs::write(
            &path,
            "kmipkit-probe ledger 1\nrun ab12\nserver kms.example.com 5696 9998\n\
             name kmipkit-probe-ab12-1\nobject kmipkit-probe-ab12-1 \"7\"\n",
        )
        .unwrap();
        // The ledger alone: what it says and nothing else.
        let of_file = LedgerFile::to_clean(Some(&path), None).unwrap();
        assert_eq!(of_file.objects.len(), 1);
        assert!(of_file.possible.is_empty());
        // The identifier too: the names the ledger does not have.
        let both = LedgerFile::to_clean(Some(&path), Some("ab12")).unwrap();
        assert_eq!(both.objects, of_file.objects);
        assert_eq!(both.server, "kms.example.com 5696 9998");
        assert_eq!(both.possible.len(), MAX_OBJECTS - 1);
        assert!(!both.possible.contains(&"kmipkit-probe-ab12-1".to_string()));
        // The identifier alone.
        let of_run = LedgerFile::to_clean(None, Some("ab12")).unwrap();
        assert_eq!(of_run.possible.len(), MAX_OBJECTS);
        let wrong = |path: Option<&Path>, run| LedgerFile::to_clean(path, run).unwrap_err();
        assert!(wrong(Some(&path), Some("cd34")).contains("of the run ab12, not of cd34"));
        assert!(wrong(None, None).contains("neither"));
        assert!(wrong(None, Some("a-b")).contains("letters and digits"));
        fs::remove_file(&path).unwrap();
        assert!(LedgerFile::to_clean(Some(&path), None).is_err());
    }

    #[test]
    fn a_ledger_is_read_back() {
        let file = LedgerFile::parse(
            "kmipkit-probe ledger 1\nrun ab12\nserver kms.example.com 5696 9998\n\
             name kmipkit-probe-ab12-1\n\
             object kmipkit-probe-ab12-1 \"an id with \\\"spaces\\\"\"\n\
             name kmipkit-probe-ab12-2\nunused kmipkit-probe-ab12-2\nname kmipkit-probe-ab12-3",
        )
        .unwrap();
        assert_eq!(file.run, "ab12");
        assert_eq!(file.server, "kms.example.com 5696 9998");
        // The last line was not finished: not `-3`, which may be `-31`.
        assert_eq!(file.names, ["kmipkit-probe-ab12-1"]);
        assert_eq!(
            file.objects,
            [(
                "an id with \"spaces\"".to_string(),
                "kmipkit-probe-ab12-1".to_string()
            )]
        );
        assert!(!file.clean);
    }

    /// A ledger says which objects to destroy: one that names any other is
    /// not read at all.
    #[test]
    fn only_names_of_the_probe_are_read() {
        for line in [
            "name backups",
            "object backups \"1\"",
            "object kmipkit-probe-ab12-1 unquoted",
        ] {
            let text = format!("kmipkit-probe ledger 1\nrun ab12\n{line}\n");
            assert!(LedgerFile::parse(&text).is_err(), "{line}");
        }
        assert!(LedgerFile::parse("something else\n").is_err());
        assert!(is_probe_name("kmipkit-probe-ab12-3"));
        for name in [
            "kmipkit-probe-",
            "kmipkit-probe-ab12",
            "kmipkit-probe-ab12-x",
            "kmipkit-probe-ab12-0",
            "my-kmipkit-probe-ab12-1",
        ] {
            assert!(!is_probe_name(name), "{name}");
        }
    }
    /// The ledgers that do not say their server may have identifiers that
    /// *Locate* gave: their names are used, to be proved, and nothing else.
    #[test]
    fn a_ledger_without_its_server_has_no_identifiers() {
        let file = LedgerFile::parse(
            "kmipkit-probe ledger 1\nrun ab12\nname kmipkit-probe-ab12-1\n\
             object kmipkit-probe-ab12-1 \"1\"\n",
        )
        .unwrap();
        assert_eq!(file.objects, []);
        assert_eq!(file.names, ["kmipkit-probe-ab12-1"]);
    }

    /// What is asked for is in the file first; what a failed write leaves
    /// half-done does not reach the next line; and one that cannot be
    /// written ends the making of objects.
    #[test]
    fn a_name_is_written_before_it_is_given() {
        let path = std::env::temp_dir().join(format!("kmipkit-ledger-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut ledger = Ledger::new("ab12", "h 1 2", Some(path.clone())).unwrap();
        let read = || fs::read_to_string(&path).unwrap();
        let name = ledger.reserve().unwrap();
        assert!(read().ends_with(&format!("name {name}\n")));
        assert!(Ledger::new("ab12", "h 1 2", Some(path.clone())).is_err());

        fs::write(&path, format!("{}obj", read())).unwrap();
        ledger.record("7", &name, "a key").unwrap();
        assert!(read().ends_with(&format!("name {name}\nobject {name} \"7\"\n")));
        assert!(ledger.record("", &name, "a key").is_err());

        fs::write(&path, "").unwrap();
        assert!(ledger.reserve().is_err());
        assert_eq!(ledger.names, [name]);
        fs::remove_file(&path).unwrap();
        assert!(ledger.reserve().is_err());
    }
}
