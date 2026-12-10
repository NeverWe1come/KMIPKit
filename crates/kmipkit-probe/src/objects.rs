//! The probe's own objects: made only where a setting cannot be measured
//! without one, each named `kmipkit-probe-<run>-<n>` and written in the
//! ledger as soon as the server gives its identifier; and the cleanup,
//! which destroys every one of them, newest first, and then checks that
//! none is left that can be used.
//!
//! The ledger is also a file (`kmipkit-probe-<run>.ledger` in the
//! directory of the output, [`ledger_file`]), written line by line as the run goes: the name before
//! the request that may make an object with it, the identifier as soon as
//! it is known. If the process is killed before its cleanup,
//! `kmipkit-probe --cleanup` reads the file and destroys what it lists,
//! and nothing else.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute, Name, RevocationReason};
use kmipkit::protocol::operations::AttributeReference;
use kmipkit::protocol::operations::{
    CreateRequest, DestroyRequest, GetAttributesRequest, GetRequest, RevokeRequest,
};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, ObjectType, ResultReason, RevocationReasonCode,
    State, Tag,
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
    pub names: Vec<String>,
    file: Option<PathBuf>,
}

impl Ledger {
    /// A ledger for `run`, also written to `file` if given.
    pub fn new(run: &str, file: Option<PathBuf>) -> Result<Ledger, String> {
        if let Some(path) = &file {
            fs::write(path, format!("{LEDGER_HEADER}\nrun {run}\n"))
                .map_err(|error| format!("{}: {error}", path.display()))?;
        }
        Ok(Ledger {
            run: run.to_string(),
            next: 0,
            objects: Vec::new(),
            names: Vec::new(),
            file,
        })
    }

    fn write(&self, line: &str) {
        if let Some(path) = &self.file {
            // The ledger is what makes a cleanup possible after a kill:
            // written before anything else happens. A failure to write it is
            // said, and the run goes on (its own cleanup does not need it).
            let written = OpenOptions::new()
                .append(true)
                .open(path)
                .and_then(|mut file| {
                    file.write_all(format!("{line}\n").as_bytes())?;
                    file.sync_data()
                });
            if let Err(error) = written {
                eprintln!(
                    "kmipkit-probe: cannot write the ledger {}: {error}",
                    path.display()
                );
            }
        }
    }

    /// The name of the next object, written down before it is asked for.
    pub fn reserve(&mut self) -> String {
        self.next += 1;
        let name = format!("kmipkit-probe-{}-{}", self.run, self.next);
        self.names.push(name.clone());
        self.write(&format!("name {name}"));
        name
    }

    /// The server made the object `id` with the name `name`.
    pub fn record(&mut self, id: &str, name: &str, what: &str) {
        if self.objects.iter().any(|made| made.id == id) {
            return;
        }
        self.write(&format!("object {id} {name}"));
        self.objects.push(Made {
            id: id.to_string(),
            name: name.to_string(),
            what: what.to_string(),
        });
    }

    /// The cleanup found nothing left that can be used.
    pub fn finished(&self) {
        self.write("clean");
    }
}

/// What a ledger file lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LedgerFile {
    /// The run.
    pub run: String,
    /// Every name the run gave or was about to give.
    pub names: Vec<String>,
    /// Every object the server made, with its name.
    pub objects: Vec<(String, String)>,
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

    /// Reads a ledger from its text.
    pub fn parse(text: &str) -> Result<LedgerFile, String> {
        let mut lines = text.lines();
        if lines.next() != Some(LEDGER_HEADER) {
            return Err(format!(
                "not a ledger: the first line is not `{LEDGER_HEADER}`"
            ));
        }
        let mut file = LedgerFile::default();
        for line in lines {
            let mut words = line.split(' ');
            match (words.next(), words.next(), words.next()) {
                (Some("run"), Some(run), None) => file.run = run.to_string(),
                (Some("name"), Some(name), None) if is_probe_name(name) => {
                    file.names.push(name.to_string());
                }
                (Some("object"), Some(id), Some(name)) if is_probe_name(name) => {
                    file.objects.push((id.to_string(), name.to_string()));
                }
                (Some("clean"), None, None) => file.clean = true,
                (Some(""), None, None) | (None, _, _) => {}
                _ => return Err(format!("a line it cannot read: {line:?}")),
            }
        }
        if file.run.is_empty() {
            return Err("no `run` line".into());
        }
        Ok(file)
    }

    /// The names of a run of which only the identifier is known: those it
    /// may have given.
    pub fn of_run(run: &str) -> LedgerFile {
        LedgerFile {
            run: run.to_string(),
            names: (1..=MAX_OBJECTS)
                .map(|n| format!("kmipkit-probe-{run}-{n}"))
                .collect(),
            objects: Vec::new(),
            clean: false,
        }
    }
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
    let name = ledger.reserve();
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
            ledger.record(&id, &name, "an AES key of 128 bits");
            Ok((id, name))
        }
        Err(error) => {
            let why = format!("Create (#{number}): {}", answer_of(&error).describe());
            if !matches!(error, kmipkit::Error::Server { .. }) && !error.nothing_was_sent() {
                found_by_name(session, place, ledger, &name);
            }
            Err(why)
        }
    }
}

/// After a request that may have made an object whose answer was lost:
/// the objects with `name`, which only the probe gives, are its own.
pub(crate) fn found_by_name(session: &mut Session, place: Place, ledger: &mut Ledger, name: &str) {
    for id in locate(session, place, name, true) {
        ledger.record(&id, name, "an object whose Create was not answered");
    }
}

/// The identifiers of the objects named `name`.
fn locate(session: &mut Session, place: Place, name: &str, cleanup: bool) -> Vec<String> {
    let request = crate::cases::locate(vec![Attribute::Name(Name::new(name.to_string()))], None);
    let what = format!("Locate (the Name {name})");
    let (_, result) = session.send(
        place.channel,
        place.version,
        &what,
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        cleanup,
    );
    result
        .map(|found| {
            found
                .unique_identifiers
                .iter()
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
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

/// Destroys every object of `objects`, newest first, revoking one the
/// server will not destroy while it is active; then looks for every name
/// in `names` and every object, and says what remains. Requests are sent
/// even if the run was interrupted.
pub(crate) fn clean(
    session: &mut Session,
    place: Place,
    objects: &[Made],
    names: &[String],
) -> Vec<Checked> {
    let mut all: Vec<Made> = objects.to_vec();
    // An object with one of the run's names that the ledger does not list:
    // made by a request whose answer was lost.
    for name in names {
        for id in locate(session, place, name, true) {
            if !all.iter().any(|made| made.id == id) {
                all.push(Made {
                    id,
                    name: name.clone(),
                    what: "an object found by its name".into(),
                });
            }
        }
    }
    let mut checked = Vec::new();
    for made in all.iter().rev() {
        let destroy = destroy(session, place, &made.id);
        checked.push(Checked {
            made: made.clone(),
            destroy,
            remains: Remains::Nothing,
        });
    }
    for entry in &mut checked {
        entry.remains = remains(session, place, &entry.made);
    }
    // Locate by every name again: what it finds must be among the objects
    // checked, gone or a record of a destroyed one.
    for name in names {
        for id in locate(session, place, name, true) {
            if !checked.iter().any(|entry| entry.made.id == id) {
                let made = Made {
                    id,
                    name: name.clone(),
                    what: "an object found by its name after the cleanup".into(),
                };
                let remains = remains(session, place, &made);
                checked.push(Checked {
                    made,
                    destroy: "not destroyed: found after the cleanup".into(),
                    remains,
                });
            }
        }
    }
    checked
}

/// *Destroy*, and if the server refuses it because the object is active,
/// *Revoke* (*Cessation of Operation*) and *Destroy* again.
fn destroy(session: &mut Session, place: Place, id: &str) -> String {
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
        Ok(_) => return format!("destroyed (#{number})"),
        Err(error) => answer_of(&error),
    };
    if first.reason_is(ResultReason::ItemNotFound) {
        return format!("already gone (#{number}: {})", first.describe());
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
    match result {
        Ok(_) => format!(
            "destroyed after Revoke (#{number}: {}; #{revoked}: {}; #{again}: done)",
            first.describe(),
            revoke_answer.describe()
        ),
        Err(error) => format!(
            "not destroyed (#{number}: {}; #{revoked}: {}; #{again}: {})",
            first.describe(),
            revoke_answer.describe(),
            answer_of(&error).describe()
        ),
    }
}

/// What remains of `made`: *Get* must give nothing; *Get Attributes* says
/// whether a record is kept, and in which state.
fn remains(session: &mut Session, place: Place, made: &Made) -> Remains {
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
    let gave = result.is_ok();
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
    if gave {
        return Remains::Left(format!("Get still gives the object (#{got})"));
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
        (answer, _) if answer.reason_is(ResultReason::ItemNotFound) => Remains::Nothing,
        (answer, _) => Remains::Unusable(format!(
            "Get gives nothing (#{got}); Get Attributes: {} (#{asked})",
            answer.describe()
        )),
    }
}
