//! The probe's own objects: made only where a setting cannot be measured
//! without one, each named `kmipkit-probe-<run>-<n>` and written in the
//! ledger as soon as the server gives its identifier; and the cleanup,
//! which destroys every one of them, newest first, and then checks that
//! none is left that can be used.
//!
//! The ledger is also a file (`kmipkit-probe-<run>.ledger` in the
//! directory of the output, [`ledger_file`]), written line by line as the
//! run goes: the name before the request that may make an object with it,
//! the identifier as soon as it is known. If the process is killed before
//! its cleanup, `kmipkit-probe --cleanup` reads the file and destroys what
//! it lists, and nothing else.
//!
//! An object counts as gone only when the server said so: an answer that
//! did not arrive, or that could not be read, is not a *no*.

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

    /// The server refused to make the object it was asked for with `name`
    /// (or was never asked): no object has it.
    pub fn unused(&mut self, name: &str) {
        self.names.retain(|known| known != name);
        self.write(&format!("unused {name}"));
    }

    /// The server made the object `id` with the name `name`.
    pub fn record(&mut self, id: &str, name: &str, what: &str) {
        if self.objects.iter().any(|made| made.id == id) {
            return;
        }
        // The identifier is the server's text: any characters.
        self.write(&format!("object {name} {}", serde_json::json!(id)));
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
            let mut words = line.splitn(3, ' ');
            match (words.next(), words.next(), words.next()) {
                (Some("run"), Some(run), None) => file.run = run.to_string(),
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
            not_made(session, place, ledger, &error, &name);
            Err(format!(
                "Create (#{number}): {}",
                answer_of(&error).describe()
            ))
        }
    }
}

/// After a request that was to make an object named `name` and failed with
/// `error`: if the server refused it, or it was never sent, there is none;
/// otherwise the answer was lost and the object may be there, so it is
/// looked for by its name, which only the probe gives.
pub(crate) fn not_made(
    session: &mut Session,
    place: Place,
    ledger: &mut Ledger,
    error: &kmipkit::Error,
    name: &str,
) {
    if matches!(error, kmipkit::Error::Server { .. }) || error.nothing_was_sent() {
        ledger.unused(name);
        return;
    }
    // Not found, or not answered: the name stays in the ledger, and the
    // cleanup looks for it again.
    for id in locate(session, place, name).unwrap_or_default() {
        ledger.record(&id, name, "an object whose making was not answered");
    }
}

/// The identifiers of the objects named `name`, or why the server did not
/// say. Sent even if the run was interrupted.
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
    let mut checked = Vec::new();
    // An object with one of the run's names that the ledger does not list:
    // made by a request whose answer was lost.
    for name in names {
        let found = locate(session, place, name);
        if let Err(why) = &found
            && !objects.iter().any(|made| made.name == *name)
        {
            checked.push(Checked {
                made: Made {
                    id: String::new(),
                    name: name.clone(),
                    what: "an object that may have been made: the server did not say".into(),
                },
                destroy: "not destroyed: its identifier is not known".into(),
                remains: Remains::Left(format!("it could not be looked for by its name ({why})")),
            });
        }
        for id in found.unwrap_or_default() {
            if !all.iter().any(|made| made.id == id) {
                all.push(Made {
                    id,
                    name: name.clone(),
                    what: "an object found by its name".into(),
                });
            }
        }
    }
    let destroyed: Vec<(Made, bool, String)> = all
        .iter()
        .rev()
        .map(|made| {
            let (done, how) = destroy(session, place, &made.id);
            (made.clone(), done, how)
        })
        .collect();
    for (made, done, destroy) in destroyed {
        let remains = remains(session, place, &made, done);
        checked.push(Checked {
            made,
            destroy,
            remains,
        });
    }
    // Locate by every name again: what it finds must be among the objects
    // checked, gone or a record of a destroyed one.
    for name in names {
        for id in locate(session, place, name).unwrap_or_default() {
            if !checked.iter().any(|entry| entry.made.id == id) {
                let made = Made {
                    id,
                    name: name.clone(),
                    what: "an object found by its name after the cleanup".into(),
                };
                let remains = remains(session, place, &made, false);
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
    fn a_ledger_is_read_back() {
        let file = LedgerFile::parse(
            "kmipkit-probe ledger 1\nrun ab12\nname kmipkit-probe-ab12-1\n\
             object kmipkit-probe-ab12-1 \"an id with \\\"spaces\\\"\"\n\
             name kmipkit-probe-ab12-2\nunused kmipkit-probe-ab12-2\n",
        )
        .unwrap();
        assert_eq!(file.run, "ab12");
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
}
