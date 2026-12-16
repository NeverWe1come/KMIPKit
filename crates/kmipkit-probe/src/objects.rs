//! The probe's own objects: made only where a setting cannot be measured
//! without one, each named `kmipkit-probe-<run>-<n>` and listed in the ledger
//! ([`crate::ledger`]); and the cleanup, which destroys every one of them,
//! newest first, and then checks that none is left that can be used.
//!
//! **What the probe may act on.** An identifier is never trusted for itself.
//! One the server gave in the answer to the request that made an object is
//! the probe's ([`claim`]) unless it was seen before (*Locate* gave it, or
//! another such answer) or the server, asked for its *Name* and its *Object
//! Type*, says others: then it is of somebody else, and nothing is done to
//! it. That a server does not say the *Name* does not make the object
//! another's: it was just made for the probe.
//!
//! One read from a ledger file is older, and the server may have been
//! restored, or the file be another's: it is the probe's only if the server
//! says now that the object has the name the ledger gives it and no other,
//! and is of the same type. A server need not keep the *Name* of a
//! certificate (Cosmian KMS 5.30.0 does not): one that the server says is a
//! certificate is the probe's if it has the subject the probe gives
//! ([`vendor::is_own_certificate`]). Anything else is not touched, and is
//! reported.
//!
//! What *Locate* gives is never trusted either: a server that does not read
//! the *Name* it is asked for may answer with every object its client can
//! see, and such a server is what the probe is for. So before *Locate* is
//! used ([`find`]: for a name whose answer was lost, and to check at the end
//! that nothing has the name of an object destroyed) it is asked for a name
//! no object has, as a control; and each object it gives is asked for its
//! *Name*, which must be exactly the one looked for.
//!
//! An object counts as gone only when the server said so: an answer that
//! did not arrive, or that could not be read, is not a *no*; and neither is
//! a *Locate* that finds nothing.

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute, Name, RevocationReason};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::AttributeReference;
use kmipkit::protocol::operations::{
    CreateRequest, DestroyRequest, GetAttributesRequest, GetRequest, RevokeRequest,
};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration as _, ObjectType,
    RevocationReasonCode, State, Tag,
};

use crate::knobs::Choice;
use crate::ledger::Ledger;
use crate::session::{Answer, Session, answer_of};
use crate::vendor;
use crate::wire::Channel;

/// The most objects that *Locate* gives for one name that are asked for
/// their *Name*: a server that looks by name gives one.
const MAX_ASKED: usize = 4;

/// An object the probe made.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Made {
    /// Its *Unique Identifier*.
    pub id: String,
    /// Its name, `kmipkit-probe-<run>-<n>`.
    pub name: String,
    /// What it is, in a few words.
    pub what: String,
    /// Its *Object Type*; `None` for one found by its name.
    pub(crate) kind: Option<ObjectType>,
}

impl Made {
    /// The type as a ledger writes it.
    pub(crate) fn kind_name(&self) -> &'static str {
        self.kind.map_or("Unknown", |kind| kind.wire_name())
    }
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
    if session.interrupted() {
        return Err("the run was interrupted".into());
    }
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
            let made = Made {
                id: id.clone(),
                name: name.clone(),
                what: "an AES key of 128 bits".into(),
                kind: Some(ObjectType::SymmetricKey),
            };
            claim(session, place, ledger, made, "Create")?;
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

/// What the server says of an object.
#[derive(Default)]
struct Told {
    names: Vec<String>,
    kind: Option<ObjectType>,
    state: Option<State>,
}

impl Told {
    /// Whether the server says it is destroyed, and keeps its record.
    fn is_destroyed(&self) -> bool {
        matches!(
            self.state,
            Some(State::Destroyed | State::DestroyedCompromised)
        )
    }

    /// Why the object cannot be `made`, if what the server says of it shows
    /// so.
    fn another(&self, made: &Made) -> Option<&'static str> {
        if !self.names.is_empty() && self.names != [made.name.as_str()] {
            Some("the server says it has another name")
        } else if let (Some(kind), Some(wanted)) = (self.kind, made.kind)
            && kind != wanted
        {
            Some("the server says it is an object of another type")
        } else {
            None
        }
    }
}

/// The *Name*s, the *Object Type* and the *State* the server says the object
/// `id` has, or its answer if it does not say; and the number of the
/// request, sent even if the run was interrupted. `which` is the object in
/// the report's words: an identifier that is not known to be of the probe is
/// somebody's, and is not written there.
fn told_of(
    session: &mut Session,
    place: Place,
    id: &str,
    which: &str,
) -> (usize, Result<Told, Answer>) {
    let request = GetAttributesRequest {
        unique_identifier: Some(id.to_string().into()),
        attribute_references: [Tag::Name, Tag::ObjectType, Tag::State]
            .map(|tag| AttributeReference::Standard(tag.into()))
            .to_vec(),
    };
    let (number, result) = session.send(
        place.channel,
        place.version,
        &format!("Get Attributes ({which}: its Name, Object Type and State)"),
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
    let told = result.map_err(|error| answer_of(&error)).map(|response| {
        let mut told = Told::default();
        for attribute in response.attributes {
            match attribute {
                Attribute::Name(name) => told.names.push(name.value),
                Attribute::ObjectType(kind) => told.kind = kind.known(),
                Attribute::State(state) => told.state = state.known(),
                _ => {}
            }
        }
        told
    });
    (number, told)
}

/// Takes `made`, of which the server gave the identifier in the answer to
/// the request that made it (`operation`), as an object of the probe: writes
/// it in the ledger and asks the server for its name and its type. An error
/// if the identifier is of an object that is not the probe's, which nothing
/// may be done to: the one made for this name may be on the server, and is
/// for the cleanup to find. Nothing else may be asked of the server about
/// the object before this says it is the probe's.
pub(crate) fn claim(
    session: &mut Session,
    place: Place,
    ledger: &mut Ledger,
    made: Made,
    operation: &str,
) -> Result<(), String> {
    let name = made.name.clone();
    if made.id.is_empty() {
        return Err(format!(
            "the server answered {operation} with an empty identifier for {name}"
        ));
    }
    let foreign = |why: &str| {
        format!(
            "the identifier in the answer to {operation} is another object's ({why}), which was \
             not touched"
        )
    };
    if session.has_seen(&made.id) || ledger.given_before(&made) {
        let why = foreign("the server had given it before");
        ledger.foreign(&name, why.clone());
        return Err(why);
    }
    // Written first: if the process ends now, the cleanup knows of it, and
    // asks the same.
    let written = ledger.record(made.clone());
    let which = format!("the object {operation} answered for {name}");
    let (number, told) = told_of(session, place, &made.id, &which);
    if let Some(why) = told.ok().and_then(|told| told.another(&made)) {
        let why = foreign(&format!("{why}, #{number}"));
        ledger.foreign(&name, why.clone());
        return Err(why);
    }
    written
}

/// What an object of a ledger file is now.
enum Proved {
    /// The probe's.
    Ours,
    /// The server does not have it, or it is destroyed: how it said so.
    Gone(String),
    /// Not known to be the probe's, and why: it is not to be touched.
    No(String),
}

/// Whether `made`, read from a ledger file, is an object of the probe: only
/// if the server says so now.
fn prove(session: &mut Session, place: Place, made: &Made) -> Proved {
    let which = format!("the object of the ledger for {}", made.name);
    let (number, told) = told_of(session, place, &made.id, &which);
    let told = match told {
        Ok(told) => told,
        Err(answer) if answer.says_gone() => {
            return Proved::Gone(format!("already gone (#{number}: {})", answer.describe()));
        }
        Err(answer) => {
            return Proved::No(format!(
                "the server did not say the name of the object the ledger has for it (#{number}: \
                 {}), so it was not touched",
                answer.describe()
            ));
        }
    };
    if let Some(why) = told.another(made) {
        return Proved::No(format!(
            "the identifier the ledger has for it is now another object's ({why}, #{number}), \
             which was not touched"
        ));
    }
    if told.is_destroyed() {
        return Proved::Gone(format!("already destroyed (#{number})"));
    }
    if !told.names.is_empty() {
        return Proved::Ours;
    }
    if made.kind != Some(ObjectType::Certificate) || told.kind != Some(ObjectType::Certificate) {
        return Proved::No(format!(
            "the object the ledger has for it has no name now (#{number}), so it was not touched"
        ));
    }
    // A certificate is public: reading it is not reading key material.
    let request = GetRequest {
        unique_identifier: Some(made.id.clone().into()),
        ..GetRequest::default()
    };
    let (read, result) = session.send(
        place.channel,
        place.version,
        &format!("Get ({which}, a certificate: its subject)"),
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        true,
    );
    match result {
        Ok(response) => match &response.object {
            ManagedObject::Certificate(certificate)
                if vendor::is_own_certificate(&certificate.certificate_value, &made.name) =>
            {
                Proved::Ours
            }
            _ => Proved::No(format!(
                "the certificate the ledger has for it has no name on the server (#{number}) and \
                 not the subject the probe gives (#{read}), so it was not touched"
            )),
        },
        Err(error) => Proved::No(format!(
            "the certificate the ledger has for it has no name on the server (#{number}) and \
             cannot be read (#{read}: {}), so it was not touched",
            answer_of(&error).describe()
        )),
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
        // A server may list the record of an object already destroyed, or an
        // object twice.
        let mut others: Vec<&String> = Vec::new();
        for id in &given {
            if !work.objects.iter().any(|made| made.id == *id) && !others.contains(&id) {
                others.push(id);
            }
        }
        // Of those asked: proved to be the probe's, known to be another's
        // (it has another name), and the rest, which may be either.
        let (mut ours, mut of_others) = (0, 0);
        for (n, id) in others.iter().take(MAX_ASKED).enumerate() {
            let which = format!("object {} of {} that Locate gave", n + 1, others.len());
            match told_of(session, place, id, &which).1 {
                Ok(told) if told.names == [name.as_str()] => {
                    ours += 1;
                    let made = Made {
                        id: (*id).clone(),
                        name: name.clone(),
                        what: "an object found by its name".into(),
                        kind: told.kind,
                    };
                    let (done, how) = destroy(session, place, &made.id);
                    found.destroyed.push((made, done, how));
                }
                Ok(told) if !told.names.is_empty() && !told.names.contains(name) => {
                    of_others += 1;
                }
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
    /// The objects of the ledger, in the order they were made.
    pub objects: &'a [Made],
    /// Whether they were read from a ledger file, and so have to be proved
    /// to be the probe's ([`prove`]); else [`claim`] took them.
    pub from_file: bool,
    /// The names whose answer gave the identifier of another object, and how
    /// that is known.
    pub foreign: &'a [(String, String)],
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
        if work.from_file {
            match prove(session, place, made) {
                Proved::Ours => {}
                Proved::Gone(how) => {
                    destroyed.push((made.clone(), true, how));
                    continue;
                }
                Proved::No(why) => {
                    lost.push(Lost {
                        names: vec![made.name.clone()],
                        why,
                    });
                    continue;
                }
            }
        }
        let (done, how) = destroy(session, place, &made.id);
        destroyed.push((made.clone(), done, how));
    }
    let found = find(session, place, work);
    lost.extend(found.lost);
    destroyed.extend(found.destroyed);
    for (name, why) in work.foreign {
        if destroyed.iter().any(|(made, _, _)| made.name == *name) {
            continue; // the one that was made, found by its name
        }
        // With what the search said of it.
        let mut why = why.clone();
        for other in &mut lost {
            let before = other.names.len();
            other.names.retain(|known| known != name);
            if other.names.len() < before {
                why = format!("{why}; {}", other.why);
            }
        }
        lost.retain(|lost| !lost.names.is_empty());
        lost.push(Lost {
            names: vec![name.clone()],
            why,
        });
    }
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
    let (state, unread) = match &result {
        Ok(response) => (
            response
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    Attribute::State(state) => Some(*state),
                    _ => None,
                }),
            !response.unread_attributes.is_empty(),
        ),
        Err(_) => (None, false),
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
    // A refusal of Get is not enough: the server may refuse it for a key that
    // can be used and not be read.
    let said_gone = destroyed || gave.says_gone();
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
        (Answer::Done, None) if said_gone && unread => Remains::Unusable(format!(
            "Get gives nothing (#{got}); Get Attributes answers a State that cannot be read \
             (#{asked})"
        )),
        (Answer::Done, None) if said_gone => Remains::DestroyedRecord(format!(
            "Get Attributes answers, without a State (#{asked}); Get gives nothing (#{got})"
        )),
        (answer, _) if answer.says_gone() => Remains::Nothing,
        // An answer that was lost or cannot be read says nothing.
        (answer @ Answer::Refused { .. }, _) if said_gone => Remains::Unusable(format!(
            "Get gives nothing (#{got}); Get Attributes: {} (#{asked})",
            answer.describe()
        )),
        (answer, _) if gave.says_gone() => Remains::Unusable(format!(
            "Get gives nothing (#{got}); Get Attributes: {} (#{asked})",
            answer.describe()
        )),
        (answer, _) => Remains::Left(format!(
            "{}: Get: {} (#{got}); Get Attributes: {} (#{asked})",
            if destroyed {
                "whether it is gone could not be checked"
            } else {
                "the server did not destroy it, and does not say it is gone"
            },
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
