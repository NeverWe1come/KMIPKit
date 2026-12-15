//! A procedure of a [`Guard`] a request at a time, for a client that is not
//! this library's: that of C, and of the languages on top of it
//! (decision 0039). The procedure and its checks are those of
//! [`Guard::rotate`] and the others; only the sending is the caller's.

use std::fmt;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use kmipkit::protocol::operations::{Operation, Payload, Response};
use kmipkit::protocol::{Identifier, attributes::Attribute};
use kmipkit::spec::{self, Enumeration, State, Tag};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Error, Version};
use serde_json::{Value as Json, json};

use crate::rotation::{AnyClient, Failed, key};
use crate::{
    Created, Guard, Inventory, InventoryKey, InventoryOptions, KeyError, MadeUnder, RotateOptions,
    Rotated, RotationProblemKind, RulesToday,
};

/// Which procedure [`Guard::steps`] runs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Asked {
    /// [`Guard::key`].
    Key {
        /// The name of the key.
        name: String,
    },
    /// [`Guard::rotate`], or [`Guard::rotate_if_due`].
    Rotate {
        /// The recipe of the key.
        recipe: String,
        /// The name of the key.
        name: String,
        /// How it is done.
        options: RotateOptions,
        /// Whether only a key that is due is rotated.
        if_due: bool,
    },
    /// [`Guard::inventory`].
    Inventory(InventoryOptions),
}

/// A request to send, and all it has: the fields not named here are absent.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Step {
    /// The operation: *Locate*, *Get Attributes*, *Activate*, *Re-key*,
    /// *Re-key Key Pair*, *Add Attribute* or *Modify Attribute*.
    pub operation: spec::Operation,
    /// The object it is about (of a pair, the private key); `None` for a
    /// *Locate*.
    pub unique_identifier: Option<String>,
    /// *Offset*, of a *Re-key*.
    pub offset: Option<u32>,
    /// *Maximum Items*, of a *Locate*.
    pub maximum_items: Option<i32>,
    /// *Offset Items*, of a *Locate*.
    pub offset_items: Option<i32>,
    /// The attributes of a *Locate*; the *Attribute References* of a *Get
    /// Attributes*; the new attribute and, in a *Modify Attribute*, the
    /// current one after it.
    pub items: Vec<Ttlv>,
}

impl Step {
    /// The step of a request with the fields `payload`.
    fn of(operation: spec::Operation, payload: Vec<Ttlv>) -> Result<Step, Error> {
        let mut step = Step {
            operation,
            unique_identifier: None,
            offset: None,
            maximum_items: None,
            offset_items: None,
            items: Vec::new(),
        };
        for field in payload {
            match (field.tag.known(), &field.value) {
                (
                    Some(Tag::UniqueIdentifier | Tag::PrivateKeyUniqueIdentifier),
                    Value::TextString(id) | Value::Identifier(id),
                    // A zero byte would be lost in C, and name another object.
                ) if !id.contains('\0') => step.unique_identifier = Some(id.clone()),
                (Some(Tag::UniqueIdentifier | Tag::PrivateKeyUniqueIdentifier), _) => {
                    return Err(Error::UnexpectedResponse(
                        "the identifier it gave of an object is not a text that can be sent"
                            .to_string(),
                    ));
                }
                (Some(Tag::Offset), Value::Interval(seconds)) => step.offset = Some(*seconds),
                (Some(Tag::MaximumItems), Value::Integer(most)) => step.maximum_items = Some(*most),
                (Some(Tag::OffsetItems), Value::Integer(past)) => step.offset_items = Some(*past),
                (Some(Tag::Attributes | Tag::CurrentAttribute), Value::Structure(items)) => {
                    step.items.extend_from_slice(items);
                }
                // First, also where the specification puts it after the
                // current one.
                (Some(Tag::NewAttribute), Value::Structure(new)) => {
                    step.items.splice(0..0, new.iter().cloned());
                }
                (Some(Tag::AttributeReference), _) => step.items.push(field),
                (tag, _) => unreachable!("no procedure sends {tag:?} in {operation:?}"),
            }
        }
        Ok(step)
    }
}

/// What became of the request of a [`Step`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum SendAnswer<'a> {
    /// The server did it: the *Response Payload* as it sent it, in TTLV.
    Payload(&'a [u8]),
    /// There is no answer.
    Failed {
        /// Why, in words.
        message: &'a str,
        /// Whether the connection failed: an inventory then asks no more.
        connection_lost: bool,
    },
}

/// What comes next in a procedure.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Next {
    /// Send this request, and give its answer to [`Steps::next`].
    Send(Step),
    /// It is done.
    Done(Done),
}

/// What a procedure gave.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Done {
    /// The key in use, or the new key of a rotation; `None` if it was not
    /// due, and for an inventory.
    pub key: Option<Created>,
    /// The [`Rotated`] of a rotation that was done, or the [`Inventory`], as
    /// JSON: its format is in `kmipkit_agility.h`, where a key may be added,
    /// not changed.
    pub json: Option<String>,
    /// The kinds of the problems of a rotation, as in
    /// [`Rotated::problems`].
    pub problems: Vec<RotationProblemKind>,
}

/// Why a procedure gave nothing.
#[derive(Debug)]
#[non_exhaustive]
pub enum StepsError {
    /// The failure the caller has just told, and nothing was rotated.
    Sending,
    /// Any other, as the functions of [`Guard`] fail.
    Key(KeyError),
    /// [`Steps::next`] was called without the answer it waits for, or after
    /// the end. Nothing changed: it can be called again with the answer.
    Misused(&'static str),
}

impl fmt::Display for StepsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StepsError::Sending => f.write_str("a request of the procedure failed"),
            StepsError::Key(error) => error.fmt(f),
            StepsError::Misused(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for StepsError {}

/// Where a procedure leaves its request and finds the answer.
#[derive(Default)]
pub(crate) struct Mail(Mutex<Letters>);

#[derive(Default)]
struct Letters {
    request: Option<Step>,
    answer: Option<Result<Vec<Ttlv>, Failed>>,
}

impl Mail {
    fn open(&self) -> MutexGuard<'_, Letters> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Leaves `request`, and waits for its answer. An attribute that cannot
    /// be read is kept apart, as the library's clients are told to.
    pub(crate) async fn exchange<O: Operation>(
        &self,
        request: &O,
        version: Version,
    ) -> Result<O::Response, Failed> {
        let payload = request.encode(version).map_err(Error::InvalidRequest)?;
        self.open().request = Some(Step::of(O::OPERATION, payload)?);
        let mut fields = poll_fn(|_| match self.open().answer.take() {
            Some(answer) => Poll::Ready(answer),
            None => Poll::Pending,
        })
        .await?;
        let unread = Attribute::take_unreadable(&mut fields, version);
        let mut response = O::Response::decode(&fields, version).map_err(Error::InvalidResponse)?;
        response.set_unread_attributes(unread);
        Ok(response)
    }
}

type Procedure = Pin<Box<dyn Future<Output = Result<Done, KeyError>> + Send>>;

/// A procedure under way ([`Guard::steps`]). It has the guard's policies
/// with it: the guard may be dropped before it ends.
pub struct Steps {
    /// `None` once it ended.
    procedure: Option<Procedure>,
    mail: Arc<Mail>,
    waits: bool,
}

impl fmt::Debug for Steps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Steps")
            .field("ended", &self.procedure.is_none())
            .finish_non_exhaustive()
    }
}

impl Steps {
    /// Goes on to the next request, or to the end: with `None` the first
    /// time, and then with the answer of the request it gave. A failure is
    /// an answer too, and after a *Re-key* it must be given: it ends in
    /// [`Rotated::problems`], and the identifier of the new key is not lost.
    pub fn next(&mut self, answer: Option<SendAnswer<'_>>) -> Result<Next, StepsError> {
        let Some(procedure) = &mut self.procedure else {
            return Err(StepsError::Misused("the procedure ended already"));
        };
        if self.waits != answer.is_some() {
            return Err(StepsError::Misused(if self.waits {
                "the procedure waits for the answer of its request"
            } else {
                "an answer was given before any request"
            }));
        }
        let told = matches!(answer, Some(SendAnswer::Failed { .. }));
        self.mail.open().answer = answer.map(|answer| match answer {
            SendAnswer::Payload(bytes) => Ok(fields(bytes)?),
            SendAnswer::Failed {
                message,
                connection_lost,
            } => Err(Failed::There {
                message: message.to_string(),
                lost: connection_lost,
            }),
        });
        let result = procedure
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        match result {
            Poll::Pending => {
                self.waits = true;
                let step = self.mail.open().request.take();
                Ok(Next::Send(step.expect("it only waits for an answer")))
            }
            Poll::Ready(result) => {
                self.procedure = None;
                result.map(Next::Done).map_err(|error| match error {
                    KeyError::Client(_) if told => StepsError::Sending,
                    error => StepsError::Key(error),
                })
            }
        }
    }
}

/// The fields of the *Response Payload* in `bytes`.
fn fields(bytes: &[u8]) -> Result<Vec<Ttlv>, Error> {
    let mut limits = ttlv::Limits::default();
    limits.max_message_size = limits.max_message_size.max(bytes.len());
    let payload = ttlv::decode_with(bytes, &limits).map_err(|error| Error::Decode {
        error,
        answer: None,
    })?;
    match &payload.value {
        Value::Structure(fields) => Ok(fields.clone()),
        _ => Err(Error::UnexpectedResponse(
            "its payload is not a structure".to_string(),
        )),
    }
}

impl Guard {
    /// What `asked` says, a request at a time, for a client of another
    /// language that speaks KMIP `version`: how the C library runs
    /// [`key`](Guard::key), [`rotate`](Guard::rotate),
    /// [`rotate_if_due`](Guard::rotate_if_due) and
    /// [`inventory`](Guard::inventory). A program in Rust calls those.
    pub fn steps(&self, asked: Asked, version: Version) -> Steps {
        let mail = Arc::new(Mail::default());
        let (guard, its) = (self.clone(), Arc::clone(&mail));
        let procedure = async move {
            let client = &mut AnyClient::Steps(version, &its);
            match asked {
                Asked::Key { name } => {
                    let found = key(client, &name).await?;
                    Ok(Done {
                        key: Some(Created {
                            unique_identifier: found,
                            public_key: None,
                        }),
                        json: None,
                        problems: Vec::new(),
                    })
                }
                Asked::Rotate {
                    recipe,
                    name,
                    options,
                    if_due,
                } => {
                    let rotated = if if_due {
                        guard.rotated_if_due(client, &recipe, &name, options).await
                    } else {
                        let rotated = guard.rotated(client, &recipe, &name, options);
                        rotated.await.map(Some)
                    }?;
                    let problems = rotated.iter().flat_map(|it| &it.problems);
                    Ok(Done {
                        problems: problems.map(|problem| problem.kind).collect(),
                        json: rotated.as_ref().map(|it| rotated_json(it).to_string()),
                        key: rotated.map(|rotated| rotated.created),
                    })
                }
                Asked::Inventory(options) => {
                    let inventory = guard.inventory_of(client, options).await?;
                    Ok(Done {
                        key: None,
                        json: Some(inventory_json(&inventory).to_string()),
                        problems: Vec::new(),
                    })
                }
            }
        };
        Steps {
            procedure: Some(Box::pin(procedure)),
            mail,
            waits: false,
        }
    }
}

// ---- the results as JSON, whose format is in kmipkit_agility.h ----

fn number(value: Option<impl Enumeration>) -> Json {
    value.map(Enumeration::value).into()
}

fn both(key: &Created, state: Option<State>, public_state: Option<State>) -> Json {
    json!({
        "unique_identifier": key.unique_identifier.to_string(),
        "public_key": key.public_key.as_ref().map(Identifier::to_string),
        "state": number(state),
        "public_state": number(public_state),
    })
}

fn rotated_json(rotated: &Rotated) -> Json {
    let problems: Vec<Json> = rotated
        .problems
        .iter()
        .map(|problem| json!({ "kind": kind_word(problem.kind), "message": problem.message }))
        .collect();
    json!({
        "created": both(&rotated.created, rotated.state, rotated.public_state),
        "replaced": both(
            &rotated.replaced,
            rotated.replaced_state,
            rotated.replaced_public_state,
        ),
        "problems": problems,
    })
}

fn kind_word(kind: RotationProblemKind) -> &'static str {
    match kind {
        RotationProblemKind::NameNotMoved => "name not moved",
        RotationProblemKind::NotActive => "not active",
        RotationProblemKind::Dates => "dates",
        RotationProblemKind::ReplacedNotActive => "replaced not active",
        RotationProblemKind::NotMarked => "not marked",
        RotationProblemKind::Unread => "unread",
    }
}

fn inventory_json(inventory: &Inventory) -> Json {
    let keys: Vec<Json> = inventory.keys.iter().map(key_json).collect();
    json!({ "complete": inventory.complete, "keys": keys })
}

fn key_json(key: &InventoryKey) -> Json {
    let policies: Vec<Json> = key
        .policies
        .iter()
        .map(|policy| {
            json!({ "name": policy.name, "version": policy.version, "serial": policy.serial })
        })
        .collect();
    let today = match &key.today {
        RulesToday::Allowed => json!({ "rules": "allowed" }),
        RulesToday::Refused {
            policy,
            rule,
            message,
        } => json!({ "rules": "refused", "policy": policy, "rule": rule, "why": message }),
        RulesToday::Unknown(why) => json!({ "rules": "unknown", "why": why }),
    };
    json!({
        "unique_identifier": key.unique_identifier.to_string(),
        "object_type": key.object_type.value(),
        "names": key.names,
        "state": number(key.state),
        "algorithm": key.algorithm.map(|algorithm| algorithm.value()),
        "length": key.length,
        "made_under": match key.made_under {
            MadeUnder::InForce => "in force",
            MadeUnder::Other => "other",
            MadeUnder::Unmarked => "unmarked",
            MadeUnder::Unknown => "unknown",
        },
        "policies": policies,
        "recipe": key.recipe,
        "today": today,
        "due": key.due,
        "error": key.error,
    })
}
