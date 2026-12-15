//! Keys by name, and their rotation (decision 0039). Nothing here destroys,
//! revokes or renames a key; and once *Re-key* is done, no later failure
//! hides the identifier of the new key.

use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kmipkit::client::{CallOptions, UnreadableAttributes};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Link, Name};
use kmipkit::protocol::operations::{
    ActivateRequest, AddAttributeRequest, AttributeReference, GetAttributesRequest,
    GetAttributesResponse, LocateRequest, ModifyAttributeRequest, Operation, ReKeyKeyPairRequest,
    ReKeyRequest,
};
use kmipkit::spec::{self, Enumeration, LinkType, ObjectType, State, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version};

use crate::{Created, Finding, FindingKind, Guard, Makes, PolicyTag, Recipe, names, report, tag};

/// How a [`Guard::rotate`] is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct RotateOptions {
    /// *Offset*: the seconds from the rotation until the new key is
    /// *Active*, for an overlap with the old one. `None` (the default): the
    /// new key is *Active* at once.
    ///
    /// The name moves to the new key at once all the same, so until the
    /// offset passes [`Guard::key`] finds no *Active* key with it: the
    /// program goes on with the identifier of the old key
    /// ([`Rotated::replaced`]), if the server left it *Active*
    /// ([`Rotated::replaced_state`]). Cosmian KMS does not: there, no key
    /// encrypts until the offset passes.
    pub offset: Option<u32>,
}

impl RotateOptions {
    /// Sets [`offset`](RotateOptions::offset), in seconds.
    pub fn offset(mut self, seconds: u32) -> RotateOptions {
        self.offset = Some(seconds);
        self
    }
}

/// What a [`Guard::rotate`] did: the server has the new key, whatever
/// [`problems`](Rotated::problems) says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rotated {
    /// The new key, which has the name now.
    pub created: Created,
    /// The state of the new key (of a pair, the private one); `None` if it
    /// could not be read.
    pub state: Option<State>,
    /// The key it replaces, which the server keeps, without its name: what
    /// decrypts the data encrypted before. For a key pair, `public_key` is
    /// `None` if the server did not say which it is.
    pub replaced: Created,
    /// The state the server left the replaced key in, read afterwards;
    /// `None` if it could not be read.
    pub replaced_state: Option<State>,
    /// What went wrong after the new key was made, in words: it could not be
    /// activated, its mark could not be written, a state could not be read,
    /// or no key is *Active* until the *Offset* passes. Empty if nothing did.
    pub problems: Vec<String>,
}

/// A client of either kind, so that each procedure is written once, as
/// asynchronous; with the synchronous client it never waits ([`now`]).
pub(crate) enum AnyClient<'a> {
    Sync(&'a mut Client),
    #[cfg(feature = "tokio")]
    Async(&'a mut kmipkit::aio::Client),
}

impl AnyClient<'_> {
    pub(crate) fn version(&self) -> Version {
        match self {
            AnyClient::Sync(client) => client.version(),
            #[cfg(feature = "tokio")]
            AnyClient::Async(client) => client.version(),
        }
    }

    pub(crate) async fn send<O: Operation>(&mut self, request: &O) -> Result<O::Response, Error> {
        // INTEROP
        // Date:     2026-12-15
        // Server:   Cosmian KMS 5.30.0
        // Change:   an attribute that cannot be read does not fail the
        //           answer, whatever the client's setting: it is kept apart,
        //           and is as good as not said if it matters here.
        // Reason:   after a Re-key both keys have a Rotate Interval written
        //           as a Long Integer (D7 of docs/interop/): under a policy
        //           with a rule on it, no key rotated could be read for an
        //           inventory. Nothing is sent differently.
        // Standard: KMIP 2.1 §4.51, Rotate Interval is an Interval.
        // Tested:   `an_attribute_that_cannot_be_read_hides_no_other`.
        let options = CallOptions::new().unreadable_attributes(UnreadableAttributes::Keep);
        match self {
            AnyClient::Sync(client) => client.send_with(request, &options),
            #[cfg(feature = "tokio")]
            AnyClient::Async(client) => client.send_with(request, &options).await,
        }
    }

    /// The attributes `wanted` of `id`, without those this version of KMIP
    /// does not have.
    pub(crate) async fn attributes(
        &mut self,
        id: &Identifier,
        wanted: impl IntoIterator<Item = AttributeReference>,
    ) -> Result<GetAttributesResponse, Error> {
        let version = self.version();
        let exists = |reference: &AttributeReference| match reference {
            AttributeReference::Standard(tag) => {
                tag.known().is_some_and(|tag| tag.is_defined_in(version))
            }
            _ => true,
        };
        self.send(&GetAttributesRequest {
            unique_identifier: Some(id.clone()),
            attribute_references: wanted.into_iter().filter(exists).collect(),
        })
        .await
    }
}

/// The result of a procedure run with [`AnyClient::Sync`].
pub(crate) fn now<F: Future>(procedure: F) -> F::Output {
    match pin!(procedure).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => unreachable!("the synchronous client does not wait"),
    }
}

/// The *State* among `attributes`.
pub(crate) fn state(attributes: &[Attribute]) -> Option<State> {
    attributes.iter().find_map(|attribute| match attribute {
        Attribute::State(state) => state.known(),
        _ => None,
    })
}

/// Whether the key with the attributes `read` is older than `every`, by the
/// server's dates and this machine's clock; `None` if they do not say. The
/// age counts from the later of two dates: *Re-key* without an *Offset*
/// copies the *Activation Date* of the old key (KMIP 2.1 §6.1.46), so that
/// date alone would leave a key due for ever; and the *Initial Date* alone
/// would count the time before a key could be used.
pub(crate) fn is_due(read: &GetAttributesResponse, every: Duration) -> Option<bool> {
    let date = |wanted: Tag| {
        read.attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::InitialDate(date) if wanted == Tag::InitialDate => Some(*date),
                Attribute::ActivationDate(date) if wanted == Tag::ActivationDate => Some(*date),
                _ => None,
            })
    };
    let unread = |item: &Ttlv| item.tag == Tag::ActivationDate;
    if read.unread_attributes.iter().any(unread) {
        return None;
    }
    let made = date(Tag::InitialDate)?;
    let since = date(Tag::ActivationDate).map_or(made, |active| active.max(made));
    let today = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs());
    let due = i128::from(since) + i128::from(every.as_secs());
    Some(i128::from(today) >= due)
}

/// The identifier of the public key of the private key with `attributes`.
fn public_key(attributes: &[Attribute]) -> Option<Identifier> {
    attributes.iter().find_map(|attribute| match attribute {
        Attribute::Link(Link {
            link_type,
            linked_object,
            ..
        }) if *link_type == LinkType::PublicKeyLink => Some(linked_object.clone()),
        Attribute::PublicKeyLink(id) => Some(id.clone()),
        _ => None,
    })
}

fn refused<T>(why: String) -> Result<T, Error> {
    Err(Error::Refused(why))
}

/// The one *Active* key named `name`.
async fn find(client: &mut AnyClient<'_>, name: &str) -> Result<Identifier, Error> {
    let found = client
        .send(&LocateRequest {
            maximum_items: Some(2),
            offset_items: None,
            storage_status_mask: None,
            object_group_member: None,
            object_class_mask: None,
            attributes: vec![
                Attribute::Name(Name::new(name)),
                Attribute::State(State::Active.into()),
            ],
        })
        .await?;
    let several = found.located_items.is_some_and(|count| count > 1);
    match &found.unique_identifiers[..] {
        [] => refused(format!(
            "no Active key is named {name:?} (a key just made is not Active until the program activates it, nor one rotated with an Offset until it passes)"
        )),
        [one] if !several => Ok(one.clone()),
        ids => refused(format!(
            "more than one Active key is named {name:?} ({}...): the library does not choose one",
            ids.iter()
                .take(2)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// The key named `name` and its attributes, if *Re-key* can make of it what
/// `recipe` says.
async fn in_use(
    client: &mut AnyClient<'_>,
    recipe: &Recipe,
    name: &str,
) -> Result<(Created, GetAttributesResponse), Error> {
    let wanted = match recipe.makes() {
        Makes::Object(ObjectType::SymmetricKey) => ObjectType::SymmetricKey,
        Makes::KeyPair => ObjectType::PrivateKey,
        Makes::Object(other) => {
            return refused(format!(
                "the recipe {:?} makes a {}, which KMIP has no operation to rotate",
                recipe.name(),
                other.name()
            ));
        }
    };
    let id = find(client, name).await?;
    let version = client.version();
    let read = client
        .attributes(
            &id,
            [
                Tag::ObjectType,
                Tag::State,
                Tag::Name,
                Tag::CryptographicAlgorithm,
                Tag::CryptographicLength,
                Tag::InitialDate,
                Tag::ActivationDate,
                Tag::Link,
                Tag::PublicKeyLink,
            ]
            .map(Into::into),
        )
        .await?;
    // A server may ignore what a Locate asks for; what is about to change is
    // looked at itself.
    let named = read
        .attributes
        .iter()
        .any(|attribute| matches!(attribute, Attribute::Name(found) if found.value == name));
    if !named || state(&read.attributes) != Some(State::Active) {
        return refused(format!(
            "the server found {id} for the Active key named {name:?}, and its attributes do not say so"
        ));
    }
    let object_type = Ttlv::new(Tag::ObjectType, Value::Enumeration(wanted.value()));
    let of_recipe = recipe
        .attributes()
        .iter()
        .chain(recipe.private_key_attributes())
        .filter(|item| {
            item.tag == Tag::CryptographicAlgorithm || item.tag == Tag::CryptographicLength
        });
    for item in std::iter::once(&object_type).chain(of_recipe) {
        let tag = item.tag.known().expect("a tag of the specification");
        let found = read
            .attributes
            .iter()
            .find(|attribute| attribute.tag() == tag)
            .and_then(|attribute| attribute.encode(version).ok());
        let Some(found) = found else {
            return refused(format!(
                "the server does not say the {} of {id}, named {name:?}: it is not rotated without knowing that it is what the recipe {:?} says",
                tag.name(),
                recipe.name()
            ));
        };
        if found.value != item.value {
            return refused(format!(
                "the {} of {id}, named {name:?}, is {}, and the recipe {:?} says {}: a rotation does not change it",
                tag.name(),
                names::show(tag, &found.value),
                recipe.name(),
                names::show(tag, &item.value)
            ));
        }
    }
    let key = Created {
        public_key: public_key(&read.attributes),
        unique_identifier: id,
    };
    Ok((key, read))
}

impl Guard {
    /// The key in use named `name`: the one *Active* object with that
    /// *Name*. Of a key pair made by [`create_key`](Guard::create_key), the
    /// private key is found by its name and the public key by that name with
    /// [`PUBLIC_SUFFIX`](crate::PUBLIC_SUFFIX). Nothing is kept: asked
    /// again, it finds the key of a rotation.
    ///
    /// A program that encrypts keeps, with the data, the identifier
    /// *Encrypt* answers with: after a rotation the name leads to another
    /// key.
    ///
    /// Fails with [`Error::Refused`] if there is none or more than one: the
    /// library never chooses. [`create_key`](Guard::create_key) does not
    /// activate what it makes: the program does, with `Client::activate`.
    pub fn key(&self, client: &mut Client, name: &str) -> Result<Identifier, Error> {
        now(find(&mut AnyClient::Sync(client), name))
    }

    /// [`key`](Guard::key), with the asynchronous client.
    #[cfg(feature = "tokio")]
    pub async fn key_async(
        &self,
        client: &mut kmipkit::aio::Client,
        name: &str,
    ) -> Result<Identifier, Error> {
        find(&mut AnyClient::Async(client), name).await
    }

    /// Replaces the key in use named `name`, made by the recipe `recipe`,
    /// with a new one of the same kind: *Re-key*, or *Re-key Key Pair* for a
    /// key pair, named by its private key. The server moves the name to the
    /// new key. The new key is left *Active* (activated if the server did
    /// not, unless the options give an *Offset*), with the mark of the
    /// policies in force. The old one is left as the server leaves it,
    /// neither revoked nor destroyed: what was encrypted with it needs it.
    ///
    /// Fails before anything changes if the recipe is not of a policy in
    /// force, if there is not one *Active* key with that name, or if its
    /// type, algorithm or length is not the recipe's or is not known
    /// ([`Error::Refused`]). Once the new key is made it does not fail:
    /// what goes wrong then is in [`Rotated::problems`].
    ///
    /// If *Re-key* itself fails because the connection was lost or its
    /// answer cannot be read, the server may have done it: ask
    /// [`key`](Guard::key) before rotating again. And rotate a key from one
    /// place: KMIP has no conditional request, so two programs that rotate
    /// one key at once may replace it twice, or leave one of them with the
    /// error of a key that is no longer in use.
    pub fn rotate(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Rotated, Error> {
        now(self.rotated(&mut AnyClient::Sync(client), recipe, name, options))
    }

    /// [`rotate`](Guard::rotate), with the asynchronous client. A future
    /// dropped before it ends may leave the key rotated, and its identifier
    /// not given: [`key`](Guard::key) finds it.
    #[cfg(feature = "tokio")]
    pub async fn rotate_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Rotated, Error> {
        self.rotated(&mut AnyClient::Async(client), recipe, name, options)
            .await
    }

    /// [`rotate`](Guard::rotate), only if the key is older than the
    /// recipe's `rotate_every`; `None` if it is not. A recipe without
    /// `rotate_every` is never due, and nothing is sent.
    ///
    /// The age is counted from the later of the key's *Initial Date* and
    /// *Activation Date*, which are of the server's clock, to the time of
    /// this machine's clock: a clock that is wrong rotates early or late.
    /// Fails with [`Error::Refused`] if the server does not say the dates.
    /// Nothing calls this by itself: a program does, when it wants, from one
    /// place.
    pub fn rotate_if_due(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Option<Rotated>, Error> {
        now(self.rotated_if_due(&mut AnyClient::Sync(client), recipe, name, options))
    }

    /// [`rotate_if_due`](Guard::rotate_if_due), with the asynchronous
    /// client.
    #[cfg(feature = "tokio")]
    pub async fn rotate_if_due_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Option<Rotated>, Error> {
        self.rotated_if_due(&mut AnyClient::Async(client), recipe, name, options)
            .await
    }

    async fn rotated(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Rotated, Error> {
        let (recipe, mark) = self.recipe(recipe)?;
        let (key, _) = in_use(client, &recipe, name).await?;
        self.replace(client, &recipe, key, mark, options).await
    }

    async fn rotated_if_due(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Option<Rotated>, Error> {
        let (recipe, mark) = self.recipe(recipe)?;
        let Some(every) = recipe.rotate_every() else {
            return Ok(None);
        };
        let (key, read) = in_use(client, &recipe, name).await?;
        match is_due(&read, every) {
            Some(false) => Ok(None),
            Some(true) => self
                .replace(client, &recipe, key, mark, options)
                .await
                .map(Some),
            None => refused(format!(
                "the server does not say since when {}, named {name:?}, is in use (Initial Date, Activation Date): whether it is due cannot be known",
                key.unique_identifier
            )),
        }
    }

    /// Sends the *Re-key* of `replaced`, then finishes the new key. After
    /// the first request nothing returns early.
    async fn replace(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &Recipe,
        replaced: Created,
        mark: Option<(PolicyTag, Attribute)>,
        options: RotateOptions,
    ) -> Result<Rotated, Error> {
        let old = Some(replaced.unique_identifier.clone());
        let created = if recipe.makes() == Makes::KeyPair {
            let pair = client
                .send(&ReKeyKeyPairRequest {
                    private_key_unique_identifier: old,
                    offset: options.offset,
                    ..Default::default()
                })
                .await?;
            Created {
                unique_identifier: pair.private_key_unique_identifier,
                public_key: Some(pair.public_key_unique_identifier),
            }
        } else {
            let key = client
                .send(&ReKeyRequest {
                    unique_identifier: old,
                    offset: options.offset,
                    ..Default::default()
                })
                .await?;
            Created {
                unique_identifier: key.unique_identifier,
                public_key: None,
            }
        };
        let waits = options.offset.is_some_and(|seconds| seconds > 0);
        let mut problems = Vec::new();
        let state_of_new = self
            .finish(
                client,
                &created.unique_identifier,
                &mark,
                waits,
                &mut problems,
            )
            .await;
        if let Some(public) = &created.public_key {
            self.finish(client, public, &mark, waits, &mut problems)
                .await;
        }
        let id = &replaced.unique_identifier;
        let replaced_state = match client.attributes(id, [Tag::State.into()]).await {
            Ok(read) => state(&read.attributes),
            Err(error) => {
                problems.push(format!(
                    "the state of the replaced key {id} could not be read: {error}"
                ));
                None
            }
        };
        if waits && replaced_state.is_some_and(|state| state != State::Active) {
            problems.push(format!(
                "the server did not leave the replaced key {id} Active: no key protects data until the Offset passes"
            ));
        }
        Ok(Rotated {
            created,
            state: state_of_new,
            replaced,
            replaced_state,
            problems,
        })
    }

    /// Leaves the new key `id` *Active*, unless it `waits` for its *Offset*,
    /// and with the mark: its state.
    async fn finish(
        &self,
        client: &mut AnyClient<'_>,
        id: &Identifier,
        mark: &Option<(PolicyTag, Attribute)>,
        waits: bool,
        problems: &mut Vec<String>,
    ) -> Option<State> {
        let place = mark.as_ref().and_then(|(tag, _)| tag::reference(*tag));
        let wanted = std::iter::once(Tag::State.into()).chain(place);
        let read = match client.attributes(id, wanted).await {
            Ok(read) => read,
            Err(error) => {
                problems.push(format!("the new key {id} could not be read: {error}"));
                if let Some((_, mark)) = mark {
                    self.not_marked(id, mark, "it could not be read", problems);
                }
                return None;
            }
        };
        let mut now = state(&read.attributes);
        if now == Some(State::PreActive) && !waits {
            let request = ActivateRequest {
                unique_identifier: Some(id.clone()),
            };
            match client.send(&request).await {
                Ok(_) => now = Some(State::Active),
                Err(error) => {
                    problems.push(format!("the new key {id} could not be activated: {error}"));
                }
            }
        } else if now != Some(State::Active) && !(waits && now == Some(State::PreActive)) {
            problems.push(format!(
                "the new key {id} is not Active: its state is {}",
                now.map_or("not known", State::name)
            ));
        }
        if let Some((tag, mark)) = mark
            && let Err(why) = write_mark(client, id, *tag, mark, &read).await
        {
            self.not_marked(id, mark, &why, problems);
        }
        now
    }

    /// Reports that the new key `id` does not have the mark of the policies
    /// in force.
    fn not_marked(&self, id: &Identifier, mark: &Attribute, why: &str, problems: &mut Vec<String>) {
        let name = mark.tag().known().map_or("", Tag::name);
        let message = format!(
            "the new key {id} was not marked with the policies in force, in its {name}: {why}"
        );
        let (policy, listener) = {
            let state = self.read();
            (state.policy.name().to_string(), state.listener.clone())
        };
        let finding = Finding {
            policy,
            rule: String::new(),
            kind: FindingKind::NotMarked,
            operation: Some(spec::Operation::ModifyAttribute),
            message: message.clone(),
            enforced: true,
        };
        report(&finding, listener.as_ref());
        problems.push(message);
    }
}

/// Writes `mark` on `id`, whose attributes in that place are `read`: over
/// the one *Re-key* copied, or as one more. Never over the program's own.
async fn write_mark(
    client: &mut AnyClient<'_>,
    id: &Identifier,
    place: PolicyTag,
    mark: &Attribute,
    read: &GetAttributesResponse,
) -> Result<(), String> {
    if read
        .unread_attributes
        .iter()
        .any(|item| item.tag == mark.tag())
    {
        return Err("the one it has cannot be read".to_string());
    }
    let mut there = read
        .attributes
        .iter()
        .filter(|attribute| attribute.tag() == mark.tag());
    let copied = there
        .clone()
        .find(|attribute| tag::text_in(attribute).is_some());
    let id = Some(id.clone());
    let new_attribute = mark.clone();
    let result = match copied {
        Some(copied) if copied == mark => return Ok(()),
        Some(copied) => client
            .send(&ModifyAttributeRequest {
                unique_identifier: id,
                current_attribute: Some(copied.clone()),
                new_attribute,
            })
            .await
            .map(drop),
        // An object has one Description.
        None if place == PolicyTag::Description && there.next().is_some() => {
            return Err("it has one of the program's".to_string());
        }
        None => client
            .send(&AddAttributeRequest {
                unique_identifier: id,
                new_attribute,
            })
            .await
            .map(drop),
    };
    result.map_err(|error| error.to_string())
}
