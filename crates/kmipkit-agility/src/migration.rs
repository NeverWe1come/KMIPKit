//! Another key in place of one that is not what its recipe says now
//! (decision 0040). *Re-key* does not change the algorithm of a key, so a
//! new one is made beside it, linked to it as a *Re-key* links them, and
//! only then given its name. Nothing here destroys, revokes or deactivates
//! a key; and once there is a new key, no later failure hides its
//! identifier.

use kmipkit::client::Verdict;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Link, Name};
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::protocol::operations::{
    ActivateRequest, AddAttributeRequest, CreateKeyPairRequest, CreateRequest,
    DeleteAttributeRequest, GetAttributesResponse, ModifyAttributeRequest, Payload,
};
use kmipkit::spec::{Enumeration, LinkType, ObjectType, Operation, State, Tag};
use kmipkit::{Client, Error, Version};

use crate::rotation::{
    AnyClient, Failed, Wanted, as_recipe, ends, find, is_pair, kind_of, left, marked, names_in,
    now, public_key, search, state, to_compare, today, unread,
};
use crate::{
    Created, Guard, KeyError, KeyRequest, PUBLIC_SUFFIX, Recipe, Rotated, RotationProblem,
    RotationProblemKind,
};

/// What is added to the name of a key to name the one a
/// [`Guard::migrate`] makes, until it has the name itself: names are unique
/// on a server, and the old key is in use until then. It is also how a
/// migration that stopped is found.
pub const MIGRATING_SUFFIX: &str = "-migrating";

/// The objects `read` is linked to as `kind` says: *Link* up to KMIP 2.1, an
/// attribute of its own in 3.0.
fn links(read: &GetAttributesResponse, kind: LinkType) -> Vec<String> {
    read.attributes
        .iter()
        .filter_map(|attribute| match attribute {
            Attribute::Link(link) if link.link_type == kind => Some(link.linked_object.to_string()),
            Attribute::ReplacementObjectLink(id) if kind == LinkType::ReplacementObjectLink => {
                Some(id.to_string())
            }
            Attribute::ReplacedObjectLink(id) if kind == LinkType::ReplacedObjectLink => {
                Some(id.to_string())
            }
            _ => None,
        })
        .collect()
}

/// The link `kind` to `to`, as `version` writes it.
fn link(kind: LinkType, to: &Identifier, version: Version) -> Attribute {
    if version < Version::V3_0 {
        Attribute::Link(Link {
            link_type: kind.into(),
            linked_object: to.clone(),
        })
    } else if kind == LinkType::ReplacementObjectLink {
        Attribute::ReplacementObjectLink(to.clone())
    } else {
        Attribute::ReplacedObjectLink(to.clone())
    }
}

fn name_of(name: &str) -> Attribute {
    Attribute::Name(Name::new(name))
}

/// A key, the one that replaces it, and the name that has to move. Of a
/// pair there are two.
struct Half {
    kind: ObjectType,
    old: Identifier,
    new: Identifier,
    name: String,
    /// The name of the new key until then.
    waiting: String,
}

/// What [`Half::ready`] read last.
struct Ready {
    /// Whether the old key has the name.
    old_has: bool,
    /// The other names of the old key.
    others: Vec<String>,
    /// The names of the new key.
    names: Vec<String>,
    old_state: Option<State>,
    new_state: Option<State>,
}

/// Why something stops, for [`Rotated::problems`].
type Stopped = (RotationProblemKind, String);

/// A key whose migration is to be done, and the new one if an earlier call
/// made it.
type ToMigrate = (Created, Option<Created>);

/// Why the pair `old` and `new` is not a key and its replacement, if it is
/// not.
fn not_linked(
    old: (&Identifier, &GetAttributesResponse),
    new: (&Identifier, &GetAttributesResponse),
) -> Option<String> {
    let wrong = |from: (&Identifier, &GetAttributesResponse), kind, to: &Identifier| {
        let has = links(from.1, kind);
        (has != [to.to_string()]).then(|| {
            format!(
                "the {} of {} has to be {to}, and is {has:?}",
                kind.name(),
                from.0
            )
        })
    };
    wrong(old, LinkType::ReplacementObjectLink, new.0)
        .or_else(|| wrong(new, LinkType::ReplacedObjectLink, old.0))
}

impl Half {
    fn who(&self) -> String {
        format!("the new key {}", self.new)
    }

    /// Links both keys and leaves the new one *Active*, then reads both
    /// again: a server may accept a request and do nothing. The name has not
    /// moved yet, so whatever is not right stops here.
    async fn ready(
        &self,
        guard: &Guard,
        client: &mut AnyClient<'_>,
        recipe: &Recipe,
    ) -> Result<Ready, Stopped> {
        use RotationProblemKind::{Dates, NotActive, NotAsRecipe, NotLinked, Unread};
        let version = client.version();
        let mut written = false;
        loop {
            let unreadable = |id: &Identifier, why: &dyn std::fmt::Display| {
                (Unread, format!("the key {id} could not be read: {why}"))
            };
            let new = client.attributes(&self.new, to_compare()).await;
            let new = new.map_err(|why| unreadable(&self.new, &why))?;
            let old = client.attributes(&self.old, to_compare()).await;
            let old = old.map_err(|why| unreadable(&self.old, &why))?;
            as_recipe(&new, recipe, self.kind, guard.tag(), version, &self.who()).map_err(
                |why| match why {
                    KeyError::NotAsRecipe(why) => (NotAsRecipe, why),
                    other => (Unread, other.to_string()),
                },
            )?;
            for (id, read) in [(&self.new, &new), (&self.old, &old)] {
                let tags = [
                    Tag::Name,
                    Tag::Link,
                    Tag::ReplacementObjectLink,
                    Tag::ReplacedObjectLink,
                    Tag::ProtectStopDate,
                    Tag::DeactivationDate,
                ];
                if let Some(tag) = unread(read, &tags) {
                    return Err(unreadable(id, &tag.name()));
                }
            }
            if let Some((tag, end)) = ends(&new).into_iter().find(|(_, end)| *end <= today()) {
                return Err((
                    Dates,
                    format!(
                        "{} cannot protect data: its {} is {end} (seconds since 1970)",
                        self.who(),
                        tag.name()
                    ),
                ));
            }
            let not_linked = not_linked((&self.old, &old), (&self.new, &new));
            let new_state = state(&new.attributes);
            if not_linked.is_none() && new_state == Some(State::Active) {
                let (has, others) = names_in(&old.attributes)
                    .into_iter()
                    .partition::<Vec<_>, _>(|name| *name == self.name);
                return Ok(Ready {
                    old_has: !has.is_empty(),
                    others,
                    names: names_in(&new.attributes),
                    old_state: state(&old.attributes),
                    new_state,
                });
            }
            if written {
                // It said it did, and did not; or another program is at it.
                return Err(match not_linked {
                    Some(why) => (NotLinked, why),
                    None => not_active(&self.who(), new_state),
                });
            }
            written = true;
            // The link of the old key last: without it, it is as it was.
            for (from, read, kind, to) in [
                (&self.new, &new, LinkType::ReplacedObjectLink, &self.old),
                (&self.old, &old, LinkType::ReplacementObjectLink, &self.new),
            ] {
                let has = links(read, kind);
                if has == [to.to_string()] {
                    continue;
                }
                if !has.is_empty() {
                    let why = not_linked.unwrap_or_default();
                    return Err((NotLinked, why));
                }
                let request = AddAttributeRequest {
                    unique_identifier: Some(from.clone()),
                    new_attribute: link(kind, to, version),
                };
                client.send(&request).await.map_err(|why| {
                    let kind = kind.name();
                    (
                        NotLinked,
                        format!("the {kind} of {from} could not be written: {why}"),
                    )
                })?;
            }
            match new_state {
                Some(State::Active) => {}
                Some(State::PreActive) => {
                    let request = ActivateRequest {
                        unique_identifier: Some(self.new.clone()),
                    };
                    client.send(&request).await.map_err(|why| {
                        let who = self.who();
                        (NotActive, format!("{who} could not be activated: {why}"))
                    })?;
                }
                other => return Err(not_active(&self.who(), other)),
            }
        }
    }

    /// Takes the name from the old key and gives it to the new one. Whether
    /// it has it is looked at afterwards.
    async fn move_name(&self, client: &mut AnyClient<'_>, ready: &Ready) -> Result<(), String> {
        let (old, new, name) = (&self.old, &self.new, &self.name);
        if ready.old_has {
            // Only the one who takes the name goes on: the server refuses it
            // to whoever asks second.
            let request = DeleteAttributeRequest {
                unique_identifier: Some(old.clone()),
                current_attribute: Some(name_of(name)),
                attribute_reference: None,
            };
            client.send(&request).await.map_err(|why| {
                format!("the name {name:?} could not be taken from {old} for {new}: {why}")
            })?;
        } else if ready.names.contains(name) {
            return Ok(());
        } else if taken(client, name).await.map_err(|why| why.to_string())? {
            return Err(format!(
                "neither {old} nor {new} is named {name:?}, and another key is"
            ));
        }
        let id = Some(new.clone());
        let given = if ready.names.contains(&self.waiting) {
            let request = ModifyAttributeRequest {
                unique_identifier: id,
                current_attribute: Some(name_of(&self.waiting)),
                new_attribute: name_of(name),
            };
            client.send(&request).await.map(drop)
        } else {
            add_name(client, new, name).await
        };
        let Err(why) = given else {
            return Ok(());
        };
        // Its answer may be what was lost, or another program that goes on
        // with the same migration was first.
        let read = client.attributes(new, [Tag::Name.into()]).await;
        let Ok(read) = read else {
            return Err(format!(
                "the name {name:?} was taken from {old}, and whether {new} has it is not known ({why}): migrate again"
            ));
        };
        if names_in(&read.attributes).contains(name) {
            return Ok(());
        }
        // A name nobody has stops every program that asks by it.
        Err(match add_name(client, old, name).await {
            Ok(()) => format!(
                "the name {name:?} could not be given to {new} ({why}), and was given back to {old}"
            ),
            Err(back) => format!(
                "no key is named {name:?}: it was taken from {old}, could not be given to {new} ({why}), nor back ({back}): migrate again"
            ),
        })
    }
}

fn not_active(who: &str, state: Option<State>) -> Stopped {
    match state {
        Some(state) => (
            RotationProblemKind::NotActive,
            format!("{who} is not Active: its state is {}", state.name()),
        ),
        None => (
            RotationProblemKind::Unread,
            format!("the server does not say the state of {who}"),
        ),
    }
}

async fn add_name(client: &mut AnyClient<'_>, id: &Identifier, name: &str) -> Result<(), Failed> {
    let request = AddAttributeRequest {
        unique_identifier: Some(id.clone()),
        new_attribute: name_of(name),
    };
    client.send(&request).await.map(drop)
}

/// Whether a key that can be used, or will, has the name.
async fn taken(client: &mut AnyClient<'_>, name: &str) -> Result<bool, KeyError> {
    for state in [State::Active, State::PreActive] {
        if !search(client, name, state, &[]).await?.0.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The two keys of a pair, or the one of another recipe.
fn whole(id: Identifier, read: &GetAttributesResponse, pair: bool) -> Result<Created, KeyError> {
    let public = public_key(&read.attributes).filter(|_| pair);
    if pair && public.is_none() {
        return Err(KeyError::NotKnown(format!(
            "the server does not say which is the public key of {id}: its name could not be moved"
        )));
    }
    Ok(Created {
        unique_identifier: id,
        public_key: public,
    })
}

/// What a server did not take as a name of a key to make: the request of
/// [`Guard::key_request`], with the names of [`MIGRATING_SUFFIX`].
fn waiting(mut request: KeyRequest, name: &str) -> KeyRequest {
    let temporary = format!("{name}{MIGRATING_SUFFIX}");
    let lists = match &mut request {
        KeyRequest::Object(request) => [Some(&mut request.attributes), None],
        KeyRequest::Pair(request) => [
            request.private_key_attributes.as_mut(),
            request.public_key_attributes.as_mut(),
        ],
    };
    for attribute in lists.into_iter().flatten().flatten() {
        if let Attribute::Name(found) = attribute {
            if found.value == name {
                found.value = temporary.clone();
            } else if found.value == format!("{name}{PUBLIC_SUFFIX}") {
                found.value = format!("{temporary}{PUBLIC_SUFFIX}");
            }
        }
    }
    request
}

impl Guard {
    /// Replaces the key in use named `name` with a new one, made by the
    /// recipe `recipe` as it is now, if it is not what that recipe says:
    /// another algorithm, length or usage mask. `None` if it is: there is
    /// nothing to do, and [`rotate`](Guard::rotate) is what gives it new
    /// material. A key pair is named by its private key, and both its keys
    /// are replaced.
    ///
    /// The new key is made with the name and [`MIGRATING_SUFFIX`], linked to
    /// the old one both ways (*Replacement Object Link*, *Replaced Object
    /// Link*), activated and read again; only if it is as it should be does
    /// the name move to it. That takes two requests, and between them no key
    /// has the name: [`key`](Guard::key) says there is none, and a program
    /// tries again. The old key is left as it is, *Active* and without the
    /// name: what it encrypted needs it
    /// ([`reencrypt`](Guard::reencrypt)), and nothing here revokes or
    /// destroys it.
    ///
    /// Fails before anything changes as [`rotate`](Guard::rotate) does; if
    /// the key is of another type than the recipe makes, or of another
    /// recipe in force; and with [`KeyError::Unfinished`] if there are keys
    /// of an earlier migration that are not proved to belong together. Once
    /// the new key is made it does not fail: what goes wrong is in
    /// [`Rotated::problems`]. **Look at them**: if one is
    /// [`NameNotMoved`](RotationProblemKind::NameNotMoved), the migration
    /// stopped. Call it again: it goes on with the same key if both are
    /// linked to each other and the new one is what the recipe says,
    /// instead of making a third.
    ///
    /// If the connection is lost while the key is being made, the server
    /// may have made it: the next call finds it and says so.
    pub fn migrate(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
    ) -> Result<Option<Rotated>, KeyError> {
        now(self.migrated(&mut AnyClient::Sync(client), recipe, name))
    }

    /// [`migrate`](Guard::migrate), with the asynchronous client. A future
    /// dropped before it ends leaves the migration where it was: call it
    /// again.
    #[cfg(feature = "tokio")]
    pub async fn migrate_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
    ) -> Result<Option<Rotated>, KeyError> {
        self.migrated(&mut AnyClient::Async(client), recipe, name)
            .await
    }

    pub(crate) async fn migrated(
        &self,
        client: &mut AnyClient<'_>,
        recipe_name: &str,
        name: &str,
    ) -> Result<Option<Rotated>, KeyError> {
        let (recipe, mark) = self.recipe(recipe_name)?;
        let Some((old, new)) = self.to_migrate(client, &recipe, name).await? else {
            return Ok(None);
        };
        let new = match new {
            Some(new) => new,
            None => {
                let request = self.next_key(recipe_name, name, client.version())?;
                match request {
                    KeyRequest::Object(request) => Created::object(client.send(&request).await?),
                    KeyRequest::Pair(request) => Created::pair(client.send(&request).await?),
                }
            }
        };
        // From here on nothing returns early.
        let wanted = Wanted {
            mark,
            waits: false,
            every: recipe.rotate_every(),
        };
        Ok(Some(
            self.replace_with(client, &recipe, name, old, new, &wanted)
                .await,
        ))
    }

    /// The request that makes the new key. The rules are asked about the key
    /// as it will be, with its name, since one may be about that name only.
    fn next_key(&self, recipe: &str, name: &str, version: Version) -> Result<KeyRequest, KeyError> {
        let request = self.key_request(recipe, name, version)?;
        let (operation, payload) = match &request {
            KeyRequest::Object(request) => (Operation::Create, request.encode(version)),
            KeyRequest::Pair(request) => (Operation::CreateKeyPair, request.encode(version)),
        };
        let payload = payload.map_err(Error::InvalidRequest)?;
        let item = RequestBatchItem::new(operation, payload);
        let request = match self.decide(&RequestMessage::new(version, vec![item])) {
            Verdict::Refuse(why) => return Err(Error::Refused(why).into()),
            Verdict::Fill(filled) => {
                let payload = &filled.batch_items[0].payload;
                match request {
                    KeyRequest::Object(_) => {
                        CreateRequest::decode(payload, version).map(KeyRequest::Object)
                    }
                    KeyRequest::Pair(_) => {
                        CreateKeyPairRequest::decode(payload, version).map(KeyRequest::Pair)
                    }
                }
                .map_err(Error::InvalidRequest)?
            }
            _ => request,
        };
        Ok(waiting(request, name))
    }

    /// The key named `name`, if it is not what `recipe` says, and the one an
    /// earlier call made for it, if both are proved to belong together.
    async fn to_migrate(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &Recipe,
        name: &str,
    ) -> Result<Option<ToMigrate>, KeyError> {
        let pair = is_pair(recipe, "which has no key to replace it with")?;
        let (kind, place, version) = (kind_of(recipe), self.tag(), client.version());
        let compared = |read: &GetAttributesResponse, who: &str| {
            as_recipe(read, recipe, kind, place, version, who)
        };
        let wanted = to_compare();
        let (old, none) = match find(client, name, &wanted).await {
            Ok((id, read)) => {
                let who = format!("{id}, named {name:?},");
                match compared(&read, &who) {
                    Ok(()) => return Ok(None),
                    Err(KeyError::NotAsRecipe(why)) => {
                        // What a new recipe cannot make of the key.
                        let other_kind = read.attributes.iter().any(|attribute| {
                            matches!(attribute, Attribute::ObjectType(found) if *found != kind)
                        });
                        let of_another = marked(&read, place).is_some_and(|other| {
                            other != recipe.name() && self.recipe(&other).is_ok()
                        });
                        if other_kind || of_another {
                            return Err(KeyError::NotAsRecipe(format!(
                                "{why}: it is another key, not an older one of this recipe"
                            )));
                        }
                    }
                    Err(other) => return Err(other),
                }
                (Some((id, read)), None)
            }
            Err(KeyError::NotFound(why)) => (None, Some(why)),
            Err(other) => return Err(other),
        };
        let waiting = format!("{name}{MIGRATING_SUFFIX}");
        let mut made = Vec::new();
        for state in [State::Active, State::PreActive] {
            made.extend(search(client, &waiting, state, &wanted).await?.0);
        }
        let unfinished = |why: String| {
            let made: Vec<String> = made.iter().map(|(id, _)| id.to_string()).collect();
            let old = old.as_ref().map(|(id, _)| id.to_string());
            KeyError::Unfinished(format!(
                "{why}. Named {name:?}: {}; named {waiting:?}: {made:?}. Another program is migrating the key, or one stopped: if none is, destroy the keys that nothing uses, delete the links to them, and migrate again",
                old.as_deref().unwrap_or("none")
            ))
        };
        let (next, next_read) = match (&made[..], &old) {
            ([], None) => return Err(KeyError::NotFound(none.unwrap_or_default())),
            ([], Some((id, read))) => {
                let replaced_by = links(read, LinkType::ReplacementObjectLink);
                let unknown = [Tag::Link, Tag::ReplacementObjectLink, Tag::Name];
                if let Some(tag) = unread(read, &unknown) {
                    return Err(KeyError::NotKnown(format!(
                        "the {} of {id} cannot be read: whether another key replaces it already is not known",
                        tag.name()
                    )));
                }
                if !replaced_by.is_empty() {
                    return Err(unfinished(format!(
                        "{id} says that {replaced_by:?} replaces it already"
                    )));
                }
                let old = whole(id.clone(), read, pair)?;
                if let Some(public) = &old.public_key {
                    let read = client.attributes(public, [Tag::Name.into()]).await?;
                    let name = format!("{name}{PUBLIC_SUFFIX}");
                    if !names_in(&read.attributes).contains(&name) {
                        return Err(KeyError::NotFound(format!(
                            "{public}, the public key of {id}, is not named {name:?}, the name the new one would have"
                        )));
                    }
                }
                return Ok(Some((old, None)));
            }
            ([(next, read)], _) => (next.clone(), read),
            _ => {
                return Err(unfinished(
                    "more than one key waits for the name".to_string(),
                ));
            }
        };
        let nobody = old.is_none();
        let (id, read) = match &old {
            Some((id, read)) => (id.clone(), read.clone()),
            // It stopped between taking the name and giving it.
            None => {
                let Some(replaced) = replaced_by_it(next_read) else {
                    return Err(unfinished(format!(
                        "no Active key is named {name:?}, and {next} does not say which it replaces"
                    )));
                };
                let read = client.attributes(&replaced, wanted.clone()).await?;
                (replaced, read)
            }
        };
        let proved = compared(next_read, &next.to_string())
            .map_err(|why| why.to_string())
            .and_then(|()| not_linked((&id, &read), (&next, next_read)).map_or(Ok(()), Err));
        if let Err(why) = proved {
            return Err(unfinished(why));
        }
        // Not taken from a key that only waits to be Active.
        if nobody && taken(client, name).await? {
            return Err(KeyError::NotFound(none.unwrap_or_default()));
        }
        Ok(Some((
            whole(id, &read, pair)?,
            Some(whole(next.clone(), next_read, pair)?),
        )))
    }

    /// Puts `new` in the place of `old`: first everything that can be done
    /// with the name where it is, for both keys of a pair; then the names,
    /// that of the private key last, since by it a migration is found again.
    async fn replace_with(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &Recipe,
        name: &str,
        old: Created,
        new: Created,
        wanted: &Wanted,
    ) -> Rotated {
        let waiting = format!("{name}{MIGRATING_SUFFIX}");
        let mut halves = Vec::new();
        if let (Some(old), Some(new)) = (&old.public_key, &new.public_key) {
            halves.push(Half {
                kind: ObjectType::PublicKey,
                old: old.clone(),
                new: new.clone(),
                name: format!("{name}{PUBLIC_SUFFIX}"),
                waiting: format!("{waiting}{PUBLIC_SUFFIX}"),
            });
        }
        halves.push(Half {
            kind: kind_of(recipe),
            old: old.unique_identifier.clone(),
            new: new.unique_identifier.clone(),
            name: name.to_string(),
            waiting,
        });
        let mut rotated = Rotated {
            created: new,
            state: None,
            public_state: None,
            replaced: old,
            replaced_state: None,
            replaced_public_state: None,
            problems: Vec::new(),
        };
        let mut ready = Vec::new();
        for half in &halves {
            match half.ready(self, client, recipe).await {
                Ok(read) => {
                    rotated.says(half.kind, read.new_state, read.old_state);
                    ready.push(read);
                }
                Err((kind, message)) => {
                    rotated.problem(kind, message);
                    rotated.problem(
                        RotationProblemKind::NameNotMoved,
                        format!(
                            "the migration stopped, and the name {name:?} did not move to {}",
                            rotated.created.unique_identifier
                        ),
                    );
                    return rotated;
                }
            }
        }
        for (half, read) in halves.iter().zip(&ready) {
            if let Err(why) = half.move_name(client, read).await {
                rotated.problem(RotationProblemKind::NameNotMoved, why);
                return rotated;
            }
            let problems = &mut rotated.problems;
            let names = [half.name.clone()];
            let new = self
                .finish(client, &half.new, &names, wanted, problems)
                .await;
            let old = left(client, &half.old, false, Some(&half.name), problems).await;
            rotated.says(half.kind, new, old);
            if !read.others.is_empty() {
                rotated.problem(
                    RotationProblemKind::OtherNames,
                    format!(
                        "the replaced key {} is also named {:?}: those names still lead to it",
                        half.old, read.others
                    ),
                );
            }
            // A name that is not known to have moved is not left behind.
            let stopped = rotated.problems.iter().any(|problem| {
                matches!(
                    problem.kind,
                    RotationProblemKind::NameNotMoved | RotationProblemKind::Unread
                )
            });
            if stopped && half.name != name {
                rotated.problem(
                    RotationProblemKind::NameNotMoved,
                    format!(
                        "the name {name:?} was not moved after {:?}: migrate again",
                        half.name
                    ),
                );
                return rotated;
            }
        }
        rotated
    }
}

impl Rotated {
    fn problem(&mut self, kind: RotationProblemKind, message: String) {
        self.problems.push(RotationProblem { kind, message });
    }

    /// The states of the new and the old key of `kind`.
    fn says(&mut self, kind: ObjectType, new: Option<State>, old: Option<State>) {
        if kind == ObjectType::PublicKey {
            (self.public_state, self.replaced_public_state) = (new, old);
        } else {
            (self.state, self.replaced_state) = (new, old);
        }
    }
}

/// The one key `read` says it replaces.
fn replaced_by_it(read: &GetAttributesResponse) -> Option<Identifier> {
    let mut replaced = links(read, LinkType::ReplacedObjectLink);
    match replaced.len() {
        1 => replaced.pop().map(Identifier::from),
        _ => None,
    }
}
