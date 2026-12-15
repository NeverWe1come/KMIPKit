//! The keys of a server, against the policies in force (decision 0039):
//! read only. What could not be read is said, never taken for right.

use std::collections::HashSet;
use std::sync::Arc;

use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::protocol::operations::{AttributeReference, GetAttributesResponse, LocateRequest};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{CryptographicAlgorithm, Enumeration, ObjectType, Operation, State, Tag};
use kmipkit::{Client, Error, Version};

use crate::engine;
use crate::policy::{Effect, Rule, SET_BY_THE_SERVER};
use crate::rotation::{AnyClient, Failed, TO_ROTATE, now, state, would_rotate};
use crate::{Guard, Makes, MarkedPolicy, Policy, PolicyTag, names, tag};

/// How a [`Guard::inventory`] is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InventoryOptions {
    /// How many keys each *Locate* asks for (*Maximum Items*): 500 by
    /// default. The server may give fewer. Zero is taken for 1.
    pub page_size: u32,
}

impl Default for InventoryOptions {
    fn default() -> InventoryOptions {
        InventoryOptions { page_size: 500 }
    }
}

impl InventoryOptions {
    /// Sets [`page_size`](InventoryOptions::page_size).
    pub fn page_size(mut self, keys: u32) -> InventoryOptions {
        self.page_size = keys;
        self
    }
}

/// The types of the objects recipes make.
const KINDS: [ObjectType; 4] = [
    ObjectType::SymmetricKey,
    ObjectType::PrivateKey,
    ObjectType::PublicKey,
    ObjectType::SecretData,
];

/// Attributes KMIP says a key always has (2.1 §4, "SHALL always have a
/// value"): one that does not come was not said.
const ALWAYS: [Tag; 8] = [
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::CryptographicUsageMask,
    Tag::KeyFormatType,
    Tag::Sensitive,
    Tag::AlwaysSensitive,
    Tag::Extractable,
    Tag::NeverExtractable,
];

/// The algorithms whose keys have *Cryptographic Domain Parameters* (2.1
/// §4.12): the curve of one that does not come was not said.
const WITH_DOMAIN: [CryptographicAlgorithm; 6] = [
    CryptographicAlgorithm::Dsa,
    CryptographicAlgorithm::Dh,
    CryptographicAlgorithm::Ec,
    CryptographicAlgorithm::Ecdsa,
    CryptographicAlgorithm::Ecdh,
    CryptographicAlgorithm::Ecmqv,
];

/// The attributes whose fields a rule may name (*Block Cipher Mode*) and a
/// *Create* may have.
const STRUCTURES: [Tag; 6] = [
    Tag::AlternativeName,
    Tag::ApplicationSpecificInformation,
    Tag::CryptographicDomainParameters,
    Tag::CryptographicParameters,
    Tag::RotateName,
    Tag::UsageLimits,
];

/// What an inventory cannot know: the attributes of vendors, which are asked
/// for by name; the links, which the server writes; and what a *Create* has
/// outside its attributes, which a key does not show.
const NOT_READ: [Tag; 11] = [
    Tag::Attribute,
    Tag::VendorIdentification,
    Tag::AttributeName,
    Tag::AttributeValue,
    Tag::LinkType,
    Tag::LinkedObjectIdentifier,
    Tag::ProtectionStorageMask,
    Tag::ProtectionStorageMasks,
    Tag::CommonProtectionStorageMasks,
    Tag::PrivateProtectionStorageMasks,
    Tag::PublicProtectionStorageMasks,
];

/// The keys of a server, as [`Guard::inventory`] read them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Inventory {
    /// Every key found, by type (symmetric keys, private keys, public keys,
    /// secret data), each type in the server's order.
    pub keys: Vec<InventoryKey>,
    /// Whether the server gave as many keys as it says it has (*Located
    /// Items*), or, if it does not say, a page past the last. `false` if it
    /// gave the same page again (it ignores *Offset Items*) or stopped
    /// before: it has keys that are not here. A key destroyed by others
    /// between two pages may hide another, and a server that does not say
    /// how many it has cannot tell. Archived keys are never here.
    pub complete: bool,
}

/// A key of a server, against the policies in force.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InventoryKey {
    /// Its identifier.
    pub unique_identifier: Identifier,
    /// Its type.
    pub object_type: ObjectType,
    /// Its names; a key replaced by a rotation has none.
    pub names: Vec<String>,
    /// Its state; `None` if the server does not say.
    pub state: Option<State>,
    /// Its algorithm; `None` if the server does not say.
    pub algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// Its length in bits; `None` if the server does not say.
    pub length: Option<i32>,
    /// What its mark says of the policies in force.
    pub made_under: MadeUnder,
    /// The policies its mark names; empty without a mark that can be read.
    pub policies: Vec<MarkedPolicy>,
    /// The recipe its mark names.
    pub recipe: Option<String>,
    /// Whether the rules in force would let it be made today.
    pub today: RulesToday,
    /// Whether [`Guard::rotate_if_due`] would rotate it now. `None` if that
    /// cannot be known: its mark names no recipe in force, or its state or
    /// its dates could not be read. `false` also for a key it would refuse,
    /// however old: one that is not what its recipe says now, or whose
    /// dates would leave the new key unable to protect data. Only an
    /// *Active* key with a name is due, and a public key never is: it
    /// rotates with its private key.
    pub due: Option<bool>,
    /// Why its attributes could not be read: then nothing above is known but
    /// its identifier and the type it was found by.
    pub error: Option<String>,
}

/// Under which policies a key was made, by its
/// [mark](crate::Guard::set_tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MadeUnder {
    /// Exactly those in force, each in its version.
    InForce,
    /// Others: another version of one (an older one, as a rule), or not the
    /// same set.
    Other,
    /// None: it has no mark.
    Unmarked,
    /// Not known: its attributes, or its mark, could not be read.
    Unknown,
}

/// Whether the rules in force would let a key be made as it is, with a
/// *Create* or a *Create Key Pair* of its attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RulesToday {
    /// They would.
    Allowed,
    /// A rule refuses it: the first that does.
    Refused {
        /// The policy of the rule.
        policy: String,
        /// The rule.
        rule: String,
        /// What it found: `Cryptographic Algorithm DES is denied`.
        message: String,
    },
    /// Not known, and why: no rule refuses what was read, and one looks at
    /// something that was not; or there is no policy in force.
    Unknown(String),
}

/// Every key the client can see, by type, and whether that is all.
async fn locate(
    client: &mut AnyClient<'_>,
    options: InventoryOptions,
) -> Result<(Vec<(ObjectType, Identifier)>, bool), Failed> {
    let page_size = i32::try_from(options.page_size.max(1)).unwrap_or(i32::MAX);
    let mut found = Vec::new();
    let mut known = HashSet::new();
    let mut complete = true;
    for kind in KINDS {
        let mut of_kind = HashSet::new();
        let mut offset = 0;
        // The most the server has said there are.
        let mut total = None;
        loop {
            let page = client
                .send(&LocateRequest {
                    maximum_items: Some(page_size),
                    offset_items: (offset > 0).then_some(offset),
                    storage_status_mask: None,
                    object_group_member: None,
                    object_class_mask: None,
                    attributes: vec![Attribute::ObjectType(kind.into())],
                })
                .await?;
            total = total.max(page.located_items);
            let all = |known: usize| {
                total.map(|total| usize::try_from(total).map_or(true, |total| known >= total))
            };
            // A page may be short because of a limit of the server's: only
            // an empty one is past the end.
            if page.unique_identifiers.is_empty() {
                complete &= all(of_kind.len()).unwrap_or(true);
                break;
            }
            let before = of_kind.len();
            let count = i32::try_from(page.unique_identifiers.len()).unwrap_or(i32::MAX);
            for id in page.unique_identifiers {
                let text = id.to_string();
                if known.insert(text.clone()) {
                    found.push((kind, id));
                }
                of_kind.insert(text);
            }
            if of_kind.len() == before {
                complete &= all(of_kind.len()).unwrap_or(false);
                break;
            }
            offset = offset.saturating_add(count);
        }
    }
    Ok((found, complete))
}

/// What the keys are compared with: one picture for all of them.
pub(crate) struct Against {
    policy: Arc<Policy>,
    members: Vec<Arc<Policy>>,
    tag: PolicyTag,
    version: Version,
    /// The attributes a *Create* would have, as far as the rules look.
    judged: Vec<Tag>,
}

impl Against {
    pub(crate) fn new(guard: &Guard, version: Version) -> Against {
        let state = guard.read();
        let mut judged = vec![
            Tag::Name,
            Tag::CryptographicAlgorithm,
            Tag::CryptographicLength,
            Tag::CryptographicUsageMask,
        ];
        for rule in &state.policy.rules {
            let fields = KINDS
                .into_iter()
                .flat_map(|kind| engine::fields(rule, operation(kind), kind, version));
            for field in fields {
                if names::is_attribute(field) {
                    judged.push(field);
                } else {
                    judged.extend(STRUCTURES);
                }
            }
        }
        judged.retain(|tag| !SET_BY_THE_SERVER.iter().any(|(set, _)| set == tag));
        judged.sort_by_key(|tag| tag.value());
        judged.dedup();
        Against {
            policy: Arc::clone(&state.policy),
            members: state.members.clone(),
            tag: state.tag,
            version,
            judged,
        }
    }

    /// Whether a policy is in force.
    pub(crate) fn any(&self) -> bool {
        !self.members.is_empty()
    }

    /// The names the rules are limited to: each matches itself.
    pub(crate) fn names(&self) -> impl Iterator<Item = &String> {
        self.policy.rules.iter().flat_map(|rule| &rule.names)
    }

    /// Why a rule refuses `parameters` in a *Sign* or a *Signature Verify*.
    pub(crate) fn refuses_to_use(&self, parameters: &CryptographicParameters) -> Option<String> {
        let parameters = Attribute::CryptographicParameters(parameters.clone());
        let Ok(field) = parameters.encode(self.version) else {
            return Some("its Cryptographic Parameters are not of this version of KMIP".into());
        };
        let value = |rule: &Rule| matches!(rule.effect, Effect::Allow(_) | Effect::Deny(_));
        [Operation::Sign, Operation::SignatureVerify]
            .into_iter()
            .find_map(|operation| {
                let item = RequestBatchItem::new(operation, vec![field.clone()]);
                let message = RequestMessage::new(self.version, vec![item]);
                let outcome = engine::evaluate(&self.policy, &message, false, value);
                outcome.refused.into_iter().next()
            })
            .map(|found| {
                format!(
                    "policy {:?}, rule {:?}: {}",
                    found.owner, found.rule, found.message
                )
            })
    }

    /// What each key is asked for.
    pub(crate) fn wanted(&self) -> Vec<AttributeReference> {
        let mut wanted: Vec<AttributeReference> = Vec::new();
        let tags = TO_ROTATE.into_iter().chain(self.judged.iter().copied());
        for one in tags
            .map(Into::into)
            .chain(tag::PLACES.into_iter().filter_map(tag::reference))
        {
            if !wanted.contains(&one) {
                wanted.push(one);
            }
        }
        wanted
    }

    /// The policies and the recipe of the mark of a key.
    fn mark(&self, read: &GetAttributesResponse) -> (MadeUnder, Vec<MarkedPolicy>, Option<String>) {
        let unknown = (MadeUnder::Unknown, Vec::new(), None);
        let Some(mark) = tag::of(&read.attributes, self.tag) else {
            let unread = read.unread_attributes.iter().any(|item| {
                [
                    Tag::ApplicationSpecificInformation,
                    Tag::Attribute,
                    Tag::Description,
                ]
                .iter()
                .any(|tag| item.tag == *tag)
            });
            return if unread {
                unknown
            } else {
                (MadeUnder::Unmarked, Vec::new(), None)
            };
        };
        let Some((policies, recipe)) = tag::parse(mark) else {
            return unknown;
        };
        let in_force = policies.len() == self.members.len()
            && self.members.iter().all(|member| {
                policies.iter().any(|policy| {
                    policy.name == member.name() && policy.version == member.version()
                })
            });
        let made_under = if in_force {
            MadeUnder::InForce
        } else {
            MadeUnder::Other
        };
        (made_under, policies, recipe)
    }

    /// Puts the request that would make the key through the rules, as any
    /// request is. The rules that look at something the server did not say
    /// are left out, and then no answer but a refusal is certain. Only the
    /// rules `looked_at` are.
    pub(crate) fn rules(
        &self,
        kind: ObjectType,
        read: &GetAttributesResponse,
        looked_at: impl Fn(&Rule) -> bool,
    ) -> RulesToday {
        let mut unread: Vec<Tag> = read
            .unread_attributes
            .iter()
            .filter_map(|item| item.tag.known())
            .collect();
        let mut items = Vec::new();
        for attribute in &read.attributes {
            let Some(tag) = attribute.tag().known() else {
                continue;
            };
            if !self.judged.contains(&tag) {
                continue;
            }
            match attribute.encode(self.version) {
                Ok(item) => items.push(item),
                Err(_) => unread.push(tag),
            }
        }
        let with_domain = !read.attributes.iter().any(|attribute| {
            matches!(attribute, Attribute::CryptographicAlgorithm(found)
                if !found.known().is_some_and(|found| WITH_DOMAIN.contains(&found)))
        });
        // The field `rule` looks at that the server did not say, if any.
        let missing = |rule: &Rule| {
            engine::fields(rule, operation(kind), kind, self.version)
                .into_iter()
                .find(|field| {
                    if unread.contains(field) || NOT_READ.contains(field) {
                        true
                    } else if names::is_attribute(*field) {
                        let exempt =
                            kind == ObjectType::SecretData && *field == Tag::CryptographicAlgorithm;
                        ALWAYS.contains(field) && !exempt && !engine::has(&items, *field)
                    } else if [Tag::RecommendedCurve, Tag::Qlength].contains(field)
                        && !engine::has(&items, *field)
                        && with_domain
                    {
                        true
                    } else {
                        // In a structure that could not be read; or a field
                        // of the request only, which a key does not show.
                        STRUCTURES.iter().any(|tag| unread.contains(tag))
                            || (matches!(rule.effect, Effect::Require)
                                && *field == rule.field
                                && !engine::has(&items, *field))
                    }
                })
        };
        // A rule on the other key of a pair says nothing of this one.
        let own = |rule: &Rule| rule.object_types.is_empty() || rule.object_types.contains(&kind);
        let (makes, attributes, private, public) = match kind {
            ObjectType::PrivateKey => (Makes::KeyPair, Vec::new(), items.clone(), Vec::new()),
            ObjectType::PublicKey => (Makes::KeyPair, Vec::new(), Vec::new(), items.clone()),
            other => (Makes::Object(other), items.clone(), Vec::new(), Vec::new()),
        };
        let message = engine::creation(self.version, makes, attributes, private, public);
        let outcome = engine::evaluate(&self.policy, &message, false, |rule| {
            looked_at(rule) && own(rule) && missing(rule).is_none()
        });
        if let Some(refused) = outcome.refused.into_iter().next() {
            return RulesToday::Refused {
                policy: refused.owner,
                rule: refused.rule,
                message: refused.message,
            };
        }
        let refuses = |rule: &&Rule| {
            looked_at(rule)
                && matches!(
                    rule.effect,
                    Effect::Allow(_) | Effect::Deny(_) | Effect::Require
                )
        };
        self.policy
            .rules
            .iter()
            .filter(refuses)
            .find_map(|rule| missing(rule).map(|field| (rule, field)))
            .map_or(RulesToday::Allowed, |(rule, field)| {
                RulesToday::Unknown(format!(
                    "policy {:?}, rule {:?}: the {} of the key was not read",
                    rule.owner,
                    rule.id,
                    field.name()
                ))
            })
    }

    /// `None` for an object that is not a key: the server did not look at
    /// the type it was asked for.
    fn key(
        &self,
        kind: ObjectType,
        id: Identifier,
        read: Result<GetAttributesResponse, String>,
    ) -> Option<InventoryKey> {
        let mut key = InventoryKey {
            unique_identifier: id,
            object_type: kind,
            names: Vec::new(),
            state: None,
            algorithm: None,
            length: None,
            made_under: MadeUnder::Unknown,
            policies: Vec::new(),
            recipe: None,
            today: RulesToday::Unknown("its attributes could not be read".to_string()),
            due: None,
            error: None,
        };
        let read = match read {
            Ok(read) => read,
            Err(error) => {
                key.error = Some(error);
                return Some(key);
            }
        };
        for attribute in &read.attributes {
            match attribute {
                Attribute::ObjectType(found) => {
                    key.object_type = found.known().filter(|found| KINDS.contains(found))?;
                }
                Attribute::Name(name) => key.names.push(name.value.clone()),
                Attribute::CryptographicAlgorithm(found) => key.algorithm = Some(*found),
                Attribute::CryptographicLength(length) => key.length = Some(*length),
                _ => {}
            }
        }
        key.state = state(&read.attributes);
        (key.made_under, key.policies, key.recipe) = self.mark(&read);
        key.today = if self.any() {
            self.rules(key.object_type, &read, |_| true)
        } else {
            RulesToday::Unknown("no policy is in force".to_string())
        };
        // KMIP leaves a replaced key Active, without its name.
        let unnamed = key.names.is_empty();
        let name_unread = read
            .unread_attributes
            .iter()
            .any(|item| item.tag == Tag::Name);
        let recipe = key.recipe.as_deref();
        key.due = recipe
            .and_then(|recipe| self.policy.recipe(recipe))
            .and_then(|recipe| match recipe.rotate_every() {
                Some(every) if key.object_type != ObjectType::PublicKey => match key.state? {
                    State::Active if name_unread => None,
                    State::Active if !unnamed => {
                        would_rotate(&read, recipe, every, self.tag, self.version)
                    }
                    _ => Some(false),
                },
                _ => Some(false),
            });
        Some(key)
    }
}

/// The operation that makes an object of type `kind`.
fn operation(kind: ObjectType) -> Operation {
    match kind {
        ObjectType::PrivateKey | ObjectType::PublicKey => Operation::CreateKeyPair,
        _ => Operation::Create,
    }
}

impl Guard {
    /// Reads the keys the client can see (symmetric keys, private and public
    /// keys, secret data) and compares each with the policies in force:
    /// under which it was made, whether the rules would let it be made
    /// today, and whether it is due to rotate. It changes nothing: it sends
    /// *Locate*, in pages, and one *Get Attributes* for each key, so on a
    /// server with many keys it takes a while.
    ///
    /// It fails only if a *Locate* does. A key whose attributes cannot be
    /// read is listed with the [error](InventoryKey::error), and if the
    /// connection is lost, so are the keys left to read. What the server
    /// does not say is said to be unknown. A key made or destroyed while it
    /// runs may be missing, or make another one be.
    ///
    /// The rules are those on making an object; the request they are asked
    /// about has the attributes the rules look at, as the server says them,
    /// and what a `fill` rule would add is added. So a key replaced by a
    /// rotation, which has no name left, is refused by a rule that requires
    /// one, and a rule limited by `names` does not apply to it; nor to a
    /// public key, unless one of the `names` is its own.
    pub fn inventory(
        &self,
        client: &mut Client,
        options: InventoryOptions,
    ) -> Result<Inventory, Error> {
        now(self.inventory_of(&mut AnyClient::Sync(client), options))
    }

    /// [`inventory`](Guard::inventory), with the asynchronous client.
    #[cfg(feature = "tokio")]
    pub async fn inventory_async(
        &self,
        client: &mut kmipkit::aio::Client,
        options: InventoryOptions,
    ) -> Result<Inventory, Error> {
        self.inventory_of(&mut AnyClient::Async(client), options)
            .await
    }

    pub(crate) async fn inventory_of(
        &self,
        client: &mut AnyClient<'_>,
        options: InventoryOptions,
    ) -> Result<Inventory, Error> {
        let against = Against::new(self, client.version());
        let wanted = against.wanted();
        let (found, complete) = locate(client, options).await?;
        let mut keys = Vec::new();
        // The client has tried again by itself: asking for each key left
        // would wait for the same failure each time.
        let mut lost: Option<String> = None;
        for (kind, id) in found {
            let read = match &lost {
                Some(error) => Err(error.clone()),
                None => client
                    .attributes(&id, wanted.clone())
                    .await
                    .map_err(|error| {
                        let text = error.to_string();
                        if error.lost() {
                            lost = Some(text.clone());
                        }
                        text
                    }),
            };
            keys.extend(against.key(kind, id, read));
        }
        Ok(Inventory { keys, complete })
    }
}
