//! The rules applied to a request message: first what fills omitted fields,
//! then what allows and denies, where the first refusal wins
//! (decision 0036, point 3). Only the request is looked at: a rule about the
//! object a request uses (*Encrypt* names a key, not its algorithm) is not
//! in this version of the layer.

use kmipkit::Version;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::{Enumeration, ObjectType, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};

use crate::names;
use crate::policy::{Effect, Makes, Policy, Recipe, Rule, Values};

/// What one batch item says about itself: what a rule's scope is compared
/// with.
pub(crate) struct Item<'a> {
    version: Option<Version>,
    operation: Option<Operation>,
    payload: &'a [Ttlv],
    object_types: Vec<ObjectType>,
    names: Vec<String>,
}

impl<'a> Item<'a> {
    /// `item`, of a message in `version` (`None`: any version, for the
    /// check of a recipe).
    pub(crate) fn of(item: &'a RequestBatchItem, version: Option<Version>) -> Item<'a> {
        let operation = item.operation.known();
        let payload = &item.payload[..];
        let object_types = if operation == Some(Operation::CreateKeyPair) {
            vec![ObjectType::PrivateKey, ObjectType::PublicKey]
        } else {
            values(payload, Tag::ObjectType)
                .into_iter()
                .filter_map(|value| match value {
                    Value::Enumeration(number) => ObjectType::from_value(*number),
                    _ => None,
                })
                .collect()
        };
        // A Name is a structure with a Name Value up to KMIP 2.1, and a
        // Text String in 3.0.
        let names = values(payload, Tag::NameValue)
            .into_iter()
            .chain(values(payload, Tag::Name))
            .filter_map(|value| match value {
                Value::TextString(text) => Some(text.clone()),
                _ => None,
            })
            .collect();
        Item {
            version,
            operation,
            payload,
            object_types,
            names,
        }
    }
}

/// Every value of `tag` in `items` and in the structures inside them.
fn values(items: &[Ttlv], tag: Tag) -> Vec<&Value> {
    let mut found = Vec::new();
    for item in items {
        if item.tag.known() == Some(tag) {
            found.push(&item.value);
        }
        if let Value::Structure(children) = &item.value {
            found.extend(values(children, tag));
        }
    }
    found
}

/// Whether `rule` applies to `item`. A scope the request does not show
/// (no *Object Type*, no *Name*) does not apply, nor a rule on a field the
/// version of the message does not have: it can be neither required nor
/// filled in.
fn in_scope(rule: &Rule, item: &Item<'_>) -> bool {
    if item
        .version
        .is_some_and(|version| !rule.field.is_defined_in(version))
    {
        return false;
    }
    let operation = rule.operations.is_empty()
        || item
            .operation
            .is_some_and(|operation| rule.operations.contains(&operation));
    let object_type = rule.object_types.is_empty()
        || item
            .object_types
            .iter()
            .any(|object_type| rule.object_types.contains(object_type));
    let name = rule.names.is_empty()
        || item
            .names
            .iter()
            .any(|name| rule.names.iter().any(|pattern| names::glob(pattern, name)));
    let when = rule.when.iter().all(|(field, listed)| {
        values(item.payload, *field)
            .into_iter()
            .any(|value| among(listed, value, false))
    });
    operation && object_type && name && when
}

fn number(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(number) => Some(i64::from(*number)),
        Value::LongInteger(number) | Value::DateTime(number) => Some(*number),
        Value::Interval(number) => Some(i64::from(*number)),
        _ => None,
    }
}

/// Whether `value` is one of `values`. For a mask: whether every bit set is
/// one of them (`every`), or whether any is (`!every`).
fn among(values: &Values, value: &Value, every: bool) -> bool {
    match (values, value) {
        (Values::Enumeration(known), Value::Enumeration(number)) => {
            known.iter().any(|(value, _)| value == number)
        }
        (Values::Mask(bits, _), Value::Integer(set)) => {
            let set = *set as u32;
            if every {
                set & !bits == 0
            } else {
                set & bits != 0
            }
        }
        (Values::Numbers(numbers), value) => number(value).is_some_and(|n| numbers.contains(&n)),
        (Values::Range { at_least, at_most }, value) => number(value).is_some_and(|n| {
            at_least.is_none_or(|low| n >= low) && at_most.is_none_or(|high| n <= high)
        }),
        (Values::Texts(patterns), Value::TextString(text)) => {
            patterns.iter().any(|pattern| names::glob(pattern, text))
        }
        (Values::Booleans(flags), Value::Boolean(flag)) => flags.contains(flag),
        _ => false,
    }
}

/// Why `rule` refuses `item`, if it does: for `allow`, `deny` and
/// `require` in scope.
pub(crate) fn refusal(rule: &Rule, item: &Item<'_>) -> Option<String> {
    if !in_scope(rule, item) {
        return None;
    }
    let field = rule.field.name();
    let found = values(item.payload, rule.field);
    match &rule.effect {
        Effect::Allow(allowed) => found
            .into_iter()
            .find(|value| !among(allowed, value, true))
            .map(|value| {
                format!(
                    "{field} {} is not allowed (allowed: {})",
                    names::show(rule.field, value),
                    allowed.show()
                )
            }),
        Effect::Deny(denied) => found
            .into_iter()
            .find(|value| among(denied, value, false))
            .map(|value| format!("{field} {} is denied", names::show(rule.field, value))),
        Effect::Require => found.is_empty().then(|| format!("{field} is required")),
        Effect::Warn(_) | Effect::Fill(_) => None,
    }
}

/// What `rule` warns of in `item`, if anything.
fn warning(rule: &Rule, item: &Item<'_>) -> Option<String> {
    let Effect::Warn(listed) = &rule.effect else {
        return None;
    };
    if !in_scope(rule, item) {
        return None;
    }
    values(item.payload, rule.field)
        .into_iter()
        .find(|value| among(listed, value, false))
        .map(|value| {
            format!(
                "{} {} is discouraged",
                rule.field.name(),
                names::show(rule.field, value)
            )
        })
}

/// The structure of a payload attributes are added to: *Attributes*, or
/// *Common Attributes* in a *Create Key Pair*.
fn attributes(payload: &mut [Ttlv]) -> Option<&mut Vec<Ttlv>> {
    payload.iter_mut().find_map(|item| {
        let tag = item.tag.known()?;
        if tag != Tag::Attributes && tag != Tag::CommonAttributes {
            return None;
        }
        match &mut item.value {
            Value::Structure(children) => Some(children),
            _ => None,
        }
    })
}

/// One thing a rule did or found, as [`crate::Finding`] reports it.
pub(crate) struct Found {
    pub(crate) rule: String,
    pub(crate) what: What,
    pub(crate) operation: Option<Operation>,
    pub(crate) message: String,
}

/// What a rule did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum What {
    Refused,
    Warned,
    Filled,
}

/// What the policy says of a message: the first refusal, if any; the
/// message with the fields filled in, if any was; and everything found.
pub(crate) struct Outcome {
    pub(crate) refused: Option<Found>,
    pub(crate) filled: Option<RequestMessage>,
    pub(crate) found: Vec<Found>,
}

/// Applies `policy` to `message`.
pub(crate) fn evaluate(policy: &Policy, message: &RequestMessage) -> Outcome {
    let version = message.header.version;
    let mut found = Vec::new();
    // First pass: what fills omitted fields.
    let mut filled = message.clone();
    let mut any_filled = false;
    for item in &mut filled.batch_items {
        for rule in &policy.rules {
            let Effect::Fill(added) = &rule.effect else {
                continue;
            };
            let view = Item::of(item, Some(version));
            if !in_scope(rule, &view) || !values(view.payload, rule.field).is_empty() {
                continue;
            }
            let operation = view.operation;
            if let Some(attributes) = attributes(&mut item.payload) {
                attributes.push(added.clone());
                any_filled = true;
                found.push(Found {
                    rule: rule.id.clone(),
                    what: What::Filled,
                    operation,
                    message: format!(
                        "{} filled in: {}",
                        rule.field.name(),
                        names::show(rule.field, &added.value)
                    ),
                });
            }
        }
    }
    // Second pass, on what will be sent: what allows, denies and warns.
    let mut refused = None;
    'items: for item in &filled.batch_items {
        let view = Item::of(item, Some(version));
        for rule in &policy.rules {
            if let Some(message) = warning(rule, &view) {
                found.push(Found {
                    rule: rule.id.clone(),
                    what: What::Warned,
                    operation: view.operation,
                    message: with_reason(message, rule),
                });
            }
            if let Some(message) = refusal(rule, &view) {
                refused = Some(Found {
                    rule: rule.id.clone(),
                    what: What::Refused,
                    operation: view.operation,
                    message: with_reason(message, rule),
                });
                break 'items;
            }
        }
    }
    Outcome {
        refused,
        filled: any_filled.then_some(filled),
        found,
    }
}

fn with_reason(message: String, rule: &Rule) -> String {
    match &rule.reason {
        Some(reason) => format!("{message}: {reason}"),
        None => message,
    }
}

/// The batch item a recipe makes: a *Create*, or a *Create Key Pair*.
pub(crate) fn recipe_item(recipe: &Recipe) -> RequestBatchItem {
    match recipe.makes {
        Makes::Object(object_type) => RequestBatchItem::new(
            Operation::Create,
            vec![
                Ttlv::new(Tag::ObjectType, Value::Enumeration(object_type.value())),
                Ttlv::structure(Tag::Attributes, recipe.attributes.clone()),
            ],
        ),
        Makes::KeyPair => RequestBatchItem::new(
            Operation::CreateKeyPair,
            vec![
                Ttlv::structure(Tag::CommonAttributes, recipe.attributes.clone()),
                Ttlv::structure(
                    Tag::PrivateKeyAttributes,
                    recipe.private_key_attributes.clone(),
                ),
                Ttlv::structure(
                    Tag::PublicKeyAttributes,
                    recipe.public_key_attributes.clone(),
                ),
            ],
        ),
    }
}
