//! A policy: its recipes and its rules, read from YAML and checked whole
//! (`docs/agility/policy-format.md`).

use std::path::Path;

use kmipkit::spec::{Enumeration, ObjectType, Operation, Tag};
use kmipkit::ttlv::Ttlv;

use crate::engine::{self, Item};
use crate::names::{self, Kind};
use crate::yaml::{self, Node, Position, Problem, problem};

/// The version of the format this crate reads: the value of `format:`.
pub const FORMAT: &str = "1";

/// A policy, read and checked: how each kind of key is made (its
/// [recipes](Recipe)) and what is refused (its rules).
///
/// A policy is checked whole when it is read: a name the specification does
/// not have, a value of the wrong type, a key the format does not have, or a
/// recipe its own rules would refuse, and it is not read at all.
#[derive(Debug, Clone)]
pub struct Policy {
    pub(crate) name: String,
    pub(crate) recipes: Vec<Recipe>,
    pub(crate) rules: Vec<Rule>,
}

/// How a kind of key is made: the object type and the attributes of a
/// *Create* or, for a key pair, of a *Create Key Pair*.
#[derive(Debug, Clone)]
pub struct Recipe {
    pub(crate) name: String,
    pub(crate) makes: Makes,
    pub(crate) attributes: Vec<Ttlv>,
    pub(crate) private_key_attributes: Vec<Ttlv>,
    pub(crate) public_key_attributes: Vec<Ttlv>,
}

/// What a recipe makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Makes {
    /// One object, with *Create*: a *Symmetric Key*, *Secret Data*...
    Object(ObjectType),
    /// A private key and its public key, with *Create Key Pair*.
    KeyPair,
}

impl Recipe {
    /// Its name in the policy: what a program asks for.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What it makes.
    pub fn makes(&self) -> Makes {
        self.makes
    }

    /// The attributes it sets: of the object, or of both keys of a pair.
    pub fn attributes(&self) -> &[Ttlv] {
        &self.attributes
    }

    /// The attributes it sets on the private key of a pair only.
    pub fn private_key_attributes(&self) -> &[Ttlv] {
        &self.private_key_attributes
    }

    /// The attributes it sets on the public key of a pair only.
    pub fn public_key_attributes(&self) -> &[Ttlv] {
        &self.public_key_attributes
    }
}

/// One rule: where it applies, the field it looks at, and what it does.
#[derive(Debug, Clone)]
pub(crate) struct Rule {
    pub(crate) id: String,
    pub(crate) operations: Vec<Operation>,
    pub(crate) object_types: Vec<ObjectType>,
    pub(crate) names: Vec<String>,
    /// Other fields, and the values one of theirs must have.
    pub(crate) when: Vec<(Tag, Values)>,
    pub(crate) field: Tag,
    pub(crate) effect: Effect,
    pub(crate) reason: Option<String>,
}

/// What a rule does with the values of its field.
#[derive(Debug, Clone)]
pub(crate) enum Effect {
    /// Every value must be one of these.
    Allow(Values),
    /// No value may be one of these.
    Deny(Values),
    /// A value that is one of these is reported, and sent.
    Warn(Values),
    /// The field must be there.
    Require,
    /// If the field is not there, this item is added.
    Fill(Ttlv),
}

/// The values a rule names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Values {
    /// Values of an enumeration, by number, with their names.
    Enumeration(Vec<(u32, String)>),
    /// Bits of a mask.
    Mask(u32, Vec<String>),
    /// Numbers.
    Numbers(Vec<i64>),
    /// Numbers from `at_least` to `at_most`, both included.
    Range {
        at_least: Option<i64>,
        at_most: Option<i64>,
    },
    /// Texts, where `*` stands for any text.
    Texts(Vec<String>),
    /// `true`, `false` or both.
    Booleans(Vec<bool>),
}

impl Values {
    /// The values as the policy wrote them.
    pub(crate) fn show(&self) -> String {
        match self {
            Values::Enumeration(values) => values
                .iter()
                .map(|(_, name)| name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            Values::Mask(_, names) => names.join(", "),
            Values::Numbers(numbers) => numbers
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            Values::Range { at_least, at_most } => match (at_least, at_most) {
                (Some(low), Some(high)) => format!("from {low} to {high}"),
                (Some(low), None) => format!("at least {low}"),
                (None, Some(high)) => format!("at most {high}"),
                (None, None) => "any".to_string(),
            },
            Values::Texts(texts) => texts.join(", "),
            Values::Booleans(flags) => flags
                .iter()
                .map(bool::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        }
    }
}

/// Why a policy could not be had: its file could not be read, or it is not
/// a valid policy.
#[derive(Debug)]
#[non_exhaustive]
pub enum PolicyError {
    /// The file could not be read.
    Io(std::io::Error),
    /// The text is not a valid policy: where, and why.
    Invalid(Problem),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::Io(error) => write!(f, "the policy could not be read: {error}"),
            PolicyError::Invalid(problem) => write!(f, "not a valid policy: {problem}"),
        }
    }
}

impl std::error::Error for PolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PolicyError::Io(error) => Some(error),
            PolicyError::Invalid(problem) => Some(problem),
        }
    }
}

impl From<Problem> for PolicyError {
    fn from(problem: Problem) -> PolicyError {
        PolicyError::Invalid(problem)
    }
}

impl Policy {
    /// Reads and checks the policy in `text`.
    ///
    /// ```
    /// use kmipkit_agility::Policy;
    ///
    /// let policy = Policy::from_yaml(
    ///     "
    /// format: 1
    /// name: payments
    /// rules:
    ///   - rule: no-des
    ///     field: Cryptographic Algorithm
    ///     deny: [DES, 3DES]
    /// ",
    /// )?;
    /// assert_eq!(policy.name(), "payments");
    /// # Ok::<(), kmipkit_agility::PolicyError>(())
    /// ```
    pub fn from_yaml(text: &str) -> Result<Policy, PolicyError> {
        Ok(parse(text)?)
    }

    /// Reads and checks the policy in the file at `path`.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Policy, PolicyError> {
        let text = std::fs::read_to_string(path).map_err(PolicyError::Io)?;
        Policy::from_yaml(&text)
    }

    /// Its `name`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The recipe called `name`, if the policy has one.
    pub fn recipe(&self, name: &str) -> Option<&Recipe> {
        self.recipes.iter().find(|recipe| recipe.name == name)
    }

    /// Its recipes, in the order written.
    pub fn recipes(&self) -> &[Recipe] {
        &self.recipes
    }
}

/// A mapping being read: its entries, taken one by one, and a refusal of
/// any left.
struct Fields {
    entries: Vec<(String, Position, Node)>,
    at: Position,
    path: String,
}

impl Fields {
    fn new(node: Node, path: &str, what: &str) -> Result<Fields, Problem> {
        match node {
            Node::Map(entries, at) => Ok(Fields {
                entries,
                at,
                path: path.to_string(),
            }),
            other => Err(problem(
                other.position(),
                path,
                format!("{what} is a mapping of keys"),
            )),
        }
    }

    fn key(&self, key: &str) -> String {
        if self.path.is_empty() {
            key.to_string()
        } else {
            format!("{}.{key}", self.path)
        }
    }

    fn take(&mut self, key: &str) -> Option<(Position, Node)> {
        let index = self.entries.iter().position(|(name, ..)| name == key)?;
        let (_, at, node) = self.entries.remove(index);
        Some((at, node))
    }

    fn text(&mut self, key: &str) -> Result<Option<(String, Position)>, Problem> {
        match self.take(key) {
            None => Ok(None),
            Some((_, Node::Text(text, at))) => Ok(Some((text, at))),
            Some((_, other)) => Err(problem(other.position(), &self.key(key), "a text")),
        }
    }

    fn required_text(&mut self, key: &str) -> Result<(String, Position), Problem> {
        self.text(key)?
            .ok_or_else(|| problem(self.at, &self.key(key), "required"))
    }

    /// A text or a list of texts.
    fn texts(&mut self, key: &str) -> Result<Vec<(String, Position)>, Problem> {
        match self.take(key) {
            None => Ok(Vec::new()),
            Some((_, node)) => texts(node, &self.key(key)),
        }
    }

    fn done(self) -> Result<(), Problem> {
        match self.entries.into_iter().next() {
            None => Ok(()),
            Some((key, at, _)) => Err(problem(
                at,
                &if self.path.is_empty() {
                    key
                } else {
                    format!("{}.{key}", self.path)
                },
                "the format has no such key (docs/agility/policy-format.md)",
            )),
        }
    }
}

/// A text, or a list of texts.
fn texts(node: Node, key: &str) -> Result<Vec<(String, Position)>, Problem> {
    match node {
        Node::Text(text, at) => Ok(vec![(text, at)]),
        Node::List(items, _) => items
            .into_iter()
            .map(|item| match item {
                Node::Text(text, at) => Ok((text, at)),
                other => Err(problem(other.position(), key, "a list of texts")),
            })
            .collect(),
        Node::Map(_, at) => Err(problem(at, key, "a text or a list of texts")),
    }
}

fn parse(text: &str) -> Result<Policy, Problem> {
    let mut document = Fields::new(yaml::document(text)?, "", "a policy")?;
    let (format, at) = document.required_text("format")?;
    if format != FORMAT {
        return Err(problem(
            at,
            "format",
            format!("this library reads format {FORMAT}, not {format:?}"),
        ));
    }
    let (name, _) = document.required_text("name")?;
    let mut recipes = Vec::new();
    if let Some((_, node)) = document.take("recipes") {
        let Node::Map(entries, _) = node else {
            return Err(problem(
                node.position(),
                "recipes",
                "a mapping of recipes by name",
            ));
        };
        for (recipe, at, node) in entries {
            recipes.push(read_recipe(recipe, at, node)?);
        }
    }
    let mut rules: Vec<Rule> = Vec::new();
    if let Some((_, node)) = document.take("rules") {
        let Node::List(items, _) = node else {
            return Err(problem(node.position(), "rules", "a list of rules"));
        };
        for (index, item) in items.into_iter().enumerate() {
            let key = format!("rules[{index}]");
            let at = item.position();
            let rule = read_rule(item, &key)?;
            if rules.iter().any(|known| known.id == rule.id) {
                return Err(problem(at, &key, format!("a second rule {:?}", rule.id)));
            }
            rules.push(rule);
        }
    }
    document.done()?;
    let policy = Policy {
        name,
        recipes,
        rules,
    };
    check_recipes(&policy)?;
    Ok(policy)
}

fn read_recipe(name: String, at: Position, node: Node) -> Result<Recipe, Problem> {
    let key = format!("recipes.{name}");
    let mut fields = Fields::new(node, &key, "a recipe")?;
    let (made, made_at) = fields.required_text("object_type")?;
    let makes = if made == "Key Pair" {
        Makes::KeyPair
    } else {
        Makes::Object(ObjectType::from_name(&made).ok_or_else(|| {
            problem(
                made_at,
                &fields.key("object_type"),
                format!("{made:?} is not an Object Type of the specification, nor \"Key Pair\""),
            )
        })?)
    };
    let attributes = read_attributes(&mut fields, "attributes")?;
    let private_key_attributes = read_attributes(&mut fields, "private_key_attributes")?;
    let public_key_attributes = read_attributes(&mut fields, "public_key_attributes")?;
    if makes != Makes::KeyPair
        && !(private_key_attributes.is_empty() && public_key_attributes.is_empty())
    {
        return Err(problem(
            at,
            &key,
            "private_key_attributes and public_key_attributes are for a Key Pair",
        ));
    }
    fields.done()?;
    Ok(Recipe {
        name,
        makes,
        attributes,
        private_key_attributes,
        public_key_attributes,
    })
}

/// A mapping of attributes by the names of the specification.
fn read_attributes(fields: &mut Fields, key: &str) -> Result<Vec<Ttlv>, Problem> {
    let path = fields.key(key);
    let Some((_, node)) = fields.take(key) else {
        return Ok(Vec::new());
    };
    let Node::Map(entries, _) = node else {
        return Err(problem(
            node.position(),
            &path,
            "a mapping of attributes, by the names of the specification",
        ));
    };
    let mut items = Vec::new();
    for (name, at, value) in entries {
        let here = format!("{path}.{name}");
        let tag = field_tag(&name, at, &here)?;
        let values: Vec<String> = texts(value, &here)?.into_iter().map(|(t, _)| t).collect();
        if tag == Tag::Name {
            return Err(problem(
                at,
                &here,
                "a recipe does not name the key: the program does, when it makes one",
            ));
        }
        items.push(names::attribute_item(tag, &values).map_err(|why| problem(at, &here, why))?);
    }
    Ok(items)
}

fn field_tag(name: &str, at: Position, key: &str) -> Result<Tag, Problem> {
    names::tag(name).ok_or_else(|| {
        problem(
            at,
            key,
            format!("{name:?} is not a field of the specification (its names are written as in its tables: \"Cryptographic Algorithm\")"),
        )
    })
}

/// The keys of a rule that say what it does: exactly one is given.
const EFFECTS: [&str; 5] = ["allow", "deny", "warn", "require", "fill"];

fn read_rule(node: Node, key: &str) -> Result<Rule, Problem> {
    let mut fields = Fields::new(node, key, "a rule")?;
    let (id, _) = fields.required_text("rule")?;
    let mut operations = Vec::new();
    for (name, at) in fields.texts("operations")? {
        operations.push(Operation::from_name(&name).ok_or_else(|| {
            problem(
                at,
                &fields.key("operations"),
                format!("{name:?} is not an Operation of the specification"),
            )
        })?);
    }
    let mut object_types = Vec::new();
    for (name, at) in fields.texts("object_types")? {
        object_types.push(ObjectType::from_name(&name).ok_or_else(|| {
            problem(
                at,
                &fields.key("object_types"),
                format!("{name:?} is not an Object Type of the specification"),
            )
        })?);
    }
    let names: Vec<String> = fields.texts("names")?.into_iter().map(|(n, _)| n).collect();
    let mut when = Vec::new();
    if let Some((_, node)) = fields.take("when") {
        let key = fields.key("when");
        let Node::Map(entries, _) = node else {
            return Err(problem(
                node.position(),
                &key,
                "a mapping of fields to their values",
            ));
        };
        for (name, at, values) in entries {
            let here = format!("{key}.{name}");
            let tag = field_tag(&name, at, &here)?;
            when.push((tag, read_values(tag, values, &here)?));
        }
    }
    let (field, field_at) = fields.required_text("field")?;
    let field = field_tag(&field, field_at, &fields.key("field"))?;
    let given: Vec<&str> = EFFECTS
        .iter()
        .copied()
        .filter(|effect| fields.entries.iter().any(|(name, ..)| name == effect))
        .collect();
    let [effect] = given[..] else {
        return Err(problem(
            fields.at,
            key,
            format!(
                "a rule says what it does with one of {}; this one has {}",
                EFFECTS.join(", "),
                if given.is_empty() {
                    "none".to_string()
                } else {
                    given.join(" and ")
                }
            ),
        ));
    };
    let effect_key = fields.key(effect);
    let (effect_at, node) = fields.take(effect).expect("found above");
    let effect = match effect {
        "require" => match node {
            Node::Text(text, _) if text == "true" => Effect::Require,
            other => return Err(problem(other.position(), &effect_key, "require: true")),
        },
        "fill" => {
            let values: Vec<String> = texts(node, &effect_key)?
                .into_iter()
                .map(|(t, _)| t)
                .collect();
            if field == Tag::Name {
                return Err(problem(
                    effect_at,
                    &effect_key,
                    "a Name is unique: it cannot be filled in",
                ));
            }
            Effect::Fill(
                names::attribute_item(field, &values)
                    .map_err(|why| problem(effect_at, &effect_key, why))?,
            )
        }
        word => {
            let values = read_values(field, node, &effect_key)?;
            match word {
                "allow" => Effect::Allow(values),
                "deny" => Effect::Deny(values),
                _ => Effect::Warn(values),
            }
        }
    };
    let reason = fields.text("reason")?.map(|(text, _)| text);
    fields.done()?;
    Ok(Rule {
        id,
        operations,
        object_types,
        names,
        when,
        field,
        effect,
        reason,
    })
}

/// The values of `allow`, `deny` or `warn`, of the type of `field`.
fn read_values(field: Tag, node: Node, key: &str) -> Result<Values, Problem> {
    if let Node::Map(..) = node {
        let mut range = Fields::new(node, key, "a range")?;
        let mut bound = |name: &str| -> Result<Option<i64>, Problem> {
            match range.text(name)? {
                None => Ok(None),
                Some((text, at)) => text
                    .parse()
                    .map(Some)
                    .map_err(|_| problem(at, &format!("{key}.{name}"), "a whole number")),
            }
        };
        let at_least = bound("at_least")?;
        let at_most = bound("at_most")?;
        let at = range.at;
        range.done()?;
        if at_least.is_none() && at_most.is_none() {
            return Err(problem(at, key, "a range has at_least, at_most or both"));
        }
        if names::kind(field) != Kind::Other {
            return Err(problem(
                at,
                key,
                format!("{} is not a number", field.name()),
            ));
        }
        return Ok(Values::Range { at_least, at_most });
    }
    let texts = texts(node, key)?;
    if texts.is_empty() {
        return Err(problem(Position::default(), key, "at least one value"));
    }
    match names::kind(field) {
        Kind::Enumeration => texts
            .into_iter()
            .map(|(text, at)| {
                names::enumeration_value(field, &text)
                    .map(|value| (value, text.clone()))
                    .ok_or_else(|| problem(at, key, names::unknown_name(field, &text)))
            })
            .collect::<Result<_, _>>()
            .map(Values::Enumeration),
        Kind::Mask => {
            let mut bits = 0;
            let mut shown = Vec::new();
            for (text, at) in texts {
                bits |= names::mask_bit(field, &text)
                    .ok_or_else(|| problem(at, key, names::unknown_name(field, &text)))?;
                shown.push(text);
            }
            Ok(Values::Mask(bits, shown))
        }
        Kind::Other => {
            if texts.iter().all(|(text, _)| text.parse::<i64>().is_ok()) {
                Ok(Values::Numbers(
                    texts
                        .iter()
                        .map(|(t, _)| t.parse().expect("checked"))
                        .collect(),
                ))
            } else if texts
                .iter()
                .all(|(text, _)| text == "true" || text == "false")
            {
                Ok(Values::Booleans(
                    texts.iter().map(|(t, _)| t == "true").collect(),
                ))
            } else {
                Ok(Values::Texts(texts.into_iter().map(|(t, _)| t).collect()))
            }
        }
    }
}

/// A recipe its own rules would refuse makes the policy invalid: checked
/// against every rule that allows or denies, as the *Create* or *Create Key
/// Pair* it is. Rules that depend on the key's name are left to the request
/// itself, since the program names the key when it makes it.
fn check_recipes(policy: &Policy) -> Result<(), Problem> {
    for recipe in &policy.recipes {
        let item = engine::recipe_item(recipe);
        for rule in &policy.rules {
            if !rule.names.is_empty() || !matches!(rule.effect, Effect::Allow(_) | Effect::Deny(_))
            {
                continue;
            }
            if let Some(refusal) = engine::refusal(rule, &Item::of(&item, None)) {
                return Err(problem(
                    Position::default(),
                    &format!("recipes.{}", recipe.name),
                    format!("its own rules refuse it: {refusal}"),
                ));
            }
        }
    }
    Ok(())
}
