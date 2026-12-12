//! Which policies a central server gives each program: `clients.yaml`
//! (decision 0037). A program is the Common Name of its certificate; the
//! first line whose `cn` matches it decides, and only that one.

use std::collections::BTreeSet;

use crate::policy::{Fields, texts};
use crate::yaml::{self, Node, Problem, problem};

/// The format this library reads.
const FORMAT: &str = "1";

/// Where the format is described.
const PAGE: &str = "docs/agility/clients-format.md";

/// The lines of a `clients.yaml`, in order.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Clients {
    lines: Vec<Line>,
}

#[derive(Debug, PartialEq, Eq)]
struct Line {
    /// Common Names, each may have `*` for any text.
    patterns: Vec<String>,
    policies: Vec<String>,
}

impl Clients {
    /// The assignments in `text`, checked whole.
    pub(crate) fn from_yaml(text: &str) -> Result<Clients, Problem> {
        let mut document = Fields::new(yaml::document(text)?, "", "a clients file")?;
        let (format, at) = document.required_text("format")?;
        if format != FORMAT {
            return Err(problem(
                at,
                "format",
                format!("this library reads format {FORMAT}, not {format:?}"),
            ));
        }
        let Some((at, node)) = document.take("clients") else {
            return Err(problem(Default::default(), "clients", "required"));
        };
        let Node::List(items, _) = node else {
            return Err(problem(at, "clients", "a list of lines"));
        };
        let mut lines = Vec::new();
        for (index, item) in items.into_iter().enumerate() {
            let key = format!("clients[{index}]");
            let mut line = Fields::new(item, &key, "a line")?;
            let (at, cn) = line
                .take("cn")
                .ok_or_else(|| problem(Default::default(), &format!("{key}.cn"), "required"))?;
            let patterns: Vec<String> = texts(cn, &format!("{key}.cn"))?
                .into_iter()
                .map(|(text, _)| text)
                .collect();
            if patterns.is_empty() || patterns.iter().any(String::is_empty) {
                return Err(problem(
                    at,
                    &format!("{key}.cn"),
                    "a Common Name, or a pattern with *",
                ));
            }
            let (_, given) = line
                .take("policies")
                .ok_or_else(|| problem(at, &format!("{key}.policies"), "required: [] for none"))?;
            let policies = texts(given, &format!("{key}.policies"))?
                .into_iter()
                .map(|(text, _)| text)
                .collect();
            line.done_of(PAGE)?;
            lines.push(Line { patterns, policies });
        }
        document.done_of(PAGE)?;
        Ok(Clients { lines })
    }

    /// The policies of the program whose certificate has the Common Name
    /// `cn` (`None`: it has none, and only `"*"` matches it); `None` if no
    /// line matches.
    pub(crate) fn policies_of(&self, cn: Option<&str>) -> Option<&[String]> {
        self.lines
            .iter()
            .find(|line| {
                line.patterns.iter().any(|pattern| match cn {
                    Some(cn) => matches(pattern, cn),
                    None => pattern == "*",
                })
            })
            .map(|line| &line.policies[..])
    }

    /// Every policy named.
    pub(crate) fn names(&self) -> BTreeSet<&str> {
        self.lines
            .iter()
            .flat_map(|line| line.policies.iter().map(String::as_str))
            .collect()
    }
}

/// Whether `text` is `pattern`, where each `*` is any text, none included.
fn matches(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for part in middle {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_has_any_text_for_each_star() {
        for (pattern, text, expected) in [
            ("pay-07", "pay-07", true),
            ("pay-07", "pay-070", false),
            ("pay-*", "pay-", true),
            ("pay-*", "pay-07", true),
            ("pay-*", "billing-07", false),
            ("*", "", true),
            ("*-eu", "pay-eu", true),
            ("*-eu", "pay-us", false),
            ("a*b*c", "abc", true),
            ("a*b*c", "aXbYc", true),
            ("a*b*c", "acb", false),
            ("ab*ba", "aba", false),
        ] {
            assert_eq!(matches(pattern, text), expected, "{pattern} {text}");
        }
    }

    #[test]
    fn the_first_line_that_matches_decides() {
        let clients = Clients::from_yaml(
            "format: 1
clients:
  - cn: pay-07
    policies: [base, payments-pqc]
  - cn: [pay-*, billing-*]
    policies: [base, payments]
  - cn: quiet
    policies: []
  - cn: \"*\"
    policies: base
",
        )
        .unwrap();
        assert_eq!(
            clients.policies_of(Some("pay-07")).unwrap(),
            ["base", "payments-pqc"]
        );
        assert_eq!(
            clients.policies_of(Some("pay-08")).unwrap(),
            ["base", "payments"]
        );
        assert_eq!(
            clients.policies_of(Some("billing-1")).unwrap(),
            ["base", "payments"]
        );
        assert!(clients.policies_of(Some("quiet")).unwrap().is_empty());
        assert_eq!(clients.policies_of(Some("other")).unwrap(), ["base"]);
        assert_eq!(clients.policies_of(None).unwrap(), ["base"]);
        assert_eq!(
            clients.names().into_iter().collect::<Vec<_>>(),
            ["base", "payments", "payments-pqc"]
        );
        let narrow =
            Clients::from_yaml("format: 1\nclients:\n  - cn: pay-*\n    policies: [base]\n")
                .unwrap();
        assert!(narrow.policies_of(Some("other")).is_none());
        assert!(narrow.policies_of(None).is_none());
    }

    #[test]
    fn a_mistake_is_said_with_its_line() {
        for (text, said) in [
            ("format: 2\nclients: []\n", "format"),
            ("format: 1\n", "clients: required"),
            (
                "format: 1\nclients:\n  - cn: a\n",
                "clients[0].policies: required",
            ),
            (
                "format: 1\nclients:\n  - policies: []\n",
                "clients[0].cn: required",
            ),
            (
                "format: 1\nclients:\n  - cn: a\n    policies: []\n    extra: 1\n",
                "no such key",
            ),
            (
                "format: 1\nclients:\n  - cn: []\n    policies: []\n",
                "a Common Name",
            ),
        ] {
            let error = Clients::from_yaml(text).unwrap_err().to_string();
            assert!(error.contains(said), "{text}: {error}");
        }
    }
}
