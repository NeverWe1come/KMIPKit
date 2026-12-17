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
            let (given_at, given) = line
                .take("policies")
                .ok_or_else(|| problem(at, &format!("{key}.policies"), "required: [] for none"))?;
            let policies: Vec<String> = texts(given, &format!("{key}.policies"))?
                .into_iter()
                .map(|(text, _)| text)
                .collect();
            let twice = |(index, name): (usize, &String)| policies[..index].contains(name);
            if policies.iter().enumerate().any(twice) {
                return Err(problem(
                    given_at,
                    &format!("{key}.policies"),
                    "a policy is named twice",
                ));
            }
            line.done_of(PAGE)?;
            lines.push(Line { patterns, policies });
        }
        document.done_of(PAGE)?;
        Ok(Clients { lines })
    }

    /// The policies of the program whose certificate has the Common Name
    /// `cn` (`None`: it has none, and no line matches it); `None` if no
    /// line matches.
    pub(crate) fn policies_of(&self, cn: Option<&str>) -> Option<&[String]> {
        self.line_of(cn)
            .map(|line| &self.lines[line - 1].policies[..])
    }

    /// The line that decides for `cn`, from 1, as [`policies_of`](Clients::policies_of)
    /// finds it.
    pub(crate) fn line_of(&self, cn: Option<&str>) -> Option<usize> {
        self.lines
            .iter()
            // No Common Name is no one's: not even `*` matches it.
            .position(|line| {
                cn.is_some_and(|cn| {
                    line.patterns
                        .iter()
                        .any(|pattern| crate::names::glob(pattern, cn))
                })
            })
            .map(|index| index + 1)
    }

    /// Each line's index, from 0, and the policies it gives.
    pub(crate) fn sets(&self) -> impl Iterator<Item = (usize, &[String])> {
        self.lines
            .iter()
            .enumerate()
            .map(|(index, line)| (index, &line.policies[..]))
    }

    /// The Common Names written whole, without `*`.
    pub(crate) fn common_names(&self) -> impl Iterator<Item = &str> {
        self.lines
            .iter()
            .flat_map(|line| line.patterns.iter().map(String::as_str))
            .filter(|pattern| !pattern.contains('*'))
    }

    /// Every policy named.
    pub(crate) fn names(&self) -> BTreeSet<&str> {
        self.lines
            .iter()
            .flat_map(|line| line.policies.iter().map(String::as_str))
            .collect()
    }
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
            assert_eq!(
                crate::names::glob(pattern, text),
                expected,
                "{pattern} {text}"
            );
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
        // No Common Name is no one's: not even `*` matches it.
        assert!(clients.policies_of(None).is_none());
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

    /// The clients file of the samples (`docs/agility/samples/by-client`)
    /// gives each program what its comments say, names only policies of
    /// its folder, and each line's policies go together.
    #[test]
    fn the_sample_gives_each_program_its_policies() {
        use crate::Policy;
        let clients = Clients::from_yaml(include_str!(
            "../../../docs/agility/samples/by-client/clients.yaml"
        ))
        .unwrap();
        let of = |cn| clients.policies_of(Some(cn)).map(<[String]>::to_vec);
        let set = |names: &[&str]| Some(names.iter().map(|name| name.to_string()).collect());
        assert_eq!(of("cards-07"), set(&["base", "cards-pqc"]));
        assert_eq!(of("cards-01"), set(&["base", "cards"]));
        assert_eq!(of("billing-3"), set(&["base", "cards"]));
        assert_eq!(of("monitoring"), set(&[]));
        assert_eq!(of("anything-else"), set(&["base"]));
        assert_eq!(clients.policies_of(None), None);

        let policy = |text| Policy::from_yaml(text).unwrap();
        let policies = [
            policy(include_str!(
                "../../../docs/agility/samples/by-client/base.yaml"
            )),
            policy(include_str!(
                "../../../docs/agility/samples/by-client/cards.yaml"
            )),
            policy(include_str!(
                "../../../docs/agility/samples/by-client/cards-pqc.yaml"
            )),
        ];
        let named = |name: &str| policies.iter().find(|policy| policy.name() == name);
        assert!(
            clients
                .names()
                .into_iter()
                .all(|name| named(name).is_some())
        );
        for (_, names) in clients.sets() {
            let members: Vec<&Policy> = names.iter().filter_map(|name| named(name)).collect();
            crate::policy::combine(&members, None).unwrap();
        }
        // The two that share their recipes' names are for different programs.
        let both = [&policies[1], &policies[2]];
        let problem = crate::policy::combine(&both, None).unwrap_err();
        assert!(problem.message.contains("both have a recipe"), "{problem}");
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
                "format: 1\nclients:\n  - cn: a\n    policies: [b, c, b]\n",
                "clients[0].policies: a policy is named twice",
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
