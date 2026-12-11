//! The ledger: the objects of a run, and the names it gave or was about to
//! give. It is also a file (`kmipkit-probe-<run>.ledger` in the directory of
//! the output, [`ledger_file`]), written and synced line by line as the run
//! goes: the name before the request that may make an object with it, the
//! identifier as soon as the server gives it. If a line cannot be written,
//! no object is made. If the process is killed before its cleanup,
//! `kmipkit-probe --cleanup` reads the file ([`LedgerFile`]) and looks at
//! what it lists, and at nothing else.
//!
//! ```text
//! kmipkit-probe ledger 2
//! run ab12cd34
//! server {"host":"kms.example.com","https_path":"/kmip",...}
//! place {"channel":"ttlv-https","settings":{...},"version":"2.1"}
//! name kmipkit-probe-ab12cd34-1
//! object kmipkit-probe-ab12cd34-1 SymmetricKey "the identifier"
//! clean
//! ```
//!
//! `unused NAME`: the server refused to make the object. `foreign NAME`: the
//! identifier it answered with is of an object that is not of the probe, and
//! is not to be touched; the one with that name may be there. `clean`: the
//! cleanup found nothing left.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use kmipkit::Version;
use kmipkit::spec::{Enumeration as _, ObjectType};
use serde_json::{Value as Json, json};

use crate::files;
use crate::knobs::{Choice, Knob};
use crate::objects::{Made, Place};
use crate::wire::{Address, Channel};

/// The name of the ledger file of the run `run` in the directory of the
/// output: `kmipkit-probe-<run>.ledger`.
pub fn ledger_file(run: &str) -> String {
    format!("kmipkit-probe-{run}.ledger")
}

/// The first line of a ledger file.
const LEDGER_HEADER: &str = "kmipkit-probe ledger 2";

/// The most objects one run makes: what `--cleanup --run` looks for by
/// name when there is no ledger.
pub const MAX_OBJECTS: usize = 32;

/// The objects of a run, and the names it gave or was about to give.
#[derive(Debug)]
pub(crate) struct Ledger {
    pub run: String,
    next: usize,
    /// The objects of the probe: the server gave the identifier of each in
    /// the answer to the request that made it, and it is not of another
    /// object ([`crate::objects::claim`]).
    pub objects: Vec<Made>,
    /// Every identifier such an answer gave, those of others too.
    given: Vec<String>,
    /// The names whose answer gave the identifier of another object, and
    /// how that is known.
    pub foreign: Vec<(String, String)>,
    /// Every name asked for that the server did not refuse.
    pub names: Vec<String>,
    placed: bool,
    file: Option<(PathBuf, File)>,
    /// How much of the file is whole lines.
    written: u64,
    /// Why the file could not be written, once it could not: no object is
    /// made from then on.
    pub failure: Option<String>,
}

impl Ledger {
    /// A ledger for `run` against `server` ([`server_text`]), also written
    /// to `file` if given: a new one, since an old one may list objects that
    /// are still there.
    pub fn new(run: &str, server: &str, file: Option<PathBuf>) -> Result<Ledger, String> {
        let mut ledger = Ledger {
            run: run.to_string(),
            next: 0,
            objects: Vec::new(),
            given: Vec::new(),
            foreign: Vec::new(),
            names: Vec::new(),
            placed: false,
            file: None,
            written: 0,
            failure: None,
        };
        let Some(path) = file else {
            return Ok(ledger);
        };
        let header = format!("{LEDGER_HEADER}\nrun {run}\nserver {server}\n");
        let created = files::create_private(&path).and_then(|mut file| {
            file.write_all(header.as_bytes())?;
            file.sync_all()?;
            files::sync_directory(&path)?;
            // Where permissions are not kept (some mounted file systems),
            // `--cleanup` would not read it: better no object than one that
            // only a person can destroy.
            if let Some(why) = files::not_private(&file.metadata()?) {
                let what = format!("{why}; use a directory that keeps permissions");
                return Err(io::Error::other(what));
            }
            Ok(file)
        });
        match created {
            Ok(file) => {
                ledger.written = header.len() as u64;
                ledger.file = Some((path, file));
                Ok(ledger)
            }
            Err(error) => {
                let why = if error.kind() == io::ErrorKind::AlreadyExists {
                    "it is there already: finish that run with --cleanup, or give this one another \
                     --run"
                        .to_string()
                } else {
                    error.to_string()
                };
                Err(format!("{}: {why}", path.display()))
            }
        }
    }

    /// Writes `line` and syncs it. The file must still be at its path: from
    /// nowhere else would `--cleanup` read it.
    fn write(&mut self, line: &str) -> Result<(), String> {
        let written = self.written;
        let Some((path, file)) = &mut self.file else {
            return Ok(());
        };
        let line = format!("{line}\n");
        let mut add = || {
            if !files::is_at(file, path)? {
                return Err(io::Error::other("it is not there any more"));
            }
            if file.metadata()?.len() < written {
                return Err(io::Error::other("it is shorter than it was"));
            }
            // Without what a write that failed left half-done.
            file.set_len(written)?;
            file.seek(SeekFrom::End(0))?;
            file.write_all(line.as_bytes())?;
            file.sync_data()
        };
        match add() {
            Ok(()) => {
                self.written += line.len() as u64;
                Ok(())
            }
            Err(error) => {
                let why = format!("cannot write the ledger {}: {error}", path.display());
                self.failure = Some(why.clone());
                Err(why)
            }
        }
    }

    /// Where the objects are made, and so where a cleanup can reach them:
    /// written before the first.
    pub fn place(&mut self, place: Place) -> Result<(), String> {
        if self.placed {
            return Ok(());
        }
        self.write(&format!("place {}", place_text(place)))?;
        self.placed = true;
        Ok(())
    }

    /// The name of the next object, written down before it is asked for. If
    /// it cannot be written, the object must not be asked for: after a kill
    /// nobody would know of it.
    pub fn reserve(&mut self) -> Result<String, String> {
        if let Some(why) = &self.failure {
            return Err(why.clone());
        }
        if self.next == MAX_OBJECTS {
            return Err(format!("a run makes at most {MAX_OBJECTS} objects"));
        }
        let name = format!("kmipkit-probe-{}-{}", self.run, self.next + 1);
        self.write(&format!("name {name}"))?;
        self.next += 1;
        self.names.push(name.clone());
        Ok(name)
    }

    /// The object with the name `name` was never asked for, or the server
    /// refused to make it: none has it.
    pub fn unused(&mut self, name: &str) {
        self.names.retain(|known| known != name);
        // If it cannot be written, a cleanup looks for a name nothing has.
        let _ = self.write(&format!("unused {name}"));
    }

    /// The request that was to make the object `name` failed with `error`.
    /// If the server refused it, or it was never sent, there is no object;
    /// otherwise the answer was lost, the object may be there, and its name
    /// stays for the cleanup to look for.
    pub fn not_made(&mut self, error: &kmipkit::Error, name: &str) {
        if matches!(error, kmipkit::Error::Server { .. }) || error.nothing_was_sent() {
            self.unused(name);
        }
    }

    /// The server made an object with the name of `made` and answered with
    /// its identifier. Whether it was given before, for another object.
    pub fn given_before(&mut self, made: &Made) -> bool {
        let before = self.given.contains(&made.id);
        self.given.push(made.id.clone());
        before
    }

    /// `made` is an object of the probe, unless the server says otherwise
    /// ([`foreign`](Ledger::foreign)).
    pub fn record(&mut self, made: Made) -> Result<(), String> {
        // The identifier is the server's text: any characters.
        let line = format!(
            "object {} {} {}",
            made.name,
            made.kind_name(),
            json!(made.id)
        );
        self.objects.push(made);
        self.write(&line)
    }

    /// The identifier the server answered with for `name` is of an object
    /// that is not of the probe, as `why` says: it is not touched, and the
    /// object with that name is looked for.
    pub fn foreign(&mut self, name: &str, why: String) {
        self.objects.retain(|made| made.name != name);
        self.foreign.push((name.to_string(), why));
        // If it cannot be written, a cleanup asks for its name again.
        let _ = self.write(&format!("foreign {name}"));
    }

    /// The names asked for whose object is not known.
    pub fn unanswered(&self) -> Vec<String> {
        let known = |name: &String| self.objects.iter().any(|made| made.name == *name);
        self.names
            .iter()
            .filter(|name| !known(name))
            .cloned()
            .collect()
    }

    /// The cleanup found nothing left that can be used.
    pub fn finished(&mut self) {
        // If it cannot be written, `--cleanup` looks again and finds the
        // same.
        let _ = self.write("clean");
    }
}

/// The server of a run, as its ledger names it: the host, the ports, the
/// path, and the name its certificate is checked against if it was given.
/// The same server gives the same text.
pub(crate) fn server_text(address: &Address) -> String {
    json!({
        "host": address.host.to_ascii_lowercase(),
        "tls_port": address.tls_port,
        "https_port": address.https_port,
        "https_path": address.https_path,
        "server_name": address.tls.expected_server_name(),
    })
    .to_string()
}

/// A place as a ledger writes it.
fn place_text(place: Place) -> String {
    let settings: BTreeMap<&str, &str> = Knob::ALL
        .into_iter()
        .filter(|knob| place.choice.get(*knob) != knob.standard())
        .map(|knob| (knob.name(), place.choice.get(knob).value()))
        .collect();
    json!({
        "channel": place.channel.key(),
        "version": place.version.to_string(),
        "settings": settings,
    })
    .to_string()
}

fn read_place(text: &str) -> Option<Place> {
    let place: Json = serde_json::from_str(text).ok()?;
    let channel = Channel::from_key(place.get("channel")?.as_str()?)?;
    let version = place.get("version")?.as_str()?;
    let version = Version::ALL
        .into_iter()
        .find(|known| known.to_string() == version)?;
    let mut choice = Choice::standard();
    for (name, value) in place.get("settings")?.as_object()? {
        let knob = Knob::ALL.into_iter().find(|knob| knob.name() == name)?;
        let value = value.as_str()?;
        let value = knob.values().into_iter().find(|v| v.value() == value)?;
        choice = choice.with(knob, value);
    }
    Some(Place {
        channel,
        version,
        choice,
    })
}

/// What a ledger file lists.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct LedgerFile {
    /// The run.
    pub run: String,
    /// The server of the run: how it was reached, as text two of which can
    /// be compared. Empty only where there was no ledger
    /// ([`of_run`](LedgerFile::of_run)): then no identifier is known either.
    pub server: String,
    /// Every name the run asked an object for, but those the server
    /// refused.
    pub names: Vec<String>,
    /// Every object the server made, as it answered: to be proved, before
    /// anything is done to it.
    pub objects: Vec<Made>,
    /// The names the run may have asked for, when there is no ledger.
    pub possible: Vec<String>,
    /// Whether the run's cleanup ended with nothing left.
    pub clean: bool,
    /// Where the run made its objects.
    pub(crate) place: Option<Place>,
}

impl LedgerFile {
    /// Reads the ledger at `path`. Not one that somebody else may have
    /// written: a link, or, on Unix, a file of another user or that others
    /// can write.
    pub fn read(path: &Path) -> Result<LedgerFile, String> {
        let mut text = String::new();
        files::open_private(path)?
            .read_to_string(&mut text)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        LedgerFile::parse(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Reads a ledger from its text. A last line without its end was being
    /// written when the process ended, and is not read: what it announced
    /// had not been asked for, or is looked for by its name. Any other line
    /// that is not as a run writes it makes the whole not a ledger.
    pub fn parse(text: &str) -> Result<LedgerFile, String> {
        let mut lines = whole_lines(text).lines();
        match lines.next() {
            Some(LEDGER_HEADER) => {}
            Some("kmipkit-probe ledger 1") => {
                return Err(
                    "a ledger of an earlier kmipkit-probe, which this one does not \
                            read: `--run ID` looks for the objects of the run by their names"
                        .into(),
                );
            }
            _ => {
                return Err(format!(
                    "not a ledger: the first line is not `{LEDGER_HEADER}`"
                ));
            }
        }
        let mut file = LedgerFile::default();
        for line in lines {
            file.read_line(line)
                .map_err(|why| format!("a line it cannot read ({why}): {line:?}"))?;
        }
        if file.run.is_empty() || file.server.is_empty() {
            return Err("it does not say its run and its server".into());
        }
        Ok(file)
    }

    fn read_line(&mut self, line: &str) -> Result<(), &'static str> {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        if !matches!(word, "run" | "clean") && self.run.is_empty() {
            return Err("before the run");
        }
        // Something was written after it: there is something to see to.
        self.clean = word == "clean";
        let of_the_run = |name: &str| -> Result<String, &'static str> {
            match probe_name(name) {
                Some((run, number)) if run == self.run && (1..=MAX_OBJECTS).contains(&number) => {
                    Ok(name.to_string())
                }
                _ => Err("not a name of the run"),
            }
        };
        match word {
            "run" if self.run.is_empty() && is_run_id(rest) => self.run = rest.to_string(),
            "run" => return Err("a second run, or not the identifier of one"),
            "server" if self.server.is_empty() && !rest.is_empty() => {
                self.server = rest.to_string();
            }
            "server" => return Err("a second server, or none"),
            "place" if self.place.is_none() => {
                self.place = Some(read_place(rest).ok_or("not a place")?);
            }
            "name" => {
                let name = of_the_run(rest)?;
                if self.names.contains(&name) {
                    return Err("a second time");
                }
                self.names.push(name);
            }
            "unused" | "foreign" => {
                let name = of_the_run(rest)?;
                self.objects.retain(|made| made.name != name);
                if word == "unused" {
                    self.names.retain(|known| *known != name);
                }
            }
            "object" => {
                let mut words = rest.splitn(3, ' ');
                let (Some(name), Some(kind), Some(id)) = (words.next(), words.next(), words.next())
                else {
                    return Err("an object has a name, a type and an identifier");
                };
                let name = of_the_run(name)?;
                let kind = ObjectType::from_wire_name(kind).ok_or("not a type of object")?;
                let id: String = serde_json::from_str(id).map_err(|_| "not an identifier")?;
                if id.is_empty() {
                    return Err("an empty identifier");
                }
                if !self.names.contains(&name) {
                    return Err("its name was not asked for");
                }
                if self.objects.iter().any(|m| m.name == name || m.id == id) {
                    return Err("a second object with its name or its identifier");
                }
                self.objects.push(Made {
                    id,
                    name,
                    what: "listed in the ledger".into(),
                    kind: Some(kind),
                });
            }
            "clean" if rest.is_empty() => {}
            _ => return Err("not one a run writes"),
        }
        Ok(())
    }

    /// A run of which only the identifier is known, not the ledger: the
    /// names it may have asked for.
    pub fn of_run(run: &str) -> LedgerFile {
        LedgerFile {
            run: run.to_string(),
            possible: (1..=MAX_OBJECTS)
                .map(|n| format!("kmipkit-probe-{run}-{n}"))
                .collect(),
            ..LedgerFile::default()
        }
    }

    /// What to clean up of a run: what its ledger at `path` says, and, when
    /// its identifier `run` is given too, the names it may have asked for
    /// without the ledger saying so. One of the two is enough; if both are
    /// given, the ledger is of that run.
    pub fn to_clean(path: Option<&Path>, run: Option<&str>) -> Result<LedgerFile, String> {
        let Some(path) = path else {
            let run = run.ok_or("neither a ledger nor the identifier of a run")?;
            if !is_run_id(run) {
                return Err(format!("{run}: {RUN_ID_RULE}"));
            }
            return Ok(LedgerFile::of_run(run));
        };
        let file = LedgerFile::read(path)?;
        let Some(run) = run else {
            return Ok(file);
        };
        if file.run != run {
            return Err(format!(
                "{}: the ledger of the run {}, not of {run}",
                path.display(),
                file.run
            ));
        }
        let mut ledger = LedgerFile::of_run(run);
        // The names the ledger has were asked for; the others may have
        // been.
        ledger.possible.retain(|name| !file.names.contains(name));
        Ok(LedgerFile {
            possible: ledger.possible,
            ..file
        })
    }

    /// Writes at the end of the ledger at `path` that nothing of its run is
    /// left.
    pub fn mark_clean(path: &Path) -> Result<(), String> {
        let mut file = files::open_private(path)?;
        let mut mark = || {
            let mut text = String::new();
            file.read_to_string(&mut text)?;
            // Over a last line that was cut.
            file.set_len(whole_lines(&text).len() as u64)?;
            file.seek(SeekFrom::End(0))?;
            file.write_all(b"clean\n")?;
            file.sync_data()
        };
        mark().map_err(|error: io::Error| format!("{}: {error}", path.display()))
    }
}

/// `text` up to the end of its last whole line.
fn whole_lines(text: &str) -> &str {
    &text[..text.rfind('\n').map_or(0, |end| end + 1)]
}

/// What the identifier of a run is, as a refusal says it.
pub(crate) const RUN_ID_RULE: &str = "letters and digits, at most 32";

/// Whether `run` can be the identifier of a run: it is in the names of its
/// objects and of its files.
pub(crate) fn is_run_id(run: &str) -> bool {
    (1..=32).contains(&run.len()) && run.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Whether `name` is one the probe gives: `kmipkit-probe-<run>-<n>`.
pub fn is_probe_name(name: &str) -> bool {
    probe_name(name).is_some()
}

/// The run and the number of a name the probe gives.
fn probe_name(name: &str) -> Option<(&str, usize)> {
    let rest = name.strip_prefix("kmipkit-probe-")?;
    let (run, number) = rest.rsplit_once('-')?;
    let written = !number.starts_with('0') && number.chars().all(|c| c.is_ascii_digit());
    let number = number.parse().ok().filter(|_| written)?;
    is_run_id(run).then_some((run, number))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    const SERVER: &str = r#"{"host":"kms.example.com"}"#;

    fn ledger(lines: &str) -> Result<LedgerFile, String> {
        LedgerFile::parse(&format!(
            "{LEDGER_HEADER}\nrun ab12\nserver {SERVER}\n{lines}"
        ))
    }

    /// A path of the test's own, where nothing is.
    fn path(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("kmipkit-{name}-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        path
    }

    fn private(path: &Path, text: &str) {
        let _ = fs::remove_file(path);
        let mut file = files::create_private(path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    fn a_key(id: &str, name: &str) -> Made {
        Made {
            id: id.into(),
            name: name.into(),
            what: "a key".into(),
            kind: Some(ObjectType::SymmetricKey),
        }
    }

    #[test]
    fn what_to_clean_up() {
        let path = path("to-clean");
        private(
            &path,
            &format!(
                "{LEDGER_HEADER}\nrun ab12\nserver {SERVER}\nname kmipkit-probe-ab12-1\n\
                 object kmipkit-probe-ab12-1 SymmetricKey \"7\"\n"
            ),
        );
        // The ledger alone: what it says and nothing else.
        let of_file = LedgerFile::to_clean(Some(&path), None).unwrap();
        assert_eq!(of_file.objects.len(), 1);
        assert!(of_file.possible.is_empty());
        // The identifier too: the names the ledger does not have.
        let both = LedgerFile::to_clean(Some(&path), Some("ab12")).unwrap();
        assert_eq!(both.objects, of_file.objects);
        assert_eq!(both.server, SERVER);
        assert_eq!(both.possible.len(), MAX_OBJECTS - 1);
        assert!(!both.possible.contains(&"kmipkit-probe-ab12-1".to_string()));
        // The identifier alone.
        let of_run = LedgerFile::to_clean(None, Some("ab12")).unwrap();
        assert_eq!(of_run.possible.len(), MAX_OBJECTS);
        let wrong = |path: Option<&Path>, run| LedgerFile::to_clean(path, run).unwrap_err();
        assert!(wrong(Some(&path), Some("cd34")).contains("of the run ab12, not of cd34"));
        assert!(wrong(None, None).contains("neither"));
        assert!(wrong(None, Some("a-b")).contains("letters and digits"));
        fs::remove_file(&path).unwrap();
        assert!(LedgerFile::to_clean(Some(&path), None).is_err());
    }

    #[test]
    fn a_ledger_is_read_back() {
        let file = ledger(
            "place {\"channel\":\"json-https\",\"version\":\"2.1\",\"settings\":{\"tag_names\":\"hexadecimal\"}}\n\
             name kmipkit-probe-ab12-1\n\
             object kmipkit-probe-ab12-1 PrivateKey \"an id with \\\"spaces\\\"\"\n\
             name kmipkit-probe-ab12-2\nunused kmipkit-probe-ab12-2\n\
             name kmipkit-probe-ab12-4\nobject kmipkit-probe-ab12-4 Certificate \"of another\"\n\
             foreign kmipkit-probe-ab12-4\nname kmipkit-probe-ab12-3",
        )
        .unwrap();
        assert_eq!(file.run, "ab12");
        assert_eq!(file.server, SERVER);
        // The last line was not finished: not `-3`, which may be `-31`.
        assert_eq!(file.names, ["kmipkit-probe-ab12-1", "kmipkit-probe-ab12-4"]);
        let [made] = &file.objects[..] else {
            panic!("{:?}", file.objects);
        };
        assert_eq!(made.id, "an id with \"spaces\"");
        assert_eq!(made.kind, Some(ObjectType::PrivateKey));
        let place = file.place.unwrap();
        assert_eq!(place.channel, Channel::JsonHttps);
        assert_eq!(place.choice.get(Knob::TagNames), Knob::TagNames.values()[1]);
        assert_eq!(read_place(&place_text(place)).unwrap().choice, place.choice);
        assert!(!file.clean);
        assert!(ledger("clean\n").unwrap().clean);
        assert!(!ledger("clean\nname kmipkit-probe-ab12-1\n").unwrap().clean);
    }

    /// A ledger says which objects to destroy, and its run names files: one
    /// with anything a run does not write is not read at all.
    #[test]
    fn only_what_a_run_writes_is_read() {
        let one = "name kmipkit-probe-ab12-1\nobject kmipkit-probe-ab12-1 SymmetricKey \"1\"\n";
        assert!(ledger(one).is_ok());
        for lines in [
            "name backups",
            "name kmipkit-probe-cd34-1",
            "name kmipkit-probe-ab12-33",
            "name kmipkit-probe-ab12-01",
            "name kmipkit-probe-ab12-1\nname kmipkit-probe-ab12-1",
            "name kmipkit-probe-ab12-1\nobject kmipkit-probe-ab12-1 SymmetricKey unquoted",
            "name kmipkit-probe-ab12-1\nobject kmipkit-probe-ab12-1 SymmetricKey \"\"",
            "name kmipkit-probe-ab12-1\nobject kmipkit-probe-ab12-1 \"1\"",
            "object kmipkit-probe-ab12-1 SymmetricKey \"1\"",
            &format!("{one}object kmipkit-probe-ab12-1 SymmetricKey \"2\""),
            &format!("{one}name kmipkit-probe-ab12-2\nobject kmipkit-probe-ab12-2 PublicKey \"1\""),
            "run cd34",
            "server {\"host\":\"another\"}",
            "place {\"channel\":\"smoke\",\"version\":\"2.1\",\"settings\":{}}",
            "clean now",
            "",
        ] {
            assert!(ledger(&format!("{lines}\n")).is_err(), "{lines}");
        }
        for text in [
            "something else\n".to_string(),
            format!("{LEDGER_HEADER}\nrun ../../x\nserver {SERVER}\n"),
            format!("{LEDGER_HEADER}\nserver {SERVER}\nrun ab12\n"),
            format!("{LEDGER_HEADER}\nrun ab12\n"),
            format!("kmipkit-probe ledger 1\nrun ab12\nserver {SERVER}\n"),
        ] {
            assert!(LedgerFile::parse(&text).is_err(), "{text}");
        }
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

    /// What is asked for is in the file first; what a failed write leaves
    /// half-done does not reach the next line; and one that cannot be
    /// written ends the making of objects.
    #[test]
    fn a_name_is_written_before_it_is_given() {
        let path = path("ledger");
        let mut ledger = Ledger::new("ab12", SERVER, Some(path.clone())).unwrap();
        let read = || fs::read_to_string(&path).unwrap();
        let name = ledger.reserve().unwrap();
        assert!(read().ends_with(&format!("name {name}\n")));
        assert!(Ledger::new("ab12", SERVER, Some(path.clone())).is_err());

        fs::write(&path, format!("{}obj", read())).unwrap();
        ledger.record(a_key("7", &name)).unwrap();
        let ends = format!("name {name}\nobject {name} SymmetricKey \"7\"\n");
        assert!(read().ends_with(&ends));
        assert_eq!(LedgerFile::read(&path).unwrap().objects[0].id, "7");
        LedgerFile::mark_clean(&path).unwrap();
        assert!(LedgerFile::read(&path).unwrap().clean);

        fs::write(&path, "").unwrap();
        assert!(ledger.reserve().is_err());
        assert_eq!(ledger.names, [name]);
        fs::remove_file(&path).unwrap();
        assert!(ledger.reserve().is_err());
    }

    /// A ledger is its owner's alone; one that is a link, or that others can
    /// write, is not read; and another file put in its place is not written.
    #[cfg(unix)]
    #[test]
    fn a_ledger_others_may_have_written() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
        let path = path("private");
        let mut ledger = Ledger::new("ab12", SERVER, Some(path.clone())).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(LedgerFile::read(&path).is_ok());

        let link = path.with_extension("link");
        let _ = fs::remove_file(&link);
        symlink(&path, &link).unwrap();
        for error in [
            LedgerFile::read(&link).unwrap_err(),
            LedgerFile::mark_clean(&link).unwrap_err(),
        ] {
            assert!(error.contains("link"), "{error}");
        }
        for mode in [0o620, 0o602] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let error = LedgerFile::read(&path).unwrap_err();
            assert!(error.contains("can write it"), "{error}");
        }

        let other = path.with_extension("other");
        fs::write(
            &other,
            "the file of somebody else, which is longer than a ledger",
        )
        .unwrap();
        let before = fs::read_to_string(&other).unwrap();
        fs::remove_file(&path).unwrap();
        symlink(&other, &path).unwrap();
        assert!(ledger.reserve().is_err());
        assert_eq!(fs::read_to_string(&other).unwrap(), before);
        for path in [&path, &link, &other] {
            fs::remove_file(path).unwrap();
        }
    }
}
