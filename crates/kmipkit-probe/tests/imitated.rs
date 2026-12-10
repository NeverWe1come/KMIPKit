//! The probe against a server that departs from KMIP as it is told
//! (`crates/kmipkit/tests/deviant/mod.rs`): that it finds each deviation
//! and no other, and that the server is afterwards as it was, however the
//! run ended.

#![allow(missing_docs, dead_code, unreachable_pub)]

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/deviant/mod.rs"]
mod deviant;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use certificates::Certificates;
use deviant::{Deviant, Deviation, Fault};
use kmipkit::spec::Operation;
use kmipkit::transport::tls::{TlsConfig, TlsTransport};
use kmipkit::{Client, Version};
use kmipkit_probe::{Exit, Options, Outcome, Probe, Progress, Remains};

/// Where the server listens. Not `localhost`: Windows tries `::1` first,
/// where nothing listens, and takes two seconds to say so at each of the
/// many connections of a run.
const HOST: &str = "127.0.0.1";

/// The TLS of a client of the server: its certificate is of `localhost`.
fn tls(certificates: &Certificates) -> TlsConfig {
    certificates.config().server_name("localhost")
}

/// The server, and the options that reach it.
fn started(deviations: &[Deviation]) -> (Deviant, Options, Certificates) {
    let certificates = Certificates::new();
    let server = Deviant::start(&certificates, deviations);
    server.state().identity("cosmian", "Cosmian KMS", "5.30.0");
    let mut options = Options::new(HOST);
    options.tls_port = server.tls_port;
    options.https_port = server.https_port;
    options.tls = tls(&certificates);
    options.run_id = Some("ab12cd34".into());
    options.date = Some("2026-12-10".into());
    (server, options, certificates)
}

/// Objects that are not the probe's: a key, and one with the name of
/// another run of the probe.
fn owned_by_others(server: &Deviant, config: TlsConfig) {
    let transport = TlsTransport::connect(HOST, server.tls_port, &config).unwrap();
    let mut client = Client::over(transport, Version::V2_1);
    for name in ["backups", "kmipkit-probe-ffffffff-1"] {
        client.create_aes_key(256).name(name).send().unwrap();
    }
}

/// What each setting needs, for those that need something.
fn needs(probe: &Probe) -> Vec<(&'static str, &'static str)> {
    probe
        .findings
        .iter()
        .filter_map(|finding| match finding.outcome {
            Outcome::Needs(value) => Some((finding.setting, value)),
            _ => None,
        })
        .collect()
}

fn outcome<'a>(probe: &'a Probe, setting: &str) -> &'a Outcome {
    let found = probe.findings.iter().find(|f| f.setting == setting);
    &found.expect("every setting has a finding").outcome
}

/// The operations that create or change nothing.
const READING: [Operation; 5] = [
    Operation::Query,
    Operation::DiscoverVersions,
    Operation::Locate,
    Operation::Get,
    Operation::GetAttributes,
];

/// The profile of Cosmian KMS comes out of a server that does what Cosmian
/// KMS does, but for `extension_names`, whose measure needs Cosmian's own
/// Certify (the transcript of the real one: replay.rs). The objects that
/// were there are as they were; what is left of the probe's is the record
/// this server keeps.
#[test]
fn the_profile_of_cosmian_kms() {
    let (server, options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, tls(&certificates));
    let before = server.state().live();

    let probe = kmipkit_probe::run(&options);

    let built_in = kmipkit::profiles::tables()
        .into_iter()
        .find(|table| table.product == "Cosmian KMS")
        .unwrap();
    let mut expected: Vec<(&str, &str)> = built_in
        .entries
        .iter()
        .map(|entry| (entry.setting.name(), entry.setting.value()))
        .filter(|(name, _)| *name != "extension_names")
        .collect();
    let mut found = needs(&probe);
    expected.sort_unstable();
    found.sort_unstable();
    assert_eq!(found, expected, "{}", probe.report);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    let profile = probe.profile.expect("a profile");
    kmipkit::profiles::validate(&profile).unwrap();

    assert_eq!(server.state().live(), before);
    assert_eq!(probe.objects.len(), 1);
    assert!(matches!(
        probe.objects[0].remains,
        Remains::DestroyedRecord(_)
    ));
    let records = server.state().records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert!(records[0].contains("kmipkit-probe-ab12cd34-1"));
}

/// A server that does what KMIP says needs nothing, and where it keeps no
/// records nothing at all is left.
#[test]
fn a_server_that_follows_the_standard() {
    let (server, options, certificates) = started(&[Deviation::ReadableAttributes]);
    owned_by_others(&server, tls(&certificates));
    let before = server.state().live();
    let probe = kmipkit_probe::run(&options);
    assert_eq!(needs(&probe), [], "{}", probe.report);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    for setting in [
        "tag_names",
        "enumeration_names",
        "mask_names",
        "json_numbers",
        "json_date_times",
        "structure_types",
        "xml_namespace",
    ] {
        assert_eq!(
            *outcome(&probe, setting),
            Outcome::StandardWorks,
            "{setting}"
        );
    }
    assert_eq!(*outcome(&probe, "text_reading"), Outcome::NotObserved);
    assert_eq!(probe.objects[0].remains, Remains::Nothing);
    assert_eq!(server.state().live(), before);
    assert_eq!(server.state().records(), [] as [String; 0]);
}

/// The settings a server needs, with their values.
type Needs = &'static [(&'static str, &'static str)];

/// Each deviation in how a request is written, alone and together: the
/// setting that answers it, and no other.
#[test]
fn each_deviation_has_its_setting() {
    let cases: [(&[Deviation], Needs); 8] = [
        (&[Deviation::MasksAsNumbers], &[("mask_names", "number")]),
        (
            &[Deviation::NoUnderscores],
            &[("enumeration_names", "hexadecimal")],
        ),
        (
            &[Deviation::TagsInHexadecimal],
            &[("tag_names", "hexadecimal")],
        ),
        (
            &[Deviation::NumbersInHexadecimal],
            &[("json_numbers", "hexadecimal")],
        ),
        (
            &[Deviation::DatesInHexadecimal],
            &[("json_date_times", "hexadecimal")],
        ),
        (
            &[Deviation::StructureTypes],
            &[("structure_types", "written")],
        ),
        (&[Deviation::Namespace], &[("xml_namespace", "written")]),
        // Two that hide each other: no request is read until both are
        // changed.
        (
            &[Deviation::TagsInHexadecimal, Deviation::StructureTypes],
            &[("tag_names", "hexadecimal"), ("structure_types", "written")],
        ),
    ];
    for (deviations, expected) in cases {
        let mut all = deviations.to_vec();
        all.push(Deviation::ReadableAttributes);
        let (server, options, _) = started(&all);
        let probe = kmipkit_probe::run(&options);
        assert_eq!(needs(&probe), expected, "{deviations:?}: {}", probe.report);
        assert_eq!(
            probe.exit,
            Exit::Done,
            "{deviations:?}: {:?}",
            probe.problems
        );
        assert_eq!(server.state().stored(), 0);
    }
}

/// A deviation no setting covers is for a person: exit code 2.
#[test]
fn no_value_works() {
    let (_server, options, _) = started(&[Deviation::NoMasks, Deviation::ReadableAttributes]);
    let probe = kmipkit_probe::run(&options);
    assert_eq!(*outcome(&probe, "mask_names"), Outcome::NoValueWorks);
    assert_eq!(probe.exit, Exit::NeedsPerson);
    let said = probe.problems.join("\n");
    assert!(said.contains("mask_names"), "{said}");
}

/// `--read-only`: no request that creates or changes anything, of any
/// kind, and the settings that need an object say why they have no answer.
#[test]
fn read_only_changes_nothing() {
    let (server, mut options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, tls(&certificates));
    let (before, asked) = (server.state().live(), server.operations().len());
    options.read_only = true;
    options.vendor = Some("cosmian".into());
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);
    let operations = server.operations();
    assert!(operations.len() > asked + 50, "it measured something");
    for operation in &operations[asked..] {
        assert!(READING.contains(operation), "{operation:?}");
    }
    assert_eq!(server.state().live(), before);
    assert_eq!(server.state().records(), [] as [String; 0]);
    assert_eq!(probe.objects, []);
    for setting in ["unreadable_attributes", "extension_names"] {
        let outcome = outcome(&probe, setting);
        assert!(matches!(outcome, Outcome::NotProbed(_)), "{setting}");
    }
    assert!(needs(&probe).contains(&("mask_names", "number")));
}

/// The answer to Create is lost: the object is there and the probe was
/// never told its identifier. It finds it by its name.
#[test]
fn an_object_whose_create_was_not_answered() {
    let (server, options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, tls(&certificates));
    let before = server.state().live();
    server.lose(Operation::Create, Fault::Drop);
    let probe = kmipkit_probe::run(&options);
    assert!(server.lost());
    assert_eq!(server.state().live(), before, "{}", probe.report);
    assert_eq!(server.state().records().len(), 1);
    assert_eq!(probe.objects.len(), 1, "{}", probe.report);
}

/// The server does not answer the check after Destroy: what is not known
/// to be gone is said to be left, and the run fails.
#[test]
fn an_object_that_cannot_be_checked() {
    let (server, mut options, _) = started(&[Deviation::ActiveKeys]);
    options.tls = options.tls.timeout(Some(Duration::from_secs(1)));
    // From the last request of the measuring on, the next answer to a Get
    // is the one of the check.
    options.progress = Some(Progress::new({
        let server = server.clone();
        move |_, what| {
            if what.starts_with("Get Attributes (") {
                server.lose(Operation::Get, Fault::Hold);
            }
        }
    }));
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Failed, "{}", probe.report);
    assert!(matches!(probe.objects[0].remains, Remains::Left(_)));
    let said = probe.problems.join("\n");
    assert!(said.contains("kmipkit-probe-ab12cd34-1"), "{said}");
    assert!(said.contains("--cleanup"), "{said}");
}

/// What the run is doing when it ends early.
fn ends_early(end: impl Fn() + Send + Sync + 'static, options: &mut Options) {
    options.progress = Some(Progress::new(move |_, what| {
        // The first request after the key is made.
        if what.starts_with("Locate (a Name no object has)") {
            end();
        }
    }));
}

/// Told to stop (what Ctrl-C and SIGTERM do): the cleanup runs, and no
/// profile is written of half a measure.
#[test]
fn a_run_that_is_stopped() {
    let (server, mut options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, tls(&certificates));
    let before = server.state().live();
    let stop = Arc::new(AtomicBool::new(false));
    options.stop = Some(Arc::clone(&stop));
    ends_early(move || stop.store(true, Ordering::SeqCst), &mut options);
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Failed);
    assert!(probe.problems.join("\n").contains("interrupted"));
    assert_eq!(probe.profile, None);
    assert_eq!(probe.objects.len(), 1);
    assert_eq!(server.state().live(), before);
    assert_eq!(server.state().records().len(), 1);
}

/// A panic while measuring: the same.
#[test]
fn a_run_that_panics() {
    let (server, mut options, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, tls(&certificates));
    let before = server.state().live();
    ends_early(|| panic!("on purpose"), &mut options);
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.exit, Exit::Failed);
    assert!(probe.problems.join("\n").contains("on purpose"));
    assert_eq!(probe.profile, None);
    assert_eq!(probe.objects.len(), 1);
    assert_eq!(server.state().live(), before);
}

/// A directory of the test's own, removed at the end.
struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Directory {
        let path = env::temp_dir().join(format!("kmipkit-probe-{name}-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Directory(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The command against `server`, its files in `directory`.
fn command(server: &Deviant, certificates: &Certificates, directory: &Path) -> Command {
    let file = |name: &str, contents: Vec<u8>| {
        let path = directory.join(name);
        fs::write(&path, contents).unwrap();
        path
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_kmipkit-probe"));
    command
        .args(["--host", HOST, "--server-name", "localhost"])
        .args(["--tls-port", &server.tls_port.to_string()])
        .args(["--https-port", &server.https_port.to_string()])
        .arg("--ca")
        .arg(file("ca.pem", certificates.authority.certificate_pem()))
        .arg("--cert")
        .arg(file("client.pem", certificates.client.certificate_pem()))
        .arg("--key")
        .arg(file("client.key", certificates.client.key_pem()))
        .arg("--out")
        .arg(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Waits until the server has lost the answer it was told to.
fn until_lost(server: &Deviant, child: &mut Child) {
    let start = Instant::now();
    while !server.lost() {
        assert!(start.elapsed() < Duration::from_secs(60), "never asked");
        assert!(child.try_wait().unwrap().is_none(), "it ended before");
        thread::sleep(Duration::from_millis(10));
    }
}

/// The command is killed half-way, twice: once before it knows the
/// identifier of the key the server has just made, and once after. Then
/// `--cleanup` finishes, and the server is as it was. Run again, it has
/// nothing to do.
#[test]
fn a_run_that_is_killed_and_cleaned_up() {
    for waits_for in [Operation::Create, Operation::Get] {
        let (server, _, certificates) = started(Deviation::COSMIAN);
        owned_by_others(&server, tls(&certificates));
        let before = server.state().live();
        let directory = Directory::new(&format!("killed-{waits_for:?}"));
        server.lose(waits_for, Fault::Hold);
        let mut child = command(&server, &certificates, &directory.0)
            .spawn()
            .unwrap();
        until_lost(&server, &mut child);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(server.state().live().len(), before.len() + 1);

        let cleanup = || {
            let output = command(&server, &certificates, &directory.0)
                .arg("--cleanup")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            assert_eq!(output.status.code(), Some(0), "{text}");
            text
        };
        assert!(cleanup().contains("destroyed"));
        assert_eq!(server.state().live(), before);
        assert_eq!(server.state().records().len(), 1);
        assert!(cleanup().contains("left nothing"));
    }
}

/// SIGTERM: the command cleans up and ends with 1.
#[cfg(unix)]
#[test]
fn a_run_that_is_told_to_end() {
    let (server, _, certificates) = started(Deviation::COSMIAN);
    owned_by_others(&server, tls(&certificates));
    let before = server.state().live();
    let directory = Directory::new("terminated");
    // It waits for an answer that does not come, at most a second.
    server.lose(Operation::Get, Fault::Hold);
    let mut child = command(&server, &certificates, &directory.0)
        .args(["--timeout", "1"])
        .spawn()
        .unwrap();
    until_lost(&server, &mut child);
    let told = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(told.success());
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("interrupted"), "{text}");
    assert_eq!(server.state().live(), before);
    assert_eq!(server.state().records().len(), 1);
}
