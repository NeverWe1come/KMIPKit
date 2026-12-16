//! The probe against the transcript of its run against the real Cosmian KMS
//! 5.30.0 (2026-12-11): every answer is the one that server gave, so what
//! the probe makes of them is checked without it, `extension_names`
//! included. The run was:
//!
//! ```text
//! kmipkit-probe --host localhost --vendor cosmian --run interop5300 \
//!     --date 2026-12-11 --transcript cosmian-kms-5.30.0.jsonl
//! ```
//!
//! A change of what the probe sends makes the transcript differ, and the
//! test says where: record it again with that command, against a Cosmian
//! KMS of that version. A transcript has no credential and no key material.
//!
//! Since 2026-12-16 the probe asks *Get Attributes* of the identifier no
//! object has before anything else is asked of it, and not after: that
//! exchange (one request that changes nothing, in KMIP 2.1 over HTTPS) was
//! moved up in the transcript, as that server answered it. Nothing else of it
//! was changed.

#![allow(missing_docs)]

use kmipkit_probe::{Exit, Options, Outcome, Remains, Transcript};

const COSMIAN: &str = include_str!("transcripts/cosmian-kms-5.30.0.jsonl");

#[test]
fn the_real_cosmian_kms() {
    let mut options = Options::new("localhost");
    options.vendor = Some("cosmian".into());
    options.run_id = Some("interop5300".into());
    options.date = Some("2026-12-11".into());
    options.replay = Some(Transcript::parse(COSMIAN).unwrap());
    let probe = kmipkit_probe::run(&options);
    assert_eq!(probe.replay_mismatch, None);
    assert_eq!(probe.exit, Exit::Done, "{:?}", probe.problems);

    // The same settings as the library's own profile, with extension_names.
    let built_in = kmipkit::profiles::tables()
        .into_iter()
        .find(|table| table.product == "Cosmian KMS")
        .unwrap();
    let mut expected: Vec<(&str, &str)> = built_in
        .entries
        .iter()
        .map(|entry| (entry.setting.name(), entry.setting.value()))
        .collect();
    let mut found: Vec<(&str, &str)> = probe
        .findings
        .iter()
        .filter_map(|finding| match finding.outcome {
            Outcome::Needs(value) => Some((finding.setting, value)),
            _ => None,
        })
        .collect();
    expected.sort_unstable();
    found.sort_unstable();
    assert_eq!(found, expected);

    // Every object made was destroyed, and that server keeps a record.
    assert_eq!(probe.objects.len(), 6);
    for checked in &probe.objects {
        assert!(
            matches!(checked.remains, Remains::DestroyedRecord(_)),
            "{checked:?}"
        );
    }
    kmipkit::profiles::validate(&probe.profile.unwrap()).unwrap();
}

/// A transcript with something the run does not ask: the run failed, and
/// there is no profile to take from it.
#[test]
fn a_run_that_differs_has_no_profile() {
    let mut options = Options::new("localhost");
    options.vendor = Some("cosmian".into());
    options.run_id = Some("interop5300".into());
    let more = format!("{COSMIAN}{{\"open\":\"ttlv-tls\"}}\n");
    options.replay = Some(Transcript::parse(&more).unwrap());
    let probe = kmipkit_probe::run(&options);
    assert!(probe.replay_mismatch.is_some());
    assert_eq!(probe.exit, Exit::Failed);
    assert_eq!(probe.profile, None);
}

/// What a transcript must not have is not in this one.
#[test]
fn the_transcript_has_no_key_material() {
    let key_material = "420043";
    let mut seen = 0;
    for line in COSMIAN.lines().skip(1) {
        let line: serde_json::Value = serde_json::from_str(line).unwrap();
        for side in ["request", "ttlv"] {
            let hex = line[side].as_str().unwrap_or_default();
            for (at, _) in hex.match_indices(key_material) {
                // The tag, then its type and length: a Byte String.
                let Some(length) = hex.get(at + 8..at + 16) else {
                    continue;
                };
                let length = usize::from_str_radix(length, 16).unwrap() * 2;
                let Some(value) = hex.get(at + 16..at + 16 + length) else {
                    continue;
                };
                assert!(value.chars().all(|c| c == '0'), "key material");
                seen += 1;
            }
            assert!(!hex.contains("42000c01"), "an Authentication structure");
        }
    }
    // None was asked for: the only Get that is answered is a certificate's.
    assert_eq!(seen, 0);
}
