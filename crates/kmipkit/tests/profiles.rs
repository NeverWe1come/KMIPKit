//! Server profiles and the settings of a connection and of a call: what
//! reaches the wire for each setting, in both of its forms, and which level
//! decides (a call, then the connection, then the profile, then the
//! standard). The server of these tests answers every request with the
//! document it received (`servers::serve_echo`), so the error of each call
//! carries what the client wrote.

mod certificates;
mod fake;
mod servers;

use certificates::Certificates;
use kmipkit::client::{
    CallOptions, ClientBuilder, EnumerationNames, ExtensionNames, JsonDateTimes, JsonNumbers,
    MaskNames, Negotiation, Settings, StructureTypes, TagNames, TextReading, UnreadableAttributes,
    XmlNamespace,
};
use kmipkit::profiles::{self, Setting};
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::transport::Encoding;
use kmipkit::vendors::{ProductVersion, cosmian};
use kmipkit::{Client, Error, Version};

/// 2001-01-01T00:00:00Z.
const DATE: i64 = 978_307_200;

fn builder(certificates: &Certificates, port: u16, encoding: Encoding) -> ClientBuilder {
    Client::builder("localhost")
        .port(port)
        .tls(certificates.config())
        .encoding(encoding)
        // The echo server answers Discover Versions with a failure too.
        .version(Version::V2_1)
}

/// The document the server received: the message of the error the echo
/// server answers with.
fn echoed(result: Result<impl std::fmt::Debug, Error>) -> String {
    match result {
        Err(Error::Server {
            message: Some(message),
            ..
        }) => message,
        other => panic!("not an echo: {other:?}"),
    }
}

/// What a Create with a mask, an enumeration, a number and a date looks
/// like on the wire on `client`, with the settings of the call.
fn create(client: &mut Client, settings: Settings) -> String {
    echoed(
        client
            .create_aes_key(256)
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
            .attribute(Attribute::ActivationDate(DATE))
            .settings(settings)
            .send(),
    )
}

/// Each setting, the text its other form writes in JSON and in XML, and
/// the text of the standard form.
struct Case {
    settings: Settings,
    json: (&'static str, &'static str),
    xml: (&'static str, &'static str),
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            settings: Settings::new().mask_names(MaskNames::Number),
            json: (
                r#""tag":"CryptographicUsageMask","type":"Integer","value":12}"#,
                r#""tag":"CryptographicUsageMask","type":"Integer","value":"Encrypt|Decrypt"}"#,
            ),
            xml: (
                r#"<CryptographicUsageMask type="Integer" value="12"/>"#,
                r#"<CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>"#,
            ),
        },
        Case {
            settings: Settings::new().enumeration_names(EnumerationNames::Hexadecimal),
            json: (
                r#""tag":"ObjectType","type":"Enumeration","value":"0x00000002"}"#,
                r#""tag":"ObjectType","type":"Enumeration","value":"SymmetricKey"}"#,
            ),
            xml: (
                r#"<ObjectType type="Enumeration" value="0x00000002"/>"#,
                r#"<ObjectType type="Enumeration" value="SymmetricKey"/>"#,
            ),
        },
        Case {
            settings: Settings::new().tag_names(TagNames::Hexadecimal),
            json: (r#"{"tag":"0x420078","#, r#"{"tag":"RequestMessage","#),
            xml: (r#"<TTLV tag="0x420078">"#, "<RequestMessage>"),
        },
        Case {
            settings: Settings::new().json_numbers(JsonNumbers::Hexadecimal),
            json: (
                r#""tag":"ProtocolVersionMajor","type":"Integer","value":"0x00000002"}"#,
                r#""tag":"ProtocolVersionMajor","type":"Integer","value":2}"#,
            ),
            // XML has one form.
            xml: (
                r#"<ProtocolVersionMajor type="Integer" value="2"/>"#,
                r#"<ProtocolVersionMajor type="Integer" value="2"/>"#,
            ),
        },
        Case {
            settings: Settings::new().json_date_times(JsonDateTimes::Hexadecimal),
            json: (
                r#""tag":"ActivationDate","type":"DateTime","value":"0x000000003A4FC880"}"#,
                r#""tag":"ActivationDate","type":"DateTime","value":"2001-01-01T00:00:00+00:00"}"#,
            ),
            xml: (
                r#"<ActivationDate type="DateTime" value="2001-01-01T00:00:00+00:00"/>"#,
                r#"<ActivationDate type="DateTime" value="2001-01-01T00:00:00+00:00"/>"#,
            ),
        },
        Case {
            settings: Settings::new().structure_types(StructureTypes::Written),
            json: (
                r#"{"tag":"RequestMessage","type":"Structure","value":["#,
                r#"{"tag":"RequestMessage","value":["#,
            ),
            xml: (r#"<RequestMessage type="Structure">"#, "<RequestMessage>"),
        },
        Case {
            settings: Settings::new().xml_namespace(XmlNamespace::Written),
            // JSON has no namespace.
            json: (r#"{"tag":"RequestMessage","#, r#"{"tag":"RequestMessage","#),
            xml: (
                r#"<RequestMessage xmlns="urn:oasis:tc:kmip:xmlns">"#,
                "<RequestMessage>",
            ),
        },
    ]
}

#[test]
fn every_form_reaches_the_wire_for_the_connection_and_for_a_call() {
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    for encoding in [Encoding::Json, Encoding::Xml] {
        let mut standard = builder(&certificates, port, encoding).connect().unwrap();
        for case in cases() {
            let (other, default) = match encoding {
                Encoding::Xml => case.xml,
                _ => case.json,
            };
            // The standard, unless told.
            let sent = create(&mut standard, Settings::new());
            assert!(sent.contains(default), "{encoding:?}: {default} in {sent}");
            // Told by the connection.
            let mut told = builder(&certificates, port, encoding)
                .settings(case.settings)
                .connect()
                .unwrap();
            let sent = create(&mut told, Settings::new());
            assert!(sent.contains(other), "{encoding:?}: {other} in {sent}");
            // Told by one call: that call only.
            let sent = create(&mut standard, case.settings);
            assert!(sent.contains(other), "{encoding:?}: {other} in {sent}");
            let sent = create(&mut standard, Settings::new());
            assert!(sent.contains(default), "{encoding:?}: {default} in {sent}");
        }
    }
}

#[test]
fn a_call_comes_before_the_connection_which_comes_before_the_profile() {
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    let numbers = r#""CryptographicUsageMask","type":"Integer","value":12}"#;
    let names = r#""value":"Encrypt|Decrypt"}"#;
    let hexadecimal = r#""tag":"ObjectType","type":"Enumeration","value":"0x00000002"}"#;
    let profile = profiles::cosmian_kms("5.30.0").unwrap();

    // The profile alone: its masks as numbers, its enumerations in
    // hexadecimal.
    let mut client = builder(&certificates, port, Encoding::Json)
        .profile(profile)
        .connect()
        .unwrap();
    let sent = create(&mut client, Settings::new());
    assert!(
        sent.contains(numbers) && sent.contains(hexadecimal),
        "{sent}"
    );
    assert_eq!(client.settings().mask_names, Some(MaskNames::Number));

    // The connection over the profile, for what it says, whatever the order
    // in which the builder was told.
    for builder in [
        builder(&certificates, port, Encoding::Json)
            .profile(profile)
            .mask_names(MaskNames::ByName),
        builder(&certificates, port, Encoding::Json)
            .mask_names(MaskNames::ByName)
            .profile(profile),
    ] {
        let mut client = builder.connect().unwrap();
        let sent = create(&mut client, Settings::new());
        assert!(sent.contains(names) && sent.contains(hexadecimal), "{sent}");

        // A call over both.
        let sent = create(&mut client, Settings::new().mask_names(MaskNames::Number));
        assert!(sent.contains(numbers), "{sent}");
        let sent = create(
            &mut client,
            Settings::new().enumeration_names(EnumerationNames::ByName),
        );
        assert!(sent.contains(r#""value":"SymmetricKey"}"#), "{sent}");
        assert!(sent.contains(names), "the rest stays: {sent}");
    }

    // Settings given later on the client are the connection's.
    let mut client = builder(&certificates, port, Encoding::Json)
        .connect()
        .unwrap();
    client.set_settings(Settings::new().mask_names(MaskNames::Number));
    // A call that says nothing writes as the connection now says, and so
    // does one that says something else.
    let sent = create(&mut client, Settings::new());
    assert!(sent.contains(numbers), "{sent}");
    let sent = create(&mut client, Settings::new().tag_names(TagNames::ByName));
    assert!(sent.contains(numbers), "{sent}");
    // What it does not say stays; a call still comes first.
    client.set_settings(Settings::new().enumeration_names(EnumerationNames::Hexadecimal));
    let sent = create(&mut client, Settings::new());
    assert!(
        sent.contains(numbers) && sent.contains(hexadecimal),
        "{sent}"
    );
    let sent = create(&mut client, Settings::new().mask_names(MaskNames::ByName));
    assert!(sent.contains(names), "{sent}");
}

#[test]
fn hand_made_requests_batches_and_previews_take_the_settings_too() {
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    let numbers = r#""CryptographicUsageMask","type":"Integer","value":12}"#;
    let mut client = builder(&certificates, port, Encoding::Json)
        .connect()
        .unwrap();
    let request = client
        .create_aes_key(128)
        .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .into_request();

    let options = CallOptions::new().mask_names(MaskNames::Number);
    assert!(client.validate_request(&request, &options).is_ok());
    assert!(client.preview_request(&request, &options).is_ok());
    let sent = echoed(client.send_with(&request, &options));
    assert!(sent.contains(numbers), "{sent}");

    let mut batch = client.batch().mask_names(MaskNames::Number);
    let receipt = batch.add(&request).unwrap();
    let results = batch.send().unwrap();
    let sent = echoed(results.get(&receipt));
    assert!(sent.contains(numbers), "{sent}");
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_asynchronous_client_takes_the_same_settings() {
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    let numbers = r#""CryptographicUsageMask","type":"Integer","value":12}"#;
    let names = r#""value":"Encrypt|Decrypt"}"#;
    let mask = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;

    let mut client = builder(&certificates, port, Encoding::Json)
        .profile(profiles::cosmian_kms("5.30.0").unwrap())
        .connect_async()
        .await
        .unwrap();
    let sent = echoed(client.create_aes_key(256).usage(mask).send().await);
    assert!(sent.contains(numbers), "{sent}");
    let call = client
        .create_aes_key(256)
        .usage(mask)
        .mask_names(MaskNames::ByName);
    let sent = echoed(call.send().await);
    assert!(sent.contains(names), "{sent}");

    let request = client.create_aes_key(256).usage(mask).into_request();
    let options = CallOptions::new().mask_names(MaskNames::ByName);
    let sent = echoed(client.send_with(&request, &options).await);
    assert!(sent.contains(names), "{sent}");
    let mut batch = client.batch().mask_names(MaskNames::ByName);
    let receipt = batch.add(&request).unwrap();
    let sent = echoed(batch.send().await.unwrap().get(&receipt));
    assert!(sent.contains(names), "{sent}");
}

#[test]
fn the_cosmian_profile_does_what_the_client_did_for_that_server() {
    let profile = profiles::cosmian_kms("5.30.0").unwrap();
    assert_eq!(profile.product_name(), "Cosmian KMS");
    assert_eq!(profile.version(), ProductVersion::new(5, 30, 0));
    assert_eq!(profile.to_string(), "Cosmian KMS 5.30.0");
    let expected = Settings::new()
        .mask_names(MaskNames::Number)
        .enumeration_names(EnumerationNames::Hexadecimal)
        .extension_names(ExtensionNames::ByName)
        .unreadable_attributes(UnreadableAttributes::Keep)
        .text_reading(TextReading::Lenient);
    assert_eq!(profile.settings(), expected);
    assert_eq!(
        profile.negotiation(),
        Some(Negotiation::UnreadableIsRefusal)
    );
    // The product, so that its names are read.
    let product = profile.product().unwrap();
    assert!(std::ptr::eq(product.vendor, &cosmian::VENDOR));
    assert_eq!(product.version, Some(ProductVersion::new(5, 30, 0)));
    // Every setting says why, as an INTEROP note does.
    let entries: Vec<_> = profile.entries().collect();
    assert_eq!(entries.len(), 6);
    for entry in entries {
        let note = entry.note;
        for field in [
            note.date,
            note.change,
            note.reason,
            note.standard,
            note.tested,
        ] {
            assert!(!field.is_empty(), "{}", entry.setting.name());
        }
    }
    assert!(
        profile
            .entries()
            .any(|entry| entry.setting == Setting::MaskNames(MaskNames::Number))
    );
}

#[test]
fn a_profile_knows_only_the_versions_it_was_prepared_for() {
    match profiles::cosmian_kms("5.31.0") {
        Err(error @ profiles::Error::UnknownVersion { .. }) => {
            let text = error.to_string();
            assert!(text.contains("5.30.0"), "{text}");
            assert!(text.contains("ask for the profile of 5.30.0"), "{text}");
        }
        other => panic!("{other:?}"),
    }
    // An older one has nothing to suggest.
    let older = profiles::cosmian_kms("5.0.0").unwrap_err().to_string();
    assert!(!older.contains("ask for"), "{older}");
    assert!(matches!(
        profiles::cosmian_kms("5.30"),
        Err(profiles::Error::InvalidVersion { .. })
    ));

    // By name, as a configuration file says it.
    let found = profiles::find("cosmian kms", "5.30.0").unwrap();
    assert_eq!(found, profiles::cosmian_kms("5.30.0").unwrap());
    assert_eq!(profiles::find("cosmian_kms", "5.30.0").unwrap(), found);
    match profiles::find("Other KMS", "1.0.0") {
        Err(error @ profiles::Error::UnknownProduct { .. }) => {
            assert!(error.to_string().contains("Cosmian KMS"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(profiles::ALL.len(), 1);
}
