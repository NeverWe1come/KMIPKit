//! Query behavior derived from OASIS KMIP v2.1 §6.1.40, Tables 281–284.
//! These structural vectors do not claim an official OASIS fixture pass.

use crate::query_ping_fixtures::{
    OBJECT_GROUP, OBJECT_GROUPS, QUERY_FUNCTION, QUERY_OPERATION, QUERY_RESPONSE_TAGS, item,
    response_item, response_message, structure,
};
use crate::{QueryError, QueryFunction, QueryRequest, QueryResponse, ResultValidationError};
use kmipkit_ttlv::{ModelError, Value, ValueView};
use std::error::Error;

const STANDARD_QUERY_FUNCTIONS: [u32; 15] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

#[test]
fn names_all_standard_query_function_values_and_preserves_future_values() {
    let named = [
        QueryFunction::OPERATIONS,
        QueryFunction::OBJECTS,
        QueryFunction::SERVER_INFORMATION,
        QueryFunction::APPLICATION_NAMESPACES,
        QueryFunction::EXTENSION_LIST,
        QueryFunction::EXTENSION_MAP,
        QueryFunction::ATTESTATION_TYPES,
        QueryFunction::RNGS,
        QueryFunction::VALIDATIONS,
        QueryFunction::PROFILES,
        QueryFunction::CAPABILITIES,
        QueryFunction::CLIENT_REGISTRATION_METHODS,
        QueryFunction::DEFAULTS_INFORMATION,
        QueryFunction::STORAGE_PROTECTION_MASKS,
        QueryFunction::CREDENTIAL_INFORMATION,
    ];
    assert_eq!(named.map(QueryFunction::raw), STANDARD_QUERY_FUNCTIONS);
    assert_eq!(QueryFunction::from_raw(0x8000_0042).raw(), 0x8000_0042);
    assert_eq!(
        format!("{:?}", QueryFunction::OPERATIONS),
        "QueryFunction(1)"
    );
    assert!(
        QueryRequest::new([QueryFunction::from_raw(16)])
            .to_ttlv_payload()
            .is_err()
    );
}

#[test]
fn query_request_preserves_required_repeated_functions_and_object_group_order() {
    let request = QueryRequest::new([
        QueryFunction::OPERATIONS,
        QueryFunction::OBJECTS,
        QueryFunction::OPERATIONS,
        QueryFunction::from_raw(0x8000_0042),
    ])
    .with_object_groups(["group-b", "group-a", "group-b"]);
    assert_eq!(
        request
            .functions()
            .iter()
            .map(|value| value.raw())
            .collect::<Vec<_>>(),
        [1, 2, 1, 0x8000_0042]
    );
    assert_eq!(
        request.object_groups().expect("Object Groups is present"),
        ["group-b", "group-a", "group-b"]
    );
    let request_debug = format!("{request:?}");
    assert!(request_debug.contains("function_count: 4"));
    assert!(request_debug.contains("object_group_count: Some(3)"));
    assert!(!request_debug.contains("group-b"));
    let payload = request
        .to_ttlv_payload()
        .expect("valid Query values are representable");
    let payload_view = payload.view();
    let fields = payload_view.children();

    assert_eq!(fields.len(), 5);
    assert_eq!(fields[0].tag().raw(), QUERY_FUNCTION);
    let functions = fields
        .iter()
        .filter(|field| field.tag().raw() == QUERY_FUNCTION)
        .map(|field| {
            field.with_value(|value| match value {
                ValueView::Enumeration(value) => Some(*value),
                _ => None,
            })
        })
        .collect::<Option<Vec<_>>>();
    assert_eq!(functions, Some(vec![1, 2, 1, 0x8000_0042]));

    assert_eq!(fields[4].tag().raw(), OBJECT_GROUPS);
    let groups = fields[4].with_value(|value| match value {
        ValueView::Structure(structure) => Some(
            structure
                .children()
                .iter()
                .map(|group| {
                    assert_eq!(group.tag().raw(), OBJECT_GROUP);
                    group.with_value(|value| match value {
                        ValueView::TextString(text) => (*text).to_owned(),
                        _ => panic!("Object Group is a Text String"),
                    })
                })
                .collect::<Vec<_>>(),
        ),
        _ => None,
    });
    assert_eq!(
        groups,
        Some(vec!["group-b".into(), "group-a".into(), "group-b".into()])
    );

    let single_group = QueryRequest::new([QueryFunction::OPERATIONS])
        .with_object_groups(["one"])
        .to_ttlv_payload()
        .expect("one Object Group is valid");
    single_group.view().children()[1].with_value(|value| match value {
        ValueView::Structure(groups) => {
            assert_eq!(groups.children().len(), 1);
            groups.children()[0].with_value(|value| match value {
                ValueView::TextString(text) => assert_eq!(text, "one"),
                _ => panic!("Object Group is a Text String"),
            });
        }
        _ => panic!("Object Groups is a Structure"),
    });
}

#[test]
fn query_request_distinguishes_absent_and_present_empty_object_groups() {
    let absent = QueryRequest::new([QueryFunction::OPERATIONS])
        .to_ttlv_payload()
        .expect("one function is valid");
    let present_empty = QueryRequest::new([QueryFunction::OPERATIONS])
        .with_object_groups(std::iter::empty::<String>())
        .to_ttlv_payload()
        .expect("an empty Object Groups structure is valid");

    assert_eq!(absent.view().children().len(), 1);
    assert_eq!(present_empty.view().children().len(), 2);
    assert_eq!(
        present_empty.view().children()[1].tag().raw(),
        OBJECT_GROUPS
    );
    present_empty.view().children()[1].with_value(|value| match value {
        ValueView::Structure(groups) => assert!(groups.children().is_empty()),
        _ => panic!("Object Groups is a Structure"),
    });
}

#[test]
fn query_rejects_an_empty_function_list_before_it_can_be_encoded() {
    assert!(QueryRequest::new([]).to_ttlv_payload().is_err());
}

#[test]
fn query_accepts_the_empty_response_payload_form_and_preserves_common_failure_results() {
    let empty_message = response_message(QUERY_OPERATION, 0, None, None, Some(structure([])));
    let empty = QueryResponse::try_from_response_item(response_item(&empty_message))
        .expect("§6.1.40 describes the empty payload form");
    assert!(empty.is_empty_payload());
    assert!(empty.response_fields().is_empty());

    let failure = response_message(QUERY_OPERATION, 1, Some(1), Some("query refused"), None);
    let response = QueryResponse::try_from_response_item(response_item(&failure))
        .expect("valid failures preserve the common result");
    assert_eq!(response.result().status().raw(), 1);
    assert_eq!(
        response.result().reason().map(crate::ResultReason::raw),
        Some(1)
    );
    assert_eq!(
        response
            .result()
            .message()
            .map(crate::ResultMessage::as_str),
        Some("query refused")
    );
    assert!(!response.is_empty_payload());
}

#[test]
fn query_response_requires_both_profile_version_parts_when_version_is_present() {
    const PROFILE_INFORMATION: u32 = 0x0042_00eb;
    const PROFILE_NAME: u32 = 0x0042_00ec;
    const PROFILE_VERSION: u32 = 0x0042_0142;
    const PROFILE_VERSION_MAJOR: u32 = 0x0042_0143;
    const PROFILE_VERSION_MINOR: u32 = 0x0042_0144;

    let incomplete_versions = [
        structure([item(PROFILE_VERSION_MAJOR, Value::integer(2))]),
        structure([item(PROFILE_VERSION_MINOR, Value::integer(1))]),
    ];

    for version in incomplete_versions {
        let payload = structure([
            item(
                PROFILE_INFORMATION,
                Value::structure(structure([
                    item(PROFILE_NAME, Value::enumeration(0x0000_012a)),
                    item(PROFILE_VERSION, Value::structure(version)),
                ])),
            ),
            item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
        ]);
        let message = response_message(QUERY_OPERATION, 0, None, None, Some(payload));

        assert!(matches!(
            QueryResponse::try_from_response_item(response_item(&message)),
            Err(QueryError::MalformedResponsePayload)
        ));
    }
}

#[test]
fn query_response_requires_profile_name_in_profile_information() {
    const PROFILE_INFORMATION: u32 = 0x0042_00eb;
    const PROFILE_NAME: u32 = 0x0042_00ec;

    let invalid_profile_information = [
        structure([]),
        structure([item(PROFILE_NAME, Value::integer(0x0000_012a))]),
    ];

    for profile_information in invalid_profile_information {
        let payload = structure([
            item(PROFILE_INFORMATION, Value::structure(profile_information)),
            item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
        ]);
        let message = response_message(QUERY_OPERATION, 0, None, None, Some(payload));

        assert!(matches!(
            QueryResponse::try_from_response_item(response_item(&message)),
            Err(QueryError::MalformedResponsePayload)
        ));
    }
}

#[test]
fn query_response_rejects_wrong_types_for_optional_profile_information_fields() {
    const PROFILE_INFORMATION: u32 = 0x0042_00eb;
    const PROFILE_NAME: u32 = 0x0042_00ec;
    const SERVER_URI: u32 = 0x0042_00ed;
    const SERVER_PORT: u32 = 0x0042_00ee;

    let invalid_profile_information = [
        structure([
            item(PROFILE_NAME, Value::enumeration(0x0000_012a)),
            item(SERVER_URI, Value::integer(5696)),
        ]),
        structure([
            item(PROFILE_NAME, Value::enumeration(0x0000_012a)),
            item(SERVER_PORT, Value::text_string("5696".to_owned())),
        ]),
    ];

    for profile_information in invalid_profile_information {
        let payload = structure([
            item(PROFILE_INFORMATION, Value::structure(profile_information)),
            item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
        ]);
        let message = response_message(QUERY_OPERATION, 0, None, None, Some(payload));

        assert!(matches!(
            QueryResponse::try_from_response_item(response_item(&message)),
            Err(QueryError::MalformedResponsePayload)
        ));
    }
}

#[test]
fn query_response_rejects_non_integer_profile_version_parts() {
    const PROFILE_INFORMATION: u32 = 0x0042_00eb;
    const PROFILE_NAME: u32 = 0x0042_00ec;
    const PROFILE_VERSION: u32 = 0x0042_0142;
    const PROFILE_VERSION_MAJOR: u32 = 0x0042_0143;
    const PROFILE_VERSION_MINOR: u32 = 0x0042_0144;

    let malformed_versions = [
        structure([
            item(PROFILE_VERSION_MAJOR, Value::enumeration(2)),
            item(PROFILE_VERSION_MINOR, Value::integer(1)),
        ]),
        structure([
            item(PROFILE_VERSION_MAJOR, Value::integer(2)),
            item(PROFILE_VERSION_MINOR, Value::enumeration(1)),
        ]),
    ];

    for version in malformed_versions {
        let payload = structure([
            item(
                PROFILE_INFORMATION,
                Value::structure(structure([
                    item(PROFILE_NAME, Value::enumeration(0x0000_012a)),
                    item(PROFILE_VERSION, Value::structure(version)),
                ])),
            ),
            item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
        ]);
        let message = response_message(QUERY_OPERATION, 0, None, None, Some(payload));

        assert!(matches!(
            QueryResponse::try_from_response_item(response_item(&message)),
            Err(QueryError::MalformedResponsePayload)
        ));
    }
}

#[test]
fn query_response_rejects_malformed_profile_information_and_preserves_unknown_version_fields() {
    const PROFILE_INFORMATION: u32 = 0x0042_00EB;
    const PROFILE_NAME: u32 = 0x0042_00EC;
    const PROFILE_VERSION: u32 = 0x0042_0142;
    const PROFILE_VERSION_MAJOR: u32 = 0x0042_0143;
    const PROFILE_VERSION_MINOR: u32 = 0x0042_0144;

    let invalid_profile_information = [
        item(
            PROFILE_INFORMATION,
            Value::text_string("Profile Information must be a structure".to_owned()),
        ),
        item(
            PROFILE_INFORMATION,
            Value::structure(structure([
                item(PROFILE_NAME, Value::enumeration(0x0000_012A)),
                item(PROFILE_VERSION, Value::enumeration(2)),
            ])),
        ),
    ];
    for profile_information in invalid_profile_information {
        let message = response_message(
            QUERY_OPERATION,
            0,
            None,
            None,
            Some(structure([
                profile_information,
                item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
            ])),
        );
        assert!(matches!(
            QueryResponse::try_from_response_item(response_item(&message)),
            Err(QueryError::MalformedResponsePayload)
        ));
    }

    let version_with_unknown_field = structure([
        item(PROFILE_VERSION_MAJOR, Value::integer(2)),
        item(PROFILE_VERSION_MINOR, Value::integer(1)),
        item(
            0x0054_0001,
            Value::text_string("vendor version field".to_owned()),
        ),
    ]);
    let message = response_message(
        QUERY_OPERATION,
        0,
        None,
        None,
        Some(structure([
            item(
                PROFILE_INFORMATION,
                Value::structure(structure([
                    item(PROFILE_NAME, Value::enumeration(0x0000_012A)),
                    item(
                        PROFILE_VERSION,
                        Value::structure(version_with_unknown_field),
                    ),
                ])),
            ),
            item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
        ])),
    );
    let response = QueryResponse::try_from_response_item(response_item(&message))
        .expect("unknown Profile Version members remain forward-compatible");
    let unknown_version_member_is_preserved = response
        .profile_information()
        .next()
        .expect("the response retains Profile Information")
        .with_value(|value| {
            let ValueView::Structure(profile_information) = value else {
                return false;
            };
            let Some(profile_version) = profile_information
                .children()
                .iter()
                .find(|field| field.tag().raw() == PROFILE_VERSION)
            else {
                return false;
            };
            profile_version.with_value(|value| {
                let ValueView::Structure(version) = value else {
                    return false;
                };
                version.children().iter().any(|field| {
                    field.tag().raw() == 0x0054_0001
                        && field.with_value(|value| {
                            matches!(value, ValueView::TextString(value) if value == "vendor version field")
                        })
                })
            })
        });
    assert!(unknown_version_member_is_preserved);
}

#[test]
// OASIS KMIP Specification v2.1 §6.1.40, Tables 281–284.
fn profile_information_helper_rejects_incomplete_fields_and_wrong_types() {
    const PROFILE_INFORMATION: u32 = 0x0042_00EB;
    const PROFILE_NAME: u32 = 0x0042_00EC;
    const PROFILE_SERVER_URI: u32 = 0x0042_00ED;
    const PROFILE_SERVER_PORT: u32 = 0x0042_00EE;
    const PROFILE_VERSION: u32 = 0x0042_0142;
    const PROFILE_VERSION_MAJOR: u32 = 0x0042_0143;
    const PROFILE_VERSION_MINOR: u32 = 0x0042_0144;

    let helper_accepts = |value| {
        item(PROFILE_INFORMATION, value)
            .with_value(|view| crate::query::profile_information_is_well_formed(&view))
    };
    assert!(!helper_accepts(Value::text_string(
        "Profile Information must be a structure".to_owned(),
    )));
    assert!(!helper_accepts(Value::structure(structure([]))));
    assert!(!helper_accepts(Value::structure(structure([item(
        PROFILE_NAME,
        Value::text_string("wrong Profile Name type".to_owned()),
    )]))));
    assert!(!helper_accepts(Value::structure(structure([
        item(PROFILE_NAME, Value::enumeration(0x0000_012A)),
        item(PROFILE_SERVER_URI, Value::integer(443)),
    ]))));
    assert!(!helper_accepts(Value::structure(structure([
        item(PROFILE_NAME, Value::enumeration(0x0000_012A)),
        item(
            PROFILE_SERVER_URI,
            Value::text_string("https://kmip.example.org".to_owned()),
        ),
        item(PROFILE_SERVER_PORT, Value::enumeration(5696)),
    ]))));
    for version in [
        Value::integer(2),
        Value::structure(structure([])),
        Value::structure(structure([item(
            PROFILE_VERSION_MAJOR,
            Value::enumeration(2),
        )])),
        Value::structure(structure([
            item(PROFILE_VERSION_MAJOR, Value::integer(2)),
            item(PROFILE_VERSION_MINOR, Value::enumeration(1)),
        ])),
    ] {
        assert!(!helper_accepts(Value::structure(structure([
            item(PROFILE_NAME, Value::enumeration(0x0000_012A)),
            item(PROFILE_VERSION, version),
        ]))));
    }
    assert!(helper_accepts(Value::structure(structure([
        item(PROFILE_NAME, Value::enumeration(0x0000_012A)),
        item(
            PROFILE_SERVER_URI,
            Value::text_string("https://kmip.example.org".to_owned()),
        ),
        item(PROFILE_SERVER_PORT, Value::integer(5696)),
        item(
            PROFILE_VERSION,
            Value::structure(structure([
                item(PROFILE_VERSION_MAJOR, Value::integer(2)),
                item(PROFILE_VERSION_MINOR, Value::integer(1)),
            ])),
        ),
    ]))));
}

#[test]
#[allow(clippy::too_many_lines)]
fn query_response_exposes_all_table_283_members_and_unknown_nested_items() {
    let response_fields = vec![
        item(QUERY_RESPONSE_TAGS[0], Value::enumeration(0x8000_0042)),
        item(QUERY_RESPONSE_TAGS[0], Value::enumeration(0x8000_0043)),
        item(QUERY_RESPONSE_TAGS[1], Value::enumeration(0x8000_0044)),
        item(
            QUERY_RESPONSE_TAGS[2],
            Value::text_string("vendor".to_owned()),
        ),
        item(
            QUERY_RESPONSE_TAGS[3],
            Value::structure(structure([
                item(0x0042_009d, Value::text_string("vendor".to_owned())),
                item(0x0042_0012, Value::text_string("server build".to_owned())),
            ])),
        ),
        item(
            QUERY_RESPONSE_TAGS[4],
            Value::text_string("urn:app:one".to_owned()),
        ),
        item(
            QUERY_RESPONSE_TAGS[4],
            Value::text_string("urn:app:two".to_owned()),
        ),
        item(
            QUERY_RESPONSE_TAGS[5],
            Value::structure(structure([item(
                0x0042_00a5,
                Value::text_string("com.example:ext".to_owned()),
            )])),
        ),
        item(QUERY_RESPONSE_TAGS[6], Value::enumeration(0x8000_0045)),
        item(
            QUERY_RESPONSE_TAGS[7],
            Value::structure(structure([item(0x0042_00da, Value::enumeration(1))])),
        ),
        item(
            QUERY_RESPONSE_TAGS[8],
            Value::structure(structure([
                item(0x0042_00ec, Value::enumeration(0x8000_0042)),
                item(
                    0x0042_00ed,
                    Value::text_string("kmip://kms.example.test".to_owned()),
                ),
                item(0x0042_00ee, Value::integer(5696)),
                item(
                    0x0042_0142,
                    Value::structure(structure([
                        item(0x0042_0143, Value::integer(2)),
                        item(0x0042_0144, Value::integer(1)),
                    ])),
                ),
                item(
                    0x0054_0001,
                    Value::text_string("profile-specific extension".to_owned()),
                ),
            ])),
        ),
        item(
            QUERY_RESPONSE_TAGS[9],
            Value::structure(structure([item(0x0042_0057, Value::integer(7))])),
        ),
        item(QUERY_RESPONSE_TAGS[10], Value::structure(structure([]))),
        item(QUERY_RESPONSE_TAGS[11], Value::enumeration(0x8000_0046)),
        item(QUERY_RESPONSE_TAGS[12], Value::structure(structure([]))),
        item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
        item(
            0x0042_0012,
            Value::structure(structure([
                item(QUERY_RESPONSE_TAGS[0], Value::long_integer(-8)),
                item(QUERY_RESPONSE_TAGS[1], Value::integer(7)),
                item(QUERY_RESPONSE_TAGS[2], Value::big_integer(vec![0x01, 0x02])),
                item(QUERY_RESPONSE_TAGS[3], Value::boolean(true)),
                item(
                    QUERY_RESPONSE_TAGS[4],
                    Value::text_string("nested text".to_owned()),
                ),
                item(QUERY_RESPONSE_TAGS[5], Value::byte_string(vec![0, 1, 2, 3])),
                item(QUERY_RESPONSE_TAGS[6], Value::date_time(42)),
                item(QUERY_RESPONSE_TAGS[7], Value::interval(9)),
                item(QUERY_RESPONSE_TAGS[8], Value::date_time_extended(-42)),
                item(
                    QUERY_RESPONSE_TAGS[9],
                    Value::structure(structure([item(
                        QUERY_RESPONSE_TAGS[10],
                        Value::enumeration(0x8000_0047),
                    )])),
                ),
            ])),
        ),
    ];
    let message = response_message(
        QUERY_OPERATION,
        0,
        None,
        None,
        Some(structure(response_fields)),
    );
    let response = QueryResponse::try_from_response_item(response_item(&message))
        .expect("all Table 283 members and structurally valid unknown Items are preserved");

    assert!(!response.is_empty_payload());
    assert_eq!(response.response_fields().len(), 17);
    assert_eq!(response.response_field_count(), 17);
    let first = response
        .response_field(0)
        .expect("field index zero is present");
    assert_eq!(first.kind(), crate::QueryResponseFieldKind::Enumeration);
    assert_eq!(first.raw_enumeration(), Some(0x8000_0042));
    let text_field = response
        .response_field(3)
        .expect("Vendor Identification is indexed in wire order");
    assert_eq!(text_field.kind(), crate::QueryResponseFieldKind::TextString);
    assert_eq!(text_field.raw_enumeration(), None);
    assert_eq!(
        response
            .response_field(4)
            .expect("Server Information is indexed in wire order")
            .kind(),
        crate::QueryResponseFieldKind::Structure
    );
    assert_eq!(
        response
            .response_field(16)
            .expect("unknown TTLV remains indexed in wire order")
            .kind(),
        crate::QueryResponseFieldKind::Unknown
    );
    assert_eq!(crate::QueryResponseFieldKind::Enumeration as u8, 1);
    assert_eq!(crate::QueryResponseFieldKind::TextString as u8, 2);
    assert_eq!(crate::QueryResponseFieldKind::Structure as u8, 3);
    assert_eq!(crate::QueryResponseFieldKind::Unknown as u8, 4);
    assert!(response.response_field(17).is_none());
    assert_eq!(
        response
            .response_fields()
            .iter()
            .map(crate::QueryResponseField::tag)
            .collect::<Vec<_>>(),
        [
            QUERY_RESPONSE_TAGS[0],
            QUERY_RESPONSE_TAGS[0],
            QUERY_RESPONSE_TAGS[1],
            QUERY_RESPONSE_TAGS[2],
            QUERY_RESPONSE_TAGS[3],
            QUERY_RESPONSE_TAGS[4],
            QUERY_RESPONSE_TAGS[4],
            QUERY_RESPONSE_TAGS[5],
            QUERY_RESPONSE_TAGS[6],
            QUERY_RESPONSE_TAGS[7],
            QUERY_RESPONSE_TAGS[8],
            QUERY_RESPONSE_TAGS[9],
            QUERY_RESPONSE_TAGS[10],
            QUERY_RESPONSE_TAGS[11],
            QUERY_RESPONSE_TAGS[12],
            QUERY_RESPONSE_TAGS[13],
            0x0042_0012,
        ]
    );
    assert_eq!(
        response.operations().collect::<Vec<_>>(),
        [0x8000_0042, 0x8000_0043]
    );
    assert_eq!(response.object_types().collect::<Vec<_>>(), [0x8000_0044]);
    assert_eq!(response.vendor_identification(), Some("vendor"));
    assert!(response.server_information().is_some());
    assert_eq!(
        response.application_namespaces().collect::<Vec<_>>(),
        ["urn:app:one", "urn:app:two"]
    );
    assert_eq!(response.extension_information().count(), 1);
    assert_eq!(
        response.attestation_types().collect::<Vec<_>>(),
        [0x8000_0045]
    );
    assert_eq!(response.rng_parameters().count(), 1);
    let profile_information = response
        .profile_information()
        .next()
        .expect("Profile Information is preserved");
    profile_information.with_value(|value| match value {
        ValueView::Structure(profile_information) => {
            assert_eq!(
                profile_information
                    .children()
                    .iter()
                    .map(|field| field.tag().raw())
                    .collect::<Vec<_>>(),
                [
                    0x0042_00ec,
                    0x0042_00ed,
                    0x0042_00ee,
                    0x0042_0142,
                    0x0054_0001
                ]
            );
            profile_information.children()[0]
                .with_value(|value| assert!(matches!(value, ValueView::Enumeration(&0x8000_0042))));
            profile_information.children()[1]
                .with_value(|value| assert!(matches!(value, ValueView::TextString(_))));
            profile_information.children()[2]
                .with_value(|value| assert!(matches!(value, ValueView::Integer(&5696))));
            profile_information.children()[3].with_value(|value| match value {
                ValueView::Structure(version) => assert_eq!(
                    version
                        .children()
                        .iter()
                        .map(|field| field.tag().raw())
                        .collect::<Vec<_>>(),
                    [0x0042_0143, 0x0042_0144]
                ),
                _ => panic!("Profile Version is a Structure"),
            });
            profile_information.children()[4].with_value(|value| {
                assert!(matches!(
                    value,
                    ValueView::TextString("profile-specific extension")
                ));
            });
        }
        _ => panic!("Profile Information is a Structure"),
    });
    assert_eq!(response.validation_information().count(), 1);
    assert_eq!(response.capability_information().count(), 1);
    assert_eq!(
        response.client_registration_methods().collect::<Vec<_>>(),
        [0x8000_0046]
    );
    assert!(response.defaults_information().is_some());
    assert!(response.protection_storage_masks().is_some());
    assert_eq!(response.unknown_items().count(), 1);
    let reconstructed = response
        .to_ttlv_payload()
        .expect("typed Query responses rebuild a generic TTLV payload");
    let reconstructed_view = reconstructed.view();
    assert_eq!(
        reconstructed_view
            .children()
            .iter()
            .map(|item| item.tag().raw())
            .collect::<Vec<_>>(),
        response
            .response_fields()
            .iter()
            .map(crate::QueryResponseField::tag)
            .collect::<Vec<_>>()
    );
    assert_eq!(reconstructed_view.children().len(), 17);
    assert_eq!(
        response
            .response_fields()
            .iter()
            .map(|field| format!("{field:?}"))
            .collect::<Vec<_>>(),
        [
            "Operation",
            "Operation",
            "ObjectType",
            "VendorIdentification",
            "ServerInformation",
            "ApplicationNamespace",
            "ApplicationNamespace",
            "ExtensionInformation",
            "AttestationType",
            "RngParameters",
            "ProfileInformation",
            "ValidationInformation",
            "CapabilityInformation",
            "ClientRegistrationMethod",
            "DefaultsInformation",
            "ProtectionStorageMasks",
            "Unknown",
        ]
    );
    assert_eq!(
        response
            .response_fields()
            .iter()
            .map(|field| field.with_ttlv(|item| item.tag().raw()))
            .collect::<Vec<_>>(),
        [
            None,
            None,
            None,
            None,
            Some(QUERY_RESPONSE_TAGS[3]),
            None,
            None,
            Some(QUERY_RESPONSE_TAGS[5]),
            None,
            Some(QUERY_RESPONSE_TAGS[7]),
            Some(QUERY_RESPONSE_TAGS[8]),
            Some(QUERY_RESPONSE_TAGS[9]),
            Some(QUERY_RESPONSE_TAGS[10]),
            None,
            Some(QUERY_RESPONSE_TAGS[12]),
            Some(QUERY_RESPONSE_TAGS[13]),
            Some(0x0042_0012),
        ]
    );
    response
        .response_fields()
        .last()
        .unwrap()
        .with_ttlv(|unknown_item| {
            unknown_item.with_value(|value| match value {
                ValueView::Structure(nested) => {
                    assert_eq!(nested.children().len(), 10);
                    assert_eq!(nested.children()[0].tag().raw(), QUERY_RESPONSE_TAGS[0]);
                    assert_eq!(nested.children()[9].tag().raw(), QUERY_RESPONSE_TAGS[9]);
                }
                _ => panic!("unknown response item remains a Structure"),
            });
        });
}

#[test]
fn query_known_text_and_structure_members_reject_wrong_ttlv_types() {
    for (tag, value) in [
        (QUERY_RESPONSE_TAGS[2], Value::integer(4)),
        (QUERY_RESPONSE_TAGS[5], Value::enumeration(1)),
    ] {
        let message = response_message(
            QUERY_OPERATION,
            0,
            None,
            None,
            Some(structure([
                item(tag, value),
                item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
            ])),
        );
        assert!(matches!(
            QueryResponse::try_from_response_item(response_item(&message)),
            Err(QueryError::MalformedResponsePayload)
        ));
    }
}

#[test]
fn query_server_information_rejects_non_structure_ttlv_values() {
    let message = response_message(
        QUERY_OPERATION,
        0,
        None,
        None,
        Some(structure([
            item(
                QUERY_RESPONSE_TAGS[3],
                Value::text_string("server information must be a Structure".to_owned()),
            ),
            item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
        ])),
    );

    assert!(matches!(
        QueryResponse::try_from_response_item(response_item(&message)),
        Err(QueryError::MalformedResponsePayload)
    ));
}

#[test]
fn query_errors_format_safely_and_expose_only_typed_sources() {
    let errors = [
        QueryError::UnexpectedOperation,
        QueryError::MissingResultStatus,
        QueryError::InvalidOperationResult(ResultValidationError::FailureRequiresReason),
        QueryError::MissingResponsePayload,
        QueryError::MalformedResponsePayload,
        QueryError::MissingProtectionStorageMasks,
        QueryError::RepeatedSingletonField,
        QueryError::TtlvModel(ModelError::TagNotAllocated),
    ];
    for error in errors {
        assert_ne!(error.to_string(), "");
        assert_eq!(
            error.source().is_some(),
            matches!(
                error,
                QueryError::InvalidOperationResult(_) | QueryError::TtlvModel(_)
            )
        );
    }
}

#[test]
fn query_response_accepts_empty_protection_storage_masks_list() {
    let masks = structure([]);
    let message = response_message(
        QUERY_OPERATION,
        0,
        None,
        None,
        Some(structure([item(
            QUERY_RESPONSE_TAGS[13],
            Value::structure(masks),
        )])),
    );
    let response = QueryResponse::try_from_response_item(response_item(&message))
        .expect("an empty Protection Storage Masks list satisfies Table 283");
    assert_eq!(response.response_fields().len(), 1);
}

#[test]
fn query_response_accepts_missing_protection_storage_masks_like_official_test_cases() {
    let message = response_message(
        QUERY_OPERATION,
        0,
        None,
        None,
        Some(structure([item(
            QUERY_RESPONSE_TAGS[0],
            Value::enumeration(1),
        )])),
    );
    // QS-M-1-21 lists only Operation values without Protection Storage Masks.
    let response = QueryResponse::try_from_response_item(response_item(&message))
        .expect("Protection Storage Masks may be omitted");
    assert!(response.protection_storage_masks().is_none());
}

#[test]
fn query_response_rejects_repeated_singleton_table_283_fields() {
    let message = response_message(
        QUERY_OPERATION,
        0,
        None,
        None,
        Some(structure([
            item(
                QUERY_RESPONSE_TAGS[2],
                Value::text_string("vendor-a".into()),
            ),
            item(
                QUERY_RESPONSE_TAGS[2],
                Value::text_string("vendor-b".into()),
            ),
            item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
        ])),
    );
    assert!(QueryResponse::try_from_response_item(response_item(&message)).is_err());
}

#[test]
fn query_response_rejects_a_different_operation() {
    let message = response_message(0x0000_001e, 0, None, None, Some(structure([])));
    assert!(QueryResponse::try_from_response_item(response_item(&message)).is_err());
}

#[test]
fn query_response_rejects_repetitions_of_each_singleton_table_283_member() {
    let singleton_items = [
        (
            QUERY_RESPONSE_TAGS[2],
            Value::text_string("vendor".to_owned()),
        ),
        (QUERY_RESPONSE_TAGS[3], Value::structure(structure([]))),
        (QUERY_RESPONSE_TAGS[12], Value::structure(structure([]))),
        (QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
    ];
    for (tag, value) in singleton_items {
        let message = response_message(
            QUERY_OPERATION,
            0,
            None,
            None,
            Some(structure([
                item(tag, value),
                item(tag, Value::structure(structure([]))),
                item(QUERY_RESPONSE_TAGS[13], Value::structure(structure([]))),
            ])),
        );
        assert!(QueryResponse::try_from_response_item(response_item(&message)).is_err());
    }
}

#[test]
fn kmip30_query_operations_response_does_not_require_storage_masks() {
    let version = item(
        0x0042_0069,
        Value::structure(structure([
            item(0x0042_006a, Value::integer(3)),
            item(0x0042_006b, Value::integer(0)),
        ])),
    );
    let header = item(
        0x0042_007a,
        Value::structure(structure([
            version,
            item(0x0042_0092, Value::date_time(1_794_268_800)),
        ])),
    );
    let payload = item(
        0x0042_007c,
        Value::structure(structure([
            item(0x0042_005c, Value::enumeration(18)),
            item(0x0042_005c, Value::enumeration(2)),
        ])),
    );
    let batch = item(
        0x0042_000f,
        Value::structure(structure([
            item(0x0042_005c, Value::enumeration(QUERY_OPERATION)),
            item(0x0042_007f, Value::enumeration(0)),
            payload,
        ])),
    );
    let message = crate::ResponseMessage::try_from_ttlv(structure([header, batch]))
        .expect("valid KMIP 3.0 response framing");
    let response = QueryResponse::try_from_response_item(response_item(&message))
        .expect("the Query Operations response does not include masks");
    assert_eq!(response.response_field_count(), 2);
    assert!(response.protection_storage_masks().is_none());
}
