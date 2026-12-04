//! Explicit request-payload schema identities and borrowed Structure checks.

use kmipkit_ttlv::{ItemType, StructureView};

use super::{
    ValidationCode, ValidationIssue, ValidationPath, ValidationReport, ValidationSeverity,
    ValidationSourceRef,
};

#[path = "schemas_generated.rs"]
mod generated;

pub use generated::RequestPayloadSchema;

pub(super) const TYPE_STRUCTURE: u16 = 1 << 0;
pub(super) const TYPE_INTEGER: u16 = 1 << 1;
pub(super) const TYPE_LONG_INTEGER: u16 = 1 << 2;
pub(super) const TYPE_BIG_INTEGER: u16 = 1 << 3;
pub(super) const TYPE_ENUMERATION: u16 = 1 << 4;
pub(super) const TYPE_BOOLEAN: u16 = 1 << 5;
pub(super) const TYPE_TEXT_STRING: u16 = 1 << 6;
pub(super) const TYPE_BYTE_STRING: u16 = 1 << 7;
pub(super) const TYPE_DATE_TIME: u16 = 1 << 8;
pub(super) const TYPE_INTERVAL: u16 = 1 << 9;
pub(super) const TYPE_DATE_TIME_EXTENDED: u16 = 1 << 10;
pub(super) const TYPE_IDENTIFIER: u16 = 1 << 11;
pub(super) const TYPE_REFERENCE: u16 = 1 << 12;
pub(super) const TYPE_NAME_REFERENCE: u16 = 1 << 13;

/// Explicitly identifies the schema to use for generic TTLV validation.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ValidationSchema {
    /// A KMIP 2.1 client Request Payload schema.
    RequestPayload(RequestPayloadSchema),
    /// A reusable nested KMIP 2.1 Structure schema.
    Nested(NestedStructureSchema),
    /// A known but unsupported or future schema identity.
    Unsupported,
}

#[derive(Clone, Copy)]
pub(super) enum FieldTag {
    Exact(u32),
    ManagedObject,
}

#[derive(Clone, Copy)]
pub(super) struct FieldDescriptor {
    pub(super) rule_id: &'static str,
    pub(super) name: &'static str,
    pub(super) tag: FieldTag,
    pub(super) types: u16,
    pub(super) min_count: usize,
    pub(super) max_count: Option<usize>,
    pub(super) nested_schema: Option<NestedStructureSchema>,
}

const fn kmip30_unique_identifier_field(rule_id: &'static str) -> FieldDescriptor {
    FieldDescriptor {
        rule_id,
        name: "Unique Identifier",
        tag: FieldTag::Exact(0x0042_0094),
        types: KMIP30_UID_TYPES,
        min_count: 1,
        max_count: Some(1),
        nested_schema: None,
    }
}

const fn cryptographic_parameters_field(rule_id: &'static str) -> FieldDescriptor {
    FieldDescriptor {
        rule_id,
        name: "Cryptographic Parameters",
        tag: FieldTag::Exact(0x0042_002B),
        types: TYPE_STRUCTURE,
        min_count: 0,
        max_count: Some(1),
        nested_schema: Some(NestedStructureSchema::CryptographicParameters),
    }
}

const fn optional_nested_field(
    rule_id: &'static str,
    name: &'static str,
    tag: u32,
    nested_schema: NestedStructureSchema,
) -> FieldDescriptor {
    FieldDescriptor {
        rule_id,
        name,
        tag: FieldTag::Exact(tag),
        types: TYPE_STRUCTURE,
        min_count: 0,
        max_count: Some(1),
        nested_schema: Some(nested_schema),
    }
}

/// Explicit identity for a reusable nested KMIP 2.1 Structure schema.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum NestedStructureSchema {
    /// The §7.7 Constraints Structure and its known children.
    Constraints,
    /// One §7.6 Constraint structure.
    Constraint,
    /// The §7.24 Object Types Structure.
    ObjectTypes,
    /// The §7.23 Object Groups Structure.
    ObjectGroups,
    /// The §5.1 Attributes Structure with tag-selected attribute values.
    Attributes,
    /// The §7.11 Defaults Information Structure.
    DefaultsInformation,
    /// One §7.22 Object Defaults structure.
    ObjectDefaults,
    /// The §4.16 Cryptographic Parameters attribute structure.
    CryptographicParameters,
    /// The §7.12 Derivation Parameters structure.
    DerivationParameters,
    /// The §7.18 Key Wrapping Specification structure.
    KeyWrappingSpecification,
    /// The §3.3 Encryption Key Information structure.
    EncryptionKeyInformation,
    /// The §3.3 MAC/Signature Key Information structure.
    MacSignatureKeyInformation,
    /// The §7.35 Rights structure containing repeatable Right structures.
    Rights,
    /// One §7.34 Right structure.
    Right,
    /// The §7.40 Usage Limits structure.
    UsageLimits,
    /// The §7.21 Objects structure containing Unique Identifiers.
    Objects,
    /// The §7.25 Operations structure containing Operation enumerations.
    Operations,
    /// The §5.6 Current Attribute wrapper around one attribute Item.
    CurrentAttribute,
    /// The §5.7 New Attribute wrapper around one attribute Item.
    NewAttribute,
    /// The §2.1 Certificate object structure.
    Certificate,
    /// The §2.2 Certificate Request object structure.
    CertificateRequest,
    /// The §7.1 Asynchronous Correlation Values structure.
    AsynchronousCorrelationValues,
    /// The §7.39 Ticket structure.
    Ticket,
    /// The §9.16 Protocol Version structure.
    ProtocolVersion,
    /// The §4.47 Revocation Reason structure.
    RevocationReason,
    /// The §7.27 PKCS#11 Input Parameters structure.
    Pkcs11InputParameters,
    /// The §7.28 PKCS#11 Interface structure.
    Pkcs11Interface,
    /// The §3.1 Key Block structure shared by managed cryptographic objects.
    KeyBlock,
    /// The §3.2 Key Value structure containing Key Material and optional Attributes.
    KeyValue,
    /// The §3.3 Key Wrapping Data structure.
    KeyWrappingData,
    /// The §2.3 Opaque Object structure.
    OpaqueObject,
    /// The §2.4 PGP Key managed-object structure.
    PgpKey,
    /// The §2.7 Secret Data managed-object structure.
    SecretData,
    /// The §2.8 Split Key managed-object structure and conditional fields.
    SplitKey,
}

#[derive(Clone, Copy)]
pub(super) struct RequestSchemaDescriptor {
    pub(super) source: &'static str,
    pub(super) fields: &'static [FieldDescriptor],
}

/// Validates a borrowed Structure against an explicitly selected schema.
///
/// With `None`, validation is limited to the generic TTLV model already
/// enforced by `kmipkit-ttlv`. Unknown fields in a known schema are retained
/// and are not rejected solely because the selected descriptor does not
/// recognize them.
#[must_use]
pub fn validate_structure(
    structure: &StructureView<'_>,
    schema: Option<ValidationSchema>,
) -> ValidationReport {
    validate_structure_core(structure, schema, None)
}

/// Compatibility mode for legacy `Object Group` (`0x0042_0056`) fields
/// when validating KMIP 3.0 `Object Groups` (`0x0042_0166`) structures.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Kmip30GroupCompatibility {
    /// Standard KMIP 3.0 behavior: require `Group Link` (`Reference` or
    /// `NameReference`) and reject legacy `Object Group` (`0x0042_0056`).
    #[default]
    Standard,
    /// Explicit compatibility mode permitting legacy `Object Group`
    /// (`0x0042_0056`) alongside or instead of `Group Link`.
    AllowLegacyObjectGroup,
}

fn validate_structure_core(
    structure: &StructureView<'_>,
    schema: Option<ValidationSchema>,
    version: Option<crate::ProtocolVersion>,
) -> ValidationReport {
    validate_structure_core_with_group_compatibility(
        structure,
        schema,
        version,
        Kmip30GroupCompatibility::Standard,
    )
}

fn validate_structure_core_with_group_compatibility(
    structure: &StructureView<'_>,
    schema: Option<ValidationSchema>,
    version: Option<crate::ProtocolVersion>,
    group_compat: Kmip30GroupCompatibility,
) -> ValidationReport {
    let Some(schema) = schema else {
        return ValidationReport::default();
    };

    let request_payload_schema = match schema {
        ValidationSchema::RequestPayload(request_schema) => {
            let Some(descriptor) = generated::descriptor(request_schema) else {
                return unsupported_schema_report();
            };
            (request_schema, descriptor)
        }
        ValidationSchema::Nested(nested_schema) => {
            return super::nested::validate_nested_structure_for_version(
                structure,
                nested_schema,
                version,
                group_compat,
            );
        }
        ValidationSchema::Unsupported => return unsupported_schema_report(),
    };

    let (request_schema, descriptor) = request_payload_schema;
    let mut report = validate_structure_with_descriptor_and_prefix_for_version(
        structure,
        &descriptor,
        &ValidationPath::root().field("Request Payload"),
        version,
        group_compat,
    );
    if matches!(
        request_schema,
        RequestPayloadSchema::Encrypt | RequestPayloadSchema::Decrypt
    ) && let Err(member) = crate::cryptographic_parameters::validate_gcm_request(structure)
    {
        push_gcm_parameter_issue(&mut report, member);
    }
    if request_schema == RequestPayloadSchema::Locate {
        for attributes in structure
            .children()
            .iter()
            .filter(|item| item.tag().raw() == 0x0042_0125)
            .filter_map(kmipkit_ttlv::Item::as_structure)
        {
            super::nested::validate_attribute_cardinality(
                attributes.children(),
                &ValidationPath::root()
                    .field("Request Payload")
                    .field("Attributes"),
                &mut report,
                true,
            );
        }
    }
    if request_schema == RequestPayloadSchema::DeriveKey {
        report.append(super::nested::validate_derive_key_conditions(structure));
    }
    if request_schema == RequestPayloadSchema::SetEndpointRole {
        for (index, item) in structure.children().iter().enumerate() {
            let raw = item.tag().raw();
            if raw != 0x0042_0151 && raw != 0x0042_009E && !matches!(raw, 0x0054_0000..=0x0054_FFFF)
            {
                report.push(ValidationIssue::new(
                    ValidationCode::new("PAYLOAD-RULE-R301"),
                    ValidationPath::root().field("Request Payload").index(index),
                    ValidationSeverity::Error,
                    ValidationSourceRef::Oasis {
                        document: "KMIP v2.1",
                        reference: "§6.1.54, Table 331",
                    },
                ));
            }
        }
    }
    if version.is_none()
        && request_schema == RequestPayloadSchema::Revoke
        && !structure
            .children()
            .iter()
            .any(|item| item.tag().raw() == 0x0042_0081)
    {
        report.push(ValidationIssue::new(
            ValidationCode::new("PAYLOAD-RULE-R143"),
            ValidationPath::root()
                .field("Request Payload")
                .field("Revocation Reason"),
            ValidationSeverity::Error,
            ValidationSourceRef::Oasis {
                document: "KMIP v2.1",
                reference: "§6.1.44",
            },
        ));
    }
    report
}

pub(super) fn push_gcm_parameter_issue(report: &mut ValidationReport, member: &'static str) {
    report.push(ValidationIssue::new(
        ValidationCode::new(if member == "IV Length" {
            "PAYLOAD-RULE-R219"
        } else {
            "PAYLOAD-RULE-R220"
        }),
        ValidationPath::root()
            .field("Request Payload")
            .field("Cryptographic Parameters")
            .field(member),
        ValidationSeverity::Error,
        ValidationSourceRef::Oasis {
            document: "KMIP v2.1",
            reference: "§4.16, Table 59",
        },
    ));
}

const KMIP30_UID_TYPES: u16 =
    TYPE_IDENTIFIER | TYPE_ENUMERATION | TYPE_INTEGER | TYPE_REFERENCE | TYPE_NAME_REFERENCE;

pub(super) static SET_ENDPOINT_ROLE_FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
    rule_id: "PAYLOAD-RULE-R300",
    name: "Endpoint Role",
    tag: FieldTag::Exact(0x0042_0151),
    types: TYPE_ENUMERATION,
    min_count: 1,
    max_count: Some(1),
    nested_schema: None,
}];

static CREATE_GROUP_FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
    rule_id: "PAYLOAD-RULE-R302",
    name: "Attributes",
    tag: FieldTag::Exact(0x0042_0125),
    types: TYPE_STRUCTURE,
    min_count: 1,
    max_count: Some(1),
    nested_schema: Some(NestedStructureSchema::Attributes),
}];

static OBLITERATE_FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
    rule_id: "PAYLOAD-RULE-R303",
    name: "Unique Identifier",
    tag: FieldTag::Exact(0x0042_0094),
    types: KMIP30_UID_TYPES,
    min_count: 1,
    max_count: Some(1),
    nested_schema: None,
}];

static CREATE_USER_FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
    rule_id: "PAYLOAD-RULE-R304",
    name: "Attributes",
    tag: FieldTag::Exact(0x0042_0125),
    types: TYPE_STRUCTURE,
    min_count: 1,
    max_count: Some(1),
    nested_schema: Some(NestedStructureSchema::Attributes),
}];

static DEACTIVATE_FIELDS: &[FieldDescriptor] = &[
    FieldDescriptor {
        rule_id: "PAYLOAD-RULE-R305",
        name: "Unique Identifier",
        tag: FieldTag::Exact(0x0042_0094),
        types: KMIP30_UID_TYPES,
        min_count: 1,
        max_count: Some(1),
        nested_schema: None,
    },
    FieldDescriptor {
        rule_id: "PAYLOAD-RULE-R306",
        name: "Deactivation Reason",
        tag: FieldTag::Exact(0x0042_01B8),
        types: TYPE_STRUCTURE,
        min_count: 0,
        max_count: Some(1),
        nested_schema: None,
    },
    FieldDescriptor {
        rule_id: "PAYLOAD-RULE-R307",
        name: "Deactivation Date",
        tag: FieldTag::Exact(0x0042_002F),
        types: TYPE_DATE_TIME,
        min_count: 0,
        max_count: Some(1),
        nested_schema: None,
    },
];

static ENCAPSULATE_FIELDS: &[FieldDescriptor] = &[
    kmip30_unique_identifier_field("PAYLOAD-RULE-R308"),
    cryptographic_parameters_field("PAYLOAD-RULE-R309"),
    FieldDescriptor {
        rule_id: "PAYLOAD-RULE-R310",
        name: "Attributes",
        tag: FieldTag::Exact(0x0042_0125),
        types: TYPE_STRUCTURE,
        min_count: 0,
        max_count: Some(1),
        nested_schema: Some(NestedStructureSchema::Attributes),
    },
];

static DECAPSULATE_FIELDS: &[FieldDescriptor] = &[
    kmip30_unique_identifier_field("PAYLOAD-RULE-R311"),
    cryptographic_parameters_field("PAYLOAD-RULE-R312"),
    FieldDescriptor {
        rule_id: "PAYLOAD-RULE-R313",
        name: "Data",
        tag: FieldTag::Exact(0x0042_00C2),
        types: TYPE_BYTE_STRING,
        min_count: 1,
        max_count: Some(1),
        nested_schema: None,
    },
    FieldDescriptor {
        rule_id: "PAYLOAD-RULE-R314",
        name: "Attributes",
        tag: FieldTag::Exact(0x0042_0125),
        types: TYPE_STRUCTURE,
        min_count: 0,
        max_count: Some(1),
        nested_schema: Some(NestedStructureSchema::Attributes),
    },
];

static REKEY_KEY_PAIR_V30_FIELDS: &[FieldDescriptor] = &[
    kmip30_unique_identifier_field("PAYLOAD-RULE-R156"),
    FieldDescriptor {
        rule_id: "PAYLOAD-RULE-R157",
        name: "Offset",
        tag: FieldTag::Exact(0x0042_0058),
        types: TYPE_INTERVAL,
        min_count: 0,
        max_count: Some(1),
        nested_schema: None,
    },
    optional_nested_field(
        "PAYLOAD-RULE-R158",
        "Common Attributes",
        0x0042_0126,
        NestedStructureSchema::Attributes,
    ),
    optional_nested_field(
        "PAYLOAD-RULE-R159",
        "Private Key Attributes",
        0x0042_0127,
        NestedStructureSchema::Attributes,
    ),
    optional_nested_field(
        "PAYLOAD-RULE-R160",
        "Public Key Attributes",
        0x0042_0128,
        NestedStructureSchema::Attributes,
    ),
    FieldDescriptor {
        rule_id: "PAYLOAD-RULE-R161",
        name: "Common Protection Storage Masks",
        tag: FieldTag::Exact(0x0042_0163),
        types: TYPE_STRUCTURE,
        min_count: 0,
        max_count: Some(1),
        nested_schema: None,
    },
    FieldDescriptor {
        rule_id: "PAYLOAD-RULE-R162",
        name: "Private Protection Storage Masks",
        tag: FieldTag::Exact(0x0042_0164),
        types: TYPE_STRUCTURE,
        min_count: 0,
        max_count: Some(1),
        nested_schema: None,
    },
    FieldDescriptor {
        rule_id: "PAYLOAD-RULE-R163",
        name: "Public Protection Storage Masks",
        tag: FieldTag::Exact(0x0042_0165),
        types: TYPE_STRUCTURE,
        min_count: 0,
        max_count: Some(1),
        nested_schema: None,
    },
];

/// Validates a borrowed Structure against an explicitly selected schema and
/// target KMIP protocol version (2.0, 2.1, or 3.0).
#[must_use]
pub fn validate_structure_for_version(
    structure: &StructureView<'_>,
    schema: Option<ValidationSchema>,
    version: crate::ProtocolVersion,
) -> ValidationReport {
    validate_structure_for_version_with_group_compatibility(
        structure,
        schema,
        version,
        Kmip30GroupCompatibility::Standard,
    )
}

/// Validates a borrowed Structure against an explicitly selected schema,
/// target KMIP protocol version, and explicit KMIP 3.0 group compatibility mode.
#[must_use]
pub fn validate_structure_for_version_with_group_compatibility(
    structure: &StructureView<'_>,
    schema: Option<ValidationSchema>,
    version: crate::ProtocolVersion,
    group_compat: Kmip30GroupCompatibility,
) -> ValidationReport {
    let Some(schema) = schema else {
        return ValidationReport::default();
    };
    let mut version_report = ValidationReport::default();
    if version.is_catalogued() && matches!(schema, ValidationSchema::RequestPayload(_)) {
        validate_version_tags(
            structure,
            version,
            &ValidationPath::root().field("Request Payload"),
            &mut version_report,
        );
    }
    if matches!(
        schema,
        ValidationSchema::RequestPayload(RequestPayloadSchema::RekeyKeyPair)
    ) && version.major() >= 3
    {
        let descriptor = RequestSchemaDescriptor {
            source: "§6.1.51",
            fields: REKEY_KEY_PAIR_V30_FIELDS,
        };
        let mut report = validate_structure_with_descriptor_and_prefix_for_version(
            structure,
            &descriptor,
            &ValidationPath::root().field("Request Payload"),
            Some(version),
            group_compat,
        );
        validate_identifier_types_for_version(
            structure,
            version,
            Some(RequestPayloadSchema::RekeyKeyPair),
            &ValidationPath::root().field("Request Payload"),
            true,
            &mut report,
        );
        for item in structure.children() {
            let name = match item.tag().raw() {
                0x0042_0066 => "Private Key Unique Identifier",
                0x0042_0160..=0x0042_0162 => "Protection Storage Masks",
                _ => continue,
            };
            report.push(ValidationIssue::new(
                ValidationCode::new("PAYLOAD-RULE-R156"),
                ValidationPath::root().field("Request Payload").field(name),
                ValidationSeverity::Error,
                ValidationSourceRef::Oasis {
                    document: "KMIP v3.0",
                    reference: "§6.1.54, Table 419",
                },
            ));
        }
        report.append(version_report);
        return report;
    }

    let mut report = validate_structure_core_with_group_compatibility(
        structure,
        Some(schema),
        Some(version),
        group_compat,
    );
    report.append(version_report);
    if let ValidationSchema::RequestPayload(request_schema) = schema {
        apply_version_request_rules(structure, request_schema, version, &mut report);
    }
    report
}

/// Validates a borrowed Request Payload Structure by numeric KMIP operation
/// code and target KMIP protocol version, including KMIP 3.0 operations.
#[must_use]
pub fn validate_operation_payload_for_version(
    operation: u32,
    structure: &StructureView<'_>,
    version: crate::ProtocolVersion,
) -> ValidationReport {
    validate_operation_payload_for_version_with_group_compatibility(
        operation,
        structure,
        version,
        Kmip30GroupCompatibility::Standard,
    )
}

/// Validates a borrowed Request Payload Structure by numeric KMIP operation
/// code, target KMIP protocol version, and explicit KMIP 3.0 group compatibility.
#[must_use]
pub fn validate_operation_payload_for_version_with_group_compatibility(
    operation: u32,
    structure: &StructureView<'_>,
    version: crate::ProtocolVersion,
    group_compat: Kmip30GroupCompatibility,
) -> ValidationReport {
    let mut gate_report = ValidationReport::default();
    if let Err(err) = crate::VersionGate::validate_operation(version, operation) {
        let document = match version {
            crate::ProtocolVersion::V2_0 => "KMIP v2.0",
            crate::ProtocolVersion::V2_1 => "KMIP v2.1",
            crate::ProtocolVersion::V3_0 => "KMIP v3.0",
            _ => "KMIP",
        };
        let reference = match err {
            crate::VersionGateError::OperationNotSupportedInVersion { .. } => "§6.1",
            _ => "§11",
        };
        gate_report.push(ValidationIssue::new(
            ValidationCode::new("PAYLOAD-POLICY-P006"),
            ValidationPath::root().field("Operation"),
            ValidationSeverity::Error,
            ValidationSourceRef::Oasis {
                document,
                reference,
            },
        ));
    }
    if let Some(schema) = request_schema_for_operation_code(operation) {
        gate_report.append(validate_structure_for_version_with_group_compatibility(
            structure,
            Some(ValidationSchema::RequestPayload(schema)),
            version,
            group_compat,
        ));
        return gate_report;
    }
    let descriptor = match operation {
        0x0000_003C => RequestSchemaDescriptor {
            source: "§6.1.12",
            fields: CREATE_GROUP_FIELDS,
        },
        0x0000_003D => RequestSchemaDescriptor {
            source: "§6.1.41",
            fields: OBLITERATE_FIELDS,
        },
        0x0000_003E => RequestSchemaDescriptor {
            source: "§6.1.15",
            fields: CREATE_USER_FIELDS,
        },
        0x0000_003F => {
            gate_report.append(validate_create_credential_payload(structure, version));
            return gate_report;
        }
        0x0000_0040 => RequestSchemaDescriptor {
            source: "§6.1.14",
            fields: DEACTIVATE_FIELDS,
        },
        0x0000_0041 => RequestSchemaDescriptor {
            source: "§6.1.22",
            fields: ENCAPSULATE_FIELDS,
        },
        0x0000_0042 => RequestSchemaDescriptor {
            source: "§6.1.16",
            fields: DECAPSULATE_FIELDS,
        },
        _ => return gate_report,
    };
    let mut report = validate_structure_with_descriptor(structure, &descriptor);
    validate_identifier_types_for_version(
        structure,
        version,
        None,
        &ValidationPath::root().field("Request Payload"),
        true,
        &mut report,
    );
    if version.is_catalogued() {
        validate_version_tags(
            structure,
            version,
            &ValidationPath::root().field("Request Payload"),
            &mut report,
        );
    }
    gate_report.append(report);
    gate_report
}

fn validate_create_credential_payload(
    structure: &StructureView<'_>,
    version: crate::ProtocolVersion,
) -> ValidationReport {
    let prefix = ValidationPath::root().field("Request Payload");
    let mut report = ValidationReport::default();
    let children = structure.children();
    if children.len() != 3 {
        report.push(ValidationIssue::new(
            ValidationCode::new("PAYLOAD-RULE-R315"),
            prefix,
            ValidationSeverity::Error,
            ValidationSourceRef::Oasis {
                document: "KMIP v3.0",
                reference: "§6.1.11",
            },
        ));
        return report;
    }
    if children[0].tag().raw() != 0x0042_0024 || children[0].item_type() != ItemType::Enumeration {
        report.push(ValidationIssue::new(
            ValidationCode::new("PAYLOAD-RULE-R315"),
            prefix.clone().field("Credential Type"),
            ValidationSeverity::Error,
            ValidationSourceRef::Oasis {
                document: "KMIP v3.0",
                reference: "§6.1.11",
            },
        ));
    }
    if children[1].tag().raw() != 0x0042_0125 || children[1].item_type() != ItemType::Structure {
        report.push(ValidationIssue::new(
            ValidationCode::new("PAYLOAD-RULE-R316"),
            prefix.clone().field("Attributes"),
            ValidationSeverity::Error,
            ValidationSourceRef::Oasis {
                document: "KMIP v3.0",
                reference: "§6.1.11",
            },
        ));
    } else {
        children[1].with_value(|value| {
            if let kmipkit_ttlv::ValueView::Structure(attrs) = value {
                report.append(super::nested::validate_nested_with_prefix(
                    &attrs,
                    NestedStructureSchema::Attributes,
                    &prefix.clone().field("Attributes"),
                ));
            }
        });
    }
    let valid_credential_object = matches!(
        children[2].tag().raw(),
        0x0042_01A1 | 0x0042_01A6 | 0x0042_01A7 | 0x0042_01AF | 0x0042_0013
    ) && children[2].item_type() == ItemType::Structure;
    if !valid_credential_object {
        report.push(ValidationIssue::new(
            ValidationCode::new("PAYLOAD-RULE-R317"),
            prefix.field("Credential Object"),
            ValidationSeverity::Error,
            ValidationSourceRef::Oasis {
                document: "KMIP v3.0",
                reference: "§6.1.11",
            },
        ));
    }
    validate_identifier_types_for_version(
        structure,
        version,
        None,
        &ValidationPath::root().field("Request Payload"),
        true,
        &mut report,
    );
    if version.is_catalogued() {
        validate_version_tags(
            structure,
            version,
            &ValidationPath::root().field("Request Payload"),
            &mut report,
        );
    }
    report
}

fn apply_version_request_rules(
    structure: &StructureView<'_>,
    request_schema: RequestPayloadSchema,
    version: crate::ProtocolVersion,
    report: &mut ValidationReport,
) {
    let prefix = ValidationPath::root().field("Request Payload");
    validate_identifier_types_for_version(
        structure,
        version,
        Some(request_schema),
        &prefix,
        true,
        report,
    );
    if version.major() < 3 {
        if request_schema == RequestPayloadSchema::Revoke
            && !structure
                .children()
                .iter()
                .any(|item| item.tag().raw() == 0x0042_0081)
        {
            report.push(ValidationIssue::new(
                ValidationCode::new("PAYLOAD-RULE-R143"),
                prefix.clone().field("Revocation Reason"),
                ValidationSeverity::Error,
                ValidationSourceRef::Oasis {
                    document: "KMIP v2.1",
                    reference: "§6.1.44",
                },
            ));
        }
        if request_schema == RequestPayloadSchema::Query
            && (version.major(), version.minor()) == (2, 0)
            && structure
                .children()
                .iter()
                .any(|item| item.tag().raw() == 0x0042_0166)
        {
            report.push(ValidationIssue::new(
                ValidationCode::new("PAYLOAD-RULE-R134"),
                prefix.field("Object Groups"),
                ValidationSeverity::Error,
                ValidationSourceRef::Oasis {
                    document: "KMIP v2.0",
                    reference: "§6.1.40",
                },
            ));
        }
        return;
    }

    if request_schema == RequestPayloadSchema::Query
        && structure
            .children()
            .iter()
            .any(|item| item.tag().raw() == 0x0042_0166)
    {
        report.push(ValidationIssue::new(
            ValidationCode::new("PAYLOAD-RULE-R134"),
            prefix.clone().field("Object Groups"),
            ValidationSeverity::Error,
            ValidationSourceRef::Oasis {
                document: "KMIP v3.0",
                reference: "§6.1.48",
            },
        ));
    }
    if kmip30_requires_unique_identifier(request_schema)
        && !structure
            .children()
            .iter()
            .any(|item| item.tag().raw() == 0x0042_0094)
    {
        report.push(ValidationIssue::new(
            ValidationCode::new("PAYLOAD-POLICY-P005"),
            prefix.clone().field("Unique Identifier"),
            ValidationSeverity::Error,
            ValidationSourceRef::Oasis {
                document: "KMIP v3.0",
                reference: "§4.68",
            },
        ));
    }
    if request_schema == RequestPayloadSchema::CreateKeyPair {
        validate_kmip30_single_optional_field(
            structure,
            0x0042_01C6,
            ItemType::ByteString,
            "PAYLOAD-RULE-R318",
            &prefix.clone().field("Seed"),
            "§6.1.13",
            report,
        );
    }
    if request_schema == RequestPayloadSchema::Locate {
        validate_kmip30_single_optional_field(
            structure,
            0x0042_019F,
            ItemType::Integer,
            "PAYLOAD-RULE-R319",
            &prefix.field("Object Class Mask"),
            "§6.1.34",
            report,
        );
    }
}

fn validate_version_tags(
    structure: &StructureView<'_>,
    version: crate::ProtocolVersion,
    path: &ValidationPath,
    report: &mut ValidationReport,
) {
    let document = match version {
        crate::ProtocolVersion::V2_0 => "KMIP v2.0",
        crate::ProtocolVersion::V2_1 => "KMIP v2.1",
        crate::ProtocolVersion::V3_0 => "KMIP v3.0",
        _ => "KMIP",
    };
    for (index, item) in structure.children().iter().enumerate() {
        let raw = item.tag().raw();
        if matches!(raw, 0x0054_0000..=0x0054_FFFF) {
            continue;
        }
        if crate::VersionGate::validate_tag(version, raw).is_err() {
            report.push(ValidationIssue::new(
                ValidationCode::new("PAYLOAD-POLICY-P006"),
                path.clone().index(index),
                ValidationSeverity::Error,
                ValidationSourceRef::Oasis {
                    document,
                    reference: "§11.58, Table 605",
                },
            ));
        }
        if matches!(raw, 0x0042_009E | 0x0042_005A | 0x0042_005B) {
            continue;
        }
        if let Some(nested) = item.as_structure() {
            validate_version_tags(&nested, version, &path.clone().index(index), report);
        }
    }
}

fn validate_kmip30_single_optional_field(
    structure: &StructureView<'_>,
    tag: u32,
    expected_type: ItemType,
    rule_id: &'static str,
    path: &ValidationPath,
    reference: &'static str,
    report: &mut ValidationReport,
) {
    let mut count = 0usize;
    for item in structure.children() {
        if item.tag().raw() == tag {
            count += 1;
            if item.item_type() != expected_type || count > 1 {
                report.push(ValidationIssue::new(
                    ValidationCode::new(rule_id),
                    path.clone(),
                    ValidationSeverity::Error,
                    ValidationSourceRef::Oasis {
                        document: "KMIP v3.0",
                        reference,
                    },
                ));
            }
        }
    }
}

const fn is_semantic_object_identifier_tag(tag: u32) -> bool {
    matches!(
        tag,
        0x0042_0094 // Unique Identifier
            | 0x0042_0066 // Private Key Unique Identifier
            | 0x0042_006F // Public Key Unique Identifier
            | 0x0042_0076 // Replaced Unique Identifier
            | 0x0042_0139 // Certificate Request Unique Identifier
            | 0x0042_004C // Linked Object Identifier
            | 0x0042_0190 // Certificate Link
            | 0x0042_0191 // Child Link
            | 0x0042_0192 // Derivation Base Object Link
            | 0x0042_0193 // Derived Object Link
            | 0x0042_0194 // Next Link
            | 0x0042_0195 // Parent Link
            | 0x0042_0196 // PKCS#12 Certificate Link
            | 0x0042_0197 // PKCS#12 Password Link
            | 0x0042_0198 // Previous Link
            | 0x0042_0199 // Private Key Link
            | 0x0042_019A // Public Key Link
            | 0x0042_019B // Replaced Object Link
            | 0x0042_019C // Replacement Object Link
            | 0x0042_019D // Wrapping Key Link
            | 0x0042_01A0 // Credential Link
            | 0x0042_01A5 // Password Link
            | 0x0042_01B3 // Group Link
            | 0x0042_01B4 // Split Key Base Link
            | 0x0042_01B5 // Joined Split Key Parts Link
            | 0x0042_01BC // Certificate Request Link
    )
}

fn validate_identifier_types_for_version(
    structure: &StructureView<'_>,
    version: crate::ProtocolVersion,
    request_schema: Option<RequestPayloadSchema>,
    path: &ValidationPath,
    is_root_payload: bool,
    report: &mut ValidationReport,
) {
    for (index, item) in structure.children().iter().enumerate() {
        let raw = item.tag().raw();
        if matches!(
            raw,
            0x0042_009E | 0x0042_005A | 0x0042_005B | 0x0054_0000..=0x0054_FFFF
        ) {
            continue;
        }
        let child_path = path.clone().index(index);
        if is_semantic_object_identifier_tag(raw) {
            let invalid_wire_type = if version.major() >= 3 {
                item.item_type() == ItemType::TextString
            } else {
                matches!(
                    item.item_type(),
                    ItemType::Identifier | ItemType::Reference | ItemType::NameReference
                )
            };
            let invalid_placeholder = item.item_type() == ItemType::Enumeration
                && ((is_root_payload
                    && version.major() < 3
                    && request_schema == Some(RequestPayloadSchema::DeriveKey))
                    || (!is_root_payload && request_schema == Some(RequestPayloadSchema::Locate)));
            if invalid_wire_type || invalid_placeholder {
                report.push(ValidationIssue::new(
                    ValidationCode::new("PAYLOAD-POLICY-P005"),
                    child_path.clone().field("Unique Identifier"),
                    ValidationSeverity::Error,
                    ValidationSourceRef::Oasis {
                        document: if version.major() >= 3 {
                            "KMIP v3.0"
                        } else {
                            "KMIP v2.1"
                        },
                        reference: "§4.68",
                    },
                ));
            }
        }
        if let Some(nested) = item.as_structure() {
            validate_identifier_types_for_version(
                &nested,
                version,
                request_schema,
                &child_path,
                false,
                report,
            );
        }
    }
}

const fn kmip30_requires_unique_identifier(schema: RequestPayloadSchema) -> bool {
    matches!(
        schema,
        RequestPayloadSchema::Rekey
            | RequestPayloadSchema::RekeyKeyPair
            | RequestPayloadSchema::Recertify
            | RequestPayloadSchema::ObtainLease
            | RequestPayloadSchema::GetAttributeList
            | RequestPayloadSchema::AddAttribute
            | RequestPayloadSchema::ModifyAttribute
            | RequestPayloadSchema::DeleteAttribute
            | RequestPayloadSchema::AdjustAttribute
            | RequestPayloadSchema::SetAttribute
            | RequestPayloadSchema::Get
            | RequestPayloadSchema::GetAttributes
            | RequestPayloadSchema::Export
            | RequestPayloadSchema::GetUsageAllocation
            | RequestPayloadSchema::Activate
            | RequestPayloadSchema::Revoke
            | RequestPayloadSchema::Destroy
            | RequestPayloadSchema::Archive
            | RequestPayloadSchema::Recover
            | RequestPayloadSchema::Check
            | RequestPayloadSchema::Encrypt
            | RequestPayloadSchema::Decrypt
            | RequestPayloadSchema::Sign
            | RequestPayloadSchema::SignatureVerify
            | RequestPayloadSchema::Mac
            | RequestPayloadSchema::MacVerify
    )
}

const fn request_schema_for_operation_code(operation: u32) -> Option<RequestPayloadSchema> {
    Some(match operation {
        0x0000_0001 => RequestPayloadSchema::Create,
        0x0000_0002 => RequestPayloadSchema::CreateKeyPair,
        0x0000_0003 => RequestPayloadSchema::Register,
        0x0000_0004 => RequestPayloadSchema::Rekey,
        0x0000_0005 => RequestPayloadSchema::DeriveKey,
        0x0000_0006 => RequestPayloadSchema::Certify,
        0x0000_0007 => RequestPayloadSchema::Recertify,
        0x0000_0008 => RequestPayloadSchema::Locate,
        0x0000_0009 => RequestPayloadSchema::Check,
        0x0000_000A => RequestPayloadSchema::Get,
        0x0000_000B => RequestPayloadSchema::GetAttributes,
        0x0000_000C => RequestPayloadSchema::GetAttributeList,
        0x0000_000D => RequestPayloadSchema::AddAttribute,
        0x0000_000E => RequestPayloadSchema::ModifyAttribute,
        0x0000_000F => RequestPayloadSchema::DeleteAttribute,
        0x0000_0010 => RequestPayloadSchema::ObtainLease,
        0x0000_0011 => RequestPayloadSchema::GetUsageAllocation,
        0x0000_0012 => RequestPayloadSchema::Activate,
        0x0000_0013 => RequestPayloadSchema::Revoke,
        0x0000_0014 => RequestPayloadSchema::Destroy,
        0x0000_0015 => RequestPayloadSchema::Archive,
        0x0000_0016 => RequestPayloadSchema::Recover,
        0x0000_0017 => RequestPayloadSchema::Validate,
        0x0000_0018 => RequestPayloadSchema::Query,
        0x0000_0019 => RequestPayloadSchema::Cancel,
        0x0000_001A => RequestPayloadSchema::Poll,
        0x0000_001D => RequestPayloadSchema::RekeyKeyPair,
        0x0000_001E => RequestPayloadSchema::DiscoverVersions,
        0x0000_001F => RequestPayloadSchema::Encrypt,
        0x0000_0020 => RequestPayloadSchema::Decrypt,
        0x0000_0021 => RequestPayloadSchema::Sign,
        0x0000_0022 => RequestPayloadSchema::SignatureVerify,
        0x0000_0023 => RequestPayloadSchema::Mac,
        0x0000_0024 => RequestPayloadSchema::MacVerify,
        0x0000_0025 => RequestPayloadSchema::RngRetrieve,
        0x0000_0026 => RequestPayloadSchema::RngSeed,
        0x0000_0027 => RequestPayloadSchema::Hash,
        0x0000_0028 => RequestPayloadSchema::CreateSplitKey,
        0x0000_0029 => RequestPayloadSchema::JoinSplitKey,
        0x0000_002A => RequestPayloadSchema::Import,
        0x0000_002B => RequestPayloadSchema::Export,
        0x0000_002C => RequestPayloadSchema::Log,
        0x0000_002D => RequestPayloadSchema::Login,
        0x0000_002E => RequestPayloadSchema::Logout,
        0x0000_002F => RequestPayloadSchema::DelegatedLogin,
        0x0000_0030 => RequestPayloadSchema::AdjustAttribute,
        0x0000_0031 => RequestPayloadSchema::SetAttribute,
        0x0000_0032 => RequestPayloadSchema::SetEndpointRole,
        0x0000_0033 => RequestPayloadSchema::Pkcs11,
        0x0000_0034 => RequestPayloadSchema::Interop,
        0x0000_0035 => RequestPayloadSchema::ReProvision,
        0x0000_0036 => RequestPayloadSchema::SetDefaults,
        0x0000_0037 => RequestPayloadSchema::SetConstraints,
        0x0000_0038 => RequestPayloadSchema::GetConstraints,
        0x0000_0039 => RequestPayloadSchema::QueryAsyncRequests,
        0x0000_003A => RequestPayloadSchema::Process,
        0x0000_003B => RequestPayloadSchema::Ping,
        _ => return None,
    })
}

fn unsupported_schema_report() -> ValidationReport {
    let mut report = ValidationReport::default();
    report.push(ValidationIssue::new(
        ValidationCode::new("PAYLOAD-POLICY-P002"),
        ValidationPath::root(),
        ValidationSeverity::Error,
        ValidationSourceRef::ProjectRule("PAYLOAD-POLICY-P002"),
    ));
    report
}

pub(super) fn validate_structure_with_descriptor(
    structure: &StructureView<'_>,
    descriptor: &RequestSchemaDescriptor,
) -> ValidationReport {
    validate_structure_with_descriptor_and_prefix(
        structure,
        descriptor,
        &ValidationPath::root().field("Request Payload"),
    )
}

pub(super) fn validate_structure_with_descriptor_and_prefix(
    structure: &StructureView<'_>,
    descriptor: &RequestSchemaDescriptor,
    prefix: &ValidationPath,
) -> ValidationReport {
    validate_structure_with_descriptor_and_prefix_for_version(
        structure,
        descriptor,
        prefix,
        None,
        Kmip30GroupCompatibility::Standard,
    )
}

pub(super) fn validate_structure_with_descriptor_and_prefix_for_version(
    structure: &StructureView<'_>,
    descriptor: &RequestSchemaDescriptor,
    prefix: &ValidationPath,
    version: Option<crate::ProtocolVersion>,
    group_compat: Kmip30GroupCompatibility,
) -> ValidationReport {
    let mut report = ValidationReport::default();
    let mut state = FieldCounts::new(descriptor.fields.len());

    for (child_index, item) in structure.children().iter().enumerate() {
        let Some(field_index) = descriptor
            .fields
            .iter()
            .position(|field| field_matches(field, item.tag().raw()))
        else {
            continue;
        };
        validate_known_child(
            &mut report,
            descriptor,
            &mut state,
            field_index,
            child_index,
            item.item_type(),
            prefix,
        );
        if let ItemType::Structure = item.item_type() {
            let mut child_prefix = prefix.clone().field(descriptor.fields[field_index].name);
            if descriptor.fields[field_index].max_count.is_none() {
                child_prefix = child_prefix.index(child_index);
            }
            let child_tag = item.tag().raw();
            let nested_report = item.with_value(|value| match value {
                kmipkit_ttlv::ValueView::Structure(nested) => {
                    if matches!(descriptor.fields[field_index].tag, FieldTag::ManagedObject) {
                        super::nested::validate_managed_object(&nested, child_tag, &child_prefix)
                    } else if let Some(nested_schema) = descriptor.fields[field_index].nested_schema
                    {
                        super::nested::validate_nested_with_prefix_for_version(
                            &nested,
                            nested_schema,
                            &child_prefix,
                            version,
                            group_compat,
                        )
                    } else {
                        ValidationReport::default()
                    }
                }
                _ => ValidationReport::default(),
            });
            report.append(nested_report);
        }
    }

    for (field, count) in descriptor.fields.iter().zip(state.counts) {
        if count < field.min_count {
            report.push(ValidationIssue::new(
                ValidationCode::new(field.rule_id),
                prefix.clone().field(field.name),
                ValidationSeverity::Error,
                ValidationSourceRef::Oasis {
                    document: "KMIP v2.1",
                    reference: descriptor.source,
                },
            ));
        }
    }

    report
}

struct FieldCounts {
    counts: Vec<usize>,
    last_known_field: usize,
    has_known_field: bool,
}

impl FieldCounts {
    fn new(field_count: usize) -> Self {
        Self {
            counts: vec![0; field_count],
            last_known_field: 0,
            has_known_field: false,
        }
    }
}

fn validate_known_child(
    report: &mut ValidationReport,
    descriptor: &RequestSchemaDescriptor,
    state: &mut FieldCounts,
    field_index: usize,
    child_index: usize,
    item_type: ItemType,
    prefix: &ValidationPath,
) {
    let field = descriptor.fields[field_index];
    let count = state.counts[field_index].saturating_add(1);
    state.counts[field_index] = count;

    if state.has_known_field && field_index < state.last_known_field {
        push_field_issue(
            report,
            field,
            descriptor.source,
            ValidationCode::new(field.rule_id),
            prefix,
            field.max_count.is_none().then_some(child_index),
        );
    }
    state.last_known_field = field_index;
    state.has_known_field = true;

    if field.max_count.is_some_and(|maximum| count > maximum) {
        push_field_issue(
            report,
            field,
            descriptor.source,
            ValidationCode::new(field.rule_id),
            prefix,
            Some(child_index),
        );
    }

    if allowed_types(&field) & item_type_bit(item_type) == 0 {
        push_field_issue(
            report,
            field,
            descriptor.source,
            ValidationCode::new(field.rule_id),
            prefix,
            (field.max_count.is_none() || count > 1).then_some(child_index),
        );
    }
}

fn field_matches(field: &FieldDescriptor, tag: u32) -> bool {
    match field.tag {
        FieldTag::Exact(expected) => tag == expected,
        FieldTag::ManagedObject => managed_object_tag(tag),
    }
}

fn managed_object_tag(tag: u32) -> bool {
    matches!(
        tag,
        0x0042_0013 // Certificate
            | 0x0042_0018 // Certificate Request
            | 0x0042_005B // Opaque Object
            | 0x0042_00BD // PGP Key
            | 0x0042_0064 // Private Key
            | 0x0042_006D // Public Key
            | 0x0042_0085 // Secret Data
            | 0x0042_0089 // Split Key
            | 0x0042_008F // Symmetric Key
    )
}

/// KMIP 3.0 (§4.68) encodes identifiers that KMIP 2.x encodes as Text String
/// as Identifier, Reference or Name Reference.
fn allowed_types(field: &FieldDescriptor) -> u16 {
    let unique_identifier_family = matches!(
        field.tag,
        FieldTag::Exact(
            0x0042_0094 // Unique Identifier
                | 0x0042_0066 // Private Key Unique Identifier
                | 0x0042_006F // Public Key Unique Identifier
                | 0x0042_0076 // Replaced Unique Identifier
                | 0x0042_0139 // Certificate Request Unique Identifier
        )
    );
    if unique_identifier_family && field.types & TYPE_TEXT_STRING != 0 {
        field.types | TYPE_IDENTIFIER | TYPE_REFERENCE | TYPE_NAME_REFERENCE
    } else {
        field.types
    }
}

fn item_type_bit(item_type: ItemType) -> u16 {
    match item_type {
        ItemType::Structure => TYPE_STRUCTURE,
        ItemType::Integer => TYPE_INTEGER,
        ItemType::LongInteger => TYPE_LONG_INTEGER,
        ItemType::BigInteger => TYPE_BIG_INTEGER,
        ItemType::Enumeration => TYPE_ENUMERATION,
        ItemType::Boolean => TYPE_BOOLEAN,
        ItemType::TextString => TYPE_TEXT_STRING,
        ItemType::ByteString => TYPE_BYTE_STRING,
        ItemType::DateTime => TYPE_DATE_TIME,
        ItemType::Interval => TYPE_INTERVAL,
        ItemType::DateTimeExtended => TYPE_DATE_TIME_EXTENDED,
        ItemType::Identifier => TYPE_IDENTIFIER,
        ItemType::Reference => TYPE_REFERENCE,
        ItemType::NameReference => TYPE_NAME_REFERENCE,
        _ => 0,
    }
}

fn push_field_issue(
    report: &mut ValidationReport,
    field: FieldDescriptor,
    source: &'static str,
    code: ValidationCode,
    prefix: &ValidationPath,
    child_index: Option<usize>,
) {
    let path = prefix.clone().field(field.name);
    let path = match child_index {
        Some(index) => path.index(index),
        None => path,
    };
    report.push(ValidationIssue::new(
        code,
        path,
        ValidationSeverity::Error,
        ValidationSourceRef::Oasis {
            document: "KMIP v2.1",
            reference: source,
        },
    ));
}

#[cfg(test)]
#[path = "../../tests/support/schema_contract_tests.rs"]
mod schema_contract_tests;

#[cfg(test)]
#[path = "../../tests/support/operation_code_tests.rs"]
mod operation_code_tests;
