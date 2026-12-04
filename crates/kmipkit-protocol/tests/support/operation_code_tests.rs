use super::*;

#[test]
fn operation_codes_follow_oasis_operation_enumeration() {
    // KMIP 2.1 Table 470 and KMIP 3.0 CSD02 Table 584.
    for (code, schema) in [
        (0x2E, RequestPayloadSchema::Logout),
        (0x2F, RequestPayloadSchema::DelegatedLogin),
        (0x33, RequestPayloadSchema::Pkcs11),
        (0x34, RequestPayloadSchema::Interop),
        (0x35, RequestPayloadSchema::ReProvision),
        (0x36, RequestPayloadSchema::SetDefaults),
        (0x37, RequestPayloadSchema::SetConstraints),
        (0x38, RequestPayloadSchema::GetConstraints),
    ] {
        assert_eq!(request_schema_for_operation_code(code), Some(schema));
    }

    let empty = kmipkit_ttlv::Structure::new();
    let role = crate::SetEndpointRoleRequest::new(crate::EndpointRole::SERVER)
        .to_ttlv_payload()
        .unwrap();
    for version in [crate::ProtocolVersion::V2_1, crate::ProtocolVersion::V3_0] {
        assert!(validate_operation_payload_for_version(0x38, &empty.view(), version).is_valid());
        assert!(validate_operation_payload_for_version(0x32, &role.view(), version).is_valid());
        assert!(!validate_operation_payload_for_version(0x32, &empty.view(), version).is_valid());
    }
}
