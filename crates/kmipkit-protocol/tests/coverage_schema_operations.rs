use kmipkit_protocol::{ProtocolVersion, validate_operation_payload_for_version};
use kmipkit_ttlv::Structure;

#[test]
fn versioned_operation_selectors_visit_each_hand_authored_payload_schema() {
    let structure = Structure::new();
    for operation in [0x32, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42] {
        let report = validate_operation_payload_for_version(
            operation,
            &structure.view(),
            ProtocolVersion::V3_0,
        );
        assert!(
            !report.is_valid(),
            "operation 0x{operation:02x} must validate its required request fields"
        );
    }

    let unassigned = validate_operation_payload_for_version(
        0xFFFF_FFFF,
        &structure.view(),
        ProtocolVersion::V3_0,
    );
    assert!(!unassigned.is_valid());

    let vendor_ext = validate_operation_payload_for_version(
        0x8000_0001,
        &structure.view(),
        ProtocolVersion::V3_0,
    );
    assert!(vendor_ext.is_valid());
}
