use crate::{
    EndpointRole, ResponseMessage, ResultReason, ResultStatus, SetEndpointRoleRequest,
    SetEndpointRoleResponse,
};
use kmipkit_ttlv::{Item, RawTag, Structure, Value};

#[allow(clippy::too_many_lines)]
fn wrap_response_item(
    operation: u32,
    status: u32,
    reason: Option<u32>,
    payload: Option<Structure>,
) -> ResponseMessage {
    let mut pv = Structure::new();
    pv.try_push(
        Item::new(
            RawTag::new(0x0042_006A).unwrap().try_checked().unwrap(),
            Value::integer(2),
        )
        .unwrap(),
    )
    .unwrap();
    pv.try_push(
        Item::new(
            RawTag::new(0x0042_006B).unwrap().try_checked().unwrap(),
            Value::integer(1),
        )
        .unwrap(),
    )
    .unwrap();

    let mut header = Structure::new();
    header
        .try_push(
            Item::new(
                RawTag::new(0x0042_0069).unwrap().try_checked().unwrap(),
                Value::structure(pv),
            )
            .unwrap(),
        )
        .unwrap();
    header
        .try_push(
            Item::new(
                RawTag::new(0x0042_0092).unwrap().try_checked().unwrap(),
                Value::date_time(1_700_000_000),
            )
            .unwrap(),
        )
        .unwrap();
    header
        .try_push(
            Item::new(
                RawTag::new(0x0042_000D).unwrap().try_checked().unwrap(),
                Value::integer(1),
            )
            .unwrap(),
        )
        .unwrap();

    let mut item_structure = Structure::new();
    item_structure
        .try_push(
            Item::new(
                RawTag::new(0x0042_005C).unwrap().try_checked().unwrap(),
                Value::enumeration(operation),
            )
            .unwrap(),
        )
        .unwrap();
    item_structure
        .try_push(
            Item::new(
                RawTag::new(0x0042_007F).unwrap().try_checked().unwrap(),
                Value::enumeration(status),
            )
            .unwrap(),
        )
        .unwrap();
    if let Some(r) = reason {
        item_structure
            .try_push(
                Item::new(
                    RawTag::new(0x0042_007E).unwrap().try_checked().unwrap(),
                    Value::enumeration(r),
                )
                .unwrap(),
            )
            .unwrap();
    }
    if let Some(p) = payload {
        item_structure
            .try_push(
                Item::new(
                    RawTag::new(0x0042_007C).unwrap().try_checked().unwrap(),
                    Value::structure(p),
                )
                .unwrap(),
            )
            .unwrap();
    }

    let mut msg = Structure::new();
    msg.try_push(
        Item::new(
            RawTag::new(0x0042_007A).unwrap().try_checked().unwrap(),
            Value::structure(header),
        )
        .unwrap(),
    )
    .unwrap();
    msg.try_push(
        Item::new(
            RawTag::new(0x0042_000F).unwrap().try_checked().unwrap(),
            Value::structure(item_structure),
        )
        .unwrap(),
    )
    .unwrap();

    ResponseMessage::try_from_ttlv(msg).expect("valid response message fixture")
}

#[test]
fn test_endpoint_role_constants_and_raw() {
    assert_eq!(EndpointRole::CLIENT.raw(), 1);
    assert_eq!(EndpointRole::SERVER.raw(), 2);
    assert!(EndpointRole::CLIENT.is_known());
    assert!(EndpointRole::SERVER.is_known());
    assert!(!EndpointRole::CLIENT.is_extension());

    let ext = EndpointRole::from_raw(0x8000_0001);
    assert!(!ext.is_known());
    assert!(ext.is_extension());
    assert_eq!(ext.raw(), 0x8000_0001);

    assert_eq!(EndpointRole::CLIENT.wire_name(), "Client");
    assert_eq!(EndpointRole::SERVER.wire_name(), "Server");
    assert_eq!(
        EndpointRole::from_wire_name("Client"),
        Some(EndpointRole::CLIENT)
    );
    assert_eq!(
        EndpointRole::from_wire_name("Server"),
        Some(EndpointRole::SERVER)
    );
    assert_eq!(EndpointRole::from_wire_name("Unknown"), None);
}

#[test]
fn test_set_endpoint_role_request_encoding() {
    let request = SetEndpointRoleRequest::new(EndpointRole::SERVER);

    assert_eq!(request.endpoint_role(), EndpointRole::SERVER);

    let payload = request.to_ttlv_payload().expect("payload build succeeds");
    let binding = payload.view();
    let items = binding.children();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].tag().raw(), 0x0042_0151); // Endpoint Role
    assert_eq!(
        items[0].with_value(|v| match v {
            kmipkit_ttlv::ValueView::Enumeration(e) => Some(*e),
            _ => None,
        }),
        Some(2)
    );
}

#[test]
fn test_set_endpoint_role_response_decoding_success() {
    let mut payload = Structure::new();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0151).unwrap().try_checked().unwrap(),
                Value::enumeration(2),
            )
            .unwrap(),
        )
        .unwrap();

    let msg = wrap_response_item(0x0000_0032, 0, None, Some(payload));
    let view = msg.batch_items().next().expect("valid view");
    let response = SetEndpointRoleResponse::try_from_response_item(view).expect("valid response");

    assert_eq!(response.result().status(), ResultStatus::from_raw(0));
    assert_eq!(response.endpoint_role(), Some(EndpointRole::SERVER));
    assert_eq!(response.into_result().unwrap(), EndpointRole::SERVER);
}

#[test]
fn test_set_endpoint_role_response_decoding_failure() {
    let msg = wrap_response_item(0x0000_0032, 1, Some(2), None);
    let view = msg.batch_items().next().expect("valid view");
    let response = SetEndpointRoleResponse::try_from_response_item(view).expect("valid response");

    assert_eq!(response.result().status(), ResultStatus::from_raw(1));
    assert_eq!(response.result().reason(), Some(ResultReason::from_raw(2)));
    assert!(response.into_result().is_err());
}

#[test]
fn test_endpoint_role_helpers_and_formatting() {
    let client = EndpointRole::CLIENT;
    assert!(client.is_known());
    assert!(!client.is_extension());
    assert_eq!(client.wire_name(), "Client");
    assert_eq!(format!("{client:?}"), "EndpointRole(1: Client)");
    assert_eq!(format!("{client}"), "Client");
    assert_eq!(EndpointRole::from_wire_name("Client"), Some(client));

    let server = EndpointRole::SERVER;
    assert!(server.is_known());
    assert!(!server.is_extension());
    assert_eq!(server.wire_name(), "Server");
    assert_eq!(EndpointRole::from_wire_name("Server"), Some(server));

    let ext = EndpointRole::from_raw(0x8000_0001);
    assert!(!ext.is_known());
    assert!(ext.is_extension());
    assert_eq!(ext.wire_name(), "Unknown");
    assert_eq!(EndpointRole::from_wire_name("Invalid"), None);
}

#[test]
fn test_set_endpoint_role_response_builders_and_payloads() {
    let resp = SetEndpointRoleResponse::success(EndpointRole::CLIENT);
    assert_eq!(resp.endpoint_role(), Some(EndpointRole::CLIENT));

    let ttlv = resp.to_ttlv_payload().expect("to_ttlv_payload succeeds");
    let view = ttlv.view();
    assert_eq!(view.children().len(), 1);

    let resp_server = SetEndpointRoleResponse::success(EndpointRole::SERVER);
    assert_eq!(resp_server.endpoint_role(), Some(EndpointRole::SERVER));
    let ttlv_server = resp_server
        .to_ttlv_payload()
        .expect("to_ttlv_payload succeeds");
    assert_eq!(ttlv_server.view().children().len(), 1);
}

#[test]
fn strict_endpoint_role_contract_rejects_nonstandard_payloads() {
    use crate::set_endpoint_role::SetEndpointRoleError;

    let success = SetEndpointRoleResponse::success(EndpointRole::CLIENT, Some("ignored".into()));
    let strict_payload = success
        .to_ttlv_payload_strict()
        .expect("assigned role has a standard payload");
    assert_eq!(strict_payload.view().children().len(), 1);
    assert!(
        SetEndpointRoleResponse::success(EndpointRole::from_raw(0x8000_0001), None)
            .to_ttlv_payload_strict()
            .is_err()
    );

    let response = wrap_response_item(0x32, 0, None, Some(strict_payload));
    let item = response.batch_items().next().unwrap();
    let parsed = SetEndpointRoleResponse::try_from_response_item_strict(item).unwrap();
    assert_eq!(parsed.endpoint_role(), Some(EndpointRole::CLIENT));
    assert_eq!(parsed.vendor_identification(), None);

    let failed = wrap_response_item(0x32, 1, Some(2), None);
    assert!(
        SetEndpointRoleResponse::try_from_response_item_strict(
            failed.batch_items().next().unwrap()
        )
        .unwrap()
        .endpoint_role()
        .is_none()
    );

    let mut payload = Structure::new();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0151).unwrap().try_checked().unwrap(),
                Value::integer(1),
            )
            .unwrap(),
        )
        .unwrap();
    let malformed = wrap_response_item(0x32, 0, None, Some(payload));
    assert_eq!(
        SetEndpointRoleResponse::try_from_response_item_strict(
            malformed.batch_items().next().unwrap()
        ),
        Err(SetEndpointRoleError::InvalidPayloadStructure)
    );

    let mut request_payload = Structure::new();
    request_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0151).unwrap().try_checked().unwrap(),
                Value::enumeration(1),
            )
            .unwrap(),
        )
        .unwrap();
    let request = wrap_request(0x32, Some(request_payload));
    assert_eq!(
        SetEndpointRoleRequest::try_from_request_item_strict(request.batch_items().next().unwrap())
            .unwrap()
            .endpoint_role(),
        EndpointRole::CLIENT
    );

    let mut bad_request_payload = Structure::new();
    bad_request_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0151).unwrap().try_checked().unwrap(),
                Value::enumeration(0x8000_0001),
            )
            .unwrap(),
        )
        .unwrap();
    let invalid_request = wrap_request(0x32, Some(bad_request_payload));
    assert_eq!(
        SetEndpointRoleRequest::try_from_request_item_strict(
            invalid_request.batch_items().next().unwrap()
        ),
        Err(SetEndpointRoleError::InvalidPayloadStructure)
    );
}

#[test]
fn test_set_endpoint_role_request_try_from_request_item() {
    use crate::RequestMessage;

    // Build a valid request message
    let mut header = Structure::new();
    let mut pv = Structure::new();
    pv.try_push(
        Item::new(
            RawTag::new(0x0042_006A).unwrap().try_checked().unwrap(),
            Value::integer(2),
        )
        .unwrap(),
    )
    .unwrap();
    pv.try_push(
        Item::new(
            RawTag::new(0x0042_006B).unwrap().try_checked().unwrap(),
            Value::integer(1),
        )
        .unwrap(),
    )
    .unwrap();
    header
        .try_push(
            Item::new(
                RawTag::new(0x0042_0069).unwrap().try_checked().unwrap(),
                Value::structure(pv),
            )
            .unwrap(),
        )
        .unwrap();
    header
        .try_push(
            Item::new(
                RawTag::new(0x0042_000D).unwrap().try_checked().unwrap(),
                Value::integer(1),
            )
            .unwrap(),
        )
        .unwrap();

    let mut item_s = Structure::new();
    item_s
        .try_push(
            Item::new(
                RawTag::new(0x0042_005C).unwrap().try_checked().unwrap(),
                Value::enumeration(0x32),
            )
            .unwrap(),
        )
        .unwrap();

    let mut payload = Structure::new();
    payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0151).unwrap().try_checked().unwrap(),
                Value::enumeration(1),
            )
            .unwrap(),
        )
        .unwrap();
    item_s
        .try_push(
            Item::new(
                RawTag::new(0x0042_0079).unwrap().try_checked().unwrap(),
                Value::structure(payload),
            )
            .unwrap(),
        )
        .unwrap();

    let mut root = Structure::new();
    root.try_push(
        Item::new(
            RawTag::new(0x0042_0077).unwrap().try_checked().unwrap(),
            Value::structure(header),
        )
        .unwrap(),
    )
    .unwrap();
    root.try_push(
        Item::new(
            RawTag::new(0x0042_000F).unwrap().try_checked().unwrap(),
            Value::structure(item_s),
        )
        .unwrap(),
    )
    .unwrap();

    let req_msg = RequestMessage::try_from_ttlv(root).expect("valid request message");
    let item_view = req_msg.batch_items().next().expect("batch item exists");
    let req = SetEndpointRoleRequest::try_from_request_item(item_view).expect("parsed request");
    assert_eq!(req.endpoint_role(), EndpointRole::CLIENT);

    // Non-normative Vendor Identification (0x42009D) in Set Endpoint Role must be rejected.
    let mut non_normative_payload = Structure::new();
    non_normative_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0151).unwrap().try_checked().unwrap(),
                Value::enumeration(1),
            )
            .unwrap(),
        )
        .unwrap();
    non_normative_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_009D).unwrap().try_checked().unwrap(),
                Value::text_string("TestVendor".to_string()),
            )
            .unwrap(),
        )
        .unwrap();
    let mut item_nn = Structure::new();
    item_nn
        .try_push(
            Item::new(
                RawTag::new(0x0042_005C).unwrap().try_checked().unwrap(),
                Value::enumeration(0x32),
            )
            .unwrap(),
        )
        .unwrap();
    item_nn
        .try_push(
            Item::new(
                RawTag::new(0x0042_0079).unwrap().try_checked().unwrap(),
                Value::structure(non_normative_payload),
            )
            .unwrap(),
        )
        .unwrap();
    let mut root_nn = Structure::new();
    root_nn
        .try_push(
            Item::new(
                RawTag::new(0x0042_0077).unwrap().try_checked().unwrap(),
                Value::structure(make_test_header()),
            )
            .unwrap(),
        )
        .unwrap();
    root_nn
        .try_push(
            Item::new(
                RawTag::new(0x0042_000F).unwrap().try_checked().unwrap(),
                Value::structure(item_nn),
            )
            .unwrap(),
        )
        .unwrap();
    let nn_msg = RequestMessage::try_from_ttlv(root_nn).expect("valid ttlv request");
    let nn_view = nn_msg.batch_items().next().unwrap();
    assert!(matches!(
        SetEndpointRoleRequest::try_from_request_item(nn_view),
        Err(crate::set_endpoint_role::SetEndpointRoleError::InvalidPayloadStructure)
    ));
}

#[test]
fn test_set_endpoint_role_error_displays_and_coverage() {
    use crate::set_endpoint_role::SetEndpointRoleError;

    let err1 = SetEndpointRoleError::UnexpectedOperation;
    assert!(format!("{err1}").contains("Set Endpoint Role"));

    let err2 = SetEndpointRoleError::MissingResultStatus;
    assert!(format!("{err2}").contains("missing a result status"));

    let err3 = SetEndpointRoleError::MissingPayload;
    assert!(format!("{err3}").contains("omitted payload"));

    let err4 = SetEndpointRoleError::InvalidPayloadStructure;
    assert!(format!("{err4}").contains("malformed Set Endpoint Role payload"));

    let err5 = SetEndpointRoleError::MissingRequiredField;
    assert!(format!("{err5}").contains("missing required Endpoint Role"));

    let op_res = crate::KmipOperationResult::new(
        ResultStatus::from_raw(1),
        Some(ResultReason::from_raw(1)),
        None,
    )
    .unwrap();
    let err6 = SetEndpointRoleError::ServerRejected(op_res);
    assert!(format!("{err6}").contains("server rejected Set Endpoint Role"));

    let inv_err = crate::set_endpoint_role::operation_result(
        ResultStatus::from_raw(0),
        Some(ResultReason::from_raw(1)),
        None,
    )
    .unwrap_err();
    assert!(format!("{inv_err}").contains("invalid result status/reason"));

    let model_err = kmipkit_ttlv::ModelError::StructureDepthExceeded;
    let proto_err = crate::set_endpoint_role::protocol_model_error(model_err);
    assert_eq!(proto_err.kind(), crate::ProtocolErrorKind::InvalidValue);
}

fn make_test_header() -> Structure {
    let mut header = Structure::new();
    let mut pv = Structure::new();
    pv.try_push(
        Item::new(
            RawTag::new(0x0042_006A).unwrap().try_checked().unwrap(),
            Value::integer(2),
        )
        .unwrap(),
    )
    .unwrap();
    pv.try_push(
        Item::new(
            RawTag::new(0x0042_006B).unwrap().try_checked().unwrap(),
            Value::integer(1),
        )
        .unwrap(),
    )
    .unwrap();
    header
        .try_push(
            Item::new(
                RawTag::new(0x0042_0069).unwrap().try_checked().unwrap(),
                Value::structure(pv),
            )
            .unwrap(),
        )
        .unwrap();
    header
        .try_push(
            Item::new(
                RawTag::new(0x0042_000D).unwrap().try_checked().unwrap(),
                Value::integer(1),
            )
            .unwrap(),
        )
        .unwrap();
    header
}

fn wrap_request(operation: u32, payload: Option<Structure>) -> crate::RequestMessage {
    let mut item = Structure::new();
    item.try_push(
        Item::new(
            RawTag::new(0x0042_005C).unwrap().try_checked().unwrap(),
            Value::enumeration(operation),
        )
        .unwrap(),
    )
    .unwrap();
    if let Some(payload) = payload {
        item.try_push(
            Item::new(
                RawTag::new(0x0042_0079).unwrap().try_checked().unwrap(),
                Value::structure(payload),
            )
            .unwrap(),
        )
        .unwrap();
    }
    let mut root = Structure::new();
    root.try_push(
        Item::new(
            RawTag::new(0x0042_0077).unwrap().try_checked().unwrap(),
            Value::structure(make_test_header()),
        )
        .unwrap(),
    )
    .unwrap();
    root.try_push(
        Item::new(
            RawTag::new(0x0042_000F).unwrap().try_checked().unwrap(),
            Value::structure(item),
        )
        .unwrap(),
    )
    .unwrap();
    crate::RequestMessage::try_from_ttlv(root).unwrap()
}

#[test]
fn test_set_endpoint_role_unexpected_operation() {
    use crate::RequestMessage;
    use crate::set_endpoint_role::SetEndpointRoleError;

    let mut item_wrong_op = Structure::new();
    item_wrong_op
        .try_push(
            Item::new(
                RawTag::new(0x0042_005C).unwrap().try_checked().unwrap(),
                Value::enumeration(0x01),
            )
            .unwrap(),
        )
        .unwrap();
    item_wrong_op
        .try_push(
            Item::new(
                RawTag::new(0x0042_0079).unwrap().try_checked().unwrap(),
                Value::structure(Structure::new()),
            )
            .unwrap(),
        )
        .unwrap();

    let mut root_req = Structure::new();
    root_req
        .try_push(
            Item::new(
                RawTag::new(0x0042_0077).unwrap().try_checked().unwrap(),
                Value::structure(make_test_header()),
            )
            .unwrap(),
        )
        .unwrap();
    root_req
        .try_push(
            Item::new(
                RawTag::new(0x0042_000F).unwrap().try_checked().unwrap(),
                Value::structure(item_wrong_op),
            )
            .unwrap(),
        )
        .unwrap();

    let req_msg = RequestMessage::try_from_ttlv(root_req).expect("valid request message");
    let item_view = req_msg.batch_items().next().expect("batch item exists");
    let res = SetEndpointRoleRequest::try_from_request_item(item_view);
    assert!(matches!(
        res,
        Err(SetEndpointRoleError::UnexpectedOperation)
    ));

    let resp_msg = wrap_response_item(0x01, 1, Some(1), None);
    let resp_item_view = resp_msg.batch_items().next().expect("batch item exists");
    let res = SetEndpointRoleResponse::try_from_response_item(resp_item_view);
    assert!(matches!(
        res,
        Err(SetEndpointRoleError::UnexpectedOperation)
    ));
}

#[test]
fn test_set_endpoint_role_unknown_fields_in_payload() {
    use crate::RequestMessage;
    use crate::set_endpoint_role::SetEndpointRoleError;

    let mut bad_payload = Structure::new();
    bad_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0151).unwrap().try_checked().unwrap(),
                Value::integer(1),
            )
            .unwrap(),
        )
        .unwrap();
    bad_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_009D).unwrap().try_checked().unwrap(),
                Value::integer(42),
            )
            .unwrap(),
        )
        .unwrap();
    bad_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0001).unwrap().try_checked().unwrap(),
                Value::integer(99),
            )
            .unwrap(),
        )
        .unwrap();

    let mut item_bad_payload = Structure::new();
    item_bad_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_005C).unwrap().try_checked().unwrap(),
                Value::enumeration(0x32),
            )
            .unwrap(),
        )
        .unwrap();
    item_bad_payload
        .try_push(
            Item::new(
                RawTag::new(0x0042_0079).unwrap().try_checked().unwrap(),
                Value::structure(bad_payload),
            )
            .unwrap(),
        )
        .unwrap();
    let mut root_req2 = Structure::new();
    root_req2
        .try_push(
            Item::new(
                RawTag::new(0x0042_0077).unwrap().try_checked().unwrap(),
                Value::structure(make_test_header()),
            )
            .unwrap(),
        )
        .unwrap();
    root_req2
        .try_push(
            Item::new(
                RawTag::new(0x0042_000F).unwrap().try_checked().unwrap(),
                Value::structure(item_bad_payload),
            )
            .unwrap(),
        )
        .unwrap();
    let req_msg2 = RequestMessage::try_from_ttlv(root_req2).expect("valid request message");
    let item_view2 = req_msg2.batch_items().next().expect("batch item exists");
    let res = SetEndpointRoleRequest::try_from_request_item(item_view2);
    assert!(matches!(
        res,
        Err(SetEndpointRoleError::InvalidPayloadStructure)
    ));
}
