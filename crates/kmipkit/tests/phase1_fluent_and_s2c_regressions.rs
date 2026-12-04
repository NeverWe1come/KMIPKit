//! Phase 1 facade re-export and Rust builder regression tests.

use kmipkit::protocol::{
    AdjustAttributeRequest, AdjustmentType, AttributeReference, AttributeSet,
    CryptographicAlgorithm, GetAttributeListRequest, GetAttributesRequest, ModifyAttributeRequest,
    NewAttribute, UniqueIdentifier,
};
use kmipkit::ttlv::{Item, KmipTag, Structure, Value};
use kmipkit::{
    AddAttributeBuilder, AsyncRequestHeader, CreateKeyPairBuilder, CreateSymmetricKeyBuilder,
    CryptographicUsageMask, DeleteAttributeBuilder, Kmip30OperationResponse, LeaseContext,
    ListenerTransportConfig, Pkcs11Request, Pkcs11Response, ProtectionStorageMasks,
    RawTlsRoleReversedStream, SetAttributeBuilder,
};

#[test]
fn facade_reexports_all_phase1_types_and_kem_usage_constants() {
    let names = [
        std::any::type_name::<ListenerTransportConfig>(),
        std::any::type_name::<RawTlsRoleReversedStream>(),
        std::any::type_name::<LeaseContext>(),
        std::any::type_name::<AsyncRequestHeader>(),
        std::any::type_name::<Kmip30OperationResponse>(),
        std::any::type_name::<Pkcs11Request>(),
        std::any::type_name::<Pkcs11Response>(),
    ];
    assert!(names.iter().all(|n| !n.is_empty()));

    let combined = CryptographicUsageMask::SIGN
        | CryptographicUsageMask::VERIFY
        | CryptographicUsageMask::KEY_AGREEMENT;
    assert_ne!(combined.raw(), 0);
}

#[test]
fn create_key_pair_allows_curve_without_length_and_sym_key_accepts_masks() {
    let kp = CreateKeyPairBuilder::detached()
        .algorithm(CryptographicAlgorithm::from_raw(4))
        .private_usage_mask(CryptographicUsageMask::SIGN)
        .public_usage_mask(CryptographicUsageMask::VERIFY);
    assert!(kp.validate().is_ok());

    let masks = ProtectionStorageMasks::new()
        .with_mask(1)
        .into_ttlv()
        .unwrap();
    let sk = CreateSymmetricKeyBuilder::detached()
        .aes_128()
        .usage_mask(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
        .protection_storage_masks(masks);
    assert!(sk.build_request().is_ok());
}

#[test]
fn attribute_builders_accept_full_unique_identifier_encodings() {
    let uid = UniqueIdentifier::Identifier("kmip30-id-1".to_owned());
    let sample_attr = Item::new(
        KmipTag::from_u32(0x0042_0022).unwrap().into(),
        Value::text_string("v".to_owned()),
    )
    .unwrap();

    assert!(
        AddAttributeBuilder::detached()
            .unique_identifier_value(uid.clone())
            .attribute_item(sample_attr.try_clone().unwrap())
            .build_request()
            .is_ok()
    );
    assert!(
        SetAttributeBuilder::detached()
            .unique_identifier_value(uid.clone())
            .attribute_item(sample_attr.try_clone().unwrap())
            .build_request()
            .is_ok()
    );
    assert!(
        DeleteAttributeBuilder::detached()
            .unique_identifier_value(uid.clone())
            .current_attribute_item(sample_attr.try_clone().unwrap())
            .build_request()
            .is_ok()
    );
    assert!(
        GetAttributesRequest::try_new(None, Vec::new())
            .unwrap()
            .with_unique_identifier(uid.clone())
            .to_ttlv_payload()
            .is_ok()
    );
    assert!(
        GetAttributeListRequest::new(None)
            .with_unique_identifier(uid.clone())
            .to_ttlv_payload()
            .is_ok()
    );
    assert!(
        ModifyAttributeRequest::new(
            None,
            None,
            NewAttribute::new(sample_attr.try_clone().unwrap()),
        )
        .with_unique_identifier(uid.clone())
        .to_ttlv_payload()
        .is_ok()
    );
    assert!(
        AdjustAttributeRequest::new(
            None,
            AttributeReference::tag(0x0042_0022),
            AdjustmentType::INCREMENT,
            None,
        )
        .with_unique_identifier(uid)
        .to_ttlv_payload()
        .is_ok()
    );
    let _ = AttributeSet::new();
    let _ = Structure::new();
}
