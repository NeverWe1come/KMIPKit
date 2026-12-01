use kmipkit::protocol::{
    AttributeSet, ObjectType, SecretBytes, SecretText, SplitKeyReference, Ticket, UniqueIdentifier,
};
use kmipkit::ttlv::{Item, KmipTag, Structure, Tag, Value};
use kmipkit::{
    CancelBuilder, CertifyBuilder, DelegatedLoginBuilder, ExportBuilder, FluentBuildError,
    ImportBuilder, InteropBuilder, JoinSplitKeyBuilder, LogBuilder, LoginBuilder, LogoutBuilder,
    Pkcs11Builder, PollBuilder, ProcessBuilder, ProtectionStorageMasks, QueryAsyncRequestsBuilder,
    ReProvisionBuilder, SetConstraintsBuilder, SetDefaultsBuilder, SetEndpointRoleBuilder,
    ValidateBuilder, WireEncoding,
};

#[test]
fn facade_reexports_all_fluent_builders_and_error_types() {
    let _: Option<FluentBuildError> = None;
    let _: Option<WireEncoding> = None;
    let masks = ProtectionStorageMasks::new().with_mask(1).with_mask(2);
    let structure = masks
        .into_ttlv()
        .expect("protection storage masks encode cleanly");
    assert_eq!(structure.view().children().len(), 2);

    // Confirm every newly added builder and helper type is publicly accessible from `kmipkit`
    let names = [
        std::any::type_name::<CancelBuilder<'_>>(),
        std::any::type_name::<CertifyBuilder<'_>>(),
        std::any::type_name::<DelegatedLoginBuilder<'_>>(),
        std::any::type_name::<ExportBuilder<'_>>(),
        std::any::type_name::<ImportBuilder<'_>>(),
        std::any::type_name::<InteropBuilder<'_>>(),
        std::any::type_name::<JoinSplitKeyBuilder<'_>>(),
        std::any::type_name::<LogBuilder<'_>>(),
        std::any::type_name::<LoginBuilder<'_>>(),
        std::any::type_name::<LogoutBuilder<'_>>(),
        std::any::type_name::<Pkcs11Builder<'_>>(),
        std::any::type_name::<PollBuilder<'_>>(),
        std::any::type_name::<ProcessBuilder<'_>>(),
        std::any::type_name::<QueryAsyncRequestsBuilder<'_>>(),
        std::any::type_name::<ReProvisionBuilder<'_>>(),
        std::any::type_name::<SetConstraintsBuilder<'_>>(),
        std::any::type_name::<SetDefaultsBuilder<'_>>(),
        std::any::type_name::<SetEndpointRoleBuilder<'_>>(),
        std::any::type_name::<ValidateBuilder<'_>>(),
        std::any::type_name::<AttributeSet>(),
        std::any::type_name::<ObjectType>(),
        std::any::type_name::<SecretBytes>(),
        std::any::type_name::<SecretText>(),
        std::any::type_name::<SplitKeyReference>(),
        std::any::type_name::<Ticket>(),
        std::any::type_name::<UniqueIdentifier>(),
        std::any::type_name::<Structure>(),
        std::any::type_name::<Item>(),
        std::any::type_name::<Tag>(),
        std::any::type_name::<KmipTag>(),
        std::any::type_name::<Value>(),
    ];
    assert_eq!(names.len(), 31);
}
