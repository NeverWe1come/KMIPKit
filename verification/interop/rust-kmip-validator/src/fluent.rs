//! Construct the target of an existing recipe with the installed Fluent API.

use crate::models::Case;
use kmipkit::protocol::{
    AttributeSet, CryptographicAlgorithm, GetRequest, ObjectType, OpaqueObjectContext, SecretBytes,
    SplitKeyReference, UniqueIdentifier,
};
use kmipkit::ttlv::ValueView;
use kmipkit::{Client, ClientRequest};

pub(crate) fn supports(case: &Case) -> bool {
    !matches!(
        case.requires["workflow_type"].as_str(),
        Some("server_to_client" | "batch_id_placeholder")
    ) && (case.requires["workflow_type"] != "multipart_streaming" || case.operation == "Hash")
        && (case.requires["workflow_type"] != "async_poll" || case.operation == "Create")
        && (case.requires["workflow_type"] != "async_unknown_poll" || case.operation == "Poll")
        && (crate::recipes::CRYPTO_OPERATIONS.contains(&case.operation.as_str())
            || matches!(
                case.operation.as_str(),
                "Create"
                    | "Create Key Pair"
                    | "Create Group"
                    | "Create User"
                    | "Create Credential"
                    | "Deactivate"
                    | "Obliterate"
                    | "Encapsulate"
                    | "Decapsulate"
                    | "Query"
                    | "Discover Versions"
                    | "Add Attribute"
                    | "Set Attribute"
                    | "Modify Attribute"
                    | "Delete Attribute"
                    | "Get Usage Allocation"
                    | "Derive Key"
                    | "RNG Retrieve"
                    | "RNG Seed"
                    | "Check"
                    | "Certify"
                    | "Validate"
                    | "Obtain Lease"
                    | "Create Split Key"
                    | "Join Split Key"
                    | "Re-key"
                    | "Re-key Key Pair"
                    | "Export"
                    | "Import"
                    | "Re-certify"
                    | "Register"
                    | "Revoke"
                    | "Get"
                    | "Get Attributes"
                    | "Get Attribute List"
                    | "Locate"
                    | "Ping"
                    | "Get Constraints"
                    | "Activate"
                    | "Archive"
                    | "Recover"
                    | "Destroy"
                    | "Cancel"
                    | "Poll"
            ))
        && (case.operation != "Create"
            || matches!(
                case.requires["object_type"].as_str(),
                None | Some("Symmetric Key" | "Private Key" | "Public Key" | "Split Key")
            ))
}

fn attributes(source: &AttributeSet) -> Result<AttributeSet, &'static str> {
    let mut result = AttributeSet::new();
    for item in source.as_items() {
        result
            .try_push(item.try_clone().map_err(|_| "attribute copy failed")?)
            .map_err(|_| "attribute set rejected a fixture value")?;
    }
    Ok(result)
}

fn build_get(client: &mut Client, source: &GetRequest) -> Result<ClientRequest, &'static str> {
    let mut builder = client.request().get_request();
    if let Some(id) = source.unique_identifier() {
        builder = builder.unique_identifier(id.clone());
    }
    if let Some(value) = source.key_format_type() {
        builder = builder.key_format_type(value);
    }
    if let Some(value) = source.key_wrap_type() {
        builder = builder.key_wrap_type(value);
    }
    if let Some(value) = source.key_compression_type() {
        builder = builder.key_compression_type(value);
    }
    if let Some(value) = source.key_wrapping_specification() {
        builder = builder.key_wrapping_specification(
            value
                .view()
                .try_clone()
                .map_err(|_| "wrapping specification copy failed")?,
        );
    }
    Ok(ClientRequest::Get(builder.build()))
}

pub(crate) fn build(
    client: &mut Client,
    source: ClientRequest,
) -> Result<ClientRequest, &'static str> {
    match source {
        ClientRequest::Get(source) => build_get(client, &source),
        ClientRequest::AddAttribute(_)
        | ClientRequest::SetAttribute(_)
        | ClientRequest::ModifyAttribute(_)
        | ClientRequest::DeleteAttribute(_) => build_mutation(client, &source),
        ClientRequest::Query(_)
        | ClientRequest::DiscoverVersions(_)
        | ClientRequest::GetUsageAllocation(_)
        | ClientRequest::RngRetrieve(_)
        | ClientRequest::Revoke(_) => build_simple(client, &source),
        ClientRequest::Check(_)
        | ClientRequest::ObtainLease(_)
        | ClientRequest::RngSeed(_)
        | ClientRequest::Recertify(_)
        | ClientRequest::Rekey(_)
        | ClientRequest::RekeyKeyPair(_)
        | ClientRequest::Certify(_)
        | ClientRequest::Validate(_) => build_lifecycle(client, source),
        ClientRequest::Register(_)
        | ClientRequest::CreateSplitKey(_)
        | ClientRequest::JoinSplitKey(_)
        | ClientRequest::CreateKeyPair(_) => build_managed(client, source),
        other => build_object(client, other),
    }
}

#[allow(clippy::too_many_lines)] // Keep each managed-object translation auditable beside its source request.
fn build_managed(
    client: &mut Client,
    source: ClientRequest,
) -> Result<ClientRequest, &'static str> {
    let request = client.request();
    let invalid = |_| "Fluent builder rejected the managed object fixture";
    Ok(match source {
        ClientRequest::CreateKeyPair(source) => {
            let payload = source
                .into_ttlv_payload()
                .map_err(|_| "Create Key Pair fixture payload invalid")?;
            if payload
                .view()
                .children()
                .iter()
                .any(|field| !matches!(field.tag().raw(), 0x0042_0126..=0x0042_0128))
            {
                return Err(
                    "Create Key Pair fixture has fields without an equivalent Fluent recipe",
                );
            }
            let common = attribute_group(&payload, 0x0042_0126)?
                .ok_or("Create Key Pair Fluent recipe requires Common Attributes")?;
            let (algorithm, length) = key_pair_algorithm_and_length(&common)?;
            let common = AttributeSet::try_new(
                common
                    .as_items()
                    .iter()
                    .filter(|item| !matches!(item.tag().raw(), 0x0042_0028 | 0x0042_002a))
                    .map(|item| {
                        item.try_clone()
                            .map_err(|_| "Create Key Pair attribute copy failed")
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            )
            .map_err(|_| "Create Key Pair common attributes are invalid")?;
            let mut builder = request
                .create_key_pair()
                .algorithm(CryptographicAlgorithm::from_raw(algorithm))
                .length(length)
                .common_attributes(common);
            if let Some(attributes) = attribute_group(&payload, 0x0042_0127)? {
                builder = builder.private_key_attributes(attributes);
            }
            if let Some(attributes) = attribute_group(&payload, 0x0042_0128)? {
                builder = builder.public_key_attributes(attributes);
            }
            ClientRequest::CreateKeyPair(
                builder
                    .build_request()
                    .map_err(|_| "Fluent Create Key Pair fixture rejected")?,
            )
        }
        ClientRequest::CreateSplitKey(source) => {
            let mut builder = request
                .create_split_key()
                .object_type(source.object_type())
                .method(source.split_key_method())
                .parts(source.split_key_parts())
                .threshold(source.split_key_threshold())
                .attributes(attributes(source.attributes())?);
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            if let Some(prime) = source.prime_field_size() {
                builder = builder.prime_field_size(prime.to_vec());
            }
            if let Some(masks) = source.protection_storage_masks() {
                builder = builder.protection_storage_masks(
                    masks
                        .view()
                        .try_clone()
                        .map_err(|_| "protection masks copy failed")?,
                );
            }
            ClientRequest::CreateSplitKey(builder.build().map_err(invalid)?)
        }
        ClientRequest::JoinSplitKey(source) => {
            let references = source
                .references()
                .iter()
                .map(|reference| {
                    let value = SplitKeyReference::new(reference.unique_identifier().clone());
                    match reference.split_key_threshold() {
                        Some(threshold) => value.with_split_key_threshold(threshold),
                        None => value,
                    }
                })
                .collect();
            let mut builder = request
                .join_split_key()
                .object_type(ObjectType::from_raw(source.object_type().raw()))
                .references(references);
            if let Some(value) = source.secret_data_type() {
                builder = builder.secret_data_type(value);
            }
            if let Some(value) = source.attributes() {
                builder = builder.attributes(attributes(value)?);
            }
            if let Some(value) = source.protection_storage_masks() {
                builder = builder.protection_storage_masks(
                    value
                        .view()
                        .try_clone()
                        .map_err(|_| "protection masks copy failed")?,
                );
            }
            ClientRequest::JoinSplitKey(builder.build().map_err(invalid)?)
        }
        ClientRequest::Register(source) => {
            let object_type = source.object_type();
            let mut builder = request
                .register()
                .object_item(
                    object_type,
                    source
                        .object()
                        .try_clone()
                        .map_err(|_| "object copy failed")?,
                )
                .attributes(attributes(source.attributes())?);
            if object_type.raw() == 8 {
                // The catalog's Opaque Object fixture uses Generic context.
                builder = builder.opaque_object_context(OpaqueObjectContext::Generic);
            }
            let payload = source
                .into_ttlv_payload()
                .map_err(|_| "Register fixture payload invalid")?;
            if let Some(masks) = payload_structure(&payload, 0x0042_015f)? {
                builder = builder.protection_storage_masks(masks);
            }
            ClientRequest::Register(
                builder
                    .build()
                    .map_err(|_| "Fluent Register fixture rejected")?,
            )
        }
        _ => return Err("no Fluent managed-object recipe"),
    })
}

fn payload_structure(
    payload: &kmipkit::ttlv::Structure,
    tag: u32,
) -> Result<Option<kmipkit::ttlv::Structure>, &'static str> {
    payload
        .view()
        .children()
        .iter()
        .find(|field| field.tag().raw() == tag)
        .map(|field| {
            field.with_value(|value| match value {
                ValueView::Structure(fields) => {
                    fields.try_clone().map_err(|_| "fixture field copy failed")
                }
                _ => Err("fixture field has wrong structure type"),
            })
        })
        .transpose()
}

fn attribute_group(
    payload: &kmipkit::ttlv::Structure,
    tag: u32,
) -> Result<Option<AttributeSet>, &'static str> {
    let Some(group) = payload_structure(payload, tag)? else {
        return Ok(None);
    };
    let items = group
        .view()
        .children()
        .iter()
        .map(|item| {
            item.try_clone()
                .map_err(|_| "Create Key Pair attribute copy failed")
        })
        .collect::<Result<Vec<_>, _>>()?;
    AttributeSet::try_new(items)
        .map(Some)
        .map_err(|_| "Create Key Pair attribute group is invalid")
}

fn key_pair_algorithm_and_length(attributes: &AttributeSet) -> Result<(u32, i32), &'static str> {
    let mut algorithm = None;
    let mut length = None;
    for item in attributes.as_items() {
        match (
            item.tag().raw(),
            item.with_value(|value| match value {
                ValueView::Enumeration(value) => Ok(Some((*value, true))),
                ValueView::Integer(value) => Ok(Some((value.cast_unsigned(), false))),
                _ => Ok(None),
            })?,
        ) {
            (0x0042_0028, Some((value, true))) => algorithm = Some(value),
            (0x0042_002a, Some((value, false))) => length = i32::try_from(value).ok(),
            _ => {}
        }
    }
    Ok((
        algorithm.ok_or("Create Key Pair common attributes omit Cryptographic Algorithm")?,
        length.ok_or("Create Key Pair common attributes omit Cryptographic Length")?,
    ))
}

#[allow(clippy::too_many_lines)] // Keep lifecycle request translations and required-field checks together.
fn build_lifecycle(
    client: &mut Client,
    source: ClientRequest,
) -> Result<ClientRequest, &'static str> {
    let request = client.request();
    let invalid = |_| "Fluent builder rejected the lifecycle fixture";
    Ok(match source {
        ClientRequest::Check(source) => {
            let mut builder = request.check();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            let payload = source
                .into_ttlv_payload()
                .map_err(|_| "Check fixture payload invalid")?;
            for field in payload.view().children() {
                builder = field.with_value(|value| match (field.tag().raw(), value) {
                    (0x0042_0094, _) => Ok(builder),
                    (0x0042_0096, ValueView::LongInteger(count)) => {
                        Ok(builder.usage_limits_count(*count))
                    }
                    (0x0042_002c, ValueView::Integer(mask)) => {
                        Ok(builder.cryptographic_usage_mask(*mask))
                    }
                    (0x0042_0049, ValueView::Interval(lease)) => Ok(builder.lease_time(*lease)),
                    _ => Err("unexpected Check fixture field"),
                })?;
            }
            ClientRequest::Check(builder.build().map_err(invalid)?)
        }
        ClientRequest::ObtainLease(source) => {
            let mut builder = request.obtain_lease();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            ClientRequest::ObtainLease(builder.build().map_err(invalid)?)
        }
        ClientRequest::RngSeed(source) => {
            let payload = source
                .to_ttlv_payload()
                .map_err(|_| "RNG Seed fixture payload invalid")?;
            let view = payload.view();
            let [data] = view.children() else {
                return Err("RNG Seed fixture requires Data");
            };
            let data = data.with_value(|value| match value {
                ValueView::ByteString(bytes) => Ok(SecretBytes::new(bytes.to_vec())),
                _ => Err("RNG Seed fixture Data has wrong type"),
            })?;
            ClientRequest::RngSeed(request.rng_seed().data(data).build().map_err(invalid)?)
        }
        ClientRequest::Rekey(source) => {
            let mut builder = request.rekey();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            let payload = source
                .into_ttlv_payload()
                .map_err(|_| "Re-key fixture payload invalid")?;
            if payload
                .view()
                .children()
                .iter()
                .any(|field| field.tag().raw() != 0x0042_0094)
            {
                return Err(
                    "Re-key fixture has additional fields without an equivalent Fluent recipe",
                );
            }
            ClientRequest::Rekey(builder.build_request().map_err(invalid)?)
        }
        ClientRequest::RekeyKeyPair(source) => {
            let mut builder = request.rekey_key_pair();
            if let Some(id) = source.private_key_unique_identifier() {
                builder = builder.private_key_unique_identifier(id.clone());
            }
            let payload = source
                .into_ttlv_payload()
                .map_err(|_| "Re-key Key Pair fixture payload invalid")?;
            if payload
                .view()
                .children()
                .iter()
                .any(|field| field.tag().raw() != 0x0042_0066)
            {
                return Err(
                    "Re-key Key Pair fixture has additional fields without an equivalent Fluent recipe",
                );
            }
            ClientRequest::RekeyKeyPair(builder.build_request().map_err(invalid)?)
        }
        ClientRequest::Recertify(source) => {
            let mut builder = request.recertify();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            let payload = source
                .into_ttlv_payload()
                .map_err(|_| "Re-certify fixture payload invalid")?;
            for field in payload.view().children() {
                builder = field.with_value(|value| match (field.tag().raw(), value) {
                    (0x0042_0094, _) => Ok(builder),
                    (0x0042_0019, ValueView::Enumeration(value)) => {
                        Ok(builder.certificate_request_type(*value))
                    }
                    (0x0042_0140, ValueView::ByteString(bytes)) => {
                        Ok(builder.certificate_request_value(SecretBytes::new(bytes.to_vec())))
                    }
                    _ => Err("unexpected Re-certify fixture field"),
                })?;
            }
            ClientRequest::Recertify(builder.build_request().map_err(invalid)?)
        }
        ClientRequest::Certify(source) => {
            let payload = source
                .into_ttlv_payload()
                .map_err(|_| "Certify fixture payload invalid")?;
            let mut builder = request.certify();
            for field in payload.view().children() {
                builder = field.with_value(|value| match (field.tag().raw(), value) {
                    (0x0042_0094, ValueView::TextString(identifier)) => Ok(builder
                        .unique_identifier(UniqueIdentifier::TextString((*identifier).to_owned()))),
                    (0x0042_0094, ValueView::Enumeration(identifier)) => {
                        Ok(builder.unique_identifier(UniqueIdentifier::Enumeration(*identifier)))
                    }
                    (0x0042_0094, ValueView::Integer(identifier)) => {
                        Ok(builder.unique_identifier(UniqueIdentifier::Integer(*identifier)))
                    }
                    (0x0042_0019, ValueView::Enumeration(value)) => {
                        Ok(builder.certificate_request_type(*value))
                    }
                    (0x0042_0140, ValueView::ByteString(value)) => {
                        Ok(builder.certificate_request_value(SecretBytes::new(value.to_vec())))
                    }
                    (0x0042_0125 | 0x0042_015f, ValueView::Structure(value)) => {
                        let value = value
                            .try_clone()
                            .map_err(|_| "Certify structure copy failed")?;
                        if field.tag().raw() == 0x0042_0125 {
                            Ok(builder.attributes(value))
                        } else {
                            Ok(builder.protection_storage_masks(value))
                        }
                    }
                    (0x0042_0094 | 0x0042_0019 | 0x0042_0140 | 0x0042_0125 | 0x0042_015f, _) => {
                        Err("Certify fixture field has wrong type")
                    }
                    _ => Err("Certify fixture has fields without a Fluent recipe"),
                })?;
            }
            ClientRequest::Certify(builder.build().map_err(invalid)?)
        }
        ClientRequest::Validate(source) => {
            let payload = source
                .into_ttlv_payload()
                .map_err(|_| "Validate fixture payload invalid")?;
            let mut builder = request.validate();
            for field in payload.view().children() {
                builder = field.with_value(|value| match (field.tag().raw(), value) {
                    (0x0042_0013, ValueView::Structure(certificate)) => Ok(builder.certificate(
                        certificate
                            .try_clone()
                            .map_err(|_| "Certificate copy failed")?,
                    )),
                    (0x0042_0094, ValueView::TextString(identifier)) => Ok(builder
                        .unique_identifier(UniqueIdentifier::TextString((*identifier).to_owned()))),
                    (0x0042_0094, ValueView::Enumeration(identifier)) => {
                        Ok(builder.unique_identifier(UniqueIdentifier::Enumeration(*identifier)))
                    }
                    (0x0042_0094, ValueView::Integer(identifier)) => {
                        Ok(builder.unique_identifier(UniqueIdentifier::Integer(*identifier)))
                    }
                    (0x0042_009a, ValueView::DateTime(date)) => Ok(builder.validity_date(*date)),
                    (0x0042_0013 | 0x0042_0094 | 0x0042_009a, _) => {
                        Err("Validate fixture field has wrong type")
                    }
                    _ => Ok(builder.extension(
                        field
                            .try_clone()
                            .map_err(|_| "Validate extension copy failed")?,
                    )),
                })?;
            }
            ClientRequest::Validate(builder.build().map_err(invalid)?)
        }
        _ => return Err("no Fluent lifecycle recipe"),
    })
}

#[allow(clippy::too_many_lines)] // Keep object request translations and required-field checks together.
fn build_object(client: &mut Client, source: ClientRequest) -> Result<ClientRequest, &'static str> {
    let request = client.request();
    let invalid = |_| "Fluent builder rejected the typed recipe inputs";
    Ok(match source {
        ClientRequest::Create(source) => {
            let mut builder = request
                .create()
                .object_type(source.object_type())
                .attributes(attributes(source.attributes())?);
            if let Some(masks) = source.protection_storage_masks() {
                builder = builder.protection_storage_masks(
                    masks
                        .view()
                        .try_clone()
                        .map_err(|_| "protection masks copy failed")?,
                );
            }
            ClientRequest::Create(builder.build().map_err(invalid)?)
        }
        ClientRequest::DeriveKey(source) => {
            let (object_type, identifiers, method, parameters, source_attributes) =
                source.into_parts();
            let mut builder = request.derive_key().object_type(object_type);
            for identifier in identifiers {
                builder = builder.unique_identifier(identifier);
            }
            ClientRequest::DeriveKey(
                builder
                    .derivation_method(method)
                    .derivation_parameters(parameters)
                    .attributes(attributes(&source_attributes)?)
                    .build()
                    .map_err(invalid)?,
            )
        }
        ClientRequest::GetAttributes(source) => {
            let mut builder = request.get_attributes();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id);
            }
            for reference in source.attribute_references() {
                builder = builder.attribute_reference(reference.clone());
            }
            ClientRequest::GetAttributes(builder.build().map_err(invalid)?)
        }
        ClientRequest::GetAttributeList(source) => {
            let mut builder = request.get_attribute_list();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id);
            }
            ClientRequest::GetAttributeList(builder.build().map_err(invalid)?)
        }
        ClientRequest::Locate(source) => {
            let mut builder = request.locate(attributes(source.attributes())?);
            if let Some(value) = source.maximum_items() {
                builder = builder.maximum_items(value);
            }
            if let Some(value) = source.offset_items() {
                builder = builder.offset_items(value);
            }
            if let Some(value) = source.storage_status_mask() {
                builder = builder.storage_status_mask(value);
            }
            if let Some(value) = source.object_group_member() {
                builder = builder.object_group_member(value);
            }
            ClientRequest::Locate(builder.build_request().map_err(invalid)?)
        }
        ClientRequest::Ping(_) => ClientRequest::Ping(request.ping().build()),
        ClientRequest::GetConstraints(_) => {
            ClientRequest::GetConstraints(request.get_constraints().build())
        }
        ClientRequest::Activate(source) => {
            let mut builder = request.activate();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            ClientRequest::Activate(builder.build_request().map_err(invalid)?)
        }
        ClientRequest::Archive(source) => {
            let mut builder = request.archive();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            ClientRequest::Archive(builder.build_request().map_err(invalid)?)
        }
        ClientRequest::Recover(source) => {
            let mut builder = request.recover();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            ClientRequest::Recover(builder.build_request().map_err(invalid)?)
        }
        ClientRequest::Destroy(source) => ClientRequest::Destroy(
            request
                .destroy(
                    source
                        .unique_identifier()
                        .ok_or("Fluent Destroy requires a fixture identifier")?
                        .clone(),
                )
                .build(),
        ),
        ClientRequest::Export(source) => {
            let mut builder = request.export();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            ClientRequest::Export(builder.build().map_err(invalid)?)
        }
        ClientRequest::Import(source) => {
            let mut builder = request
                .import_object()
                .unique_identifier(source.unique_identifier().clone())
                .object_type(source.object_type())
                .attributes(attributes(source.attributes())?)
                .object(
                    source
                        .object()
                        .try_clone()
                        .map_err(|_| "Import object copy failed")?,
                );
            if let Some(value) = source.replace_existing() {
                builder = builder.replace_existing(value);
            }
            if let Some(value) = source.key_wrap_type() {
                builder = builder.key_wrap_type(value);
            }
            ClientRequest::Import(builder.build().map_err(invalid)?)
        }
        _ => return Err("no equivalent Rust Fluent request recipe"),
    })
}

fn build_simple(
    client: &mut Client,
    source: &ClientRequest,
) -> Result<ClientRequest, &'static str> {
    let request = client.request();
    let invalid = |_| "Fluent builder rejected the typed recipe inputs";
    Ok(match source {
        ClientRequest::Query(source) => {
            let mut builder = request.query().functions(source.functions().to_vec());
            if let Some(groups) = source.object_groups() {
                builder = builder.object_groups(groups.to_vec());
            }
            ClientRequest::Query(builder.build().map_err(invalid)?)
        }
        ClientRequest::DiscoverVersions(source) => {
            let mut builder = request.discover_versions();
            if !source.protocol_versions().is_empty() {
                builder = builder.protocol_versions(source.protocol_versions().to_vec());
            }
            ClientRequest::DiscoverVersions(builder.build().map_err(invalid)?)
        }
        ClientRequest::GetUsageAllocation(source) => {
            let mut builder = request
                .get_usage_allocation()
                .usage_limits_count(source.usage_limits_count());
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            ClientRequest::GetUsageAllocation(builder.build().map_err(invalid)?)
        }
        ClientRequest::RngRetrieve(source) => ClientRequest::RngRetrieve(
            request
                .rng_retrieve()
                .data_length(source.data_length())
                .build()
                .map_err(invalid)?,
        ),
        ClientRequest::Revoke(source) => {
            let mut builder = request.revoke(source.revocation_reason());
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id.clone());
            }
            if let Some(message) = source.revocation_message() {
                builder = builder.revocation_message(message);
            }
            if let Some(date) = source.compromise_occurrence_date() {
                builder = builder.compromise_occurrence_date(date);
            }
            ClientRequest::Revoke(builder.build_request().map_err(invalid)?)
        }
        _ => return Err("no equivalent Rust Fluent request recipe"),
    })
}

fn build_mutation(
    client: &mut Client,
    source: &ClientRequest,
) -> Result<ClientRequest, &'static str> {
    let request = client.request();
    let invalid = |_| "Fluent builder rejected the typed recipe inputs";
    let copy_item =
        |value: &kmipkit::ttlv::Item| value.try_clone().map_err(|_| "attribute copy failed");
    Ok(match source {
        ClientRequest::AddAttribute(source) => {
            let mut builder = request
                .add_attribute()
                .attribute_item(copy_item(source.new_attribute().item())?);
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id);
            }
            ClientRequest::AddAttribute(builder.build().map_err(invalid)?)
        }
        ClientRequest::SetAttribute(source) => {
            let mut builder = request
                .set_attribute()
                .attribute_item(copy_item(source.new_attribute().item())?);
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id);
            }
            ClientRequest::SetAttribute(builder.build().map_err(invalid)?)
        }
        ClientRequest::ModifyAttribute(source) => {
            let mut builder =
                request
                    .modify_attribute()
                    .new_attribute(kmipkit::protocol::NewAttribute::new(copy_item(
                        source.new_attribute().item(),
                    )?));
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id);
            }
            if let Some(attribute) = source.current_attribute() {
                builder = builder.current_attribute(kmipkit::protocol::CurrentAttribute::new(
                    copy_item(attribute.item())?,
                ));
            }
            ClientRequest::ModifyAttribute(builder.build().map_err(invalid)?)
        }
        ClientRequest::DeleteAttribute(source) => {
            let mut builder = request.delete_attribute();
            if let Some(id) = source.unique_identifier() {
                builder = builder.unique_identifier(id);
            }
            if let Some(attribute) = source.current_attribute() {
                builder = builder.current_attribute_item(copy_item(attribute.item())?);
            }
            if let Some(reference) = source.attribute_reference() {
                builder = builder.attribute_reference(reference.clone());
            }
            ClientRequest::DeleteAttribute(builder.build().map_err(invalid)?)
        }
        _ => return Err("no equivalent Rust Fluent attribute recipe"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kmipkit::client_config::{ClientConfiguration, client_extension_registry};
    use kmipkit::protocol::{
        KeyCompressionType, KeyFormatType, KeyWrapType, LocateRequest, ObjectGroupMember,
        RevocationReason, RevokeRequest, StorageStatusMask, UniqueIdentifier,
    };
    use kmipkit::transport_config::{
        CertificateInput, ClientIdentity, Endpoint, PrivateKeyInput, TransportConfig, TrustSource,
    };

    fn fixture_client() -> Client {
        let registry =
            client_extension_registry(Vec::new(), kmipkit::protocol::extension::defaults())
                .expect("empty extension registry");
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bindings/shared/fixtures/login-mtls");
        let transport = TransportConfig::builder(Endpoint::raw_tls("127.0.0.1", 1))
            .client_identity(ClientIdentity::new(
                CertificateInput::from_pem_file(fixture.join("client-cert.pem"))
                    .expect("test certificate"),
                PrivateKeyInput::from_pem_file(fixture.join("client-key.pem"))
                    .expect("test private key"),
            ))
            .trust_source(TrustSource::certificate_authorities(vec![
                CertificateInput::from_pem_file(fixture.join("server-cert.pem"))
                    .expect("test trust anchor"),
            ]))
            .build()
            .expect("valid endpoint configuration");
        Client::new(ClientConfiguration::new(registry), transport)
            .expect("client construction without connecting")
    }

    #[test]
    fn optional_get_selectors_survive_fluent_construction() {
        let mut client = fixture_client();
        let id = UniqueIdentifier::TextString("fixture-key".into());
        let format = KeyFormatType::from_raw(7);
        let wrapping = KeyWrapType::from_raw(2);
        let compression = KeyCompressionType::from_raw(1);
        let fixture = GetRequest::new()
            .with_unique_identifier(id.clone())
            .with_key_format_type(format)
            .with_key_wrap_type(wrapping)
            .with_key_compression_type(compression)
            .with_key_wrapping_specification(kmipkit::ttlv::Structure::new());

        let ClientRequest::Get(result) = build(&mut client, ClientRequest::Get(fixture))
            .expect("Fluent Get with optional selectors")
        else {
            panic!("expected Get");
        };
        assert_eq!(result.unique_identifier(), Some(&id));
        assert_eq!(result.key_format_type(), Some(format));
        assert_eq!(result.key_wrap_type(), Some(wrapping));
        assert_eq!(result.key_compression_type(), Some(compression));
        assert!(result.key_wrapping_specification().is_some());
    }

    #[test]
    fn locate_and_revoke_preserve_explicit_optional_values() {
        let mut client = fixture_client();
        let storage = StorageStatusMask::from_raw(3);
        let group = ObjectGroupMember::from_raw(1);
        let locate = LocateRequest::new(AttributeSet::new())
            .with_maximum_items(3)
            .with_offset_items(2)
            .with_storage_status_mask(storage)
            .with_object_group_member(group);
        let ClientRequest::Locate(result) = build(&mut client, ClientRequest::Locate(locate))
            .expect("Fluent Locate with explicit filters")
        else {
            panic!("expected Locate");
        };
        assert_eq!(result.maximum_items(), Some(3));
        assert_eq!(result.offset_items(), Some(2));
        assert_eq!(result.storage_status_mask(), Some(storage));
        assert_eq!(result.object_group_member(), Some(group));

        let revoke = RevokeRequest::new(RevocationReason::from_raw(2))
            .with_revocation_message("fixture compromise".into())
            .with_compromise_occurrence_date(1);
        let ClientRequest::Revoke(result) = build(&mut client, ClientRequest::Revoke(revoke))
            .expect("Fluent Revoke with explicit message and date")
        else {
            panic!("expected Revoke");
        };
        assert_eq!(result.revocation_message(), Some("fixture compromise"));
        assert_eq!(result.compromise_occurrence_date(), Some(1));
    }
}
