//! The stable C application binary interface for `KMIPKit`.
#![deny(unsafe_code)]
#[allow(unsafe_code)]
mod extension_registry;
#[allow(dead_code)]
mod public_api_generated;

#[doc(hidden)]
#[cfg(feature = "coverage-c-consumer")]
pub use extension_registry::coverage_consumer_test_link_anchor as __coverage_consumer_test_link_anchor;

#[cfg(test)]
#[allow(unsafe_code)]
#[path = "../tests/support/profile_readiness_identifier_parity_tests.rs"]
mod profile_readiness_identifier_parity_tests;

#[repr(C)]
pub struct kmipkit_extension_identity_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_extension_compatibility_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_ttlv_path_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_extension_discriminator_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_extension_schema_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_extension_information_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_extension_definition_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_extension_registry_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_configuration_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_transport_config_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_batch_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_batch_response_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_batch_item_response_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_async_operation_outcome_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_profile_validation_error_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_profile_validation_result_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_listener_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_listener_connection_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_role_reversed_session_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_incoming_server_batch_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_server_request_dispatcher_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_profile_readiness_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_fluent_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_protection_storage_masks_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_attribute_set_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_key_wrapping_specification_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_one_time_password_credential_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_derivation_parameters_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_defaults_information_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_async_request_entry_t {
    _private: [u8; 0],
}

/// Common result fields for one explicit asynchronous follow-up operation.
#[repr(C)]
pub struct kmipkit_client_async_operation_metadata_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub operation: u32,
    pub outcome_kind: u32,
    pub result_status: u32,
    pub has_result_reason: u32,
    pub result_reason: u32,
    pub has_cancellation_result: u32,
    pub cancellation_result: u32,
    pub has_result_message: u32,
    pub reserved: u32,
    pub result_message_data: *const u8,
    pub result_message_length: u64,
}

/// Fixed-width typed view of one asynchronous response. Correlation bytes
/// borrow from the open outcome; the Table 286 payload remains generic TTLV.
#[repr(C)]
#[derive(Default)]
pub struct kmipkit_client_async_operation_response_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub operation: u32,
    pub result_status: u32,
    pub is_pending: u32,
    pub has_cancellation_result: u32,
    pub cancellation_result: u32,
    pub has_asynchronous_correlation_value: u32,
    pub asynchronous_correlation_value: kmipkit_byte_span_v1_t,
    pub has_response_payload: u32,
    pub reserved: u32,
    pub response_payload_member_count: u64,
}
/// Fixed-width typed view of one Query Asynchronous Requests entry (Table 286).
/// Borrowed byte spans remain valid only while the entry handle is open.
#[repr(C)]
#[derive(Default)]
pub struct kmipkit_async_request_entry_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub operation: u32,
    pub processing_stage: u32,
    pub submission_date: i64,
    pub has_result_status: u32,
    pub result_status: u32,
    pub has_result_reason: u32,
    pub result_reason: u32,
    pub has_batch_item: u32,
    pub has_result_message: u32,
    pub asynchronous_correlation_value: kmipkit_byte_span_v1_t,
    pub result_message: kmipkit_byte_span_v1_t,
}
#[repr(C)]
pub struct kmipkit_usage_allocation_context_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_lease_context_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_split_key_reference_t {
    _private: [u8; 0],
}

/// Common operation outcome fields, versioned independently from opaque handles.
#[repr(C)]
pub struct kmipkit_client_batch_item_metadata_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    /// `1` for a completed outcome and `2` for a Pending outcome.
    pub outcome_kind: u32,
    pub result_status: u32,
    pub has_result_reason: u32,
    pub result_reason: u32,
}

/// Version 2 adds the source operation and exact optional Result Message while
/// leaving the version 1 metadata record unchanged.
#[repr(C)]
pub struct kmipkit_client_batch_item_metadata_v2_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub operation: u32,
    /// `1` for a completed outcome and `2` for a Pending outcome.
    pub outcome_kind: u32,
    pub result_status: u32,
    pub has_result_reason: u32,
    pub result_reason: u32,
    pub has_result_message: u32,
    pub reserved: u32,
    /// Borrowed UTF-8 bytes, valid while the item-response handle remains open.
    pub result_message_data: *const u8,
    pub result_message_length: u64,
}

/// One exact signed KMIP Protocol Version Major/Minor pair.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct kmipkit_protocol_version_v1_t {
    pub major: i32,
    pub minor: i32,
}

#[repr(C)]
pub struct kmipkit_validated_extension_value_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_registered_extension_value_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_request_message_extension_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_ttlv_structure_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_attribute_set_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_request_message_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_request_header_view_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_request_batch_item_view_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_response_message_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_response_header_view_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_response_batch_item_view_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_message_extension_view_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_message_validation_error_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_client_batch_item_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_symmetric_key_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_create_key_pair_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_set_attribute_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_add_attribute_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_delete_attribute_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_locate_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_revoke_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_crypto_operation_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_ping_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_create_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_create_credential_object_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_kmip30_operation_builder_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_register_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_add_attribute_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_adjust_attribute_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_delete_attribute_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_modify_attribute_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_set_attribute_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_get_attributes_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_get_attribute_list_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_cancel_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_poll_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_process_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_query_async_requests_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_revocation_reason_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_revoke_request_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_nonce_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_secret_bytes_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_secret_text_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_credential_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_credential_value_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_authentication_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_cryptographic_parameters_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_validation_report_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_credential_view_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_attestation_credential_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_device_credential_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_username_and_password_credential_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_hashed_password_credential_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_hashed_password_timestamp_sequence_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_extension_child_rule_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_extension_order_constraint_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_ttlv_value_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_extension_recognition_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_raw_tag_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_tag_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_ttlv_item_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_codec_limits_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_ttlv_structure_view_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_ttlv_item_view_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct kmipkit_ttlv_value_view_t {
    _private: [u8; 0],
}

#[repr(C)]
pub struct kmipkit_extension_registry_limits_t {
    pub max_definitions: u64,
    pub max_schema_nodes: u64,
    pub max_child_rules_per_structure: u64,
    pub max_text_bytes_per_field: u64,
    pub max_registry_text_bytes: u64,
    pub max_discriminator_scalar_bytes: u64,
    pub max_total_discriminator_scalar_bytes: u64,
    pub max_constraint_members_per_rule: u64,
    pub max_total_constraint_members: u64,
    pub max_payload_index_records: u64,
    pub max_lookup_comparisons: u64,
    pub max_depth: u64,
}

#[repr(C)]
#[allow(clippy::struct_field_names)]
pub struct kmipkit_extension_registry_limits_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub max_definitions: u64,
    pub max_schema_nodes: u64,
    pub max_child_rules_per_structure: u64,
    pub max_text_bytes_per_field: u64,
    pub max_registry_text_bytes: u64,
    pub max_discriminator_scalar_bytes: u64,
    pub max_total_discriminator_scalar_bytes: u64,
    pub max_constraint_members_per_rule: u64,
    pub max_total_constraint_members: u64,
    pub max_payload_index_records: u64,
    pub max_lookup_comparisons: u64,
    pub max_depth: u64,
}

/// A non-owning byte span supplied for one ABI call.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct kmipkit_byte_span_v1_t {
    pub data: *const u8,
    pub length: u64,
}

/// Borrowed safe metadata for one local validation issue. Spans remain valid while the report is open.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct kmipkit_validation_issue_view_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    /// 1 for Error, 2 for Warning, or 3 for Info.
    pub severity: u32,
    /// 1 for OASIS, or 2 for a `KMIPKit` project rule.
    pub source_kind: u32,
    pub code: kmipkit_byte_span_v1_t,
    pub path: kmipkit_byte_span_v1_t,
    /// OASIS document for source kind 1; project rule identifier for source kind 2.
    pub source_identifier: kmipkit_byte_span_v1_t,
    /// Exact OASIS clause for source kind 1; empty for project rules.
    pub source_reference: kmipkit_byte_span_v1_t,
}

/// Versioned, redacted profile validation details. UTF-8 pointer/length pairs remain valid while
/// the owning `kmipkit_profile_validation_error_t` handle remains open.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_profile_validation_error_view_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    /// 0 for no source, 1 for a clause ID, or 2 for a source-gap ID and locator.
    pub source_kind: u32,
    /// 1 when `batch_item_index` contains a zero-based request item index; otherwise 0.
    pub batch_item_index_present: u32,
    pub batch_item_index: u64,
    pub error_code_data: *const u8,
    pub error_code_length: u64,
    pub profile_id_data: *const u8,
    pub profile_id_length: u64,
    pub requirement_id_data: *const u8,
    pub requirement_id_length: u64,
    /// Clause ID for source kind 1, gap ID for source kind 2, otherwise an empty span.
    pub source_id_data: *const u8,
    pub source_id_length: u64,
    /// Catalogued locator for source kind 2, otherwise an empty span.
    pub source_locator_data: *const u8,
    pub source_locator_length: u64,
}

/// One local evidence record accepted by the profile readiness evaluator.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct kmipkit_profile_evidence_record_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub requirement_id: kmipkit_byte_span_v1_t,
    /// 0 reports failure and 1 reports pass. Other values are rejected.
    pub passed: u8,
    pub reserved_0: u8,
    pub reserved_1: u8,
    pub reserved_2: u8,
    pub reserved_3: u8,
    pub reserved_4: u8,
    pub reserved_5: u8,
    pub reserved_6: u8,
}

/// Versioned snapshot view. Its spans borrow from the readiness handle until release.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct kmipkit_profile_readiness_view_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub profile_id: kmipkit_byte_span_v1_t,
    pub effective_state: kmipkit_byte_span_v1_t,
    pub target_selected: u8,
    pub runtime_validation_available: u8,
    pub requirement_records_complete: u8,
    pub published_claim: u8,
    pub reserved_0: u8,
    pub reserved_1: u8,
    pub reserved_2: u8,
    pub reserved_3: u8,
    pub blocker_count: u64,
}

/// One redacted readiness blocker with presence-tagged stable identifiers.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct kmipkit_profile_readiness_blocker_view_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub kind: kmipkit_byte_span_v1_t,
    pub message: kmipkit_byte_span_v1_t,
    pub requirement_id_present: u8,
    pub profile_id_present: u8,
    pub test_id_present: u8,
    pub source_clause_id_present: u8,
    pub reserved_0: u8,
    pub reserved_1: u8,
    pub reserved_2: u8,
    pub reserved_3: u8,
    pub requirement_id: kmipkit_byte_span_v1_t,
    pub profile_id: kmipkit_byte_span_v1_t,
    pub test_id: kmipkit_byte_span_v1_t,
    pub source_clause_id: kmipkit_byte_span_v1_t,
}

/// Generic versioned view over one generated profile catalog row or nested string relation.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct kmipkit_profile_catalog_row_view_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub row_kind: u32,
    pub reserved: u32,
    pub profile_id: kmipkit_byte_span_v1_t,
    pub name: kmipkit_byte_span_v1_t,
    pub applicability: kmipkit_byte_span_v1_t,
    pub claim_state: kmipkit_byte_span_v1_t,
    pub selected_target: u8,
    pub has_accepted_deviation: u8,
    pub source_keyword_present: u8,
    pub source_force_present: u8,
    pub source_gap_id_present: u8,
    pub source_locator_present: u8,
    pub reserved_flag_0: u8,
    pub reserved_flag_1: u8,
    pub requirement_id: kmipkit_byte_span_v1_t,
    pub source_clause_id: kmipkit_byte_span_v1_t,
    pub source_keyword: kmipkit_byte_span_v1_t,
    pub source_force: kmipkit_byte_span_v1_t,
    pub source_gap_id: kmipkit_byte_span_v1_t,
    pub source_locator: kmipkit_byte_span_v1_t,
    pub verification_category: kmipkit_byte_span_v1_t,
    pub scope_state: kmipkit_byte_span_v1_t,
    pub test_id: kmipkit_byte_span_v1_t,
    pub official_case_id: kmipkit_byte_span_v1_t,
    pub mandatory_status: kmipkit_byte_span_v1_t,
    pub fixture_availability: kmipkit_byte_span_v1_t,
    /// Text payload for nested string relations; empty for compound relation rows.
    pub text_value: kmipkit_byte_span_v1_t,
}

/// Exact wire value for the three Unique Identifier forms accepted by KMIP
/// §§6.1.8–6.1.10. Text bytes are borrowed on input and output.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_unique_identifier_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    /// 1 `TextString`, 2 `Enumeration`, or 3 `Integer`.
    pub kind: u32,
    pub reserved: u32,
    pub text_data: *const u8,
    pub text_length: u64,
    pub enumeration_value: u32,
    pub integer_value: i32,
}

/// Versioned semantic input for the common Create Symmetric Key task.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_symmetric_key_request_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub cryptographic_algorithm: u32,
    pub cryptographic_length: i32,
    pub cryptographic_usage_mask: i32,
    pub name_present: u8,
    pub reserved_0: u8,
    pub reserved_1: u8,
    pub reserved_2: u8,
    pub name: kmipkit_byte_span_v1_t,
}

/// Versioned semantic input for a Create Key Pair request.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_create_key_pair_request_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub cryptographic_algorithm: u32,
    pub cryptographic_length: i32,
    pub private_usage_mask_present: u8,
    pub public_usage_mask_present: u8,
    pub reserved_0: u8,
    pub reserved_1: u8,
    pub private_usage_mask: i32,
    pub public_usage_mask: i32,
}

/// Simplified, versioned TLS 1.3/mTLS client configuration using DER byte spans and default
/// transport timeouts. Certificate arrays and all spans are borrowed for the constructor call.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_mtls_client_config_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub endpoint_host: kmipkit_byte_span_v1_t,
    pub endpoint_port: u16,
    pub reserved: u16,
    pub tls_server_name: kmipkit_byte_span_v1_t,
    pub client_certificates: *const kmipkit_byte_span_v1_t,
    pub client_certificate_count: u64,
    pub client_private_key: kmipkit_byte_span_v1_t,
    pub trust_certificates: *const kmipkit_byte_span_v1_t,
    pub trust_certificate_count: u64,
    /// Zero selects the standard 8 MiB request limit.
    pub max_request_bytes: u64,
}

/// One lossless KMIP Attribute Reference returned by a successful operation.
/// Name-form spans are borrowed while the response handle remains open.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_attribute_reference_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub kind: u32,
    pub reserved: u32,
    pub tag_value: u32,
    pub reserved2: u32,
    pub vendor_identification_data: *const u8,
    pub vendor_identification_length: u64,
    pub attribute_name_data: *const u8,
    pub attribute_name_length: u64,
}

pub const KMIPKIT_ATTRIBUTE_REFERENCE_KIND_TAG: u32 = 1;
pub const KMIPKIT_ATTRIBUTE_REFERENCE_KIND_NAME: u32 = 2;

pub const KMIPKIT_UNIQUE_IDENTIFIER_KIND_TEXT_STRING: u32 = 1;
pub const KMIPKIT_UNIQUE_IDENTIFIER_KIND_ENUMERATION: u32 = 2;
pub const KMIPKIT_UNIQUE_IDENTIFIER_KIND_INTEGER: u32 = 3;
pub const KMIPKIT_UNIQUE_IDENTIFIER_KIND_IDENTIFIER: u32 = 4;
pub const KMIPKIT_UNIQUE_IDENTIFIER_KIND_REFERENCE: u32 = 5;
pub const KMIPKIT_UNIQUE_IDENTIFIER_KIND_NAME_REFERENCE: u32 = 6;

/// One explicitly encoded transport certificate, key, or revocation input.
#[repr(C)]
pub struct kmipkit_transport_input_v1_t {
    pub source_kind: u32,
    pub encoding: u32,
    pub data: kmipkit_byte_span_v1_t,
}

/// One connect, write, read, or total timeout setting.
#[repr(C)]
pub struct kmipkit_timeout_limit_v1_t {
    pub kind: u32,
    pub reserved: u32,
    pub seconds: u64,
    pub nanoseconds: u32,
    pub reserved2: u32,
}

/// Versioned per-exchange timeout overrides for `kmipkit_client_execute_with_options_v1`.
/// A timeout with kind zero and zero duration inherits the client's configured policy.
#[repr(C)]
pub struct kmipkit_request_options_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub connect_timeout: kmipkit_timeout_limit_v1_t,
    pub write_timeout: kmipkit_timeout_limit_v1_t,
    pub read_timeout: kmipkit_timeout_limit_v1_t,
    pub total_timeout: kmipkit_timeout_limit_v1_t,
}

/// Borrowed, explicit profile selection for one client exchange.
#[repr(C)]
pub struct kmipkit_profile_validation_selection_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub profile_id_data: *const u8,
    pub profile_id_data_length: u64,
    pub profile_id_offsets: *const u64,
    pub profile_id_lengths: *const u64,
    pub profile_id_count: u64,
}

/// Versioned input for constructing KMIP 2.1 Cryptographic Parameters.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_cryptographic_parameters_fields_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub block_cipher_mode_present: u8,
    pub block_cipher_mode: u32,
    pub padding_method_present: u8,
    pub padding_method: u32,
    pub hashing_algorithm_present: u8,
    pub hashing_algorithm: u32,
    pub key_role_type_present: u8,
    pub key_role_type: u32,
    pub digital_signature_algorithm_present: u8,
    pub digital_signature_algorithm: u32,
    pub cryptographic_algorithm_present: u8,
    pub cryptographic_algorithm: u32,
    pub random_iv_present: u8,
    pub random_iv: u8,
    pub iv_length_present: u8,
    pub iv_length: i32,
    pub tag_length_present: u8,
    pub tag_length: i32,
    pub fixed_field_length_present: u8,
    pub fixed_field_length: i32,
    pub invocation_field_length_present: u8,
    pub invocation_field_length: i32,
    pub counter_length_present: u8,
    pub counter_length: i32,
    pub initial_counter_value_present: u8,
    pub initial_counter_value: i32,
    pub salt_length_present: u8,
    pub salt_length: i32,
    pub mask_generator_present: u8,
    pub mask_generator: u32,
    pub mask_generator_hashing_algorithm_present: u8,
    pub mask_generator_hashing_algorithm: u32,
    pub p_source_present: u8,
    pub p_source: *const u8,
    pub p_source_length: u64,
    pub trailer_field_present: u8,
    pub trailer_field: i32,
}

/// Versioned input for constructing KMIP 2.1 / 3.0 Cryptographic Parameters.
/// Appends KMIP 3.0 PQC / KEM parameters without altering the v1 prefix.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_cryptographic_parameters_fields_v2_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub block_cipher_mode_present: u8,
    pub block_cipher_mode: u32,
    pub padding_method_present: u8,
    pub padding_method: u32,
    pub hashing_algorithm_present: u8,
    pub hashing_algorithm: u32,
    pub key_role_type_present: u8,
    pub key_role_type: u32,
    pub digital_signature_algorithm_present: u8,
    pub digital_signature_algorithm: u32,
    pub cryptographic_algorithm_present: u8,
    pub cryptographic_algorithm: u32,
    pub random_iv_present: u8,
    pub random_iv: u8,
    pub iv_length_present: u8,
    pub iv_length: i32,
    pub tag_length_present: u8,
    pub tag_length: i32,
    pub fixed_field_length_present: u8,
    pub fixed_field_length: i32,
    pub invocation_field_length_present: u8,
    pub invocation_field_length: i32,
    pub counter_length_present: u8,
    pub counter_length: i32,
    pub initial_counter_value_present: u8,
    pub initial_counter_value: i32,
    pub salt_length_present: u8,
    pub salt_length: i32,
    pub mask_generator_present: u8,
    pub mask_generator: u32,
    pub mask_generator_hashing_algorithm_present: u8,
    pub mask_generator_hashing_algorithm: u32,
    pub p_source_present: u8,
    pub p_source: *const u8,
    pub p_source_length: u64,
    pub trailer_field_present: u8,
    pub trailer_field: i32,
    pub kem_algorithm_present: u8,
    pub kem_algorithm: u32,
    pub deterministic_present: u8,
    pub deterministic: u8,
    pub context_string_present: u8,
    pub context_string: *const u8,
    pub context_string_length: u64,
    pub seed_present: u8,
    pub seed: *const u8,
    pub seed_length: u64,
    pub input_key_material_present: u8,
    pub input_key_material: *const u8,
    pub input_key_material_length: u64,
}

/// Versioned input/output for constructing KMIP 3.0 Cryptographic Parameters.
/// Appends KMIP 3.0 Internal, External Mu, and Random fields without altering v2.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_cryptographic_parameters_fields_v3_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub block_cipher_mode_present: u8,
    pub block_cipher_mode: u32,
    pub padding_method_present: u8,
    pub padding_method: u32,
    pub hashing_algorithm_present: u8,
    pub hashing_algorithm: u32,
    pub key_role_type_present: u8,
    pub key_role_type: u32,
    pub digital_signature_algorithm_present: u8,
    pub digital_signature_algorithm: u32,
    pub cryptographic_algorithm_present: u8,
    pub cryptographic_algorithm: u32,
    pub random_iv_present: u8,
    pub random_iv: u8,
    pub iv_length_present: u8,
    pub iv_length: i32,
    pub tag_length_present: u8,
    pub tag_length: i32,
    pub fixed_field_length_present: u8,
    pub fixed_field_length: i32,
    pub invocation_field_length_present: u8,
    pub invocation_field_length: i32,
    pub counter_length_present: u8,
    pub counter_length: i32,
    pub initial_counter_value_present: u8,
    pub initial_counter_value: i32,
    pub salt_length_present: u8,
    pub salt_length: i32,
    pub mask_generator_present: u8,
    pub mask_generator: u32,
    pub mask_generator_hashing_algorithm_present: u8,
    pub mask_generator_hashing_algorithm: u32,
    pub p_source_present: u8,
    pub p_source: *const u8,
    pub p_source_length: u64,
    pub trailer_field_present: u8,
    pub trailer_field: i32,
    pub kem_algorithm_present: u8,
    pub kem_algorithm: u32,
    pub deterministic_present: u8,
    pub deterministic: u8,
    pub context_string_present: u8,
    pub context_string: *const u8,
    pub context_string_length: u64,
    pub seed_present: u8,
    pub seed: *const u8,
    pub seed_length: u64,
    pub input_key_material_present: u8,
    pub input_key_material: *const u8,
    pub input_key_material_length: u64,
    pub internal_present: u8,
    pub internal: u8,
    pub external_mu_present: u8,
    pub external_mu: u8,
    pub random_present: u8,
    pub random: *const u8,
    pub random_length: u64,
}

/// Caller-owned object state for one request batch item.
#[repr(C)]
pub struct kmipkit_profile_object_state_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub batch_item_index: u64,
    pub unique_identifier_data: *const u8,
    pub unique_identifier_length: u64,
    pub known_fields: u32,
    pub boolean_values: u32,
    pub usage_limits_total: i64,
    pub usage_limits_count: i64,
}

/// Borrowed caller-owned state supplied only for one profile-validated exchange.
#[repr(C)]
pub struct kmipkit_profile_validation_context_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub object_states: *const kmipkit_profile_object_state_v1_t,
    pub object_state_count: u64,
}

/// Versioned, payload-free details for one generic TTLV decoder failure.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_ttlv_decode_error_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub kind: u32,
    pub byte_offset: u64,
}

/// Versioned, payload-free details for one credential validation failure.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmipkit_credential_validation_error_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    /// Stable category code, or zero when the last failure was not credential validation.
    pub kind: u32,
}

/// Versioned production transport inputs. All spans are borrowed only for the
/// constructor call; the validated configuration owns its parsed material.
#[repr(C)]
pub struct kmipkit_transport_config_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub endpoint_kind: u32,
    pub trust_kind: u32,
    pub flags: u32,
    pub reserved: u32,
    pub endpoint: kmipkit_byte_span_v1_t,
    pub endpoint_port: u16,
    pub reserved2: u16,
    pub client_certificates: *const kmipkit_transport_input_v1_t,
    pub client_certificate_count: u64,
    pub client_private_key: kmipkit_transport_input_v1_t,
    pub trust_certificates: *const kmipkit_transport_input_v1_t,
    pub trust_certificate_count: u64,
    pub revocation_lists: *const kmipkit_transport_input_v1_t,
    pub revocation_list_count: u64,
    pub tls_server_name: kmipkit_byte_span_v1_t,
    pub target_uri: kmipkit_byte_span_v1_t,
    pub connect_timeout: kmipkit_timeout_limit_v1_t,
    pub write_timeout: kmipkit_timeout_limit_v1_t,
    pub read_timeout: kmipkit_timeout_limit_v1_t,
    pub total_timeout: kmipkit_timeout_limit_v1_t,
    pub max_request_bytes: u64,
}

pub const KMIPKIT_TRANSPORT_CONFIG_FLAG_TLS12_COMPAT: u32 = 0x0000_0004;

/// Versioned configuration for a TLS 1.3/1.2 server listener.
#[repr(C)]
pub struct kmipkit_listener_transport_config_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub flags: u32,
    pub bind_port: u16,
    pub reserved: u16,
    pub bind_host: kmipkit_byte_span_v1_t,
    pub server_certificates: *const kmipkit_transport_input_v1_t,
    pub server_certificate_count: u64,
    pub server_private_key: kmipkit_transport_input_v1_t,
    pub trust_certificates: *const kmipkit_transport_input_v1_t,
    pub trust_certificate_count: u64,
    pub read_timeout: kmipkit_timeout_limit_v1_t,
    pub write_timeout: kmipkit_timeout_limit_v1_t,
    pub max_request_bytes: u64,
}

/// Additional listener configuration for transport paths, encodings and CRLs.
#[repr(C)]
pub struct kmipkit_listener_options_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub target_path: kmipkit_byte_span_v1_t,
    pub revocation_lists: *const kmipkit_transport_input_v1_t,
    pub revocation_list_count: u64,
    pub wire_encoding: u32,
    pub reserved: u32,
}

/// Metadata view of one incoming Server-to-Client request item.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct kmipkit_server_request_item_view_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub operation: u32,
    pub unique_batch_item_id_data: *const u8,
    pub unique_batch_item_id_length: u64,
}

/// Versioned capabilities provided by a C application for Server-to-Client Query responses.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct kmipkit_s2c_capabilities_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub operations: *const u32,
    pub operations_count: u32,
    pub object_types: *const u32,
    pub object_types_count: u32,
    pub vendor_identification_data: *const u8,
    pub vendor_identification_length: u64,
    pub extension_tags: *const u32,
    pub extension_tags_count: u32,
    pub reserved: u32,
}

/// S2C Query capabilities with borrowed Extension Information handles.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct kmipkit_s2c_capabilities_v2_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub base: kmipkit_s2c_capabilities_v1_t,
    pub extension_information: *const *mut kmipkit_extension_information_t,
    pub extension_information_count: u32,
    pub reserved: u32,
}

/// S2C Query capabilities (ABI version 3) exposing all KMIP 2.1/3.0 Query fields.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct kmipkit_s2c_capabilities_v3_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub base: kmipkit_s2c_capabilities_v2_t,
    pub server_information: *mut kmipkit_ttlv_structure_t,
    pub application_namespaces: *const kmipkit_byte_span_v1_t,
    pub application_namespaces_count: u32,
    pub attestation_types_count: u32,
    pub attestation_types: *const u32,
    pub rng_parameters: *const *mut kmipkit_ttlv_structure_t,
    pub rng_parameters_count: u32,
    pub profile_information_count: u32,
    pub profile_information: *const *mut kmipkit_ttlv_structure_t,
    pub validation_information: *const *mut kmipkit_ttlv_structure_t,
    pub validation_information_count: u32,
    pub capability_information_count: u32,
    pub capability_information: *const *mut kmipkit_ttlv_structure_t,
    pub client_registration_methods: *const u32,
    pub client_registration_methods_count: u32,
    pub reserved: u32,
    pub defaults_information: *mut kmipkit_ttlv_structure_t,
    pub protection_storage_masks: *mut kmipkit_ttlv_structure_t,
    pub credential_information: *const *mut kmipkit_ttlv_structure_t,
    pub credential_information_count: u32,
    pub reserved2: u32,
}

/// Operation result populated by C application callbacks for Server-to-Client operations (ABI version 1).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct kmipkit_s2c_operation_result_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub result_status: u32,
    pub has_result_reason: u32,
    pub result_reason: u32,
    pub reserved: u32,
    pub result_message_data: *const u8,
    pub result_message_length: u64,
}

/// C callback dispatch table for Server-to-Client operations (ABI version 1).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct kmipkit_server_request_handler_v1_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub user_data: *mut core::ffi::c_void,
    pub handle_discover_versions: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            protocol_version_major: u32,
            protocol_version_minor: u32,
            supported_versions_out: *mut u32,
            supported_versions_capacity: u32,
            supported_versions_count_out: *mut u32,
        ) -> u32,
    >,
    pub handle_notify: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            unique_identifier_data: *const u8,
            unique_identifier_length: u64,
        ) -> u32,
    >,
    pub handle_put: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            unique_identifier_data: *const u8,
            unique_identifier_length: u64,
            object_ttlv_data: *const u8,
            object_ttlv_length: u64,
        ) -> u32,
    >,
    pub handle_query: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            query_function_flags: u32,
        ) -> u32,
    >,
    pub handle_set_endpoint_role: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            target_role: u32,
        ) -> u32,
    >,
}

/// C callback dispatch table for Server-to-Client operations (ABI version 2).
#[derive(Clone, Copy)]
#[repr(C)]
#[allow(clippy::type_complexity)] // The callback signatures mirror the stable C ABI contract.
pub struct kmipkit_server_request_handler_v2_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub user_data: *mut core::ffi::c_void,
    pub handle_discover_versions: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            protocol_version_major: u32,
            protocol_version_minor: u32,
            supported_versions_out: *mut u32,
            supported_versions_capacity: u32,
            supported_versions_count_out: *mut u32,
        ) -> u32,
    >,
    pub handle_notify: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            unique_identifier_data: *const u8,
            unique_identifier_length: u64,
            attributes_ttlv_data: *const u8,
            attributes_ttlv_length: u64,
        ) -> u32,
    >,
    pub handle_put: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            put_function: u32,
            unique_identifier_data: *const u8,
            unique_identifier_length: u64,
            replaced_unique_identifier_data: *const u8,
            replaced_unique_identifier_length: u64,
            object_ttlv_data: *const u8,
            object_ttlv_length: u64,
            attributes_ttlv_data: *const u8,
            attributes_ttlv_length: u64,
        ) -> u32,
    >,
    pub handle_query: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            query_function_flags: u32,
            out_capabilities: *mut kmipkit_s2c_capabilities_v1_t,
        ) -> u32,
    >,
    pub handle_set_endpoint_role: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            target_role: u32,
        ) -> u32,
    >,
}

/// C callback dispatch table for Server-to-Client operations (ABI version 3),
/// supporting granular `KmipOperationResult` (status, reason, message) error returns.
#[derive(Clone, Copy)]
#[repr(C)]
#[allow(clippy::type_complexity)] // The callback signatures mirror the stable C ABI contract.
pub struct kmipkit_server_request_handler_v3_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub user_data: *mut core::ffi::c_void,
    pub handle_discover_versions: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            protocol_version_major: u32,
            protocol_version_minor: u32,
            supported_versions_out: *mut u32,
            supported_versions_capacity: u32,
            supported_versions_count_out: *mut u32,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_notify: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            unique_identifier_data: *const u8,
            unique_identifier_length: u64,
            attributes_ttlv_data: *const u8,
            attributes_ttlv_length: u64,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_put: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            put_function: u32,
            unique_identifier_data: *const u8,
            unique_identifier_length: u64,
            replaced_unique_identifier_data: *const u8,
            replaced_unique_identifier_length: u64,
            object_ttlv_data: *const u8,
            object_ttlv_length: u64,
            attributes_ttlv_data: *const u8,
            attributes_ttlv_length: u64,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_query: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            query_function_flags: u32,
            out_capabilities: *mut kmipkit_s2c_capabilities_v1_t,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_set_endpoint_role: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            target_role: u32,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
}

/// C callback dispatch table for Server-to-Client operations (ABI version 4).
///
/// Discover Versions returns borrowed packed versions valid until the next callback.
/// A zero count preserves the empty version list. Other callbacks retain v3 result semantics.
#[derive(Clone, Copy)]
#[repr(C)]
#[allow(clippy::type_complexity)] // The callback signatures mirror the stable C ABI contract.
pub struct kmipkit_server_request_handler_v4_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub user_data: *mut core::ffi::c_void,
    pub handle_discover_versions: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            requested_versions_packed: *const u32,
            requested_versions_count: u32,
            supported_versions_out: *mut *const u32,
            supported_versions_count_out: *mut u32,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_notify: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            unique_identifier_data: *const u8,
            unique_identifier_length: u64,
            attributes_ttlv_data: *const u8,
            attributes_ttlv_length: u64,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_put: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            put_function: u32,
            unique_identifier_data: *const u8,
            unique_identifier_length: u64,
            replaced_unique_identifier_data: *const u8,
            replaced_unique_identifier_length: u64,
            object_ttlv_data: *const u8,
            object_ttlv_length: u64,
            attributes_ttlv_data: *const u8,
            attributes_ttlv_length: u64,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_query: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            query_function_flags: u32,
            out_capabilities: *mut kmipkit_s2c_capabilities_v1_t,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_set_endpoint_role: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            target_role: u32,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
}

/// C callback dispatch table for Server-to-Client operations (ABI version 5).
///
/// Discover Versions returns borrowed packed versions valid until the next callback.
/// Notify includes deleted references as a Request Payload TTLV structure.
/// Set Endpoint Role carries optional UTF-8 vendor text and caller-selected response fields.
/// A null vendor span means absent; a non-null zero-length span means present empty text.
#[derive(Clone, Copy)]
#[repr(C)]
#[allow(clippy::type_complexity)] // The callback signatures mirror the stable C ABI contract.
pub struct kmipkit_server_request_handler_v5_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub user_data: *mut core::ffi::c_void,
    pub handle_discover_versions: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            requested_versions_packed: *const u32,
            requested_versions_count: u32,
            supported_versions_out: *mut *const u32,
            supported_versions_count_out: *mut u32,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_notify: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            unique_identifier_data: *const u8,
            unique_identifier_length: u64,
            attributes_ttlv_data: *const u8,
            attributes_ttlv_length: u64,
            deleted_references_ttlv_data: *const u8,
            deleted_references_ttlv_length: u64,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_put: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            put_function: u32,
            unique_identifier_data: *const u8,
            unique_identifier_length: u64,
            replaced_unique_identifier_data: *const u8,
            replaced_unique_identifier_length: u64,
            object_ttlv_data: *const u8,
            object_ttlv_length: u64,
            attributes_ttlv_data: *const u8,
            attributes_ttlv_length: u64,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_query: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            query_function_flags: u32,
            out_capabilities: *mut kmipkit_s2c_capabilities_v1_t,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_set_endpoint_role: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            target_role: u32,
            vendor_identification_data: *const u8,
            vendor_identification_length: u64,
            out_role: *mut u32,
            out_vendor: *mut kmipkit_byte_span_v1_t,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
}

/// S2C handler with an optional Query callback that can return full extension metadata.
/// Borrowed response buffers and handles must remain valid until the next callback
/// or until dispatch returns.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct kmipkit_server_request_handler_v6_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub base: kmipkit_server_request_handler_v5_t,
    pub handle_query: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            query_function_flags: u32,
            out_capabilities: *mut kmipkit_s2c_capabilities_v2_t,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
}

/// S2C handler (ABI version 7) extending v6 with v3 Query capabilities and
/// exact Unique Identifier encoding for Notify.
#[derive(Clone, Copy)]
#[repr(C)]
#[allow(clippy::type_complexity)]
pub struct kmipkit_server_request_handler_v7_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub base: kmipkit_server_request_handler_v6_t,
    pub handle_query_v3: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            query_function_flags: u32,
            out_capabilities: *mut kmipkit_s2c_capabilities_v3_t,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
    pub handle_notify_v2: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            unique_identifier: *const kmipkit_unique_identifier_v1_t,
            attributes_ttlv_data: *const u8,
            attributes_ttlv_length: u64,
            deleted_references_ttlv_data: *const u8,
            deleted_references_ttlv_length: u64,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
}

/// An ordered native field for nested structures and attributes in the C fluent API.
#[repr(C)]
pub struct kmipkit_fluent_field_v1_t {
    pub tag: u32,
    pub item_type: u32,
    pub number: i64,
    pub bytes: kmipkit_byte_span_v1_t,
    pub children: *const Self,
    pub child_count: u64,
}

/// S2C v8 handler with optional transaction callbacks for Undo batches.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct kmipkit_server_request_handler_v8_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub base: kmipkit_server_request_handler_v7_t,
    pub begin_undo_batch: Option<unsafe extern "C" fn(user_data: *mut core::ffi::c_void) -> u8>,
    pub commit_undo_batch: Option<unsafe extern "C" fn(user_data: *mut core::ffi::c_void)>,
    pub rollback_undo_batch: Option<unsafe extern "C" fn(user_data: *mut core::ffi::c_void)>,
}

/// S2C v9 handler passing the full list of raw `QueryFunction` codes without 32-bit truncation.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct kmipkit_server_request_handler_v9_t {
    pub struct_size: u32,
    pub abi_version: u32,
    pub base: kmipkit_server_request_handler_v8_t,
    pub handle_query_v4: Option<
        unsafe extern "C" fn(
            user_data: *mut core::ffi::c_void,
            item_view: *const kmipkit_server_request_item_view_v1_t,
            query_functions: *const u32,
            query_function_count: u64,
            out_capabilities: *mut kmipkit_s2c_capabilities_v3_t,
            out_result: *mut kmipkit_s2c_operation_result_v1_t,
        ) -> u32,
    >,
}
