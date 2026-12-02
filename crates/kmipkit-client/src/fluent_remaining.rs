//! Fluent builders for the remaining 19 KMIP 2.1 / 3.0 client operations.
//!
//! These builders mirror the existing fluent builder pattern in `fluent.rs`
//! (`with_options`, `asynchronous_indicator`, `validate`, `build`, `execute`),
//! enabling 64/64 operation coverage on `client.request()`.

use kmipkit_protocol::{
    AttributeSet, Authentication, CancelRequest, Certificate, CertificateRequest, CertifyRequest,
    DefaultsInformation, DelegatedLoginRequest, EndpointRole, EphemeralMode, ExportRequest,
    ImportRequest, InteropRequest, JoinSplitKeyRequest, KeyCompressionType, KeyFormatType,
    KeyWrapType, KeyWrappingSpecification, LogRequest, LoginRequest, LogoutRequest, ObjectType,
    Pkcs11Request, PollRequest, ProcessRequest, ProtectionStorageMasks, ProtocolVersion,
    QueryAsyncRequestsRequest, ReProvisionRequest, RightUsageLimits, SecretBytes, SecretText,
    SetConstraintsRequest, SetDefaultsRequest, SetEndpointRoleRequest, SplitKeyReference, Ticket,
    UniqueIdentifier, UsageLimits, ValidateRequest, constraint_entry_with_group_links,
    right_entry_with_group_links,
};
use kmipkit_ttlv::{Item, Structure};

use crate::extension_registry::ClientRequestMessageExtension;
use crate::fluent::{FluentBuildError, Kmip30BuilderExecution, fluent_client_validation_error};
use crate::{
    Client, ClientBatch, ClientBatchItem, ClientBatchItemResponse, ClientError, ClientRequest,
    RequestOptions,
};

fn validate_client_request(request: &ClientRequest) -> Result<(), FluentBuildError> {
    if request.validation_report().is_valid() {
        Ok(())
    } else {
        Err(FluentBuildError::InvalidRequest)
    }
}

#[derive(Default)]
struct AttributeBuilderOptions {
    attributes: Option<AttributeSet>,
    protection_storage_masks: Option<ProtectionStorageMasks>,
}

impl AttributeBuilderOptions {
    fn set_attributes(&mut self, value: AttributeSet) {
        self.attributes = Some(value);
    }

    fn set_protection_storage_masks(&mut self, value: ProtectionStorageMasks) {
        self.protection_storage_masks = Some(value);
    }
}

trait AttributeBuilderOptionsAccess: Sized {
    fn attribute_builder_options_mut(&mut self) -> &mut AttributeBuilderOptions;
}

fn update_attribute_options<B, V>(
    mut builder: B,
    value: V,
    update: fn(&mut AttributeBuilderOptions, V),
) -> B
where
    B: AttributeBuilderOptionsAccess,
{
    update(builder.attribute_builder_options_mut(), value);
    builder
}

#[derive(Default)]
struct LoginBuilderOptions {
    lease_time_interval: Option<u32>,
    lease_time_date_time: Option<i64>,
    request_count: Option<i32>,
    usage_limits: Option<Structure>,
    error: Option<FluentBuildError>,
}

impl LoginBuilderOptions {
    fn set_lease_time_interval(&mut self, value: u32) {
        self.lease_time_interval = Some(value);
    }

    fn set_lease_time_date_time(&mut self, value: i64) {
        self.lease_time_date_time = Some(value);
    }

    fn set_request_count(&mut self, value: i32) {
        self.request_count = Some(value);
    }

    fn set_usage_limits(&mut self, value: Structure) {
        self.usage_limits = Some(value);
    }

    fn set_usage_limits_typed(&mut self, value: UsageLimits) {
        match value.into_ttlv() {
            Ok(structure) => self.usage_limits = Some(structure),
            Err(_) => {
                self.error.get_or_insert(FluentBuildError::InvalidRequest);
            }
        }
    }
}

trait LoginBuilderOptionsAccess: Sized {
    fn login_builder_options_mut(&mut self) -> &mut LoginBuilderOptions;
}

fn update_login_options<B, V>(
    mut builder: B,
    value: V,
    update: fn(&mut LoginBuilderOptions, V),
) -> B
where
    B: LoginBuilderOptionsAccess,
{
    update(builder.login_builder_options_mut(), value);
    builder
}

#[derive(Default)]
struct ImportBuilderOptions {
    replace_existing: Option<bool>,
    key_wrap_type: Option<KeyWrapType>,
}

impl ImportBuilderOptions {
    fn set_replace_existing(&mut self, value: bool) {
        self.replace_existing = Some(value);
    }

    fn set_key_wrap_type(&mut self, value: KeyWrapType) {
        self.key_wrap_type = Some(value);
    }
}

trait ImportBuilderOptionsAccess: Sized {
    fn import_builder_options_mut(&mut self) -> &mut ImportBuilderOptions;
}

fn update_import_options<B, V>(
    mut builder: B,
    value: V,
    update: fn(&mut ImportBuilderOptions, V),
) -> B
where
    B: ImportBuilderOptionsAccess,
{
    update(builder.import_builder_options_mut(), value);
    builder
}

fn update_certify_builder_options<V>(
    builder: CertifyBuilder<'_>,
    value: V,
    update: fn(&mut AttributeBuilderOptions, V),
) -> CertifyBuilder<'_> {
    update_attribute_options(builder, value, update)
}

fn update_join_split_key_builder_options<V>(
    builder: JoinSplitKeyBuilder<'_>,
    value: V,
    update: fn(&mut AttributeBuilderOptions, V),
) -> JoinSplitKeyBuilder<'_> {
    update_attribute_options(builder, value, update)
}

fn update_delegated_login_builder_options<V>(
    builder: DelegatedLoginBuilder<'_>,
    value: V,
    update: fn(&mut LoginBuilderOptions, V),
) -> DelegatedLoginBuilder<'_> {
    update_login_options(builder, value, update)
}

fn update_login_builder_options<V>(
    builder: LoginBuilder<'_>,
    value: V,
    update: fn(&mut LoginBuilderOptions, V),
) -> LoginBuilder<'_> {
    update_login_options(builder, value, update)
}

fn update_import_builder_options<V>(
    builder: ImportBuilder<'_>,
    value: V,
    update: fn(&mut ImportBuilderOptions, V),
) -> ImportBuilder<'_> {
    update_import_options(builder, value, update)
}

fn update_import_managed_object_builder_options<V>(
    builder: ImportManagedObjectBuilder<'_>,
    value: V,
    update: fn(&mut ImportBuilderOptions, V),
) -> ImportManagedObjectBuilder<'_> {
    update_import_options(builder, value, update)
}

trait IntoFluentRequest {
    fn into_fluent_request(self) -> Result<ClientRequest, FluentBuildError>;
}

impl IntoFluentRequest for ClientRequest {
    fn into_fluent_request(self) -> Result<ClientRequest, FluentBuildError> {
        Ok(self)
    }
}

impl IntoFluentRequest for Result<ClientRequest, FluentBuildError> {
    fn into_fluent_request(self) -> Result<ClientRequest, FluentBuildError> {
        self
    }
}

trait FluentRemainingBuilder<'a>: Sized {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError>;
    fn into_execution(self) -> Kmip30BuilderExecution<'a>;
}

fn validate_fluent_builder<'a, B: FluentRemainingBuilder<'a>>(
    builder: &B,
) -> Result<(), FluentBuildError> {
    let request = builder.request_from_ref()?;
    validate_client_request(&request)
}

fn build_fluent_builder<'a, B: FluentRemainingBuilder<'a>>(
    builder: B,
) -> Result<ClientBatchItem, FluentBuildError> {
    let request = builder.request_from_ref()?;
    validate_client_request(&request)?;
    Ok(builder
        .into_execution()
        .into_batch_item(ClientBatchItem::new(request)))
}

fn build_fluent_batch<'a, B: FluentRemainingBuilder<'a>>(
    builder: B,
) -> Result<ClientBatch, FluentBuildError> {
    let request = builder.request_from_ref()?;
    validate_client_request(&request)?;
    Ok(builder
        .into_execution()
        .into_batch(ClientBatchItem::new(request)))
}

fn execute_fluent_builder<'a, B: FluentRemainingBuilder<'a>>(
    builder: B,
    limits: &kmipkit_ttlv::codec::CodecLimits,
) -> Result<ClientBatchItemResponse, ClientError> {
    let request = builder
        .request_from_ref()
        .map_err(fluent_client_validation_error)?;
    builder.into_execution().run(request, limits)
}

fn clone_structure(structure: &Structure) -> Result<Structure, FluentBuildError> {
    structure
        .view()
        .try_clone()
        .map_err(|_| FluentBuildError::InvalidRequest)
}

fn clone_attribute_set(attributes: &AttributeSet) -> Result<AttributeSet, FluentBuildError> {
    let mut items = Vec::with_capacity(attributes.len());
    for item in attributes.as_items() {
        items.push(
            item.try_clone()
                .map_err(|_| FluentBuildError::InvalidRequest)?,
        );
    }
    AttributeSet::try_new(items).map_err(|_| FluentBuildError::InvalidRequest)
}

fn clone_secret_bytes(bytes: &SecretBytes) -> SecretBytes {
    bytes.with_bytes(|raw| SecretBytes::new(raw.to_vec()))
}

fn clone_secret_text(text: &SecretText) -> SecretText {
    text.with_str(|raw| SecretText::new(raw.to_owned()))
}

/// A fluent builder for Cancel (`0x19`).
pub struct CancelBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    correlation_value: SecretBytes,
}

impl<'a> CancelBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>, correlation_value: SecretBytes) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            correlation_value,
        }
    }

    /// Creates a detached Cancel builder for offline request or batch construction.
    #[must_use]
    pub fn detached(correlation_value: SecretBytes) -> Self {
        Self::new(None, correlation_value)
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }
}

/// A fluent builder for Poll (`0x1A`).
pub struct PollBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    correlation_value: SecretBytes,
}

impl<'a> PollBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>, correlation_value: SecretBytes) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            correlation_value,
        }
    }

    /// Creates a detached Poll builder for offline request or batch construction.
    #[must_use]
    pub fn detached(correlation_value: SecretBytes) -> Self {
        Self::new(None, correlation_value)
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }
}

/// A fluent builder for Process (`0x3A`).
pub struct ProcessBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    correlation_value: SecretBytes,
}

impl<'a> ProcessBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>, correlation_value: SecretBytes) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            correlation_value,
        }
    }

    /// Creates a detached Process builder for offline request or batch construction.
    #[must_use]
    pub fn detached(correlation_value: SecretBytes) -> Self {
        Self::new(None, correlation_value)
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }
}

/// A fluent builder for Query Asynchronous Requests (`0x39`).
pub struct QueryAsyncRequestsBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    correlation_values: Option<Vec<SecretBytes>>,
    operations: Option<Vec<u32>>,
}

impl<'a> QueryAsyncRequestsBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            correlation_values: None,
            operations: None,
        }
    }

    /// Creates a detached Query Asynchronous Requests builder for offline request or batch construction.
    #[must_use]
    pub fn detached() -> Self {
        Self::new(None)
    }

    /// Sets the optional Asynchronous Correlation Values filter.
    #[must_use]
    pub fn correlation_values(mut self, values: Vec<SecretBytes>) -> Self {
        self.correlation_values = Some(values);
        self
    }

    /// Sets the optional Operations filter.
    #[must_use]
    pub fn operations(mut self, operations: Vec<u32>) -> Self {
        self.operations = Some(operations);
        self
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_ref(&self) -> ClientRequest {
        let mut request = QueryAsyncRequestsRequest::new();
        if let Some(values) = &self.correlation_values {
            let copied: Vec<Vec<u8>> = values
                .iter()
                .map(|v| v.with_bytes(<[u8]>::to_vec))
                .collect();
            request = request.with_correlation_values(copied);
        }
        if let Some(operations) = &self.operations {
            request = request.with_operations(operations.clone());
        }
        ClientRequest::query_async_requests(request)
    }
}

/// A fluent builder for Certify (`0x0C`).
pub struct CertifyBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    unique_identifier: Option<UniqueIdentifier>,
    certificate_request_type: Option<u32>,
    certificate_request_value: Option<SecretBytes>,
    attribute_options: AttributeBuilderOptions,
}

impl AttributeBuilderOptionsAccess for CertifyBuilder<'_> {
    fn attribute_builder_options_mut(&mut self) -> &mut AttributeBuilderOptions {
        &mut self.attribute_options
    }
}

impl<'a> CertifyBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            unique_identifier: None,
            certificate_request_type: None,
            certificate_request_value: None,
            attribute_options: AttributeBuilderOptions::default(),
        }
    }

    /// Creates a detached Certify builder for offline request or batch construction.
    #[must_use]
    pub fn detached() -> Self {
        Self::new(None)
    }

    /// Sets the optional Unique Identifier of the public key being certified.
    #[must_use]
    pub fn unique_identifier(mut self, unique_identifier: UniqueIdentifier) -> Self {
        self.unique_identifier = Some(unique_identifier);
        self
    }

    /// Sets the Certificate Request Type enumeration.
    #[must_use]
    pub fn certificate_request_type(mut self, value: u32) -> Self {
        self.certificate_request_type = Some(value);
        self
    }

    /// Sets the Certificate Request Value bytes.
    #[must_use]
    pub fn certificate_request_value(mut self, value: SecretBytes) -> Self {
        self.certificate_request_value = Some(value);
        self
    }

    /// Sets the optional typed `AttributeSet`.
    #[must_use]
    pub fn attributes(self, attributes: AttributeSet) -> Self {
        update_certify_builder_options(self, attributes, AttributeBuilderOptions::set_attributes)
    }

    /// Sets the optional Protection Storage Masks.
    #[must_use]
    pub fn protection_storage_masks(self, masks: ProtectionStorageMasks) -> Self {
        update_certify_builder_options(
            self,
            masks,
            AttributeBuilderOptions::set_protection_storage_masks,
        )
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        let mut request = CertifyRequest::new();
        if let Some(uid) = &self.unique_identifier {
            request = request.with_unique_identifier(uid.clone());
        }
        if let Some(req_type) = self.certificate_request_type {
            request = request.with_certificate_request_type(req_type);
        }
        if let Some(req_value) = &self.certificate_request_value {
            request = request.with_certificate_request_value(clone_secret_bytes(req_value));
        }
        if let Some(attributes) = &self.attribute_options.attributes {
            let mut attr_struct = Structure::new();
            for item in attributes.as_items() {
                attr_struct
                    .try_push(
                        item.try_clone()
                            .map_err(|_| FluentBuildError::InvalidRequest)?,
                    )
                    .map_err(|_| FluentBuildError::InvalidRequest)?;
            }
            request = request.with_attributes(attr_struct);
        }
        if let Some(masks) = &self.attribute_options.protection_storage_masks {
            let encoded = masks
                .clone()
                .into_ttlv()
                .map_err(|_| FluentBuildError::InvalidRequest)?;
            request = request.with_protection_storage_masks(encoded);
        }
        Ok(ClientRequest::certify(request))
    }
}

/// A fluent builder for Delegated Login (`0x2F`).
pub struct DelegatedLoginBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    rights: Structure,
    login_options: LoginBuilderOptions,
}

impl LoginBuilderOptionsAccess for DelegatedLoginBuilder<'_> {
    fn login_builder_options_mut(&mut self) -> &mut LoginBuilderOptions {
        &mut self.login_options
    }
}

impl<'a> DelegatedLoginBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>, rights: Structure) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            rights,
            login_options: LoginBuilderOptions::default(),
        }
    }

    /// Creates a detached Delegated Login builder with no initial Rights entries.
    #[must_use]
    pub fn detached_with_rights() -> Self {
        Self::new(None, Structure::new())
    }

    /// Adds one Right covering the provided operation codes.
    ///
    /// # Errors
    /// Returns an error if the Right cannot be represented as TTLV.
    pub fn add_operation_right(self, operations: &[u32]) -> Result<Self, FluentBuildError> {
        self.add_right(operations, &[], &[], None)
    }

    /// Adds one Right with operation, object, group and usage selectors.
    ///
    /// # Errors
    /// Returns an error if the Right cannot be represented as TTLV.
    pub fn add_right(
        self,
        operations: &[u32],
        objects: &[UniqueIdentifier],
        object_groups: &[&str],
        usage: Option<RightUsageLimits>,
    ) -> Result<Self, FluentBuildError> {
        self.add_right_with_group_links(operations, objects, object_groups, &[], usage)
    }

    /// Adds one Right with KMIP 3.0 `Group Link` (`Reference` /
    /// `NameReference`) selectors in addition to optional KMIP 2.x groups.
    ///
    /// # Errors
    /// Returns an error if any `Group Link` is not `Reference` or
    /// `NameReference` or if the Right cannot be represented as TTLV.
    pub fn add_right_with_group_links(
        mut self,
        operations: &[u32],
        objects: &[UniqueIdentifier],
        object_groups: &[&str],
        group_links: &[UniqueIdentifier],
        usage: Option<RightUsageLimits>,
    ) -> Result<Self, FluentBuildError> {
        self.rights
            .try_push(
                right_entry_with_group_links(
                    operations,
                    objects,
                    object_groups,
                    group_links,
                    usage,
                )
                .map_err(|_| FluentBuildError::InvalidRequest)?,
            )
            .map_err(|_| FluentBuildError::InvalidRequest)?;
        Ok(self)
    }

    /// Adds one KMIP 3.0 Right using typed `Group Link` references.
    ///
    /// # Errors
    /// Returns an error if any `Group Link` is not `Reference` or
    /// `NameReference` or if the Right cannot be represented as TTLV.
    pub fn add_group_link_right(
        self,
        operations: &[u32],
        objects: &[UniqueIdentifier],
        group_links: &[UniqueIdentifier],
        usage: Option<RightUsageLimits>,
    ) -> Result<Self, FluentBuildError> {
        self.add_right_with_group_links(operations, objects, &[], group_links, usage)
    }

    /// Sets the Lease Time Interval in seconds.
    #[must_use]
    pub fn lease_time_interval(self, interval: u32) -> Self {
        update_delegated_login_builder_options(
            self,
            interval,
            LoginBuilderOptions::set_lease_time_interval,
        )
    }

    /// Sets the Lease Time Date-Time timestamp.
    #[must_use]
    pub fn lease_time_date_time(self, date_time: i64) -> Self {
        update_delegated_login_builder_options(
            self,
            date_time,
            LoginBuilderOptions::set_lease_time_date_time,
        )
    }

    /// Sets the maximum delegated request count.
    #[must_use]
    pub fn request_count(self, request_count: i32) -> Self {
        update_delegated_login_builder_options(
            self,
            request_count,
            LoginBuilderOptions::set_request_count,
        )
    }

    /// Sets the optional Usage Limits structure.
    #[must_use]
    pub fn usage_limits(self, usage_limits: Structure) -> Self {
        update_delegated_login_builder_options(
            self,
            usage_limits,
            LoginBuilderOptions::set_usage_limits,
        )
    }

    /// Sets the optional typed [`UsageLimits`].
    #[must_use]
    pub fn usage_limits_typed(self, usage_limits: UsageLimits) -> Self {
        update_delegated_login_builder_options(
            self,
            usage_limits,
            LoginBuilderOptions::set_usage_limits_typed,
        )
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        if let Some(error) = self.login_options.error {
            return Err(error);
        }
        let mut request = DelegatedLoginRequest::new(clone_structure(&self.rights)?);
        if let Some(interval) = self.login_options.lease_time_interval {
            request = request.with_lease_time_interval(interval);
        }
        if let Some(date_time) = self.login_options.lease_time_date_time {
            request = request.with_lease_time_date_time(date_time);
        }
        if let Some(count) = self.login_options.request_count {
            request = request.with_request_count(count);
        }
        if let Some(usage_limits) = &self.login_options.usage_limits {
            request = request.with_usage_limits(clone_structure(usage_limits)?);
        }
        Ok(ClientRequest::delegated_login(request))
    }
}

/// A fluent builder for Export (`0x2B`).
pub struct ExportBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    unique_identifier: Option<UniqueIdentifier>,
    key_format_type: Option<KeyFormatType>,
    key_wrap_type: Option<KeyWrapType>,
    key_compression_type: Option<KeyCompressionType>,
    key_wrapping_specification: Option<Structure>,
    build_error: Option<FluentBuildError>,
}

impl<'a> ExportBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            unique_identifier: None,
            key_format_type: None,
            key_wrap_type: None,
            key_compression_type: None,
            key_wrapping_specification: None,
            build_error: None,
        }
    }

    /// Creates a detached Export builder for offline request or batch construction.
    #[must_use]
    pub fn detached() -> Self {
        Self::new(None)
    }

    /// Sets the Unique Identifier of the object to export.
    #[must_use]
    pub fn unique_identifier(mut self, unique_identifier: UniqueIdentifier) -> Self {
        self.unique_identifier = Some(unique_identifier);
        self
    }

    /// Sets the requested Key Format Type.
    #[must_use]
    pub fn key_format_type(mut self, key_format_type: KeyFormatType) -> Self {
        self.key_format_type = Some(key_format_type);
        self
    }

    /// Sets the requested Key Wrap Type.
    #[must_use]
    pub fn key_wrap_type(mut self, key_wrap_type: KeyWrapType) -> Self {
        self.key_wrap_type = Some(key_wrap_type);
        self
    }

    /// Sets the requested Key Compression Type.
    #[must_use]
    pub fn key_compression_type(mut self, key_compression_type: KeyCompressionType) -> Self {
        self.key_compression_type = Some(key_compression_type);
        self
    }

    /// Sets the optional Key Wrapping Specification structure.
    #[must_use]
    pub fn key_wrapping_specification(mut self, spec: Structure) -> Self {
        self.key_wrapping_specification = Some(spec);
        self
    }

    /// Sets the optional typed [`KeyWrappingSpecification`].
    #[must_use]
    pub fn key_wrapping_specification_typed(mut self, spec: KeyWrappingSpecification) -> Self {
        match spec.into_ttlv() {
            Ok(structure) => self.key_wrapping_specification = Some(structure),
            Err(_) => {
                self.build_error
                    .get_or_insert(FluentBuildError::InvalidRequest);
            }
        }
        self
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        if let Some(error) = self.build_error {
            return Err(error);
        }
        let mut request = ExportRequest::new();
        if let Some(uid) = &self.unique_identifier {
            request = request.with_unique_identifier(uid.clone());
        }
        if let Some(kft) = self.key_format_type {
            request = request.with_key_format_type(kft);
        }
        if let Some(kwt) = self.key_wrap_type {
            request = request.with_key_wrap_type(kwt);
        }
        if let Some(kct) = self.key_compression_type {
            request = request.with_key_compression_type(kct);
        }
        if let Some(spec) = &self.key_wrapping_specification {
            request = request.with_key_wrapping_specification(clone_structure(spec)?);
        }
        Ok(ClientRequest::export(request))
    }
}

/// A fluent builder for Import (`0x2A`).
pub struct ImportBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    unique_identifier: UniqueIdentifier,
    object_type: ObjectType,
    attributes: AttributeSet,
    any_object: Item,
    import_options: ImportBuilderOptions,
}

impl ImportBuilderOptionsAccess for ImportBuilder<'_> {
    fn import_builder_options_mut(&mut self) -> &mut ImportBuilderOptions {
        &mut self.import_options
    }
}

impl<'a> ImportBuilder<'a> {
    pub(super) fn new(
        client: Option<&'a mut Client>,
        unique_identifier: UniqueIdentifier,
        object_type: ObjectType,
        attributes: AttributeSet,
        any_object: Item,
    ) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            unique_identifier,
            object_type,
            attributes,
            any_object,
            import_options: ImportBuilderOptions::default(),
        }
    }

    /// Sets the optional Replace Existing boolean flag.
    #[must_use]
    pub fn replace_existing(self, replace: bool) -> Self {
        update_import_builder_options(self, replace, ImportBuilderOptions::set_replace_existing)
    }

    /// Sets the optional Key Wrap Type.
    #[must_use]
    pub fn key_wrap_type(self, key_wrap_type: KeyWrapType) -> Self {
        update_import_builder_options(self, key_wrap_type, ImportBuilderOptions::set_key_wrap_type)
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        let any_object = self
            .any_object
            .try_clone()
            .map_err(|_| FluentBuildError::InvalidRequest)?;
        let mut request = ImportRequest::new(
            self.unique_identifier.clone(),
            self.object_type,
            clone_attribute_set(&self.attributes)?,
            any_object,
        );
        if let Some(replace) = self.import_options.replace_existing {
            request = request.with_replace_existing(replace);
        }
        if let Some(kwt) = self.import_options.key_wrap_type {
            request = request.with_key_wrap_type(kwt);
        }
        Ok(ClientRequest::import(request))
    }
}

/// A fluent builder for Import (`0x2A`) from a typed [`kmipkit_protocol::ManagedObject`].
pub struct ImportManagedObjectBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    unique_identifier: UniqueIdentifier,
    object_type: ObjectType,
    object_item: Item,
    attributes: AttributeSet,
    import_options: ImportBuilderOptions,
}

impl ImportBuilderOptionsAccess for ImportManagedObjectBuilder<'_> {
    fn import_builder_options_mut(&mut self) -> &mut ImportBuilderOptions {
        &mut self.import_options
    }
}

impl<'a> ImportManagedObjectBuilder<'a> {
    pub(super) fn new(
        client: Option<&'a mut Client>,
        unique_identifier: UniqueIdentifier,
        object: kmipkit_protocol::ManagedObject,
        attributes: AttributeSet,
    ) -> Self {
        let object_type = object.object_type();
        let object_item = object.into_item();
        Self {
            execution: Kmip30BuilderExecution::new(client),
            unique_identifier,
            object_type,
            object_item,
            attributes,
            import_options: ImportBuilderOptions::default(),
        }
    }

    /// Creates a detached Import builder from a typed ManagedObject.
    #[must_use]
    pub fn detached(
        unique_identifier: UniqueIdentifier,
        object: kmipkit_protocol::ManagedObject,
        attributes: AttributeSet,
    ) -> Self {
        Self::new(None, unique_identifier, object, attributes)
    }

    /// Sets the optional Replace Existing boolean flag.
    #[must_use]
    pub fn replace_existing(self, replace: bool) -> Self {
        update_import_managed_object_builder_options(
            self,
            replace,
            ImportBuilderOptions::set_replace_existing,
        )
    }

    /// Sets the optional Key Wrap Type.
    #[must_use]
    pub fn key_wrap_type(self, key_wrap_type: KeyWrapType) -> Self {
        update_import_managed_object_builder_options(
            self,
            key_wrap_type,
            ImportBuilderOptions::set_key_wrap_type,
        )
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        let object_item = self
            .object_item
            .try_clone()
            .map_err(|_| FluentBuildError::InvalidRequest)?;
        let mut request = ImportRequest::new(
            self.unique_identifier.clone(),
            self.object_type,
            clone_attribute_set(&self.attributes)?,
            object_item,
        );
        if let Some(replace) = self.import_options.replace_existing {
            request = request.with_replace_existing(replace);
        }
        if let Some(kwt) = self.import_options.key_wrap_type {
            request = request.with_key_wrap_type(kwt);
        }
        Ok(ClientRequest::import(request))
    }
}

/// A fluent builder for Interop (`0x34`).
pub struct InteropBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    interop_function: u32,
    interop_identifier: SecretText,
    extensions: Vec<Item>,
}

impl<'a> InteropBuilder<'a> {
    pub(super) fn new(
        client: Option<&'a mut Client>,
        interop_function: u32,
        interop_identifier: SecretText,
    ) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            interop_function,
            interop_identifier,
            extensions: Vec::new(),
        }
    }

    /// Creates a detached Interop builder for offline request or batch construction.
    #[must_use]
    pub fn detached(interop_function: u32, interop_identifier: SecretText) -> Self {
        Self::new(None, interop_function, interop_identifier)
    }

    /// Appends one caller-supplied extension TTLV Item.
    #[must_use]
    pub fn with_extension(mut self, extension: Item) -> Self {
        self.extensions.push(extension);
        self
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        let mut request = InteropRequest::new(
            self.interop_function,
            clone_secret_text(&self.interop_identifier),
        );
        for ext in &self.extensions {
            request = request.with_extension(
                ext.try_clone()
                    .map_err(|_| FluentBuildError::InvalidTtlvValue)?,
            );
        }
        Ok(ClientRequest::interop(request))
    }
}

/// A fluent builder for Join Split Key (`0x29`).
pub struct JoinSplitKeyBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    object_type: ObjectType,
    references: Vec<SplitKeyReference>,
    secret_data_type: Option<u32>,
    attribute_options: AttributeBuilderOptions,
}

impl AttributeBuilderOptionsAccess for JoinSplitKeyBuilder<'_> {
    fn attribute_builder_options_mut(&mut self) -> &mut AttributeBuilderOptions {
        &mut self.attribute_options
    }
}

impl<'a> JoinSplitKeyBuilder<'a> {
    pub(super) fn new(
        client: Option<&'a mut Client>,
        object_type: ObjectType,
        references: Vec<SplitKeyReference>,
    ) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            object_type,
            references,
            secret_data_type: None,
            attribute_options: AttributeBuilderOptions::default(),
        }
    }

    /// Creates a detached Join Split Key builder for offline request or batch construction.
    #[must_use]
    pub fn detached(object_type: ObjectType, references: Vec<SplitKeyReference>) -> Self {
        Self::new(None, object_type, references)
    }

    /// Sets the optional Secret Data Type enumeration.
    #[must_use]
    pub fn secret_data_type(mut self, value: u32) -> Self {
        self.secret_data_type = Some(value);
        self
    }

    /// Sets the optional `AttributeSet` for the joined object.
    #[must_use]
    pub fn attributes(self, attributes: AttributeSet) -> Self {
        update_join_split_key_builder_options(
            self,
            attributes,
            AttributeBuilderOptions::set_attributes,
        )
    }

    /// Sets the optional Protection Storage Masks.
    #[must_use]
    pub fn protection_storage_masks(self, masks: ProtectionStorageMasks) -> Self {
        update_join_split_key_builder_options(
            self,
            masks,
            AttributeBuilderOptions::set_protection_storage_masks,
        )
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        let cloned_refs: Vec<SplitKeyReference> = self
            .references
            .iter()
            .map(|r| {
                let mut copied = SplitKeyReference::new(r.unique_identifier().clone());
                if let Some(threshold) = r.split_key_threshold() {
                    copied = copied.with_split_key_threshold(threshold);
                }
                copied
            })
            .collect();
        let mut request = JoinSplitKeyRequest::new(self.object_type, cloned_refs);
        if let Some(sdt) = self.secret_data_type {
            request = request.with_secret_data_type(sdt);
        }
        if let Some(attributes) = &self.attribute_options.attributes {
            request = request.with_attributes(clone_attribute_set(attributes)?);
        }
        if let Some(masks) = &self.attribute_options.protection_storage_masks {
            let encoded = masks
                .clone()
                .into_ttlv()
                .map_err(|_| FluentBuildError::InvalidRequest)?;
            request = request.with_protection_storage_masks(encoded);
        }
        Ok(ClientRequest::join_split_key(request))
    }
}

/// A fluent builder for Log (`0x2C`).
pub struct LogBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    log_message: SecretText,
    extensions: Vec<Item>,
}

impl<'a> LogBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>, log_message: SecretText) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            log_message,
            extensions: Vec::new(),
        }
    }

    /// Creates a detached Log builder for offline request or batch construction.
    #[must_use]
    pub fn detached(log_message: SecretText) -> Self {
        Self::new(None, log_message)
    }

    /// Appends one caller-supplied extension TTLV Item.
    #[must_use]
    pub fn with_extension(mut self, extension: Item) -> Self {
        self.extensions.push(extension);
        self
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        let mut request = LogRequest::new(clone_secret_text(&self.log_message));
        for ext in &self.extensions {
            request = request.with_extension(
                ext.try_clone()
                    .map_err(|_| FluentBuildError::InvalidTtlvValue)?,
            );
        }
        Ok(ClientRequest::log(request))
    }
}

/// A fluent builder for Login (`0x2D`).
pub struct LoginBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    login_options: LoginBuilderOptions,
}

impl LoginBuilderOptionsAccess for LoginBuilder<'_> {
    fn login_builder_options_mut(&mut self) -> &mut LoginBuilderOptions {
        &mut self.login_options
    }
}

impl<'a> LoginBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            login_options: LoginBuilderOptions::default(),
        }
    }

    /// Creates a detached Login builder for offline request or batch construction.
    #[must_use]
    pub fn detached() -> Self {
        Self::new(None)
    }

    /// Sets the Lease Time Interval in seconds.
    #[must_use]
    pub fn lease_time_interval(self, interval: u32) -> Self {
        update_login_builder_options(self, interval, LoginBuilderOptions::set_lease_time_interval)
    }

    /// Sets the Lease Time Date-Time timestamp.
    #[must_use]
    pub fn lease_time_date_time(self, date_time: i64) -> Self {
        update_login_builder_options(
            self,
            date_time,
            LoginBuilderOptions::set_lease_time_date_time,
        )
    }

    /// Sets the maximum request count.
    #[must_use]
    pub fn request_count(self, request_count: i32) -> Self {
        update_login_builder_options(self, request_count, LoginBuilderOptions::set_request_count)
    }

    /// Sets the optional Usage Limits structure.
    #[must_use]
    pub fn usage_limits(self, usage_limits: Structure) -> Self {
        update_login_builder_options(self, usage_limits, LoginBuilderOptions::set_usage_limits)
    }

    /// Sets the optional typed [`UsageLimits`].
    #[must_use]
    pub fn usage_limits_typed(self, usage_limits: UsageLimits) -> Self {
        update_login_builder_options(
            self,
            usage_limits,
            LoginBuilderOptions::set_usage_limits_typed,
        )
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        if let Some(error) = self.login_options.error {
            return Err(error);
        }
        let mut request = LoginRequest::new();
        if let Some(interval) = self.login_options.lease_time_interval {
            request = request.with_lease_time_interval(interval);
        }
        if let Some(date_time) = self.login_options.lease_time_date_time {
            request = request.with_lease_time_date_time(date_time);
        }
        if let Some(count) = self.login_options.request_count {
            request = request.with_request_count(count);
        }
        if let Some(usage_limits) = &self.login_options.usage_limits {
            request = request.with_usage_limits(clone_structure(usage_limits)?);
        }
        Ok(ClientRequest::login(request))
    }
}

/// A fluent builder for Logout (`0x2E`).
pub struct LogoutBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    ticket: Ticket,
}

impl<'a> LogoutBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>, ticket: Ticket) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            ticket,
        }
    }

    /// Creates a detached Logout builder for offline request or batch construction.
    #[must_use]
    pub fn detached(ticket: Ticket) -> Self {
        Self::new(None, ticket)
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }
}

enum Pkcs11Function {
    Structure(Structure),
    Code(u32),
    Vendor(i32),
}

/// A fluent builder for PKCS#11 (`0x33`).
pub struct Pkcs11Builder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    function: Pkcs11Function,
    interface: Option<Structure>,
    interface_name: Option<String>,
    correlation: Option<SecretBytes>,
    input: Option<Structure>,
    input_bytes: Option<SecretBytes>,
    extensions: Vec<Item>,
}

impl<'a> Pkcs11Builder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>, function: Structure) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            function: Pkcs11Function::Structure(function),
            interface: None,
            interface_name: None,
            correlation: None,
            input: None,
            input_bytes: None,
            extensions: Vec::new(),
        }
    }

    /// Creates a detached PKCS#11 builder for a standard Function code.
    #[must_use]
    pub fn detached_code(function: u32) -> Self {
        Self::with_function_code(None, function)
    }

    /// Creates a detached PKCS#11 builder for a vendor Function Integer.
    #[must_use]
    pub fn detached_vendor(function: i32) -> Self {
        Self::with_vendor_function(None, function)
    }

    pub(super) fn with_function_code(client: Option<&'a mut Client>, function: u32) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            function: Pkcs11Function::Code(function),
            interface: None,
            interface_name: None,
            correlation: None,
            input: None,
            input_bytes: None,
            extensions: Vec::new(),
        }
    }

    pub(super) fn with_vendor_function(client: Option<&'a mut Client>, function: i32) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            function: Pkcs11Function::Vendor(function),
            interface: None,
            interface_name: None,
            correlation: None,
            input: None,
            input_bytes: None,
            extensions: Vec::new(),
        }
    }

    /// Sets the opaque PKCS#11 Interface Structure.
    #[must_use]
    pub fn interface(mut self, interface: Structure) -> Self {
        self.interface = Some(interface);
        self.interface_name = None;
        self
    }

    /// Sets the PKCS#11 Interface as a Text String name (§6.1.37).
    #[must_use]
    pub fn with_interface_name(mut self, interface_name: String) -> Self {
        self.interface_name = Some(interface_name);
        self.interface = None;
        self
    }

    /// Sets the PKCS#11 Correlation Value bytes.
    #[must_use]
    pub fn correlation_value(mut self, correlation: SecretBytes) -> Self {
        self.correlation = Some(correlation);
        self
    }

    /// Sets the opaque PKCS#11 Input Parameters Structure.
    #[must_use]
    pub fn input_parameters(mut self, input: Structure) -> Self {
        self.input = Some(input);
        self.input_bytes = None;
        self
    }

    /// Sets the PKCS#11 Input Parameters as raw Byte String bytes (§6.1.37).
    #[must_use]
    pub fn with_input_parameter_bytes(mut self, input: SecretBytes) -> Self {
        self.input_bytes = Some(input);
        self.input = None;
        self
    }

    /// Appends one caller-supplied extension TTLV Item.
    #[must_use]
    pub fn with_extension(mut self, extension: Item) -> Self {
        self.extensions.push(extension);
        self
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        let mut request = match &self.function {
            Pkcs11Function::Structure(s) => Pkcs11Request::new(clone_structure(s)?),
            Pkcs11Function::Code(code) => Pkcs11Request::with_function_code(*code),
            Pkcs11Function::Vendor(val) => Pkcs11Request::with_vendor_function(*val),
        };
        if let Some(interface) = &self.interface {
            request = request.with_interface(clone_structure(interface)?);
        } else if let Some(interface_name) = &self.interface_name {
            request = request.with_interface_name(interface_name.clone());
        }
        if let Some(correlation) = &self.correlation {
            request = request.with_correlation_value(clone_secret_bytes(correlation));
        }
        if let Some(input) = &self.input {
            request = request.with_input_parameters(clone_structure(input)?);
        } else if let Some(input_bytes) = &self.input_bytes {
            request = request.with_input_parameter_bytes(clone_secret_bytes(input_bytes));
        }
        for ext in &self.extensions {
            request = request.with_extension(
                ext.try_clone()
                    .map_err(|_| FluentBuildError::InvalidTtlvValue)?,
            );
        }
        Ok(ClientRequest::pkcs11(request))
    }
}

/// A fluent builder for Re-Provision (`0x35`).
pub struct ReProvisionBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    certificate_request: Option<Structure>,
    certificate: Option<Structure>,
    build_error: Option<FluentBuildError>,
}

impl<'a> ReProvisionBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            certificate_request: None,
            certificate: None,
            build_error: None,
        }
    }

    /// Creates a detached Re-Provision builder for offline request or batch construction.
    #[must_use]
    pub fn detached() -> Self {
        Self::new(None)
    }

    /// Sets the optional Certificate Request structure.
    #[must_use]
    pub fn certificate_request(mut self, certificate_request: Structure) -> Self {
        self.certificate_request = Some(certificate_request);
        self
    }

    /// Sets the optional typed [`CertificateRequest`].
    #[must_use]
    pub fn certificate_request_typed(mut self, certificate_request: CertificateRequest) -> Self {
        match certificate_request.to_structure() {
            Ok(structure) => self.certificate_request = Some(structure),
            Err(_) => {
                self.build_error
                    .get_or_insert(FluentBuildError::InvalidRequest);
            }
        }
        self
    }

    /// Sets the optional Certificate structure.
    #[must_use]
    pub fn certificate(mut self, certificate: Structure) -> Self {
        self.certificate = Some(certificate);
        self
    }

    /// Sets the optional typed [`Certificate`].
    #[must_use]
    pub fn certificate_typed(mut self, certificate: Certificate) -> Self {
        match certificate.to_structure() {
            Ok(structure) => self.certificate = Some(structure),
            Err(_) => {
                self.build_error
                    .get_or_insert(FluentBuildError::InvalidRequest);
            }
        }
        self
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        if let Some(error) = self.build_error {
            return Err(error);
        }
        let mut request = ReProvisionRequest::new();
        if let Some(cr) = &self.certificate_request {
            request = request.with_certificate_request(clone_structure(cr)?);
        }
        if let Some(cert) = &self.certificate {
            request = request.with_certificate(clone_structure(cert)?);
        }
        Ok(ClientRequest::ReProvision(request))
    }
}

/// A fluent builder for Set Constraints (`0x37`).
pub struct SetConstraintsBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    constraints: Structure,
}

impl<'a> SetConstraintsBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>, constraints: Structure) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            constraints,
        }
    }

    /// Creates a detached Set Constraints builder with no initial Constraint entries.
    #[must_use]
    pub fn detached_with_entries() -> Self {
        Self::new(None, Structure::new())
    }

    /// Adds one Constraint covering the provided Object Type codes.
    ///
    /// # Errors
    /// Returns an error if the Constraint cannot be represented as TTLV.
    pub fn add_object_type_constraint(
        self,
        object_types: &[u32],
    ) -> Result<Self, FluentBuildError> {
        self.add_constraint(object_types, &[], None)
    }

    /// Adds one Constraint with optional Object Types, Object Groups and Attributes.
    ///
    /// # Errors
    /// Returns an error if the Constraint cannot be represented as TTLV.
    pub fn add_constraint(
        self,
        object_types: &[u32],
        object_groups: &[&str],
        attributes: Option<AttributeSet>,
    ) -> Result<Self, FluentBuildError> {
        self.add_constraint_with_group_links(object_types, object_groups, &[], attributes)
    }

    /// Adds one Constraint with KMIP 3.0 `Group Link` (`Reference` /
    /// `NameReference`) selectors in addition to optional KMIP 2.x groups.
    ///
    /// # Errors
    /// Returns an error if any `Group Link` is not `Reference` or
    /// `NameReference` or if the Constraint cannot be represented as TTLV.
    pub fn add_constraint_with_group_links(
        mut self,
        object_types: &[u32],
        object_groups: &[&str],
        group_links: &[UniqueIdentifier],
        attributes: Option<AttributeSet>,
    ) -> Result<Self, FluentBuildError> {
        self.constraints
            .try_push(
                constraint_entry_with_group_links(
                    object_types,
                    object_groups,
                    group_links,
                    attributes,
                )
                .map_err(|_| FluentBuildError::InvalidRequest)?,
            )
            .map_err(|_| FluentBuildError::InvalidRequest)?;
        Ok(self)
    }

    /// Adds one KMIP 3.0 Constraint using typed `Group Link` references.
    ///
    /// # Errors
    /// Returns an error if any `Group Link` is not `Reference` or
    /// `NameReference` or if the Constraint cannot be represented as TTLV.
    pub fn add_group_link_constraint(
        self,
        object_types: &[u32],
        group_links: &[UniqueIdentifier],
        attributes: Option<AttributeSet>,
    ) -> Result<Self, FluentBuildError> {
        self.add_constraint_with_group_links(object_types, &[], group_links, attributes)
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        Ok(ClientRequest::set_constraints(SetConstraintsRequest::new(
            clone_structure(&self.constraints)?,
        )))
    }
}

/// A fluent builder for Set Defaults (`0x36`).
pub struct SetDefaultsBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    defaults_information: Option<Structure>,
    build_error: Option<FluentBuildError>,
}

impl<'a> SetDefaultsBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            defaults_information: None,
            build_error: None,
        }
    }

    /// Creates a detached Set Defaults builder for offline request or batch construction.
    #[must_use]
    pub fn detached() -> Self {
        Self::new(None)
    }

    /// Sets the optional Defaults Information structure.
    #[must_use]
    pub fn defaults_information(mut self, defaults_information: Structure) -> Self {
        self.defaults_information = Some(defaults_information);
        self
    }

    /// Sets the optional typed [`DefaultsInformation`].
    #[must_use]
    pub fn defaults_information_typed(mut self, defaults_information: DefaultsInformation) -> Self {
        match defaults_information.into_ttlv() {
            Ok(structure) => self.defaults_information = Some(structure),
            Err(_) => {
                self.build_error
                    .get_or_insert(FluentBuildError::InvalidRequest);
            }
        }
        self
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        if let Some(error) = self.build_error {
            return Err(error);
        }
        let mut request = SetDefaultsRequest::new();
        if let Some(info) = &self.defaults_information {
            request = request.with_defaults_information(clone_structure(info)?);
        }
        Ok(ClientRequest::set_defaults(request))
    }
}

/// A fluent builder for Set Endpoint Role (`0x32`).
///
/// OASIS KMIP 2.0 §6.1.48 / 2.1 §6.1.54 / 3.0 §6.1.61 define `Endpoint Role`
/// as the sole payload field.
pub struct SetEndpointRoleBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    endpoint_role: EndpointRole,
}

impl<'a> SetEndpointRoleBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>, endpoint_role: EndpointRole) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            endpoint_role,
        }
    }

    /// Creates a detached Set Endpoint Role builder for offline request or batch construction.
    #[must_use]
    pub fn detached(endpoint_role: EndpointRole) -> Self {
        Self::new(None, endpoint_role)
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> ClientRequest {
        ClientRequest::set_endpoint_role(SetEndpointRoleRequest::new(self.endpoint_role))
    }
}

/// A fluent builder for Validate (`0x17`).
pub struct ValidateBuilder<'a> {
    execution: Kmip30BuilderExecution<'a>,
    certificates: Vec<Structure>,
    unique_identifiers: Vec<UniqueIdentifier>,
    validity_date: Option<i64>,
    extensions: Vec<Item>,
    build_error: Option<FluentBuildError>,
}

impl<'a> ValidateBuilder<'a> {
    pub(super) fn new(client: Option<&'a mut Client>) -> Self {
        Self {
            execution: Kmip30BuilderExecution::new(client),
            certificates: Vec::new(),
            unique_identifiers: Vec::new(),
            validity_date: None,
            extensions: Vec::new(),
            build_error: None,
        }
    }

    /// Creates a detached Validate builder for offline request or batch construction.
    #[must_use]
    pub fn detached() -> Self {
        Self::new(None)
    }

    /// Appends one inline Certificate structure to validate.
    #[must_use]
    pub fn certificate(mut self, certificate: Structure) -> Self {
        self.certificates.push(certificate);
        self
    }

    /// Appends one inline typed [`Certificate`] to validate.
    #[must_use]
    pub fn certificate_typed(mut self, certificate: Certificate) -> Self {
        match certificate.to_structure() {
            Ok(structure) => self.certificates.push(structure),
            Err(_) => {
                self.build_error
                    .get_or_insert(FluentBuildError::InvalidRequest);
            }
        }
        self
    }

    /// Appends one Unique Identifier of a managed certificate to validate.
    #[must_use]
    pub fn unique_identifier(mut self, unique_identifier: UniqueIdentifier) -> Self {
        self.unique_identifiers.push(unique_identifier);
        self
    }

    /// Sets the optional Validity Date timestamp.
    #[must_use]
    pub fn validity_date(mut self, validity_date: i64) -> Self {
        self.validity_date = Some(validity_date);
        self
    }

    /// Appends one caller-supplied extension TTLV Item.
    #[must_use]
    pub fn with_extension(mut self, extension: Item) -> Self {
        self.extensions.push(extension);
        self
    }

    /// Sets explicit transport and validation options for execution.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.execution.options = Some(options);
        self
    }

    /// Sets the Request Header Asynchronous Indicator for the next exchange.
    #[must_use]
    pub fn asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    fn build_request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        if let Some(error) = self.build_error {
            return Err(error);
        }
        let mut request = ValidateRequest::new();
        for certificate in &self.certificates {
            request = request.with_certificate(clone_structure(certificate)?);
        }
        for uid in &self.unique_identifiers {
            request = request.with_unique_identifier(uid.clone());
        }
        if let Some(date) = self.validity_date {
            request = request.with_validity_date(date);
        }
        for ext in &self.extensions {
            request = request.with_extension(
                ext.try_clone()
                    .map_err(|_| FluentBuildError::InvalidTtlvValue)?,
            );
        }
        Ok(ClientRequest::validate(request))
    }
}

impl<'a> FluentRemainingBuilder<'a> for CancelBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.correlation_value
            .with_bytes(|raw| ClientRequest::cancel(CancelRequest::new(raw)))
            .into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for PollBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.correlation_value
            .with_bytes(|raw| ClientRequest::poll(PollRequest::new(raw)))
            .into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for ProcessBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.correlation_value
            .with_bytes(|raw| ClientRequest::process(ProcessRequest::new(raw)))
            .into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for QueryAsyncRequestsBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for CertifyBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for DelegatedLoginBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for ExportBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for ImportBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for ImportManagedObjectBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for InteropBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for JoinSplitKeyBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for LogBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for LoginBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for LogoutBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        {
            let tree = self
                .ticket
                .with_ttlv(|view| view.try_clone())
                .map_err(|_| FluentBuildError::InvalidRequest)?;
            let ticket =
                Ticket::try_from_ttlv(tree).map_err(|_| FluentBuildError::InvalidRequest)?;
            Ok(ClientRequest::logout(LogoutRequest::new(ticket)))
        }
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for Pkcs11Builder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for ReProvisionBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for SetConstraintsBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for SetDefaultsBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for SetEndpointRoleBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl<'a> FluentRemainingBuilder<'a> for ValidateBuilder<'a> {
    fn request_from_ref(&self) -> Result<ClientRequest, FluentBuildError> {
        self.build_request_from_ref().into_fluent_request()
    }

    fn into_execution(self) -> Kmip30BuilderExecution<'a> {
        self.execution
    }
}

impl CancelBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl PollBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl ProcessBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl QueryAsyncRequestsBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl CertifyBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl DelegatedLoginBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl ExportBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl ImportBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl ImportManagedObjectBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl InteropBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl JoinSplitKeyBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl LogBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl LoginBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl LogoutBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl Pkcs11Builder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl ReProvisionBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl SetConstraintsBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl SetDefaultsBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl SetEndpointRoleBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}

impl ValidateBuilder<'_> {
    /// Sets the Request Header Asynchronous Indicator for this exchange.
    #[must_use]
    pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
        self.execution.asynchronous_indicator = Some(value);
        self
    }

    /// Sets the Request Batch Item Ephemeral mode.
    #[must_use]
    pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
        self.execution.envelope.set_ephemeral(mode);
        self
    }

    /// Sets the Request Batch Item Unique Batch Item ID.
    #[must_use]
    pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
        self.execution.envelope.set_unique_batch_item_id(id);
        self
    }

    /// Appends one schema-validated Request Batch Item Message Extension.
    #[must_use]
    pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
        self.execution.envelope.push_message_extension(extension);
        self
    }

    /// Sets the Request Header Authentication for this exchange.
    #[must_use]
    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.execution.envelope.set_authentication(authentication);
        self
    }

    /// Sets the Request Header Client Correlation Value for this exchange.
    #[must_use]
    pub fn with_client_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_client_correlation_value(value);
        self
    }

    /// Sets the Request Header Server Correlation Value for this exchange.
    #[must_use]
    pub fn with_server_correlation_value(mut self, value: String) -> Self {
        self.execution.envelope.set_server_correlation_value(value);
        self
    }

    /// Sets the Request Header Maximum Response Size for this exchange.
    #[must_use]
    pub fn with_maximum_response_size(mut self, size: i32) -> Self {
        self.execution.envelope.set_maximum_response_size(size);
        self
    }

    /// Sets the Request Header Attestation Capable Indicator for this exchange.
    #[must_use]
    pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
        self.execution
            .envelope
            .set_attestation_capable_indicator(value);
        self
    }

    /// Appends one Request Header Attestation Type Enumeration value.
    #[must_use]
    pub fn with_attestation_type(mut self, value: u32) -> Self {
        self.execution.envelope.push_attestation_type(value);
        self
    }

    /// Sets the Request Header Protocol Version override for this exchange.
    #[must_use]
    pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.execution.envelope.set_protocol_version(version);
        self
    }

    /// Sets the Request Header Time Stamp for this exchange.
    #[must_use]
    pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
        self.execution.envelope.set_request_time_stamp(time_stamp);
        self
    }

    /// Sets the Request Header Batch Order Option for this exchange.
    #[must_use]
    pub fn with_batch_order_option(mut self, value: bool) -> Self {
        self.execution.envelope.set_batch_order_option(value);
        self
    }

    /// Appends one Request Header Batch Error Continuation Option value.
    #[must_use]
    pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
        self.execution
            .envelope
            .push_batch_error_continuation_option(value);
        self
    }

    /// Validates this typed request locally without sending bytes.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if the request fails validation.
    pub fn validate(&self) -> Result<(), FluentBuildError> {
        validate_fluent_builder(self)
    }

    /// Builds the typed request without consuming the builder.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build_request(&self) -> Result<ClientRequest, FluentBuildError> {
        let request = self.request_from_ref()?;
        validate_client_request(&request)?;
        Ok(request)
    }

    /// Converts this fluent builder into a validated batch item.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn build(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a validated batch item with batch-item metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch_item(self) -> Result<ClientBatchItem, FluentBuildError> {
        build_fluent_builder(self)
    }

    /// Converts this fluent builder into a single-item [`ClientBatch`] with Request Header metadata.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if request construction or validation fails.
    pub fn to_batch(self) -> Result<ClientBatch, FluentBuildError> {
        build_fluent_batch(self)
    }

    /// Executes this request synchronously on the underlying client.
    ///
    /// # Errors
    /// Returns [`FluentBuildError`] if validation or client execution fails.
    pub fn execute(
        self,
        limits: &kmipkit_ttlv::codec::CodecLimits,
    ) -> Result<ClientBatchItemResponse, ClientError> {
        execute_fluent_builder(self, limits)
    }
}
