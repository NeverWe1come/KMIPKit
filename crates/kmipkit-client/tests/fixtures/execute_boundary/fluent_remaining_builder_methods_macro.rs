macro_rules! impl_fluent_remaining_builder_methods {
    ($builder:ident) => {
        impl $builder<'_> {
            /// Sets the Request Header Asynchronous Indicator for this exchange.
            #[must_use]
            pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
                self.execution.asynchronous_indicator = Some(value);
                self
            }

            fluent_envelope_setter_methods!(execution.envelope);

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
    };
}

