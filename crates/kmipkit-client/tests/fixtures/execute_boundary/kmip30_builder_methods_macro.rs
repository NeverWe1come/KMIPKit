macro_rules! impl_kmip30_builder_methods {
    ($builder:ident) => {
        impl<'a> $builder<'a> {
            /// Sets one-exchange options, including a caller-selected protocol version.
            #[must_use]
            pub fn with_options(mut self, options: RequestOptions) -> Self {
                self.execution().options = Some(options);
                self
            }

            /// Sets the Request Header Asynchronous Indicator for this exchange.
            #[must_use]
            pub fn with_asynchronous_indicator(mut self, value: u32) -> Self {
                self.execution().asynchronous_indicator = Some(value);
                self
            }

            /// Validates the semantic inputs held by the builder without sending.
            ///
            /// # Errors
            ///
            /// Returns [`FluentBuildError::InvalidRequest`] when locally decidable
            /// KMIP 3.0 payload invariants fail.
            pub fn validate(&self) -> Result<(), FluentBuildError> {
                self.validate_request()
            }

            /// Validates the builder inputs and builds the existing typed request variant.
            ///
            /// # Errors
            ///
            /// Returns [`FluentBuildError::InvalidRequest`] when validation fails.
            pub fn build_request(self) -> Result<ClientRequest, FluentBuildError> {
                self.validate_request()?;
                Ok(self.into_parts().1)
            }

            /// Builds the existing typed request variant.
            #[must_use]
            pub fn build(self) -> ClientRequest {
                self.into_parts().1
            }

            /// Converts the request to one typed batch item for explicit batching.
            #[must_use]
            pub fn to_batch_item(self) -> ClientBatchItem {
                kmip30_to_batch_item(self)
            }

            /// Converts the request into a single-item [`ClientBatch`] with Request Header metadata.
            #[must_use]
            pub fn to_batch(self) -> ClientBatch {
                kmip30_to_batch(self)
            }

            /// Executes exactly one typed exchange.
            ///
            /// # Errors
            /// Returns the existing local validation, version, transport, or response error.
            pub fn execute(
                self,
                limits: &kmipkit_ttlv::codec::CodecLimits,
            ) -> Result<ClientBatchItemResponse, ClientError> {
                kmip30_execute(self, limits)
            }
        }
    };
}
