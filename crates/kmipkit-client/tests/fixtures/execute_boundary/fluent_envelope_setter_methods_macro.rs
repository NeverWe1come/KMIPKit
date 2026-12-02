macro_rules! fluent_envelope_setter_methods {
    ($($envelope_path:ident).+) => {
            /// Sets the Request Batch Item Ephemeral mode.
            #[must_use]
            pub fn with_ephemeral(mut self, mode: EphemeralMode) -> Self {
                self.$($envelope_path).+.set_ephemeral(mode);
                self
            }

            /// Sets the Request Batch Item Unique Batch Item ID.
            #[must_use]
            pub fn with_unique_batch_item_id(mut self, id: SecretBytes) -> Self {
                self.$($envelope_path).+.set_unique_batch_item_id(id);
                self
            }

            /// Appends one schema-validated Request Batch Item Message Extension.
            #[must_use]
            pub fn with_message_extension(mut self, extension: ClientRequestMessageExtension) -> Self {
                self.$($envelope_path).+.push_message_extension(extension);
                self
            }

            /// Sets the Request Header Authentication for this exchange.
            #[must_use]
            pub fn with_authentication(mut self, authentication: Authentication) -> Self {
                self.$($envelope_path).+.set_authentication(authentication);
                self
            }

            /// Sets the Request Header Client Correlation Value for this exchange.
            #[must_use]
            pub fn with_client_correlation_value(mut self, value: String) -> Self {
                self.$($envelope_path).+.set_client_correlation_value(value);
                self
            }

            /// Sets the Request Header Server Correlation Value for this exchange.
            #[must_use]
            pub fn with_server_correlation_value(mut self, value: String) -> Self {
                self.$($envelope_path).+.set_server_correlation_value(value);
                self
            }

            /// Sets the Request Header Maximum Response Size for this exchange.
            #[must_use]
            pub fn with_maximum_response_size(mut self, size: i32) -> Self {
                self.$($envelope_path).+.set_maximum_response_size(size);
                self
            }

            /// Sets the Request Header Attestation Capable Indicator for this exchange.
            #[must_use]
            pub fn with_attestation_capable_indicator(mut self, value: Option<bool>) -> Self {
                self.$($envelope_path).+.set_attestation_capable_indicator(value);
                self
            }

            /// Appends one Request Header Attestation Type Enumeration value.
            #[must_use]
            pub fn with_attestation_type(mut self, value: u32) -> Self {
                self.$($envelope_path).+.push_attestation_type(value);
                self
            }

            /// Sets the Request Header Protocol Version override for this exchange.
            #[must_use]
            pub fn with_protocol_version(mut self, version: ProtocolVersion) -> Self {
                self.$($envelope_path).+.set_protocol_version(version);
                self
            }

            /// Sets the Request Header Time Stamp for this exchange.
            #[must_use]
            pub fn with_request_time_stamp(mut self, time_stamp: i64) -> Self {
                self.$($envelope_path).+.set_request_time_stamp(time_stamp);
                self
            }

            /// Sets the Request Header Batch Order Option for this exchange.
            #[must_use]
            pub fn with_batch_order_option(mut self, value: bool) -> Self {
                self.$($envelope_path).+.set_batch_order_option(value);
                self
            }

            /// Appends one Request Header Batch Error Continuation Option value.
            #[must_use]
            pub fn with_batch_error_continuation_option(mut self, value: u32) -> Self {
                self.$($envelope_path).+.push_batch_error_continuation_option(value);
                self
            }
    };
}
