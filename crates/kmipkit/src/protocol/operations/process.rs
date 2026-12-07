//! *Process*: asks the server to start processing a request it accepted
//! asynchronously, without waiting for its result.
//!
//! Specification: *Process* in *Client-to-Server Operations* (KMIP 2.1 and
//! 3.0). The specification gives the response no payload, but its test cases
//! return the *Asynchronous Correlation Value*; both are accepted.

use crate::protocol::layout::{ByteString, Optional, Required};

payload! {
    /// The request payload of *Process*.
    pub struct ProcessRequest in RequestPayload {
        /// *Asynchronous Correlation Value* of the request to process.
        pub asynchronous_correlation_value: Vec<u8> = Required<ByteString>[AsynchronousCorrelationValue],
    }
}

operation!(ProcessRequest, Process, ProcessResponse);

payload! {
    /// The response payload of *Process*.
    #[derive(Default)]
    pub struct ProcessResponse in ResponsePayload {
        /// *Asynchronous Correlation Value* of the request.
        pub asynchronous_correlation_value: Option<Vec<u8>> = Optional<ByteString>[AsynchronousCorrelationValue],
    }
}
