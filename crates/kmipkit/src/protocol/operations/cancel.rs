//! *Cancel*: asks the server to stop an operation it is performing
//! asynchronously.
//!
//! Specification: *Cancel* in *Client-to-Server Operations* (KMIP 2.0, 2.1 and
//! 3.0). The same payloads in the three versions.

use crate::protocol::Enumerated;
use crate::protocol::layout::{ByteString, Enumerate, Required};
use crate::spec::CancellationResult;

payload! {
    /// The request payload of *Cancel*.
    pub struct CancelRequest in RequestPayload {
        /// *Asynchronous Correlation Value* of the request to cancel.
        pub asynchronous_correlation_value: Vec<u8> = Required<ByteString>[AsynchronousCorrelationValue],
    }
}

operation!(CancelRequest, Cancel, CancelResponse);

payload! {
    /// The response payload of *Cancel*.
    pub struct CancelResponse in ResponsePayload {
        /// *Asynchronous Correlation Value* of the request.
        pub asynchronous_correlation_value: Vec<u8> = Required<ByteString>[AsynchronousCorrelationValue],
        /// *Cancellation Result*: whether it was cancelled.
        pub cancellation_result: Enumerated<CancellationResult> = Required<Enumerate<CancellationResult>>[CancellationResult],
    }
}
