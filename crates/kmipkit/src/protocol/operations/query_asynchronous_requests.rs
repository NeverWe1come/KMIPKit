//! *Query Asynchronous Requests*: asks which requests the server is
//! performing asynchronously and how far each one is.
//!
//! Specification: *Query Asynchronous Requests* in *Client-to-Server
//! Operations* and *Asynchronous Request* in *Operations Data Structures*
//! (KMIP 2.1 and 3.0).

use super::Operations;
use crate::protocol::Enumerated;
use crate::protocol::layout::{
    ByteString, DateTimeExtended, Enumerate, Optional, Repeated, Required, Typed,
};
use crate::spec::{Operation, ProcessingStage};

structure! {
    /// *Asynchronous Correlation Values*: a list of them.
    #[derive(Default)]
    pub struct AsynchronousCorrelationValues {
        /// *Asynchronous Correlation Value*, once for each.
        pub values: Vec<Vec<u8>> = Repeated<ByteString>[AsynchronousCorrelationValue],
    }
}

structure! {
    /// *Asynchronous Request*: the state of a request the server is
    /// performing asynchronously.
    pub struct AsynchronousRequest {
        /// *Asynchronous Correlation Value* of the request.
        pub asynchronous_correlation_value: Vec<u8> = Required<ByteString>[AsynchronousCorrelationValue],
        /// *Operation* requested.
        pub operation: Enumerated<Operation> = Required<Enumerate<Operation>>[Operation],
        /// *Submission Date*: when the server received the request, in
        /// microseconds since the Unix epoch.
        pub submission_date: i64 = Required<DateTimeExtended>[SubmissionDate],
        /// *Processing Stage*: how far the request is.
        pub processing_stage: Enumerated<ProcessingStage> = Required<Enumerate<ProcessingStage>>[ProcessingStage],
    }
}

payload! {
    /// The request payload of *Query Asynchronous Requests*.
    #[derive(Default)]
    pub struct QueryAsynchronousRequestsRequest in RequestPayload {
        /// *Asynchronous Correlation Values*: only these requests.
        pub asynchronous_correlation_values: Option<AsynchronousCorrelationValues> = Optional<Typed<AsynchronousCorrelationValues>>[AsynchronousCorrelationValues],
        /// *Operations*: only the requests of these operations.
        pub operations: Option<Operations> = Optional<Typed<Operations>>[Operations],
    }
}

operation!(
    QueryAsynchronousRequestsRequest,
    QueryAsynchronousRequests,
    QueryAsynchronousRequestsResponse
);

payload! {
    /// The response payload of *Query Asynchronous Requests*.
    #[derive(Default)]
    pub struct QueryAsynchronousRequestsResponse in ResponsePayload {
        /// *Asynchronous Request*, once for each request that matches.
        pub asynchronous_requests: Vec<AsynchronousRequest> = Repeated<Typed<AsynchronousRequest>>[AsynchronousRequest],
    }
}
