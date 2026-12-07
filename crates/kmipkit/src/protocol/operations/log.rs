//! *Log*: asks the server to write a message in its log.
//!
//! Specification: *Log* in *Client-to-Server Operations* (KMIP 2.0, 2.1 and
//! 3.0). The same payloads in the three versions.

use crate::protocol::layout::{Required, TextString};

payload! {
    /// The request payload of *Log*.
    pub struct LogRequest in RequestPayload {
        /// *Log Message*: the message.
        pub log_message: String = Required<TextString>[LogMessage],
    }
}

operation!(LogRequest, Log, LogResponse);

payload! {
    /// The response payload of *Log*: empty.
    #[derive(Default)]
    pub struct LogResponse in ResponsePayload {}
}
