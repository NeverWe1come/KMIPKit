//! *Ping*: checks that the server is there; it does nothing else.
//!
//! Specification: *Ping* in *Client-to-Server Operations* (KMIP 2.1 and 3.0).

payload! {
    /// The request payload of *Ping*.
    #[derive(Default)]
    pub struct PingRequest in RequestPayload {}
}

operation!(PingRequest, Ping, PingResponse);

payload! {
    /// The response payload of *Ping*: empty.
    #[derive(Default)]
    pub struct PingResponse in ResponsePayload {}
}
