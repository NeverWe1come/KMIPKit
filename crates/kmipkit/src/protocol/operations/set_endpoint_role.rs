//! *Set Endpoint Role*: asks to exchange the roles of client and server on
//! this connection, so that the server can send requests.
//!
//! Specification: *Set Endpoint Role* in *Client-to-Server Operations* (KMIP
//! 2.0, 2.1 and 3.0). The same payloads in the three versions, and the same
//! operation in the server-to-client direction.

use crate::protocol::Enumerated;
use crate::protocol::layout::{Enumerate, Required};
use crate::spec::EndpointRole;

payload! {
    /// The request payload of *Set Endpoint Role*.
    pub struct SetEndpointRoleRequest in RequestPayload {
        /// *Endpoint Role* the receiver should take.
        pub endpoint_role: Enumerated<EndpointRole> = Required<Enumerate<EndpointRole>>[EndpointRole],
    }
}

operation!(
    SetEndpointRoleRequest,
    SetEndpointRole,
    SetEndpointRoleResponse
);

payload! {
    /// The response payload of *Set Endpoint Role*.
    pub struct SetEndpointRoleResponse in ResponsePayload {
        /// *Endpoint Role* the receiver took.
        pub endpoint_role: Enumerated<EndpointRole> = Required<Enumerate<EndpointRole>>[EndpointRole],
    }
}
