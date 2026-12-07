//! *Discover Versions*: asks which KMIP versions the server supports.
//!
//! Specification: *Discover Versions* in *Client-to-Server Operations* (KMIP
//! 2.0, 2.1 and 3.0); the same payloads in the three versions, and the same
//! operation in the server-to-client direction.

use super::{Operation, Payload};
use crate::Version;
use crate::protocol::fields::{self, Reader, Result, Writer};
use crate::spec::{self, Tag};
use crate::ttlv::{Ttlv, Value};

/// A *Protocol Version*: any version of KMIP, including those this library
/// does not support (a server may list KMIP 1.x).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolVersion {
    /// *Protocol Version Major*.
    pub major: i32,
    /// *Protocol Version Minor*.
    pub minor: i32,
}

impl ProtocolVersion {
    /// The version, if this library supports it.
    pub fn supported(self) -> Option<Version> {
        Version::from_parts(self.major, self.minor)
    }
}

impl From<Version> for ProtocolVersion {
    fn from(version: Version) -> ProtocolVersion {
        ProtocolVersion {
            major: version.major(),
            minor: version.minor(),
        }
    }
}

fn encode(payload: Tag, versions: &[ProtocolVersion], version: Version) -> Result<Vec<Ttlv>> {
    let mut payload = Writer::new(payload, version)?;
    for listed in versions {
        let mut item = Writer::new(Tag::ProtocolVersion, version)?;
        item.put(Tag::ProtocolVersionMajor, Value::Integer(listed.major))?;
        item.put(Tag::ProtocolVersionMinor, Value::Integer(listed.minor))?;
        payload.put_item(item.finish());
    }
    Ok(payload.into_fields())
}

fn decode(payload: Tag, fields: &[Ttlv], version: Version) -> Result<Vec<ProtocolVersion>> {
    let mut payload = Reader::of_fields(payload, fields, version);
    let versions = payload
        .repeated(Tag::ProtocolVersion)
        .into_iter()
        .map(|item| {
            let mut item = Reader::new(item, Tag::ProtocolVersion, version)?;
            let listed = ProtocolVersion {
                major: fields::integer(item.required(Tag::ProtocolVersionMajor)?)?,
                minor: fields::integer(item.required(Tag::ProtocolVersionMinor)?)?,
            };
            item.finish()?;
            Ok(listed)
        })
        .collect::<Result<Vec<_>>>()?;
    payload.finish()?;
    Ok(versions)
}

/// The request payload of *Discover Versions*.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoverVersionsRequest {
    /// *Protocol Version*: the versions the sender supports, the preferred
    /// one first. If empty, the receiver answers with all of its own.
    pub protocol_versions: Vec<ProtocolVersion>,
}

impl Operation for DiscoverVersionsRequest {
    const OPERATION: spec::Operation = spec::Operation::DiscoverVersions;
    type Response = DiscoverVersionsResponse;
}

impl Payload for DiscoverVersionsRequest {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        encode(Tag::RequestPayload, &self.protocol_versions, version)
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<DiscoverVersionsRequest> {
        decode(Tag::RequestPayload, fields, version)
            .map(|protocol_versions| DiscoverVersionsRequest { protocol_versions })
    }
}

/// The response payload of *Discover Versions*.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoverVersionsResponse {
    /// *Protocol Version*: the versions the receiver supports among those
    /// asked for, its preferred one first.
    pub protocol_versions: Vec<ProtocolVersion>,
}

impl Payload for DiscoverVersionsResponse {
    fn encode(&self, version: Version) -> Result<Vec<Ttlv>> {
        encode(Tag::ResponsePayload, &self.protocol_versions, version)
    }

    fn decode(fields: &[Ttlv], version: Version) -> Result<DiscoverVersionsResponse> {
        decode(Tag::ResponsePayload, fields, version)
            .map(|protocol_versions| DiscoverVersionsResponse { protocol_versions })
    }
}
