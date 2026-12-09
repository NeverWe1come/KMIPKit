//! A minimal KMIP server for tests, written with the same `protocol` types
//! as the client: it keeps symmetric keys in memory and answers Create, Get,
//! Get Attributes, Destroy and Discover Versions.
//!
//! Its answer to Get Attributes does not follow KMIP on purpose: beside the
//! *Cryptographic Length* of the key, it has a *Short Unique Identifier*
//! written as a Text String (KMIP says Byte String), as Cosmian KMS 5.30.0
//! sends it. That is what the tests of `UnreadableAttributes` and of the
//! raw sends of every language read.
//!
//! It is a [`Transport`] itself (requests are handled in place, without a
//! network), and `tls.rs` puts it behind a real TLS listener.
#![allow(dead_code)] // each test binary uses a different part

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use kmipkit::Version;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::{
    RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::{
    CreateRequest, CreateResponse, DestroyRequest, DestroyResponse, DiscoverVersionsRequest,
    DiscoverVersionsResponse, GetAttributesRequest, GetAttributesResponse, GetRequest, GetResponse,
    Payload, ProtocolVersion,
};
use kmipkit::protocol::{Error, Identifier};
use kmipkit::spec::{
    BatchErrorContinuationOption, CryptographicAlgorithm, Operation, ResultReason, ResultStatus,
    Tag,
};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};

/// The time stamp of every response: 2001-01-01T00:00:00Z.
const NOW: i64 = 978_307_200;

/// The server's state.
pub struct FakeServer {
    /// The versions it accepts messages in, the preferred one first.
    pub versions: Vec<Version>,
    /// What it answers to Discover Versions, if not `versions`.
    pub advertised: Option<Vec<ProtocolVersion>>,
    /// Every request message received, oldest first.
    pub received: Vec<RequestMessage>,
    objects: HashMap<String, ManagedObject>,
    /// How many objects were created: each one's identifier and the byte
    /// its key repeats.
    created: u64,
    /// The ID Placeholder: the object of the last request of the batch that
    /// had one.
    placeholder: Option<String>,
}

/// Why a batch item failed: reason and message.
type Failure = (ResultReason, String);

impl FakeServer {
    /// A server that accepts `versions`, the preferred one first.
    pub fn new(versions: &[Version]) -> FakeServer {
        FakeServer {
            versions: versions.to_vec(),
            advertised: None,
            received: Vec::new(),
            objects: HashMap::new(),
            created: 0,
            placeholder: None,
        }
    }

    /// The number of objects stored.
    pub fn stored(&self) -> usize {
        self.objects.len()
    }

    /// Answers one encoded request message.
    pub fn handle(&mut self, request: &[u8]) -> Vec<u8> {
        let response = match ttlv::decode(request).map(|tree| RequestMessage::decode(&tree)) {
            Ok(Ok(request)) if self.versions.contains(&request.header.version) => {
                let version = request.header.version;
                let stops = request.header.batch_error_continuation_option
                    != Some(BatchErrorContinuationOption::Continue.into());
                self.placeholder = None;
                let mut results = Vec::new();
                for item in &request.batch_items {
                    let mut result = self.result(item, version);
                    result.unique_batch_item_id = item.unique_batch_item_id.clone();
                    let failed = !result.is_success();
                    results.push(result);
                    if failed && stops {
                        break;
                    }
                }
                self.received.push(request);
                ResponseMessage {
                    header: ResponseHeader::new(version, NOW),
                    batch_items: results,
                }
            }
            // A version this server does not speak, or not a valid message:
            // answered in the server's preferred version.
            Ok(_) | Err(_) => ResponseMessage {
                header: ResponseHeader::new(self.versions[0], NOW),
                batch_items: vec![failure(
                    None,
                    (
                        ResultReason::InvalidMessage,
                        "cannot read the request".into(),
                    ),
                )],
            },
        };
        ttlv::encode(&response.encode().expect("valid response")).expect("encodable response")
    }

    fn result(&mut self, item: &RequestBatchItem, version: Version) -> ResponseBatchItem {
        let fields = &item.payload;
        let payload = match item.operation.known() {
            Some(Operation::Create) => self.create(fields, version),
            Some(Operation::Get) => self.get(fields, version),
            Some(Operation::GetAttributes) => self.get_attributes(fields, version),
            Some(Operation::Destroy) => self.destroy(fields, version),
            Some(Operation::DiscoverVersions) => self.discover_versions(fields, version),
            _ => Err((
                ResultReason::OperationNotSupported,
                format!("{} is not supported", item.operation),
            )),
        };
        match payload {
            Ok(payload) => ResponseBatchItem::success(item.operation, payload),
            Err(why) => failure(item.operation.known(), why),
        }
    }

    fn create(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = CreateRequest::decode(fields, version).map_err(invalid)?;
        let length = request
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::CryptographicLength(length) => Some(*length),
                _ => None,
            });
        let Some(length) = length.filter(|length| length % 8 == 0 && *length > 0) else {
            return Err((
                ResultReason::InvalidField,
                "Create needs a Cryptographic Length".into(),
            ));
        };
        self.created += 1;
        let id = format!("fake-{}", self.created);
        let key = vec![self.created.to_le_bytes()[0]; length as usize / 8];
        let key = KeyBlock::raw(key, CryptographicAlgorithm::Aes, length);
        self.objects
            .insert(id.clone(), ManagedObject::SymmetricKey(key));
        self.placeholder = Some(id.clone());
        let response = CreateResponse {
            object_type: request.object_type,
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    fn get(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = GetRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let object = self.objects.get(&id).ok_or_else(|| not_found(&id))?;
        let response = GetResponse {
            object_type: object.object_type().into(),
            unique_identifier: id.into(),
            object: object.clone(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// Every attribute of the key it knows, whatever was asked, and one
    /// that is not as KMIP defines it (see the module).
    fn get_attributes(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = GetAttributesRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let object = self.objects.get(&id).ok_or_else(|| not_found(&id))?;
        let length = object.key_bytes().map_or(0, |key| key.len() * 8);
        let response = GetAttributesResponse {
            unique_identifier: id.clone().into(),
            attributes: vec![
                Attribute::CryptographicLength(i32::try_from(length).unwrap_or(i32::MAX)),
                Attribute::Other(unreadable_attribute(&id)),
            ],
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    fn destroy(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = DestroyRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        self.objects.remove(&id).ok_or_else(|| not_found(&id))?;
        let response = DestroyResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// The identifier of the object a request acts on.
    fn target(&self, identifier: Option<Identifier>) -> Result<String, Failure> {
        let placeholder = Identifier::placeholder();
        match identifier {
            Some(Identifier::Id(id)) => Ok(id),
            None => self.placeholder.clone().ok_or_else(|| not_found("before")),
            Some(id) if id == placeholder => {
                self.placeholder.clone().ok_or_else(|| not_found("before"))
            }
            other => Err((
                ResultReason::InvalidField,
                format!("cannot find an object by {other:?}"),
            )),
        }
    }

    fn discover_versions(&self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = DiscoverVersionsRequest::decode(fields, version).map_err(invalid)?;
        let own = self
            .versions
            .iter()
            .map(|version| ProtocolVersion::from(*version));
        let asked = request.protocol_versions;
        let response = DiscoverVersionsResponse {
            protocol_versions: match &self.advertised {
                Some(advertised) => advertised.clone(),
                None => own
                    .filter(|v| asked.is_empty() || asked.contains(v))
                    .collect(),
            },
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }
}

/// The attribute of the answer to Get Attributes that is not as KMIP
/// defines it: the *Short Unique Identifier* of the object `id`, as a Text
/// String.
pub fn unreadable_attribute(id: &str) -> Ttlv {
    Ttlv::new(
        Tag::ShortUniqueIdentifier,
        Value::TextString(format!("short-{id}")),
    )
}

fn not_found(id: &str) -> Failure {
    (ResultReason::ItemNotFound, format!("no object {id}"))
}

fn invalid(error: Error) -> Failure {
    (ResultReason::InvalidMessage, error.to_string())
}

fn failure(operation: Option<Operation>, (reason, message): Failure) -> ResponseBatchItem {
    ResponseBatchItem {
        operation: operation.map(Into::into),
        unique_batch_item_id: None,
        result_status: ResultStatus::OperationFailed.into(),
        result_reason: Some(reason.into()),
        result_message: Some(message),
        asynchronous_correlation_value: None,
        payload: None,
        message_extensions: Vec::new(),
    }
}

/// The answer of a server that only shows what it received: the request
/// `document`, in the Result Message of a failure (*General Failure*) to its
/// first request, in the KMIP version of the request. For the tests of how
/// a client writes JSON and XML, in any language: the error of the call
/// carries the document as the client wrote it.
pub fn echo(request: &[u8], document: &str) -> Vec<u8> {
    let message = ttlv::decode(request)
        .ok()
        .and_then(|tree| RequestMessage::decode(&tree).ok());
    let (version, operation) = match &message {
        Some(message) => (
            message.header.version,
            message
                .batch_items
                .first()
                .and_then(|item| item.operation.known()),
        ),
        None => (Version::V2_1, None),
    };
    let response = ResponseMessage {
        header: ResponseHeader::new(version, NOW),
        batch_items: vec![failure(
            operation,
            (ResultReason::GeneralFailure, document.to_string()),
        )],
    };
    ttlv::encode(&response.encode().expect("valid response")).expect("encodable response")
}

impl Transport for FakeServer {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(self.handle(request))
    }
}

/// A fake server that a test can still look at after giving it to a client.
#[derive(Clone)]
pub struct Shared(pub Arc<Mutex<FakeServer>>);

impl Shared {
    pub fn new(versions: &[Version]) -> Shared {
        Shared(Arc::new(Mutex::new(FakeServer::new(versions))))
    }
}

impl Transport for Shared {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(self.0.lock().unwrap().handle(request))
    }
}
