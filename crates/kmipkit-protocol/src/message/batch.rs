//! Read-only typed views over KMIP batch items and opaque Message Extensions.

use kmipkit_ttlv::{StructureView, ValueView};

use crate::{ResultReason, ResultStatus};

use super::{RequestMessage, ResponseMessage};

const ASYNCHRONOUS_CORRELATION_VALUE: u32 = 0x0042_0006;
const EPHEMERAL: u32 = 0x0042_0154;
const MESSAGE_EXTENSION: u32 = 0x0042_0051;
const OPERATION: u32 = 0x0042_005C;
const REQUEST_PAYLOAD: u32 = 0x0042_0079;
const RESPONSE_PAYLOAD: u32 = 0x0042_007C;
const RESULT_MESSAGE: u32 = 0x0042_007D;
const RESULT_REASON: u32 = 0x0042_007E;
const RESULT_STATUS: u32 = 0x0042_007F;
const UNIQUE_BATCH_ITEM_ID: u32 = 0x0042_0093;
const CRITICALITY_INDICATOR: u32 = 0x0042_0026;
const VENDOR_EXTENSION: u32 = 0x0042_009C;
const VENDOR_IDENTIFICATION: u32 = 0x0042_009D;

/// Read-only access to a validated Request Batch Item.
#[derive(Clone, Copy)]
pub struct RequestBatchItemView<'a> {
    message: &'a RequestMessage,
    root_index: usize,
}

impl<'a> RequestBatchItemView<'a> {
    pub(super) const fn new(message: &'a RequestMessage, root_index: usize) -> Self {
        Self {
            message,
            root_index,
        }
    }

    /// Returns the version of the request containing this item.
    #[must_use]
    pub(crate) fn protocol_version(self) -> super::ProtocolVersion {
        self.message.header().protocol_version()
    }

    fn with_batch<R>(self, callback: impl for<'b> FnOnce(StructureView<'b>) -> R) -> Option<R> {
        self.message
            .with_root_item_structure(self.root_index, callback)
    }

    /// Lends the complete ordered Request Batch Item TTLV for callback-scoped access.
    ///
    /// The view retains unknown fields and their source order. Copy it with
    /// [`StructureView::try_clone`] if it must outlive this callback.
    pub fn with_ttlv<R>(self, callback: impl for<'b> FnOnce(StructureView<'b>) -> R) -> Option<R> {
        self.with_batch(callback)
    }

    /// Returns the raw Operation Enumeration when it can be copied.
    #[must_use]
    pub fn operation(self) -> Option<u32> {
        self.with_batch(|batch| enumeration_field(&batch, OPERATION))
            .flatten()
    }

    /// Returns the optional Ephemeral Boolean (KMIP 2.x).
    #[must_use]
    pub fn ephemeral(self) -> Option<bool> {
        self.with_batch(|batch| boolean_field(&batch, EPHEMERAL))
            .flatten()
    }

    /// Returns the optional Ephemeral Mode Enumeration (KMIP 3.0).
    #[must_use]
    pub fn ephemeral_mode(self) -> Option<u32> {
        self.with_batch(|batch| enumeration_field(&batch, EPHEMERAL))
            .flatten()
    }

    /// Returns whether this batch item is marked ephemeral in either KMIP 2.x or KMIP 3.0.
    #[must_use]
    pub fn is_ephemeral(self) -> bool {
        self.ephemeral_mode().is_some() || self.ephemeral().unwrap_or(false)
    }

    /// Lends the optional per-item Unique Batch Item ID bytes to a callback.
    ///
    /// This value is distinct from the message-level Client Correlation Value.
    /// Client execution owns request/response item matching.
    pub fn with_unique_batch_item_id<R>(
        self,
        callback: impl for<'b> FnOnce(&'b [u8]) -> R,
    ) -> Option<R> {
        self.with_batch(|batch| byte_string_field(&batch, UNIQUE_BATCH_ITEM_ID, callback))
            .flatten()
    }

    /// Lends the required Request Payload Structure for callback-scoped access.
    pub fn with_request_payload<R>(
        self,
        callback: impl for<'b> FnOnce(StructureView<'b>) -> R,
    ) -> Option<R> {
        self.with_batch(|batch| structure_field(&batch, REQUEST_PAYLOAD, callback))
            .flatten()
    }

    /// Returns the number of Message Extension Structures in source order.
    #[must_use]
    pub fn message_extension_count(self) -> usize {
        self.with_batch(|batch| {
            batch
                .children()
                .iter()
                .filter(|child| child.tag().raw() == MESSAGE_EXTENSION)
                .count()
        })
        .unwrap_or(0)
    }

    /// Returns the indexed Message Extension view, if present.
    #[must_use]
    pub fn message_extension(self, extension_index: usize) -> Option<MessageExtensionView<'a>> {
        (extension_index < self.message_extension_count()).then_some(MessageExtensionView {
            owner: MessageOwner::Request(self.message),
            batch_index: self.root_index,
            extension_index,
        })
    }
}

/// Read-only access to a validated Response Batch Item.
#[derive(Clone, Copy)]
pub struct ResponseBatchItemView<'a> {
    message: &'a ResponseMessage,
    root_index: usize,
}

impl<'a> ResponseBatchItemView<'a> {
    pub(super) const fn new(message: &'a ResponseMessage, root_index: usize) -> Self {
        Self {
            message,
            root_index,
        }
    }

    /// Returns the version of the response containing this item.
    #[doc(hidden)]
    #[must_use]
    pub fn protocol_version(self) -> super::ProtocolVersion {
        self.message.header().protocol_version()
    }

    fn with_batch<R>(self, callback: impl for<'b> FnOnce(StructureView<'b>) -> R) -> Option<R> {
        self.message
            .with_root_item_structure(self.root_index, callback)
    }

    /// Borrows the Response Payload as its original ordered TTLV Structure.
    ///
    /// Returns `None` when this result has no Response Payload. The view
    /// borrows the owning Response Message and preserves nested and unknown
    /// fields without reconstructing wire padding.
    #[must_use]
    pub fn raw(self) -> Option<StructureView<'a>> {
        self.message.response_payload_structure(self.root_index)
    }

    /// Returns the optional raw Operation Enumeration.
    #[must_use]
    pub fn operation(self) -> Option<u32> {
        self.with_batch(|batch| enumeration_field(&batch, OPERATION))
            .flatten()
    }

    /// Lends the optional echoed per-item Unique Batch Item ID bytes to a callback.
    ///
    /// Client execution verifies an echoed ID against its associated request
    /// item; this model does not use Client Correlation Value as an item key.
    pub fn with_unique_batch_item_id<R>(
        self,
        callback: impl for<'b> FnOnce(&'b [u8]) -> R,
    ) -> Option<R> {
        self.with_batch(|batch| byte_string_field(&batch, UNIQUE_BATCH_ITEM_ID, callback))
            .flatten()
    }

    /// Returns the exact Result Status value.
    #[must_use]
    pub fn result_status(self) -> Option<ResultStatus> {
        self.with_batch(|batch| {
            enumeration_field(&batch, RESULT_STATUS).map(ResultStatus::from_raw)
        })
        .flatten()
    }

    /// Returns the optional exact Result Reason value.
    #[must_use]
    pub fn result_reason(self) -> Option<ResultReason> {
        self.with_batch(|batch| {
            enumeration_field(&batch, RESULT_REASON).map(ResultReason::from_raw)
        })
        .flatten()
    }

    /// Lends the optional Result Message text for explicit callback-scoped inspection.
    pub fn with_result_message<R>(self, callback: impl for<'b> FnOnce(&'b str) -> R) -> Option<R> {
        self.with_batch(|batch| text_field(&batch, RESULT_MESSAGE, callback))
            .flatten()
    }

    /// Lends the optional Asynchronous Correlation Value bytes to a callback.
    pub fn with_asynchronous_correlation_value<R>(
        self,
        callback: impl for<'b> FnOnce(&'b [u8]) -> R,
    ) -> Option<R> {
        self.with_batch(|batch| byte_string_field(&batch, ASYNCHRONOUS_CORRELATION_VALUE, callback))
            .flatten()
    }

    /// Lends the optional Response Payload Structure to a callback.
    pub fn with_response_payload<R>(
        self,
        callback: impl for<'b> FnOnce(StructureView<'b>) -> R,
    ) -> Option<R> {
        self.with_batch(|batch| structure_field(&batch, RESPONSE_PAYLOAD, callback))
            .flatten()
    }

    /// Lends the complete generic TTLV batch item for callback-scoped access.
    ///
    /// The ordered tree includes known fields, unknown fields, and repeated
    /// tags. Copy it with [`StructureView::try_clone`] if it must outlive this
    /// callback.
    pub fn with_ttlv<R>(self, callback: impl for<'b> FnOnce(StructureView<'b>) -> R) -> Option<R> {
        self.with_batch(callback)
    }

    /// Returns the number of Message Extension Structures in source order.
    #[must_use]
    pub fn message_extension_count(self) -> usize {
        self.with_batch(|batch| {
            batch
                .children()
                .iter()
                .filter(|child| child.tag().raw() == MESSAGE_EXTENSION)
                .count()
        })
        .unwrap_or(0)
    }

    /// Returns the indexed Message Extension view, if present.
    #[must_use]
    pub fn message_extension(self, extension_index: usize) -> Option<MessageExtensionView<'a>> {
        (extension_index < self.message_extension_count()).then_some(MessageExtensionView {
            owner: MessageOwner::Response(self.message),
            batch_index: self.root_index,
            extension_index,
        })
    }
}

/// Read-only, opaque access to one structurally valid Message Extension.
#[derive(Clone, Copy)]
pub struct MessageExtensionView<'a> {
    owner: MessageOwner<'a>,
    batch_index: usize,
    extension_index: usize,
}

#[derive(Clone, Copy)]
enum MessageOwner<'a> {
    Request(&'a RequestMessage),
    Response(&'a ResponseMessage),
}

impl MessageExtensionView<'_> {
    fn with_extension<R>(self, callback: impl for<'b> FnOnce(StructureView<'b>) -> R) -> Option<R> {
        match self.owner {
            MessageOwner::Request(message) => message
                .with_root_item_structure(self.batch_index, |batch| {
                    extension_structure(&batch, self.extension_index, callback)
                }),
            MessageOwner::Response(message) => message
                .with_root_item_structure(self.batch_index, |batch| {
                    extension_structure(&batch, self.extension_index, callback)
                }),
        }
        .flatten()
    }

    /// Lends the complete extension tree for callback-scoped generic access.
    pub fn with_ttlv<R>(self, callback: impl for<'b> FnOnce(StructureView<'b>) -> R) -> Option<R> {
        self.with_extension(callback)
    }

    /// Lends the required Vendor Identification text for explicit inspection.
    pub fn with_vendor_identification<R>(
        self,
        callback: impl for<'b> FnOnce(&'b str) -> R,
    ) -> Option<R> {
        self.with_extension(|extension| text_field(&extension, VENDOR_IDENTIFICATION, callback))
            .flatten()
    }

    /// Returns the required Criticality Indicator Boolean.
    #[must_use]
    pub fn criticality_indicator(self) -> Option<bool> {
        self.with_extension(|extension| boolean_field(&extension, CRITICALITY_INDICATOR))
            .flatten()
    }

    /// Lends the opaque Vendor Extension Structure to a callback.
    pub fn with_vendor_extension<R>(
        self,
        callback: impl for<'b> FnOnce(StructureView<'b>) -> R,
    ) -> Option<R> {
        self.with_extension(|extension| structure_field(&extension, VENDOR_EXTENSION, callback))
            .flatten()
    }
}

fn extension_structure<R>(
    batch: &StructureView<'_>,
    extension_index: usize,
    callback: impl for<'b> FnOnce(StructureView<'b>) -> R,
) -> Option<R> {
    batch
        .children()
        .iter()
        .filter(|child| child.tag().raw() == MESSAGE_EXTENSION)
        .nth(extension_index)
        .and_then(|child| {
            child.with_value(|value| match value {
                ValueView::Structure(extension) => Some(callback(extension)),
                _ => None,
            })
        })
}

fn enumeration_field(view: &StructureView<'_>, tag: u32) -> Option<u32> {
    field(view, tag, |value| match value {
        ValueView::Enumeration(raw) => Some(*raw),
        _ => None,
    })
}

fn boolean_field(view: &StructureView<'_>, tag: u32) -> Option<bool> {
    field(view, tag, |value| match value {
        ValueView::Boolean(raw) => Some(*raw),
        _ => None,
    })
}

fn field<R>(
    view: &StructureView<'_>,
    tag: u32,
    callback: impl for<'b> FnOnce(ValueView<'b>) -> Option<R>,
) -> Option<R> {
    view.children()
        .iter()
        .find(|child| child.tag().raw() == tag)
        .and_then(|child| child.with_value(callback))
}

fn byte_string_field<R>(
    view: &StructureView<'_>,
    tag: u32,
    callback: impl for<'b> FnOnce(&'b [u8]) -> R,
) -> Option<R> {
    view.children()
        .iter()
        .find(|child| child.tag().raw() == tag)
        .and_then(|child| {
            child.with_value(|value| match value {
                ValueView::ByteString(bytes) => Some(callback(bytes)),
                _ => None,
            })
        })
}

fn text_field<R>(
    view: &StructureView<'_>,
    tag: u32,
    callback: impl for<'b> FnOnce(&'b str) -> R,
) -> Option<R> {
    view.children()
        .iter()
        .find(|child| child.tag().raw() == tag)
        .and_then(|child| {
            child.with_value(|value| match value {
                ValueView::TextString(text) => Some(callback(text)),
                _ => None,
            })
        })
}

fn structure_field<R>(
    view: &StructureView<'_>,
    tag: u32,
    callback: impl for<'b> FnOnce(StructureView<'b>) -> R,
) -> Option<R> {
    view.children()
        .iter()
        .find(|child| child.tag().raw() == tag)
        .and_then(|child| {
            child.with_value(|value| match value {
                ValueView::Structure(structure) => Some(callback(structure)),
                _ => None,
            })
        })
}

impl ResponseBatchItemView<'_> {
    #[doc(hidden)]
    pub fn with_retagged_operation<R>(
        self,
        operation: u32,
        callback: impl for<'b> FnOnce(ResponseBatchItemView<'b>) -> R,
    ) -> Result<R, crate::ProtocolError> {
        const RESPONSE_HEADER_TAG: u32 = 0x0042_007A;
        const BATCH_COUNT_TAG: u32 = 0x0042_000D;
        const BATCH_ITEM_TAG: u32 = 0x0042_000F;

        if self.operation() == Some(operation) {
            return Ok(callback(self));
        }

        let protocol_err = || {
            crate::ProtocolError::categorized(
                crate::ProtocolErrorKind::InvalidValue,
                crate::ProtocolCauseCategory::InvalidValue,
            )
        };
        let checked_tag = |raw: u32| {
            kmipkit_ttlv::RawTag::new(raw)
                .and_then(|raw_tag| raw_tag.try_checked())
                .map_err(|_| protocol_err())
        };

        let header_index = self.message.header_index();
        let batch_index = self.root_index;
        let tree = self.message.with_ttlv(|root| {
            let children = root.children();
            let header_view = children
                .get(header_index)
                .and_then(kmipkit_ttlv::Item::as_structure)
                .ok_or_else(protocol_err)?;
            let batch_view = children
                .get(batch_index)
                .and_then(kmipkit_ttlv::Item::as_structure)
                .ok_or_else(protocol_err)?;

            let mut header = kmipkit_ttlv::Structure::new();
            for field in header_view.children() {
                let cloned = if field.tag().raw() == BATCH_COUNT_TAG {
                    kmipkit_ttlv::Item::new(
                        checked_tag(BATCH_COUNT_TAG)?,
                        kmipkit_ttlv::Value::integer(1),
                    )
                    .map_err(|_| protocol_err())?
                } else {
                    field.try_clone().map_err(|_| protocol_err())?
                };
                header.try_push(cloned).map_err(|_| protocol_err())?;
            }

            let mut batch = kmipkit_ttlv::Structure::new();
            for field in batch_view.children() {
                let cloned = if field.tag().raw() == OPERATION {
                    kmipkit_ttlv::Item::new(
                        checked_tag(OPERATION)?,
                        kmipkit_ttlv::Value::enumeration(operation),
                    )
                    .map_err(|_| protocol_err())?
                } else {
                    field.try_clone().map_err(|_| protocol_err())?
                };
                batch.try_push(cloned).map_err(|_| protocol_err())?;
            }

            let mut message = kmipkit_ttlv::Structure::new();
            message
                .try_push(
                    kmipkit_ttlv::Item::new(
                        checked_tag(RESPONSE_HEADER_TAG)?,
                        kmipkit_ttlv::Value::structure(header),
                    )
                    .map_err(|_| protocol_err())?,
                )
                .map_err(|_| protocol_err())?;
            message
                .try_push(
                    kmipkit_ttlv::Item::new(
                        checked_tag(BATCH_ITEM_TAG)?,
                        kmipkit_ttlv::Value::structure(batch),
                    )
                    .map_err(|_| protocol_err())?,
                )
                .map_err(|_| protocol_err())?;
            Ok::<_, crate::ProtocolError>(message)
        })?;

        let message = ResponseMessage::try_from_ttlv(tree).map_err(|_| protocol_err())?;
        let retagged = message.batch_items().next().ok_or_else(protocol_err)?;
        Ok(callback(retagged))
    }
}
