//! Version-specific adjustments of typed request payloads.
//!
//! The protocol request models are version-neutral. KMIP 3.0 changes the
//! Unique Identifier rules of many operations, so the client adapts each
//! encoded payload to the effective protocol version before validation.

use kmipkit_protocol::{
    ProtocolCauseCategory, ProtocolError, ProtocolErrorKind, ProtocolVersion, UniqueIdentifier,
};
use kmipkit_ttlv::{Item, RawTag, Structure, ValueView};

const UNIQUE_IDENTIFIER: u32 = 0x0042_0094;
const PRIVATE_KEY_UNIQUE_IDENTIFIER: u32 = 0x0042_0066;
const RE_KEY_KEY_PAIR: u32 = 0x0000_001D;
const QUERY: u32 = 0x0000_0018;
const REVOKE: u32 = 0x0000_0013;
const REVOCATION_REASON: u32 = 0x0042_0081;
const OBJECT_GROUPS: u32 = 0x0042_0166;
const KEY_WRAPPING_SPECIFICATION: u32 = 0x0042_0047;
const ENCRYPTION_KEY_INFORMATION: u32 = 0x0042_0036;
const MAC_SIGNATURE_KEY_INFORMATION: u32 = 0x0042_004E;
const ATTRIBUTE_NAME: u32 = 0x0042_000A;
const ATTRIBUTE_REFERENCE: u32 = 0x0042_013B;

/// KMIP 3.0 operations whose request payload makes Unique Identifier REQUIRED
/// while KMIP 2.x leaves it optional, meaning "use the ID Placeholder".
const KMIP_3_0_REQUIRED_UNIQUE_IDENTIFIER: &[u32] = &[
    0x0000_0004, // Re-key
    0x0000_0007, // Re-certify
    0x0000_0009, // Check
    0x0000_000A, // Get
    0x0000_000B, // Get Attributes
    0x0000_000C, // Get Attribute List
    0x0000_000D, // Add Attribute
    0x0000_000E, // Modify Attribute
    0x0000_000F, // Delete Attribute
    0x0000_0010, // Obtain Lease
    0x0000_0011, // Get Usage Allocation
    0x0000_0012, // Activate
    0x0000_0013, // Revoke
    0x0000_0014, // Destroy
    0x0000_0015, // Archive
    0x0000_0016, // Recover
    RE_KEY_KEY_PAIR,
    0x0000_001F, // Encrypt
    0x0000_0020, // Decrypt
    0x0000_0021, // Sign
    0x0000_0022, // Signature Verify
    0x0000_0023, // MAC
    0x0000_0024, // MAC Verify
    0x0000_002B, // Export
    0x0000_0030, // Adjust Attribute
    0x0000_0031, // Set Attribute
];

/// Adapts an encoded request payload to `version`.
///
/// For KMIP 3.0 and later (§4.68 and the §6.1 request tables):
/// - a top-level Text String Unique Identifier is re-encoded as Identifier;
/// - an omitted Unique Identifier that KMIP 3.0 makes REQUIRED becomes the
///   explicit `ID Placeholder` Enumeration, which is what omission means in
///   KMIP 2.x;
/// - Re-key Key Pair carries Unique Identifier instead of the KMIP 2.x
///   Private Key Unique Identifier.
///
/// For KMIP 2.x a top-level Identifier is re-encoded as Text String, and the
/// KMIP 3.0-only Reference and Name Reference encodings are rejected.
pub(crate) fn adapt_request_payload(
    operation: u32,
    payload: &Structure,
    version: ProtocolVersion,
) -> Result<Structure, ProtocolError> {
    let major = version.major();
    let renames_private_key = major >= 3 && operation == RE_KEY_KEY_PAIR;
    let mut adapted = Structure::new();
    let mut has_unique_identifier = false;
    for child in payload.view().children() {
        let raw_tag = child.tag().raw();
        // Query Object Groups is defined only by KMIP 2.1 (§6.1.40 Table 260).
        if operation == QUERY
            && raw_tag == OBJECT_GROUPS
            && (version.major(), version.minor()) != (2, 1)
        {
            return Err(invalid_value_reason(
                "Query Object Groups requires KMIP 2.1",
            ));
        }
        if raw_tag == 0x0042_0042
            && child.with_value(|v| {
                matches!(
                    v,
                    ValueView::Enumeration(raw)
                        if !kmipkit_protocol::is_valid_key_format_type_for_version(*raw, version)
                )
            })
        {
            return Err(invalid_value_reason(
                "Key Format Type is not valid for the selected KMIP version",
            ));
        }
        let target_tag = if renames_private_key && raw_tag == PRIVATE_KEY_UNIQUE_IDENTIFIER {
            UNIQUE_IDENTIFIER
        } else {
            raw_tag
        };
        let identifier = (target_tag == UNIQUE_IDENTIFIER)
            .then(|| UniqueIdentifier::from_item(child))
            .flatten();
        let Some(identifier) = identifier else {
            let copy = if major >= 3 && raw_tag == KEY_WRAPPING_SPECIFICATION {
                adapt_key_wrapping_specification(child)?
            } else {
                child.try_clone().map_err(model_error)?
            };
            adapted.try_push(copy).map_err(model_error)?;
            continue;
        };
        if major < 3
            && (matches!(
                identifier,
                UniqueIdentifier::Reference(_) | UniqueIdentifier::NameReference(_)
            ) || (operation == 0x0000_0005 && identifier == UniqueIdentifier::id_placeholder()))
        {
            return Err(invalid_value_reason(
                if operation == 0x0000_0005 && identifier == UniqueIdentifier::id_placeholder() {
                    "Derive Key does not allow ID Placeholder in KMIP 2.x"
                } else {
                    "Reference and Name Reference identifiers require KMIP 3.0"
                },
            ));
        }
        has_unique_identifier = true;
        adapted
            .try_push(identifier_item(
                target_tag,
                identifier.for_major_version(major),
            )?)
            .map_err(model_error)?;
    }
    // Revocation Reason is REQUIRED in KMIP 2.x (§6.1.44) and optional in 3.0.
    if major < 3
        && operation == REVOKE
        && !adapted
            .view()
            .children()
            .iter()
            .any(|child| child.tag().raw() == REVOCATION_REASON)
    {
        return Err(invalid_value_reason(
            "Revoke requires Revocation Reason in KMIP 2.x",
        ));
    }
    if major < 3
        || has_unique_identifier
        || !KMIP_3_0_REQUIRED_UNIQUE_IDENTIFIER.contains(&operation)
    {
        return Ok(adapted);
    }
    let mut with_placeholder = Structure::new();
    with_placeholder
        .try_push(identifier_item(
            UNIQUE_IDENTIFIER,
            UniqueIdentifier::id_placeholder(),
        )?)
        .map_err(model_error)?;
    for child in adapted.view().children() {
        with_placeholder
            .try_push(child.try_clone().map_err(model_error)?)
            .map_err(model_error)?;
    }
    Ok(with_placeholder)
}

/// KMIP 3.0 §7.19 names the repeated Text String member Attribute Reference
/// (Attribute Name in KMIP 2.x §7.18), and §3.3 refers to wrapping keys with
/// Reference instead of Text String identifiers.
fn adapt_key_wrapping_specification(specification: &Item) -> Result<Item, ProtocolError> {
    let Some(view) = specification.as_structure() else {
        return specification.try_clone().map_err(model_error);
    };
    let mut adapted = Structure::new();
    for member in view.children() {
        let tag = member.tag().raw();
        let copy = if tag == ATTRIBUTE_NAME {
            let value = member.with_value(|value| match value {
                kmipkit_ttlv::ValueView::TextString(text) => Some(text.to_owned()),
                _ => None,
            });
            match value {
                Some(text) => Item::new(
                    checked_tag(ATTRIBUTE_REFERENCE)?,
                    kmipkit_ttlv::Value::text_string(text),
                )
                .map_err(model_error)?,
                None => member.try_clone().map_err(model_error)?,
            }
        } else if matches!(
            tag,
            ENCRYPTION_KEY_INFORMATION | MAC_SIGNATURE_KEY_INFORMATION
        ) {
            adapt_key_information(member)?
        } else {
            member.try_clone().map_err(model_error)?
        };
        adapted.try_push(copy).map_err(model_error)?;
    }
    Item::new(specification.tag(), kmipkit_ttlv::Value::structure(adapted)).map_err(model_error)
}

fn adapt_key_information(information: &Item) -> Result<Item, ProtocolError> {
    let Some(view) = information.as_structure() else {
        return information.try_clone().map_err(model_error);
    };
    let mut adapted = Structure::new();
    for member in view.children() {
        let text = (member.tag().raw() == UNIQUE_IDENTIFIER)
            .then(|| {
                member.with_value(|value| match value {
                    kmipkit_ttlv::ValueView::TextString(text) => Some(text.to_owned()),
                    _ => None,
                })
            })
            .flatten();
        let copy = match text {
            Some(text) => identifier_item(UNIQUE_IDENTIFIER, UniqueIdentifier::Reference(text))?,
            None => member.try_clone().map_err(model_error)?,
        };
        adapted.try_push(copy).map_err(model_error)?;
    }
    Item::new(information.tag(), kmipkit_ttlv::Value::structure(adapted)).map_err(model_error)
}

fn checked_tag(raw_tag: u32) -> Result<kmipkit_ttlv::Tag, ProtocolError> {
    RawTag::new(raw_tag)
        .and_then(|raw| raw.try_checked())
        .map_err(model_error)
}

fn identifier_item(raw_tag: u32, identifier: UniqueIdentifier) -> Result<Item, ProtocolError> {
    let tag = RawTag::new(raw_tag)
        .and_then(|raw| raw.try_checked())
        .map_err(model_error)?;
    Item::new(tag, identifier.into_value()).map_err(model_error)
}

fn invalid_value_reason(message: &'static str) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        std::io::Error::other(message),
    )
}

fn model_error(error: kmipkit_ttlv::ModelError) -> ProtocolError {
    ProtocolError::new(
        ProtocolErrorKind::InvalidValue,
        ProtocolCauseCategory::InvalidValue,
        error,
    )
}
