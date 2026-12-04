//! Typed opaque PKCS#11 forwarding, OASIS KMIP v2.1 §6.1.37 Tables 273–275.
//!
//! §§7.26–7.30 describe each PKCS#11 field as a Structure containing one item
//! with the same tag. Like Data (§7.9), the official PKCS11-M test cases encode
//! these fields flat: Function Enumeration (or vendor Integer), Interface Text
//! String, Input/Output Parameters Byte String and Return Code Enumeration.
//! Requests and responses use the flat profile wire form. The typed RAM accessors
//! retain their existing structures around these scalar values.
use crate::{
    KmipOperationResult, ProtocolError, ProtocolErrorKind, ResponseBatchItemView,
    ResultValidationError, SecretBytes, cryptographic_operation as common,
};
use kmipkit_ttlv::{Item, Structure, StructureView, Value, ValueView};
use std::{error::Error, fmt};
const OPERATION: u32 = 0x33;
const INTERFACE: u32 = 0x0042_0159;
const FUNCTION: u32 = 0x0042_015A;
const INPUT: u32 = 0x0042_015B;
const OUTPUT: u32 = 0x0042_015C;
const RETURN: u32 = 0x0042_015D;
const CORRELATION: u32 = 0x0042_00D6;
const RESPONSE_PAYLOAD: u32 = 0x0042_007C;

/// Exact PKCS#11 Function selector (Enumeration code or vendor Integer).
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pkcs11Function {
    /// Standard PKCS#11 Function Enumeration (`0x05`).
    Standard(u32),
    /// Vendor-defined PKCS#11 Function Integer (`0x02`).
    Vendor(i32),
}

fn extract_function_from_wrapper(wrapper: &Structure) -> Option<Pkcs11Function> {
    let [member] = wrapper.view().children() else {
        return None;
    };
    if member.tag().raw() != FUNCTION {
        return None;
    }
    member.with_value(|v| match v {
        ValueView::Enumeration(code) => Some(Pkcs11Function::Standard(*code)),
        ValueView::Integer(code) => Some(Pkcs11Function::Vendor(*code)),
        _ => None,
    })
}

/// An explicit Table 273 request. Generic owned payloads zeroize on drop.
/// The caller supplies the Function Structure, including its Enumeration or
/// vendor Integer child. No default interface or correlation is synthesized.
#[derive(Debug)]
pub struct Pkcs11Request {
    function: Structure,
    interface: Option<Structure>,
    correlation: Option<SecretBytes>,
    input: Option<Structure>,
    extensions: Vec<Item>,
}

pub(crate) enum Pkcs11RequestValidationFailure {
    Interface,
    Function,
    InputParameters,
    ExtensionCollision,
}

impl Pkcs11Request {
    /// Creates a request with a caller-selected required Function Structure.
    #[must_use]
    pub const fn new(function: Structure) -> Self {
        Self {
            function,
            interface: None,
            correlation: None,
            input: None,
            extensions: Vec::new(),
        }
    }
    /// Creates a request for a standard PKCS#11 Function Enumeration value.
    #[must_use]
    pub fn with_function_code(function: u32) -> Self {
        Self::new(wrapped(FUNCTION, Value::enumeration(function)))
    }

    /// Creates a request for a vendor-defined PKCS#11 Function Integer value.
    #[must_use]
    pub fn with_vendor_function(function: i32) -> Self {
        Self::new(wrapped(FUNCTION, Value::integer(function)))
    }

    /// Sets the PKCS#11 Interface name.
    #[must_use]
    pub fn with_interface_name(self, interface: String) -> Self {
        self.with_interface(wrapped(INTERFACE, Value::text_string(interface)))
    }

    /// Sets the opaque PKCS#11 Input Parameters bytes.
    #[must_use]
    pub fn with_input_parameter_bytes(self, input: SecretBytes) -> Self {
        self.with_input_parameters(wrapped(INPUT, input.into_ttlv_value()))
    }

    /// Retains the explicit opaque Interface Structure without interpreting it.
    #[must_use]
    pub fn with_interface(mut self, interface: Structure) -> Self {
        self.interface = Some(interface);
        self
    }
    /// Supplies the exact previous server correlation bytes chosen by the caller.
    #[must_use]
    pub fn with_correlation_value(mut self, correlation: SecretBytes) -> Self {
        self.correlation = Some(correlation);
        self
    }
    /// Supplies opaque Input Parameters, preserving unknown nested members.
    #[must_use]
    pub fn with_input_parameters(mut self, input: Structure) -> Self {
        self.input = Some(input);
        self
    }
    /// Appends a generic extension. Known fields are validated before transmission.
    #[must_use]
    pub fn with_extension(mut self, extension: Item) -> Self {
        self.extensions.push(extension);
        self
    }

    /// Returns the requested PKCS#11 Function selector (standard Enumeration or vendor Integer).
    #[doc(hidden)]
    #[must_use]
    pub fn requested_function(&self) -> Option<Pkcs11Function> {
        extract_function_from_wrapper(&self.function)
    }

    /// Returns the requested `PKCS#11 Interface` name, if explicitly specified.
    #[doc(hidden)]
    #[must_use]
    pub fn requested_interface_name(&self) -> Option<String> {
        self.interface
            .as_ref()
            .and_then(|wrapper| extract_interface_name_from_wrapper(wrapper))
    }

    pub(crate) fn validate_request_shape(&self) -> Result<(), Pkcs11RequestValidationFailure> {
        if !valid_builder_member(&self.function, FUNCTION, |value| {
            matches!(value, ValueView::Enumeration(_) | ValueView::Integer(_))
        }) {
            return Err(Pkcs11RequestValidationFailure::Function);
        }
        if self.interface.as_ref().is_some_and(|interface| {
            !valid_builder_member(interface, INTERFACE, |value| {
                matches!(value, ValueView::TextString(_))
            })
        }) {
            return Err(Pkcs11RequestValidationFailure::Interface);
        }
        if self.input.as_ref().is_some_and(|input| {
            !valid_builder_member(input, INPUT, |value| {
                matches!(value, ValueView::ByteString(_))
            })
        }) {
            return Err(Pkcs11RequestValidationFailure::InputParameters);
        }
        if self.extensions.iter().any(|extension| {
            matches!(
                extension.tag().raw(),
                INTERFACE | FUNCTION | CORRELATION | INPUT | OUTPUT | RETURN
            )
        }) {
            return Err(Pkcs11RequestValidationFailure::ExtensionCollision);
        }
        Ok(())
    }

    /// Consumes the request into Table 273 order and validates known fields.
    ///
    /// # Errors
    /// Returns a sanitized error for malformed fields or TTLV resource limits.
    pub fn into_ttlv_payload(self) -> Result<Structure, ProtocolError> {
        self.validate_request_shape()
            .map_err(|_| invalid_request())?;
        let mut payload = Structure::new();
        if let Some(interface) = &self.interface {
            payload
                .try_push(flat_member(interface, INTERFACE)?)
                .map_err(|_| invalid_request())?;
        }
        payload
            .try_push(flat_member(&self.function, FUNCTION)?)
            .map_err(|_| invalid_request())?;
        if let Some(correlation) = self.correlation {
            common::push(&mut payload, CORRELATION, correlation.into_ttlv_value())?;
        }
        if let Some(input) = &self.input {
            payload
                .try_push(flat_member(input, INPUT)?)
                .map_err(|_| invalid_request())?;
        }
        for extension in self.extensions {
            payload.try_push(extension).map_err(|_| invalid_request())?;
        }
        Ok(payload)
    }
}
fn wrapped(tag: u32, value: Value) -> Structure {
    let mut structure = Structure::new();
    // The fixed PKCS#11 tags are allocated, so these pushes cannot fail.
    if let Ok(tag) = common::tag(tag)
        && let Ok(item) = Item::new(tag, value)
    {
        let _ = structure.try_push(item);
    }
    structure
}

/// Returns the single same-tag member of a §§7.26–7.30 wrapper as a flat item.
fn flat_member(wrapper: &Structure, tag: u32) -> Result<Item, ProtocolError> {
    let children = wrapper.view().children();
    match children {
        [member] if member.tag().raw() == tag => member.try_clone().map_err(|_| invalid_request()),
        _ => Err(invalid_request()),
    }
}

fn invalid_request() -> ProtocolError {
    ProtocolError::categorized(
        ProtocolErrorKind::InvalidValue,
        crate::ProtocolCauseCategory::InvalidValue,
    )
}

/// A typed PKCS#11 result retaining the complete zeroizing generic response item.
#[derive(Debug)]
pub struct Pkcs11Response {
    result: KmipOperationResult,
    ttlv: common::OwnedResponseTtlv,
    // Response Payload with flat fields wrapped in their §§7.26–7.30 Structure.
    normalized_payload: Option<Structure>,
}
impl Pkcs11Response {
    /// Converts Table 274 Success or Table 275/common Failure and Pending results.
    /// Success requires Function and Return Code. Non-success results retain
    /// generic payloads without fabricating success fields.
    ///
    /// # Errors
    /// Returns a payload-free error for operation/result or malformed success fields.
    pub fn try_from_response_item(item: ResponseBatchItemView<'_>) -> Result<Self, Pkcs11Error> {
        if item.operation() != Some(OPERATION) {
            return Err(Pkcs11Error::UnexpectedOperation);
        }
        let result = crate::result::parse_operation_result(item).map_err(|e| match e {
            crate::result::OperationResultParseError::MissingResultStatus => {
                Pkcs11Error::MissingResultStatus
            }
            crate::result::OperationResultParseError::Invalid(cause) => {
                Pkcs11Error::InvalidOperationResult(cause)
            }
        })?;
        if result.status().raw() == 0 {
            item.with_response_payload(|p| validate_response_payload(&p))
                .ok_or(Pkcs11Error::MissingResponsePayload)??;
        }
        let ttlv = common::clone_response_item(item, "PKCS#11")
            .map_err(|_| Pkcs11Error::MalformedPayload)?;
        let normalized_payload = item
            .with_response_payload(|payload| normalize_payload(&payload))
            .transpose()?;
        Ok(Self {
            result,
            ttlv,
            normalized_payload,
        })
    }

    /// Converts a PKCS#11 response item and validates that its `PKCS#11 Function`
    /// matches `request` in both numeric value and TTLV type (`Enumeration` vs `Integer`).
    ///
    /// # Errors
    /// Returns [`Pkcs11Error`] if parsing fails or the response function does not match.
    pub fn try_from_response_item_for_request(
        item: ResponseBatchItemView<'_>,
        request: &Pkcs11Request,
    ) -> Result<Self, Pkcs11Error> {
        let response = Self::try_from_response_item(item)?;
        response.validate_request_function(request.requested_function())?;
        response.validate_request_interface(request.requested_interface_name().as_deref())?;
        Ok(response)
    }

    /// Validates a successful PKCS#11 response against the requested `PKCS#11 Function`.
    ///
    /// # Errors
    /// Returns [`Pkcs11Error::MalformedPayload`] if `Success` omits `PKCS#11 Function`
    /// or returns a different numeric value or TTLV type (`Enumeration` vs `Integer`).
    #[doc(hidden)]
    pub fn validate_request_function(
        &self,
        expected: Option<Pkcs11Function>,
    ) -> Result<(), Pkcs11Error> {
        if self.result.status().raw() != 0 {
            return Ok(());
        }
        let Some(expected_fn) = expected else {
            return Ok(());
        };
        if self.response_function() != Some(expected_fn) {
            return Err(Pkcs11Error::MalformedPayload);
        }
        Ok(())
    }

    /// Validates a successful PKCS#11 response against an explicitly requested
    /// `PKCS#11 Interface` name.
    ///
    /// # Errors
    /// Returns [`Pkcs11Error::MalformedPayload`] if `Success` returns a different
    /// interface name or omits `PKCS#11 Interface` when a non-default interface
    /// (`!= "PKCS 11"`) was requested.
    #[doc(hidden)]
    pub fn validate_request_interface(&self, expected: Option<&str>) -> Result<(), Pkcs11Error> {
        if self.result.status().raw() != 0 {
            return Ok(());
        }
        let Some(req_iface) = expected else {
            return Ok(());
        };
        match self.interface_name() {
            Some(resp_iface) if resp_iface == req_iface => Ok(()),
            None if req_iface == "PKCS 11" => Ok(()),
            _ => Err(Pkcs11Error::MalformedPayload),
        }
    }

    /// Returns the response `PKCS#11 Function` selector, if present.
    #[doc(hidden)]
    #[must_use]
    pub fn response_function(&self) -> Option<Pkcs11Function> {
        if let Some(code) = self.function_code() {
            Some(Pkcs11Function::Standard(code))
        } else {
            self.vendor_function().map(Pkcs11Function::Vendor)
        }
    }
    /// Returns the complete common KMIP result, including open status and reason.
    #[must_use]
    pub const fn result(&self) -> &KmipOperationResult {
        &self.result
    }
    /// Lends the complete generic response item, including unknown extensions.
    pub fn with_ttlv<R>(&self, callback: impl for<'a> FnOnce(StructureView<'a>) -> R) -> R {
        self.ttlv.with_ttlv(callback)
    }
    /// Lends the original payload when present, preserving unknown fields and order.
    pub fn with_ttlv_payload<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Option<R> {
        self.ttlv
            .with_ttlv(|tree| with_structure(&tree, RESPONSE_PAYLOAD, callback))
    }
    /// Lends the optional opaque Interface Structure. Absence is never defaulted.
    pub fn with_interface<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Option<R> {
        self.with_payload_structure(INTERFACE, callback)
    }
    /// Lends the Function Structure when supplied by the server.
    pub fn with_function<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Option<R> {
        self.with_payload_structure(FUNCTION, callback)
    }
    fn with_payload_structure<R>(
        &self,
        tag: u32,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Option<R> {
        with_structure(&self.normalized_payload.as_ref()?.view(), tag, callback)
    }

    fn member_value<R>(
        &self,
        tag: u32,
        read: impl for<'a> FnOnce(ValueView<'a>) -> Option<R>,
    ) -> Option<R> {
        self.with_payload_structure(tag, |wrapper| {
            wrapper
                .children()
                .iter()
                .find(|member| member.tag().raw() == tag)?
                .with_value(read)
        })
        .flatten()
    }

    /// Returns the standard PKCS#11 Function Enumeration value, if present.
    #[must_use]
    pub fn function_code(&self) -> Option<u32> {
        self.member_value(FUNCTION, |value| match value {
            ValueView::Enumeration(code) => Some(*code),
            _ => None,
        })
    }

    /// Returns the vendor-defined PKCS#11 Function Integer value, if present.
    #[must_use]
    pub fn vendor_function(&self) -> Option<i32> {
        self.member_value(FUNCTION, |value| match value {
            ValueView::Integer(code) => Some(*code),
            _ => None,
        })
    }

    /// Returns the PKCS#11 Return Code Enumeration value, if present.
    #[must_use]
    pub fn return_code(&self) -> Option<u32> {
        self.member_value(RETURN, |value| match value {
            ValueView::Enumeration(code) => Some(*code),
            _ => None,
        })
    }

    /// Returns the PKCS#11 Interface name, if present.
    #[must_use]
    pub fn interface_name(&self) -> Option<String> {
        self.member_value(INTERFACE, |value| match value {
            ValueView::TextString(name) => Some(name.to_owned()),
            _ => None,
        })
    }

    /// Lends the PKCS#11 Output Parameters bytes, if present.
    pub fn with_output_parameter_bytes<R>(
        &self,
        callback: impl for<'a> FnOnce(&'a [u8]) -> R,
    ) -> Option<R> {
        self.member_value(OUTPUT, |value| match value {
            ValueView::ByteString(bytes) => Some(callback(bytes)),
            _ => None,
        })
    }

    /// Lends exact sensitive correlation bytes without allocating an external copy.
    pub fn with_correlation_value<R>(
        &self,
        callback: impl for<'a> FnOnce(&'a [u8]) -> R,
    ) -> Option<R> {
        self.with_ttlv_payload(|p| {
            p.children()
                .iter()
                .find(|f| f.tag().raw() == CORRELATION)?
                .with_value(|v| match v {
                    ValueView::ByteString(bytes) => Some(callback(bytes)),
                    _ => None,
                })
        })
        .flatten()
    }
    /// Lends optional opaque Output Parameters without interpreting profile data.
    pub fn with_output_parameters<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Option<R> {
        self.with_payload_structure(OUTPUT, callback)
    }
    /// Lends the complete Return Code Structure, preserving unknown members.
    pub fn with_return_code<R>(
        &self,
        callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
    ) -> Option<R> {
        self.with_payload_structure(RETURN, callback)
    }
}
fn with_structure<R>(
    tree: &StructureView<'_>,
    tag: u32,
    callback: impl for<'a> FnOnce(StructureView<'a>) -> R,
) -> Option<R> {
    tree.children()
        .iter()
        .find(|f| f.tag().raw() == tag)?
        .with_value(|v| match v {
            ValueView::Structure(s) => Some(callback(s)),
            _ => None,
        })
}
fn validate_response_payload(payload: &StructureView<'_>) -> Result<(), Pkcs11Error> {
    let mut seen = [false; 5];
    let mut last = 0;
    for field in payload.children() {
        let tag = field.tag().raw();
        let position = match tag {
            INTERFACE => 0,
            FUNCTION => 1,
            CORRELATION => 2,
            OUTPUT => 3,
            RETURN => 4,
            INPUT => return Err(Pkcs11Error::MalformedPayload),
            _ => continue,
        };
        if seen[position] || position < last {
            return Err(Pkcs11Error::MalformedPayload);
        }
        seen[position] = true;
        last = position;
        let valid = field.with_value(|v| match (tag, v) {
            (CORRELATION | OUTPUT, ValueView::ByteString(_))
            | (FUNCTION, ValueView::Enumeration(_) | ValueView::Integer(_))
            | (RETURN, ValueView::Enumeration(_)) => true,
            (INTERFACE, ValueView::TextString(s)) => !s.is_empty(),
            _ => false,
        });
        if !valid {
            return Err(Pkcs11Error::MalformedPayload);
        }
    }
    if !seen[1] || !seen[4] {
        return Err(Pkcs11Error::MalformedPayload);
    }
    Ok(())
}
/// Copies the payload, wrapping flat PKCS#11 fields in their §§7.26–7.30
/// Structure so the existing typed Structure accessors remain available.
fn normalize_payload(payload: &StructureView<'_>) -> Result<Structure, Pkcs11Error> {
    let mut normalized = Structure::new();
    for field in payload.children() {
        let tag = field.tag().raw();
        let is_flat = matches!(tag, INTERFACE | FUNCTION | INPUT | OUTPUT | RETURN)
            && !field.with_value(|value| matches!(value, ValueView::Structure(_)));
        let copy = field
            .try_clone()
            .map_err(|_| Pkcs11Error::MalformedPayload)?;
        let item = if is_flat {
            let mut wrapper = Structure::new();
            wrapper
                .try_push(copy)
                .map_err(|_| Pkcs11Error::MalformedPayload)?;
            Item::new(field.tag(), Value::structure(wrapper))
                .map_err(|_| Pkcs11Error::MalformedPayload)?
        } else {
            copy
        };
        normalized
            .try_push(item)
            .map_err(|_| Pkcs11Error::MalformedPayload)?;
    }
    Ok(normalized)
}

fn extract_interface_name_from_wrapper(wrapper: &Structure) -> Option<String> {
    let [member] = wrapper.view().children() else {
        return None;
    };
    if member.tag().raw() != INTERFACE {
        return None;
    }
    member.with_value(|v| match v {
        ValueView::TextString(s) => Some((*s).to_owned()),
        _ => None,
    })
}

fn valid_builder_member(
    wrapper: &Structure,
    tag: u32,
    is_valid: impl for<'a> FnOnce(ValueView<'a>) -> bool,
) -> bool {
    match wrapper.view().children() {
        [member] if member.tag().raw() == tag => member.with_value(is_valid),
        _ => false,
    }
}

/// A sanitized PKCS#11 conversion error that never retains payload values.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pkcs11Error {
    /// The batch item belongs to another operation.
    UnexpectedOperation,
    /// The batch item omitted Result Status.
    MissingResultStatus,
    /// Common result metadata is inconsistent.
    InvalidOperationResult(ResultValidationError),
    /// A successful result omitted Response Payload.
    MissingResponsePayload,
    /// A known field has invalid type, cardinality, order, or nested required value.
    MalformedPayload,
}
impl fmt::Display for Pkcs11Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedOperation => f.write_str("response item is not PKCS#11"),
            Self::MissingResultStatus => f.write_str("PKCS#11 result status is missing"),
            Self::InvalidOperationResult(e) => write!(f, "invalid PKCS#11 operation result: {e}"),
            Self::MissingResponsePayload => {
                f.write_str("successful PKCS#11 response payload is missing")
            }
            Self::MalformedPayload => f.write_str("PKCS#11 payload has an invalid structure"),
        }
    }
}
impl Error for Pkcs11Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidOperationResult(e) => Some(e),
            _ => None,
        }
    }
}
