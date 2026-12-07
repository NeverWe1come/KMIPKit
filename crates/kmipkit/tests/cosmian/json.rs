//! A transport written for this suite: JSON over HTTPS with every
//! enumeration written as its number in hexadecimal instead of as its name.
//!
//! Cosmian KMS 5.30.0 does not read the enumeration names of the KMIP
//! Profiles that have an underscore (`PKCS_8`, `SHA_256`, `P_256`,
//! `X_509`...), which the library writes, so over JSON most requests fail
//! before the server looks at them. The Profiles allow the number too (JSON
//! Profiles, "Enumeration"), and the server reads it. Running every check
//! this way as well tells what the server can do over JSON from what that
//! one deviation hides.

use std::io::{Read, Write};
use std::net::TcpStream;

use kmipkit::codec;
use kmipkit::transport::{Error, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};
use openssl::ssl::{SslConnector, SslFiletype, SslMethod, SslVerifyMode};

use super::harness::variable;

/// JSON over HTTPS, a connection per request, enumerations as numbers.
pub struct NumericJson {
    host: String,
    port: u16,
    path: String,
    connector: SslConnector,
}

fn configuration(error: impl std::fmt::Display) -> Error {
    Error::Configuration(error.to_string())
}

impl NumericJson {
    /// Reads the same `KMIPKIT_INTEROP_*` variables as the library's
    /// transports (not the PKCS#12 ones).
    pub fn new(host: String, port: u16, path: String) -> Result<NumericJson, Error> {
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(configuration)?;
        if let Some(ca) = variable("CA") {
            builder.set_ca_file(ca).map_err(configuration)?;
        }
        if let (Some(certificate), Some(key)) = (variable("CERT"), variable("KEY")) {
            builder
                .set_certificate_chain_file(certificate)
                .map_err(configuration)?;
            builder
                .set_private_key_file(key, SslFiletype::PEM)
                .map_err(configuration)?;
        }
        if variable("INSECURE").is_some() {
            builder.set_verify(SslVerifyMode::NONE);
        }
        Ok(NumericJson {
            host,
            port,
            path,
            connector: builder.build(),
        })
    }
}

/// Replaces, in the JSON the library wrote for `item`, the name of each
/// enumeration value with its number.
fn numbers(item: &Ttlv, json: &mut serde_json::Value) {
    match &item.value {
        Value::Structure(children) => {
            if let Some(values) = json.get_mut("value").and_then(|v| v.as_array_mut()) {
                for (child, value) in children.iter().zip(values) {
                    numbers(child, value);
                }
            }
        }
        Value::Enumeration(number) => {
            json["value"] = serde_json::Value::String(format!("0x{number:08X}"));
        }
        _ => {}
    }
}

/// The body of an HTTP response, whichever way its length is given.
fn body(response: &[u8]) -> Result<Vec<u8>, Error> {
    let http = |what: &str| Error::Http(what.to_string());
    let end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| http("the response has no header"))?;
    let head = String::from_utf8_lossy(&response[..end]).to_ascii_lowercase();
    let status = head.lines().next().unwrap_or_default().to_string();
    if !status.contains(" 200") {
        return Err(Error::Http(format!("the server answered {status}")));
    }
    let rest = &response[end + 4..];
    if !head.contains("transfer-encoding: chunked") {
        return Ok(rest.to_vec());
    }
    let mut body = Vec::new();
    let mut rest = rest;
    loop {
        let line = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| http("a chunk has no length"))?;
        let length = usize::from_str_radix(String::from_utf8_lossy(&rest[..line]).trim(), 16)
            .map_err(|_| http("a chunk length is not a number"))?;
        let chunk = line + 2;
        if length == 0 {
            return Ok(body);
        }
        if rest.len() < chunk + length + 2 {
            return Err(http("a chunk is cut short"));
        }
        body.extend_from_slice(&rest[chunk..chunk + length]);
        rest = &rest[chunk + length + 2..];
    }
}

impl Transport for NumericJson {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error> {
        let encoding = |error: &dyn std::fmt::Display| Error::Encoding(error.to_string());
        let tree = ttlv::decode(request).map_err(Error::Framing)?;
        let text = codec::json::encode(&tree).map_err(|e| encoding(&e))?;
        let mut json: serde_json::Value = serde_json::from_str(&text).map_err(|e| encoding(&e))?;
        numbers(&tree, &mut json);
        let text = json.to_string();

        let tcp = TcpStream::connect((self.host.as_str(), self.port))?;
        let name = variable("SERVER_NAME").unwrap_or_else(|| self.host.clone());
        let mut stream = self
            .connector
            .connect(&name, tcp)
            .map_err(|error| Error::Handshake(error.to_string()))?;
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.host,
            text.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(text.as_bytes())?;
        stream.flush()?;
        let mut response = Vec::new();
        // The server closes the connection after the response; some do it
        // without the TLS farewell, which is not an error here.
        if let Err(error) = stream.read_to_end(&mut response)
            && response.is_empty()
        {
            return Err(Error::Io(error));
        }
        let body = body(&response)?;
        let answer =
            codec::json::decode(&String::from_utf8_lossy(&body)).map_err(|e| encoding(&e))?;
        ttlv::encode(&answer).map_err(|e| encoding(&e))
    }
}
