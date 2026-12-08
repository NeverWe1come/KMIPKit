//! The client as the one who answers (server-to-client operations): the
//! fuzzer's bytes are the requests a server sends, one after another, and
//! each gets an answer or the connection ends in an error.
#![no_main]

use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::s2c::{self, Handler, Refusal};
use kmipkit::transport::{Error, Responder};
use kmipkit::ttlv;
use libfuzzer_sys::fuzz_target;

/// A connection on which the requests are the messages found in the bytes.
struct Requests<'a>(&'a [u8]);

impl Responder for Requests<'_> {
    fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Some((header, _)) = self.0.split_first_chunk::<{ ttlv::HEADER_LEN }>() else {
            return Ok(None);
        };
        let length = ttlv::message_length(header, &ttlv::Limits::default())
            .map_err(Error::Framing)?
            .min(self.0.len());
        let (message, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(Some(message.to_vec()))
    }

    fn reply(&mut self, _response: &[u8]) -> Result<(), Error> {
        Ok(())
    }
}

struct Accepting;

impl Handler for Accepting {
    fn on_put(&mut self, _put: PutRequest) -> Result<(), Refusal> {
        Ok(())
    }

    fn on_notify(&mut self, _notification: NotifyRequest) -> Result<(), Refusal> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = s2c::serve(&mut Requests(data), &mut Accepting);
});
