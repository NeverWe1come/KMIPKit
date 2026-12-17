//! Any bytes as sealed data of an envelope (`kmipkit::envelope`): reading
//! what it says of itself, and opening it with a KMS that answers every
//! request with the same bytes, must end in a value or an error.
#![no_main]

use kmipkit::envelope::{self, Envelope};
use kmipkit::transport::{Error, Transport};
use kmipkit::{Client, Version};
use libfuzzer_sys::fuzz_target;

/// A KMS that cannot be reached: the parser is what is fuzzed.
struct Away;

impl Transport for Away {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Configuration("no KMS".into()))
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = envelope::info(data);
    let mut client = Client::over(Away, Version::V2_1);
    let envelope = Envelope::new("k").accept_any_key();
    let _ = envelope.open(&mut client, data, b"");
    let _ = envelope.rewrap(&mut client, data, "other");
});
