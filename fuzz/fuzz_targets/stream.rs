//! Messages on a TLS connection without HTTP: finding where a TTLV, JSON
//! or XML message ends, and translating it to TTLV.
#![no_main]

use kmipkit::transport::{Encoding, fuzzing};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for encoding in [Encoding::Ttlv, Encoding::Json, Encoding::Xml] {
        fuzzing::stream(encoding, data);
    }
});
