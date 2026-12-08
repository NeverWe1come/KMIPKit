//! HTTP as the HTTPS transport and the listener read it: status lines,
//! headers, lengths and chunks, from a server or a client that sends
//! anything.
#![no_main]

use kmipkit::transport::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzzing::http_response(data);
    fuzzing::http_request(data);
});
