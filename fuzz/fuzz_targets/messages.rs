//! Request and response messages: headers and batch items, read from any
//! tree and, when they could be read, written again.
#![no_main]

use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::ttlv;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(tree) = ttlv::decode(data) else {
        return;
    };
    if let Ok(message) = RequestMessage::decode(&tree) {
        let _ = message.encode();
    }
    if let Ok(message) = ResponseMessage::decode(&tree) {
        let _ = message.encode();
    }
});
