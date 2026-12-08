//! The JSON encoding: whatever the text, decoding ends in a tree or in
//! an error, and a tree that was read can be written and read again.
#![no_main]

use kmipkit::{codec, ttlv};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(tree) = codec::json::decode(text) else {
        return;
    };
    let _ = ttlv::encode(&tree);
    if let Ok(written) = codec::json::encode(&tree) {
        let back = codec::json::decode(&written).expect("the library reads what it writes");
        assert_eq!(back, tree);
    }
});
