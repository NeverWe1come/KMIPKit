//! TTLV, the encoding everything else is read from: whatever the bytes,
//! decoding ends in a tree or in an error, and a tree that was read can be
//! written, in TTLV and in JSON and XML, and read again as the same tree.
#![no_main]

use kmipkit::{codec, ttlv};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(tree) = ttlv::decode(data) else {
        return;
    };
    // Not the same bytes: KMIP does not say what the padding bytes are, so
    // any are read, and zeros are written.
    let written = ttlv::encode(&tree).expect("what was read can be written");
    let back = ttlv::decode(&written).expect("the library reads its own TTLV");
    assert_eq!(back, tree);
    let _ = codec::describe(&tree);
    // A tree can hold what the text encodings cannot say (a tag with no
    // name is fine; a text with a character XML forbids is not).
    if let Ok(json) = codec::json::encode(&tree) {
        let back = codec::json::decode(&json).expect("the library reads its own JSON");
        assert_eq!(back, tree);
    }
    if let Ok(xml) = codec::xml::encode(&tree) {
        let back = codec::xml::decode(&xml).expect("the library reads its own XML");
        assert_eq!(back, tree);
    }
});
