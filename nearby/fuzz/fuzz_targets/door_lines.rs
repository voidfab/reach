#![no_main]
//! The pairing door's two JSON lines each way (`door::decode_client` / `decode_server`) driven
//! through both sides' handshakes with whatever the other side sent. Nothing panics; a code either side computes is
//! six digits.

use libfuzzer_sys::fuzz_target;
use reach_nearby::door::{
    code_ok, code_words, decode_client, decode_server, label_ok, request_id_ok, ClientHandshake,
    Kind, ServerHandshake,
};

const GATEWAY: &str = "abcdefgh23";

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.splitn(2, '\n');
    let first = lines.next().unwrap_or("");
    let second = lines.next().unwrap_or("");
    let _ = (
        label_ok(first),
        request_id_ok(first),
        code_ok(first),
        code_words(first),
    );
    // The door, reading a device.
    if let Ok(line) = decode_client(first) {
        if let Ok((door, _held)) = ServerHandshake::start(GATEWAY, line) {
            if let Ok(line) = decode_client(second) {
                if let Ok(agreed) = door.reveal(line) {
                    assert!(code_ok(&agreed.code), "the door's code is six digits");
                    let _ = agreed.code_matches(second);
                }
            }
        }
    }
    // A device, reading the door.
    if let Ok(line) = decode_server(first) {
        let (device, _ask) =
            ClientHandshake::new(GATEWAY, "MacBook", Kind::Computer).expect("a device asks");
        if let Ok((agreed, _reveal)) = device.held(line) {
            assert!(code_ok(&agreed.code), "the device's code is six digits");
            if let Ok(line) = decode_server(second) {
                let _ = agreed.open(line);
            }
        }
    }
});
