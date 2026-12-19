#![no_main]
//! The header a `vulpine/quic/1` or `vulpine/tcp/1` stream opens with,
//! the one thing of a peer's the porter decodes on the two service riders (`reach_iroh::service_of`, with
//! `service_name_len` for the length byte it reads first). The first byte picks an arm. Nothing panics; a header
//! that names a service is exactly what `service_header` writes for that name; a length byte the porter would not
//! read past names nothing.
//!
//! **Built arm.** Raw bytes seldom line up as a name of exactly the longest length with nothing after it, so a limit
//! that is off by one goes unseen. The second arm lays a header out around a length and one byte taken from the
//! fuzzer and says, on its own, whether the contract takes it; the decoder must agree.

use libfuzzer_sys::fuzz_target;
use reach_iroh::{service_header, service_name_len, service_of, MAX_SERVICE_NAME};

/// Bytes a name may hold, and bytes it may not.
const IN_A_NAME: &[u8] = b"azAZ09-_";
const NOT_IN_A_NAME: &[u8] = b" ./:!\x00\x7f\xc3\xff";

/// A header whose length byte is `len` over `len` bytes of name, one of them spoiled when `spoil` has its top bit
/// set: taken from 1 to 64 bytes, unspoiled.
fn built(input: &[u8]) {
    let [len, spoil, ..] = input else {
        return;
    };
    let len = *len % 80;
    let fill = IN_A_NAME[usize::from(*spoil & 0x7f) % IN_A_NAME.len()];
    let mut header = vec![fill; usize::from(len) + 1];
    header[0] = len;
    let spoiled = *spoil & 0x80 != 0 && len > 0;
    if spoiled {
        let at = 1 + usize::from(*spoil) % usize::from(len);
        header[at] = NOT_IN_A_NAME[usize::from(*spoil) % NOT_IN_A_NAME.len()];
    }
    assert_eq!(
        service_of(&header).is_some(),
        (1..=MAX_SERVICE_NAME).contains(&usize::from(len)) && !spoiled,
        "a header of {len} bytes of name, spoiled: {spoiled}"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((arm, input)) = data.split_first() else {
        return;
    };
    match arm % 2 {
        0 => {
            let named = service_of(input);
            if let Some(name) = named {
                assert_eq!(
                    service_header(name).ok().as_deref(),
                    Some(input),
                    "a header that names a service is the one written for it"
                );
            }
            if let Some(first) = input.first() {
                match service_name_len(*first) {
                    Some(len) => assert!(
                        named.is_none() || input.len() == len + 1,
                        "a header is its length byte and that many bytes"
                    ),
                    None => assert!(named.is_none(), "a length the porter does not read past"),
                }
            }
        }
        _ => built(input),
    }
});
