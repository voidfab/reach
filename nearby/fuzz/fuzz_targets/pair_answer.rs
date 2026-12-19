#![no_main]
//! The reach helper's `pair --json` answer as both shells read it (`pair::parse_answer`; the
//! first byte picks the exit code), and the pasted-invitation shape check.

use libfuzzer_sys::fuzz_target;
use reach_nearby::pair::{looks_like_invitation, parse_answer};

fuzz_target!(|data: &[u8]| {
    let Some((&code, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let code = match code % 4 {
        0 => Some(0),
        1 => Some(1),
        2 => None,
        _ => Some(i32::from(code)),
    };
    if let Ok(paired) = parse_answer(code, text) {
        assert!(
            !paired.label.is_empty() && paired.label.len() <= 64,
            "a paired label is 1 to 64 bytes"
        );
        let _ = paired.words();
    }
    let _ = looks_like_invitation(text);
});
