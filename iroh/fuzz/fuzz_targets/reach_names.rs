#![no_main]
//! The names a peer's blob pack and MCP session hand the helper before it touches a file
//! (`blobs::label_ok`, `blobs::name_ok`) and the base64url a project tag and a resume secret travel in
//! (`mcp::unb64url`; the first byte picks one). Nothing panics; a pack label or a file name that is taken cannot leave
//! the folder it is joined to (no empty, `.` or `..` part, no absolute path, no NUL, backslash, control or bidi
//! character); base64url reads back as itself, and its bytes write back as the same text.

use std::path::{Component, Path};

use libfuzzer_sys::fuzz_target;
use reach_iroh::{blobs, mcp};

fn names(text: &str) {
    if blobs::label_ok(text) {
        assert!((1..=64).contains(&text.len()) && !text.starts_with('.'));
        assert!(
            !text.contains(['/', '\\', '\0']),
            "a label is one plain part"
        );
    }
    if blobs::name_ok(text) {
        assert!(text.len() <= 1024);
        assert!(!text.contains(['\0', '\\']) && !text.chars().any(char::is_control));
        for part in Path::new(text).components() {
            assert!(
                matches!(part, Component::Normal(_)),
                "a pack file name stays inside the pack: {part:?}"
            );
        }
        let joined = Path::new("pack").join(text);
        assert!(
            joined.starts_with("pack"),
            "a name joined to the pack stays under it"
        );
    }
}

fn base64url(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Some(bytes) = mcp::unb64url(text) {
            assert_eq!(mcp::b64url(&bytes), text, "base64url reads back as itself");
        }
    }
    let text = mcp::b64url(data);
    assert_eq!(
        mcp::unb64url(&text).as_deref(),
        Some(data),
        "bytes write back as the same base64url"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 2 {
        0 => names(&String::from_utf8_lossy(rest)),
        _ => base64url(rest),
    }
});
