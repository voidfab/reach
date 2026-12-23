//! The built `vulpine-reach` carries the Info.plist macOS Local Network privacy reads.
//!
//! The helper is a launchd agent, which macOS 15+ does not exempt from Local Network privacy (TN3179, "macOS
//! considerations"); build.rs links `macos/vulpine-reach-Info.plist` into `__TEXT,__info_plist` so the signed binary
//! has an identifier and the usage string the alert shows.

use reach_helper::info_plist::{self, IDENTIFIER, USAGE_KEY};

/// The plist names the identifier the program is signed with.
#[test]
fn the_plist_names_the_signing_identifier() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let plist = std::fs::read(root.join("macos/vulpine-reach-Info.plist")).expect("the plist");
    assert_eq!(
        info_plist::plist_string(&plist, "CFBundleIdentifier").as_deref(),
        Some(IDENTIFIER)
    );
    assert!(info_plist::plist_string(&plist, USAGE_KEY).is_some_and(|s| !s.trim().is_empty()));
}

#[cfg(target_os = "macos")]
#[test]
fn the_built_binary_embeds_the_info_plist() {
    let exe = env!("CARGO_BIN_EXE_vulpine-reach");
    let found = info_plist::parse(&std::fs::read(exe).expect("the built binary"))
        .expect("vulpine-reach is a Mach-O image");
    assert!(
        found.plist.is_some(),
        "no __TEXT,__info_plist section in vulpine-reach"
    );
    assert_eq!(
        found.value("CFBundleIdentifier").as_deref(),
        Some(IDENTIFIER)
    );
    assert!(found.value(USAGE_KEY).is_some_and(|s| !s.trim().is_empty()));
    assert!(
        found.has_uuid,
        "TN3179: Local Network privacy keys on the main executable's LC_UUID"
    );

    // The same answer from the system's own tool, when the host has it (Xcode command-line tools).
    if let Ok(out) = std::process::Command::new("otool")
        .args(["-s", "__TEXT", "__info_plist", exe])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                text.contains("Contents of (__TEXT,__info_plist) section"),
                "otool: {text}"
            );
            println!(
                "otool -s __TEXT __info_plist: {} lines",
                text.lines().count()
            );
        }
    }
}
