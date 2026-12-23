//! On macOS, link `macos/vulpine-reach-Info.plist` into the `vulpine-reach` binary's
//! `__TEXT,__info_plist` section (ld64's `-sectcreate`), the way Xcode's "Create Info.plist Section in Binary" does.
//!
//! The helper runs as a launchd agent with no app bundle around it. macOS 15+ Local Network privacy exempts launchd
//! daemons, root and tools run from Terminal or ssh, not agents (TN3179, "macOS considerations"), and tracks the
//! program by its code signature; the embedded Info.plist carries `CFBundleIdentifier` (the signing identifier) and
//! the `NSLocalNetworkUsageDescription` the alert shows. Only the `vulpine-reach` binary gets the section: the library
//! and the test binaries link as before. Other targets: nothing.

use std::path::PathBuf;

fn main() {
    let plist = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("macos")
        .join("vulpine-reach-Info.plist");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", plist.display());
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let path = plist.to_str().expect("the crate path is UTF-8");
    assert!(
        !path.contains([',', ' ']),
        "the Info.plist path {path} holds a comma or space, which -Wl,-sectcreate cannot carry"
    );
    println!("cargo:rustc-link-arg-bin=vulpine-reach=-Wl,-sectcreate,__TEXT,__info_plist,{path}");
}
