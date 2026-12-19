//! What holds this crate to its contract: the crate's own dependency graph names no carrier and no async runtime.
//! (ring and blake3 are in the graph for the optional `attest` feature: a signature check and a hash, no network
//! code.) It reads nothing outside this repository: the graph comes from `cargo tree`.

use std::path::PathBuf;

/// The contract crate's own dependency graph, read from cargo itself rather than from one lock file, so the rule
/// holds wherever the crate is built: in a workspace of the contract crates alone (whose lock names no carrier) and in
/// one that also holds the carriers (one lock that names iroh beside this crate).
#[test]
fn the_contract_crate_depends_on_no_carrier_and_no_runtime() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let out = std::process::Command::new(env!("CARGO"))
        .args([
            "tree",
            "--offline",
            "--locked",
            "--all-features",
            "--edges",
            "normal,build",
        ])
        .args([
            "--prefix",
            "none",
            "--format",
            "{p}",
            "--package",
            "reach_core",
            "--manifest-path",
        ])
        .arg(&manifest)
        .output()
        .expect("cargo runs");
    assert!(
        out.status.success(),
        "cargo tree: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("cargo tree prints UTF-8");
    let names: Vec<&str> = text
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(
        names.contains(&"reach_core"),
        "the graph is not this crate's"
    );
    let banned = [
        "iroh",
        "tokio",
        "quinn",
        "noq",
        "rustls",
        "async-std",
        "smol",
        "mio",
        "socket2",
    ];
    let found: Vec<&&str> = names
        .iter()
        .filter(|name| {
            banned
                .iter()
                .any(|b| *name == b || name.starts_with(&format!("{b}-")))
        })
        .collect();
    assert!(found.is_empty(), "reach_core's dependencies name {found:?}");
}
