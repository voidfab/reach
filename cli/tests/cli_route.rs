//! `vulpine-reach route last | keep WORD | forget`, the memory of which route won
//! last on this network for a client that does not link the library. Runs the built binary
//! against a scratch state root under the crate's short relative `.t` folder; no network.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use iroh::{EndpointAddr, SecretKey};
use reach_helper::pairing::Store;

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("cr{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn route(state: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vulpine-reach"))
        .arg("--state")
        .arg(state)
        .env("HOME", state)
        .arg("route")
        .args(args)
        .output()
        .unwrap()
}

fn said(out: &Output) -> (Option<i32>, String) {
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// A client store that is paired with a gateway (its record names one), with its own key.
fn paired(state: &Path) -> Store {
    let store = Store::open(state).unwrap();
    let _key = store.secret_key().unwrap();
    let gateway = EndpointAddr::new(SecretKey::from_bytes(&[5; 32]).public());
    store.save_gateway("home", &gateway).unwrap();
    store
}

#[test]
fn a_paired_client_keeps_the_route_that_won_and_says_it_back() {
    let state = scratch("paired");
    let store = paired(&state);
    assert_eq!(said(&route(&state, &["last"])), (Some(0), String::new()));
    assert_eq!(
        said(&route(&state, &["keep", "head_scale-2"])),
        (Some(0), String::new())
    );
    assert_eq!(
        said(&route(&state, &["last"])),
        (Some(0), "head_scale-2\n".to_string())
    );
    // The file is the library's: sealed, one length, in the client's store.
    let file = store.dir().join(reach_helper::client::memory::FILE);
    let bytes = std::fs::read(&file).unwrap();
    assert_eq!(bytes.len(), reach_helper::client::memory::FILE_LEN);
    assert!(
        !bytes.windows(4).any(|at| at == b"head"),
        "the file names the route"
    );

    assert_eq!(
        said(&route(&state, &["keep", "ssh"])),
        (Some(0), String::new())
    );
    assert_eq!(
        said(&route(&state, &["last"])),
        (Some(0), "ssh\n".to_string())
    );
    assert_eq!(said(&route(&state, &["forget"])), (Some(0), String::new()));
    assert_eq!(said(&route(&state, &["last"])), (Some(0), String::new()));
}

#[test]
fn a_client_that_is_not_paired_remembers_nothing_and_a_bad_word_is_refused() {
    let state = scratch("unpaired");
    for args in [&["last"][..], &["keep", "ssh"], &["forget"], &["last"]] {
        let out = route(&state, args);
        assert_eq!(said(&out), (Some(0), String::new()), "{args:?}");
    }
    let state = scratch("bad");
    let _store = paired(&state);
    for args in [
        &["keep", "SSH"][..],
        &["keep", "../x"],
        &["keep"],
        &["nearby"],
        &[],
    ] {
        let out = route(&state, args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
    }
    assert_eq!(said(&route(&state, &["last"])), (Some(0), String::new()));
}
