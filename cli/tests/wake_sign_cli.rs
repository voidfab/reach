//! `vulpine-reach wake-sign` against a running helper. The built binary reads one wake
//! ask on stdin, the helper signs it over its control socket, and the signature verifies under the helper's key.
//! Scratch state under the crate's short relative `.t` folder; the helper binds iroh's local test relay on loopback.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use iroh::tls::CaTlsConfig;
use reach_helper::attest::{peer_id, AttestPolicy};
use reach_helper::helper::{Helper, Targets};
use reach_helper::pairing::Store;
use reach_helper::EndpointPlan;

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("w{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: &Path) -> PathBuf {
    let path = dir.join("reach.toml");
    std::fs::write(
        &path,
        "[reach]\nenabled = true\nhelper_relay_url = \"https://relay.example\"\nkey_custody = \"file\"\n",
    )
    .unwrap();
    path
}

fn wake_sign(dir: &Path, config: &Path, ask: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vulpine-reach"))
        .arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .arg("wake-sign")
        .env("VULPINE_CONFIG", config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(ask.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn ask(kind: &str) -> String {
    format!(
        "{{\n  \"kind\": \"{kind}\",\n  \"sent_at_ms\": 1763164800123,\n  \"keep_s\": 0,\n  \"token\": \"{}\",\n  \
         \"environment\": \"production\",\n  \"bundle_id\": \"com.example.phone\"\n}}\n",
        "ab".repeat(32)
    )
}

fn words(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn the_binary_has_a_running_helper_sign_one_wake_ask_and_prints_no_token() {
    let dir = scratch("sign");
    let cfg = config(&dir);
    // No helper runs yet: a closed word, exit 1, nothing signed.
    let none = wake_sign(&dir, &cfg, &ask("reply"));
    assert_eq!(none.status.code(), Some(1), "{}", words(&none));
    assert!(words(&none).contains("no_helper"), "{}", words(&none));

    let store = Store::open(&dir.join("state")).unwrap();
    let (relays, _url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let plan = EndpointPlan {
        relays,
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    };
    let key = store.file_key().unwrap();
    let gateway = peer_id(key.public());
    let helper = Helper::spawn_with(store, key, plan, Targets::default(), AttestPolicy::off())
        .await
        .unwrap();

    // The helper serves its socket with signing off (the default): refused `off`.
    let control = helper.serve_control().unwrap();
    let off = tokio::task::block_in_place(|| wake_sign(&dir, &cfg, &ask("reply")));
    assert_eq!(off.status.code(), Some(1), "{}", words(&off));
    assert!(words(&off).contains("wake-sign: off"), "{}", words(&off));
    control.abort();

    // With signing on: one JSON line, the helper's key, a signature over the ask's statement.
    let control = helper.serve_control_signing(true).unwrap();
    let signed = tokio::task::block_in_place(|| wake_sign(&dir, &cfg, &ask("announce")));
    assert!(signed.status.success(), "{}", words(&signed));
    let line: serde_json::Value = serde_json::from_slice(&signed.stdout).unwrap();
    assert_eq!(line["gateway"].as_str(), Some(gateway.to_string().as_str()));
    let read: reach_core::wake::Ask = serde_json::from_str(&ask("announce")).unwrap();
    let signature = reach_core::hex::unhex(line["signature"].as_str().unwrap()).unwrap();
    assert!(reach_core::wake::verify(
        &gateway,
        &read.statement().unwrap(),
        &signature
    ));
    // The signature is this ask's and no other's.
    let other: reach_core::wake::Ask = serde_json::from_str(&ask("reply")).unwrap();
    assert!(!reach_core::wake::verify(
        &gateway,
        &other.statement().unwrap(),
        &signature
    ));
    assert!(
        !words(&signed).contains("abab"),
        "the token is never printed"
    );

    // Anything that is not a well-formed wake ask is refused before the socket, by a closed word.
    for (bad, word) in [
        (ask("pair"), "bad_kind"),
        ("deadbeef".to_string(), "bad_ask"),
        (
            ask("reply").replace("production", "staging"),
            "bad_environment",
        ),
    ] {
        let out = tokio::task::block_in_place(|| wake_sign(&dir, &cfg, &bad));
        assert_eq!(out.status.code(), Some(2), "{word}: {}", words(&out));
        assert!(words(&out).contains(word), "{word}: {}", words(&out));
        assert!(out.stdout.is_empty() && !words(&out).contains("abab"));
    }
    control.abort();
    helper.shutdown().await;
    let _gone = std::fs::remove_dir_all(&dir);
}
