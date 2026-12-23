//! `vulpine-reach lan-echo serve|ping` through the real binary, on loopback.
//!
//! The two verbs are for two machines; here both ends run on this host: serve on a free
//! port, ping it, read both JSON reports. Neither report may name an address. `--path-log` is accepted anywhere and
//! changes nothing for a verb that opens no iroh endpoint. The state root is under the crate's short relative `.t`.

use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_vulpine-reach");

fn state() -> PathBuf {
    let dir = PathBuf::from(".t").join(format!("lan-echo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .expect("a free port")
        .port()
}

#[test]
fn serve_and_ping_meet_on_loopback_and_name_no_address() {
    let state = state();
    let port = free_port();
    let server = Command::new(BIN)
        .arg("--state")
        .arg(&state)
        .env("HOME", &state)
        .args([
            "lan-echo",
            "serve",
            "--port",
            &port.to_string(),
            "--for",
            "4",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("serve starts");
    std::thread::sleep(Duration::from_millis(500));
    let ping = Command::new(BIN)
        .arg("--state")
        .arg(&state)
        .env("HOME", &state)
        .args(["--path-log", "lan-echo", "ping"])
        .arg(format!("127.0.0.1:{port}"))
        .args(["--count", "3", "--wait-ms", "300", "--json"])
        .output()
        .expect("ping runs");
    let served = server.wait_with_output().expect("serve ends");

    let ping_out = String::from_utf8_lossy(&ping.stdout);
    assert!(
        ping.status.success(),
        "ping: {ping_out} {}",
        String::from_utf8_lossy(&ping.stderr)
    );
    let p: serde_json::Value = serde_json::from_str(ping_out.trim()).expect("ping JSON");
    assert_eq!(p["mode"], "ping");
    assert_eq!(p["target"], "loopback");
    assert_eq!(p["answered"], 3);
    assert_eq!(p["lost"], 0);
    assert!(p["rtt_ms"]["median"].as_f64().is_some());

    let serve_out = String::from_utf8_lossy(&served.stdout);
    assert!(served.status.success(), "serve: {serve_out}");
    let s: serde_json::Value = serde_json::from_str(serve_out.trim()).expect("serve JSON");
    assert_eq!(s["mode"], "serve");
    assert_eq!(s["echoed"], 3);
    assert_eq!(s["from"], serde_json::json!(["loopback"]));

    for text in [
        ping_out.to_string(),
        serve_out.to_string(),
        String::from_utf8_lossy(&served.stderr).to_string(),
    ] {
        assert!(!text.contains("127.0.0.1"), "an address in: {text}");
    }
}

#[test]
fn a_ping_nobody_answers_exits_one_and_bad_words_exit_two() {
    let state = state();
    // Nothing serves this port: the sends leave (loopback) and no echo comes back.
    let port = free_port();
    let out = Command::new(BIN)
        .arg("--state")
        .arg(&state)
        .env("HOME", &state)
        .args(["lan-echo", "ping"])
        .arg(format!("127.0.0.1:{port}"))
        .args(["--count", "2", "--wait-ms", "100"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("no echo"), "{text}");

    for bad in [
        vec!["lan-echo"],
        vec!["lan-echo", "serve"],
        vec!["lan-echo", "ping", "desk.example:7850"],
        vec!["lan-echo", "serve", "--port", "0", "--as-agent"],
    ] {
        let out = Command::new(BIN)
            .arg("--state")
            .arg(&state)
            .env("HOME", &state)
            .args(&bad)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
    }
}
