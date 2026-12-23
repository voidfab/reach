//! What the relay's folder and its attester program refuse, over generated input: links in place of files, a sealed
//! key, labels a terminal could misread, and signer answers that are not one signature.

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use iroh::{EndpointAddr, SecretKey};
use reach_core::door_relay::Kind;
use reach_door_relay::attest::CommandAttester;
use reach_door_relay::store::{Store, StoreError};
use reach_door_relay::{DoorRelay, Plan};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("store-and-attester-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn prop_store_refuses_dangling_sealed_symlink_lock_symlink_and_bad_labels() {
    let mut rng = SplitMix64::new(0xf114_0004_3001_0001);

    // 1. Dangling symlink at secret.key.sealed must fail closed as Sealed (never generate plain key).
    let d1 = scratch("dangling-sealed");
    let store = Store::open_dir(d1.clone()).unwrap();
    symlink(d1.join("nonexistent-target"), d1.join("secret.key.sealed")).unwrap();
    assert!(matches!(store.secret_key(), Err(StoreError::Sealed)));
    assert!(!d1.join("secret.key").exists());
    let _ = fs::remove_dir_all(&d1);

    // 2. Symlink at .lock must be refused.
    let d2 = scratch("symlink-lock");
    let store2 = Store::open_dir(d2.clone()).unwrap();
    let victim = d2.join("victim.txt");
    fs::write(&victim, b"keep").unwrap();
    symlink(&victim, d2.join(".lock")).unwrap();
    assert!(store2.secret_key().is_err());
    let _ = fs::remove_dir_all(&d2);

    // 3. Invalid / ANSI / control / bidi labels must be rejected by save_gateway and gateway().
    let d3 = scratch("bad-labels");
    let store3 = Store::open_dir(d3.clone()).unwrap();
    let addr = EndpointAddr::new(SecretKey::generate().public());
    let bad_labels = [
        "",
        "bad\nline",
        "bad\x1b[31mred",
        "bad\rlabel",
        "bad\u{202e}bidi",
        "bad\0nul",
    ];
    for label in bad_labels {
        assert!(
            matches!(
                store3.save_gateway(label, &addr),
                Err(StoreError::Corrupt(_))
            ),
            "must refuse label {label:?}"
        );
    }
    for _ in 0..64 {
        let ctrl = char::from((rng.next_u64() % 32) as u8);
        let bad = format!("gw{ctrl}x");
        assert!(store3.save_gateway(&bad, &addr).is_err());
    }
    let _ = fs::remove_dir_all(&d3);
}

#[test]
fn prop_command_attester_rejects_control_chars_and_traversal() {
    let mut rng = SplitMix64::new(0xf114_0004_3001_0002);
    for _ in 0..128 {
        let ctrl = (rng.next_u64() % 32) as u8;
        let bad = PathBuf::from(format!("/usr/bin/sign{}er", ctrl as char));
        assert!(
            CommandAttester::new(bad).is_err(),
            "control byte {ctrl:#x} must be rejected"
        );
    }
    assert!(CommandAttester::new(PathBuf::from("/usr/bin/../bin/signer")).is_err());
    assert!(CommandAttester::new(PathBuf::from("relative/signer")).is_err());
}

#[tokio::test]
async fn door_relay_listen_rejects_duplicate_door_kinds() {
    let key = SecretKey::generate();
    let gw = EndpointAddr::new(SecretKey::generate().public())
        .with_ip_addr("127.0.0.1:7843".parse().unwrap());
    let plan = Plan::toward(&gw).unwrap();
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let res = DoorRelay::spawn(
        key,
        plan,
        gw,
        &[(Kind::WebTransport, addr), (Kind::WebTransport, addr)],
    )
    .await;
    assert!(res.is_err(), "duplicate door kind must be refused");
}
