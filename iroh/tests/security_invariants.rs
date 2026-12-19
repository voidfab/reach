use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use iroh::{EndpointAddr, SecretKey};
use reach_iroh::allowlist_sync::{
    is_valid_access_url, DiscoveryRecord, PhoneGatewayRecord, RelayDiscoveryRegistry,
};
use reach_iroh::pairing::{Store, StoreError};
use reach_iroh::path_log;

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

    fn u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn port(&mut self) -> u16 {
        ((self.next_u64() % 65_535) as u16).max(1)
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("reach-iroh-sec-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn prop_path_log_redact_never_panics_on_multibyte_utf8_and_strips_controls() {
    let mut rng = SplitMix64::new(0xf114_0007_6001_0001);
    let prefixes = [
        "é",
        "“",
        "🦊",
        "日本語",
        "aé",
        "—",
        "\u{202e}",
        "αβγ",
        "éhttps",
        "🦊wss",
    ];
    let schemes = ["https", "http", "wss", "iroh", ""];
    for _ in 0..256 {
        let p = prefixes[(rng.next_u64() as usize) % prefixes.len()];
        let s = schemes[(rng.next_u64() as usize) % schemes.len()];
        let oct1 = (rng.u8() % 220).max(1);
        let oct2 = rng.u8();
        let ctrl = char::from((rng.next_u64() % 32) as u8);
        let line = format!(
            "{p}{s}://secret.host.example/path{ctrl}peer={oct1}.{oct2}.1.9:7842\x1b[31m\r\nforged"
        );
        let out = path_log::redact(&line);
        assert!(out.contains("<url>"), "url not redacted in {out:?}");
        assert!(
            !out.contains("secret.host.example"),
            "host leaked in {out:?}"
        );
        assert!(
            !out.contains(&format!("{oct1}.{oct2}.1.9")),
            "ip leaked in {out:?}"
        );
        assert!(
            !out.chars().any(char::is_control),
            "control char survived redaction: {out:?}"
        );
    }
}

#[test]
fn prop_allowlist_sync_enforces_relay_scheme_and_rejects_bad_access_urls() {
    let mut rng = SplitMix64::new(0xf114_0007_6001_0002);
    let reg = RelayDiscoveryRegistry::new(None);
    let id = SecretKey::generate().public().to_string();
    let bad_relays = [
        "http://relay.example.com",
        "ws://relay.example.com",
        "wss://relay.example.com",
        "ftp://relay.example.com",
        "http://localhost.evil.com:8080",
    ];
    for url in bad_relays {
        let rec = DiscoveryRecord {
            endpoint_id: id.clone(),
            direct_addrs: vec![],
            relay_url: Some(url.to_string()),
            epoch: 1,
            updated_at: 100,
        };
        assert!(
            reg.publish(rec).is_err(),
            "publish must reject relay_url {url}"
        );
        let gw = PhoneGatewayRecord {
            version: 1,
            label: "home".to_string(),
            endpoint_id: id.clone(),
            direct_addrs: vec![],
            relay_url: Some(url.to_string()),
            kept_addr: None,
        };
        assert!(
            gw.to_endpoint_addr().is_err(),
            "to_endpoint_addr must reject relay_url {url}"
        );
    }

    for _ in 0..128 {
        let port = rng.port();
        let mcast = 224 + (rng.u8() % 16);
        for bad_url in [
            format!("http://0.0.0.0:{port}/"),
            format!("http://255.255.255.255:{port}/"),
            format!("http://{mcast}.0.0.1:{port}/"),
            format!("http://[::]:{port}/"),
            format!("http://[ff02::1]:{port}/"),
        ] {
            assert!(
                !is_valid_access_url(&bad_url),
                "must reject access url {bad_url}"
            );
        }
    }
}

#[test]
fn prop_store_sealing_lock_symlink_and_gateway_label_invariants() {
    let d1 = scratch("dangling-sealed");
    let store = Store::open_dir(d1.clone()).unwrap();
    symlink(d1.join("missing"), d1.join("secret.key.sealed")).unwrap();
    assert!(store.is_sealed());
    assert!(matches!(store.secret_key(), Err(StoreError::Sealed)));
    assert!(!d1.join("secret.key").exists());
    let _ = fs::remove_dir_all(&d1);

    let d2 = scratch("symlink-lock");
    let store2 = Store::open_dir(d2.clone()).unwrap();
    let victim = d2.join("victim");
    fs::write(&victim, b"x").unwrap();
    symlink(&victim, d2.join(".lock")).unwrap();
    assert!(store2.secret_key().is_err());
    let _ = fs::remove_dir_all(&d2);

    let d3 = scratch("gateway-label");
    let store3 = Store::open_dir(d3.clone()).unwrap();
    let addr = EndpointAddr::new(SecretKey::generate().public());
    for bad in ["", "bad\nlabel", "bad\x1b[31m", "bad\u{202e}x"] {
        assert!(
            matches!(store3.save_gateway(bad, &addr), Err(StoreError::Corrupt(_))),
            "must refuse label {bad:?}"
        );
    }
    let _ = fs::remove_dir_all(&d3);
}
