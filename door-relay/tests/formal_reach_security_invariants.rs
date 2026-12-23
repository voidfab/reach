use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;

use iroh::{EndpointAddr, SecretKey};
use reach_core::door_relay::{Frame, PACKET_MAX};
use reach_core::hex::hex;
use reach_door_relay::attest::{Attester, CommandAttester};
use reach_door_relay::store::{Store, StoreError};
use reach_door_relay::Invitation;

const TRIALS: usize = 256;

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

    fn usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }
}

fn scratch(name: &str, seed: u64) -> PathBuf {
    let dir = PathBuf::from(".t").join(format!(
        "relay-security-{}-{name}-{seed:08x}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn prop_store_refuses_symlinks_tmp_clobber_oversized_and_signed_hex() {
    let mut rng = SplitMix64::new(0x47d0_0001_1122_3344);
    let base = scratch("sym", rng.next_u64());
    fs::create_dir_all(&base).unwrap();

    // 1. Symlinked store directory is refused by open_dir.
    let real_dir = base.join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = base.join("link");
    symlink(&real_dir, &link_dir).unwrap();
    assert!(Store::open_dir(link_dir).is_err());

    // 2. Symlinked secret.key and gateway.json are refused (even if target is 0600).
    let store_dir = base.join("store");
    let store = Store::open_dir(store_dir.clone()).unwrap();
    let secret_target = base.join("victim.key");
    fs::write(&secret_target, format!("{}\n", "ab".repeat(32))).unwrap();
    fs::set_permissions(&secret_target, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&secret_target, store_dir.join("secret.key")).unwrap();
    assert!(store.secret_key().is_err());
    fs::remove_file(store_dir.join("secret.key")).unwrap();

    // 3. '+'-signed hex in secret.key is refused as Corrupt.
    let plus_key = store_dir.join("secret.key");
    fs::write(&plus_key, format!("{}\n", "+a".repeat(32))).unwrap();
    fs::set_permissions(&plus_key, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(store.secret_key(), Err(StoreError::Corrupt(_))));
    fs::remove_file(&plus_key).unwrap();

    // 4. Pre-planted symlink at .gateway.json.tmp must NOT overwrite victim file.
    let victim = base.join("victim.txt");
    fs::write(&victim, b"untouched").unwrap();
    let gw_id = SecretKey::from_bytes(&[5u8; 32]).public();
    let gw = EndpointAddr::new(gw_id)
        .with_relay_url("https://relay.example.com".parse().unwrap())
        .with_ip_addr(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 8), 7843)));
    symlink(&victim, store_dir.join(".gateway.json.tmp")).unwrap();
    store.save_gateway("home", &gw).unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");

    // 5. Symlinked gateway.json and oversized (>1 MiB) gateway.json are refused.
    let gw_path = store_dir.join("gateway.json");
    fs::remove_file(&gw_path).unwrap();
    symlink(&victim, &gw_path).unwrap();
    assert!(store.gateway().is_err());
    fs::remove_file(&gw_path).unwrap();

    fs::write(&gw_path, vec![b' '; 1024 * 1024 + 64]).unwrap();
    fs::set_permissions(&gw_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(store.gateway(), Err(StoreError::Corrupt(_))));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn prop_attester_traversal_trailing_tokens_and_invitation_attacks() {
    let mut rng = SplitMix64::new(0x47d0_0002_5566_7788);
    let cwd = std::env::current_dir().unwrap();
    let base = cwd.join(scratch("att", rng.next_u64()));
    fs::create_dir_all(&base).unwrap();

    // Path traversal components in CommandAttester::new are always refused.
    let trav = base.join("sub").join("..").join("signer.sh");
    assert!(CommandAttester::new(trav).is_err());
    assert!(CommandAttester::new(PathBuf::from("relative/signer")).is_err());

    // Signer printing trailing garbage tokens after signature is refused.
    let script = base.join("noisy.sh");
    let key = SecretKey::from_bytes(&[9u8; 32]);
    let stmt = [0x42u8; 32];
    let pk_hex = hex(key.public().as_bytes());
    let sig_hex = hex(&key.sign(&stmt).to_bytes());
    fs::write(
        &script,
        format!("#!/bin/sh\ncat >/dev/null\necho 'ed25519 {pk_hex} {sig_hex} EXTRA'\n"),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let attester = CommandAttester::new(script).unwrap();
    assert!(attester.attest(&stmt).is_err());

    // 256 randomized adversarial invitations & wire frames.
    for _ in 0..TRIALS {
        let raw_key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let id = SecretKey::from_bytes(&raw_key).public();
        let tok = hex(&rng.bytes(32));
        let plus_tok = format!("+a{}", &tok[2..]);
        assert!(format!("vulpine-reach:1:{plus_tok}:{id}:")
            .parse::<Invitation>()
            .is_err());
        assert!(format!("vulpine-reach:1:{tok}:{id}:http://169.254.169.254")
            .parse::<Invitation>()
            .is_err());
        assert!(format!("vulpine-reach:2:{tok}:{id}:192.0.2.1-0:")
            .parse::<Invitation>()
            .is_err());

        let wire_len = rng.usize(PACKET_MAX + 32);
        let wire = rng.bytes(wire_len);
        if let Ok(Some((frame, used))) = Frame::take(&wire) {
            assert_eq!(frame.encode().as_deref(), Some(&wire[..used]));
        }
    }

    let _ = fs::remove_dir_all(&base);
}
