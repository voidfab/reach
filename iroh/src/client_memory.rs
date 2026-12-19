//! A client's memory of which route won last, for each network it has been on.
//!
//! `reach_client::connect_remembered` dials the remembered route alone and races the others only when it fails.
//! This is where the memory is kept. Three rules shape it:
//!
//! - **The network is named by a fingerprint, never by what it is.** The fingerprint is a keyed hash of the
//!   client's own private IPv4 subnets (each as its network address and mask), read from the interface table
//!   without sending anything. Nothing else goes in: no Wi-Fi name and no router address (only what
//!   the apps may already read). Two networks numbered alike have the same fingerprint.
//! - **The key is the client's own.** Both the hash key and the file's key are derived from the client's secret
//!   key and its gateway's id. A key made from the gateway's public key would hide nothing: there are few enough
//!   private subnets to try them all.
//! - **The file lists nothing readable.** It is sealed (ChaCha20-Poly1305, a fresh nonce each write) and padded to
//!   one length, so it shows neither a network nor how many networks it holds. Inside it are fingerprints, route
//!   words and the second each was last used.
//!
//! At most [`NETWORKS_KEPT`] networks are kept, the least recently used going first, and a network not used for
//! [`FORGET_AFTER_SECS`] is forgotten. A file that is missing, damaged, too large, sealed under another key or not
//! a plain file reads as nothing remembered; a write that fails keeps nothing. Nothing here is logged, and
//! [`Memory`]'s `Debug` prints nothing of it.
//!
//! A host whose interface table cannot be read, or that has no IPv4 address at all, remembers nothing: it cannot
//! say which network it is on. A host with addresses and no private one (a phone on cellular) has one fingerprint
//! for all such networks.

use std::fmt;
use std::path::{Path, PathBuf};

use reach_core::PeerId;
use serde::{Deserialize, Serialize};

use super::Key;
use crate::answering::Local;

/// The memory's file in the client's record folder.
pub const FILE: &str = "routes.sealed";
/// How many networks are remembered.
pub const NETWORKS_KEPT: usize = 16;
/// A network not used for this long is forgotten: 30 days.
pub const FORGET_AFTER_SECS: u64 = 30 * 24 * 60 * 60;
/// The sealed file's one length: a nonce, [`PLAIN_LEN`] bytes and a tag.
pub const FILE_LEN: usize = NONCE + PLAIN_LEN + TAG;
/// What is sealed is padded to this many bytes.
const PLAIN_LEN: usize = 2560;
const NONCE: usize = 12;
const TAG: usize = 16;
/// A row's `at` is not rewritten until it is this stale: one write a day for a network in daily use.
const REFRESH_SECS: u64 = 24 * 60 * 60;
/// The longest route word kept: the longest row name in a relay's table.
const WORD_MAX: usize = 24;
const HASH_CONTEXT: &str = "vulpine reach route memory 2026-11-23 network fingerprint";
const SEAL_CONTEXT: &str = "vulpine reach route memory 2026-11-23 file key";
const AAD: &[u8] = b"vulpine-route-memory-1";

/// One client's memory for one gateway.
#[derive(Clone)]
pub struct Memory {
    path: PathBuf,
    key: Key,
    gateway: PeerId,
    /// This host's interface addresses; a test names its own.
    locals: fn() -> Vec<Local>,
}

impl fmt::Debug for Memory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Memory(..)")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    /// The network's fingerprint, in hex.
    net: String,
    route: String,
    /// When the route last won there, in seconds.
    at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    v: u8,
    rows: Vec<Row>,
}

impl Memory {
    /// The memory of the client `key` for `gateway`, kept in `folder` (the client's record folder).
    pub fn new(folder: &Path, key: &Key, gateway: PeerId) -> Memory {
        Memory {
            path: folder.join(FILE),
            key: key.clone(),
            gateway,
            locals: crate::answering::local_v4,
        }
    }

    /// The same memory reading `locals` for this host's interface addresses (a test's own network).
    #[must_use]
    pub fn on_network(mut self, locals: fn() -> Vec<Local>) -> Memory {
        self.locals = locals;
        self
    }

    /// The route that won last on the network this host is on, if one is remembered. `now` is in seconds.
    pub fn last(&self, now: u64) -> Option<String> {
        let net = self.fingerprint()?;
        let rows = self.read(now);
        rows.into_iter()
            .find(|row| row.net == net)
            .map(|row| row.route)
    }

    /// Remember that `route` won on the network this host is on.
    pub fn keep(&self, route: &str, now: u64) {
        let Some(net) = self.fingerprint() else {
            return;
        };
        if !word_ok(route) {
            return;
        }
        let mut rows = self.read(now);
        if let Some(row) = rows.iter().find(|row| row.net == net) {
            if row.route == route && now.saturating_sub(row.at) < REFRESH_SECS {
                return;
            }
        }
        rows.retain(|row| row.net != net);
        rows.push(Row {
            net,
            route: route.to_string(),
            at: now,
        });
        // The least recently used go first.
        rows.sort_by_key(|row| std::cmp::Reverse(row.at));
        rows.truncate(NETWORKS_KEPT);
        self.write(rows);
    }

    /// Forget what is remembered for the network this host is on (its route failed).
    pub fn forget(&self, now: u64) {
        let Some(net) = self.fingerprint() else {
            return;
        };
        let rows = self.read(now);
        if rows.iter().any(|row| row.net == net) {
            self.write(rows.into_iter().filter(|row| row.net != net).collect());
        }
    }

    /// Forget every network: the file is removed.
    pub fn forget_all(&self) {
        let _gone = std::fs::remove_file(&self.path);
    }

    /// The material both keys are derived from: the client's secret and its gateway's id.
    fn material(&self) -> zeroize::Zeroizing<[u8; 64]> {
        let mut material = zeroize::Zeroizing::new([0u8; 64]);
        material[..32].copy_from_slice(&self.key.to_bytes());
        material[32..].copy_from_slice(self.gateway.as_bytes());
        material
    }

    /// The fingerprint of the network this host is on; None when the interface table names no address.
    fn fingerprint(&self) -> Option<String> {
        let locals = (self.locals)();
        if locals.is_empty() {
            return None;
        }
        let key = zeroize::Zeroizing::new(blake3::derive_key(HASH_CONTEXT, &self.material()[..]));
        Some(reach_core::hex::hex(
            blake3::keyed_hash(&key, &subnets(&locals)).as_bytes(),
        ))
    }

    fn seal_key(&self) -> Option<ring::aead::LessSafeKey> {
        let key = zeroize::Zeroizing::new(blake3::derive_key(SEAL_CONTEXT, &self.material()[..]));
        let unbound = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &key[..]).ok()?;
        Some(ring::aead::LessSafeKey::new(unbound))
    }

    /// The rows the file holds that are still fresh at `now`; none when the file cannot be read as this key's.
    fn read(&self, now: u64) -> Vec<Row> {
        self.unseal()
            .map(|kept| {
                let fresh = |row: &Row| now.saturating_sub(row.at) < FORGET_AFTER_SECS;
                let whole = |row: &Row| row.net.len() == 64 && word_ok(&row.route);
                kept.rows
                    .into_iter()
                    .filter(|row| fresh(row) && whole(row))
                    .take(NETWORKS_KEPT)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn unseal(&self) -> Option<Kept> {
        let meta = std::fs::symlink_metadata(&self.path).ok()?;
        if !meta.is_file() || meta.len() != FILE_LEN as u64 {
            return None;
        }
        let mut sealed = std::fs::read(&self.path).ok()?;
        if sealed.len() != FILE_LEN {
            return None;
        }
        let nonce: [u8; NONCE] = sealed[..NONCE].try_into().ok()?;
        let plain = self
            .seal_key()?
            .open_in_place(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(AAD),
                &mut sealed[NONCE..],
            )
            .ok()?;
        let kept: Kept = serde_json::from_slice(plain).ok()?;
        (kept.v == 1).then_some(kept)
    }

    /// Seal `rows` and put them in place of the file. Any failure leaves nothing remembered.
    fn write(&self, rows: Vec<Row>) {
        if self
            .sealed(rows)
            .and_then(|bytes| self.replace(&bytes))
            .is_none()
        {
            self.forget_all();
        }
    }

    fn sealed(&self, rows: Vec<Row>) -> Option<Vec<u8>> {
        use ring::rand::SecureRandom;
        let mut plain = serde_json::to_vec(&Kept { v: 1, rows }).ok()?;
        if plain.len() > PLAIN_LEN {
            return None;
        }
        // JSON ends where its value ends: the padding is spaces.
        plain.resize(PLAIN_LEN, b' ');
        let mut nonce = [0u8; NONCE];
        ring::rand::SystemRandom::new().fill(&mut nonce).ok()?;
        self.seal_key()?
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(AAD),
                &mut plain,
            )
            .ok()?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&plain);
        Some(out)
    }

    /// Write beside the file, owner-only, then rename over it: a reader sees the old file or the new one. The
    /// write is not forced to disk: it costs milliseconds, and a file lost to a crash only reads as nothing
    /// remembered.
    fn replace(&self, bytes: &[u8]) -> Option<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let beside = self.path.with_extension("sealed.new");
        let _stale = std::fs::remove_file(&beside);
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&beside)
            .and_then(|mut file| file.write_all(bytes))
            .and_then(|()| std::fs::rename(&beside, &self.path));
        if written.is_err() {
            let _gone = std::fs::remove_file(&beside);
        }
        written.ok()
    }
}

/// A route word: a lowercase letter, then lowercase letters, digits, `-` or `_`, at most [`WORD_MAX`] in all (a
/// route kind's word, or the name of a row in a relay's table).
pub fn word_ok(word: &str) -> bool {
    word.len() <= WORD_MAX
        && word.starts_with(|c: char| c.is_ascii_lowercase())
        && word
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// The private IPv4 subnets among `locals`, each as its network address and mask, sorted and without repeats: what
/// the fingerprint is a hash of. A subnet's mask is read as the dial's rule reads it ([`super::home`]).
fn subnets(locals: &[Local]) -> Vec<u8> {
    let mut nets: Vec<(u32, u32)> = locals
        .iter()
        .filter(|local| local.ip.is_private())
        .map(|local| {
            let mask = super::home::mask_of(*local);
            (u32::from(local.ip) & mask, mask)
        })
        .collect();
    nets.sort_unstable();
    nets.dedup();
    nets.iter()
        .flat_map(|(net, mask)| net.to_be_bytes().into_iter().chain(mask.to_be_bytes()))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::pairing::tests::scratch;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 60 * 60;

    fn local(ip: [u8; 4], mask: [u8; 4]) -> Local {
        Local {
            ip: Ipv4Addr::from(ip),
            mask: Ipv4Addr::from(mask),
        }
    }

    fn home() -> Vec<Local> {
        vec![local([192, 168, 1, 23], [255, 255, 255, 0])]
    }

    fn cafe() -> Vec<Local> {
        vec![local([10, 0, 7, 40], [255, 255, 255, 0])]
    }

    /// Home again, with another address of the same subnet and a second interface listed first.
    fn home_again() -> Vec<Local> {
        vec![
            local([100, 72, 3, 9], [255, 192, 0, 0]),
            local([192, 168, 1, 77], [255, 255, 255, 0]),
        ]
    }

    fn cellular() -> Vec<Local> {
        vec![local([100, 72, 3, 9], [255, 192, 0, 0])]
    }

    fn nothing() -> Vec<Local> {
        Vec::new()
    }

    fn gateway() -> PeerId {
        PeerId::from_bytes([9; 32])
    }

    fn memory(folder: &Path) -> Memory {
        Memory::new(folder, &Key::from_bytes(&[7; 32]), gateway())
    }

    #[test]
    fn a_route_is_remembered_for_the_network_it_won_on_and_for_no_other() {
        let folder = scratch("mem-net");
        let at_home = memory(&folder).on_network(home);
        assert_eq!(at_home.last(NOW), None);
        at_home.keep("iroh", NOW);
        assert_eq!(at_home.last(NOW).as_deref(), Some("iroh"));

        let at_cafe = memory(&folder).on_network(cafe);
        assert_eq!(at_cafe.last(NOW), None, "another network's memory was used");
        at_cafe.keep("hop", NOW);
        assert_eq!(at_cafe.last(NOW).as_deref(), Some("hop"));
        assert_eq!(at_home.last(NOW).as_deref(), Some("iroh"));

        // The same subnet is the same network, whichever address the host has in it and whatever else it lists.
        let back = memory(&folder).on_network(home_again);
        assert_eq!(back.last(NOW).as_deref(), Some("iroh"));
        // A host with addresses and no private one has a network of its own.
        let away = memory(&folder).on_network(cellular);
        assert_eq!(away.last(NOW), None);
        away.keep("iroh", NOW);
        assert_eq!(away.last(NOW).as_deref(), Some("iroh"));
    }

    #[test]
    fn the_file_is_owner_only_one_length_and_names_nothing() {
        let folder = scratch("mem-file");
        let path = folder.join(FILE);
        memory(&folder).on_network(home).keep("iroh", NOW);
        let one = std::fs::read(&path).unwrap();
        assert_eq!(one.len(), FILE_LEN);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        memory(&folder).on_network(cafe).keep("hop", NOW);
        memory(&folder).on_network(cellular).keep("iroh", NOW);
        let three = std::fs::read(&path).unwrap();
        assert_eq!(
            three.len(),
            FILE_LEN,
            "the file's length tells how many networks it holds"
        );
        for bytes in [&one, &three] {
            for word in [
                &b"iroh"[..],
                b"hop",
                b"route",
                b"rows",
                b"192.168",
                &[192, 168, 1][..],
            ] {
                assert!(
                    !bytes.windows(word.len()).any(|at| at == word),
                    "the file names something"
                );
            }
        }
        // A fresh nonce each write: the same content never seals to the same bytes.
        let other = scratch("mem-file-2");
        memory(&other).on_network(home).keep("iroh", NOW);
        assert_ne!(std::fs::read(other.join(FILE)).unwrap(), one);
        // Nothing is left beside it.
        let names: Vec<String> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [FILE]);
    }

    #[test]
    fn another_key_another_gateway_or_a_damaged_file_reads_as_nothing() {
        let folder = scratch("mem-key");
        let mine = memory(&folder).on_network(home);
        mine.keep("iroh", NOW);
        let other_key =
            Memory::new(&folder, &Key::from_bytes(&[8; 32]), gateway()).on_network(home);
        assert_eq!(other_key.last(NOW), None, "another key read the file");
        let other_gateway = Memory::new(
            &folder,
            &Key::from_bytes(&[7; 32]),
            PeerId::from_bytes([1; 32]),
        )
        .on_network(home);
        assert_eq!(
            other_gateway.last(NOW),
            None,
            "another gateway's memory was read"
        );
        assert_eq!(mine.last(NOW).as_deref(), Some("iroh"));

        let path = folder.join(FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[40] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(mine.last(NOW), None, "a damaged file was believed");
        std::fs::write(&path, &bytes[..100]).unwrap();
        assert_eq!(mine.last(NOW), None, "a short file was believed");
        // And the next win is kept over it.
        mine.keep("hop", NOW);
        assert_eq!(mine.last(NOW).as_deref(), Some("hop"));
    }

    #[test]
    fn the_oldest_network_goes_first_and_a_network_unused_for_thirty_days_is_forgotten() {
        let folder = scratch("mem-old");
        // Seventeen networks, one a second: each is its own /24.
        static NET: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
        fn numbered() -> Vec<Local> {
            let n = NET.load(std::sync::atomic::Ordering::SeqCst);
            vec![Local {
                ip: Ipv4Addr::new(10, 1, n, 5),
                mask: Ipv4Addr::new(255, 255, 255, 0),
            }]
        }
        let on = |n: u8| {
            NET.store(n, std::sync::atomic::Ordering::SeqCst);
            memory(&folder).on_network(numbered)
        };
        for n in 0..=NETWORKS_KEPT as u8 {
            on(n).keep("iroh", NOW + u64::from(n));
        }
        let later = NOW + 100;
        assert_eq!(on(0).last(later), None, "the oldest of seventeen was kept");
        assert_eq!(on(1).last(later).as_deref(), Some("iroh"));
        assert_eq!(on(NETWORKS_KEPT as u8).last(later).as_deref(), Some("iroh"));

        // Thirty days on, unused: forgotten. One second short of it: still there.
        let last = NOW + NETWORKS_KEPT as u64;
        assert_eq!(
            on(NETWORKS_KEPT as u8)
                .last(last + FORGET_AFTER_SECS - 1)
                .as_deref(),
            Some("iroh")
        );
        assert_eq!(on(NETWORKS_KEPT as u8).last(last + FORGET_AFTER_SECS), None);
        // A network in use is refreshed, so it outlives thirty days from its first win.
        on(5).keep("iroh", NOW + 2 * DAY);
        assert_eq!(
            on(5).last(NOW + FORGET_AFTER_SECS + DAY).as_deref(),
            Some("iroh")
        );
    }

    #[test]
    fn forgetting_drops_this_networks_route_and_keeps_the_others() {
        let folder = scratch("mem-forget");
        let (at_home, at_cafe) = (
            memory(&folder).on_network(home),
            memory(&folder).on_network(cafe),
        );
        at_home.keep("iroh", NOW);
        at_cafe.keep("hop", NOW);
        at_cafe.forget(NOW);
        assert_eq!(at_cafe.last(NOW), None);
        assert_eq!(at_home.last(NOW).as_deref(), Some("iroh"));
        at_home.forget_all();
        assert_eq!(at_home.last(NOW), None);
        assert!(!folder.join(FILE).exists());
    }

    #[test]
    fn a_host_that_cannot_name_its_network_and_a_word_that_is_no_route_keep_nothing() {
        let folder = scratch("mem-none");
        let blind = memory(&folder).on_network(nothing);
        blind.keep("iroh", NOW);
        assert_eq!(blind.last(NOW), None);
        assert!(
            !folder.join(FILE).exists(),
            "a host with no addresses wrote a memory"
        );

        let at_home = memory(&folder).on_network(home);
        for word in [
            "",
            "IROH",
            "a route",
            "../x",
            "9lives",
            "abcdefghijklmnopqrstuvwxy",
        ] {
            at_home.keep(word, NOW);
            assert_eq!(at_home.last(NOW), None, "{word:?} was kept");
        }
        // A relay row's name is a route word.
        at_home.keep("head_scale-2", NOW);
        assert_eq!(at_home.last(NOW).as_deref(), Some("head_scale-2"));
        assert_eq!(format!("{at_home:?}"), "Memory(..)");
    }

    #[test]
    fn the_fingerprint_is_of_the_private_subnets_alone() {
        let lan = local([192, 168, 1, 23], [255, 255, 255, 0]);
        let same = local([192, 168, 1, 200], [255, 255, 255, 0]);
        let public = local([8, 8, 8, 8], [255, 255, 255, 0]);
        let shared = local([100, 72, 3, 9], [255, 192, 0, 0]);
        let wide = local([10, 20, 30, 40], [255, 255, 0, 0]);
        assert_eq!(subnets(&[lan]), [192, 168, 1, 0, 255, 255, 255, 0]);
        assert_eq!(subnets(&[same, public, shared]), subnets(&[lan]));
        assert_eq!(subnets(&[wide, lan]), subnets(&[lan, wide, same]));
        assert_eq!(subnets(&[wide]), [10, 20, 0, 0, 255, 255, 0, 0]);
        assert!(subnets(&[public, shared]).is_empty());
    }

    /// The memory's cost on a connect: one read before the dial and, at most once a day, one write after it.
    #[test]
    #[ignore = "a measurement: run by name with --release -- --ignored --nocapture"]
    fn timing_a_read_and_a_write_of_the_memory() {
        let folder = scratch("mem-time");
        let at_home = memory(&folder).on_network(home);
        at_home.keep("iroh", NOW);
        let ms = |mut all: Vec<f64>| {
            all.sort_by(|a, b| a.total_cmp(b));
            (
                all[all.len() / 2],
                all[all.len() * 95 / 100],
                all[all.len() - 1],
            )
        };
        let mut reads = Vec::new();
        for _ in 0..2000 {
            let began = std::time::Instant::now();
            assert!(at_home.last(NOW).is_some());
            reads.push(began.elapsed().as_secs_f64() * 1000.0);
        }
        let mut writes = Vec::new();
        for n in 0..300u64 {
            let began = std::time::Instant::now();
            at_home.keep("iroh", NOW + n * 2 * DAY);
            writes.push(began.elapsed().as_secs_f64() * 1000.0);
        }
        let (read, write) = (ms(reads), ms(writes));
        println!(
            "reach-memory: {{\"read_ms\":{{\"n\":2000,\"p50\":{:.3},\"p95\":{:.3},\"max\":{:.3}}},\
             \"write_ms\":{{\"n\":300,\"p50\":{:.3},\"p95\":{:.3},\"max\":{:.3}}}}}",
            read.0, read.1, read.2, write.0, write.1, write.2
        );
    }
}
