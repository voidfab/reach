#![forbid(unsafe_code)]
//! The pairing state machine against a model, the bounded stand-in for a Kani proof (Kani cannot
//! build this crate's iroh graph, and the store is files). Random traces of mint, redeem (with live, spent, expired and
//! forged tokens, from new and already paired keys), revoke and time passing, under fixed SplitMix64 seeds; after every
//! step the paired list is exactly the model's.
//!
//! What the model holds the store to: a key joins the list only by redeeming a live invitation it was not refused for;
//! an invitation is spent by its first redeem whatever the answer; one label per key and one key per label; a revoked
//! label is gone at once and may be invited again; no other step adds or removes a row.
//!
//! Also here, the names a peer's blob pack hands the helper and MCP's base64url, over generated text.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use iroh::{EndpointId, SecretKey};
use reach_iroh::pairing::{Refusal, Store, StoreError, Token, INVITE_TTL_SECS};
use reach_iroh::{blobs, mcp};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound.max(1) as u64) as usize
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("reach-formal-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The model: the pending invitations in the store's order (token, label, expiry) and the paired labels' keys.
#[derive(Default)]
struct Model {
    pending: Vec<([u8; 32], String, u64)>,
    paired: BTreeMap<String, String>,
}

impl Model {
    fn mint(&mut self, label: &str, token: Option<[u8; 32]>, now: u64) -> Result<(), &'static str> {
        if self.paired.contains_key(label) {
            return Err("label taken");
        }
        self.pending.retain(|(_, _, expires)| *expires > now);
        self.pending.push((
            token.expect("a mint the model takes made a token"),
            label.to_string(),
            now + INVITE_TTL_SECS,
        ));
        Ok(())
    }

    fn redeem(&mut self, token: &[u8; 32], key: &str, now: u64) -> Result<String, Refusal> {
        let Some(at) = self.pending.iter().position(|(t, _, _)| t == token) else {
            return Err(Refusal::Unknown);
        };
        let (_, label, expires) = self.pending.remove(at);
        self.pending.retain(|(_, _, e)| *e > now);
        if expires <= now {
            return Err(Refusal::Expired);
        }
        if self.paired.contains_key(&label) || self.paired.values().any(|k| k == key) {
            return Err(Refusal::AlreadyPaired);
        }
        self.paired.insert(label.clone(), key.to_string());
        Ok(label)
    }
}

fn rows(store: &Store) -> BTreeMap<String, String> {
    store
        .paired()
        .unwrap()
        .into_iter()
        .map(|row| (row.label, row.endpoint_id))
        .collect()
}

#[test]
fn prop_pairing_traces_match_the_model() {
    const LABELS: [&str; 4] = ["den", "kitchen", "phone", "laptop"];
    let keys: Vec<EndpointId> = (0..5).map(|_| SecretKey::generate().public()).collect();
    let mut rng = SplitMix64(0x5eed_0031_2026_1210);
    let (mut pairs, mut refusals) = (0, 0);
    for trace in 0..48 {
        let scratch = Scratch::new(&format!("pair{trace}"));
        let store = Store::open_dir(scratch.0.join("reach")).unwrap();
        let mut model = Model::default();
        let mut minted: Vec<[u8; 32]> = Vec::new();
        let mut now = 1_000_000u64;
        for step in 0..40 {
            match rng.below(10) {
                0..=2 => {
                    let label = LABELS[rng.below(LABELS.len())];
                    let got = store.mint(label, now);
                    let token = got.as_ref().ok().map(|t| t.0);
                    let want = model.mint(label, token, now);
                    match (&got, want) {
                        (Ok(token), Ok(())) => minted.push(token.0),
                        (Err(StoreError::LabelTaken), Err(_)) => {}
                        (got, want) => {
                            panic!("trace {trace} step {step}: mint {label}: {got:?} vs {want:?}")
                        }
                    }
                }
                3..=6 => {
                    let token = match rng.below(4) {
                        0 if !minted.is_empty() => minted[rng.below(minted.len())],
                        1 => {
                            let mut forged = [0u8; 32];
                            forged.iter_mut().for_each(|b| *b = rng.next_u64() as u8);
                            forged
                        }
                        _ => minted.last().copied().unwrap_or([7; 32]),
                    };
                    let key = keys[rng.below(keys.len())];
                    let got = store.redeem(&Token(token), key, now);
                    let want = model.redeem(&token, &key.to_string(), now);
                    assert_eq!(got, want, "trace {trace} step {step}: redeem");
                    if got.is_ok() {
                        pairs += 1;
                    } else {
                        refusals += 1;
                    }
                }
                7 => {
                    let label = LABELS[rng.below(LABELS.len())];
                    let got = store.revoke(label).unwrap().map(|id| id.to_string());
                    assert_eq!(
                        got,
                        model.paired.remove(label),
                        "trace {trace} step {step}: revoke {label}"
                    );
                }
                _ => {
                    now += [
                        0,
                        1,
                        299,
                        INVITE_TTL_SECS - 1,
                        INVITE_TTL_SECS,
                        INVITE_TTL_SECS + 1,
                    ][rng.below(6)]
                }
            }
            assert_eq!(
                rows(&store),
                model.paired,
                "trace {trace} step {step}: the paired list"
            );
        }
    }
    assert!(
        pairs > 20 && refusals > 20,
        "the traces reach both answers ({pairs} pairs, {refusals} refusals)"
    );
}

#[test]
fn prop_pack_names_stay_inside_the_pack_and_base64url_round_trips() {
    const PIECES: [&str; 14] = [
        "a", "voices", ".", "..", "", "/", "\\", "\0", "\u{202e}", "\n", "é", "...", ".hidden",
        "v1.bin",
    ];
    let mut rng = SplitMix64(0x5eed_0032_2026_1210);
    for _ in 0..4096 {
        let text: String = (0..rng.below(8))
            .map(|_| PIECES[rng.below(PIECES.len())])
            .collect();
        if blobs::name_ok(&text) {
            for part in Path::new(&text).components() {
                assert!(matches!(part, Component::Normal(_)), "{text:?}");
            }
            assert!(!text.contains(['\0', '\\', '\n', '\u{202e}']), "{text:?}");
        }
        if blobs::label_ok(&text) {
            assert!(!text.contains('/') && !text.starts_with('.'), "{text:?}");
        }
        let bytes: Vec<u8> = (0..rng.below(40)).map(|_| rng.next_u64() as u8).collect();
        let encoded = mcp::b64url(&bytes);
        assert_eq!(mcp::unb64url(&encoded), Some(bytes));
        assert!(!encoded.contains(['=', '+', '/']));
    }
    // A length no base64 has, a padded form and a stray bit in the last character are refused.
    assert_eq!(mcp::unb64url("A"), None);
    assert_eq!(mcp::unb64url("AA=="), None);
    assert_eq!(mcp::unb64url("AB"), None);
}
