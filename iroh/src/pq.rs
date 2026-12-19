//! Reach's TLS key exchange is post-quantum on the wire.
//!
//! iroh 1.7 offers the hybrid group X25519MLKEM768 (ML-KEM-768 beside X25519, RFC 10024's codepoint) first through its
//! `tls-ring-ml-kem` feature: ring for everything else, RustCrypto's `ml-kem` for the lattice half. Two 1.7 endpoints
//! therefore agree on the hybrid group by themselves; a peer still on iroh 1.4 offers only classical groups, and the
//! handshake falls back to X25519. Traffic recorded today and decrypted by a future quantum computer is the threat the
//! hybrid closes; node identity stays Ed25519 (iroh has no post-quantum identity yet).
//!
//! The policy is one word, `[reach] pq`:
//!
//! - `prefer` (the default while peers upgrade): iroh's own provider, the hybrid group first and the classical groups
//!   after it, so an old peer still connects.
//! - `require`: the provider offers the hybrid group alone, so a classical handshake fails. Note that the provider
//!   covers every TLS connection the endpoint makes, the relay's HTTPS included: a relay must run iroh-relay 1.7 or
//!   later (which prefers the hybrid group) before a `require` endpoint can home on it.
//!
//! Every bind in this crate goes through `bind_gate::bind`, which applies the process's policy ([`set_policy`],
//! read once from the config by the host program); [`provider`] builds the provider for a policy so a caller that
//! builds its own endpoint can do the same.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use iroh::endpoint::Connection;
use rustls::crypto::CryptoProvider;
use rustls::NamedGroup;

/// The hybrid group reach prefers, and under [`PqPolicy::Require`] the only one it offers.
pub const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;

/// `[reach] pq`: whether a classical key exchange is still accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PqPolicy {
    /// Offer the hybrid group first and the classical groups after it (the default).
    #[default]
    Prefer,
    /// Offer the hybrid group alone: a peer or relay that cannot speak it fails the handshake.
    Require,
}

impl PqPolicy {
    /// The config word.
    pub fn word(self) -> &'static str {
        match self {
            PqPolicy::Prefer => "prefer",
            PqPolicy::Require => "require",
        }
    }

    /// The policy a config word names, if any.
    pub fn from_word(word: &str) -> Option<PqPolicy> {
        match word {
            "prefer" => Some(PqPolicy::Prefer),
            "require" => Some(PqPolicy::Require),
            _ => None,
        }
    }
}

static POLICY: AtomicU8 = AtomicU8::new(0);

/// Set this process's policy for every later bind (the binary calls it once, from the config).
pub fn set_policy(policy: PqPolicy) {
    POLICY.store(policy as u8, Ordering::Relaxed);
}

/// This process's policy ([`PqPolicy::Prefer`] until [`set_policy`] says otherwise).
pub fn policy() -> PqPolicy {
    match POLICY.load(Ordering::Relaxed) {
        1 => PqPolicy::Require,
        _ => PqPolicy::Prefer,
    }
}

/// The crypto provider for `policy`: iroh's default (ring with the hybrid group first) under `Prefer`, and the same
/// with every group but the hybrid one removed under `Require`.
pub fn provider(policy: PqPolicy) -> Arc<CryptoProvider> {
    let base = iroh::tls::default_provider();
    match policy {
        PqPolicy::Prefer => base,
        PqPolicy::Require => {
            let kx_groups = base
                .kx_groups
                .iter()
                .copied()
                .filter(|group| group.name() == HYBRID)
                .collect();
            Arc::new(CryptoProvider {
                kx_groups,
                ..(*base).clone()
            })
        }
    }
}

/// The key-exchange group `conn`'s handshake settled on (None before the handshake completes).
pub fn negotiated_group(conn: &Connection) -> Option<NamedGroup> {
    conn.handshake_data()?
        .downcast::<noq::crypto::rustls::HandshakeData>()
        .ok()?
        .negotiated_key_exchange_group
}

/// True when `conn` negotiated the hybrid post-quantum group.
pub fn is_post_quantum(conn: &Connection) -> bool {
    negotiated_group(conn) == Some(HYBRID)
}

#[cfg(test)]
#[path = "pq_tests.rs"]
mod tests;
