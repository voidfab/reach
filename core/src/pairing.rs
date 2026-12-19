//! The paired list's rows and the words a refused pairing answers with. How the list is stored (files, modes,
//! versions) belongs to the adapter that keeps it.

use serde::{Deserialize, Serialize};

use crate::attest::{needs_attestation, AttestMode, AttestPolicy, AttestRefusal, Attestation};
use crate::roles::{Grants, Role};

/// The longest fleet label a paired key may carry.
pub const MAX_LABEL: usize = 64;

/// True for a fleet label a paired list accepts.
pub fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL
        && label.trim() == label
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b'.'))
}

/// True when a relay URL uses `https` with a host, or `http` on a loopback host (`127.0.0.1`, `[::1]` / `::1`,
/// or `localhost`).
pub fn relay_scheme_ok(scheme: &str, host: Option<&str>) -> bool {
    let Some(host) = host.filter(|h| !h.is_empty()) else {
        return false;
    };
    if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        host == "127.0.0.1"
            || host == "[::1]"
            || host == "::1"
            || host.eq_ignore_ascii_case("localhost")
    } else {
        false
    }
}

/// Why a pairing was refused. The words go back to the client; they name no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No live invitation has this token (never minted, already used, or revoked).
    Unknown,
    /// The invitation's time is over.
    Expired,
    /// This client key is already paired.
    AlreadyPaired,
    /// The store could not record the pairing.
    Store,
    /// The invitation's role or grants need a hardware attestation and none came.
    AttestationNeeded,
    /// The attestation offered does not verify over this pairing (or is the new key signing itself).
    AttestationInvalid,
    /// The attesting key is not one of the pinned keys.
    AttestationNotPinned,
    /// A passkey was offered where none is taken: on a carrier, or for an invitation that was not minted for one.
    PasskeyOff,
    /// The invitation asks for a passkey and none was offered.
    PasskeyNeeded,
    /// The passkey offered is not a P-256 key with a credential id.
    PasskeyInvalid,
}

impl From<AttestRefusal> for Refusal {
    fn from(r: AttestRefusal) -> Self {
        match r {
            AttestRefusal::Needed => Refusal::AttestationNeeded,
            AttestRefusal::Invalid => Refusal::AttestationInvalid,
            AttestRefusal::NotPinned => Refusal::AttestationNotPinned,
        }
    }
}

impl Refusal {
    pub const ALL: [Refusal; 10] = [
        Refusal::Unknown,
        Refusal::Expired,
        Refusal::AlreadyPaired,
        Refusal::Store,
        Refusal::AttestationNeeded,
        Refusal::AttestationInvalid,
        Refusal::AttestationNotPinned,
        Refusal::PasskeyOff,
        Refusal::PasskeyNeeded,
        Refusal::PasskeyInvalid,
    ];

    pub fn word(self) -> &'static str {
        match self {
            Refusal::Unknown => "unknown",
            Refusal::Expired => "expired",
            Refusal::AlreadyPaired => "already-paired",
            Refusal::Store => "store",
            Refusal::AttestationNeeded => "attestation-needed",
            Refusal::AttestationInvalid => "attestation-invalid",
            Refusal::AttestationNotPinned => "attestation-not-pinned",
            Refusal::PasskeyOff => "passkey-off",
            Refusal::PasskeyNeeded => "passkey-needed",
            Refusal::PasskeyInvalid => "passkey-invalid",
        }
    }

    pub fn from_word(word: &str) -> Option<Self> {
        Refusal::ALL.into_iter().find(|r| r.word() == word)
    }
}

/// One paired key, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Paired {
    pub label: String,
    /// The key, as [`crate::PeerId`]'s lowercase hex.
    pub endpoint_id: String,
    pub role: Role,
    pub grants: Grants,
    /// The hardware attestation verified at pairing, if one was asked or offered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<Attestation>,
    /// The passkey this row is proved by at a door. The row's key is then the SHA-256 of the
    /// passkey's public key, and no carrier or Ed25519 proof admits it. Absent from every other row, so a list
    /// with no passkey reads as it always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<crate::passkey::Passkey>,
    /// Paired before custody landed; re-pair needed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pre_custody: bool,
    pub paired_at: u64,
    pub last_seen: u64,
}

impl Paired {
    /// The accept rule's custody check: under `sensitive`, a row whose role or grants need an attestation is
    /// admitted only with one. A pre-custody row never has one, so a pre-custody brain, agent-signer or ssh row is
    /// refused; a plain pre-custody client keeps working until it re-pairs.
    pub fn admissible(&self, mode: AttestMode) -> bool {
        mode == AttestMode::Off
            || self.attestation.is_some()
            || !needs_attestation(self.role, &self.grants)
    }

    /// The accept rule's custody check against today's pins. A row that needs an attestation and has
    /// none is [`AttestRefusal::Needed`] (as [`Paired::admissible`]); under `sensitive`, a row that needs one and was
    /// attested by a key the policy no longer pins (or, with nothing pinned, by any key unless the policy takes any
    /// key) is [`AttestRefusal::NotPinned`]. A row that needs no attestation is never refused for the one it carries.
    pub fn custody_under(&self, policy: &AttestPolicy) -> Result<(), AttestRefusal> {
        if !self.admissible(policy.mode) {
            return Err(AttestRefusal::Needed);
        }
        match &self.attestation {
            Some(stored)
                if policy.mode == AttestMode::Sensitive
                    && needs_attestation(self.role, &self.grants)
                    && !policy.pins_stored(stored) =>
            {
                Err(AttestRefusal::NotPinned)
            }
            _ => Ok(()),
        }
    }

    /// True when [`Paired::custody_under`] admits the row.
    pub fn admissible_under(&self, policy: &AttestPolicy) -> bool {
        self.custody_under(policy).is_ok()
    }

    /// The custody word read against today's pins. A row [`Paired::custody_under`] refuses as
    /// [`AttestRefusal::NotPinned`] reads `unpinned` (its attesting key is not pinned: re-pair with a pinned attester),
    /// so the operator sees it before the device is refused. Every other row keeps [`Paired::custody`]'s word.
    pub fn custody_under_word(&self, policy: &AttestPolicy) -> &'static str {
        if self.custody_under(policy) == Err(AttestRefusal::NotPinned) {
            "unpinned"
        } else {
            self.custody()
        }
    }

    /// The custody word the public read shows: `attested`, `unattested` or `pre-custody` (re-pair needed).
    pub fn custody(&self) -> &'static str {
        if self.pre_custody {
            "pre-custody"
        } else if self.attestation.is_some() {
            "attested"
        } else {
            "unattested"
        }
    }
}

/// The public read of one paired key: the label, the role, the grants' words and the times; no key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PairedRow {
    pub label: String,
    pub role: Role,
    pub grants: Vec<String>,
    /// `attested`, `unattested`, `pre-custody`, or (read against the pins) `unpinned`.
    pub custody: &'static str,
    /// The row is proved by a passkey. Written only when true.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub passkey: bool,
    pub paired_at: u64,
    pub last_seen: u64,
}

impl PairedRow {
    /// The public read of `p` with its custody word read against `policy`'s pins ([`Paired::custody_under_word`]).
    pub fn under(p: &Paired, policy: &AttestPolicy) -> Self {
        PairedRow {
            custody: p.custody_under_word(policy),
            ..PairedRow::from(p)
        }
    }
}

/// The labels of the rows `policy` admits today that it would refuse once `removing` leave its pinned keys, so
/// the operator is told before an attester key leaves `attest_keys`. A row already refused, and a row that needs no
/// attestation, is not named. Labels only, in the list's order.
pub fn lockout_if_removed<'a>(
    rows: &'a [Paired],
    policy: &AttestPolicy,
    removing: &[Vec<u8>],
) -> Vec<&'a str> {
    let after = AttestPolicy {
        keys: policy
            .keys
            .iter()
            .filter(|key| !removing.contains(key))
            .cloned()
            .collect(),
        ..policy.clone()
    };
    rows.iter()
        .filter(|row| row.admissible_under(policy) && !row.admissible_under(&after))
        .map(|row| row.label.as_str())
        .collect()
}

impl From<&Paired> for PairedRow {
    fn from(p: &Paired) -> Self {
        PairedRow {
            label: p.label.clone(),
            role: p.role,
            grants: p.grants.words(),
            custody: p.custody(),
            passkey: p.passkey.is_some(),
            paired_at: p.paired_at,
            last_seen: p.last_seen,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_short_plain_and_untrimmed_free() {
        for good in [
            "desk",
            "ana's".replace('\'', "-").as_str(),
            "hub.2",
            "living room",
        ] {
            assert!(valid_label(good), "{good:?}");
        }
        for bad in ["", " desk", "desk ", "a/b", "é", &"a".repeat(65)] {
            assert!(!valid_label(bad), "{bad:?}");
        }
    }

    #[test]
    fn every_refusal_round_trips_by_its_word() {
        for refusal in Refusal::ALL {
            assert_eq!(Refusal::from_word(refusal.word()), Some(refusal));
        }
        assert_eq!(Refusal::from_word("nope"), None);
        assert_eq!(
            Refusal::from(AttestRefusal::NotPinned),
            Refusal::AttestationNotPinned
        );
    }

    #[test]
    fn the_public_read_carries_no_key() {
        let row = Paired {
            label: "desk".to_string(),
            endpoint_id: "ab".repeat(32),
            role: Role::Client,
            grants: Grants::for_role(Role::Client),
            attestation: None,
            passkey: None,
            pre_custody: true,
            paired_at: 5,
            last_seen: 9,
        };
        let public = PairedRow::from(&row);
        assert_eq!(public.custody, "pre-custody");
        let json = serde_json::to_string(&public).unwrap();
        assert!(!json.contains(&row.endpoint_id), "{json}");
        assert!(
            row.admissible(AttestMode::Sensitive),
            "a plain client needs no attestation"
        );
    }

    /// The accept half of pinning: pin key A, and a stored sensitive row attested by key B is refused; by A it is
    /// admitted. With nothing pinned the row is refused unless the policy takes any key. A plain row is never refused
    /// for the attestation it carries, and `off` asks nothing.
    #[test]
    fn a_stored_attestation_is_rechecked_against_todays_pins() {
        let (key_a, key_b) = (vec![0xA1; 32], vec![0xB2; 32]);
        let attested_by = |key: &[u8], role: Role| Paired {
            label: "brain host".to_string(),
            endpoint_id: "ab".repeat(32),
            role,
            grants: Grants::for_role(role),
            attestation: Some(Attestation {
                kind: crate::attest::AttestKind::Ed25519,
                public_key: crate::hex::hex(key),
                signature: "00".repeat(64),
                attested_at: 5,
            }),
            passkey: None,
            pre_custody: false,
            paired_at: 5,
            last_seen: 9,
        };
        let pinned_a = AttestPolicy {
            keys: vec![key_a.clone()],
            ..AttestPolicy::sensitive()
        };
        let brain_b = attested_by(&key_b, Role::Brain);
        assert!(
            brain_b.admissible(AttestMode::Sensitive),
            "it has an attestation"
        );
        assert_eq!(
            brain_b.custody_under(&pinned_a),
            Err(AttestRefusal::NotPinned),
            "attested by a key no longer pinned"
        );
        assert_eq!(
            attested_by(&key_a, Role::Brain).custody_under(&pinned_a),
            Ok(())
        );
        let upper = Paired {
            attestation: brain_b.attestation.clone().map(|mut a| {
                a.public_key = crate::hex::hex(&key_a).to_uppercase();
                a
            }),
            ..brain_b.clone()
        };
        assert_eq!(
            upper.custody_under(&pinned_a),
            Ok(()),
            "hex case does not matter"
        );
        assert_eq!(
            brain_b.custody_under(&AttestPolicy::sensitive()),
            Err(AttestRefusal::NotPinned),
            "nothing pinned: an attestation proves nothing (the redeem rule, at admit)"
        );
        assert_eq!(brain_b.custody_under(&AttestPolicy::unpinned()), Ok(()));
        assert_eq!(brain_b.custody_under(&AttestPolicy::off()), Ok(()));
        assert_eq!(
            attested_by(&key_b, Role::Client).custody_under(&pinned_a),
            Ok(()),
            "a plain row is not asked"
        );
        let missing = Paired {
            attestation: None,
            ..brain_b.clone()
        };
        assert_eq!(missing.custody_under(&pinned_a), Err(AttestRefusal::Needed));
        assert!(!brain_b.admissible_under(&pinned_a));
    }

    /// A row the strict re-check would refuse reads `unpinned` in the public custody
    /// word, so the operator sees it before the device is refused; a row it admits keeps its usual word.
    #[test]
    fn a_row_the_recheck_would_refuse_reads_unpinned() {
        let (key_a, key_b) = (vec![0xA1; 32], vec![0xB2; 32]);
        let attested_by = |key: &[u8], role: Role| Paired {
            label: format!("row-{}", key[0]),
            endpoint_id: "ab".repeat(32),
            role,
            grants: Grants::for_role(role),
            attestation: Some(Attestation {
                kind: crate::attest::AttestKind::Ed25519,
                public_key: crate::hex::hex(key),
                signature: "00".repeat(64),
                attested_at: 5,
            }),
            passkey: None,
            pre_custody: false,
            paired_at: 5,
            last_seen: 9,
        };
        let pinned_a = AttestPolicy {
            keys: vec![key_a.clone()],
            ..AttestPolicy::sensitive()
        };
        let by_b = attested_by(&key_b, Role::Brain);
        let by_a = attested_by(&key_a, Role::Brain);
        assert_eq!(by_b.custody_under_word(&pinned_a), "unpinned");
        assert_eq!(by_a.custody_under_word(&pinned_a), "attested");
        assert_eq!(
            by_b.custody_under_word(&AttestPolicy::unpinned()),
            "attested"
        );
        assert_eq!(by_b.custody_under_word(&AttestPolicy::off()), "attested");
        assert_eq!(
            attested_by(&key_b, Role::Client).custody_under_word(&pinned_a),
            "attested",
            "a plain row is not asked"
        );
        let missing = Paired {
            attestation: None,
            ..by_b.clone()
        };
        assert_eq!(
            missing.custody_under_word(&pinned_a),
            "unattested",
            "the existing words stay for a row with none"
        );
        // The same view as the public row.
        assert_eq!(PairedRow::under(&by_b, &pinned_a).custody, "unpinned");
        assert_eq!(PairedRow::from(&by_b).custody, "attested");
    }

    /// Before a key leaves `attest_keys`, the rows that depend on it are named: admitted today, refused once
    /// the key is gone. Rows already refused and rows that need no attestation are not counted.
    #[test]
    fn rows_that_depend_on_a_pinned_key_are_named_before_it_is_removed() {
        let (key_a, key_b) = (vec![0xA1; 32], vec![0xB2; 32]);
        let row = |label: &str, key: &[u8], role: Role| Paired {
            label: label.to_string(),
            endpoint_id: "ab".repeat(32),
            role,
            grants: Grants::for_role(role),
            attestation: Some(Attestation {
                kind: crate::attest::AttestKind::Ed25519,
                public_key: crate::hex::hex(key),
                signature: "00".repeat(64),
                attested_at: 5,
            }),
            passkey: None,
            pre_custody: false,
            paired_at: 5,
            last_seen: 9,
        };
        let rows = vec![
            row("brain-a", &key_a, Role::Brain),
            row("signer-a", &key_a, Role::AgentSigner),
            row("brain-b", &key_b, Role::Brain),
            row("phone", &key_a, Role::Client),
        ];
        let both = AttestPolicy {
            keys: vec![key_a.clone(), key_b.clone()],
            ..AttestPolicy::sensitive()
        };
        assert_eq!(
            lockout_if_removed(&rows, &both, std::slice::from_ref(&key_a)),
            vec!["brain-a", "signer-a"]
        );
        assert_eq!(
            lockout_if_removed(&rows, &both, std::slice::from_ref(&key_b)),
            vec!["brain-b"]
        );
        assert_eq!(
            lockout_if_removed(&rows, &both, &[key_a.clone(), key_b.clone()]),
            vec!["brain-a", "signer-a", "brain-b"],
            "removing every key"
        );
        let only_a = AttestPolicy {
            keys: vec![key_a.clone()],
            ..AttestPolicy::sensitive()
        };
        assert_eq!(
            lockout_if_removed(&rows, &only_a, std::slice::from_ref(&key_a)),
            vec!["brain-a", "signer-a"],
            "brain-b is already refused, so it is not counted"
        );
        assert!(lockout_if_removed(&rows, &both, &[vec![0xC3; 32]]).is_empty());
        assert!(
            lockout_if_removed(
                &rows,
                &AttestPolicy::unpinned(),
                std::slice::from_ref(&key_a)
            )
            .is_empty(),
            "a policy that takes any key locks nobody out"
        );
    }

    /// A row with no passkey is stored exactly as before, and one with a passkey reads back.
    #[test]
    fn a_row_without_a_passkey_is_stored_as_it_always_was() {
        let mut row = Paired {
            label: "desk".to_string(),
            endpoint_id: "ab".repeat(32),
            role: Role::Client,
            grants: Grants::for_role(Role::Client),
            attestation: None,
            passkey: None,
            pre_custody: false,
            paired_at: 5,
            last_seen: 9,
        };
        let plain = serde_json::to_string(&row).unwrap();
        assert!(!plain.contains("passkey"), "{plain}");
        assert_eq!(serde_json::from_str::<Paired>(&plain).unwrap(), row);
        let site = crate::passkey::Site::of_page("https://door.example.com/").unwrap();
        let mut point = [7u8; crate::passkey::POINT_BYTES];
        point[0] = 4;
        let block = crate::passkey::PairBlock {
            point,
            credential_id: vec![1, 2, 3],
        };
        row.passkey = Some(crate::passkey::Passkey::new(&block, &site, true));
        let kept = serde_json::to_string(&row).unwrap();
        assert!(kept.contains(r#""rp_id":"door.example.com""#), "{kept}");
        assert_eq!(serde_json::from_str::<Paired>(&kept).unwrap(), row);
    }

    #[test]
    fn relay_scheme_allows_https_or_loopback_http() {
        for (scheme, host) in [
            ("https", Some("relay.example")),
            ("http", Some("127.0.0.1")),
            ("http", Some("[::1]")),
            ("http", Some("::1")),
            ("http", Some("localhost")),
        ] {
            assert!(relay_scheme_ok(scheme, host), "{scheme} {host:?}");
        }
        for (scheme, host) in [
            ("https", None),
            ("https", Some("")),
            ("http", Some("relay.example")),
            ("http", Some("localhost.example")),
            ("ws", Some("relay.example")),
            ("wss", Some("relay.example")),
            ("ftp", Some("relay.example")),
        ] {
            assert!(!relay_scheme_ok(scheme, host), "{scheme} {host:?}");
        }
    }
}
