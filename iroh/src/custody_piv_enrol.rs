//! The host's `custody enrol-piv` and `custody doctor`: put a P-256 key in the YubiKey's 9d slot
//! with PIN policy NEVER and touch policy NEVER, record its attestation, and read back what the helper would see.
//!
//! What enrollment does, and nothing else:
//! - reads slot 9d's metadata (GET METADATA needs no PIN and no management key). A conforming key born on the card is
//!   reused; any other key there is **never overwritten** (9d may serve macOS smart-card login or another tool);
//! - for an empty slot, reads the management key's metadata and **refuses unless it is still the factory default**;
//!   then runs `ykman piv keys generate` with that default key (ykman has the management-key authentication; this
//!   crate links no 3DES or AES-192 for it). It never resets the PIV application, never changes the PIN, the PUK or
//!   the management key, and never touches OTP, FIDO, OATH or OpenPGP;
//! - reads the slot's attestation certificate (GET ATTESTATION) and the f9 intermediate (GET DATA 5FFF01), checks
//!   the attested certificate carries the slot's public key, and writes both to `piv-enrolment.json` (0600) as the
//!   pairing-attestation record. Verifying the chain up to Yubico's PIV root is an operator step (`openssl verify`).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::json;

use super::{
    exchange, fingerprint, policy_word, select, slot_metadata, tlvs, PivBus, PivCard, Reference,
    SlotMetadata, ALG_ECCP256, INS_ATTEST, INS_GET_DATA, POINT_LEN, SLOT_KEY_MANAGEMENT,
    SLOT_MANAGEMENT_KEY, SW_FILE_NOT_FOUND, SW_OK,
};
use crate::custody::SealerKind;
use crate::pairing::{hex, now_secs, Store, SECRET_FILE};

/// The enrollment record in the reach folder.
pub const ENROLMENT_FILE: &str = "piv-enrolment.json";
/// The PIV management key every YubiKey ships with (public: Yubico documents it). Used only while the card still
/// reports it as the default.
const DEFAULT_MANAGEMENT_KEY: &str = "010203040506070801020304050607080102030405060708";

/// Generates the 9d key (the real one runs ykman; the tests fake it).
pub trait PivKeyGen {
    fn generate(&self) -> Result<(), String>;
}

/// `ykman piv keys generate --algorithm ECCP256 --pin-policy NEVER --touch-policy NEVER --management-key <default> 9d -`.
pub struct YkmanKeyGen {
    ykman: PathBuf,
}

impl YkmanKeyGen {
    pub fn new(ykman: PathBuf) -> Self {
        Self { ykman }
    }

    fn args() -> Vec<String> {
        [
            "piv",
            "keys",
            "generate",
            "--algorithm",
            "ECCP256",
            "--pin-policy",
            "NEVER",
            "--touch-policy",
            "NEVER",
            "--management-key",
            DEFAULT_MANAGEMENT_KEY,
            "9d",
            "-",
        ]
        .map(String::from)
        .to_vec()
    }
}

impl PivKeyGen for YkmanKeyGen {
    fn generate(&self) -> Result<(), String> {
        let status = Command::new(&self.ykman)
            .args(Self::args())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|err| format!("{} did not start ({})", self.ykman.display(), err.kind()))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "{} piv keys generate failed ({status}); nothing else was changed",
                self.ykman.display()
            ))
        }
    }
}

/// The steps `enrol-piv` takes, printed before `--yes`.
pub fn enrol_plan(ykman: &Path) -> Vec<String> {
    vec![
        "1. read slot 9d's metadata over PC/SC (GET METADATA: no PIN, no management key)".to_string(),
        "   a P-256 key born on the card with PIN policy never and touch policy never is reused; any other key in 9d is left alone and enrollment stops".to_string(),
        "2. only if 9d is empty: read the management key's metadata and stop unless it is still the factory default".to_string(),
        format!("3. {} {}", ykman.display(), YkmanKeyGen::args().join(" ")),
        "4. read 9d's attestation certificate (GET ATTESTATION 9d) and the f9 intermediate (GET DATA 5FFF01) over PC/SC".to_string(),
        format!("5. write {ENROLMENT_FILE} (0600) in the reach folder: the slot, its policies, the key's SHA-256 and both certificates"),
        "never: a PIV reset, a PIN, PUK or management-key change, or any OTP, FIDO, OATH or OpenPGP command".to_string(),
        "trade-off: with PIN and touch policy never, whoever holds the plugged-in YubiKey can unseal; pulling it is the kill switch".to_string(),
    ]
}

/// What an enrollment did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    /// True when this run generated the key (false: a conforming key was reused).
    pub generated: bool,
    /// True when the attestation certificate carries the slot's public key.
    pub key_in_attestation: bool,
}

fn one_card<'a>(cards: &'a [Box<dyn PivCard + 'a>]) -> Result<&'a dyn PivCard, String> {
    match cards {
        [] => Err("no YubiKey PIV card answers; plug the YubiKey in".to_string()),
        [card] => Ok(card.as_ref()),
        _ => Err("more than one YubiKey is plugged in; leave only the one to enrol".to_string()),
    }
}

fn management_key_is_default(card: &dyn PivCard) -> Result<bool, String> {
    let (data, sw) = exchange(card, &super::apdu(0xF7, 0x00, SLOT_MANAGEMENT_KEY, &[]))
        .map_err(|e| e.to_string())?;
    if sw != SW_OK {
        return Err(format!(
            "the management key's metadata is unavailable (status {sw:04x}); enrol-piv needs firmware 5.3 or newer"
        ));
    }
    let items = tlvs(&data).ok_or("the management key's metadata is unreadable")?;
    Ok(items
        .iter()
        .find(|(t, _)| *t == 0x05)
        .is_some_and(|(_, v)| v.first().is_some_and(|b| *b != 0)))
}

fn fits_reuse(meta: &SlotMetadata) -> Option<String> {
    meta.unfit().or_else(|| {
        (!meta.generated).then(|| "slot 9d's key was imported, not born on the card".to_string())
    })
}

/// Enrol the 9d key (see the module doc). Errors are the operator's words.
pub fn enrol_piv(bus: &dyn PivBus, gen: &dyn PivKeyGen, store: &Store) -> Result<Enrolled, String> {
    let existing = {
        let cards = bus.cards().map_err(|e| e.to_string())?;
        let card = one_card(&cards)?;
        select(card).map_err(|e| e.to_string())?;
        match slot_metadata(card, SLOT_KEY_MANAGEMENT).map_err(|e| e.to_string())? {
            Some(meta) => match fits_reuse(&meta) {
                None => Some(meta),
                Some(why) => {
                    return Err(format!(
                        "slot 9d already holds a key ({why}); enrol-piv never overwrites a key. If that key is unused, \
                         replace it yourself with `ykman piv keys generate --algorithm ECCP256 --pin-policy NEVER \
                         --touch-policy NEVER 9d -` and rerun enrol-piv to record it"
                    ))
                }
            },
            None => {
                if !management_key_is_default(card)? {
                    return Err(
                        "the PIV management key is not the factory default; enrol-piv uses only the default key and \
                         never changes it. Generate the key yourself with `ykman piv keys generate --algorithm ECCP256 \
                         --pin-policy NEVER --touch-policy NEVER 9d -` (it asks for your key), then rerun enrol-piv to \
                         record it"
                            .to_string(),
                    );
                }
                None
            }
        }
        // The card handles drop here, before ykman opens the card.
    };
    let generated = existing.is_none();
    if generated {
        gen.generate()?;
    }
    let cards = bus.cards().map_err(|e| e.to_string())?;
    let card = one_card(&cards)?;
    select(card).map_err(|e| e.to_string())?;
    let meta = slot_metadata(card, SLOT_KEY_MANAGEMENT)
        .map_err(|e| e.to_string())?
        .ok_or("slot 9d is still empty after the key generation")?;
    if let Some(why) = fits_reuse(&meta) {
        return Err(format!("the generated key does not fit: {why}"));
    }
    let attestation = read_attestation(card)?;
    let intermediate = read_intermediate(card)?;
    let key_in_attestation = attestation
        .windows(POINT_LEN)
        .any(|w| w == meta.public.as_slice());
    let record = json!({
        "version": 1,
        "slot": "9d",
        "algorithm": "ECCP256",
        "pin_policy": policy_word(meta.pin_policy, true),
        "touch_policy": policy_word(meta.touch_policy, false),
        "origin": "generated",
        "public_key_sha256": hex(&fingerprint(&meta.public)),
        "attestation_der": hex(&attestation),
        "intermediate_der": hex(&intermediate),
        "key_in_attestation": key_in_attestation,
        "generated_by_enrol": generated,
        "enrolled_at": now_secs(),
    });
    store
        .write_json(ENROLMENT_FILE, &record)
        .map_err(|e| e.to_string())?;
    Ok(Enrolled {
        generated,
        key_in_attestation,
    })
}

fn read_attestation(card: &dyn PivCard) -> Result<Vec<u8>, String> {
    let (data, sw) = exchange(
        card,
        &super::apdu(INS_ATTEST, SLOT_KEY_MANAGEMENT, 0x00, &[]),
    )
    .map_err(|e| e.to_string())?;
    if sw != SW_OK || data.is_empty() {
        return Err(format!(
            "the YubiKey gave no attestation for slot 9d (status {sw:04x})"
        ));
    }
    Ok(data.to_vec())
}

fn read_intermediate(card: &dyn PivCard) -> Result<Vec<u8>, String> {
    let body = [0x5C, 0x03, 0x5F, 0xFF, 0x01];
    let (data, sw) =
        exchange(card, &super::apdu(INS_GET_DATA, 0x3F, 0xFF, &body)).map_err(|e| e.to_string())?;
    let bad = || format!("the YubiKey's f9 certificate is unreadable (status {sw:04x})");
    if sw == SW_FILE_NOT_FOUND {
        return Err(
            "the YubiKey holds no f9 attestation certificate (GET DATA 5FFF01: status 6a82), so the key cannot be \
             proven born on the card; nothing was recorded"
                .to_string(),
        );
    }
    if sw != SW_OK {
        return Err(bad());
    }
    let outer = tlvs(&data).ok_or_else(bad)?;
    let object = outer
        .iter()
        .find(|(t, _)| *t == 0x53)
        .map(|(_, v)| *v)
        .ok_or_else(bad)?;
    let inner = tlvs(object).ok_or_else(bad)?;
    inner
        .iter()
        .find(|(t, _)| *t == 0x70)
        .map(|(_, v)| v.to_vec())
        .ok_or_else(bad)
}

/// What `custody doctor` read: one line per fact (labels only: no key, no fingerprint, no serial) and whether the
/// helper could serve sealed under `yk-piv` (or seal under it, when nothing is sealed yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub lines: Vec<String>,
    pub ok: bool,
}

fn algorithm_word(id: u8) -> String {
    match id {
        ALG_ECCP256 => "ECCP256".to_string(),
        0x14 => "ECCP384".to_string(),
        0x06 => "RSA1024".to_string(),
        0x07 => "RSA2048".to_string(),
        0x05 => "RSA3072".to_string(),
        0x16 => "RSA4096".to_string(),
        0xE0 => "ED25519".to_string(),
        0xE1 => "X25519".to_string(),
        other => format!("{other:#04x}"),
    }
}

/// Read the card and the envelope, never running an ECDH or writing anything.
pub fn doctor(bus: &dyn PivBus, store: &Store) -> DoctorReport {
    let mut lines = Vec::new();
    let mut ok = true;
    let envelope = match store.sealed_reference() {
        Ok(envelope) => envelope,
        Err(err) => {
            lines.push(format!("envelope: unreadable ({err})"));
            ok = false;
            None
        }
    };
    let wanted = envelope
        .as_ref()
        .filter(|(sealer, _)| sealer == SealerKind::YkPiv.word())
        .and_then(|(_, reference)| Reference::parse(reference));
    let mut matched = false;
    match bus.cards() {
        Err(err) => {
            lines.push(format!("card: absent ({err})"));
            ok = false;
        }
        Ok(cards) if cards.is_empty() => {
            lines.push("card: absent (no YubiKey PIV card answers)".to_string());
            ok = false;
        }
        Ok(cards) => {
            let n = cards.len();
            lines.push(if n == 1 {
                "card: 1 YubiKey PIV card answers".to_string()
            } else {
                format!("card: {n} YubiKey PIV cards answer")
            });
            for card in &cards {
                let card = card.as_ref();
                let meta = select(card).and_then(|()| slot_metadata(card, SLOT_KEY_MANAGEMENT));
                match meta {
                    Err(err) => {
                        lines.push(format!("slot 9d: unreadable ({err})"));
                        ok = false;
                    }
                    Ok(None) => {
                        lines.push(
                            "slot 9d: empty (run `vulpine-reach custody enrol-piv`)".to_string(),
                        );
                        ok = false;
                    }
                    Ok(Some(meta)) => {
                        lines.push(format!(
                            "slot 9d: {} pin={} touch={} origin={}",
                            algorithm_word(meta.algorithm),
                            policy_word(meta.pin_policy, true),
                            policy_word(meta.touch_policy, false),
                            if meta.generated {
                                "generated"
                            } else {
                                "imported"
                            }
                        ));
                        if let Some(why) = fits_reuse(&meta) {
                            lines.push(format!("slot 9d: unfit for yk-piv ({why})"));
                            ok = false;
                        }
                        if wanted
                            .as_ref()
                            .is_some_and(|r| r.fingerprint == fingerprint(&meta.public))
                        {
                            matched = true;
                        }
                    }
                }
                if let Ok(default) = management_key_is_default(card) {
                    lines.push(format!(
                        "management key: {}",
                        if default {
                            "factory default (enrol-piv may generate 9d)"
                        } else {
                            "changed (enrol-piv only records an existing 9d key)"
                        }
                    ));
                }
            }
        }
    }
    match &envelope {
        None => lines.push(
            "envelope: none (not sealed; `vulpine-reach seal --sealer yk-piv` seals a fresh key)"
                .to_string(),
        ),
        Some((sealer, _)) if sealer != SealerKind::YkPiv.word() => {
            lines.push(format!("envelope: sealed under {sealer}, not yk-piv"));
            ok = false;
        }
        Some(_) if wanted.is_none() => {
            lines
                .push("envelope: sealed under yk-piv, but its reference is unreadable".to_string());
            ok = false;
        }
        Some(_) if matched => {
            lines.push("envelope: sealed under yk-piv; this card's 9d key matches it".to_string())
        }
        Some(_) => {
            lines.push(
                "envelope: sealed under yk-piv; the 9d key here does not match it (another YubiKey, or the slot regenerated)"
                    .to_string(),
            );
            ok = false;
        }
    }
    if envelope.is_some() && store.dir().join(SECRET_FILE).exists() {
        lines.push("secret.key: a plain key sits beside the envelope (serve refuses)".to_string());
        ok = false;
    }
    lines.push(if store.dir().join(ENROLMENT_FILE).exists() {
        format!("enrollment: recorded in {ENROLMENT_FILE}")
    } else {
        "enrollment: not recorded (run `vulpine-reach custody enrol-piv --yes`)".to_string()
    });
    DoctorReport { lines, ok }
}
