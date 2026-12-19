//! Hardware key custody over the smart-card interface: the `yk-piv` sealer.
//!
//! Why PIV: `yk-hmac` reaches the YubiKey's OTP HID interface, which macOS gates behind Input Monitoring; on a YubiKey 5
//! series card (firmware 5.7) `ykman otp calculate` can fail with "Failed opening device" over ssh and at the
//! console alike, while the CCID (smart-card) interface answers. PIV over PC/SC needs no privacy grant,
//! so a launchd helper can use it.
//!
//! **Seal:** read the 9d (KEY MANAGEMENT) slot's public key with GET METADATA, make a fresh ephemeral P-256 key on the
//! host, and ECDH it with the card's public key (ring). The 32-byte shared secret is the sealer's secret, which the
//! envelope's HKDF-SHA256 turns into the wrapping key ([`crate::custody`]). The reference stored in the envelope is
//! serial-free: a format byte, the slot id, the algorithm, the SHA-256 fingerprint of the card's public key and the
//! ephemeral public key. **Unseal:** find the card whose 9d key has that fingerprint and ask it for the ECDH with the
//! stored ephemeral key (GENERAL AUTHENTICATE). No card: [`CustodyError::Absent`] (exit 78, the kill switch). Only
//! other cards, or the slot regenerated: [`CustodyError::WrongKey`], and the card is never asked.
//!
//! **The trade-off, plainly:** the 9d key is generated with PIN policy NEVER and touch policy NEVER, because a launchd
//! helper cannot answer a PIN prompt or a touch. Anyone holding the plugged-in YubiKey can therefore run the ECDH
//! without a PIN; the protection is that the private key never leaves the card (no copy of the disk, no backup and
//! no other card unseals the key), and pulling the card is the kill switch. The enrollment records the slot's
//! attestation (the f9 chain to Yubico's root) so the key is proven born on the card.
//!
//! The card is reached through [`PivBus`] and [`PivCard`] (raw APDUs), so the tests drive a fake card; on macOS the
//! real bus is PC/SC (`pcsc`, the system's PCSC.framework). No CLI does PIV ECDH (`ykman` has no such verb), so
//! the seal and unseal path is pure Rust; only the enrollment's key generation runs `ykman` (see `enrol`).

use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use zeroize::Zeroizing;

use crate::custody::{CustodyError, Sealer, SealerKind, Secret, SEALED_FILE};
use crate::pairing::StoreError;

#[path = "custody_piv_enrol.rs"]
mod enrol;
pub use enrol::{
    doctor, enrol_piv, enrol_plan, DoctorReport, Enrolled, PivKeyGen, YkmanKeyGen, ENROLMENT_FILE,
};

#[path = "custody_piv_attest.rs"]
mod piv_attest;
pub use piv_attest::{plain as attest_error, PivAttester, BUILTIN_PIV, STATEMENT_LEN};

/// The PIV applet's AID.
pub(crate) const PIV_AID: [u8; 5] = [0xA0, 0x00, 0x00, 0x03, 0x08];
/// The KEY MANAGEMENT slot, the one PIV meant for key agreement.
pub const SLOT_KEY_MANAGEMENT: u8 = 0x9D;
/// The PIV management key's slot (GET METADATA reports whether it is still the factory default).
pub(crate) const SLOT_MANAGEMENT_KEY: u8 = 0x9B;
/// PIV's algorithm id for ECC P-256.
pub(crate) const ALG_ECCP256: u8 = 0x11;
/// PIN policy NEVER and touch policy NEVER (Yubico's values; DEFAULT is 0).
pub(crate) const PIN_NEVER: u8 = 0x01;
pub(crate) const TOUCH_NEVER: u8 = 0x01;
/// An uncompressed P-256 point.
pub(crate) const POINT_LEN: usize = 65;
pub(crate) const FINGERPRINT_LEN: usize = 32;
const REFERENCE_FORMAT: u8 = 1;

const INS_SELECT: u8 = 0xA4;
const INS_GET_RESPONSE: u8 = 0xC0;
const INS_GET_METADATA: u8 = 0xF7;
pub(crate) const INS_ATTEST: u8 = 0xF9;
pub(crate) const INS_GET_DATA: u8 = 0xCB;
// Status words as yubikit 5.9.0 (`yubikit/core/smartcard`, `SW`) names them, and as a firmware 5.7 card answers.
pub(crate) const SW_OK: u16 = 0x9000;
/// REFERENCE DATA NOT FOUND: what a real card answers to GET METADATA (and GET ATTESTATION) for an empty key slot
/// (ykman's `_list_keys` skips a slot on exactly this; a YubiKey 5 series card, firmware 5.7, answers it).
const SW_REFERENCE_NOT_FOUND: u16 = 0x6A88;
/// FILE NOT FOUND: an absent data object (GET DATA). Also read as an empty slot by GET METADATA, the code this crate
/// first expected there, so a card that answers it keeps working.
pub(crate) const SW_FILE_NOT_FOUND: u16 = 0x6A82;
/// INCORRECT PARAMETERS: GENERAL AUTHENTICATE with no key in the slot (yubikit's `_use_private_key`: "No key?").
const SW_INCORRECT_PARAMETERS: u16 = 0x6A80;
const SW_SECURITY: u16 = 0x6982;
const SW_INS_UNSUPPORTED: u16 = 0x6D00;

/// One smart card: an APDU in, the answer's data and its two status bytes out. An `Err` is a transport failure
/// (the card went away mid-exchange), never a status word.
pub trait PivCard {
    fn transmit(&self, apdu: &[u8]) -> Result<Vec<u8>, String>;
}

/// The YubiKeys plugged in now. An empty list means none (pulled); an `Err` means the smart-card service itself did
/// not answer.
pub trait PivBus {
    fn cards(&self) -> Result<Vec<Box<dyn PivCard + '_>>, CustodyError>;
}

/// One exchange, following SW 61xx with GET RESPONSE; returns the data and the final status word.
pub(crate) fn exchange(
    card: &dyn PivCard,
    apdu: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, u16), CustodyError> {
    let gone = |why: String| CustodyError::Absent(format!("the YubiKey stopped answering ({why})"));
    let mut data = Zeroizing::new(Vec::new());
    let mut answer = Zeroizing::new(card.transmit(apdu).map_err(gone)?);
    for _ in 0..64 {
        let Some(split) = answer.len().checked_sub(2) else {
            return Err(CustodyError::Absent(
                "the YubiKey sent a short answer".to_string(),
            ));
        };
        let sw = u16::from_be_bytes([answer[split], answer[split + 1]]);
        data.extend_from_slice(&answer[..split]);
        if sw >> 8 != 0x61 {
            return Ok((data, sw));
        }
        let more = [0x00, INS_GET_RESPONSE, 0x00, 0x00, 0x00];
        answer = Zeroizing::new(card.transmit(&more).map_err(gone)?);
    }
    Err(CustodyError::Absent(
        "the YubiKey's answer never ended".to_string(),
    ))
}

/// A short APDU: header, Lc and the body when there is one, and Le 00 (as yubikit sends them).
pub(crate) fn apdu(ins: u8, p1: u8, p2: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, ins, p1, p2];
    if !body.is_empty() {
        out.push(body.len() as u8);
        out.extend_from_slice(body);
    }
    out.push(0x00);
    out
}

/// BER-TLV with one-byte tags (every tag PIV's metadata, authenticate and data objects use); None when malformed.
pub(crate) fn tlvs(mut bytes: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while let Some((&tag, rest)) = bytes.split_first() {
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = match first {
            0..=0x7F => (usize::from(first), rest),
            0x81 => (usize::from(*rest.first()?), &rest[1..]),
            0x82 => (
                usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?])),
                &rest[2..],
            ),
            _ => return None,
        };
        if rest.len() < len {
            return None;
        }
        out.push((tag, &rest[..len]));
        bytes = &rest[len..];
    }
    Some(out)
}

fn find<'a>(items: &[(u8, &'a [u8])], tag: u8) -> Option<&'a [u8]> {
    items.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v)
}

/// SHA-256 of a public key.
pub(crate) fn fingerprint(public: &[u8]) -> [u8; FINGERPRINT_LEN] {
    let mut out = [0u8; FINGERPRINT_LEN];
    out.copy_from_slice(digest(&SHA256, public).as_ref());
    out
}

pub(crate) fn select(card: &dyn PivCard) -> Result<(), CustodyError> {
    match exchange(card, &apdu(INS_SELECT, 0x04, 0x00, &PIV_AID))? {
        (_, SW_OK) => Ok(()),
        (_, sw) => Err(CustodyError::Absent(format!(
            "the YubiKey's PIV application did not answer (status {sw:04x})"
        ))),
    }
}

/// What GET METADATA says about a key slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SlotMetadata {
    pub algorithm: u8,
    pub pin_policy: u8,
    pub touch_policy: u8,
    pub generated: bool,
    /// The uncompressed point for an EC key; empty for anything else.
    pub public: Vec<u8>,
}

impl SlotMetadata {
    /// Why this slot cannot serve `yk-piv`, if it cannot.
    pub fn unfit(&self) -> Option<String> {
        if self.algorithm != ALG_ECCP256 || self.public.len() != POINT_LEN {
            return Some(format!(
                "slot 9d holds a key of algorithm {:#04x}, not ECC P-256",
                self.algorithm
            ));
        }
        if self.pin_policy != PIN_NEVER {
            return Some(format!(
                "slot 9d's key has PIN policy {}, not never: a launchd helper cannot type a PIN",
                policy_word(self.pin_policy, true)
            ));
        }
        if !matches!(self.touch_policy, 0 | TOUCH_NEVER) {
            return Some(format!(
                "slot 9d's key has touch policy {}, not never: a launchd helper cannot touch the key",
                policy_word(self.touch_policy, false)
            ));
        }
        None
    }
}

pub(crate) fn policy_word(value: u8, pin: bool) -> &'static str {
    match (pin, value) {
        (_, 0) => "default",
        (_, 1) => "never",
        (true, 2) => "once",
        (true, 3) => "always",
        (true, 4) => "match-once",
        (true, 5) => "match-always",
        (false, 2) => "always",
        (false, 3) => "cached",
        _ => "unknown",
    }
}

/// GET METADATA for a key slot: None when the slot is empty.
pub(crate) fn slot_metadata(
    card: &dyn PivCard,
    slot: u8,
) -> Result<Option<SlotMetadata>, CustodyError> {
    let (data, sw) = exchange(card, &apdu(INS_GET_METADATA, 0x00, slot, &[]))?;
    match sw {
        SW_OK => {}
        SW_REFERENCE_NOT_FOUND | SW_FILE_NOT_FOUND => return Ok(None),
        SW_INS_UNSUPPORTED => {
            return Err(CustodyError::Absent(
                "the YubiKey's firmware is older than 5.3 (no PIV metadata)".to_string(),
            ))
        }
        sw => {
            return Err(CustodyError::Absent(format!(
                "the YubiKey refused GET METADATA (status {sw:04x})"
            )))
        }
    }
    let bad = || CustodyError::Absent("the YubiKey's slot metadata is unreadable".to_string());
    let items = tlvs(&data).ok_or_else(bad)?;
    let algorithm = *find(&items, 0x01).and_then(|v| v.first()).ok_or_else(bad)?;
    let policy = find(&items, 0x02)
        .filter(|v| v.len() == 2)
        .ok_or_else(bad)?;
    let generated = find(&items, 0x03).and_then(|v| v.first()) == Some(&1);
    let public = find(&items, 0x04)
        .and_then(tlvs)
        .and_then(|inner| find(&inner, 0x86).map(<[u8]>::to_vec))
        .unwrap_or_default();
    Ok(Some(SlotMetadata {
        algorithm,
        pin_policy: policy[0],
        touch_policy: policy[1],
        generated,
        public,
    }))
}

/// GENERAL AUTHENTICATE as ECDH: `7C { 82 (empty), 85 <peer point> }` for slot `slot` with P-256.
pub(crate) fn ecdh_apdu(slot: u8, peer: &[u8]) -> Vec<u8> {
    let mut inner = vec![0x82, 0x00, 0x85, peer.len() as u8];
    inner.extend_from_slice(peer);
    let mut body = vec![0x7C, inner.len() as u8];
    body.extend_from_slice(&inner);
    apdu(0x87, ALG_ECCP256, slot, &body)
}

fn card_ecdh(card: &dyn PivCard, slot: u8, peer: &[u8]) -> Result<Secret, CustodyError> {
    let (data, sw) = exchange(card, &ecdh_apdu(slot, peer))?;
    match sw {
        SW_OK => {}
        SW_SECURITY => {
            return Err(CustodyError::Absent(
                "the YubiKey wants its PIN for slot 9d (its PIN policy is not never)".to_string(),
            ))
        }
        SW_INCORRECT_PARAMETERS | SW_REFERENCE_NOT_FOUND => {
            return Err(CustodyError::Absent(format!(
                "the YubiKey has no key in slot 9d for the key agreement (status {sw:04x})"
            )))
        }
        sw => {
            return Err(CustodyError::Absent(format!(
                "the YubiKey refused the key agreement (status {sw:04x})"
            )))
        }
    }
    let bad = || CustodyError::Absent("the YubiKey's key agreement is unreadable".to_string());
    let outer = tlvs(&data).ok_or_else(bad)?;
    let inner = tlvs(find(&outer, 0x7C).ok_or_else(bad)?).ok_or_else(bad)?;
    let secret = find(&inner, 0x82)
        .filter(|s| s.len() == 32)
        .ok_or_else(bad)?;
    Ok(Zeroizing::new(secret.to_vec()))
}

/// The envelope's reference for `yk-piv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reference {
    pub slot: u8,
    pub algorithm: u8,
    pub fingerprint: [u8; FINGERPRINT_LEN],
    pub ephemeral: Vec<u8>,
}

impl Reference {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![REFERENCE_FORMAT, self.slot, self.algorithm];
        out.extend_from_slice(&self.fingerprint);
        out.extend_from_slice(&self.ephemeral);
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Reference> {
        if bytes.len() != 3 + FINGERPRINT_LEN + POINT_LEN
            || bytes[0] != REFERENCE_FORMAT
            || bytes[1] != SLOT_KEY_MANAGEMENT
            || bytes[2] != ALG_ECCP256
            || bytes[3 + FINGERPRINT_LEN] != 0x04
        {
            return None;
        }
        let mut fingerprint = [0u8; FINGERPRINT_LEN];
        fingerprint.copy_from_slice(&bytes[3..3 + FINGERPRINT_LEN]);
        Some(Reference {
            slot: bytes[1],
            algorithm: bytes[2],
            fingerprint,
            ephemeral: bytes[3 + FINGERPRINT_LEN..].to_vec(),
        })
    }
}

/// The `yk-piv` sealer.
pub struct YkPiv {
    bus: Box<dyn PivBus>,
}

impl YkPiv {
    /// The sealer over this machine's smart-card readers.
    pub fn system() -> Self {
        Self::with_bus(Box::new(SystemBus))
    }

    pub fn with_bus(bus: Box<dyn PivBus>) -> Self {
        Self { bus }
    }
}

impl Sealer for YkPiv {
    fn word(&self) -> &'static str {
        SealerKind::YkPiv.word()
    }

    fn enroll(&self) -> Result<(Vec<u8>, Secret), CustodyError> {
        let cards = self.bus.cards()?;
        let card = match cards.as_slice() {
            [] => return Err(no_card()),
            [card] => card.as_ref(),
            _ => {
                return Err(CustodyError::Absent(
                    "more than one YubiKey is plugged in; leave only the one to seal under"
                        .to_string(),
                ))
            }
        };
        select(card)?;
        let meta = slot_metadata(card, SLOT_KEY_MANAGEMENT)?.ok_or_else(|| {
            CustodyError::Absent(
                "slot 9d holds no key; run `vulpine-reach custody enrol-piv` first".to_string(),
            )
        })?;
        if let Some(why) = meta.unfit() {
            return Err(CustodyError::Absent(why));
        }
        let rng = SystemRandom::new();
        let failed = || CustodyError::Absent("the host's key agreement failed".to_string());
        let ephemeral = EphemeralPrivateKey::generate(&ECDH_P256, &rng).map_err(|_| failed())?;
        let ephemeral_public = ephemeral.compute_public_key().map_err(|_| failed())?;
        let peer = UnparsedPublicKey::new(&ECDH_P256, meta.public.as_slice());
        let secret = agree_ephemeral(ephemeral, &peer, |shared| Zeroizing::new(shared.to_vec()))
            .map_err(|_| failed())?;
        let reference = Reference {
            slot: SLOT_KEY_MANAGEMENT,
            algorithm: ALG_ECCP256,
            fingerprint: fingerprint(&meta.public),
            ephemeral: ephemeral_public.as_ref().to_vec(),
        };
        Ok((reference.to_bytes(), secret))
    }

    fn recover(&self, reference: &[u8]) -> Result<Secret, CustodyError> {
        let reference = Reference::parse(reference)
            .ok_or(CustodyError::Store(StoreError::Corrupt(SEALED_FILE)))?;
        let cards = self.bus.cards()?;
        let mut answered = false;
        let mut last = None;
        for card in &cards {
            let card = card.as_ref();
            let meta = match select(card).and_then(|()| slot_metadata(card, reference.slot)) {
                Ok(meta) => meta,
                Err(err) => {
                    last = Some(err);
                    continue;
                }
            };
            answered = true;
            let Some(meta) = meta else { continue };
            if fingerprint(&meta.public) == reference.fingerprint {
                return card_ecdh(card, reference.slot, &reference.ephemeral);
            }
        }
        if answered {
            Err(CustodyError::WrongKey)
        } else {
            Err(last.unwrap_or_else(no_card))
        }
    }
}

fn no_card() -> CustodyError {
    CustodyError::Absent("no YubiKey PIV card answers (pulled?)".to_string())
}

/// This machine's readers: PC/SC through macOS's PCSC.framework.
pub struct SystemBus;

#[cfg(all(target_os = "macos", feature = "piv"))]
impl PivBus for SystemBus {
    fn cards(&self) -> Result<Vec<Box<dyn PivCard + '_>>, CustodyError> {
        let ctx = pcsc::Context::establish(pcsc::Scope::User).map_err(|err| {
            CustodyError::Absent(format!("the smart-card service did not answer ({err})"))
        })?;
        let len = match ctx.list_readers_len() {
            Ok(len) => len,
            Err(pcsc::Error::NoReadersAvailable) => return Ok(Vec::new()),
            Err(err) => {
                return Err(CustodyError::Absent(format!(
                    "the smart-card readers could not be listed ({err})"
                )))
            }
        };
        let mut names = vec![0u8; len];
        let readers = match ctx.list_readers(&mut names) {
            Ok(readers) => readers,
            Err(pcsc::Error::NoReadersAvailable) => return Ok(Vec::new()),
            Err(err) => {
                return Err(CustodyError::Absent(format!(
                    "the smart-card readers could not be listed ({err})"
                )))
            }
        };
        let mut out: Vec<Box<dyn PivCard>> = Vec::new();
        for reader in readers {
            // A YubiKey's CCID reader names it ("Yubico YubiKey OTP+FIDO+CCID"); other readers are left alone.
            if !reader.to_string_lossy().contains("Yubi") {
                continue;
            }
            if let Ok(card) = ctx.connect(reader, pcsc::ShareMode::Shared, pcsc::Protocols::ANY) {
                out.push(Box::new(PcscCard(card)));
            }
        }
        Ok(out)
    }
}

#[cfg(all(target_os = "macos", feature = "piv"))]
struct PcscCard(pcsc::Card);

#[cfg(all(target_os = "macos", feature = "piv"))]
impl PivCard for PcscCard {
    fn transmit(&self, apdu: &[u8]) -> Result<Vec<u8>, String> {
        let mut buf = Zeroizing::new(vec![0u8; pcsc::MAX_BUFFER_SIZE_EXTENDED]);
        self.0
            .transmit(apdu, &mut buf)
            .map(<[u8]>::to_vec)
            .map_err(|err| err.to_string())
    }
}

#[cfg(not(all(target_os = "macos", feature = "piv")))]
impl PivBus for SystemBus {
    fn cards(&self) -> Result<Vec<Box<dyn PivCard + '_>>, CustodyError> {
        Err(CustodyError::Unavailable(
            "the yk-piv sealer is built for macOS's PC/SC only (the `piv` feature, on by default); use --sealer yk-hmac here",
        ))
    }
}

#[cfg(test)]
#[path = "custody_piv_tests.rs"]
mod tests;
