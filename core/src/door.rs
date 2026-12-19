//! The door hello: how a client that has no carrier key of its own proves a paired key to a
//! door. The wire contract is the `vulpine/door/1` door hello.
//!
//! A door ends a transport a browser can open (WebTransport, WebRTC). That transport proves the door to the client
//! and nothing about the client, so the session's first stream carries three frames before any protocol byte:
//!
//! 1. the door sends a [`Challenge`]: a fresh nonce and the fingerprint of the certificate it serves;
//! 2. the client sends an [`Answer`]: its key, the protocol it wants by its short word, and a proof over
//!    [`statement`];
//! 3. the door sends a [`Verdict`]: admitted, or a close code ([`crate::close`]) and a word.
//!
//! Each frame is one `len32` frame ([`crate::frame`]) of fixed binary fields, so a browser needs no parser beyond a
//! `DataView`. The statement opens with a fixed domain line, so a signature over it is good for nothing else.
//!
//! This module is the frames and the bytes that are signed. `proves` (feature `attest`) is the door's check of an
//! Ed25519 proof; `offer`, `rule` and `knock` (feature `session`) run the exchange over a seam pipe. Nothing here
//! opens a socket, and a proof is never formatted: [`Answer`]'s `Debug` prints the protocol and the proof's kind.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::PeerId;

/// The hello's version, the first byte of every frame.
pub const VERSION: u8 = 1;
/// The first bytes of every statement.
pub const DOMAIN: &[u8] = b"vulpine-reach-door-v1\0";
/// A challenge's nonce.
pub const NONCE_BYTES: usize = 32;
/// A certificate fingerprint: the SHA-256 of the certificate's DER bytes.
pub const FINGERPRINT_BYTES: usize = 32;
/// The largest hello frame a side reads. A passkey assertion (the `webauthn` proof) fits under it.
pub const FRAME_MAX: usize = 4096;
/// The longest protocol word, service name or verdict word.
pub const WORD_MAX: usize = 64;

/// The door kinds a config may name (`[reach] doors`).
pub mod kind {
    /// WebTransport over HTTP/3.
    pub const WEBTRANSPORT: &str = "webtransport";
    /// WebRTC data channels, with no signaling server.
    pub const WEBRTC: &str = "webrtc";
    /// Every word a config may name.
    pub const ALL: [&str; 2] = [WEBTRANSPORT, WEBRTC];
}

/// The proof kinds an answer may carry.
pub mod proof {
    /// An Ed25519 signature over the statement, by the key the answer names. 64 bytes.
    pub const ED25519: u8 = 1;
    /// A WebAuthn assertion whose client data carries the statement's SHA-256 ([`crate::passkey::Assertion`]),
    /// for a row that holds a passkey.
    pub const WEBAUTHN: u8 = 2;
}

/// Why a hello frame was refused, or the exchange failed. The word names what was wrong, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloError {
    /// The frame's first byte is not [`VERSION`].
    Version,
    /// The frame is cut short, has bytes left over, or holds a word that is not plain ASCII.
    Shape,
    /// The challenge names a certificate the client did not pin.
    Fingerprint,
    /// The stream failed or ended inside the exchange (the carrier's own words).
    Stream(String),
}

impl HelloError {
    pub fn as_str(&self) -> &'static str {
        match self {
            HelloError::Version => "bad_version",
            HelloError::Shape => "bad_shape",
            HelloError::Fingerprint => "unpinned_door",
            HelloError::Stream(_) => "stream",
        }
    }
}

impl fmt::Display for HelloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HelloError::Stream(detail) => write!(f, "door hello: {detail}"),
            other => write!(f, "door hello: {}", other.as_str()),
        }
    }
}

impl std::error::Error for HelloError {}

/// A word on the wire: 0 to [`WORD_MAX`] bytes of printable ASCII with no space.
fn word_ok(word: &str) -> bool {
    word.len() <= WORD_MAX && word.bytes().all(|b| b.is_ascii_graphic())
}

/// A cursor over a frame's bytes.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn open(frame: &'a [u8]) -> Result<Self, HelloError> {
        match frame.split_first() {
            Some((&VERSION, rest)) => Ok(Fields(rest)),
            Some(_) => Err(HelloError::Version),
            None => Err(HelloError::Shape),
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], HelloError> {
        if self.0.len() < len {
            return Err(HelloError::Shape);
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, HelloError> {
        Ok(self.take(1)?[0])
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], HelloError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| HelloError::Shape)
    }

    fn word(&mut self) -> Result<String, HelloError> {
        let len = usize::from(self.byte()?);
        let text = std::str::from_utf8(self.take(len)?).map_err(|_| HelloError::Shape)?;
        if word_ok(text) {
            Ok(text.to_string())
        } else {
            Err(HelloError::Shape)
        }
    }

    fn close(self) -> Result<(), HelloError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(HelloError::Shape)
        }
    }
}

fn push_word(out: &mut Vec<u8>, word: &str) {
    // A word is checked to be at most WORD_MAX bytes before it is written, so its length fits one byte.
    out.push(word.len().min(WORD_MAX) as u8);
    out.extend_from_slice(&word.as_bytes()[..word.len().min(WORD_MAX)]);
}

/// What a door sends first: a nonce it has never used, and the certificate it serves.
#[derive(Clone, PartialEq, Eq)]
pub struct Challenge {
    pub nonce: [u8; NONCE_BYTES],
    /// The SHA-256 of the DER certificate this door presents. A client that pinned a hash checks it is this one; a
    /// client that can read the certificate it was served checks that too.
    pub fingerprint: [u8; FINGERPRINT_BYTES],
}

impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Challenge")
    }
}

impl Challenge {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + NONCE_BYTES + FINGERPRINT_BYTES);
        out.push(VERSION);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.fingerprint);
        out
    }

    pub fn decode(frame: &[u8]) -> Result<Self, HelloError> {
        let mut fields = Fields::open(frame)?;
        let challenge = Challenge {
            nonce: fields.array()?,
            fingerprint: fields.array()?,
        };
        fields.close()?;
        Ok(challenge)
    }
}

/// What the client answers: the key it claims, the protocol it wants and its proof.
#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    pub peer: PeerId,
    /// The protocol's short word ([`crate::alpn::ALL`]): `voice`, not the ALPN bytes.
    pub alpn: String,
    /// The service a bridged protocol names; empty for a protocol that has none.
    pub service: String,
    /// One of [`proof`]'s kinds.
    pub kind: u8,
    pub proof: Vec<u8>,
}

/// The protocol and the proof's kind. Never the proof, and the key only as [`PeerId`]'s short form.
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Answer({:?} wants {} with proof kind {})",
            self.peer, self.alpn, self.kind
        )
    }
}

impl Answer {
    /// None when a word is too long or not plain ASCII, or the proof is too long for its length field.
    pub fn encode(&self) -> Option<Vec<u8>> {
        let proof_len = u16::try_from(self.proof.len()).ok()?;
        if self.alpn.is_empty() || !word_ok(&self.alpn) || !word_ok(&self.service) {
            return None;
        }
        let mut out =
            Vec::with_capacity(40 + self.alpn.len() + self.service.len() + self.proof.len());
        out.push(VERSION);
        out.extend_from_slice(self.peer.as_bytes());
        out.push(self.kind);
        push_word(&mut out, &self.alpn);
        push_word(&mut out, &self.service);
        out.extend_from_slice(&proof_len.to_be_bytes());
        out.extend_from_slice(&self.proof);
        Some(out)
    }

    pub fn decode(frame: &[u8]) -> Result<Self, HelloError> {
        let mut fields = Fields::open(frame)?;
        let peer = PeerId::from_bytes(fields.array()?);
        let kind = fields.byte()?;
        let alpn = fields.word()?;
        let service = fields.word()?;
        let proof_len = usize::from(u16::from_be_bytes(fields.array()?));
        let proof = fields.take(proof_len)?.to_vec();
        fields.close()?;
        if alpn.is_empty() {
            return Err(HelloError::Shape);
        }
        Ok(Answer {
            peer,
            alpn,
            service,
            kind,
            proof,
        })
    }
}

/// What the door decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub admitted: bool,
    /// The close code ([`crate::close`]) the session then ends with; `DONE` when admitted.
    pub code: u32,
    /// One word: `ok`, or why not. Never a key.
    pub reason: String,
}

impl Verdict {
    pub fn admitted() -> Self {
        Verdict {
            admitted: true,
            code: crate::close::DONE,
            reason: "ok".to_string(),
        }
    }

    pub fn refused(code: u32, reason: &str) -> Self {
        Verdict {
            admitted: false,
            code,
            reason: reason.to_string(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(7 + self.reason.len());
        out.push(VERSION);
        out.push(u8::from(self.admitted));
        out.extend_from_slice(&self.code.to_be_bytes());
        push_word(&mut out, &self.reason);
        out
    }

    pub fn decode(frame: &[u8]) -> Result<Self, HelloError> {
        let mut fields = Fields::open(frame)?;
        let admitted = match fields.byte()? {
            0 => false,
            1 => true,
            _ => return Err(HelloError::Shape),
        };
        let code = u32::from_be_bytes(fields.array()?);
        let reason = fields.word()?;
        fields.close()?;
        Ok(Verdict {
            admitted,
            code,
            reason,
        })
    }
}

/// The bytes a proof covers: the domain line, the door's nonce and certificate fingerprint, the key that answers,
/// then the protocol word and the service, each behind one length byte.
///
/// The nonce makes it good for one hello, the fingerprint for one door, and the words for one protocol.
pub fn statement(challenge: &Challenge, peer: &PeerId, alpn: &str, service: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        DOMAIN.len() + NONCE_BYTES + FINGERPRINT_BYTES + 32 + 2 + alpn.len() + service.len(),
    );
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(&challenge.nonce);
    out.extend_from_slice(&challenge.fingerprint);
    out.extend_from_slice(peer.as_bytes());
    push_word(&mut out, alpn);
    push_word(&mut out, service);
    out
}

/// Whether `answer` proves its key for `challenge` with an Ed25519 signature. A `webauthn` proof needs the row's
/// passkey, so [`decide`] checks it.
#[cfg(feature = "attest")]
pub fn proves(challenge: &Challenge, answer: &Answer) -> bool {
    use ring::signature::{UnparsedPublicKey, ED25519};
    if answer.kind != proof::ED25519 {
        return false;
    }
    let statement = statement(challenge, &answer.peer, &answer.alpn, &answer.service);
    UnparsedPublicKey::new(&ED25519, answer.peer.as_bytes())
        .verify(&statement, &answer.proof)
        .is_ok()
}

/// Who may open which protocol through a door. The door proves the key; this decides, as [`crate::accept::admit`]
/// does for every carrier. It is asked only for a key whose proof held. A door holds no paired list of its own.
pub trait Admit: Send + Sync {
    fn admit(&self, peer: &PeerId, alpn: &[u8], service: &str) -> crate::accept::Admission;

    /// What `peer`'s row asks of a `webauthn` proof, when the row holds a passkey. The default has no
    /// passkey rows, so it takes no such proof.
    fn passkey(&self, _peer: &PeerId) -> Option<crate::passkey::Rule> {
        None
    }
}

impl<F> Admit for F
where
    F: Fn(&PeerId, &[u8], &str) -> crate::accept::Admission + Send + Sync,
{
    fn admit(&self, peer: &PeerId, alpn: &[u8], service: &str) -> crate::accept::Admission {
        self(peer, alpn, service)
    }
}

/// What a door decides for an answer: the protocol's ALPN when admitted, the verdict to send when not. `served`
/// is what this door serves; any other protocol is refused whatever the key's row grants. The proof is checked
/// first, so a client that holds no private key learns nothing about who is paired.
///
/// Either kind of proof stands alone: a signature under the key the answer names, or an assertion that carries
/// the key whose hash the answer names. Once the accept rule has admitted the key, the proof is held to its row:
/// a row that holds a passkey takes an assertion its passkey block agrees with and no signature; every other row
/// takes a signature and no assertion. A disagreement is answered `proof`.
#[cfg(feature = "attest")]
pub fn decide(
    admit: &dyn Admit,
    served: &[&'static [u8]],
    challenge: &Challenge,
    answer: &Answer,
) -> Result<&'static [u8], Verdict> {
    let unproved = || Verdict::refused(crate::close::REFUSED, "proof");
    // None: a signature. Some: an assertion, with the statement it was made for.
    let assertion = match answer.kind {
        proof::ED25519 if proves(challenge, answer) => None,
        proof::WEBAUTHN => {
            let statement = statement(challenge, &answer.peer, &answer.alpn, &answer.service);
            let assertion = crate::passkey::Assertion::decode(&answer.proof)
                .filter(|a| crate::passkey::proves(&answer.peer, &statement, a).is_ok())
                .ok_or_else(unproved)?;
            Some((statement, assertion))
        }
        _ => return Err(unproved()),
    };
    let Some(protocol) = crate::alpn::of_word(&answer.alpn).filter(|a| served.contains(a)) else {
        return Err(Verdict::refused(crate::close::REFUSED, "protocol"));
    };
    if let Some((code, reason)) = admit
        .admit(&answer.peer, protocol, &answer.service)
        .refusal()
    {
        return Err(Verdict::refused(
            code,
            std::str::from_utf8(reason).unwrap_or("refused"),
        ));
    }
    // The row and the proof agree. An assertion always needs the row's passkey; a signature needs the row to hold
    // none (pairing has no row yet, and is opened by a signature only).
    let pairing = protocol == crate::alpn::PAIR_ALPN;
    let agreed = match &assertion {
        Some((statement, assertion)) => {
            !pairing
                && admit
                    .passkey(&answer.peer)
                    .is_some_and(|rule| crate::passkey::agrees(&rule, statement, assertion).is_ok())
        }
        None => pairing || admit.passkey(&answer.peer).is_none(),
    };
    if agreed {
        Ok(protocol)
    } else {
        Err(unproved())
    }
}

/// The first bytes of a pins statement.
pub const PINS_DOMAIN: &[u8] = b"vulpine-reach-door-pins-v1\0";
/// The most certificates a pins list may name.
pub const PINS_MAX: usize = 4;

/// One certificate a door serves or will serve next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    /// The SHA-256 of the certificate's DER bytes.
    pub sha256: [u8; FINGERPRINT_BYTES],
    /// When the certificate stops being valid, unix seconds.
    pub not_after: u64,
}

/// The certificates a gateway's door serves, vouched for by the gateway's key.
///
/// A door's certificate is short-lived, so its hash changes. A paired client already holds the gateway's key, so
/// it takes a new list from any channel, checks the signature, and pins what the list names. The list is public:
/// it carries hashes and a port, never an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pins {
    pub gateway: PeerId,
    /// The door's UDP port.
    pub port: u16,
    /// The certificate served now, then the ones that follow it. One to [`PINS_MAX`].
    pub pins: Vec<Pin>,
}

impl Pins {
    /// The bytes the gateway's key signs: the domain line, the gateway's key, the port, how many pins, then each
    /// pin's hash and expiry. None when the list is empty or longer than [`PINS_MAX`].
    pub fn statement(&self) -> Option<Vec<u8>> {
        if self.pins.is_empty() || self.pins.len() > PINS_MAX {
            return None;
        }
        let mut out = Vec::with_capacity(PINS_DOMAIN.len() + 35 + self.pins.len() * 40);
        out.extend_from_slice(PINS_DOMAIN);
        out.extend_from_slice(self.gateway.as_bytes());
        out.extend_from_slice(&self.port.to_be_bytes());
        out.push(self.pins.len() as u8);
        for pin in &self.pins {
            out.extend_from_slice(&pin.sha256);
            out.extend_from_slice(&pin.not_after.to_be_bytes());
        }
        Some(out)
    }

    /// The hashes whose certificate is still valid at `now` (unix seconds): what a client pins.
    pub fn valid_at(&self, now: u64) -> Vec<[u8; FINGERPRINT_BYTES]> {
        self.pins
            .iter()
            .filter(|pin| pin.not_after > now)
            .map(|pin| pin.sha256)
            .collect()
    }

    /// Whether `signature` is the gateway's Ed25519 signature over this list.
    #[cfg(feature = "attest")]
    pub fn signed_by_gateway(&self, signature: &[u8]) -> bool {
        use ring::signature::{UnparsedPublicKey, ED25519};
        self.statement().is_some_and(|statement| {
            UnparsedPublicKey::new(&ED25519, self.gateway.as_bytes())
                .verify(&statement, signature)
                .is_ok()
        })
    }
}

/// The version of a [`PinsFile`].
pub const PINS_VERSION: u32 = 1;

/// One row of a [`PinsFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinRow {
    /// The certificate's SHA-256, 64 hex characters.
    pub sha256: String,
    pub not_after: u64,
}

/// A pins list as it travels: JSON with hex fields, and the gateway's signature over [`Pins::statement`]. Public:
/// anyone may read it, and only the gateway's key can have signed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinsFile {
    pub v: u32,
    pub gateway: String,
    pub port: u16,
    pub pins: Vec<PinRow>,
    /// The gateway's Ed25519 signature, 128 hex characters.
    pub signature: String,
}

impl PinsFile {
    pub fn new(pins: &Pins, signature: &[u8]) -> Self {
        PinsFile {
            v: PINS_VERSION,
            gateway: pins.gateway.to_string(),
            port: pins.port,
            pins: pins
                .pins
                .iter()
                .map(|pin| PinRow {
                    sha256: crate::hex::hex(&pin.sha256),
                    not_after: pin.not_after,
                })
                .collect(),
            signature: crate::hex::hex(signature),
        }
    }

    /// The list this file states; None for another version or a field that is not what it should be. Nothing is
    /// trusted yet.
    pub fn pins(&self) -> Option<Pins> {
        if self.v != PINS_VERSION || self.pins.is_empty() || self.pins.len() > PINS_MAX {
            return None;
        }
        let pins = self
            .pins
            .iter()
            .map(|row| {
                let sha256 =
                    <[u8; FINGERPRINT_BYTES]>::try_from(crate::hex::unhex(&row.sha256)?).ok()?;
                Some(Pin {
                    sha256,
                    not_after: row.not_after,
                })
            })
            .collect::<Option<Vec<Pin>>>()?;
        Some(Pins {
            gateway: self.gateway.parse().ok()?,
            port: self.port,
            pins,
        })
    }

    /// The list, when it names `gateway` and carries that gateway's signature: what a paired client pins.
    #[cfg(feature = "attest")]
    pub fn vouched(&self, gateway: &PeerId) -> Option<Pins> {
        let pins = self.pins()?;
        let signature = crate::hex::unhex(&self.signature)?;
        (&pins.gateway == gateway && pins.signed_by_gateway(&signature)).then_some(pins)
    }
}

#[cfg(feature = "session")]
mod exchange {
    use super::{Answer, Challenge, HelloError, Verdict, FINGERPRINT_BYTES, FRAME_MAX};
    use crate::frame::{read_len32, write_len32, FrameError};
    use crate::session::Pipe;
    use crate::PeerId;

    fn stream(err: FrameError) -> HelloError {
        HelloError::Stream(err.to_string())
    }

    async fn read(pipe: &mut Pipe) -> Result<Vec<u8>, HelloError> {
        read_len32(pipe.recv.as_mut(), FRAME_MAX)
            .await
            .map_err(stream)?
            .ok_or_else(|| HelloError::Stream("the stream ended inside the hello".to_string()))
    }

    async fn write(pipe: &mut Pipe, frame: &[u8]) -> Result<(), HelloError> {
        write_len32(pipe.send.as_mut(), frame, FRAME_MAX)
            .await
            .map_err(stream)
    }

    /// The door's first half: send `challenge` on the stream the door opened, and read the client's answer. The
    /// caller puts its own deadline around this; nothing here waits for ever on its own account.
    pub async fn offer(pipe: &mut Pipe, challenge: &Challenge) -> Result<Answer, HelloError> {
        write(pipe, &challenge.encode()).await?;
        Answer::decode(&read(pipe).await?)
    }

    /// The door's second half: send the verdict and finish the stream. The stream carries nothing after it.
    pub async fn rule(pipe: &mut Pipe, verdict: &Verdict) -> Result<(), HelloError> {
        write(pipe, &verdict.encode()).await?;
        pipe.send
            .finish()
            .map_err(|err| HelloError::Stream(err.to_string()))
    }

    /// The client's side, on the stream the door opened: read the challenge, check the door is one the client
    /// pinned, answer with a proof from `sign`, and read the verdict.
    ///
    /// `pinned` is asked whether the challenge's fingerprint is a certificate the client trusts for this door. A
    /// client that can read the certificate it was served compares it there. `sign` is handed the statement and
    /// returns the proof of kind `kind`.
    pub async fn knock<P, S>(
        pipe: &mut Pipe,
        peer: PeerId,
        alpn: &str,
        service: &str,
        kind: u8,
        pinned: P,
        sign: S,
    ) -> Result<Verdict, HelloError>
    where
        P: FnOnce(&[u8; FINGERPRINT_BYTES]) -> bool + Send,
        S: FnOnce(&[u8]) -> Vec<u8> + Send,
    {
        let challenge = Challenge::decode(&read(pipe).await?)?;
        if !pinned(&challenge.fingerprint) {
            return Err(HelloError::Fingerprint);
        }
        let proof = sign(&super::statement(&challenge, &peer, alpn, service));
        let answer = Answer {
            peer,
            alpn: alpn.to_string(),
            service: service.to_string(),
            kind,
            proof,
        };
        let frame = answer.encode().ok_or(HelloError::Shape)?;
        write(pipe, &frame).await?;
        Verdict::decode(&read(pipe).await?)
    }
}

#[cfg(feature = "session")]
pub use exchange::{knock, offer, rule};

#[cfg(all(test, feature = "attest"))]
#[path = "door_passkey_tests.rs"]
mod passkey_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge() -> Challenge {
        Challenge {
            nonce: [7u8; NONCE_BYTES],
            fingerprint: [9u8; FINGERPRINT_BYTES],
        }
    }

    fn answer() -> Answer {
        Answer {
            peer: PeerId::from_bytes([3u8; 32]),
            alpn: "voice".to_string(),
            service: String::new(),
            kind: proof::ED25519,
            proof: vec![5u8; 64],
        }
    }

    #[test]
    fn every_frame_reads_back_as_it_was_written() {
        let challenge = challenge();
        assert_eq!(Challenge::decode(&challenge.encode()), Ok(challenge));
        let answer = answer();
        assert_eq!(Answer::decode(&answer.encode().unwrap()), Ok(answer));
        let mut bridged = self::answer();
        bridged.alpn = "tcp".to_string();
        bridged.service = "ssh_22-a".to_string();
        assert_eq!(Answer::decode(&bridged.encode().unwrap()), Ok(bridged));
        for verdict in [Verdict::admitted(), Verdict::refused(4, "role")] {
            assert_eq!(Verdict::decode(&verdict.encode()), Ok(verdict));
        }
    }

    #[test]
    fn a_challenge_is_sixty_five_bytes_and_an_answer_has_no_field_a_browser_cannot_read() {
        assert_eq!(challenge().encode().len(), 65);
        let frame = answer().encode().unwrap();
        // version, key, kind, word length, "voice", service length, proof length, proof
        assert_eq!(frame.len(), 1 + 32 + 1 + 1 + 5 + 1 + 2 + 64);
        assert_eq!(frame[0], VERSION);
        assert_eq!(frame[33], proof::ED25519);
        assert_eq!(&frame[35..40], b"voice");
        assert_eq!(&frame[41..43], &[0, 64]);
    }

    #[test]
    fn a_frame_of_another_version_a_cut_frame_and_trailing_bytes_are_refused() {
        let good = answer().encode().unwrap();
        let mut other = good.clone();
        other[0] = 2;
        assert_eq!(Answer::decode(&other), Err(HelloError::Version));
        assert_eq!(Answer::decode(&[]), Err(HelloError::Shape));
        for cut in [1, 20, 34, 37, 42, good.len() - 1] {
            assert_eq!(
                Answer::decode(&good[..cut]),
                Err(HelloError::Shape),
                "{cut}"
            );
        }
        let mut long = good.clone();
        long.push(0);
        assert_eq!(Answer::decode(&long), Err(HelloError::Shape));
        let mut long = challenge().encode();
        long.push(0);
        assert_eq!(Challenge::decode(&long), Err(HelloError::Shape));
        assert_eq!(
            Verdict::decode(&[VERSION, 2, 0, 0, 0, 0, 0]),
            Err(HelloError::Shape)
        );
    }

    #[test]
    fn a_word_is_plain_ascii_and_a_protocol_is_never_empty() {
        for bad in ["", "has space", "é", &"a".repeat(WORD_MAX + 1)] {
            let mut answer = answer();
            answer.alpn = bad.to_string();
            assert_eq!(answer.encode(), None, "{bad:?}");
        }
        let mut answer = answer();
        answer.service = "new\nline".to_string();
        assert_eq!(answer.encode(), None);
        // The same rule on the way in: a frame written by hand with an empty protocol word.
        let mut frame = vec![VERSION];
        frame.extend_from_slice(&[3u8; 32]);
        frame.extend_from_slice(&[proof::ED25519, 0, 0, 0, 0]);
        assert_eq!(Answer::decode(&frame), Err(HelloError::Shape));
    }

    #[test]
    fn the_statement_is_the_domain_the_challenge_the_key_and_the_words() {
        let statement = statement(&challenge(), &PeerId::from_bytes([3u8; 32]), "voice", "");
        let mut want = DOMAIN.to_vec();
        want.extend_from_slice(&[7u8; 32]);
        want.extend_from_slice(&[9u8; 32]);
        want.extend_from_slice(&[3u8; 32]);
        want.extend_from_slice(b"\x05voice\x00");
        assert_eq!(statement, want);
        assert_eq!(statement.len(), 22 + 32 + 32 + 32 + 7);
    }

    #[test]
    fn any_change_to_the_challenge_the_key_or_the_words_changes_the_statement() {
        let peer = PeerId::from_bytes([3u8; 32]);
        let base = statement(&challenge(), &peer, "voice", "");
        let mut other_nonce = challenge();
        other_nonce.nonce[0] ^= 1;
        let mut other_door = challenge();
        other_door.fingerprint[31] ^= 1;
        let others = [
            statement(&other_nonce, &peer, "voice", ""),
            statement(&other_door, &peer, "voice", ""),
            statement(&challenge(), &PeerId::from_bytes([4u8; 32]), "voice", ""),
            statement(&challenge(), &peer, "avatar", ""),
            statement(&challenge(), &peer, "voice", "x"),
            // A word moved across the boundary between the two words is another statement.
            statement(&challenge(), &peer, "voic", "e"),
        ];
        for other in others {
            assert_ne!(other, base);
        }
    }

    fn pins(count: usize) -> Pins {
        Pins {
            gateway: PeerId::from_bytes([8u8; 32]),
            port: 7844,
            pins: (0..count)
                .map(|n| Pin {
                    sha256: [n as u8 + 1; 32],
                    not_after: 1_000 + n as u64,
                })
                .collect(),
        }
    }

    #[test]
    fn a_pins_statement_is_the_domain_the_key_the_port_and_each_pin() {
        let statement = pins(2).statement().unwrap();
        let mut want = PINS_DOMAIN.to_vec();
        want.extend_from_slice(&[8u8; 32]);
        want.extend_from_slice(&[0x1e, 0xa4, 2]);
        want.extend_from_slice(&[1u8; 32]);
        want.extend_from_slice(&1_000u64.to_be_bytes());
        want.extend_from_slice(&[2u8; 32]);
        want.extend_from_slice(&1_001u64.to_be_bytes());
        assert_eq!(statement, want);
        assert_eq!(
            pins(0).statement(),
            None,
            "an empty list vouches for nothing"
        );
        assert_eq!(pins(PINS_MAX + 1).statement(), None);
        assert!(pins(PINS_MAX).statement().is_some());
    }

    #[test]
    fn only_a_certificate_still_valid_is_pinned() {
        let list = pins(2);
        assert_eq!(list.valid_at(999), vec![[1u8; 32], [2u8; 32]]);
        assert_eq!(list.valid_at(1_000), vec![[2u8; 32]]);
        assert!(list.valid_at(1_001).is_empty());
    }

    #[test]
    fn debug_prints_no_proof_and_no_whole_key() {
        let text = format!("{:?} {:?}", answer(), challenge());
        assert!(!text.contains(&"05".repeat(8)), "{text}");
        assert!(!text.contains(&"03".repeat(5)), "{text}");
        assert!(text.contains("voice"));
    }

    #[cfg(feature = "attest")]
    mod signed {
        use super::super::*;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        fn signed(challenge: &Challenge, alpn: &str) -> (Ed25519KeyPair, Answer) {
            let key = Ed25519KeyPair::from_seed_unchecked(&[11u8; 32]).unwrap();
            let peer = PeerId::from_bytes(key.public_key().as_ref().try_into().unwrap());
            let proof = key
                .sign(&statement(challenge, &peer, alpn, ""))
                .as_ref()
                .to_vec();
            let answer = Answer {
                peer,
                alpn: alpn.to_string(),
                service: String::new(),
                kind: proof::ED25519,
                proof,
            };
            (key, answer)
        }

        #[test]
        fn a_signature_proves_one_key_for_one_challenge_and_one_protocol() {
            let challenge = super::challenge();
            let (_key, answer) = signed(&challenge, "voice");
            assert!(proves(&challenge, &answer));

            let mut other_nonce = challenge.clone();
            other_nonce.nonce[5] ^= 1;
            assert!(!proves(&other_nonce, &answer), "another hello");
            let mut other_door = challenge.clone();
            other_door.fingerprint[5] ^= 1;
            assert!(!proves(&other_door, &answer), "another door");

            let mut other_protocol = answer.clone();
            other_protocol.alpn = "avatar".to_string();
            assert!(!proves(&challenge, &other_protocol));
            let mut other_key = answer.clone();
            other_key.peer = PeerId::from_bytes([3u8; 32]);
            assert!(!proves(&challenge, &other_key));
            let mut other_kind = answer.clone();
            other_kind.kind = proof::WEBAUTHN;
            assert!(
                !proves(&challenge, &other_kind),
                "a kind this check does not take"
            );
            let mut cut = answer;
            cut.proof.truncate(63);
            assert!(!proves(&challenge, &cut));
        }

        #[test]
        fn a_pins_list_is_vouched_for_by_the_gateways_key_and_by_no_other() {
            let key = Ed25519KeyPair::from_seed_unchecked(&[12u8; 32]).unwrap();
            let mut list = super::pins(2);
            list.gateway = PeerId::from_bytes(key.public_key().as_ref().try_into().unwrap());
            let signature = key.sign(&list.statement().unwrap());
            assert!(list.signed_by_gateway(signature.as_ref()));

            let mut other_port = list.clone();
            other_port.port += 1;
            assert!(!other_port.signed_by_gateway(signature.as_ref()));
            let mut other_pin = list.clone();
            other_pin.pins[1].sha256[0] ^= 1;
            assert!(!other_pin.signed_by_gateway(signature.as_ref()));
            let mut longer_life = list.clone();
            longer_life.pins[0].not_after += 1;
            assert!(!longer_life.signed_by_gateway(signature.as_ref()));
            let mut other_gateway = list.clone();
            other_gateway.gateway = PeerId::from_bytes([8u8; 32]);
            assert!(!other_gateway.signed_by_gateway(signature.as_ref()));
            // The file form: vouched for by its own gateway only, and refused whole after any change.
            let file = PinsFile::new(&list, signature.as_ref());
            assert_eq!(file.vouched(&list.gateway), Some(list.clone()));
            assert_eq!(file.vouched(&PeerId::from_bytes([8u8; 32])), None);
            let mut swapped = file.clone();
            swapped.pins[0].sha256 = crate::hex::hex(&[7u8; 32]);
            assert_eq!(swapped.vouched(&list.gateway), None);
            let mut newer = file.clone();
            newer.v = 2;
            assert_eq!(newer.pins(), None);
            let mut short = file;
            short.pins[0].sha256.truncate(62);
            assert_eq!(short.pins(), None);
            // A hello's proof is not a pins signature, and a pins signature proves no hello.
            let challenge = super::challenge();
            let (_key, answer) = signed(&challenge, "voice");
            assert!(!list.signed_by_gateway(&answer.proof));
        }
    }
}
