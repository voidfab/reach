//! The pairing door: how a device that found a gateway nearby asks it for a one-use invitation, and how the owner's
//! approval sends it back. Discovery never grants trust. The door hands out nothing until the owner presses Approve
//! in the gateway's Admin, and the owner presses it only when the six-digit code on the asking device matches the
//! code on the Admin's row.
//!
//! The exchange is a short-authentication-string key agreement (the numeric comparison of Bluetooth pairing, and
//! Pocketdesk's nearby pairing), one JSON line each way:
//!
//! 1. device -> door `ask`: its label, its kind, an ephemeral X25519 key and a commitment to a random nonce;
//! 2. door -> device `held`: the request id, the door's ephemeral X25519 key and its own nonce;
//! 3. device -> door `reveal`: the nonce (the door checks it against the commitment), then `waiting`;
//! 4. both compute the code from SHA-256 over the gateway id, the label, the kind, both keys and both nonces. The
//!    device commits before it sees the door's nonce, so nobody in the middle can pick values that make two codes
//!    match (one try in a million per request);
//! 5. on Approve, the door seals the invitation under a key both sides derive (X25519, HKDF-SHA256 bound to the
//!    same transcript, ChaCha20-Poly1305) and sends `sealed`; on Decline, a wrong code or the deadline, `refused`.
//!
//! Each key pair is used once, for one message, so the AEAD nonce is fixed. The invitation is the only secret on this
//! wire and never travels in the clear.

use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use ring::{aead, agreement, digest, hkdf};
use serde::{Deserialize, Serialize};

/// The door's wire version (`ask.v`).
pub const DOOR_VERSION: u32 = 1;
/// The longest line either side reads.
pub const LINE_MAX: usize = 2048;
/// How long a request waits for the owner, from `waiting`.
pub const REQUEST_TTL: Duration = Duration::from_secs(120);
/// How long each step of the handshake may take.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(10);
/// The most requests a gateway holds at once.
pub const PENDING_MAX: usize = 4;
/// A nonce's length (bytes).
pub const NONCE_LEN: usize = 16;
/// A request id's length: base32 letters and digits.
pub const REQUEST_ID_LEN: usize = 12;
/// A label's bound (the reach helper's fleet label).
pub const LABEL_MAX: usize = 32;
/// The code's digits.
pub const CODE_DIGITS: usize = 6;

const COMMIT_DOMAIN: &[u8] = b"vulpine-nearby-commit-v1";
const TRANSCRIPT_DOMAIN: &[u8] = b"vulpine-nearby-code-v1";
const SEAL_SALT: &[u8] = b"vulpine-nearby-seal-v1";
const SEAL_AAD: &[u8] = b"vulpine-nearby-invitation-v1";
const TAG_DOMAIN: &[u8] = b"vulpine-nearby-code-tag-v1";

/// What kind of device asks: the gateway's Admin shows it, and the grants follow it (a phone may only talk).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Computer,
    Phone,
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Kind::Computer => "computer",
            Kind::Phone => "phone",
        }
    }
}

/// Step 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ask {
    pub v: u32,
    pub label: String,
    pub kind: Kind,
    /// The device's ephemeral X25519 public key (base64url).
    pub key: String,
    /// SHA-256 of its nonce (base64url).
    pub commit: String,
}

/// What the device sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientLine {
    Ask(Ask),
    Reveal { nonce: String },
}

/// What the door sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerLine {
    Held {
        request: String,
        key: String,
        nonce: String,
    },
    Waiting {
        expires_in_ms: u64,
    },
    Sealed {
        sealed: String,
    },
    Refused {
        reason: Refusal,
    },
}

/// Why the door said no; [`Refusal::words`] is what the asking device shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The gateway takes no pairing requests now.
    Off,
    /// It already holds as many requests as it takes.
    Busy,
    /// A line it could not read.
    Shape,
    /// The revealed nonce did not match its commitment.
    Commit,
    /// The owner pressed Decline.
    Declined,
    /// The owner's approval named another code.
    Code,
    /// Nobody answered in time.
    Expired,
    /// The gateway could not make the invitation.
    Reach,
}

impl Refusal {
    pub fn words(self) -> &'static str {
        match self {
            Refusal::Off => "That gateway is not taking pairing requests. Turn on Reach in its Admin, then try again.",
            Refusal::Busy => "That gateway has other pairing requests waiting. Try again in a couple of minutes.",
            Refusal::Shape | Refusal::Commit => "The pairing request did not go through. Try again.",
            Refusal::Declined => "The request was declined in the gateway's Admin.",
            Refusal::Code => "The codes did not match, so nothing was paired. Try again.",
            Refusal::Expired => "Nobody approved the request in time. Try again.",
            Refusal::Reach => "The gateway could not make an invitation. Its Admin says why on the Reach page.",
        }
    }
}

/// A local failure of the door's exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorFailure {
    /// The door said no.
    Refused(Refusal),
    /// The other side sent something this side cannot read.
    Shape,
    /// A key agreement or a seal failed (nothing was paired).
    Crypto,
    /// The network: connect, read or write failed, or the step timed out.
    Io(String),
}

impl std::fmt::Display for DoorFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DoorFailure::Refused(reason) => f.write_str(reason.words()),
            DoorFailure::Shape | DoorFailure::Crypto => {
                f.write_str("The pairing request did not go through. Try again.")
            }
            DoorFailure::Io(_) => f.write_str(
                "Could not reach that gateway. Be on the same network as it, then try again.",
            ),
        }
    }
}

impl std::error::Error for DoorFailure {}

/// One JSON line, newline-terminated.
pub fn encode_line(line: &impl Serialize) -> Vec<u8> {
    let mut out = serde_json::to_vec(line).unwrap_or_default();
    out.push(b'\n');
    out
}

/// A device's line (the door refuses anything else).
pub fn decode_client(text: &str) -> Result<ClientLine, Refusal> {
    if text.len() > LINE_MAX {
        return Err(Refusal::Shape);
    }
    serde_json::from_str(text.trim()).map_err(|_bad_json| Refusal::Shape)
}

/// The door's line.
pub fn decode_server(text: &str) -> Result<ServerLine, DoorFailure> {
    if text.len() > LINE_MAX {
        return Err(DoorFailure::Shape);
    }
    serde_json::from_str(text.trim()).map_err(|_bad_json| DoorFailure::Shape)
}

/// A label the reach helper takes: 1 to 32 letters, digits, spaces, `-`, `_` or `.`, no space at either end,
/// never starting with `-` and never `.` or `..`.
pub fn label_ok(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= LABEL_MAX
        && label.trim() == label
        && !label.starts_with('-')
        && !matches!(label, "." | "..")
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
}

/// A request id's shape.
pub fn request_id_ok(id: &str) -> bool {
    id.len() == REQUEST_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// A code's shape: six ASCII digits.
pub fn code_ok(code: &str) -> bool {
    code.len() == CODE_DIGITS && code.bytes().all(|b| b.is_ascii_digit())
}

/// The code as a person reads it: `123 456`.
pub fn code_words(code: &str) -> String {
    if code_ok(code) {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_string()
    }
}

/// Four hex digits of SHA-256 over a code, for a log line or a receipt. A device's log and the
/// gateway's Admin compare their codes by it, and neither writes the digits down (65,536 tags over a million codes).
pub fn code_tag(code: &str) -> String {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(TAG_DOMAIN);
    ctx.update(code.as_bytes());
    ctx.finish().as_ref()[..2]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `n` random base32 characters (a gateway id, a request id).
pub fn random_base32(n: usize) -> Result<String, DoorFailure> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut bytes = vec![0u8; n];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_unspecified| DoorFailure::Crypto)?;
    Ok(bytes
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(b & 31)]))
        .collect())
}

fn random<const N: usize>() -> Result<[u8; N], DoorFailure> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_unspecified| DoorFailure::Crypto)?;
    Ok(out)
}

/// SHA-256 of a nonce under the commitment's domain.
pub fn commitment(nonce: &[u8]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(COMMIT_DOMAIN);
    ctx.update(nonce);
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

struct Transcript<'a> {
    gateway_id: &'a str,
    label: &'a str,
    kind: Kind,
    client_key: &'a [u8; 32],
    door_key: &'a [u8; 32],
    client_nonce: &'a [u8; NONCE_LEN],
    door_nonce: &'a [u8; NONCE_LEN],
}

impl Transcript<'_> {
    fn hash(&self) -> [u8; 32] {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(TRANSCRIPT_DOMAIN);
        for field in [
            self.gateway_id.as_bytes(),
            self.label.as_bytes(),
            self.kind.word().as_bytes(),
            self.client_key,
            self.door_key,
            self.client_nonce,
            self.door_nonce,
        ] {
            ctx.update(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
            ctx.update(field);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.finish().as_ref());
        out
    }
}

/// The six digits both screens show for a transcript.
pub fn code_of(transcript: &[u8; 32]) -> String {
    let mut first = [0u8; 8];
    first.copy_from_slice(&transcript[..8]);
    format!("{:06}", u64::from_be_bytes(first) % 1_000_000)
}

struct KeyPair {
    private: agreement::EphemeralPrivateKey,
    public: [u8; 32],
}

fn key_pair() -> Result<KeyPair, DoorFailure> {
    let rng = SystemRandom::new();
    let private = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
        .map_err(|_unspecified| DoorFailure::Crypto)?;
    let public = private
        .compute_public_key()
        .map_err(|_unspecified| DoorFailure::Crypto)?;
    let mut out = [0u8; 32];
    if public.as_ref().len() != 32 {
        return Err(DoorFailure::Crypto);
    }
    out.copy_from_slice(public.as_ref());
    Ok(KeyPair {
        private,
        public: out,
    })
}

fn seal_key(
    private: agreement::EphemeralPrivateKey,
    peer: &[u8; 32],
    transcript: &[u8; 32],
) -> Result<aead::LessSafeKey, DoorFailure> {
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);
    let unbound = agreement::agree_ephemeral(private, &peer, |shared| {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, SEAL_SALT).extract(shared);
        let info = [&transcript[..]];
        prk.expand(&info, &aead::CHACHA20_POLY1305)
            .map(aead::UnboundKey::from)
    })
    .map_err(|_unspecified| DoorFailure::Crypto)?
    .map_err(|_unspecified| DoorFailure::Crypto)?;
    Ok(aead::LessSafeKey::new(unbound))
}

fn fixed_nonce() -> aead::Nonce {
    // One key, one message (both key pairs are ephemeral and used once).
    aead::Nonce::assume_unique_for_key([0u8; aead::NONCE_LEN])
}

fn decode_fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = B64.decode(text).ok()?;
    <[u8; N]>::try_from(bytes.as_slice()).ok()
}

/// Constant-time equality of two short strings.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// The door's side, between `held` and `reveal`.
pub struct ServerHandshake {
    gateway_id: String,
    ask: Ask,
    client_key: [u8; 32],
    commit: [u8; 32],
    keys: KeyPair,
    nonce: [u8; NONCE_LEN],
    request: String,
}

impl std::fmt::Debug for ServerHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerHandshake")
            .field("request", &self.request)
            .field("label", &self.ask.label)
            .finish_non_exhaustive()
    }
}

impl ServerHandshake {
    /// Read an `ask`; Ok: the handshake and the `held` line to send.
    pub fn start(gateway_id: &str, line: ClientLine) -> Result<(Self, ServerLine), Refusal> {
        let ClientLine::Ask(ask) = line else {
            return Err(Refusal::Shape);
        };
        if ask.v != DOOR_VERSION || !label_ok(&ask.label) {
            return Err(Refusal::Shape);
        }
        let client_key = decode_fixed::<32>(&ask.key).ok_or(Refusal::Shape)?;
        let commit = decode_fixed::<32>(&ask.commit).ok_or(Refusal::Shape)?;
        let keys = key_pair().map_err(|_crypto| Refusal::Shape)?;
        let nonce = random::<NONCE_LEN>().map_err(|_crypto| Refusal::Shape)?;
        let request = random_base32(REQUEST_ID_LEN).map_err(|_crypto| Refusal::Shape)?;
        let held = ServerLine::Held {
            request: request.clone(),
            key: B64.encode(keys.public),
            nonce: B64.encode(nonce),
        };
        Ok((
            Self {
                gateway_id: gateway_id.to_string(),
                ask,
                client_key,
                commit,
                keys,
                nonce,
                request,
            },
            held,
        ))
    }

    /// Read the `reveal`; Ok: the agreed request, its code computed.
    pub fn reveal(self, line: ClientLine) -> Result<Agreed, Refusal> {
        let ClientLine::Reveal { nonce } = line else {
            return Err(Refusal::Shape);
        };
        let client_nonce = decode_fixed::<NONCE_LEN>(&nonce).ok_or(Refusal::Shape)?;
        if commitment(&client_nonce) != self.commit {
            return Err(Refusal::Commit);
        }
        let transcript = Transcript {
            gateway_id: &self.gateway_id,
            label: &self.ask.label,
            kind: self.ask.kind,
            client_key: &self.client_key,
            door_key: &self.keys.public,
            client_nonce: &client_nonce,
            door_nonce: &self.nonce,
        }
        .hash();
        Ok(Agreed {
            request: self.request,
            label: self.ask.label,
            kind: self.ask.kind,
            code: code_of(&transcript),
            transcript,
            private: self.keys.private,
            client_key: self.client_key,
        })
    }
}

/// A request the owner may approve: its id, label, kind and code; the key that seals its answer.
pub struct Agreed {
    pub request: String,
    pub label: String,
    pub kind: Kind,
    pub code: String,
    transcript: [u8; 32],
    private: agreement::EphemeralPrivateKey,
    client_key: [u8; 32],
}

impl std::fmt::Debug for Agreed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agreed")
            .field("request", &self.request)
            .field("label", &self.label)
            .field("kind", &self.kind)
            .field("code_tag", &code_tag(&self.code))
            .finish_non_exhaustive()
    }
}

impl Agreed {
    /// The owner's approval names this request's code (constant time).
    pub fn code_matches(&self, code: &str) -> bool {
        code_ok(code) && same(code, &self.code)
    }

    /// Seal the invitation for the asking device: the `sealed` line.
    pub fn seal(self, invitation: &str) -> Result<ServerLine, DoorFailure> {
        let key = seal_key(self.private, &self.client_key, &self.transcript)?;
        let mut in_out = invitation.as_bytes().to_vec();
        key.seal_in_place_append_tag(fixed_nonce(), aead::Aad::from(SEAL_AAD), &mut in_out)
            .map_err(|_unspecified| DoorFailure::Crypto)?;
        Ok(ServerLine::Sealed {
            sealed: B64.encode(in_out),
        })
    }
}

/// The device's side, before `held`.
pub struct ClientHandshake {
    gateway_id: String,
    label: String,
    kind: Kind,
    keys: KeyPair,
    nonce: [u8; NONCE_LEN],
}

impl ClientHandshake {
    /// A new request to `gateway_id` (the TXT record's id): the handshake and its `ask` line.
    pub fn new(
        gateway_id: &str,
        label: &str,
        kind: Kind,
    ) -> Result<(Self, ClientLine), DoorFailure> {
        if !label_ok(label) {
            return Err(DoorFailure::Shape);
        }
        let keys = key_pair()?;
        let nonce = random::<NONCE_LEN>()?;
        let ask = ClientLine::Ask(Ask {
            v: DOOR_VERSION,
            label: label.to_string(),
            kind,
            key: B64.encode(keys.public),
            commit: B64.encode(commitment(&nonce)),
        });
        Ok((
            Self {
                gateway_id: gateway_id.to_string(),
                label: label.to_string(),
                kind,
                keys,
                nonce,
            },
            ask,
        ))
    }

    /// Read `held`; Ok: the agreed request (its code to show) and the `reveal` line.
    pub fn held(self, line: ServerLine) -> Result<(ClientAgreed, ClientLine), DoorFailure> {
        let (door_key, door_nonce) = match line {
            ServerLine::Held { key, nonce, .. } => (
                decode_fixed::<32>(&key).ok_or(DoorFailure::Shape)?,
                decode_fixed::<NONCE_LEN>(&nonce).ok_or(DoorFailure::Shape)?,
            ),
            ServerLine::Refused { reason } => return Err(DoorFailure::Refused(reason)),
            _ => return Err(DoorFailure::Shape),
        };
        let transcript = Transcript {
            gateway_id: &self.gateway_id,
            label: &self.label,
            kind: self.kind,
            client_key: &self.keys.public,
            door_key: &door_key,
            client_nonce: &self.nonce,
            door_nonce: &door_nonce,
        }
        .hash();
        let reveal = ClientLine::Reveal {
            nonce: B64.encode(self.nonce),
        };
        Ok((
            ClientAgreed {
                code: code_of(&transcript),
                transcript,
                private: self.keys.private,
                door_key,
            },
            reveal,
        ))
    }
}

/// The device's agreed request: the code it shows, and the key that opens the answer.
pub struct ClientAgreed {
    pub code: String,
    transcript: [u8; 32],
    private: agreement::EphemeralPrivateKey,
    door_key: [u8; 32],
}

impl ClientAgreed {
    /// Read the door's answer: Ok the invitation, or why not.
    pub fn open(self, line: ServerLine) -> Result<String, DoorFailure> {
        let sealed = match line {
            ServerLine::Sealed { sealed } => B64
                .decode(sealed)
                .map_err(|_bad_base64| DoorFailure::Shape)?,
            ServerLine::Refused { reason } => return Err(DoorFailure::Refused(reason)),
            _ => return Err(DoorFailure::Shape),
        };
        let key = seal_key(self.private, &self.door_key, &self.transcript)?;
        let mut in_out = sealed;
        let plain = key
            .open_in_place(fixed_nonce(), aead::Aad::from(SEAL_AAD), &mut in_out)
            .map_err(|_unspecified| DoorFailure::Crypto)?;
        String::from_utf8(plain.to_vec()).map_err(|_not_utf8| DoorFailure::Shape)
    }
}

/// A request in flight over TCP: its code is on screen; [`Asking::wait`] blocks until the owner answers.
pub struct Asking {
    reader: BufReader<TcpStream>,
    agreed: ClientAgreed,
    pub code: String,
    /// When the door stops waiting.
    pub deadline: Instant,
}

fn read_line_until(
    reader: &mut BufReader<TcpStream>,
    deadline: Instant,
) -> Result<String, DoorFailure> {
    let mut bytes = Vec::new();
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| DoorFailure::Io("timed out".into()))?;
        reader
            .get_ref()
            .set_read_timeout(Some(left))
            .map_err(|e| DoorFailure::Io(e.kind().to_string()))?;
        let available = match reader.fill_buf() {
            Ok([]) => break,
            Ok(buf) => buf,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DoorFailure::Io(e.kind().to_string())),
        };
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if bytes.len().saturating_add(take) > LINE_MAX + 1 {
                return Err(DoorFailure::Shape);
            }
            bytes.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let take = available.len();
        if bytes.len().saturating_add(take) > LINE_MAX + 1 {
            return Err(DoorFailure::Shape);
        }
        bytes.extend_from_slice(available);
        reader.consume(take);
    }
    if bytes.is_empty() {
        return Err(DoorFailure::Io("closed".into()));
    }
    String::from_utf8(bytes).map_err(|_| DoorFailure::Shape)
}

/// Ask the door at `host:port` (the nearby row) for an invitation; Ok once the request is waiting for the owner.
pub fn ask(
    host: &str,
    port: u16,
    gateway_id: &str,
    label: &str,
    kind: Kind,
) -> Result<Asking, DoorFailure> {
    let step_deadline = Instant::now() + STEP_TIMEOUT;
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| DoorFailure::Io(e.kind().to_string()))?
        .collect();
    let mut last = DoorFailure::Io("no address".into());
    let mut stream = None;
    for addr in addrs {
        let left = step_deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| DoorFailure::Io("timed out".into()))?;
        match TcpStream::connect_timeout(&addr, left) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = DoorFailure::Io(e.kind().to_string()),
        }
    }
    let mut stream = stream.ok_or(last)?;
    let io = |e: std::io::Error| DoorFailure::Io(e.kind().to_string());
    stream.set_read_timeout(Some(STEP_TIMEOUT)).map_err(io)?;
    stream.set_write_timeout(Some(STEP_TIMEOUT)).map_err(io)?;
    let (handshake, ask_line) = ClientHandshake::new(gateway_id, label, kind)?;
    stream.write_all(&encode_line(&ask_line)).map_err(io)?;
    let mut reader = BufReader::new(stream.try_clone().map_err(io)?);
    let held = decode_server(&read_line_until(
        &mut reader,
        Instant::now() + STEP_TIMEOUT,
    )?)?;
    let (agreed, reveal) = handshake.held(held)?;
    stream.write_all(&encode_line(&reveal)).map_err(io)?;
    let deadline = match decode_server(&read_line_until(
        &mut reader,
        Instant::now() + STEP_TIMEOUT,
    )?)? {
        ServerLine::Waiting { expires_in_ms } => {
            Instant::now() + Duration::from_millis(expires_in_ms).min(REQUEST_TTL)
        }
        ServerLine::Refused { reason } => return Err(DoorFailure::Refused(reason)),
        _ => return Err(DoorFailure::Shape),
    };
    Ok(Asking {
        reader,
        code: agreed.code.clone(),
        agreed,
        deadline,
    })
}

/// Cancels a request from another thread while [`Asking::wait`] blocks on it. Closing the
/// connection is the cancel: the door drops a request whose device went away.
#[derive(Debug)]
pub struct DoorCloser(TcpStream);

impl DoorCloser {
    /// Close the request's connection; the blocked [`Asking::wait`] returns `Io("closed")`. Twice is fine.
    pub fn close(&self) {
        let _closed = self.0.shutdown(Shutdown::Both);
    }
}

impl Asking {
    /// A handle that cancels this request while [`Asking::wait`] runs on another thread.
    pub fn closer(&self) -> Result<DoorCloser, DoorFailure> {
        self.reader
            .get_ref()
            .try_clone()
            .map(DoorCloser)
            .map_err(|e| DoorFailure::Io(e.kind().to_string()))
    }

    /// Wait for the owner's answer (at most until the door's deadline, plus a little).
    pub fn wait(mut self) -> Result<String, DoorFailure> {
        let wait_deadline = self.deadline + Duration::from_secs(5);
        let line = decode_server(&read_line_until(&mut self.reader, wait_deadline)?)?;
        self.agreed.open(line)
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    const INVITATION: &str = "vulpine-reach:2:test-only";

    fn handshake() -> (Agreed, ClientAgreed) {
        let (client, ask) = ClientHandshake::new("abcdefgh23", "MacBook", Kind::Computer).unwrap();
        let (door, held) = ServerHandshake::start("abcdefgh23", ask).unwrap();
        let (client, reveal) = client.held(held).unwrap();
        (door.reveal(reveal).unwrap(), client)
    }

    fn read_line(reader: &mut BufReader<TcpStream>) -> Result<String, DoorFailure> {
        read_line_until(reader, Instant::now() + STEP_TIMEOUT)
    }

    #[test]
    fn both_sides_show_one_code_and_only_the_asker_opens_the_invitation() {
        let (door, client) = handshake();
        assert_eq!(door.code, client.code);
        assert!(!format!("{door:?}").contains(&door.code));
        assert!(code_ok(&door.code));
        assert_eq!(code_words("123456"), "123 456");
        let sealed = door.seal(INVITATION).unwrap();
        let ServerLine::Sealed { sealed: text } = &sealed else {
            panic!("{sealed:?}")
        };
        assert!(!text.contains("vulpine-reach"), "never in the clear");
        assert_eq!(client.open(sealed).unwrap(), INVITATION);
        let (door, _) = handshake();
        let (_, other) = handshake();
        assert_eq!(
            other.open(door.seal(INVITATION).unwrap()),
            Err(DoorFailure::Crypto)
        );
    }

    /// An approval that names another code is refused (the gateway's Approve checks this first).
    #[test]
    fn a_wrong_code_does_not_match() {
        let (door, _client) = handshake();
        let wrong = format!("{:06}", (door.code.parse::<u32>().unwrap() + 1) % 1_000_000);
        assert!(!door.code_matches(&wrong));
        assert!(!door.code_matches("12345"));
        assert!(!door.code_matches(""));
        let right = door.code.clone();
        assert!(door.code_matches(&right));
    }

    #[test]
    fn a_reveal_that_breaks_its_commitment_is_refused() {
        let (client, ask) = ClientHandshake::new("abcdefgh23", "MacBook", Kind::Phone).unwrap();
        let (door, held) = ServerHandshake::start("abcdefgh23", ask).unwrap();
        let _agreed = client.held(held).unwrap();
        let forged = ClientLine::Reveal {
            nonce: B64.encode([7u8; NONCE_LEN]),
        };
        assert_eq!(door.reveal(forged).unwrap_err(), Refusal::Commit);
    }

    #[test]
    fn a_key_swapped_in_the_middle_changes_the_code() {
        let (client, ask) = ClientHandshake::new("abcdefgh23", "MacBook", Kind::Computer).unwrap();
        let (door, held) = ServerHandshake::start("abcdefgh23", ask).unwrap();
        let ServerLine::Held { request, nonce, .. } = held else {
            panic!()
        };
        let swapped = ServerLine::Held {
            request,
            key: B64.encode(key_pair().unwrap().public),
            nonce,
        };
        let (client, reveal) = client.held(swapped).unwrap();
        let door = door.reveal(reveal).unwrap();
        assert_ne!(door.code, client.code);
    }

    #[test]
    fn the_door_reads_only_its_own_lines() {
        assert_eq!(decode_client("{}"), Err(Refusal::Shape));
        assert_eq!(
            decode_client(&"x".repeat(LINE_MAX + 1)),
            Err(Refusal::Shape)
        );
        let ask = ClientLine::Ask(Ask {
            v: 2,
            label: "MacBook".into(),
            kind: Kind::Computer,
            key: B64.encode([1u8; 32]),
            commit: B64.encode([2u8; 32]),
        });
        assert_eq!(
            ServerHandshake::start("abcdefgh23", ask).unwrap_err(),
            Refusal::Shape
        );
        let bad_label = ClientLine::Ask(Ask {
            v: 1,
            label: "a/b".into(),
            kind: Kind::Computer,
            key: B64.encode([1u8; 32]),
            commit: B64.encode([2u8; 32]),
        });
        assert_eq!(
            ServerHandshake::start("abcdefgh23", bad_label).unwrap_err(),
            Refusal::Shape
        );
        assert!(request_id_ok(&random_base32(REQUEST_ID_LEN).unwrap()));
        let text = String::from_utf8(encode_line(&ServerLine::Refused {
            reason: Refusal::Busy,
        }))
        .unwrap();
        assert_eq!(text, "{\"refused\":{\"reason\":\"busy\"}}\n");
    }

    /// The blocking client against a one-request door on loopback: asked, then approved.
    #[test]
    fn a_device_asks_over_tcp_and_gets_the_sealed_invitation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let door = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let ask = decode_client(&read_line(&mut reader).unwrap()).unwrap();
            let (hs, held) = ServerHandshake::start("abcdefgh23", ask).unwrap();
            writer.write_all(&encode_line(&held)).unwrap();
            let reveal = decode_client(&read_line(&mut reader).unwrap()).unwrap();
            let agreed = hs.reveal(reveal).unwrap();
            writer
                .write_all(&encode_line(&ServerLine::Waiting {
                    expires_in_ms: 5_000,
                }))
                .unwrap();
            let code = agreed.code.clone();
            writer
                .write_all(&encode_line(&agreed.seal(INVITATION).unwrap()))
                .unwrap();
            code
        });
        let asking = ask("127.0.0.1", port, "abcdefgh23", "MacBook", Kind::Computer).unwrap();
        let shown = asking.code.clone();
        assert_eq!(asking.wait().unwrap(), INVITATION);
        assert_eq!(door.join().unwrap(), shown);
    }

    /// A tag is four hex digits, the same for the same code on both sides, different for a neighbor.
    #[test]
    fn a_code_tag_is_short_and_follows_the_code() {
        let tag = code_tag("042137");
        // The gateway's card computes the same tag (its own test holds this vector).
        assert_eq!(tag, "67f0");
        assert!(tag.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(tag, code_tag("042137"));
        assert_ne!(tag, code_tag("042138"));
    }

    /// The closer ends a wait that blocks on a door that never answers, so Cancel is never stuck.
    #[test]
    fn a_closer_ends_a_wait_on_another_thread() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let door = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let ask = decode_client(&read_line(&mut reader).unwrap()).unwrap();
            let (hs, held) = ServerHandshake::start("abcdefgh23", ask).unwrap();
            writer.write_all(&encode_line(&held)).unwrap();
            let _agreed = hs
                .reveal(decode_client(&read_line(&mut reader).unwrap()).unwrap())
                .unwrap();
            writer
                .write_all(&encode_line(&ServerLine::Waiting {
                    expires_in_ms: 60_000,
                }))
                .unwrap();
            // The owner never answers; the door sees the device go away.
            read_line(&mut reader).is_err()
        });
        let asking = ask("127.0.0.1", port, "abcdefgh23", "iPhone", Kind::Phone).unwrap();
        let closer = asking.closer().unwrap();
        let started = Instant::now();
        let waiter = std::thread::spawn(move || asking.wait());
        std::thread::sleep(Duration::from_millis(100));
        closer.close();
        closer.close();
        assert!(matches!(waiter.join().unwrap(), Err(DoorFailure::Io(_))));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(door.join().unwrap(), "the door saw the device leave");
    }
}
