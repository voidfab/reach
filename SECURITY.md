# Security


Reach connects a device to a home gateway it has paired with, over iroh (QUIC), from a browser through WebTransport or
WebRTC, or on the local network. This file says what reach protects, from whom, where the code does it, and what it
does not yet do. It is the summary of reach's threat model.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it through GitHub's private vulnerability reporting
on this repository: the Security tab, then "Report a vulnerability". That is the one channel; reports there are seen
only by the maintainers. Say which crate and version, what an attacker needs, and what they gain. We answer within a
week and credit the reporter unless asked not to.

## Scope

The crates in this repository: `core` (the contract: protocol words, roles, grants, close codes, pairing, the accept
rule, attestations, the door hello), `kit` (the conformance kit), `media`, `client`, `dnssd`, `webtransport`,
`webrtc`, `iroh` (the iroh carrier, pairing store, accept gate and the gateway-side endpoint) and `nearby`. The relay
servers and the gateway that embeds reach are not in this repository and not in scope here.

## What reach protects

| asset | where it lives | what losing it means |
|---|---|---|
| The gateway's iroh key (Ed25519) | a 0600 key file, or sealed under a YubiKey or the Secure Enclave (`iroh/src/custody.rs`) | whoever holds it can be the gateway to every paired device |
| A device's iroh key | the device's reach folder or keychain | whoever holds it acts as that paired row until it is revoked |
| The paired list | a 0600 file in the gateway's 0700 reach folder | the only authority on who may open what; a written row is admission |
| Invitations | only the BLAKE3 hash of the token is stored | the token is a bearer secret for 600 s and pairs one key |
| Attestation pins | the gateway's settings | decide whether a hardware attestation means anything |
| Delegations | the signer's signed record and the gateway's in-memory ledger | a short-lived agent key acts under a signer's grants |
| Door pins and passkey rows | the paired list and the signed pin set (`core/src/door.rs`) | a browser's way in |

## Who it is protected from

| actor | can | cannot, by design |
|---|---|---|
| Someone on the same network | spoof DNS-SD records, send any packet | forge a QUIC/TLS handshake for a key it does not hold |
| A relay operator | see ciphertext and metadata; drop, delay, replay or reorder packets | read or alter reach payloads, or admit a key the gateway has not paired |
| An unpaired sender on the internet | reach the open-to-any protocols (pairing, delegation) and the doors' hello | open any other protocol: the connection is closed before a byte is read |
| A malicious paired device | use its own row's grants, open many connections, send malformed frames | widen its grants, open a protocol its row lacks, or act as another label |
| A stolen phone or laptop | act as its row until revoked | outlive the revoke: live connections close with it |

## Trust boundaries

- **Route** (a device reaching the gateway): iroh QUIC with TLS 1.3 over raw public keys. The carrier proves the
  peer's key; the accept rule (`core/src/accept.rs`) decides from the paired row alone, before any byte is read.
- **Carrier** (UDP, an iroh relay, the same-host datagram socket): untrusted bytes; only the QUIC layer above is
  trusted.
- **Door** (a browser): the browser proves a paired Ed25519 key or a passkey in the door hello, bound to the session's
  certificate fingerprint; WebTransport pins the server certificate hash and WebRTC checks the DTLS fingerprint.
- **Discovery** (DNS-SD): hints only. A found address is dialed by key, so a spoofed record can only waste a dial.

## How the main threats are met

- **An unpaired key opens a protocol.** The accept rule runs before any byte; only pairing and delegation are open to
  any key (`core/src/accept.rs`, `iroh/src/gate.rs`).
- **A paired key opens what its row does not grant.** Role and grants are checked per connection and the service again
  per stream; grants only narrow a role, and a row wider than its role fails the whole paired list closed.
- **Invitation replay or guessing.** A 256-bit random token, stored only as a hash, compared without branching,
  removed under a file lock before any other check, valid for 600 s.
- **A stolen invitation for a sensitive role.** The attestation binds the new key, the gateway key and the token hash
  under a domain separator; self-attestation is refused, and a sensitive row is refused while no attestation key is
  pinned.
- **A revoked key keeps its connection.** Revoke removes the row and closes live and delegated connections and door
  sessions under the same lock as admission.
- **Forged or replayed delegations.** A fixed-layout signed record with presenter, audience, a TTL of at most an hour,
  a skew window, a nonce and one-shot admission; a revoked signer's delegations close with it.
- **Forged door hellos and a man in the middle on a door.** A fresh nonce and the certificate fingerprint are signed;
  the pin set is signed and bounded; frames are capped and decoded strictly.
- **Memory exhaustion through length prefixes.** Every length is checked before allocation; the decoders are fuzzed.
- **Key files read or swapped by another user.** A 0700 folder and 0600 files, `create_new` and atomic rename, with
  symlink, inode and size checks; world-readable state is refused.
- **Recorded traffic decrypted later by a quantum computer.** The iroh carrier offers the hybrid group
  X25519MLKEM768 first (`iroh/src/pq.rs`); a policy of `require` refuses classical key exchange. Identities and
  signatures stay classical (Ed25519, P-256): a forger would need the key before the signature is checked, so
  recording traffic today does not help.

## Known limitations

These are open and tracked; each is rated low or medium for a home deployment.

- No concurrency cap on the open-to-any pairing protocol, the doors' unauthenticated hello permits, or the door relay's
  flows per source: an unpaired sender can hold them for their timeouts (denial of service, not admission).
- The relay URL check accepts user info (`https://user:pass@host`).
- Per-key caps exist for bridges, MCP and brain sessions but not for every protocol (agent sessions, voice).
- The browser doors' WebRTC ICE password is public by design; DTLS keeps the session confidential, but a known
  username fragment can move the path.
- DNS-SD browsing is bounded in what it keeps but not in how long a flood of unresolvable hosts can stretch it.
- Attestations are checked against the pins at pairing, not again at each connection.
- `unsafe_code` is forbidden in six of the nine crates (`core`, `kit`, `media`, `client`, `webtransport`,
  `webrtc`). The other three use it: `dnssd` and `nearby` call the system's DNS-SD through FFI, and `iroh` makes one
  `getifaddrs` call (its tests also call `getrlimit` and `setrlimit`). Miri has not been run on them.
- The plain key file is the default; sealing the key under hardware is opt-in.

## Dependencies

`deny.toml` is the dependency policy: a dependency may carry an OSI-approved permissive license (MIT, Apache-2.0, BSD,
ISC, Zlib, Unicode and the like); copyleft is refused, as are unknown registries and git sources other than the one
listed. Run `cargo deny check` at the repository root.
