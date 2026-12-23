# reach_webrtc

Reach's WebRTC door: the way in for a browser that has no WebTransport, over data channels, with no signaling
server. The door hello is `reach_core::door`; the frames on the reliable channel are `reach_core::door_rtc`.

It follows the library rules (no gateway type or dependency, MIT or Apache-2.0 code only), with one license
exception named under *Dependencies*. A gateway serves it beside its carrier; a browser reaches it with a
client of the same hello (that client is not in this repository).

## What it does

- `Door`: listens on one UDP port. A client's first ICE check makes its connection; DTLS and SCTP follow on the
  same socket; the door hello runs on the reliable data channel; each admitted session is handed out as a
  `reach_core::session::Listener`. It holds no paired list: the caller's `Admit` decides, and is asked only for a
  key whose proof held. `rotate` swaps the certificate for new connections, and `recheck` closes every session
  `Admit` no longer admits.
- `Cert`: the DTLS certificate the door serves and its private key. The door makes none: it is handed the
  certificates it serves, so a helper can serve the same ones on both of its doors under one pins list.
- `DoorRoute`: the native client, a `reach_core::session::Route`. It pins the door's certificate by hash and
  answers the hello through a signer it is handed, so the key stays with the caller. The tests and the
  conformance kit use it; a browser uses a client of the same hello, which lives outside this repository.

Both ends give the protocol a `reach_core::session::Session`: any number of streams ride the one reliable channel
as frames (`reach_core::door_rtc`), and datagrams ride the unreliable one, at most 1,024 bytes each.

## No signaling

A WebRTC connection normally starts with the two sides exchanging session descriptions through a server. This
door has none. The ICE name and password, the SCTP port and the two data channels are fixed by the contract, so a
client builds the door's half of the description itself from two things it was handed: the door's address and
its certificate's hash.

The door does not punch through a NAT from its side and uses no STUN or TURN server. A client reaches it where it
can reach the door's address: the LAN, or a published port.

## Rules

- The ICE name and password are public and prove nothing. The certificate's hash proves the door to the client.
  Nothing proves the client until the hello.
- The door reads no protocol byte, and lets the client open no stream and send no datagram, until the hello has
  proved a key and `Admit` has admitted it.
- The proof is checked before the paired list is read.
- No key, address, host name or proof is formatted into an error or a `Debug`.
- A panic inside the WebRTC stack while it handles one connection's packet ends that connection, never the door.
- It needs a tokio runtime: `Door::bind` and a route's dials are called inside one.

## Limits

A client's first check makes a connection before anything proves that the sender is at its address, so a flood of
forged checks costs the door work. On one release build on Linux, honest clients were still admitted in 1 to 6 ms
beside 1,000 false checks a second; at 3,000 a second most of them timed out. The seats a door keeps per source do
not stop this, because a source address can be forged. Put a rate limit on the UDP port in front of a door that the
internet can reach.

## Dependencies

`str0m` 0.25.0 and `dimpl` 0.9.0 (both MIT OR Apache-2.0, the same author), pinned exactly. `str0m` is the WebRTC
stack: it opens no socket and names no runtime, so the door feeds it from its own UDP socket. `dimpl` is its DTLS.

- **No `aws-lc-rs` and no OpenSSL.** `str0m`'s default features are off, and the door carries its own crypto
  provider (`src/crypto.rs`): `ring` for STUN's HMAC and the digests, `dimpl` on its RustCrypto backend for DTLS,
  and no SRTP, because the door carries no media.
- **One license exception:** `x25519-dalek` 3.0.0 is BSD-3-Clause, and `dimpl`'s RustCrypto backend needs it. It is
  the one accepted exception. `curve25519-dalek`, under the same license, was already in the helper's lock.
- **What the lock adds.** 159 packages, 103 of them already in `reach_iroh`'s graph at the same version.
  33 crates are new to the reach locks: `str0m`, `str0m-proto`, `is`, `dimpl`, `sctp-proto`, the RustCrypto
  crates DTLS needs (`p256`, `p384`, `ecdsa`, `elliptic-curve`, `x25519-dalek`, `hkdf`, `hmac`, `ccm`,
  `chacha20poly1305`, `poly1305`, `x509-cert`, `sec1`, `rfc6979`, `crypto-bigint`, `primefield`, `primeorder`,
  `ff`, `group`, `wnaf`, `cpubits`, `der_derive`, `flagset`), `crc`, `crc-catalog`, `rand_chacha`, `ppv-lite86`,
  and two that only a WASI build compiles (`wasip2`, `wit-bindgen`). 22 more are a second version of a crate the
  helper's lock already holds.

## Tests

```sh
cargo test --locked -p reach_webrtc
cargo test --release --locked -p reach_webrtc --test kit -- --ignored --nocapture
```

The first runs the conformance kit and the door's own tests on loopback. The second prints the door's timing:
dial to an admitted session, and a datagram's round trip.
