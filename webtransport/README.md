# reach_webtransport


Reach's WebTransport door: the way in for a client that cannot open the carrier's own QUIC, which today means a
browser. The door hello is `reach_core::door`.

It follows the library rules: no gateway type or dependency, MIT or Apache-2.0 code only. A gateway serves it
beside its carrier; a browser reaches it with a client of the same hello (that client is not in this repository).

## What it does

- `Door`: listens for WebTransport over HTTP/3 on one UDP port with a `DoorCert`, runs the door hello on every
  arrival, and hands each admitted session out as a `reach_core::session::Listener`. It holds no paired list: the
  caller's `Admit` decides, and is asked only for a key whose proof held.
  `rotate` swaps the certificate for new connections, and `recheck` closes every session `Admit` no longer
  admits.
- `DoorCert`: a self-signed ECDSA P-256 certificate valid for 13 days, the kind a browser accepts by its hash
  alone. `fingerprint()` is the hash a client pins.
- `DoorRoute`: the native client, a `reach_core::session::Route`. It pins the door's certificate by hash and
  answers the hello through a signer it is handed, so the key stays with the caller. The tests, the conformance
  kit and a native client use it; a browser will use a client of the same hello, which lives outside this repository.

Both ends give the protocol a `reach_core::session::Session`, so anything written on that seam (voice is) runs
through a door unchanged.

## Rules

- The door reads no protocol byte until the hello has proved a key and `Admit` has admitted it.
- The proof is checked before the paired list is read.
- No key, address, host name or proof is formatted into an error or a `Debug`.
- It needs a tokio runtime: `Door::bind` and a route's first dial are called inside one.

## Dependencies

`web-transport-noq` 0.4.5 (MIT OR Apache-2.0), pinned exactly, with its `ring` feature. It sits on `noq` 1.7, the
QUIC stack iroh already brings, so a helper that links this door still links one QUIC implementation. It adds nine
packages no reach lock held before: `web-transport-noq`, `web-transport-proto`, `web-transport-trait`, `kio`,
`sfv`, `fastbloom`, `siphasher`, `libm` and `pin-utils`. `rcgen`, `ring`, `time`, `tokio` and `url` were already
in `reach_iroh`'s graph.

## Tests

```sh
cargo test --locked -p reach_webtransport
cargo test --release --locked -p reach_webtransport --test kit -- --ignored --nocapture
```

The first runs the conformance kit and the refusal tests on loopback. The second prints the door's timing: dial to
an admitted session, and a datagram's round trip.
