# reach

Reach connects a device to a home gateway it has paired with: over iroh (QUIC, hole-punched, with a relay when no
direct path forms), from a browser through a WebTransport or WebRTC door, or on the local network. Every route ends
at the same accept rule: a key is admitted only when it is paired and its row grants the protocol it opens, and that
is decided before a byte of the protocol is read.

Two programs come with it: `vulpine-reach` (in `cli`), which serves a machine and dials it from the ones you paired,
and `vulpine-door-relay` (in `door-relay`), which lets a browser in through a machine with a public address.
The README in the `cli` folder starts with a session on one machine.

The library is one contract and the adapters built on it. The contract crate names no socket, no async runtime and
no carrier, so a protocol written against its `Session` seam runs unchanged over iroh, through a door, or over the
kit's in-memory carrier in a test.

## Crates

| crate | what it is |
|---|---|
| `reach_core` | the contract: protocol names, roles and grants, the service header, close codes, the paired row and `PeerId`, the accept rule, the path report, the door hello, reach through a paired device (`hop`), the pairing attestation (feature `attest`) and the `Route`, `Session`, `Listener` and `Discovery` traits (feature `session`). No network code |
| `reach_kit` | the conformance kit: the rules a carrier or door passes (`check`: echo, unpaired, role, revoke, datagram cap), `mem`, an in-memory carrier for protocol tests, and `fault`, a seeded fault model (loss, duplicates, reordering, delay, a rate limit, outages). No runtime |
| `reach_media` | media riders: AES67-style L24/L16 RTP audio (sequence wrap, loss, reordering, RFC 3550 jitter, receiver reports), whole video frames cut into datagrams and reassembled under caps, PTP-to-RTP clock arithmetic and SDP media lines. No vendor SDK, no runtime; nothing serves it yet |
| `reach_client` | the one crate a client links: `connect()` over the routes it registers (a staggered race, won by the protocol's own first exchange), `connect_remembered()` for a client that remembers which route won on its network, the reconnect policy, and the adapters as features (`iroh`, `voice`) |
| `reach_dnssd` | discovery over DNS-SD through the system's own responder: the record a gateway advertises and the browse that lists it |
| `reach_webtransport` | the WebTransport door: an HTTP/3 listener behind the door hello, and a native client route for it |
| `reach_webrtc` | the WebRTC door: data channels over ICE-lite, DTLS and SCTP on one UDP port, with no signaling server |
| `reach_iroh` | the iroh carrier: the route, pairing and the paired list, the accept gate, the gateway-side endpoint that serves paired protocols, key custody, delegated agent keys, presence, forwarding through a paired device, discovery and the voice protocol |
| `reach_nearby` | gateways nearby: the DNS-SD record a gateway advertises, the browse that lists it, and the one-use pairing request an owner approves with a short code |
| `reach_helper` | the `vulpine-reach` program: serve, invite, pair, open, forward, key custody and the rest, with the browser doors (feature `door`) and the relay door's gateway side |
| `reach_door_relay` | the relay door and its program `vulpine-door-relay`: it passes a browser's sealed packets to the gateway it is paired with |

The crates without a program use the names `REACH_*`, `~/.local/state/reach` and `~/.config/reach/reach.toml` unless the
program that embeds them sets others (`reach_iroh::names::set`). `vulpine-reach` sets vulpine's.

## Rules

- `reach_core`, `reach_kit` and `reach_media` name no carrier, no socket and no async runtime. `reach_core`'s
  contract test asks `cargo tree` for the crate's own dependency graph and fails if one appears.
- `reach_client` is the one fenced exception: its `iroh` feature compiles the iroh adapter. With no feature it links
  `reach_core` alone, spawns nothing and takes its timer from the caller.
- Cryptography is opt-in. `reach_core`'s `attest` feature (off by default) brings `ring` and `blake3` for the pairing
  attestation's signature check and statement hash, and `session` brings `bytes` for datagram payloads; with neither
  the crate depends on `serde` alone.
- MIT or Apache-2.0 code only, and redistributable fixtures. `deny.toml` holds the license and advisory policy.
- A protocol's name is `vulpine/<word>/<version>`. A change to its bytes takes a new version. The table is
  `reach_core::alpn::ALL`.

## Discovery

`reach_core::session::Discovery` finds gateways before a session exists. A browse yields `Found {label, tag, hints}`:
the tag is the gateway key's short public tag (`PeerId::tag`), and each hint is a route's word with that route's own
address text. `reach_client::discover(routes, discoveries, tag)` runs the discoveries a client registers and offers
every hint found under its own gateway's tag to the routes of that word (`Route::hint`). A route keeps a hint only as
one more thing to try after what its record names has failed.

What is found is never trust: a record on the network is unsigned, and the dial proves the key. `Hint` prints its
route word and never its address.

## Adding a carrier or a door

Implement `reach_core::session::{Route, Session, Listener}` for it, put the accept rule
(`reach_core::accept::admit`) at its listener, then describe it to the kit as a `reach_kit::Carrier` and call
`reach_kit::check` from a test. `reach_iroh`'s `kit` test is the worked example, on two carriers. The kit
names the rule a carrier breaks (`<carrier> fails the <rule> rule: <why>`) and never waits forever on a session
that should have closed.

## Build and test

```sh
cargo test --locked --workspace --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
cargo deny check
```

The timing tests (a voice turn under faults, the doors' kits) are sized for a quiet host; on a small or busy machine
run them two at a time with `RUST_TEST_THREADS=2`. The DNS-SD, PIV and Secure Enclave code is macOS-only and is
checked on a Mac. The fuzz targets (`*/fuzz`, each a workspace of its own outside this one) build with `cargo fuzz`; the
Kani proof harnesses are `cfg(kani)` modules of `core` and `dnssd` and build with `cargo kani`.

## License

Licensed under either of the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license
([LICENSE-MIT](LICENSE-MIT)), at your option. Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.

Security reports: see [SECURITY.md](SECURITY.md). One file derives from another MIT OR Apache-2.0 crate: see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
