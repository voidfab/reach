# reach_iroh

Reach over iroh: the carrier library. It dials a gateway by its key over iroh (QUIC, hole-punched, with a relay when
no direct path forms), pairs a device with a one-use invitation, keeps the paired list, and runs the accept rule
before a byte of any protocol is read. A gateway's helper serves its protocols through it; a client links it through
`reach_client`'s `iroh` feature. It names no binary and no relay server: a protocol the embedding helper adds beside
its own reaches the endpoint through `HelperOptions::served`.

## What it holds

| area | modules |
|---|---|
| the route and the bridge | `lib.rs` (`IrohRoute`, `Bridge`: one stream per pipe on `vulpine/ws/1`, `vulpine/relay/1`, `vulpine/quic/1`), `client.rs` (dialing, kept endpoints and addresses), `direct.rs`, `client_home.rs` (home addresses only on their own network) |
| pairing and the accept rule | `pairing.rs`, `pairing_file.rs` and `pairing_downgrade.rs` (the key, invitations and the paired list as owner-only files, and the rollback of that list), `helper.rs` and `gate.rs` (the accept rule that closes an unpaired key, or a row that does not grant the ALPN, before a byte; revocation that closes live connections) |
| roles and grants | re-exported from `reach_core::roles`: a role per row, grants that narrow it, services checked against the row before a dial |
| ssh and TCP services | `forward.rs` (`vulpine/tcp/1`: one stream per TCP connection to a service on the helper's loopback allow-list; the client's `forward` listener and its `proxy`, usable as ssh's ProxyCommand) |
| key custody | `custody.rs` (the key sealed at rest; sealing always rotates), `custody_piv.rs` (a YubiKey's PIV slot over PC/SC, macOS), `custody_se.rs` (the Secure Enclave), `attest.rs` (a hardware attestation of a new key at pairing, required for sensitive rows) |
| agent keys | `delegate.rs` and `delegate_wire.rs` (a throwaway key vouched for by a paired `agent-signer` row, admitted once on `vulpine/delegate/1`), `mcp.rs`, `mcp_lease.rs`, `mcp_shim.rs` (one agent session per stream on `vulpine/mcp/1`) |
| the brain link | `brain.rs`, `brain_launch.rs` (`vulpine/brain/1`: a brain's own key, served to its pinned gateway alone) |
| presence | `presence.rs` (one iroh-gossip topic per home on `vulpine/presence/1`, a signed beat per paired machine) |
| same host | `local.rs` (a Unix-datagram custom transport, so a local client meets the same handshake and accept rule as a remote one) |
| voice | `voice.rs` (`vulpine/voice/1`: a versioned control stream and media frames as QUIC datagrams with an epoch fence), `voice_opus.rs` (the Opus pair), `voice_bridge.rs` (the gateway side), `voice_client.rs` and `voice_jitter.rs` (the client relay and its jitter buffer); behind the `voice` feature |
| asset packs | `blobs.rs`, `blobs_transfer.rs`, `blobs_path.rs`, `blobs_models.rs` (`vulpine/blobs/1` over iroh-blobs: a size proof before payload, resume from verified chunks, a receipt that names its path); behind the `blobs` feature |
| reach through a paired device | `hop.rs`, `hop_list.rs`, `client_hop.rs` (a forwarder carries another device's sealed session) |
| discovery and the network | `discover.rs` (the DNS-SD record through `reach_dnssd`), `answering.rs` (advertise only addresses this host answers from), `relay_pick.rs`, `relay_access.rs`, `allowlist.rs`, `path_log.rs` (a redacted log of iroh's path events), `pq.rs` (the hybrid X25519MLKEM768 key exchange, offered first) |

## Features

- `blobs` (default): asset packs over iroh-blobs.
- `piv` (default): the `yk-piv` sealer over PC/SC; it refuses plainly off macOS.
- `voice`: the Opus codec, the gateway bridge and the client relay. A default build compiles no Opus.
- `loopback-only`: tests bind loopback alone, so nothing leaves the machine.

## Rules

- Nothing is admitted before the accept rule: an unpaired key, or a row that does not grant the protocol, is closed
  at the handshake with a close code, before a byte.
- A key, a token, an address or an endpoint id never reaches a log line or a `Debug`; a paired row's public read
  carries only its label, role, grants and times.
- Every state file is owner-only, written through a temporary file and a rename, under a lock.
- Every optional service is off by default.

## Test

```sh
cargo test --locked -p reach_iroh
cargo test --locked -p reach_iroh --all-features
cargo test --release --locked -p reach_iroh --features voice --lib voice::opus -- --nocapture
```

Everything runs over iroh's local test relay on loopback; nothing leaves the machine. [`kit.rs`](tests/kit.rs) runs
the conformance kit on two carriers; [`tcp_forward.rs`](tests/tcp_forward.rs) drives `proxy` and `forward` against a
loopback stand-in for sshd; [`roles.rs`](tests/roles.rs), [`brain.rs`](tests/brain.rs),
[`delegate.rs`](tests/delegate.rs), [`same_host.rs`](tests/same_host.rs), [`blobs.rs`](tests/blobs.rs),
[`hop.rs`](tests/hop.rs) and the `tests/voice*.rs` files prove each area end to end. The voice tests use a generated
speech-like signal, never recorded audio. Timing bounds stretch with the host's load ([`load`](tests/load)); on
a small or busy machine run the suite with `RUST_TEST_THREADS=2`.
