# reach_core


The reach contract: what every reach carrier, door and client shares, with no network code. Protocol names
(`alpn`), roles and grants (`roles`), the service header a stream opens with (`service`), close codes (`close`),
the paired row and its label rule (`pairing`), a key's public identity (`PeerId`), the accept rule (`accept`), the
path report (`path`), the door hello (`door`, `door_rtc`, `door_link`, `door_relay`), reach through a paired device
(`hop`), passkey rows (`passkey`) and the wake request (`wake`).

## Features

- `session` (off by default): the `Route`, `Session`, `Listener` and `Discovery` traits, with `bytes` for datagram
  payloads.
- `attest` (off by default): the pairing attestation's statement, signature check and pin policy, with `ring` and
  `blake3`.

With neither, the crate depends on `serde` alone.

## The accept rule

`accept::admit(row, alpn, mode, delegated)` decides one connection before a byte of its protocol is read: no row is
`Unpaired`, a row that does not grant the ALPN is refused by role, a sensitive row without the attestation its
mode needs is refused by custody, and a delegated key is admitted once on what its delegation names. Every carrier
and door calls the same function, so a key gets the same answer whichever way it arrives.

## What it does not do

It opens no socket, spawns no task and names no async runtime or carrier; its
[`contract.rs`](tests/contract.rs) test asks `cargo tree` for the crate's dependency graph and fails if one appears. It never formats a key, an address or a token into an error or a `Debug`.

## Test

```sh
cargo test --locked -p reach_core --all-features
```

The Kani proof harnesses (`src/proofs.rs`) build only under `cargo kani`; the fuzz targets live in `fuzz/`.
