# reach_nearby


Gateways nearby: the DNS-SD record a gateway advertises on the home network, the browse that lists it, and the
one-use pairing request an owner approves with a short code.

- `txt` and `nearby`: the record's TXT keys and the browse's view of each gateway found, with every port read from
  the record.
- `bonjour` (macOS): the system's own responder, through FFI.
- `door` (feature `door`): the pairing request's wire, a short-authentication-string key agreement (one JSON line
  each way, an ephemeral X25519 key and a commitment to a nonce, compared as a code the owner reads on both
  screens), and its sealed answer.
- `pair` (feature `pair`): the reach helper's `pair --json` answer, read the same way by every shell that redeems an
  invitation.

## Rules

- A record found on the network is a place to dial, never trust: it is unsigned, and the dial proves the key.
- No address, host name or whole key is formatted into a `Debug` or an error.
- The default build depends on `serde` and `libc` alone; `door` adds `ring`.

## Test

```sh
cargo test --locked -p reach_nearby --all-features
```
