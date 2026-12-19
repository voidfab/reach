# reach_client


The one crate a reach client links. A client registers the routes it can use (`Routes`) and calls `connect`: a
staggered race over them, where a route has won only when the protocol's own first exchange succeeded on it (an
opened session decides nothing; the hello does). `connect_remembered` is the same for a client that remembers which
route won last on the network it is on: that route alone first, the race only when it fails. `backoff` is the one
reconnect policy for a client that redials, and `discover` offers what a local-network browse found to the routes.

## Features

- `iroh`: the iroh route (`reach_client::iroh`): pairing, the record, the dial and its recovery.
- `voice`: `vulpine/voice/1` for a client (`reach_client::voice`).
- `dnssd`: browse the local network for a gateway's record (`reach_client::dnssd`).

With no feature it links `reach_core` alone, spawns nothing and takes its timer from the caller (`Sleep`), so it
fits any runtime.

## Test

```sh
cargo test --locked -p reach_client --all-features
```
