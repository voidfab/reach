# reach_dnssd


Reach discovery over DNS-SD: the record a reach gateway advertises on the local network, and the browse that
lists it, through the system's own responder.

It follows the library rules (no gateway type or dependency, MIT or Apache-2.0 code only) and depends on
`reach_core` and `libc`.

## What it does

- `Record` and `advertise`: one DNS-SD service, `_vulpine-reach._udp`, registered with the system's own responder
  and held until the returned value is dropped. The SRV port is the helper's UDP port. The TXT record carries a
  version and the gateway key's eight-character public tag, and nothing else.
- `DnsSd`: the browse, as a `reach_core::session::Discovery`. Each gateway is listed once, as a `Found` whose hints
  are `iroh` route addresses.

The system's responder does the multicast and publishes the PTR record, so `dns-sd -B _vulpine-reach._udp`,
Apple's `NWBrowser` and Android's `NsdManager` list the helper. This crate opens no socket and names no async
runtime: a browse runs on a thread of its own and ends when its window passes or it is dropped.

## Rules

- What is found is a place to dial, never trust. The record is unsigned, so anything on the network can announce
  any tag. A client's dial still names its gateway's key, and the handshake proves it.
- No address, host name or whole key is ever formatted: `Hint` and `Resolved` print neither.
- macOS and iOS only today (`dns_sd.h` in libSystem). Elsewhere `advertise` answers `Unsupported` and a browse
  lists nothing.

## Run and test

```sh
cargo test --locked -p reach_dnssd
cargo test --locked -p reach_dnssd -- --ignored
cargo clippy --locked --all-targets -p reach_dnssd -- -D warnings
```

The ignored tests use the machine's own responder, scoped to that machine, so nothing leaves it. One of them runs
`/usr/bin/dns-sd -B` to show that a browser other than ours lists the record.
