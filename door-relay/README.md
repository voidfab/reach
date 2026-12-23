# vulpine-door-relay

Reach's relay door: a machine with a public address that passes a browser's sealed packets to the gateway it is
paired with. It ends no connection and holds no certificate, so it cannot read what it carries.

```
vulpine-door-relay pair INVITATION|- [--attest-with PROGRAM] [--dir DIR]
vulpine-door-relay serve [--doors webtransport,webrtc] [--webtransport-port N] [--webrtc-port N] [--dir DIR]
vulpine-door-relay id [--dir DIR]
vulpine-door-relay --help | --version
```

- `DIR` is the relay's folder: its key (`secret.key`, owner-only), its public half (`endpoint.id`) and the gateway it
  paired with (`gateway.json`). `VULPINE_DOOR_RELAY_DIR` names it when `--dir` is absent. A folder that does not exist
  is made, for its owner alone; one that others can use is refused and left as it is.
- `pair` redeems an invitation made on the gateway's machine with `vulpine-reach invite --label NAME --grant door`; a
  dash reads it from standard input. The gateway takes a `door` row only with `--attest-with`, the absolute path of a
  signer program whose public key is in its `[reach] attest_keys`. `src/attest.rs` says what that program reads and
  prints.
- `serve` listens on UDP 28844 (WebTransport) and 28845 (WebRTC) on every interface until ctrl-c or SIGTERM. Three
  seconds in, it says whether the gateway took its session.
- `id` prints the relay's public id, for an iroh relay's allow-list. Like `pair`, it makes the key on first use.
- It reads no config file. It prints no secret key, and no address or host name but what iroh's own words for a failed
  bind or dial may name; an error about its folder names the folder.

A relay holds 64 browsers' places. One whose session the gateway admitted keeps its place, whoever else sends. An
unpaired sender on many addresses can take the places that are left for as long as it sends, and a source address can
be forged, so put a rate limit on the two UDP ports in front of a relay that the internet can reach.

`serve` binds one IPv6 socket for each door that takes IPv4 as well, as Linux and macOS do by default; where IPv6 is
off, or an IPv6 socket takes no IPv4, it does not start or hears IPv6 alone.

The gateway's side is `vulpine-reach serve`, built with `--features door`, with `[reach] door_relay = true` and the
doors listed in `[reach] doors`. `vulpine-reach door relay` runs this same relay from the other program.

Build it with `cargo build --release --locked -p reach_door_relay`; it needs a C compiler (for `ring`). As a library,
`DoorRelay::spawn` runs a relay, and `pair`, `store::Store` and `attest::CommandAttester` are the pieces the program is
made of.
