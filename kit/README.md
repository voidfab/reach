# reach_kit


The reach conformance kit: the rules every reach carrier and door passes, an in-memory carrier for protocol tests,
and a seeded fault model. No runtime, no network code.

- `check(carrier)` runs every rule against a `Carrier` and names the one it breaks (`<carrier> fails the <rule>
  rule: <why>`): `echo` (bytes and datagrams come back whole), `unpaired` (an unpaired key is closed before a byte),
  `role` (a row that does not grant the protocol is refused), `revoke` (revoking a row closes its live session) and
  `datagram_cap` (an oversized datagram is refused, not cut).
- `mem`: an in-memory carrier that implements `reach_core`'s `Route`, `Session` and `Listener`, so a protocol can be
  tested with no network.
- `fault`: loss, duplicates, reordering, delay, a rate limit and outages, from a seed, for a carrier to apply.

The kit never waits forever on a session that should have closed.

## Example

A carrier describes itself to the kit as a `reach_kit::Carrier` and calls `reach_kit::check` from a test; the iroh
carrier's `kit` test and the two doors' `kit` tests are worked examples.

## Test

```sh
cargo test --locked -p reach_kit
```
