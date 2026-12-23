# vulpine-reach

`vulpine-reach` is reach at the command line: one program that serves a machine you want to reach, and dials it from
the machines you have paired. Vulpine, the home voice assistant reach was written for, installs it on the gateway and
on every client, but it needs neither: two machines and an iroh relay are enough to carry a service of your own.

`vulpine-reach --help` lists every verb. The crate is `reach_helper`: the program, and a library that re-exports
`reach_iroh` and adds the browser doors and the relay door's gateway side.

## Try it on one machine

This needs no relay, no network and no second machine. Put this in `~/.config/vulpine/reach.toml`:

```toml
[reach]
enabled = true
same_host = true
key_custody = "file"
helper_services = "echo=127.0.0.1:9000"
```

Have something listen on port 9000 (`nc -lk 9000` will do), then (on macOS, from a folder whose path has no space or
comma: the build passes it to the linker):

```sh
cargo build --release -p reach_helper
export PATH="$PWD/target/release:$PATH"
vulpine-reach serve &
sleep 1                                 # until it says "serving"
vulpine-reach local pair --label me
vulpine-reach local open quic:echo      # stdin and stdout, over one stream to port 9000
```

## Two machines

On the machine to reach, take out `same_host` and name an iroh relay:

```toml
helper_relay_url = "https://relay.example.com"
helper_relay_fallback = "public"    # iroh's public relays when yours does not answer
```

`vulpine-reach serve` runs there. `vulpine-reach invite --label laptop` prints an invitation that pairs one key and
lasts ten minutes. On the laptop, `vulpine-reach pair -` reads it from standard input, and
`vulpine-reach open quic:echo` opens the service. `vulpine-reach paired` lists who is paired, and
`vulpine-reach revoke laptop` removes the row and closes its connections.

## What needs more

- **ssh and other TCP services** (`forward`, `proxy`, a `tcp:` grant), and the `brain`, `agent-signer`, `hop` and
  `door` rows, pair only with a hardware attestation: pass `--attest-with builtin:piv` for a YubiKey's slot 9d, or a
  signer program of your own, and list its public key in `[reach] attest_keys`.
- **A sealed key.** `key_custody` is `"sealed"` unless you say otherwise, and `serve` then exits 78 until
  `vulpine-reach seal` has put the key under a YubiKey. `"file"` keeps it in an owner-only file. The third sealer,
  `se` (a Mac's Secure Enclave), runs a helper program named `vulpine-enclave` that is not in this repository.
- **Browser doors** need `--features door`, and `voice` needs `--features voice`.
- **Bridges** carry a protocol to a program you supply: `brain_command` for `brain serve`, `helper_mcp_command` for
  `mcp`, `helper_ws` for `ws` and voice. `blobs share DIR` works alone; `blobs share --preset models` asks an
  installed `vulpine` command which files to share, and says so when there is none.
- `lan-probe`, and `lan-echo --as-agent`, are for macOS, whose Local Network permission is asked per program. Both take
  `--result FILE`, which writes their report over FILE. `lan-echo serve` listens on every interface for as long as it
  runs, and sends back only its own pings.
- **Tests.** `cargo test -p reach_helper` skips the browser and relay door tests; add `--all-features` to run them.
- **Your own macOS build** carries the bundle identifier `com.voidfab.vulpine.reach` (`macos/vulpine-reach-Info.plist`):
  change it before you sign and share one.

## Verbs made for Vulpine

Some verbs exist for the Vulpine gateway and its apps, and their comments name parts of it. They work without it, but
you are unlikely to want them: `paired --json` (the gateway's settings window, "the Admin", lists paired devices from
it), `pair - --json` (an app's own pairing screen), `came` (which paired device a local connection came through),
`wake-sign` (waking a phone), `brain dial` (it stands in
for `pi`, the agent program the gateway runs as its brain), `voice relay` (the apps' voice link), `route` (the route that
won last) and `blobs share --preset models`.

Those comments also name `vulpine-relay` and the settings `[reach] remember` and `[reach] voice_command`. That program
and those keys belong to the apps' own relay, which is not in this repository; nothing here reads them.

## Files and names

| what | where |
|---|---|
| config | `$VULPINE_CONFIG`, else `~/.config/vulpine/reach.toml`; only the `[reach]` table is read |
| state | `--state DIR`, else `$VULPINE_STATE_DIR`, else `~/.local/state/vulpine`; the key and the paired list are in its `reach/` folder |

One more file is read when it is there: `~/.local/state/vulpine/admin-config-overlay.json`, which the gateway's
settings window writes. Its `reach.enabled`, `true` or `false`, wins over the config's `enabled`. `--state` does not
move it.

The settings are listed at the top of `iroh/src/settings.rs`. A program that embeds `reach_iroh`
gives its own names with `reach_iroh::names::set`.

Exit codes: 0 done, 1 refused or not found, 2 usage or config, 69 when `brain dial` cannot reach the brain, 75 when
`serve` stops so that its service manager starts it again (its own relay answers once more), 78 when the sealed key
cannot be read. No secret key and no invitation is ever logged, and no address but what iroh's own
words for a failed bind or dial may name; an error about a file names its path. `door invite` and `door link` print
this machine's private addresses on standard output, inside the link they make.
