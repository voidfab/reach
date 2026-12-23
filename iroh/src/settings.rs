//! Where the host program keeps its state and what it reads from the config.
//!
//! - **State**: `<state root>/reach/`, the state root being the process's [`Names`]' state variable
//!   (`REACH_STATE_DIR` for reach's own), else its folder under `~/.local/state` (`reach`).
//! - **Config**: the `[reach]` table of the config file the gateway reads, named the same way (`REACH_CONFIG`, else
//!   `~/.config/reach/reach.toml`); a product that ships the helper sets its own names ([`crate::names`]). The relay reads `enabled`, `routes` and
//!   `command` from the same table and ignores the rest; the helper reads `enabled` and its own `helper_*` keys:
//!
//! ```toml
//! [reach]
//! enabled = false                             # the helper serves only when true (absent: off)
//! helper_relay_url = "https://relay.example"  # the relay the helper homes on (ours); required to serve
//! helper_relay_fallback = "public"            # ours silent at start, iroh's public relays (default "none")
//! helper_ws = "127.0.0.1:8787"                # vulpine/ws/1 bridges here (loopback only)
//! helper_relay_bridge = "127.0.0.1:8799"      # vulpine/relay/1 bridges here (loopback only)
//! helper_relay_command = "/path/vulpine-voice-gateway"  # or: vulpine/relay/1 runs this per stream over stdio
//! helper_relay_args = "relay-bridge"          # its fixed arguments, split on spaces (the relay's iroh route)
//! helper_services = "echo=127.0.0.1:9000"     # vulpine/quic/1's closed table, comma-separated (loopback only)
//! helper_tcp = "ssh"                          # vulpine/tcp/1's allow-list: `ssh` is 127.0.0.1:22, or name=address
//! key_custody = "sealed"                      # serve only from secret.key.sealed (default); "file" is the rollback
//! sealer = "yk-hmac"                          # the sealer `serve` unseals with (yk-hmac, the default; yk-piv; se:
//! this Mac's Secure Enclave)
//! helper_ykman = "/opt/homebrew/bin/ykman"    # the ykman (or ykchalresp) yk-hmac runs; an absolute path
//! helper_enclave = "/path/vulpine-enclave"    # the Swift helper se runs; unset: beside this binary
//! attest = "sensitive"                        # attestation for brain, agent-signer and tcp rows; "off" rolls back
//! attest_keys = "<hex>, <hex>"                # the only public keys allowed to attest (empty: no sensitive row pairs)
//! helper_brain = "127.0.0.1:8790"             # the brain link listens here (loopback only); unset: off
//! brain_command = "/opt/homebrew/bin/pi"      # the brain `brain serve` runs per session
//! brain_args = "--mode rpc"                   # its fixed arguments, split on spaces
//! brain_key_custody = "sealed"                # the brain's own key, sealed like the helper's; "file" rolls back
//! brain_launch = "fixed"                      # "gateway" takes the gateway's pi arguments over the link
//! delegations = false                         # serve vulpine/delegate/1 (agent keys); false (default) accepts none
//! delegate_max_live = 3600                    # seconds a delegated connection may outlive its delegation (1-3600)
//! presence = false                            # signed beats over iroh-gossip, who is online (helper and beacon)
//! same_host = false                           # same-host clients over the helper's Unix socket (`local` commands)
//! voice = false                               # serve vulpine/voice/1, bridged to helper_ws (a `voice` build)
//! mcp = false                                 # serve vulpine/mcp/1 (agent sessions, delegated keys only)
//! helper_mcp_command = "/path/vulpine-agent-link"  # its connector, run per session over stdio (unset: refused)
//! helper_mcp_args = "stdio"                   # fixed arguments; the helper appends --subject --label --lease --project
//! mcp_max_frame = 65536                       # bytes per MCP message (1-262144)
//! mcp_machine_sessions = 6                    # live sessions per agent-signer row (1-16), checked at op 3
//! mcp_sessions = 32                           # live sessions on the helper (1-64)
//! blobs = false                               # serve vulpine/blobs/1 (asset packs) and allow `blobs fetch`
//! blobs_max_bytes = 1073741824                # the most one pack may hold, on share and on fetch (1 B-64 GiB)
//! pq = "prefer"                               # hybrid X25519MLKEM768 first ("prefer"); "require" refuses classical
//! helper_port = 7843                          # the helper's UDP port (the default); 0 picks a free one each start
//! invite_direct = true                        # invitations carry this host's LAN addresses too (the default)
//! discovery = ["dnssd"]                       # how the helper is found on the local network; default []: it is not
//! doors = ["webtransport", "webrtc"]          # the doors served for browsers (a `door` build); default []: none
//! door_port = 28844                           # the WebTransport door's UDP port (the default)
//! door_rtc_port = 28845                       # the WebRTC door's UDP port (the default)
//! door_page = "https://example.com/app"       # the page `door invite` puts its link on; unset: name it with --page
//! door_relay = false                          # serve vulpine/door/1 to a paired relay; on a relay: let it run
//! door_relay_host = "relay.example.com"       # the relay a door link names; unset: the link names none
//! door_relay_port = 28844                     # that relay's WebTransport port (the default)
//! door_relay_rtc_port = 28845                 # that relay's WebRTC port (the default)
//! hop = false                                 # reach through a paired device: serve it, be one, or use one
//! hold = false                                # client: `open` asks this folder's `hold` for its stream
//! wake_sign = false                           # sign the gateway's wake requests to a hosted push relay
//! relay_allowlist = "off"                     # keep an iroh relay's allow-list equal to the paired list: "local",
//!                                             # "cloud", or "off" (the default)
//! relay_access_listen = "192.0.2.10:7844"     # answer an iroh relay's access asks here; unset: off
//! relay_access_from = "192.0.2.20"            # the only callers answered; set both or neither
//! ```
//!
//! With `same_host = true` and no `helper_relay_url`, the helper serves the same host only (no relay, no IP transport)
//! and `invite` mints invitations only a same-host client can redeem.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use iroh::RelayUrl;

use crate::attest::{parse_keys, AttestMode, AttestPolicy};
use crate::custody::SealerKind;
use crate::delegate::MAX_LIVE_SECS;
use crate::helper::{Delegations, Targets};
use crate::names::{self, Names};
use crate::settings_words::{page, port, words};

/// The state root under the process's names ([`crate::names::current`]).
pub fn state_root(home: &Path, env: impl Fn(&str) -> Option<String>) -> PathBuf {
    state_root_in(&names::current(), home, env)
}

/// The state root under `names`: the first of its state variables that is set, else the first of its folders under
/// `home`'s `.local/state` that exists, else its first folder there.
pub fn state_root_in(names: &Names, home: &Path, env: impl Fn(&str) -> Option<String>) -> PathBuf {
    if let Some(dir) = names
        .state_env
        .iter()
        .find_map(|name| env(name).filter(|v| !v.is_empty()))
    {
        return PathBuf::from(dir);
    }
    first_existing(&home.join(".local/state"), names.state_roots)
}

/// The config file under the process's names ([`crate::names::current`]).
pub fn config_path(home: &Path, env: impl Fn(&str) -> Option<String>) -> PathBuf {
    config_path_in(&names::current(), home, env)
}

/// The config file under `names`: the first of its config variables that is set (a leading `~/` is `home`), else its
/// file in the first of its folders under `home`'s `.config` that exists, else in its first folder there.
pub fn config_path_in(names: &Names, home: &Path, env: impl Fn(&str) -> Option<String>) -> PathBuf {
    if let Some(named) = names
        .config_env
        .iter()
        .find_map(|name| env(name).filter(|v| !v.is_empty()))
    {
        return match named.strip_prefix("~/") {
            Some(rest) => home.join(rest),
            None => PathBuf::from(named),
        };
    }
    first_existing(&home.join(".config"), names.config_roots).join(names.config_file)
}

/// The first of `folders` under `base` that is a folder, else the first of them (`base` itself when there is none).
pub(crate) fn first_existing(base: &Path, folders: &[&str]) -> PathBuf {
    folders
        .iter()
        .map(|name| base.join(name))
        .find(|dir| dir.is_dir())
        .unwrap_or_else(|| base.join(folders.first().copied().unwrap_or_default()))
}

/// Where the helper's key lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyCustody {
    /// `secret.key.sealed` only; `serve` exits 78 rather than read or make a plain key (the default).
    #[default]
    Sealed,
    /// A plain `secret.key` (the behavior before custody): the explicit rollback, the envelope left unused.
    File,
}

/// The helper's reading of the `[reach]` table.
#[derive(Debug, Clone)]
pub struct HelperSettings {
    pub enabled: bool,
    pub relay_url: Option<RelayUrl>,
    /// `helper_relay_fallback`: `"public"` homes the helper on iroh's public relays
    /// when `helper_relay_url` does not answer at start (`crate::relay_pick`); a gateway app's Reach step can write
    /// it. `"none"` (the default: a hand-written table, the tests' dead relays) keeps today's behavior.
    pub relay_fallback: bool,
    pub targets: Targets,
    /// True when `ws` comes from the reach service-word registry rather than an explicit `helper_ws`.
    pub ws_from_registry: bool,
    pub custody: KeyCustody,
    pub sealer: SealerKind,
    /// `helper_ykman`: an absolute path, or None for the Homebrew paths.
    pub ykman: Option<PathBuf>,
    /// `helper_enclave`: the `se` sealer's Swift helper (an absolute path), or None for `vulpine-enclave`
    /// beside this binary (the gateway app's `Contents/Helpers`).
    pub enclave: Option<PathBuf>,
    pub attest: AttestPolicy,
    /// `helper_brain`: where the helper's brain link listens (loopback only); None: off.
    pub brain_link: Option<SocketAddr>,
    /// `relay_access_listen` and `relay_access_from`: where the fleet relay's access asks are answered
    /// (`crate::relay_access`; the overlay address) and the only callers answered (the relay host's overlay
    /// address, comma separated). Both or neither; None: off, the relay keeps its rendered allow-list.
    pub relay_access: Option<(SocketAddr, Vec<std::net::IpAddr>)>,
    /// The brain host's side (`brain serve`).
    pub brain: BrainSettings,
    /// `delegations` and `delegate_max_live`.
    pub delegations: Delegations,
    /// `presence`: the helper serves `vulpine/presence/1` and a client's `beacon` beats (off by default).
    pub presence: bool,
    /// `same_host`: the helper listens on its Unix socket and the `local` commands may dial it (off by default).
    pub same_host: bool,
    /// `voice`: the helper serves `vulpine/voice/1` (off by default; the operator turns it on). The
    /// session is bridged to `helper_ws`, and serving it needs a binary built with the `voice` feature.
    pub voice: bool,
    /// `helper_relay_command` and `helper_relay_args`: `vulpine/relay/1` runs `relay-bridge` per stream over stdio (the
    /// relay's iroh route) in place of `helper_relay_bridge`'s port; naming both is refused.
    pub relay_command: Option<crate::ChildCommand>,
    /// `invite_direct`: `invite` asks the running helper for its private LAN addresses and mints a version 2
    /// invitation with them, so a client on the same network pairs without the relay (on by default; false: version 1).
    pub invite_direct: bool,
    /// `relay_allowlist`: the helper keeps the fleet relay's allow-list current (`off`, the default; `local`;
    /// `cloud`, a stub until its design is accepted).
    pub relay_allowlist: crate::allowlist::Mode,
    /// `helper_port`: the helper's fixed UDP port (1 to 65535) for its direct paths. Unset is
    /// [`DEFAULT_HELPER_PORT`], so a phone's stored direct address outlives a helper restart; `0` asks for a random
    /// port (the old default).
    pub port: Option<u16>,
    /// `mcp`, `helper_mcp_command`, `helper_mcp_args` and the MCP limits (off by default).
    pub mcp: crate::mcp::McpOptions,
    /// `blobs` and `blobs_max_bytes` (off by default; 1 GiB).
    pub blobs: crate::blobs::BlobsOptions,
    /// `discovery`: how the helper lets itself be found on the local network, as the words of
    /// `reach_core::session::discovery` (`["dnssd"]`); empty (the default): it advertises nothing.
    pub discovery: Vec<&'static str>,
    /// `wake_sign`: the helper signs the gateway's wake requests to a hosted push relay with its key,
    /// asked over its owner-only control socket (off by default).
    pub wake_sign: bool,
    /// `hop`: reach through a paired device (off by default). On the gateway's host, `serve` serves
    /// `vulpine/hop/1` and `vulpine/forwarders/1`; on a forwarder, the `hop` verb runs; on a client, `open` asks a
    /// forwarder when its own route fails.
    pub hop: bool,
    /// `hold`: on a client, `open` asks the folder's holder (the host's `hold`) for its
    /// stream and binds no endpoint, so one key has one endpoint on this machine (off by default).
    pub hold: bool,
    /// `door_relay`: the relay door (off by default). On the gateway's host, `serve` serves
    /// `vulpine/door/1` to a paired relay; on a relay, the `door relay serve` verb runs.
    pub door_relay: bool,
    /// `door_relay_host`: where the paired relay is reached from outside (an address or a name).
    /// With it, `door invite` and `door link` name the relay in the link. Unset (the default): no link names one.
    pub door_relay_host: Option<String>,
    /// `door_relay_port`, `door_relay_rtc_port`: the relay's UDP ports as a link names them.
    pub door_relay_port: u16,
    pub door_relay_rtc_port: u16,
    /// `doors`: the doors the helper serves for clients that cannot open the carrier (a browser), as
    /// the words of `reach_core::door::kind` (`["webtransport"]`); empty (the default): none.
    pub doors: Vec<&'static str>,
    /// `door_port`: the UDP port the WebTransport door listens on, on every interface.
    pub door_port: u16,
    /// `door_rtc_port`: the UDP port the WebRTC door listens on, on every interface.
    pub door_rtc_port: u16,
    /// `door_page`: the page a browser opens to use the door, which `door invite` puts its link on.
    pub door_page: Option<String>,
    /// `pq`: `"prefer"` (the default) offers the hybrid post-quantum key exchange first and still
    /// speaks to a classical peer; `"require"` offers it alone (`crate::pq`). Every verb's binds follow it.
    pub pq: crate::pq::PqPolicy,
}

/// What the host's `brain serve` reads on the brain host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrainSettings {
    /// `brain_command`: the brain each session runs (an absolute path); None: `brain serve` refuses.
    pub command: Option<PathBuf>,
    /// `brain_args`: its fixed arguments.
    pub args: Vec<String>,
    /// `brain_key_custody`: sealed (the default) or file (the rollback).
    pub custody: KeyCustody,
    /// `brain_launch`: `"fixed"` (the default: `brain_args` alone) or `"gateway"` (the gateway's launch
    /// line adds its pi arguments, cwd and the environment names `crate::names` allows; the program stays
    /// `brain_command`).
    pub launch: crate::brain_launch::LaunchMode,
}

impl Default for HelperSettings {
    fn default() -> Self {
        HelperSettings {
            enabled: false,
            relay_url: None,
            relay_fallback: false,
            targets: Targets::default(),
            ws_from_registry: true,
            custody: KeyCustody::Sealed,
            sealer: SealerKind::YkHmac,
            ykman: None,
            enclave: None,
            attest: AttestPolicy::sensitive(),
            brain_link: None,
            relay_access: None,
            brain: BrainSettings::default(),
            delegations: Delegations::default(),
            presence: false,
            same_host: false,
            voice: false,
            relay_command: None,
            invite_direct: true,
            relay_allowlist: crate::allowlist::Mode::Off,
            port: Some(DEFAULT_HELPER_PORT),
            mcp: crate::mcp::McpOptions::default(),
            blobs: crate::blobs::BlobsOptions::default(),
            discovery: Vec::new(),
            wake_sign: false,
            hop: false,
            hold: false,
            doors: Vec::new(),
            door_port: DEFAULT_DOOR_PORT,
            door_rtc_port: DEFAULT_DOOR_RTC_PORT,
            door_page: None,
            door_relay: false,
            door_relay_host: None,
            door_relay_port: DEFAULT_DOOR_PORT,
            door_relay_rtc_port: DEFAULT_DOOR_RTC_PORT,
            pq: crate::pq::PqPolicy::Prefer,
        }
    }
}

/// The names `helper_tcp` may list bare, with their loopback port.
/// The helper's UDP port when `[reach] helper_port` is unset (the runtime README's example port).
pub const DEFAULT_HELPER_PORT: u16 = 7843;
/// The WebTransport door's default UDP port, in the block kept for vulpine's listeners.
/// A browser dials `https://<host>:28844/reach/1`, so it is fixed.
pub const DEFAULT_DOOR_PORT: u16 = 28844;
/// The WebRTC door's default UDP port, beside it in the same block. A browser dials `<host>:28845`.
pub const DEFAULT_DOOR_RTC_PORT: u16 = 28845;

pub const WELL_KNOWN_TCP: [(&str, u16); 1] = [("ssh", 22)];

/// `[reach]`'s `key = value` lines (comments dropped, quotes kept), in order.
fn reach_pairs(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_reach = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            let name = line.split(']').next().unwrap_or("");
            in_reach = name.trim_matches(|c| c == '[' || c == ' ') == "reach";
            continue;
        }
        if !in_reach || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim();
            // A comment after a quoted value, or after a bare word.
            let value = match value.strip_prefix('"') {
                Some(rest) => match rest.find('"') {
                    Some(end) => format!("\"{}\"", &rest[..end]),
                    None => value.to_string(),
                },
                None => value.split('#').next().unwrap_or("").trim().to_string(),
            };
            out.push((key.trim().to_string(), value));
        }
    }
    out
}

fn quoted<'a>(key: &str, value: &'a str) -> Result<&'a str, String> {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or_else(|| format!("[reach] {key} must be a quoted string"))
}

fn loopback(key: &str, text: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = text
        .trim()
        .parse()
        .map_err(|_| format!("[reach] {key}: {text:?} is not an address and port"))?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "[reach] {key}: the helper bridges to loopback only, not {text:?}"
        ));
    }
    Ok(addr)
}

/// A comma-separated `name=address` table (loopback only), or bare registered service words for `expected_alpn`.
fn table(
    key: &str,
    value: &str,
    expected_alpn: &[u8],
) -> Result<BTreeMap<String, SocketAddr>, String> {
    let mut table = BTreeMap::new();
    for item in quoted(key, value)?
        .split(',')
        .filter(|s| !s.trim().is_empty())
    {
        let (name, addr) = match item.split_once('=') {
            Some((name, addr)) => (name.trim(), loopback(key, addr)?),
            None => {
                let name = item.trim();
                reach_core::service::reject_if_port_like(name)
                    .map_err(|e| format!("[reach] {key}: {e}"))?;
                let spec = reach_core::service::resolve(name)
                    .ok()
                    .filter(|spec| spec.alpn == expected_alpn)
                    .ok_or_else(|| format!("[reach] {key}: {item:?} is not name=address"))?;
                let addr = spec
                    .fallback_addr()
                    .ok_or_else(|| format!("[reach] {key}: {item:?} has no loopback fallback"))?;
                (name, addr)
            }
        };
        crate::service_header(name).map_err(|e| format!("[reach] {key}: {e}"))?;
        if table.insert(name.to_string(), addr).is_some() {
            return Err(format!("[reach] {key} names {name:?} twice"));
        }
    }
    Ok(table)
}

fn boolean(key: &str, value: &str) -> Result<bool, String> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("[reach] {key} must be true or false, not {value}")),
    }
}

/// A whole number from 1 to `cap`.
fn bounded(key: &str, value: &str, cap: usize) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=cap).contains(n))
        .ok_or_else(|| format!("[reach] {key} is 1 to {cap}, not {value}"))
}

/// `pq`, `"prefer"` or `"require"`.
fn pq_word(key: &str, value: &str) -> Result<crate::pq::PqPolicy, String> {
    let word = quoted(key, value)?;
    crate::pq::PqPolicy::from_word(word)
        .ok_or_else(|| format!("[reach] {key} is \"prefer\" or \"require\", not {word:?}"))
}

fn custody_word(key: &str, value: &str) -> Result<KeyCustody, String> {
    match quoted(key, value)? {
        "sealed" => Ok(KeyCustody::Sealed),
        "file" => Ok(KeyCustody::File),
        other => Err(format!(
            "[reach] {key} is \"sealed\" or \"file\", not {other:?}"
        )),
    }
}

/// `helper_relay_fallback`, `"public"` (true) or `"none"`.
fn fallback_word(key: &str, value: &str) -> Result<bool, String> {
    match quoted(key, value)? {
        "public" => Ok(true),
        "none" => Ok(false),
        other => Err(format!(
            "[reach] {key} is \"public\" or \"none\", not {other:?}"
        )),
    }
}

impl HelperSettings {
    /// Read the helper's keys from the config text (no table: off).
    pub fn parse(text: &str) -> Result<HelperSettings, String> {
        let mut out = HelperSettings::default();
        let mut relay_program: Option<PathBuf> = None;
        let mut relay_args: Vec<String> = Vec::new();
        let mut mcp_args: Vec<String> = Vec::new();
        let mut access_listen: Option<SocketAddr> = None;
        let mut access_from: Option<Vec<std::net::IpAddr>> = None;
        for (key, value) in reach_pairs(text) {
            match key.as_str() {
                "enabled" => out.enabled = boolean(&key, &value)?,
                "presence" => out.presence = boolean(&key, &value)?,
                "same_host" => out.same_host = boolean(&key, &value)?,
                "voice" => out.voice = boolean(&key, &value)?,
                "mcp" => out.mcp.enabled = boolean(&key, &value)?,
                "blobs" => out.blobs.enabled = boolean(&key, &value)?,
                "blobs_max_bytes" => {
                    let cap = crate::blobs::MAX_BYTES_CAP;
                    out.blobs.max_bytes = value
                        .parse::<u64>()
                        .ok()
                        .filter(|n| (1..=cap).contains(n))
                        .ok_or_else(|| format!("[reach] {key} is 1 to {cap}, not {value}"))?;
                }
                "helper_mcp_command" => {
                    let program = PathBuf::from(quoted(&key, &value)?);
                    if !program.is_absolute() {
                        return Err(
                            "[reach] helper_mcp_command must be an absolute path".to_string()
                        );
                    }
                    out.mcp.command = Some(crate::ChildCommand {
                        program,
                        args: Vec::new(),
                    });
                }
                "helper_mcp_args" => {
                    mcp_args = quoted(&key, &value)?
                        .split_whitespace()
                        .map(str::to_string)
                        .collect();
                }
                "mcp_max_frame" => {
                    out.mcp.max_frame = bounded(&key, &value, crate::mcp::MAX_FRAME_CAP)?
                }
                "mcp_machine_sessions" => {
                    out.mcp.machine_sessions =
                        bounded(&key, &value, crate::mcp::MACHINE_SESSIONS_CAP)?
                }
                "mcp_sessions" => {
                    out.mcp.sessions = bounded(&key, &value, crate::mcp::SESSIONS_CAP)?
                }
                "invite_direct" => out.invite_direct = boolean(&key, &value)?,
                "discovery" => {
                    out.discovery = words(&key, &value, &reach_core::session::discovery::ALL)?
                }
                "doors" => out.doors = words(&key, &value, &reach_core::door::kind::ALL)?,
                "door_page" => out.door_page = Some(page(&key, quoted(&key, &value)?)?),
                "door_port" => out.door_port = port(&key, &value)?,
                "door_rtc_port" => out.door_rtc_port = port(&key, &value)?,
                "wake_sign" => out.wake_sign = boolean(&key, &value)?,
                "hop" => out.hop = boolean(&key, &value)?,
                "pq" => out.pq = pq_word(&key, &value)?,
                "hold" => out.hold = boolean(&key, &value)?,
                "door_relay" => out.door_relay = boolean(&key, &value)?,
                "door_relay_host" => {
                    let host = quoted(&key, &value)?;
                    let plain = !host.is_empty()
                        && host.len() <= 253
                        && host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'));
                    if !plain {
                        return Err(format!(
                            "[reach] {key} is an address or a host name, with no scheme, port or path"
                        ));
                    }
                    out.door_relay_host = Some(host.to_string());
                }
                "door_relay_port" => out.door_relay_port = port(&key, &value)?,
                "door_relay_rtc_port" => out.door_relay_rtc_port = port(&key, &value)?,
                "helper_port" => {
                    let port = value.parse::<u16>().map_err(|_| {
                        format!("[reach] helper_port is a port from 1 to 65535 (0: random), not {value}")
                    })?;
                    out.port = (port != 0).then_some(port);
                }
                "relay_allowlist" => {
                    let word = quoted(&key, &value)?;
                    out.relay_allowlist = crate::allowlist::Mode::from_word(word).ok_or_else(|| {
                        format!("[reach] relay_allowlist is \"off\", \"local\" or \"cloud\", not {word:?}")
                    })?;
                }
                "helper_relay_fallback" => out.relay_fallback = fallback_word(&key, &value)?,
                "helper_relay_url" => {
                    let url = quoted(&key, &value)?;
                    let parsed: RelayUrl = url
                        .parse()
                        .map_err(|_| format!("[reach] {key}: {url:?} is not a URL"))?;
                    if !reach_core::pairing::relay_scheme_ok(parsed.scheme(), parsed.host_str()) {
                        return Err(format!(
                            "[reach] {key} must be https://, or http:// on loopback, not {url:?}"
                        ));
                    }
                    out.relay_url = Some(parsed);
                }
                "helper_ws" => {
                    let val = quoted(&key, &value)?;
                    out.ws_from_registry = false;
                    if let Some(path) = val.strip_prefix("unix:") {
                        let path = path.trim();
                        if path.is_empty() {
                            return Err("[reach] helper_ws unix: requires a path".to_string());
                        }
                        out.targets.ws_socket = Some(PathBuf::from(path));
                        out.targets.ws = None;
                    } else {
                        out.targets.ws = Some(loopback(&key, val)?);
                        out.targets.ws_socket = None;
                    }
                }
                "helper_relay_bridge" => {
                    out.targets.relay = Some(loopback(&key, quoted(&key, &value)?)?)
                }
                "helper_relay_command" => {
                    let path = PathBuf::from(quoted(&key, &value)?);
                    if !path.is_absolute() {
                        return Err(
                            "[reach] helper_relay_command must be an absolute path".to_string()
                        );
                    }
                    relay_program = Some(path);
                }
                "helper_relay_args" => {
                    relay_args = quoted(&key, &value)?
                        .split_whitespace()
                        .map(str::to_string)
                        .collect();
                }
                "helper_services" => {
                    out.targets.services = table(&key, &value, reach_core::alpn::QUIC_ALPN)?
                }
                "helper_tcp" => out.targets.tcp = table(&key, &value, reach_core::alpn::TCP_ALPN)?,
                "key_custody" => out.custody = custody_word(&key, &value)?,
                "sealer" => {
                    let word = quoted(&key, &value)?;
                    out.sealer = SealerKind::from_word(word).ok_or_else(|| {
                        format!("[reach] sealer is \"yk-hmac\", \"yk-piv\" or \"se\", not {word:?}")
                    })?;
                }
                "helper_ykman" => {
                    let path = PathBuf::from(quoted(&key, &value)?);
                    if !path.is_absolute() {
                        return Err(
                            "[reach] helper_ykman must be an absolute path (launchd's PATH finds no bare name)"
                                .to_string(),
                        );
                    }
                    out.ykman = Some(path);
                }
                "helper_enclave" => {
                    let path = PathBuf::from(quoted(&key, &value)?);
                    if !path.is_absolute() {
                        return Err(
                            "[reach] helper_enclave must be an absolute path (launchd's PATH finds no bare name)"
                                .to_string(),
                        );
                    }
                    out.enclave = Some(path);
                }
                "attest" => {
                    let word = quoted(&key, &value)?;
                    out.attest.mode = AttestMode::from_word(word).ok_or_else(|| {
                        format!("[reach] attest is \"sensitive\" or \"off\", not {word:?}")
                    })?;
                }
                "attest_keys" => out.attest.keys = parse_keys(quoted(&key, &value)?)?,
                "relay_access_listen" => {
                    let addr = quoted(&key, &value)?.parse::<SocketAddr>().map_err(|_| {
                        "[reach] relay_access_listen is an address and port, such as \"192.0.2.10:7844\"".to_string()
                    })?;
                    access_listen = Some(addr);
                }
                "relay_access_from" => {
                    let from = quoted(&key, &value)?
                        .split(',')
                        .map(|ip| ip.trim().parse::<std::net::IpAddr>())
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|_| {
                            "[reach] relay_access_from is a comma-separated list of addresses"
                                .to_string()
                        })?;
                    access_from = Some(from);
                }
                "helper_brain" => {
                    let addr = loopback(&key, quoted(&key, &value)?)?;
                    out.brain_link = Some(crate::brain::link_addr(addr)?);
                }
                "brain_command" => {
                    let path = PathBuf::from(quoted(&key, &value)?);
                    if !path.is_absolute() {
                        return Err("[reach] brain_command must be an absolute path".to_string());
                    }
                    out.brain.command = Some(path);
                }
                "brain_args" => {
                    out.brain.args = quoted(&key, &value)?
                        .split_whitespace()
                        .map(str::to_string)
                        .collect();
                }
                "brain_key_custody" => out.brain.custody = custody_word(&key, &value)?,
                "brain_launch" => {
                    let word = quoted(&key, &value)?;
                    out.brain.launch = crate::brain_launch::LaunchMode::from_word(word)
                        .ok_or_else(|| {
                            format!(
                                "[reach] brain_launch is \"fixed\" or \"gateway\", not {word:?}"
                            )
                        })?;
                }
                "delegations" => {
                    out.delegations.enabled = match value.as_str() {
                        "true" => true,
                        "false" => false,
                        _ => {
                            return Err(format!(
                                "[reach] delegations must be true or false, not {value}"
                            ))
                        }
                    }
                }
                "delegate_max_live" => {
                    let secs = value
                        .parse::<u64>()
                        .ok()
                        .filter(|secs| (1..=MAX_LIVE_SECS).contains(secs))
                        .ok_or_else(|| {
                            format!("[reach] delegate_max_live is 1 to {MAX_LIVE_SECS} seconds, not {value}")
                        })?;
                    out.delegations.max_live = std::time::Duration::from_secs(secs);
                }
                // the relay's keys (routes, command) and later versions' keys
                _ => {}
            }
        }
        out.relay_access = match (access_listen, access_from) {
            (Some(listen), Some(from)) if !from.is_empty() => Some((listen, from)),
            (None, None) => None,
            _ => {
                return Err(
                    "[reach] relay_access_listen and relay_access_from are set together"
                        .to_string(),
                )
            }
        };
        match out.mcp.command.as_mut() {
            Some(command) => command.args = mcp_args,
            None if !mcp_args.is_empty() => {
                return Err("[reach] helper_mcp_args needs helper_mcp_command".to_string())
            }
            None => {}
        }
        if let Some(program) = relay_program {
            if out.targets.relay.is_some() {
                return Err(
                    "[reach] names both helper_relay_bridge and helper_relay_command: vulpine/relay/1 takes one"
                        .to_string(),
                );
            }
            out.relay_command = Some(crate::ChildCommand {
                program,
                args: relay_args,
            });
        } else if !relay_args.is_empty() {
            return Err("[reach] helper_relay_args needs helper_relay_command".to_string());
        }
        if out.ws_from_registry && out.targets.ws.is_none() && out.targets.ws_socket.is_none() {
            out.targets.ws = reach_core::service::resolve("ws")
                .ok()
                .and_then(|spec| spec.fallback_addr());
        }
        Ok(out)
    }

    /// Resolve the `ws` bridge target from the reach service registry (layer-1 Unix socket under
    /// `state_root/sockets/`, else `listener`, else registry fallback) when `helper_ws` was not explicitly set.
    pub fn resolve_ws_target(&mut self, state_root: &Path, listener: Option<SocketAddr>) {
        if !self.ws_from_registry {
            return;
        }
        let candidate = state_root
            .join("sockets")
            .join(reach_core::service::GATEWAY_WS_SOCKET_FILENAME);
        let socket = candidate.exists().then_some(candidate);
        if let Ok(resolved) = reach_core::service::resolve_target("ws", socket, listener) {
            match resolved.location {
                reach_core::service::TargetLocation::Socket(path) => {
                    self.targets.ws_socket = Some(path);
                    self.targets.ws = None;
                }
                reach_core::service::TargetLocation::Loopback(addr) => {
                    self.targets.ws_socket = None;
                    self.targets.ws = Some(addr);
                }
                reach_core::service::TargetLocation::HelperInternal => {}
            }
        }
    }
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
