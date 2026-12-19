//! The helper's control socket (`refresh`, `delegations`, `addrs`, `blobs-share`): one line in,
//! one line out, on a 0600 Unix socket inside the 0700 reach folder. Moved out of `helper.rs` with asset packs
//! unchanged but for the share command and a longer request line.

use std::collections::BTreeMap;
use std::path::Path;

use iroh::{Endpoint, EndpointAddr};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

use crate::helper::Gate;
use crate::pairing::Store;

/// The longest request line the socket reads (a share names a folder path).
const MAX_LINE: u64 = 8 * 1024;

/// What `blobs-share` asks for.
#[derive(Debug, Serialize, Deserialize)]
struct ShareAsk {
    dir: String,
    label: String,
}

/// What a share answers: the pack's root, files and bytes, and the ticket (printed once by the CLI, never logged).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareReply {
    pub ticket: String,
    #[serde(flatten)]
    pub shared: crate::blobs::Shared,
}

/// The address a ticket carries: the helper's id, its home relay and its private LAN addresses.
/// Only the LAN addresses this host answers from (`answering`).
fn ticket_addr(endpoint: &Endpoint) -> EndpointAddr {
    let addr = endpoint.addr();
    let mut out = EndpointAddr::new(addr.id);
    if let Some(url) = addr.relay_urls().next() {
        out = out.with_relay_url(url.clone());
    }
    for lan in crate::answering::lan_answering(crate::direct::lan_only(addr.ip_addrs())) {
        out = out.with_ip_addr(lan.into());
    }
    out
}

async fn share_reply(
    blobs: Option<&crate::blobs::Provider>,
    endpoint: &Endpoint,
    args: &str,
) -> String {
    let Some(provider) = blobs else {
        return "error the helper is not serving blobs ([reach] blobs = false)\n".to_string();
    };
    let Ok(ask) = serde_json::from_str::<ShareAsk>(args) else {
        return "error unreadable share\n".to_string();
    };
    let shared = match provider.share(Path::new(&ask.dir), &ask.label).await {
        Ok(shared) => shared,
        Err(err) => return format!("error {}\n", err.to_string().replace('\n', " ")),
    };
    let reply =
        crate::blobs::ticket(ticket_addr(endpoint), &shared.root).map(|ticket| ShareReply {
            ticket: ticket.to_string(),
            shared,
        });
    match reply.map(|r| serde_json::to_string(&r)) {
        Ok(Ok(json)) => format!("ok {json}\n"),
        _ => "error encode\n".to_string(),
    }
}

/// Ask the running helper to share `dir` as `label`: Ok(None) when no helper listens, Ok(Some(Err(why))) when it
/// refused.
pub async fn poke_blobs_share(
    store: &Store,
    dir: &Path,
    label: &str,
) -> std::io::Result<Option<Result<ShareReply, String>>> {
    let Some(stream) = control_stream(store).await? else {
        return Ok(None);
    };
    let ask = serde_json::to_string(&ShareAsk {
        dir: dir.to_string_lossy().into_owned(),
        label: label.to_string(),
    })
    .map_err(std::io::Error::other)?;
    let (read, mut write) = stream.into_split();
    write
        .write_all(format!("blobs-share {ask}\n").as_bytes())
        .await?;
    let mut line = String::new();
    BufReader::new(read)
        .take(64 * 1024)
        .read_line(&mut line)
        .await?;
    let line = line.trim();
    if let Some(why) = line.strip_prefix("error ") {
        return Ok(Some(Err(why.to_string())));
    }
    line.strip_prefix("ok ")
        .and_then(|json| serde_json::from_str(json).ok())
        .map(|reply| Some(Ok(reply)))
        .ok_or_else(|| std::io::Error::other("the helper's share answer is unreadable"))
}

/// The control socket's answer to `wake-sign <ask as JSON>`: `ok <gateway key hex> <signature hex>`.
/// The helper builds the statement itself from the ask's checked fields ([`reach_core::wake::Ask::statement`]), so
/// the socket signs wake requests and nothing else. `error off` unless `[reach] wake_sign = true`. Nothing of the
/// ask is logged.
pub(crate) fn wake_sign_reply(key: &iroh::SecretKey, enabled: bool, args: &str) -> String {
    if !enabled {
        return "error off\n".to_string();
    }
    let Ok(ask) = serde_json::from_str::<reach_core::wake::Ask>(args) else {
        return "error bad_ask\n".to_string();
    };
    match ask.statement() {
        Ok(statement) => format!(
            "ok {} {}\n",
            crate::attest::peer_id(key.public()),
            reach_core::hex::hex(&key.sign(&statement).to_bytes())
        ),
        Err(why) => format!("error {why}\n"),
    }
}

/// Where the control socket reads a door's signed pins list (one line of JSON) from.
pub type PinsSource = std::sync::Arc<dyn Fn() -> String + Send + Sync>;

/// What the control socket answers about the helper's doors.
#[derive(Clone)]
pub struct DoorControl {
    /// `door-pins`: the signed pins list.
    pub pins: PinsSource,
    /// `door-rtc-port`: the WebRTC door's UDP port, when that door is served.
    pub rtc_port: Option<u16>,
}

pub(crate) fn serve_control(
    path: &Path,
    gate: Gate,
    endpoint: Endpoint,
    blobs: Option<crate::blobs::Provider>,
    wake_sign: bool,
    doors: Option<DoorControl>,
    came: crate::came::Came,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let owner_uid = std::fs::metadata(path)?.uid();
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(64));
    Ok(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            if stream
                .peer_cred()
                .ok()
                .is_none_or(|cred| cred.uid() != owner_uid)
            {
                drop(stream);
                continue;
            }
            let Ok(slot) = std::sync::Arc::clone(&slots).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let gate = gate.clone();
            let endpoint = endpoint.clone();
            let blobs = blobs.clone();
            let doors = doors.clone();
            let came = came.clone();
            tokio::spawn(async move {
                let _slot = slot;
                let (read, mut write) = stream.into_split();
                let mut line = String::new();
                let mut reader = BufReader::new(read).take(MAX_LINE);
                if !matches!(
                    tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        reader.read_line(&mut line),
                    )
                    .await,
                    Ok(Ok(_))
                ) {
                    return;
                }
                // `blobs-share {"dir":..,"label":..}` imports one pack into the helper's store (owner-only socket).
                if let Some(args) = line.trim().strip_prefix("blobs-share ") {
                    let reply = share_reply(blobs.as_ref(), &endpoint, args).await;
                    let _sent = write.write_all(reply.as_bytes()).await;
                    return;
                }
                // `came FROM TO`, the row a loopback socket of this helper's carries.
                if let Some(args) = line.trim().strip_prefix("came ") {
                    let reply = came_reply(&came, gate.store(), args);
                    let _sent = write.write_all(reply.as_bytes()).await;
                    return;
                }
                if let Some(args) = line.trim().strip_prefix("wake-sign ") {
                    let reply = wake_sign_reply(endpoint.secret_key(), wake_sign, args);
                    let _sent = write.write_all(reply.as_bytes()).await;
                    return;
                }
                let reply = match line.trim() {
                    "refresh" => match gate.refresh() {
                        Ok(closed) => format!("ok {closed}\n"),
                        Err(_) => "error store\n".to_string(),
                    },
                    // The door's signed pins list. Public: hashes, a port and a signature.
                    "door-pins" => match &doors {
                        Some(doors) => format!("ok {}\n", (doors.pins)()),
                        None => "error off\n".to_string(),
                    },
                    // The WebRTC door's port, for a door link. Public, as the pins are.
                    "door-rtc-port" => match doors.as_ref().and_then(|doors| doors.rtc_port) {
                        Some(port) => format!("ok {port}\n"),
                        None => "error off\n".to_string(),
                    },
                    // Per agent-signer label, its outstanding delegations (labels and counts only).
                    "delegations" => match serde_json::to_string(&gate.delegation_counts()) {
                        Ok(json) => format!("ok {json}\n"),
                        Err(_) => "error encode\n".to_string(),
                    },
                    // This endpoint's private LAN addresses it answers from, for `invite` (owner-only socket;
                    // never logged); an empty answer when it has none.
                    "addrs" => {
                        let addr = endpoint.addr();
                        format!(
                            "ok {}\n",
                            crate::direct::encode(&crate::answering::lan_answering(
                                crate::direct::lan_only(addr.ip_addrs())
                            ))
                        )
                    }
                    _ => "error unknown command\n".to_string(),
                };
                let _sent = write.write_all(reply.as_bytes()).await;
            });
        }
    }))
}

/// `came FROM TO`: the label of the paired row whose
/// connection this helper carries on the loopback socket from `FROM` (its own end) to `TO`. `error none` for a
/// socket that is not this helper's, or whose key is no longer paired.
fn came_reply(came: &crate::came::Came, store: &Store, args: &str) -> String {
    let mut ends = args
        .split_whitespace()
        .map(str::parse::<std::net::SocketAddr>);
    let (Some(Ok(from)), Some(Ok(to)), None) = (ends.next(), ends.next(), ends.next()) else {
        return "error bad_ask\n".to_string();
    };
    let label = came
        .who(from, to)
        .and_then(|peer| store.row_of_peer(&peer).ok().flatten())
        .map(|row| row.label);
    match label.map(|label| serde_json::to_string(&label)) {
        Some(Ok(json)) => format!("ok {json}\n"),
        _ => "error none\n".to_string(),
    }
}

/// Ask a running helper which paired row the loopback socket from `from` (the helper's end) to `to` belongs to:
/// the row's label, or None (no helper listens, the socket is not the helper's, the key is no longer paired, or
/// the helper is from before this question).
pub async fn poke_came(
    store: &Store,
    from: std::net::SocketAddr,
    to: std::net::SocketAddr,
) -> std::io::Result<Option<String>> {
    let Some(stream) = control_stream(store).await? else {
        return Ok(None);
    };
    let (read, mut write) = stream.into_split();
    write
        .write_all(format!("came {from} {to}\n").as_bytes())
        .await?;
    let mut line = String::new();
    BufReader::new(read).take(512).read_line(&mut line).await?;
    let label = line.trim().strip_prefix("ok ");
    Ok(label.and_then(|json| serde_json::from_str(json).ok()))
}

/// The running helper's control socket, or None when no helper listens.
async fn control_stream(store: &Store) -> std::io::Result<Option<tokio::net::UnixStream>> {
    match tokio::net::UnixStream::connect(store.control_socket()).await {
        Ok(stream) => Ok(Some(stream)),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Tell a running helper the paired list changed: Ok(Some(closed)) from its answer, Ok(None) when no helper listens.
pub async fn poke_refresh(store: &Store) -> std::io::Result<Option<usize>> {
    let Some(stream) = control_stream(store).await? else {
        return Ok(None);
    };
    let (read, mut write) = stream.into_split();
    write.write_all(b"refresh\n").await?;
    let mut line = String::new();
    BufReader::new(read).take(64).read_line(&mut line).await?;
    let closed = line
        .trim()
        .strip_prefix("ok ")
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| std::io::Error::other(format!("helper answered {:?}", line.trim())))?;
    Ok(Some(closed))
}

/// Ask a running helper to sign one wake request (`ask` is the JSON of a [`reach_core::wake::Ask`]):
/// its key and signature in hex, or the helper's closed refusal word; Ok(None) when no helper listens.
pub async fn poke_wake_sign(
    store: &Store,
    ask: &str,
) -> std::io::Result<Option<Result<(String, String), String>>> {
    let trimmed = ask.trim();
    if trimmed.contains(['\n', '\r']) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wake ask must be a single line",
        ));
    }
    let Some(stream) = control_stream(store).await? else {
        return Ok(None);
    };
    let (read, mut write) = stream.into_split();
    write
        .write_all(format!("wake-sign {trimmed}\n").as_bytes())
        .await?;
    let mut line = String::new();
    BufReader::new(read).take(1024).read_line(&mut line).await?;
    let line = line.trim();
    if let Some(why) = line.strip_prefix("error ") {
        return Ok(Some(Err(why.to_string())));
    }
    let mut words = line.strip_prefix("ok ").unwrap_or("").split(' ');
    match (words.next(), words.next(), words.next()) {
        (Some(key), Some(signature), None) if key.len() == 64 && signature.len() == 128 => {
            Ok(Some(Ok((key.to_string(), signature.to_string()))))
        }
        _ => Err(std::io::Error::other(
            "the helper's wake signature is unreadable",
        )),
    }
}

/// A running helper's signed door pins, as one line of JSON, or its refusal word (`off`: it serves no
/// door); Ok(None) when no helper listens.
pub async fn poke_door_pins(store: &Store) -> std::io::Result<Option<Result<String, String>>> {
    let Some(stream) = control_stream(store).await? else {
        return Ok(None);
    };
    let (read, mut write) = stream.into_split();
    write.write_all(b"door-pins\n").await?;
    let mut line = String::new();
    BufReader::new(read)
        .take(MAX_LINE)
        .read_line(&mut line)
        .await?;
    let line = line.trim();
    Ok(Some(match line.strip_prefix("ok ") {
        Some(json) => Ok(json.to_string()),
        None => Err(line
            .strip_prefix("error ")
            .unwrap_or("unreadable")
            .to_string()),
    }))
}

/// A running helper's WebRTC door port; Ok(None) when no helper listens or it serves no such door.
pub async fn poke_door_rtc_port(store: &Store) -> std::io::Result<Option<u16>> {
    let Some(stream) = control_stream(store).await? else {
        return Ok(None);
    };
    let (read, mut write) = stream.into_split();
    write.write_all(b"door-rtc-port\n").await?;
    let mut line = String::new();
    BufReader::new(read)
        .take(MAX_LINE)
        .read_line(&mut line)
        .await?;
    Ok(line
        .trim()
        .strip_prefix("ok ")
        .and_then(|port| port.parse().ok()))
}

/// Ask a running helper for each agent-signer label's outstanding delegations; Ok(None) when no helper listens.
pub async fn poke_delegations(store: &Store) -> std::io::Result<Option<BTreeMap<String, usize>>> {
    let Some(stream) = control_stream(store).await? else {
        return Ok(None);
    };
    let (read, mut write) = stream.into_split();
    write.write_all(b"delegations\n").await?;
    let mut line = String::new();
    BufReader::new(read)
        .take(64 * 1024)
        .read_line(&mut line)
        .await?;
    line.trim()
        .strip_prefix("ok ")
        .and_then(|json| serde_json::from_str(json).ok())
        .map(Some)
        .ok_or_else(|| std::io::Error::other("the helper's delegation counts are unreadable"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(kind: &str) -> String {
        format!(
            r#"{{"kind":"{kind}","sent_at_ms":1763164800123,"keep_s":0,"token":"{}"}}"#,
            "ab".repeat(32)
        )
    }

    #[test]
    fn the_helper_signs_a_wake_ask_with_its_key_and_only_when_switched_on() {
        let key = iroh::SecretKey::from_bytes(&[9; 32]);
        assert_eq!(wake_sign_reply(&key, false, &ask("reply")), "error off\n");
        let reply = wake_sign_reply(&key, true, &ask("reply"));
        let words: Vec<&str> = reply.trim().split(' ').collect();
        assert_eq!((words[0], words.len()), ("ok", 3));
        let gateway: reach_core::PeerId = words[1].parse().unwrap();
        assert_eq!(gateway, crate::attest::peer_id(key.public()));
        let read: reach_core::wake::Ask = serde_json::from_str(&ask("reply")).unwrap();
        let signature = reach_core::hex::unhex(words[2]).unwrap();
        assert!(reach_core::wake::verify(
            &gateway,
            &read.statement().unwrap(),
            &signature
        ));
        // The token is in neither the answer nor a refusal.
        assert!(!reply.contains("abab"));
    }

    #[test]
    fn the_socket_signs_nothing_that_is_not_a_well_formed_wake_ask() {
        let key = iroh::SecretKey::from_bytes(&[9; 32]);
        assert_eq!(wake_sign_reply(&key, true, "deadbeef"), "error bad_ask\n");
        assert_eq!(
            wake_sign_reply(&key, true, &ask("pair")),
            "error bad_kind\n"
        );
        let extra = ask("reply").replace("\"kind\"", "\"statement\":\"00\",\"kind\"");
        assert_eq!(wake_sign_reply(&key, true, &extra), "error bad_ask\n");
    }
}
