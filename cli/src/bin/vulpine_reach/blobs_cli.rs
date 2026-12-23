//! `vulpine-reach blobs share|fetch` ([`reach_helper::blobs`]): one asset pack between paired
//! machines over `vulpine/blobs/1`, behind `[reach] blobs = false`.
//!
//! - `blobs share DIR --label NAME`, on the gateway's host: the running helper (serving with `blobs = true`) copies the
//!   pack into its store; the ticket goes to stdout, once, and nowhere else.
//! - `blobs fetch TICKET|- --into DIR`, on a paired client whose row grants `blobs`: fetch, verify, export, and write
//!   the hash receipt beside the pack; its path goes to stdout. A cut fetch resumes when run again. The
//!   dial adds `gateway.json`'s direct addresses to the ticket's, the last stderr line names the path the transfer
//!   travelled (direct or relay, its class, its round-trip time, the share of bytes that went direct), and a fetch that
//!   had direct addresses but never went direct says what each one answered to one datagram (a refused send is
//!   macOS Local Network permission or a missing route on this machine).
//! - "Models from my gateway": `blobs share --preset models [--root DIR] [--requires LEVEL]
//!   [--label NAME] [--vulpine PATH]` shares the gateway's models root as one pack, only the files the model manifest
//!   lists and that are on disk at their pinned size ([`reach_helper::blobs::models`]; the list is
//!   `vulpine models list --json`, run from `--vulpine PATH`, else beside this binary, else
//!   `bin/vulpine` under the state root, or under an older one). `blobs fetch ...
//!   --progress-json` adds one JSON line per progress step on stderr (`{"event":"reach_progress","bytes_done":N,
//!   "bytes_total":T}`, at most every 250 ms), which `vulpine models fetch --source reach` turns into its own stream.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use reach_helper::blobs::{fetch_progress, models, FetchPlan, FetchProgress, Receipt};
use reach_helper::helper::poke_blobs_share;
use reach_helper::hold::{FetchAsk, HoldError};
use reach_helper::pairing::Store;

use super::{client_endpoint, env, fail, home, settings, state_root};

const USAGE: &str =
    "usage: vulpine-reach blobs share DIR --label NAME | blobs share --preset models [--root DIR] \
[--requires LEVEL] [--label NAME] [--vulpine PATH] | blobs fetch TICKET|- --into DIR [--progress-json]";

/// `blobs ...`.
pub(crate) async fn blobs(store: &Store, words: &[&str]) -> ExitCode {
    match words {
        ["share", dir, "--label", label] | ["share", "--label", label, dir]
            if !dir.starts_with("--") =>
        {
            share(store, dir, label).await
        }
        ["share", "--preset", "models", rest @ ..] => share_models(store, rest).await,
        ["fetch", ticket, "--into", into] | ["fetch", "--into", into, ticket] => {
            fetch_cli(store, ticket, into, false).await
        }
        ["fetch", ticket, "--into", into, "--progress-json"]
        | ["fetch", "--into", into, ticket, "--progress-json"] => {
            fetch_cli(store, ticket, into, true).await
        }
        _ => fail(2, USAGE),
    }
}

/// Where an install keeps the `vulpine` command: the state root this process uses, then the default folder of every
/// name the product has had.
fn installed_vulpine(state_root: &Path, home: &Path) -> Vec<PathBuf> {
    let named = reach_helper::names::current().state_roots.iter();
    let mut places = vec![state_root.join("bin/vulpine")];
    for place in named.map(|name| home.join(".local/state").join(name).join("bin/vulpine")) {
        if !places.contains(&place) {
            places.push(place);
        }
    }
    places
}

/// The `vulpine` CLI the models preset asks for the list: `--vulpine PATH`, else beside this binary, else the
/// installed one under a state root. Never a bare name on PATH.
fn vulpine_cli(explicit: Option<&str>) -> Result<PathBuf, String> {
    let mut tried = Vec::new();
    if let Some(path) = explicit {
        return Ok(PathBuf::from(path));
    }
    if let Some(beside) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("vulpine")))
    {
        if beside.is_file() {
            return Ok(beside);
        }
        tried.push(beside);
    }
    for installed in installed_vulpine(&state_root(&home(), env), &home()) {
        if installed.is_file() {
            return Ok(installed);
        }
        tried.push(installed);
    }
    Err(format!(
        "no vulpine CLI (--vulpine PATH; looked at {})",
        tried
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// `blobs share --preset models [--root DIR] [--requires LEVEL] [--label NAME] [--vulpine PATH]`.
async fn share_models(store: &Store, words: &[&str]) -> ExitCode {
    let mut label = models::LABEL.to_string();
    let mut explicit: Option<&str> = None;
    let mut list_args: Vec<String> = vec!["models".into(), "list".into(), "--json".into()];
    let mut it = words.iter();
    while let Some(word) = it.next() {
        match (*word, it.next()) {
            ("--label", Some(value)) => label = (*value).to_string(),
            ("--vulpine", Some(value)) if Path::new(value).is_absolute() => explicit = Some(value),
            (flag @ ("--root" | "--requires"), Some(value)) => {
                list_args.push(flag.to_string());
                list_args.push((*value).to_string());
            }
            _ => return fail(2, USAGE),
        }
    }
    let cli = match vulpine_cli(explicit) {
        Ok(cli) => cli,
        Err(err) => return fail(1, format!("blobs share --preset models: {err}")),
    };
    let output = match std::process::Command::new(&cli)
        .args(&list_args)
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => output.stdout,
        Ok(output) => {
            return fail(
                1,
                format!(
                    "blobs share --preset models: vulpine models list: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            )
        }
        Err(err) => return fail(1, format!("blobs share --preset models: {err}")),
    };
    let listed = match serde_json::from_slice(&output)
        .map_err(|err| reach_helper::blobs::BlobsError::Refused(err.to_string()))
        .and_then(|reply| models::listed(&reply))
    {
        Ok(listed) => listed,
        Err(err) => return fail(1, format!("blobs share --preset models: {err}")),
    };
    if listed.files.is_empty() {
        return fail(
            1,
            format!(
                "blobs share --preset models: no listed model is on disk under {} ({} not present)",
                listed.base.display(),
                listed.not_present
            ),
        );
    }
    eprintln!(
        "vulpine-reach: models preset: {} files, {} bytes listed and present; {} not present, {} outside the root (not shared)",
        listed.files.len(),
        listed.bytes(),
        listed.not_present,
        listed.outside
    );
    let staging = store.dir().join("blobs").join(models::STAGING);
    if let Err(err) = models::stage(&listed, &staging) {
        return fail(1, format!("blobs share --preset models: {err}"));
    }
    let shared = share(store, &staging.to_string_lossy(), &label).await;
    let _gone = std::fs::remove_dir_all(&staging);
    shared
}

fn absolute(path: &str) -> Result<PathBuf, String> {
    let path = Path::new(path);
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .map_err(|err| format!("the working folder: {err}"))
}

async fn share(store: &Store, dir: &str, label: &str) -> ExitCode {
    let dir = match std::fs::canonicalize(dir) {
        Ok(dir) if dir.is_dir() => dir,
        _ => return fail(2, "blobs share DIR: not a folder"),
    };
    match poke_blobs_share(store, &dir, label).await {
        Ok(Some(Ok(reply))) => {
            // How many direct addresses the ticket carries (a count, never the addresses).
            let direct = reply
                .ticket
                .parse::<iroh_blobs::ticket::BlobTicket>()
                .map_or(0, |t| t.addr().ip_addrs().count());
            eprintln!(
                "vulpine-reach: shared {}: {} files, {} bytes; the ticket carries {direct} LAN address(es)",
                reply.shared.label, reply.shared.files, reply.shared.bytes
            );
            println!("{}", reply.ticket);
            ExitCode::SUCCESS
        }
        Ok(Some(Err(why))) => fail(1, format!("blobs share: {why}")),
        Ok(None) => fail(
            1,
            "blobs share: no helper is running here (serve with [reach] enabled = true and blobs = true)",
        ),
        Err(err) => fail(1, format!("blobs share: the control socket: {err}")),
    }
}

async fn fetch_cli(store: &Store, ticket: &str, into: &str, progress_json: bool) -> ExitCode {
    let (options, hold) = match settings() {
        Ok(settings) => (settings.blobs, settings.hold),
        Err(err) => return fail(2, err),
    };
    if !options.enabled {
        return fail(1, "blobs fetch: [reach] blobs is not true on this machine");
    }
    let mut text = ticket.to_string();
    if ticket == "-" {
        text.clear();
        if std::io::stdin()
            .take(64 * 1024)
            .read_to_string(&mut text)
            .is_err()
        {
            return fail(2, "blobs fetch: stdin holds no ticket");
        }
    }
    let Ok(ticket) = text.trim().parse::<iroh_blobs::ticket::BlobTicket>() else {
        return fail(2, "blobs fetch: not a ticket");
    };
    let into = match absolute(into) {
        Ok(into) => into,
        Err(err) => return fail(2, err),
    };
    // With `[reach] hold = true` the folder's holder moves the pack on its endpoint and this
    // process binds none. With no holder to be had it goes on below, as it did before.
    if hold && super::hold_cli::ready(store).await {
        let held = fetch_held(store, &ticket, &into, options.max_bytes, progress_json).await;
        if let Some(code) = held {
            return code;
        }
    }
    let (endpoint, gateway) = match client_endpoint(store).await {
        Ok(pair) => pair,
        Err(err) => return fail(2, err),
    };
    let direct: Vec<std::net::SocketAddr> = gateway.ip_addrs().copied().collect();
    let plan = FetchPlan {
        gateway: gateway.id,
        direct,
        state: store.dir().to_path_buf(),
        into: into.clone(),
        max_bytes: options.max_bytes,
    };
    let mut last: Option<std::time::Instant> = None;
    let fetched = fetch_progress(&endpoint, &ticket, &plan, |at: &FetchProgress| {
        let done = at.resumed.saturating_add(at.read).min(at.total);
        let due = last.is_none_or(|t| t.elapsed() >= Duration::from_millis(250)) || done == at.total;
        if progress_json && due {
            last = Some(std::time::Instant::now());
            eprintln!(
                "{}",
                serde_json::json!({"event": "reach_progress", "bytes_done": done, "bytes_total": at.total})
            );
        }
        true
    })
    .await;
    let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    match fetched {
        Ok(receipt) => fetched_ok(&receipt, &ticket, &plan, &into),
        Err(err) => fail(1, format!("blobs fetch: {err}")),
    }
}

/// What a fetch that ended well says: why no direct path was taken, the summary on stderr, and the receipt's path
/// on stdout.
fn fetched_ok(
    receipt: &Receipt,
    ticket: &iroh_blobs::ticket::BlobTicket,
    plan: &FetchPlan,
    into: &Path,
) -> ExitCode {
    if let Some(path) = receipt
        .path
        .as_ref()
        .filter(|p| !p.direct_selected && p.hints > 0)
    {
        lan_probe(ticket, plan, path.hints);
    }
    let path = receipt
        .path
        .as_ref()
        .map_or_else(|| "unknown".to_string(), |p| p.summary());
    eprintln!(
        "vulpine-reach: fetched {}: {} files, {} bytes in {:.3} s ({} resumed); path {path}",
        receipt.label,
        receipt.files.len(),
        receipt.bytes,
        receipt.seconds,
        receipt.resumed_bytes
    );
    println!("{}", reach_helper::blobs::receipt_path(into).display());
    ExitCode::SUCCESS
}

/// `blobs fetch` through this folder's holder: the exit code, or None when no holder
/// answered and the caller binds its own endpoint.
async fn fetch_held(
    store: &Store,
    ticket: &iroh_blobs::ticket::BlobTicket,
    into: &Path,
    max_bytes: u64,
    progress_json: bool,
) -> Option<ExitCode> {
    let (_label, gateway) = store.gateway().ok().flatten()?;
    let want = FetchAsk {
        ticket: ticket.to_string(),
        into: into.to_path_buf(),
        max_bytes,
    };
    let progress = move |done: u64, total: u64| {
        if progress_json {
            eprintln!(
                "{}",
                serde_json::json!({"event": "reach_progress", "bytes_done": done, "bytes_total": total})
            );
        }
    };
    let receipt = match reach_helper::hold::fetch(store.dir(), &want, progress).await {
        Ok(receipt) => receipt,
        Err(HoldError::NoHolder) => return None,
        Err(err) => return Some(fail(1, format!("blobs fetch: {err}"))),
    };
    let Ok(receipt) = serde_json::from_str::<Receipt>(&receipt) else {
        return Some(fail(
            1,
            "blobs fetch: the holder's receipt could not be read",
        ));
    };
    let plan = FetchPlan {
        gateway: gateway.id,
        direct: gateway.ip_addrs().copied().collect(),
        state: store.dir().to_path_buf(),
        into: into.to_path_buf(),
        max_bytes,
    };
    Some(fetched_ok(&receipt, ticket, &plan, into))
}

/// Why a fetch with direct addresses never went direct, as far as this machine can tell. One datagram to
/// each dialed direct address (the helper's QUIC port drops it): a refused send (`EHOSTUNREACH`, "No route to host") is
/// macOS Local Network permission for this binary or no route on this machine; a send that leaves says the block, if
/// any, is on the path or the gateway's host (its firewall). Addresses are numbered, never printed.
fn lan_probe(ticket: &iroh_blobs::ticket::BlobTicket, plan: &FetchPlan, hints: usize) {
    let mut order: Vec<std::net::SocketAddr> = Vec::new();
    for one in plan.direct.iter().chain(ticket.addr().ip_addrs()) {
        if !order.contains(one) {
            order.push(*one);
        }
    }
    let Ok(socket) = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)) else {
        return;
    };
    for (n, addr) in order.iter().enumerate().take(hints) {
        let class = reach_helper::blobs::address_class(addr);
        let said = match socket.send_to(&[0], addr) {
            Ok(_) => "the send left this machine (check the gateway host's firewall)".to_string(),
            Err(err) if err.raw_os_error() == Some(65) => {
                "refused here: No route to host (macOS Local Network permission for vulpine-reach, or no route)".to_string()
            }
            Err(err) => format!("refused here: {}", err.kind()),
        };
        eprintln!(
            "vulpine-reach: no direct path; address {} of {hints} ({class}): {said}",
            n + 1
        );
    }
}
