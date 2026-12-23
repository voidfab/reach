//! The relay at the command line: what `vulpine-door-relay` runs, and what `vulpine-reach door relay` runs too.
//!
//! No secret key, address or host name is printed, but what iroh's own words for a failed bind or
//! dial may name.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use crate::attest::CommandAttester;
use crate::store::Store;
use crate::{DoorRelay, Invitation, Kind, PairError, Plan};

/// The doors' UDP ports.
pub const WEBTRANSPORT_PORT: u16 = 28844;
pub const WEBRTC_PORT: u16 = 28845;
/// Where the relay's folder is named when `--dir` is not given.
pub const DIR_ENV: &str = "VULPINE_DOOR_RELAY_DIR";

const USAGE: &str = "usage: vulpine-door-relay pair INVITATION|- [--attest-with PROGRAM] [--dir DIR]
       vulpine-door-relay serve [--doors webtransport,webrtc] [--webtransport-port N] [--webrtc-port N] [--dir DIR]
       vulpine-door-relay id [--dir DIR]
       vulpine-door-relay --help | --version
  DIR is the relay's own folder (its key and its gateway); VULPINE_DOOR_RELAY_DIR names it when --dir is absent";

/// How a program that runs the relay names itself in what it prints.
#[derive(Debug, Clone, Copy)]
pub struct Said {
    /// The line prefix, as `vulpine-door-relay`.
    pub program: &'static str,
    /// The command that pairs, as an operator would type it.
    pub pair: &'static str,
}

impl Said {
    pub const OWN: Said = Said {
        program: "vulpine-door-relay",
        pair: "vulpine-door-relay pair -",
    };

    fn fail(&self, code: u8, message: impl std::fmt::Display) -> ExitCode {
        eprintln!("{}: {message}", self.program);
        ExitCode::from(code)
    }
}

/// Every interface, as a relay is dialed from outside. A test build holds loopback only.
pub fn every_interface() -> IpAddr {
    if crate::LOOPBACK_ONLY {
        Ipv4Addr::LOCALHOST.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    }
}

/// Wait for ctrl-c or SIGTERM.
pub async fn until_stopped() {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _stop = tokio::signal::ctrl_c() => {}
                _term = term.recv() => {}
            }
        }
        Err(_) => {
            let _stop = tokio::signal::ctrl_c().await;
        }
    }
}

/// Pass browsers' packets from the UDP addresses of `listen` to the gateway `store` is paired with, until ctrl-c
/// or SIGTERM.
pub async fn serve(said: Said, store: &Store, listen: &[(Kind, SocketAddr)]) -> ExitCode {
    if listen.is_empty() {
        return said.fail(2, "the relay lists no door");
    }
    let gateway = match store.gateway() {
        Ok(Some((_label, gateway))) => gateway,
        Ok(None) => {
            return said.fail(
                2,
                format!(
                    "the relay is not paired with a gateway: run `{}` first",
                    said.pair
                ),
            )
        }
        Err(err) => return said.fail(2, err),
    };
    let Some(plan) = Plan::toward(&gateway) else {
        return said.fail(
            2,
            "the saved gateway names no relay and no address; pair again",
        );
    };
    let key = match store.secret_key() {
        Ok(key) => key,
        Err(err) => return said.fail(2, err),
    };
    let relay = match DoorRelay::spawn(key, plan, gateway, listen).await {
        Ok(relay) => relay,
        Err(err) => return said.fail(2, err),
    };
    let doors: Vec<&str> = listen.iter().map(|(kind, _)| kind.word()).collect();
    eprintln!(
        "{}: door relay: passing {} to the paired gateway; ctrl-c stops",
        said.program,
        doors.join(", ")
    );
    // The first dial is under way: say once whether the gateway took it, so a wrong grant is seen at the start.
    tokio::time::sleep(Duration::from_secs(3)).await;
    eprintln!(
        "{}: door relay: {}",
        said.program,
        if relay.connected() {
            "the gateway took the session"
        } else {
            "the gateway has not taken the session (is its door_relay on, and does this row grant door?); trying again"
        }
    );
    until_stopped().await;
    let (up, down) = relay.carried();
    let sessions = relay.sessions();
    relay.shutdown().await;
    eprintln!(
        "{}: door relay: stopped after {sessions} session(s) to the gateway, {up} packet(s) from browsers and {down} back",
        said.program
    );
    ExitCode::SUCCESS
}

/// Redeem the invitation in `text` (a dash reads stdin) with the relay's key, and keep the gateway. A row that
/// grants `door` needs `attest_with`, a signer program.
pub async fn pair(said: Said, store: &Store, text: &str, attest_with: Option<&str>) -> ExitCode {
    let attester = match attest_with.map(|program| CommandAttester::new(PathBuf::from(program))) {
        None => None,
        Some(Ok(attester)) => Some(attester),
        Some(Err(err)) => return said.fail(2, err),
    };
    let text = if text == "-" {
        const INVITATION_STDIN_MAX: u64 = 4096;
        let mut buf = String::new();
        if let Err(err) = std::io::stdin()
            .take(INVITATION_STDIN_MAX + 1)
            .read_to_string(&mut buf)
        {
            return said.fail(2, format!("stdin: {}", err.kind()));
        }
        if buf.len() as u64 > INVITATION_STDIN_MAX {
            return said.fail(2, "stdin: invitation too long");
        }
        buf
    } else {
        text.to_string()
    };
    let invitation: Invitation = match text.parse() {
        Ok(invitation) => invitation,
        Err(err) => return said.fail(2, err),
    };
    let Some(plan) = Plan::toward(&invitation.gateway) else {
        return said.fail(2, "the invitation names no relay and no address");
    };
    let key = match store.secret_key() {
        Ok(key) => key,
        Err(err) => return said.fail(2, err),
    };
    let endpoint = match crate::bind(plan, key).await {
        Ok(endpoint) => endpoint,
        Err(err) => return said.fail(2, err),
    };
    let attester = attester
        .as_ref()
        .map(|attester| attester as &dyn crate::attest::Attester);
    let paired = crate::pair(&endpoint, &invitation, attester).await;
    endpoint.close().await;
    let kept = paired.and_then(|label| {
        store
            .save_gateway(&label, &invitation.gateway)
            .map_err(PairError::Store)?;
        Ok(label)
    });
    match kept {
        Ok(label) => {
            println!("paired as {label}");
            ExitCode::SUCCESS
        }
        Err(err) => said.fail(1, err),
    }
}

/// The value after `flag` in `args`, removed with it. Err when the flag is there with no value, or twice.
fn take(args: &mut Vec<String>, flag: &str) -> Result<Option<String>, ()> {
    let Some(at) = args.iter().position(|arg| arg == flag) else {
        return Ok(None);
    };
    if at + 1 >= args.len() {
        return Err(());
    }
    let value = args.remove(at + 1);
    args.remove(at);
    if args.iter().any(|arg| arg == flag) {
        return Err(());
    }
    Ok(Some(value))
}

/// What `serve`'s flags ask for: each listed door, once, on its port. None for a word that is no door, a door
/// named twice, or a port that is not one.
fn doors(
    list: Option<&str>,
    webtransport: Option<&str>,
    webrtc: Option<&str>,
) -> Option<Vec<(Kind, SocketAddr)>> {
    let port = |text: Option<&str>, default: u16| match text {
        Some(text) => text.parse::<u16>().ok().filter(|port| *port != 0),
        None => Some(default),
    };
    let ports = [
        (Kind::WebTransport, port(webtransport, WEBTRANSPORT_PORT)?),
        (Kind::WebRtc, port(webrtc, WEBRTC_PORT)?),
    ];
    let mut out: Vec<(Kind, SocketAddr)> = Vec::new();
    for word in list.unwrap_or("webtransport,webrtc").split(',') {
        let (kind, port) = ports.into_iter().find(|(kind, _)| kind.word() == word)?;
        if out.iter().any(|(listed, _)| *listed == kind) {
            return None;
        }
        out.push((kind, SocketAddr::new(every_interface(), port)));
    }
    Some(out)
}

/// `vulpine-door-relay`'s arguments, after the program's name.
pub async fn run(mut args: Vec<String>) -> ExitCode {
    let said = Said::OWN;
    if args.len() == 1 && args[0] == "--version" {
        println!("vulpine-door-relay {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h" | "help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let usage = || {
        eprintln!("{USAGE}");
        ExitCode::from(2)
    };
    let Ok(dir) = take(&mut args, "--dir") else {
        return usage();
    };
    let dir = dir.or_else(|| std::env::var(DIR_ENV).ok().filter(|dir| !dir.is_empty()));
    let verb = if args.is_empty() {
        String::new()
    } else {
        args.remove(0)
    };
    if verb != "pair" && verb != "serve" && verb != "id" {
        return usage();
    }
    let Some(dir) = dir else {
        return said.fail(
            2,
            format!("the relay's folder is not named: pass --dir DIR or set {DIR_ENV}"),
        );
    };
    let store = match Store::open_dir(PathBuf::from(dir)) {
        Ok(store) => store,
        Err(err) => return said.fail(2, err),
    };
    if verb == "id" {
        // The relay's public id, made with its key on first use: what an iroh relay's allow-list names, so the
        // relay can reach its gateway before it is paired. Public, as `endpoint.id` in the folder is.
        if !args.is_empty() {
            return usage();
        }
        return match store.secret_key() {
            Ok(key) => {
                println!("{}", key.public());
                ExitCode::SUCCESS
            }
            Err(err) => said.fail(2, err),
        };
    }
    if verb == "pair" {
        let Ok(attest_with) = take(&mut args, "--attest-with") else {
            return usage();
        };
        return match args.as_slice() {
            [invitation] => pair(said, &store, invitation, attest_with.as_deref()).await,
            _ => usage(),
        };
    }
    let (Ok(list), Ok(webtransport), Ok(webrtc)) = (
        take(&mut args, "--doors"),
        take(&mut args, "--webtransport-port"),
        take(&mut args, "--webrtc-port"),
    ) else {
        return usage();
    };
    if !args.is_empty() {
        return usage();
    }
    match doors(list.as_deref(), webtransport.as_deref(), webrtc.as_deref()) {
        Some(listen) => serve(said, &store, &listen).await,
        None => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_listens_on_both_doors_ports_unless_told_otherwise() {
        let kinds = |listen: Vec<(Kind, SocketAddr)>| -> Vec<(Kind, u16)> {
            listen
                .into_iter()
                .map(|(kind, addr)| (kind, addr.port()))
                .collect()
        };
        assert_eq!(
            kinds(doors(None, None, None).unwrap()),
            [(Kind::WebTransport, 28844), (Kind::WebRtc, 28845)]
        );
        assert_eq!(
            kinds(doors(Some("webrtc"), None, Some("9001")).unwrap()),
            [(Kind::WebRtc, 9001)]
        );
        for (list, webtransport) in [
            (Some("masque"), None),
            (Some("webrtc,webrtc"), None),
            (Some(""), None),
            (None, Some("0")),
            (None, Some("port")),
        ] {
            assert!(doors(list, webtransport, None).is_none(), "{list:?}");
        }
    }

    #[test]
    fn a_flag_gives_its_value_once_and_is_refused_bare_or_twice() {
        let args = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let mut one = args(&["serve", "--dir", "d", "--doors", "webrtc"]);
        assert_eq!(take(&mut one, "--dir"), Ok(Some("d".to_string())));
        assert_eq!(one, args(&["serve", "--doors", "webrtc"]));
        assert_eq!(take(&mut one, "--dir"), Ok(None));
        assert_eq!(take(&mut args(&["serve", "--dir"]), "--dir"), Err(()));
        assert_eq!(
            take(&mut args(&["--dir", "a", "--dir", "b"]), "--dir"),
            Err(())
        );
    }
}
