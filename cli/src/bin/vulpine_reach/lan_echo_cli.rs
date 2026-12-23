//! `vulpine-reach lan-echo`: does plain UDP pass between two machines on a chosen port, both ways?
//!
//! ```text
//! vulpine-reach [--state DIR] lan-echo serve --port P [--for SECONDS] [--as-agent] [--json] [--result FILE]
//! vulpine-reach [--state DIR] lan-echo ping IP:PORT [--count N] [--wait-ms MS] [--as-agent] [--json] [--result FILE]
//! ```
//!
//! When reach's direct LAN path never forms between two machines although every send leaves the first, `lan-echo`
//! takes iroh, QUIC and the helper out of the question: `serve` binds UDP `0.0.0.0:P`
//! and sends every echo datagram straight back to its sender; `ping` sends `N` numbered datagrams and times each echo.
//! Run `serve` on one machine and `ping` on the other, then swap. `--as-agent` runs either side as a one-shot launchd
//! agent of this same signed binary (`com.voidfab.vulpine.reach.lan-echo-serve` / `-ping`, booted out afterwards), the
//! way the helper runs: macOS's application firewall and Local Network privacy then judge the signed vulpine-reach,
//! not Terminal or sshd (both of which macOS exempts from Local Network privacy; see `lan-probe`).
//!
//! `serve` echoes only datagrams that start with the echo magic (so it never reflects a stray packet), at most 512
//! bytes, for `--for` seconds (60, or 120 with `--as-agent`; at most 600). Output names address classes only (`lan`,
//! `loopback`, ...), never an address. Exit codes: `ping` 0 when an echo came back, 1 when none did; `serve` 0 when it
//! echoed at least one datagram, 1 when none came (or every reply was refused); 2 on usage.
//! `--result FILE` also writes the JSON report over FILE.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use reach_helper::path_log::class_of;

use super::lan_cli::{class, context, run_as_agent, write_result, AgentRun, Outcome};
use crate::fail;

const USAGE: &str = "usage: vulpine-reach [--state DIR] lan-echo serve --port P [--for SECONDS] [--as-agent] [--json] [--result FILE] | lan-echo ping IP:PORT [--count N] [--wait-ms MS] [--as-agent] [--json] [--result FILE]";
/// Where `serve` listens: every interface, but loopback alone in this crate's own tests (they turn `loopback-only` on).
const LISTEN: Ipv4Addr = if cfg!(any(test, feature = "loopback-only")) {
    Ipv4Addr::LOCALHOST
} else {
    Ipv4Addr::UNSPECIFIED
};
/// Every echo datagram starts with these four bytes, then an 8-byte run nonce and a 4-byte sequence number.
const MAGIC: &[u8; 4] = b"VLE1";
/// A ping datagram's length: magic, nonce, sequence, padding.
const PING_LEN: usize = 32;
/// The largest datagram `serve` echoes.
const MAX_ECHO: usize = 512;
/// How many per-datagram lines `serve` prints before it only counts.
const SERVE_LINES: u32 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    Serve {
        port: u16,
        secs: Option<u64>,
    },
    Ping {
        to: SocketAddrV4,
        count: u32,
        wait_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    mode: Mode,
    as_agent: bool,
    json: bool,
    result: Option<PathBuf>,
}

fn number<T: std::str::FromStr>(flag: &str, value: Option<&String>) -> Result<T, String> {
    let value = value.ok_or(USAGE)?;
    value
        .parse()
        .map_err(|_| format!("{flag} {value}: not a number"))
}

fn parse_args(words: &[String]) -> Result<Args, String> {
    let (verb, rest) = words.split_first().ok_or(USAGE)?;
    let mut port = None;
    let mut secs = None;
    let mut to = None;
    let mut count = 5u32;
    let mut wait_ms = 1000u64;
    let (mut as_agent, mut json, mut result) = (false, false, None);
    let mut it = rest.iter();
    while let Some(word) = it.next() {
        match word.as_str() {
            "--as-agent" => as_agent = true,
            "--json" => json = true,
            "--result" => result = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--port" if verb == "serve" => port = Some(number::<u16>("--port", it.next())?),
            "--for" if verb == "serve" => {
                let s: u64 = number("--for", it.next())?;
                if !(1..=600).contains(&s) {
                    return Err("--for takes 1 to 600 seconds".to_string());
                }
                secs = Some(s);
            }
            "--count" if verb == "ping" => {
                count = number("--count", it.next())?;
                if !(1..=100).contains(&count) {
                    return Err("--count takes 1 to 100 datagrams".to_string());
                }
            }
            "--wait-ms" if verb == "ping" => {
                wait_ms = number("--wait-ms", it.next())?;
                if !(50..=10_000).contains(&wait_ms) {
                    return Err("--wait-ms takes 50 to 10000 milliseconds".to_string());
                }
            }
            other if verb == "ping" && to.is_none() && !other.starts_with("--") => {
                to = Some(
                    other
                        .parse::<SocketAddrV4>()
                        .map_err(|_| format!("{other}: not an IPv4 address:port"))?,
                );
            }
            _ => return Err(USAGE.to_string()),
        }
    }
    let mode = match verb.as_str() {
        "serve" => Mode::Serve {
            port: port.ok_or("lan-echo serve needs --port P (0 picks a free one)")?,
            secs,
        },
        "ping" => {
            let to = to.ok_or("lan-echo ping needs IP:PORT")?;
            if to.port() == 0 {
                return Err("lan-echo ping: port 0 is not a port".to_string());
            }
            Mode::Ping { to, count, wait_ms }
        }
        _ => return Err(USAGE.to_string()),
    };
    Ok(Args {
        mode,
        as_agent,
        json,
        result,
    })
}

/// A ping datagram: magic, run nonce, sequence number, zero padding.
fn datagram(nonce: u64, seq: u32) -> [u8; PING_LEN] {
    let mut out = [0u8; PING_LEN];
    out[..4].copy_from_slice(MAGIC);
    out[4..12].copy_from_slice(&nonce.to_be_bytes());
    out[12..16].copy_from_slice(&seq.to_be_bytes());
    out
}

/// The sequence number of an echo of this run's datagram, or None for anything else.
fn echo_seq(bytes: &[u8], nonce: u64) -> Option<u32> {
    if bytes.len() != PING_LEN || &bytes[..4] != MAGIC || bytes[4..12] != nonce.to_be_bytes() {
        return None;
    }
    Some(u32::from_be_bytes(bytes[12..16].try_into().ok()?))
}

/// True for a datagram `serve` echoes: the magic, and a size it will reflect.
fn echoable(bytes: &[u8]) -> bool {
    bytes.len() >= 16 && bytes.len() <= MAX_ECHO && bytes.starts_with(MAGIC)
}

fn run_nonce() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    nanos ^ (u64::from(std::process::id()) << 32)
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 10_000.0).round() / 10.0
}

#[derive(Debug, Default)]
struct Tally {
    received: u64,
    echoed: u64,
    ignored: u64,
    refused: u64,
    filtered: u64,
    other: u64,
    first_error: Option<String>,
    from: Vec<&'static str>,
}

impl Tally {
    fn note_reply(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Sent => self.echoed += 1,
            Outcome::Refused => self.refused += 1,
            Outcome::Filtered => self.filtered += 1,
            Outcome::Other(_) => self.other += 1,
        }
        if outcome != Outcome::Sent && self.first_error.is_none() {
            self.first_error = Some(outcome.word());
        }
    }
}

fn serve_here(args: &Args, port: u16, secs: u64) -> ExitCode {
    let socket = match UdpSocket::bind((LISTEN, port)) {
        Ok(socket) => socket,
        Err(err) => return fail(1, format!("lan-echo: bind udp port {port}: {err}")),
    };
    let port = socket.local_addr().map_or(port, |a| a.port());
    if socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .is_err()
    {
        return fail(1, "lan-echo: set_read_timeout failed");
    }
    eprintln!(
        "lan-echo: serving udp port {port} for {secs} s (context {})",
        context()
    );
    let start = Instant::now();
    let hold = Duration::from_secs(secs);
    let mut tally = Tally::default();
    let mut buf = [0u8; 2048];
    let mut lines = 0;
    while start.elapsed() < hold {
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(got) => got,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(err) => return fail(1, format!("lan-echo: recv: {err}")),
        };
        tally.received += 1;
        let from_class = class_of(&from);
        if !tally.from.contains(&from_class) {
            tally.from.push(from_class);
        }
        if !echoable(&buf[..n]) {
            tally.ignored += 1;
            continue;
        }
        let outcome = Outcome::of(&socket.send_to(&buf[..n], from));
        tally.note_reply(outcome);
        if lines < SERVE_LINES && !args.json {
            lines += 1;
            println!(
                "lan-echo: +{:.3} s {n} bytes from {from_class}; echo {}",
                start.elapsed().as_secs_f64(),
                outcome.word()
            );
        }
    }
    let v = serde_json::json!({
        "mode": "serve",
        "context": context(),
        "port": port,
        "seconds": secs,
        "received": tally.received,
        "echoed": tally.echoed,
        "ignored": tally.ignored,
        "reply_refused": tally.refused,
        "reply_filtered": tally.filtered,
        "reply_other": tally.other,
        "first_reply_error": tally.first_error,
        "from": tally.from,
    });
    finish(args, &v, tally.echoed > 0)
}

fn ping_here(args: &Args, to: SocketAddrV4, count: u32, wait_ms: u64) -> ExitCode {
    let socket = match UdpSocket::bind(("0.0.0.0", 0)) {
        Ok(socket) => socket,
        Err(err) => return fail(1, format!("lan-echo: bind: {err}")),
    };
    let nonce = run_nonce();
    let wait = Duration::from_millis(wait_ms);
    let mut sent_at: Vec<Option<Instant>> = vec![None; count as usize];
    let mut rtts: Vec<Option<f64>> = vec![None; count as usize];
    let mut sends = Tally::default();
    let mut buf = [0u8; 2048];
    for seq in 0..count {
        let outcome = Outcome::of(&socket.send_to(&datagram(nonce, seq), SocketAddr::V4(to)));
        sends.note_reply(outcome);
        if outcome == Outcome::Sent {
            sent_at[seq as usize] = Some(Instant::now());
        }
        // Wait out this datagram's slot, taking any echo (this one's, or a late one) as it comes.
        let slot_end = Instant::now() + wait;
        loop {
            let left = slot_end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            if socket
                .set_read_timeout(Some(left.max(Duration::from_millis(1))))
                .is_err()
            {
                break;
            }
            let Ok((n, _from)) = socket.recv_from(&mut buf) else {
                continue;
            };
            if let Some(got) = echo_seq(&buf[..n], nonce).filter(|s| *s < count) {
                if let (Some(at), None) = (sent_at[got as usize], rtts[got as usize]) {
                    rtts[got as usize] = Some(ms(at.elapsed()));
                }
            }
            if rtts[seq as usize].is_some() || sent_at[seq as usize].is_none() {
                break;
            }
        }
        if !args.json {
            let said = match (outcome, rtts[seq as usize]) {
                (Outcome::Sent, Some(rtt)) => format!("echo in {rtt} ms"),
                (Outcome::Sent, None) => format!("sent; no echo in {wait_ms} ms"),
                (other, _) => format!("send {} here", other.word()),
            };
            println!("lan-echo: #{} to {}: {said}", seq + 1, class(&to));
        }
    }
    let mut got: Vec<f64> = rtts.iter().flatten().copied().collect();
    got.sort_by(f64::total_cmp);
    let rtt = (!got.is_empty()).then(|| {
        serde_json::json!({
            "min": got[0],
            "median": got[got.len() / 2],
            "max": got[got.len() - 1],
        })
    });
    let v = serde_json::json!({
        "mode": "ping",
        "context": context(),
        "target": class(&to),
        "port": to.port(),
        "count": count,
        "sent": sends.echoed,
        "send_refused": sends.refused,
        "send_filtered": sends.filtered,
        "send_other": sends.other,
        "first_send_error": sends.first_error,
        "answered": got.len(),
        "lost": sends.echoed.saturating_sub(got.len() as u64),
        "rtt_ms": rtt,
    });
    finish(args, &v, !got.is_empty())
}

fn finish(args: &Args, v: &serde_json::Value, ok: bool) -> ExitCode {
    if let Some(path) = &args.result {
        write_result(path, v);
    }
    if args.json {
        println!("{v}");
    } else {
        say(v);
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// The one-line verdict for a report (here or from the agent).
fn verdict(v: &serde_json::Value) -> String {
    let n = |k: &str| v[k].as_u64().unwrap_or(0);
    let lan = matches!(v["target"].as_str(), Some("lan" | "link-local"));
    match v["mode"].as_str() {
        Some("ping") if n("answered") > 0 => format!(
            "UDP WORKS both ways with that host on port {} ({} of {} echoed{})",
            v["port"],
            n("answered"),
            n("count"),
            if lan {
                ""
            } else {
                "; not a LAN address, so this says nothing about the LAN"
            }
        ),
        Some("ping") if n("sent") == 0 => format!(
            "every send was refused HERE ({}): Local Network permission for this process, or no route",
            v["first_send_error"].as_str().unwrap_or("?")
        ),
        Some("ping") => "sends left this machine but no echo came back: the far side's firewall dropped them, its \
                         `lan-echo serve` was not running on that port, or its replies were refused there (read its \
                         report: reply_refused > 0 is Local Network permission on the far side)"
            .to_string(),
        Some("serve") if n("echoed") > 0 => format!(
            "datagrams ARRIVED here and echoes LEFT ({} received, {} echoed)",
            n("received"),
            n("echoed")
        ),
        Some("serve") if n("received") > 0 => format!(
            "datagrams ARRIVED here but every echo was refused HERE ({}): Local Network permission for this process",
            v["first_reply_error"].as_str().unwrap_or("?")
        ),
        Some("serve") => "NOTHING arrived on this port: the sender's datagrams were dropped on the way in (this \
                          machine's firewall, for this binary in this context) or never left the sender"
            .to_string(),
        _ => "an unreadable report".to_string(),
    }
}

fn say(v: &serde_json::Value) {
    let who = match v["context"].as_str() {
        Some("launchd") => {
            "a launchd agent (macOS judges this signed vulpine-reach, as for the helper)"
        }
        Some("ssh") => {
            "ssh (exempt from Local Network privacy; use --as-agent for the helper's view)"
        }
        _ => "a shell (macOS judges the terminal app; use --as-agent for the helper's view)",
    };
    println!("lan-echo: context {who}");
    println!("lan-echo: {}", verdict(v));
}

/// `run` is [`run_as_agent`], or a test's stand-in for it.
fn as_agent(
    root: &Path,
    args: &Args,
    run: impl FnOnce(&Path, AgentRun<'_>) -> Result<serde_json::Value, String>,
) -> ExitCode {
    let (label, folder, hold, mut words, notice) = match args.mode {
        Mode::Serve { port, secs } => {
            if port == 0 {
                return fail(
                    2,
                    "lan-echo serve --as-agent needs a fixed --port (the far side must know it)",
                );
            }
            let secs = secs.unwrap_or(120);
            (
                "com.voidfab.vulpine.reach.lan-echo-serve",
                "lan-echo-serve",
                secs,
                vec![
                    "lan-echo".to_string(),
                    "serve".into(),
                    "--port".into(),
                    port.to_string(),
                    "--for".into(),
                    secs.to_string(),
                ],
                format!(
                    "lan-echo: a one-shot launchd agent of this vulpine-reach serves udp port {port} for {secs} s; \
                     ping it from the other machine now."
                ),
            )
        }
        Mode::Ping { to, count, wait_ms } => {
            let hold = (u64::from(count) * wait_ms).div_ceil(1000) + 1;
            (
                "com.voidfab.vulpine.reach.lan-echo-ping",
                "lan-echo-ping",
                hold,
                vec![
                    "lan-echo".to_string(),
                    "ping".into(),
                    to.to_string(),
                    "--count".into(),
                    count.to_string(),
                    "--wait-ms".into(),
                    wait_ms.to_string(),
                ],
                format!(
                    "lan-echo: a one-shot launchd agent of this vulpine-reach pings for up to {hold} s. If macOS \
                     asks to find devices on your local network, click Allow."
                ),
            )
        }
    };
    words.push("--json".into());
    let agent = AgentRun {
        label,
        folder,
        log: "agent.log",
        words,
        hold,
        notice,
    };
    match run(root, agent) {
        Ok(v) => {
            let ok = match v["mode"].as_str() {
                Some("ping") => v["answered"].as_u64().unwrap_or(0) > 0,
                _ => v["echoed"].as_u64().unwrap_or(0) > 0,
            };
            finish(args, &v, ok)
        }
        Err(err) => fail(1, format!("lan-echo: {err}")),
    }
}

/// `lan-echo serve|ping`: here, or (`--as-agent`) as a one-shot launchd agent of this binary.
pub(crate) fn lan_echo(root: &Path, words: &[String]) -> ExitCode {
    let args = match parse_args(words) {
        Ok(args) => args,
        Err(err) => return fail(2, err),
    };
    if args.as_agent {
        return as_agent(root, &args, run_as_agent);
    }
    match args.mode {
        Mode::Serve { port, secs } => serve_here(&args, port, secs.unwrap_or(60)),
        Mode::Ping { to, count, wait_ms } => ping_here(&args, to, count, wait_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn the_flags_parse_and_bad_ones_are_refused() {
        let a = parse_args(&words("serve --port 7850 --for 30 --as-agent --json")).expect("serve");
        assert_eq!(
            a.mode,
            Mode::Serve {
                port: 7850,
                secs: Some(30)
            }
        );
        assert!(a.as_agent && a.json);
        let p = parse_args(&words("ping 192.0.2.5:7850 --count 3 --wait-ms 200")).expect("ping");
        assert_eq!(
            p.mode,
            Mode::Ping {
                to: "192.0.2.5:7850".parse().unwrap(),
                count: 3,
                wait_ms: 200
            }
        );
        for bad in [
            "",
            "serve",
            "serve --for 30",
            "serve --port 7850 --for 0",
            "serve --port 70000",
            "serve --port 7850 --count 3",
            "ping",
            "ping desk.example:7850",
            "ping 192.0.2.5:0",
            "ping 192.0.2.5:7850 --count 0",
            "ping 192.0.2.5:7850 --wait-ms 5",
            "ping 192.0.2.5:7850 192.0.2.6:7850",
            "ping 192.0.2.5:7850 --port 1",
            "listen --port 1",
        ] {
            assert!(parse_args(&words(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_this_runs_echoes_count() {
        let d = datagram(42, 7);
        assert_eq!(echo_seq(&d, 42), Some(7));
        assert_eq!(echo_seq(&d, 43), None);
        assert_eq!(echo_seq(&d[..20], 42), None);
        assert!(echoable(&d));
        assert!(!echoable(b"VLE1"));
        assert!(!echoable(&[0u8; 32]));
        let mut big = vec![0u8; MAX_ECHO + 1];
        big[..4].copy_from_slice(MAGIC);
        assert!(!echoable(&big));
    }

    #[test]
    fn verdicts_name_where_the_datagrams_stop() {
        let ping = |sent: u64, answered: u64| {
            serde_json::json!({"mode": "ping", "target": "lan", "port": 7850, "count": 5, "sent": sent,
                "answered": answered, "first_send_error": "refused"})
        };
        assert!(verdict(&ping(5, 5)).contains("WORKS"));
        assert!(verdict(&ping(0, 0)).contains("refused HERE"));
        assert!(verdict(&ping(5, 0)).contains("no echo came back"));
        let serve = |received: u64, echoed: u64| {
            serde_json::json!({"mode": "serve", "received": received, "echoed": echoed,
                "first_reply_error": "refused"})
        };
        assert!(verdict(&serve(3, 3)).contains("ARRIVED here and echoes LEFT"));
        assert!(verdict(&serve(3, 0)).contains("every echo was refused HERE"));
        assert!(verdict(&serve(0, 0)).contains("NOTHING arrived"));
    }

    #[test]
    fn the_agent_form_writes_the_callers_result() {
        let dir = std::env::temp_dir().join(format!("reach-lan-echo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (verb, answer) in [
            (
                "serve --port 7850",
                serde_json::json!({"mode": "serve", "echoed": 1}),
            ),
            (
                "ping 127.0.0.1:7850",
                serde_json::json!({"mode": "ping", "answered": 1}),
            ),
        ] {
            let result = dir.join("out.json");
            std::fs::write(&result, "old").unwrap();
            let line = format!("{verb} --as-agent --result {}", result.display());
            let args = parse_args(&words(&line)).unwrap();
            let code = as_agent(&dir, &args, |_, _| Ok(answer.clone()));
            assert_eq!(code, ExitCode::SUCCESS);
            assert_eq!(
                std::fs::read_to_string(&result).unwrap(),
                answer.to_string()
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn serve_and_ping_meet_on_loopback() {
        // The real loop over loopback, in process: serve on a free port for 3 s, ping it three times.
        let port = UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.local_addr())
            .expect("a free port")
            .port();
        let server = std::thread::spawn(move || {
            let args = parse_args(&words(&format!("serve --port {port} --for 3 --json"))).unwrap();
            serve_here(&args, port, 3)
        });
        std::thread::sleep(Duration::from_millis(300));
        let args = parse_args(&words(&format!(
            "ping 127.0.0.1:{port} --count 3 --wait-ms 300 --json"
        )))
        .unwrap();
        assert_eq!(
            ping_here(&args, format!("127.0.0.1:{port}").parse().unwrap(), 3, 300),
            ExitCode::SUCCESS
        );
        assert_eq!(server.join().unwrap(), ExitCode::SUCCESS);
    }
}
