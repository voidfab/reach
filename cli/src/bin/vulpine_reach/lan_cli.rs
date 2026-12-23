//! `vulpine-reach lan-probe`: may THIS signed binary send to the local network, as macOS sees it?
//!
//! ```text
//! vulpine-reach [--state DIR] lan-probe [--agent] [--to IP:PORT] [--hold SECONDS] [--json] [--result FILE]
//! ```
//!
//! macOS 15+ Local Network privacy gates every outgoing UDP unicast to a local network address, a QUIC reply to an
//! inbound flow included; only accepting TCP and receiving unicast UDP are free (TN3179, "Local network operations").
//! It exempts launchd daemons, root and tools run from Terminal or over ssh, NOT launchd agents ("macOS
//! considerations"), and the helper is the agent `gui/<uid>/com.voidfab.vulpine.reach`. So a probe typed into Terminal
//! or ssh answers for Terminal or sshd, never for the helper. `--agent` runs the probe as a one-shot launchd agent of
//! this same binary (`com.voidfab.vulpine.reach.lan-probe`, booted out afterwards), so macOS raises its alert for the
//! signed vulpine-reach and records the user's choice for it, which the helper then inherits (same code signature).
//!
//! The probe sends a 1-byte UDP datagram to the discard port (9) of the default route's gateway (a local network
//! address by definition), or to `--to`, once a second until a send leaves or `--hold` runs out (90 s with `--agent`,
//! 5 s without). The process stays up for the whole hold: macOS shows no alert for a process that exits at once
//! (FB16131937), and may deny the first send before the user answers. `EHOSTUNREACH` ("No route to host") is how a
//! denied or undetermined send fails. Exit 0 when a send left, 1 when every send was refused, 2 on usage. Output names
//! the address class only, never an address. `--result FILE` also writes the JSON report over FILE.

use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use reach_helper::info_plist::{self, IDENTIFIER, USAGE_KEY};

use crate::fail;

const LABEL: &str = "com.voidfab.vulpine.reach.lan-probe";
const DISCARD_PORT: u16 = 9;
const USAGE: &str = "usage: vulpine-reach [--state DIR] lan-probe [--agent] [--to IP:PORT] [--hold SECONDS] [--json] [--result FILE]";

#[derive(Debug, Default, PartialEq)]
struct Args {
    agent: bool,
    to: Option<SocketAddrV4>,
    hold: Option<u64>,
    json: bool,
    result: Option<PathBuf>,
}

fn parse_args(words: &[String]) -> Result<Args, String> {
    let mut args = Args::default();
    let mut it = words.iter();
    while let Some(word) = it.next() {
        match word.as_str() {
            "--agent" => args.agent = true,
            "--json" => args.json = true,
            "--to" => {
                let v = it.next().ok_or(USAGE)?;
                args.to = Some(
                    v.parse()
                        .map_err(|_| format!("--to {v}: not an IPv4 address:port"))?,
                );
            }
            "--hold" => {
                let v = it.next().ok_or(USAGE)?;
                let secs: u64 = v
                    .parse()
                    .map_err(|_| format!("--hold {v}: not a number of seconds"))?;
                if !(1..=600).contains(&secs) {
                    return Err("--hold takes 1 to 600 seconds".to_string());
                }
                args.hold = Some(secs);
            }
            // Also how the one-shot agent gives its answer to `--agent`.
            "--result" => args.result = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            _ => return Err(USAGE.to_string()),
        }
    }
    Ok(args)
}

/// Who answers for this process, as far as Local Network privacy goes.
pub(crate) fn context() -> &'static str {
    if std::os::unix::process::parent_id() == 1 {
        "launchd"
    } else if ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
        .iter()
        .any(|k| std::env::var_os(k).is_some())
    {
        "ssh"
    } else {
        "shell"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Sent,
    /// EHOSTUNREACH: Local Network privacy (undetermined or denied) or no route.
    Refused,
    /// EPERM / EACCES: a packet filter.
    Filtered,
    Other(i32),
}

impl Outcome {
    pub(crate) fn of(result: &std::io::Result<usize>) -> Self {
        match result {
            Ok(_) => Outcome::Sent,
            Err(err) => match err.raw_os_error() {
                Some(65) => Outcome::Refused,      // EHOSTUNREACH on macOS
                Some(1 | 13) => Outcome::Filtered, // EPERM, EACCES
                Some(code) => Outcome::Other(code),
                None => Outcome::Other(-1),
            },
        }
    }

    pub(crate) fn word(self) -> String {
        match self {
            Outcome::Sent => "sent".to_string(),
            Outcome::Refused => "refused".to_string(),
            Outcome::Filtered => "filtered".to_string(),
            Outcome::Other(code) => format!("error-{code}"),
        }
    }
}

/// The `gateway:` line of `route -n get default`, when it is an IPv4 address.
fn gateway_of(route_output: &str) -> Option<std::net::Ipv4Addr> {
    route_output
        .lines()
        .find_map(|line| line.trim().strip_prefix("gateway:"))
        .and_then(|v| v.trim().parse().ok())
}

fn default_target() -> Result<SocketAddrV4, String> {
    let out = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .map_err(|err| format!("route -n get default: {err}"))?;
    gateway_of(&String::from_utf8_lossy(&out.stdout))
        .map(|ip| SocketAddrV4::new(ip, DISCARD_PORT))
        .ok_or_else(|| {
            "no IPv4 default gateway to probe; name a LAN peer with --to IP:PORT".to_string()
        })
}

pub(crate) fn class(addr: &SocketAddrV4) -> &'static str {
    let ip = addr.ip();
    if ip.is_private() {
        "lan"
    } else if ip.is_link_local() {
        "link-local"
    } else if ip.is_loopback() {
        "loopback"
    } else {
        "public"
    }
}

/// One answer, as printed and as `--agent` reads it back.
fn report(
    context: &str,
    plist: &Option<info_plist::Embedded>,
    target: &SocketAddrV4,
    first: Outcome,
    last: Outcome,
    attempts: u32,
    secs: f64,
) -> serde_json::Value {
    serde_json::json!({
        "context": context,
        "exempt": context != "launchd",
        "identifier": plist.as_ref().and_then(|p| p.value("CFBundleIdentifier")),
        "usage_string": plist.as_ref().and_then(|p| p.value(USAGE_KEY)).is_some(),
        "uuid": plist.as_ref().map(|p| p.has_uuid),
        "target": class(target),
        "first": first.word(),
        "outcome": last.word(),
        "attempts": attempts,
        "seconds": (secs * 10.0).round() / 10.0,
    })
}

fn say(v: &serde_json::Value) {
    let who = match v["context"].as_str() {
        Some("launchd") => "a launchd agent: macOS answers for this signed vulpine-reach, as it does for the helper",
        Some("ssh") => "ssh: macOS allows ssh sessions automatically, so this says nothing about the helper (use --agent)",
        _ => "a shell: macOS answers for the terminal app, not the helper (use --agent)",
    };
    println!("lan-probe: context {who}");
    match v["identifier"].as_str() {
        Some(id) => println!(
            "lan-probe: embedded Info.plist {id}{}; {}",
            if id == IDENTIFIER {
                ""
            } else {
                " (NOT the signing identifier)"
            },
            if v["usage_string"] == true {
                "usage string present"
            } else {
                "NO usage string"
            }
        ),
        None => println!("lan-probe: no embedded Info.plist (an older build, or not macOS)"),
    }
    let verdict = match v["outcome"].as_str() {
        Some("sent") => "LAN sends are ALLOWED",
        Some("refused") => {
            "LAN sends are REFUSED: Local Network not allowed for this binary (or no route)"
        }
        Some("filtered") => "LAN sends are blocked by a packet filter",
        _ => "the send failed for another reason",
    };
    let target = v["target"].as_str().unwrap_or("?");
    let aside = match target {
        "lan" | "link-local" => "",
        _ => " (this target is not a local network address, so it proves nothing about LAN sends)",
    };
    println!(
        "lan-probe: {target} {} after {} attempt(s) in {} s (first: {}): {verdict}{aside}",
        v["outcome"].as_str().unwrap_or("?"),
        v["attempts"],
        v["seconds"],
        v["first"].as_str().unwrap_or("?"),
    );
}

fn exit_for(v: &serde_json::Value) -> ExitCode {
    if v["outcome"] == "sent" {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn own_plist() -> Option<info_plist::Embedded> {
    let exe = std::env::current_exe().ok()?;
    info_plist::parse(&std::fs::read(exe).ok()?)
}

fn probe_here(args: &Args) -> ExitCode {
    let target = match args.to.map(Ok).unwrap_or_else(default_target) {
        Ok(target) => target,
        Err(err) => return fail(1, err),
    };
    let socket = match UdpSocket::bind(("0.0.0.0", 0)) {
        Ok(socket) => socket,
        Err(err) => return fail(1, format!("lan-probe: bind: {err}")),
    };
    let hold = Duration::from_secs(args.hold.unwrap_or(5));
    let start = Instant::now();
    let mut attempts = 0;
    let mut first = None;
    let last = loop {
        attempts += 1;
        let outcome = Outcome::of(&socket.send_to(&[0u8], SocketAddr::V4(target)));
        first.get_or_insert(outcome);
        if outcome == Outcome::Sent || start.elapsed() >= hold {
            break outcome;
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    let first = first.unwrap_or(last);
    let v = report(
        context(),
        &own_plist(),
        &target,
        first,
        last,
        attempts,
        start.elapsed().as_secs_f64(),
    );
    finish(args, &v)
}

fn finish(args: &Args, v: &serde_json::Value) -> ExitCode {
    if let Some(path) = &args.result {
        write_result(path, v);
    }
    if args.json {
        println!("{v}");
    } else {
        say(v);
    }
    exit_for(v)
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A one-shot agent's launchd plist: this binary and its words (`lan-probe --hold N --result FILE`, or
/// `lan-echo ...`), run once at load under `label`.
fn agent_plist(label: &str, program: &[String], log: &Path) -> String {
    let args: String = program
        .iter()
        .map(|a| format!("        <string>{}</string>\n", xml(a)))
        .collect();
    let log = xml(&log.to_string_lossy());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n    \
         <key>Label</key>\n    <string>{label}</string>\n    <key>ProgramArguments</key>\n    <array>\n{args}    \
         </array>\n    <key>RunAtLoad</key>\n    <true/>\n    <key>StandardOutPath</key>\n    <string>{log}</string>\n    \
         <key>StandardErrorPath</key>\n    <string>{log}</string>\n</dict>\n</plist>\n"
    )
}

fn launchctl(args: &[&str]) -> Result<(), String> {
    let out = Command::new("/bin/launchctl")
        .args(args)
        .output()
        .map_err(|err| format!("launchctl: {err}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "launchctl {}: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// One run of a verb of this binary as a one-shot launchd agent (`lan-probe --agent`, `lan-echo
/// --as-agent`): the agent runs `<this binary> --state ROOT <words> --result FILE`, the caller waits up to `hold + 20`
/// seconds for FILE's JSON and boots the agent out whatever happens.
pub(crate) struct AgentRun<'a> {
    /// The launchd label, `com.voidfab.vulpine.reach.<verb>`.
    pub label: &'a str,
    /// The folder under `<state>/reach/` that keeps the plist, the result and the agent's log.
    pub folder: &'a str,
    /// The agent's log file in that folder (its stdout and stderr).
    pub log: &'a str,
    /// The verb and its words, without `--state` and `--result`.
    pub words: Vec<String>,
    /// How long the agent itself runs, in seconds.
    pub hold: u64,
    /// What to print while the agent runs.
    pub notice: String,
}

/// Run `run` as a one-shot launchd agent; its JSON answer, or why there is none (the log path included).
pub(crate) fn run_as_agent(root: &Path, run: AgentRun<'_>) -> Result<serde_json::Value, String> {
    let exe = std::env::current_exe().map_err(|err| format!("this binary's path: {err}"))?;
    let uid = match Command::new("/usr/bin/id").arg("-u").output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        _ => return Err("id -u failed".to_string()),
    };
    let dir = root.join("reach").join(run.folder);
    std::fs::create_dir_all(&dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    let result = dir.join("result.json");
    let plist = dir.join(format!("{}.plist", run.label));
    let log = dir.join(run.log);
    let _ = std::fs::remove_file(&result);
    let mut program = vec![
        exe.to_string_lossy().into_owned(),
        "--state".into(),
        root.to_string_lossy().into_owned(),
    ];
    program.extend(run.words);
    program.extend(["--result".into(), result.to_string_lossy().into_owned()]);
    std::fs::write(&plist, agent_plist(run.label, &program, &log))
        .map_err(|err| format!("{}: {err}", plist.display()))?;
    let domain = format!("gui/{uid}");
    let job = format!("{domain}/{}", run.label);
    let _ = launchctl(&["bootout", &job]);
    launchctl(&["bootstrap", &domain, &plist.to_string_lossy()])
        .map_err(|err| format!("{err} (the GUI session must be logged in at the console)"))?;
    println!("{}", run.notice);
    let wait = run.hold + 20;
    let deadline = Instant::now() + Duration::from_secs(wait);
    let answer = loop {
        if let Some(v) = std::fs::read_to_string(&result)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        {
            break Some(v);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    let _ = launchctl(&["bootout", &job]);
    answer.ok_or_else(|| {
        format!(
            "the agent wrote no answer in {wait} s (log: {})",
            log.display()
        )
    })
}

/// Write `v` to `path` atomically, through a file beside it named after the whole of `path`'s name.
pub(crate) fn write_result(path: &Path, v: &serde_json::Value) {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".incoming");
    let tmp = PathBuf::from(tmp);
    if let Err(err) = std::fs::write(&tmp, v.to_string()).and_then(|()| std::fs::rename(&tmp, path))
    {
        eprintln!("vulpine-reach: {}: {err}", path.display());
    }
}

/// `run` is [`run_as_agent`], or a test's stand-in for it.
fn probe_as_agent(
    root: &Path,
    args: &Args,
    run: impl FnOnce(&Path, AgentRun<'_>) -> Result<serde_json::Value, String>,
) -> ExitCode {
    let hold = args.hold.unwrap_or(90);
    let mut words: Vec<String> = vec!["lan-probe".into(), "--hold".into(), hold.to_string()];
    if let Some(to) = args.to {
        words.extend(["--to".into(), to.to_string()]);
    }
    let agent = AgentRun {
        label: LABEL,
        folder: "lan-probe",
        log: "probe.log",
        words,
        hold,
        notice: format!(
            "lan-probe: a one-shot launchd agent of this vulpine-reach is probing for up to {hold} s. If macOS asks \
             \"vulpine-reach\" would like to find and connect to devices on your local network, click Allow."
        ),
    };
    match run(root, agent) {
        Ok(v) => finish(args, &v),
        Err(err) => fail(1, format!("lan-probe: {err}")),
    }
}

/// `lan-probe`: here, or (`--agent`) as a one-shot launchd agent of this binary.
pub(crate) fn lan_probe(root: &Path, words: &[String]) -> ExitCode {
    match parse_args(words) {
        Ok(args) if args.agent => probe_as_agent(root, &args, run_as_agent),
        Ok(args) => probe_here(&args),
        Err(err) => fail(2, err),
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
        let a = parse_args(&words("--agent --to 203.0.113.20:9 --hold 30 --json")).expect("parses");
        assert!(a.agent && a.json);
        assert_eq!(a.to, Some("203.0.113.20:9".parse().unwrap()));
        assert_eq!(a.hold, Some(30));
        assert!(parse_args(&words("--hold 0")).is_err());
        assert!(parse_args(&words("--to desk.example:9")).is_err());
        assert!(parse_args(&words("--to")).is_err());
        assert!(parse_args(&words("serve")).is_err());
    }

    #[test]
    fn the_default_gateway_is_read_from_route() {
        let out = "   route to: default\ndestination: default\n       mask: default\n    gateway: 203.0.113.1\n  interface: en0\n";
        assert_eq!(gateway_of(out), Some("203.0.113.1".parse().unwrap()));
        assert_eq!(gateway_of("    gateway: fe80::1%en0\n"), None);
        assert_eq!(
            gateway_of("route: writing to routing socket: not in table\n"),
            None
        );
    }

    #[test]
    fn errors_map_to_outcomes() {
        assert_eq!(Outcome::of(&Ok(1)), Outcome::Sent);
        assert_eq!(
            Outcome::of(&Err(std::io::Error::from_raw_os_error(65))),
            Outcome::Refused
        );
        assert_eq!(
            Outcome::of(&Err(std::io::Error::from_raw_os_error(1))),
            Outcome::Filtered
        );
        assert_eq!(
            Outcome::of(&Err(std::io::Error::from_raw_os_error(51))).word(),
            "error-51"
        );
    }

    #[test]
    fn the_report_names_classes_never_addresses() {
        let target: SocketAddrV4 = "172.16.7.1:9".parse().unwrap();
        let v = report(
            "launchd",
            &None,
            &target,
            Outcome::Refused,
            Outcome::Sent,
            8,
            7.24,
        );
        assert_eq!(v["target"], "lan");
        assert_eq!(v["exempt"], false);
        assert_eq!(v["first"], "refused");
        assert_eq!(v["outcome"], "sent");
        assert_eq!(v["seconds"], 7.2);
        assert!(!v.to_string().contains(&target.ip().to_string()));
        assert_eq!(
            report("ssh", &None, &target, Outcome::Sent, Outcome::Sent, 1, 0.0)["exempt"],
            true
        );
    }

    #[test]
    fn the_agent_form_writes_the_callers_result_and_no_other_file() {
        let dir = std::env::temp_dir().join(format!("reach-lan-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (result, neighbor) = (dir.join("out.json"), dir.join("out.incoming"));
        std::fs::write(&neighbor, "mine").unwrap();
        let args = parse_args(&words(&format!("--agent --result {}", result.display()))).unwrap();
        let answer = serde_json::json!({"outcome": "sent", "target": "lan"});
        let code = probe_as_agent(&dir, &args, |_, _| Ok(answer.clone()));
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            std::fs::read_to_string(&result).unwrap(),
            answer.to_string()
        );
        assert_eq!(std::fs::read_to_string(&neighbor).unwrap(), "mine");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_agent_plist_is_escaped_and_names_the_label() {
        let p = agent_plist(
            LABEL,
            &["/a&b/vulpine-reach".into(), "lan-probe".into()],
            Path::new("/l<og>"),
        );
        assert!(p.contains(&format!("<string>{LABEL}</string>")));
        assert!(p.contains("<string>/a&amp;b/vulpine-reach</string>"));
        assert!(p.contains("<string>/l&lt;og&gt;</string>"));
        assert!(p.contains("<key>RunAtLoad</key>"));
    }
}
