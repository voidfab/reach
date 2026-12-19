//! `--path-log`, a timestamped log of how iroh tries to leave the relay for a direct path.
//!
//! A fetch between two Macs on one LAN once went 0% direct, and nothing said whether
//! iroh ever tried a direct path, which addresses it probed, or why a path never opened. iroh says it in its
//! own tracing events, so this module is a small [`tracing::Subscriber`] (no `tracing-subscriber`: `tracing` is already
//! in this crate's lock through iroh) that keeps only these and prints them with a wall-clock and an elapsed stamp:
//!
//! - `iroh::_events::*`: connections (`conn::*`), paths opened, selected, re-statused and abandoned (`path::*`), each
//!   hole-punching round with its local and remote candidates (`qnt::init`), the endpoint's own direct addresses
//!   (`direct_addrs`), link changes and the home relay;
//! - `iroh::socket::remote_map::*` at every level: the per-peer actor that decides when to hole-punch ("not
//!   holepunching: no client connection", "connections are not good enough, triggering holepunching", ...);
//! - `iroh::socket::transports*` and `iroh::socket` below trace: a send the OS refused (`dropped transmit: No route to
//!   host` is macOS Local Network privacy or a missing route), bind and receive errors;
//! - `noq_proto::n0_nat_traversal`: each NAT-traversal round's probe count and every probe answer.
//!
//! Every line is passed through [`redact`] first: an IP address becomes its class (`<lan>:7842`, `<relay-mapped>`,
//! ...), a URL becomes `<url>`, a run of ten or more hex digits (an EndpointId or its short form) becomes `<id>`. Ports
//! stay. Each call site prints its first [`PER_SITE`] lines, then every [`EVERY`]th with its running count, so a long
//! transfer cannot flood the log. [`summary`] counts what mattered for the closing line.
//!
//! Switched on by a helper's `--path-log ...` flag (stderr) or an environment switch ([`ENV`] for reach's own; a
//! product passes its own variable's value to [`sink_from`]): `1` or `stderr` is stderr, any other value a file path
//! to append to, and `0`, `off` or empty is off. Off, nothing is installed and iroh's events cost what they always did.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tracing::callsite::Identifier;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

/// Reach's environment switch.
pub const ENV: &str = "REACH_PATH_LOG";
/// Lines each call site prints before it only samples.
pub const PER_SITE: u64 = 20;
/// After [`PER_SITE`], one line in this many per call site.
pub const EVERY: u64 = 200;

/// Where the log goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sink {
    Stderr,
    File(PathBuf),
}

/// The sink for a `--path-log` flag and the [`ENV`] value: a file path in the variable wins, then either switch on
/// means stderr; None is off.
pub fn sink_from(flag: bool, env: Option<&str>) -> Option<Sink> {
    match env.map(str::trim) {
        Some("1" | "stderr" | "on" | "true") => Some(Sink::Stderr),
        Some("" | "0" | "off" | "false") | None => flag.then_some(Sink::Stderr),
        Some(path) => Some(Sink::File(PathBuf::from(path))),
    }
}

/// The class of an address, which is all the log says about it.
pub fn class_of(addr: &SocketAddr) -> &'static str {
    ip_class(&addr.ip())
}

fn ip_class(ip: &IpAddr) -> &'static str {
    match ip.to_canonical() {
        IpAddr::V4(v4) if v4.is_unspecified() => "any",
        IpAddr::V4(v4) if v4.is_loopback() => "loopback",
        IpAddr::V4(v4) if v4.is_private() => "lan",
        IpAddr::V4(v4) if v4.is_link_local() => "link-local",
        IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64 => "cgnat",
        IpAddr::V4(_) => "public",
        IpAddr::V6(v6) => v6_class(&v6),
    }
}

/// iroh's mapped ranges (fd15:70a:510b::/48, `socket::mapped_addrs`) are named for what they stand for.
fn v6_class(v6: &Ipv6Addr) -> &'static str {
    let s = v6.segments();
    if v6.is_unspecified() {
        "any"
    } else if v6.is_loopback() {
        "loopback"
    } else if s[0] == 0xfd15 && s[1] == 0x070a && s[2] == 0x510b {
        match s[3] {
            0 => "id-mapped",
            1 => "relay-mapped",
            3 => "custom-mapped",
            _ => "iroh-mapped",
        }
    } else if (s[0] & 0xffc0) == 0xfe80 {
        "link-local-v6"
    } else if (s[0] & 0xfe00) == 0xfc00 {
        "ula-v6"
    } else {
        "ipv6"
    }
}

/// An address's name in the log: its class and, past `any`, a number this process gives each distinct address in
/// order of first sight (`<lan#2>`), so a reader can follow one candidate through a run without learning it.
fn name(ip: &IpAddr) -> String {
    static SEEN: Mutex<Vec<(IpAddr, usize)>> = Mutex::new(Vec::new());
    let ip = ip.to_canonical();
    let class = ip_class(&ip);
    if class == "any" {
        return "<any>".to_string();
    }
    let Ok(mut seen) = SEEN.lock() else {
        return format!("<{class}>");
    };
    let n = match seen.iter().find(|(known, _)| *known == ip) {
        Some((_, n)) => *n,
        None => {
            const MAX_SEEN_ADDRS: usize = 4096;
            if seen.len() >= MAX_SEEN_ADDRS {
                return format!("<{class}>");
            }
            let n = 1 + seen
                .iter()
                .filter(|(known, _)| ip_class(known) == class)
                .count();
            seen.push((ip, n));
            n
        }
    };
    format!("<{class}#{n}>")
}

/// `addr` without an IPv6 zone (`%en0`), which `std` does not parse.
fn without_zone(token: &str) -> String {
    match token.find('%') {
        Some(at) => {
            let end = token[at..].find(']').map_or(token.len(), |e| at + e);
            format!("{}{}", &token[..at], &token[end..])
        }
        None => token.to_string(),
    }
}

/// One token's redaction, or None to leave it as it is.
fn redact_token(token: &str) -> Option<String> {
    let bare = without_zone(token);
    if let Ok(addr) = bare.parse::<SocketAddr>() {
        return Some(format!("{}:{}", name(&addr.ip()), addr.port()));
    }
    let unbracketed = bare.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Some(name(&ip));
    }
    if token.len() >= 10 && token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some("<id>".to_string());
    }
    // An address glued to a word (`addr:192.0.2.10:7842`): redact from the first digit run that starts one.
    for (at, _) in token.match_indices([':', '=']) {
        let rest = &token[at + 1..];
        if let Some(tail) = redact_token(rest) {
            return Some(format!("{}{tail}", &token[..=at]));
        }
    }
    None
}

fn address_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '[' | ']' | '%')
}

/// `line` with every IP address replaced by its numbered class (see [`name`]), URLs by `<url>`, long hex runs by `<id>`;
/// ports kept.
pub fn redact(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while !rest.is_empty() {
        if let Some(at) = rest.find("://") {
            let scheme_start = rest[..at]
                .char_indices()
                .rfind(|&(_, c)| !c.is_ascii_alphanumeric())
                .map_or(0, |(i, c)| i + c.len_utf8());
            redact_words(&rest[..scheme_start], &mut out);
            let after = &rest[at + 3..];
            let end = after
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | '"' | '}' | '>'))
                .unwrap_or(after.len());
            out.push_str("<url>");
            rest = &after[end..];
        } else {
            redact_words(rest, &mut out);
            break;
        }
    }
    // The last net: no dotted quad or control character survives, whatever glued it.
    let scrubbed = scrub_quads(&out);
    if scrubbed.chars().any(char::is_control) {
        scrubbed
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    } else {
        scrubbed
    }
}

fn redact_words(text: &str, out: &mut String) {
    let mut start = None;
    for (i, c) in text.char_indices().chain([(text.len(), ' ')]) {
        match (start, i < text.len() && address_char(c)) {
            (None, true) => start = Some(i),
            (Some(s), false) => {
                let token = &text[s..i];
                // Trailing sentence punctuation is not part of an address.
                let core = token.trim_end_matches(['.', ':']);
                match redact_token(core) {
                    Some(r) => {
                        out.push_str(&r);
                        out.push_str(&token[core.len()..]);
                    }
                    None => out.push_str(token),
                }
                start = None;
                if i < text.len() {
                    out.push(c);
                }
            }
            (None, false) if i < text.len() => out.push(c),
            _ => {}
        }
    }
}

/// Any `a.b.c.d` (each part 0-255) left in `text`, replaced by its class.
fn scrub_quads(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let starts =
            bytes[i].is_ascii_digit() && (i == 0 || !matches!(bytes[i - 1], b'0'..=b'9' | b'.'));
        if starts {
            let end = text[i..]
                .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .map_or(text.len(), |e| i + e);
            let run = text[i..end].trim_end_matches('.');
            if let Ok(ip) = run.parse::<std::net::Ipv4Addr>() {
                out.push_str(&name(&IpAddr::V4(ip)));
                i += run.len();
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// What the closing summary counts.
#[derive(Debug, Default)]
struct Counts {
    rounds: AtomicU64,
    probe_answers: AtomicU64,
    opened_ip: AtomicU64,
    opened_relay: AtomicU64,
    selected_ip: AtomicU64,
    selected_relay: AtomicU64,
    abandoned: AtomicU64,
    dropped: AtomicU64,
    dropped_no_route: AtomicU64,
    no_client_conn: AtomicU64,
}

static COUNTS: Counts = Counts {
    rounds: AtomicU64::new(0),
    probe_answers: AtomicU64::new(0),
    opened_ip: AtomicU64::new(0),
    opened_relay: AtomicU64::new(0),
    selected_ip: AtomicU64::new(0),
    selected_relay: AtomicU64::new(0),
    abandoned: AtomicU64::new(0),
    dropped: AtomicU64::new(0),
    dropped_no_route: AtomicU64::new(0),
    no_client_conn: AtomicU64::new(0),
};
static INSTALLED: AtomicBool = AtomicBool::new(false);

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Count one event (from its raw, unredacted text).
fn count(target: &str, message: &str, fields: &str) {
    let c = &COUNTS;
    let path_kind = |c_ip: &AtomicU64, c_relay: &AtomicU64| {
        if fields.contains("network_path=Ip(") {
            bump(c_ip);
        } else if fields.contains("network_path=Relay(") {
            bump(c_relay);
        }
    };
    match target {
        "iroh::_events::qnt::init" => bump(&c.rounds),
        "iroh::_events::path::open" => path_kind(&c.opened_ip, &c.opened_relay),
        "iroh::_events::path::selected" => path_kind(&c.selected_ip, &c.selected_relay),
        "iroh::_events::path::abandoned" => bump(&c.abandoned),
        _ if message.starts_with("Received valid NAT traversal probe response") => {
            bump(&c.probe_answers)
        }
        _ if message.starts_with("dropped transmit") => {
            bump(&c.dropped);
            if message.contains("No route to host") || message.contains("os error 65") {
                bump(&c.dropped_no_route);
            }
        }
        _ if message.starts_with("not holepunching: no client connection") => {
            bump(&c.no_client_conn)
        }
        _ => {}
    }
}

/// The closing line: what iroh tried and what came of it; None when the path log is off.
pub fn summary() -> Option<String> {
    if !INSTALLED.load(Ordering::Relaxed) {
        return None;
    }
    let c = &COUNTS;
    let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
    Some(format!(
        "path-log: {} hole-punch round(s), {} probe answer(s); paths opened {} direct / {} relay; selected {} direct / \
         {} relay; {} abandoned; {} send(s) refused by the OS ({} No route to host); {} \"no client connection\" skip(s)",
        n(&c.rounds),
        n(&c.probe_answers),
        n(&c.opened_ip),
        n(&c.opened_relay),
        n(&c.selected_ip),
        n(&c.selected_relay),
        n(&c.abandoned),
        n(&c.dropped),
        n(&c.dropped_no_route),
        n(&c.no_client_conn),
    ))
}

/// True for the call sites the path log keeps (events only; spans are never kept).
pub fn wanted(meta: &Metadata<'_>) -> bool {
    if !meta.is_event() {
        return false;
    }
    let target = meta.target();
    let below_trace = *meta.level() != Level::TRACE;
    target.starts_with("iroh::_events")
        // This crate's own transport notes (a dial's connection counters, `conn_note`).
        || target.starts_with("reach::")
        || target.starts_with("iroh::socket::remote_map")
        || target.starts_with("noq_proto::n0_nat_traversal")
        || (below_trace
            && (target == "iroh::socket" || target.starts_with("iroh::socket::transports")))
}

#[derive(Default)]
struct Fields {
    message: String,
    rest: String,
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.rest, " {}={value}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.rest, " {}={value:?}", field.name());
        }
    }
}

/// `HH:MM:SS.mmmZ` of now, UTC.
fn clock() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() % 86_400;
    format!(
        "{:02}:{:02}:{:02}.{:03}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60,
        now.subsec_millis()
    )
}

/// The subscriber `--path-log` installs.
pub struct PathLog {
    start: Instant,
    sink: Mutex<Box<dyn std::io::Write + Send>>,
    seen: Mutex<HashMap<Identifier, u64>>,
}

impl PathLog {
    /// A path log writing to `out`.
    pub fn new(out: Box<dyn std::io::Write + Send>) -> PathLog {
        PathLog {
            start: Instant::now(),
            sink: Mutex::new(out),
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// The line one event prints (redacted), or None when its call site is only sampling now.
    fn line(&self, event: &Event<'_>) -> Option<String> {
        let meta = event.metadata();
        let mut fields = Fields::default();
        event.record(&mut fields);
        count(meta.target(), &fields.message, &fields.rest);
        let n = {
            let mut seen = self.seen.lock().ok()?;
            let n = seen.entry(meta.callsite()).or_insert(0);
            *n += 1;
            *n
        };
        if n > PER_SITE && n % EVERY != 0 {
            return None;
        }
        let sampled = if n > PER_SITE {
            format!(" [{n}th from this site]")
        } else {
            String::new()
        };
        let target = meta.target().trim_start_matches("iroh::");
        Some(redact(&format!(
            "path-log {} +{:.3}s {} {target}: {}{}{sampled}",
            clock(),
            self.start.elapsed().as_secs_f64(),
            meta.level(),
            fields.message,
            fields.rest
        )))
    }
}

impl Subscriber for PathLog {
    fn register_callsite(&self, meta: &'static Metadata<'static>) -> Interest {
        if wanted(meta) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        wanted(meta)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    // Spans are never wanted (`wanted` keeps events only), so these see no real use.
    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if let Some(line) = self.line(event) {
            if let Ok(mut sink) = self.sink.lock() {
                let _ = writeln!(sink, "{line}");
                let _ = sink.flush();
            }
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Install the path log for this process; Err when the file cannot be opened or a subscriber is already set.
pub fn install(sink: &Sink) -> Result<(), String> {
    let out: Box<dyn std::io::Write + Send> = match sink {
        Sink::Stderr => Box::new(std::io::stderr()),
        Sink::File(path) => {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let pre = match std::fs::symlink_metadata(path) {
                Ok(meta) => {
                    if !meta.file_type().is_file() {
                        return Err(format!("path log {}: not a regular file", path.display()));
                    }
                    Some((meta.dev(), meta.ino()))
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(format!("path log {}: {err}", path.display())),
            };
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)
                .map_err(|err| format!("path log {}: {err}", path.display()))?;
            let meta = file
                .metadata()
                .map_err(|err| format!("path log {}: {err}", path.display()))?;
            if !meta.file_type().is_file() || pre.is_some_and(|id| id != (meta.dev(), meta.ino())) {
                return Err(format!("path log {}: not a regular file", path.display()));
            }
            Box::new(file)
        }
    };
    install_writer(out)
}

/// [`install`] onto any writer (a test's buffer).
pub fn install_writer(out: Box<dyn std::io::Write + Send>) -> Result<(), String> {
    tracing::subscriber::set_global_default(PathLog::new(out))
        .map_err(|err| format!("path log: {err}"))?;
    INSTALLED.store(true, Ordering::Relaxed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A private IPv4 fixture as text, built from octets so no network number is spelled out in the source.
    fn dotted(ip: [u8; 4]) -> String {
        std::net::Ipv4Addr::from(ip).to_string()
    }

    /// The LAN addresses the redaction cases use, and a carrier-grade NAT one.
    fn lan_a() -> String {
        dotted([192, 168, 77, 10])
    }

    fn lan_b() -> String {
        dotted([192, 168, 77, 20])
    }

    #[test]
    fn the_switch_reads_the_flag_and_the_variable() {
        assert_eq!(sink_from(false, None), None);
        assert_eq!(sink_from(true, None), Some(Sink::Stderr));
        assert_eq!(sink_from(false, Some("1")), Some(Sink::Stderr));
        assert_eq!(sink_from(false, Some("off")), None);
        assert_eq!(sink_from(true, Some("0")), Some(Sink::Stderr));
        assert_eq!(
            sink_from(true, Some("reach-path.log")),
            Some(Sink::File(PathBuf::from("reach-path.log")))
        );
    }

    /// `text` without the per-address numbers, for exact comparisons.
    fn unnumbered(text: &str) -> String {
        let mut out = String::new();
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '#' && chars.peek().is_some_and(char::is_ascii_digit) {
                while chars.peek().is_some_and(char::is_ascii_digit) {
                    chars.next();
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn each_address_keeps_its_own_number() {
        let (one, two) = (dotted([10, 77, 0, 1]), dotted([10, 77, 0, 2]));
        let a = redact(&format!("Ip({one}:1) Ip({two}:1) Ip({one}:2)"));
        let parts: Vec<&str> = a.split(' ').collect();
        assert_ne!(
            parts[0].split(':').next(),
            parts[1].split(':').next(),
            "{a}"
        );
        assert_eq!(
            parts[0].split(':').next(),
            parts[2].split(':').next(),
            "{a}"
        );
        assert!(a.starts_with("Ip(<lan#"), "{a}");
    }

    #[test]
    fn addresses_become_classes_and_ports_stay() {
        let (a, b, cgnat) = (lan_a(), lan_b(), dotted([100, 64, 1, 2]));
        let cases = [
            (
                format!("network_path=Ip({a}:7842)"),
                "network_path=Ip(<lan>:7842)",
            ),
            (
                format!("network_path=Ip({a}->{b}:7842)"),
                "network_path=Ip(<lan>-><lan>:7842)",
            ),
            (format!("remote [::ffff:{a}]:9"), "remote <lan>:9"),
            (
                "to [fe80::1%en0]:7842 now".into(),
                "to <link-local-v6>:7842 now",
            ),
            ("fe80::1%en0".into(), "<link-local-v6>"),
            ("[fd15:70a:510b:1::5]:12345".into(), "<relay-mapped>:12345"),
            (
                format!("{{{cgnat}:1, 8.8.8.8:53}}"),
                "{<cgnat>:1, <public>:53}",
            ),
            (format!("addr:{a}:7842,"), "addr:<lan>:7842,"),
            ("local=127.0.0.1".into(), "local=<loopback>"),
            ("bound 0.0.0.0:7843.".into(), "bound <any>:7843."),
            ("[2001:db8::1]:443".into(), "<ipv6>:443"),
        ];
        for (raw, want) in cases {
            assert_eq!(unnumbered(&redact(&raw)), want, "{raw}");
        }
    }

    #[test]
    fn urls_and_ids_go_numbers_and_words_stay() {
        let line = unnumbered(&redact(
            "network_path=Relay(https://relay.example.net./, 3fa9c1d2e4) remote=3fa9c1d2e4 path_id=2 len=1200 \
             rtt 1520ms round=3 to_probe=8",
        ));
        assert_eq!(
            line,
            "network_path=Relay(<url>, <id>) remote=<id> path_id=2 len=1200 rtt 1520ms round=3 to_probe=8"
        );
        assert!(!redact(
            "a 64-hex key 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        )
        .contains("9f86"));
        assert_eq!(
            redact("Received valid NAT traversal probe response"),
            "Received valid NAT traversal probe response"
        );
    }

    #[test]
    fn no_dotted_quad_survives_any_glue() {
        let a = lan_a();
        for raw in [
            format!("x{a}"),
            format!("Ip({a}->x)"),
            format!("a=({a})"),
            a.clone(),
        ] {
            let out = redact(&raw);
            assert!(!out.contains(&a), "{raw} -> {out}");
        }
    }

    #[test]
    fn the_counts_read_the_raw_event() {
        count(
            "iroh::_events::qnt::init",
            "",
            &format!(" remote_candidates={{{}:1}}", lan_a()),
        );
        count(
            "iroh::_events::path::open",
            "",
            " network_path=Relay(https://r/, ab)",
        );
        count(
            "iroh::_events::path::selected",
            "",
            &format!(" network_path=Ip({}:1)", lan_a()),
        );
        count(
            "iroh::socket::transports",
            "dropped transmit: No route to host (os error 65)",
            "",
        );
        assert!(COUNTS.rounds.load(Ordering::Relaxed) >= 1);
        assert!(COUNTS.opened_relay.load(Ordering::Relaxed) >= 1);
        assert!(COUNTS.selected_ip.load(Ordering::Relaxed) >= 1);
        assert!(COUNTS.dropped_no_route.load(Ordering::Relaxed) >= 1);
    }

    #[test]
    fn only_the_path_sites_are_kept() {
        // A local subscriber: the real filter and rendering over events from this test's own call sites.
        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let a = lan_a();
        let log = PathLog::new(Box::new(buf.clone()));
        tracing::subscriber::with_default(log, || {
            tracing::event!(target: "iroh::_events::path::selected", Level::DEBUG,
                network_path = %format!("Ip({a}:7842)"), "selected");
            tracing::event!(target: "iroh::socket::transports", Level::TRACE, "sent transmit");
            tracing::event!(target: "iroh::endpoint", Level::DEBUG, "not a path event");
            for _ in 0..(PER_SITE + 5) {
                tracing::event!(target: "iroh::socket::remote_map::remote_state", Level::TRACE,
                    "not holepunching: no client connection");
            }
        });
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(
            unnumbered(&text)
                .contains("_events::path::selected: selected network_path=Ip(<lan>:7842)"),
            "{text}"
        );
        assert!(!text.contains("sent transmit"));
        assert!(!text.contains("not a path event"));
        assert!(!text.contains(&a));
        assert_eq!(
            text.matches("no client connection").count() as u64,
            PER_SITE
        );
    }
}
