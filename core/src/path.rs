//! Which path a session is on, and how a route that cannot open a pipe says so.
//!
//! A route that runs as a child process reports its path as text, one `reach_path` line at a time on its stderr:
//!
//! ```text
//! reach_path via=<word> rtt_ms=<n> [punch_ms=<n>]
//! ```
//!
//! [`line`] writes that line and [`parse`] reads the last one out of a child's words, so the writer and the reader
//! share one grammar.

use std::fmt;

/// The path words a session reports.
pub mod via {
    /// A direct path between the two machines.
    pub const DIRECT: &str = "direct";
    /// Through a relay.
    pub const RELAY: &str = "relay";
    /// The gateway's own address on the home network.
    pub const LAN: &str = "lan";
    /// An ssh hop.
    pub const SSH: &str = "ssh";
    /// A socket on the gateway's own host.
    pub const LOCAL: &str = "local";
    /// Through a door on a relay host, forwarded to the gateway.
    pub const DOOR_RELAY: &str = "door-relay";
    /// Through a second paired device that forwards sealed packets.
    pub const HOP: &str = "hop";

    /// Every path word.
    pub const ALL: [&str; 7] = [DIRECT, RELAY, LAN, SSH, LOCAL, DOOR_RELAY, HOP];
}

/// The word a route kind is registered and configured by. The list is open: a new route registers its own word.
pub mod route {
    pub const LAN: &str = "lan";
    pub const IROH: &str = "iroh";
    pub const LOCAL: &str = "local";
    pub const SSH: &str = "ssh";
    pub const COMMAND: &str = "command";
    pub const TCP: &str = "tcp";
    pub const BLE: &str = "ble";
    /// A WebTransport door: what a browser dials.
    pub const WEBTRANSPORT: &str = "webtransport";
    /// A WebRTC door: data channels, for a browser with no WebTransport.
    pub const WEBRTC: &str = "webrtc";
    /// Through a second paired device.
    pub const HOP: &str = "hop";
}

/// Which path a session is on, as far as its carrier knows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathReport {
    /// One of [`via`]'s words; None before a path is selected, or for a carrier with no such notion.
    pub via: Option<&'static str>,
    /// The path's round trip, in whole milliseconds.
    pub rtt_ms: Option<u64>,
    /// Dial to the first selected direct path, once one was punched.
    pub punch_ms: Option<u64>,
}

/// The `reach_path` line for `path`. A path with no word reads `via=none`, one with no round trip `rtt_ms=0`.
pub fn line(path: &PathReport) -> String {
    let mut line = format!(
        "reach_path via={} rtt_ms={}",
        path.via.unwrap_or("none"),
        path.rtt_ms.unwrap_or(0)
    );
    if let Some(punch) = path.punch_ms {
        line.push_str(&format!(" punch_ms={punch}"));
    }
    line
}

/// The last `reach_path` line in a child's words (its lines joined by ` | `), reading `via=` only as one of `vias`.
/// An unknown word or a bad number is left out. No line: an empty report.
pub fn parse(detail: &str, vias: &[&'static str]) -> PathReport {
    let mut report = PathReport::default();
    let Some(line) = detail
        .rsplit(" | ")
        .find_map(|line| line.trim().strip_prefix("reach_path "))
    else {
        return report;
    };
    for pair in line.split_whitespace() {
        match pair.split_once('=') {
            Some(("via", word)) => report.via = vias.iter().copied().find(|via| *via == word),
            Some(("rtt_ms", ms)) => report.rtt_ms = ms.parse().ok(),
            Some(("punch_ms", ms)) => report.punch_ms = ms.parse().ok(),
            _ => {}
        }
    }
    report
}

/// Why a route could not open a session or a pipe. The detail is the carrier's own words; it never carries a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenError {
    /// The route's word ([`route`]).
    pub route: &'static str,
    pub detail: String,
}

impl OpenError {
    pub fn new(route: &'static str, detail: impl Into<String>) -> Self {
        OpenError {
            route,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} route: {}", self.route, self.detail)
    }
}

impl std::error::Error for OpenError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_line_reads_back_as_the_path_it_was_written_from() {
        let path = PathReport {
            via: Some(via::DIRECT),
            rtt_ms: Some(41),
            punch_ms: Some(900),
        };
        assert_eq!(line(&path), "reach_path via=direct rtt_ms=41 punch_ms=900");
        assert_eq!(parse(&line(&path), &via::ALL), path);
        let relayed = PathReport {
            via: Some(via::RELAY),
            rtt_ms: Some(96),
            punch_ms: None,
        };
        assert_eq!(line(&relayed), "reach_path via=relay rtt_ms=96");
        assert_eq!(parse(&line(&relayed), &via::ALL), relayed);
        assert_eq!(line(&PathReport::default()), "reach_path via=none rtt_ms=0");
    }

    #[test]
    fn the_last_line_wins_and_odd_words_are_left_out() {
        assert_eq!(parse("", &via::ALL), PathReport::default());
        assert_eq!(parse("warming | noise", &via::ALL), PathReport::default());
        let last = parse(
            "warming | reach_path via=relay rtt_ms=96 | noise | reach_path via=direct rtt_ms=41",
            &via::ALL,
        );
        assert_eq!((last.via, last.rtt_ms), (Some("direct"), Some(41)));
        let odd = parse("reach_path via=warp rtt_ms=-3 punch_ms=x", &via::ALL);
        assert_eq!(odd, PathReport::default());
    }

    #[test]
    fn a_reader_takes_only_the_path_words_it_names() {
        let narrow = [via::DIRECT, via::RELAY];
        assert_eq!(parse("reach_path via=local rtt_ms=1", &narrow).via, None);
        assert_eq!(
            parse("reach_path via=local rtt_ms=1", &via::ALL).via,
            Some("local")
        );
    }

    #[test]
    fn an_open_error_names_its_route_and_no_more() {
        let err = OpenError::new(route::IROH, "connect: timed out");
        assert_eq!(err.to_string(), "iroh route: connect: timed out");
    }
}
