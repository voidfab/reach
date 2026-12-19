//! The helper's stamped log lines.
//!
//! Until now the host's `serve` said `serving ...` at start and `stopped` at the end, and nothing between: when a
//! phone's dials stood unanswered, nothing on the gateway's host said whether a connection had come at all. These
//! lines do, one per step, on stderr (launchd's `~/Library/Logs/vulpine-reach.log`):
//!
//! ```text
//! vulpine-reach: voice at=2026-11-15T03:10:01.000Z n=7 step=answered outcome=accept stream_ms=3 hello_ms=1 gateway_ms=4 answer_ms=0
//! vulpine-reach: voice at=2026-11-15T03:10:09.000Z n=8 step=handshake_failed ms=10001
//! vulpine-reach: gate at=2026-11-15T03:10:00.950Z alpn=voice admission=unpaired ms=2
//! ```
//!
//! The gateway's log reader reads them for a window: its allowlist of
//! fields is this module's vocabulary. A value is a number or a closed word; never a label, a key, an id or an
//! address. `step=handshake_failed` is a connection whose first packet came and whose handshake never finished:
//! the phone's deaf dial ([`crate::voice::hello_wait`]) seen from this side.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

/// One field's value: a count or a closed word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    Number(u64),
    Word(&'static str),
}

impl From<u64> for Value {
    fn from(n: u64) -> Self {
        Value::Number(n)
    }
}

impl From<&'static str> for Value {
    fn from(word: &'static str) -> Self {
        Value::Word(word)
    }
}

/// Milliseconds as a field value.
pub fn ms(elapsed: std::time::Duration) -> Value {
    Value::Number(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

/// `at` as `2026-11-15T03:10:01.000Z`.
pub fn stamp(at: SystemTime) -> String {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since.as_secs();
    let (days, of_day) = (secs / 86_400, secs % 86_400);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's `civil_from_days`).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        of_day / 3_600,
        (of_day / 60) % 60,
        of_day % 60,
        since.subsec_millis()
    )
}

/// True for a word the reader lets out: a lowercase letter, then letters, digits, `_` or `-`, at most 32.
fn closed(word: &str) -> bool {
    word.len() <= 32
        && word.starts_with(|c: char| c.is_ascii_lowercase())
        && word
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// The line for `kind` (`voice`, `gate`) at `at` with `fields`, in order. A word that is not closed is written
/// `other`.
pub fn line(kind: &'static str, at: SystemTime, fields: &[(&'static str, Value)]) -> String {
    let mut out = format!("vulpine-reach: {kind} at={}", stamp(at));
    for (name, value) in fields {
        match value {
            Value::Number(n) => {
                let _ = write!(out, " {name}={n}");
            }
            Value::Word(word) => {
                let _ = write!(out, " {name}={}", if closed(word) { word } else { "other" });
            }
        }
    }
    out
}

/// Write one line now.
pub fn say(kind: &'static str, fields: &[(&'static str, Value)]) {
    eprintln!("{}", line(kind, SystemTime::now(), fields));
}

/// One `voice` line for connection `n`: its `step` and the milliseconds since `began` (`held_ms` for `ended`, the
/// session's whole life; `ms` otherwise), then `more`.
pub fn voice(
    n: u64,
    step: &'static str,
    began: std::time::Instant,
    more: &[(&'static str, Value)],
) {
    let took = if step == "ended" { "held_ms" } else { "ms" };
    let mut fields = vec![
        ("n", Value::Number(n)),
        ("step", Value::Word(step)),
        (took, ms(began.elapsed())),
    ];
    fields.extend_from_slice(more);
    say("voice", &fields);
}

/// The helper's refusal word as a closed word of this log (`crate::voice::Answer`'s words).
fn refusal(word: &str) -> &'static str {
    match word {
        "audio-codec" => "audio-codec",
        "version" => "version",
        "hello" => "hello",
        "gateway" => "gateway",
        _ => "other",
    }
}

/// The `voice` line of one answered hello: the outcome and where its time went. `marks` are the instants the
/// connection was handed over, its control stream opened, the hello was read, the gateway's loopback session was
/// dialled (or skipped) and the answer was written.
pub fn answered(
    n: u64,
    answer: &crate::voice::Answer,
    written: bool,
    marks: [std::time::Instant; 5],
) {
    let leg = |from: usize| ms(marks[from + 1].duration_since(marks[from]));
    let mut fields = vec![
        ("n", Value::Number(n)),
        (
            "step",
            Value::Word(if written {
                "answered"
            } else {
                "answer_unwritten"
            }),
        ),
    ];
    match answer {
        crate::voice::Answer::Accept(_) => fields.push(("outcome", Value::Word("accept"))),
        crate::voice::Answer::Refuse(word) => {
            fields.push(("outcome", Value::Word("refuse")));
            fields.push(("word", Value::Word(refusal(word))));
        }
    }
    fields.extend([
        ("stream_ms", leg(0)),
        ("hello_ms", leg(1)),
        ("gateway_ms", leg(2)),
        ("answer_ms", leg(3)),
    ]);
    say("voice", &fields);
}

/// An admission that took this long waited on something (the paired list's lock): worth a line even when admitted.
const SLOW_GATE: std::time::Duration = std::time::Duration::from_millis(250);

/// The `gate` line of one accept-rule answer for a connection on `alpn`: written for every refusal, and for an
/// admission that took [`SLOW_GATE`] or more. An admitted connection that was quick writes nothing.
pub fn gate(alpn: &[u8], admission: crate::helper::Admission, began: std::time::Instant) {
    use crate::helper::Admission;
    let word = match admission {
        Admission::Admit if began.elapsed() < SLOW_GATE => return,
        Admission::Admit => "admit",
        Admission::Unpaired => "unpaired",
        Admission::Role => "role",
        Admission::Custody => "custody",
        Admission::Unpinned => "unpinned",
    };
    say(
        "gate",
        &[
            ("alpn", Value::Word(alpn_word(alpn))),
            ("admission", Value::Word(word)),
            ("ms", ms(began.elapsed())),
        ],
    );
}

/// The `custody` line at start when paired rows were attested by keys today's pins do not name (or, with
/// nothing pinned, by any key): `vulpine-reach: custody at=... unpinned_rows=2 pinned_keys=0`. Their connections close
/// with CUSTODY and a `gate ... admission=unpinned` line until each re-pairs with a pinned attester. Silent when none.
pub(crate) fn unpinned_rows(store: &crate::pairing::Store, policy: &crate::attest::AttestPolicy) {
    let Ok(rows) = store.paired() else {
        return;
    };
    let unpinned = rows
        .iter()
        .filter(|row| {
            row.custody_under(policy) == Err(reach_core::attest::AttestRefusal::NotPinned)
        })
        .count();
    if unpinned > 0 {
        say(
            "custody",
            &[
                ("unpinned_rows", Value::from(unpinned as u64)),
                ("pinned_keys", Value::from(policy.keys.len() as u64)),
            ],
        );
    }
}

/// The `gate` line of a connection closed because its key was at its number of streams on `alpn`.
pub(crate) fn limit(alpn: &[u8]) {
    say(
        "gate",
        &[
            ("alpn", Value::Word(alpn_word(alpn))),
            ("admission", Value::Word("limit")),
        ],
    );
}

/// An ALPN as a closed word: `vulpine/voice/1` is `voice`; anything else is `other`.
pub fn alpn_word(alpn: &[u8]) -> &'static str {
    match alpn {
        b"vulpine/voice/1" => "voice",
        b"vulpine/ws/1" => "ws",
        b"vulpine/relay/1" => "relay",
        b"vulpine/quic/1" => "quic",
        b"vulpine/tcp/1" => "tcp",
        b"vulpine/mcp/1" => "mcp",
        b"vulpine/acp/1" => "acp",
        b"vulpine/blobs/1" => "blobs",
        b"vulpine/hop/1" => "hop",
        b"vulpine/forwarders/1" => "forwarders",
        b"vulpine/door/1" => "door",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_stamp_is_the_utc_date_and_time_to_the_millisecond() {
        let at = |secs: u64, millis: u64| {
            UNIX_EPOCH + Duration::from_secs(secs) + Duration::from_millis(millis)
        };
        assert_eq!(stamp(at(0, 0)), "1970-01-01T00:00:00.000Z");
        // 2026-11-15T03:10:01.250Z; and the leap day of 2024.
        assert_eq!(stamp(at(1_794_712_201, 250)), "2026-11-15T03:10:01.250Z");
        assert_eq!(stamp(at(1_709_251_199, 999)), "2024-02-29T23:59:59.999Z");
        assert_eq!(stamp(at(1_709_251_200, 0)), "2024-03-01T00:00:00.000Z");
    }

    #[test]
    fn a_line_is_its_kind_its_stamp_and_closed_fields() {
        let at = UNIX_EPOCH + Duration::from_millis(1_794_712_201_000);
        let fields = [
            ("n", Value::Number(7)),
            ("step", Value::Word("answered")),
            ("outcome", Value::Word("accept")),
            ("stream_ms", ms(Duration::from_millis(3))),
            ("word", Value::Word("Not A Word")),
        ];
        assert_eq!(
            line("voice", at, &fields),
            "vulpine-reach: voice at=2026-11-15T03:10:01.000Z n=7 step=answered outcome=accept stream_ms=3 word=other"
        );
    }

    #[test]
    fn an_alpn_is_a_closed_word() {
        assert_eq!(alpn_word(b"vulpine/voice/1"), "voice");
        assert_eq!(alpn_word(b"vulpine/voice/2"), "other");
        assert_eq!(alpn_word(b"h3"), "other");
    }
}
