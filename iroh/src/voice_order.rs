//! A control frame never reaches the gateway ahead of the microphone frames its client sent before it.
//!
//! A session's microphone goes up as datagrams and its protocol 5 frames on the control stream, and the bridge reads
//! the two from separate queues. A push-to-talk hold that was spoken while its link was still dialing arrives as one
//! burst (up to two seconds of held speech, the release's quiet tail, then the `vad_hint` that ends the hold), and the
//! hint, one small frame on the stream, was handed to the gateway first: in 138 of 140 such holds on a build
//! host the hold's end arrived before all of its samples, in 125 with at most 40 ms of them heard. The
//! gateway then reads a hold's end before its words (its own 150 ms quiet rule starts with no microphone frame
//! seen at all), and a client that hangs up once it has its reply takes the words still queued here with it.
//!
//! The client's relay now says how far its microphone was: before a protocol 5 frame that follows microphone frames
//! it writes a [`MicMark`] with the `seq` its next microphone frame will carry. The bridge holds the protocol 5
//! frames behind a mark ([`Held`]) until its uplink has handed the gateway every frame before that `seq`, or until
//! no microphone frame has arrived for [`MARK_WAIT`] (the frames were lost: a datagram is never resent).
//!
//! A lost burst is asked for again rather than given up. When the wait runs out with frames the
//! mark names still missing, the bridge asks the client to move its mic onto the media stream and resend from the
//! first frame it lacks ([`super::MediaMode`]); the frames behind the mark then wait up to [`RESEND_WAIT`]. A mark
//! that names frames when no mic datagram came at all arms the bridge's stall watch ([`lacks`]), which asks sooner.
//!
//! The mark is a voice-layer frame (of the voice wire): a helper that does not know it drops it and
//! carries on as before, and a client that never sends it is served as before.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::seq_at_or_after;

/// How long the bridge waits for microphone frames a mark named, counted from the last one that arrived (or from
/// the mark). The mark, one small frame on the stream, can be at the helper while the burst it names is still
/// arriving: a burst of two seconds is 130 datagrams, which a new connection may send in more than one flight, a
/// round trip apart, so the wait has to outlast a slow path's round trip. At 100 ms it ran out mid-burst once in
/// 175 loaded suite runs on a build host (the rest of that burst arrived after the end; why it paused was not
/// traced). It is spent only when the frames before a mark never come, and then the hold's end is this late at the
/// gateway (which trusts a device's end 150 ms after its last microphone frame).
pub const MARK_WAIT: Duration = Duration::from_millis(500);

/// How long frames behind a mark (and the uplink's gap at a burst's head) wait once the helper
/// asked the client to resend on the media stream. The stream is reliable, so a pause there is a slow client, never
/// a loss: on a build host at a load average near 70 a resend of 130 frames took more than [`MARK_WAIT`] to arrive
/// (2 of 1,800 holds). Spent only after a loss.
pub const RESEND_WAIT: Duration = Duration::from_secs(2);

/// `{"voice":"mic_mark","seq":n}` on the control stream, client to helper: every microphone frame before `seq` was
/// sent before the protocol 5 frames that follow this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicMark {
    pub voice: MicMarkWord,
    pub seq: u32,
}

/// The one word a [`MicMark`] frame's `voice` key carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MicMarkWord {
    MicMark,
}

impl MicMark {
    pub fn new(seq: u32) -> Self {
        MicMark {
            voice: MicMarkWord::MicMark,
            seq,
        }
    }

    pub fn to_json(&self) -> Vec<u8> {
        // A word and a number: serializing it cannot fail.
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// How much microphone goes by with no protocol 5 frame behind it before the client writes a mark
/// of its own. The follow-up window's words (an open microphone after a reply) end in no control frame, so a burst
/// lost there left the helper nothing to name it by; the mark every 500 ms does, and the helper then asks for the
/// frames it lacks on the media stream. One small frame on the control stream per half second of speech.
pub const MARK_EVERY: Duration = Duration::from_millis(500);

/// The client's side: the mark to write before a protocol 5 frame, when microphone frames went out since the last,
/// and one of its own every [`MARK_EVERY`] of microphone nothing followed.
#[derive(Debug, Default, Clone, Copy)]
pub struct Marker {
    marked: u32,
    /// When the microphone frames not yet named by a mark began.
    unmarked_since: Option<Instant>,
}

impl Marker {
    /// `next_seq` is the `seq` the next microphone frame will carry. None when nothing was sent since the last mark.
    pub fn before_control(&mut self, next_seq: u32) -> Option<Vec<u8>> {
        self.unmarked_since = None;
        if next_seq == self.marked {
            return None;
        }
        self.marked = next_seq;
        Some(MicMark::new(next_seq).to_json())
    }

    /// When the next mark of the client's own falls due, None while no microphone frame waits unnamed. The
    /// stretch of unnamed microphone counts from the first time this sees it.
    pub fn due(&mut self, next_seq: u32, now: Instant) -> Option<Instant> {
        if next_seq == self.marked {
            self.unmarked_since = None;
            return None;
        }
        Some(*self.unmarked_since.get_or_insert(now) + MARK_EVERY)
    }

    /// The mark due at `now`, if one is.
    pub fn tick(&mut self, next_seq: u32, now: Instant) -> Option<Vec<u8>> {
        if self.due(next_seq, now).is_some_and(|at| now >= at) {
            return self.before_control(next_seq);
        }
        None
    }
}

/// Whether the uplink, whose next microphone `seq` is `next` (None: no frame yet), still lacks
/// frames a mark at `seq` names. A hold's burst whose datagrams were all lost reaches the helper as a mark and no
/// microphone frame at all (3 of 445 loaded rig runs): no datagram arms the stall watch ([`super::MIC_STALL`]),
/// so the mark arms it, and the helper asks for the frames again on the media stream from the first it lacks.
pub fn lacks(next: Option<u32>, seq: u32) -> bool {
    !next.is_some_and(|next| seq_at_or_after(next, seq))
}

/// The helper's side: the protocol 5 frames waiting behind a mark. Pure: the caller feeds it frames and the clock.
#[derive(Debug, Default)]
pub struct Held {
    until: Option<u32>,
    since: Option<Instant>,
    /// The helper asked for a resend; the wait is [`RESEND_WAIT`] from then on.
    asked: bool,
    frames: VecDeque<String>,
}

impl Held {
    /// The client's mark: the frames that follow wait for the microphone up to `seq`.
    pub fn mark(&mut self, seq: u32, now: Instant) {
        self.until = Some(seq);
        self.since = Some(now);
    }

    /// A microphone frame arrived (or waits in the bridge's queue): the wait counts from the last one.
    pub fn on_mic(&mut self, now: Instant) {
        if self.until.is_some() {
            self.since = Some(now);
        }
    }

    /// The helper asked the client to resend the microphone on its media stream: the wait counts from now and
    /// is [`RESEND_WAIT`] until the mark is met.
    pub fn asked(&mut self, now: Instant) {
        if self.until.is_some() {
            self.asked = true;
            self.since = Some(now);
        }
    }

    /// A resend that named a range (the head of a burst) is done: its hole is filled. Frames the mark names past
    /// what the uplink held then still lack, and the mark's own wait ([`MARK_WAIT`], from the last frame) asks for
    /// them again. Whether a resend is pending is the caller's: this only opens the ask again.
    pub fn reopen(&mut self, now: Instant) {
        if self.asked && self.until.is_some() {
            self.asked = false;
            self.since = Some(now);
        }
    }

    /// The mark the frames wait behind, while they wait for microphone frames and no resend was asked for yet.
    pub fn unasked(&self) -> Option<u32> {
        self.until
            .filter(|_| !self.asked && !self.frames.is_empty())
    }

    fn wait(&self) -> Duration {
        if self.asked {
            RESEND_WAIT
        } else {
            MARK_WAIT
        }
    }

    /// Whether the wait has run out at `now`.
    pub fn expired(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|at| now >= at)
    }

    /// One protocol 5 frame from the client, in its order.
    pub fn push(&mut self, text: String) {
        self.frames.push_back(text);
    }

    /// When the wait runs out, if frames wait behind a mark.
    pub fn deadline(&self) -> Option<Instant> {
        match (self.until, self.since) {
            (Some(_), Some(since)) if !self.frames.is_empty() => Some(since + self.wait()),
            _ => None,
        }
    }

    /// The frames that may go to the gateway now, in order. `next` is the uplink's next microphone `seq` (every
    /// frame before it has been handed to the gateway); call it after those frames were sent.
    pub fn ready(&mut self, next: Option<u32>, now: Instant) -> Vec<String> {
        if let Some(until) = self.until {
            let arrived = next.is_some_and(|next| seq_at_or_after(next, until));
            let expired = self.since.is_some_and(|since| now >= since + self.wait());
            if !arrived && !expired {
                return Vec::new();
            }
        }
        self.flush()
    }

    /// Every waiting frame, in order, whatever the microphone did: the session is ending, or the wait ran out.
    pub fn flush(&mut self) -> Vec<String> {
        self.until = None;
        self.since = None;
        self.asked = false;
        self.frames.drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_with_no_mark_before_it_goes_at_once() {
        let mut held = Held::default();
        held.push("hello".into());
        assert_eq!(held.deadline(), None);
        assert_eq!(held.ready(None, Instant::now()), ["hello"]);
    }

    #[test]
    fn frames_behind_a_mark_wait_for_the_microphone_up_to_its_seq_and_keep_their_order() {
        let t0 = Instant::now();
        let mut held = Held::default();
        held.mark(130, t0);
        held.push("vad_hint end".into());
        held.push("wake_token".into());
        assert!(held.ready(None, t0).is_empty(), "no microphone frame yet");
        assert!(held.ready(Some(48), t0).is_empty(), "48 of 130 handed on");
        assert_eq!(held.deadline(), Some(t0 + MARK_WAIT));
        assert_eq!(held.ready(Some(130), t0), ["vad_hint end", "wake_token"]);
        held.push("next".into());
        assert_eq!(held.ready(Some(130), t0), ["next"], "the mark is spent");
    }

    #[test]
    fn the_wait_counts_from_the_last_microphone_frame_and_ends_when_none_comes() {
        let t0 = Instant::now();
        let mut held = Held::default();
        held.mark(10, t0);
        held.push("end".into());
        let later = t0 + MARK_WAIT - Duration::from_millis(1);
        held.on_mic(later);
        assert!(
            held.ready(Some(9), t0 + MARK_WAIT).is_empty(),
            "a frame just arrived: the burst is still coming"
        );
        assert_eq!(held.deadline(), Some(later + MARK_WAIT));
        assert_eq!(
            held.ready(Some(9), later + MARK_WAIT),
            ["end"],
            "the last frame was lost: the end goes on without it"
        );
    }

    #[test]
    fn a_session_that_ends_hands_on_what_still_waits() {
        let mut held = Held::default();
        held.mark(10, Instant::now());
        held.push("end_session".into());
        assert_eq!(held.flush(), ["end_session"]);
        assert_eq!(held.deadline(), None);
    }

    #[test]
    fn a_mark_is_met_across_the_seq_wrap() {
        let t0 = Instant::now();
        let mut held = Held::default();
        held.mark(2, t0);
        held.push("end".into());
        assert!(held.ready(Some(u32::MAX), t0).is_empty());
        assert_eq!(held.ready(Some(3), t0), ["end"]);
    }

    #[test]
    fn a_mark_lacks_frames_until_the_uplink_has_handed_on_every_frame_before_it() {
        assert!(lacks(None, 130), "no microphone frame came at all");
        assert!(lacks(Some(40), 130), "the burst's tail never came");
        assert!(!lacks(Some(130), 130));
        assert!(!lacks(Some(131), 130));
        assert!(lacks(Some(u32::MAX), 2), "across the seq wrap");
    }

    #[test]
    fn the_wait_restarts_and_lengthens_when_the_helper_asks_for_a_resend() {
        let t0 = Instant::now();
        let mut held = Held::default();
        held.mark(130, t0);
        held.push("end".into());
        assert_eq!(held.unasked(), Some(130));
        assert!(held.expired(t0 + MARK_WAIT));
        let asked = t0 + MARK_WAIT;
        held.asked(asked);
        assert_eq!(held.unasked(), None, "asked once");
        assert!(
            !held.expired(asked + MARK_WAIT),
            "a resend on the stream is slow, never lost"
        );
        assert_eq!(held.deadline(), Some(asked + RESEND_WAIT));
        assert!(held.ready(None, asked + MARK_WAIT).is_empty());
        assert_eq!(held.ready(Some(130), asked + MARK_WAIT), ["end"]);
        held.mark(140, asked);
        held.push("next".into());
        assert_eq!(
            held.deadline(),
            Some(asked + MARK_WAIT),
            "a new mark waits as before"
        );
    }

    /// A mark of the client's own, every 500 ms of microphone no protocol 5 frame followed (a follow-up window).
    #[test]
    fn the_client_marks_a_window_of_microphone_nothing_followed_every_half_second() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut marker = Marker::default();
        assert_eq!(marker.due(0, t0), None, "no frame, no mark");
        assert_eq!(marker.tick(0, t0 + ms(900)), None);
        assert_eq!(marker.due(10, t0), Some(t0 + MARK_EVERY));
        assert_eq!(
            marker.due(30, t0 + ms(300)),
            Some(t0 + MARK_EVERY),
            "the stretch counts from its first frame"
        );
        assert_eq!(marker.tick(40, t0 + ms(499)), None);
        assert_eq!(
            marker.tick(50, t0 + MARK_EVERY),
            Some(br#"{"voice":"mic_mark","seq":50}"#.to_vec())
        );
        assert_eq!(marker.due(50, t0 + ms(600)), None, "nothing new to name");
        assert_eq!(marker.due(55, t0 + ms(700)), Some(t0 + ms(1_200)));
        // A protocol 5 frame names the microphone itself, and the half second starts over.
        assert!(marker.before_control(60).is_some());
        assert_eq!(marker.due(60, t0 + ms(800)), None);
        assert_eq!(marker.due(70, t0 + ms(900)), Some(t0 + ms(1_400)));
    }

    /// A ranged resend that has filled its hole opens the ask again, so a tail the mark names is asked for.
    #[test]
    fn a_finished_range_opens_the_ask_again_only_while_a_mark_waits() {
        let t0 = Instant::now();
        let mut held = Held::default();
        held.reopen(t0);
        assert_eq!(held.unasked(), None, "no mark, nothing to reopen");
        held.mark(130, t0);
        held.push("end".into());
        held.asked(t0);
        assert_eq!(held.unasked(), None);
        let later = t0 + Duration::from_millis(40);
        held.reopen(later);
        assert_eq!(held.unasked(), Some(130));
        assert_eq!(
            held.deadline(),
            Some(later + MARK_WAIT),
            "the mark's own wait, from the range's end"
        );
    }

    #[test]
    fn the_client_marks_only_when_microphone_frames_went_out_since_the_last_mark() {
        let mut marker = Marker::default();
        assert_eq!(
            marker.before_control(0),
            None,
            "the hello: no microphone yet"
        );
        let mark = marker.before_control(130).expect("130 frames went out");
        assert_eq!(mark, br#"{"voice":"mic_mark","seq":130}"#);
        assert_eq!(marker.before_control(130), None);
        assert!(marker.before_control(131).is_some());
    }
}
