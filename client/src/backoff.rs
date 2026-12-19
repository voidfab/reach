//! The one reconnect policy: 1 s, then x1.5 per failed attempt, capped at 15 s, back to 1 s once the
//! gateway accepts. The cap is 15 s because a person is waiting on these redials.
//!
//! A jitter takes up to a share off each delay, so several clients that lost one gateway do not redial it in step
//! when it comes back. It only shortens a delay: the cap stays the longest wait. This crate holds no random source:
//! the caller gives [`Backoff::next_delay`] a number in `[0, 1)`.

use std::time::Duration;

/// The reconnect schedule.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Policy {
    pub initial: Duration,
    /// The multiplier per failed attempt; a value below 1.0 is read as 1.0.
    pub factor: f64,
    pub max: Duration,
    /// Up to this percent of each delay is taken off (0: the exact schedule; above 100 is read as 100).
    pub jitter_percent: u8,
}

impl Default for Policy {
    /// The reconnect policy's numbers.
    fn default() -> Self {
        Policy {
            initial: Duration::from_secs(1),
            factor: 1.5,
            max: Duration::from_secs(15),
            jitter_percent: 20,
        }
    }
}

/// Where one client is on the schedule.
#[derive(Debug, Clone)]
pub struct Backoff {
    policy: Policy,
    next: Duration,
}

impl Backoff {
    pub fn new(policy: Policy) -> Self {
        Backoff {
            policy,
            next: policy.initial.min(policy.max),
        }
    }

    /// The wait before the next attempt, and one step along the schedule. `unit` is the caller's random number in
    /// `[0, 1)` (anything else is clamped); 0.0 gives the exact schedule.
    pub fn next_delay(&mut self, unit: f64) -> Duration {
        let delay = self.next;
        let factor = if self.policy.factor.is_finite() {
            self.policy.factor.max(1.0)
        } else {
            1.0
        };
        self.next = Duration::try_from_secs_f64(delay.as_secs_f64() * factor)
            .unwrap_or(self.policy.max)
            .min(self.policy.max);
        let share = f64::from(self.policy.jitter_percent.min(100)) / 100.0;
        let unit = if unit.is_finite() {
            unit.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if unit == 0.0 || share == 0.0 {
            delay
        } else {
            Duration::try_from_secs_f64(delay.as_secs_f64() * (1.0 - share * unit))
                .unwrap_or(delay)
                .min(delay)
        }
    }

    /// The gateway accepted: the next failure waits the initial delay again.
    pub fn reset(&mut self) {
        self.next = self.policy.initial.min(self.policy.max);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_schedule_is_adr_0053s_and_resets_on_acceptance() {
        let mut backoff = Backoff::new(Policy::default());
        let exact: Vec<u128> = (0..9)
            .map(|_| backoff.next_delay(0.0).as_millis())
            .collect();
        assert_eq!(
            exact,
            [1000, 1500, 2250, 3375, 5062, 7593, 11390, 15000, 15000]
        );
        backoff.reset();
        assert_eq!(backoff.next_delay(0.0), Duration::from_secs(1));
    }

    #[test]
    fn jitter_only_shortens_a_delay_and_never_past_its_share() {
        let mut backoff = Backoff::new(Policy::default());
        assert_eq!(backoff.next_delay(0.5), Duration::from_millis(900));
        let mut backoff = Backoff::new(Policy::default());
        for unit in [1.0, 7.0, f64::NAN, -3.0] {
            let delay = backoff.next_delay(unit);
            backoff.reset();
            assert!(
                delay >= Duration::from_millis(800) && delay <= Duration::from_secs(1),
                "{unit}: {delay:?}"
            );
        }
        let odd = Policy {
            factor: 0.2,
            jitter_percent: 0,
            ..Policy::default()
        };
        let mut backoff = Backoff::new(odd);
        backoff.next_delay(0.9);
        assert_eq!(
            backoff.next_delay(0.9),
            Duration::from_secs(1),
            "a factor below 1 never shrinks the schedule"
        );
    }
}
