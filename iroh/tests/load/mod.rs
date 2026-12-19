//! A timing bound stretched by the host's load: the gateway's `load_scaled` rule, here because this crate
//! links no gateway crate. The quiet-host bound is kept exactly; only the slack above it is scaled, by the 1-minute
//! load per core (at least 1x, at most 16x) times the operator's `VULPINE_TEST_DEADLINE_SCALE` (at most 64x). The load
//! is read from `/usr/sbin/sysctl -n vm.loadavg` (macOS) or `/proc/loadavg` (Linux), so no dependency is added.
//!
//! The 1-minute load says little about the seconds a run took. [`Stall`] measures what this run
//! itself saw (the longest the host kept a sleeping thread past its wake time), and a gap bound allows that much
//! more: a host that froze the test for 80 ms made an 80 ms gap that is not the code's. [`alone`] keeps the
//! timing-judged runs of one test binary from loading each other.
//!
//! A sleeping probe thread is the one thread a busy host wakes on time (the scheduler favors a thread that
//! mostly sleeps), so it saw 1.7 ms while the run's tasks lost 108 ms. Inside a Tokio runtime [`Stall`] also probes
//! the runtime itself: a task that sleeps [`STALL_TICK`] over and over measures how late the runtime ran a task that
//! was due, which is the delay the code under test met. A task blocking one worker does not move it (another worker
//! runs the probe), so a bridge that stalls its own loop is still judged.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The most the load stretches the slack (the gateway's `LOAD_SCALE_CAP`).
const LOAD_SCALE_CAP: f64 = 16.0;
/// The most the operator stretches it (the gateway's `DEADLINE_SCALE_MAX`).
const DEADLINE_SCALE_MAX: f64 = 64.0;

/// `bound_ms` on a quiet host, plus `slack_ms` for every unit of scale above 1: `bound + slack * (scale - 1)`.
pub fn allowed(bound_ms: f64, slack_ms: f64) -> f64 {
    bound_ms + slack_ms * (scale_now() - 1.0)
}

/// The factor right now: load per core (1..=16) times the operator's scale.
pub fn scale_now() -> f64 {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let load = one_minute_load()
        .filter(|l| l.is_finite() && *l > 0.0)
        .map_or(1.0, |l| (l / cores as f64).clamp(1.0, LOAD_SCALE_CAP));
    load * deadline_scale()
}

fn one_minute_load() -> Option<f64> {
    let text = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "vm.loadavg"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .or_else(|| std::fs::read_to_string("/proc/loadavg").ok())?;
    text.split_whitespace()
        .map(|word| word.trim_matches(|c| c == '{' || c == '}'))
        .find_map(|word| word.parse::<f64>().ok())
}

/// `VULPINE_TEST_DEADLINE_SCALE`: unset or blank is 1; anything but a number in (0, 64] is a panic naming it.
fn deadline_scale() -> f64 {
    match std::env::var("VULPINE_TEST_DEADLINE_SCALE")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        None | Some("") => 1.0,
        Some(text) => match text.parse::<f64>() {
            Ok(scale) if scale.is_finite() && scale > 0.0 && scale <= DEADLINE_SCALE_MAX => scale,
            _ => panic!(
                "VULPINE_TEST_DEADLINE_SCALE={text:?} is not a number in (0, {DEADLINE_SCALE_MAX}]"
            ),
        },
    }
}

/// One timing-judged run at a time in this test binary. A run that panicked leaves the lock usable.
#[allow(dead_code)]
pub fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How often the stall probe wakes.
#[allow(dead_code)]
const STALL_TICK: Duration = Duration::from_millis(2);
/// The runtime timer's resolution: a Tokio sleep may end this much past its deadline on an idle host.
#[allow(dead_code)]
const TIMER_GRAIN: Duration = Duration::from_millis(1);

/// A thread (and, inside a runtime, a task) that sleeps [`STALL_TICK`] over and over and keeps the longest it
/// overslept, for as long as this lives.
#[allow(dead_code)]
pub struct Stall {
    worst_us: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

#[allow(dead_code)]
impl Stall {
    pub fn watch() -> Stall {
        let (worst_us, stop) = (
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let (worst, stopped) = (Arc::clone(&worst_us), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                let slept = Instant::now();
                std::thread::sleep(STALL_TICK);
                let over = slept.elapsed().saturating_sub(STALL_TICK);
                worst.fetch_max(
                    u64::try_from(over.as_micros()).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );
            }
        });
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let (worst, stopped) = (Arc::clone(&worst_us), Arc::clone(&stop));
            runtime.spawn(async move {
                while !stopped.load(Ordering::Relaxed) {
                    let slept = tokio::time::Instant::now();
                    tokio::time::sleep(STALL_TICK).await;
                    // The timer's own 1 ms granularity is not a stall.
                    let over = slept.elapsed().saturating_sub(STALL_TICK + TIMER_GRAIN);
                    worst.fetch_max(
                        u64::try_from(over.as_micros()).unwrap_or(u64::MAX),
                        Ordering::Relaxed,
                    );
                }
            });
        }
        Stall { worst_us, stop }
    }

    /// The longest oversleep so far, in milliseconds.
    pub fn worst_ms(&self) -> f64 {
        (self.worst_us.load(Ordering::Relaxed) as f64 / 100.0).round() / 10.0
    }

    /// [`allowed`], plus the stall this run saw.
    pub fn allowed(&self, bound_ms: f64, slack_ms: f64) -> f64 {
        allowed(bound_ms, slack_ms) + self.worst_ms()
    }
}

impl Drop for Stall {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}
