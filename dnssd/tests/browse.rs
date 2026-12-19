//! A helper's record is listed by a standard DNS-SD browse.
//!
//! These use the machine's own responder, scoped to this machine (nothing leaves it), so they are ignored by
//! default: `cargo test -p reach_dnssd -- --ignored`.

#![cfg(target_os = "macos")]

use std::future::Future;
use std::pin::pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use reach_core::session::{Discovery, Found};
use reach_dnssd::{advertise, DnsSd, Interface, Record, SERVICE_TYPE};

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(value) => return value,
            Poll::Pending => thread::park(),
        }
    }
}

fn browse(window: Duration) -> Vec<Found> {
    let discovery = DnsSd {
        interface: Interface::LocalOnly,
        window,
    };
    let mut browsing = discovery.browse();
    let mut all = Vec::new();
    while let Some(found) = block_on(browsing.next()) {
        all.push(found);
    }
    all
}

#[test]
#[ignore = "needs the system's DNS-SD responder"]
fn a_helpers_record_is_browsed_as_a_found_gateway_and_gone_once_dropped() {
    let name = format!("Vulpine reach test {}", std::process::id());
    let record = Record::named(&name, 17843, "abcd019f").unwrap();
    let held = advertise(&record, Interface::LocalOnly).expect("advertise");
    let began = Instant::now();
    let found = browse(Duration::from_secs(2));
    assert!(began.elapsed() < Duration::from_millis(2_600));
    let mine: Vec<&Found> = found.iter().filter(|f| f.label == name).collect();
    assert_eq!(mine.len(), 1, "listed once: {found:?}");
    assert_eq!(mine[0].tag, "abcd019f");
    assert!(mine[0]
        .hints
        .iter()
        .all(|hint| hint.route == "iroh" && hint.addr.ends_with(":17843")));
    drop(held);
    thread::sleep(Duration::from_millis(400));
    let after = browse(Duration::from_millis(800));
    assert!(!after.iter().any(|f| f.label == name), "{after:?}");
}

/// The proof asked for: a browser that is not ours lists the record, so its PTR is published.
#[test]
#[ignore = "needs the system's DNS-SD responder and /usr/bin/dns-sd"]
fn the_systems_own_dns_sd_tool_lists_the_record() {
    let name = format!("Vulpine reach tool {}", std::process::id());
    let record = Record::named(&name, 17844, "abcd019f").unwrap();
    let _held = advertise(&record, Interface::LocalOnly).expect("advertise");
    let mut tool = Command::new("/usr/bin/dns-sd")
        .args(["-B", SERVICE_TYPE, "local"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("dns-sd");
    thread::sleep(Duration::from_secs(2));
    tool.kill().expect("stop dns-sd");
    let out = tool.wait_with_output().expect("dns-sd output");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(&name),
        "dns-sd -B did not list the record:\n{text}"
    );
}

#[test]
#[ignore = "needs the system's DNS-SD responder"]
fn a_dropped_browse_ends_its_thread_and_a_short_window_is_over_on_time() {
    let discovery = DnsSd {
        interface: Interface::LocalOnly,
        window: Duration::from_secs(30),
    };
    drop(discovery.browse());
    let began = Instant::now();
    let _none = browse(Duration::from_millis(300));
    assert!(
        began.elapsed() < Duration::from_millis(900),
        "{:?}",
        began.elapsed()
    );
}

/// The leg a discovery states for its latency budget: from the browse's start to the first gateway found. Printed, not
/// judged (`-- --ignored --nocapture`).
#[test]
#[ignore = "needs the system's DNS-SD responder"]
fn the_browse_to_first_found_leg_is_printed() {
    let name = format!("Vulpine reach leg {}", std::process::id());
    let record = Record::named(&name, 17845, "abcd019f").unwrap();
    let _held = advertise(&record, Interface::LocalOnly).expect("advertise");
    thread::sleep(Duration::from_millis(300));
    let mut legs = Vec::new();
    for _ in 0..10 {
        let discovery = DnsSd {
            interface: Interface::LocalOnly,
            window: Duration::from_secs(2),
        };
        let began = Instant::now();
        let mut browsing = discovery.browse();
        while let Some(found) = block_on(browsing.next()) {
            if found.label == name {
                legs.push(began.elapsed().as_micros());
                break;
            }
        }
    }
    legs.sort_unstable();
    assert_eq!(legs.len(), 10, "every browse found the record");
    println!(
        "browse_to_first_found_us min={} p50={} max={}",
        legs[0], legs[5], legs[9]
    );
}
