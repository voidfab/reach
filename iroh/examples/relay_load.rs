//! A load harness for our iroh relay: N simulated households, each a gateway endpoint and a
//! phone endpoint, real iroh endpoints with real QUIC carried through the relay (relay-only: no IP transport, so every
//! byte crosses the relay as it does for a phone on cellular). Run it against a relay you started yourself
//! (with that relay's own config); never point it at a relay that serves real users.
//!
//! A household: the gateway binds, registers at the relay and accepts `vulpine/load/1`. The phone binds on its first
//! turn, dials the gateway by key and home relay URL, writes a hello on the control stream and reads the answer (that
//! is the connection setup this harness times). A turn is a push-to-talk exchange on the one connection: the phone's
//! mic as 20 ms datagrams (72 bytes, 24 kbit/s Opus plus the 12-byte header) for `--turn-up` seconds, an
//! end-of-utterance control frame, then after a scripted 300 ms the gateway's reply as 20 ms datagrams (92 bytes,
//! 32 kbit/s) for `--turn-dn` seconds. Between turns the connection idles (iroh's own keepalives). At the end of the
//! steady phase a wake burst closes every phone's connection and redials them all inside `--wake-window` seconds.
//!
//! Every datagram carries the sender's monotonic stamp, so frame latency is one way through the relay; both ends live in
//! this process, so the clock is shared. `harness_tick_lag` is how late the senders' 20 ms ticks ran: when it is large
//! the harness, not the relay, is the bottleneck of that run. One JSON line is printed at the end.
//!
//!     relay_load keys N SEED            print the hex endpoint ids of N households (gateway, phone) for the allow-list
//!     relay_load run --relay URL --households N [--seed S] [--online-rate R] [--steady-secs T] [--active F]
//!                    [--turn-up S] [--turn-dn S] [--wake-window S] [--out FILE]
//!
//! Not part of the gateway or the shipped helper: an example of this crate, built only on demand.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayUrl, SecretKey};
use reach_iroh::{bind_with_key, EndpointPlan};

const ALPN: &[u8] = b"vulpine/load/1";
const UP_LEN: usize = 72;
const DN_LEN: usize = 92;
const TICK: Duration = Duration::from_millis(20);
const SCRIPTED_THINK: Duration = Duration::from_millis(300);
/// 0.1 ms buckets up to 6 s.
const BUCKETS: usize = 60_000;

fn secret(seed: u64, household: usize, role: u8) -> SecretKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"relay_load/v1");
    hasher.update(&seed.to_be_bytes());
    hasher.update(&(household as u64).to_be_bytes());
    hasher.update(&[role]);
    SecretKey::from_bytes(hasher.finalize().as_bytes())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A lock-free histogram in 0.1 ms buckets.
struct Hist {
    buckets: Vec<AtomicU64>,
    count: AtomicU64,
    max_us: AtomicU64,
}

impl Hist {
    fn new() -> Self {
        Hist {
            buckets: (0..BUCKETS).map(|_| AtomicU64::new(0)).collect(),
            count: AtomicU64::new(0),
            max_us: AtomicU64::new(0),
        }
    }

    fn add(&self, d: Duration) {
        let us = d.as_micros() as u64;
        let slot = ((us / 100) as usize).min(BUCKETS - 1);
        self.buckets[slot].fetch_add(1, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }

    fn quantile_ms(&self, q: f64) -> f64 {
        let total = self.count.load(Ordering::Relaxed);
        if total == 0 {
            return f64::NAN;
        }
        let want = ((total as f64) * q).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (slot, bucket) in self.buckets.iter().enumerate() {
            seen += bucket.load(Ordering::Relaxed);
            if seen >= want {
                return (slot as f64 + 0.5) / 10.0;
            }
        }
        BUCKETS as f64 / 10.0
    }

    fn json(&self) -> String {
        let n = |v: f64| {
            if v.is_nan() {
                "null".to_string()
            } else {
                format!("{v:.1}")
            }
        };
        format!(
            "{{\"n\":{},\"p50_ms\":{},\"p95_ms\":{},\"p99_ms\":{},\"max_ms\":{:.1}}}",
            self.count.load(Ordering::Relaxed),
            n(self.quantile_ms(0.5)),
            n(self.quantile_ms(0.95)),
            n(self.quantile_ms(0.99)),
            self.max_us.load(Ordering::Relaxed) as f64 / 1000.0
        )
    }
}

struct Stats {
    epoch: Instant,
    relay_online: Hist,
    setup_first: Hist,
    setup_redial: Hist,
    ctl_rtt: Hist,
    lat_up: Hist,
    lat_dn: Hist,
    tick_lag: Hist,
    sent_up: AtomicU64,
    recv_up: AtomicU64,
    sent_dn: AtomicU64,
    recv_dn: AtomicU64,
    send_err: AtomicU64,
    turns_ok: AtomicU64,
    turns_fail: AtomicU64,
    dial_fail: AtomicU64,
    gateways_online: AtomicU64,
    gateways_failed: AtomicU64,
}

impl Stats {
    fn stamp(&self) -> u64 {
        self.epoch.elapsed().as_micros() as u64
    }
}

struct Args {
    relay: RelayUrl,
    households: usize,
    seed: u64,
    online_rate: f64,
    steady_secs: u64,
    active: f64,
    turn_up: u64,
    turn_dn: u64,
    wake_window: f64,
    out: Option<String>,
}

fn parse(args: &[String]) -> Args {
    let mut map: HashMap<&str, &str> = HashMap::new();
    let mut it = args.iter();
    while let Some(key) = it.next() {
        let value = it.next().unwrap_or_else(|| panic!("{key} needs a value"));
        map.insert(key.as_str(), value.as_str());
    }
    let get = |k: &str, d: &str| map.get(k).copied().unwrap_or(d).to_string();
    Args {
        relay: get("--relay", "https://127.0.0.1:28861")
            .parse()
            .expect("--relay is a URL"),
        households: get("--households", "10").parse().expect("--households"),
        seed: get("--seed", "1").parse().expect("--seed"),
        online_rate: get("--online-rate", "4.5").parse().expect("--online-rate"),
        steady_secs: get("--steady-secs", "60").parse().expect("--steady-secs"),
        active: get("--active", "0.1").parse().expect("--active"),
        turn_up: get("--turn-up", "3").parse().expect("--turn-up"),
        turn_dn: get("--turn-dn", "5").parse().expect("--turn-dn"),
        wake_window: get("--wake-window", "2").parse().expect("--wake-window"),
        out: map.get("--out").map(|s| s.to_string()),
    }
}

fn plan(relay: &RelayUrl, alpns: Vec<Vec<u8>>) -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::from(relay.clone()),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns,
    }
}

async fn write_frame(send: &mut iroh::endpoint::SendStream, body: &[u8]) -> Result<(), ()> {
    send.write_all(&(body.len() as u32).to_be_bytes())
        .await
        .map_err(|_| ())?;
    send.write_all(body).await.map_err(|_| ())?;
    Ok(())
}

async fn read_frame(recv: &mut iroh::endpoint::RecvStream) -> Result<Vec<u8>, ()> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await.map_err(|_| ())?;
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    recv.read_exact(&mut body).await.map_err(|_| ())?;
    Ok(body)
}

fn frame(stats: &Stats, seq: u32, len: usize) -> Bytes {
    let mut out = vec![0u8; len];
    out[..8].copy_from_slice(&stats.stamp().to_be_bytes());
    out[8..12].copy_from_slice(&seq.to_be_bytes());
    Bytes::from(out)
}

/// Read datagrams on `conn` until it closes, counting them and their one-way latency into `hist`.
async fn sink(conn: Connection, stats: Arc<Stats>, up: bool) {
    while let Ok(datagram) = conn.read_datagram().await {
        if datagram.len() < 12 {
            continue;
        }
        let sent = u64::from_be_bytes(datagram[..8].try_into().unwrap());
        let now = stats.stamp();
        let (hist, count) = if up {
            (&stats.lat_up, &stats.recv_up)
        } else {
            (&stats.lat_dn, &stats.recv_dn)
        };
        count.fetch_add(1, Ordering::Relaxed);
        hist.add(Duration::from_micros(now.saturating_sub(sent)));
    }
}

/// Send `secs` of 20 ms frames on `conn`, ticks measured for lateness.
async fn pace(conn: &Connection, stats: &Stats, secs: u64, len: usize, up: bool) {
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let frames = secs * 50;
    let mut last = Instant::now();
    for seq in 0..frames as u32 {
        tick.tick().await;
        let now = Instant::now();
        // how far past its 20 ms this tick came after the last one (a tick that ran on time reads 0)
        stats
            .tick_lag
            .add(now.duration_since(last).saturating_sub(TICK));
        last = now;
        let sent = if up { &stats.sent_up } else { &stats.sent_dn };
        match conn.send_datagram(frame(stats, seq, len)) {
            Ok(()) => {
                sent.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                stats.send_err.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// The gateway's side of one connection: hello, then control frames (`ping`, `eou`) and datagrams.
async fn serve(conn: Connection, stats: Arc<Stats>, dn_secs: u64) {
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };
    let Ok(_hello) = read_frame(&mut recv).await else {
        return;
    };
    if write_frame(&mut send, b"{\"v\":1,\"ok\":true}")
        .await
        .is_err()
    {
        return;
    }
    tokio::spawn(sink(conn.clone(), stats.clone(), true));
    while let Ok(body) = read_frame(&mut recv).await {
        match body.as_slice() {
            b"ping" => {
                if write_frame(&mut send, b"pong").await.is_err() {
                    return;
                }
            }
            b"eou" => {
                tokio::time::sleep(SCRIPTED_THINK).await;
                pace(&conn, &stats, dn_secs, DN_LEN, false).await;
                if write_frame(&mut send, b"done").await.is_err() {
                    return;
                }
            }
            _ => {}
        }
    }
}

async fn gateway(i: usize, args: Arc<Args>, stats: Arc<Stats>) {
    let began = Instant::now();
    let Ok(endpoint) = bind_with_key(
        plan(&args.relay, vec![ALPN.to_vec()]),
        secret(args.seed, i, 0),
    )
    .await
    else {
        stats.gateways_failed.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if tokio::time::timeout(Duration::from_secs(90), endpoint.online())
        .await
        .is_err()
    {
        stats.gateways_failed.fetch_add(1, Ordering::Relaxed);
        return;
    }
    stats.relay_online.add(began.elapsed());
    stats.gateways_online.fetch_add(1, Ordering::Relaxed);
    while let Some(incoming) = endpoint.accept().await {
        let stats = stats.clone();
        let dn = args.turn_dn;
        tokio::spawn(async move {
            if let Ok(accepting) = incoming.accept() {
                if let Ok(conn) = accepting.await {
                    serve(conn, stats, dn).await;
                }
            }
        });
    }
}

/// Dial, write the hello, read the answer. Returns the live connection and its control streams.
async fn dial(
    endpoint: &Endpoint,
    target: &EndpointAddr,
    stats: &Stats,
    first: bool,
    began: Instant,
) -> Option<(
    Connection,
    iroh::endpoint::SendStream,
    iroh::endpoint::RecvStream,
)> {
    let attempt = async {
        let conn = endpoint.connect(target.clone(), ALPN).await.ok()?;
        let (mut send, mut recv) = conn.open_bi().await.ok()?;
        write_frame(&mut send, b"{\"v\":1,\"hello\":\"load\"}")
            .await
            .ok()?;
        read_frame(&mut recv).await.ok()?;
        Some((conn, send, recv))
    };
    match tokio::time::timeout(Duration::from_secs(60), attempt).await {
        Ok(Some(live)) => {
            let hist = if first {
                &stats.setup_first
            } else {
                &stats.setup_redial
            };
            hist.add(began.elapsed());
            Some(live)
        }
        _ => {
            stats.dial_fail.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

struct Phone {
    endpoint: Endpoint,
    target: EndpointAddr,
    live: Option<(
        Connection,
        iroh::endpoint::SendStream,
        iroh::endpoint::RecvStream,
    )>,
}

async fn turn(phone: &mut Phone, stats: &Arc<Stats>, args: &Args) -> bool {
    let (conn, send, recv) = phone.live.as_mut().expect("a live connection");
    let pinged = Instant::now();
    if write_frame(send, b"ping").await.is_err() || read_frame(recv).await.is_err() {
        return false;
    }
    stats.ctl_rtt.add(pinged.elapsed());
    let reader = tokio::spawn(sink(conn.clone(), stats.clone(), false));
    pace(conn, stats, args.turn_up, UP_LEN, true).await;
    let ok = write_frame(send, b"eou").await.is_ok()
        && matches!(read_frame(recv).await.as_deref(), Ok(b"done"));
    // let the last datagrams land before the sink stops counting
    tokio::time::sleep(Duration::from_millis(300)).await;
    reader.abort();
    ok
}

async fn phone(
    i: usize,
    args: Arc<Args>,
    stats: Arc<Stats>,
    mut wake: tokio::sync::watch::Receiver<u8>,
) {
    let key = secret(args.seed, i, 1);
    let gw_id = secret(args.seed, i, 0).public();
    let target = EndpointAddr::new(gw_id).with_relay_url(args.relay.clone());
    let turn_secs = args.turn_up as f64 + args.turn_dn as f64 + 0.6;
    let period = (turn_secs / args.active.max(0.01)).max(turn_secs);
    let jitter = |salt: u64| {
        let mut h = blake3::Hasher::new();
        h.update(&args.seed.to_be_bytes());
        h.update(&(i as u64).to_be_bytes());
        h.update(&salt.to_be_bytes());
        u64::from_be_bytes(h.finalize().as_bytes()[..8].try_into().unwrap()) as f64
            / u64::MAX as f64
    };
    // every phone gets at least one turn: the first arrivals spread over the steady phase less one turn
    let spread = period.min((args.steady_secs as f64 - turn_secs - 1.0).max(1.0));
    tokio::select! {
        () = tokio::time::sleep(Duration::from_secs_f64(jitter(0) * spread)) => {}
        _ = wake.changed() => {}
    }
    let mut phone: Option<Phone> = None;
    let mut round = 1u64;
    while *wake.borrow() == 0 {
        let began = Instant::now();
        if phone.is_none() {
            match bind_with_key(plan(&args.relay, Vec::new()), key.clone()).await {
                Ok(endpoint) => {
                    phone = Some(Phone {
                        endpoint,
                        target: target.clone(),
                        live: None,
                    });
                }
                Err(_) => {
                    stats.dial_fail.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            }
        }
        let p = phone.as_mut().unwrap();
        if p.live.is_none() {
            p.live = dial(&p.endpoint, &p.target, &stats, round == 1, began).await;
        }
        if p.live.is_some() {
            if turn(p, &stats, &args).await {
                stats.turns_ok.fetch_add(1, Ordering::Relaxed);
            } else {
                stats.turns_fail.fetch_add(1, Ordering::Relaxed);
                p.live = None;
            }
        }
        round += 1;
        let idle = (period - turn_secs).max(1.0) * (0.5 + jitter(round));
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs_f64(idle)) => {}
            _ = wake.changed() => break,
        }
    }
    // The wake burst: close, then redial inside the window.
    let Some(mut p) = phone else { return };
    if wake.wait_for(|v| *v >= 2).await.is_err() {
        return;
    }
    if let Some((conn, _, _)) = p.live.take() {
        conn.close(0u32.into(), b"wake");
    }
    tokio::time::sleep(Duration::from_secs_f64(jitter(9_999) * args.wake_window)).await;
    let began = Instant::now();
    if let Some((conn, _, _)) = dial(&p.endpoint, &p.target, &stats, false, began).await {
        conn.close(0u32.into(), b"done");
    }
}

async fn run(args: Args) {
    let args = Arc::new(args);
    let stats = Arc::new(Stats {
        epoch: Instant::now(),
        relay_online: Hist::new(),
        setup_first: Hist::new(),
        setup_redial: Hist::new(),
        ctl_rtt: Hist::new(),
        lat_up: Hist::new(),
        lat_dn: Hist::new(),
        tick_lag: Hist::new(),
        sent_up: AtomicU64::new(0),
        recv_up: AtomicU64::new(0),
        sent_dn: AtomicU64::new(0),
        recv_dn: AtomicU64::new(0),
        send_err: AtomicU64::new(0),
        turns_ok: AtomicU64::new(0),
        turns_fail: AtomicU64::new(0),
        dial_fail: AtomicU64::new(0),
        gateways_online: AtomicU64::new(0),
        gateways_failed: AtomicU64::new(0),
    });
    // Phase 1: the gateways come up, spread at --online-rate a second (the relay admits 5 new connections a second).
    let online_began = Instant::now();
    let gap = Duration::from_secs_f64(1.0 / args.online_rate.max(0.1));
    let mut gateways = Vec::new();
    for i in 0..args.households {
        gateways.push(tokio::spawn(gateway(i, args.clone(), stats.clone())));
        tokio::time::sleep(gap).await;
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        let done = stats.gateways_online.load(Ordering::Relaxed)
            + stats.gateways_failed.load(Ordering::Relaxed);
        if done as usize >= args.households {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let online_secs = online_began.elapsed().as_secs_f64();
    eprintln!(
        "relay_load: {} of {} gateways online in {online_secs:.0} s",
        stats.gateways_online.load(Ordering::Relaxed),
        args.households
    );
    // Phase 2: steady state, then the wake burst.
    let (wake_tx, wake_rx) = tokio::sync::watch::channel(0u8);
    let mut phones = Vec::new();
    for i in 0..args.households {
        phones.push(tokio::spawn(phone(
            i,
            args.clone(),
            stats.clone(),
            wake_rx.clone(),
        )));
    }
    println!("steady-begin {}", stats.stamp() / 1_000_000);
    tokio::time::sleep(Duration::from_secs(args.steady_secs)).await;
    let _ = wake_tx.send(1);
    // phones finish their current turn, then wait for the wake signal
    tokio::time::sleep(Duration::from_secs(args.turn_up + args.turn_dn + 3)).await;
    println!("wake-begin {}", stats.stamp() / 1_000_000);
    let _ = wake_tx.send(2);
    tokio::time::sleep(Duration::from_secs_f64(args.wake_window + 6.0)).await;
    println!("wake-end {}", stats.stamp() / 1_000_000);
    for task in &phones {
        task.abort();
    }
    let loss = |sent: &AtomicU64, recv: &AtomicU64| {
        let (s, r) = (sent.load(Ordering::Relaxed), recv.load(Ordering::Relaxed));
        if s == 0 {
            0.0
        } else {
            100.0 * (s.saturating_sub(r)) as f64 / s as f64
        }
    };
    let report = format!(
        "{{\"households\":{},\"gateways_online\":{},\"gateways_failed\":{},\"online_secs\":{:.1},\"active\":{},\"steady_secs\":{},\
\"turns_ok\":{},\"turns_fail\":{},\"dial_fail\":{},\"send_err\":{},\
\"sent_up\":{},\"recv_up\":{},\"loss_up_pct\":{:.3},\"sent_dn\":{},\"recv_dn\":{},\"loss_dn_pct\":{:.3},\
\"relay_online\":{},\"setup_first\":{},\"setup_redial\":{},\"ctl_rtt\":{},\"lat_up\":{},\"lat_dn\":{},\"harness_tick_lag\":{}}}",
        args.households,
        stats.gateways_online.load(Ordering::Relaxed),
        stats.gateways_failed.load(Ordering::Relaxed),
        online_secs,
        args.active,
        args.steady_secs,
        stats.turns_ok.load(Ordering::Relaxed),
        stats.turns_fail.load(Ordering::Relaxed),
        stats.dial_fail.load(Ordering::Relaxed),
        stats.send_err.load(Ordering::Relaxed),
        stats.sent_up.load(Ordering::Relaxed),
        stats.recv_up.load(Ordering::Relaxed),
        loss(&stats.sent_up, &stats.recv_up),
        stats.sent_dn.load(Ordering::Relaxed),
        stats.recv_dn.load(Ordering::Relaxed),
        loss(&stats.sent_dn, &stats.recv_dn),
        stats.relay_online.json(),
        stats.setup_first.json(),
        stats.setup_redial.json(),
        stats.ctl_rtt.json(),
        stats.lat_up.json(),
        stats.lat_dn.json(),
        stats.tick_lag.json(),
    );
    println!("relay-load: {report}");
    if let Some(path) = &args.out {
        std::fs::write(path, format!("{report}\n")).expect("write --out");
    }
    for task in gateways {
        task.abort();
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match argv.first().map(String::as_str) {
        Some("keys") => {
            let n: usize = argv
                .get(1)
                .and_then(|s| s.parse().ok())
                .expect("keys N SEED");
            let seed: u64 = argv
                .get(2)
                .and_then(|s| s.parse().ok())
                .expect("keys N SEED");
            for i in 0..n {
                println!("{}", hex(secret(seed, i, 0).public().as_bytes()));
                println!("{}", hex(secret(seed, i, 1).public().as_bytes()));
            }
        }
        Some("run") => {
            let args = parse(&argv[1..]);
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(8)
                .build()
                .expect("runtime");
            runtime.block_on(run(args));
            runtime.shutdown_timeout(Duration::from_secs(2));
        }
        _ => eprintln!("usage: relay_load keys N SEED | run --relay URL --households N [...]"),
    }
}
